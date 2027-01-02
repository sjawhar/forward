/**
 * secretsd extension for oh-my-pi (omp).
 *
 * Mirrors the OpenCode plugin (../../opencode/plugins/secretsd.ts) using omp's
 * ExtensionAPI, and imports the protocol client from it so the broker protocol
 * stays single-sourced:
 *
 * - registers the session tree as `<sessionID>_<16 lowercase hex>` and writes
 *   the token to `<runtime>/secretsd/<registration name>.token`
 * - mirrors SECRETSD_SESSION_TOKEN_FILE into the omp process environment, which
 *   is how every child inherits the tree's broker identity: agent shells (omp
 *   rebuilds its cached shell spawn environment from it), MCP stdio servers and
 *   LSP servers alike, letting `secrets` CLI calls inside them act with this
 *   session's identity (human-tier keys included, after approval)
 * - keeps that identity usable through a side-effect-only `tool_call` /
 *   `user_bash` hook, which re-materializes a deleted token file and recovers
 *   from a daemon restart without replacing the bash tool or touching commands
 * - registers the secrets_request tool, which never sends a human-tier key to
 *   secretsd: it refuses with the Legion credential broker command instead
 *   (see `HumanTierGate`)
 * - exposes the bundled using-secrets skill
 * - on owner shutdown, aborts requests and removes the token file before
 *   attempting to unregister that anchor
 * - on a re-key (/new, /resume, /fork), also stops each process omp started
 *   that may hold a human-tier key under a retired identity, so an MCP server
 *   the previous session started cannot answer the next one from a key it
 *   already read (see `stopRetiredHolders`)
 *
 * omp mints UUIDv7 session IDs, which fit SESSION_ID_PATTERN with the suffix.
 *
 * Process-shared identity: omp re-invokes `loadExtensions` for every
 * in-process subagent session, so each Extension binds to THAT session's own
 * `ExtensionAPI` (cwd, eventBus, runtime) -- `secretsdOmpExtension` therefore
 * runs once per session, root and every subagent alike, each getting a fresh
 * closure with no module state shared between them. Neither `SessionStartEvent`
 * nor `ExtensionContext` carries a root/subagent indicator (checked against
 * `@earendil-works/pi-coding-agent`'s published extension types: no such field
 * exists), so identity is anchored on `globalThis` instead of per-instance
 * state: the first instance to observe `session_start` in this OS process
 * mints the token and registers with the broker (the OWNER); every later
 * instance -- always a subagent, since subagents are created only after the
 * root session has already started -- adopts that anchor and never mints a
 * token or registers a scope of its own. Because subagents run in the SAME
 * process as the root (in-process `loadExtensions`, not a spawned child), the
 * daemon's `SO_PEERPIDFD` ancestry pin taken at REGISTER names that one shared
 * process regardless of which instance happened to call `register`. This is
 * what makes a subagent's shells and secrets_request act as the root
 * session -- extending docs/design.md's "the token-file path is inherited by
 * everything the session spawns" from a single session's process tree to the
 * whole in-process session tree.
 */
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { readdir, readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
	BrokerClient,
	failureOutcome,
	guidance,
	issueTokenFile,
	removeTokenFile,
	requestSecret,
	resolveRuntimeDir,
	resolveSocketPath,
	restoreTokenFile,
	type RequestOutcome,
	type SessionState,
} from "../../opencode/plugins/secretsd.ts";

const extensionDir = dirname(fileURLToPath(import.meta.url));
// One level up from omp/extensions/ is omp/; two is the package root, whose
// skills/ directory ships the using-secrets skill. v2.5.1 shipped an
// off-by-one ("../../../skills" = the package's PARENT), silently advertising
// a directory that does not exist; omp's own plugin sub-discovery masked it.
const SKILLS_DIRECTORY = resolve(extensionDir, "../../skills");

// Leave time within omp's 2 s shutdown handler cap for local teardown.
const SHUTDOWN_TIMEOUT_MS = 1_000;

/// The process-wide identity every `secretsdOmpExtension` instance shares: one
/// token, one broker registration, one BrokerClient, regardless of how many
/// in-process sessions (root + subagents) load this extension.
export type SharedAnchor = {
	ownerSessionId: string;
	registrationName: string;
	state: SessionState;
	runtimeDir: string;
	broker: BrokerClient;
	brokerInstance: string;
	registered: boolean;
	registration: Promise<void> | null;
	/// Aborts every in-flight `secrets_request` pinned to this anchor. Fired
	/// by the owner's `session_shutdown` and by the re-key path in
	/// `session_info_changed` -- both BEFORE the token file disappears or the
	/// broker registration is torn down -- so a request racing teardown fails
	/// loudly instead of resurrecting a dead anchor's registration.
	abort: AbortController;
	/// Shared by every anchor of this tree: see `HolderLedger`.
	holders: HolderLedger;
};

/// `Symbol.for` (not a module-level `let`) because omp's per-session
/// `loadExtensions` call may or may not share this module's instance across
/// sessions; `globalThis` is correct either way.
export const SHARED_ANCHOR_KEY = Symbol.for("secretsd.omp.session");

/// The process-shared anchor accessor: the read/write seam every instance
/// (and every test) uses instead of touching `globalThis` directly.
export function getAnchor(): SharedAnchor | undefined {
	return (globalThis as Record<PropertyKey, unknown>)[SHARED_ANCHOR_KEY] as SharedAnchor | undefined;
}

export function setAnchor(anchor: SharedAnchor | undefined): void {
	(globalThis as Record<PropertyKey, unknown>)[SHARED_ANCHOR_KEY] = anchor;
	// Mirror the anchor's token file into the process environment. This is the
	// ONLY way the identity travels: omp rebuilds its cached shell spawn
	// environment from `process.env` once the session-identity handlers have
	// run, so every agent shell inherits it, and children spawned outside the
	// bash tool (MCP stdio servers, LSP servers) inherit that env verbatim.
	if (anchor) process.env.SECRETSD_SESSION_TOKEN_FILE = anchor.state.tokenFile;
	else delete process.env.SECRETSD_SESSION_TOKEN_FILE;
}

/// The longest name `SESSION_ID_PATTERN` admits, and the random suffix's share of it.
const REGISTRATION_NAME_MAX = 128;
const SUFFIX = "_0123456789abcdef".length;

/// A registration name of the anchor's own: the session ID, cut to leave room for a
/// random suffix, so an `UNREGISTER` naming it can never reach another anchor's
/// registration. A session ID the plugin accepted before the suffix still fits:
/// the cut keeps its first character and its alphabet.
function issueAnchorIdentity(runtimeDir: string, ownerSessionId: string) {
	const prefix = ownerSessionId.slice(0, REGISTRATION_NAME_MAX - SUFFIX);
	const registrationName = `${prefix}_${randomBytes(8).toString("hex")}`;
	return { ownerSessionId, registrationName, state: issueTokenFile(runtimeDir, registrationName) };
}

function createAnchor(sessionID: string): SharedAnchor {
	const runtimeDir = resolveRuntimeDir(undefined, process.env.XDG_RUNTIME_DIR, process.getuid?.());
	if (!runtimeDir) throw new Error("secretsd runtime directory unavailable");
	const broker = new BrokerClient(resolveSocketPath(undefined, process.env.SECRETSD_SOCK, runtimeDir), (instance) => {
		// A new instance id means the daemon restarted and dropped every
		// registration; forget ours so the next use re-registers. Read the
		// anchor fresh: by the time a handshake resolves, session_info_changed
		// may have re-keyed it to a new SharedAnchor object.
		const anchor = getAnchor();
		if (!anchor) return;
		if (anchor.brokerInstance && instance !== anchor.brokerInstance) {
			anchor.registered = false;
		}
		anchor.brokerInstance = instance;
	});
	return {
		...issueAnchorIdentity(runtimeDir, sessionID),
		runtimeDir,
		broker,
		brokerInstance: "",
		registered: false,
		registration: null,
		abort: new AbortController(),
		holders: newHolderLedger(),
	};
}

/// First `session_start` in the process wins ownership of the shared anchor;
/// every later instance (always a subagent) adopts it. The read-then-write is
/// synchronous end to end -- no `await` in between -- so two in-process
/// `session_start` handlers can never race this check.
function claimOrAdoptAnchor(sessionID: string): { anchor: SharedAnchor; owner: boolean } {
	const existing = getAnchor();
	if (existing) return { anchor: existing, owner: false };
	const anchor = createAnchor(sessionID);
	setAnchor(anchor);
	return { anchor, owner: true };
}

function ensureTokenFile(anchor: SharedAnchor): void {
	if (!existsSync(anchor.state.tokenFile)) {
		restoreTokenFile(anchor.runtimeDir, anchor.registrationName, anchor.state);
	}
}

/// Throws if `anchor` is no longer the process-shared anchor, or its session
/// already tore down, by the time this fence runs. Every path that can
/// register or re-register on `anchor`'s behalf calls this first -- and, for
/// `ensureRegistered`, again right before actually sending REGISTER -- so a
/// call that started against a live anchor (a probe fired from
/// `refreshBrokerIdentity`, a queued `secrets_request`) can never resume after
/// `session_shutdown` or a `session_info_changed` re-key has retired it.
function assertAnchorLive(anchor: SharedAnchor): void {
	if (getAnchor() !== anchor || anchor.abort.signal.aborted) {
		throw new Error("secretsd session ended during the request");
	}
}

async function ensureRegistered(anchor: SharedAnchor): Promise<SessionState> {
	assertAnchorLive(anchor);
	if (anchor.registered) {
		try {
			await anchor.broker.probe();
		} catch {
			// Unreachable broker: keep the belief; the request itself reports.
		}
		if (anchor.registered) return anchor.state;
	}
	if (anchor.registration) {
		await anchor.registration;
		return anchor.state;
	}
	// Re-check right before committing to a REGISTER: the probe above awaited
	// a round trip, during which teardown or a re-key may have retired this
	// anchor.
	assertAnchorLive(anchor);
	const registration = anchor.broker
		.register(anchor.state, anchor.registrationName, process.pid)
		.then(async () => {
			if (getAnchor() !== anchor || anchor.abort.signal.aborted) {
				// Retired while REGISTER was on the wire: the daemon now
				// believes this token is registered, but nobody here does.
				// Compensate so it doesn't keep a live scope for an anchor
				// this process has abandoned, and never flip `registered`.
				try {
					await anchor.broker.unregister(anchor.registrationName);
				} catch {
					// Best effort when the daemon is unreachable.
				}
				throw new Error("secretsd session ended during the request");
			}
			anchor.registered = true;
		})
		.finally(() => {
			anchor.registration = null;
		});
	anchor.registration = registration;
	await registration;
	return anchor.state;
}

/// The side effects the bash hook performs on the way past, for every agent
/// shell in the process tree -- owner and subagent alike. It returns nothing
/// and changes nothing the model or the user can see.
///
/// The token file itself does NOT travel from here: `setAnchor` mirrors it into
/// the omp process environment, and omp's own bash tool spawns with that. Until
/// v3.5.1 this extension instead REPLACED the bash tool to inject the variable,
/// which silently cost every parameter omp's own tool declares -- `async`,
/// named services, `cwd`, `pty` -- because the replacement carried the legacy
/// schema. Rewriting the command to carry an `export` is the other way to lose:
/// a `tool_call` revision is what omp schedules, renders and persists, so every
/// bash call in the transcript would open with the token path.
export function refreshBrokerIdentity(): void {
	const anchor = getAnchor();
	if (!anchor || anchor.abort.signal.aborted) return;
	// Fired, not awaited: this resolves after the command it precedes has
	// already spawned. What it buys is the NEXT call -- if the daemon
	// restarted, the probe's handshake carries a new instance id, which flips
	// `anchor.registered` false and re-registers the SAME token in the
	// background, so the skill's "run the command once more" finds a live
	// registration instead of repeating the same TIMEOUT.
	void ensureRegistered(anchor).catch(() => {});
	try {
		ensureTokenFile(anchor);
	} catch {
		// A token file that cannot be re-materialized is reported by the
		// `secrets` call that needs it, never by failing the bash call that
		// was about to run.
	}
}

/// What `secrets get --no-request KEY` says about a key's tier. It never asks
/// for a grant, so it never costs a touch. Its `grant` field is not read: the
/// CLI fills it from the daemon's whole grant table (GRANTS carries no token),
/// so it is true when ANY session holds the key.
export type KeyStatus = { tier: string } | { error: string };

/// What this extension reads about tiers: the two facts `secrets_request`
/// needs before it may ask secretsd for a key, and the human-tier names a
/// re-key needs.
///
/// An agent's request for a human-tier key is refused here and never reaches
/// the daemon. The daemon's only prompt for such a key is a YubiKey blink, and
/// the key's firmware gives a touch about 15 seconds, so the request times out
/// unless the human is at the key. On 2026-10-25 Sami told agents to stop using
/// the YubiKey instead of the credential broker
/// (dispatch://INFRA-223/ask/d2bfc2df-9399-42a9-90b8-35b9f5a46d66), and on
/// 2026-11-01 he said again to get the admin token from the broker
/// (dispatch://INFRA-26/ask/1dc621e8-1e52-4b4c-ae1a-ac296d7f81f7); that day 13
/// human-tier requests still went to secretsd, and each one timed out
/// (`sops_failure="yubikey-stanza-undecryptable"`, then `decision="TIMEOUT"`).
/// The Legion credential broker sends an approval card to the human's Dispatch
/// inbox and grants the key to the session that asked, so the refusal names its
/// `agent-secrets` command, or, for a process with no broker identity
/// (`agent-secrets identity --source` exits 1), how to relaunch the session.
/// Tests replace every member.
export type HumanTierGate = {
	status(key: string): Promise<KeyStatus>;
	brokerIdentity(): Promise<boolean>;
	/// Every human-tier name `secrets list` reports, which a re-key needs to
	/// tell a process holding a granted key from one holding none
	/// (`stopRetiredHolders`). `secrets list` never contacts the daemon.
	humanKeys(): Promise<ReadonlySet<string> | { error: string }>;
};

/// Runs `argv`. With `timeoutMs`, in a process group of its own, which the
/// timeout kills whole: a child that holds the output pipes ends with it.
async function run(argv: string[], timeoutMs?: number): Promise<{ code: number; stdout: string; stderr: string }> {
	const detached = timeoutMs !== undefined;
	const child = Bun.spawn(argv, { stdin: "ignore", stdout: "pipe", stderr: "pipe", env: process.env, detached });
	const result = Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]).then(
		([stdout, stderr, code]) => ({ code, stdout, stderr }),
	);
	if (!detached) return result;
	const late = Promise.withResolvers<never>();
	const timer = setTimeout(() => {
		try {
			process.kill(-child.pid, "SIGKILL");
		} catch {
			child.kill("SIGKILL");
		}
		late.reject(new Error(`${argv.join(" ")} did not finish within ${timeoutMs} ms`));
	}, timeoutMs);
	try {
		return await Promise.race([result, late.promise]);
	} finally {
		clearTimeout(timer);
	}
}

export const defaultHumanTierGate: HumanTierGate = {
	async status(key) {
		try {
			const { code, stdout, stderr } = await run(["secrets", "get", "--no-request", key]);
			const reason = stderr.trim().split("\n")[0];
			if (code !== 0) return { error: reason || `secrets get --no-request exited ${code}` };
			const parsed: unknown = JSON.parse(stdout);
			if (typeof parsed !== "object" || parsed === null || !("tier" in parsed) || typeof parsed.tier !== "string") {
				return { error: "secrets get --no-request printed no tier" };
			}
			return { tier: parsed.tier };
		} catch (error) {
			return { error: String(error) };
		}
	},
	async brokerIdentity() {
		// `--source` exits 0 for every identity a request can use (a launcher's
		// key, a person's sign-in, the session's helper, the machine); bare
		// `identity` answers only the first and third, and calls a signed-in
		// process that the broker serves unserved.
		try {
			return (await run(["agent-secrets", "identity", "--source"])).code === 0;
		} catch {
			return false;
		}
	},
	async humanKeys() {
		try {
			const { code, stdout, stderr } = await run(["secrets", "list"], holderTimeouts.listMs);
			if (code !== 0) return { error: stderr.trim().split("\n")[0] || `secrets list exited ${code}` };
			// `KEY  (human tier: <source>)`, with `; ALSO agent tier ...` when
			// both tiers hold the name: a grant still releases it.
			const names = new Set<string>();
			for (const line of stdout.split("\n")) {
				const match = /^(\S+)\s+\(human tier:/.exec(line);
				if (match) names.add(match[1]);
			}
			return names;
		} catch (error) {
			return { error: String(error) };
		}
	},
};

export const humanTierGate: HumanTierGate = { ...defaultHumanTierGate };

/// secretsd names the credential broker holds under another name: the same
/// token (Sami, in chat to the chief of staff, 2026-11-02).
const BROKER_NAMES: Readonly<Record<string, string>> = {
	GITHUB_ADMIN_PAT_THEOREM: "GITHUB_ADMIN_PAT",
};

/// Where an agent gets a human-tier key instead: the broker command, or, for a
/// session the broker does not serve, the relaunch line that makes it one.
export function brokerRoute(key: string, sessionID: string, registered: boolean): string {
	const brokerName = BROKER_NAMES[key];
	const name = brokerName ?? key;
	const lines: string[] = [];
	if (brokerName) {
		lines.push(
			`The broker holds this same token under the name ${brokerName}; ${key} is secretsd's name for it (Sami, in chat to the chief of staff, 2026-11-02).`,
		);
	}
	if (registered) {
		lines.push(
			`Ask the broker; an approval card reaches Sami in Dispatch, and a human-tier grant lasts 15 minutes, as long as --ttl says, or the session for a key tagged default-grant=session:\n    agent-secrets ${name} --reason "<what for>" -- <command>`,
		);
	} else {
		lines.push(
			`This session has no usable broker identity: \`agent-secrets identity --source\` exits 1 and says why. If it names a broken source (a key.pem that is not a PEM file, for one), fix that source. If no source has an identity, the session was not launched through ~/.dotfiles/shims/omp, which registers it with the helper; relaunch it from a shell whose PATH starts with ~/.dotfiles/shims:\n    omp --resume ${sessionID}\nthen ask the broker:\n    agent-secrets ${name} --reason "<what for>" -- <command>`,
		);
	}
	return lines.join("\n");
}

export function brokerOnlyGuidance(key: string, sessionID: string, registered: boolean): string {
	return [
		`refused: ${key} is human tier. secretsd's only prompt for it is a YubiKey blink that times out in about 15 seconds unless Sami is at the key, so nothing was requested. Agents get human-tier credentials from the Legion credential broker: Sami said so on 2026-10-25 (dispatch://INFRA-223/ask/d2bfc2df-9399-42a9-90b8-35b9f5a46d66) and again on 2026-11-01 (dispatch://INFRA-26/ask/1dc621e8-1e52-4b4c-ae1a-ac296d7f81f7), and 13 secretsd requests timed out on 2026-11-01.`,
		brokerRoute(key, sessionID, registered),
	].join("\n");
}

/// How long a retired session's key holders get to exit after SIGTERM, and
/// then after SIGKILL. omp gives a session event handler 30 seconds.
const HOLDER_TERM_GRACE_MS = 1_000;
const HOLDER_KILL_GRACE_MS = 1_000;
/// How often a stop looks again while it waits.
const HOLDER_POLL_MS = 100;
/// How many `/proc` files a scan reads at once.
const SCAN_BATCH = 64;
/// How many times a stop tries a `/proc` read that failed without saying
/// anything about the process.
const PROC_TRIES = 3;
const TOKEN_MARKER = "SECRETSD_SESSION_TOKEN_FILE=";

/// Limits a test may shorten. `secrets list` reads every source root and may
/// wait on sops. omp gives a session event handler 30 seconds; a re-key waits
/// for its stop at most `handlerMs`, and the stop goes on after that.
export const holderTimeouts = { listMs: 5_000, handlerMs: 25_000 };

/// One process as `/proc/<pid>/stat` describes it. `start` (clock ticks after
/// boot) tells the process that was read from a later one that reuses its pid.
/// `helper` says its name, the name field of that read, begins `omp `: one of
/// omp's own helper processes, which name themselves (`omp daemon`, the
/// launch broker's `omp daemon brok`, `omp lsp mux`, `omp tiny <model>`).
/// It is the rule of `containment::omp::name_kind`, at whose helpers
/// secretsd's walk up to a caller's omp stops.
export type ProcessRow = { pid: number; ppid: number; pgid: number; sid: number; start: string; helper: boolean };

/// What every anchor of one tree shares across its re-keys (a re-key copies
/// the reference): each token file it gave up, every human-tier name a
/// `secrets list` in this process reported, the list owner session start
/// began and why it failed, the broker steps of the latest re-key (they
/// register the identity whose token file omp gives a process it starts
/// now), the last stop queued, and a queued stop that has not started yet,
/// which a later re-key joins.
export type HolderLedger = {
	retired: Set<string>;
	humanKeys: Set<string>;
	listing: Promise<unknown>;
	listError?: string;
	latest: Promise<unknown>;
	queue: Promise<unknown>;
	waiting?: { ready: Promise<unknown>[]; result: Promise<HolderStop> };
};

/// What one stop did. `processes` are the pids it signalled, each with at
/// least one signal the kernel accepted; `survivors` are pids of processes it
/// meant to stop that still ran after SIGKILL's grace, also one it signalled
/// before and could not read again just before a later signal; `unresolved`
/// are pids of processes it never signalled because it could not read them
/// again: read once, under a process it stopped or naming a retired token
/// file, as it returned (unless a read then finds it ended, naming a token
/// file not retired, or, if it ran under no process the stop ended, showing
/// no holder's evidence: a human-tier key, or in the fallback a retired token
/// file), or unreadable just before their signal, or read there with no bytes
/// at each try, or new in a listing, with no bytes at the last read of it in
/// each look, until a read as it returned named a retired token file and
/// showed a holder's evidence. `hidden` are pids of processes of this uid
/// that hide their environment, so the stop could not tell whether they hold
/// a key, and that it did not signal: each of omp's descendants that runs
/// under no process naming a token file not retired, and each new process
/// whose first read named a retired token file. A process outside omp's tree
/// that hides its environment is not seen at all. `unlisted` is why the
/// names it used may be incomplete: the latest `secrets list` failed, or no
/// list named a key and the one session start began failed or did not
/// finish. `fallback` says no human-tier name was known then, so every
/// descendant naming a retired token file counted as a holder.
export type HolderStop = { processes: number[]; survivors: number[]; unresolved: number[]; hidden: number[]; unlisted?: string; fallback: boolean };

export function newHolderLedger(): HolderLedger {
	return { retired: new Set(), humanKeys: new Set(), listing: Promise.resolve(), latest: Promise.resolve(), queue: Promise.resolve() };
}

/// `/proc/<pid>/stat` as a row; a zombie is none.
function parseRow(pid: number, stat: string): ProcessRow | undefined {
	// The command name in parentheses may hold spaces and parentheses.
	const close = stat.lastIndexOf(") ");
	const fields = stat.slice(close + 2).split(" ");
	if (fields[0] === "Z" || fields[0] === "X") return undefined;
	const helper = stat.slice(stat.indexOf("(") + 1, close).startsWith("omp ");
	return { pid, ppid: Number(fields[1]), pgid: Number(fields[2]), sid: Number(fields[3]), start: fields[19], helper };
}

/// What a failed read of `/proc` says: the process is gone (ENOENT, ESRCH),
/// this uid may not read it (EACCES, EPERM), or nothing.
function procError(error: unknown): "gone" | "denied" | undefined {
	const code = error instanceof Error && "code" in error ? error.code : undefined;
	return code === "ENOENT" || code === "ESRCH" ? "gone" : code === "EACCES" || code === "EPERM" ? "denied" : undefined;
}

/// Runs `read` on `/proc`. A failure that says nothing about the process (out
/// of file descriptors, say) is tried again, `PROC_TRIES` times in all and
/// `HOLDER_POLL_MS` apart, and then thrown; any other failure is thrown at once.
async function procRead<T>(read: () => Promise<T>): Promise<T> {
	for (let tries = 1; ; tries++) {
		try {
			return await read();
		} catch (error) {
			if (tries >= PROC_TRIES || procError(error)) throw error;
			await Bun.sleep(HOLDER_POLL_MS);
		}
	}
}

/// The running process `pid` names now, or none.
async function readRow(pid: number): Promise<ProcessRow | undefined> {
	try {
		return parseRow(pid, await procRead(() => readFile(`/proc/${pid}/stat`, "utf8")));
	} catch (error) {
		if (procError(error) === "gone") return undefined;
		throw error;
	}
}

/// The same, read synchronously, so that the stop does nothing else between
/// this read and what it decides from it, such as a signal.
function readRowNow(pid: number): ProcessRow | undefined {
	try {
		return parseRow(pid, readFileSync(`/proc/${pid}/stat`, "utf8"));
	} catch (error) {
		if (procError(error) === "gone") return undefined;
		throw error;
	}
}

/// Whether `row`'s pid still names the process that was read: running, with
/// the same start.
async function same(row: ProcessRow): Promise<boolean> {
	return (await readRow(row.pid))?.start === row.start;
}

/// `pid`'s children, from each of its threads' `/proc/<pid>/task/<tid>/children`.
async function childrenOf(pid: number): Promise<number[]> {
	let tids: string[];
	try {
		tids = await procRead(() => readdir(`/proc/${pid}/task`));
	} catch (error) {
		if (procError(error) === "gone") return [];
		throw error;
	}
	const lists = await Promise.all(
		tids.map((tid) =>
			procRead(() => readFile(`/proc/${pid}/task/${tid}/children`, "utf8")).then(
				(text) => text.split(" ").filter(Boolean).map(Number),
				(error): number[] => {
					if (procError(error) === "gone") return [];
					throw error;
				},
			),
		),
	);
	return lists.flat();
}

/// Rows of every running descendant of `roots`, roots left out. The stop
/// walks down from the processes it needs instead of reading every process's
/// `stat`: on a box with 19,000 processes, 14,000 of them kernel threads and
/// other users' processes, reading every `stat` took 7 s. A child counts if
/// its row names as its parent a process the walk read, whose start, read
/// again after the child's row, is the one read before: a parent that ended
/// leaves its pid to a later process, whose children are not its own. A
/// subreaper above adopts the children of a process that exits, after the
/// walk may have listed the subreaper's own, so a child whose row names one
/// that ended is read again, and counts if its parent by then is a process
/// the walk read, still running.
async function descendantRows(roots: Iterable<ProcessRow>): Promise<Map<number, ProcessRow>> {
	const found = new Map<number, ProcessRow>();
	let parents = new Map([...roots].map((row) => [row.pid, row]));
	// Every process the walk read, the roots too.
	const known = new Map(parents);
	while (parents.size > 0) {
		const children = new Set((await Promise.all([...parents.keys()].map(childrenOf))).flat());
		const rows = await Promise.all([...children].filter((pid) => !known.has(pid)).map(readRow));
		// A listed pid that has since ended may name a new process elsewhere.
		const listed = rows.filter((row): row is ProcessRow => row !== undefined && known.has(row.ppid));
		const kept = new Set<number>();
		await Promise.all(
			[...new Set(listed.map((row) => row.ppid))].map(async (pid) => {
				const parent = known.get(pid);
				if (parent && (await same(parent))) kept.add(pid);
			}),
		);
		const next = await Promise.all(
			listed.map(async (row) => {
				if (kept.has(row.ppid)) return row;
				const now = await readRow(row.pid);
				const adopter = now?.start === row.start ? known.get(now.ppid) : undefined;
				return adopter && (await same(adopter)) ? now : undefined;
			}),
		);
		parents = new Map();
		for (const row of next) {
			if (!row) continue;
			found.set(row.pid, row);
			known.set(row.pid, row);
			parents.set(row.pid, row);
		}
	}
	return found;
}

/// The real uid `/proc/<pid>/status` names, which stays readable when the
/// process made itself non-dumpable (its `/proc/<pid>` then belongs to root).
async function realUid(pid: number): Promise<number | undefined> {
	try {
		const match = /^Uid:\s+(\d+)/m.exec(await procRead(() => readFile(`/proc/${pid}/status`, "utf8")));
		return match ? Number(match[1]) : undefined;
	} catch (error) {
		if (procError(error) === "gone") return undefined;
		throw error;
	}
}

/// The token file an environment names, if any.
function markerOf(environ: string[]): string | undefined {
	return environ.find((entry) => entry.startsWith(TOKEN_MARKER))?.slice(TOKEN_MARKER.length);
}

/// `pid`'s initial environment, or none when it cannot be read; `empty` when
/// the read returned no bytes, as while the process execs or exits. Only a
/// first look: nothing ties it to a row yet. A process outside omp's tree that
/// hides its environment so shows no token file, and the stop never sees it.
async function glance(pid: number): Promise<string[] | "empty"> {
	return procRead(() => readFile(`/proc/${pid}/environ`, "utf8")).then(
		(text): string[] | "empty" => (text === "" ? "empty" : text.split("\0")),
		(error): string[] => {
			if (procError(error)) return [];
			throw error;
		},
	);
}

/// `row`'s initial environment, or why there is none. `gone`: the pid ended,
/// or named another process by the time the read returned. `unreadable`: this
/// uid may not read it (a process that made itself non-dumpable, or another
/// user's). `empty`: the read returned no bytes, as it does for a moment while
/// the process execs or exits, and always for an empty environment, so it
/// shows nothing of the process.
async function readEnviron(row: ProcessRow): Promise<string[] | "gone" | "unreadable" | "empty"> {
	let environ: string;
	try {
		environ = await procRead(() => readFile(`/proc/${row.pid}/environ`, "utf8"));
	} catch (error) {
		const why = procError(error);
		if (!why) throw error;
		return why === "denied" && (await same(row)) ? "unreadable" : "gone";
	}
	// The start, read again: a pid reused during the read gave another
	// process's environment.
	if (!(await same(row))) return "gone";
	return environ === "" ? "empty" : environ.split("\0");
}

/// `pid`'s initial environment, read synchronously, so that the stop does
/// nothing else between this read, the read of the start that checks it,
/// and what it decides from them. `gone`: the pid ended. `unreadable`: this
/// uid may not read it. `empty`: no bytes, as for `readEnviron`.
function readEnvironNow(pid: number): string[] | "gone" | "unreadable" | "empty" {
	try {
		const environ = readFileSync(`/proc/${pid}/environ`, "utf8");
		return environ === "" ? "empty" : environ.split("\0");
	} catch (error) {
		const why = procError(error);
		if (!why) throw error;
		return why === "gone" ? "gone" : "unreadable";
	}
}

/// Signals `row`'s process if its pid still names it. A pid reused after the
/// scan names another process, which is left alone. Linux still lets the pid
/// be reused between this check and the signal: a window of microseconds that
/// needs a full pid wrap to land on this pid.
export function signalSame(row: ProcessRow, signal: NodeJS.Signals): boolean {
	if (readRowNow(row.pid)?.start !== row.start) return false;
	try {
		process.kill(row.pid, signal);
		return true;
	} catch {
		return false;
	}
}

/// Stop every process that may still hold a human-tier key the grants of a
/// retired identity released, so the next session must get its own grant.
///
/// Unregistering a retired anchor revokes its grants, but a process that read
/// a key under one of them keeps the value in memory: `secrets KEY -- cmd`
/// execs `cmd` with the key in its environment, and an MCP server started that
/// way answers the next session from it. On 2026-12-29 a test with synthetic
/// keys measured exactly that: after /new, /resume and /fork the next session
/// called the same three servers with the first session's keys and no grant of
/// its own, also after `secrets lock`
/// (dispatch://INFRA-9191/artifact/changea-mcp-credentials-evidence-md). Sami
/// answered that the secrets plugin detects the session switch and revokes its
/// grants, with no change to omp
/// (dispatch://INFRA-9191/ask/411b032c-3c4f-4a8e-8cd2-a96206cf718e). A held
/// value cannot be revoked, so the process holding it stops. An MCP stdio
/// server that omp starts again with this process's environment, which by
/// then names the next token file, needs the new session's own grant for its
/// `secrets KEY -- server`. An omp whose MCP manager runs each server itself
/// (v18, such as 8f4e9c8e) does so at once when the server's transport
/// closes. omp 19.9's MCP host does not: its units never restart
/// (`restart: "no"`), and the next request starts the server again from the
/// spec the host stored, which names the retired token file, so its `secrets`
/// call fails and no key leaks. The session moves to a server under the next
/// token file only when it reconnects (a tool call that fails before its
/// request is sent, a lost link, or `/mcp reconnect`), which builds the spec
/// from this process's environment again. A value omp's config takes from a
/// `!command` (an MCP stdio `env` value or an http header such as
/// `!secrets get KEY`) is held by omp itself, which uses it again until a
/// reconnect or `/mcp reload` runs the command again; no stop reaches it.
///
/// The scope is processes this omp started: its descendants, and any process
/// whose initial environment names a token file in `retired`. Only this tree
/// minted those paths (`issueAnchorIdentity` adds a random suffix), so a
/// process naming one most likely inherited this tree's environment, however
/// it was reparented since (a daemon an MCP server started, say); any process
/// of this uid could copy the variable, and the stop trusts this uid. A
/// process naming a token file not in `retired` (the one this tree uses now,
/// a nested omp's, or one a later re-key retires while this stop runs) is
/// never signalled; a process under one stops only for what it shows itself,
/// never as a process under a stopping one or in a holder's group. Nor is one
/// of omp's own helper processes (its name begins `omp `, such as omp's
/// daemon, `omp daemon`), which keeps the environment of the session that
/// started it, so names that session's token file, and serves every session:
/// that token file, also one still in use, does not count for what runs
/// under it, which stops only for what it shows itself, up to a process the
/// stop ends; and a group one leads is not a holder's group. Within that
/// scope a holder is a process with a variable named after a human-tier key
/// (every name a `secrets list` in this process reported, so a key removed
/// from the catalog since still counts). A process whose environment cannot
/// be read (one that made itself non-dumpable, such as `sudo`, `forward port`
/// or gpg-agent) shows nothing: it stops under a stopping process or with a
/// holder's group; otherwise, if it is a descendant of this uid that runs
/// under no process naming a token file not retired, the stop reports it in
/// `hidden` and does not signal it.
///
/// The stop waits up to `holderTimeouts.listMs` for the list owner session
/// start began. When every list succeeded and none named a human-tier key, it
/// treats the catalog as holding none and stops nothing; a key added and
/// removed between two lists escapes it. When no list named one and a list
/// failed or did not finish, every descendant naming a retired token file is a
/// holder too, unless a helper runs above it.
///
/// Each holder stops with its descendants. A holder whose process group this
/// tree made (the group's leader is in the scope, or the holder is a
/// descendant in a session other than omp's: omp starts each MCP stdio server
/// in a session of its own) also stops each process of that group in the
/// scope, so a wrapper that started it ends too; omp's own group never counts.
/// Processes holding only agent-tier keys stop only that way. Every signal
/// goes to one process: a group signal would also reach a member the stop
/// cannot see, such as another omp's process that left the tree. SIGTERM
/// first; SIGKILL after `HOLDER_TERM_GRACE_MS` to whatever of that is left,
/// as omp's own MCP transport closes a server. The stop signals only once the
/// latest re-key's broker steps, which register the identity in use then, are
/// done: an MCP server that omp starts again after the stop (at once in an
/// older omp, on a reconnect that can follow at once in omp 19.9) presents
/// that identity's token file to `secrets`, which needs it registered then.
/// That wait can be long, so after it the stop reads each process again just
/// before its own signal: first the processes above it, from the parent it
/// has then, each checked once read to be the parent of the process below it
/// still; then, synchronously, the process itself, so one that changed
/// identity meanwhile is judged as it is now. The stop does nothing else
/// between those last reads and the signal, though the process may still run
/// between them. It leaves out each one that names a token file not retired
/// by then, or runs under one and shows no holder's evidence itself. The stop
/// records, from its latest checked read of each, which processes name such a
/// token file, and the parent it reads each
/// process under. A process whose recorded parent names one, or is recorded
/// so in turn, counts as under one; so does each process the walk finds
/// under one, and each process it found so stays so until it ends, also
/// when its parent changes identity or exits. A process read naming such a
/// token file, then a retired one or none, keeps what was found under it
/// before; a child it starts later counts as under one only for the
/// processes above it. A process the stop ends whose last read named such a
/// token file is read again before each look judges what runs under it, and
/// the parent of each process it ends is read again after each listing of
/// its children: when that parent changed, a child the process starts after
/// that counts by the parent it has then, which the stop finds among the
/// processes that look read, or else reads then with its environment and
/// counts if the process, read again, still runs under it; and records before
/// what the listing showed. A process gone by that read keeps the parent the
/// look read it under; one the look did not read counts only if the record
/// holds it already. A record that changes keeps what it showed before for
/// each process the stop found under one. A signal that ends a process moves
/// what runs under it to another parent, and a listing of a process's
/// children can leave one out:
/// "Exiting children may cause non-exiting children to be omitted from the
/// list" (proc_tid_children(5)).
///
/// A read of a process's environment with no bytes, which a process shows
/// for a moment while it execs or exits, says nothing of it, and changes no
/// record. The first look reads it again, up to `PROC_TRIES` reads in all,
/// `HOLDER_POLL_MS` apart; one that still shows none holds no key, so the
/// stop takes it only with a holder's group, and does not report it. A later
/// look reads a process new in the listing of `/proc` that shows none again
/// in the next listing, up to `PROC_TRIES` listings. So it does for one whose
/// first read checked to be its own shows none, unless it runs under a
/// process the stop ends: the first read of a new process is not checked, so
/// only a checked read ties a retired token file to it. One still waiting
/// for a listing as the stop returns, such as one new in the last look, is
/// read then, between two reads of its start, and reported if it names a
/// retired token file and shows a holder's evidence. A process read once
/// stays so, for a later look to read again; the walk up and the read just
/// before a signal read again, as after a failed read. A process read once
/// with an empty environment shows no bytes at each read: the stop never
/// signals it, and reports it.
///
/// The first look reads each process the listing of `/proc` or the walk down
/// omp's tree shows: the two run at once, so a process may show in only one.
/// From it the stop takes each holder and each process of a group a holder's
/// server made. While it waits it looks again, every `HOLDER_POLL_MS`, and
/// adds each process under a stopping one, and each new process whose first
/// read names a retired token file and whose second shows a holder's
/// evidence: a human-tier key, or in the fallback a retired token file. It
/// reads each such process in two looks before it takes it, since between
/// fork and exec a child still shows its parent's environment; the second
/// read finds it by pid and start wherever it runs by then. A new process
/// that names a retired token file and no key, such as a build that a
/// language server or an agent shell of the retired session starts, holds
/// only what its parent gave it, and the stop judges that parent itself; a
/// child a holder forks without exec keeps the holder's key. Under a process
/// naming a token file not retired, only a holder's evidence takes a
/// process. Past the grace it looks once more, and reports each process it
/// read only once, unless a synchronous read as it returns finds it ended,
/// naming a token file not retired, or, if it ran under no process the stop
/// ends, showing no holder's evidence.
///
/// A read of `/proc` that fails without saying the process is gone or cannot
/// be read by this uid (out of file descriptors, say) is tried again, up to
/// `PROC_TRIES` times; the reads of the environment and `stat` just before a
/// signal are synchronous, and when one of them fails so the stop tries
/// again from the walk up. A process still unread then, or whose walk up
/// keeps losing a parent, just before its signal is not signalled, and the
/// stop reports it, as running if it signalled it before; any other such
/// read makes the stop fail.
///
/// The stop sees a process only while it is omp's descendant or names a
/// retired token file. One that leaves omp's tree with no token file in its
/// environment before the stop sees it keeps running: a child forked on
/// SIGTERM whose parent exits at once, say. A child that a process the stop
/// counts as under one naming a token file not retired starts after the stop
/// last read that process's children (in a look, or just before its signal),
/// and that the process's exit moves before the stop reads the child under
/// it, is judged by the parent it has by then. A process outside omp's tree
/// that hides its environment shows no token file, so the stop never sees
/// it. A process that read a key can also copy it anywhere, so no stop takes
/// a key back from a process that means to keep it.
///
/// It finds descendants through `/proc/<pid>/task/<tid>/children`
/// (CONFIG_PROC_CHILDREN), and throws on a kernel without it. A child counts
/// if its parent's start, read again after the child's, is unchanged, since a
/// parent that ended leaves its pid to a later process; or if a process the
/// walk down read, still running, has adopted it by then.
export async function stopRetiredHolders(ledger: HolderLedger, retired: ReadonlySet<string> = ledger.retired): Promise<HolderStop> {
	if (!existsSync(`/proc/${process.pid}/task/${process.pid}/children`)) {
		throw new Error("this kernel has no /proc/<pid>/task/<tid>/children, which the stop needs to find omp's processes");
	}
	// The list owner session start began, with the same limit as this one.
	let startupSettled = false;
	const started = Promise.withResolvers<void>();
	const limit = setTimeout(started.resolve, holderTimeouts.listMs);
	const done = () => {
		startupSettled = true;
		clearTimeout(limit);
		started.resolve();
	};
	void ledger.listing.then(done, done);
	const [listed] = await Promise.all([humanTierGate.humanKeys(), started.promise]);
	if (!("error" in listed)) for (const name of listed) ledger.humanKeys.add(name);
	const startupFailure =
		ledger.listError ?? (startupSettled ? undefined : `the list session start began did not finish within ${holderTimeouts.listMs / 1000} s`);
	const unlisted = "error" in listed ? listed.error : ledger.humanKeys.size === 0 ? startupFailure : undefined;
	const fallback = unlisted !== undefined && ledger.humanKeys.size === 0;
	if (unlisted === undefined && ledger.humanKeys.size === 0) return { processes: [], survivors: [], unresolved: [], hidden: [], fallback };
	// The first look at the processes comes after the lists, so it sees a
	// holder that left omp's tree while they ran.
	const own = await readRow(process.pid);
	const [entries, tree] = await Promise.all([procRead(() => readdir("/proc")), descendantRows(own ? [own] : [])]);
	const uid = process.getuid?.();
	const keyOf = (row: ProcessRow) => `${row.pid}:${row.start}`;
	const retiredMarker = (environ: string[]) => {
		const marker = markerOf(environ);
		return marker !== undefined && retired.has(marker);
	};
	const holdsKey = (environ: string[]) => environ.some((entry) => ledger.humanKeys.has(entry.slice(0, Math.max(entry.indexOf("="), 0))));
	// What a process shows itself that makes it a holder: a human-tier key;
	// in the fallback, a retired token file, if `owned` answers that the
	// process runs in omp's tree with none of omp's helpers above it
	// (`ownedNow`). A process outside it that names a retired token file,
	// such as a build a language server in omp's daemon starts, holds only
	// what its parent gave it.
	const evidence = (environ: string[], owned: () => boolean) => holdsKey(environ) || (fallback && retiredMarker(environ) && owned());
	// Whether the process `pid` names, started at `start`, runs in omp's tree
	// now with none of omp's helpers above it: a helper serves every session,
	// as the omp walk of `containment` stops at one. The walk reads each
	// `stat` synchronously and checks, after each read of a parent, that the
	// process below still has it; a parent that ended meanwhile starts the
	// walk again, up to `PROC_TRIES` walks. A walk it cannot settle, or a
	// read that fails, answers no.
	const ownedNow = (pid: number, start: string): boolean => {
		try {
			for (let walks = 0; walks < PROC_TRIES; walks++) {
				let below = readRowNow(pid);
				if (below?.start !== start) return false;
				for (const passed = new Set<number>(); !passed.has(below.pid); ) {
					passed.add(below.pid);
					if (below.ppid === process.pid) return true;
					if (below.ppid <= 1) return false;
					const above = readRowNow(below.ppid);
					const again = above && readRowNow(below.pid);
					if (!above || again?.start !== below.start || again.ppid !== above.pid) break;
					if (above.helper) return false;
					below = above;
				}
			}
		} catch {
			// A read that says nothing of the process.
		}
		return false;
	};
	// Each process whose latest read the stop checked named a token file not
	// retired, by `${pid}:${start}`. A process can exec under another
	// identity, so a later read that names a retired token file, or none,
	// takes it out.
	const foreign = new Set<string>();
	// Each process the stop found under one in `foreign`, or under one it
	// found so, by `${pid}:${start}`. It stays so until it ends.
	const spared = new Set<string>();
	// Each process taken out of `foreign` so, by `${pid}:${start}`. It and
	// what the stop found under it before stay in `spared`, but a child it
	// starts later counts as under one in `foreign` only for the processes
	// above it.
	const changed = new Set<string>();
	// The parent the stop last read each process under, both by
	// `${pid}:${start}`.
	const parentOf = new Map<string, string>();
	// Each of omp's own helper processes the stop read, by `${pid}:${start}`.
	// The stop never signals one: omp's daemon keeps the environment of the
	// session that started it and serves every session. What runs under one
	// stops only for what it shows itself, up to a process the stop ends:
	// the walk up in `foreignAbove` stops at a helper only below such a
	// process, so a holder under omp's daemon stops with what runs under it.
	const helpers = new Set<string>();
	// Records `row` in `helpers` if it is a helper; returns whether it is.
	const helperRow = (row: ProcessRow) => {
		if (row.helper) helpers.add(keyOf(row));
		return row.helper;
	};
	// Whether `key` keeps the stop from a child it starts, by its own record:
	// it is in `foreign`, or in `spared` and not in `changed`.
	const shields = (key: string) => foreign.has(key) || (spared.has(key) && !changed.has(key));
	// Whether a parent the stop read `key` under, or one above it in turn,
	// `shields` it. A pid reused between two reads could close a loop of
	// parents, so each counts once.
	const shieldedAbove = (key: string) => {
		const passed = new Set([key]);
		for (let at = parentOf.get(key); at !== undefined && !passed.has(at); at = parentOf.get(at)) {
			if (shields(at)) return true;
			passed.add(at);
		}
		return false;
	};
	// Whether `key` runs under one the stop must not touch, as the record
	// shows.
	const recordedUnder = (key: string) => spared.has(key) || shieldedAbove(key);
	// Records the parent of each of `rows` that `rows` or `tops` holds, or
	// none. A change to a recorded parent first puts in `spared` each process
	// the record shows under one the stop must not touch, so only a child that
	// starts later counts by the new parent.
	const observe = (rows: ReadonlyMap<number, ProcessRow>, tops: ReadonlyMap<number, ProcessRow>) => {
		for (const row of rows.values()) {
			const parent = rows.get(row.ppid) ?? tops.get(row.ppid);
			if (parent) helperRow(parent);
			const [key, before, after] = [keyOf(row), parentOf.get(keyOf(row)), parent && keyOf(parent)];
			if (before === after) continue;
			if (before !== undefined) for (const recorded of parentOf.keys()) if (recordedUnder(recorded)) spared.add(recorded);
			if (after === undefined) parentOf.delete(key);
			else parentOf.set(key, after);
		}
	};
	// Records what a read of `row`'s environment, checked to be `row`'s, shows
	// of its identity: one that names a token file not retired puts `row` in
	// `foreign`; a later one that names a retired token file, or none, moves
	// it to `changed`, once each process the record shows under one the stop
	// must not touch is in `spared`. A helper's shows none: it keeps the
	// environment of the session that started it, which may still be in use,
	// and serves every session, so what it names says nothing of what runs
	// under it.
	const note = (row: ProcessRow, environ: string[]) => {
		if (row.helper) return;
		const key = keyOf(row);
		const marker = markerOf(environ);
		if (marker !== undefined && !retired.has(marker)) foreign.add(key);
		else if (foreign.has(key)) {
			for (const recorded of parentOf.keys()) if (recordedUnder(recorded)) spared.add(recorded);
			foreign.delete(key);
			changed.add(key);
		}
	};
	// `readEnviron`, recorded.
	const environOf = async (row: ProcessRow) => {
		const environ = await readEnviron(row);
		if (Array.isArray(environ)) note(row, environ);
		return environ;
	};
	observe(tree, new Map());

	// Processes in scope, and the holders.
	const scope = new Map<number, ProcessRow>();
	const holders: ProcessRow[] = [];
	// Each process of this uid that hides its environment, by
	// `${pid}:${start}`, which the stop reports unless it signals it or the
	// process runs under one naming a token file not retired.
	const hidden = new Map<string, ProcessRow>();
	// The pid of each of omp's helpers the first look read.
	const helperPids = new Set<number>();
	// Each process a read of the first look found with no bytes, which a
	// later round of that look reads again; the last round takes what it reads.
	const rereads = new Set<number>();
	const sort = async (pid: number, last: boolean) => {
		const inTree = tree.has(pid);
		let row = tree.get(pid);
		// Outside the tree, one read of the environment settles most processes.
		if (!row) {
			const glanced = await glance(pid);
			if (glanced === "empty" && !last) rereads.add(pid);
			if (glanced === "empty" || !retiredMarker(glanced)) return;
			row = await readRow(pid);
			if (!row) return;
		}
		// One of omp's own helpers is never in scope, and no group it leads is
		// a group a holder's server made.
		if (helperRow(row)) {
			helperPids.add(pid);
			return;
		}
		const environ = await environOf(row);
		if (environ === "gone") return;
		// No bytes: the process execs or exits, and shows nothing yet.
		if (environ === "empty" && !last) {
			rereads.add(pid);
			return;
		}
		// Nothing shows whether it holds a key: it stops under a stopping
		// process or with a holder's group, and is reported otherwise.
		if (environ === "unreadable") {
			if (inTree && (await realUid(pid)) === uid && (await same(row))) {
				scope.set(pid, row);
				hidden.set(keyOf(row), row);
			}
			return;
		}
		// Still no bytes: an empty environment, which holds no key.
		const shown = environ === "empty" ? [] : environ;
		const marker = markerOf(shown);
		const named = marker !== undefined && retired.has(marker);
		if ((marker !== undefined && !named) || (!inTree && !named)) return;
		scope.set(pid, row);
		if (evidence(shown, () => inTree && ownedNow(pid, row.start))) holders.push(row);
	};
	const seen = new Set([...entries.filter((entry) => /^\d+$/.test(entry)).map(Number), ...tree.keys()]);
	// Up to `PROC_TRIES` rounds, `HOLDER_POLL_MS` apart.
	let pids = [...seen].filter((pid) => pid !== process.pid);
	for (let round = 1; pids.length > 0; round++) {
		if (round > 1) await Bun.sleep(HOLDER_POLL_MS);
		for (let index = 0; index < pids.length; index += SCAN_BATCH) {
			await Promise.all(pids.slice(index, index + SCAN_BATCH).map((pid) => sort(pid, round >= PROC_TRIES)));
		}
		pids = [...rereads];
		rereads.clear();
	}

	const groupOf = (row: ProcessRow) => `${row.pgid}:${row.sid}`;
	const made = new Set(
		holders
			.filter(
				(holder) =>
					own !== undefined &&
					holder.pgid !== own.pgid &&
					!helperPids.has(holder.pgid) &&
					(scope.has(holder.pgid) || (tree.has(holder.pid) && holder.sid !== own.sid)),
			)
			.map(groupOf),
	);
	// Every process the stop ends: each holder, each process in scope in a
	// group a holder's server made, and what runs under any of them.
	const tracked = new Map([...holders, ...[...scope.values()].filter((row) => made.has(groupOf(row)))].map((row) => [row.pid, row]));

	// Each process read once after the first look, by `${pid}:${start}`: the
	// look that read it, and whether it ran under a process the stop ends.
	const pending = new Map<string, { row: ProcessRow; look: number; under: boolean }>();
	// Each pid new in a listing of /proc whose read returned no bytes, by how
	// many listings read it so: the next listing reads it again, up to
	// `PROC_TRIES` listings, unless the pid has left the listing or another
	// read, as of what runs under a stopping process, has taken it first.
	const blank = new Map<number, number>();
	let looks = 0;
	// Whether `row` runs under a process naming a token file not retired: as
	// the stop recorded it, or as the walk up finds it now. What `row` names
	// itself does not count; `send` judges that. The walk reads each process
	// above `row` up to omp's own, from the parent `row` has now, and after
	// each read checks that the process below still has that parent, so a pid
	// that names another process by then does not count. A process that exits
	// during the walk moves the one below it to another parent, so the walk
	// starts again, and so does a read with no bytes of a process the record
	// does not show so, which may exec under such a token file; after
	// `PROC_TRIES` walks the stop cannot tell, and returns nothing. An ended
	// `row` has none.
	const foreignAbove = async (row: ProcessRow): Promise<boolean | undefined> => {
		if (recordedUnder(keyOf(row))) return true;
		for (let walks = 0; walks < PROC_TRIES; walks++) {
			let below = await readRow(row.pid);
			if (below?.start !== row.start) return false;
			// Whether the walk passed a process the stop ends.
			let ending = false;
			while (below.ppid > 1 && below.ppid !== process.pid) {
				const above = await readRow(below.ppid);
				const environ = above && (await environOf(above));
				const again = above && (await readRow(below.pid));
				if (!above || environ === "gone" || again?.start !== below.start || again.ppid !== above.pid) break;
				helperRow(above);
				if (shields(keyOf(above)) || shieldedAbove(keyOf(above))) {
					spared.add(keyOf(row));
					return true;
				}
				// One of omp's helpers keeps the stop from what runs under it
				// below a process the stop ends.
				if (helpers.has(keyOf(above)) && !ending) return true;
				if (tracked.get(above.pid)?.start === above.start) ending = true;
				// No bytes: `above` may exec under such a token file.
				if (environ === "empty") break;
				below = above;
			}
			if (below.ppid <= 1 || below.ppid === process.pid) return false;
		}
		return undefined;
	};
	// Reads a process under a stopping one, or new in the listing of /proc.
	// Read for the first time, it waits for a later look if it ran under a
	// process the stop ends or names a retired token file, and the listing of
	// /proc skips its pid. Read in an earlier look, it is taken if it ran under
	// a process the stop ends, or shows a holder's evidence (its first read
	// then named a retired token file). A retired token file alone does not
	// take it: a language server or an agent shell of the retired session
	// starts such processes all the time, and each holds what its parent gave
	// it, which the stop judges in that parent. One of this uid that hides its
	// environment by then is reported. One naming a token file not retired is
	// never taken, and that read is not one of the two. A read with no bytes
	// is not one of them either: the process waits for a later look, as one
	// read once, if it ran under a process the stop ends or an earlier read
	// named a retired token file. Otherwise only the glance named one, which
	// nothing ties to this process, so the next listing reads it again as new.
	const sight = async (row: ProcessRow, under: boolean): Promise<ProcessRow | undefined> => {
		const key = keyOf(row);
		const first = pending.get(key);
		seen.add(row.pid);
		if (helperRow(row)) {
			pending.delete(key);
			return undefined;
		}
		const environ = await environOf(row);
		if (environ === "empty") {
			if (first || under) pending.set(key, first ?? { row, look: looks, under });
			else seen.delete(row.pid);
			return undefined;
		}
		pending.delete(key);
		if (environ === "gone") return undefined;
		const marker = Array.isArray(environ) ? markerOf(environ) : undefined;
		const named = marker !== undefined && retired.has(marker);
		if (marker !== undefined && !named) return undefined;
		if (!first) {
			if (under || named) pending.set(key, { row, look: looks, under });
			return undefined;
		}
		if (under || first.under || (Array.isArray(environ) && evidence(environ, () => ownedNow(row.pid, row.start)))) return row;
		if (environ === "unreadable" && (await realUid(row.pid)) === uid) hidden.set(key, row);
		return undefined;
	};
	// What runs under `tops` that the stop takes now. A process under one it
	// does not take is read too: `send` keeps it only for what it shows itself.
	// Each top in `foreign` is read again first, and the parents are recorded
	// after the reads, so a process that changed to the retired identity
	// before them counts as it is now for a child the listing showed under it.
	// So does a top whose parent changed, which the stop reads after the
	// listing: a child it starts after that counts by the parent it has then.
	const under = async (tops: ReadonlyMap<number, ProcessRow>) => {
		for (const top of tops.values()) if (foreign.has(keyOf(top))) await environOf(top);
		const found = new Map<number, ProcessRow>();
		const rows = await descendantRows(tops.values());
		for (const [pid, row] of rows) {
			const taken = await sight(row, true);
			if (taken) found.set(pid, taken);
		}
		// Each top's parent, read after the listing; a top gone by then keeps
		// the one read before. A top whose parent changed is recorded under
		// it before what the listing showed, so a child it showed counts by
		// the parent its top has now. A parent this look did not read is read
		// with its environment, and counts if the top, read again, still runs
		// under it; for a gone top, if the record already holds it.
		const moved = new Map<number, ProcessRow>();
		const parents = new Map([...rows, ...tops]);
		await Promise.all(
			[...tops.values()].map(async (top) => {
				const now = await readRow(top.pid);
				const latest = now?.start === top.start ? now : top;
				if (parentOf.get(keyOf(top))?.startsWith(`${latest.ppid}:`)) return;
				moved.set(latest.pid, latest);
				if (parents.has(latest.ppid) || latest.ppid <= 1 || latest.ppid === process.pid) return;
				const parent = await readRow(latest.ppid);
				if (!parent) return;
				helperRow(parent);
				if (latest === now) {
					await environOf(parent);
					const again = await readRow(top.pid);
					if (again?.start !== top.start || again.ppid !== parent.pid) return;
				} else if (!shields(keyOf(parent)) && !parentOf.has(keyOf(parent))) return;
				parents.set(parent.pid, parent);
			}),
		);
		observe(moved, parents);
		observe(rows, tops);
		return found;
	};
	for (const [pid, row] of await under(tracked)) tracked.set(pid, row);

	// What the kernel accepted a signal for, and what the stop could not read
	// just before a signal and never signalled.
	const signalled = new Set<number>();
	const unread = new Set<number>();
	// `live` holds the current row of each tracked process still running.
	let live = new Map(tracked);
	// Reads each process again just before its own signal, once the latest
	// re-key's broker steps are done, and again if a later re-key came
	// meanwhile: first the processes above it, then, synchronously, its own
	// environment, so one that changed identity during the reads is judged as
	// it is now. The stop does nothing else between those reads and the
	// signal, though the process may still run between them. A read there
	// that fails without saying anything about the process is tried again
	// from the walk, as `procRead` tries a read. A process the stop may no
	// longer take leaves `tracked`, and so does one it cannot read, which it
	// reports; one it signalled before stays, and counts as running until a
	// look finds it ended.
	const send = async (rows: Iterable<ProcessRow>, signal: NodeJS.Signals) => {
		for (const row of [...rows]) {
			let take: boolean | undefined;
			try {
				take = await procRead(async () => {
					let above: boolean | undefined;
					for (let latest: Promise<unknown> | undefined; latest !== ledger.latest; ) {
						await (latest = ledger.latest);
						above = await foreignAbove(row);
						// Its signal may end `row`, which moves what runs under it
						// to another parent.
						if (above) observe(await descendantRows([row]), new Map([[row.pid, row]]));
					}
					const environ = readEnvironNow(row.pid);
					// Whether that read was `row`'s, checked before the signal,
					// after which the process may be gone.
					const now = readRowNow(row.pid);
					const own = now?.start === row.start;
					// One of omp's helpers: it may have named itself so since
					// the stop took it.
					if (own && now !== undefined) helperRow(now);
					// No bytes: the process execs or exits, or has an empty
					// environment. It is read again from the walk, as after a
					// failed read; one gone by then is not taken.
					if (environ === "empty") {
						if (own) throw new Error(`/proc/${row.pid}/environ returned no bytes`);
						return false;
					}
					const marker = Array.isArray(environ) ? markerOf(environ) : undefined;
					// What it shows itself. An environment it cannot read shows
					// nothing.
					const shows = Array.isArray(environ) && evidence(environ, () => ownedNow(row.pid, row.start));
					const takes =
						!helpers.has(keyOf(row)) &&
						environ !== "gone" &&
						(marker === undefined || retired.has(marker)) &&
						(shows || (above === undefined ? undefined : !above));
					if (takes && signalSame(row, signal)) signalled.add(row.pid);
					// Recorded after the signal, so that the record's work adds
					// nothing between the read and the signal: a process that
					// changed to another identity keeps what runs under it from
					// the stop after it ends.
					if (Array.isArray(environ) && own) note(row, environ);
					return takes;
				});
			} catch {
				take = undefined;
			}
			if (take) unread.delete(row.pid);
			else if (take === false || !signalled.has(row.pid)) {
				tracked.delete(row.pid);
				live.delete(row.pid);
				if (take === undefined) unread.add(row.pid);
			}
		}
	};
	// Reads each tracked process again, and adds what runs under one now and
	// each new process that names a retired token file and then shows a
	// holder's evidence, once two looks read it. Returns the added.
	const look = async () => {
		looks++;
		const next = new Map<number, ProcessRow>();
		await Promise.all(
			[...tracked.values()].map(async (row) => {
				const now = await readRow(row.pid);
				if (now?.start === row.start) next.set(row.pid, now);
			}),
		);
		const added: ProcessRow[] = [];
		const adopt = (row: ProcessRow | undefined) => {
			if (!row || tracked.get(row.pid)?.start === row.start) return;
			tracked.set(row.pid, row);
			next.set(row.pid, row);
			added.push(row);
		};
		for (const row of (await under(next)).values()) adopt(row);
		const listed = new Set((await procRead(() => readdir("/proc"))).filter((entry) => /^\d+$/.test(entry)).map(Number));
		for (const pid of blank.keys()) if (!listed.has(pid) || seen.has(pid)) blank.delete(pid);
		const fresh = [...listed].filter((pid) => !seen.has(pid));
		for (const pid of fresh) seen.add(pid);
		await Promise.all(
			fresh.map(async (pid) => {
				const glanced = await glance(pid);
				if (glanced === "empty") seen.delete(pid);
				else if (retiredMarker(glanced)) {
					const row = await readRow(pid);
					if (row) adopt(await sight(row, false));
				}
				// A read with no bytes, here or in `sight`, left the pid out of `seen`.
				const reads = seen.has(pid) ? 0 : (blank.get(pid) ?? 0) + 1;
				if (reads > 0 && reads < PROC_TRIES) blank.set(pid, reads);
				else {
					blank.delete(pid);
					seen.add(pid);
				}
			}),
		);
		// A process read once and not met again: its parent may have exited.
		await Promise.all([...pending.values()].filter((first) => first.look < looks).map(async (first) => adopt(await sight(first.row, first.under))));
		live = next;
		return added;
	};
	const settle = async (signal: NodeJS.Signals, graceMs: number) => {
		const deadline = Date.now() + graceMs;
		// Past the deadline, one more look reads again the processes read once.
		for (let extra = false; ; ) {
			await Bun.sleep(HOLDER_POLL_MS);
			await send(await look(), signal);
			if (Date.now() >= deadline) {
				if ((pending.size === 0 && blank.size === 0) || extra) return;
				extra = true;
			} else if (live.size === 0 && pending.size === 0 && blank.size === 0) return;
		}
	};
	if (tracked.size > 0) {
		await send(live.values(), "SIGTERM");
		await settle("SIGTERM", HOLDER_TERM_GRACE_MS);
		if (live.size > 0) {
			await send(live.values(), "SIGKILL");
			await settle("SIGKILL", HOLDER_KILL_GRACE_MS);
		}
	}
	// Each process read only once, unless a read as the stop returns finds it
	// ended, naming a token file not retired, or, if it ran under no process
	// the stop ends, showing no holder's evidence, which no look would take.
	// The read and its start check are synchronous, so the stop judges each
	// process as it was at one moment; one it cannot read is named.
	const unresolved = [...pending.values()]
		.filter((first) => {
			try {
				const environ = readEnvironNow(first.row.pid);
				const marker = Array.isArray(environ) ? markerOf(environ) : undefined;
				return (
					environ !== "gone" &&
					readRowNow(first.row.pid)?.start === first.row.start &&
					(marker === undefined || retired.has(marker)) &&
					(first.under || !Array.isArray(environ) || evidence(environ, () => ownedNow(first.row.pid, first.row.start)))
				);
			} catch {
				return true;
			}
		})
		.map((first) => first.row.pid);
	// Each process new in a listing that still waits for a listing, as the
	// last read of it in each look had no bytes (as while it execs), if a read
	// now, between two reads of its start, names a retired token file and
	// shows a holder's evidence. No earlier read tied a retired token file to
	// it, so one that fails names nothing.
	const caught = [...blank.keys()].filter((pid) => {
		try {
			const start = readRowNow(pid)?.start;
			const environ = readEnvironNow(pid);
			return (
				start !== undefined &&
				Array.isArray(environ) &&
				retiredMarker(environ) &&
				evidence(environ, () => ownedNow(pid, start)) &&
				readRowNow(pid)?.start === start
			);
		} catch {
			return false;
		}
	});
	// Each process that hides its environment, which the stop neither
	// signalled nor named above, if it still runs and, as the record shows,
	// runs under no process naming a token file not retired.
	const reported = new Set([...unresolved, ...caught, ...unread]);
	const concealed = [...hidden.values()]
		.filter((row) => {
			if (signalled.has(row.pid) || reported.has(row.pid) || recordedUnder(keyOf(row))) return false;
			try {
				return readRowNow(row.pid)?.start === row.start;
			} catch {
				return true;
			}
		})
		.map((row) => row.pid);
	return {
		processes: [...signalled],
		survivors: [...live.keys()],
		unresolved: [...unresolved, ...caught, ...unread],
		hidden: concealed,
		...(unlisted === undefined ? {} : { unlisted }),
		fallback,
	};
}

/// Runs a stop once `ready` (the re-key's broker steps) is done and the stop
/// queued before it has ended. A re-key that comes while a stop waits to start
/// joins it, so at most one stop runs and one waits however many re-keys
/// overlap. Each stop covers the token files retired when it starts, and only
/// those: one a later re-key retires waits for that re-key's broker steps.
/// `ready` is also the latest re-key's, which every stop waits for before it
/// signals.
function queueStop(ledger: HolderLedger, ready: Promise<unknown>): Promise<HolderStop> {
	ledger.latest = ready;
	if (!ledger.waiting) {
		const result = Promise.withResolvers<HolderStop>();
		const ready: Promise<unknown>[] = [];
		const waiting = { ready, result: result.promise };
		ledger.waiting = waiting;
		ledger.queue
			.then(async () => {
				if (ledger.waiting === waiting) ledger.waiting = undefined;
				const retired = new Set(ledger.retired);
				await Promise.all(waiting.ready);
				return stopRetiredHolders(ledger, retired);
			})
			.then(result.resolve, result.reject);
		ledger.queue = result.promise.catch(() => undefined);
	}
	ledger.waiting.ready.push(ready);
	return ledger.waiting.result;
}

export default function secretsdOmpExtension(pi: ExtensionAPI) {
	const z = pi.zod;
	let isOwner = false;
	let claimed = false;
	// Captured at `session_start` so `secrets_request`'s lazy-reclaim path
	// (getAnchor() undefined -- a failed/torn-down claim) has this instance's
	// own session id to claim under, without re-deriving it from `ctx`.
	let ownSessionId: string | undefined;
	const requestAbort = new AbortController();

	function toolResult(key: string, outcome: RequestOutcome) {
		const text = guidance(outcome);
		const isError = !(
			outcome.kind === "granted" ||
			(outcome.kind === "daemon-error" && (outcome.code === "NOT_HUMAN_KEY" || outcome.code === "DENIED"))
		);
		return {
			content: [{ type: "text", text: `${key}: ${text}` }],
			isError,
			details: { key, outcome: outcome.kind },
		};
	}

	pi.on("resources_discover", async () => ({ skillPaths: [SKILLS_DIRECTORY] }));

	pi.on("session_start", async (_event, ctx: ExtensionContext) => {
		const sessionID = ctx.sessionManager.getSessionId();
		ownSessionId = sessionID;
		try {
			// Decide ownership at most once per instance -- a "reload"
			// session_start firing again on an already-adopting (non-owner)
			// instance must never re-run the first-wins race UNLESS the anchor
			// itself is gone: a torn-down or never-claimed anchor stranding the
			// whole tree is worse than a subagent claiming it, so ANY instance --
			// owner or subagent -- that observes a missing anchor here may claim
			// it (still the synchronous, race-free read-then-write below).
			if (!claimed || !getAnchor()) {
				const claim = claimOrAdoptAnchor(sessionID);
				isOwner = claim.owner;
				claimed = true;
			}
			const anchor = getAnchor();
			if (!anchor) throw new Error("secretsd anchor unavailable");
			// The human-tier names a later re-key needs, read now too: a key
			// removed from the catalog before the switch still counts then. A
			// stop waits for this list, and treats its failure as names missing.
			if (isOwner) {
				const ledger = anchor.holders;
				ledger.listing = humanTierGate
					.humanKeys()
					.then((listed) => {
						if ("error" in listed) ledger.listError = listed.error;
						else for (const name of listed) ledger.humanKeys.add(name);
					})
					.catch((error) => {
						ledger.listError = String(error);
					});
			}
			await ensureRegistered(anchor);
		} catch (err) {
			// Broker down (or runtime dir unavailable) must not block the
			// session; tools report the details.
			ctx.ui.notify(`secretsd: registration deferred (${String(err)})`, "warning");
		}
	});

	// Side-effect only, by contract: omp owns the bash tool, its schema and its
	// spawn environment. Returning a revision here would put an `export` into
	// the persisted call; registering our own tool would drop half its
	// parameters. `user_bash` is omp's `!` shell, which never emits `tool_call`.
	pi.on("tool_call", async (event) => {
		if (event.toolName === "bash") refreshBrokerIdentity();
	});

	pi.on("user_bash", async () => {
		refreshBrokerIdentity();
	});

	// A re-key's notices show in a widget until the person's next input: omp
	// 19.9 redraws the transcript after a /new or /resume switch, which drops
	// a notify line.
	let switchNotices: string[] = [];
	const showSwitchNotices = (ctx: ExtensionContext, notices: string[]) => {
		switchNotices = notices;
		ctx.ui.setWidget("secretsd-switch", notices.length > 0 ? notices : undefined);
	};
	const switchNotice = (ctx: ExtensionContext, message: string) => {
		if (ctx.hasUI) showSwitchNotices(ctx, [...switchNotices, message]);
		else process.stderr.write(`${message}\n`);
	};
	pi.on("input", async (event, ctx) => {
		// Not input an extension sends, such as an Envoy delivery.
		if (switchNotices.length > 0 && event.source !== "extension") showSwitchNotices(ctx, []);
	});

	/// Re-key the tree when the owner's session id changes. Registered below
	/// under every name a host may emit for that, because the hosts disagree.
	const reKeyOnSessionIdChange = async (_event: unknown, ctx: ExtensionContext) => {
		// A subagent's own session id never changes, and it must never mint the
		// whole tree a second identity -- only the owner re-keys the anchor.
		if (!isOwner) return;
		const id = ctx.sessionManager.getSessionId();
		const previous = getAnchor();
		if (!id || !previous || previous.abort.signal.aborted || id === previous.ownerSessionId) return;

		// Session id can change on new/switch/fork; a new logical session is a
		// new presence-proof scope (docs/design.md "Grant lifecycle"), so mint a
		// fresh token and re-register rather than reusing the retiring one.
		let next: SharedAnchor;
		try {
			next = {
				...previous,
				...issueAnchorIdentity(previous.runtimeDir, id),
				registered: false,
				registration: null,
				// A fresh controller: `next` is a new presence-proof scope, so it
				// must not inherit `previous.abort`, which is about to fire.
				abort: new AbortController(),
			};
		} catch {
			return; // Could not mint a fresh token; keep the retiring anchor intact.
		}
		setAnchor(next);
		if (ctx.hasUI) showSwitchNotices(ctx, []);
		// Fence BEFORE unregistering/removing the token file: any
		// `secrets_request` still in flight against `previous` must fail loudly
		// rather than resurrect it via `reregister`.
		previous.abort.abort();
		removeTokenFile(previous.state);
		// Retire the token file and queue the stop before anything waits, so a
		// re-key that overlaps this one stops this one's holders too, and
		// returns no sooner than this one's stop.
		const ledger = previous.holders;
		ledger.retired.add(previous.state.tokenFile);
		const ready = (async () => {
			if (previous.registered) {
				try {
					await previous.broker.unregister(previous.registrationName);
				} catch {
					// Best effort when the daemon is unreachable.
				}
			}
			// Register `next` before any holder stops: an MCP server that omp
			// starts again after the stop (at once in an older omp, on a
			// reconnect in omp 19.9) presents `next`'s token.
			try {
				await ensureRegistered(next);
			} catch {
				// Broker down must not block the session switch; the next request
				// (secrets_request or a bash spawn) reports why.
			}
		})();
		const stopping = queueStop(ledger, ready);
		const late = Promise.withResolvers<"late">();
		const limit = setTimeout(() => late.resolve("late"), holderTimeouts.handlerMs);
		let stop: HolderStop | "late";
		try {
			stop = await Promise.race([stopping, late.promise]);
		} catch (error) {
			switchNotice(
				ctx,
				`secretsd: could not look for processes that still hold keys the previous session's grants released (${String(error)}); an MCP server that session started may still answer from them`,
			);
			return;
		} finally {
			clearTimeout(limit);
		}
		if (stop === "late") {
			switchNotice(
				ctx,
				`secretsd: the stop of processes that may hold the previous session's keys did not end within ${holderTimeouts.handlerMs / 1000} s; it goes on after this switch`,
			);
			return;
		}
		if (stop.fallback) {
			switchNotice(
				ctx,
				`secretsd: no \`secrets list\` named a human-tier key and a list failed (${stop.unlisted}), so the stop treated each process this omp started under a retired identity as a holder`,
			);
		} else if (stop.unlisted !== undefined) {
			switchNotice(ctx, `secretsd: \`secrets list\` failed (${stop.unlisted}); the stop used the human-tier names an earlier list in this process gave`);
		}
		const signalled = stop.processes.map((pid) => `pid ${pid}`);
		if (signalled.length === 0 && stop.survivors.length === 0 && stop.unresolved.length === 0 && stop.hidden.length === 0) return;
		const keys = "human-tier keys the previous session's grants released";
		const clauses: string[] = [];
		if (signalled.length > 0) {
			clauses.push(
				`signalled ${signalled.join(", ")}: processes that may hold ${keys}, the processes under them, and the processes of their MCP servers' groups`,
			);
		}
		// Only what the stop signalled: it cannot see a process outside omp's
		// tree that hides its environment.
		if (stop.survivors.length > 0) clauses.push(`pid ${stop.survivors.join(", ")} still runs and may still hold the previous session's keys`);
		else if (signalled.length > 0) clauses.push("each process it signalled has ended");
		if (stop.unresolved.length > 0) {
			clauses.push(
				`pid ${stop.unresolved.join(", ")} may hold ${clauses.length > 0 ? "them too" : keys}: the stop could not read it again before its signal or before it ended, so did not signal it`,
			);
		}
		if (stop.hidden.length > 0) {
			clauses.push(
				`pid ${stop.hidden.join(", ")}, which omp started, hides its environment, so the stop could not tell whether it holds ${keys}, and did not signal it`,
			);
		}
		switchNotice(
			ctx,
			`secretsd: ${clauses.join("; ")}. An MCP server that omp starts again under this session needs this session's own grant for each such key.`,
		);
	};

	// Each host declares only its own name for a session id change, and they
	// are not the same name. The omp fork emits `session_switch` (and
	// `session_branch`) and contains no `session_info_changed` at all; the
	// pinned upstream `@earendil-works/pi-coding-agent` types declare
	// `session_info_changed` and neither of the others. Registering all three
	// is what makes a re-key reach this extension on either host: before this,
	// secretsd listened only for the upstream name, so on omp the handler was
	// dead and a re-keyed session kept serving the retired token.
	//
	// Registering is safe where an event never fires -- `pi.on` only records a
	// handler by name -- and safe where more than one fires, because the
	// handler returns early once the id already matches, so the second is a
	// no-op. All three are omp session-identity events, so omp rebuilds the
	// shell spawn environment after they run and the fresh token path reaches
	// the next shell. The cast covers the two names the pinned upstream types
	// do not declare; there is no overload for them to satisfy.
	const onSessionIdentityEvent = pi.on.bind(pi) as unknown as (
		event: string,
		handler: (event: unknown, ctx: ExtensionContext) => Promise<void>,
	) => void;
	for (const event of ["session_info_changed", "session_switch", "session_branch"]) {
		onSessionIdentityEvent(event, reKeyOnSessionIdChange);
	}

	pi.on("session_shutdown", async () => {
		requestAbort.abort();
		// A subagent's shutdown must never unregister the anchor: that would
		// revoke every grant for the whole tree out from under the root and any
		// sibling subagent still running. Only the owner tears it down.
		if (!isOwner) return;
		const anchor = getAnchor();
		if (!anchor || anchor.abort.signal.aborted) return;
		// Fence BEFORE unregistering/removing the token file: any
		// `secrets_request` still in flight must fail loudly rather than
		// resurrect the anchor via `reregister` after teardown starts.
		anchor.abort.abort();
		try {
			removeTokenFile(anchor.state);
		} finally {
			// Keep the aborted anchor visible until the deadline so subagents
			// can't claim a replacement while this process is shutting down.
			if (anchor.registered) {
				await anchor.broker
					.unregister(anchor.registrationName, AbortSignal.timeout(SHUTDOWN_TIMEOUT_MS))
					.catch(() => {});
			}
			setAnchor(undefined);
		}
	});

	pi.registerTool({
		name: "secrets_request",
		label: "Secrets Request",
		description:
			"Ask secretsd about a key; never returns secret values. A human-tier key is refused without blinking the YubiKey, and the answer names the Legion credential broker command (`agent-secrets`) to use instead. An agent-tier key needs no approval: run commands with `secrets <KEY> -- <command>`.",
		parameters: z.object({
			key: z
				.string()
				.regex(/^[A-Z][A-Z0-9_]*$/, "key must be an UPPER_SNAKE_CASE secret name")
				.describe("Secret key name, e.g. DEEL_API_KEY"),
		}),
		execute: async (_id, params, signal) => {
			try {
				let anchor = getAnchor();
				if (!anchor) {
					// A missing anchor means a prior claim failed, was never made, or
					// was torn down (session_shutdown, `secrets lock`, a lost race);
					// claiming lazily here -- keyed off THIS instance's own session
					// id -- lets the very request that discovered the gap self-heal
					// it instead of erroring for the rest of the process's life.
					// Except when THIS instance's own session already shut down
					// (`requestAbort` fired): a stale call surviving past that point
					// must not mint and register a brand new anchor on its behalf.
					if (requestAbort.signal.aborted || !ownSessionId) {
						throw new Error("secretsd session not initialized");
					}
					const claim = claimOrAdoptAnchor(ownSessionId);
					anchor = claim.anchor;
					isOwner = claim.owner;
				}
				await ensureRegistered(anchor);
				const status = await humanTierGate.status(params.key);
				if ("error" in status) {
					const registered = await humanTierGate.brokerIdentity();
					return {
						content: [
							{
								type: "text",
								text: `${params.key}: error: could not read this key's tier without asking for a touch (secrets get --no-request: ${status.error}), so nothing was requested. If it is human tier, an agent gets it from the Legion credential broker, not secretsd.\n${brokerRoute(params.key, anchor.ownerSessionId, registered)}`,
							},
						],
						isError: true,
						details: { key: params.key, outcome: "status-unavailable" },
					};
				}
				if (status.tier === "human") {
					const registered = await humanTierGate.brokerIdentity();
					return {
						content: [
							{
								type: "text",
								text: `${params.key}: ${brokerOnlyGuidance(params.key, anchor.ownerSessionId, registered)}`,
							},
						],
						isError: true,
						details: { key: params.key, outcome: "broker-only" },
					};
				}
				const outcome = await requestSecret(anchor.broker, {
					state: anchor.state,
					sessionID: anchor.registrationName,
					pid: process.pid,
					key: params.key,
					signal: AbortSignal.any(
						signal
							? [signal, requestAbort.signal, anchor.abort.signal]
							: [requestAbort.signal, anchor.abort.signal],
					),
					reregister: async () => {
						// The anchor this request started against may have been torn
						// down (teardown fence above) or re-keyed (session_info_changed)
						// while the request was in flight; re-registering it now would
						// resurrect a dead registration instead of failing loudly.
						assertAnchorLive(anchor);
						anchor.registered = false;
						await ensureRegistered(anchor);
					},
				});
				return toolResult(params.key, outcome);
			} catch (error) {
				return toolResult(params.key, failureOutcome(error));
			}
		},
	});
}
