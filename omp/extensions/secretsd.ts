/**
 * secretsd extension for oh-my-pi (omp).
 *
 * Mirrors the OpenCode plugin (../../opencode/plugins/secretsd.ts) using omp's
 * ExtensionAPI, and imports the protocol client from it so the broker protocol
 * stays single-sourced:
 *
 * - registers the session with the secretsd broker and writes its token file
 * - mirrors SECRETSD_SESSION_TOKEN_FILE into the omp process environment, which
 *   is how every child inherits the tree's broker identity: agent shells (omp
 *   rebuilds its cached shell spawn environment from it), MCP stdio servers and
 *   LSP servers alike, letting `secrets` CLI calls inside them act with this
 *   session's identity (human-tier keys included, after approval)
 * - keeps that identity usable through a side-effect-only `tool_call` /
 *   `user_bash` hook, which re-materializes a deleted token file, recovers
 *   from a daemon restart, and re-keys the tree at the owner's first tool call
 *   after its session id changed, without replacing the bash tool or touching
 *   commands
 * - registers the secrets_request tool, which never sends a human-tier key to
 *   secretsd: it refuses with the Legion credential broker command instead
 *   (see `HumanTierGate`)
 * - exposes the bundled using-secrets skill
 * - unregisters and removes the token file on shutdown
 *
 * Session IDs: omp mints UUIDv7s, which satisfy the plugin's SESSION_ID_PATTERN.
 *
 * Process-shared identity: omp re-invokes `loadExtensions` for every
 * in-process subagent session, so each Extension binds to THAT session's own
 * `ExtensionAPI` (cwd, eventBus, runtime) -- `secretsdOmpExtension` therefore
 * runs once per session, root and every subagent alike, each getting a fresh
 * closure with no module state shared between them. Neither `SessionStartEvent`
 * nor `ExtensionContext` carries a root/subagent indicator (checked against
 * `@earendil-works/pi-coding-agent`'s published extension types: no such field
 * exists), so identity is anchored on `globalThis` instead of per-instance
 * state: the first instance to observe `session_start` in this JavaScript
 * thread mints the token and registers with the broker (the OWNER); every
 * later instance -- always a subagent, since subagents are created only after
 * the root session has already started -- adopts that anchor and never mints
 * a token or registers a scope of its own. A subagent omp runs in a worker
 * thread has a `globalThis` of its own, so it claims an anchor of its own.
 * Because in-thread subagents run in the SAME process as the root (in-process
 * `loadExtensions`, not a spawned child), the daemon's `SO_PEERPIDFD` ancestry
 * pin taken at REGISTER names that one shared process regardless of which
 * instance happened to call `register`. This is what makes a subagent's shells
 * and secrets_request act as the root session -- extending docs/design.md's
 * "the token-file path is inherited by everything the session spawns" from a
 * single session's process tree to the whole in-process session tree.
 */
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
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
	tokenFile,
} from "../../opencode/plugins/secretsd.ts";

const extensionDir = dirname(fileURLToPath(import.meta.url));
// One level up from omp/extensions/ is omp/; two is the package root, whose
// skills/ directory ships the using-secrets skill. v2.5.1 shipped an
// off-by-one ("../../../skills" = the package's PARENT), silently advertising
// a directory that does not exist; omp's own plugin sub-discovery masked it.
const SKILLS_DIRECTORY = resolve(extensionDir, "../../skills");

/// The thread-wide identity every `secretsdOmpExtension` instance shares: one
/// token, one broker registration, one BrokerClient, regardless of how many
/// in-process sessions (root + subagents) load this extension.
export type SharedAnchor = {
	ownerSessionId: string;
	/// The extension instance that claimed the anchor, and the only one that may
	/// re-key it or tear it down. A flag in each instance's closure would let an
	/// owner that has shut down act on an anchor a surviving subagent reclaimed.
	owner: symbol;
	state: SessionState;
	runtimeDir: string;
	broker: BrokerClient;
	brokerInstance: string;
	registered: boolean;
	registration: Promise<void> | null;
	/// Aborts every in-flight `secrets_request` pinned to this anchor. Fired
	/// by the owner's `session_shutdown` and by a re-key -- both BEFORE the
	/// broker registration is torn down -- so a request racing teardown fails
	/// loudly instead of resurrecting a dead anchor's registration.
	abort: AbortController;
};

/// `Symbol.for` (not a module-level `let`) because omp's per-session
/// `loadExtensions` call may or may not share this module's instance across
/// sessions; `globalThis` is correct either way.
export const SHARED_ANCHOR_KEY = Symbol.for("secretsd.omp.session");
const TOKEN_FILE_NAME_KEY = Symbol.for("secretsd.omp.tokenFileName");
const ROTATION_KEY = Symbol.for("secretsd.omp.rotation");

/// The re-key in progress in this thread, from its first broker frame to the
/// answer to its last, if there is one. Every instance's shells and requests,
/// and the owner's teardown, wait for it, and the next re-key starts only after
/// it ends: the daemon applies each frame, which goes on a connection of its
/// own, as it reads it, so a REGISTER sent while an UNREGISTER of the same
/// session is still unanswered could be undone by that UNREGISTER.
function rotationInProgress(): Promise<void> | undefined {
	return (globalThis as Record<PropertyKey, unknown>)[ROTATION_KEY] as Promise<void> | undefined;
}

function setRotation(rotation: Promise<void> | undefined): void {
	(globalThis as Record<PropertyKey, unknown>)[ROTATION_KEY] = rotation;
}

/// The name of this thread's one token file, kept for the thread's lifetime:
/// every claim, reclaim and re-key writes the same file.
///
/// The path never changes because omp gives its shells a copy of `process.env`
/// taken only right after a session_start, session_switch or session_branch
/// handler returns. A path exported from any later hook would not reach a
/// shell until the next such event, and a path exported from the event itself
/// would outlive a switch that then rolled back. A path that never changes is
/// right either way, and so is the path a server spawned from this process's
/// environment (an MCP stdio server) already holds. An LSP server a shared mux
/// daemon spawned has that daemon's environment, not this one.
///
/// The name carries no session id: after a switch, another omp process can
/// resume the session this one left, and it must not write or delete the file
/// this process's shells still read.
function tokenFileName(): string {
	const realm = globalThis as Record<PropertyKey, unknown>;
	const existing = realm[TOKEN_FILE_NAME_KEY];
	if (typeof existing === "string") return existing;
	const name = `omp-${process.pid}-${randomBytes(6).toString("hex")}`;
	realm[TOKEN_FILE_NAME_KEY] = name;
	return name;
}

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

function createAnchor(sessionID: string, owner: symbol): SharedAnchor {
	const runtimeDir = resolveRuntimeDir(undefined, process.env.XDG_RUNTIME_DIR, process.getuid?.());
	if (!runtimeDir) throw new Error("secretsd runtime directory unavailable");
	// Export the path before writing to it. omp copies `process.env` for its
	// shells right after session_start, so if this write fails and a later
	// reclaim succeeds, only a path exported now is one the shells hold.
	process.env.SECRETSD_SESSION_TOKEN_FILE = tokenFile(runtimeDir, tokenFileName());
	const state = issueTokenFile(runtimeDir, tokenFileName());
	const broker = new BrokerClient(resolveSocketPath(undefined, process.env.SECRETSD_SOCK, runtimeDir), (instance) => {
		// A new instance id means the daemon restarted and dropped every
		// registration; forget ours so the next use re-registers. Read the
		// anchor fresh: by the time a handshake resolves, a re-key may have
		// replaced it with a new SharedAnchor object.
		const anchor = getAnchor();
		if (!anchor) return;
		if (anchor.brokerInstance && instance !== anchor.brokerInstance) {
			anchor.registered = false;
		}
		anchor.brokerInstance = instance;
	});
	return {
		ownerSessionId: sessionID,
		owner,
		state,
		runtimeDir,
		broker,
		brokerInstance: "",
		registered: false,
		registration: null,
		abort: new AbortController(),
	};
}

/// First `session_start` in the thread wins ownership of the shared anchor;
/// every later instance (always a subagent) adopts it. The read-then-write is
/// synchronous end to end -- no `await` in between -- so two in-process
/// `session_start` handlers can never race this check.
function claimOrAdoptAnchor(sessionID: string, owner: symbol): SharedAnchor {
	const existing = getAnchor();
	if (existing) return existing;
	const anchor = createAnchor(sessionID, owner);
	setAnchor(anchor);
	return anchor;
}

function ensureTokenFile(anchor: SharedAnchor): void {
	if (!existsSync(anchor.state.tokenFile)) {
		restoreTokenFile(anchor.runtimeDir, tokenFileName(), anchor.state);
	}
}

/// Best-effort UNREGISTER of `sessionID`, sent only when the live anchor is
/// not registered under that same id. UNREGISTER names a session, not a token,
/// so for a session this thread left and came back to, it would end the newer
/// registration instead of the one being cleaned up.
async function unregisterUnlessLive(broker: BrokerClient, sessionID: string): Promise<void> {
	if (getAnchor()?.ownerSessionId === sessionID) return;
	try {
		await broker.unregister(sessionID);
	} catch {
		// Best-effort: daemon reaps dead pids on its own.
	}
}

/// Throws if `anchor` is no longer the process-shared anchor, or its session
/// already tore down, by the time this fence runs. Every path that can
/// register or re-register on `anchor`'s behalf calls this first -- and, for
/// `ensureRegistered`, again right before actually sending REGISTER -- so a
/// call that started against a live anchor (a probe fired from
/// `refreshBrokerIdentity`, a queued `secrets_request`) can never resume after
/// `session_shutdown` or a re-key has retired it.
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
		.register(anchor.state, anchor.ownerSessionId, process.pid)
		.then(async () => {
			if (getAnchor() !== anchor || anchor.abort.signal.aborted) {
				// Retired while REGISTER was on the wire: the daemon now
				// believes this token is registered, but nobody here does.
				// Compensate so it doesn't keep a live scope for an anchor
				// this process has abandoned, and never flip `registered`.
				await unregisterUnlessLive(anchor.broker, anchor.ownerSessionId);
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

/// Retire `previous` and key the tree to session `id`. A new logical session
/// is a new presence-proof scope (docs/design.md "Grant lifecycle"), so it gets
/// a fresh token and a registration of its own rather than the retiring one's.
///
/// The token file keeps the previous token, which the daemon still has
/// registered, until the daemon has accepted the fresh one: shells and servers
/// read the file whenever they like, so a token written before that would be
/// refused. Returns whether the tree now acts as `id`. Never throws: every
/// caller is a hook whose failure would block the call it precedes.
async function reKey(previous: SharedAnchor, id: string): Promise<boolean> {
	// A REGISTER for `previous` still on the wire is answered first: one sent
	// after it could be applied before it, and would then be displaced by it.
	await previous.registration?.catch(() => {});
	const state: SessionState = { token: randomBytes(32).toString("hex"), tokenFile: previous.state.tokenFile };
	try {
		await previous.broker.register(state, id, process.pid);
	} catch {
		// Refused, or applied and its answer lost: take it back either way. The
		// tree still acts as `previous`.
		await unregisterUnlessLive(previous.broker, id);
		return false;
	}
	try {
		// Teardown and other re-keys wait for this one, so `previous` is live
		// here; the check keeps a token file from outliving a teardown should
		// some later caller not wait.
		assertAnchorLive(previous);
		restoreTokenFile(previous.runtimeDir, tokenFileName(), state);
	} catch {
		await unregisterUnlessLive(previous.broker, id);
		return false;
	}
	setAnchor({
		...previous,
		ownerSessionId: id,
		state,
		registered: true,
		registration: null,
		// A fresh controller: the new anchor is a new presence-proof scope, so
		// it must not inherit `previous.abort`, which is about to fire.
		abort: new AbortController(),
	});
	// Fence BEFORE unregistering: any `secrets_request` still in flight against
	// `previous` must fail loudly rather than resurrect it via `reregister`.
	previous.abort.abort();
	if (previous.registered) await unregisterUnlessLive(previous.broker, previous.ownerSessionId);
	return true;
}

/// The live anchor once no re-key is in progress in this thread.
async function settledAnchor(): Promise<SharedAnchor | undefined> {
	for (let rotation = rotationInProgress(); rotation; rotation = rotationInProgress()) await rotation;
	return getAnchor();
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
	if (!anchor) return;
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

/// The two facts `secrets_request` needs before it may ask secretsd for a key.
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
/// Tests replace both members.
export type HumanTierGate = {
	status(key: string): Promise<KeyStatus>;
	brokerIdentity(): Promise<boolean>;
};

async function run(argv: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
	const child = Bun.spawn(argv, { stdin: "ignore", stdout: "pipe", stderr: "pipe", env: process.env });
	const [stdout, stderr, code] = await Promise.all([
		new Response(child.stdout).text(),
		new Response(child.stderr).text(),
		child.exited,
	]);
	return { code, stdout, stderr };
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

export default function secretsdOmpExtension(pi: ExtensionAPI) {
	const z = pi.zod;
	// This instance's handle: an anchor whose `owner` is this symbol is the one
	// this instance claimed, and only then may it re-key or tear it down.
	const owner = Symbol("secretsd anchor owner");
	// Captured at `session_start` so `secrets_request`'s lazy-reclaim path
	// (getAnchor() undefined -- a failed/torn-down claim) has a session id to
	// claim under when the call brings no context to read the live one from.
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
			// Adopts the anchor when there is one. When there is none (torn
			// down, or never claimed), ANY instance -- owner or subagent -- may
			// claim it: a missing anchor stranding the whole tree is worse than
			// a subagent claiming it, and the claim is a synchronous,
			// race-free read-then-write.
			await ensureRegistered(claimOrAdoptAnchor(sessionID, owner));
		} catch (err) {
			// Broker down (or runtime dir unavailable) must not block the
			// session; tools report the details.
			ctx.ui.notify(`secretsd: registration deferred (${String(err)})`, "warning");
		}
	});

	/// Bring the shared anchor up to date with the session the host is on now.
	/// Returns that session's id, and whether the anchor now acts as it.
	///
	/// A re-key happens here, at a point that uses the identity, and never in
	/// an identity event: omp emits `session_switch` before the switch commits,
	/// and when a later step throws, `switchSession` restores the previous
	/// session and emits nothing more; a fork whose journal rewrite fails moves
	/// the session id and emits nothing at all. So every owner use compares the
	/// id the host reports with the anchor's, and events play no part.
	///
	/// Call this only where the host's session id is final: from a tool call
	/// or a tool, which omp runs inside a turn, and starts a turn only once a
	/// session transition has settled.
	///
	/// Only the owner re-keys: a subagent's own session id differs from the
	/// anchor's by design, and it must never mint the tree a second identity.
	async function reKeyToLiveSession(ctx: ExtensionContext | undefined): Promise<{ id?: string; current: boolean }> {
		for (;;) {
			// A shell about to spawn, or a request about to go out, acts with
			// the settled identity, never one a re-key is about to retire.
			const anchor = await settledAnchor();
			// Another use may have started a re-key while this one resumed.
			if (rotationInProgress()) continue;
			// Read after the wait: the host may have moved on meanwhile.
			const id = ctx?.sessionManager.getSessionId();
			if (!id || anchor?.owner !== owner || id === anchor.ownerSessionId) return { id, current: true };
			if (requestAbort.signal.aborted) return { id, current: false };
			// `reKey` never throws; were it to, a rejected slot would fail every
			// later use, so it counts as a failed re-key.
			const rotation = reKey(anchor, id).catch(() => false);
			const settled: Promise<void> = rotation.then(() => {
				if (rotationInProgress() === settled) setRotation(undefined);
			});
			setRotation(settled);
			return { id, current: await rotation };
		}
	}

	// Side-effect only, by contract: omp owns the bash tool, its schema and its
	// spawn environment. Returning a revision here would put an `export` into
	// the persisted call; registering our own tool would drop half its
	// parameters. `user_bash` is omp's `!` shell, which never emits `tool_call`.
	//
	// Every tool call settles the identity, not only bash: an MCP server's
	// `secrets` call and the subagents a task call starts act with it too, and
	// this hook runs before any of them.
	//
	// A failed re-key does not block the call: a hook that blocks would stop
	// every tool whenever the broker cannot be reached. The call acts with the
	// previous identity, still registered, and the next one tries again.
	pi.on("tool_call", async (event, ctx) => {
		await reKeyToLiveSession(ctx);
		if (event.toolName === "bash") refreshBrokerIdentity();
	});

	// A `!` or RPC bash never re-keys: omp runs it at once, even while a
	// session switch is still in flight, so the session id it would read may be
	// one the switch then rolls back. Until the owner's next tool call re-keys,
	// it acts with the previous identity, which is still registered.
	pi.on("user_bash", async () => {
		await settledAnchor();
		refreshBrokerIdentity();
	});

	pi.on("session_shutdown", async () => {
		requestAbort.abort();
		// A subagent's shutdown must never unregister the anchor: that would
		// revoke every grant for the whole tree out from under the root and any
		// sibling subagent still running. Only the owner tears it down.
		if (getAnchor()?.owner !== owner) return;
		// A re-key in progress ends first, broker answers included, so teardown
		// retires whichever identity it leaves and nothing registers after it.
		const anchor = await settledAnchor();
		if (anchor?.owner !== owner) return;
		// Fence BEFORE unregistering/removing the token file: any
		// `secrets_request` still in flight must fail loudly rather than
		// resurrect the anchor via `reregister` after teardown starts.
		anchor.abort.abort();
		try {
			if (anchor.registered) await anchor.broker.unregister(anchor.ownerSessionId);
		} catch {
			// Best-effort: daemon reaps dead pids on its own.
		}
		try {
			removeTokenFile(anchor.state);
		} catch {
			// A file left behind holds a token the daemon no longer accepts.
		}
		setAnchor(undefined);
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
		execute: async (_id, params, signal, _onUpdate, ctx) => {
			try {
				const { id: liveSessionId, current } = await reKeyToLiveSession(ctx);
				if (!current) {
					// Asking as the anchor's session would use the scope of a session
					// the host has left.
					return {
						content: [
							{
								type: "text",
								text: `${params.key}: error: secretsd could not register this session (${liveSessionId}) with the broker, so nothing was requested as the session this one replaced. Run the request again; if it keeps failing, the broker is down or refuses this session.`,
							},
						],
						isError: true,
						details: { key: params.key, outcome: "identity-pending" },
					};
				}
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
					const sessionID = liveSessionId ?? ownSessionId;
					if (requestAbort.signal.aborted || !sessionID) {
						throw new Error("secretsd session not initialized");
					}
					anchor = claimOrAdoptAnchor(sessionID, owner);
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
					sessionID: anchor.ownerSessionId,
					pid: process.pid,
					key: params.key,
					signal: AbortSignal.any(
						signal
							? [signal, requestAbort.signal, anchor.abort.signal]
							: [requestAbort.signal, anchor.abort.signal],
					),
					reregister: async () => {
						// The anchor this request started against may have been torn
						// down (teardown fence above) or re-keyed while the request was
						// in flight; re-registering it now would resurrect a dead
						// registration instead of failing loudly.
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
