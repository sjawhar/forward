import { afterEach, beforeEach, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { z } from "zod";
import { PROTOCOL_VERSION } from "../../opencode/plugins/secretsd.ts";
import secretsdOmpExtension, {
	brokerOnlyGuidance,
	defaultHumanTierGate,
	getAnchor,
	humanTierGate,
	setAnchor,
} from "./secretsd.ts";

// allow: SIZE_OK -- every process-shared-anchor scenario belongs in one file,
// mirroring opencode/plugins/secretsd.test.ts.
const HELLO = `HELLO\tversion=${PROTOCOL_VERSION}`;
const HANDSHAKE = `OK\tversion=${PROTOCOL_VERSION} instance=test-instance\n`;

const roots: string[] = [];
// Every fake broker created by `fakeBroker` (or the specialized brokers built
// for individual tests) registers itself here so `afterEach` can stop it even
// when an assertion throws mid-test -- a thrown expectation must never leak a
// listening unix socket into the next test.
const brokers: Array<{ stop: () => void }> = [];
let originalRuntimeDir: string | undefined;
let originalSocket: string | undefined;
let envOverridden = false;

function root(): string {
	const value = mkdtempSync("/tmp/secretsd-omp-");
	roots.push(value);
	return value;
}

/// Every instance in this file reads its runtime/socket only from the real
/// environment (the omp extension takes no injectable options), so tests
/// point that environment at a scratch runtime dir and fake broker socket.
function setup(): { runtimeDir: string; socketPath: string } {
	const runtimeDir = root();
	originalRuntimeDir = process.env.XDG_RUNTIME_DIR;
	originalSocket = process.env.SECRETSD_SOCK;
	envOverridden = true;
	process.env.XDG_RUNTIME_DIR = runtimeDir;
	const socketPath = join(runtimeDir, "broker.sock");
	process.env.SECRETSD_SOCK = socketPath;
	return { runtimeDir, socketPath };
}

/// Every test starts with the gate answering "agent tier": the tool then sends
/// REQUEST exactly as before the gate existed, which is what the tests below
/// that predate it assert. Tests of the gate itself replace it.
beforeEach(() => {
	humanTierGate.status = async () => ({ tier: "agent" });
	humanTierGate.brokerIdentity = async () => true;
});

afterEach(() => {
	for (const broker of brokers.splice(0)) {
		broker.stop();
	}
	// The shared anchor lives on `globalThis`; every test must start from a
	// clean process, exactly like a fresh omp launch.
	setAnchor(undefined);
	if (envOverridden) {
		if (originalRuntimeDir === undefined) delete process.env.XDG_RUNTIME_DIR;
		else process.env.XDG_RUNTIME_DIR = originalRuntimeDir;
		if (originalSocket === undefined) delete process.env.SECRETSD_SOCK;
		else process.env.SECRETSD_SOCK = originalSocket;
		envOverridden = false;
	}
	for (const value of roots.splice(0)) {
		rmSync(value, { force: true, recursive: true });
	}
});

/// Polls until `predicate` is true or `withinMs` pass, for asserting on a frame
/// that arrives asynchronously over the fake broker's socket. A test that must
/// show a frame is NOT sent bounds the wait: the fake broker answers in well
/// under that, and no event marks "the extension decided to send nothing".
async function eventually(predicate: () => boolean, withinMs = 1_000): Promise<boolean> {
	const deadline = Date.now() + withinMs;
	while (Date.now() < deadline) {
		if (predicate()) return true;
		await Bun.sleep(10);
	}
	return predicate();
}

function defaultRespond(line: string): string {
	if (line === HELLO) return HANDSHAKE;
	if (line.startsWith("REQUEST\t")) return "OK\tstatus=granted\n";
	return "OK\n";
}

/// A broker that answers each frame with `respond(frame)`, or, where that is
/// null, closes the connection without answering: a daemon that applied the
/// frame and lost the reply.
function fakeBroker(socketPath: string, respond: (line: string) => string | null = defaultRespond) {
	const received: string[] = [];
	let buffered = "";
	const server = Bun.listen({
		unix: socketPath,
		socket: {
			data(socket, data) {
				buffered += new TextDecoder().decode(data);
				for (;;) {
					const newline = buffered.indexOf("\n");
					if (newline < 0) return;
					const line = buffered.slice(0, newline);
					buffered = buffered.slice(newline + 1);
					received.push(line);
					const reply = respond(line);
					if (reply === null) socket.end();
					else socket.write(reply);
				}
			},
		},
	});
	const broker = { received, stop: () => server.stop(true) };
	brokers.push(broker);
	return broker;
}

/// A broker that answers HELLO/REGISTER/UNREGISTER normally but never
/// answers REQUEST -- it just records the frame and leaves the connection
/// open, simulating a broker mid-decision so a test can assert what happens
/// to a `secrets_request` still in flight when its owning session tears down.
function pendingRequestBroker(socketPath: string) {
	const received: string[] = [];
	let buffered = "";
	const server = Bun.listen({
		unix: socketPath,
		socket: {
			data(socket, data) {
				buffered += new TextDecoder().decode(data);
				for (;;) {
					const newline = buffered.indexOf("\n");
					if (newline < 0) return;
					const line = buffered.slice(0, newline);
					buffered = buffered.slice(newline + 1);
					received.push(line);
					if (line === HELLO) socket.write(HANDSHAKE);
					else if (line.startsWith("REQUEST\t")) continue; // hold: never respond
					else socket.write("OK\n");
				}
			},
		},
	});
	const broker = { received, stop: () => server.stop(true) };
	brokers.push(broker);
	return broker;
}

/// A broker that answers HELLO immediately but holds the socket of each
/// REGISTER frame `hold` picks (by default every one) open without
/// responding, until `release()` writes "OK\n" to each one -- for asserting
/// what happens when a REGISTER is still in flight when the anchor that sent
/// it gets retired out from under it.
function delayedRegisterBroker(
	socketPath: string,
	hold: (line: string) => boolean = (line) => line.startsWith("REGISTER\t"),
) {
	const received: string[] = [];
	const held: Array<{ write: (data: string) => void }> = [];
	let buffered = "";
	const server = Bun.listen({
		unix: socketPath,
		socket: {
			data(socket, data) {
				buffered += new TextDecoder().decode(data);
				for (;;) {
					const newline = buffered.indexOf("\n");
					if (newline < 0) return;
					const line = buffered.slice(0, newline);
					buffered = buffered.slice(newline + 1);
					received.push(line);
					if (line === HELLO) socket.write(HANDSHAKE);
					else if (hold(line)) held.push(socket);
					else socket.write("OK\n");
				}
			},
		},
	});
	const broker = {
		received,
		release: () => {
			for (const socket of held.splice(0)) socket.write("OK\n");
		},
		stop: () => server.stop(true),
	};
	brokers.push(broker);
	return broker;
}

function redactFrames(frames: readonly string[]): string[] {
	return frames.map((frame) => frame.replace(/token=[0-9a-f]{64}/g, "token=<TOKEN>"));
}

/// The registrations the broker holds, session to token, replayed from the
/// REGISTER and UNREGISTER frames it received: a REGISTER for a session it
/// already holds displaces that session's token, as `Registry::register` does.
function liveRegistrations(frames: readonly string[]): Map<string, string> {
	const live = new Map<string, string>();
	for (const frame of frames) {
		const [verb, ...rest] = frame.split("\t");
		const fields = new Map(rest.map((field) => field.split("=", 2) as [string, string]));
		const session = fields.get("session");
		if (session === undefined) continue;
		if (verb === "REGISTER") live.set(session, fields.get("token") as string);
		if (verb === "UNREGISTER") live.delete(session);
	}
	return live;
}

/// Every token file in the runtime directory, as full paths.
function tokenFiles(runtimeDir: string): string[] {
	const directory = join(runtimeDir, "secretsd");
	return readdirSync(directory).map((name) => join(directory, name));
}

type FakeToolResult = { isError: boolean; content: unknown; details?: unknown };
type FakeTool = {
	name: string;
	execute: (
		toolCallId: string,
		params: unknown,
		signal: AbortSignal | undefined,
		onUpdate?: unknown,
		ctx?: unknown,
	) => Promise<FakeToolResult>;
};
type FakeHandler = (event: unknown, ctx: unknown) => unknown;

/// A minimal `ExtensionAPI` double: `secretsdOmpExtension` only calls `zod`,
/// `on`, and `registerTool`, so nothing else needs a fake. Cast at the library
/// boundary: this object intentionally implements a strict subset of
/// `ExtensionAPI`.
function fakePi(): { pi: ExtensionAPI; handlers: Record<string, FakeHandler>; tools: Record<string, FakeTool> } {
	const handlers: Record<string, FakeHandler> = {};
	const tools: Record<string, FakeTool> = {};
	const double = {
		zod: z,
		on(event: string, handler: FakeHandler) {
			handlers[event] = handler;
		},
		registerTool(tool: FakeTool) {
			tools[tool.name] = tool;
		},
	};
	return { pi: double as unknown as ExtensionAPI, handlers, tools };
}

/// One mounted extension instance. `ctx` asks `host` for the session id on
/// every call, as omp's session manager answers with whatever session the
/// process is on now: a test sets `host.sessionId` to stand in for a switch or
/// a rollback.
type MountedSession = {
	handlers: Record<string, FakeHandler>;
	tools: Record<string, FakeTool>;
	notifications: string[];
	host: { sessionId: string };
	ctx: unknown;
};

/// Mount one `secretsdOmpExtension` instance and drive its `session_start`,
/// exactly like omp re-invoking `loadExtensions` for the root session or one
/// in-process subagent session.
async function mountSession(sessionID: string): Promise<MountedSession> {
	const { pi, handlers, tools } = fakePi();
	secretsdOmpExtension(pi);
	const notifications: string[] = [];
	const host = { sessionId: sessionID };
	const ctx = {
		sessionManager: { getSessionId: () => host.sessionId },
		ui: { notify: (message: string) => notifications.push(message) },
	};
	await handlers.session_start(undefined, ctx);
	return { handlers, tools, notifications, host, ctx };
}

/// Emit a session-identity event the way omp does, to whichever handler the
/// extension registered for it (it may register none), and return the token
/// file path a shell spawned from then on sees.
///
/// omp gives every shell it spawns a copy of `process.env` taken right after
/// the session_start, session_switch and session_branch handlers return
/// (`refreshShellConfigCache` in its ExtensionRunner), and at no other time. A
/// shell therefore sees the token file exported when the last of those events
/// ended, whatever `process.env` says by the time it spawns. This is that path.
async function emitIdentityEvent(session: MountedSession, event: string): Promise<string> {
	await session.handlers[event]?.(undefined, session.ctx);
	return process.env.SECRETSD_SESSION_TOKEN_FILE as string;
}

const BASH_CALL = { type: "tool_call", toolCallId: "call-1", toolName: "bash", input: { command: "true" } };

test("two in-process instances share one registration and one token file", async () => {
	const { runtimeDir } = setup();
	const broker = fakeBroker(process.env.SECRETSD_SOCK as string);

	await mountSession("root-session");
	const subagent = await mountSession("subagent-session");

	// Exactly one REGISTER reached the broker, even though two sessions
	// (root + subagent) each ran their own session_start. The trailing HELLO
	// is the subagent's own ensureRegistered call finding the anchor already
	// believed registered and probing the daemon before trusting that belief.
	expect(redactFrames(broker.received)).toEqual([
		HELLO,
		`REGISTER\ttoken=<TOKEN>\tsession=root-session\tpid=${process.pid}`,
		HELLO,
	]);

	// The anchor still names the root session; the subagent never displaced it
	// and never minted its own token file.
	const anchor = getAnchor();
	expect(anchor?.ownerSessionId).toBe("root-session");
	const tokenFile = anchor?.state.tokenFile as string;
	expect(tokenFiles(runtimeDir)).toEqual([tokenFile]);

	// Both instances registered the same side-effect-only hook. Whichever
	// instance's shell is about to spawn, it must repair the ANCHOR's (root's)
	// token file and never mint a per-instance one.
	rmSync(tokenFile);
	await subagent.handlers.tool_call(
		{ type: "tool_call", toolCallId: "call-1", toolName: "bash", input: { command: "true" } },
		undefined,
	);
	expect(tokenFiles(runtimeDir)).toEqual([tokenFile]);
});

test("secretsd registers no bash tool and leaves the call it observes untouched", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	const { handlers, tools } = await mountSession("root-session");
	const anchor = getAnchor();
	if (!anchor) throw new Error("no anchor after session_start");

	// Through v3.5.1 this extension registered its own bash, built from the
	// legacy schema, which silently dropped every parameter omp's own tool
	// declares: `async` (so no background job could ever be started), named
	// services, `cwd`, `pty`. omp's tool owns the schema; we register none.
	expect(tools.bash).toBeUndefined();

	// The hook returns no revision and leaves the call byte-identical, so
	// nothing omp schedules, renders or persists carries an `export` line.
	const command = 'printf "%s" "$SECRETSD_SESSION_TOKEN_FILE"';
	const bashCall = { type: "tool_call", toolCallId: "call-1", toolName: "bash", input: { command } };
	expect(await handlers.tool_call(bashCall, undefined)).toBeUndefined();
	expect(bashCall.input.command).toBe(command);

	// What it does do: a token file deleted under a live session is back
	// before the shell that needs it spawns.
	rmSync(anchor.state.tokenFile);
	await handlers.tool_call(bashCall, undefined);
	expect(existsSync(anchor.state.tokenFile)).toBe(true);

	// omp's `!` user shell never emits tool_call, so it gets the same repair.
	rmSync(anchor.state.tokenFile);
	await handlers.user_bash({ type: "user_bash", command: "true", excludeFromContext: false, cwd: "/" }, undefined);
	expect(existsSync(anchor.state.tokenFile)).toBe(true);

	// The repair runs on the way to a shell; a call to any other tool leaves the file alone.
	rmSync(anchor.state.tokenFile);
	await handlers.tool_call({ type: "tool_call", toolCallId: "call-2", toolName: "read", input: {} }, undefined);
	expect(existsSync(anchor.state.tokenFile)).toBe(false);
});

test("only the owner's session_shutdown unregisters and removes the token file", async () => {
	const { runtimeDir } = setup();
	const broker = fakeBroker(process.env.SECRETSD_SOCK as string);

	const owner = await mountSession("root-session");
	const subagent = await mountSession("subagent-session");
	const tokenPath = getAnchor()?.state.tokenFile as string;

	await subagent.handlers.session_shutdown(undefined, undefined);

	// A subagent's shutdown must never touch the broker or the token file --
	// doing so would revoke every grant for the whole tree. The trailing HELLO
	// before it is the subagent's own ensureRegistered probe.
	expect(redactFrames(broker.received)).toEqual([
		HELLO,
		`REGISTER\ttoken=<TOKEN>\tsession=root-session\tpid=${process.pid}`,
		HELLO,
	]);
	expect(existsSync(tokenPath)).toBe(true);
	expect(getAnchor()).toBeDefined();

	await owner.handlers.session_shutdown(undefined, undefined);

	expect(redactFrames(broker.received)).toEqual([
		HELLO,
		`REGISTER\ttoken=<TOKEN>\tsession=root-session\tpid=${process.pid}`,
		HELLO,
		HELLO,
		"UNREGISTER\tsession=root-session",
	]);
	expect(existsSync(tokenPath)).toBe(false);
	expect(getAnchor()).toBeUndefined();
});

test("secrets_request from a non-owner instance sends the anchor session's token", async () => {
	setup();
	const broker = fakeBroker(process.env.SECRETSD_SOCK as string);

	await mountSession("root-session");
	const subagent = await mountSession("subagent-session");
	const anchorToken = getAnchor()?.state.token;
	expect(anchorToken).toBeTruthy();

	const result = await subagent.tools.secrets_request.execute(
		"tool-call-1",
		{ key: "DEEL_API_KEY" },
		new AbortController().signal,
	);

	expect(result.isError).toBe(false);
	const requestFrames = redactFrames(broker.received.filter((line) => line.startsWith("REQUEST\t")));
	expect(requestFrames).toEqual(["REQUEST\tkey=DEEL_API_KEY\ttoken=<TOKEN>"]);
});

test("an owner's session id change re-registers with a fresh token at the next use; a non-owner's never does", async () => {
	const { runtimeDir } = setup();
	const broker = fakeBroker(process.env.SECRETSD_SOCK as string);

	const owner = await mountSession("root-session");
	const subagent = await mountSession("subagent-session");
	const original = getAnchor()?.state;
	const originalToken = original?.token;

	// Non-owner: its own session id changing must never re-key the shared
	// anchor -- only the owner may retire and replace the tree's identity.
	subagent.host.sessionId = "subagent-session-renamed";
	await emitIdentityEvent(subagent, "session_info_changed");
	await subagent.handlers.tool_call(BASH_CALL, subagent.ctx);
	expect(getAnchor()?.ownerSessionId).toBe("root-session");
	expect(getAnchor()?.state.token).toBe(originalToken);

	// Owner: a /new-style id change is a new presence-proof scope. The event
	// alone changes nothing, and a subagent's use, whose context reports its
	// own session, mints nothing either.
	owner.host.sessionId = "root-session-2";
	await emitIdentityEvent(owner, "session_info_changed");
	await subagent.handlers.tool_call(BASH_CALL, subagent.ctx);
	expect(getAnchor()?.ownerSessionId).toBe("root-session");
	expect(getAnchor()?.state.token).toBe(originalToken);

	// The owner's next use mints a fresh token, retires the old registration
	// and registers the new one, and awaits all three before the call runs.
	await owner.handlers.tool_call(BASH_CALL, owner.ctx);

	const anchor = getAnchor();
	expect(anchor?.ownerSessionId).toBe("root-session-2");
	expect(anchor?.registered).toBe(true);
	expect(anchor?.state.token).not.toBe(originalToken);
	// The token changes and the file it lives in does not.
	const tokenFile = original?.tokenFile as string;
	expect(anchor?.state.tokenFile).toBe(tokenFile);
	expect(readFileSync(tokenFile, "utf8")).toBe(anchor?.state.token as string);
	expect(tokenFiles(runtimeDir)).toEqual([tokenFile]);

	const registerFrames = redactFrames(broker.received.filter((line) => line.startsWith("REGISTER\t")));
	expect(registerFrames).toEqual([
		`REGISTER\ttoken=<TOKEN>\tsession=root-session\tpid=${process.pid}`,
		`REGISTER\ttoken=<TOKEN>\tsession=root-session-2\tpid=${process.pid}`,
	]);
	expect(broker.received).toContain("UNREGISTER\tsession=root-session");
});

test("a session id change re-keys once at the owner's next tool call, whichever events announced it, or none", async () => {
	setup();
	const broker = fakeBroker(process.env.SECRETSD_SOCK as string);
	const owner = await mountSession("root-session");
	const originalToken = getAnchor()?.state.token;

	// omp's fork emits `session_switch` and `session_branch`, the pinned
	// upstream types declare only `session_info_changed`, and a fork whose
	// journal rewrite fails moves the session id and throws before it emits
	// anything. The tool call reads the id itself, so none of that matters.
	owner.host.sessionId = "root-session-2";
	await owner.handlers.tool_call(BASH_CALL, owner.ctx);
	expect(getAnchor()?.ownerSessionId).toBe("root-session-2");
	expect(getAnchor()?.state.token).not.toBe(originalToken);

	// More events and more uses re-key nothing further: the id already matches.
	await emitIdentityEvent(owner, "session_switch");
	await emitIdentityEvent(owner, "session_info_changed");
	await owner.handlers.tool_call(BASH_CALL, owner.ctx);
	await emitIdentityEvent(owner, "session_branch");
	await owner.handlers.tool_call(BASH_CALL, owner.ctx);
	const targetRegistrations = broker.received.filter(
		(line) => line.startsWith("REGISTER\t") && line.includes("session=root-session-2"),
	);
	expect(targetRegistrations).toHaveLength(1);
});

test("a session switch omp rolls back leaves the original session's registration and token file", async () => {
	setup();
	const broker = fakeBroker(process.env.SECRETSD_SOCK as string);
	const owner = await mountSession("root-session");
	const original = getAnchor()?.state;
	if (!original) throw new Error("no anchor after session_start");

	// omp's `switchSession` emits session_switch before the switch commits. A
	// later step that throws restores the previous session and emits nothing
	// more, so the id a session_switch handler reads is not where the process
	// ends up.
	owner.host.sessionId = "target-session";
	const shellTokenFile = await emitIdentityEvent(owner, "session_switch");
	owner.host.sessionId = "root-session";
	await owner.handlers.tool_call(BASH_CALL, owner.ctx);

	expect(liveRegistrations(broker.received)).toEqual(new Map([["root-session", original.token]]));
	expect(readFileSync(original.tokenFile, "utf8")).toBe(original.token);
	expect(process.env.SECRETSD_SESSION_TOKEN_FILE).toBe(original.tokenFile);
	// No identity event follows a rollback, so omp's shells keep the token file
	// captured after session_switch until the next one.
	expect(readFileSync(shellTokenFile, "utf8")).toBe(original.token);
});

/// Every place that re-keys the tree, driven the way omp drives it for the
/// owner session: a call to any tool, not only bash, since an MCP server's
/// `secrets` call or a subagent a task call starts acts with the identity too.
/// omp runs tool calls only inside a turn, and a turn starts only once a
/// session transition has settled, so the session id these read is final.
const IDENTITY_USES: ReadonlyArray<{
	use: string;
	sendsRequest: boolean;
	act: (session: MountedSession) => Promise<unknown>;
}> = [
	{
		use: "bash call",
		sendsRequest: false,
		act: (session) => Promise.resolve(session.handlers.tool_call(BASH_CALL, session.ctx)),
	},
	{
		use: "call to another tool",
		sendsRequest: false,
		act: (session) =>
			Promise.resolve(
				session.handlers.tool_call(
					{ type: "tool_call", toolCallId: "call-2", toolName: "task", input: {} },
					session.ctx,
				),
			),
	},
	{
		use: "secrets_request",
		sendsRequest: true,
		act: (session) =>
			session.tools.secrets_request.execute(
				"tool-call-1",
				{ key: "DEEL_API_KEY" },
				new AbortController().signal,
				undefined,
				session.ctx,
			),
	},
];

for (const { use, sendsRequest, act } of IDENTITY_USES) {
	test(`a committed session switch re-keys by the next ${use}, and the next shell omp spawns reads the new token`, async () => {
		setup();
		const broker = fakeBroker(process.env.SECRETSD_SOCK as string);
		const owner = await mountSession("root-session");
		const originalToken = getAnchor()?.state.token;

		owner.host.sessionId = "target-session";
		const shellTokenFile = await emitIdentityEvent(owner, "session_switch");
		const result = await act(owner);

		const anchor = getAnchor();
		if (!anchor) throw new Error("no anchor after the switch");
		expect(anchor.ownerSessionId).toBe("target-session");
		expect(anchor.state.token).not.toBe(originalToken);
		// A new logical session is a new presence-proof scope: the old one's
		// registration, and so its grants, are gone.
		expect(liveRegistrations(broker.received)).toEqual(new Map([["target-session", anchor.state.token]]));
		expect(readFileSync(shellTokenFile, "utf8")).toBe(anchor.state.token);
		expect(readFileSync(process.env.SECRETSD_SESSION_TOKEN_FILE as string, "utf8")).toBe(anchor.state.token);
		const requests = broker.received.filter((line) => line.startsWith("REQUEST\t"));
		if (sendsRequest) {
			expect((result as FakeToolResult).isError).toBe(false);
			expect(requests).toEqual([`REQUEST\tkey=DEEL_API_KEY\ttoken=${anchor.state.token}`]);
		} else {
			expect(requests).toEqual([]);
		}
	});
}

const USER_BASH = { type: "user_bash", command: "true", excludeFromContext: false, cwd: "/" };

test("a `!` shell run while a switch is pending never re-keys to a session the switch then rolls back", async () => {
	setup();
	const broker = fakeBroker(process.env.SECRETSD_SOCK as string);
	const owner = await mountSession("root-session");
	const original = getAnchor()?.state;
	if (!original) throw new Error("no anchor after session_start");

	// omp runs a `!` or RPC bash at once, without waiting for a session
	// transition, so this one runs after session_switch and before the
	// rollback, while the session manager still reports the target.
	owner.host.sessionId = "target-session";
	const shellTokenFile = await emitIdentityEvent(owner, "session_switch");
	await owner.handlers.user_bash(USER_BASH, owner.ctx);
	owner.host.sessionId = "root-session";
	await owner.handlers.tool_call(BASH_CALL, owner.ctx);

	expect(liveRegistrations(broker.received)).toEqual(new Map([["root-session", original.token]]));
	expect(readFileSync(shellTokenFile, "utf8")).toBe(original.token);
});

test("after a committed switch a `!` shell keeps the previous, still registered identity until a tool call re-keys", async () => {
	setup();
	const broker = fakeBroker(process.env.SECRETSD_SOCK as string);
	const owner = await mountSession("root-session");
	const original = getAnchor()?.state;
	if (!original) throw new Error("no anchor after session_start");

	owner.host.sessionId = "target-session";
	await emitIdentityEvent(owner, "session_switch");
	await owner.handlers.user_bash(USER_BASH, owner.ctx);
	expect(liveRegistrations(broker.received)).toEqual(new Map([["root-session", original.token]]));
	expect(readFileSync(original.tokenFile, "utf8")).toBe(original.token);

	await owner.handlers.tool_call(BASH_CALL, owner.ctx);
	const anchor = getAnchor();
	expect(anchor?.ownerSessionId).toBe("target-session");
	expect(liveRegistrations(broker.received)).toEqual(new Map([["target-session", anchor?.state.token as string]]));
});

test("a re-key leaves the previous token in the file until the daemon has accepted the fresh one", async () => {
	setup();
	const isRegister = (line: string) => line.startsWith("REGISTER\t");
	const broker = delayedRegisterBroker(process.env.SECRETSD_SOCK as string);
	const starting = mountSession("root-session");
	await eventually(() => broker.received.some(isRegister));
	broker.release();
	const owner = await starting;
	const subagent = await mountSession("subagent-session");
	const original = getAnchor()?.state;
	if (!original) throw new Error("no anchor after session_start");

	owner.host.sessionId = "target-session";
	await emitIdentityEvent(owner, "session_switch");
	const ownerUse = Promise.resolve(owner.handlers.tool_call(BASH_CALL, owner.ctx));
	await eventually(() => broker.received.some((line) => isRegister(line) && line.includes("session=target-session")));

	// The daemon has not answered: the file still holds the previous token,
	// which it still has registered, so nothing that reads it now is refused.
	expect(readFileSync(original.tokenFile, "utf8")).toBe(original.token);
	expect(getAnchor()?.ownerSessionId).toBe("root-session");
	expect(broker.received).not.toContain("UNREGISTER\tsession=root-session");
	// A subagent's shell waits for the re-key instead of starting with a token
	// about to be retired.
	let subagentRan = false;
	const subagentUse = Promise.resolve(subagent.handlers.tool_call(BASH_CALL, subagent.ctx)).then(() => {
		subagentRan = true;
	});
	// A hook that does not wait settles within the microtask queue; the only
	// thing that can hold it past the next macrotask is the held REGISTER.
	const macrotask = Promise.withResolvers<void>();
	setImmediate(macrotask.resolve);
	await macrotask.promise;
	expect(subagentRan).toBe(false);

	broker.release();
	await ownerUse;
	await subagentUse;
	const anchor = getAnchor();
	expect(anchor?.ownerSessionId).toBe("target-session");
	expect(readFileSync(original.tokenFile, "utf8")).toBe(anchor?.state.token as string);
	expect(liveRegistrations(broker.received)).toEqual(new Map([["target-session", anchor?.state.token as string]]));
});

test("a re-key that cannot write the token file is tried again at the next use", async () => {
	const { runtimeDir } = setup();
	const broker = fakeBroker(process.env.SECRETSD_SOCK as string);
	const owner = await mountSession("root-session");
	const original = getAnchor()?.state;
	if (!original) throw new Error("no anchor after session_start");

	owner.host.sessionId = "target-session";
	await emitIdentityEvent(owner, "session_switch");
	// A runtime directory other users can write is refused, so no token file
	// can be written while it is open.
	chmodSync(runtimeDir, 0o777);
	await owner.handlers.tool_call(BASH_CALL, owner.ctx);
	chmodSync(runtimeDir, 0o700);
	expect(getAnchor()?.ownerSessionId).toBe("root-session");
	expect(liveRegistrations(broker.received)).toEqual(new Map([["root-session", original.token]]));
	expect(readFileSync(original.tokenFile, "utf8")).toBe(original.token);

	await owner.handlers.tool_call(BASH_CALL, owner.ctx);
	const anchor = getAnchor();
	expect(anchor?.ownerSessionId).toBe("target-session");
	expect(readFileSync(original.tokenFile, "utf8")).toBe(anchor?.state.token as string);
	expect(liveRegistrations(broker.received)).toEqual(new Map([["target-session", anchor?.state.token as string]]));
});

test("an owner that has shut down never re-keys the anchor a surviving subagent reclaimed", async () => {
	setup();
	const broker = fakeBroker(process.env.SECRETSD_SOCK as string);
	const owner = await mountSession("root-session");
	const subagent = await mountSession("subagent-session");
	const tokenFile = getAnchor()?.state.tokenFile;

	owner.host.sessionId = "root-session-2";
	await emitIdentityEvent(owner, "session_switch");
	await owner.handlers.session_shutdown(undefined, owner.ctx);
	const reclaim = await subagent.tools.secrets_request.execute(
		"tool-call-1",
		{ key: "DEEL_API_KEY" },
		new AbortController().signal,
		undefined,
		subagent.ctx,
	);
	expect(reclaim.isError).toBe(false);
	expect(getAnchor()?.ownerSessionId).toBe("subagent-session");
	// omp's shells still hold the path they captured at session_start, so a
	// reclaim writes its token there rather than at a new path.
	expect(getAnchor()?.state.tokenFile).toBe(tokenFile as string);

	// A late hook of the shut-down owner, whose session id differs.
	await owner.handlers.tool_call(BASH_CALL, owner.ctx);
	const anchor = getAnchor();
	expect(anchor?.ownerSessionId).toBe("subagent-session");
	expect(liveRegistrations(broker.received)).toEqual(new Map([["subagent-session", anchor?.state.token as string]]));
});

test("a re-key sends nothing while a REGISTER is still unanswered, so the daemon applies them in order", async () => {
	setup();
	let heldFirst = false;
	const broker = delayedRegisterBroker(process.env.SECRETSD_SOCK as string, (line) => {
		if (!line.startsWith("REGISTER\t") || heldFirst) return false;
		heldFirst = true;
		return true;
	});
	const { pi, handlers } = fakePi();
	secretsdOmpExtension(pi);
	const host = { sessionId: "session-a" };
	const ctx = { sessionManager: { getSessionId: () => host.sessionId }, ui: { notify: () => {} } };
	// session_start's REGISTER for session-a is on the wire, unanswered.
	const starting = handlers.session_start(undefined, ctx);
	await eventually(() => broker.received.some((line) => line.startsWith("REGISTER\t")));

	// The daemon applies each frame when it reads it, and each goes on a
	// connection of its own, so a REGISTER sent now could be applied before the
	// first one, which would then displace the newer registration.
	host.sessionId = "session-b";
	await handlers.session_switch?.(undefined, ctx);
	const use = Promise.resolve(handlers.tool_call(BASH_CALL, ctx));
	expect(await eventually(() => broker.received.filter((line) => line.startsWith("REGISTER\t")).length > 1, 300)).toBe(
		false,
	);

	broker.release();
	await starting;
	await use;
	host.sessionId = "session-a";
	await handlers.session_switch?.(undefined, ctx);
	await handlers.tool_call(BASH_CALL, ctx);
	const anchor = getAnchor();
	expect(anchor?.ownerSessionId).toBe("session-a");
	expect(liveRegistrations(broker.received)).toEqual(new Map([["session-a", anchor?.state.token as string]]));
});

test("a re-key waits for the previous re-key's UNREGISTER to be answered before it registers that session again", async () => {
	setup();
	let heldFirst = false;
	const broker = delayedRegisterBroker(process.env.SECRETSD_SOCK as string, (line) => {
		if (line !== "UNREGISTER\tsession=session-a" || heldFirst) return false;
		heldFirst = true;
		return true;
	});
	const owner = await mountSession("session-a");
	const isRegisterA = (line: string) => line.startsWith("REGISTER\t") && line.includes("session=session-a");

	// Switch away: the re-key registers session-b, publishes it, and is still
	// waiting for the daemon to answer the UNREGISTER of session-a.
	owner.host.sessionId = "session-b";
	await emitIdentityEvent(owner, "session_switch");
	const away = Promise.resolve(owner.handlers.tool_call(BASH_CALL, owner.ctx));
	await eventually(() => broker.received.includes("UNREGISTER\tsession=session-a"));

	// Switch back, as omp can once a tool hook has timed out: registering
	// session-a now could be undone by that UNREGISTER if the daemon applies it
	// second.
	owner.host.sessionId = "session-a";
	await emitIdentityEvent(owner, "session_switch");
	const back = Promise.resolve(owner.handlers.tool_call(BASH_CALL, owner.ctx));
	expect(await eventually(() => broker.received.filter(isRegisterA).length > 1, 300)).toBe(false);

	broker.release();
	await away;
	await back;
	const anchor = getAnchor();
	expect(anchor?.ownerSessionId).toBe("session-a");
	expect(liveRegistrations(broker.received)).toEqual(new Map([["session-a", anchor?.state.token as string]]));
});

test("a use that waited out a re-key reads the session the host is on once it resumes", async () => {
	setup();
	const broker = delayedRegisterBroker(
		process.env.SECRETSD_SOCK as string,
		(line) => line.startsWith("REGISTER\t") && line.includes("session=session-b"),
	);
	const owner = await mountSession("session-a");

	owner.host.sessionId = "session-b";
	await emitIdentityEvent(owner, "session_switch");
	const first = Promise.resolve(owner.handlers.tool_call(BASH_CALL, owner.ctx));
	await eventually(() => broker.received.some((line) => line.includes("session=session-b")));
	// Starts while the host is on session-b, then waits for the first re-key;
	// the host moves on to session-c meanwhile.
	const second = Promise.resolve(owner.handlers.tool_call(BASH_CALL, owner.ctx));
	owner.host.sessionId = "session-c";
	await emitIdentityEvent(owner, "session_switch");
	broker.release();
	await first;
	// The waiting use's own shell spawns once it returns, so it must leave the
	// tree acting as session-c, not as the session-b it saw when it started.
	await second;

	const anchor = getAnchor();
	expect(anchor?.ownerSessionId).toBe("session-c");
	expect(liveRegistrations(broker.received)).toEqual(new Map([["session-c", anchor?.state.token as string]]));
});

test("a secrets_request whose re-key the broker refuses fails rather than ask as the session the host left", async () => {
	setup();
	const broker = fakeBroker(process.env.SECRETSD_SOCK as string, (line) =>
		line.startsWith("REGISTER\t") && line.includes("session=target-session")
			? "ERR\tFOREIGN_CALLER\n"
			: defaultRespond(line),
	);
	const owner = await mountSession("root-session");
	const original = getAnchor()?.state;
	if (!original) throw new Error("no anchor after session_start");
	owner.host.sessionId = "target-session";
	await emitIdentityEvent(owner, "session_switch");

	// A tool call still runs: blocking it would stop every tool whenever the
	// broker cannot be reached.
	expect(await owner.handlers.tool_call(BASH_CALL, owner.ctx)).toBeUndefined();
	const result = await owner.tools.secrets_request.execute(
		"tool-call-1",
		{ key: "DEEL_API_KEY" },
		new AbortController().signal,
		undefined,
		owner.ctx,
	);
	expect(result.isError).toBe(true);
	expect(text(result)).toContain("target-session");
	expect(broker.received.filter((line) => line.startsWith("REQUEST\t"))).toEqual([]);
	expect(liveRegistrations(broker.received)).toEqual(new Map([["root-session", original.token]]));
});

test("a REGISTER whose answer is lost is taken back, so the broker holds no session this thread does not use", async () => {
	setup();
	const broker = fakeBroker(process.env.SECRETSD_SOCK as string, (line) =>
		line.startsWith("REGISTER\t") && line.includes("session=target-session") ? null : defaultRespond(line),
	);
	const owner = await mountSession("root-session");
	const original = getAnchor()?.state;
	if (!original) throw new Error("no anchor after session_start");

	owner.host.sessionId = "target-session";
	await emitIdentityEvent(owner, "session_switch");
	await owner.handlers.tool_call(BASH_CALL, owner.ctx);
	// The daemon applied the REGISTER before the connection dropped; only an
	// UNREGISTER tells it the session is not in use here.
	expect(broker.received.some((line) => line.startsWith("REGISTER\t") && line.includes("session=target-session"))).toBe(
		true,
	);
	expect(getAnchor()?.ownerSessionId).toBe("root-session");
	expect(liveRegistrations(broker.received)).toEqual(new Map([["root-session", original.token]]));
});

test("the owner's shutdown waits for a re-key in progress and retires the identity it leaves", async () => {
	const { runtimeDir } = setup();
	const broker = delayedRegisterBroker(
		process.env.SECRETSD_SOCK as string,
		(line) => line.startsWith("REGISTER\t") && line.includes("session=target-session"),
	);
	const owner = await mountSession("root-session");
	owner.host.sessionId = "target-session";
	await emitIdentityEvent(owner, "session_switch");
	const use = Promise.resolve(owner.handlers.tool_call(BASH_CALL, owner.ctx));
	await eventually(() => broker.received.some((line) => line.includes("session=target-session")));

	const shutdown = Promise.resolve(owner.handlers.session_shutdown(undefined, owner.ctx));
	expect(await eventually(() => broker.received.some((line) => line.startsWith("UNREGISTER\t")), 300)).toBe(false);
	broker.release();
	await use;
	await shutdown;

	expect(liveRegistrations(broker.received)).toEqual(new Map());
	expect(getAnchor()).toBeUndefined();
	expect(tokenFiles(runtimeDir)).toEqual([]);
});

test("a first claim that cannot write the token file still gives omp's shells the path a later claim writes", async () => {
	const { runtimeDir } = setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	// A runtime directory other users can write is refused, so session_start
	// claims nothing.
	chmodSync(runtimeDir, 0o777);
	const owner = await mountSession("root-session");
	// What omp copies for its shells once session_start returns.
	const shellTokenFile = process.env.SECRETSD_SESSION_TOKEN_FILE;
	chmodSync(runtimeDir, 0o700);
	expect(getAnchor()).toBeUndefined();

	const result = await owner.tools.secrets_request.execute(
		"tool-call-1",
		{ key: "DEEL_API_KEY" },
		new AbortController().signal,
		undefined,
		owner.ctx,
	);
	expect(result.isError).toBe(false);
	expect(shellTokenFile).toBe(getAnchor()?.state.tokenFile as string);
	expect(readFileSync(shellTokenFile as string, "utf8")).toBe(getAnchor()?.state.token as string);
});

test("a second omp process that resumes the session this one left never touches this one's token file", async () => {
	setup();
	const broker = fakeBroker(process.env.SECRETSD_SOCK as string);
	const owner = await mountSession("root-session");
	owner.host.sessionId = "target-session";
	const shellTokenFile = await emitIdentityEvent(owner, "session_switch");
	await owner.handlers.tool_call(BASH_CALL, owner.ctx);
	const live = getAnchor()?.state.token as string;

	// `omp --resume root-session` in another terminal: its own process starts,
	// claims, and shuts down.
	const script = join(root(), "resume.ts");
	writeFileSync(
		script,
		[
			`const { default: extension } = await import(${JSON.stringify(join(import.meta.dir, "secretsd.ts"))});`,
			`const { z } = await import(${JSON.stringify(Bun.resolveSync("zod", import.meta.dir))});`,
			"const handlers = {};",
			"extension({ zod: z, on: (event, handler) => { handlers[event] = handler; }, registerTool() {} });",
			'const ctx = { sessionManager: { getSessionId: () => "root-session" }, ui: { notify() {} } };',
			"await handlers.session_start(undefined, ctx);",
			"await handlers.session_shutdown(undefined, ctx);",
		].join("\n"),
	);
	const child = Bun.spawn([process.execPath, script], { env: { ...process.env }, stderr: "pipe" });
	expect(await child.exited).toBe(0);
	// This process unregistered root-session at its own re-key, so only the
	// child's pid shows the child ran at all.
	expect(
		broker.received.some((line) => line.startsWith("REGISTER\t") && line.endsWith(`\tpid=${child.pid}`)),
	).toBe(true);

	expect(readFileSync(shellTokenFile, "utf8")).toBe(live);
	expect(liveRegistrations(broker.received)).toEqual(new Map([["target-session", live]]));
});

test("a re-key fences a secrets_request still in flight on the retiring identity", async () => {
	setup();
	const broker = pendingRequestBroker(process.env.SECRETSD_SOCK as string);
	const owner = await mountSession("root-session");
	const requestPromise = owner.tools.secrets_request.execute(
		"tool-call-1",
		{ key: "DEEL_API_KEY" },
		new AbortController().signal,
		undefined,
		owner.ctx,
	);
	await eventually(() => broker.received.some((line) => line.startsWith("REQUEST\t")));

	owner.host.sessionId = "root-session-2";
	await emitIdentityEvent(owner, "session_switch");
	await owner.handlers.tool_call(BASH_CALL, owner.ctx);

	// The request fails loudly instead of re-registering the session it was
	// started for, which would hand the retired scope back its grants.
	const result = await requestPromise;
	expect(result.isError).toBe(true);
	const live = getAnchor()?.state.token as string;
	expect(liveRegistrations(broker.received)).toEqual(new Map([["root-session-2", live]]));
});

test("a restarted daemon re-registers the same token on the next request", async () => {
	setup();
	// A mutable instance id in the handshake response stands in for a daemon
	// restart -- see opencode/plugins/secretsd.test.ts's
	// "re-registers a live session when the daemon reports a new instance",
	// which uses the same technique instead of actually rebinding the socket.
	let instance = "instance-one";
	const broker = fakeBroker(process.env.SECRETSD_SOCK as string, (line) => {
		if (line === HELLO) return `OK\tversion=${PROTOCOL_VERSION} instance=${instance}\n`;
		if (line.startsWith("REQUEST\t")) return "OK\tstatus=granted\n";
		return "OK\n";
	});

	const owner = await mountSession("root-session");
	const token = getAnchor()?.state.token;
	expect(token).toBeTruthy();

	instance = "instance-two";
	const result = await owner.tools.secrets_request.execute(
		"tool-call-1",
		{ key: "DEEL_API_KEY" },
		new AbortController().signal,
	);

	expect(result.isError).toBe(false);
	// ensureRegistered's probe (inside secrets_request) sees the new instance
	// id, forgets the belief that it is registered, and re-registers before
	// the REQUEST goes out -- with the SAME token, not a freshly minted one:
	// the skill's "run the command once more" promise depends on this.
	const registerFrames = broker.received.filter((line) => line.startsWith("REGISTER\t"));
	expect(registerFrames).toEqual([
		`REGISTER\ttoken=${token}\tsession=root-session\tpid=${process.pid}`,
		`REGISTER\ttoken=${token}\tsession=root-session\tpid=${process.pid}`,
	]);
});

test("owner session_shutdown fences an in-flight secrets_request instead of letting it resurrect the anchor", async () => {
	setup();
	const broker = pendingRequestBroker(process.env.SECRETSD_SOCK as string);

	const owner = await mountSession("root-session");
	const requestPromise = owner.tools.secrets_request.execute(
		"tool-call-1",
		{ key: "DEEL_API_KEY" },
		new AbortController().signal,
	);

	// Let the REQUEST actually reach the (never-answering) broker before
	// tearing the session down, so the abort races a genuinely in-flight call.
	await eventually(() => broker.received.some((line) => line.startsWith("REQUEST\t")));
	await owner.handlers.session_shutdown(undefined, undefined);

	// The abort fired by session_shutdown (BEFORE unregister/removeTokenFile)
	// must fail the pending request loudly rather than let its `reregister`
	// resurrect the anchor after teardown.
	const result = await requestPromise;
	expect(result.isError).toBe(true);
	expect(broker.received.filter((line) => line.startsWith("REGISTER\t"))).toHaveLength(1);
});

test("secrets_request lazily reclaims a missing anchor under the invoking instance's own session id", async () => {
	setup();
	const broker = fakeBroker(process.env.SECRETSD_SOCK as string);

	const owner = await mountSession("root-session");
	// A missing anchor here stands in for a prior claim that failed or was
	// torn down -- `owner`'s closure still believes it is the owner, but the
	// process-shared anchor itself is gone.
	setAnchor(undefined);

	const result = await owner.tools.secrets_request.execute(
		"tool-call-1",
		{ key: "DEEL_API_KEY" },
		new AbortController().signal,
	);

	expect(result.isError).toBe(false);
	expect(getAnchor()?.ownerSessionId).toBe("root-session");
	const registerFrames = redactFrames(broker.received.filter((line) => line.startsWith("REGISTER\t")));
	expect(registerFrames).toEqual([
		`REGISTER\ttoken=<TOKEN>\tsession=root-session\tpid=${process.pid}`,
		`REGISTER\ttoken=<TOKEN>\tsession=root-session\tpid=${process.pid}`,
	]);
});

test("a REGISTER that resolves after owner teardown gets a compensating UNREGISTER and never marks the anchor registered", async () => {
	setup();
	const broker = delayedRegisterBroker(process.env.SECRETSD_SOCK as string);

	const { pi, handlers } = fakePi();
	secretsdOmpExtension(pi);
	const ctx = {
		sessionManager: { getSessionId: () => "root-session" },
		ui: { notify: () => {} },
	};
	// Not awaited yet: `session_start`'s `ensureRegistered` blocks on the
	// broker's (held) REGISTER response, so this promise settles only after
	// `broker.release()` below.
	const startPromise = handlers.session_start(undefined, ctx);

	// Let the REGISTER frame actually reach the (held) broker before tearing
	// the session down mid-registration.
	await eventually(() => broker.received.some((line) => line.startsWith("REGISTER\t")));
	const anchorDuringRegistration = getAnchor();
	await handlers.session_shutdown(undefined, undefined);
	expect(getAnchor()).toBeUndefined();

	// Now let the delayed REGISTER response arrive, after retirement.
	broker.release();
	await startPromise;

	// The daemon believes it registered this token; nobody here does. The
	// compensating UNREGISTER tells it so, and `registered` is never flipped
	// true for an anchor that no longer exists.
	expect(anchorDuringRegistration?.registered).toBe(false);
	expect(broker.received.filter((line) => line.startsWith("REGISTER\t"))).toHaveLength(1);
	expect(broker.received.filter((line) => line.startsWith("UNREGISTER\t"))).toHaveLength(1);
});

test("a REGISTER answered after its anchor was torn down leaves a newer claim of the same session registered", async () => {
	setup();
	let heldFirst = false;
	const broker = delayedRegisterBroker(process.env.SECRETSD_SOCK as string, (line) => {
		if (!line.startsWith("REGISTER\t") || heldFirst) return false;
		heldFirst = true;
		return true;
	});
	const { pi, handlers } = fakePi();
	secretsdOmpExtension(pi);
	const ctx = { sessionManager: { getSessionId: () => "root-session" }, ui: { notify: () => {} } };
	const starting = handlers.session_start(undefined, ctx);
	await eventually(() => broker.received.some((line) => line.startsWith("REGISTER\t")));
	await handlers.session_shutdown(undefined, undefined);

	// A new instance in the same thread claims the same session, as a reload
	// does, and registers it with a token of its own.
	await mountSession("root-session");
	const anchor = getAnchor();
	broker.release();
	await starting;

	// UNREGISTER names only the session, so taking back the first REGISTER
	// would end the newer claim's registration.
	expect(anchor?.registered).toBe(true);
	expect(liveRegistrations(broker.received)).toEqual(new Map([["root-session", anchor?.state.token as string]]));
});

test("an owner's use queued behind a re-key registers nothing once the owner has begun to shut down", async () => {
	const { runtimeDir } = setup();
	const broker = delayedRegisterBroker(
		process.env.SECRETSD_SOCK as string,
		(line) => line.startsWith("REGISTER\t") && line.includes("session=session-b"),
	);
	const owner = await mountSession("session-a");
	owner.host.sessionId = "session-b";
	const first = Promise.resolve(owner.handlers.tool_call(BASH_CALL, owner.ctx));
	await eventually(() => broker.received.some((line) => line.includes("session=session-b")));

	// Queued behind the re-key, then the host moves on and the owner shuts
	// down, both before that re-key ends.
	const queued = Promise.resolve(owner.handlers.tool_call(BASH_CALL, owner.ctx));
	owner.host.sessionId = "session-c";
	const shutdown = Promise.resolve(owner.handlers.session_shutdown(undefined, owner.ctx));
	broker.release();
	await first;
	await queued;
	await shutdown;

	expect(broker.received.filter((line) => line.includes("session=session-c"))).toEqual([]);
	expect(liveRegistrations(broker.received)).toEqual(new Map());
	expect(tokenFiles(runtimeDir)).toEqual([]);
});

test("resources_discover advertises the package's real skills directory", async () => {
	const { pi, handlers } = fakePi();
	secretsdOmpExtension(pi);
	const result = (await handlers.resources_discover(undefined, undefined)) as { skillPaths: string[] };
	// v2.5.1 shipped "../../../skills" -- the package's PARENT -- so the plugin
	// advertised a directory that does not exist, and shipped skills silently
	// vanished on any host without omp's own plugin sub-discovery channel.
	expect(result.skillPaths).toHaveLength(1);
	expect(existsSync(result.skillPaths[0] as string)).toBe(true);
	expect(existsSync(join(result.skillPaths[0] as string, "using-secrets", "SKILL.md"))).toBe(true);
});

test("the process environment mirrors the anchor's token file across claim, re-key, and teardown", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);

	// Claim: session_start publishes the anchor's token file for children
	// spawned outside the bash tool (MCP stdio servers, LSP servers), which
	// inherit the omp process environment rather than a bash spawnHook env.
	const owner = await mountSession("root-session");
	expect(process.env.SECRETSD_SESSION_TOKEN_FILE).toBe(getAnchor()?.state.tokenFile as string);

	// Re-key: a /new-style id change mints a fresh token into the same file, so
	// the path children already hold, and the path in the environment, now
	// carry the new token rather than naming a retired one.
	const tokenFile = process.env.SECRETSD_SESSION_TOKEN_FILE as string;
	owner.host.sessionId = "root-session-2";
	await emitIdentityEvent(owner, "session_info_changed");
	await owner.handlers.tool_call(BASH_CALL, owner.ctx);
	expect(getAnchor()?.ownerSessionId).toBe("root-session-2");
	expect(process.env.SECRETSD_SESSION_TOKEN_FILE).toBe(tokenFile);
	expect(readFileSync(tokenFile, "utf8")).toBe(getAnchor()?.state.token as string);

	// Teardown: the owner's shutdown retires the identity; a stale path left
	// in the environment would leak into children spawned after shutdown.
	await owner.handlers.session_shutdown(undefined, {});
	expect(process.env.SECRETSD_SESSION_TOKEN_FILE).toBeUndefined();
});

async function requestThroughGate(key: string): Promise<{ result: FakeToolResult; requests: string[] }> {
	setup();
	const broker = fakeBroker(process.env.SECRETSD_SOCK as string);
	const session = await mountSession("root-session");
	const result = await session.tools.secrets_request.execute("tool-call-1", { key }, new AbortController().signal);
	return { result, requests: broker.received.filter((line) => line.startsWith("REQUEST\t")) };
}

function text(result: FakeToolResult): string {
	const content = result.content;
	if (!Array.isArray(content) || content.length !== 1) throw new Error("expected one content block");
	const block: unknown = content[0];
	if (typeof block !== "object" || block === null || !("text" in block) || typeof block.text !== "string") {
		throw new Error("expected a text block");
	}
	return block.text;
}

test("a human-tier key is refused with the broker command and never reaches the daemon", async () => {
	humanTierGate.status = async () => ({ tier: "human" });
	const { result, requests } = await requestThroughGate("DEEL_API_KEY");

	expect(requests).toEqual([]);
	expect(result.isError).toBe(true);
	expect(result.details).toEqual({ key: "DEEL_API_KEY", outcome: "broker-only" });
	expect(text(result)).toContain('agent-secrets DEEL_API_KEY --reason "<what for>" -- <command>');
	expect(text(result)).toContain("dispatch://INFRA-223/ask/d2bfc2df-9399-42a9-90b8-35b9f5a46d66");
	expect(text(result)).not.toContain("omp --resume");
});

test("a session the broker does not serve is told the exact relaunch line", async () => {
	humanTierGate.status = async () => ({ tier: "human" });
	humanTierGate.brokerIdentity = async () => false;
	const { result, requests } = await requestThroughGate("DEEL_API_KEY");

	expect(requests).toEqual([]);
	expect(text(result)).toContain("omp --resume root-session\n");
	expect(text(result)).toContain('agent-secrets DEEL_API_KEY --reason "<what for>" -- <command>');
});

test("a secretsd name the broker holds under another name is sent to the broker's name", () => {
	const guidance = brokerOnlyGuidance("GITHUB_ADMIN_PAT_THEOREM", "root-session", true);

	expect(guidance).toContain('agent-secrets GITHUB_ADMIN_PAT --reason "<what for>" -- <command>');
	expect(guidance).toContain("The broker holds this same token under the name GITHUB_ADMIN_PAT");
	expect(guidance).not.toContain("not confirmed");
});

test("a human-tier key is refused even when some session holds a grant for it", async () => {
	// `secrets get --no-request` reports "grant":true when ANY session holds the
	// key; trusting it would send this session's REQUEST to the YubiKey.
	const bin = root();
	writeFileSync(
		join(bin, "secrets"),
		"#!/bin/sh\necho '{\"key\":\"DEEL_API_KEY\",\"tier\":\"human\",\"grant\":true,\"ttl\":3600}'\n",
	);
	chmodSync(join(bin, "secrets"), 0o755);
	humanTierGate.status = defaultHumanTierGate.status;
	const originalPath = process.env.PATH;
	process.env.PATH = `${bin}:${originalPath}`;
	try {
		const { result, requests } = await requestThroughGate("DEEL_API_KEY");

		expect(requests).toEqual([]);
		expect(result.details).toEqual({ key: "DEEL_API_KEY", outcome: "broker-only" });
	} finally {
		process.env.PATH = originalPath;
	}
});

test("a subagent's refusal names the root session, the one whose relaunch restores the identity", async () => {
	setup();
	const broker = fakeBroker(process.env.SECRETSD_SOCK as string);
	humanTierGate.status = async () => ({ tier: "human" });
	humanTierGate.brokerIdentity = async () => false;
	await mountSession("root-session");
	const subagent = await mountSession("subagent-session");

	const result = await subagent.tools.secrets_request.execute(
		"tool-call-1",
		{ key: "DEEL_API_KEY" },
		new AbortController().signal,
	);

	expect(broker.received.filter((line) => line.startsWith("REQUEST\t"))).toEqual([]);
	expect(text(result)).toContain("omp --resume root-session\n");
	expect(text(result)).not.toContain("subagent-session");
});

test("an agent-tier key is requested as before, and the daemon answers it", async () => {
	humanTierGate.status = async () => ({ tier: "agent" });
	const { requests } = await requestThroughGate("OPENAI_API_KEY");

	expect(redactFrames(requests)).toEqual(["REQUEST\tkey=OPENAI_API_KEY\ttoken=<TOKEN>"]);
});

test("a key whose tier cannot be read is not requested, and the answer still names the broker route", async () => {
	humanTierGate.status = async () => ({ error: "secret 'NOPE' not found" });
	const { result, requests } = await requestThroughGate("NOPE");

	expect(requests).toEqual([]);
	expect(result.isError).toBe(true);
	expect(text(result)).toContain("secret 'NOPE' not found");
	expect(text(result)).toContain('agent-secrets NOPE --reason "<what for>" -- <command>');
});

test("the default gate reads `secrets get --no-request` and `agent-secrets identity --source` from PATH", async () => {
	const bin = root();
	const write = (name: string, body: string) => {
		const path = join(bin, name);
		writeFileSync(path, `#!/bin/sh\n${body}\n`);
		chmodSync(path, 0o755);
	};
	write(
		"secrets",
		[
			'[ "$1 $2" = "get --no-request" ] || exit 9',
			'case "$3" in',
			'  HUMAN_KEY) echo \'{"key":"HUMAN_KEY","tier":"human","grant":false,"ttl":null}\' ;;',
			'  GRANTED_KEY) echo \'{"key":"GRANTED_KEY","tier":"human","grant":true,"ttl":3600}\' ;;',
			'  AGENT_KEY) echo \'{"key":"AGENT_KEY","tier":"agent","path":"/x"}\' ;;',
			"  *) echo \"secrets: secret '$3' not found\" >&2; exit 1 ;;",
			"esac",
		].join("\n"),
	);
	write("agent-secrets", '[ "$1 $2 $#" = "identity --source 2" ] && exit "${IDENTITY_EXIT:-0}"; exit 2');
	const originalPath = process.env.PATH;
	process.env.PATH = `${bin}:/usr/bin:/bin`;
	try {
		expect(await defaultHumanTierGate.status("HUMAN_KEY")).toEqual({ tier: "human" });
		expect(await defaultHumanTierGate.status("GRANTED_KEY")).toEqual({ tier: "human" });
		expect(await defaultHumanTierGate.status("AGENT_KEY")).toEqual({ tier: "agent" });
		expect(await defaultHumanTierGate.status("MISSING")).toEqual({ error: "secrets: secret 'MISSING' not found" });
		expect(await defaultHumanTierGate.brokerIdentity()).toBe(true);
		process.env.IDENTITY_EXIT = "1";
		expect(await defaultHumanTierGate.brokerIdentity()).toBe(false);
		process.env.PATH = "/nonexistent";
		expect(await defaultHumanTierGate.brokerIdentity()).toBe(false);
		expect("error" in (await defaultHumanTierGate.status("HUMAN_KEY"))).toBe(true);
	} finally {
		process.env.PATH = originalPath;
		delete process.env.IDENTITY_EXIT;
	}
});
