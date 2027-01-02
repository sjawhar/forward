import { afterEach, beforeEach, expect, mock, setDefaultTimeout, spyOn, test } from "bun:test";
import * as fs from "node:fs";
import { chmodSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import * as procfs from "node:fs/promises";
import { basename, join } from "node:path";
import { createInterface } from "node:readline";
import { Readable } from "node:stream";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { z } from "zod";
import { BrokerClient, PROTOCOL_VERSION } from "../../opencode/plugins/secretsd.ts";
import secretsdOmpExtension, {
	brokerOnlyGuidance,
	defaultHumanTierGate,
	getAnchor,
	type HolderLedger,
	type HolderStop,
	holderTimeouts,
	humanTierGate,
	newHolderLedger,
	type ProcessRow,
	setAnchor,
	type SharedAnchor,
	signalSame,
	stopRetiredHolders,
} from "./secretsd.ts";

// allow: SIZE_OK -- every process-shared-anchor scenario belongs in one file,
// mirroring opencode/plugins/secretsd.test.ts.
const HELLO = `HELLO\tversion=${PROTOCOL_VERSION}`;
const HANDSHAKE = `OK\tversion=${PROTOCOL_VERSION} instance=test-instance\n`;
// A stop, and `tagged`, read every process's `/proc` entry: about 1.5 s on a
// host with 15,000 processes, several times in one test, and 24 s for one stop
// on a host with 28,000 processes and a load average near 3,000. Each wait
// below is for something that must happen, so a long bound slows only a
// failing test.
setDefaultTimeout(120_000);

const roots: string[] = [];
// Every fake broker created by `fakeBroker` (or the specialized brokers built
// for individual tests) registers itself here so `afterEach` can stop it even
// when an assertion throws mid-test -- a thrown expectation must never leak a
// listening unix socket into the next test.
const brokers: Array<{ stop: () => void }> = [];
const ownerProcesses: Bun.Subprocess<"pipe", "pipe", "inherit">[] = [];
// Processes that stand in for MCP servers a session started; `afterEach`
// kills whatever a test left running, group and all.
const fixtureProcesses: Array<{ proc: Bun.Subprocess; detached: boolean }> = [];
// Tags of fixtures a test let leave its process tree; `afterEach` kills each
// process still carrying one.
const fixtureTags: string[] = [];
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
	// No human-tier names: a re-key stops no process unless a test says which
	// names a grant releases.
	humanTierGate.humanKeys = async () => new Set<string>();
});

afterEach(async () => {
	// Bun ends a test at its timeout without waiting for its body, so a spy
	// the body restores in `finally` stays. The next test that spies the same
	// function would wrap that spy and call itself without end, and a spy keeps
	// each call it takes: one such run grew past 90 GB. Restore every spy
	// first, so the cleanup below reads and signals with the real functions.
	mock.restore();
	for (const owner of ownerProcesses.splice(0)) {
		if (owner.exitCode === null && !owner.signalCode) owner.kill("SIGKILL");
		await owner.exited;
	}
	for (const { proc, detached } of fixtureProcesses.splice(0)) {
		// A fixture outside a group of its own stops with each process under it.
		const pids = detached ? [-proc.pid] : [proc.pid, ...descendantsOf(proc.pid)];
		for (const pid of pids) {
			try {
				process.kill(pid, "SIGKILL");
			} catch {
				// Already gone.
			}
		}
		await proc.exited;
	}
	for (const tag of fixtureTags.splice(0)) {
		for (const pid of tagged(tag)) {
			try {
				process.kill(pid, "SIGKILL");
			} catch {
				// Already gone.
			}
		}
	}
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

/// Polls until `predicate` is true or ten seconds pass, for asserting on a
/// frame that arrives asynchronously over the fake broker's socket.
async function eventually(predicate: () => boolean): Promise<boolean> {
	const deadline = Date.now() + 10_000;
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

function fakeBroker(
	socketPath: string,
	respond: (line: string, reply: (response: string) => void) => string | void = defaultRespond,
) {
	const received: string[] = [];
	const server = Bun.listen<string>({
		unix: socketPath,
		socket: {
			open(socket) {
				socket.data = "";
			},
			data(socket, data) {
				socket.data += new TextDecoder().decode(data);
				const newline = socket.data.indexOf("\n");
				if (newline < 0) return;
				const line = socket.data.slice(0, newline);
				received.push(line);
				const response = respond(line, (reply) => socket.write(reply));
				if (response !== undefined) socket.write(response);
			},
		},
	});
	const broker = { received, stop: () => server.stop(true) };
	brokers.push(broker);
	return broker;
}

function pendingRequestBroker(socketPath: string) {
	return fakeBroker(socketPath, (line) => {
		if (!line.startsWith("REQUEST\t")) return defaultRespond(line);
	});
}

function delayedRegisterBroker(socketPath: string) {
	const held: Array<() => void> = [];
	const broker = fakeBroker(socketPath, (line, reply) => {
		if (!line.startsWith("REGISTER\t")) return defaultRespond(line);
		held.push(() => reply("OK\n"));
	});
	return {
		...broker,
		release: () => {
			for (const release of held.splice(0)) release();
		},
	};
}

// Model exact-name replacement and removal, and the grants a session holds,
// which end with its registration. The native probes check ancestry.
function fakeRegistry() {
	const registrations = new Map<string, string>();
	const grants = new Map<string, Set<string>>();
	let instance = 1;
	return {
		restart() {
			registrations.clear();
			grants.clear();
			instance++;
		},
		grant(session: string, key: string) {
			grants.set(session, (grants.get(session) ?? new Set()).add(key));
		},
		respond(line: string): string {
			if (line === HELLO) return `OK\tversion=${PROTOCOL_VERSION} instance=registry-${instance}\n`;
			const [op, ...fields] = line.split("\t");
			const { session, token, key } = Object.fromEntries(fields.map((field) => field.split("=")));
			switch (op) {
				case "REGISTER":
					if (registrations.get(session) !== token && [...registrations.values()].includes(token)) {
						return "ERR\tBAD_REQUEST\ttoken already bound to another session\n";
					}
					if (registrations.get(session) !== token) grants.delete(session);
					registrations.set(session, token);
					return "OK\n";
				case "UNREGISTER":
					registrations.delete(session);
					grants.delete(session);
					return "OK\n";
				case "REQUEST": {
					const owner = [...registrations].find(([, bound]) => bound === token)?.[0];
					if (owner === undefined) return "ERR\tUNKNOWN_TOKEN\tunknown session token\n";
					return grants.get(owner)?.has(key) ? "OK\tstatus=granted\n" : "ERR\tNOT_HUMAN_KEY\tfixture is agent tier\n";
				}
				default:
					return "ERR\tUNKNOWN_OP\tunexpected fixture command\n";
			}
		},
	};
}

function redactFrames(frames: readonly string[]): string[] {
	return frames.map((frame) => frame.replace(/token=[0-9a-f]{64}/g, "token=<TOKEN>"));
}

type FakeToolResult = { isError: boolean; content: unknown; details?: unknown };
type FakeTool = {
	name: string;
	execute: (toolCallId: string, params: unknown, signal: AbortSignal | undefined) => Promise<FakeToolResult>;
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

/// Mount one `secretsdOmpExtension` instance and drive its `session_start`,
/// exactly like omp re-invoking `loadExtensions` for the root session or one
/// in-process subagent session.
async function mountSession(sessionID: string): Promise<{
	handlers: Record<string, FakeHandler>;
	tools: Record<string, FakeTool>;
	notifications: string[];
}> {
	const { pi, handlers, tools } = fakePi();
	secretsdOmpExtension(pi);
	const notifications: string[] = [];
	const ctx = {
		sessionManager: { getSessionId: () => sessionID },
		ui: { notify: (message: string) => notifications.push(message) },
	};
	await handlers.session_start(undefined, ctx);
	return { handlers, tools, notifications };
}

function currentAnchor(): SharedAnchor {
	const anchor = getAnchor();
	if (!anchor) throw new Error("expected a mounted session anchor");
	return anchor;
}

function switchSession(handlers: Record<string, FakeHandler>, sessionID: string): unknown {
	return handlers.session_switch(undefined, { sessionManager: { getSessionId: () => sessionID } });
}

async function tokenStatus({ broker, state }: Pick<SharedAnchor, "broker" | "state">): Promise<string> {
	// Go through the same wire client a request uses, without the tool's
	// UNKNOWN_TOKEN recovery, which would hide a lost registration.
	const reply = await broker.request("AGENT_FIXTURE", state, AbortSignal.timeout(2_000));
	return reply.split("\t")[1];
}

test("T4a delayed retirement of A leaves the replacement A registered", async () => {
	const { socketPath } = setup();
	const registry = fakeRegistry();
	const held = Promise.withResolvers<() => void>();
	let holdRetirement = true;
	fakeBroker(socketPath, (line) => {
		if (holdRetirement && line.startsWith("UNREGISTER\t")) {
			holdRetirement = false;
			held.resolve(() => {
				registry.respond(line);
			});
			return;
		}
		return registry.respond(line);
	});

	const owner = await mountSession("session-a");
	const original = currentAnchor();
	const goingToB = switchSession(owner.handlers, "session-b");
	const deliverRetirement = await held.promise;
	// The first switch can finish once the client times out. The broker
	// receives the delayed command only after the second switch finishes.
	await goingToB;
	await switchSession(owner.handlers, "session-a");
	const replacement = currentAnchor();
	expect(replacement.registered).toBe(true);
	expect(await tokenStatus(replacement)).toBe("NOT_HUMAN_KEY");

	deliverRetirement();

	expect(await tokenStatus(original)).toBe("UNKNOWN_TOKEN");
	expect(await tokenStatus(replacement)).toBe("NOT_HUMAN_KEY");
});

test("T4b delayed background REGISTER reply leaves the replacement A registered", async () => {
	const { socketPath } = setup();
	const registry = fakeRegistry();
	const held = Promise.withResolvers<() => void>();
	let holdRegistrationReply = false;
	fakeBroker(socketPath, (line, reply) => {
		const response = registry.respond(line);
		if (holdRegistrationReply && line.startsWith("REGISTER\t")) {
			holdRegistrationReply = false;
			held.resolve(() => reply(response));
			return;
		}
		return response;
	});

	const owner = await mountSession("session-a");
	const original = currentAnchor();
	registry.restart();
	holdRegistrationReply = true;
	await owner.handlers.user_bash({ type: "user_bash", command: "true" }, undefined);
	const sendRegistrationReply = await held.promise;
	const registration = original.registration;
	if (!registration) throw new Error("expected the background REGISTER to be pending");
	await switchSession(owner.handlers, "session-b");
	await switchSession(owner.handlers, "session-a");
	const replacement = currentAnchor();
	expect(replacement.registered).toBe(true);
	expect(await tokenStatus(replacement)).toBe("NOT_HUMAN_KEY");

	sendRegistrationReply();

	await expect(registration).rejects.toThrow("secretsd session ended during the request");
	expect(await tokenStatus(original)).toBe("UNKNOWN_TOKEN");
	expect(await tokenStatus(replacement)).toBe("NOT_HUMAN_KEY");
});

async function spawnOwner() {
	const env = { ...process.env };
	delete env.SECRETSD_SESSION_TOKEN_FILE;
	const extensionPath = import.meta.resolve("./secretsd.ts");
	const child = Bun.spawn(
		[process.execPath, "--eval", `
			import {createInterface} from "node:readline";
			import {z} from "zod";
			import extension, {getAnchor} from ${JSON.stringify(extensionPath)};
			const handlers = new Map();
			extension({zod: z, on(name, handler) { handlers.set(name, handler); }, registerTool() {}});
			await handlers.get("session_start")(undefined, {
				sessionManager: {getSessionId: () => "shared-session"},
				ui: {notify(message) { console.error(message); }},
			});
			const {registrationName, registered, state} = getAnchor();
			console.log(JSON.stringify({registrationName, registered, tokenFile: state.tokenFile}));
			for await (const command of createInterface({input: process.stdin})) {
				if (command === "shutdown") await handlers.get("session_shutdown")();
			}
		`],
		{ cwd: import.meta.dir, env, stdin: "pipe", stdout: "pipe", stderr: "inherit" },
	);
	ownerProcesses.push(child);
	const lines = createInterface({ input: Readable.fromWeb(child.stdout) });
	const { value } = await lines[Symbol.asyncIterator]().next();
	lines.close();
	if (value === undefined) throw new Error("owner process exited without reporting registration");
	const { registrationName, registered, tokenFile } = JSON.parse(value) as {
		registrationName: string;
		registered: boolean;
		tokenFile: string;
	};
	return { child, registrationName, registered, state: { tokenFile, token: readFileSync(tokenFile, "utf8") } };
}

test("T2 two real owners of the same session ID keep separate files and registrations", async () => {
	const { socketPath } = setup();
	fakeBroker(socketPath, fakeRegistry().respond);
	const broker = new BrokerClient(socketPath);
	const first = await spawnOwner();
	const second = await spawnOwner();

	second.child.stdin.write("shutdown\n");
	second.child.stdin.end();
	expect(await second.child.exited).toBe(0);

	expect({
		distinctFiles: first.state.tokenFile !== second.state.tokenFile,
		distinctNames: first.registrationName !== second.registrationName,
		bothRegistered: first.registered && second.registered,
		firstFileIntact:
			existsSync(first.state.tokenFile) && readFileSync(first.state.tokenFile, "utf8") === first.state.token,
		firstRegistration: await tokenStatus({ broker, state: first.state }),
		secondFileExists: existsSync(second.state.tokenFile),
		secondRegistration: await tokenStatus({ broker, state: second.state }),
	}).toEqual({
		distinctFiles: true,
		distinctNames: true,
		bothRegistered: true,
		firstFileIntact: true,
		firstRegistration: "NOT_HUMAN_KEY",
		secondFileExists: false,
		secondRegistration: "UNKNOWN_TOKEN",
	});
});

test("a session ID at the 128-character limit still registers, cut to fit the suffix", async () => {
	const { socketPath } = setup();
	const registry = fakeRegistry();
	const broker = fakeBroker(socketPath, registry.respond);
	// v3.8.14 registered any ID `SESSION_ID_PATTERN` admits; the suffix must not turn one away.
	const id = `a${"0123456789".repeat(13)}`.slice(0, 128);
	await mountSession(id);
	const anchor = currentAnchor();
	const name = broker.received
		.find((line) => line.startsWith("REGISTER\t"))
		?.split("\t")
		.find((field) => field.startsWith("session="))
		?.slice("session=".length);
	expect({
		length: name?.length,
		keepsPrefix: name?.startsWith(id.slice(0, 111)),
		suffix: /_[0-9a-f]{16}$/.test(name ?? ""),
		status: await tokenStatus(anchor),
	}).toEqual({ length: 128, keepsPrefix: true, suffix: true, status: "NOT_HUMAN_KEY" });
});

test.each([
	["T5a", "handshake"],
	["T5b", "UNREGISTER reply"],
])("%s shutdown removes the token file while the broker withholds the %s", async (_test, phase) => {
	const { runtimeDir, socketPath } = setup();
	const stalled = Promise.withResolvers<void>();
	let stall = false;
	fakeBroker(socketPath, (line) => {
		if (stall && (phase === "handshake" ? line === HELLO : line.startsWith("UNREGISTER\t"))) {
			stalled.resolve();
			return;
		}
		return defaultRespond(line);
	});
	const owner = await mountSession("root-session");
	const subagent = await mountSession("subagent-session");
	const anchor = currentAnchor();
	expect(anchor.registered).toBe(true);
	expect(existsSync(anchor.state.tokenFile)).toBe(true);

	stall = true;
	const start = performance.now();
	const shutdown = Promise.resolve(owner.handlers.session_shutdown(undefined, undefined)).then(
		() => performance.now() - start,
	);
	await stalled.promise;
	const fileExistsWhileStalled = existsSync(anchor.state.tokenFile);
	await subagent.handlers.user_bash({ type: "user_bash", command: "true" }, undefined);
	const fileExistsAfterShellHook = existsSync(anchor.state.tokenFile);
	const request = await subagent.tools.secrets_request.execute("call", { key: "AGENT_FIXTURE" }, undefined);
	const elapsed = await shutdown;

	expect(fileExistsWhileStalled).toBe(false);
	expect(fileExistsAfterShellHook).toBe(false);
	expect(request.isError).toBe(true);
	expect(readdirSync(join(runtimeDir, "secretsd"))).toEqual([]);
	expect(elapsed).toBeLessThan(2_000); // omp's total session_shutdown handler budget.
});

test("T5c one shutdown deadline covers the handshake and UNREGISTER together", async () => {
	const { socketPath } = setup();
	let stall = false;
	fakeBroker(socketPath, (line, reply) => {
		if (!stall) return defaultRespond(line);
		// A slow handshake that still fits the deadline, then an UNREGISTER that never answers:
		// a deadline per phase would let shutdown run to about 1.8 s, past what one 1 s deadline allows.
		if (line === HELLO) {
			setTimeout(() => reply(HANDSHAKE), 800);
			return;
		}
		if (line.startsWith("UNREGISTER\t")) return;
		return defaultRespond(line);
	});
	const owner = await mountSession("root-session");
	expect(currentAnchor().registered).toBe(true);

	stall = true;
	const start = performance.now();
	await owner.handlers.session_shutdown(undefined, undefined);
	const elapsed = performance.now() - start;

	expect(elapsed).toBeGreaterThanOrEqual(950);
	expect(elapsed).toBeLessThan(1_500);
});

test("T5d owner re-key during stalled shutdown cannot publish or register a new token", async () => {
	const { runtimeDir, socketPath } = setup();
	const stalled = Promise.withResolvers<void>();
	let holdRetirement = true;
	const broker = fakeBroker(socketPath, (line) => {
		if (holdRetirement && line.startsWith("UNREGISTER\t")) {
			holdRetirement = false;
			stalled.resolve();
			return;
		}
		return defaultRespond(line);
	});
	const owner = await mountSession("root-session");
	const original = currentAnchor();
	const shutdown = owner.handlers.session_shutdown(undefined, undefined);
	await stalled.promise;
	const rekey = switchSession(owner.handlers, "other-session");
	const changedAnchor = getAnchor() !== original;
	await rekey;
	await shutdown;

	expect({
		changedAnchor,
		files: readdirSync(join(runtimeDir, "secretsd")),
		registerCount: broker.received.filter((line) => line.startsWith("REGISTER\t")).length,
	}).toEqual({ changedAnchor: false, files: [], registerCount: 1 });
});

test("two in-process instances share one registration and one token file", async () => {
	const { runtimeDir } = setup();
	const broker = fakeBroker(process.env.SECRETSD_SOCK as string);

	await mountSession("root-session");
	const subagent = await mountSession("subagent-session");
	const { ownerSessionId, registrationName, state } = currentAnchor();
	const tokenDir = join(runtimeDir, "secretsd");
	expect(ownerSessionId).toBe("root-session");
	expect(registrationName).toMatch(/^root-session_[a-f0-9]{16}$/);
	expect(state.tokenFile).toBe(join(tokenDir, `${registrationName}.token`));
	expect(readdirSync(tokenDir)).toEqual([`${registrationName}.token`]);

	// Exactly one REGISTER reached the broker, even though two sessions
	// (root + subagent) each ran their own session_start. The trailing HELLO
	// is the subagent's own ensureRegistered call finding the anchor already
	// believed registered and probing the daemon before trusting that belief.
	expect(redactFrames(broker.received)).toEqual([
		HELLO,
		`REGISTER\ttoken=<TOKEN>\tsession=${registrationName}\tpid=${process.pid}`,
		HELLO,
	]);

	// Both instances registered the same side-effect-only hook. Whichever
	// instance's shell is about to spawn, it must repair the ANCHOR's (root's)
	// token file and never mint a per-instance one.
	rmSync(state.tokenFile);
	await subagent.handlers.tool_call(
		{ type: "tool_call", toolCallId: "call-1", toolName: "bash", input: { command: "true" } },
		undefined,
	);
	expect(readdirSync(tokenDir)).toEqual([`${registrationName}.token`]);
	expect(readFileSync(state.tokenFile, "utf8") === state.token).toBe(true);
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

	// Any other tool is none of our business.
	rmSync(anchor.state.tokenFile);
	await handlers.tool_call({ type: "tool_call", toolCallId: "call-2", toolName: "read", input: {} }, undefined);
	expect(existsSync(anchor.state.tokenFile)).toBe(false);
});

test("only the owner's session_shutdown unregisters and removes the token file", async () => {
	setup();
	const broker = fakeBroker(process.env.SECRETSD_SOCK as string);

	const owner = await mountSession("root-session");
	const subagent = await mountSession("subagent-session");
	const { registrationName, state: { tokenFile } } = currentAnchor();

	await subagent.handlers.session_shutdown(undefined, undefined);

	// A subagent's shutdown must never touch the broker or the token file --
	// doing so would revoke every grant for the whole tree. The trailing HELLO
	// before it is the subagent's own ensureRegistered probe.
	expect(redactFrames(broker.received)).toEqual([
		HELLO,
		`REGISTER\ttoken=<TOKEN>\tsession=${registrationName}\tpid=${process.pid}`,
		HELLO,
	]);
	expect(existsSync(tokenFile)).toBe(true);
	expect(getAnchor()).toBeDefined();

	await owner.handlers.session_shutdown(undefined, undefined);

	expect(redactFrames(broker.received)).toEqual([
		HELLO,
		`REGISTER\ttoken=<TOKEN>\tsession=${registrationName}\tpid=${process.pid}`,
		HELLO,
		HELLO,
		`UNREGISTER\tsession=${registrationName}`,
	]);
	expect(existsSync(tokenFile)).toBe(false);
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

test("owner session_info_changed re-registers with a fresh token; a non-owner's is a no-op", async () => {
	setup();
	const broker = fakeBroker(process.env.SECRETSD_SOCK as string);

	const owner = await mountSession("root-session");
	const subagent = await mountSession("subagent-session");
	const original = currentAnchor();

	// Non-owner: its own session id changing must never re-key the shared
	// anchor -- only the owner may retire and replace the tree's identity.
	await subagent.handlers.session_info_changed(undefined, {
		sessionManager: { getSessionId: () => "subagent-session-renamed" },
	});
	expect(getAnchor()?.ownerSessionId).toBe("root-session");
	expect(getAnchor()?.state.token).toBe(original.state.token);

	// Owner: a /new-style id change is a new presence-proof scope -- mint a
	// fresh token, retire the old registration, and register the new one. The
	// handler awaits both, so this resolves only once they are done.
	await owner.handlers.session_info_changed(undefined, {
		sessionManager: { getSessionId: () => "root-session-2" },
	});

	const anchor = currentAnchor();
	expect(anchor.ownerSessionId).toBe("root-session-2");
	expect(anchor.registered).toBe(true);
	expect(anchor.state.token).not.toBe(original.state.token);
	expect(existsSync(original.state.tokenFile)).toBe(false);
	expect(existsSync(anchor.state.tokenFile)).toBe(true);

	const registerFrames = redactFrames(broker.received.filter((line) => line.startsWith("REGISTER\t")));
	expect(registerFrames).toEqual([
		`REGISTER\ttoken=<TOKEN>\tsession=${original.registrationName}\tpid=${process.pid}`,
		`REGISTER\ttoken=<TOKEN>\tsession=${anchor.registrationName}\tpid=${process.pid}`,
	]);
	expect(broker.received).toContain(`UNREGISTER\tsession=${original.registrationName}`);
});

test("omp's own re-key event re-keys too, though the pinned types never declare it", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);

	const owner = await mountSession("root-session");
	const original = currentAnchor();

	// omp's fork emits `session_switch` and contains no
	// `session_info_changed`, so while that upstream name was the only one
	// registered, a re-key on omp reached nobody and the session kept serving
	// a retired token.
	expect(typeof owner.handlers.session_switch).toBe("function");
	expect(typeof owner.handlers.session_branch).toBe("function");

	await owner.handlers.session_switch(undefined, {
		sessionManager: { getSessionId: () => "root-session-2" },
	});

	const anchor = currentAnchor();
	expect(anchor.ownerSessionId).toBe("root-session-2");
	expect(anchor.state.token).not.toBe(original.state.token);
	expect(existsSync(original.state.tokenFile)).toBe(false);
	expect(existsSync(anchor.state.tokenFile)).toBe(true);
	// The process-env mirror follows the re-key; that is how the next shell
	// omp spawns gets the new path rather than the retired one.
	expect(process.env.SECRETSD_SESSION_TOKEN_FILE).toBe(anchor.state.tokenFile);

	// A host emitting more than one of these names re-keys once: the second
	// finds the id already current and returns before minting anything.
	await owner.handlers.session_info_changed(undefined, {
		sessionManager: { getSessionId: () => "root-session-2" },
	});
	expect(getAnchor()?.state.token).toBe(anchor.state.token);
});

/// Start `sh -c script` as a stand-in for a server a session started: in a
/// session of its own like an omp MCP stdio server (`detached`), or in this
/// test runner's process group, which stands in for omp's own.
function spawnFixture(
	env: Record<string, string>,
	{ detached = true, script = "sleep 300 & wait" }: { detached?: boolean; script?: string } = {},
): Bun.Subprocess {
	const proc = Bun.spawn(["sh", "-c", script], {
		env: { PATH: process.env.PATH ?? "/usr/bin:/bin", ...env },
		stdin: "ignore",
		stdout: "ignore",
		stderr: "ignore",
		detached,
	});
	fixtureProcesses.push({ proc, detached });
	return proc;
}

/// The pid of `parent`'s first child, once it has one.
async function childOf(parent: number): Promise<number> {
	const deadline = Date.now() + 30_000;
	while (Date.now() < deadline) {
		try {
			const [child] = readFileSync(`/proc/${parent}/task/${parent}/children`, "utf8").trim().split(/\s+/).filter(Boolean);
			if (child) return Number(child);
		} catch {
			// Not readable yet.
		}
		await Bun.sleep(10);
	}
	throw new Error(`process ${parent} started no child`);
}

/// Every process under `pid` now, from each thread's children file.
function descendantsOf(pid: number): number[] {
	const found: number[] = [];
	for (let parents = [pid]; parents.length > 0; ) {
		const children = parents.flatMap((parent) => {
			try {
				return readdirSync(`/proc/${parent}/task`).flatMap((tid) =>
					readFileSync(`/proc/${parent}/task/${tid}/children`, "utf8").split(" ").filter(Boolean).map(Number),
				);
			} catch {
				return [];
			}
		});
		found.push(...children);
		parents = children;
	}
	return found;
}

/// Whether `pid` runs: it exists and is not a zombie.
function running(pid: number): boolean {
	try {
		const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
		return !["Z", "X"].includes(stat.slice(stat.lastIndexOf(") ") + 2)[0]);
	} catch {
		return false;
	}
}

/// Whether `proc` has ended, waiting up to ten seconds for its exit to land.
async function ended(proc: Bun.Subprocess): Promise<boolean> {
	const deadline = Date.now() + 10_000;
	while (proc.exitCode === null && !proc.signalCode && Date.now() < deadline) await Bun.sleep(10);
	return proc.exitCode !== null || proc.signalCode !== null;
}

/// A fresh tag for a fixture, which `afterEach` cleans up after.
function fixtureTag(): string {
	const tag = `fixture-${crypto.randomUUID()}`;
	fixtureTags.push(tag);
	return tag;
}

/// Every running process whose initial environment carries `FIXTURE_TAG=<tag>`.
function tagged(tag: string): number[] {
	const pids: number[] = [];
	for (const entry of readdirSync("/proc")) {
		if (!/^\d+$/.test(entry)) continue;
		try {
			if (readFileSync(`/proc/${entry}/environ`, "utf8").split("\0").includes(`FIXTURE_TAG=${tag}`) && running(Number(entry))) {
				pids.push(Number(entry));
			}
		} catch {
			// Gone, or not readable.
		}
	}
	return pids;
}

/// Polls until a process carries `tag`, for fixtures that start one late.
/// Returns that scan: a later one can miss a process for a moment, while it
/// execs.
async function untilTagged(tag: string): Promise<number[]> {
	let pids: number[] = [];
	expect(await eventually(() => (pids = tagged(tag)).length > 0)).toBe(true);
	return pids;
}

/// Whether `pid`'s initial environment carries `entry`; false once it ended.
function carries(pid: number, entry: string): boolean {
	try {
		return readFileSync(`/proc/${pid}/environ`, "utf8").split("\0").includes(entry);
	} catch {
		return false;
	}
}

/// Whether `pid` runs and hides its environment from this uid, as a process
/// that made itself non-dumpable does.
function hides(pid: number): boolean {
	try {
		readFileSync(`/proc/${pid}/environ`);
		return false;
	} catch {
		return running(pid);
	}
}

/// A `python3` command that makes itself non-dumpable (PR_SET_DUMPABLE 0), as
/// `sudo`, `forward port` and gpg-agent do, and then sleeps.
const HIDE = `python3 -c "import ctypes, time; ctypes.CDLL(None).prctl(4, 0, 0, 0, 0); time.sleep(300)"`;

/// `pid`'s `/proc/<pid>/stat` row, as a stop reads it.
function rowOf(pid: number): ProcessRow {
	const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
	const close = stat.lastIndexOf(") ");
	const fields = stat.slice(close + 2).split(" ");
	const helper = stat.slice(stat.indexOf("(") + 1, close).startsWith("omp ");
	return { pid, ppid: Number(fields[1]), pgid: Number(fields[2]), sid: Number(fields[3]), start: fields[19], helper };
}

/// From the stop's first wait for the latest re-key, leaves `child` out of
/// each listing of `parent`'s children the stop reads, as the kernel may when
/// another child exits during the read (proc_tid_children(5)). `hidden` says
/// whether a listing named `child` and lost it.
function omitWhileSignalling(ledger: HolderLedger, parent: number, child: number) {
	const latest = ledger.latest;
	let signalling = false;
	let hidden = false;
	Object.defineProperty(ledger, "latest", {
		get: () => {
			signalling = true;
			return latest;
		},
	});
	const readFileOf = procfs.readFile;
	const spy = spyOn(procfs, "readFile").mockImplementation((async (path: string, encoding: BufferEncoding) => {
		const text = await readFileOf(path, encoding);
		if (!signalling || path !== `/proc/${parent}/task/${parent}/children`) return text;
		const listed = text.split(" ");
		const kept = listed.filter((pid) => pid !== String(child));
		hidden ||= kept.length < listed.length;
		return kept.join(" ");
	}) as typeof procfs.readFile);
	return { spy, hidden: () => hidden };
}

/// Drive the owner's re-key as omp does for /new, /resume and /fork: one
/// `session_switch` with the new id, and a `ui` whose notice widget this
/// returns.
async function switchWithNotes(
	handlers: Record<string, FakeHandler>,
	reason: "new" | "resume" | "fork",
	sessionID: string,
): Promise<string[]> {
	const notes: string[] = [];
	const setWidget = (_key: string, lines: string[] | undefined) => notes.splice(0, notes.length, ...(lines ?? []));
	await handlers.session_switch(
		{ type: "session_switch", reason, previousSessionFile: undefined },
		{ hasUI: true, sessionManager: { getSessionId: () => sessionID }, ui: { setWidget } },
	);
	return notes;
}

test("a re-key's notices show in a widget, which the next re-key replaces and the person's next input takes away", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const owner = await mountSession("root-session");
	const holder = () => spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: currentAnchor().state.tokenFile, HUMAN_FIXTURE_KEY: "synthetic" });
	const notified: string[] = [];
	let widget: string[] | undefined;
	const ctx = (id: string) => ({
		hasUI: true,
		sessionManager: { getSessionId: () => id },
		ui: { notify: (message: string) => notified.push(message), setWidget: (_key: string, lines: string[] | undefined) => (widget = lines) },
	});
	const reKey = (reason: string, id: string) => owner.handlers.session_switch({ type: "session_switch", reason, previousSessionFile: undefined }, ctx(id));
	const input = (source: string) => owner.handlers.input({ type: "input", text: "hi", source }, ctx("any"));

	const first = holder();
	await reKey("resume", "session-b");
	expect(await ended(first)).toBe(true);
	// omp 19.9 redraws the transcript after a /new or /resume switch, which drops a notify line.
	expect(notified).toEqual([]);
	expect(widget).toEqual([expect.stringContaining(`pid ${first.pid}`)]);
	await input("extension");
	expect(widget).toEqual([expect.stringContaining(`pid ${first.pid}`)]);

	await reKey("fork", "session-b-fork");
	expect(widget).toBeUndefined();

	const second = holder();
	await reKey("new", "session-c");
	expect(await ended(second)).toBe(true);
	expect(widget).toEqual([expect.stringContaining(`pid ${second.pid}`)]);
	await input("interactive");
	expect(widget).toBeUndefined();
	expect(notified).toEqual([]);
});

test("a re-key stops each process holding a human-tier key under the retired identity, with its group, and nothing else", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const owner = await mountSession("root-session");
	const retired = currentAnchor().state.tokenFile;

	// As `secrets HUMAN_FIXTURE_KEY -- server` leaves an MCP server: the key and
	// the token file in its environment, in a session of its own, with a child.
	// It keeps running when its child ends, so only its own signal ends it,
	// whichever of the two the stop signals first.
	const server = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: retired, HUMAN_FIXTURE_KEY: "synthetic" }, { script: "sleep 300 & exec sleep 300" });
	const serverChild = await childOf(server.pid);
	// The same in omp's own process group, which must never be signalled. Its
	// child holds no key itself and stops as the holder's descendant.
	const inOwnGroup = spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: retired, HUMAN_FIXTURE_KEY: "synthetic" },
		{ detached: false, script: "env -u HUMAN_FIXTURE_KEY sleep 300 & wait" },
	);
	const inOwnGroupChild = await childOf(inOwnGroup.pid);
	const agentTierOnly = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: retired, AGENT_FIXTURE_KEY: "synthetic" });
	const keyless = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: retired });
	const otherIdentity = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: `${retired}.other`, HUMAN_FIXTURE_KEY: "synthetic" });

	const notes = await switchWithNotes(owner.handlers, "new", "root-session-2");

	expect(await ended(server)).toBe(true);
	expect(running(serverChild)).toBe(false);
	expect(await ended(inOwnGroup)).toBe(true);
	expect(running(inOwnGroupChild)).toBe(false);
	for (const kept of [agentTierOnly, keyless, otherIdentity]) expect(running(kept.pid)).toBe(true);
	expect(notes).toHaveLength(1);
	expect(notes[0]).toContain(`pid ${server.pid}`);
	expect(notes[0]).toContain(`pid ${inOwnGroup.pid}`);
	expect(notes[0]).toContain("each process it signalled has ended");
	const anchor = currentAnchor();
	expect(anchor.registered).toBe(true);
	expect(anchor.state.tokenFile).not.toBe(retired);
});

const SWITCHES: Array<["new" | "resume" | "fork", string, string]> = [
	["new", "session-a", "session-b"],
	["resume", "session-b", "session-a"],
	["fork", "session-a", "session-a-fork"],
];
test.each(SWITCHES)("/%s stops the outgoing session's key holders, and what omp starts again needs the next identity", async (reason, from, to) => {
	setup();
	const registry = fakeRegistry();
	fakeBroker(process.env.SECRETSD_SOCK as string, (line) => registry.respond(line));
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	// /resume returns to a session that ran earlier in this process: reach
	// `from` by a switch first, as omp does.
	const owner = await mountSession(reason === "resume" ? to : from);
	if (reason === "resume") await switchWithNotes(owner.handlers, "new", from);
	const outgoing = currentAnchor().state;
	registry.grant(currentAnchor().registrationName, "HUMAN_FIXTURE_KEY");
	const client = new BrokerClient(process.env.SECRETSD_SOCK as string);
	expect(await client.request("HUMAN_FIXTURE_KEY", outgoing, AbortSignal.timeout(2_000))).toBe("OK\tstatus=granted");
	const server = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: outgoing.tokenFile, HUMAN_FIXTURE_KEY: "synthetic" });

	await switchWithNotes(owner.handlers, reason, to);

	expect(await ended(server)).toBe(true);
	const anchor = currentAnchor();
	expect(anchor.ownerSessionId).toBe(to);
	expect(anchor.state.tokenFile).not.toBe(outgoing.tokenFile);
	expect(process.env.SECRETSD_SESSION_TOKEN_FILE).toBe(anchor.state.tokenFile);
	// The server omp starts again reads its token through that variable. The
	// outgoing token is no longer registered, so its grant is gone; the next
	// one is registered and holds none yet.
	expect(await client.request("HUMAN_FIXTURE_KEY", outgoing, AbortSignal.timeout(2_000))).toStartWith("ERR\tUNKNOWN_TOKEN");
	expect(await client.request("HUMAN_FIXTURE_KEY", anchor.state, AbortSignal.timeout(2_000))).toStartWith("ERR\tNOT_HUMAN_KEY");
});

test("a holder in omp's own process group stops alone, and the group is never signalled", async () => {
	// omp is not its group's leader here: `sh` is, and it names the retired
	// token file, so its group would qualify but for the guard. `setsid -f`
	// starts the group outside this test runner's tree, whose environment
	// names the token file of the session that runs it, so no process above
	// the leader keeps it from the stop.
	const dir = root();
	const [retired, driver, result, errors] = ["retired.token", "driver.ts", "result.json", "errors"].map((name) => join(dir, name));
	const tag = fixtureTag();
	writeFileSync(
		driver,
		[
			`import { readFileSync, renameSync, writeFileSync } from "node:fs";`,
			`import { humanTierGate, newHolderLedger, stopRetiredHolders } from ${JSON.stringify(join(import.meta.dir, "secretsd.ts"))};`,
			"const leader = process.ppid;",
			`humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);`,
			"const ledger = newHolderLedger();",
			`ledger.retired.add(${JSON.stringify(retired)});`,
			`const holder = Bun.spawn(["sleep", "300"], { env: { PATH: process.env.PATH, SECRETSD_SESSION_TOKEN_FILE: ${JSON.stringify(retired)}, FIXTURE_TAG: ${JSON.stringify(tag)}, HUMAN_FIXTURE_KEY: "synthetic" }, stdio: ["ignore", "ignore", "ignore"] });`,
			// Bun.spawn may return before the exec ends, while the environment reads empty.
			"while (!readFileSync(`/proc/${holder.pid}/environ`, 'utf8').includes('HUMAN_FIXTURE_KEY=synthetic')) await Bun.sleep(10);",
			"const stop = await stopRetiredHolders(ledger);",
			"const pgid = Number(readFileSync('/proc/self/stat', 'utf8').split(') ')[1].split(' ')[2]);",
			`writeFileSync(${JSON.stringify(`${result}.part`)}, JSON.stringify({ stop, holder: holder.pid, pgid, leader }));`,
			`renameSync(${JSON.stringify(`${result}.part`)}, ${JSON.stringify(result)});`,
		].join("\n"),
	);
	const start = Bun.spawn(["setsid", "-f", "sh", "-c", `"${process.execPath}" "${driver}" 2> "${errors}"; :`], {
		env: { PATH: process.env.PATH ?? "/usr/bin:/bin", SECRETSD_SESSION_TOKEN_FILE: retired, FIXTURE_TAG: tag },
		stdin: "ignore",
		stdout: "ignore",
		stderr: "ignore",
	});
	expect(await start.exited).toBe(0);
	for (const deadline = Date.now() + 60_000; !existsSync(result) && Date.now() < deadline; ) await Bun.sleep(50);
	if (!existsSync(result)) throw new Error(`the driver wrote no result: ${existsSync(errors) ? readFileSync(errors, "utf8") : "no error output"}`);
	const out = JSON.parse(readFileSync(result, "utf8")) as { stop: { processes: number[] }; holder: number; pgid: number; leader: number };
	expect(out.pgid).toBe(out.leader);
	expect(out.stop.processes).toContain(out.holder);
	expect(out.stop.processes).not.toContain(out.leader);
	expect(running(out.holder)).toBe(false);
});

test("a group's processes stop with it, also one that never named the token file and outlives its leader", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const owner = await mountSession("root-session");
	const tag = fixtureTag();
	// The leader dies of SIGTERM; its child drops the marker and the key, and
	// ignores SIGTERM.
	spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: currentAnchor().state.tokenFile, HUMAN_FIXTURE_KEY: "synthetic" },
		{ script: `env -u SECRETSD_SESSION_TOKEN_FILE -u HUMAN_FIXTURE_KEY FIXTURE_TAG=${tag} sh -c "trap '' TERM; exec sleep 300" & wait` },
	);
	expect(await untilTagged(tag)).toHaveLength(1);

	await switchWithNotes(owner.handlers, "new", "root-session-2");

	expect(tagged(tag)).toEqual([]);
});

test("a group stops whole, also a leader that holds no key and survives SIGTERM", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const owner = await mountSession("root-session");
	// A wrapper that starts the key holder without exec, as `sh -c "secrets
	// KEY -- server"` does, and then forks nothing. The holder dies of SIGTERM;
	// the wrapper does not.
	const wrapper = spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: currentAnchor().state.tokenFile },
		{
			script: [
				"exec python3 -c '",
				"import os, signal, subprocess",
				"signal.signal(signal.SIGTERM, lambda *_: None)",
				'subprocess.Popen(["sleep", "300"], env={**os.environ, "HUMAN_FIXTURE_KEY": "synthetic"})',
				"while True: signal.pause()'",
			].join("\n"),
		},
	);
	await childOf(wrapper.pid);

	await switchWithNotes(owner.handlers, "new", "root-session-2");

	expect(await ended(wrapper)).toBe(true);
	expect(wrapper.signalCode).toBe("SIGKILL");
});

test("a process a holder forks while it stops, then leaves behind, is stopped too", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const owner = await mountSession("root-session");
	const tag = fixtureTag();
	const left = join(root(), "left");
	// On SIGTERM the holder starts a child in a session of its own, then exits:
	// the child leaves omp's tree at once, with the token file in its
	// environment. The holder's first child holds no key, so the stop signals
	// the holder before it, and that child's end cannot end the holder first.
	const server = spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: currentAnchor().state.tokenFile, HUMAN_FIXTURE_KEY: "synthetic", FIXTURE_TAG: tag },
		{ script: `trap 'setsid sh -c "exec sleep 300" & : > ${left}; exit 0' TERM; env -u HUMAN_FIXTURE_KEY sleep 300 & wait` },
	);
	await childOf(server.pid);
	// Once the stop signals the holder, the walk down it finds no child, so
	// only the listing of /proc can find the one it leaves behind, however
	// long the holder takes to exit.
	const kill = process.kill;
	let term = false;
	const killSpy = spyOn(process, "kill").mockImplementation(((pid: number, signal?: NodeJS.Signals | number) => {
		if (pid === server.pid && signal === "SIGTERM") term = true;
		return kill.call(process, pid, signal);
	}) as typeof process.kill);
	const readFileOf = procfs.readFile;
	const fileSpy = spyOn(procfs, "readFile").mockImplementation((async (path: string, encoding: BufferEncoding) => {
		const text = await readFileOf(path, encoding);
		return term && path.startsWith(`/proc/${server.pid}/task/`) && path.endsWith("/children") ? "" : text;
	}) as typeof procfs.readFile);
	try {
		await switchWithNotes(owner.handlers, "new", "root-session-2");
	} finally {
		killSpy.mockRestore();
		fileSpy.mockRestore();
	}

	expect(existsSync(left)).toBe(true);
	expect(await ended(server)).toBe(true);
	expect(tagged(tag)).toEqual([]);
});

test("a process a holder forks while it stops, without the token file, is stopped too", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const owner = await mountSession("root-session");
	const tag = fixtureTag();
	// On each SIGTERM the holder starts a child in a session of its own with
	// no token file in its environment, and keeps running.
	const server = spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: currentAnchor().state.tokenFile, HUMAN_FIXTURE_KEY: "synthetic" },
		{
			script: `trap 'env -u SECRETSD_SESSION_TOKEN_FILE FIXTURE_TAG=${tag} setsid sh -c "exec sleep 300" &' TERM; while :; do sleep 1; done`,
		},
	);
	await childOf(server.pid);

	await switchWithNotes(owner.handlers, "new", "root-session-2");

	expect(await ended(server)).toBe(true);
	expect(tagged(tag)).toEqual([]);
});

test("a descendant holding a key stops though it dropped the token file from its environment", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const owner = await mountSession("root-session");
	const server = spawnFixture({ HUMAN_FIXTURE_KEY: "synthetic" });

	await switchWithNotes(owner.handlers, "new", "root-session-2");

	expect(await ended(server)).toBe(true);
});

test("a process whose environment cannot be read stops under a holder or with a holder's group; otherwise the notice names it, unless it runs under a process naming a token file not retired", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const owner = await mountSession("root-session");
	const retired = currentAnchor().state.tokenFile;
	const nested = join(root(), "nested.token");
	// One under a holder, one under omp, one under a process of another
	// omp's identity, one under such a process under a holder, and one that
	// leads a holder's group. None names a token file the stop can read.
	const holder = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: retired, HUMAN_FIXTURE_KEY: "synthetic" }, { script: `${HIDE} & wait` });
	const alone = spawnFixture({}, { script: `exec ${HIDE}` });
	const other = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: nested }, { script: `${HIDE} & wait` });
	const outer = spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: retired, HUMAN_FIXTURE_KEY: "synthetic" },
		{ script: `env -u HUMAN_FIXTURE_KEY SECRETSD_SESSION_TOKEN_FILE=${nested} sh -c '${HIDE} & wait' & wait` },
	);
	const leader = spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: retired },
		{
			script: [
				"exec python3 -c '",
				"import ctypes, os, signal, subprocess",
				"ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)",
				'subprocess.Popen(["sleep", "300"], env={**os.environ, "HUMAN_FIXTURE_KEY": "synthetic"})',
				"while True: signal.pause()'",
			].join("\n"),
		},
	);
	const [underHolder, underOther, inner, member] = await Promise.all([childOf(holder.pid), childOf(other.pid), childOf(outer.pid), childOf(leader.pid)]);
	expect(await eventually(() => carries(inner, `SECRETSD_SESSION_TOKEN_FILE=${nested}`))).toBe(true);
	const underInner = await childOf(inner);
	expect(await eventually(() => [underHolder, alone.pid, underOther, underInner, leader.pid].every(hides))).toBe(true);
	expect(await eventually(() => carries(member, "HUMAN_FIXTURE_KEY=synthetic"))).toBe(true);

	const notes = await switchWithNotes(owner.handlers, "new", "root-session-2");

	for (const stopped of [holder, outer, leader]) expect(await ended(stopped)).toBe(true);
	expect(await eventually(() => !running(underHolder) && !running(member))).toBe(true);
	expect([alone.pid, underOther, inner, underInner].map(running)).toEqual([true, true, true, true]);
	expect(notes).toHaveLength(1);
	expect(notes[0]).toContain(`pid ${leader.pid}`);
	expect(notes[0]).toContain(`; pid ${alone.pid}, which omp started, hides its environment, so the stop could not tell whether it holds`);
	for (const kept of [underOther, inner, underInner]) expect(notes[0]).not.toMatch(new RegExp(`\\b${kept}\\b`));
});

test("omp's own helper processes, such as its daemon, never stop, nor does what runs under one or in its group without a key of its own", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const owner = await mountSession("session-a");
	// omp's daemon names itself `omp daemon` and keeps the environment of the
	// session that started it, here one with a key. In its group run a
	// language server that holds no key (`sleep 300`) and a process that
	// holds one (`sleep 301`).
	const script = join(root(), "daemon.py");
	writeFileSync(
		script,
		[
			"import ctypes, os, signal, subprocess",
			'ctypes.CDLL(None).prctl(15, b"omp daemon", 0, 0, 0)',
			'keyless = {name: value for name, value in os.environ.items() if name != "HUMAN_FIXTURE_KEY"}',
			'subprocess.Popen(["sleep", "300"], env=keyless)',
			'subprocess.Popen(["sleep", "301"])',
			"while True: signal.pause()",
		].join("\n"),
	);
	const daemon = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: currentAnchor().state.tokenFile, HUMAN_FIXTURE_KEY: "synthetic" }, { script: `exec python3 ${script}` });
	const child = (seconds: string) =>
		descendantsOf(daemon.pid).find((pid) => {
			try {
				return readFileSync(`/proc/${pid}/cmdline`, "utf8") === `sleep\0${seconds}\0`;
			} catch {
				return false;
			}
		});
	expect(await eventually(() => rowOf(daemon.pid).helper && child("300") !== undefined && child("301") !== undefined)).toBe(true);
	const [server, holder] = [child("300") as number, child("301") as number];
	expect([carries(server, "HUMAN_FIXTURE_KEY=synthetic"), carries(holder, "HUMAN_FIXTURE_KEY=synthetic")]).toEqual([false, true]);

	const notes = await switchWithNotes(owner.handlers, "new", "session-b");

	expect(await eventually(() => !running(holder))).toBe(true);
	expect([running(daemon.pid), running(server)]).toEqual([true, true]);
	expect(notes).toEqual([
		`secretsd: signalled pid ${holder}: processes that may hold human-tier keys the previous session's grants released, the processes under them, and the processes of their MCP servers' groups; each process it signalled has ended. An MCP server that omp starts again under this session needs this session's own grant for each such key.`,
	]);
});

test("a key the catalog named at session start still counts after it leaves the catalog", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const owner = await mountSession("root-session");
	humanTierGate.humanKeys = async () => new Set<string>();
	const server = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: currentAnchor().state.tokenFile, HUMAN_FIXTURE_KEY: "synthetic" });

	await switchWithNotes(owner.handlers, "new", "root-session-2");

	expect(await ended(server)).toBe(true);
});

test("a signal reaches only the process the scan read", async () => {
	const fixture = spawnFixture({});
	const row = rowOf(fixture.pid);
	// The pid now names a later process than the one read.
	expect(signalSame({ ...row, start: "1" }, "SIGTERM")).toBe(false);
	expect(running(fixture.pid)).toBe(true);
	expect(signalSame(row, "SIGTERM")).toBe(true);
	expect(await ended(fixture)).toBe(true);
});

test("a process under a holder that names a token file not retired keeps running, also one forked while the holder stops", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const owner = await mountSession("session-a");
	const nested = join(root(), "nested.token");
	const [keptTag, lateTag] = [fixtureTag(), fixtureTag()];
	// A nested omp's process runs under the holder, and on SIGTERM the holder
	// starts another, then waits until SIGKILL.
	const holder = spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: currentAnchor().state.tokenFile, HUMAN_FIXTURE_KEY: "synthetic" },
		{
			script: [
				`env SECRETSD_SESSION_TOKEN_FILE=${nested} FIXTURE_TAG=${keptTag} sleep 300 &`,
				`trap "env SECRETSD_SESSION_TOKEN_FILE=${nested} FIXTURE_TAG=${lateTag} sleep 300 &" TERM`,
				"while :; do wait; done",
			].join("\n"),
		},
	);
	await untilTagged(keptTag);

	await switchWithNotes(owner.handlers, "new", "session-b");

	expect(await ended(holder)).toBe(true);
	expect(tagged(keptTag)).toHaveLength(1);
	expect(tagged(lateTag)).toHaveLength(1);
});

test.each([
	["the walk down the holder", false],
	["only the listing of /proc", true],
] as const)("a child a holder forks while it stops is read again a look later before it is taken, when %s finds it", async (_path, hidden) => {
	const dir = root();
	const [retired, ready, gate, pidFile] = ["retired.token", "ready", "gate", "pid"].map((name) => join(dir, name));
	const tag = fixtureTag();
	expect(await Bun.spawn(["mkfifo", gate]).exited).toBe(0);
	// On SIGTERM the holder forks a child that waits at the gate with the
	// holder's environment, then execs under another omp's identity.
	const holder = spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: retired, HUMAN_FIXTURE_KEY: "synthetic" },
		{
			script: [
				`trap '(read -r go < ${gate}; exec env SECRETSD_SESSION_TOKEN_FILE=${join(dir, "foreign.token")} FIXTURE_TAG=${tag} sleep 300) & echo "$!" > ${pidFile}' TERM`,
				`: > ${ready}`,
				"sleep 300 & while :; do wait; done",
			].join("\n"),
		},
	);
	expect(await eventually(() => existsSync(ready))).toBe(true);
	const kill = process.kill;
	let term = false;
	let child = 0;
	const childSignals: string[] = [];
	const killSpy = spyOn(process, "kill").mockImplementation(((pid: number, signal?: NodeJS.Signals | number) => {
		if (pid === holder.pid && signal === "SIGTERM") term = true;
		if (child !== 0 && pid === child) childSignals.push(String(signal));
		return kill.call(process, pid, signal);
	}) as typeof process.kill);
	// The first look after SIGTERM reads the child before exec; the second
	// opens the gate first, unless the child was signalled.
	const readdirOf = procfs.readdir;
	let looks = 0;
	let inherited = false;
	let released = false;
	const dirSpy = spyOn(procfs, "readdir").mockImplementation((async (path: string) => {
		if (path !== `/proc/${holder.pid}/task` || !term) return readdirOf(path);
		looks++;
		if (looks === 1) {
			expect(await eventually(() => existsSync(pidFile) && readFileSync(pidFile, "utf8").trim() !== "")).toBe(true);
			child = Number(readFileSync(pidFile, "utf8"));
			inherited = readFileSync(`/proc/${child}/environ`, "utf8").split("\0").includes(`SECRETSD_SESSION_TOKEN_FILE=${retired}`);
		} else if (looks === 2 && childSignals.length === 0) {
			expect(await Bun.spawn(["sh", "-c", 'printf "go\\n" > "$1"', "sh", gate]).exited).toBe(0);
			expect(await untilTagged(tag)).toContain(child);
			released = true;
		}
		return readdirOf(path);
	}) as typeof procfs.readdir);
	// For the listing alone, each look after SIGTERM leaves the child out of
	// the holder's children.
	const readFileOf = procfs.readFile;
	let hid = false;
	const fileSpy = spyOn(procfs, "readFile").mockImplementation((async (path: string, encoding: BufferEncoding) => {
		const text = await readFileOf(path, encoding);
		if (!hidden || child === 0 || !path.startsWith(`/proc/${holder.pid}/task/`) || !path.endsWith("/children")) return text;
		const pids = text.split(" ");
		hid ||= pids.includes(String(child));
		return pids.filter((pid) => pid !== String(child)).join(" ");
	}) as typeof procfs.readFile);
	try {
		humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
		const ledger = newHolderLedger();
		ledger.retired.add(retired);
		const stop = await stopRetiredHolders(ledger);
		expect([inherited, released, hid]).toEqual([true, true, hidden]);
		expect(childSignals).toEqual([]);
		expect(stop.processes).not.toContain(child);
		expect(running(child)).toBe(true);
	} finally {
		fileSpy.mockRestore();
		dirSpy.mockRestore();
		killSpy.mockRestore();
	}
});

test("a child read once under a holder is read again by pid and start after its parent exits", async () => {
	const dir = root();
	const [retired, ready] = [join(dir, "retired.token"), join(dir, "ready")];
	const tag = fixtureTag();
	// On SIGTERM the holder starts a child that holds the key without the
	// token file, and keeps running.
	const holder = spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: retired, HUMAN_FIXTURE_KEY: "synthetic" },
		{ script: [`trap 'env -u SECRETSD_SESSION_TOKEN_FILE FIXTURE_TAG=${tag} sleep 300 &' TERM`, `: > ${ready}`, "sleep 300 & while :; do wait; done"].join("\n") },
	);
	expect(await eventually(() => existsSync(ready))).toBe(true);
	const kill = process.kill;
	let term = false;
	const killSpy = spyOn(process, "kill").mockImplementation(((pid: number, signal?: NodeJS.Signals | number) => {
		if (pid === holder.pid && signal === "SIGTERM") term = true;
		return kill.call(process, pid, signal);
	}) as typeof process.kill);
	// Once the stop has read the child under the holder, the holder dies
	// before the next look.
	let child = 0;
	let reads = 0;
	let orphaned = false;
	const readdirOf = procfs.readdir;
	const dirSpy = spyOn(procfs, "readdir").mockImplementation((async (path: string) => {
		if (path === `/proc/${holder.pid}/task` && term && child === 0) [child] = await untilTagged(tag);
		if (path === "/proc" && reads > 0 && !orphaned) {
			kill.call(process, holder.pid, "SIGKILL");
			expect(await ended(holder)).toBe(true);
			orphaned = rowOf(child).ppid !== holder.pid;
		}
		return readdirOf(path);
	}) as typeof procfs.readdir);
	const readFileOf = procfs.readFile;
	const fileSpy = spyOn(procfs, "readFile").mockImplementation((async (path: string, encoding: BufferEncoding) => {
		if (child !== 0 && path === `/proc/${child}/environ` && !orphaned) reads++;
		return readFileOf(path, encoding);
	}) as typeof procfs.readFile);
	try {
		humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
		const ledger = newHolderLedger();
		ledger.retired.add(retired);
		const stop = await stopRetiredHolders(ledger);
		expect([reads, orphaned]).toEqual([1, true]);
		expect(stop.processes).toContain(child);
		expect(running(child)).toBe(false);
	} finally {
		fileSpy.mockRestore();
		dirSpy.mockRestore();
		killSpy.mockRestore();
	}
});

test("a process read once as the stop ends is named in the notice and not signalled", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const owner = await mountSession("session-a");
	// A holder the kernel refuses to signal starts a child every 50 ms, so
	// each look finds one it has not read before. Under it, a process of
	// another omp's identity does the same, and the stop reports none of its
	// children, also when its first read of one finds the environment empty:
	// the kernel shows it so for a moment while a process execs or exits (17
	// of 170,857 reads of such children on 2026-12-30), and here each first
	// read the stop makes of one is such a read.
	const dir = root();
	const [script, foreign] = [join(dir, "holder.py"), join(dir, "foreign.token")];
	const tag = fixtureTag();
	writeFileSync(
		script,
		[
			"import os, subprocess, time",
			`subprocess.Popen(["sh", "-c", "while :; do sleep 300 & sleep 0.05; done"], env=dict(os.environ, SECRETSD_SESSION_TOKEN_FILE=${JSON.stringify(foreign)}, FIXTURE_TAG=${JSON.stringify(tag)}))`,
			"while True:",
			'    subprocess.Popen(["sleep", "300"])',
			"    time.sleep(0.05)",
		].join("\n"),
	);
	const holder = spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: currentAnchor().state.tokenFile, HUMAN_FIXTURE_KEY: "synthetic" },
		{ script: `exec python3 ${script}` },
	);
	await childOf(holder.pid);
	const ppidOf = (pid: number) => {
		try {
			return rowOf(pid).ppid;
		} catch {
			return undefined;
		}
	};
	const forker = (await untilTagged(tag)).find((pid) => ppidOf(pid) === holder.pid);
	const emptied = new Set<number>();
	const readFileOf = procfs.readFile;
	const fileSpy = spyOn(procfs, "readFile").mockImplementation((async (path: string, encoding: BufferEncoding) => {
		const text = await readFileOf(path, encoding);
		const pid = Number(/^\/proc\/(\d+)\/environ$/.exec(path)?.[1]);
		if (!pid || emptied.has(pid) || ppidOf(pid) !== forker) return text;
		emptied.add(pid);
		return "";
	}) as typeof procfs.readFile);
	const kill = process.kill;
	const spy = spyOn(process, "kill").mockImplementation(((pid: number, signal?: NodeJS.Signals | number) => {
		if (pid === holder.pid) throw new Error("synthetic EPERM");
		return kill.call(process, pid, signal);
	}) as typeof process.kill);
	let notes: string[];
	try {
		notes = await switchWithNotes(owner.handlers, "new", "session-b");
	} finally {
		spy.mockRestore();
		fileSpy.mockRestore();
	}
	expect([forker === undefined, emptied.size > 0]).toEqual([false, true]);
	const unread = /; pid ([\d, ]+) may hold them too/.exec(notes.join("\n"))?.[1].split(", ").map(Number) ?? [];
	expect(unread.length).toBeGreaterThan(0);
	for (const pid of unread) expect([rowOf(pid).ppid, running(pid)]).toEqual([holder.pid, true]);
});

test("a member of a holder's group that left omp's tree under another omp's token file keeps running", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const owner = await mountSession("session-a");
	const foreign = join(root(), "foreign.token");
	const tag = fixtureTag();
	const holder = spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: currentAnchor().state.tokenFile, HUMAN_FIXTURE_KEY: "synthetic" },
		{ script: `sh -c "SECRETSD_SESSION_TOKEN_FILE=${foreign} FIXTURE_TAG=${tag} sleep 300 &"\nsleep 300 & wait` },
	);
	const [member] = await untilTagged(tag);
	expect(rowOf(member).pgid).toBe(holder.pid);
	expect(descendantsOf(process.pid)).not.toContain(member);

	await switchWithNotes(owner.handlers, "new", "session-b");

	expect(await ended(holder)).toBe(true);
	expect(running(member)).toBe(true);
});

test.each([
	["failed", async () => ({ error: "sops: cannot decrypt secrets.env" }), "sops: cannot decrypt secrets.env"],
	["did not finish", () => Promise.withResolvers<ReadonlySet<string>>().promise, "the list session start began did not finish within 0.3 s"],
] as const)("when the list session start began %s and a later one names no key, the stop falls back", async (_name, startup, reason) => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	humanTierGate.humanKeys = startup;
	const owner = await mountSession("session-a");
	humanTierGate.humanKeys = async () => new Set<string>();
	const server = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: currentAnchor().state.tokenFile, HUMAN_FIXTURE_KEY: "synthetic" });
	holderTimeouts.listMs = 300;
	let notes: string[];
	try {
		notes = await switchWithNotes(owner.handlers, "new", "session-b");
	} finally {
		holderTimeouts.listMs = 5_000;
	}
	expect(await ended(server)).toBe(true);
	expect(notes[0]).toContain(reason);
	expect(notes[0]).toContain("the stop treated each process this omp started under a retired identity as a holder");
});

test("a stop that began before a re-key leaves that re-key's processes to the re-key's own stop", async () => {
	setup();
	let heldName = "";
	let releaseUnregister: (() => void) | undefined;
	const unregisterHeld = Promise.withResolvers<void>();
	fakeBroker(process.env.SECRETSD_SOCK as string, (line, reply) => {
		if (line !== `UNREGISTER\tsession=${heldName}`) return defaultRespond(line);
		releaseUnregister = () => reply("OK\n");
		unregisterHeld.resolve();
	});
	const owner = await mountSession("session-a");
	// Each holder keeps running until its own signal, so each stop names it.
	const holder = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: currentAnchor().state.tokenFile, HUMAN_FIXTURE_KEY: "synthetic" }, { script: "exec sleep 300" });
	expect(await eventually(() => carries(holder.pid, "HUMAN_FIXTURE_KEY=synthetic"))).toBe(true);
	const listing = Promise.withResolvers<void>();
	const listed = Promise.withResolvers<void>();
	let lists = 0;
	humanTierGate.humanKeys = async () => {
		if (lists++ === 0) {
			listed.resolve();
			await listing.promise;
		}
		return new Set(["HUMAN_FIXTURE_KEY"]);
	};
	const aToB = switchWithNotes(owner.handlers, "new", "session-b");
	// A's stop has begun, so session-b is registered.
	await listed.promise;
	const b = currentAnchor();
	heldName = b.registrationName;
	const server = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: b.state.tokenFile, HUMAN_FIXTURE_KEY: "synthetic" }, { script: "sleep 300 & exec sleep 300" });
	await childOf(server.pid);
	const bToC = switchWithNotes(owner.handlers, "new", "session-c");
	await unregisterHeld.promise;
	listing.resolve();
	releaseUnregister?.();
	const [aNotes, bNotes] = await Promise.all([aToB, bToC]);
	const names = (notes: string[], pid: number) => new RegExp(`pid ${pid}\\b`).test(notes.join("\n"));
	expect([names(aNotes, holder.pid), names(aNotes, server.pid), names(bNotes, server.pid)]).toEqual([true, false, true]);
	expect(await ended(server)).toBe(true);
});

test("a stop signals only once the identity in use is registered, also one a later re-key made", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const owner = await mountSession("session-a");
	const a = currentAnchor();
	const holder = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: a.state.tokenFile, HUMAN_FIXTURE_KEY: "synthetic" }, { script: "exec sleep 300" });
	// A's UNREGISTER waits until session-c's REGISTER has begun, which waits
	// for the test.
	const [unregistering, releaseA, registering, releaseC] = [
		Promise.withResolvers<void>(),
		Promise.withResolvers<void>(),
		Promise.withResolvers<void>(),
		Promise.withResolvers<void>(),
	];
	const { register, unregister } = BrokerClient.prototype;
	const unregisterSpy = spyOn(BrokerClient.prototype, "unregister").mockImplementation(async function (this: BrokerClient, name, signal) {
		if (name === a.registrationName) {
			unregistering.resolve();
			await releaseA.promise;
		}
		return unregister.call(this, name, signal);
	});
	const registerSpy = spyOn(BrokerClient.prototype, "register").mockImplementation(async function (this: BrokerClient, state, name, pid) {
		if (name.startsWith("session-c_")) {
			registering.resolve();
			await releaseC.promise;
		}
		return register.call(this, state, name, pid);
	});
	// The stop reads the holder's children a second time when it takes what
	// runs under the holders, just before it signals.
	const readdirOf = procfs.readdir;
	let reads = 0;
	const expanded = Promise.withResolvers<void>();
	const dirSpy = spyOn(procfs, "readdir").mockImplementation(((path: string) => {
		if (path === `/proc/${holder.pid}/task` && ++reads === 2) expanded.resolve();
		return readdirOf(path);
	}) as typeof procfs.readdir);
	const aToB = switchWithNotes(owner.handlers, "new", "session-b");
	let bToC: Promise<string[]> | undefined;
	try {
		await unregistering.promise;
		bToC = switchWithNotes(owner.handlers, "new", "session-c");
		await registering.promise;
		releaseA.resolve();
		await expanded.promise;
		// A negative check, so a bounded wait: longer than a stop takes from
		// there to its first signal.
		expect(await Promise.race([aToB.then(() => "returned"), Bun.sleep(2_000).then(() => "waiting")])).toBe("waiting");
		expect(running(holder.pid)).toBe(true);
		expect(currentAnchor().registered).toBe(false);
	} finally {
		releaseA.resolve();
		releaseC.resolve();
		await Promise.all([aToB, bToC]);
		dirSpy.mockRestore();
		registerSpy.mockRestore();
		unregisterSpy.mockRestore();
	}
	expect(currentAnchor().registered).toBe(true);
	expect(await ended(holder)).toBe(true);
});

test("after the wait for the latest re-key, also one that came during it, a process that names another token file by then keeps running, and so does what runs under it", async () => {
	const dir = root();
	const [retired, foreign, gate, pidFile] = ["retired.token", "foreign.token", "gate", "pid"].map((name) => join(dir, name));
	expect(await Bun.spawn(["mkfifo", gate]).exited).toBe(0);
	// A holder with a child that holds no key. Past the gate the holder execs
	// under another omp's identity, without the key.
	const holder = spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: retired, HUMAN_FIXTURE_KEY: "synthetic" },
		{
			script: [
				`env -u HUMAN_FIXTURE_KEY sleep 300 & echo "$!" > ${pidFile}`,
				`read -r go < ${gate}`,
				`exec env -u HUMAN_FIXTURE_KEY SECRETSD_SESSION_TOKEN_FILE=${foreign} sleep 300`,
			].join("\n"),
		},
	);
	const control = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: retired, HUMAN_FIXTURE_KEY: "synthetic" }, { script: "exec sleep 300" });
	expect(await eventually(() => existsSync(pidFile) && readFileSync(pidFile, "utf8").trim() !== "")).toBe(true);
	const child = Number(readFileSync(pidFile, "utf8"));
	expect(
		await eventually(
			() => carries(child, `SECRETSD_SESSION_TOKEN_FILE=${retired}`) && !carries(child, "HUMAN_FIXTURE_KEY=synthetic") && carries(control.pid, `SECRETSD_SESSION_TOKEN_FILE=${retired}`),
		),
	).toBe(true);
	const start = rowOf(holder.pid).start;
	// The broker steps of the latest re-key stay held, and a later re-key's
	// come while the stop waits. The holder changes identity while the later
	// ones are held.
	const [earlier, later, waiting, waitingLater] = [Promise.withResolvers<void>(), Promise.withResolvers<void>(), Promise.withResolvers<void>(), Promise.withResolvers<void>()];
	let latest = earlier.promise;
	const ledger = newHolderLedger();
	ledger.retired.add(retired);
	Object.defineProperty(ledger, "latest", {
		get: () => {
			(latest === earlier.promise ? waiting : waitingLater).resolve();
			return latest;
		},
	});
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const stopping = stopRetiredHolders(ledger);
	try {
		await waiting.promise;
		latest = later.promise;
		earlier.resolve();
		expect(await Promise.race([waitingLater.promise.then(() => "waits again"), stopping.then(() => "signalled")])).toBe("waits again");
		expect(await Bun.spawn(["sh", "-c", 'printf "go\\n" > "$1"', "sh", gate]).exited).toBe(0);
		expect(await eventually(() => carries(holder.pid, `SECRETSD_SESSION_TOKEN_FILE=${foreign}`))).toBe(true);
		expect(rowOf(holder.pid).start).toBe(start);
	} finally {
		earlier.resolve();
		later.resolve();
	}
	const stop = await stopping;
	expect(stop.processes).toContain(control.pid);
	expect(stop.processes).not.toContain(holder.pid);
	expect(stop.processes).not.toContain(child);
	expect(stop.survivors).toEqual([]);
	expect([running(holder.pid), running(child)]).toEqual([true, true]);
	expect(await ended(control)).toBe(true);
});

test("a process read once, under one that names another token file by its second read, stops only for a key it holds itself", async () => {
	const dir = root();
	const [retired, foreign, gate, ready, parentPid, keptPid, heldPid, worker] = ["retired.token", "foreign.token", "gate", "ready", "parent", "kept", "held", "worker.sh"].map(
		(name) => join(dir, name),
	);
	expect(await Bun.spawn(["mkfifo", gate]).exited).toBe(0);
	// On SIGTERM the holder starts a worker with two children: one holding
	// only an agent-tier key, one the holder's human-tier key. Past the gate
	// the worker execs under another omp's identity.
	writeFileSync(
		worker,
		[
			`env -u HUMAN_FIXTURE_KEY AGENT_FIXTURE_KEY=synthetic sleep 300 & echo "$!" > ${keptPid}`,
			`sleep 300 & echo "$!" > ${heldPid}`,
			`read -r go < ${gate}`,
			`exec env -u HUMAN_FIXTURE_KEY SECRETSD_SESSION_TOKEN_FILE=${foreign} sleep 300`,
		].join("\n"),
	);
	const holder = spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: retired, HUMAN_FIXTURE_KEY: "synthetic" },
		{ script: [`trap 'sh ${worker} & echo "$!" > ${parentPid}' TERM`, `: > ${ready}`, "sleep 300 & while :; do wait; done"].join("\n") },
	);
	expect(await eventually(() => existsSync(ready))).toBe(true);
	const kill = process.kill;
	let term = false;
	const killSpy = spyOn(process, "kill").mockImplementation(((pid: number, signal?: NodeJS.Signals | number) => {
		if (pid === holder.pid && signal === "SIGTERM") term = true;
		return kill.call(process, pid, signal);
	}) as typeof process.kill);
	// The first look after SIGTERM reads the worker under the holder, and its
	// children under the worker. Before the second look the worker changes
	// identity.
	let [parent, kept, held, looks, keptReads, readBefore] = [0, 0, 0, 0, 0, 0];
	const readFileOf = procfs.readFile;
	const fileSpy = spyOn(procfs, "readFile").mockImplementation(((path: string, encoding: BufferEncoding) => {
		if (kept !== 0 && looks === 1 && path === `/proc/${kept}/environ`) keptReads++;
		return readFileOf(path, encoding);
	}) as typeof procfs.readFile);
	const readdirOf = procfs.readdir;
	const dirSpy = spyOn(procfs, "readdir").mockImplementation((async (path: string) => {
		if (path !== `/proc/${holder.pid}/task` || !term) return readdirOf(path);
		looks++;
		if (looks === 1) {
			expect(await eventually(() => [parentPid, keptPid, heldPid].every((file) => existsSync(file) && readFileSync(file, "utf8").trim() !== ""))).toBe(true);
			[parent, kept, held] = [parentPid, keptPid, heldPid].map((file) => Number(readFileSync(file, "utf8")));
			expect(await eventually(() => carries(kept, "AGENT_FIXTURE_KEY=synthetic") && carries(held, "HUMAN_FIXTURE_KEY=synthetic"))).toBe(true);
		} else if (looks === 2) {
			readBefore = keptReads;
			expect(await Bun.spawn(["sh", "-c", 'printf "go\\n" > "$1"', "sh", gate]).exited).toBe(0);
			expect(await eventually(() => carries(parent, `SECRETSD_SESSION_TOKEN_FILE=${foreign}`))).toBe(true);
		}
		return readdirOf(path);
	}) as typeof procfs.readdir);
	try {
		humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
		const ledger = newHolderLedger();
		ledger.retired.add(retired);
		const stop = await stopRetiredHolders(ledger);
		expect(looks).toBeGreaterThanOrEqual(2);
		expect(readBefore).toBeGreaterThan(0);
		expect(stop.processes).toContain(holder.pid);
		expect(stop.processes).toContain(held);
		expect(stop.processes).not.toContain(parent);
		expect(stop.processes).not.toContain(kept);
		expect([running(parent), running(kept)]).toEqual([true, true]);
	} finally {
		fileSpy.mockRestore();
		dirSpy.mockRestore();
		killSpy.mockRestore();
	}
});

test("a process read once with a retired token file is taken at its second read for a human-tier key, also once it dropped the token file", async () => {
	const dir = root();
	const [retired, gate] = [join(dir, "retired.token"), join(dir, "gate")];
	const tag = fixtureTag();
	expect(await Bun.spawn(["mkfifo", gate]).exited).toBe(0);
	const holder = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: retired, HUMAN_FIXTURE_KEY: "synthetic" }, { script: "exec sleep 300" });
	// The first look after SIGTERM finds a new process naming the retired
	// token file in the listing of /proc. Before the second look it execs
	// without the token file and keeps the key.
	let late: Bun.Subprocess | undefined;
	let [listings, lateReads] = [0, 0];
	const readFileOf = procfs.readFile;
	const fileSpy = spyOn(procfs, "readFile").mockImplementation(((path: string, encoding: BufferEncoding) => {
		if (late && listings === 2 && path === `/proc/${late.pid}/environ`) lateReads++;
		return readFileOf(path, encoding);
	}) as typeof procfs.readFile);
	const readdirOf = procfs.readdir;
	const dirSpy = spyOn(procfs, "readdir").mockImplementation((async (path: string) => {
		if (path !== "/proc") return readdirOf(path);
		listings++;
		if (listings === 2) {
			const started = spawnFixture(
				{ SECRETSD_SESSION_TOKEN_FILE: retired, HUMAN_FIXTURE_KEY: "synthetic" },
				{ script: `read -r go < ${gate}; exec env -u SECRETSD_SESSION_TOKEN_FILE FIXTURE_TAG=${tag} sleep 300` },
			);
			late = started;
			expect(await eventually(() => carries(started.pid, `SECRETSD_SESSION_TOKEN_FILE=${retired}`))).toBe(true);
		} else if (listings === 3 && late) {
			// The listing's first read of it, and its read of the environment.
			expect(lateReads).toBe(2);
			expect(await Bun.spawn(["sh", "-c", 'printf "go\\n" > "$1"', "sh", gate]).exited).toBe(0);
			expect(await untilTagged(tag)).toContain(late.pid);
		}
		return readdirOf(path);
	}) as typeof procfs.readdir);
	try {
		humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
		const ledger = newHolderLedger();
		ledger.retired.add(retired);
		const stop = await stopRetiredHolders(ledger);
		if (!late) throw new Error("the second listing of /proc did not start the late process");
		expect(stop.processes).toContain(holder.pid);
		expect(stop.processes).toContain(late.pid);
		expect(await ended(late)).toBe(true);
	} finally {
		fileSpy.mockRestore();
		dirSpy.mockRestore();
	}
});

test("each process is read again just before its own signal, so one that changes identity while another is read keeps running", async () => {
	const dir = root();
	const [retired, foreign, gateA, gateB] = ["retired.token", "foreign.token", "gate-a", "gate-b"].map((name) => join(dir, name));
	for (const gate of [gateA, gateB]) expect(await Bun.spawn(["mkfifo", gate]).exited).toBe(0);
	// Two holders. Past its gate each execs under another omp's identity,
	// without the key.
	const [a, b] = [gateA, gateB].map((gate) =>
		spawnFixture(
			{ SECRETSD_SESSION_TOKEN_FILE: retired, HUMAN_FIXTURE_KEY: "synthetic" },
			{ script: `read -r go < ${gate}; exec env -u HUMAN_FIXTURE_KEY SECRETSD_SESSION_TOKEN_FILE=${foreign} sleep 300` },
		),
	);
	expect(await eventually(() => carries(a.pid, "HUMAN_FIXTURE_KEY=synthetic") && carries(b.pid, "HUMAN_FIXTURE_KEY=synthetic"))).toBe(true);
	const [waiting, ready] = [Promise.withResolvers<void>(), Promise.withResolvers<void>()];
	const ledger = newHolderLedger();
	ledger.retired.add(retired);
	Object.defineProperty(ledger, "latest", {
		get: () => {
			waiting.resolve();
			return ready.promise;
		},
	});
	// After the wait, the first read the stop awaits of either holder's /proc
	// entry returns only once the other holder has changed identity.
	let checking = false;
	let first: Bun.Subprocess | undefined;
	const readFileOf = procfs.readFile;
	const fileSpy = spyOn(procfs, "readFile").mockImplementation((async (path: string, encoding: BufferEncoding) => {
		const read = [a, b].find((proc) => path.startsWith(`/proc/${proc.pid}/`));
		if (!checking || first || !read) return readFileOf(path, encoding);
		first = read;
		const text = await readFileOf(path, encoding);
		const [other, gate] = read === a ? [b, gateB] : [a, gateA];
		expect(await Bun.spawn(["sh", "-c", 'printf "go\\n" > "$1"', "sh", gate]).exited).toBe(0);
		expect(await eventually(() => carries(other.pid, `SECRETSD_SESSION_TOKEN_FILE=${foreign}`))).toBe(true);
		return text;
	}) as typeof procfs.readFile);
	try {
		humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
		const stopping = stopRetiredHolders(ledger);
		await waiting.promise;
		checking = true;
		ready.resolve();
		const stop = await stopping;
		if (!first) throw new Error("the stop read neither holder's /proc entry after its wait");
		const other = first === a ? b : a;
		expect(stop.processes).toContain(first.pid);
		expect(stop.processes).not.toContain(other.pid);
		expect(stop.unresolved).toEqual([]);
		expect(await ended(first)).toBe(true);
		expect(running(other.pid)).toBe(true);
	} finally {
		ready.resolve();
		fileSpy.mockRestore();
	}
});

test("a process that changes identity while the stop reads the processes above it keeps running", async () => {
	const dir = root();
	const [retired, foreign, gate] = ["retired.token", "foreign.token", "gate"].map((name) => join(dir, name));
	expect(await Bun.spawn(["mkfifo", gate]).exited).toBe(0);
	const tag = fixtureTag();
	// A holder the kernel refuses to signal, in a group it made, with a child
	// that holds no key. Past its gate the child execs under another omp's
	// identity.
	const holder = spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: retired, HUMAN_FIXTURE_KEY: "synthetic" },
		{ script: `env -u HUMAN_FIXTURE_KEY FIXTURE_TAG=${tag} sh -c 'read -r go < ${gate}; exec env SECRETSD_SESSION_TOKEN_FILE=${foreign} sleep 300' & wait` },
	);
	const child = (await untilTagged(tag))[0];
	expect([rowOf(child).ppid, carries(child, `SECRETSD_SESSION_TOKEN_FILE=${retired}`)]).toEqual([holder.pid, true]);
	// Once the stop has tried to signal the holder, its next read of the
	// holder's environment, a step of the walk up from the child, returns
	// only once the child has changed identity.
	let tried = false;
	let changed = false;
	const kill = process.kill;
	const killSpy = spyOn(process, "kill").mockImplementation(((pid: number, signal?: NodeJS.Signals | number) => {
		if (pid !== holder.pid) return kill.call(process, pid, signal);
		tried = true;
		throw new Error("synthetic EPERM");
	}) as typeof process.kill);
	const readFileOf = procfs.readFile;
	const fileSpy = spyOn(procfs, "readFile").mockImplementation((async (path: string, encoding: BufferEncoding) => {
		if (tried && !changed && path === `/proc/${holder.pid}/environ`) {
			expect(await Bun.spawn(["sh", "-c", 'printf "go\\n" > "$1"', "sh", gate]).exited).toBe(0);
			changed = await eventually(() => carries(child, `SECRETSD_SESSION_TOKEN_FILE=${foreign}`));
		}
		return readFileOf(path, encoding);
	}) as typeof procfs.readFile);
	try {
		humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
		const ledger = newHolderLedger();
		ledger.retired.add(retired);
		const stop = await stopRetiredHolders(ledger);
		expect(changed).toBe(true);
		expect(stop.processes).toEqual([]);
		expect(stop.unresolved).toEqual([]);
		expect(running(child)).toBe(true);
	} finally {
		fileSpy.mockRestore();
		killSpy.mockRestore();
	}
});

test.each([
	["the parent that exited", false],
	["its old parent's pid, which another process has now", true],
] as const)("a process whose stat still names %s is read up from the parent it has then: under a subreaper of another omp's identity it keeps running", async (_named, reused) => {
	const dir = root();
	const [retired, foreign, gate, script, holderPid, leafPid] = ["retired.token", "foreign.token", "gate", "subreaper.py", "holder", "leaf"].map((name) => join(dir, name));
	expect(await Bun.spawn(["mkfifo", gate]).exited).toBe(0);
	// A subreaper starts a holder, which starts a child holding only an
	// agent-tier key. Past the gate the holder exits, its child moves to the
	// subreaper, and the subreaper execs under another omp's identity.
	writeFileSync(
		script,
		[
			"import ctypes, os",
			"libc = ctypes.CDLL(None, use_errno=True)",
			"if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER",
			'    raise OSError(ctypes.get_errno(), "PR_SET_CHILD_SUBREAPER")',
			"holder = os.fork()",
			"if holder == 0:",
			`    script = 'env -u HUMAN_FIXTURE_KEY AGENT_FIXTURE_KEY=synthetic sleep 300 & echo "$!" > ${leafPid}; read -r go < ${gate}'`,
			'    os.execve("/bin/sh", ["sh", "-c", script], dict(os.environ, HUMAN_FIXTURE_KEY="synthetic"))',
			`with open(${JSON.stringify(holderPid)}, "w") as out:`,
			"    out.write(str(holder))",
			"os.waitpid(holder, 0)",
			`os.execvpe("sleep", ["sleep", "300"], dict(os.environ, SECRETSD_SESSION_TOKEN_FILE=${JSON.stringify(foreign)}))`,
		].join("\n"),
	);
	const tag = fixtureTag();
	const subreaper = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: retired, FIXTURE_TAG: tag }, { detached: false, script: `exec python3 ${script}` });
	const control = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: retired, HUMAN_FIXTURE_KEY: "synthetic" }, { script: "exec sleep 300" });
	// A process of no identity under omp, which the walk up passes.
	const other = reused ? spawnFixture({}, { detached: false, script: "exec sleep 300" }) : undefined;
	const written = (file: string) => existsSync(file) && readFileSync(file, "utf8").trim() !== "";
	expect(await eventually(() => written(holderPid) && written(leafPid))).toBe(true);
	const [holder, leaf] = [holderPid, leafPid].map((file) => Number(readFileSync(file, "utf8")));
	expect(
		await eventually(() => carries(holder, "HUMAN_FIXTURE_KEY=synthetic") && carries(leaf, "AGENT_FIXTURE_KEY=synthetic") && carries(control.pid, "HUMAN_FIXTURE_KEY=synthetic")),
	).toBe(true);
	expect([carries(leaf, "HUMAN_FIXTURE_KEY=synthetic"), rowOf(leaf).ppid, rowOf(holder).ppid]).toEqual([false, holder, subreaper.pid]);
	const leafStart = rowOf(leaf).start;
	// The child's stat as the stop may read it once the holder has exited:
	// naming the holder, or a process that has the holder's pid by then.
	const named = other?.pid ?? holder;
	const stat = readFileSync(`/proc/${leaf}/stat`, "utf8");
	const fields = stat.slice(stat.lastIndexOf(") ") + 2).split(" ");
	fields[1] = String(named);
	const stale = stat.slice(0, stat.lastIndexOf(") ") + 2) + fields.join(" ");
	const [waiting, ready] = [Promise.withResolvers<void>(), Promise.withResolvers<void>()];
	const ledger = newHolderLedger();
	ledger.retired.add(retired);
	Object.defineProperty(ledger, "latest", {
		get: () => {
			waiting.resolve();
			return ready.promise;
		},
	});
	// Once the holder has exited, the child's stat names `named` until the
	// stop reads that process after it read the child so: as if the holder
	// exited, and its pid came to name another process, between those two
	// reads. The stop's own read of the holder before its signal does not
	// count, so the walk up from the child reads what its stale stat names.
	let [moved, served, walked] = [false, false, false];
	const readFileOf = procfs.readFile;
	const fileSpy = spyOn(procfs, "readFile").mockImplementation(((path: string, encoding: BufferEncoding) => {
		if (served && path === `/proc/${named}/stat`) walked = true;
		if (!moved || walked || path !== `/proc/${leaf}/stat`) return readFileOf(path, encoding);
		served = true;
		return Promise.resolve(stale);
	}) as typeof procfs.readFile);
	try {
		humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
		const stopping = stopRetiredHolders(ledger);
		try {
			await waiting.promise;
			expect(await Bun.spawn(["sh", "-c", 'printf "go\\n" > "$1"', "sh", gate]).exited).toBe(0);
			expect(await eventually(() => carries(subreaper.pid, `SECRETSD_SESSION_TOKEN_FILE=${foreign}`) && rowOf(leaf).ppid === subreaper.pid)).toBe(true);
			moved = true;
		} finally {
			ready.resolve();
		}
		const stop = await stopping;
		expect(walked).toBe(true);
		expect(stop.processes).toContain(control.pid);
		expect(stop.processes).not.toContain(subreaper.pid);
		expect(stop.processes).not.toContain(leaf);
		expect(stop.unresolved).toEqual([]);
		expect([running(leaf), rowOf(leaf).start]).toEqual([true, leafStart]);
		expect(await ended(control)).toBe(true);
	} finally {
		fileSpy.mockRestore();
	}
});

test("a process the stop cannot read just before its signal is reported and not signalled, and one it reads on a later try is signalled", async () => {
	const dir = root();
	const retired = join(dir, "retired.token");
	const [once, always] = [0, 1].map(() => spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: retired, HUMAN_FIXTURE_KEY: "synthetic" }, { script: "exec sleep 300" }));
	expect(await eventually(() => carries(once.pid, "HUMAN_FIXTURE_KEY=synthetic") && carries(always.pid, "HUMAN_FIXTURE_KEY=synthetic"))).toBe(true);
	const [waiting, ready] = [Promise.withResolvers<void>(), Promise.withResolvers<void>()];
	const ledger = newHolderLedger();
	ledger.retired.add(retired);
	Object.defineProperty(ledger, "latest", {
		get: () => {
			waiting.resolve();
			return ready.promise;
		},
	});
	// After the wait, a read of either holder's environment just before its
	// signal fails without saying anything about the process: once for one,
	// each time for the other.
	let failing = false;
	let onceReads = 0;
	const readFileSyncOf = fs.readFileSync;
	const fileSpy = spyOn(fs, "readFileSync").mockImplementation(((path: string, encoding: BufferEncoding) => {
		const fail = failing && (path === `/proc/${always.pid}/environ` || (path === `/proc/${once.pid}/environ` && onceReads++ === 0));
		if (fail) throw Object.assign(new Error("synthetic EMFILE"), { code: "EMFILE" });
		return readFileSyncOf(path, encoding);
	}) as typeof fs.readFileSync);
	try {
		humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
		const stopping = stopRetiredHolders(ledger);
		await waiting.promise;
		failing = true;
		ready.resolve();
		const stop = await stopping;
		expect(onceReads).toBe(2);
		expect(stop.processes).toContain(once.pid);
		expect(stop.processes).not.toContain(always.pid);
		expect(stop.unresolved).toEqual([always.pid]);
		expect(await ended(once)).toBe(true);
		expect(running(always.pid)).toBe(true);
	} finally {
		ready.resolve();
		fileSpy.mockRestore();
	}
});

test("a process the stop could not read before one signal, and signalled at a later one, is not reported", async () => {
	const dir = root();
	const retired = join(dir, "retired.token");
	// A holder the kernel refuses to signal, with a child that holds its key.
	const holder = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: retired, HUMAN_FIXTURE_KEY: "synthetic" }, { script: "sleep 300 & wait" });
	const child = await childOf(holder.pid);
	expect(await eventually(() => carries(child, "HUMAN_FIXTURE_KEY=synthetic"))).toBe(true);
	const [waiting, ready] = [Promise.withResolvers<void>(), Promise.withResolvers<void>()];
	const ledger = newHolderLedger();
	ledger.retired.add(retired);
	Object.defineProperty(ledger, "latest", {
		get: () => {
			waiting.resolve();
			return ready.promise;
		},
	});
	const kill = process.kill;
	const killSpy = spyOn(process, "kill").mockImplementation(((pid: number, signal?: NodeJS.Signals | number) => {
		if (pid === holder.pid) throw new Error("synthetic EPERM");
		return kill.call(process, pid, signal);
	}) as typeof process.kill);
	// After the wait, the child's environment fails three reads in a row,
	// each try the stop makes before one signal.
	let failures: number | undefined;
	const readFileSyncOf = fs.readFileSync;
	const fileSpy = spyOn(fs, "readFileSync").mockImplementation(((path: string, encoding: BufferEncoding) => {
		if (failures === undefined || failures === 3 || path !== `/proc/${child}/environ`) return readFileSyncOf(path, encoding);
		failures++;
		throw Object.assign(new Error("synthetic EMFILE"), { code: "EMFILE" });
	}) as typeof fs.readFileSync);
	try {
		humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
		const stopping = stopRetiredHolders(ledger);
		await waiting.promise;
		failures = 0;
		ready.resolve();
		const stop = await stopping;
		expect(failures).toBe(3);
		expect(stop.processes).toContain(child);
		expect(stop.unresolved).toEqual([]);
		expect(await eventually(() => !running(child))).toBe(true);
	} finally {
		ready.resolve();
		fileSpy.mockRestore();
		killSpy.mockRestore();
	}
});

test("a holder the stop signalled once and cannot read just before SIGKILL is reported as still running, not as never signalled", async () => {
	const dir = root();
	const retired = join(dir, "retired.token");
	// A holder that ignores SIGTERM.
	const holder = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: retired, HUMAN_FIXTURE_KEY: "synthetic" }, { script: "trap '' TERM; exec sleep 300" });
	expect(await eventually(() => existsSync(`/proc/${holder.pid}/comm`) && readFileSync(`/proc/${holder.pid}/comm`, "utf8") === "sleep\n")).toBe(true);
	// Once the holder has its SIGTERM, each read of its environment just
	// before a signal fails without saying anything about the process.
	let failures: number | undefined;
	const kill = process.kill;
	const killSpy = spyOn(process, "kill").mockImplementation(((pid: number, signal?: NodeJS.Signals | number) => {
		const sent = kill.call(process, pid, signal);
		if (pid === holder.pid && signal === "SIGTERM") failures = 0;
		return sent;
	}) as typeof process.kill);
	const readFileSyncOf = fs.readFileSync;
	const fileSpy = spyOn(fs, "readFileSync").mockImplementation(((path: string, encoding: BufferEncoding) => {
		if (failures === undefined || path !== `/proc/${holder.pid}/environ`) return readFileSyncOf(path, encoding);
		failures++;
		throw Object.assign(new Error("synthetic EMFILE"), { code: "EMFILE" });
	}) as typeof fs.readFileSync);
	try {
		humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
		const ledger = newHolderLedger();
		ledger.retired.add(retired);
		const stop = await stopRetiredHolders(ledger);
		expect(failures).toBe(3);
		expect(stop.processes).toEqual([holder.pid]);
		expect(stop.survivors).toEqual([holder.pid]);
		expect(stop.unresolved).toEqual([]);
		expect(running(holder.pid)).toBe(true);
	} finally {
		fileSpy.mockRestore();
		killSpy.mockRestore();
	}
});

test("a new process the listing of /proc shows with a retired token file is read once only if a checked read names it too", async () => {
	const dir = root();
	const retired = join(dir, "retired.token");
	const control = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: retired, HUMAN_FIXTURE_KEY: "synthetic" }, { script: "exec sleep 300" });
	expect(await eventually(() => carries(control.pid, "HUMAN_FIXTURE_KEY=synthetic"))).toBe(true);
	// The second listing of /proc shows a new process that holds a key and
	// names no token file. The listing's first read of its environment, which
	// nothing ties to that process, shows the retired token file.
	let outsider: Bun.Subprocess | undefined;
	let [listings, faked] = [0, false];
	const readFileOf = procfs.readFile;
	const fileSpy = spyOn(procfs, "readFile").mockImplementation(((path: string, encoding: BufferEncoding) => {
		if (!outsider || faked || path !== `/proc/${outsider.pid}/environ`) return readFileOf(path, encoding);
		faked = true;
		return Promise.resolve(`SECRETSD_SESSION_TOKEN_FILE=${retired}\0`);
	}) as typeof procfs.readFile);
	const readdirOf = procfs.readdir;
	const dirSpy = spyOn(procfs, "readdir").mockImplementation((async (path: string) => {
		if (path === "/proc" && ++listings === 2) {
			const started = spawnFixture({ HUMAN_FIXTURE_KEY: "synthetic" }, { script: "exec sleep 300" });
			expect(await eventually(() => carries(started.pid, "HUMAN_FIXTURE_KEY=synthetic"))).toBe(true);
			outsider = started;
		}
		return readdirOf(path);
	}) as typeof procfs.readdir);
	try {
		humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
		const ledger = newHolderLedger();
		ledger.retired.add(retired);
		const stop = await stopRetiredHolders(ledger);
		if (!outsider) throw new Error("the second listing of /proc did not start the outsider");
		expect(faked).toBe(true);
		expect(stop.processes).toContain(control.pid);
		expect(stop.processes).not.toContain(outsider.pid);
		expect(stop.unresolved).toEqual([]);
		expect(running(outsider.pid)).toBe(true);
	} finally {
		fileSpy.mockRestore();
		dirSpy.mockRestore();
	}
});

test("a new process that names a retired token file and holds no key stops only under a stopping process", async () => {
	// Beside a holder, a process of the retired identity that holds no key
	// starts a child every 50 ms, as a language server or an agent shell of
	// the retired session starts builds. Each child names the retired token
	// file and holds no key.
	const dir = root();
	const [retired, started] = [join(dir, "retired.token"), join(dir, "started")];
	const holder = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: retired, HUMAN_FIXTURE_KEY: "synthetic" }, { script: "exec sleep 300" });
	const builder = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: retired }, { script: `while :; do sleep 300 & echo "$!" >> ${started}; sleep 0.05; done` });
	expect(await eventually(() => carries(holder.pid, "HUMAN_FIXTURE_KEY=synthetic") && existsSync(started))).toBe(true);
	const children = () => readFileSync(started, "utf8").split("\n").filter(Boolean).map(Number);
	const before = children().length;
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const ledger = newHolderLedger();
	ledger.retired.add(retired);
	const stop = await stopRetiredHolders(ledger);
	// Children started while the stop looked again.
	expect(children().length).toBeGreaterThan(before);
	expect(stop.processes).toEqual([holder.pid]);
	expect(stop.unresolved).toEqual([]);
	expect(await ended(holder)).toBe(true);
	expect(running(builder.pid)).toBe(true);
	expect(children().filter(running).length).toBe(children().length);
});

test("in the fallback, a process that names a retired token file and holds no key counts as a holder only in omp's tree with none of omp's helpers above it", async () => {
	// Every list failed, so no human-tier name is known, and an in-tree
	// process of the retired identity is the fallback's holder. Beside it, a
	// keyless process of that identity outside omp's tree starts a child
	// every 50 ms, as a language server in omp's daemon starts builds; and
	// omp's daemon, in the tree, runs a keyless language server.
	const dir = root();
	const [retired, started, pidFile, script] = [join(dir, "retired.token"), join(dir, "started"), join(dir, "builder"), join(dir, "daemon.py")];
	const holder = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: retired }, { script: "exec sleep 300" });
	const launcher = spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: retired },
		{ script: `setsid sh -c 'echo "$$" > ${pidFile}; while :; do sleep 300 & echo "$!" >> ${started}; sleep 0.05; done' &` },
	);
	writeFileSync(script, ["import ctypes, signal, subprocess", 'ctypes.CDLL(None).prctl(15, b"omp daemon", 0, 0, 0)', 'subprocess.Popen(["sleep", "300"])', "while True: signal.pause()"].join("\n"));
	const daemon = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: retired }, { script: `exec python3 ${script}` });
	expect(await ended(launcher)).toBe(true);
	expect(await eventually(() => existsSync(started) && readFileSync(pidFile, "utf8").trim() !== "")).toBe(true);
	const builder = Number(readFileSync(pidFile, "utf8"));
	try {
		const server = await childOf(daemon.pid);
		expect(await eventually(() => rowOf(daemon.pid).helper && readFileSync(`/proc/${server}/cmdline`, "utf8") === "sleep\u0000300\u0000")).toBe(true);
		expect(descendantsOf(process.pid)).not.toContain(builder);
		const children = () => readFileSync(started, "utf8").split("\n").filter(Boolean).map(Number);
		const before = children().length;
		humanTierGate.humanKeys = async () => ({ error: "synthetic list failure" });
		const ledger = newHolderLedger();
		ledger.retired.add(retired);
		ledger.listError = "synthetic list failure at session start";
		const stop = await stopRetiredHolders(ledger);
		expect(stop.fallback).toBe(true);
		// Children started while the stop looked again.
		expect(children().length).toBeGreaterThan(before);
		expect(stop.processes).toEqual([holder.pid]);
		expect(stop.unresolved).toEqual([]);
		expect(await ended(holder)).toBe(true);
		expect([running(builder), running(daemon.pid), running(server)]).toEqual([true, true, true]);
		expect(children().filter(running).length).toBe(children().length);
	} finally {
		try {
			process.kill(-builder, "SIGKILL");
		} catch {
			// Already gone.
		}
	}
});

test("a holder that leaves omp's tree while the list runs is still stopped", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	const owner = await mountSession("session-a");
	// A read of /proc that began before the list ends first, so a look taken
	// then cannot see the holder.
	const readdirOf = procfs.readdir;
	let procRead: Promise<unknown> | undefined;
	const spy = spyOn(procfs, "readdir").mockImplementation(((path: string) => {
		const read = readdirOf(path);
		if (path === "/proc") procRead ??= read;
		return read;
	}) as typeof procfs.readdir);
	const listing = Promise.withResolvers<void>();
	const listed = Promise.withResolvers<void>();
	humanTierGate.humanKeys = async () => {
		await procRead;
		listed.resolve();
		await listing.promise;
		return new Set(["HUMAN_FIXTURE_KEY"]);
	};
	const token = currentAnchor().state.tokenFile;
	const tag = fixtureTag();
	try {
		const switched = switchWithNotes(owner.handlers, "new", "session-b");
		await listed.promise;
		const launcher = spawnFixture(
			{ SECRETSD_SESSION_TOKEN_FILE: token, HUMAN_FIXTURE_KEY: "synthetic", FIXTURE_TAG: tag },
			{ script: `setsid sh -c "exec sleep 300" &` },
		);
		expect(await ended(launcher)).toBe(true);
		await untilTagged(tag);
		listing.resolve();
		await switched;
	} finally {
		spy.mockRestore();
	}
	expect(tagged(tag)).toEqual([]);
});

test("an overlapping re-key retires the first one's token file at once, and no stop starts before the first unregister", async () => {
	setup();
	let retiredName = "";
	let releaseUnregister: (() => void) | undefined;
	const held = Promise.withResolvers<void>();
	const broker = fakeBroker(process.env.SECRETSD_SOCK as string, (line, reply) => {
		if (line !== `UNREGISTER\tsession=${retiredName}`) return defaultRespond(line);
		releaseUnregister = () => reply("OK\n");
		held.resolve();
	});
	const owner = await mountSession("session-a");
	const first = currentAnchor();
	retiredName = first.registrationName;
	const server = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: first.state.tokenFile, HUMAN_FIXTURE_KEY: "synthetic" });
	await childOf(server.pid);
	// What each stop saw when it began.
	const began: Array<{ retired: string[]; unregistered: boolean }> = [];
	let unregistered = false;
	humanTierGate.humanKeys = async () => {
		began.push({ retired: [...first.holders.retired], unregistered });
		return new Set(["HUMAN_FIXTURE_KEY"]);
	};
	const aToB = switchWithNotes(owner.handlers, "new", "session-b");
	await held.promise;
	const bToC = switchWithNotes(owner.handlers, "new", "session-c");
	// The second re-key has registered session-c; its stop waits for the first's.
	expect(await eventually(() => broker.received.some((line) => line.startsWith("REGISTER\t") && line.includes("\tsession=session-c_")))).toBe(true);
	expect(began).toEqual([]);
	expect(first.holders.retired.has(first.state.tokenFile)).toBe(true);
	unregistered = true;
	releaseUnregister?.();
	await Promise.all([aToB, bToC]);
	expect(began.length).toBeGreaterThan(0);
	for (const stop of began) {
		expect(stop.unregistered).toBe(true);
		expect(stop.retired).toContain(first.state.tokenFile);
	}
	expect(await ended(server)).toBe(true);
});

test("however many re-keys overlap, one stop runs and one waits", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	const owner = await mountSession("session-0");
	const held = Promise.withResolvers<void>();
	let lists = 0;
	humanTierGate.humanKeys = async () => {
		if (lists++ === 0) await held.promise;
		return new Set(["HUMAN_FIXTURE_KEY"]);
	};
	const first = switchWithNotes(owner.handlers, "new", "session-1");
	expect(await eventually(() => lists === 1)).toBe(true);
	const rest = [2, 3, 4, 5, 6].map((index) => switchWithNotes(owner.handlers, "new", `session-${index}`));
	held.resolve();
	await Promise.all([first, ...rest]);
	expect(lists).toBe(2);
	const anchor = currentAnchor();
	expect(anchor.ownerSessionId).toBe("session-6");
	expect(anchor.holders.retired.size).toBe(6);
});

test("a re-key returns within its limit while the stop goes on", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	const owner = await mountSession("session-a");
	const server = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: currentAnchor().state.tokenFile, HUMAN_FIXTURE_KEY: "synthetic" });
	const held = Promise.withResolvers<ReadonlySet<string>>();
	humanTierGate.humanKeys = () => held.promise;
	holderTimeouts.handlerMs = 200;
	try {
		const notes = await switchWithNotes(owner.handlers, "new", "session-b");
		expect(notes).toEqual([
			"secretsd: the stop of processes that may hold the previous session's keys did not end within 0.2 s; it goes on after this switch",
		]);
		expect(running(server.pid)).toBe(true);
	} finally {
		holderTimeouts.handlerMs = 25_000;
		held.resolve(new Set(["HUMAN_FIXTURE_KEY"]));
		await currentAnchor().holders.queue;
	}
	// The handler returned; the stop it began still ends the holder.
	expect(await ended(server)).toBe(true);
});

test.each([
	["shows its child", false],
	["leaves its child out", true],
] as const)("under a process the stop must not touch, only a holder stops: not the rest of its group, nor what runs under it, when the listing read at the holder's signal %s", async (_listing, omit) => {
	const dir = root();
	const retired = join(dir, "retired.token");
	const current = join(dir, "current.token");
	const [holderTag, childTag, currentTag, plainTag] = [fixtureTag(), fixtureTag(), fixtureTag(), fixtureTag()];
	// A nested omp's process leads the group. Under it run a holder of the
	// retired identity, whose child holds no key; a process of the current
	// identity; and a process with neither key nor token file.
	const leader = spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: join(dir, "nested.token") },
		{
			script: [
				`env SECRETSD_SESSION_TOKEN_FILE=${retired} HUMAN_FIXTURE_KEY=synthetic FIXTURE_TAG=${holderTag} sh -c "env -u HUMAN_FIXTURE_KEY -u SECRETSD_SESSION_TOKEN_FILE FIXTURE_TAG=${childTag} sleep 300 & wait" &`,
				`env SECRETSD_SESSION_TOKEN_FILE=${current} HUMAN_FIXTURE_KEY=synthetic FIXTURE_TAG=${currentTag} sleep 300 &`,
				`env -u SECRETSD_SESSION_TOKEN_FILE FIXTURE_TAG=${plainTag} sleep 300 &`,
				"wait",
			].join("\n"),
		},
	);
	const [holder, child, member, plain] = [(await untilTagged(holderTag))[0], (await untilTagged(childTag))[0], (await untilTagged(currentTag))[0], (await untilTagged(plainTag))[0]];
	expect([holder, member, plain].map((pid) => rowOf(pid).pgid)).toEqual([leader.pid, leader.pid, leader.pid]);
	expect(rowOf(child).ppid).toBe(holder);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const ledger = newHolderLedger();
	ledger.retired.add(retired);
	const listing = omit ? omitWhileSignalling(ledger, holder, child) : undefined;
	// The holder's SIGTERM returns once its child has moved to another
	// parent, as on a host where the holder exits at once.
	let moved = false;
	const kill = process.kill;
	const killSpy = spyOn(process, "kill").mockImplementation(((pid: number, signal?: NodeJS.Signals | number) => {
		const sent = kill.call(process, pid, signal);
		if (pid === holder && signal === "SIGTERM") {
			for (const deadline = Date.now() + 10_000; rowOf(child).ppid === holder && Date.now() < deadline; );
			moved = rowOf(child).ppid !== holder;
		}
		return sent;
	}) as typeof process.kill);

	const stop = await stopRetiredHolders(ledger).finally(() => {
		killSpy.mockRestore();
		listing?.spy.mockRestore();
	});

	expect([moved, listing?.hidden() ?? false]).toEqual([true, omit]);
	expect(stop.processes).toEqual([holder]);
	expect(running(holder)).toBe(false);
	expect([leader.pid, member, plain, child].map(running)).toEqual([true, true, true, true]);
});

test.each([
	["shows it", false],
	["leaves it out", true],
] as const)("a child read once under a holder that runs under a process the stop must not touch keeps running after the holder's signal moves it, when the listing read at that signal %s", async (_listing, omit) => {
	const dir = root();
	const retired = join(dir, "retired.token");
	const [holderTag, childTag] = [fixtureTag(), fixtureTag()];
	// A nested omp's process starts a holder of the retired identity, whose
	// child holds no key. All run in omp's own process group, so the child is
	// in no group the stop takes: the stop reads it first as a process under
	// the holder, and may take it only a look after the holder's signal.
	spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: join(dir, "nested.token") },
		{
			detached: false,
			script: `env SECRETSD_SESSION_TOKEN_FILE=${retired} HUMAN_FIXTURE_KEY=synthetic FIXTURE_TAG=${holderTag} sh -c "env -u HUMAN_FIXTURE_KEY -u SECRETSD_SESSION_TOKEN_FILE FIXTURE_TAG=${childTag} sleep 300 & wait" & wait`,
		},
	);
	const [holder, child] = [(await untilTagged(holderTag))[0], (await untilTagged(childTag))[0]];
	expect(rowOf(child).ppid).toBe(holder);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const ledger = newHolderLedger();
	ledger.retired.add(retired);
	const listing = omit ? omitWhileSignalling(ledger, holder, child) : undefined;
	// The holder's SIGTERM returns once its child has moved to another
	// parent, as on a host where the holder exits at once.
	let moved = false;
	const kill = process.kill;
	const killSpy = spyOn(process, "kill").mockImplementation(((pid: number, signal?: NodeJS.Signals | number) => {
		const sent = kill.call(process, pid, signal);
		if (pid === holder && signal === "SIGTERM") {
			for (const deadline = Date.now() + 10_000; rowOf(child).ppid === holder && Date.now() < deadline; );
			moved = rowOf(child).ppid !== holder;
		}
		return sent;
	}) as typeof process.kill);

	const stop = await stopRetiredHolders(ledger).finally(() => {
		killSpy.mockRestore();
		listing?.spy.mockRestore();
	});

	expect([moved, listing?.hidden() ?? false]).toEqual([true, omit]);
	expect(stop.processes).toEqual([holder]);
	expect(stop.unresolved).toEqual([]);
	expect(running(child)).toBe(true);
});

test("a child that a holder under a process the stop must not touch starts while the stop waits for the re-key keeps running after the holder's signal moves it", async () => {
	const dir = root();
	const [retired, gate] = [join(dir, "retired.token"), join(dir, "gate")];
	expect(await Bun.spawn(["mkfifo", gate]).exited).toBe(0);
	const [holderTag, childTag] = [fixtureTag(), fixtureTag()];
	// A nested omp's process starts a holder of the retired identity. Past its
	// gate the holder starts a child that holds no key and still names the
	// retired token file, by which the stop finds it again once the holder's
	// signal moves it.
	spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: join(dir, "nested.token") },
		{
			detached: false,
			script: `env SECRETSD_SESSION_TOKEN_FILE=${retired} HUMAN_FIXTURE_KEY=synthetic FIXTURE_TAG=${holderTag} sh -c "read -r go < ${gate}; env -u HUMAN_FIXTURE_KEY FIXTURE_TAG=${childTag} sleep 300 & wait" & wait`,
		},
	);
	const holder = (await untilTagged(holderTag))[0];
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const ledger = newHolderLedger();
	ledger.retired.add(retired);
	// The stop's wait for the re-key ends once the child runs.
	const waiting = Promise.withResolvers<void>();
	const started = Promise.withResolvers<void>();
	Object.defineProperty(ledger, "latest", {
		get: () => {
			waiting.resolve();
			return started.promise;
		},
	});
	// The holder's SIGTERM returns once its child has moved to another
	// parent, as on a host where the holder exits at once.
	let child = 0;
	let moved = false;
	const kill = process.kill;
	const killSpy = spyOn(process, "kill").mockImplementation(((pid: number, signal?: NodeJS.Signals | number) => {
		const sent = kill.call(process, pid, signal);
		if (pid === holder && signal === "SIGTERM") {
			for (const deadline = Date.now() + 10_000; rowOf(child).ppid === holder && Date.now() < deadline; );
			moved = rowOf(child).ppid !== holder;
		}
		return sent;
	}) as typeof process.kill);
	const stopping = stopRetiredHolders(ledger).finally(() => killSpy.mockRestore());
	await waiting.promise;
	expect(await Bun.spawn(["sh", "-c", 'printf "go\\n" > "$1"', "sh", gate]).exited).toBe(0);
	child = (await untilTagged(childTag))[0];
	expect(rowOf(child).ppid).toBe(holder);
	started.resolve();
	const stop = await stopping;

	expect(moved).toBe(true);
	expect(stop.processes).toEqual([holder]);
	expect(running(child)).toBe(true);
});

test("a process the stop read under a holder that runs under a process it must not touch keeps running after the holder's signal moves it, and so does each child it starts later", async () => {
	const dir = root();
	const [retired, script] = [join(dir, "retired.token"), join(dir, "middle.sh")];
	const [holderTag, middleTag, leafTag] = [fixtureTag(), fixtureTag(), fixtureTag()];
	// A nested omp's process starts a holder of the retired identity. Under
	// the holder runs a process that holds no key and starts a child every
	// 50 ms. Each names the retired token file, by which the stop finds it
	// also once the holder's signal has moved its parent.
	writeFileSync(script, `while :; do FIXTURE_TAG=${leafTag} sleep 300 & sleep 0.05; done\n`);
	spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: join(dir, "nested.token") },
		{
			detached: false,
			script: `env SECRETSD_SESSION_TOKEN_FILE=${retired} HUMAN_FIXTURE_KEY=synthetic FIXTURE_TAG=${holderTag} sh -c "env -u HUMAN_FIXTURE_KEY FIXTURE_TAG=${middleTag} sh ${script} & wait" & wait`,
		},
	);
	const [holder, middle] = [(await untilTagged(holderTag))[0], (await untilTagged(middleTag))[0]];
	await untilTagged(leafTag);
	expect(rowOf(middle).ppid).toBe(holder);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const ledger = newHolderLedger();
	ledger.retired.add(retired);
	// The holder's SIGTERM returns once the process under it has moved to
	// another parent, as on a host where the holder exits at once.
	let moved = false;
	const kill = process.kill;
	const killSpy = spyOn(process, "kill").mockImplementation(((pid: number, signal?: NodeJS.Signals | number) => {
		const sent = kill.call(process, pid, signal);
		if (pid === holder && signal === "SIGTERM") {
			for (const deadline = Date.now() + 10_000; rowOf(middle).ppid === holder && Date.now() < deadline; );
			moved = rowOf(middle).ppid !== holder;
		}
		return sent;
	}) as typeof process.kill);

	const stop = await stopRetiredHolders(ledger).finally(() => killSpy.mockRestore());

	expect(moved).toBe(true);
	expect(stop.processes).toEqual([holder]);
	expect(running(middle)).toBe(true);
});

test("a child the stop read under a process of another omp's identity, outside omp's tree, keeps running after that process exits", async () => {
	const dir = root();
	const [retired, foreign, gate] = ["retired.token", "foreign.token", "gate"].map((name) => join(dir, name));
	expect(await Bun.spawn(["mkfifo", gate]).exited).toBe(0);
	const [holderTag, otherTag, childTag] = [fixtureTag(), fixtureTag(), fixtureTag()];
	// Outside omp's tree, a holder of the retired identity starts a process of
	// another omp's identity. That process starts a child that names no token
	// file and holds no key, and exits past its gate.
	spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: retired, HUMAN_FIXTURE_KEY: "synthetic", FIXTURE_TAG: holderTag },
		{
			script: `setsid -f sh -c 'env -u HUMAN_FIXTURE_KEY SECRETSD_SESSION_TOKEN_FILE=${foreign} FIXTURE_TAG=${otherTag} sh -c "env -u SECRETSD_SESSION_TOKEN_FILE FIXTURE_TAG=${childTag} sleep 300 & read -r go < ${gate}" & wait'`,
		},
	);
	// `setsid` carries the holder's tag too until it exits, so the holder is
	// found as the other process's parent.
	const [other, child] = [(await untilTagged(otherTag))[0], (await untilTagged(childTag))[0]];
	const holder = rowOf(other).ppid;
	expect([carries(holder, `FIXTURE_TAG=${holderTag}`), rowOf(child).ppid, descendantsOf(process.pid).includes(holder)]).toEqual([true, other, false]);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const ledger = newHolderLedger();
	ledger.retired.add(retired);
	// The holder's SIGTERM returns once the other process has exited and its
	// child has moved to another parent.
	let moved = false;
	const kill = process.kill;
	const killSpy = spyOn(process, "kill").mockImplementation(((pid: number, signal?: NodeJS.Signals | number) => {
		const sent = kill.call(process, pid, signal);
		if (pid === holder && signal === "SIGTERM") {
			writeFileSync(gate, "go\n");
			for (const deadline = Date.now() + 10_000; rowOf(child).ppid === other && Date.now() < deadline; );
			moved = rowOf(child).ppid !== other;
		}
		return sent;
	}) as typeof process.kill);

	const stop = await stopRetiredHolders(ledger).finally(() => killSpy.mockRestore());

	expect(moved).toBe(true);
	expect(stop.processes).toEqual([holder]);
	expect(running(child)).toBe(true);
});

test("a child of a holder under a process of another omp's identity keeps running when that process exits before the stop's first signal", async () => {
	const dir = root();
	const [retired, gate] = [join(dir, "retired.token"), join(dir, "gate")];
	expect(await Bun.spawn(["mkfifo", gate]).exited).toBe(0);
	const [holderTag, childTag] = [fixtureTag(), fixtureTag()];
	// A nested omp's process leads a group in which it starts a holder of the
	// retired identity, whose child holds no key; past its gate it exits.
	const leader = spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: join(dir, "nested.token") },
		{
			script: `env SECRETSD_SESSION_TOKEN_FILE=${retired} HUMAN_FIXTURE_KEY=synthetic FIXTURE_TAG=${holderTag} sh -c "env -u HUMAN_FIXTURE_KEY -u SECRETSD_SESSION_TOKEN_FILE FIXTURE_TAG=${childTag} sleep 300 & wait" & read -r go < ${gate}`,
		},
	);
	const [holder, child] = [(await untilTagged(holderTag))[0], (await untilTagged(childTag))[0]];
	expect([rowOf(holder).ppid, rowOf(child).ppid]).toEqual([leader.pid, holder]);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const ledger = newHolderLedger();
	ledger.retired.add(retired);
	// The leader exits when the stop first waits for the re-key, after its
	// first look and before any walk up from the holder.
	const latest = ledger.latest;
	let left = false;
	Object.defineProperty(ledger, "latest", {
		get: () => {
			if (!left) {
				writeFileSync(gate, "go\n");
				for (const deadline = Date.now() + 10_000; rowOf(holder).ppid === leader.pid && Date.now() < deadline; );
				left = rowOf(holder).ppid !== leader.pid;
			}
			return latest;
		},
	});
	// The holder's SIGTERM returns once its child has moved to another
	// parent, as on a host where the holder exits at once.
	let moved = false;
	const kill = process.kill;
	const killSpy = spyOn(process, "kill").mockImplementation(((pid: number, signal?: NodeJS.Signals | number) => {
		const sent = kill.call(process, pid, signal);
		if (pid === holder && signal === "SIGTERM") {
			for (const deadline = Date.now() + 10_000; rowOf(child).ppid === holder && Date.now() < deadline; );
			moved = rowOf(child).ppid !== holder;
		}
		return sent;
	}) as typeof process.kill);

	const stop = await stopRetiredHolders(ledger).finally(() => killSpy.mockRestore());

	expect([left, moved]).toEqual([true, true]);
	expect(stop.processes).toEqual([holder]);
	expect(running(child)).toBe(true);
});

test("a process that changes identity during any read the stop awaits before its signal keeps running", async () => {
	const dir = root();
	const [retired, foreign] = [join(dir, "retired.token"), join(dir, "foreign.token")];
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	// For each n, a group that holds no key leads, with two processes in it: a
	// holder, which the stop takes first, and a process that holds no key.
	// Past its gate the holder execs under another omp's identity, during the
	// nth read of /proc the stop awaits once it begins to signal, until a stop
	// signals the holder before that read.
	let changes = 0;
	for (let n = 0; ; n++) {
		const gate = join(dir, `gate-${n}`);
		expect(await Bun.spawn(["mkfifo", gate]).exited).toBe(0);
		const [holderTag, memberTag] = [fixtureTag(), fixtureTag()];
		spawnFixture(
			{ SECRETSD_SESSION_TOKEN_FILE: retired },
			{
				script: `env HUMAN_FIXTURE_KEY=synthetic FIXTURE_TAG=${holderTag} sh -c 'read -r go < ${gate}; exec env -u HUMAN_FIXTURE_KEY SECRETSD_SESSION_TOKEN_FILE=${foreign} sleep 300' & FIXTURE_TAG=${memberTag} sleep 300 & wait`,
			},
		);
		const [holder, member] = [(await untilTagged(holderTag))[0], (await untilTagged(memberTag))[0]];
		expect(await eventually(() => carries(holder, "HUMAN_FIXTURE_KEY=synthetic"))).toBe(true);
		const ledger = newHolderLedger();
		ledger.retired.add(retired);
		const latest = ledger.latest;
		let signalling = false;
		Object.defineProperty(ledger, "latest", {
			get: () => {
				signalling = true;
				return latest;
			},
		});
		let reads = 0;
		let sent = false;
		let changed = false;
		const kill = process.kill;
		const killSpy = spyOn(process, "kill").mockImplementation(((pid: number, signal?: NodeJS.Signals | number) => {
			sent ||= pid === holder;
			return kill.call(process, pid, signal);
		}) as typeof process.kill);
		const readFileOf = procfs.readFile;
		const fileSpy = spyOn(procfs, "readFile").mockImplementation((async (path: string, encoding: BufferEncoding) => {
			const text = await readFileOf(path, encoding);
			if (signalling && !sent && path.startsWith("/proc/") && reads++ === n) {
				expect(await Bun.spawn(["timeout", "10", "sh", "-c", 'printf "go\\n" > "$1"', "sh", gate]).exited).toBe(0);
				changed = await eventually(() => carries(holder, `SECRETSD_SESSION_TOKEN_FILE=${foreign}`));
			}
			return text;
		}) as typeof procfs.readFile);
		const stop = await stopRetiredHolders(ledger).finally(() => {
			fileSpy.mockRestore();
			killSpy.mockRestore();
		});
		expect(stop.processes).toContain(member);
		if (!changed) {
			// No nth read came before the holder's signal: unchanged, it stops.
			expect(stop.processes).toContain(holder);
			break;
		}
		changes++;
		expect([stop.processes.includes(holder), running(holder)]).toEqual([false, true]);
	}
	expect(changes).toBeGreaterThan(0);
});

/// A process in `stopOverTable`'s table: its parent, its initial
/// environment, which a test changes as the stop reads them, and the tick it
/// started at, if not the one its pid names; `hidden`, whether this uid may
/// not read its environment, as for a process that made itself non-dumpable;
/// `name`, the name its `stat` shows, if not `fixture`.
type TableProcess = { parent: number; env: string[]; start?: number; hidden?: boolean; name?: string };
/// Environments in a table: a holder of the retired identity `stopOverTable`
/// stops, a process of another omp's identity, and one that names no token
/// file and holds no key. An empty environment reads as no bytes, as while
/// a process execs.
const tableHolder = ["HUMAN_FIXTURE_KEY=synthetic", "SECRETSD_SESSION_TOKEN_FILE=/fixture/retired"];
const tableForeign = ["SECRETSD_SESSION_TOKEN_FILE=/fixture/foreign"];
const tablePlain = ["FIXTURE_PLAIN=present"];

/// Changes `pid`'s entry in `table`, if it has one.
function change(table: Map<number, TableProcess>, pid: number, to: Partial<TableProcess>) {
	const entry = table.get(pid);
	if (entry) Object.assign(entry, to);
}

/// Runs a stop of `/fixture/retired`, with HUMAN_FIXTURE_KEY its human-tier
/// name, over `table` in place of `/proc`. omp is this process, under pid 1;
/// each process runs in omp's group.
/// `beforeRead` runs before each read of `/proc/<pid>/<file>` (`sync` for
/// `readFileSync`), `beforeList` before each listing of `/proc`, and
/// `onSignal` for each signal, in place of the kernel. The pids are above
/// 2^22, the kernel's limit, so none names a real process.
async function stopOverTable(
	table: Map<number, TableProcess>,
	hooks: {
		beforeList?: () => void;
		beforeRead?: (pid: number, file: string, sync: boolean) => void;
		onSignal: (pid: number, signal: NodeJS.Signals | number | undefined) => void;
	},
): Promise<HolderStop> {
	const omp = process.pid;
	table.set(omp, { parent: 1, env: [] });
	const missing = () => Object.assign(new Error("no such process"), { code: "ENOENT" });
	const read = (path: string, sync: boolean) => {
		const match = /^\/proc\/(\d+)\/(.+)$/.exec(path);
		if (!match) return undefined;
		const [pid, file] = [Number(match[1]), match[2]];
		hooks.beforeRead?.(pid, file, sync);
		const entry = table.get(pid);
		if (!entry) throw missing();
		if (file === "stat") return `${pid} (${entry.name ?? "fixture"}) S ${entry.parent} ${omp} ${omp} ${Array(15).fill(0).join(" ")} ${entry.start ?? pid}`;
		if (file === "environ") {
			if (entry.hidden) throw Object.assign(new Error("permission denied"), { code: "EACCES" });
			return entry.env.join("\0");
		}
		if (file === "status") return `Uid:\t${process.getuid?.()}\n`;
		if (file === `task/${pid}/children`) return [...table].filter(([, child]) => child.parent === pid).map(([child]) => child).join(" ");
		throw new Error(`a read the table does not hold: ${path}`);
	};
	const readdirOf = procfs.readdir;
	const listSpy = spyOn(procfs, "readdir").mockImplementation((async (path: string) => {
		if (path === "/proc") {
			hooks.beforeList?.();
			return [...table.keys()].map(String);
		}
		const task = /^\/proc\/(\d+)\/task$/.exec(path);
		if (!task) return readdirOf(path);
		if (!table.has(Number(task[1]))) throw missing();
		return [task[1]];
	}) as typeof procfs.readdir);
	const readFileOf = procfs.readFile;
	const fileSpy = spyOn(procfs, "readFile").mockImplementation((async (path: string, encoding: BufferEncoding) =>
		read(path, false) ?? readFileOf(path, encoding)) as typeof procfs.readFile);
	const readFileSyncOf = fs.readFileSync;
	const syncSpy = spyOn(fs, "readFileSync").mockImplementation(((path: string, encoding: BufferEncoding) =>
		read(path, true) ?? readFileSyncOf(path, encoding)) as typeof fs.readFileSync);
	const stray: number[] = [];
	const killSpy = spyOn(process, "kill").mockImplementation(((pid: number, signal?: NodeJS.Signals | number) => {
		if (pid === omp || !table.has(pid)) {
			stray.push(pid);
			throw missing();
		}
		hooks.onSignal(pid, signal);
		return true;
	}) as typeof process.kill);
	try {
		humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
		const ledger = newHolderLedger();
		ledger.retired.add("/fixture/retired");
		const stop = await stopRetiredHolders(ledger);
		expect(stray).toEqual([]);
		return stop;
	} finally {
		killSpy.mockRestore();
		syncSpy.mockRestore();
		fileSpy.mockRestore();
		listSpy.mockRestore();
	}
}

test("a process the stop read under one it must not touch keeps running when a process the stop signals adopts it", async () => {
	// A holder runs under another omp's process, under a subreaper that holds a
	// key of the retired identity and survives SIGTERM. The holder's signal
	// ends it, and its child moves to the subreaper.
	const [subreaper, nested, holder, child, plain] = [17_001_001, 17_001_002, 17_001_003, 17_001_004, 17_001_005];
	const table = new Map<number, TableProcess>([
		[subreaper, { parent: process.pid, env: tableHolder }],
		[nested, { parent: subreaper, env: tableForeign }],
		[holder, { parent: nested, env: tableHolder }],
		[child, { parent: holder, env: tablePlain }],
		[plain, { parent: subreaper, env: tablePlain }],
	]);
	let [underHolder, underSubreaper] = [false, false];
	const stop = await stopOverTable(table, {
		beforeRead(pid, file) {
			if (pid !== child || file !== "stat") return;
			underHolder ||= table.get(child)?.parent === holder;
			underSubreaper ||= table.get(child)?.parent === subreaper;
		},
		onSignal(pid, signal) {
			if (pid === subreaper && signal === "SIGTERM") return;
			if (pid === holder) change(table, child, { parent: subreaper });
			table.delete(pid);
		},
	});
	expect([underHolder, underSubreaper]).toEqual([true, true]);
	expect(stop.processes).toContain(holder);
	expect(stop.processes).toContain(plain);
	expect(stop.processes).not.toContain(child);
	expect(table.has(child)).toBe(true);
});

test("a child of a process that changes identity at the stop's last read before its signal keeps running after that process exits", async () => {
	// The holder execs under another omp's identity just before its signal,
	// and exits at the stop's next read of another process; its child moves
	// to pid 1. The child of a second holder moves there too, at that
	// holder's signal.
	const [holder, other, child, plain] = [17_002_001, 17_002_002, 17_002_003, 17_002_004];
	const table = new Map<number, TableProcess>([
		[holder, { parent: process.pid, env: tableHolder }],
		[other, { parent: process.pid, env: tableHolder }],
		[child, { parent: holder, env: tablePlain }],
		[plain, { parent: other, env: tablePlain }],
	]);
	let [changed, exited] = [false, false];
	const stop = await stopOverTable(table, {
		beforeRead(pid, file, sync) {
			if (pid === holder && file === "environ" && sync) {
				change(table, holder, { env: tableForeign });
				changed = true;
			} else if (changed && !exited && pid !== holder) {
				exited = true;
				table.delete(holder);
				change(table, child, { parent: 1 });
			}
		},
		onSignal(pid) {
			if (pid === other) change(table, plain, { parent: 1 });
			table.delete(pid);
		},
	});
	expect([changed, exited]).toEqual([true, true]);
	expect(stop.processes).not.toContain(holder);
	expect(stop.processes).toContain(other);
	expect(stop.processes).toContain(plain);
	expect(stop.processes).not.toContain(child);
	expect(table.has(child)).toBe(true);
});

test("a child that a process of another omp's identity starts after it changes to the retired identity stops with it, and one it started before keeps running", async () => {
	// At the holder's SIGTERM, which it survives, the process of another omp's
	// identity under it execs under the retired identity with a key, survives
	// SIGTERM too, and starts a child that holds no key. A child it started
	// before holds no key either.
	const [holder, changing, plain, early, child] = [17_003_001, 17_003_002, 17_003_003, 17_003_004, 17_003_005];
	const table = new Map<number, TableProcess>([
		[holder, { parent: process.pid, env: tableHolder }],
		[changing, { parent: holder, env: tableForeign }],
		[plain, { parent: holder, env: tablePlain }],
		[early, { parent: changing, env: tablePlain }],
	]);
	let [readForeign, readRetired, changed] = [false, false, false];
	const stop = await stopOverTable(table, {
		beforeRead(pid, file) {
			if (pid !== changing || file !== "environ") return;
			if (changed) readRetired = true;
			else readForeign = true;
		},
		onSignal(pid, signal) {
			if (pid === holder && signal === "SIGTERM") {
				change(table, changing, { env: tableHolder });
				table.set(child, { parent: changing, env: tablePlain });
				changed = true;
				return;
			}
			if (pid === changing && signal === "SIGTERM") return;
			if (pid === changing) for (const orphan of [early, child]) change(table, orphan, { parent: 1 });
			table.delete(pid);
		},
	});
	expect([readForeign, readRetired, changed]).toEqual([true, true, true]);
	expect(stop.processes).toContain(holder);
	expect(stop.processes).toContain(changing);
	expect(stop.processes).toContain(plain);
	expect(stop.processes).toContain(child);
	expect(stop.processes).not.toContain(early);
	expect(table.has(early)).toBe(true);
});

test("a process read once as the stop returns is named in the notice, also when it changes identity and back while the stop awaits a read of it, and one that ended by then is not", async () => {
	const [holder, early, late, ended] = [17_004_001, 17_004_002, 17_004_003, 17_004_004];
	const table = new Map<number, TableProcess>([[holder, { parent: process.pid, env: tableHolder }]]);
	let now = Date.now();
	const clock = spyOn(Date, "now").mockImplementation(() => now);
	let lists = 0;
	let environReads = 0;
	let endedRead = false;
	try {
		const stop = await stopOverTable(table, {
			// The first look after the holder's signal finds a new process of the
			// retired identity outside omp's tree, once the grace has passed; the
			// extra look finds two others, which the stop then reads only once.
			beforeList() {
				lists++;
				if (lists === 2) {
					table.set(early, { parent: 1, env: tableHolder });
					now += 2_000;
				}
				if (lists === 3) {
					table.delete(early);
					table.set(late, { parent: 1, env: tableHolder });
					table.set(ended, { parent: 1, env: tableHolder });
				}
			},
			// After the two reads of the look that finds it, each read of the
			// second process's environment the stop awaits finds another omp's
			// identity, and the read of its start that follows finds the retired
			// one again. The third ends as the stop returns.
			beforeRead(pid, file, sync) {
				if (pid === ended && sync && file === "environ") {
					table.delete(ended);
					endedRead = true;
				}
				if (pid !== late || sync) return;
				if (file === "environ" && ++environReads > 2) change(table, late, { env: tableForeign });
				if (file === "stat" && environReads > 2) change(table, late, { env: tableHolder });
			},
			onSignal(pid) {
				table.delete(pid);
			},
		});
		expect([lists, environReads >= 2, endedRead]).toEqual([3, true, true]);
		expect(stop.processes).toEqual([holder]);
		expect(stop.unresolved).toEqual([late]);
	} finally {
		clock.mockRestore();
	}
});

test("a process read once as the stop returns is named if it ran under a process the stop ends or shows a holder's evidence, and not if it only names the retired token file", async () => {
	// A holder the kernel refuses to signal. As the SIGKILL grace passes, a
	// new process of the retired identity with a key keeps the stop for an
	// extra look. That look reads once each a child the holder starts, which
	// holds no key, and two new processes outside omp's tree: one with a key,
	// and one that only names the retired token file.
	const [holder, keyed, kid, plain, late] = [17_031_001, 17_031_002, 17_031_003, 17_031_004, 17_031_005];
	const table = new Map<number, TableProcess>([[holder, { parent: process.pid, env: tableHolder }]]);
	let now = Date.now();
	const clock = spyOn(Date, "now").mockImplementation(() => now);
	let lists = 0;
	try {
		const stop = await stopOverTable(table, {
			beforeList() {
				lists++;
				if (lists === 2 || lists === 3) now += 2_000;
				if (lists === 3) table.set(keyed, { parent: 1, env: tableHolder });
				if (lists === 4) {
					table.set(plain, { parent: 1, env: ["SECRETSD_SESSION_TOKEN_FILE=/fixture/retired"] });
					table.set(late, { parent: 1, env: tableHolder });
				}
			},
			beforeRead(pid, file) {
				if (pid === holder && file === `task/${holder}/children` && lists === 3 && !table.has(kid)) table.set(kid, { parent: holder, env: tablePlain });
			},
			onSignal(pid) {
				if (pid === holder) throw new Error("synthetic EPERM");
				endProcess(table, pid);
			},
		});
		expect(lists).toBe(4);
		expect(stop.processes).toEqual([keyed]);
		expect(stop.unresolved).toEqual([kid, late]);
	} finally {
		clock.mockRestore();
	}
});

/// Ends `pid` in `table` as the kernel does: what runs under it moves to
/// pid 1.
function endProcess(table: Map<number, TableProcess>, pid: number) {
	for (const entry of table.values()) if (entry.parent === pid) entry.parent = 1;
	table.delete(pid);
}

test("a process that leaves another omp's tree and changes to the retired identity stops with each child it starts after, and its child from before keeps running", async () => {
	// A holder survives SIGTERM. At it, the process of another omp's identity
	// under it exits, and the one under that moves to the holder, execs under
	// the retired identity with a key, survives SIGTERM too, and starts a
	// child that holds no key.
	const [holder, nested, changing, early, late] = [17_005_001, 17_005_002, 17_005_003, 17_005_004, 17_005_005];
	const table = new Map<number, TableProcess>([
		[holder, { parent: process.pid, env: tableHolder }],
		[nested, { parent: holder, env: tableForeign }],
		[changing, { parent: nested, env: tableForeign }],
		[early, { parent: changing, env: tablePlain }],
	]);
	let [moved, readMoved, readLate] = [false, false, false];
	const stop = await stopOverTable(table, {
		beforeRead(pid, file) {
			if (!moved) return;
			readMoved ||= pid === changing && file === "environ" && table.get(changing)?.parent === holder;
			readLate ||= pid === late && file === "stat" && table.get(late)?.parent === changing;
		},
		onSignal(pid, signal) {
			if (pid === holder && signal === "SIGTERM") {
				table.delete(nested);
				change(table, changing, { parent: holder, env: tableHolder });
				table.set(late, { parent: changing, env: tablePlain });
				moved = true;
				return;
			}
			if (pid === changing && signal === "SIGTERM") return;
			endProcess(table, pid);
		},
	});
	expect([moved, readMoved, readLate]).toEqual([true, true, true]);
	expect(stop.processes).toContain(changing);
	expect(stop.processes).toContain(late);
	expect(stop.processes).not.toContain(early);
	expect(table.has(early)).toBe(true);
});

test("a child that a stopping process starts after it changes back from another omp's identity stops with it", async () => {
	// A holder survives SIGTERM and execs under another omp's identity, which
	// the walk up from its child reads. At the child's signal it execs back
	// under the retired identity and starts another child.
	const [holder, child, late] = [17_006_001, 17_006_002, 17_006_003];
	const table = new Map<number, TableProcess>([
		[holder, { parent: process.pid, env: tableHolder }],
		[child, { parent: holder, env: tableHolder }],
	]);
	let [wentForeign, readForeign, wentBack, readLate] = [false, false, false, false];
	const stop = await stopOverTable(table, {
		beforeRead(pid, file) {
			readForeign ||= pid === holder && file === "environ" && wentForeign && !wentBack;
			readLate ||= pid === late && file === "stat" && table.get(late)?.parent === holder;
		},
		onSignal(pid, signal) {
			if (pid === holder && signal === "SIGTERM") {
				change(table, holder, { env: tableForeign });
				wentForeign = true;
				return;
			}
			if (pid === child) {
				change(table, holder, { env: tableHolder });
				table.set(late, { parent: holder, env: tablePlain });
				wentBack = true;
			}
			endProcess(table, pid);
		},
	});
	expect([wentForeign, readForeign, wentBack, readLate]).toEqual([true, true, true, true]);
	expect(stop.processes).toContain(child);
	expect(stop.processes).toContain(late);
});

test("a child that a process of another omp's identity starts after it execs without a token file stops with it", async () => {
	// At the holder's SIGTERM, which it survives, the process of another omp's
	// identity under it execs with a key and no token file, survives SIGTERM
	// too, and starts a child that holds no key.
	const [holder, changing, late] = [17_007_001, 17_007_002, 17_007_003];
	const table = new Map<number, TableProcess>([
		[holder, { parent: process.pid, env: tableHolder }],
		[changing, { parent: holder, env: tableForeign }],
	]);
	let [execd, readExecd] = [false, false];
	const stop = await stopOverTable(table, {
		beforeRead(pid, file) {
			readExecd ||= execd && pid === changing && file === "environ";
		},
		onSignal(pid, signal) {
			if (pid === holder && signal === "SIGTERM") {
				change(table, changing, { env: ["HUMAN_FIXTURE_KEY=synthetic"] });
				table.set(late, { parent: changing, env: tablePlain });
				execd = true;
				return;
			}
			if (pid === changing && signal === "SIGTERM") return;
			endProcess(table, pid);
		},
	});
	expect([execd, readExecd]).toEqual([true, true]);
	expect(stop.processes).toContain(changing);
	expect(stop.processes).toContain(late);
});

test("a read that names another omp's identity is not one of the two reads that take a process", async () => {
	// At the holder's SIGTERM, which it survives, the process of another omp's
	// identity under it execs under the retired identity with a key. The
	// first look reads it as it was; each later look lists /proc once.
	const [holder, changing] = [17_008_001, 17_008_002];
	const table = new Map<number, TableProcess>([
		[holder, { parent: process.pid, env: tableHolder }],
		[changing, { parent: holder, env: tableForeign }],
	]);
	let lists = 0;
	let signalledAt: number | undefined;
	const stop = await stopOverTable(table, {
		beforeList() {
			lists++;
		},
		onSignal(pid, signal) {
			if (pid === holder && signal === "SIGTERM") {
				change(table, changing, { env: tableHolder });
				return;
			}
			if (pid === changing) signalledAt ??= lists;
			table.delete(pid);
		},
	});
	expect(stop.processes).toContain(changing);
	// Read under the retired identity in the second and third lists' looks.
	expect(signalledAt).toBe(3);
});

test("a read of a pid that names another process by then is not recorded for the process the stop read before", async () => {
	// Just before the holder's signal, its pid names a new process of another
	// omp's identity, and its child moves to pid 1.
	const [holder, other, child] = [17_009_001, 17_009_002, 17_009_003];
	const table = new Map<number, TableProcess>([
		[holder, { parent: process.pid, env: tableHolder }],
		[other, { parent: process.pid, env: tableHolder }],
		[child, { parent: holder, env: tablePlain }],
	]);
	let [replaced, checked] = [false, false];
	const stop = await stopOverTable(table, {
		beforeRead(pid, file, sync) {
			if (pid !== holder || !sync) return;
			if (file === "environ" && !replaced) {
				table.set(holder, { parent: 1, env: tableForeign, start: holder + 10_000 });
				change(table, child, { parent: 1 });
				replaced = true;
			}
			checked ||= file === "stat" && replaced;
		},
		onSignal(pid) {
			table.delete(pid);
		},
	});
	expect([replaced, checked]).toEqual([true, true]);
	expect(stop.processes).not.toContain(holder);
	expect(stop.processes).toContain(other);
	expect(stop.processes).toContain(child);
});

test("a read with no bytes, as while a process execs, keeps its mark of another omp's identity for the child it started", async () => {
	// A holder survives SIGTERM. At it, the process of another omp's identity
	// under it starts a child that holds no key. The next read of that
	// process's environment returns no bytes, as while it execs again under
	// that identity, and the read of its start after shows the exec done. At
	// the next listing of /proc it exits.
	const [holder, other, child] = [17_011_001, 17_011_002, 17_011_003];
	const table = new Map<number, TableProcess>([
		[holder, { parent: process.pid, env: tableHolder }],
		[other, { parent: holder, env: tableForeign }],
	]);
	let [born, empty, done, exited] = [false, false, false, false];
	const stop = await stopOverTable(table, {
		beforeRead(pid, file, sync) {
			if (pid !== other || sync || !born) return;
			if (file === "environ" && !empty) {
				change(table, other, { env: [] });
				empty = true;
			} else if (file === "stat" && empty && !done) {
				change(table, other, { env: tableForeign });
				done = true;
			}
		},
		beforeList() {
			if (!done || exited) return;
			endProcess(table, other);
			exited = true;
		},
		onSignal(pid, signal) {
			if (pid === holder && signal === "SIGTERM") {
				table.set(child, { parent: other, env: tablePlain });
				born = true;
				return;
			}
			endProcess(table, pid);
		},
	});
	expect([born, empty, done, exited]).toEqual([true, true, true, true]);
	expect(stop.processes).not.toContain(child);
	expect(table.has(child)).toBe(true);
});

test.each([
	["another omp's identity, keeps running", false],
	["the retired identity, stops once read again", true],
] as const)("a holder whose environment reads no bytes just before its signal, as while it execs under %s", async (_identity, stops) => {
	// Just before the holder's signal, the read of its environment returns no
	// bytes, and the read of its start after shows the exec done.
	const holder = 17_012_001;
	const table = new Map<number, TableProcess>([[holder, { parent: process.pid, env: tableHolder }]]);
	let [empty, done] = [false, false];
	const stop = await stopOverTable(table, {
		beforeRead(pid, file, sync) {
			if (pid !== holder || !sync) return;
			if (file === "environ" && !empty) {
				change(table, holder, { env: [] });
				empty = true;
			} else if (file === "stat" && empty && !done) {
				change(table, holder, { env: stops ? tableHolder : tableForeign });
				done = true;
			}
		},
		onSignal(pid) {
			endProcess(table, pid);
		},
	});
	expect([empty, done]).toEqual([true, true]);
	expect(stop.processes.includes(holder)).toBe(stops);
	expect(stop.unresolved).toEqual([]);
});

test("a child listed under a holder whose pid names another process by then keeps running", async () => {
	// The holder survives SIGTERM. As the next look lists its children, its
	// pid names a new process under pid 1 that holds no key, with a child of
	// its own.
	const [holder, child] = [17_013_001, 17_013_002];
	const table = new Map<number, TableProcess>([[holder, { parent: process.pid, env: tableHolder }]]);
	let [term, replaced, readChild] = [false, false, false];
	const stop = await stopOverTable(table, {
		beforeRead(pid, file) {
			if (pid === holder && file === `task/${holder}/children` && term && !replaced) {
				table.set(holder, { parent: 1, env: tablePlain, start: holder + 10_000 });
				table.set(child, { parent: holder, env: tablePlain });
				replaced = true;
			}
			readChild ||= pid === child && file === "stat";
		},
		onSignal(pid, signal) {
			if (pid === holder && signal === "SIGTERM") {
				term = true;
				return;
			}
			endProcess(table, pid);
		},
	});
	expect([term, replaced, readChild]).toEqual([true, true, true]);
	expect(stop.processes).not.toContain(child);
	expect(table.has(child)).toBe(true);
});

test.each([
	["exits, stops with it", true],
	["still runs, keeps running", false],
] as const)("a child that a process changed out of another omp's identity starts after the process of that identity above it %s", async (_parent, exits) => {
	// A holder survives SIGTERM. At it, a process of another omp's identity
	// two levels under it execs under the retired identity with a key. That
	// process survives SIGTERM too; at it, its parent, of another omp's
	// identity, exits or not, and it starts a child that holds no key.
	const [holder, other, changing, early, late] = [17_014_001, 17_014_002, 17_014_003, 17_014_004, 17_014_005];
	const table = new Map<number, TableProcess>([
		[holder, { parent: process.pid, env: tableHolder }],
		[other, { parent: holder, env: tableForeign }],
		[changing, { parent: other, env: tableForeign }],
		[early, { parent: changing, env: tablePlain }],
	]);
	let [switched, born, readLate] = [false, false, false];
	const stop = await stopOverTable(table, {
		beforeRead(pid, file) {
			readLate ||= born && pid === late && file === "stat" && table.get(changing)?.parent === (exits ? 1 : other);
		},
		onSignal(pid, signal) {
			if (pid === holder && signal === "SIGTERM") {
				change(table, changing, { env: tableHolder });
				switched = true;
				return;
			}
			if (pid === changing && signal === "SIGTERM") {
				if (exits) endProcess(table, other);
				table.set(late, { parent: changing, env: tablePlain });
				born = true;
				return;
			}
			endProcess(table, pid);
		},
	});
	expect([switched, born, readLate]).toEqual([true, true, true]);
	expect(stop.processes).toContain(changing);
	expect(stop.processes).not.toContain(early);
	expect(table.has(early)).toBe(true);
	expect(stop.processes.includes(late)).toBe(exits);
});

test("a child whose parent's environment reads no bytes in the walk up, as while that parent execs under another omp's identity, keeps running", async () => {
	// A holder survives SIGTERM; its child holds no key. When the walk up
	// from the child first reads the holder's environment, the read returns
	// no bytes, as while the holder execs under another omp's identity, and
	// the read of its start after shows the exec done.
	const [holder, child] = [17_015_001, 17_015_002];
	const table = new Map<number, TableProcess>([
		[holder, { parent: process.pid, env: tableHolder }],
		[child, { parent: holder, env: tablePlain }],
	]);
	let [term, empty, done] = [false, false, false];
	const stop = await stopOverTable(table, {
		beforeRead(pid, file, sync) {
			if (pid !== holder || sync || !term) return;
			if (file === "environ" && !empty) {
				change(table, holder, { env: [] });
				empty = true;
			} else if (file === "stat" && empty && !done) {
				change(table, holder, { env: tableForeign });
				done = true;
			}
		},
		onSignal(pid, signal) {
			if (pid === holder && signal === "SIGTERM") {
				term = true;
				return;
			}
			endProcess(table, pid);
		},
	});
	expect([term, empty, done]).toEqual([true, true, true]);
	expect(stop.processes).toContain(holder);
	expect(stop.processes).not.toContain(child);
	expect(table.has(child)).toBe(true);
});

test.each([
	["keeps running once the subreaper exits", false],
	["stops when the subreaper exits as it adopts the process", true],
] as const)("a child that a stopping process starts after a subreaper of another omp's identity under a holder adopts it %s", async (_case, gone) => {
	// A holder survives SIGTERM. At it, a process of another omp's identity
	// under a subreaper of that identity, two levels under the holder, execs
	// under the retired identity with a key. That process survives SIGTERM
	// too; at it, its parent exits, the subreaper adopts it (and exits at
	// once, in the second case), and it starts a child that holds no key.
	// Otherwise the subreaper exits at the first listing of /proc after a
	// look read that child and the process's parent.
	const [holder, reaper, middle, changing, late] = [17_016_001, 17_016_002, 17_016_003, 17_016_004, 17_016_005];
	const table = new Map<number, TableProcess>([
		[holder, { parent: process.pid, env: tableHolder }],
		[reaper, { parent: holder, env: tableForeign }],
		[middle, { parent: reaper, env: tableForeign }],
		[changing, { parent: middle, env: tableForeign }],
	]);
	let [switched, born, readLate, readMove, exited] = [false, false, false, false, false];
	const stop = await stopOverTable(table, {
		beforeRead(pid, file, sync) {
			if (!born || sync) return;
			readLate ||= pid === late && file === "environ";
			readMove ||= readLate && pid === changing && file === "stat";
		},
		beforeList() {
			if (gone || !readMove || exited) return;
			endProcess(table, reaper);
			exited = true;
		},
		onSignal(pid, signal) {
			if (pid === holder && signal === "SIGTERM") {
				change(table, changing, { env: tableHolder });
				switched = true;
				return;
			}
			if (pid === changing && signal === "SIGTERM") {
				table.delete(middle);
				change(table, changing, { parent: reaper });
				if (gone) endProcess(table, reaper);
				table.set(late, { parent: changing, env: tablePlain });
				born = true;
				return;
			}
			endProcess(table, pid);
		},
	});
	expect([switched, born, readLate, readMove, exited]).toEqual([true, true, true, true, !gone]);
	expect(stop.processes).toContain(changing);
	expect(stop.processes.includes(late)).toBe(gone);
	expect(table.has(late)).toBe(!gone);
});

test("a child that a process changed out of another omp's identity starts after the process of that identity above it exits stops with it, also when the process exits as the stop first reads the child", async () => {
	// A holder survives SIGTERM. At it, a process of another omp's identity
	// under the holder's child of that identity execs under the retired
	// identity with a key. That process survives SIGTERM too; at it, its
	// parent exits, and it starts a child that holds no key. It exits when
	// the stop first reads that child's environment.
	const [holder, other, changing, late] = [17_017_001, 17_017_002, 17_017_003, 17_017_004];
	const table = new Map<number, TableProcess>([
		[holder, { parent: process.pid, env: tableHolder }],
		[other, { parent: holder, env: tableForeign }],
		[changing, { parent: other, env: tableForeign }],
	]);
	let [switched, born, exited] = [false, false, false];
	const stop = await stopOverTable(table, {
		beforeRead(pid, file) {
			if (pid !== late || file !== "environ" || exited) return;
			endProcess(table, changing);
			exited = true;
		},
		onSignal(pid, signal) {
			if (pid === holder && signal === "SIGTERM") {
				change(table, changing, { env: tableHolder });
				switched = true;
				return;
			}
			if (pid === changing && signal === "SIGTERM") {
				endProcess(table, other);
				table.set(late, { parent: changing, env: tablePlain });
				born = true;
				return;
			}
			endProcess(table, pid);
		},
	});
	expect([switched, born, exited]).toEqual([true, true, true]);
	expect(stop.processes).toContain(changing);
	expect(stop.processes).toContain(late);
});

test.each([
	["first read", "execs back under the retired identity, stops", 2, true],
	["second read", "execs back under the retired identity, stops", 3, true],
	["second read", "stays empty, is reported", 3, false],
] as const)("a process new in the listing of /proc whose %s returns no bytes, as while it execs, is read again in a later look: one that %s", async (_read, _case, at, back) => {
	// At the holder's signal it exits, and a process of the retired identity
	// with a key starts under pid 1, which only the listing of /proc shows.
	// One read of its environment returns no bytes: after the glance, the
	// first read it is checked by, or the second; in the first two cases
	// the read of its start after shows the exec done.
	const [holder, late] = [17_018_001, 17_018_002];
	const table = new Map<number, TableProcess>([[holder, { parent: process.pid, env: tableHolder }]]);
	let [reads, empty, restored] = [0, false, false];
	const stop = await stopOverTable(table, {
		beforeRead(pid, file, sync) {
			if (pid !== late || sync) return;
			if (file === "environ" && ++reads === at) {
				change(table, late, { env: [] });
				empty = true;
			} else if (file === "stat" && empty && back && !restored) {
				change(table, late, { env: tableHolder });
				restored = true;
			}
		},
		onSignal(pid) {
			endProcess(table, pid);
			if (pid === holder) table.set(late, { parent: 1, env: tableHolder });
		},
	});
	expect([empty, restored]).toEqual([true, back]);
	expect(stop.processes.includes(late)).toBe(back);
	expect(stop.unresolved).toEqual(back ? [] : [late]);
});

test.each([
	["execs under the retired identity, stops", true],
	["stays empty, keeps running", false],
] as const)("a process in omp's tree whose first read returns no bytes, as while it execs, is read again in the first look: one that %s", async (_case, back) => {
	// The first read of the holder's environment returns no bytes; in the
	// first case the read of its start after shows the exec done.
	const holder = 17_019_001;
	const table = new Map<number, TableProcess>([[holder, { parent: process.pid, env: tableHolder }]]);
	let [empty, restored] = [false, false];
	const stop = await stopOverTable(table, {
		beforeRead(pid, file, sync) {
			if (pid !== holder || sync) return;
			if (file === "environ" && !empty) {
				change(table, holder, { env: [] });
				empty = true;
			} else if (file === "stat" && empty && back && !restored) {
				change(table, holder, { env: tableHolder });
				restored = true;
			}
		},
		onSignal(pid) {
			endProcess(table, pid);
		},
	});
	expect([empty, restored]).toEqual([true, back]);
	expect(stop.processes.includes(holder)).toBe(back);
	expect(table.has(holder)).toBe(!back);
	expect(stop.unresolved).toEqual([]);
});

test.each([
	["after the walk down reads its row", "after"],
	["before the walk down reads its row", "before"],
] as const)("a holder whose parent exits as the walk down omp's tree reaches it, and which a subreaper in the tree adopts %s, stops", async (_case, when) => {
	// Under omp, a process that holds no key; under it, another; under that,
	// a holder of a key with no token file in its environment. When the
	// first look's walk down reads the holder's row, the middle process
	// exits, just after or just before the read, and the first adopts the
	// holder.
	const [reaper, middle, holder] = [17_020_001, 17_020_002, 17_020_003];
	const table = new Map<number, TableProcess>([
		[reaper, { parent: process.pid, env: tablePlain }],
		[middle, { parent: reaper, env: tablePlain }],
		[holder, { parent: middle, env: ["HUMAN_FIXTURE_KEY=synthetic"] }],
	]);
	let moved = false;
	const stop = await stopOverTable(table, {
		beforeRead(pid, file, sync) {
			if (pid !== holder || file !== "stat" || sync || moved) return;
			moved = true;
			const move = () => {
				table.delete(middle);
				change(table, holder, { parent: reaper });
			};
			if (when === "before") move();
			else queueMicrotask(move);
		},
		onSignal(pid) {
			endProcess(table, pid);
		},
	});
	expect(moved).toBe(true);
	expect(stop.processes).toContain(holder);
});

test.each([
	["a later process at its pid holds a key without a token file, keeps running", "reused", false],
	["the process execs with a key and no token file, keeps running", "same", false],
	["the process execs back under the retired identity, stops", "back", true],
] as const)("a process new in the listing of /proc whose first read checked to be its own returns no bytes counts by what a later checked read names: %s", async (_case, how, stops) => {
	// At the holder's signal it exits, and a process of the retired identity
	// with a key starts under pid 1, which only the listing of /proc shows.
	// When the stop reads its start after the glance, the process at its pid
	// has no bytes in its environment: a later process, in the first case,
	// or the same one, as while it execs. Once the read of its environment
	// that start checks returns no bytes, it shows a key without a token
	// file, or the retired identity again in the last case.
	const [holder, late] = [17_021_001, 17_021_002];
	const table = new Map<number, TableProcess>([[holder, { parent: process.pid, env: tableHolder }]]);
	let [reads, replaced, checked, shown] = [0, false, false, false];
	const stop = await stopOverTable(table, {
		beforeRead(pid, file, sync) {
			if (pid !== late || sync) return;
			if (file === "environ") checked ||= ++reads === 2;
			else if (file === "stat" && reads === 1 && !replaced) {
				change(table, late, { env: [], start: how === "reused" ? late + 1 : late });
				replaced = true;
			} else if (file === "stat" && checked && !shown) {
				change(table, late, { env: how === "back" ? tableHolder : ["HUMAN_FIXTURE_KEY=other"] });
				shown = true;
			}
		},
		onSignal(pid) {
			endProcess(table, pid);
			if (pid === holder) table.set(late, { parent: 1, env: tableHolder });
		},
	});
	expect([replaced, checked, shown]).toEqual([true, true, true]);
	expect(stop.processes.includes(late)).toBe(stops);
	expect(table.has(late)).toBe(!stops);
	expect(stop.unresolved).toEqual([]);
});

test.each([
	["the first look", "execs under the retired identity, stops", "first", "back"],
	["the first look", "execs under the retired identity 50 ms later, stops", "first", "slow"],
	["the first look", "stays empty, keeps running unnamed", "first", "empty"],
	["a later look", "execs under the retired identity, stops", "later", "back"],
	["a later look", "stays empty, keeps running unnamed", "later", "empty"],
	["a later look", "exits, is not waited for", "later", "exits"],
] as const)("a process outside omp's tree whose first read in %s returns no bytes, as while it execs, is read up to three times: one that %s", async (_look, _case, when, then) => {
	// A process of the retired identity with a key runs under pid 1, from
	// the start or once the holder's signal ends the holder. The first read
	// of its environment, before the stop reads its start, returns no bytes.
	// Just after, or 50 ms after, the exec is done or the process exits.
	const [holder, late] = [17_022_001, 17_022_002];
	const table = new Map<number, TableProcess>([[holder, { parent: process.pid, env: tableHolder }]]);
	if (when === "first") table.set(late, { parent: 1, env: tableHolder });
	let [reads, lists, done] = [0, 0, false];
	const stop = await stopOverTable(table, {
		beforeList() {
			lists++;
		},
		beforeRead(pid, file, sync) {
			if (pid !== late || sync || file !== "environ" || ++reads !== 1) return;
			change(table, late, { env: [] });
			const after = () => {
				if (then === "exits") endProcess(table, late);
				else change(table, late, { env: tableHolder });
				done = true;
			};
			if (then === "slow") setTimeout(after, 50);
			else if (then !== "empty") queueMicrotask(after);
		},
		onSignal(pid) {
			endProcess(table, pid);
			if (pid === holder && when === "later") table.set(late, { parent: 1, env: tableHolder });
		},
	});
	const stops = then === "back" || then === "slow";
	expect(done).toBe(then !== "empty");
	expect(stop.processes.includes(late)).toBe(stops);
	expect(table.has(late)).toBe(!stops && then !== "exits");
	expect(stop.unresolved).toEqual([]);
	// Three reads, each of which returns no bytes, and no more.
	if (then === "empty") expect(reads).toBe(3);
	// The first look's listing, the one that reads the process, and the one
	// that shows it gone, which ends the stop.
	if (then === "exits") expect(lists).toBe(3);
});

test.each([
	["keeps running while the subreaper runs", "stays"],
	["keeps running once the subreaper exits at the next listing of /proc", "exits"],
	["keeps running once the subreaper exits at the next listing of /proc, also when the process exits as the stop first reads the child", "both"],
	["keeps running once the subreaper exits at the next listing of /proc, also when it runs outside omp's tree, where no earlier read reaches it", "outside"],
	["stops when the subreaper exits before the child starts", "before"],
	["stops when the subreaper exits, and a process of another omp's identity takes its pid, as the stop reads the process's new parent", "reused"],
	["stops when the process exits as the stop first reads the child, and the subreaper exits, and a process of another omp's identity takes its pid, as the stop reads the process's last parent", "both reused"],
] as const)("a child that a stopping process starts after a subreaper of another omp's identity above a holder adopts it %s", async (_case, when) => {
	// Under omp, a subreaper of another omp's identity; under it, a holder
	// that survives SIGTERM; under that, a process of the other identity
	// and its child. In the fourth case the subreaper runs under pid 1, and
	// another process of its identity runs between it and the holder. At
	// the holder's signal, the child execs under the retired identity with
	// a key. It survives SIGTERM too; at it, its parent exits, the
	// subreaper adopts it, and it starts a child that holds no key. In the
	// third and last cases it exits when the stop first reads that child's
	// environment, and the subreaper adopts the child. The subreaper exits
	// at the first listing of /proc after that read, before the child
	// starts, or, in the last two cases, at the stop's first read of its
	// start after that read, when a new process of the other identity
	// takes its pid: under pid 1, or under the holder.
	const [reaper, holder, middle, changing, late, between] = [17_023_001, 17_023_002, 17_023_003, 17_023_004, 17_023_005, 17_023_006];
	const outside = when === "outside";
	const table = new Map<number, TableProcess>([
		[reaper, { parent: outside ? 1 : process.pid, env: tableForeign }],
		[holder, { parent: outside ? between : reaper, env: tableHolder }],
		[middle, { parent: holder, env: tableForeign }],
		[changing, { parent: middle, env: tableForeign }],
	]);
	if (outside) table.set(between, { parent: reaper, env: tableForeign });
	const atList = when === "exits" || when === "both" || outside;
	const reused = when === "reused" || when === "both reused";
	const adopts = when === "both" || when === "both reused";
	let [switched, born, readLate, exited] = [false, false, false, false];
	const stop = await stopOverTable(table, {
		beforeRead(pid, file, sync) {
			if (!born || sync) return;
			if (pid === late && file === "environ" && !readLate) {
				readLate = true;
				if (!adopts) return;
				table.delete(changing);
				change(table, late, { parent: reaper });
			} else if (reused && readLate && !exited && pid === reaper && file === "stat") {
				endProcess(table, reaper);
				table.set(reaper, { parent: when === "reused" ? 1 : holder, env: tableForeign, start: reaper + 1 });
				exited = true;
			}
		},
		beforeList() {
			if (!atList || !readLate || exited) return;
			endProcess(table, reaper);
			exited = true;
		},
		onSignal(pid, signal) {
			if (pid === holder && signal === "SIGTERM") {
				change(table, changing, { env: tableHolder });
				switched = true;
				return;
			}
			if (pid === changing && signal === "SIGTERM") {
				table.delete(middle);
				change(table, changing, { parent: reaper });
				if (when === "before") {
					endProcess(table, reaper);
					exited = true;
				}
				table.set(late, { parent: changing, env: tablePlain });
				born = true;
				return;
			}
			endProcess(table, pid);
		},
	});
	expect([switched, born, readLate, exited]).toEqual([true, true, true, when !== "stays"]);
	expect(stop.processes).toContain(changing);
	const stops = when === "before" || reused;
	expect(stop.processes.includes(late)).toBe(stops);
	expect(table.has(late)).toBe(!stops);
});

test("a process new in the listing of /proc as the grace ends, whose first read returns no bytes, is read again in the extra look, and the notice names it", async () => {
	// The first look after the holder's signal passes the grace, and its
	// listing shows a process of the retired identity outside omp's tree.
	// The first read of its environment returns no bytes, as while it
	// execs; the exec is done just after.
	const [holder, late] = [17_024_001, 17_024_002];
	const table = new Map<number, TableProcess>([[holder, { parent: process.pid, env: tableHolder }]]);
	let now = Date.now();
	const clock = spyOn(Date, "now").mockImplementation(() => now);
	let [lists, reads] = [0, 0];
	try {
		const stop = await stopOverTable(table, {
			beforeList() {
				if (++lists !== 2) return;
				table.set(late, { parent: 1, env: [] });
				now += 2_000;
			},
			beforeRead(pid, file, sync) {
				if (pid === late && !sync && file === "environ" && ++reads === 1) queueMicrotask(() => change(table, late, { env: tableHolder }));
			},
			onSignal(pid) {
				endProcess(table, pid);
			},
		});
		// The read in the extra look, and the read checked by the start.
		expect([lists, reads]).toEqual([3, 3]);
		expect(stop.processes).toEqual([holder]);
		expect(stop.unresolved).toEqual([late]);
	} finally {
		clock.mockRestore();
	}
});

test.each([
	["one whose glance names the retired token file, and the exec too, is named", tableHolder, tableHolder, undefined, true],
	["one whose glance has no bytes, and whose exec names the retired token file, is named", [], tableHolder, undefined, true],
	["one that execs under another omp's identity is not named", tableHolder, tableForeign, undefined, false],
	["one that stays empty is not named", tableHolder, [], undefined, false],
	["one whose pid a later process holds as the stop reads it is not named", tableHolder, tableHolder, "reused", false],
	["one whose pid names a process only between the stop's two reads of its start is not named", tableHolder, tableHolder, "between", false],
	["one whose read fails, as the stop reads it, without saying the process is gone or cannot be read is not named", tableHolder, tableHolder, "error", false],
] as const)("a process new in the extra look's listing of /proc whose last read there returns no bytes, as while it execs, is read as the stop returns: %s", async (_case, glanced, exec, race, named) => {
	// The first look after the holder's signal passes the grace with a
	// process read once, so an extra look follows. Its listing shows a new
	// process outside omp's tree. Its glance reads as `glanced`; each read
	// after that in the look returns no bytes, as while it execs, and the
	// exec is done just after. No listing follows the extra look. As the
	// stop returns it reads the start, the environment and the start again.
	const [holder, early, late] = [17_027_001, 17_027_002, 17_027_003];
	const table = new Map<number, TableProcess>([[holder, { parent: process.pid, env: tableHolder }]]);
	let now = Date.now();
	const clock = spyOn(Date, "now").mockImplementation(() => now);
	let [lists, reads] = [0, 0];
	try {
		const stop = await stopOverTable(table, {
			beforeList() {
				lists++;
				if (lists === 2) {
					table.set(early, { parent: 1, env: tableHolder });
					now += 2_000;
				}
				if (lists === 3) {
					table.delete(early);
					table.set(late, { parent: 1, env: [...glanced] });
				}
			},
			beforeRead(pid, file, sync) {
				if (pid !== late) return;
				if (sync) {
					if (race === "reused" && file === "environ") change(table, late, { start: late + 1 });
					if (race === "between" && file === "stat") table.delete(late);
					if (race === "error" && file === "stat") throw Object.assign(new Error("fixture read error"), { code: "EIO" });
					if (race === "between" && file === "environ") table.set(late, { parent: 1, env: [...exec] });
					return;
				}
				if (file !== "environ") return;
				if (++reads > 1) change(table, late, { env: [] });
				queueMicrotask(() => change(table, late, { env: [...exec] }));
			},
			onSignal(pid) {
				endProcess(table, pid);
			},
		});
		// A glance with no bytes is the look's only read of the process.
		expect([lists, reads]).toEqual([3, glanced.length === 0 ? 1 : 2]);
		expect(stop.processes).toEqual([holder]);
		expect(stop.unresolved).toEqual(named ? [late] : []);
		expect(table.has(late)).toBe(true);
	} finally {
		clock.mockRestore();
	}
});

test.each([
	["holds no key by its second read, keeps running, unnamed", "plain"],
	["holds a key by its second read, stops", "key"],
	["hides its environment by its second read, keeps running, and is reported", "hidden"],
] as const)("a process new in the listing of /proc whose first read names the retired token file, outside a stopping process, and which %s", async (_case, then) => {
	// After the holder's signal, the listing shows a process of the retired
	// identity under pid 1 that holds no key. Just before the stop's second
	// read of its environment (the third in all, after the glance), it
	// changes.
	const [holder, late] = [17_030_001, 17_030_002];
	const table = new Map<number, TableProcess>([[holder, { parent: process.pid, env: tableHolder }]]);
	let [lists, reads] = [0, 0];
	const stop = await stopOverTable(table, {
		beforeList() {
			if (++lists === 2) table.set(late, { parent: 1, env: ["SECRETSD_SESSION_TOKEN_FILE=/fixture/retired"] });
		},
		beforeRead(pid, file, sync) {
			if (pid !== late || sync || file !== "environ" || ++reads !== 3) return;
			if (then === "key") change(table, late, { env: tableHolder });
			if (then === "hidden") change(table, late, { hidden: true });
		},
		onSignal(pid) {
			endProcess(table, pid);
		},
	});
	expect(reads).toBeGreaterThanOrEqual(3);
	expect(stop.processes).toEqual(then === "key" ? [holder, late] : [holder]);
	expect(stop.unresolved).toEqual([]);
	expect(stop.hidden).toEqual(then === "hidden" ? [late] : []);
});

test.each([
	["names itself so from the start", false],
	["names itself so after the stop took it", true],
] as const)("one of omp's own helpers under a holder is never signalled, and a process under it that holds no key keeps running: a helper that %s", async (_case, late) => {
	// Under a holder runs a process with the holder's environment that is or
	// becomes `omp daemon`, just before the stop's synchronous read of its
	// `stat` before a signal; under that runs a process of the retired
	// identity that holds no key.
	const [holder, helper, child] = [17_032_001, 17_032_002, 17_032_003];
	const table = new Map<number, TableProcess>([
		[holder, { parent: process.pid, env: tableHolder }],
		[helper, { parent: holder, env: tableHolder, ...(late ? {} : { name: "omp daemon" }) }],
		[child, { parent: helper, env: ["SECRETSD_SESSION_TOKEN_FILE=/fixture/retired"] }],
	]);
	const stop = await stopOverTable(table, {
		beforeRead(pid, file, sync) {
			if (pid === helper && file === "stat" && sync) change(table, helper, { name: "omp daemon" });
		},
		onSignal(pid) {
			endProcess(table, pid);
		},
	});
	expect(stop.processes).toEqual([holder]);
	expect([table.has(helper), table.has(child)]).toEqual([true, true]);
	expect([stop.unresolved, stop.hidden]).toEqual([[], []]);
});

test.each([
	["names the retired token file", tableHolder],
	["names the token file of a session still in use", ["HUMAN_FIXTURE_KEY=synthetic", "SECRETSD_SESSION_TOKEN_FILE=/fixture/foreign"]],
] as const)("a holder under one of omp's helpers stops with what runs under it: a helper that %s", async (_case, env) => {
	// omp's daemon runs a holder of the retired identity, which runs a
	// process that holds no key. A helper keeps the stop only from what runs
	// under it up to a process the stop ends. The daemon keeps the
	// environment of the session that started it, which may still be in use.
	const [helper, holder, child] = [17_033_001, 17_033_002, 17_033_003];
	const table = new Map<number, TableProcess>([
		[helper, { parent: process.pid, env: [...env], name: "omp daemon" }],
		[holder, { parent: helper, env: tableHolder }],
		[child, { parent: holder, env: ["SECRETSD_SESSION_TOKEN_FILE=/fixture/retired"] }],
	]);
	const stop = await stopOverTable(table, {
		onSignal(pid) {
			endProcess(table, pid);
		},
	});
	expect(stop.processes).toEqual([holder, child]);
	expect(table.has(helper)).toBe(true);
	expect([stop.unresolved, stop.hidden]).toEqual([[], []]);
});

test("a child of a holder under a process of another omp's identity keeps running when that process exits between the first look and the stop's next read of the holder's parent", async () => {
	// The first look records the holder under the process of another omp's
	// identity, and the child under the holder. That process exits as the
	// walk down the holder lists its children again, so the holder runs under
	// pid 1 when the stop next reads its parent: only the first look's record
	// keeps the child from stopping with the holder.
	const [foreign, holder, child] = [17_028_001, 17_028_002, 17_028_003];
	const table = new Map<number, TableProcess>([
		[foreign, { parent: process.pid, env: tableForeign }],
		[holder, { parent: foreign, env: tableHolder }],
		[child, { parent: holder, env: ["SECRETSD_SESSION_TOKEN_FILE=/fixture/retired"] }],
	]);
	let lists = 0;
	const stop = await stopOverTable(table, {
		beforeRead(pid, file) {
			if (pid === holder && file === `task/${holder}/children` && ++lists === 2) endProcess(table, foreign);
		},
		onSignal(pid) {
			endProcess(table, pid);
		},
	});
	expect(lists).toBeGreaterThanOrEqual(2);
	expect(table.has(foreign)).toBe(false);
	expect(stop.processes).toEqual([holder]);
	expect(table.has(child)).toBe(true);
});

test("a process the stop ends whose own mark of another omp's identity, from the walk up from its child in the extra look past the SIGTERM grace, is stale by its SIGKILL is killed", async () => {
	// A holder's child without a key survives SIGTERM and starts a child of
	// its own. The SIGTERM grace passes while that child waits for its second
	// read, so an extra look follows. As the stop judges what that look
	// added, the walk up from the child reads the process under another
	// omp's identity, so the child keeps running; just after, the process
	// execs back under the retired identity. No look reads it again before
	// its SIGKILL.
	const [holder, middle, child] = [17_029_001, 17_029_002, 17_029_003];
	const named = ["SECRETSD_SESSION_TOKEN_FILE=/fixture/retired"];
	const table = new Map<number, TableProcess>([
		[holder, { parent: process.pid, env: tableHolder }],
		[middle, { parent: holder, env: named }],
	]);
	let now = Date.now();
	const clock = spyOn(Date, "now").mockImplementation(() => now);
	let [lists, flipped] = [0, false];
	const signals: Array<NodeJS.Signals | number | undefined> = [];
	try {
		const stop = await stopOverTable(table, {
			beforeList() {
				if (++lists === 3) now += 2_000;
			},
			beforeRead(pid, file, sync) {
				if (pid !== middle || file !== "environ" || sync || lists < 3 || flipped) return;
				change(table, middle, { env: tableForeign });
				flipped = true;
				queueMicrotask(() => change(table, middle, { env: named }));
			},
			onSignal(pid, signal) {
				if (pid === middle) {
					signals.push(signal);
					if (signal === "SIGTERM") {
						table.set(child, { parent: middle, env: named });
						return;
					}
				}
				endProcess(table, pid);
			},
		});
		expect(flipped).toBe(true);
		expect(signals).toEqual(["SIGTERM", "SIGKILL"]);
		expect(table.has(middle)).toBe(false);
		expect(stop.processes).toEqual([holder, middle]);
		expect(table.has(child)).toBe(true);
	} finally {
		clock.mockRestore();
	}
});

test("a child under a holder whose first read returns no bytes, as while it execs, is read again by pid and start after the holder exits, and stops for a key without a token file", async () => {
	// At its SIGTERM, which it survives, the holder starts a child. The
	// first read of the child's environment returns no bytes; just after,
	// the child shows a key without a token file, and the holder exits.
	const [holder, child] = [17_025_001, 17_025_002];
	const table = new Map<number, TableProcess>([[holder, { parent: process.pid, env: tableHolder }]]);
	let [born, empty, exited] = [false, false, false];
	const stop = await stopOverTable(table, {
		beforeRead(pid, file, sync) {
			if (pid !== child || sync || file !== "environ" || empty) return;
			change(table, child, { env: [] });
			empty = true;
			queueMicrotask(() => {
				change(table, child, { env: ["HUMAN_FIXTURE_KEY=synthetic"] });
				endProcess(table, holder);
				exited = true;
			});
		},
		onSignal(pid, signal) {
			if (pid === holder && signal === "SIGTERM") {
				table.set(child, { parent: holder, env: tableHolder });
				born = true;
				return;
			}
			endProcess(table, pid);
		},
	});
	expect([born, empty, exited]).toEqual([true, true, true]);
	expect(stop.processes).toContain(child);
	expect(table.has(child)).toBe(false);
});

test("a process new in the listing of /proc whose first read returns no bytes, which the next look finds under a holder, does not keep the stop looking", async () => {
	// A holder runs under a process of another omp's identity and survives
	// SIGTERM. The listing of the first look after that signal shows a child
	// of the holder that holds no key, whose first read returns no bytes,
	// as while it execs; the exec is done just after. The next look's walk
	// down the holder reads the child, and the holder exits at that look's
	// listing. The look after that reads the child again and leaves it, as
	// it runs under the process of the other identity; the stop then ends.
	const [other, holder, child] = [17_026_001, 17_026_002, 17_026_003];
	const table = new Map<number, TableProcess>([
		[other, { parent: process.pid, env: tableForeign }],
		[holder, { parent: other, env: tableHolder }],
	]);
	let [lists, empty] = [0, false];
	const stop = await stopOverTable(table, {
		beforeList() {
			lists++;
			if (lists === 2) table.set(child, { parent: holder, env: [] });
			if (lists === 3) endProcess(table, holder);
		},
		beforeRead(pid, file, sync) {
			if (pid !== child || sync || file !== "environ" || empty) return;
			empty = true;
			queueMicrotask(() => change(table, child, { env: tablePlain }));
		},
		onSignal(pid, signal) {
			if (pid !== holder || signal !== "SIGTERM") endProcess(table, pid);
		},
	});
	expect(empty).toBe(true);
	expect(stop.processes).toEqual([holder]);
	expect(table.has(child)).toBe(true);
	expect(stop.unresolved).toEqual([]);
	// The first look's listing, then one listing per look: the one that
	// shows the child, the one at which the holder exits, and the one of the
	// look that reads the child again, after which the stop ends.
	expect(lists).toBe(4);
});

test("the first look reads each process the walk down omp's tree or the listing of /proc shows", async () => {
	// Two processes start after the listing of /proc and before the walk
	// reaches their parents: under a holder, one of another omp's identity;
	// under a process that holds no key, one that holds a key without a
	// token file.
	const dir = root();
	const [foreignTag, keyTag] = [fixtureTag(), fixtureTag()];
	const ready = [join(dir, "holder"), join(dir, "plain")];
	const retired = join(dir, "retired.token");
	const holder = spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: retired, HUMAN_FIXTURE_KEY: "synthetic" },
		{
			script: `trap 'env SECRETSD_SESSION_TOKEN_FILE=${join(dir, "foreign.token")} FIXTURE_TAG=${foreignTag} sleep 300 &' USR1\n: > ${ready[0]}\nsleep 300 & while :; do wait; done`,
		},
	);
	const plain = spawnFixture(
		{},
		{ detached: false, script: `trap 'env HUMAN_FIXTURE_KEY=synthetic FIXTURE_TAG=${keyTag} sleep 300 &' USR1\n: > ${ready[1]}\nsleep 300 & while :; do wait; done` },
	);
	expect(await eventually(() => ready.every((file) => existsSync(file)))).toBe(true);
	const listed = Promise.withResolvers<void>();
	const readdirOf = procfs.readdir;
	let listings = 0;
	let started: number[] = [];
	let listedPids: string[] = [];
	const spy = spyOn(procfs, "readdir").mockImplementation((async (path: string) => {
		if (path === `/proc/${holder.pid}/task` || path === `/proc/${plain.pid}/task`) await listed.promise;
		const entries = await readdirOf(path);
		if (path === "/proc" && listings++ === 0) {
			process.kill(holder.pid, "SIGUSR1");
			process.kill(plain.pid, "SIGUSR1");
			started = [...(await untilTagged(foreignTag)), ...(await untilTagged(keyTag))];
			listedPids = entries;
			listed.resolve();
		}
		return entries;
	}) as typeof procfs.readdir);
	try {
		humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
		const ledger = newHolderLedger();
		ledger.retired.add(retired);
		const stop = await stopRetiredHolders(ledger);
		const [foreign, keyHolder] = started;
		expect(started.filter((pid) => listedPids.includes(String(pid)))).toEqual([]);
		expect(stop.processes).toContain(keyHolder);
		expect(running(keyHolder)).toBe(false);
		expect(stop.processes).not.toContain(foreign);
		expect(running(foreign)).toBe(true);
		expect(running(holder.pid)).toBe(false);
	} finally {
		listed.resolve();
		spy.mockRestore();
	}
});

test("the first re-key waits for the list owner session start began", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	const seed = Promise.withResolvers<ReadonlySet<string>>();
	humanTierGate.humanKeys = () => seed.promise;
	const owner = await mountSession("session-a");
	// The list at the re-key names no key; the one session start began does.
	humanTierGate.humanKeys = async () => new Set<string>();
	const server = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: currentAnchor().state.tokenFile, HUMAN_FIXTURE_KEY: "synthetic" });
	await childOf(server.pid);
	const switched = switchWithNotes(owner.handlers, "new", "session-b");
	// A negative check, so a bounded wait: longer than a stop that did not wait
	// for the list takes, shorter than the list's limit.
	expect(await Promise.race([switched.then(() => "returned"), Bun.sleep(2_000).then(() => "waiting")])).toBe("waiting");
	seed.resolve(new Set(["HUMAN_FIXTURE_KEY"]));
	await switched;
	expect(await ended(server)).toBe(true);
});

test("a notice names only the signals the kernel accepted", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const owner = await mountSession("session-a");
	const server = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: currentAnchor().state.tokenFile, HUMAN_FIXTURE_KEY: "synthetic" }, { script: "exec sleep 300" });
	const kill = process.kill;
	const denied: string[] = [];
	process.kill = ((pid: number, signal?: NodeJS.Signals | number) => {
		if (Math.abs(pid) === server.pid) {
			denied.push(String(signal));
			throw new Error("synthetic EPERM");
		}
		return kill.call(process, pid, signal);
	}) as typeof process.kill;
	let notes: string[];
	try {
		notes = await switchWithNotes(owner.handlers, "new", "session-b");
	} finally {
		process.kill = kill;
	}
	expect(denied).toEqual(["SIGTERM", "SIGKILL"]);
	expect(running(server.pid)).toBe(true);
	expect(notes).toEqual([
		`secretsd: pid ${server.pid} still runs and may still hold the previous session's keys. An MCP server that omp starts again under this session needs this session's own grant for each such key.`,
	]);
});

test("a notice says only that each process the stop signalled has ended: it cannot see a holder outside omp's tree that hides its environment", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const owner = await mountSession("session-a");
	const retired = currentAnchor().state.tokenFile;
	const server = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: retired, HUMAN_FIXTURE_KEY: "synthetic" }, { script: "exec sleep 300" });
	// A holder of the same identity that left omp's tree and hides its
	// environment, so its token file too.
	const pidFile = join(root(), "outside");
	const launcher = spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: retired, HUMAN_FIXTURE_KEY: "synthetic" },
		{ script: `setsid sh -c 'echo "$$" > ${pidFile}; exec ${HIDE}' &` },
	);
	expect(await ended(launcher)).toBe(true);
	expect(await eventually(() => existsSync(pidFile) && readFileSync(pidFile, "utf8").trim() !== "")).toBe(true);
	const outside = Number(readFileSync(pidFile, "utf8"));
	try {
		expect(await eventually(() => hides(outside))).toBe(true);
		expect(descendantsOf(process.pid)).not.toContain(outside);

		const notes = await switchWithNotes(owner.handlers, "new", "session-b");

		expect(await ended(server)).toBe(true);
		expect(notes).toEqual([
			`secretsd: signalled pid ${server.pid}: processes that may hold human-tier keys the previous session's grants released, the processes under them, and the processes of their MCP servers' groups; each process it signalled has ended. An MCP server that omp starts again under this session needs this session's own grant for each such key.`,
		]);
	} finally {
		try {
			process.kill(outside, "SIGKILL");
		} catch {
			// Already gone.
		}
	}
});

test("a daemon of a holder, reparented out of omp's tree, stops by its token file", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const owner = await mountSession("session-a");
	const tag = fixtureTag();
	const launcher = spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: currentAnchor().state.tokenFile, HUMAN_FIXTURE_KEY: "synthetic", FIXTURE_TAG: tag },
		{ script: `setsid sh -c "exec sleep 300" &` },
	);
	expect(await ended(launcher)).toBe(true);
	const [daemon] = await untilTagged(tag);
	expect(rowOf(daemon).ppid).not.toBe(process.pid);

	await switchWithNotes(owner.handlers, "new", "session-b");

	expect(tagged(tag)).toEqual([]);
});

test("without /proc/<pid>/task/<tid>/children the re-key warns and stops nothing", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const owner = await mountSession("session-a");
	const server = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: currentAnchor().state.tokenFile, HUMAN_FIXTURE_KEY: "synthetic" });
	const exists = fs.existsSync;
	const hidden = `/proc/${process.pid}/task/${process.pid}/children`;
	const spy = spyOn(fs, "existsSync").mockImplementation((path) => String(path) !== hidden && exists(path));
	let notes: string[];
	try {
		notes = await switchWithNotes(owner.handlers, "new", "session-b");
	} finally {
		spy.mockRestore();
	}
	expect(running(server.pid)).toBe(true);
	expect(notes).toEqual([
		"secretsd: could not look for processes that still hold keys the previous session's grants released (Error: this kernel has no /proc/<pid>/task/<tid>/children, which the stop needs to find omp's processes); an MCP server that session started may still answer from them",
	]);
});

test("a `secrets list` past its limit ends with each process under it", async () => {
	const bin = root();
	const tag = fixtureTag();
	const command = join(bin, "secrets");
	// The stub's child holds the output pipes; killing only the stub leaves them open.
	writeFileSync(command, `#!/bin/sh\nFIXTURE_TAG=${tag} sleep 120 &\nwait\n`);
	chmodSync(command, 0o700);
	const path = process.env.PATH;
	process.env.PATH = `${bin}:/usr/bin:/bin`;
	holderTimeouts.listMs = 500;
	try {
		const listing = defaultHumanTierGate.humanKeys();
		await untilTagged(tag);
		expect(await listing).toEqual({ error: "Error: secrets list did not finish within 500 ms" });
		expect(await eventually(() => tagged(tag).length === 0)).toBe(true);
	} finally {
		process.env.PATH = path;
		holderTimeouts.listMs = 5_000;
	}
});

test("a holder that ignores SIGTERM is killed", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const owner = await mountSession("root-session");
	// When its child ends first, `wait` returns, so it waits again: only its
	// own signal ends it, whichever of the two the stop signals first.
	const server = spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: currentAnchor().state.tokenFile, HUMAN_FIXTURE_KEY: "synthetic" },
		{ script: "trap '' TERM; sleep 300 & wait; exec sleep 300" },
	);
	const serverChild = await childOf(server.pid);

	await switchWithNotes(owner.handlers, "new", "root-session-2");

	expect(await ended(server)).toBe(true);
	expect(server.signalCode).toBe("SIGKILL");
	expect(running(serverChild)).toBe(false);
});

test("when `secrets list` fails and no list named a key, only this omp's processes of a retired identity stop", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	humanTierGate.humanKeys = async () => ({ error: "sops: cannot decrypt secrets.env" });
	const owner = await mountSession("root-session");
	const retired = currentAnchor().state.tokenFile;
	// With no child, nothing but its own signal ends it.
	const keyless = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: retired }, { script: "exec sleep 300" });
	const otherIdentity = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: `${retired}.other`, HUMAN_FIXTURE_KEY: "synthetic" });
	// A process of the retired identity outside omp's tree: its parent exited.
	const tag = fixtureTag();
	const launcher = spawnFixture(
		{ SECRETSD_SESSION_TOKEN_FILE: retired, FIXTURE_TAG: tag },
		{ script: `setsid sh -c "exec sleep 300" &` },
	);
	expect(await ended(launcher)).toBe(true);
	const [orphan] = await untilTagged(tag);

	const notes = await switchWithNotes(owner.handlers, "new", "root-session-2");

	expect(await ended(keyless)).toBe(true);
	expect(running(otherIdentity.pid)).toBe(true);
	expect(running(orphan)).toBe(true);
	expect(notes).toHaveLength(2);
	expect(notes[0]).toContain("sops: cannot decrypt secrets.env");
	expect(notes[1]).toContain(`pid ${keyless.pid}`);
	expect(notes.join("\n")).not.toContain(`${orphan}`);
});

test("a subagent's session change stops nothing", async () => {
	setup();
	fakeBroker(process.env.SECRETSD_SOCK as string);
	humanTierGate.humanKeys = async () => new Set(["HUMAN_FIXTURE_KEY"]);
	const owner = await mountSession("root-session");
	const subagent = await mountSession("subagent-session");
	const server = spawnFixture({ SECRETSD_SESSION_TOKEN_FILE: currentAnchor().state.tokenFile, HUMAN_FIXTURE_KEY: "synthetic" });

	await switchWithNotes(subagent.handlers, "new", "subagent-session-2");
	expect(running(server.pid)).toBe(true);
	expect(getAnchor()?.ownerSessionId).toBe("root-session");

	// The same fixture is a holder: the owner's re-key ends it.
	await switchWithNotes(owner.handlers, "new", "root-session-2");
	expect(await ended(server)).toBe(true);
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
	const { registrationName, state: { token } } = currentAnchor();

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
		`REGISTER\ttoken=${token}\tsession=${registrationName}\tpid=${process.pid}`,
		`REGISTER\ttoken=${token}\tsession=${registrationName}\tpid=${process.pid}`,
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
	const original = currentAnchor();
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
	const replacement = currentAnchor();
	expect(replacement.ownerSessionId).toBe("root-session");
	expect(replacement.registrationName).not.toBe(original.registrationName);
	const registerFrames = redactFrames(broker.received.filter((line) => line.startsWith("REGISTER\t")));
	expect(registerFrames).toEqual([
		`REGISTER\ttoken=<TOKEN>\tsession=${original.registrationName}\tpid=${process.pid}`,
		`REGISTER\ttoken=<TOKEN>\tsession=${replacement.registrationName}\tpid=${process.pid}`,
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
	const anchorDuringRegistration = currentAnchor();
	await handlers.session_shutdown(undefined, undefined);
	expect(getAnchor()).toBeUndefined();

	// Now let the delayed REGISTER response arrive, after retirement.
	broker.release();
	await startPromise;

	// The daemon believes it registered this token; nobody here does. The
	// compensating UNREGISTER tells it so, and `registered` is never flipped
	// true for an anchor that no longer exists.
	expect(anchorDuringRegistration.registered).toBe(false);
	expect(broker.received.filter((line) => line.startsWith("REGISTER\t"))).toHaveLength(1);
	expect(broker.received.filter((line) => line.startsWith("UNREGISTER\t"))).toEqual([
		`UNREGISTER\tsession=${anchorDuringRegistration.registrationName}`,
	]);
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

	// Re-key: a /new-style id change mints a fresh token; the environment
	// must follow it, or later MCP spawns would present a retired token.
	await owner.handlers.session_info_changed(undefined, {
		sessionManager: { getSessionId: () => "root-session-2" },
	});
	const tokenFile = currentAnchor().state.tokenFile;
	expect(process.env.SECRETSD_SESSION_TOKEN_FILE).toBe(tokenFile);
	expect(basename(tokenFile)).toMatch(/^root-session-2_[a-f0-9]{16}\.token$/);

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

test("the default gate reads `secrets get --no-request`, `secrets list` and `agent-secrets identity --source` from PATH", async () => {
	const bin = root();
	const write = (name: string, body: string) => {
		const path = join(bin, name);
		writeFileSync(path, `#!/bin/sh\n${body}\n`);
		chmodSync(path, 0o755);
	};
	write(
		"secrets",
		[
			'if [ "$#" = 1 ] && [ "$1" = list ]; then',
			'  [ -z "$LIST_SLEEP" ] || exec sleep "$LIST_SLEEP"',
			"  [ -z \"$LIST_EXIT\" ] || { echo 'secrets: sops could not decrypt secrets.env' >&2; exit \"$LIST_EXIT\"; }",
			"  echo 'AGENT_KEY  (agent tier: dotfiles)'",
			"  echo 'HUMAN_KEY  (human tier: dotfiles)'",
			"  echo 'BOTH_KEY  (human tier: dotfiles; ALSO agent tier -- ambiguous, reads refuse)'",
			"  exit 0",
			"fi",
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
		expect(await defaultHumanTierGate.humanKeys()).toEqual(new Set(["HUMAN_KEY", "BOTH_KEY"]));
		// A list that hangs gives up in time for a re-key to finish.
		holderTimeouts.listMs = 200;
		process.env.LIST_SLEEP = "30";
		const began = Date.now();
		expect(await defaultHumanTierGate.humanKeys()).toEqual({ error: "Error: secrets list did not finish within 200 ms" });
		expect(Date.now() - began).toBeLessThan(5_000);
		delete process.env.LIST_SLEEP;
		process.env.LIST_EXIT = "3";
		expect(await defaultHumanTierGate.humanKeys()).toEqual({ error: "secrets: sops could not decrypt secrets.env" });
		expect(await defaultHumanTierGate.brokerIdentity()).toBe(true);
		process.env.IDENTITY_EXIT = "1";
		expect(await defaultHumanTierGate.brokerIdentity()).toBe(false);
		process.env.PATH = "/nonexistent";
		expect(await defaultHumanTierGate.brokerIdentity()).toBe(false);
		expect("error" in (await defaultHumanTierGate.status("HUMAN_KEY"))).toBe(true);
		expect("error" in (await defaultHumanTierGate.humanKeys())).toBe(true);
	} finally {
		process.env.PATH = originalPath;
		holderTimeouts.listMs = 5_000;
		delete process.env.IDENTITY_EXIT;
		delete process.env.LIST_EXIT;
		delete process.env.LIST_SLEEP;
	}
});

// The functions tests here spy on, as this file found them.
const unspied = [fs.readFileSync, fs.existsSync, procfs.readFile, procfs.readdir, process.kill];

// Ends with its spies in place, as a test bun ends at its timeout does.
test("a test that ends while it holds spies", () => {
	spyOn(fs, "readFileSync");
	spyOn(fs, "existsSync");
	spyOn(procfs, "readFile");
	spyOn(procfs, "readdir");
	spyOn(process, "kill");
});

test("the test after one that ended while it held spies finds the real functions", () => {
	const current = [fs.readFileSync, fs.existsSync, procfs.readFile, procfs.readdir, process.kill];
	expect(current.map((value, index) => value === unspied[index])).toEqual([true, true, true, true, true]);
});
