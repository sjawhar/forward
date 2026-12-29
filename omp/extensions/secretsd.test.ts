import { afterEach, beforeEach, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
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
	humanTierGate,
	setAnchor,
	type SharedAnchor,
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
const ownerProcesses: Bun.Subprocess<"pipe", "pipe", "inherit">[] = [];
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

afterEach(async () => {
	for (const owner of ownerProcesses.splice(0)) {
		if (owner.exitCode === null && !owner.signalCode) owner.kill("SIGKILL");
		await owner.exited;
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

/// Polls until `predicate` is true or one second passes, for asserting on a
/// frame that arrives asynchronously over the fake broker's socket.
async function eventually(predicate: () => boolean): Promise<boolean> {
	const deadline = Date.now() + 1_000;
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

// Model exact-name replacement and removal. The native probes check ancestry.
function fakeRegistry() {
	const registrations = new Map<string, string>();
	let instance = 1;
	return {
		restart() {
			registrations.clear();
			instance++;
		},
		respond(line: string): string {
			if (line === HELLO) return `OK\tversion=${PROTOCOL_VERSION} instance=registry-${instance}\n`;
			const [op, ...fields] = line.split("\t");
			const { session, token } = Object.fromEntries(fields.map((field) => field.split("=")));
			switch (op) {
				case "REGISTER":
					if (registrations.get(session) !== token && [...registrations.values()].includes(token)) {
						return "ERR\tBAD_REQUEST\ttoken already bound to another session\n";
					}
					registrations.set(session, token);
					return "OK\n";
				case "UNREGISTER":
					registrations.delete(session);
					return "OK\n";
				case "REQUEST":
					return [...registrations.values()].includes(token)
						? "ERR\tNOT_HUMAN_KEY\tfixture is agent tier\n"
						: "ERR\tUNKNOWN_TOKEN\tunknown session token\n";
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

test("T6 a same-process restart retries retirement before registering the replacement", async () => {
	const { runtimeDir, socketPath } = setup();
	const registry = fakeRegistry();
	let stallHandshake = false;
	const broker = fakeBroker(socketPath, (line) => {
		if (stallHandshake && line === HELLO) return;
		return registry.respond(line);
	});
	const owner = await mountSession("shared-session");
	const original = currentAnchor();
	expect(await tokenStatus(original)).toBe("NOT_HUMAN_KEY");

	stallHandshake = true;
	await owner.handlers.session_shutdown(undefined, undefined);
	stallHandshake = false;
	expect(getAnchor()).toBeUndefined();
	expect(existsSync(original.state.tokenFile)).toBe(false);
	expect(await tokenStatus(original)).toBe("NOT_HUMAN_KEY");

	const beforeRestart = broker.received.length;
	await mountSession("shared-session");
	const replacement = currentAnchor();
	expect(await tokenStatus(original)).toBe("UNKNOWN_TOKEN");
	expect(await tokenStatus(replacement)).toBe("NOT_HUMAN_KEY");
	const commands = redactFrames(broker.received.slice(beforeRestart).filter((line) => /^(UN)?REGISTER\t/.test(line)));
	expect(commands).toEqual([
		`UNREGISTER\tsession=${original.registrationName}`,
		`REGISTER\ttoken=<TOKEN>\tsession=${replacement.registrationName}\tpid=${process.pid}`,
	]);
	const recordDir = join(runtimeDir, "secretsd-omp");
	const records = readdirSync(recordDir);
	expect(records).toHaveLength(1);
	expect(records[0]?.endsWith(`-${replacement.registrationName}.retire`)).toBe(true);
	const recordFile = join(recordDir, records[0]);
	expect(statSync(recordDir).mode & 0o777).toBe(0o700);
	expect(statSync(recordFile).mode & 0o777).toBe(0o600);
	expect(readFileSync(recordFile, "utf8") === replacement.state.tokenFile).toBe(true);
});

test("T7 registering after a killed owner retires its token file and registration", async () => {
	const { socketPath } = setup();
	const registry = fakeRegistry();
	const broker = fakeBroker(socketPath, registry.respond);
	const client = new BrokerClient(socketPath);
	const dead = await spawnOwner();
	expect(dead.registered).toBe(true);
	expect(await tokenStatus({ broker: client, state: dead.state })).toBe("NOT_HUMAN_KEY");
	dead.child.kill("SIGKILL");
	await dead.child.exited;
	expect(dead.child.signalCode).toBe("SIGKILL");
	expect(existsSync(dead.state.tokenFile)).toBe(true);

	const beforeRecovery = broker.received.length;
	await mountSession("shared-session");
	const replacement = currentAnchor();
	expect(existsSync(dead.state.tokenFile)).toBe(false);
	expect(await tokenStatus({ broker: client, state: dead.state })).toBe("UNKNOWN_TOKEN");
	expect(await tokenStatus(replacement)).toBe("NOT_HUMAN_KEY");
	const commands = redactFrames(broker.received.slice(beforeRecovery).filter((line) => /^(UN)?REGISTER\t/.test(line)));
	expect(commands).toEqual([
		`UNREGISTER\tsession=${dead.registrationName}`,
		`REGISTER\ttoken=<TOKEN>\tsession=${replacement.registrationName}\tpid=${process.pid}`,
	]);
});

test("T8 stalled recovery defers retirement until the next registration attempt", async () => {
	const { socketPath } = setup();
	const registry = fakeRegistry();
	let stalledName: string | undefined;
	const broker = fakeBroker(socketPath, (line) => {
		if (line === `UNREGISTER\tsession=${stalledName}`) return;
		return registry.respond(line);
	});
	const first = await mountSession("shared-session");
	const original = currentAnchor();
	stalledName = original.registrationName;
	await first.handlers.session_shutdown(undefined, undefined);

	const beforeRecovery = broker.received.length;
	const started = performance.now();
	const second = await mountSession("shared-session");
	const elapsed = performance.now() - started;
	const replacement = currentAnchor();
	const commands = redactFrames(broker.received.slice(beforeRecovery).filter((line) => /^(UN)?REGISTER\t/.test(line)));
	expect(commands).toEqual([
		`UNREGISTER\tsession=${original.registrationName}`,
		`REGISTER\ttoken=<TOKEN>\tsession=${replacement.registrationName}\tpid=${process.pid}`,
	]);
	expect(elapsed).toBeLessThan(1_500);
	expect(await tokenStatus(original)).toBe("NOT_HUMAN_KEY");
	expect(await tokenStatus(replacement)).toBe("NOT_HUMAN_KEY");

	stalledName = undefined;
	await switchSession(second.handlers, "other-session");
	expect(await tokenStatus(original)).toBe("UNKNOWN_TOKEN");
	expect(await tokenStatus(currentAnchor())).toBe("NOT_HUMAN_KEY");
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
