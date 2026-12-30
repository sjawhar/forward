# secretsd

A session-scoped secrets broker. Holds hardware-gated secrets in memory and
scopes them to the workflow of an agent session a human explicitly approved,
for that session's lifetime.

## What problem this solves

AI coding agents need API keys. Most keys should be available unattended
(that's the "agent tier", handled entirely by sops + a disk-resident age key —
`secretsd` is not involved). A small set of sensitive keys should require a
human to be present *when access is first granted*. `secretsd` is the piece
that makes "present at grant time" workable without interrupting a 90-minute
work session: one YubiKey touch grants one key to one session, and it stays
granted until that session ends.

Design rationale, threat model, and accepted residual risks:
[`docs/design.md`](../../docs/design.md). **Read it before changing behavior** — most
of the non-obvious choices are load-bearing responses to a specific threat
model, and several "obvious improvements" were already tried and rejected.

## Architecture

```
client (secrets shim / opencode plugin)
   │  line protocol over <runtime>/secretsd.sock (0600)
   ▼
secretsd ── grants: (scope, key) → SecretBytes, memory only
   │        scope = verified registration ID | terminal instance (tty, boot-id) | omp process (`AUTHORIZE` only)
   └──► sops + age + YubiKey       (blink = physical prompt; touch = authorization)
```

`<runtime>` is `$XDG_RUNTIME_DIR`, or `/run/user/<uid>` when that is unset or
empty. Both halves of the release resolve it by the same rule —
`SocketPath::resolve` (`crates/proto/src/client.rs`) and `resolveRuntimeDir`
(`opencode/plugins/secretsd.ts`) — because a client that resolves a different
directory than the plugin that minted its token is refused, not degraded.

Both halves resolve the socket path by the same rule (`SocketPath::resolve`,
`crates/proto/src/client.rs`) but honour **different override variables**: the
client and plugin connect through `SECRETSD_SOCK`
(`BrokerClient::from_environment`, `crates/proto/src/client.rs`;
`resolveSocketPath`, `opencode/plugins/secretsd.ts`), while a standalone
`secrets serve` listens on `SECRETSD_SOCKET` (`Config::from_env`,
`src/daemon.rs`). The split is deliberate — a test harness redirects the daemon's
listener without silently redirecting every client on the machine — so
redirecting one half never leaves the token registered with a daemon the other
half is not talking to. Under socket activation systemd owns the listener and
neither variable applies.

One binary. `secrets serve` is the daemon; every other argv is the client
(`src/bin/secrets.rs`). Both halves live in this crate, so a protocol change
touches both sides in one commit.

Agent-tier keys never reach the daemon at all: the client decrypts each
configured root's `secrets.local.env` or `secrets.env` locally. Only the
filenames in configured `secrets.human.d/` directories are brokered.

| Module | Owns |
|---|---|
| `src/proto.rs` | Wire protocol parse/format. Hand-rolled; no serde. |
| `src/config.rs` | Source-root configuration, config-path resolution, and root validation. |
| `crates/hygiene/src/hardening.rs` | `mlockall`, `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`. Fail-closed. `src/lib.rs` re-exports it as `hardening` (`pub use hygiene::hardening`). |
| `src/secret.rs` | `SecretBytes` (zeroize on drop), key-name validation, single-assignment dotenv parse. |
| `src/decrypt.rs` | Runs the hardware probe and sops with a parent-death signal, bounded output, and process-group cleanup. |
| `src/decrypt/group.rs` | Pre-exec process-group handoff and bounded shutdown signaling through a process descriptor. |
| `src/decrypt/attempt.rs` | The stable code, label, and retry eligibility for one decrypt attempt. |
| `src/decrypt/classify.rs` | Reduces sops stderr to a stable label, error code, and retry eligibility. Pure functions over bytes; the child's output never reaches a log. |
| `src/grants.rs` | Scopes, session registrations, grant table, revocation. |
| `src/grants/terminal.rs` | The pseudo-terminal instance of a tokenless scope: an `O_PATH` pin of its devpts node, so a later terminal at the same `/dev/pts/N` is a different scope. |
| `src/requests.rs` | Request state machine, single-flight YubiKey queue, cooldown, the minimum delay before a failed request retries, pending limits. |
| `src/listing.rs` | The `GRANTS` answer: the secret-grant table, then requests, receipts and capability grants behind a `KIND` header, held to one frame; `no active grants` when none is live. |
| `src/audit.rs` | Sanitizes values shared by audit-log surfaces, and the tty scope that `secrets grants` writes through it (`Scope::label`). It must leave a real tty path unchanged, since `lists_grant` compares that field with the caller's tty. |
| `src/server.rs` | Shared daemon state and the exact-registration retirement transaction. |
| `src/server/admission.rs` | Level-triggered readiness, first-frame slots, short-worker handoff, descriptor and listener-watch backoff, and the lease retirement wake. |
| `src/server/lease.rs` | Protocol-5 lease opening, exact descriptor watches and retirement before replacement acknowledgement. |
| `src/server/listener.rs` | Creating or adopting the listening socket; proving its node is owner-only (`0600`); the peer uid gate that rests on that proof. |
| `src/server/dispatch.rs` | Protocol-op routing and request/response decisions. |
| `src/server/approval.rs` | The approval wait lifecycle and the final error after expiry. |
| `src/server/approval/access.rs` | Parses request access data and resolves token, terminal, or capability omp scopes. |
| `src/server/worker.rs` | Approval worker, launch permission and hardware-slot ownership through cleanup. |
| `src/server/reply.rs` | Final authority validation, nonblocking reply delivery, and the plaintext byte count for `GET` audits. |
| `src/server/maintenance.rs` | Approval expiry, heartbeat and confirmed-reap retirement. |
| `src/server/worker/validation.rs` | Bounded tokenless liveness checks and reservation expiry. |
| `src/server/worker/attempt.rs` | Installs grants or records hardware failures and schedules eligible retries. |
| `src/peer.rs` | `identify`: pins a peer through `PinnedPeer` (`SO_PEERPIDFD` pinning and the `/proc` ancestry walk, `crates/containment/src/pinned.rs`), re-exported as `PeerIdentity`. |
| `src/store.rs` | Human-tier ciphertext discovery, descriptor opens, and `FileIdentity` snapshots used to invalidate stale grants. |
| `src/client/` | The client half of the binary. See `src/client/AGENTS.md`. |

## Where to look

| Task | Go to |
|---|---|
| Change how a request is authorized | `resolve_access`, `src/server/approval/access.rs` |
| Change ancestry / peer identity | `PinnedPeer::from_stream` and `PinnedPeer::descends_from`, `crates/containment/src/pinned.rs`; `identify`, `src/peer.rs` |
| Change who may claim or release a session identifier | `Registry::prepare_register` and `Registry::removable`, `src/grants/registry/claim.rs`; the refusal is `refused`, `src/server/dispatch/control.rs` |
| Change which peers may connect at all | `assert_owner_only`, `src/server/listener.rs`; the peer uid gate in `Admission::accept`, `src/server/admission/accept.rs`, through `same_user`, `crates/containment/src/uid.rs`; the rationale is `docs/design.md` "Requests from other-UID peers" |
| Add or change a protocol op | `Request` and `parse_request`, `src/proto/request.rs`; `src/proto/response.rs` |
| Change source-root configuration | `Sources::config_path` and `Sources::load`, `src/config.rs` |
| Change what the audit line records | the `request handled` line in `handle_short`, `src/server/connection.rs`, and its context from `audit_context` beside it; sanitization in `sanitize_audit_value`, `src/audit.rs` |
| Change how sops is invoked | `src/decrypt.rs`; attempt outcomes in `src/decrypt/attempt.rs`; failure classes in `src/decrypt/classify.rs` |
| Change how the runtime directory is resolved | `resolveRuntimeDir`, `opencode/plugins/secretsd.ts`; `SocketPath::resolve` and `runtime_dir`, `crates/proto/src/client.rs` |
| Change which socket either half connects to | `resolveSocketPath`, `opencode/plugins/secretsd.ts`; `BrokerClient::from_environment`, `crates/proto/src/client.rs` |
| Change the session token file's lifetime | `restoreTokenFile`, `opencode/plugins/secretsd.ts`; `ensureState` beside it |
| Change the approval lifecycle | `src/server/approval.rs`; attempt completion in `src/server/worker/attempt.rs` |
| Change the CLI surface | `Cli` and `CliCommand`, `src/client/cli/parser.rs`; `run`, `src/client/cli.rs` |
| Change how an answer names its store | `Provenance`, `src/client/status/provenance.rs`; the refusals and the human-tier source in `src/client/cli/naming.rs`; the stderr notice in `announce`, `src/client/status.rs` |
| Change human-secret creation | `src/client/edit/new.rs`: `human`, `write_piped_human`, `read_piped_assignment`, `encrypt`, and `encrypt_bytes` |
| Change stale-grant invalidation | `resolve_access`, `src/server/approval/access.rs`; `HumanStore::identity`, `src/store.rs` |
| Change grant lifetime or revocation | `GrantTable::revoke` and `Grant::is_live`, `src/grants/table.rs` |

## Non-negotiables

These are security properties, not style preferences. A change that breaks one
of them is a bug even if tests pass:

1. **No plaintext at rest.** Secret values live only in `SecretBytes` in this
   process. Never write them to disk, logs, or error messages. The one
   deliberate exception is creating a *new* secret (`src/client/edit/new.rs`):
   the operator's editor needs a plaintext file, so one is written `0600` in
   the runtime directory, scrubbed and unlinked on every exit path, and never
   at the target. That buys a creation flow needing no `YubiKey` touch, since
   encryption is public-key only. Nothing else may write plaintext to disk.
2. **No serde on the plaintext path.** See the note in `Cargo.toml`.
3. **The physical touch authorizes.** A human-tier decrypt proceeds directly
   to the YubiKey: its blink is the unspoofable physical prompt and a touch is
   the authorization. Never add a software notification or acknowledgement
   gate. The human initiates requests; journald is the sole after-the-fact
   attribution record for a question such as "why did my key blink?".
4. **Single-flight YubiKey.** At most one decrypt in flight, plus a cooldown
   longer than the hardware's touch cache, so one touch can never approve two
   requests. `SECRETSD_TOUCH_POLICY=always` declares hardware with no cache
   (touch-policy Always keys), which is the only thing that makes a sub-15s
   cooldown safe; the default assumes the cached policy and keeps the floor.
5. **Fail closed.** Unknown token, unparseable request, missing scope, failed
   `mlockall`, ambiguous file: refuse. Never fall back to a weaker path.
6. **Grants are never persisted.** Process restart loses grants by design, and
   it loses session registrations with them. Nothing notifies a harness of that,
   and the `secrets` CLI cannot register itself, so the handshake reports a
   per-process `instance` id: a harness that sees it change must re-register
   before its requests are allowed. Re-registering a session with the token it
   already holds is idempotent and must never revoke that session's grants.
7. **Token *and* ancestry.** A session token says *which* session; it does not
   prove the caller belongs to it, because any process sharing the uid can read
   the token file. A request carrying a token is refused with `FOREIGN_CALLER`
   unless the caller descends from the pid that registered that session, taken
   from the kernel via `SO_PEERPIDFD` at `REGISTER` — never from the wire. A
   failed ancestry check must never degrade to a tty scope; a caller can
   allocate a pty. The same rule governs the registry itself: once a live
   process holds a session, only it or one of its descendants may bind a
   different token to that session identifier or `UNREGISTER` it
   (`Registry::prepare_register` and `Registry::removable`, `src/grants/registry/claim.rs`).
   Without that, any same-uid process could name a live session and displace
   it, leaving the victim answering `UNKNOWN_TOKEN` with no error of its own —
   dispatch://INFRA-1644. This contains callers outside the session tree;
   anything the agent itself runs is inside it, and that residual is accepted.

## Development

```bash
cargo +nightly fmt --all -- --check   # nightly: imports_granularity, group_imports
cargo clippy --all-targets --all-features -- -D warnings
cargo nextest run --all-targets --all-features --workspace
MIRIFLAGS='-Zmiri-strict-provenance -Zmiri-symbolic-alignment-check' cargo +nightly miri nextest run --all-features -p secrets -E 'test(/^(capability_grants|capability|config|grants|proto|receipts|requests|secret|client)::tests::/)'
cargo machete && cargo deny check all
bun install --frozen-lockfile && bun run test:secretsd-plugin
(cd omp && bun install --frozen-lockfile && bun run test:secretsd-omp-extension)
```

Miri covers the pure `capability_grants`, `capability`, `config`, `grants`, `proto`,
`receipts`, `requests`, `secret` and `client` unit tests, the filter CI runs.
It cannot cover the `unsafe` fd-3 adoption in `listener` (`src/server/listener.rs`): that code
requires a real socket. Guard it through review, the `LISTEN_PID`/`LISTEN_FDS`
validation, and the integration tests in `tests/broker.rs`.

Releases are automatic: every push to `main` derives the next semver from the
commits since the last tag, then tags, builds, attests, and publishes. Any
`type!:` subject, or `BREAKING CHANGE` anywhere in a body, gives the major and
overrides everything else; `feat:` the minor; `fix:`/`refactor:`/`perf:` the
patch. Anything else takes a patch too, because a consumer reaches this
repository only through a tag, so work no subject claimed still has to ship.
A range releases nothing only when it is empty, when it holds no commit that
is not a merge, when its net diff is empty, or when every one of its non-merge
subjects is `build`, `chore`, `ci`, `style` or `test` and none is marked
breaking. For whatever the rule still gets wrong,
run the Release workflow by hand from `main` and name the bump. Never tag by
hand. The version lands in `Cargo.toml` and `package.json` in the same commit
so plugin and daemon match.

Tests must not require a real YubiKey. Inject a fake decryptor with
`SECRETSD_SOPS_BIN`, set `SECRETSD_CONFIG` to a scratch source-root
configuration, and use a scratch socket with `SECRETSD_SOCKET`. All are read from the **daemon's own
environment**, never from a client request, since clients are untrusted.

## Consumers

The Rust client and OpenCode plugin that speak this protocol are owned and
tested in this repository, and both ship in the release archive. Consumers pin
the plugin to a release tag:

```
secretsd@git+https://github.com/sjawhar/forward.git#v<VERSION>
```

The dotfiles installer derives the tag from the installed binary's release.
A plugin-only update can use an earlier daemon when both speak the same wire
protocol and that pairing passes compatibility tests. A moving ref such as
`#main` can introduce a protocol mismatch, and the package manager caches it
so later updates do not arrive.

The plugin issues a random token per OpenCode session at
`<runtime>/secretsd/<sessionID>.token`, ensures the directory is `0700` and the
file is `0600`, and exports only `SECRETSD_SESSION_TOKEN_FILE=<path>` to that
session. The token value must never enter the environment. Per-session tokens
provide workflow scoping and audit, not hard isolation between processes that
share a Unix UID. The plugin verifies `<runtime>` rather than trusting it: it
must exist, be a directory this uid owns, and be closed to other writers, and
the token directory must be a real directory rather than a symlink. It never
creates `<runtime>` itself — a missing `/run/user/<uid>` means there is no
systemd user session, so writing tokens there would report a success the daemon
cannot see.

The omp extension (`omp/extensions/secretsd.ts`) shares one token across the
root session and its in-process subagents. Each anchor registers as the first
111 characters of the session ID, an underscore, and 16 random lowercase hex
digits. It writes the token to `<runtime>/secretsd/<registration name>.token`.
Changing the root session ID mints a new anchor.

On owner shutdown, omp aborts in-flight requests and unlinks the token file
before attempting `UNREGISTER` under a single one-second deadline.
`/restart` replaces the image in the same PID, leaving the registered
holder alive. If the broker does not reply within that second and never
applies `UNREGISTER`, processes in that tree that read the old token
before unlink can still use it until the daemon restarts, subject to grant
expiry or revocation.

Per-anchor names keep delayed legacy commands that arrive after a replacement
from targeting that anchor. The daemon also refuses a legacy command for a
registration newer than the accepted connection. Oh My Pi and OpenCode use
protocol 4. The daemon also serves protocol 5, which binds a registration to
one connection and its pinned owner. See [Connection leases](../../docs/design.md#connection-leases)
for the wire and descriptor contract.

The wire protocol is the contract between client and daemon: it carries a
version in the handshake, and a mismatch must fail loudly rather than degrade.
Changing the fields of a request, or the frame of a reply, bumps
`PROTOCOL_VERSION`; adding a field is such a change. A reply's frame is
everything a reader matches, and changing any of it bumps `PROTOCOL_VERSION`:
the `OK` or `ERR` header, the error codes an `ERR` header carries, the name of
each `key=value` field, each value a reader compares exactly, and the limit of
an `ERR` reason to printable ASCII (`parse_header` in
`crates/proto/src/response.rs` refuses any header byte other than printable
ASCII and tab). The values a reader compares exactly include `status=granted`
(`opencode/plugins/secretsd.ts` matches `OK\tstatus=granted`),
`status=authorized` and `status=redeemed`
(`crates/forward/src/secretsd/reply.rs`), and the handshake's `version=`
(`crates/proto/src/client/stream.rs`). The wording of an `ERR` reason is
prose, not frame, so rewording it within printable ASCII needs no bump. The
note on `refused` (`src/server/dispatch/control.rs`) rests on this: a refused
claim on a session answers with the existing `FOREIGN_CALLER` code and a
message of its own, and needs no bump. A strict peer rejects a new frame, so
the version is what turns that into a clear "update both" instead of a
puzzling parse failure. That the two halves ship in one release is not a
reason to skip the bump: the plugin is loaded when `opencode serve` starts, so
it lags a daemon that has already restarted, and mixed peers therefore occur
during a normal upgrade. The text a reply's payload carries is not frame: a
change to it needs no bump when every existing reader still parses it. The one
such case is the `GRANTS` answer, below.

The `GRANTS` payload is text that three readers match, each on part of it:

- `lists_grant` (`src/client/status.rs`), behind `get KEY --no-request`, which
  `omp/extensions/secretsd.ts` also runs (it reads that command's `tier`, not
  its `grant`): counts a line as a grant when it has exactly three
  tab-separated fields, the first the key and the second the caller's scope.
- `check_secretsd` in sjawhar/dotfiles `scripts/agent-access`: after a first
  line whose first field is `KEY` or `SECRET GRANT`, reads secret-grant rows
  until an empty line or a `KIND` line; takes a first line whose first field
  is `KIND`, or exactly `no active grants`, as no secret grant; and reports
  any other answer as unrecognised.
- sjawhar/dotfiles `installers/secretsd.sh`: restarts the daemon only when the
  answer is exactly `no active grants`.

The `GRANTS` answer of this listing is that case. Its second table (requests,
receipts and capability grants behind the `KIND` header) has rows of five
fields, and `lists_grant` matches only rows of exactly three, so it skips
them. `lists_grant` matches neither three-field header (the second field of
each is `SCOPE`, which is no caller's scope) and ignores the third field, so
renaming `KEY\tSCOPE\tAGE` to `SECRET GRANT\tSCOPE\tEXPIRES` and the age to the
time to expiry needed no bump either. A change that breaks the
three-field secret-grant rows changes what `lists_grant` parses, and bumps
`PROTOCOL_VERSION`. A change to the headers, to the empty line between the two
tables or to the `no active grants` text changes what a sjawhar/dotfiles reader
matches, and a `PROTOCOL_VERSION` bump does not protect those readers: such a
change needs a sjawhar/dotfiles change first.
