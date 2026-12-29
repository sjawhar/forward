# tests

Integration tests. Unit tests live beside their module as `src/<mod>/tests.rs`.

## Wiring

There is no `tests/lib.rs`. Each root test file pulls in its helpers explicitly:

```rust
#[path = "broker/grants.rs"] mod grants;   // a module
include!("broker/support.rs");             // inlined harness
```

`#[path]` for real modules, `include!` for shared harness code that needs the
parent's imports. A new helper follows whichever the sibling files use — adding
a `mod.rs` would change how every existing file resolves.

| File | Covers |
|---|---|
| `broker.rs` | socket activation, dispatch, audit output, protocol errors |
| `broker/foreign.rs` | sending one frame from a python3 child process, so the daemon pins a peer other than the test process (still inside any session the test registered); a reply without its newline fails the sender |
| `broker/wait.rs` | waiting, with no time limit, for a fixture's marker while the request that runs the fixture is in flight, and for the daemon to accept a connection; `.config/nextest.toml` ends a run whose event never comes |
| `broker/sources.rs` | source-root configuration, multi-source resolution, and ambiguity coverage |
| `broker/capability.rs` | wiring for capability authorization tests |
| `broker/capability/omp_scope.rs` | capability scopes resolved from the caller's nearest omp process |
| `broker/capability/omp_frames.rs` | sending frames from a fake omp process, or from beyond the ancestry hop cap, for `omp_scope.rs` |
| `broker/capability/retry.rs` and `broker/capability/retry/{attempts,control,expiry}.rs` | retry attempts, final failures, `DENY`, `LOCK`, and expiry |
| `broker/listing.rs` | the `GRANTS` answer of a live daemon: harness helpers, displaced and `LOCK`ed grants leave no row, no listing holds a value, and a tokenless request's tty with control bytes is listed escaped |
| `broker/listing/{kinds,together}.rs` | one row per kind (request, receipt, capability grant, secret grant), all four in both tables, and exactly `no active grants` after `LOCK` |
| `client.rs` | CLI surface end to end against a fake broker |
| `client/broker_transport.rs` | frame-level transport, scope frames, no-`GET` guarantees |
| `client/edit.rs` | edit command flags, source selection, and local human-file paths |
| `client/edit_human.rs` | non-interactive human-secret writes from stdin, including leak, hardening, locking, and failed-encryption defenses |
| `client/multi_source.rs` | root precedence, human-key routing, and ambiguity coverage |
| `client/sources.rs` | source inspection output and malformed-file reporting |
| `hardening.rs` | `mlockall` / dumpability / `RLIMIT_CORE`, spawning the real binary |
| `e2e_client.rs` | drives `e2e-client-harness.sh` with real sops; exit 0, or skips (77) when a prerequisite is missing; the harness's `skip` lines name each |
| `e2e_sysbox_peer.rs` | drives `e2e-sysbox-peer.sh`: a container peer across the uid/pid namespace boundary; exit 0 or 77 |
| `e2e_register_displacement.rs` | drives `e2e-register-displacement.sh`: an outsider claiming a live session's identifier; exit 0 or 77 |
| `e2e_grants_listing.rs` | drives `e2e-grants-listing.sh`: `secrets grants` at seven steps of a scratch daemon (each kind alone, both tables, `no active grants` before and after `LOCK`), and each extra client's `get KEY --no-request` at step 6; exit 0 or 77 |

## No real hardware

Nothing here may need a YubiKey. Point the daemon at a fixture instead:

- `SECRETSD_SOPS_BIN=tests/fixtures/fake-sops-ok` — succeeds, emits dotenv; `FAKE_SOPS_LOG` records each decrypted path before it waits, and `FAKE_SOPS_WAIT_MARKER` makes it wait for a test marker before it answers (the listing tests and `e2e-grants-listing.sh` hold a request in `decrypting` this way)
- `…/fake-sops-fail` — non-zero, writes to stderr
- `…/fake-sops-stdin-fail` — consumes stdin, returns it on stderr, and exits non-zero to test that client errors do not disclose piped values
- `…/fake-sops-hang` — sleeps, for timeout and process-group kill
- `…/fake-sops-fail-once` — fails its first call, then succeeds; `FAKE_SOPS_WAIT_MARKER` makes it wait for a test marker before either result
- `…/fake-yubikey-probe-fail-once` — fails its first reachability probe, then succeeds

Also set `SECRETSD_CONFIG` to a scratch source-root configuration and
`SECRETSD_SOCKET` to a scratch path.
All are read from the **daemon's own** environment; a client cannot supply them.

A test reads a fixture's marker (a pid, a stdin path, an attempt count) as soon
as the file exists, and may then kill the fixture. So a fixture writes the
marker to a temporary file and renames it into place, after any log line the
test counts. A shell redirect creates its file before the command writes to it,
so a marker written by redirect can be read empty.

## Known flakes

`stalled_connections_are_bounded_and_do_not_block_requests`,
`serves_lock_when_slow_connections_exceed_admission_capacity`, and
`serves_lock_when_complete_immediate_connections_flood_the_backlog` can flake
under full-suite parallel contention. Rerun the affected test; all pass in
isolation.

## Ancestry affects test shape

The daemon grants only to callers descended from the process that registered the
session, and holds `REGISTER` and `UNREGISTER` to the same rule once a live
process holds the session. A test that registers from a short-lived helper and
then requests from a sibling gets `FOREIGN_CALLER` — correctly.
`e2e-client-harness.sh` therefore `exec`s its continuation from the registering
process, mirroring how the plugin registers from the long-lived OpenCode server.

What the `REGISTER`/`UNREGISTER` rule needs is a caller that does not descend
from the registered holder, which is a direction rather than a second tree. An
in-process harness registers itself and everything it spawns is beneath it, so
a helper it starts is inside the session, not outside it. The unit tests
invert that: `src/peer.rs`'s `ChildPeer` registers a *child* as the holder and
calls from this process, which the child does not contain.
`e2e-register-displacement.sh` arranges the deployed shape instead — the
registrant and the outsider are siblings, both children of the harness.

## Miri

CI runs miri over `capability_grants|capability|config|grants|proto|receipts|requests|secret|client`
unit tests (`<module>::tests::`) only. Any test that touches a socket, `/proc`, the
filesystem or `/dev/urandom` (`ReceiptTable::mint`) must carry
`#[cfg_attr(miri, ignore)]` — miri cannot emulate `getsockopt`, and an unmarked
test breaks the miri job, not the test job.
