# Secrets Session Broker (`secretsd`) — Design

**Status**: current architecture

## Goal

Human-gated secrets (currently DEEL_API_KEY and PULUMI_CONFIG_PASSPHRASE)
**at grant time only** (one YubiKey touch), and remain available to that
session — and only that session — for the session's lifetime. Agent-tier
secrets keep working unattended with zero interaction, exactly as today.

### Threat model (what this defends against)

1. **Use while the user is away**: no new grant can be created without a
   physical YubiKey touch. An idle machine cannot mint access.
2. **Cross-session grant theft by string-claiming**: a session cannot obtain
   another session's grant by claiming its session ID. Authorization requires
   an unguessable per-session token issued by trusted harness code.
3. **Attribution**: every human-tier access is recorded in structured
   journald fields with its scope and caller details. The YubiKey blink is the
   physical prompt and its touch is the authorization.

### Accepted residual risks (stated plainly)

- **Same-UID reality**: all agents run as the same Unix user as the human. A
  *malicious* process can ptrace the broker, read `/proc/<pid>/environ` of a
  granted session, or read secrets out of a child process env. Kernel
  isolation between same-user processes does not exist. Per-session grants
  are therefore **workflow scoping and blast-radius control against sloppy or
  prompt-injected agents**, plus audit — not a hard security boundary. The
  hard boundary remains: no touch → no new plaintext.
- **Touch-cache window**: the YubiKey PIV touch cache is firmware-fixed at
  15s. Within 15s of a legitimate touch, one additional pending decrypt could
  complete without a distinct touch. Mitigated by single-flight sequencing
  (below); the residual window is accepted for touch-only ergonomics. The
  future explicit-approve mode eliminates it.
- **Grant lifetime and silent harness death**: once granted, a secret stays
  available to its session until the session-end event, `secrets lock`, or its
  own backstop — 12h by default, or up to `SECRETSD_MAX_REQUESTED_GRANT_SECS`
  (24h by default) when the caller passed `secrets get KEY --ttl <duration>` —
  including while the user is away. This is deliberate: presence is proven at
  grant time. The daemon checks pinned owners during its ten-second heartbeat
  and retires a session when the kernel confirms its owner has been reaped.
  For a legacy registration, an unreadable descriptor, an unreaped process,
  and exec in the same process ID leave the row in place. A protocol-5 lease
  retires independently on socket shutdown or owner exit.
- **Open registration**: the broker socket is same-UID-open, so any process
  can register a token and pose as "a session". A forged registration cannot
  mint a grant — the touch requirement stands — but it can supply misleading
  metadata. A same-UID "private plugin channel" would be security theater
  (any such credential is readable by the same UID); structured journald
  records retain kernel-derived peer attribution for after-the-fact review.
- **Tokenless path abuse**: an agent that strips its own environment can reach
  the interactive `(tty, boot-id)` flow. A process below an omp process can
  also ask for an `AUTHORIZE` capability scope. The omp test reads only the
  process name in `/proc/<pid>/stat`, which must be exactly `omp`. When a
  process starts a program, the kernel sets the name from the last part of the
  path given for the program file, cut to 15 bytes, and a process of the same
  user can set its own name with `prctl(PR_SET_NAME)`. A script run directly,
  or a symlink, named `omp` passes the test, as does a copy of a binary named
  `omp`. Each such process gets an omp capability scope for the processes
  below it. The walk treats a name that begins `omp ` as a helper boundary:
  omp names its own helpers that way, such as the launch broker
  (`omp daemon brok`) and the LSP multiplexer (`omp lsp mux`), and each serves
  more than one session. The walk stops at such a process and finds no
  eligible omp, so a tokenless `AUTHORIZE` from below it that has no terminal
  either gets `NO_SCOPE`. The omp test is no boundary against a program of the same user:
  the omp anchor only makes a grant's process tree smaller. Each capability
  authorization, these included, runs a fresh decrypt and needs its own touch.
  The audit record includes `scope_kind` and `scope_omp_pid`.
  Best-effort hardening: the plugin registers PTYs it allocates and the broker
  rejects tokenless requests from them; ttys the plugin cannot see (for
  example, agent-created tmux panes) remain an accepted same-UID residual.
- **Plaintext temp file while creating a new secret**: `secrets edit-human KEY`
  on a key that does not exist yet runs the editor on a `0600` plaintext file
  in the runtime directory, then encrypts it into place. The value therefore
  touches the disk once, briefly, before any ciphertext exists. The file is
  scrubbed and unlinked on every exit path. The production systemd runtime
  directory (`/run/user/<uid>`) is a `0700` tmpfs, so unlinking frees the pages
  rather than leaving them on a persistent filesystem. This client path does
  not independently verify the ownership or mode of an arbitrary
  `XDG_RUNTIME_DIR`; that production property remains a deployment assumption.
  This buys a creation flow that needs no `YubiKey` touch at all -- encryption
  is public-key only, so only *reading* a secret requires the hardware. Editing
  an *existing* secret never takes this path: it hands the file to sops, which
  decrypts, and that still needs a touch.

When its standard input is non-terminal, `secrets edit-human KEY [--source
NAME] [--local]` accepts the value only on standard input, never argv, and
disables core dumps before reading it. It locks the human-secret directory while
it encrypts directly to an atomically replaced ciphertext file, so the value
never reaches a plaintext file at rest. New keys are committed files unless
`--local` is passed, exactly as in the terminal flow; later reads remain
YubiKey-gated.

## Non-goals

- Per-use approval (schema leaves room; explicitly not wanted now).
- Per-key TTL *policies* — a different default baked into a key's own
  configuration — remain unimplemented; `secrets get KEY --ttl <duration>`
  (per-request, capped server-side) ships instead. Grant records already
  carried created-at; they now carry their own capped `ttl` too.
- Claude Code support for human-tier grants (dropped to simplify the design
  to a single authorization mechanism; CC keeps agent-tier access unchanged
  and gets a clear error for human-tier keys). Re-adding CC later means
  re-introducing a process-ancestry anchor path — a known, bounded extension.
- Hard isolation between same-UID processes.

## Architecture

```
agent (OpenCode session)
  │
  ├── MCP tool: secrets_request(KEY)      ── opencode plugin → broker socket
  │     (triggers grant flow; never returns secret values)
  │
└── bash: secrets get KEY [--value|--no-request] / secrets KEY -- cmd
        │
        ▼
   shims/secrets (bash, unchanged interface)
        │  agent-tier keys: sops decrypt directly, as today. No broker.
        │  human-tier keys: request over unix socket, sending the
        ▼  session token (read from a file referenced in env)
   secretsd  — Rust daemon, systemd user service, socket-activated,
        │     one per machine (<runtime>/secretsd.sock, 0600; <runtime> is
        │     $XDG_RUNTIME_DIR, else /run/user/<uid>)
        │     plaintext cached only in daemon memory (mlockall, zeroize);
        │     clients and `-- cmd` children necessarily receive the
        │     plaintext of keys granted to them
        ▼
   YubiKey (blink = physical prompt; touch = grant approval)
```

### Components

1. **`secrets`** (Rust, single binary): `secrets serve` holds grants and
   decrypted human-tier values in memory; runs the approval state machine;
   performs sops decrypts and queues diagnostics for a dedicated stderr
   writer. It reports drops under backpressure. The daemon waits up to one
   second for startup warnings before binding and for queued records and
   the final diagnostic before returning.
   `SIGTERM` or `SIGINT` only requests service shutdown. The protocol's
   daemon-wide revocation command is `LOCK`. The acceptor closes the listener
   and commits `State::stopping` under the state lock. That transition fences
   new authority replies and hardware launch permits. Earlier sends and
   permits keep their audit and cleanup obligations.
   The daemon waits up to 250 ms for hardware cleanup
   and reports a timeout if the slot is still occupied. Before exec, each
   probe or decrypt publishes its process descriptor through a private
   socket. On timeout, the daemon seals the socket and signals the exact
   group through the descriptor. A child whose publication is refused
   exits before exec. Group signaling via a process descriptor requires
   Linux 6.9 or later. A reply already sent queues its audit entry before
   the bounded drain.
   - Deps: std + `nix` (SO_PEERCRED for logging/UID check) + `zeroize` +
     `tracing`/`tracing-subscriber` + `subtle` + `toml`/`serde`. Serde parses only source-roots
     configuration (paths, never secret values); no serde/dotenv crates are on
     the plaintext path.
   - Hardening: `mlockall(MCL_CURRENT|MCL_FUTURE)` (fail closed if it
     fails), `PR_SET_DUMPABLE=0`, no core dumps, plaintext never in
     logs/errors, zeroized buffers, `Restart=on-failure`.
   - Input validation: key names must match `[A-Za-z_][A-Za-z0-9_]*`; human-tier
     files opened via `openat` against the `secrets.human.d` directory with
     `O_NOFOLLOW | O_NONBLOCK`. The broker verifies the opened descriptor is
     a regular file before starting sops.
   - Source roots are loaded from daemon-owned `config.toml`, by default at
     `~/.config/secretsd/config.toml`; `SECRETSD_CONFIG` selects an explicit
     configuration path. Each root contributes `secrets.env`,
     `secrets.local.env`, and `secrets.human.d`; missing files and human-tier
     directories simply contribute no keys.
   - Restart semantics: grants are memory-only and lost on restart, along with
     the session registrations that scope them. This is the correct security
     default. Because nothing notifies a harness, the version handshake also
     reports a per-process `instance` id; a harness that sees it change
     re-registers before its requests are allowed. The shim reports "broker
     restarted; re-approval required" clearly.

2. **OpenCode plugin** (`opencode/plugins/secretsd.ts`): the identity
   authority, shipped and tested with the `secretsd` release.
   - Package installation places the exact tested plugin at
     `~/.local/share/secretsd/opencode/plugins/secretsd.ts`. Dotfiles loads it
     through the stable release-owned entry
     `file://{env:HOME}/.local/share/secretsd/opencode/plugins/secretsd.ts`,
     not a symlink into a dotfiles checkout.
   - The first `shell.env` or tool use in a fresh plugin instance issues a new
     random 256-bit token for the session ID, including on reopen. The plugin
     registers `(token, session_id, serve_pid)` with the broker and writes the
     token to `<runtime>/secretsd/<session>.token` (inside a `0700` directory
     with mode `0600`). It exports only `SECRETSD_SESSION_TOKEN_FILE=<path>`
     to the session's bash environment. The token value never enters the
     environment.
     `<runtime>` is `$XDG_RUNTIME_DIR`, or `/run/user/<uid>` when it is unset or
     empty, matching how the CLI resolves the socket. The plugin checks that
     the runtime directory exists, belongs to this user, and excludes other
     writers. The token directory must be a real directory because `chmod`
     and token writes follow symbolic links. The plugin never creates the
     runtime root.
   - A live plugin instance keeps the token in its session state. When
     `shell.env` detects a new daemon instance in the handshake, it
     re-registers the same token before exporting the file path. When the
     file is missing, `shell.env` restores it with the same token so an
     existing registration and its grants survive. For example, `logind`
     can remove the runtime directory while a long-lived OpenCode process
     keeps running. An unknown token remains a hard identity error.
   - Registers PTYs it allocates for sessions, letting the broker reject
     tokenless requests from known agent ttys (best effort; see residuals).
   - On session delete: notifies the broker → grants revoked,
     values zeroized when the last grant for a key dies. Event-driven; no
     `/proc` sweeps needed for the primary path.
   - Registers an MCP tool `secrets_request(key)` (OpenCode presents this to agents as `SecretsRequest`; instruct them by that name) → returns `granted`,
     `denied`, or `unavailable` guidance. Never returns secret values (they
     must not enter the transcript).

3. **`secrets` client mode** (every invocation other than `secrets serve`):
   preserves the CLI. The human-key set is derived from all configured source
   roots' `secrets.human.d/<KEY>.env` and `<KEY>.local.env` filenames: those
   keys **always** route through the broker — a duplicate human key in another
   human location or an agent-tier file is a fail-closed error, never a silent
   broker bypass. All other keys use local agent-tier sops decryption without
   contacting the daemon. Human-tier operations connect to the socket, send
   the session token when present, and block for the touch flow. No
   client-controlled daemon file-path overrides exist.
   `serve` is a reserved first argument, so a key literally named `serve` is not
   usable in the `secrets KEY -- cmd` shorthand. The match is exact, so
   conventional SCREAMING_SNAKE names (including `SERVE`) are unaffected.

### Storage: recipients are the policy

The "tier" concept reduces to: **a key's sops recipient set is its access
class.** No policy file exists, so there is nothing for an agent to tamper
with — enforcement is cryptographic.

- **Auto (agent tier)**: every configured root contributes `secrets.local.env`
  before `secrets.env`. These remain unattended, agent-recipient encrypted
  dotenv files.
- **Grant-required (human tier)**: each configured source root contributes
  `secrets.human.d/<KEY>.env` or `<KEY>.local.env` — one sops dotenv file per
  key, recipients: YubiKey + recovery **only**. Per-key files mean a grant
  decrypts only that key; broker memory never holds ungranted values. Key names
  remain listable without decryption (sops encrypts values, not names) — this
  also structurally fixes the known stray-blink bug in `secrets list`.
- Moving a key between classes = a deliberate re-encryption ceremony
  performed by the human (requires decrypting, which requires touch).
- An agent can corrupt or swap ciphertext files (same-UID write access) but
  cannot weaken access: after decrypt, the broker requires the file to
  contain **exactly one assignment whose name equals the requested key**,
  and rejects symlinks. Corruption is DoS only, visible in jj diffs.
- `.sops.yaml` needs a `secrets\.human\.d/[^/]+\.env$` creation rule (YubiKey
  + recovery only) before the default rule. It already covers both
  `<KEY>.env` and `<KEY>.local.env`; without it, a new per-key file would be
  agent-decryptable and bypass the broker. Verify that the agent key fails to
  decrypt every `secrets.human.d/*.env`.
- Key *names* are visible in the public repo (filenames). This is not new —
  sops never encrypted dotenv names in `secrets.human.env` either. Accepted.

## Authorization model

A secret grant is stored under a `(scope, key)` pair in broker memory. A scope
is a token-verified session, a pseudo-terminal instance written as
`(tty, boot-id)`, or, for `AUTHORIZE` only, an omp process identified by its
pid and start time. The tokenless `AUTHORIZE` scope
selects its omp process by name and ancestry: the nearest ancestor of the
caller whose name in `/proc/<pid>/stat` is exactly `omp`.

- Requests carry the session token, read by the shim from the file named in
  `SECRETSD_SESSION_TOKEN_FILE`, and authorization is a constant-time token
  comparison **plus** a process-ancestry check. A claimed session ID is never
  an input, but ancestry is: the token names a session without proving the
  caller belongs to it, because every same-uid process can read the token
  file. `REGISTER` pins the registering caller from the kernel
  (`SO_PEERPIDFD`), and a later request carrying that token is refused with
  `FOREIGN_CALLER` unless it descends from that pinned root. Re-registering a
  live session therefore cannot replace its root, or a caller that read the
  token file could inherit its grants without a touch.
- `REGISTER` and `UNREGISTER` are held to that same ancestry check, not just
  the requests that follow them. The session identifier on the wire is
  untrusted, so it proves nothing on its own: once a live process holds a
  session, only that process or one of its descendants may bind a different
  token to the identifier or remove it. Ancestry rather than a registration
  secret handed to the first registrant, because the shapes such a secret can
  take are each worse here: written to the runtime directory it is another
  0600 file every same-uid process can read, exactly like the token, so the
  capability this check exists to withdraw would be restored; inherited
  through the environment it is readable through `/proc/<pid>/environ`, the
  same; and kept only in the registrant's own memory it bars the descendants
  that legitimately re-register. It would also need a new wire field and a
  `PROTOCOL_VERSION` bump. Ancestry needs no new credential and is already
  the rule governing every token-bearing session request. The edge cases:
  - **The holder is gone.** Once the kernel reports the pinned process reaped
    (`Pid: -1`), nothing can descend from it and `resolve` already refuses
    every caller for want of a live root, so the identifier is free for the
    next process to claim — the ordinary restart, since a session killed
    outright never sends `UNREGISTER`. An exited, unreaped holder retains its
    name. An unreadable descriptor also leaves the registration in place
    (`PinnedPeer::liveness`). The pidfd becomes readable at exit, so authority
    checks can refuse a new action or a staged reply before reap
    (`PinnedPeer::is_running`). A failed poll also refuses use while preserving
    the registration.
    Presenting the same token and name keeps the existing registration until
    retirement. Once retired, either the same or a fresh token can register
    that name with a new registration ID and fresh grant state.
  - **A recycled pid.** The daemon never compares a number it remembered. Both
    ends are pidfds it holds, so each read answers for the exact process that
    registered or connected, and a reaped holder reports `-1` rather than
    whichever process inherited its number. The residual is the window inside
    the `/proc` parent walk, which reads unpinned intermediate pids: that is
    the same residual every token-bearing request's ancestry check already
    carries, and it is not widened here.
  - **A caller in another PID namespace.** A sysbox container's pids are host
    pids and the daemon reads them in its own namespace, so the walk crosses
    the boundary unchanged — the same property `tests/e2e-sysbox-peer.sh`
    already proves for requests. A box therefore re-registers its own session
    freely, and a second box cannot claim it. When a box is restarted by a
    supervisor outside the old box's tree, the old registrant is gone, so the
    reaped-holder rule covers it. A holder with no number in the daemon's
    namespace (`Pid: 0`) is not treated as dead either.

  Ancestry refusals use `FOREIGN_CALLER`. At socket accept the broker captures
  the latest committed registration ID. A request carrying a token can only
  resolve a registration that existed at that boundary. Legacy commands that
  target a newer legacy row return `DENIED`. Legacy commands that target a
  leased row return `BAD_REQUEST`. A frame still in the socket backlog gets
  its boundary when the broker accepts it, so fresh credentials still matter
  when a client can reconnect after replacement.

- The token-file path is inherited by everything the session spawns (env), so
  session-owned jobs keep working as long as they remain inside the session's
  process tree. A job that escapes it (reparented after `setsid`, for example)
  is refused: scope follows the token *and* the pinned tree.
- A sibling session in the same `opencode serve` process has a different
  token and cannot match another session's grant. Stealing a token requires
  actively reading another session's 0600 token file or memory — the
  accepted same-UID residual, a materially higher bar than claiming an ID
  string, and one that leaves no accidental trail in `env` dumps or
  transcripts.
- **omp**: one omp OS process is one session tree, and the extension deliberately
  anchors ONE token/scope for that whole tree — the root session registers it,
  and every in-process subagent this extension loads into inherits the same
  anchor rather than minting its own, per "the token-file path is inherited by
  everything the session spawns" above. journald attribution is therefore
  tree-granular for omp, not session-granular. Each anchor registers as
  `<sessionID>_<16 random lowercase hex digits>` (the session ID cut to fit the
  128-character limit) and writes its token to `<runtime>/secretsd/<registration
  name>.token`, so two omp processes that open the same session get separate
  files and registrations, and an `UNREGISTER` can only remove the registration
  that anchor made. The accepted residual: a hypothetical multi-root omp
  process (ACP mode, or an SDK embedding several top-level sessions in one
  process) would share that one scope across roots that have no reason to trust
  each other. Accepted because the deployed use is the single-root CLI/TUI, and
  any in-process code sharing that process is inside the same trust domain
  anyway — the same reasoning that makes the sibling-session bullet's
  "same-UID residual" acceptable.
- **Tokenless requests** (the human at an interactive shell): keyed on the
  pseudo-terminal instance as the grant scope; same touch flow; revoked when
  that terminal closes. Linux gives a closed terminal's `/dev/pts/N`, inode
  number and device number to the next terminal, so the path names no instance.
  When it resolves a request, the daemon opens the submitted path with
  `O_PATH`, outside `State` and in the daemon's mount namespace, and answers
  `NO_SCOPE` unless it reaches a devpts terminal node: a virtual console, a
  serial line or a standard input opened through `/dev/tty` gets `NO_SCOPE`. A
  symlink to a devpts node is accepted, and the submitted string stays the
  label. The daemon holds that descriptor while a request or grant refers to
  the terminal. devpts unlinks a terminal's node when the terminal closes and
  never links it again, so a later request joins a held instance only when the
  held node is still linked after the new path was opened. A terminal that
  reuses a closed terminal's number is therefore a different scope and needs
  its own touch, whether or not a sweep has run. Every check of a terminal
  scope reads the held node with `fstat`, not the path, in a worker outside
  `State`: the sweep, the delivery lookup, the retry preflight and sops
  permit, and the validators that run before a grant is installed or a failed
  attempt is requeued. At most 128 instances are held at once; a request for
  another gets `TOO_MANY_PENDING`. A finished request keeps its terminal until
  it is pruned, so a same-UID process that opens 128 terminals can hold that
  limit for up to twice the request lifetime (the same-UID residual).
  Tokenless requests are rejected outright from PTYs registered as
  agent-session ttys, and their scope is retained in the journald audit
  event. That check compares the submitted string, as before, so another
  spelling of an agent's path passes it. The daemon does not check that the
  caller is on the terminal it names (the same-UID residual above). A terminal
  that closes after the last check can still race a send or a launch. The open
  runs on the request's connection lane, so a path whose open blocks stalls
  that lane, not `State`.
- Requests from other-UID peers: refused by the socket node, which is owner-only
  (`S_IFSOCK`, this uid, mode exactly `0600`) from the moment it can be
  connected to — created under `umask 0177` on the bind path rather than
  `chmod`ed afterwards, since a peer that connected before a later `chmod`
  would sit in the backlog carrying a mode the node never had; owned by systemd
  (`SocketMode=0600`) under socket activation. The daemon proves that shape on
  both paths before it serves — `stat` of the path it bound, or of the address
  the activation fd is bound to — and refuses to start otherwise. `SO_PEERCRED`
  is a double-check against that mode being bypassed, and it is deliberately
  coarse: systemd's mount protections put a *user* unit in a private user
  namespace mapping only its own uid, so the kernel reports *every* other real
  uid — another user, root, a container's subordinate uid — as the overflow uid
  (65534, the kernel default; a host that changes `kernel.overflowuid` fails
  closed). The double-check accepts that one value and the daemon's own uid,
  and refuses any other mapped uid. Who connects is therefore decided by the
  node's mode in the peer's own namespace: the owning uid, or a process in a
  sysbox container whose id-mapped mount presents the owner's files as its
  own — the box user, running the session the box exists for. An admitted
  overflow peer has exactly a same-uid host process's standing, including the
  tokenless tty path and the `GRANTS`/`DENY`/`LOCK` controls: the same-UID
  residual accepted above, not a new one. Token plus pidfd ancestry, walked
  over host `/proc` (which container pids share), still bind every session
  request. `tests/e2e-sysbox-peer.sh` proves the shape end to end: the
  socket-activated, mount-protected daemon serves a registered container
  session's child (audit line `peer_uid=65534`, verified session scope) and
  refuses a second container process presenting the same token while the
  registrant is alive. Rejected: admitting the overflow uid only for
  `REGISTER` and token-bearing requests — it would refuse a box's `UNREGISTER`
  and controls, need a protocol bump to carry a session on them, and defend a
  boundary the socket mode already holds.

### Grant lifecycle

```
request → pending → decrypting → granted ──(session end | lock | its own ttl)→ revoked+zeroized
                        ├─ retryable hardware failure → pending at the queue tail, retried after max(cooldown, 1 s)
                        ├─ DENY / LOCK after an attempt → denied
                        ├─ expiry → timed out
                        └─ non-retryable decrypt error → failed
```

- The queue ties each attempt and reply to the registration that passed
  ancestry. Denial, expiry, retirement and `LOCK` cancel its logical result
  and wake waiters. `LOCK` also denies a pending retry and leaves untouched
  requests queued. The attempt retains the single hardware slot until its
  children are cleaned up. It checks permission before starting both the
  reachability probe and sops, drains their output with size and time limits,
  and measures cooldown from cleanup when a child started. A retry goes to
  the back of the queue with its original deadline. It waits for both the
  cooldown and a one-second minimum retry delay.
  A tokenless request reserves a validation slot before touching hardware.
  Separate workers check terminal or Oh My Pi process liveness after a
  successful attempt. A separate pool checks terminal liveness before
  requeueing a failed bridge probe or missed touch. If sops reports a
  transport failure, the terminal request ends with `YUBIKEY_UNREACHABLE`.
  When the hardware becomes available, the first eligible request in queue
  order gets the turn. A selected terminal retry keeps that turn for a bounded
  preflight check. The probe permit checks its deadline, and the sops permit
  uses a new check after ciphertext open. Each check is bounded by one second
  and the original request deadline. Redundant separators and `.` share a
  reservation. It preserves `..` because a symlink can change where it resolves.
  A lookup blocked in the kernel keeps its reservation and worker until it
  returns. Success validation has eight active reservations and sixteen
  workers. Retry-failure checks use four separate workers. An expired success
  drops plaintext. Completion requires the same attempt and lock generation.
  Concurrent waiters are coalesced **only** for the same `(scope, key)`, and
  only for a secret: a second `GET` or `REQUEST` for that pair joins the
  request already pending or decrypting. A capability is never coalesced: a
  second `AUTHORIZE` in a scope that already has one pending or decrypting gets
  `TOO_MANY_PENDING`. One scope's approval never creates another scope's grant.
- Revocation triggers: plugin session-end event (primary), `secrets lock`
  (wipe all + revoke all), and each grant's own backstop -- 12h by default,
  or up to the `SECRETSD_MAX_REQUESTED_GRANT_SECS` ceiling (24h by default)
  for a grant created by an explicit `--ttl` request.
- Grants live in broker memory. A fresh OpenCode plugin instance issues a new
  token when it opens a saved session. The omp extension issues a new token
  and registration when it opens a saved session or changes the owner's ID.
- The client aborts in-flight requests, unlinks the token file and sends
  `UNREGISTER` for the anchor name. Owner shutdown gives the handshake and
  command one second. The daemon uses one retirement transaction for
  unregister, displacement and confirmed reap. It removes grants, pending
  approvals and receipts for the registration and preserves learned agent
  terminals and unrelated scopes.
- A grant cannot take back a value a process already read. So in omp on
  Linux, when the owner's session ID changes (`/new`, `/resume`, `/fork`),
  the extension registers the next identity, then, as a best effort, signals
  the processes that may hold a human-tier key from a retired identity.
  - Scope: processes omp started. That is its descendants, found through
    `/proc/<pid>/task/<tid>/children`, and any process, in the tree or not,
    whose initial environment names a token file this tree gave up. Only
    this tree minted those paths (each has a random suffix), so such a
    process most likely inherited the tree's environment, for example a
    daemon that an MCP server started. Any process of the same uid could
    copy the variable; the stop trusts that uid.
  - Holders: in that scope, a process with a variable named like a
    human-tier key. The names are every name a `secrets list` in that omp
    process reported; the stop waits up to five seconds for the list that
    session start began. If every list succeeded and none named a key,
    nothing stops; a key added and removed between two lists escapes this.
    If no list named a key and a list failed or did not finish, every
    descendant that names a retired token file is a holder too, at the
    first look and after it, unless one of omp's helpers runs above it.
  - A process whose environment cannot be read (one that made itself
    non-dumpable, such as `sudo`, `forward port` or gpg-agent) shows
    nothing. It stops under a stopping process or with a holder's group.
    Otherwise, if it is a descendant of the same uid that runs under no
    process naming a token file not retired, the notice names it and the
    stop does not signal it.
  - Never signalled: a process that names a token file the stop does not
    cover (the current one, a nested omp's, or one a re-key retires while
    the stop runs). A process under one stops only for what it shows
    itself, never as a process under a stopping one or as a member of a
    holder's group. omp's own process group never counts as a holder's
    group; a holder in it stops alone.
  - Never signalled either: one of omp's own helper processes, whose name
    begins `omp ` (the rule the omp walk above uses), such as omp's daemon
    (`omp daemon`). The daemon keeps the environment of the session that
    started it, so it names that session's token file, and it serves every
    session. That token file, also one still in use, does not count for
    what runs under the helper. A process under a helper stops only for
    what it shows itself unless a process the stop ends runs between them:
    a holder under omp's daemon stops with its descendants. A group a
    helper leads is not a holder's group.
  - Each holder stops with its descendants. A holder in a process group the
    tree made (an MCP stdio server's) also stops each process of that group
    in the scope, so a wrapper that started it ends too. Processes that hold
    only agent-tier keys stop only that way. Each signal goes to one
    process, never to a group: a group can hold a process the stop cannot
    see.
  - The first look reads each process that the listing of `/proc` or the
    walk down omp's tree shows; the two run at once, so a process can show
    in only one. From it the stop takes the holders and their groups.
  - SIGTERM, then SIGKILL after one second to whatever is left, including
    each process under a stopping one, and each new process whose first read
    names a retired token file and whose second shows a holder's evidence: a
    human-tier key, or, when no list named a key and one failed, a retired
    token file, if the process runs in omp's tree at that read with none of
    omp's helpers above it. A new process that names a retired token file
    and no key, such as a build that a language server or an agent shell of
    the retired session starts, holds only what its parent gave it, and the
    stop judges that parent itself; a child that a holder forks without exec
    keeps the holder's key. Such a process is read in two looks, at least
    100 ms apart, before the stop takes it, because between fork and exec a
    child still shows its parent's environment. The second read finds it by
    pid and start time, also after its parent exited. Under a process that
    names a token file not retired, only a holder's evidence takes it. A
    notice names only the signals the kernel accepted, and says only that
    each process the stop signalled has ended or still runs (also one
    signalled before and unreadable just before SIGKILL). It names each
    process the stop did not signal because it could not read it again: read
    only once before the stop ended (unless a read as it returns finds it
    ended, naming a token file not retired, or, outside a stopping process,
    showing no holder's evidence; that read and a check of its start time
    run synchronously), or unreadable just before its signal. It names each
    process that hides its environment as above, and each new process whose
    first read named a retired token file and which hides its environment by
    the second.
  - The stop sends no signal until the broker steps of the latest re-key,
    which register the identity in use then, are done: an MCP server that
    omp starts again after the stop presents that identity's token file to
    `secrets`. An omp whose MCP manager runs each server itself (v18, such
    as 8f4e9c8e) does so at once when the server's transport closes; omp
    19.9 does so when the session reconnects to the server, which can
    follow at once. That wait can be long, so after it the stop reads each
    process again just before its
    own signal: first the processes above it, from the parent it has then,
    each checked once read to be the parent of the process below it still;
    then, synchronously, the process itself, so one that changed identity
    meanwhile is judged as it is now. The stop does nothing else between
    that read and the signal, though the process can still run between
    them. It leaves out each one that names a token file not retired by
    then, or runs under one and shows no holder's evidence itself. The stop
    records each process whose latest read, checked by its start time,
    named such a token file, and the parent it reads each process under. A
    process counts as under a recorded one if its recorded parents, or the
    parents the walk finds, reach one. Once found so, it stays so until it
    ends: a signal that ends a process moves what runs under it to another
    parent, a listing of a process's children can leave one out when
    another child exits during the read (proc_tid_children(5)), and the
    process above it can change to the retired identity. A process read
    naming such a token file, then a retired one or none, is no longer
    recorded: it keeps what the stop found under it before, but a child it
    starts after that change counts as under one only for the processes
    above it. A process the stop ends whose last read named such a token
    file is read again before each look judges what runs under it, and the
    parent of each process it ends is read again after each listing of its
    children: when that parent changed, a child the process starts after
    that counts by the parent it has then, found among the processes that
    look read, or else read then with its environment, which counts if the
    process, read again, still runs under it; it is recorded before what
    the listing showed. A process gone by that read keeps the parent the
    look read it under; one the look did not read counts only if the record
    holds it already. A record that changes keeps what it showed before for
    each process the stop found under one. A child the walk down lists
    counts if its row names as its parent a process the walk read whose
    start, read again after the child's, is unchanged, since a parent that
    ended leaves its pid to a later process.
    A subreaper above adopts the children of a process that exits, so a
    child whose parent ended is read again, and counts if a process the walk
    read, still running, is its parent by then.
  - A read of a process's environment with no bytes, which a process shows
    for a moment while it execs or exits, says nothing of it and changes no
    record. The first look reads it up to three times in all, 100 ms apart;
    a process that still shows none holds no key, so the stop takes it only
    with a holder's group, and the notice does not name it. A later look
    reads a new process that shows none again in the next listing, up to
    three listings. It does so too for one whose first read, checked by its
    start time, shows none, unless it runs under a process the stop ends:
    the first read of a new process is not checked, so only a checked read
    ties a retired token file to it. One still waiting for a listing as the
    stop returns, such as one new in the last look, is read then, between
    two reads of its start, and the notice names it if it names a retired
    token file and shows a holder's evidence. A process read once stays
    so, for a later look to read again; the walk up and the read just
    before a signal read again, as
    after a failed read. A process read once with an empty environment
    shows no bytes at each read: the stop never signals it, and the notice
    names it.
  - A read of `/proc` that fails without saying the process is gone or
    cannot be read by this uid (out of file descriptors, for example) is
    tried three times, 100 ms apart. The reads of the environment and
    `stat` just before a signal run synchronously, so that the stop does
    nothing else between them and the signal; when one of them fails so,
    the stop tries again from the walk up. A process still unread then just
    before its signal is not signalled and the notice names it; any other
    such read ends the stop with a warning.
  - Re-keys that overlap share stops: one runs and one waits. Each covers
    the token files retired when it starts; one a later re-key retires waits
    for that re-key's broker steps. A re-key waits for its stop at most 25
    seconds (omp gives a handler 30); then it gives only a notice that the
    stop goes on. If the broker is down, the next request registers the next
    identity.
  - The stop's notices show in a widget until the person's next input, and
    each switch replaces it: omp 19.9 redraws the transcript after a `/new`
    or `/resume` switch, which drops a notice line. Without a UI they go to
    stderr.
  - An MCP server that omp starts again runs under the next identity only
    when it starts from this process's environment: at once in omp v18;
    in omp 19.9, whose MCP host never restarts a unit, only when the
    session reconnects (a tool call that fails before its request is sent,
    a lost link, or `/mcp reconnect`). Until then the host starts the
    server again for the next request from the spec it stored, which names
    the retired token file, so its `secrets` call fails and no key leaks.
    Each key a server under the next identity reads needs a grant of the
    next session, which servers that read the same key share. Other
    stopped processes stay stopped. With `mcp.shared` on, omp 19.9's
    default, omp's daemon starts each MCP server, and secretsd refuses a
    `secrets` call under the daemon (`FOREIGN_CALLER`), so no such server
    holds a human-tier key and the stop has nothing to end there.
  - A value that omp's config takes from a `!command`, such as an MCP stdio
    `env` value or an http header `!secrets get KEY`, is held by omp, not by
    a process the stop can end. omp keeps each result for the life of its
    process and runs the command again only on a reconnect, `/mcp reload`,
    or, for a header, a 401 or 403. omp 19.9 starts a stdio server again
    from the spec it stored, whose environment holds the value, and sends
    the header as it is. So the next session's server can use the old key
    with no grant, and neither the stop nor `UNREGISTER` reaches it. A
    server whose command is `secrets KEY -- <server>` reads the key only
    through a grant, and does not have this gap.
  - Without `/proc/<pid>/task/<tid>/children` (`CONFIG_PROC_CHILDREN`)
    nothing stops and the extension warns.
  - The stop sees a process only while it is omp's descendant or names a
    retired token file. One that leaves omp's tree with no token file in its
    environment before the stop sees it keeps running, for example a child
    forked on SIGTERM whose parent exits at once. A child that a process
    the stop counts as under one that names a token file not retired
    starts after the stop last read that process's children (in a look, or
    just before its signal), and that the process's exit moves before the
    stop reads the child under it, is judged by the parent it has by then.
    A process outside omp's tree that hides its environment shows no token
    file, so the stop does not see it and the notice does not name it. A
    process that read a key can also copy it anywhere. `secrets lock` does
    not stop holders.
- `/restart` replaces the omp image in the same PID. If the daemon never
  applies `UNREGISTER`, processes in that tree holding the old token can
  still use it, subject to grant expiry or revocation. Per-anchor names keep
  legacy commands accepted after a restart from reaching the new anchor.
- Plaintext lifetime = union of active grants for that key; zeroized when
  the last grant dies.

### Connection leases

The broker accepts `HELLO` with `version=4` or `version=5` and echoes the
requested version, current instance and wire authority epoch. The handshake
consumes its connection. Unsupported versions return `VERSION_MISMATCH`.
The Rust command-line client, Forward, Oh My Pi and OpenCode use version 4.

A host opens a lease on a fresh socket to the same listener.

```text
REGISTER_LEASE\tversion=5\tinstance=<instance>\ttoken=<token>\tsession=<name>\n
OK\tstatus=registered version=5 instance=<instance>\n
```

The opener takes exactly these four fields in any order and at most 320 bytes
including its newline. A `REGISTER_LEASE` line that reaches 320 bytes without
a newline is refused at once, without waiting for the 4,097-byte short-frame
buffer. The instance and token take 32 and 64 lowercase hex digits,
respectively. The name starts with an ASCII letter or digit and takes up to
128 ASCII letters, digits, underscores or hyphens. Both token and name must be
vacant. Their collision returns `BAD_REQUEST` with reason
`lease credentials already registered`, also when the table is full. An old
instance or terminal owner or stream returns `DENIED`. A full lease table
returns `INTERNAL` with reason `lease capacity reached`. A refused opener
acquires no registration ID. Short operations use the ordinary token and
ancestry checks.

The readiness loop installs watches on the exact stream and pinned owner
before it takes the authority lock, because watch insertion can sleep in the
kernel. Under that lock, the same one as socket accept, it checks every
existing lease for terminal state with zero-time polls of eight leases at a
time, retires the terminal rows, checks the instance, vacancy and capacity,
rejects buffered input after the opener, and requires the new stream and owner
to be live. It then sends one complete nonblocking acknowledgement and
publishes the row before it releases the lock. An old lease that closes while
the opener waits for the lock is therefore retired before the replacement is
acknowledged. Watch removal and waiter wakeups follow the lock. An incomplete
send leaves no row or registration ID. Once acknowledged, any input, write
shutdown, end of file, socket error, or owner exit retires that connection's
registration through the same transaction as legacy retirement. A retirement
that commits outside the loop writes a coalesced eventfd wake, and the loop
then releases the watches and stream of each lease whose row is gone.
Permission checks also poll the exact stream and owner with zero timeout at
token resolution, hardware launch, attempt completion and final authority
delivery.

The host holds the lease socket in its own process, opens it with close-on-exec
and excludes it from child descriptor mappings. A native fork-only child must
close any inherited copy. The host completes write shutdown before opening a
replacement. The broker detects owner exit before reap even when a child holds
a copy. A copy held across same-process exec keeps the stream open, so the exec
case depends on the host's descriptor discipline.

Level-triggered `epoll` admits 64 ordinary and 16 overflow first frames. Each
has 250 ms from daemon accept to complete a line, even if it starts empty. A
complete short frame before write shutdown still reaches its worker. At 80
slots the loop pauses the listener watch and leaves new arrivals in the kernel
backlog. The loop retires closed leases and expires old frames before admitting
new connections. It accepts at most 32 sockets and commits at most eight
leases per turn. Complete lease openers wait in a first-in, first-out queue and
keep the loop runnable without another kernel event. Established leases hold
no frame buffer or request worker. The four short lanes keep their existing
worker and queue limits, including a separate subscription lane.

The packaged service allows 2,048 descriptors. Registration capacity reserves
128 descriptors for the rest of the daemon and 262 for short connections and
subscribers, then splits the remaining descriptor budget evenly between legacy
pins and lease stream/pin pairs. The maximums are 512 legacy rows and 256
leases. The daemon reports the effective caps at startup. At descriptor
exhaustion, it pauses accept and continues established watches. A spare
descriptor lets it accept and close one queued connection on process-wide
exhaustion. A failed peer pin or listener watch rearm pauses accept for 25 ms,
and a failed lease watch refuses only that opener. Established leases stay
live in each case. Systemd restores blocking mode when it passes the shared listener
to a service, including on rollback.

### Capabilities

A capability is a touch-gated yes/no authorization, not a secret. Its only
content is the human's fresh decision. Its `CAP_<NAME>` file exists only as the
YubiKey ceremony fixture that the broker decrypts to make that decision.

The `CAP_` namespace is AUTHORIZE-only. `GET` and `REQUEST` for a
`CAP_`-prefixed key fail with `NOT_HUMAN_KEY` before the broker locates or
decrypts a file, and the capability plaintext never leaves the daemon.
Capability files are human-tier files: recipients are the policy, so they use
the same `.sops.yaml` creation rule as other human-tier keys — YubiKey plus
recovery recipients only.

Every `AUTHORIZE` runs a fresh ceremony (a real touch). It first revokes any
cached grant for that capability and queues a new decrypt; capabilities are
never served from the grant cache. Caching a yes/no decision would defeat the
purpose of asking the human again. Ordinary human-secret grants retain their
normal cache behavior.

A successful authorization mints a 32-byte, 64-hex-character receipt. Receipts
are single-use, expire after 60 seconds, use constant-time comparison, and are
never logged. Each receipt is bound to its capability: a receipt for one
capability cannot redeem as another, and a mismatched redemption leaves it
available for its intended capability.

`secrets lock` clears outstanding receipts, grants and redeemed capabilities.
Retiring a session also removes its outstanding receipts. If that session
exported a redeemed capability in the current wire authority epoch, the
broker advances the epoch once for the retirement transaction. A dedicated
publisher delivers epoch changes to subscribers independently of terminal
checks and session reaping. An advance invalidates all redeemed capabilities
in that epoch while other sessions' outstanding receipts and approvals remain
usable. The export stays recorded after the capability expires in the broker,
since a consumer can start its local expiry later.

The broker revalidates a successful `GET`, `REQUEST`, `AUTHORIZE` or `REDEEM`
while holding the state lock through one nonblocking socket send and its
audit entry. `HELLO` reads and sends the current authority epoch under the
same lock. Bytes the kernel accepted before revocation can still arrive.
A partial `GET` reply records `write_failed` and the number of plaintext
bytes the kernel accepted, excluding the response header.
Forward uses the epoch at its final live check and on subscriber events to
close revoked grants.

The capability protocol is line-oriented and tab-delimited:

```
AUTHORIZE\tcap=<name>\ttoken=<64-hex>\n
AUTHORIZE\tcap=<name>\ttty=<path>\n
AUTHORIZE\tcap=<name>\n
    → OK\tstatus=authorized receipt=<64-hex>\n
REDEEM\treceipt=<64-hex>\tcap=<name>\n
    → OK\tstatus=redeemed cap=<name> instance=<id> epoch=<n> ttl=<seconds>\n
```

The token and terminal forms are scopes. The scope-less form makes the broker
use the pinned caller's nearest omp process, and only `AUTHORIZE` accepts it.
The walk to it stops, with no scope, at one of omp's helper processes.
The authorization reply is a receipt, never a capability value. The shared
client waits at most 120 seconds for that reply. The default request time to
live is 90 seconds; when the daemon has a longer request time to live, the
client stops waiting first.

## Approval UX

1. Agent or interactive shell requests a human-tier key.
2. The broker creates the pending request and starts the decrypt. The YubiKey
   blink is the unspoofable physical prompt; no software channel or client
   acknowledgement gates this step. The operator initiates the request, and
   the structured journald event is the sole after-the-fact attribution when
   asking why the key blinked.
3. **One successful touch completes the grant.** A retryable hardware failure
   starts another attempt while the request time to live remains. Each attempt
   needs its own touch. `secrets deny <id>` and expiry are final. `LOCK` is
   final after the request has made an attempt.
4. **Single-flight**: at most one YubiKey operation is in flight; the broker
   waits out the hardware touch cache before starting the next pending
   decrypt, so one touch can never approve two requests. With cached-touch
   keys (the default assumption) that wait must exceed the 15s PIV cache; an
   operator whose every human-tier key is touch-policy Always declares
   `SECRETSD_TOUCH_POLICY=always`, which removes the floor because each
   decrypt then demands its own physical touch. The declaration is trusted,
   not probed: a false `always` on cached hardware reopens the
   one-touch-two-grants window for queued requests. A retryable failure moves
   to the back of the queue. Each retry waits the longer of the configured
   cooldown and one second. The hardware cooldown starts only when a child
   finishes cleanup. Per-scope pending-request limits with backoff after deny
   or timeout prevent one hostile or broken session from flooding the queue
   and locking out legitimate grants. The broker services `secrets deny`
   and `secrets lock` immediately, ahead of the queue.
5. Devbox approval requires the YubiKey tunnel. After a failed probe the
   broker checks that the terminal still exists before requeueing. If the
   bridge socket is absent, the retry runs no probe and starts no cooldown.
   At preflight, a closed terminal, whose held node is unlinked, denies the
   request. A check that misses its budget or finds no free lookup worker
   returns `YUBIKEY_UNREACHABLE`. Delivery refuses cached authority in both
   cases.
   A terminal-scoped sops transport failure returns `YUBIKEY_UNREACHABLE`
   immediately. Registered and Oh My Pi process scopes can retry within
   the original deadline.
6. Every terminal `GET` and `REQUEST` success requires a bounded liveness
   sample before delivery. Concurrent replies for the same scope, the
   submitted path and its terminal instance, share an in-flight lookup.
   Equivalent spellings share a reservation, but use only observations for
   their exact scope. The final send checks the sample deadline, grant
   identity, grant lifetime, and lock generation.
   Independently, the sweep offers work about every 100 ms and admits at most
   four lexical keys at a time. A first-in, first-out queue keeps waiting keys
   in order as grants change. New and reappearing keys join the tail. A full
   pool leaves the next eligible key at the head and the dispatcher still
   observes shutdown. A key that stays eligible with `P` keys ahead of it
   waits through at most `P` other admissions before it gets a turn. Equivalent
   lexical spellings share one reservation. The worker samples each scope
   separately. If a lookup confirms within its budget that the terminal
   closed, the lookup retires every grant ID it captured for that scope, even
   if publication waits for the state lock. Delivery and retry preflight
   publish the retirement before returning a confirmed disappearance to
   waiters. Later replacements survive. A lookup that misses its budget leaves
   the grant table as it was; a held node whose `fstat` fails counts as closed.
7. A terminal can close after a valid sample and before launch or send; that
   race remains. A later terminal at the same path is a different scope, so
   reuse of a path between samples cannot reach a closed terminal's grants. A
   100 ms sweep gives the broker a chance to observe a close when a worker is
   free. Lookup capacity is finite, and a lookup keeps its reservation until
   its system call returns.

Future (config-flip, no architecture change): explicit `secrets approve
<id>` mode — approval runs in the human's TTY, which is what pinentry
needs, so PIN+touch (`pin-policy` change) becomes possible per-key.

## CLI / tool surface

```
secrets get KEY [--ttl DURATION]        pre-authorizes: asks the broker for a grant
                                       (touch if none is live) and prints one JSON
                                       status object, nothing else. --ttl bounds
                                       only a freshly created grant (45s/30m/2h/8h,
                                       capped server-side); omitted keeps the
                                       default 12h backstop
secrets get KEY --value                prints the secret; the only form that does,
                                       with its store named on stderr
secrets get KEY --no-request           status without asking, so it never triggers a touch
secrets KEY -- cmd                     injects into a child environment, never prints;
                                       names each key's store on stderr first
secrets list                            names each key and its source; decrypts agent tier locally
secrets sources                         lists configured source roots
secrets edit [--source NAME]            edits an agent-tier source file
secrets edit-local [--source NAME]      edits an agent-tier local source file
secrets edit-human KEY [--source NAME] [--local]
                                        edits a human-tier key file from a terminal;
                                        otherwise reads stdin and creates or rotates it
secrets grants                          lists what a restart would end: secret grants,
                                        requests that wait for a touch, receipts not
                                        yet redeemed, capability grants (see below)
secrets deny ID                         rejects a waiting request by the id that
                                        secrets grants shows
secrets lock                            ends every grant of every session, tty and omp
                                        process, every receipt and every capability
                                        grant; rejects each request that has started
                                        a decrypt, and leaves the others queued
secrets approve [id]                    reserved for explicit-approve mode
MCP: secrets_request(key)               grant flow trigger; no values returned
```

Capabilities have no `secrets` subcommand; consumers such as `forward` speak
`AUTHORIZE` and `REDEEM` directly to the broker.

`secrets grants` answers with up to two tab-separated tables. The first, under
`SECRET GRANT\tSCOPE\tEXPIRES`, has one row per live secret grant: the key, its
scope (`session`, `tty <tty>` or `omp <pid>`) and its time to expiry in whole
seconds, the three fields that `secrets get KEY --no-request` reads. The
second, after one empty line when the first is there, under
`KIND\tNAME\tSCOPE\tSTATE\tEXPIRES`, has one row per request that waits for a
touch or is decrypting (with its state and the id that `secrets deny` takes),
per receipt not yet redeemed, and per capability grant. A tokenless request
names its tty itself, so each control character in a `tty <tty>` scope is
written escaped and cut at 256 bytes (as the audit line writes it), and no
reply carries one. When the second table would not fit in one 4096-byte
reply, secretsd drops rows from its end and writes a last `more` row with the
count dropped, or leaves the table out when not even its header and that row
fit. The broker renders both tables under the state lock and writes the
snapshot outside the lock. It resumes short writes within one two-second
deadline for the header and body. Raw clients can read the complete first
table even when it exceeds 4096 bytes. The Rust client caps replies at
4096 bytes. The answer is `no active grants` only when none of the four kinds
is live. A restart of secretsd then ends no grant, request, receipt or
capability grant. It still drops the session registrations, which the answer
does not list. Two limits:

- A daemon older than this listing, one whose answer starts with
  `KEY\tSCOPE\tAGE`, lists only secret grants, with their age in place of their
  time to expiry. Its `no active grants` does not show that a restart ends no
  request, receipt or capability grant.
- A capability row shows secretsd's own deadline for that grant,
  `SECRETSD_MAX_GRANT_SECS` after the redeem. Nothing tells secretsd when the
  browser grant made by `forward browser grant` ends, and that grant can end
  before the row does: at its own `--ttl`, or earlier when `forward serve` ends
  it or restarts. So the row shows about the latest time the browser grant can
  live, not the time it ends.

### Every answer names its store

A machine can run more than one secrets CLI — this one, and whatever
broker-backed CLI a deployment also installs — and both answer the same key
names. On 2026-10-26 that cost real work: one key name held a different GitHub
App key in a local sops file and in a cloud-backed broker, agents read this CLI
believing they had read the other, and reported the wrong key. So no surface
leaves its store to the reader's assumption:

- **Status** (`secrets get KEY`, `secrets get KEY --no-request`) prints the
  tier, the store and the file or socket that answers:
  `{"key":"K","tier":"agent","store":"sops file","source":"dotfiles","path":"/home/u/.dotfiles/secrets.env"}`,
  or
  `{"key":"K","tier":"human","store":"secretsd daemon","source":"dotfiles","socket":"/run/user/1000/secretsd.sock","grant":true,"ttl":null}`.
- **Values** (`secrets get KEY --value`, `secrets KEY… -- cmd`) write one line
  to stderr before the value reaches stdout or the child's environment:
  `secrets: K from agent tier, source dotfiles (/home/u/.dotfiles/secrets.env)`,
  or `secrets: K from human tier, source dotfiles, granted by the secretsd
  daemon (/run/user/1000/secretsd.sock)`. Values go to stdout and the child
  environment only; the notice never holds one. Consumers read stdout (an
  `apiKeyHelper`, an MCP server's stdio protocol, a credential helper), so the
  notice costs them nothing and puts the store in their logs.
- **Refusals** name where the client looked: a missing key lists every
  agent-tier file and human-tier directory it searched, an ambiguous key names
  both files, a daemon refusal names the socket it asked, and a decrypt or
  listing failure names its file or directory.
- `secrets list` labels each key with its source.

A human-tier source is the root this client's own configuration resolves the
key to — the same resolution that decides the key is human-tier at all, and
the file the daemon then decrypts under the shared `config.toml`. The wire
carries no source field, so a client upgrade needs no daemon restart and costs
no live grant; a daemon reading a different configuration than its client is
out of scope here, and the daemon's own `source=` audit line is the record
that settles it.


## Migration status

The per-key human-secret migration is complete. Deployments configure all
secret roots in `config.toml`; duplicate human keys across roots, or between
`<KEY>.env` and `<KEY>.local.env`, are rejected as `AMBIGUOUS_KEY` rather than
resolved by precedence.

## Verification

- Agent tier unattended (must not regress):
`ssh devbox '~/.dotfiles/shims/secrets get ANTHROPIC_API_KEY'` — reports status
  interaction, no broker involvement.
- Grant flow: from an OpenCode session, `secrets get DEEL_API_KEY --value` → YubiKey
  blink and touch prompt.
- Cross-session isolation: session B requesting a key granted to session A
  gets its own pending request, never A's value.
- Revocation: end the session → its grants end, and `secrets grants` lists none
  of them → the next request requires a touch again. `secrets lock` same, for
  every session.
- `secrets list` produces zero YubiKey interaction (strace-verifiable).
- Store naming: `secrets get KEY` prints the file or socket that answers,
  `secrets KEY -- cmd` writes one stderr line naming each key's store and no
  value, and a refused key names every place the client looked.
- Recipient check: agent age key fails to decrypt every
  `secrets.human.d/*.env`.
- Duplicate-key bypass: a human key planted in `secrets.env` → shim fails
  closed, never serves the agent-tier copy.
- Token-strip: unset `SECRETSD_SESSION_TOKEN_FILE` inside an agent session
  → request uses the tokenless scope (or is rejected if the PTY is registered),
  never inherits the session's grant. On omp the extension re-exports the
  variable at the start of every bash call, so the strip holds for the rest of
  the command that performs it.
- Broker restart mid-session → clear re-approval message, no hang.
- Recovery path unchanged: `SOPS_AGE_KEY=$(op ...) sops -d
  secrets.human.d/<KEY>.env` on the laptop only.
- Capability grant: a registered session sends
  `AUTHORIZE\tcap=browser\ttoken=<session-token>`; the YubiKey blinks and one
  touch returns a receipt. A fresh AUTHORIZE runs a fresh ceremony.
- Capability namespace: `GET\tkey=CAP_BROWSER\t...` refuses with
  `NOT_HUMAN_KEY` without a decrypt.
- Receipt replay: redeem a receipt for `browser` once, then redeem the same
  receipt again; the second redemption is denied.

## Future extensions (explicitly deferred)

- Per-key TTL *policies* (a default baked into a key's own configuration)
  and per-use approval mode remain deferred; grant records carry their own
  capped `ttl` now, not just created-at.
- Explicit-approve + PIN mode (see Approval UX).
- Claude Code human-tier support via process-ancestry anchoring.
- Migrating agent-tier storage to per-key files / per-key recipient sets
  (e.g., laptop-only keys) — the "recipients are the policy" model already
  covers it; pure churn today.
