---
name: using-forward
description: Use for anything crossing the laptop-devbox boundary through `forward`. BEFORE any `browser` tool call meant to reach the operator's own Chrome, whenever `browser open` times out, and before asking the operator to connect their browser: the relay is locked per session until `forward browser grant` is approved on the operator's YubiKey, and the grant prints a CDP endpoint for `app.cdp_url` (`app.relay: true` times out even with a live grant). When the operator needs to see a web app or TCP service running on the devbox or inside an agent box: `forward port <ports>...` makes the operator's laptop's localhost:<port> reach this machine's loopback while it runs. Also before a login inside a box whose redirect targets a localhost callback port known in advance. Triggers - browser relay, drive the operator's Chrome, real login, `Browser open timed out`, `forward doctor`, `forward browser grant`, `app.cdp_url`, forward port, port forward, ssh -L, box loopback, show the operator the app, preview a local UI, dev server in a box, laptop localhost, localhost link for the operator.
---

# Using forward

Two procedures: driving the operator's Chrome from the devbox, and showing the operator a local port.

## Driving the operator's Chrome

The operator's Chrome is reachable from this devbox through `forward`, the CLI that owns every
laptop↔devbox channel (URL opening, file preview, YubiKey, audio, and the browser relay).
The relay is **gated**: it stays locked for a session until the operator approves a grant on
their YubiKey. The `browser` tool does not know this. When the relay is locked it waits for an
extension handshake that can never arrive and reports a bare `Browser open timed out after
30000ms`, which reads exactly like "Chrome is not connected". It is not that.

### Not for our own applications

The relay is for third-party sites only a person is logged into. **Our own deployed apps never
need it, and asking the operator for a screenshot of one is a red flag that the wrong path was taken.** The Trajectory Labs Platform signs a headless Chromium
in with a bearer the `tl` CLI mints (`tl platform bearer --as svc-proof --stack production` for a
surface's shape; the operator's own `tl platform bearer --platform <url>` for gated content),
added to `platform.trajectorylabs.com/api/*` requests only. The recipe and its failure modes:
`docs/solutions/2026-09-18-render-production-platform-without-a-human-browser.md` in agent-c.
Reach for a grant only after that path cannot render the surface, and say why in the ask.

### The rule

**Never diagnose a relay timeout by retrying it, and never ask the operator to connect their
browser.** Run `forward doctor` first. It names the state of every channel in one line each:

```
browser relay: locked at 100.100.92.97:12803 (no grant)
browser grant: none for this session — forward browser grant --ttl 30m
```

That pair means: the relay is fine, this session has no grant. Ask for one:

```bash
forward browser grant --ttl 30m
```

It opens a touch window of about 15 seconds. After each missed window, the
broker waits for its cooldown and starts another decrypt, so the key blinks
again until the request's time to live ends (90 seconds by default). `TIMEOUT`
means no attempt received a touch during that whole request lifetime. On
success it prints the session-local endpoint, e.g. `http://127.0.0.1:38987`,
and leaves a small `forward browser relay` process behind to serve it — that
endpoint is served **here**, on the loopback of whatever machine ran the
command, so it works the same from the host and from inside an agent box.
`forward doctor` then reads `browser grant: live for this session at
http://127.0.0.1:38987 (1779s left) — endpoint served here; the laptop side is
not probed from forward`.

A Legion pane runs under `omp` without `--resume` and has no terminal. It does
not need a session token for `forward browser grant`: the broker uses the
caller's nearest omp process as the capability scope. A named service that
omp's launch broker runs has no such omp: the walk stops at the broker, which
serves more than one session, so run the grant from the session's own shell.

Run `forward browser grant` from the pane's bash tool, not from omp's eval
kernel. The eval kernel is itself an `omp` executable, a child process of the
pane's omp, so a grant started from the kernel anchors on the kernel process:
its endpoint admits only the kernel and the processes below it. A grant started
from the bash tool anchors on the pane's omp.

Run one grant at a time. Two grants started from one session's bash tool share
one scope, and the broker holds at most one pending capability request per
scope. A second `forward browser grant` started while the first still waits for
its touch is refused at once with this line, and no touch is requested for it:

```text
forward: the broker's approval queue is full; wait for a pending touch to resolve and retry
```

Wait until the first grant prints its endpoint or fails.

With no session token, no terminal, and no eligible omp process above the
command, `forward browser grant` prints this line and exits before it contacts
the broker. The search for an omp process stops at a process whose name begins
`omp ` (one of omp's helpers, such as its launch broker), because a helper
serves more than one session:

```text
forward: grant refused before any touch: this command has no session token, no terminal, and no eligible omp process above it (the search stops at a process named 'omp <helper>', such as omp's launch broker, because a helper serves more than one session); run it from an omp session's own shell or an interactive terminal
```

This message means the command cannot form an authorization scope. No touch
was requested.

**That endpoint is a CDP discovery URL** (`/json/version` answers with the operator's Chrome and a
`webSocketDebuggerUrl`). Hand it to the `browser` tool as `app.cdp_url`; do not use
`app.relay: true`, which targets the OMP relay's own default port and times out even with a
live grant:

```json
{"action": "open", "name": "dash", "app": {"cdp_url": "http://127.0.0.1:38987", "target": "some-tab-substring"}}
```

`app.target` must match an existing tab's URL or title; the error lists every open tab when
it does not. To work in a tab of your own, adopt any tab and `browser.newPage()` inside `run`
rather than navigating the operator's visible tab. If `open` still times out, run `doctor` again, not
`grant` again: the next line down tells you which channel is at fault.

### Etiquette

- **The grant is a YubiKey touch, so it is a wait you never automate.** Ask once. If it
  times out, say so and stop; the operator taps when they are at the laptop. A key blinking for nobody
  is noise. Do not loop, poll, or re-issue on a timer.
- **Grants are per session and expire** (default 30 minutes). A timeout after an earlier
  success means the grant lapsed; `doctor` will say so. Ask for the TTL you actually need.
- **Asking the operator to act is the last step**, after `doctor` names a channel only they can fix
  (the laptop daemon down, the extension badge red). Present what `doctor` printed, not a
  guess.
- **You are inside the operator's real, logged-in browser.** Name a target (`app.target`) or create
  your own tab; never navigate their visible tab uninvited; `close` when done.

### Reading `forward doctor`

| Line | Meaning | Do |
|---|---|---|
| `browser relay: locked … (no grant)` + `browser grant: none` | Normal locked state | `forward browser grant --ttl 30m` |
| `browser grant: live … (Ns left) — endpoint served here; the laptop side is not probed from forward` | Ready as far as this machine can tell: a relay is serving that port here. `doctor` sends it nothing and reads the relay's own `REFUSED SESSION` as the proof, so this says nothing about the operator's Chrome — the `browser relay` row does | `browser open` with `app.cdp_url` = that URL |
| the same line plus `— no endpoint is served here` | The grant is recorded but nothing serves it here: its relay died, or the grant belongs to a session on another machine | `forward browser grant --ttl 30m` again, from the machine that will use it |
| `browser relay:` unreachable / refused | Laptop daemon or Tailscale path down | Tell the operator what the line says |
| `url channel` / `callback bridge` / `pcsc` lines | Other channels; unrelated to browser access | Ignore for this purpose |

### Why this section exists

A coordinator hit `Browser open timed out` four times over fifty minutes, decided Chrome
was not on the relay, and asked the operator to fix their browser — while `forward doctor` would have
printed `no grant` on the first try. The tool's own error names `omp browser-relay
install`, which is the wrong remedy on this machine. The fix was one command and one tap.

## Showing the operator a local port

`forward port <port>...` makes the laptop's `localhost:<port>` reach `127.0.0.1:<port>` (or `[::1]:<port>`) on the machine where the command runs, until the command stops. Inside an agent box that is the box's own loopback. Port numbers stay the same and the bytes are untouched, so a `localhost` origin, a `__Host-` cookie, or the app's own self-signed localhost certificate works unchanged in the operator's browser. Nothing else reaches a box's loopback: `ssh -L`, published docker ports and binding the app to the box's network address are all dead ends.

### Do it

1. Start the app listening on loopback (`127.0.0.1`, `::1`, `localhost`, or all interfaces).
2. Hold every port the browser will touch - the app, plus any login, fixture or API server it redirects to or calls from the page - in one supervised process beside the app:

   ```json
   {"op": "start", "name": "fwd-app", "application": "forward", "args": ["port", "5173", "41575"], "restart": "on-failure", "ready": {"log": "holding until stopped", "timeout": 30}}
   ```

   It prints `forward: laptop localhost:5173 -> 127.0.0.1:5173 here` for each port, then `forward: holding until stopped`. Keep `restart: on-failure`: a restart of the host's `forward serve` ends every hold, and `forward port` exits 1 so its supervisor brings it back.
3. Send the operator the URL the app serves, e.g. `https://localhost:5173/`. Not a `forward url` link: that is the file preview.
4. Stop the process when they are done. Nothing lingers: the devbox side ends with the process, and the laptop frees the port within three minutes.

A port you did not hold is refused, never routed to whatever else uses that number. Two sessions cannot hold one port; the second is refused.

### When it fails

| Output | Meaning | Do |
|---|---|---|
| `no local bridge at /run/user/1000/forward/arm.sock` | The host's `forward serve` is down, or the box does not mount `/run/user/1000/forward` | On the host: `systemctl --user status forward-serve`. In a box: report it; a new box gets the mount |
| `the bridge refused port N: it is privileged, reserved by forward, or unsafe to expose` | Ports below 1024, forward's own 128xx ports, and 2345, 2375, 2376, 3306, 5432, 5678, 6379, 8001, 9229 are never forwarded | Serve the app on another port |
| `port N is already held by another process on this devbox` | Another session holds it | Another port |
| `the laptop refused port N: ...` | Something on the operator's laptop already uses that port | Another port |
| `the laptop daemon at ... did not answer a port hold: it predates forward port` | The operator's laptop runs a `forward` older than 3.4.0 | Tell them that line; the upgrade is theirs |
| `the local bridge at ... did not answer a hold; it predates forward port` | The host's `forward serve` is older than 3.4.0 | Upgrade forward on the devbox, restart `forward-serve` |
| `the bridge ended the hold on port N` | The host's `forward serve` restarted | Nothing, if it runs under `restart: on-failure` |
| `a laptop connection for port N found nothing listening on 127.0.0.1:N or [::1]:N here` (the browser gets connection refused) | The app is not listening on loopback | Fix the app's bind address; the hold stays |
| `...; the devbox side stays held, retrying every minute` | The laptop is asleep or off the tailnet | Nothing; renewal resumes when it is back |

### Logins inside a box

A CLI login inside a box that sends the operator's browser to `http://localhost:<port>/...` for its callback fails by default: `forward open` arms that port on the host, and the host's loopback is not where the box's callback server listens. When the callback port is known before the login starts, hold it first (`forward port <port>`), then run the login; the redirect then reaches the box. A login that picks a random port at run time cannot be fixed this way.

### Not this section

- A file on the devbox: `forward url <path>`.
- Driving the operator's own Chrome from the devbox: the section above.
