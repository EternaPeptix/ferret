# ferret-desk — design

ferret-desk is a native macOS app for watching and steering ferret missions without a browser tab open.
The daemon already serves a complete web UI; ferret-desk does **not** reimplement it. It is a native
shell that (1) manages the connection to a daemon that binds loopback on another host, (2) keeps a
menu-bar presence with live running/waiting counts, (3) raises an OS notification the moment a
mission needs a human, and (4) shows the daemon's own web UI in a `WKWebView`.

This document is normative. Where it and the code disagree, one is a bug.

## Why native, and why a shell

- The daemon binds `127.0.0.1` with a bearer token on purpose (see the main DESIGN §2, §12): the API
  is reachable only from the daemon's own machine. The operator runs ferret on another host (where the
  model and the work are), so the app's real job is **connection management**: open an SSH port
  forward to that host, fetch the token, and point a webview at the forwarded port. The daemon still
  only ever accepts loopback requests; nothing about its security model changes.
- The web UI is good and strict-CSP; wrapping it beats forking it. ferret-desk adds exactly what a
  browser tab cannot: a menu-bar glance, native notifications that fire while no window is focused,
  and tunnel lifecycle tied to the app.

## Toolchain (fixed)

- Swift 6, SwiftUI + AppKit + WebKit + UserNotifications, **system frameworks only — no SPM
  dependencies**, so it builds with `swiftc` against the system SDK with nothing to fetch.
- Deployment target `MACOSX_DEPLOYMENT_TARGET=14.0`.
- Normally built on the build host (`swiftc`), assembled into `ferret-desk.app` by `gui/build.sh` (no
  Xcode project), ad-hoc codesigned, and copied to the operator's Mac. `FERRET_BUILD_HOST=local` builds
  in place wherever the script runs and `swiftc` is available.

## Shape

```
gui/
  DESIGN.md            this file (normative)
  README.md            how to build, install, first connect
  build.sh             swiftc → assemble ferret-desk.app → ad-hoc codesign
  Info.plist           the app bundle's Info.plist (LSUIElement = false: a Dock icon as well as the menu-bar item)
  Resources/AppIcon.icns   the app icon; icon/icon-1024.png is packed by icon/build_icns.sh (icon/make_icon.py is quarantined legacy weave code)
  src/
    App/FerretDeskApp.swift   @main: MenuBarExtra (counts + actions), the Window, app lifecycle, notifications
    App/AppState.swift        the observable app state: connections, the active connection, counts, status line
    Model/Connection.swift    a saved connection profile; load/save to Application Support; Keychain for secrets
    Net/Tunnel.swift          the ssh -N -L child process, port readiness, token fetch, teardown
    Net/DaemonClient.swift    minimal HTTP+SSE client to the tunneled daemon; publishes counts and inbox events
    UI/RootView.swift         the window: unified compact native toolbar, status/find bars, and the web pane filling the rest
    UI/ConnectionsView.swift  add / edit / pick / connect a connection
    UI/WebPane.swift          NSViewRepresentable around WKWebView; loads the tunneled daemon UI
```

A `Resources/` directory, when present, is copied into the bundle by `build.sh` (holds `AppIcon.icns`).

## Connection model (`Model/Connection.swift`)

A `Connection` is what the operator needs to reach one daemon:

```
struct Connection: Codable, Identifiable {
    var id: UUID
    var name: String            // "studio", shown in the sidebar and menu bar
    var mode: Mode              // .sshTunnel or .direct
    // .sshTunnel:
    var sshHost: String         // an ssh(1) destination: a Host alias or user@host
    var remotePort: Int         // the daemon's port on that host (default 7878)
    var tokenSource: TokenSource // .fetchOverSsh (run `cat ~/.ferret/token` there), .localFile, or .manual
    // .direct (daemon already reachable, e.g. local or an existing tunnel):
    var baseURL: String         // http://127.0.0.1:7878
    // secrets (token) are NOT in this struct; they live in the Keychain, keyed by id.
}
```

Connections persist to `~/Library/Application Support/ferret-desk/connections.json` (0600). The token,
when stored, goes to the login Keychain (`kSecClassGenericPassword`, service `com.ferret.desk`, account
= connection id), never to the JSON. A first run has no connections and shows the add-connection form,
one-click local connection when a running local daemon is detected, or a strictly read-only `"Local ferret
home found (daemon not running)"` card (with the last 15 ANSI-stripped lines of `~/.ferret/logs/ferretd.log`,
`Copy "ferret up"`, and `Reveal in Finder`) when `~/.ferret` exists locally without a live daemon. The
connection editor provides a non-destructive **Test** check before saving, and editing the active live
connection offers **Save & Reconnect** whenever transport or auth fields change without mutating the live
connection's endpoint in place until reconnect.

## Tunnel (`Net/Tunnel.swift`)

For a `.sshTunnel` connection, `connect()`:

1. uses the daemon's own port number for the local end too (`<port>` = `remotePort`): one validated
   `Forward` value (a port in 1...65535) yields both `baseURL` and the ssh arguments, so they cannot
   disagree. The daemon only
   accepts its own port in the `Host` and `Origin` headers, so a different local port would have every
   request refused. First it waits (bounded, ~3 s) for the ssh child of the previous tunnel to exit,
   so that ferret-desk's own dying listener is not taken for someone else's. If something then listens
   on 127.0.0.1:<port> (or ssh reports "Address already in use") the connection fails with a message
   naming the port, saying ferret-desk needs it free for this connection, and what to do: any forward
   must use the daemon's own port number on both ends, so stop whatever listens on that port, or move
   one of the daemons to another port with `[daemon] bind` in its config (if the remote one moves,
   change the connection's port to match). It suggests no forward on another local port: the daemon
   would refuse every request through it. There is no random port and no pick-then-release. Bind-in-use
   matching checks the connection's own `<port>` so unrelated `~/.ssh/config` `LocalForward` collisions
   and other bind failures (e.g. "Permission denied" for a port below 1024) are reported with ssh's own
   words;
2. spawns `/bin/sh -c 'exec 3<&0; (exec <&3 3<&- >/dev/null 2>&1; cat; kill -TERM $$ 2>/dev/null) & exec 3<&- /usr/bin/ssh "$@" </dev/null' -- -N -o BatchMode=yes -o ExitOnForwardFailure=yes -o ServerAliveInterval=15
   -o ServerAliveCountMax=2 -o ControlMaster=no -o ControlPath=none -L 127.0.0.1:<port>:127.0.0.1:<port> -- <sshHost>` as a
   `Process`, binding `standardInput` to a watchdog `Pipe` whose write-end is held by `Tunnel` and closed
   in `terminationHandler`, `close()`, and `closeBlocking()`. Because `exec` replaces `/bin/sh` with `ssh`
   and the background subshell closes stdout/stderr, `ssh` exiting on its own still drains `stderr` and
   fires `terminationHandler` immediately, while a `ferret-desk` crash or `SIGKILL` closes the pipe
   write-end in the kernel and delivers `SIGTERM` to `ssh` instead of stranding `<port>` under `launchd`.
   Multiplexing is off so the listener always lives in this child, never in a ControlPersist master from
   the operator's ssh config that would outlive it and keep the port;
3. waits (poll-connect to the local port, up to ~10 s) until the forward is up and `/healthz` answers;
   a dead child or a timeout is an error whose message includes the ssh stderr;
4. if `tokenSource == .fetchOverSsh`, first checks any cached Keychain token against `/healthz?nonce=`
   and only runs `ssh -o BatchMode=yes -o ConnectTimeout=10 -o ClearAllForwardings=yes -o ControlMaster=no
   -o ControlPath=none -- <sshHost> cat ~/.ferret/token` if none is cached or the daemon rotated it,
   extracts the last non-empty stdout line (ignoring login banners), and stores it (Keychain + memory). A
   token that is not 64 lowercase-hex characters is an error. The child is checked again afterwards: if it
   exited during the fetch, the connect fails with ssh's last stderr line.

`baseURL` is then `http://127.0.0.1:<port>`. The app watches the ssh child for the whole life of the
link: if it exits while connecting or connected, the link becomes "disconnected" with ssh's last
stderr line (read once the stderr pipe has drained), reconnects automatically with bounded exponential
backoff (pausing while offline and actively probing `/healthz` on system wake and network return), and the
web view is never loaded against a forward whose ssh is gone (the child is re-checked immediately before
every page load). A connect that a newer one superseded never stops the newer one's ssh child. `disconnect()`
terminates the ssh process (SIGTERM, then SIGKILL after a short grace). The tunnel is torn down on
disconnect, on switching connections, and on app quit (`applicationWillTerminate`). Exactly one tunnel at
a time.

A `.direct` connection skips all of this: `baseURL` is the configured URL and the token comes from the
Keychain, `~/.ferret/token` (`.localFile`), or a prompt. The URL may use http only when its host is 127.0.0.1, localhost or [::1]; any other
host must use https (with the TLS reverse proxy rewriting both `Host` and `Origin` to `http://127.0.0.1:<port>`),
because the token travels in every request. A saved connection that breaks this is
shown as invalid, with the reason, and cannot be connected. `Info.plist` declares
`NSAppTransportSecurity` / `NSAllowsLocalNetworking` = true (nothing broader), so loopback http works for
names as well as IP literals.

Tunnel exit reports: `close(only:)` stops exactly the process it is given, even when a newer open() has
replaced it (without touching the current state). An unexpected-exit report is acted on only if its ssh
child is still the current one at the moment it is delivered on the main actor.

## Daemon client (`Net/DaemonClient.swift`)

Talks to the active `baseURL` with `Authorization: Bearer <token>`. Every attempt, and the snapshot after
an ended stream, is preceded by the `/healthz` nonce proof; on a non-403 proof mismatch for a `.localFile`
or `.fetchOverSsh` connection, `AppState` re-reads the rotated token once and re-proves `/healthz?nonce=`
before sending it anywhere; otherwise a wrong proof, or a 403 refusing the address (the local port differs
from the daemon's own), fails the link, and an unreachable daemon is retried; the token is not sent in any
of these failure cases. Two jobs:

- **Counts**, for the menu bar and status line: subscribe to `GET /api/events` (SSE, passing
  `?client=ferret-desk` on loopback HTTP when macOS notifications are `.authorized` so `ferretd` suppresses
  duplicate `/usr/bin/osascript` fallback banners). Frames carry
  only `data:` (no `event:` line); the kind is the JSON `type` (`session`, `status`, `record`,
  `settled`, `lagged`, …). There is no `inbox` event: an inbox change shows up as a `record` of kind
  `inbox_opened` / `inbox_resolved` or a `status` whose `open_inbox` changed, and is answered by
  re-reading `GET /api/inbox`, the source of truth for the open set. Maintain a local map of
  sessions by id and a set of open inbox items; derive `running` (missions with a running lead or
  descendant agent), `runningAgents` (child sessions whose phase is running), `waiting` (open blocking inbox
  items), `requests` (non-blocking host scope approval items), and `active` (root missions not ended/archived).
  If the SSE stream drops, fall back to polling `GET /api/sessions` and `GET /api/inbox` every few seconds
  and keep retrying the stream. All of this is read-only.
- **Freshness** is independent of attention. Counts are unknown until both session and inbox
  snapshots succeed. A failed resource refresh retains the last counts and exposes them as last
  known, with an updating age; another resource succeeding or an SSE event must not clear that
  failure. A full successful polling snapshot can make counts current while the stream reconnects.
  The connection dot is green only for a live stream with current data, amber for reconnecting or
  polling, and never changes colour merely because a mission needs an answer.
- **Notifications**: when a new **blocking** inbox item (kind `question`, `blocker`, `approval`, or a
  parked session) or host scope request appears that was not seen before, post a `UNUserNotification`
  (authorization is requested by the **Enable notifications…** menu action). Mirroring Principle 4 and
  `runtime.rs`, child session titles (`parent != nil`) are prefixed with `"unverified: "`, and model-authored
  inbox text (`call_id != nil`, or `"Still open:"` ledger paragraphs in harness-opened items) is prefixed with
  `"[From the agent, unverified] "`. Activating the notification brings the window forward and navigates the
  web pane to that session.

The client never writes: answering, stopping, approving all happen in the web UI the operator is
already looking at. ferret-desk is a window and a notifier, not a second control surface. (A later
version may add quick-answer from the notification; out of scope for v1.)

## Web pane (`UI/WebPane.swift`)

A `WKWebView` wrapped in `NSViewRepresentable`. It logs in with a one-time code. First the daemon proves
its identity: `GET <baseURL>/healthz?nonce=<N>` (N = 64 random hex characters, no token sent) must
answer `{"ok": true, "proof": "<hex>"}` with proof = HMAC-SHA256 keyed with the token's bytes over the
ASCII `ferret-healthz-v1:` followed by N, compared in constant time. This is done on connect, before every
login code request, and at the start of every attempt of the daemon client and again before the snapshot
that follows an ended stream (a wrong answer after connect turns the link to failed with that message).
A 403 answer means the daemon refused the address: its `Host` check failed because the local port
differs from its own. The token is not sent and the link fails (it is not retried, whatever the body
says). For a loopback http address the app says the local port must be the same as the daemon's port
(when the answer lacks the daemon's `{"error": ...}` body: that something refused the address, and that
if it is the daemon the port must match); for any other address, where a proxy or another server may be
the one refusing, it says only that something refused the request (HTTP 403). The daemon's `error`
sentence, when there is one, is quoted after a cut to 200 characters with control and format
characters removed (the responder has proven nothing). Otherwise, when a 200 answer's proof is missing
or wrong, or any other answer below 500 carries proof JSON (only a 200 proves, even when the proof in
another answer is right), the token is not sent and the app says that something answered but did not
prove it is the daemon for this token, and that a daemon older than the app must be restarted on the
new version. A 5xx answer, a non-200 answer without proof JSON, or no answer at all means the daemon is
unreachable, and the token is not sent either. On connect, and before a login code request, that fails
the attempt: the link or the pane shows the error with "Reconnect to
retry" and the operator retries. The daemon client instead retries by itself; meanwhile the status line
reads "daemon unreachable, retrying" with the error, and the link is not shown as connected. Then the
app (which holds the token) sends `POST <baseURL>/api/login-codes` with `Authorization: Bearer <token>`;
the answer is `{"code": "<hex>", "expires_in_s": 60}` and the pane loads `<baseURL>/#code=<code>` (or
`<baseURL>/#code=<code>&next=/...` when restoring or focusing an SPA route). The page exchanges the code
itself and `replaceState`s directly onto `#<next>` so no spent `#code=` entry remains in
`WKWebView.backForwardList`; no cookie is involved and the token is never in a URL. A code is single
use and short-lived, so none is minted ahead of time: each newly built web view (on connect, on reload
or retry, and when SwiftUI builds the window's content again) asks for its own code, takes the URL once,
and loads exactly that one URL. Reload and retry build a new web view rather than reloading the old one:
the old document's code is spent, and loading another `#code=` URL into the same document would only
change its fragment (WebKit does not reload for that) and run nothing. There is no fallback for daemons
without login codes (they cannot prove their identity either): the token is never in a URL. Thereafter
the UI drives itself: it calls the daemon with `fetch` and a bearer secret, and reads the event stream
with `fetch` too (not `EventSource`), through the tunnel. The pane:

- restricts in-pane main-frame navigation to the `baseURL` origin at the SPA root (`/`), cancelling
  same-origin `/api/...` or static-asset main-frame navigations so unauthenticated loads never trigger
  `.authRefused(401)`; a navigation action to any other http(s) origin is cancelled and opened in the
  default browser instead (so links in fetched pages don't hijack the pane);
- handles file downloads (`WKDownloadDelegate` with `NSSavePanel`, unlinking any existing target file after
  the user confirms **Replace** per `WKDownloadDelegate.h:67-69`, and gating HTTP redirects via
  `isAllowedDownloadTarget`) and file uploads (`NSOpenPanel`), warning before `⌘Q` if a download is active;
- exposes reload (a new web view with a fresh code and `#code=<code>&next=<route>`), native Find-in-Page
  (`⌘F`, noting `/` in chat searches collapsed tool calls and resetting FindBar on reload), reflowing zoom
  (`⌘=`/`⌘-`/`⌘0` + trackpad `PinchZoomAccumulator`), a "copy address" affordance that copies the daemon's
  base address only (scheme, host, port: no login code and no token reach the pasteboard), and "Open in
  Default Browser" (`⇧⌘O`, minting `#code=<code>&next=<route>` via `NSWorkspace`, never touching the
  pasteboard);
- sets `applicationNameForUserAgent = "FerretDesk/<version>"` so the web UI can recognize embedded mode
  without JS injection, and sets `underPageBackgroundColor` (plus matching SwiftUI overlays) to adaptive
  `#111520` (dark) / `#FFFFFF` (light) to prevent white flashes;
- shows a clear state when there is no connection, when the tunnel is connecting, and when the daemon
  is unreachable (with the error and a retry), rather than a blank white view.

Do not inject scripts into the page or read its contents; the pane only navigates and observes WebKit metadata (`title`, `url`, `canGoBack`, `canGoForward`).

## App & menu bar (`App/FerretDeskApp.swift`, `App/AppState.swift`)

`@main` `App` with:

- a `MenuBarExtra` whose label names missions, agents, blocking items needing an answer, and host scope
  requests (compact notch-safe by default, e.g. `!1 2m 4a ?1`, or verbose
  `2 missions · 4 agents · 1 needs you · 1 asking for hosts`), red when a current
  snapshot has blocking items. Unknown or stale counts are labelled `ferret · ?` / `ferret · state unknown`;
  the menu retains their last-known values.
  Its menu: `Connection: <name>` (or `No connection`), the status line, the data freshness, and live/last-known
  mission/agent/host-request summary; **Open ferret** (show / focus the window, also in `Window -> Show ferret`);
  **Open Inbox** (naming blocking items and host requests); a **Connections** submenu to switch or manage;
  **Disconnect** (while a link exists); **Compact menu bar**; **Enable notifications…**; **Quit ferret-desk**.
  `LSUIElement` is false, so the app also has a Dock icon (`Resources/AppIcon.icns`) with live waiting badge
  and appears in the app switcher; the main `Window` is opened on demand, on first launch and from the Dock,
  and closing it (`⌘W`) hides the window without quitting the app or tearing down the live view.
- the main `Window` hosting `RootView` (a unified compact native toolbar — active connection switcher,
  state, back/forward, zoom indicator, reload, copy address, open in browser — above the `WebPane`).
- notification setup (an explicit **Enable notifications…** menu action requests authorization;
  the delegate foregrounds the window and routes to a session). Launch does not prompt for consent.
- lifecycle: restore the last-used connection on launch and connect to it; tear the tunnel down on
  quit.

`AppState` is an `@MainActor` `ObservableObject` holding: the connection list, the
active connection, the live counts, a human status string, and the current `baseURL`/token. The
tunnel and client write counts/status back into it on the main actor.

## build.sh

`gui/build.sh` (runs on the build host):

1. `swiftc` all of `src/**/*.swift` into one executable, `-O`, `-target <arch>-apple-macos14.0`,
   linking SwiftUI/AppKit/WebKit/UserNotifications (they come from the SDK; no extra flags beyond the
   frameworks). Treat warnings as warnings, not errors.
2. assemble `dist/ferret-desk.app/Contents/{MacOS/ferret-desk, Info.plist, Resources/…}` in a staging
   directory and check the plist with `plutil -lint`.
3. `codesign --force --deep --sign "$SIGN_ID" --options runtime <staging>` (default ad-hoc `-`, or
   `FERRET_CODESIGN_ID`), then `codesign --verify --deep --strict`, then atomically swap into place.
4. print the bundle path and size.

`FERRET_BUILD_HOST` is required (a build host, or `local`); the script stops with a message otherwise.
Against a host it syncs `gui/` there and runs itself there with `FERRET_BUILD_HOST=local` and the caller
Mac's `FERRET_TARGET` (`<arch>-apple-macos14.0`), cleaning up staging directories on `EXIT`/`INT`/`TERM`;
`--pull` atomically copies the bundle back to `gui/dist/` and clears quarantine. `FERRET_SWIFTFLAGS` (for
example `-DDEBUG` to enable WebKit Inspector) reaches the host quoted with `printf %q`, so a quote or `;` in
it runs nothing there.

## What v1 does and does not do

Does: one connection at a time; SSH-tunnel and direct connections; token fetch and Keychain storage;
the web UI in a native window; menu-bar counts; Dock badge; notifications for blocking inbox items; tunnel tied to
app lifecycle. Does not (later, if wanted): quick-answer from the notification, multiple simultaneous
daemons, Windows/Linux (the web UI already serves those operators in a browser), auto-starting the
remote daemon.

## Tests / checks

No unit-test harness for a GUI this size; instead `build.sh` must produce a launching `.app`, and the
implementer verifies by hand on the build host where possible (a headless build host cannot show a
window, so: confirm it compiles and the bundle is well-formed with `codesign --verify` and
`plutil -lint Info.plist`, and that `ConnectionStore`, `Tunnel`, `DaemonClient`, and `WebPane`'s pure
helpers have self-checks). Every build exposes three CLI check entry points (`FERRET_SWIFTFLAGS=-DDEBUG`
additionally enables WebKit Inspector):
`ferret-desk --self-check` (the pure helpers, parent-EOF tunnel watchdog, download overwrite preparation,
the identity proof against a known answer, Principle 4 notification prefixes, the http/https host rule, the
copied address), `--tunnel-check <sshHost>` (a real tunnel), and
`--live-check <baseURL>` (the daemon client against a live daemon for a few seconds, token from
`$FERRET_TOKEN`). State in the report what was and was not run.
