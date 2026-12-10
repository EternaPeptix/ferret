# Security

## Reporting a vulnerability

Use GitHub's private vulnerability reporting for this repository: open the repository's Security tab
and choose "Report a vulnerability" (a security advisory). Please do not open a public issue for
something exploitable. Say which version or commit you ran, what you did, and what you saw. If
private reporting is not enabled on the repository you are looking at, open an issue that asks for a
private channel and contains no details.

## What ferret is built to resist

ferret is a tool for **one operator** who runs it on their own machine against a model server they
trust with their prompts. It assumes the operator is not an adversary and the other local accounts are
not trusted. The adversary it is built against is the **model and the content the model reads**: tool
output, files, web pages and other agents' reports can all contain instructions, and the model can make
mistakes or be talked into harmful commands. ferret limits what a command the model runs can do, keeps
the records the model cannot edit, and does not let model text pass as the operator's or the
harness's.

### Files on disk

- The ferret home and every directory the harness creates under it are mode 0700, and every file it creates
  there (session logs, status and meta files, blobs and their indexes, job output, the egress audit file,
  journals, the daemon file, the daemon log) is mode 0600, set at creation. At start the daemon tightens the
  home, `keys/`, `sessions/`, `missions/`, `blobs/` and `logs/` to 0700 if an earlier version or the operator
  left them looser, so other local accounts can no longer open anything below them. A descriptor another
  account opened before that keeps working (a `tail -f` on an old session log goes on reading what is appended),
  and files written by earlier versions are not rewritten: they keep their mode behind those directories, and
  `chmod -R go-rwx ~/.ferret` tightens them as well.

### The daemon and its API

- The daemon listens on a loopback address only. It refuses to start on a name that resolves to a
  non-loopback address.
- Every API request must carry the API token as `Authorization: Bearer <token>`, or a web-session
  secret obtained with it. There are no cookies. The token is 32 random bytes in `~/.ferret/token`
  (mode 0600), created atomically. Anyone who can read that file as your user can drive the daemon,
  so the protection is that of your account.
- Requests must name the daemon's own address in `Host` and, for anything that changes state, an
  allowed `Origin`. This stops a web page you visit from reaching the API through your browser.
- The web page is opened with `ferret open`, which trades the token for a single-use login code (valid
  60 seconds) and then a web-session secret kept in memory by the daemon and in the tab's session
  storage. The token is never put on a command line or in a URL.
- Before the `ferret` command or the desktop app sends the token to a listener, the listener must prove it
  holds the token (an HMAC answer on `/healthz`). A different program on the daemon's port cannot
  collect the token this way. The exception is the global flag `--unverified-daemon`: with it, the
  `ferret` command sends the token to a listener that gave no proof (it prints a warning). It exists only
  to stop a daemon from a version that cannot give the proof; do not use it otherwise.
- To use a daemon on another machine, forward its port over SSH. Do not change the bind address to a
  non-loopback one; the daemon will not accept it.
- **The daemon's environment holds only what it needs.** `ferret up` starts the daemon with `PATH`, `HOME`,
  `USER`, `LOGNAME`, `SHELL`, `LANG`, `LC_*`, `TZ`, `TMPDIR`, `FERRET_LOG`, `RUST_BACKTRACE`, the variables
  your profiles name in `api_key_env` and those listed in `[sandbox] env_pass`, and nothing else of the
  shell that ran it: tokens, cloud credentials and proxy or loader variables exported there do not reach
  the daemon or the commands it runs. A login service (`ferret service install`) gets `FERRET_HOME` and a fixed
  `PATH` from its property list. `ferret daemon` run straight from a shell keeps that shell's environment.
- **Model API keys belong in files.** `api_key_file = "<name>"` reads `~/.ferret/keys/models/<name>` once at
  start; the file must be yours, a regular file and mode 0600, and the daemon does not start otherwise.
  Commands cannot read `~/.ferret/keys`. `api_key_env` still works, but then the key is in the daemon's
  environment, where commands can read it (see *Known limits*); `ferret up`, `ferret config check` and the
  daemon's log warn about every such profile, and `ferret service install` refuses one.
- **Model requests use no proxy.** `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` (in either case) and the
  system's proxy settings are ignored for model requests, which go to the configured `base_url` only. A
  proxy exported in your shell (an intercepting proxy, say) never sees a transcript or the key.

### What a command run by the model can and cannot do

On macOS, with `[sandbox] mode = "seatbelt"` (the default), commands run under `sandbox-exec`:

- **Writes** are allowed only in the session's workspace, the session's temporary directory, any
  `extra_writable` directories, and the device files `/dev/null`, `/dev/tty` and `/dev/dtracehelper`. `~/.ferret`
  (including the token, keys, logs and every session record), `<workspace>/.ferret` and your
  `protected_paths` are never writable, with one exception: the session's temporary directory lies in
  `~/.ferret` (`sessions/<id>/tmp`), and everything inside it is writable, though the directory entry
  itself cannot be removed, renamed or replaced. A directory that holds a protected path cannot be
  renamed or removed.
- **Credential stores are unreadable and unwritable** by default (`protect_credentials = true`): `~/.ssh`,
  `~/.aws`, `~/.gnupg`, `~/.config/gh`, `~/.config/gcloud`, `~/.azure`, `~/.kube`,
  `~/.docker/config.json`, `~/.netrc`, `~/.npmrc`, `~/.pypirc`, cargo and git credential files, password
  stores and password-manager data, cloud, registry, model-hub, AI-tool and database client credentials
  (`~/.cache/huggingface`, `~/.claude.json`, `~/.pgpass`, `~/.vault-token`, `~/.m2/settings.xml`,
  `~/.config/rclone`, and more), wallets, the macOS Keychains and Cookies folders, Mail, Messages,
  Telegram, Group Containers and the Chrome, Chromium, Brave, Edge, Arc, Vivaldi, Opera, Firefox and
  Safari profiles. So are
  the whole ferret home but the session's temp directory and the harness's staging of analysis inputs (the
  token and keys included), whose names are hidden as well as their content, and your `unreadable_paths`. A listed directory that is or contains the
  workspace is skipped.
- **The network** is closed except for loopback connections to the session's own port of the egress
  proxy (and any ports or sockets you list). Each session has a proxy port of its own, and its proxy
  credentials are accepted on that port only; the proxy never connects to one of its own ports, whatever
  the policy allows, and while the daemon runs no session is given a port an earlier session had. The
  proxy applies `[network]`: by default (`deny_all`) it forwards nothing. It resolves
  names itself, refuses private, loopback and link-local addresses (including IPv4 addresses hidden in
  IPv6 forms) unless you list them, applies the deny list to the resolved address, and records every
  decision in a hash-chained audit file. Commands that listen on loopback can be reached by other
  local processes. Commands cannot connect to the daemon's own port, whatever you allow on loopback, so a
  `ferret open` login code seen in the process list cannot be redeemed from inside the sandbox directly (the
  proxy, which refuses loopback addresses, could reach it only if you list loopback in `allow_private` or
  grant a loopback address). Under `deny_all` commands also cannot reach the macOS services that fetch a
  URL for a process (`com.apple.trustd.agent`, `com.apple.trustd`, `com.apple.ocspd`,
  `com.apple.nsurlsessiond`, WebKit's networking services); programs that check certificates through macOS
  (Swift and Go programs, `security`, `codesign --verify`), background URL sessions and WebKit-based tools
  then fail, while curl and Python, which use their own certificate files, work.
- **Git cannot be made to run code as you.** Anywhere commands can write (workspace, temporary
  directory, `extra_writable`), they cannot write Git configuration, hooks or the `commondir`/`gitdir`
  pointers — of the repository, of linked worktrees (also ones checked out outside the workspace) and of
  submodules, initialized or not — nor make or move a `.git`, a worktree's gitdir or a submodule's
  repository into place; the hooks directory your Git configuration names (`core.hooksPath`, as husky
  sets it) and the files it includes are protected too, read from each repository's and your global
  configuration. Commits and branches in existing repositories work; upstream tracking cannot be recorded.
  A session cannot run `git init`, a non-bare `git clone` (installs of pip, npm, cargo or uv dependencies
  from Git URLs included), `git worktree add` or `git submodule update` in any form: you do those, and a
  bare clone works. A submodule you set up during a mission is protected but cannot be committed in until
  the next session.
- **No mounts, no preference writes.** Commands cannot mount a file system or attach a disk image over a
  directory (`hdiutil attach` and `diskutil` fail), which would otherwise replace `.git/hooks`, `~/.ssh`
  or `~/Library/LaunchAgents` for you; and they cannot write macOS preferences (`defaults write`), which a
  system service would otherwise write for them outside the sandbox.
- **Scope is the operator's.** The agent can ask for hosts with `request_scope`, which opens an inbox
  item and changes nothing. Hosts are granted only by the operator, per session, with a record in the
  ledger; a grant dies with the session. Under `deny_all` a grant allows exactly the granted hosts (the
  configured `allow` list stays off). `*`, a wildcard over a top-level domain (`*.com`) or over IP
  addresses (`*.0.1`), the unspecified address (`0.0.0.0`, `::`, which reaches this machine's own
  services) and a loopback address without a port (`127.0.0.1`) can be neither requested nor granted, so
  approving a request cannot open everything at once. Still read what you approve: a wildcard under a
  domain whose names resolve to any address (wildcard DNS such as `*.nip.io`) or one of this machine's own
  LAN addresses is not recognised as broad. `ferret release` records that the operator closed a mission
  without the goal established, with a reason, and it is shown as that, not as finished.
- **No LaunchServices opens, Apple Events or launchd jobs**, so a command cannot start a program
  outside the sandbox that way.
- **Signals** can reach only processes inside the sandbox.
- Environment variables whose names look like secrets are not passed to commands.
- **Python import and bytecode hardening.** Both local sandboxed commands and `[box]` `box_exec` commands
  always receive `PYTHONSAFEPATH=1` and `PYTHONDONTWRITEBYTECODE=1` (overriding any host value), preventing
  implicit CWD module or untrusted `__pycache__` shadowing when inspecting target directories.
- **Zero-network `bash {offline: true}` (alias `no_network`).** Unpacking, disassembling, or inspecting
  hostile target artifacts can pass `offline: true` to `bash`. The command runs in a strictly zero-network
  sandbox (`Sandbox::offline()`) that omits all proxy environment variables (`HTTP_PROXY`, `HTTPS_PROXY`,
  `ALL_PROXY`, `NO_PROXY`, `FTP_PROXY`, `SOCKS_PROXY`, `FERRET_PROXY*`) and denies **all** network access —
  including the session's own loopback egress proxy port, Unix sockets, binds, and macOS URL-fetching
  services (`trustd`, `ocspd`, `nsurlsessiond`, WebKit) under Seatbelt, or `--unshare-all` + seccomp socket
  denial under Bubblewrap — defeating even in-scope C2 callbacks. `offline: true` fails closed when
  `[sandbox] mode = "none"` or on remote `box_exec` launches.
- **Foreground orphan-process reaping.** When a foreground `bash` command exits, any detached child
  processes still alive in its process group after `GROUP_SETTLE` (200 ms) are forcibly reaped with
  `SIGKILL` to `-pgid` (`Running::reap_strays`) rather than promoted to background jobs, setting
  `stray_reaped` (`META_STRAY_REAPED`) and `stray_reaped_count` (`META_STRAY_REAPED_COUNT`) in tool
  metadata. Intentional `background: true` jobs and foreground-timeout promotions are unaffected.
- **Hostile-artifact execution guards and cross-worker OPSEC alerts.** Offensive packs (`vr`, `webapp`,
  `redteam`, `ctf`; never `core`) enforce `command_guard` rules (`META_OPSEC_GUARD` / `META_OPSEC_REASON`)
  blocking high-risk counter-exploitation footguns — `unsafe_deserialization` (`pickle`/`cPickle`/`_pickle`/
  `marshal`/`shelve`), `unsafe_yaml` (`yaml.load`/`unsafe_load` without a safe loader), `git_dumper`, and
  `pipe_to_shell` (`curl`/`wget` piped to a shell/interpreter, process substitution, or `eval`) — while
  directing the model to safe static alternatives (`python3 -m pickletools`, `yaml.safe_load`, manual
  fetch + `bash {offline: true}`). Whenever a worker triggers an OPSEC `command_guard` block, has a
  foreground stray process reaped, or hits 3 denied out-of-scope egress proxy connections
  (`OPSEC_NET_DENIAL_THRESHOLD = 3`), the runtime broadcasts a deduplicated, secret-scrubbed,
  `tagsafe`-escaped `<harness kind="opsec_alert">` (`NoteKind::OpsecAlert`) advisory to active sibling
  workers (appended trailing so prompt prefix caching stays intact) and records a `LedgerOp::Decision`
  for the lead.

Commands run with your user id. The sandbox is the only barrier between them and everything your user
can read.

### The box (`[box]`)

When the operator enables a box, a session can run commands in a container on a Docker host with
`box_exec`. What that does and does not give the agent:

- **No Docker for the agent.** The docker command line client is run by the daemon, outside the sandbox,
  with an argument list ferret builds. The agent's text is only the last argument of `/bin/bash -c` in the
  container, never a docker, ssh or firewall argument. The forwarded Docker socket is in `<ferret home>/keys`,
  which commands cannot read, and is never added to the sandbox's socket list.
- **A hardened container.** All capabilities dropped (plus `cap_add`, from which `SYS_ADMIN`, `NET_ADMIN`
  and the other dangerous ones are refused at config load), `no-new-privileges`, a read-only root, tmpfs
  `/tmp` and `/work` (executable, since the box exists to run what is built in it), an init as PID 1, user 1000, no bind mounts, devices, privileged mode or host namespaces, limits on
  memory, processes and CPUs.
- **Pinned images.** `image` and `helper_image` must be `name@sha256:<digest>`; a tag can be moved.
- **Egress is the mission's grants.** A per-mission bridge network without IPv6 (also off inside the
  container, and dropped on the host) and without DNS; rules on the Docker host allow only the granted
  exact hosts and addresses (checked against the same policy as the proxy, so private addresses need
  `allow_private`) and drop the rest; they are updated when grants change and removed with the box. A granted IP literal is also allowed through the proxy for this mission only; a granted name never unlocks private addresses. Granted names reach the container only as
  `--add-host name:ip` built from validated names and IPv4 addresses (no root process runs in the box); a
  name granted later resolves after `box_reset`, its address is allowed at once. Every
  box bridge is sent to a static chain `FERRET-ALL` that ends with `DROP`, so a bridge with no chain of its
  own is dropped, never NATed. The container is started only after its rules are in place, and is removed
  if they cannot be kept current at an update; a running box's rules are checked again about once a minute. A mission's
  create, reset, re-rule and teardown are serialized, and its chain is removed only after its container
  and network are gone. A network that is not this box's own is never adopted. The Docker host must not
  have other interfaces named `fb-*`: `FERRET-ALL` drops them. The mission chain has no rule for
  established traffic, so a revoked grant cuts open flows at once; a box whose rules cannot be put back
  is paused (its `/work` kept) and the command refused, not removed.
- **The box is not run without a sandbox.** `[sandbox] mode = "none"` with the box, or a
  `sandbox.unix_sockets` entry for the box's socket or anything under `<ferret home>/keys`, is a config
  error. The docker client and `ssh` are resolved to absolute paths at start and run with a fixed `PATH`,
  an empty private `HOME` and `DOCKER_CONFIG`, and a private working directory. A stopped, ended or
  archived mission gets no box until it is resumed.
- **Files in** are the changed regular files of the workspace that the agent could read itself: never
  `.ferret`, `.git`, oracle secrets, unreadable paths, credential stores or anything reached through a link
  (every directory and file is opened relative to its parent with `O_NOFOLLOW`, so a link swapped in
  after the listing is refused).
  Both directions use `docker exec` of `/usr/bin/tar` as user 1000 with a fixed `PATH` (`docker cp` is not used);
  the path of a fetch is one argv element after `--`, and the stream is read only up to `get_max_mb` plus
  headers, then the client is killed.
  **Files out** (`box_get`) are unpacked by ferret, not by the box's `tar`: regular files and directories only, no
  names that leave the destination, no links or devices, size and entry caps, and each file is written
  the way the `write` tool writes it, so it cannot reach a path `write` cannot.
- **Limits.** A kernel or Docker escape from the container reaches the Docker VM, not this machine. Run
  the VM as dedicated and unprivileged, and block it at the VM's host from the host itself and from
  private ranges (see docs/RUN.md). Commands in the box are untrusted code with the network reach of the
  grants; data the agent can read can be sent to a granted host, as with the proxy.

### Records

Sessions are append-only logs in which each record names the hash of the previous one, and mission
state is a journal sealed with an HMAC key kept outside the workspace. These make tampering and
truncation detectable, not impossible: see the limits below.

## Known limits

These are the places where ferret does less than the text above might suggest.

- **Reads are allowed by default unless `strict_reads = true`.** By default, the sandbox denies reads of the credential list, the whole ferret home
  (`~/.ferret`: other sessions' and its own logs, stored outputs, mission journals, configuration, token and
  keys; only the session's temp directory is readable), and `unreadable_paths`. Everything else your user can read, a command can read: your
  documents, shell history, other projects, source trees, tokens kept in files that are not on the
  list, and anything under a directory that is or contains the workspace. Enable `[sandbox] strict_reads = true`
  (with optional `extra_readable` for user toolchains like `~/.cargo/bin`) to switch Seatbelt, Bubblewrap, Landlock,
  and in-process file tools to default-deny reads, or narrow the workspace and add paths to `unreadable_paths`.
- **Seatbelt parameterization and limits.** Dynamic paths in the Seatbelt profile are passed to `sandbox-exec`
  via `-DP<n>=<path>` parameters (`(param "P<n>")`) rather than raw string interpolation. Unless `strict_reads = true`,
  the profile starts from allow-everything and subtracts writes, listed reads, network, and the launch/mount/preference
  routes above. What it does not name is allowed: running programs, reading system information, local inter-process
  communication. A new macOS facility is open until the profile is extended. `sandbox-exec` is deprecated by Apple,
  though it still works. The denials of LaunchServices, Apple Events and launchd jobs were checked to compile into
  the profile but have not been exercised from a graphical login session.
- **The file tools run in the daemon, outside the OS sandbox.** They apply the same rules themselves.
  `read`, `write` and `edit` check the real path of what they actually opened, not a path checked
  earlier: a file is opened and then judged by the path the system gives for the open file, and a write
  opens the directory, judges its real path with the file name, and creates and renames the file
  relative to that open directory. A command that swaps a directory for a link during such a call gets
  no content and no file out of it; it can still learn whether a path there exists and what kind of
  file it is. `grep` checks each path as the walk finds it, and then judges the real path of the file it
  opens, as `read` does; `dep_scan` reads its report files, `continuation` its guarded files and the copy of
  a workspace made for an agent (and adopted back) its files the same way, so a link swapped in meanwhile
  reads and copies nothing the rules refuse. Adopting an agent's copy writes, makes and removes as `write`
  does, relative to directories it opened and judged, so a directory a background command swaps for a link
  during adoption has nothing written through it. `glob` only lists names, checking each directory it walks
  as the directory that was opened, so a command that swaps a link in during a walk can in principle make it
  list names it should not (never content). macOS shows `/Users`, `/private` and the other folders of the
  data volume under `/System/Volumes/Data` too; a path in that form is given its usual form back before the
  rules are applied. All of them refuse to touch anything that is not a regular file.
- **Linux sandboxes (`bubblewrap` and `landlock`).** On Linux x86_64/aarch64, `mode = "bubblewrap"` (the default on
  Linux) confines commands with `--unshare-all`, read-only host mounts (or a minimal system root under `strict_reads = true`),
  pinned file descriptors, seccomp syscall filtering, and a private Unix-socket loopback relay (`/run/ferret-relay`)
  bridging the session's `ferret-net` egress proxy and explicit `loopback_ports` without exposing any raw network
  interface (offline `bash {offline: true}` disables the relay and denies all sockets). `mode = "landlock"` provides
  zero-userns, zero-`bwrap` confinement on Linux 6.7+ (Landlock ABI 4+ with ABI 6 signal/abstract-socket scoping)
  paired with a `SECCOMP_RET_USER_NOTIF` + `pidfd_getfd` loopback supervisor that enforces loopback-only TCP `connect`/`bind`/`listen`,
  `daemon_port` exclusion, and explicit `unix_sockets`. Because Landlock is allow-only, parent directories that directly
  contain carved-out protected/denied entries (such as a workspace root holding `.git` and `.ferret`) cannot have new
  direct children created in them under Landlock; subdirectories and `$TMPDIR` remain fully writable. On other non-macOS/non-Linux
  systems the daemon starts only with `[sandbox] mode = "none"`, where commands are unconfined; do not run ferret in
  that mode on a machine or account you care about.
- **Environment scrubbing is by name and by URL.** Names with a secret word, session, auth, pass, jwt,
  webhook or private parts, every model profile's `api_key_env`, and values that are URLs with a
  password in them are withheld. A secret in a variable called something else, in another form, is
  passed through. `env_pass` passes more.
- **Any process of yours can read the environment and arguments another of your processes was started
  with**, sandboxed commands included (macOS `KERN_PROCARGS2`; the seatbelt profile cannot deny it
  without breaking common interpreters, and clearing a variable inside a running process does not erase
  the copy that is read). So a command can read: a key named by `api_key_env`, and anything else in the
  daemon's environment (with `ferret daemon` run straight from a shell, that shell's whole environment);
  the command lines and environments of other sessions' commands, other missions' included; and those of
  every other program you run that is not a platform binary. ferret narrows what is there: `ferret up`
  clears the daemon's environment, `api_key_file` keeps keys out of it, and a session's proxy credentials
  work only on that session's own proxy port, which other sessions' commands cannot connect to, directly
  or through the proxy. With `loopback_all = true` (or a `loopback_ports` entry that happens to be a
  session's port) they can, and a command that read another running session's proxy credentials can then
  reach what that session may reach, recorded in that session's audit log. A daemon restart releases the
  ports: a process that left its command's process group under the previous daemon keeps a profile that
  allows its old port, which a session of the new daemon may be given. A command that holds every free
  loopback port stops new sessions from starting (they cannot get a port), as it stops other outgoing
  connections. Ports of ended sessions are freed only by a restart, so after some sixteen thousand
  sessions in one daemon run new sessions can fail to get a port (with a sentence saying so) until the
  daemon is restarted. Do not export secrets in the shell you start ferret from, and do not pass secrets to
  commands on their command lines.
- **A process that leaves its command's process group is not tracked.** Detached children that stay in a
  foreground command's process group are forcibly reaped on command exit (`SIGKILL` to `-pgid`), but
  after `setsid`, `daemon()`, `redis-server --daemonize yes` or `tmux new -d`, `job_kill`, stop, the
  end of the session and daemon shutdown do not stop it, although it stays under the sandbox profile.
- **The configured network policy is per daemon**, and is read at start. In `allowlist` mode a
  listed host can be used by every session. Data can be sent to an allowed host. On top of it the
  operator can grant a session more hosts while it runs (`ferret scope`): a grant is per session,
  recorded in the mission's ledger, and ends with the session. The agent can ask (`request_scope`) but
  cannot grant; only an operator request reaches the grant, and the model's tools cannot make one.
- **A network-specific NAT64 prefix is an ordinary IPv6 prefix to the proxy.** The proxy looks through
  the well-known NAT64 prefix `64:ff9b::/96` (and `64:ff9b:1::/96`) to the IPv4 address it carries, but
  not through a prefix your network chose for itself. Listing such a prefix in `allow_private` admits
  every IPv4 address behind it, private ones included, and IPv4 `deny` entries do not cover addresses
  inside it.
- **A missing holder directory can still be moved into place.** A writable directory that holds a
  protected or unreadable path cannot be removed, renamed or made as a link. If it does not exist yet,
  a command can still create it by moving another directory into its place, and a link already inside
  that moved directory then decides where a file written below it later, by something outside the
  sandbox, lands.
- **A command can talk to anything on loopback that you allow** (`loopback_ports`, `loopback_all`,
  `unix_sockets`), including services that run as you. With `loopback_all` that includes your
  machine's own network addresses, which the macOS sandbox counts as loopback.
- **Outside `deny_all`, macOS fetches URLs for a command.** In `allowlist` and `open` modes a command
  can have the certificate service (`trustd`) fetch a URL named in a certificate it made, or start a
  background URL session (`nsurlsessiond`) or a WebKit view, which reach any host without the proxy and
  without an entry in the network audit file. Under `deny_all` the sandbox denies those services. Other
  system services that make network requests on a process's behalf are not denied in any mode: the
  profile allows local inter-process communication in general.
- **Git residuals.** Any directory in a writable root that has no `.git` of its own, your existing
  subdirectories included, can be turned into a repository (a `HEAD`, `objects`, `refs` and `config`),
  and Git runs its configuration if you run Git inside that directory. Set
  `git config --global safe.bareRepository explicit`, which makes Git refuse such a repository unless you
  name it. Scripts that your hooks or your configuration run from the working tree (`.pre-commit-config.yaml`,
  `lefthook.yml`, a filter or `fsmonitor` script under the workspace) are ordinary files the session can
  change: review them before you commit. Your configuration is read without running Git, so a
  `core.hooksPath` or include written in a form that reading does not understand is not protected. A command can
  leave an interactive rebase or a cherry-pick in progress whose list holds `exec` lines: they run when
  you continue it, so do not continue an operation you did not start. Under Bubblewrap a command can make
  a new repository in a writable directory (existing ones are read-only); do not run Git inside one you
  did not make. Under Bubblewrap a `core.hooksPath` directory that does not exist yet in a writable
  directory refuses the session (it cannot be held read-only): create it first.
- **Tamper evidence has gaps.** Deleting a session's records together with their directory, deleting
  `journal.head` together with the last entries of its mission journal, deleting a mission journal and
  its `journal.head` together, or restoring an older matching pair, cannot be detected. A process
  running as you outside the sandbox can read the journal key and forge entries.
  The audit file for requests that name no known session (`logs/net-unattributed.jsonl`) has no reader
  in the API yet.
- **The verifier is another model.** A `finish` that passes the verifier has been checked against
  stored output, with its quotes compared byte for byte, but the verdict is still a model's judgement.
- **The web UI trusts the daemon.** It is served with a strict content-security policy and no inline
  script, but a bug in it would be a bug in a page that holds a bearer secret.
- **The operator's machine and account are trusted.** Another process of your user, or anyone who can
  read `~/.ferret/token`, has the daemon's full power. Disk encryption, account separation and keeping the
  token file private are your job.

## Telemetry

ferret makes no network requests of its own. Model requests go to the server in your configuration, and
tool traffic goes through the egress proxy under your `[network]` policy.
