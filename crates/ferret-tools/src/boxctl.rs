//! The box: one container per mission, on a Docker host, that the agent's commands run in.
//!
//! CONTRACT.
//!
//! The agent never reaches Docker. This module is used by the daemon and by the three box tools
//! (`box_exec`, `box_get`, `box_reset`), which are the only things a session can do with a box. The
//! agent's text is never a docker argument, an ssh argument, an iptables argument or shell text on this
//! machine: the docker command line client is run by the daemon, outside every sandbox, with an argv that
//! ferret builds (the pure `*_args` functions below), a fixed environment ([`DockerHost::docker_env`]), and
//! `--host unix://<socket>`. A command of the agent is the single last argument of
//! `/bin/bash -c <fixed text> _ <pid file> <script>` inside the container.
//!
//! ## Reaching Docker (`DockerHost`)
//! `DockerHost::new(cfg, ferret_home)` resolves `docker_cli` and, when the socket is forwarded, `ssh` to absolute
//! paths once, at start (a bare name is looked for on the daemon's `PATH` then and never again; a relative path
//! or a program that is not found refuses the start of the box), makes the private directories
//! `<ferret home>/keys/box-docker` (empty; `HOME` and `DOCKER_CONFIG` of the docker client, so no operator
//! configuration or credential helper is read) and `<ferret home>/keys/box-run` (where every process of this
//! module starts, never the session's scratch directory), and fixes the socket: `docker_socket`, or with `ssh_host` the forwarded socket
//! `<ferret home>/keys/box.sock`. That directory is private to the daemon and unreadable to commands
//! (`Sandbox` makes `<ferret home>/keys` unreadable), and the socket is never added to
//! `sandbox.unix_sockets`. A socket path longer than 100 bytes is refused with a sentence.
//! The forward is started lazily by the first use (`ensure_forward`) as
//! `<absolute ssh> -o BatchMode=yes -o ExitOnForwardFailure=yes -o ControlPath=none -o ForwardAgent=no
//! -o ServerAliveInterval=15 -N -L <socket>:<remote_socket> -- <ssh_host>` ([`ssh_args`]), with `PATH` fixed to
//! [`SYSTEM_PATH`] and the operator's own `HOME`, supervised: a stale
//! socket file is removed before each start, an exit restarts it after a backoff of 1 s doubling to 30 s
//! (reset after a minute of uptime), and `shutdown` stops it and removes the socket. It reads the
//! operator's own ssh configuration, which is where an alias such as `ferret-box` (with its ProxyJump) is defined.
//! `DockerHost::docker(args, stdin)` runs one docker command and returns its status, output (at most
//! `max_out` bytes) and error text; it never returns before the process has ended or a 10-minute limit.
//!
//! ## Names and labels
//! For a mission id `m`: container and network `ferret-<m>` (when `m` is not a plain Docker name,
//! `ferret-<short>`), `short` being the first 12 hex digits of the SHA-256 of `m`; iptables chain
//! `FERRET-<short>`; bridge interface `fb-<short>` (set with the network's bridge-name option, so the rule
//! can name it). Every container and network carries `ferret.home=<hash of the ferret home>` and
//! `ferret.mission=<m>`.
//!
//! ## The container (I2)
//! [`run_args`] builds the one `docker run`. Fixed by ferret, nothing in the config can undo it: all
//! capabilities dropped and only `cap_add` added back (config load refuses the dangerous ones),
//! `no-new-privileges`, pids/memory/cpus limits (memory-swap equal to memory), a read-only root with
//! tmpfs on `/tmp` and `/work` (`nosuid,nodev`, owned by 1000:1000, sizes from the config), user
//! 1000:1000, IPv6 off in its own network namespace (`--sysctl net.ipv6.conf.{all,default}.disable_ipv6=1`),
//! its own network (below), a private IPC namespace, no bind mount or volume, no device, no
//! privileged mode, and no host network, pid, ipc or uts namespace. The entry point is replaced by
//! `/bin/sleep 2147483647`.
//!
//! ## Egress (I4)
//! The mission's network `ferret-<m>` is a bridge with IPv6 off. The container's DNS is `192.0.2.1`, which is
//! not routable, so Docker's resolver cannot answer and nothing can be sent out through DNS. The
//! destinations the box may reach are the mission's granted hosts that are exact names or IP literals
//! (with an optional `:port`; none means every port). A wildcard (`*.x`, `*`) is not applied; the first
//! `box_exec` result of a session says so once ([`MissionBox::take_notice`]). The daemon resolves names
//! ([`resolve_names`]); [`plan_egress`] then passes each resolved address through
//! `ferret_net::policy::Policy::check_addr` with the session's effective policy (private and special
//! addresses need `allow_private`, `deny` entries apply, and an entry that denies some ports refuses a
//! grant of all ports), and keeps IPv4 addresses only (the network has no IPv6). The names that were
//! resolved, with the addresses that passed, are given to `docker run` as one `--add-host <name>:<ipv4>`
//! each, sorted by name then address, built from validated names and `Ipv4Addr` only; Docker writes the
//! container's `/etc/hosts` from them (the root is read-only, so `/etc/hosts` is read-only too, and no
//! root `docker exec` exists). A name granted after the container was made gets its rules at once, so
//! its addresses are reachable, but it resolves inside the box only after `box_reset`; until then
//! [`MissionBox::pending_hosts`] lists it and every `box_exec` result says so. The rules are the chain `FERRET-<short>` ([`rules_text`]): flushed first, then ACCEPT each allowed
//! `ip/32` per protocol (tcp and udp, with `--dport` when a port was granted), DROP the rest. Behind it is a
//! static chain `FERRET-ALL` that ends with `DROP` and holds one jump `-i fb-<short> -j FERRET-<short>` per
//! mission, above that `DROP`; `DOCKER-USER` (forwarded packets) and `INPUT` (packets to the Docker host
//! itself) send everything that enters on any `fb-+` interface to `FERRET-ALL`. So a bridge whose mission has
//! no chain or no jump is dropped, never routed or translated. IPv6 on the interface is dropped in `INPUT`
//! and `FORWARD` (`ip6tables`; the helper image must have it). The mission's chain is installed or replaced
//! atomically (`iptables-restore --noflush`) by the operator's `helper_image`, run as `--rm --network host
//! --cap-drop ALL --cap-add NET_ADMIN` with a fixed script ([`rules_args`]); removing a mission
//! ([`rules_remove_args`]) takes away only its own jump, chain and IPv6 drops, never `FERRET-ALL` or its `DROP`.
//! The container is started only after its rules are in place. When rules cannot be brought up to date
//! while a container exists, the container is removed (fail closed). The rules of a running box are checked
//! again by `ready` when [`RULES_RECHECK`] has passed since they were last known to be there
//! ([`rules_check_args`]); a missing chain or jump is installed again before the command runs, and when that
//! fails the container is removed and the command is refused.
//!
//! ## Counters (E4f)
//! Every rule of the mission's chain counts the packets it saw. `MissionBox::poll_counters` runs the helper with a
//! fixed script (`iptables -w 5 -nvx -L "$1"`, [`rules_counters_args`]) and returns, for each rule whose counters
//! moved since the last poll, a [`RuleCount`] with the **delta**: `rule` (`{target} {protocol} {destination}`
//! and the match text, e.g. `ACCEPT tcp 203.0.113.7 tcp dpt:443`; the final `DROP` is `DROP all 0.0.0.0/0`),
//! packets, bytes and `drop` (the target is `DROP`). An ACCEPT delta is traffic the grants allow; a DROP delta
//! is an attempt the box's chain refused, which the monitor counts as an attempt. `parse_counters(text)` reads the
//! helper's output (protocols written as names or numbers; anything that is not a rule line is ignored) and
//! `counter_deltas(previous, now)` is the arithmetic: a counter below its previous value means the chain was
//! installed again (a grant changed) and counts from zero. The rules are installed with an explicit flush, so
//! every install resets the counters; when a poll has happened before, the counters are read just before an
//! install and banked, so what the box did since the last poll is reported by the next one, not lost (every
//! window between installs too, however many installs come between two polls). A poll and an install exclude each
//! other from the read of the counters to the update of the baseline, so a reading of the old chain is never
//! combined with the baseline of the new one. `Ok(None)` when the
//! mission has no running box (nothing to poll), `Err` with a sentence when the helper cannot be run or the chain is
//! missing. A paused box is polled too. The counters say how much, not what: the box has no per-connection
//! record (`docs/MONITOR.md` X5). With main's proxy bridge ([`BoxProxyBridge`]) the box's HTTP(S) requests go to the
//! Docker host's gateway (`INPUT`, the bridge's one accept rule), not through the mission's chain: the counters do not
//! see them, and the proxy records each one as a net decision of the session whose grant the bridge carries. The
//! accept rule is the interface's only one: installing it removes every other `INPUT -i fb-<short> … -j ACCEPT` (the
//! bridge port follows the lead's proxy port, new in every daemon life, so a box adopted after a restart would keep the
//! old one), and the check fails while another is there.
//!
//! ## Proxy bridge (`BoxProxyBridge`)
//! When a [`BoxProxyBridge`] is supplied ([`MissionBox::new_with_bridge`]), HTTP/HTTPS proxy variables and, when
//! `ca_pem` is present, all seven [`ferret_net::tls::BUNDLE_ENV`] variables (`SSL_CERT_FILE`,
//! `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `GIT_SSL_CAINFO`, `PIP_CERT`,
//! `AWS_CA_BUNDLE`) pointing at `/tmp/ferret-ca.pem` (`0444`, staged via `/tmp` tmpfs tar) are injected into
//! `docker exec`. In remote SSH mode (`docker_socket == ""`), a supervised `ssh -N -R` forwards
//! `<gw>:<bridge_port>` on the Docker host to `127.0.0.1:<proxy_port>` on the daemon host. In local socket mode
//! (`docker_socket != ""`), a supervised local TCP listener binds `<gw>:<bridge_port>`; when that bind fails
//! with `AddrNotAvailable` (`EADDRNOTAVAIL`, as on macOS OrbStack, Docker Desktop, or Colima where `172.x.x.1`
//! lives inside the Linux VM), the daemon binds `127.0.0.1:<bridge_port>`, passes
//! `--add-host=host.docker.internal:host-gateway` to `docker run`, sets the container proxy URL to
//! `http://[user:pass@]host.docker.internal:<bridge_port>`, and installs the VM host-gateway `INPUT` and
//! `FERRET-<short>` TCP `<bridge_port>` rules (`RULES_APPLY_BRIDGE_HOSTGW`). That accept rule, like the gateway
//! bridge's, is the interface's only `INPUT` accept rule: the apply removes the others and the check
//! (`RULES_CHECK_BRIDGE_HOSTGW`) fails while another is there. On engines whose host gateway goes through `FORWARD`,
//! the rule it adds to the mission's chain counts bridged requests among the chain's ACCEPT counters (E4f).
//!
//! ## Life of a box (`MissionBox`, I5)
//! One per mission, created by the runtime with a source of the mission's grants and effective policy.
//! Everything that creates, changes or removes a mission's box (`ready`, `reset`, `resync`, `teardown`,
//! `push`, `get_tar`, [`teardown_mission`] and each mission [`reconcile`] sweeps) holds the host's lock
//! for that mission, shared by every handle, so a teardown and a re-creation never overlap (R1).
//! `ready` creates the network, the rules and the container when there is no running container (it
//! adopts one that is running, re-applying the rules). An existing network of the mission's name is adopted
//! only when its labels, driver, IPv6 setting and bridge name are the box's own; any other is removed and
//! made again, or, when containers are attached to it, left alone and the call fails. `reset` removes the
//! container and makes a new one. `resync` re-applies the rules to the current grants when the box exists.
//! `teardown` removes the container, then the network, then the chain, in that order and each only if the
//! one before succeeded (a network that was not found counts as removed), so that a container or network is
//! never left without its filter; best effort. [`reconcile`] removes the containers, networks and chains
//! labelled with this ferret home whose mission `keep` does not name, asking `keep` after the lock is taken.
//!
//! ## Commands (`launcher`, I1)
//! `launch(call, cwd, script)` returns the `bash::Launch` that `bash::run_launched` runs: the launcher
//! below, the box's private run directory and the docker client's environment. The launcher is:
//! `docker exec -u 1000:1000 -w /work[/cwd] -e HOME=/tmp -e TERM=dumb <container> /bin/bash -c
//! 'exec setsid -w /bin/bash -c '\''echo $$ > "$0"; exec /bin/bash -c "$1"'\'' "$1" "$2"' _ <pid file> <script>`
//! (`-w`: `setsid` forks when the command already leads its process group, as under `docker exec`, and must
//! wait for it so that its output and exit status are the call's).
//! The command runs in its own session, and the pid file `/tmp/.ferret-<call>.pid` holds the process group
//! id. The launcher's `remote_stop` runs `docker exec ... /bin/sh -c 'kill -<SIG> -$(cat "$0")'
//! <pid file>` (TERM, then KILL) whenever the job's group is signalled: stopping the local docker client
//! alone would leave the command running in the container.
//!
//! ## Files (`boxfs`)
//! `push` copies changed workspace files to `/work` as a tar stream on the stdin of `docker exec <ctr>
//! /usr/bin/tar --extract` ([`push_args`]), `get_tar` reads a path out of the container as a pax tar stream from
//! `docker exec <ctr> /usr/bin/tar --create --format=pax` ([`get_args`]). `docker cp` is never used: it works
//! on the container's root file system, which is read-only (it refuses to write) and does not contain the
//! tmpfs mounts `/work` and `/tmp`. Both run as user 1000 with a fixed `PATH`, so the image needs
//! `/usr/bin/tar` (GNU tar, or one that supports `--format=pax`) besides `/bin/sh`, `/bin/bash` and `setsid`.
//! The read is stopped, and the docker client killed, at the byte cap; the stream is untrusted (I7).
//! what may be sent and how a stream is
//! unpacked is in `boxfs` (I6, I7).
//!
//! Tests required: exact argv of `run`, `exec`, the tar push and get, `network create`, `rm`, the helper run and the
//! kill (I1, I2, I4); counters: the helper's argv, `parse_counters` on output with names and with numbers for the
//! protocols and on junk, `counter_deltas` for growth, no change and a reset, `poll_counters` through the fake
//! (first poll, a poll with no change, one after growth, `None` without a box, `Err` for a missing chain, the
//! counters banked across an install); the three helper scripts run against stand-ins for `iptables` (R1, R2); a hostile script reaches the launcher as one argv element; the egress plan for a grant
//! set (private address refused without `allow_private`, wildcard skipped and noticed once, IPv6 skipped,
//! ports kept); the rules text; names and labels; the ssh argv and the forward supervisor with a fake
//! `ssh` (stale socket removed, restarted after an exit); container life with a fake `docker` (created
//! after its rules, reset, resync fail-closed, teardown order, reconcile); a box job's kill reaches the
//! command in the "container" (fake `docker exec` runs it), TERM then KILL.

use crate::bash::Launch;
use crate::boxfs::{self, Manifest};
use crate::proc::{Launcher, RemoteStop};
use crate::sandbox::Sandbox;
use ferret_core::config::{normalize_cap, BoxCfg};
use ferret_net::policy::Policy;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

/// The user the box runs commands as.
pub const BOX_USER: &str = "1000:1000";
/// Where the workspace is copied to and commands start.
pub const WORK: &str = "/work";
/// Docker's DNS is pointed here: a documentation address (RFC 5737) that is never routed.
pub const DNS_SINKHOLE: &str = "192.0.2.1";
/// Longest socket path a unix socket can take, with room to spare.
const SOCKET_PATH_MAX: usize = 100;
/// The time one docker command may take.
const DOCKER_LIMIT: Duration = Duration::from_secs(600);
/// What a docker command that only answers a question may print.
const SMALL_OUT: usize = 1 << 20;
/// Resolving one name may take this long.
const RESOLVE_LIMIT: Duration = Duration::from_secs(10);
/// How long the first use waits for the forwarded socket to appear.
const FORWARD_WAIT: Duration = Duration::from_secs(20);
/// A running box has its egress rules looked at again by `ready` when this long has passed since the last time.
pub const RULES_RECHECK: Duration = Duration::from_secs(60);
/// When the rules of a running box are not there and cannot be put back, the try is made once more after this.
pub const RULES_RETRY_DELAY: Duration = Duration::from_secs(2);
/// What the box tools answer after the mission was stopped, ended or archived, until it is resumed.
pub const BOX_CLOSED: &str = "The box of this mission was removed when the mission was stopped. It comes back when the operator resumes the mission.";
/// The `PATH` of every process this module starts on this machine: fixed system directories, all absolute.
pub const SYSTEM_PATH: &str = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
/// The static chain that every box bridge (`fb-+`) is sent to from `DOCKER-USER`; it ends with `DROP`.
pub const ALL_CHAIN: &str = "FERRET-ALL";
/// The static IPv6 catch-all chain that drops all traffic entering on any `fb-+` bridge in `INPUT` and `FORWARD`.
pub const ALL_CHAIN6: &str = "FERRET-ALL6";
/// The bounded, non-executable `/dev/shm` tmpfs mount passed to `docker run`.
pub const SHM_TMPFS: &str = "/dev/shm:rw,noexec,nosuid,nodev,size=64m";
/// Path inside the container where the MITM CA certificate is staged read-only (`0444`).
pub const CA_CONTAINER_PATH: &str = "/tmp/ferret-ca.pem";
/// Host alias mapped to Docker's `host-gateway` when the bridge gateway IP lives inside a local Linux VM.
pub const HOST_DOCKER_INTERNAL: &str = "host.docker.internal";
/// `--add-host` flag mapping [`HOST_DOCKER_INTERNAL`] to Docker's `host-gateway`.
pub const HOST_GATEWAY_ADD_HOST: &str = "--add-host=host.docker.internal:host-gateway";
/// The directory (under `<ferret home>/keys`) that is `HOME` and `DOCKER_CONFIG` of the docker client: empty.
const DOCKER_DIR: &str = "box-docker";
/// The directory (under `<ferret home>/keys`) the launcher processes start in.
const RUN_DIR: &str = "box-run";
/// The hardened OCI/Docker seccomp profile written under `<ferret home>/keys` and sent by the CLI host.
const SECCOMP_FILE: &str = "box-seccomp.json";

/// Proxy bridge and optional MITM CA plumbing connecting a `[box]` container to `ferret-net`.
#[derive(Clone, PartialEq, Eq)]
pub struct BoxProxyBridge {
    /// Local `ferret-net` proxy port on the daemon host (`127.0.0.1:<proxy_port>`).
    pub proxy_port: u16,
    /// Optional `(user, password)` Basic auth credentials for `ferret-net::Proxy`. Redacted in `Debug`.
    pub proxy_auth: Option<(String, String)>,
    /// Port listening on the Docker host's bridge gateway (`<bridge_gateway_ip>:<bridge_port>`).
    pub bridge_port: u16,
    /// IPv4 address of the Docker bridge gateway reachable from the mission container.
    /// Leave empty (`""`) to auto-discover dynamically from `docker network inspect`.
    pub bridge_gateway_ip: String,
    /// Optional MITM CA certificate PEM bytes staged read-only (`0444`) at `/tmp/ferret-ca.pem`.
    pub ca_pem: Option<Vec<u8>>,
}

impl std::fmt::Debug for BoxProxyBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoxProxyBridge")
            .field("proxy_port", &self.proxy_port)
            .field("proxy_auth", &self.proxy_auth.as_ref().map(|(u, _)| (u.as_str(), "[redacted]")))
            .field("bridge_port", &self.bridge_port)
            .field("bridge_gateway_ip", &self.bridge_gateway_ip)
            .field("ca_pem", &self.ca_pem.as_ref().map(|b| format!("<{} bytes>", b.len())))
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BridgeEndpoint {
    Gateway(Ipv4Addr),
    HostGateway,
}

impl BoxProxyBridge {
    fn validate_ports_and_auth(&self) -> Result<(), String> {
        if self.proxy_port == 0 {
            return Err("BoxProxyBridge.proxy_port must be non-zero.".into());
        }
        if self.bridge_port == 0 {
            return Err("BoxProxyBridge.bridge_port must be non-zero.".into());
        }
        self.validate_auth()
    }

    fn validate_auth(&self) -> Result<(), String> {
        if let Some((user, pass)) = &self.proxy_auth {
            let bad = |s: &str| {
                s.is_empty()
                    || s.chars()
                        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '@' | ':' | '/' | '?' | '#'))
            };
            if bad(user) {
                return Err("BoxProxyBridge.proxy_auth username must be non-empty and contain no URL delimiters, whitespace, or control characters.".into());
            }
            if bad(pass) {
                return Err("BoxProxyBridge.proxy_auth password must be non-empty and contain no URL delimiters, whitespace, or control characters.".into());
            }
        }
        Ok(())
    }

    /// True when this bridge routes container traffic through `host.docker.internal` (`host-gateway`),
    /// used when a local VM-backed Docker engine's bridge IP is not bindable on the daemon host.
    pub fn uses_host_gateway(&self) -> bool {
        self.bridge_gateway_ip.trim().eq_ignore_ascii_case(HOST_DOCKER_INTERNAL)
    }

    /// Validate bridge configuration before network creation. Returns `Ok(None)` when `bridge_gateway_ip`
    /// is empty (requesting dynamic IPv4 gateway discovery via `docker network inspect`), or `Ok(Some(ip))`
    /// when an explicit IPv4 gateway was provided.
    pub fn validate_config(&self) -> Result<Option<Ipv4Addr>, String> {
        self.validate_ports_and_auth()?;
        let gw = self.bridge_gateway_ip.trim();
        if gw.is_empty() {
            return Ok(None);
        }
        let ip = gw.parse::<Ipv4Addr>().map_err(|_| {
            format!("BoxProxyBridge.bridge_gateway_ip `{}` is not a valid IPv4 address.", self.bridge_gateway_ip)
        })?;
        if ip.is_unspecified() {
            return Err("BoxProxyBridge.bridge_gateway_ip must not be 0.0.0.0.".into());
        }
        Ok(Some(ip))
    }

    /// Validate a resolved bridge (requiring a concrete non-empty IPv4 `bridge_gateway_ip`) so nothing
    /// untrusted ever enters iptables, ssh argv, or listener binds.
    pub fn validate(&self) -> Result<Ipv4Addr, String> {
        self.validate_config()?.ok_or_else(|| {
            "BoxProxyBridge.bridge_gateway_ip is empty; resolve the Docker network gateway first.".into()
        })
    }

    fn validate_endpoint(&self) -> Result<BridgeEndpoint, String> {
        if self.uses_host_gateway() {
            self.validate_ports_and_auth()?;
            return Ok(BridgeEndpoint::HostGateway);
        }
        Ok(BridgeEndpoint::Gateway(self.validate()?))
    }

    /// HTTP proxy URL reachable from inside the container (`http://[user:pass@]<bridge_gateway_ip>:<bridge_port>`).
    pub fn proxy_url(&self) -> String {
        let host = if self.uses_host_gateway() { HOST_DOCKER_INTERNAL } else { self.bridge_gateway_ip.trim() };
        match &self.proxy_auth {
            Some((user, pass)) => format!("http://{user}:{pass}@{host}:{}", self.bridge_port),
            None => format!("http://{host}:{}", self.bridge_port),
        }
    }

    /// Container exec environment variables for routing HTTP/HTTPS traffic through the bridged proxy
    /// (and trusting `/tmp/ferret-ca.pem` across all [`ferret_net::tls::BUNDLE_ENV`] clients when `ca_pem` is present).
    pub fn exec_env(&self) -> Vec<(String, String)> {
        let proxy = self.proxy_url();
        let mut env = vec![
            ("HTTP_PROXY".into(), proxy.clone()),
            ("HTTPS_PROXY".into(), proxy.clone()),
            ("ALL_PROXY".into(), proxy.clone()),
            ("http_proxy".into(), proxy.clone()),
            ("https_proxy".into(), proxy.clone()),
            ("all_proxy".into(), proxy),
            ("NO_PROXY".into(), "localhost,127.0.0.1".into()),
            ("no_proxy".into(), "localhost,127.0.0.1".into()),
        ];
        if self.ca_pem.is_some() {
            for key in ferret_net::tls::BUNDLE_ENV {
                env.push((key.into(), CA_CONTAINER_PATH.into()));
            }
        }
        env
    }
}

/// Hardened default-deny OCI/Docker seccomp profile for `[box]` containers (x86_64 & aarch64).
///
/// Explicitly excludes container-escape and high-risk kernel attack surface syscalls:
/// `io_uring_*`, `userfaultfd`, `bpf`, `keyctl`/`add_key`/`request_key`, `ptrace`,
/// `process_vm_readv`/`process_vm_writev`, `unshare`, `setns`, `mount*`/`umount*`/`pivot_root`/`chroot`,
/// `init_module`/`finit_module`/`delete_module`, `kexec_*`, `reboot`, `swapon`/`swapoff`, `syslog`,
/// `perf_event_open`, `open_by_handle_at`, `acct`, `adjtimex`/`settimeofday`/`clock_settime`, `vmsplice`,
/// namespace-creating `clone` flags, and `personality` ASLR-disabling flags.
/// `clone3` returns `ENOSYS` (38) so glibc falls back cleanly to the flag-filtered `clone`.
pub const BOX_SECCOMP_PROFILE: &str = r#"{
  "defaultAction": "SCMP_ACT_ERRNO",
  "defaultErrnoRet": 1,
  "archMap": [
    {
      "architecture": "SCMP_ARCH_X86_64",
      "subArchitectures": ["SCMP_ARCH_X86", "SCMP_ARCH_X32"]
    },
    {
      "architecture": "SCMP_ARCH_AARCH64",
      "subArchitectures": ["SCMP_ARCH_ARM"]
    }
  ],
  "syscalls": [
    {
      "names": [
        "accept", "accept4", "access", "alarm", "arch_prctl",
        "bind", "brk",
        "capget", "capset", "chdir", "chmod", "chown", "chown32",
        "clock_getres", "clock_getres_time64", "clock_gettime", "clock_gettime64",
        "clock_nanosleep", "clock_nanosleep_time64", "close", "close_range",
        "connect", "copy_file_range", "creat",
        "dup", "dup2", "dup3",
        "epoll_create", "epoll_create1", "epoll_ctl", "epoll_ctl_old",
        "epoll_pwait", "epoll_pwait2", "epoll_wait", "epoll_wait_old",
        "eventfd", "eventfd2", "execve", "execveat", "exit", "exit_group",
        "faccessat", "faccessat2", "fadvise64", "fadvise64_64", "fallocate",
        "fchdir", "fchmod", "fchmodat", "fchmodat2", "fchown", "fchown32", "fchownat",
        "fcntl", "fcntl64", "fdatasync", "fgetxattr", "flistxattr", "flock", "fork",
        "fremovexattr", "fsetxattr", "fstat", "fstat64", "fstatat64", "fstatfs", "fstatfs64",
        "fsync", "ftruncate", "ftruncate64", "futex", "futex_time64", "futex_waitv", "futimesat",
        "getcpu", "getcwd", "getdents", "getdents64", "getegid", "getegid32",
        "geteuid", "geteuid32", "getgid", "getgid32", "getgroups", "getgroups32",
        "getitimer", "getpeername", "getpgid", "getpgrp", "getpid", "getppid",
        "getpriority", "getrandom", "getresgid", "getresgid32", "getresuid", "getresuid32",
        "getrlimit", "get_robust_list", "getrusage", "getsid", "getsockname", "getsockopt",
        "get_thread_area", "gettid", "gettimeofday", "getuid", "getuid32", "getxattr",
        "inotify_add_watch", "inotify_init", "inotify_init1", "inotify_rm_watch",
        "io_cancel", "ioctl", "io_destroy", "io_getevents", "io_pgetevents", "io_pgetevents_time64",
        "ioprio_get", "ioprio_set", "io_setup", "io_submit",
        "kill",
        "landlock_add_rule", "landlock_create_ruleset", "landlock_restrict_self",
        "lchown", "lchown32", "lgetxattr", "link", "linkat", "listen", "listxattr",
        "llistxattr", "_llseek", "lremovexattr", "lseek", "lsetxattr", "lstat", "lstat64",
        "madvise", "membarrier", "memfd_create", "memfd_secret", "mincore",
        "mkdir", "mkdirat", "mknod", "mknodat", "mlock", "mlock2", "mlockall",
        "mmap", "mmap2", "mprotect", "mq_getsetattr", "mq_notify", "mq_open",
        "mq_timedreceive", "mq_timedreceive_time64", "mq_timedsend", "mq_timedsend_time64",
        "mq_unlink", "mremap", "msgctl", "msgget", "msgrcv", "msgsnd", "msync",
        "munlock", "munlockall", "munmap",
        "nanosleep", "newfstatat", "_newselect",
        "open", "openat", "openat2",
        "pause", "pidfd_open", "pidfd_send_signal", "pipe", "pipe2", "poll",
        "ppoll", "ppoll_time64", "prctl", "pread64", "preadv", "preadv2", "prlimit64",
        "pselect6", "pselect6_time64", "pwrite64", "pwritev", "pwritev2",
        "read", "readahead", "readlink", "readlinkat", "readv", "recv", "recvfrom",
        "recvmmsg", "recvmmsg_time64", "recvmsg", "remap_file_pages", "removexattr",
        "rename", "renameat", "renameat2", "restart_syscall", "rmdir", "rseq",
        "rt_sigaction", "rt_sigpending", "rt_sigprocmask", "rt_sigqueueinfo",
        "rt_sigreturn", "rt_sigsuspend", "rt_sigtimedwait", "rt_sigtimedwait_time64",
        "rt_tgsigqueueinfo",
        "sched_getaffinity", "sched_getattr", "sched_getparam", "sched_get_priority_max",
        "sched_get_priority_min", "sched_getscheduler", "sched_rr_get_interval",
        "sched_rr_get_interval_time64", "sched_setaffinity", "sched_setattr",
        "sched_setparam", "sched_setscheduler", "sched_yield", "seccomp", "select",
        "semctl", "semget", "semop", "semtimedop", "semtimedop_time64", "send",
        "sendfile", "sendfile64", "sendmmsg", "sendmsg", "sendto", "setfsgid", "setfsgid32",
        "setfsuid", "setfsuid32", "setgid", "setgid32", "setgroups", "setgroups32",
        "setitimer", "setpgid", "setpriority", "setregid", "setregid32", "setresgid",
        "setresgid32", "setresuid", "setresuid32", "setreuid", "setreuid32", "setrlimit",
        "set_robust_list", "setsid", "setsockopt", "set_thread_area", "set_tid_address",
        "setuid", "setuid32", "setxattr", "shmat", "shmctl", "shmdt", "shmget", "shutdown",
        "sigaltstack", "signalfd", "signalfd4", "sigprocmask", "sigreturn", "socket",
        "socketcall", "socketpair", "splice", "stat", "stat64", "statfs", "statfs64",
        "statx", "symlink", "symlinkat", "sync", "sync_file_range", "syncfs", "sysinfo",
        "tee", "tgkill", "time", "timer_create", "timer_delete", "timer_getoverrun",
        "timer_gettime", "timer_gettime64", "timer_settime", "timer_settime64",
        "timerfd_create", "timerfd_gettime", "timerfd_gettime64", "timerfd_settime",
        "timerfd_settime64", "times", "tkill", "truncate", "truncate64",
        "ugetrlimit", "umask", "uname", "unlink", "unlinkat", "utime", "utimensat",
        "utimensat_time64", "utimes",
        "vfork", "wait4", "waitid", "waitpid", "write", "writev"
      ],
      "action": "SCMP_ACT_ALLOW"
    },
    {
      "names": ["clone"],
      "action": "SCMP_ACT_ALLOW",
      "args": [
        {
          "index": 0,
          "value": 2114060288,
          "valueTwo": 0,
          "op": "SCMP_CMP_MASKED_EQ"
        }
      ]
    },
    {
      "names": ["clone3"],
      "action": "SCMP_ACT_ERRNO",
      "errnoRet": 38
    },
    {
      "names": ["personality"],
      "action": "SCMP_ACT_ALLOW",
      "args": [{"index": 0, "value": 0, "op": "SCMP_CMP_EQ"}]
    },
    {
      "names": ["personality"],
      "action": "SCMP_ACT_ALLOW",
      "args": [{"index": 0, "value": 4294967295, "op": "SCMP_CMP_EQ"}]
    }
  ]
}"#;

// ---- names ---------------------------------------------------------------------------------------

/// The names of everything that belongs to one mission's box.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Names {
    pub mission: String,
    pub short: String,
    pub container: String,
    pub network: String,
    pub chain: String,
    pub iface: String,
}

/// The names for `mission` (see the module contract).
pub fn names(mission: &str) -> Names {
    let short: String = ferret_core::sha256_hex(mission.as_bytes()).chars().take(12).collect();
    let plain = !mission.is_empty()
        && mission.len() <= 64
        && mission.starts_with(|c: char| c.is_ascii_alphanumeric())
        && mission.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    let base = if plain { format!("ferret-{mission}") } else { format!("ferret-{short}") };
    Names {
        mission: mission.to_string(),
        container: base.clone(),
        network: base,
        chain: format!("FERRET-{short}"),
        iface: format!("fb-{short}"),
        short,
    }
}

/// The label value that ties a container or network to this ferret home.
pub fn home_hash(home: &Path) -> String {
    ferret_core::sha256_hex(home.to_string_lossy().as_bytes()).chars().take(16).collect()
}

fn strings<const N: usize>(a: [&str; N]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

fn labels(mission: &str, home: &str) -> Vec<String> {
    vec!["--label".into(), format!("ferret.home={home}"), "--label".into(), format!("ferret.mission={mission}")]
}

// ---- argv builders (pure) ------------------------------------------------------------------------

/// `docker network create` for the mission's network: a bridge without IPv6, named interface.
pub fn network_args(n: &Names, home: &str) -> Vec<String> {
    let mut a = strings(["network", "create", "--driver", "bridge", "--ipv6=false", "--opt"]);
    a.push(format!("com.docker.network.bridge.name={}", n.iface));
    a.extend(labels(&n.mission, home));
    a.push(n.network.clone());
    a
}

pub fn network_rm_args(n: &Names) -> Vec<String> {
    vec!["network".into(), "rm".into(), n.network.clone()]
}

/// `docker network inspect` of the mission's network as one JSON object.
pub fn network_inspect_args(n: &Names) -> Vec<String> {
    vec!["network".into(), "inspect".into(), "--format".into(), "{{json .}}".into(), n.network.clone()]
}

pub fn pause_args(n: &Names) -> Vec<String> {
    vec!["pause".into(), n.container.clone()]
}

pub fn unpause_args(n: &Names) -> Vec<String> {
    vec!["unpause".into(), n.container.clone()]
}

pub fn rm_args(n: &Names) -> Vec<String> {
    vec!["rm".into(), "--force".into(), "--volumes".into(), n.container.clone()]
}

pub fn running_args(n: &Names) -> Vec<String> {
    vec![
        "inspect".into(),
        "--type".into(),
        "container".into(),
        "--format".into(),
        "{{.State.Running}}".into(),
        n.container.clone(),
    ]
}

/// `docker inspect` of the mission's container as one JSON object.
pub fn container_inspect_args(n: &Names) -> Vec<String> {
    vec![
        "inspect".into(),
        "--type".into(),
        "container".into(),
        "--format".into(),
        "{{json .}}".into(),
        n.container.clone(),
    ]
}

/// `docker run` of the box (I2). `cfg.cap_add` has passed `BoxCfg::check`. `hosts` are the granted names with the
/// addresses that passed the policy: each becomes one `--add-host name:ip`, from a validated name and an
/// `Ipv4Addr`, so nothing in a grant can become a flag or a second value.
pub fn run_args(cfg: &BoxCfg, n: &Names, home: &str, hosts: &Hosts) -> Vec<String> {
    run_args_with_seccomp(cfg, n, home, hosts, None)
}

/// [`run_args`] with an explicit seccomp profile path read by the Docker CLI on the daemon host and sent in
/// the container-create payload to the Docker daemon (works identically over SSH-forwarded remote sockets).
pub fn run_args_with_seccomp(
    cfg: &BoxCfg,
    n: &Names,
    home: &str,
    hosts: &Hosts,
    seccomp_profile: Option<&Path>,
) -> Vec<String> {
    run_args_with_bridge(cfg, n, home, hosts, seccomp_profile, None)
}

/// [`run_args_with_seccomp`] with optional [`BoxProxyBridge`] VM host-gateway wiring: when `bridge` uses
/// [`HOST_DOCKER_INTERNAL`], appends `--add-host=host.docker.internal:host-gateway` and prevents any granted
/// name from shadowing `host.docker.internal`. Byte-for-byte identical to [`run_args_with_seccomp`] otherwise.
pub fn run_args_with_bridge(
    cfg: &BoxCfg,
    n: &Names,
    home: &str,
    hosts: &Hosts,
    seccomp_profile: Option<&Path>,
    bridge: Option<&BoxProxyBridge>,
) -> Vec<String> {
    let host_gateway = bridge.is_some_and(BoxProxyBridge::uses_host_gateway);
    // `--init`: an init as PID 1 reaps the processes a stopped command leaves behind; without it they stay
    // zombies under `sleep` and count against `--pids-limit`.
    let mut a = strings(["run", "--detach", "--init", "--name"]);
    a.push(n.container.clone());
    a.extend(labels(&n.mission, home));
    a.extend(strings(["--network"]));
    a.push(n.network.clone());
    a.extend(strings(["--dns", DNS_SINKHOLE]));
    for (name, ips) in hosts.iter().filter(|(name, _)| valid_name(name)) {
        if host_gateway && name.eq_ignore_ascii_case(HOST_DOCKER_INTERNAL) {
            continue;
        }
        for ip in ips {
            a.push("--add-host".into());
            a.push(format!("{name}:{ip}"));
        }
    }
    if host_gateway {
        a.push(HOST_GATEWAY_ADD_HOST.into());
    }
    a.extend(strings(["--cap-drop", "ALL"]));
    for cap in cfg.caps() {
        a.push("--cap-add".into());
        a.push(cap);
    }
    a.extend(strings(["--security-opt", "no-new-privileges"]));
    if let Some(profile) = seccomp_profile {
        a.push("--security-opt".into());
        a.push(format!("seccomp={}", profile.display()));
    }
    a.extend(strings([
        "--sysctl",
        "net.ipv6.conf.all.disable_ipv6=1",
        "--sysctl",
        "net.ipv6.conf.default.disable_ipv6=1",
    ]));
    a.push("--pids-limit".into());
    a.push(cfg.pids.to_string());
    a.push("--memory".into());
    a.push(format!("{}m", cfg.memory_mb));
    a.push("--memory-swap".into());
    a.push(format!("{}m", cfg.memory_mb));
    a.push("--cpus".into());
    a.push(cfg.cpus.to_string());
    a.push("--read-only".into());
    a.push("--tmpfs".into());
    // `exec`: Docker mounts a tmpfs `noexec` unless told otherwise, and the box exists to run what is built in it.
    a.push(format!("/tmp:rw,exec,nosuid,nodev,size={}m,uid=1000,gid=1000,mode=1777", cfg.tmp_mb));
    a.push("--tmpfs".into());
    a.push(format!("{WORK}:rw,exec,nosuid,nodev,size={}m,uid=1000,gid=1000,mode=0755", cfg.work_mb));
    a.push("--tmpfs".into());
    a.push(SHM_TMPFS.into());
    a.extend(strings(["--user", BOX_USER, "--workdir", WORK, "--ipc", "private", "--restart", "no"]));
    a.extend(strings(["--entrypoint", "/bin/sleep", &cfg.image, "2147483647"]));
    a
}

/// The pid file of a command: `/tmp/.ferret-<call id with anything unusual replaced>.pid`.
pub fn pid_file(call_id: &str) -> String {
    let clean: String = call_id
        .chars()
        .take(64)
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    format!("/tmp/.ferret-{clean}.pid")
}

/// The fixed text the container's outer bash runs. `$1` is the pid file and `$2` the agent's script.
// `setsid -w`: under `docker exec` the command already leads its process group, so `setsid` forks; without
// `--wait` its parent exits 0 at once, the exec ends, and the command's output and status are lost.
const EXEC_WRAP: &str = r#"exec setsid -w /bin/bash -c 'echo $$ > "$0.tmp" && mv -f "$0.tmp" "$0"; [ -e "$0.stop" ] && exit 143; exec /bin/bash -c "$1"' "$1" "$2""#;

/// A directory under `/work`: relative, plain components only.
pub fn work_dir(cwd: Option<&str>) -> Result<String, String> {
    let Some(cwd) = cwd.map(str::trim).filter(|c| !c.is_empty() && *c != ".") else { return Ok(WORK.to_string()) };
    let mut out = WORK.to_string();
    for part in cwd.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." || part.chars().any(char::is_control) {
            return Err(format!(
                "The directory `{cwd}` is not usable: `cwd` is relative to {WORK} and cannot contain `..`. Give a path below {WORK}, or leave `cwd` out."
            ));
        }
        out.push('/');
        out.push_str(part);
    }
    Ok(out)
}

/// `docker exec` of one command (I1): `script` is the last argument and is never read by anything but the
/// inner `bash -c` in the container.
pub fn exec_args(n: &Names, call_id: &str, cwd: &str, script: &str) -> Vec<String> {
    exec_args_with_bridge(n, call_id, cwd, script, None)
}

/// [`exec_args`] with optional [`BoxProxyBridge`] proxy and CA environment variables injected into
/// the container command. Byte-for-byte identical to [`exec_args`] when `bridge` is `None`.
pub fn exec_args_with_bridge(
    n: &Names,
    call_id: &str,
    cwd: &str,
    script: &str,
    bridge: Option<&BoxProxyBridge>,
) -> Vec<String> {
    let mut a = strings(["exec", "--user", BOX_USER, "--workdir"]);
    a.push(cwd.to_string());
    a.extend(strings([
        "--env",
        "HOME=/tmp",
        "--env",
        "TERM=dumb",
        "--env",
        "PYTHONSAFEPATH=1",
        "--env",
        "PYTHONDONTWRITEBYTECODE=1",
    ]));
    if let Some(b) = bridge {
        for (k, v) in b.exec_env() {
            a.push("--env".into());
            a.push(format!("{k}={v}"));
        }
    }
    a.push(n.container.clone());
    a.extend(strings(["/bin/bash", "-c", EXEC_WRAP, "_"]));
    a.push(pid_file(call_id));
    a.push(script.to_string());
    a
}

/// `docker exec` that signals the command's process group in the container (`signal`: `TERM` or `KILL`).
pub fn kill_args(n: &Names, pid_file: &str, signal: &str) -> Vec<String> {
    let sig = if signal == "KILL" { "KILL" } else { "TERM" };
    let mut a = strings(["exec", "--user", BOX_USER]);
    a.push(n.container.clone());
    a.extend(strings(["/bin/sh", "-c"]));
    // No `--`: dash (Debian/Ubuntu `/bin/sh`) refuses `kill -SIG -- -PGID` ("Illegal number"), and bash and dash
    // both read `kill -SIG -PGID` as a signal to the process group. If `$0` does not exist yet, plant `.stop`
    // so `EXEC_WRAP` exits before starting the user command and wait briefly for `$0` to appear.
    a.push(format!(
        "kill -{sig} $(sed 's/^/-/' \"$0\" 2>/dev/null) 2>/dev/null && exit 0; [ -s \"$0\" ] && exit 0; : > \"$0.stop\"; i=0; while [ ! -s \"$0\" ] && [ \"$i\" -lt 40 ]; do sleep 0.05 2>/dev/null || break; i=$((i+1)); done; [ -s \"$0\" ] && kill -{sig} $(sed 's/^/-/' \"$0\" 2>/dev/null) 2>/dev/null; exit 0"
    ));
    a.push(pid_file.to_string());
    a
}

/// The `PATH` of the tar run in the container: fixed, all absolute.
pub const TAR_PATH: &str = "PATH=/usr/sbin:/usr/bin:/sbin:/bin";
/// The tar of the box image, by absolute path.
pub const TAR: &str = "/usr/bin/tar";

/// `docker exec` of a tar that unpacks the stream on stdin into `/work` as user 1000 (I6): the owner in the
/// stream is ignored. Nothing in it comes from the agent.
pub fn push_args(n: &Names) -> Vec<String> {
    let mut a = strings(["exec", "--interactive", "--user", BOX_USER, "--env", TAR_PATH]);
    a.push(n.container.clone());
    a.extend(strings([TAR, "--extract", "--file=-"]));
    a.push(format!("--directory={WORK}"));
    a.push("--no-same-owner".into());
    a
}

/// `docker exec` of a tar that stages the read-only (`0444`) MITM CA certificate into `/tmp/ferret-ca.pem`
/// (on the container's `/tmp` tmpfs, never touching the read-only rootfs).
pub fn stage_ca_args(n: &Names) -> Vec<String> {
    let mut a = strings(["exec", "--interactive", "--user", BOX_USER, "--env", TAR_PATH]);
    a.push(n.container.clone());
    a.extend(strings([TAR, "--extract", "-U", "--file=-", "--directory=/tmp", "--no-same-owner"]));
    a
}

/// Builds a ustar tar stream containing `ferret-ca.pem` with read-only permissions (`0444`).
pub fn ca_tar_bytes(ca_pem: &[u8]) -> Vec<u8> {
    let mut tar = Vec::with_capacity(ca_pem.len() + 2048);
    boxfs::append_file(&mut tar, "ferret-ca.pem", 0o444, 0, ca_pem);
    boxfs::finish_tar(&mut tar);
    tar
}

/// `docker exec` of a tar that writes `path` (absolute, in the container) as a pax stream on stdout (I7). The
/// path is split into its directory and its last component; both are single argv elements, the last one after
/// `--`, so neither can be read as an option.
pub fn get_args(n: &Names, path: &str) -> Result<Vec<String>, String> {
    let trimmed = path.trim_end_matches('/');
    let (parent, last) = trimmed.rsplit_once('/').unwrap_or(("", trimmed));
    if !path.starts_with('/') || last.is_empty() || path.contains('\0') {
        return Err(format!("The path `{path}` is not a file or directory below `/` in the box."));
    }
    let parent = if parent.is_empty() { "/" } else { parent };
    let mut a = strings(["exec", "--user", BOX_USER, "--env", TAR_PATH]);
    a.push(n.container.clone());
    a.extend(strings([TAR, "--create", "--file=-", "--format=pax"]));
    a.push(format!("--directory={parent}"));
    a.push("--".into());
    a.push(last.to_string());
    Ok(a)
}

pub fn ps_args(home: &str) -> Vec<String> {
    vec![
        "ps".into(),
        "--all".into(),
        "--filter".into(),
        format!("label=ferret.home={home}"),
        "--format".into(),
        "{{.Label \"ferret.mission\"}}".into(),
    ]
}

pub fn network_ls_args(home: &str) -> Vec<String> {
    vec![
        "network".into(),
        "ls".into(),
        "--filter".into(),
        format!("label=ferret.home={home}"),
        "--format".into(),
        "{{.Label \"ferret.mission\"}}".into(),
    ]
}

/// The script of the helper run that installs or replaces the mission's rules. `$1` is the mission's chain
/// and `$2` its bridge interface; the chain's rules arrive on stdin ([`rules_text`]).
///
/// The static chain `FERRET-ALL` is made first and ends with `DROP`; `DOCKER-USER` (forwarded packets) sends
/// everything that enters on any `fb-` interface to `FERRET-ALL`, while `INPUT` (packets destined to the
/// Docker host itself) unconditionally `DROP`s all `-i fb-+` traffic (and strips any legacy `INPUT -> FERRET-ALL`
/// jump) so containers can never reach Docker VM host services even when `allow_private` covers the VM's subnet.
/// The mission's own chain is installed by `iptables-restore --noflush` (a declared chain is replaced as one
/// step), and only then does `FERRET-ALL` get the mission's jump, inserted above its final `DROP`. A bridge
/// without a jump of its own is therefore dropped, never routed or translated. Static IPv6 catch-all chain
/// `FERRET-ALL6` drops all `-i fb-+` IPv6 traffic in `INPUT` and `FORWARD`, in addition to per-interface drops.
/// Every step can be repeated.
const RULES_APPLY: &str = ": ferret-rules-apply; \
iptables -w 5 -N FERRET-ALL 2>/dev/null; \
iptables -w 5 -C FERRET-ALL -j DROP 2>/dev/null || iptables -w 5 -A FERRET-ALL -j DROP || exit 1; \
iptables -w 5 -C DOCKER-USER -i 'fb-+' -j FERRET-ALL 2>/dev/null || iptables -w 5 -I DOCKER-USER 1 -i 'fb-+' -j FERRET-ALL || exit 1; \
while iptables -w 5 -D INPUT -i 'fb-+' -j FERRET-ALL 2>/dev/null; do :; done; \
iptables -w 5 -C INPUT -i 'fb-+' -j DROP 2>/dev/null || iptables -w 5 -I INPUT 1 -i 'fb-+' -j DROP || exit 1; \
iptables-restore -w 5 --noflush || exit 1; \
iptables -w 5 -C FERRET-ALL -i \"$2\" -j \"$1\" 2>/dev/null || iptables -w 5 -I FERRET-ALL 1 -i \"$2\" -j \"$1\" || exit 1; \
ip6tables -w 5 -N FERRET-ALL6 2>/dev/null; \
ip6tables -w 5 -C FERRET-ALL6 -j DROP 2>/dev/null || ip6tables -w 5 -A FERRET-ALL6 -j DROP || exit 1; \
for c in INPUT FORWARD; do ip6tables -w 5 -C \"$c\" -i 'fb-+' -j FERRET-ALL6 2>/dev/null || ip6tables -w 5 -I \"$c\" 1 -i 'fb-+' -j FERRET-ALL6 || exit 1; done; \
for c in INPUT FORWARD; do ip6tables -w 5 -C \"$c\" -i \"$2\" -j DROP 2>/dev/null || ip6tables -w 5 -I \"$c\" 1 -i \"$2\" -j DROP || exit 1; done";
/// The script that tells whether everything [`RULES_APPLY`] makes is still there (exit status 0).
const RULES_CHECK: &str = ": ferret-rules-check; \
iptables -w 5 -C FERRET-ALL -j DROP && \
iptables -w 5 -C DOCKER-USER -i 'fb-+' -j FERRET-ALL && \
iptables -w 5 -C INPUT -i 'fb-+' -j DROP && \
! iptables -w 5 -C INPUT -i 'fb-+' -j FERRET-ALL 2>/dev/null && \
iptables -w 5 -C FERRET-ALL -i \"$2\" -j \"$1\" && iptables -w 5 -C \"$1\" -j DROP && \
ip6tables -w 5 -C FERRET-ALL6 -j DROP && \
ip6tables -w 5 -C INPUT -i 'fb-+' -j FERRET-ALL6 && ip6tables -w 5 -C FORWARD -i 'fb-+' -j FERRET-ALL6 && \
ip6tables -w 5 -C INPUT -i \"$2\" -j DROP && ip6tables -w 5 -C FORWARD -i \"$2\" -j DROP";
/// The script that removes the mission's jump from `FERRET-ALL`, any bridge `INPUT -i "$2" ... -j ACCEPT`
/// rule, its chain, and its per-interface IPv6 drops. Nothing else: `FERRET-ALL`, `INPUT -i fb-+ -j DROP`,
/// and `FERRET-ALL6` stay.
const RULES_REMOVE: &str = ": ferret-rules-remove; \
iface=$2; iptables -w 5 -S INPUT 2>/dev/null | while IFS= read -r r; do \
case \"$r\" in \"-A INPUT \"*) b=${r#-A INPUT }; \
case \" $b \" in *\" -i $iface \"*\" -j ACCEPT \"*) set -f; set -- $b; set +f; iptables -w 5 -D INPUT \"$@\" 2>/dev/null || : ;; esac ;; \
esac; done; \
while iptables -w 5 -D FERRET-ALL -i \"$2\" -j \"$1\" 2>/dev/null; do :; done; \
iptables -w 5 -F \"$1\" 2>/dev/null; iptables -w 5 -X \"$1\" 2>/dev/null; \
for c in INPUT FORWARD; do while ip6tables -w 5 -D \"$c\" -i \"$2\" -j DROP 2>/dev/null; do :; done; done; exit 0";

/// Bridge-enabled variant of [`RULES_APPLY`]: inserts ONE tightly-scoped `INPUT 1` rule allowing TCP from
/// this mission's bridge `$2` (`fb-<short>`) ONLY to `<bridge_gateway_ip>` (`$3`) port `<bridge_port>` (`$4`)
/// strictly BEFORE the unconditional `INPUT -i fb-+ -j DROP`. All other host ports and IPv6 remain dropped. Every other
/// `INPUT -i $2 ... -j ACCEPT` goes first, as [`RULES_REMOVE`] sweeps them: the bridge port follows the lead's proxy
/// port, which is new in every daemon life, so a box adopted after a restart would otherwise keep the old port's
/// accept rule, a path to whatever holds that port on the Docker host that neither the chain nor the proxy sees.
const RULES_APPLY_BRIDGE: &str = ": ferret-rules-apply; \
iptables -w 5 -N FERRET-ALL 2>/dev/null; \
iptables -w 5 -C FERRET-ALL -j DROP 2>/dev/null || iptables -w 5 -A FERRET-ALL -j DROP || exit 1; \
iptables -w 5 -C DOCKER-USER -i 'fb-+' -j FERRET-ALL 2>/dev/null || iptables -w 5 -I DOCKER-USER 1 -i 'fb-+' -j FERRET-ALL || exit 1; \
while iptables -w 5 -D INPUT -i 'fb-+' -j FERRET-ALL 2>/dev/null; do :; done; \
iptables -w 5 -C INPUT -i 'fb-+' -j DROP 2>/dev/null || iptables -w 5 -I INPUT 1 -i 'fb-+' -j DROP || exit 1; \
( iface=$2; iptables -w 5 -S INPUT 2>/dev/null | while IFS= read -r r; do \
case \"$r\" in \"-A INPUT \"*) b=${r#-A INPUT }; \
case \" $b \" in *\" -i $iface \"*\" -j ACCEPT \"*) set -f; set -- $b; set +f; iptables -w 5 -D INPUT \"$@\" 2>/dev/null || : ;; esac ;; \
esac; done ); \
while iptables -w 5 -D INPUT -i \"$2\" -p tcp -d \"$3\" --dport \"$4\" -j ACCEPT 2>/dev/null; do :; done; \
iptables -w 5 -I INPUT 1 -i \"$2\" -p tcp -d \"$3\" --dport \"$4\" -j ACCEPT || exit 1; \
iptables-restore -w 5 --noflush || exit 1; \
iptables -w 5 -C FERRET-ALL -i \"$2\" -j \"$1\" 2>/dev/null || iptables -w 5 -I FERRET-ALL 1 -i \"$2\" -j \"$1\" || exit 1; \
ip6tables -w 5 -N FERRET-ALL6 2>/dev/null; \
ip6tables -w 5 -C FERRET-ALL6 -j DROP 2>/dev/null || ip6tables -w 5 -A FERRET-ALL6 -j DROP || exit 1; \
for c in INPUT FORWARD; do ip6tables -w 5 -C \"$c\" -i 'fb-+' -j FERRET-ALL6 2>/dev/null || ip6tables -w 5 -I \"$c\" 1 -i 'fb-+' -j FERRET-ALL6 || exit 1; done; \
for c in INPUT FORWARD; do ip6tables -w 5 -C \"$c\" -i \"$2\" -j DROP 2>/dev/null || ip6tables -w 5 -I \"$c\" 1 -i \"$2\" -j DROP || exit 1; done";

/// Bridge-enabled variant of [`RULES_CHECK`]: verifies the mission's tightly-scoped `INPUT` bridge rule, and that it is
/// the interface's only `INPUT` accept rule, alongside all standard `FERRET-ALL`, `INPUT DROP`, and `FERRET-ALL6`
/// invariants.
const RULES_CHECK_BRIDGE: &str = ": ferret-rules-check; \
iptables -w 5 -C FERRET-ALL -j DROP && \
iptables -w 5 -C DOCKER-USER -i 'fb-+' -j FERRET-ALL && \
iptables -w 5 -C INPUT -i 'fb-+' -j DROP && \
iptables -w 5 -C INPUT -i \"$2\" -p tcp -d \"$3\" --dport \"$4\" -j ACCEPT && \
iptables -w 5 -S INPUT 2>/dev/null | { n=0; while IFS= read -r r; do \
case \"$r\" in \"-A INPUT \"*) case \" ${r#-A INPUT } \" in *\" -i $2 \"*\" -j ACCEPT \"*) n=$((n+1)) ;; esac ;; esac; \
done; [ \"$n\" -eq 1 ]; } && \
! iptables -w 5 -C INPUT -i 'fb-+' -j FERRET-ALL 2>/dev/null && \
iptables -w 5 -C FERRET-ALL -i \"$2\" -j \"$1\" && iptables -w 5 -C \"$1\" -j DROP && \
ip6tables -w 5 -C FERRET-ALL6 -j DROP && \
ip6tables -w 5 -C INPUT -i 'fb-+' -j FERRET-ALL6 && ip6tables -w 5 -C FORWARD -i 'fb-+' -j FERRET-ALL6 && \
ip6tables -w 5 -C INPUT -i \"$2\" -j DROP && ip6tables -w 5 -C FORWARD -i \"$2\" -j DROP";

/// Bridge-enabled variant of [`RULES_REMOVE`]: removes the mission's exact `INPUT` bridge rule plus any
/// stale `INPUT -i "$2" ... -j ACCEPT` rule, its `FERRET-ALL` jump, mission chain, and per-interface IPv6 drops.
const RULES_REMOVE_BRIDGE: &str = ": ferret-rules-remove; \
while iptables -w 5 -D INPUT -i \"$2\" -p tcp -d \"$3\" --dport \"$4\" -j ACCEPT 2>/dev/null; do :; done; \
iface=$2; iptables -w 5 -S INPUT 2>/dev/null | while IFS= read -r r; do \
case \"$r\" in \"-A INPUT \"*) b=${r#-A INPUT }; \
case \" $b \" in *\" -i $iface \"*\" -j ACCEPT \"*) set -f; set -- $b; set +f; iptables -w 5 -D INPUT \"$@\" 2>/dev/null || : ;; esac ;; \
esac; done; \
while iptables -w 5 -D FERRET-ALL -i \"$2\" -j \"$1\" 2>/dev/null; do :; done; \
iptables -w 5 -F \"$1\" 2>/dev/null; iptables -w 5 -X \"$1\" 2>/dev/null; \
for c in INPUT FORWARD; do while ip6tables -w 5 -D \"$c\" -i \"$2\" -j DROP 2>/dev/null; do :; done; done; exit 0";

/// VM `host-gateway` variant of [`RULES_APPLY_BRIDGE`] (when `<bridge_gateway_ip>` lives inside a local Linux VM
/// such as macOS OrbStack, Docker Desktop, or Colima): allows TCP `<bridge_port>` (`$4`) from `$2` (`fb-<short>`)
/// in `INPUT 1` ahead of `INPUT -i fb-+ -j DROP`, and when `host.docker.internal` (`$3`) resolves to a concrete
/// IPv4 address in `/etc/hosts` (written by `--add-host=host.docker.internal:host-gateway`), also inserts a
/// single `-d <host_gw>/32 -p tcp -m tcp --dport <bridge_port> -j ACCEPT` rule in `$1` (`FERRET-<short>`) for
/// engines whose `host-gateway` traverses `FORWARD`/`DOCKER-USER`.
const RULES_APPLY_BRIDGE_HOSTGW: &str = ": ferret-rules-apply; \
chain=$1; iface=$2; want_host=$3; port=$4; \
iptables -w 5 -N FERRET-ALL 2>/dev/null; \
iptables -w 5 -C FERRET-ALL -j DROP 2>/dev/null || iptables -w 5 -A FERRET-ALL -j DROP || exit 1; \
iptables -w 5 -C DOCKER-USER -i 'fb-+' -j FERRET-ALL 2>/dev/null || iptables -w 5 -I DOCKER-USER 1 -i 'fb-+' -j FERRET-ALL || exit 1; \
while iptables -w 5 -D INPUT -i 'fb-+' -j FERRET-ALL 2>/dev/null; do :; done; \
iptables -w 5 -C INPUT -i 'fb-+' -j DROP 2>/dev/null || iptables -w 5 -I INPUT 1 -i 'fb-+' -j DROP || exit 1; \
iptables -w 5 -S INPUT 2>/dev/null | while IFS= read -r r; do \
case \"$r\" in \"-A INPUT \"*) b=${r#-A INPUT }; \
case \" $b \" in *\" -i $iface \"*\" -j ACCEPT \"*) set -f; set -- $b; set +f; iptables -w 5 -D INPUT \"$@\" 2>/dev/null || : ;; esac ;; \
esac; done; \
iptables -w 5 -I INPUT 1 -i \"$iface\" -p tcp --dport \"$port\" -j ACCEPT || exit 1; \
iptables-restore -w 5 --noflush || exit 1; \
hgw=\"\"; hf=\"${FERRET_HOSTS_FILE:-/etc/hosts}\"; \
if [ -r \"$hf\" ]; then while IFS= read -r hl || [ -n \"$hl\" ]; do \
hl=\"${hl%%#*}\"; set -f; set -- $hl; set +f; hip=\"${1:-}\"; [ -n \"$hip\" ] || continue; shift; \
case \"$hip\" in 0.0.0.0|127.*|*:*|*[!0-9.]*) continue ;; esac; \
for hn in \"$@\"; do [ \"$hn\" = \"$want_host\" ] && hgw=\"$hip\"; done; \
done < \"$hf\"; fi; \
if [ -n \"$hgw\" ]; then iptables -w 5 -C \"$chain\" -d \"$hgw/32\" -p tcp -m tcp --dport \"$port\" -j ACCEPT 2>/dev/null || iptables -w 5 -I \"$chain\" 1 -d \"$hgw/32\" -p tcp -m tcp --dport \"$port\" -j ACCEPT || exit 1; fi; \
iptables -w 5 -C FERRET-ALL -i \"$iface\" -j \"$chain\" 2>/dev/null || iptables -w 5 -I FERRET-ALL 1 -i \"$iface\" -j \"$chain\" || exit 1; \
ip6tables -w 5 -N FERRET-ALL6 2>/dev/null; \
ip6tables -w 5 -C FERRET-ALL6 -j DROP 2>/dev/null || ip6tables -w 5 -A FERRET-ALL6 -j DROP || exit 1; \
for c in INPUT FORWARD; do ip6tables -w 5 -C \"$c\" -i 'fb-+' -j FERRET-ALL6 2>/dev/null || ip6tables -w 5 -I \"$c\" 1 -i 'fb-+' -j FERRET-ALL6 || exit 1; done; \
for c in INPUT FORWARD; do ip6tables -w 5 -C \"$c\" -i \"$iface\" -j DROP 2>/dev/null || ip6tables -w 5 -I \"$c\" 1 -i \"$iface\" -j DROP || exit 1; done";

/// VM `host-gateway` variant of [`RULES_CHECK_BRIDGE`]: the bridge's `INPUT` accept rule must be the interface's only
/// one there too.
const RULES_CHECK_BRIDGE_HOSTGW: &str = ": ferret-rules-check; \
chain=$1; iface=$2; want_host=$3; port=$4; \
hgw=\"\"; hf=\"${FERRET_HOSTS_FILE:-/etc/hosts}\"; \
if [ -r \"$hf\" ]; then while IFS= read -r hl || [ -n \"$hl\" ]; do \
hl=\"${hl%%#*}\"; set -f; set -- $hl; set +f; hip=\"${1:-}\"; [ -n \"$hip\" ] || continue; shift; \
case \"$hip\" in 0.0.0.0|127.*|*:*|*[!0-9.]*) continue ;; esac; \
for hn in \"$@\"; do [ \"$hn\" = \"$want_host\" ] && hgw=\"$hip\"; done; \
done < \"$hf\"; fi; \
iptables -w 5 -C FERRET-ALL -j DROP && \
iptables -w 5 -C DOCKER-USER -i 'fb-+' -j FERRET-ALL && \
iptables -w 5 -C INPUT -i 'fb-+' -j DROP && \
iptables -w 5 -C INPUT -i \"$iface\" -p tcp --dport \"$port\" -j ACCEPT && \
iptables -w 5 -S INPUT 2>/dev/null | { n=0; while IFS= read -r r; do \
case \"$r\" in \"-A INPUT \"*) case \" ${r#-A INPUT } \" in *\" -i $iface \"*\" -j ACCEPT \"*) n=$((n+1)) ;; esac ;; esac; \
done; [ \"$n\" -eq 1 ]; } && \
! iptables -w 5 -C INPUT -i 'fb-+' -j FERRET-ALL 2>/dev/null && \
iptables -w 5 -C FERRET-ALL -i \"$iface\" -j \"$chain\" && iptables -w 5 -C \"$chain\" -j DROP && \
( [ -z \"$hgw\" ] || iptables -w 5 -C \"$chain\" -d \"$hgw/32\" -p tcp -m tcp --dport \"$port\" -j ACCEPT ) && \
ip6tables -w 5 -C FERRET-ALL6 -j DROP && \
ip6tables -w 5 -C INPUT -i 'fb-+' -j FERRET-ALL6 && ip6tables -w 5 -C FORWARD -i 'fb-+' -j FERRET-ALL6 && \
ip6tables -w 5 -C INPUT -i \"$iface\" -j DROP && ip6tables -w 5 -C FORWARD -i \"$iface\" -j DROP";

fn helper_args_full(
    cfg: &BoxCfg,
    interactive: bool,
    host_gateway: bool,
    script: &str,
    n: &Names,
    extra: &[String],
) -> Vec<String> {
    let mut a = strings(["run", "--rm"]);
    if interactive {
        a.push("--interactive".into());
    }
    a.extend(strings(["--network", "host"]));
    if host_gateway {
        a.push(HOST_GATEWAY_ADD_HOST.into());
    }
    a.extend(strings([
        "--cap-drop",
        "ALL",
        "--cap-add",
        "NET_ADMIN",
        "--security-opt",
        "no-new-privileges",
        "--read-only",
        "--entrypoint",
        "/bin/sh",
    ]));
    a.push(cfg.helper_image.clone());
    a.extend(strings(["-c"]));
    a.push(script.to_string());
    a.push("_".into());
    a.push(n.chain.clone());
    a.push(n.iface.clone());
    a.extend(extra.iter().cloned());
    a
}

fn helper_args_extra(cfg: &BoxCfg, interactive: bool, script: &str, n: &Names, extra: &[String]) -> Vec<String> {
    helper_args_full(cfg, interactive, false, script, n, extra)
}

fn helper_args(cfg: &BoxCfg, interactive: bool, script: &str, n: &Names) -> Vec<String> {
    helper_args_extra(cfg, interactive, script, n, &[])
}

/// The helper run that installs the chain (its stdin is [`rules_text`]).
pub fn rules_args(cfg: &BoxCfg, n: &Names) -> Vec<String> {
    helper_args(cfg, true, RULES_APPLY, n)
}

/// [`rules_args`] with optional [`BoxProxyBridge`] `INPUT 1` accept rule strictly before `INPUT -i fb-+ -j DROP`.
pub fn rules_args_with_bridge(cfg: &BoxCfg, n: &Names, bridge: Option<&BoxProxyBridge>) -> Result<Vec<String>, String> {
    match bridge {
        None => Ok(rules_args(cfg, n)),
        Some(b) => match b.validate_endpoint()? {
            BridgeEndpoint::Gateway(gw) => {
                Ok(helper_args_extra(cfg, true, RULES_APPLY_BRIDGE, n, &[gw.to_string(), b.bridge_port.to_string()]))
            }
            BridgeEndpoint::HostGateway => Ok(helper_args_full(
                cfg,
                true,
                true,
                RULES_APPLY_BRIDGE_HOSTGW,
                n,
                &[HOST_DOCKER_INTERNAL.to_string(), b.bridge_port.to_string()],
            )),
        },
    }
}

/// The helper run that removes the mission's jump, chain and IPv6 drops.
pub fn rules_remove_args(cfg: &BoxCfg, n: &Names) -> Vec<String> {
    helper_args(cfg, false, RULES_REMOVE, n)
}

/// The script that prints the mission's chain with its counters (`$1` is the chain).
const RULES_COUNTERS: &str = ": ferret-rules-counters; iptables -w 5 -nvx -L \"$1\"";

/// The helper run that prints the mission's chain with the packet and byte counter of each rule.
pub fn rules_counters_args(cfg: &BoxCfg, n: &Names) -> Vec<String> {
    helper_args(cfg, false, RULES_COUNTERS, n)
}

/// [`rules_remove_args`] with optional [`BoxProxyBridge`] `INPUT` accept rule cleanup.
pub fn rules_remove_args_with_bridge(
    cfg: &BoxCfg,
    n: &Names,
    bridge: Option<&BoxProxyBridge>,
) -> Result<Vec<String>, String> {
    match bridge {
        None => Ok(rules_remove_args(cfg, n)),
        Some(b) => match b.validate_endpoint()? {
            BridgeEndpoint::Gateway(gw) => {
                Ok(helper_args_extra(cfg, false, RULES_REMOVE_BRIDGE, n, &[gw.to_string(), b.bridge_port.to_string()]))
            }
            BridgeEndpoint::HostGateway => Ok(rules_remove_args(cfg, n)),
        },
    }
}

/// The helper run that checks that the mission's rules are all in place (its status says).
pub fn rules_check_args(cfg: &BoxCfg, n: &Names) -> Vec<String> {
    helper_args(cfg, false, RULES_CHECK, n)
}

/// What one rule of the mission's chain counted (see *Counters* in the module contract).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RuleCount {
    /// `{target} {protocol} {destination}` and the match text, e.g. `ACCEPT tcp 203.0.113.7 tcp dpt:443`.
    pub rule: String,
    pub packets: u64,
    pub bytes: u64,
    /// The rule's target is `DROP`: what it counted was refused.
    pub drop: bool,
}

/// The rules of `iptables -nvx -L <chain>` output, each with its counters as printed (not deltas).
pub fn parse_counters(text: &str) -> Vec<RuleCount> {
    let mut out: Vec<RuleCount> = Vec::new();
    let mut in_rules = false;
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.first() == Some(&"pkts") {
            in_rules = true;
            continue;
        }
        if !in_rules || f.len() < 9 {
            continue;
        }
        let (Some(packets), Some(bytes)) =
            (f.first().and_then(|x| x.parse::<u64>().ok()), f.get(1).and_then(|x| x.parse::<u64>().ok()))
        else {
            continue;
        };
        let (target, proto, dest) =
            (f.get(2).copied().unwrap_or(""), f.get(3).copied().unwrap_or(""), f.get(8).copied().unwrap_or(""));
        let proto = match proto {
            "6" => "tcp",
            "17" => "udp",
            "0" => "all",
            other => other,
        };
        let rest = f.get(9..).map(|r| r.join(" ")).unwrap_or_default();
        let mut rule = format!("{target} {proto} {dest}");
        if !rest.is_empty() {
            rule.push(' ');
            rule.push_str(&rest);
        }
        match out.iter_mut().find(|r| r.rule == rule) {
            Some(same) => {
                same.packets = same.packets.saturating_add(packets);
                same.bytes = same.bytes.saturating_add(bytes);
            }
            None => out.push(RuleCount { rule, packets, bytes, drop: target == "DROP" }),
        }
    }
    out
}

/// The rules of `now` whose counters moved since `previous`, as deltas; `previous` becomes `now`. A counter below
/// its previous value (the chain was installed again) counts from zero; a rule that is gone is forgotten.
pub fn counter_deltas(previous: &mut BTreeMap<String, (u64, u64)>, now: &[RuleCount]) -> Vec<RuleCount> {
    let mut out = Vec::new();
    for r in now {
        let (p, b) = previous.get(&r.rule).copied().unwrap_or((0, 0));
        let reset = r.packets < p || r.bytes < b;
        let (dp, db) =
            if reset { (r.packets, r.bytes) } else { (r.packets.saturating_sub(p), r.bytes.saturating_sub(b)) };
        if dp > 0 || db > 0 {
            out.push(RuleCount { rule: r.rule.clone(), packets: dp, bytes: db, drop: r.drop });
        }
    }
    previous.clear();
    previous.extend(now.iter().map(|r| (r.rule.clone(), (r.packets, r.bytes))));
    out
}

/// [`rules_check_args`] with optional [`BoxProxyBridge`] `INPUT` accept rule verification.
pub fn rules_check_args_with_bridge(
    cfg: &BoxCfg,
    n: &Names,
    bridge: Option<&BoxProxyBridge>,
) -> Result<Vec<String>, String> {
    match bridge {
        None => Ok(rules_check_args(cfg, n)),
        Some(b) => match b.validate_endpoint()? {
            BridgeEndpoint::Gateway(gw) => {
                Ok(helper_args_extra(cfg, false, RULES_CHECK_BRIDGE, n, &[gw.to_string(), b.bridge_port.to_string()]))
            }
            BridgeEndpoint::HostGateway => Ok(helper_args_full(
                cfg,
                false,
                true,
                RULES_CHECK_BRIDGE_HOSTGW,
                n,
                &[HOST_DOCKER_INTERNAL.to_string(), b.bridge_port.to_string()],
            )),
        },
    }
}

/// The `iptables-restore` input for the chain: an explicit flush, each allowed address, drop. There is no
/// rule for established traffic: the chain sees only packets that leave the `fb-` bridge, and those of an
/// allowed flow match the `-d` rules anyway, so a revoked address stops at once, with its open flows (the
/// replies arrive on the uplink, never through this chain). Container-to-host packets end at the `DROP`.
pub fn rules_text(n: &Names, allowed: &BTreeSet<Allowed>) -> String {
    // The `-F` is explicit so that a revoke never depends on a declared chain being flushed by itself.
    let mut t = format!("*filter\n:{} - [0:0]\n-F {}\n", n.chain, n.chain);
    for a in allowed {
        for proto in ["tcp", "udp"] {
            match a.port {
                Some(p) => {
                    t.push_str(&format!("-A {} -d {}/32 -p {proto} -m {proto} --dport {p} -j ACCEPT\n", n.chain, a.ip))
                }
                None => t.push_str(&format!("-A {} -d {}/32 -p {proto} -j ACCEPT\n", n.chain, a.ip)),
            }
        }
    }
    t.push_str(&format!("-A {} -j DROP\nCOMMIT\n", n.chain));
    t
}

/// The ssh command that forwards the remote Docker socket to the local one.
pub fn ssh_args(cfg: &BoxCfg, socket: &Path) -> Vec<String> {
    let mut a = strings([
        "-o",
        "BatchMode=yes",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "ControlPath=none",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ServerAliveInterval=15",
        "-N",
        "-L",
    ]);
    a.push(format!("{}:{}", socket.display(), cfg.remote_socket));
    a.push("--".into());
    a.push(cfg.ssh_host.clone());
    a
}

/// Pure argv builder for reverse-forwarding the daemon host's local `ferret-net` proxy port onto
/// the remote Docker host's bridge gateway (`-R <bridge_gateway_ip>:<bridge_port>:127.0.0.1:<proxy_port>`).
pub fn reverse_proxy_forward_args(cfg: &BoxCfg, bridge: &BoxProxyBridge) -> Result<Vec<String>, String> {
    if cfg.ssh_host.trim().is_empty() {
        return Err("box.ssh_host is empty; reverse SSH proxy forwarding requires a remote SSH host.".into());
    }
    let gw = bridge.validate()?;
    let mut a = strings([
        "-N",
        "-o",
        "BatchMode=yes",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "ControlPath=none",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ServerAliveInterval=15",
        "-R",
    ]);
    a.push(format!("{gw}:{}:127.0.0.1:{}", bridge.bridge_port, bridge.proxy_port));
    a.push("--".into());
    a.push(cfg.ssh_host.clone());
    Ok(a)
}

// ---- egress --------------------------------------------------------------------------------------

/// One destination the box may reach.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Allowed {
    pub ip: Ipv4Addr,
    pub port: Option<u16>,
}

/// Granted names with the addresses that passed the policy.
pub type Hosts = BTreeMap<String, BTreeSet<Ipv4Addr>>;

/// What the grants and the policy allow the box (see the module contract).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Egress {
    pub allowed: BTreeSet<Allowed>,
    /// The resolved names with the addresses that passed the policy, for `--add-host`.
    pub hosts: Hosts,
    /// Wildcard grants, which are not applied to the box.
    pub wildcards: Vec<String>,
    /// Entries left out for another reason, each with the reason (logged).
    pub skipped: Vec<String>,
}

/// A grant as `host`, `host:port`, `ip`, `ip:port` or `[v6]:port`: the lower-cased host and the port.
fn split_grant(grant: &str) -> Option<(String, Option<u16>)> {
    let g = grant.trim();
    if let Some(rest) = g.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(p) => Some(p.parse::<u16>().ok()?),
            None if tail.is_empty() => None,
            None => return None,
        };
        return Some((host.to_ascii_lowercase(), port));
    }
    if g.parse::<IpAddr>().is_ok() {
        return Some((g.to_ascii_lowercase(), None));
    }
    match g.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            Some((host.trim_end_matches('.').to_ascii_lowercase(), Some(port.parse::<u16>().ok()?)))
        }
        Some(_) => None,
        None => Some((g.trim_end_matches('.').to_ascii_lowercase(), None)),
    }
}

/// The names in `grants` that have to be resolved (exact names, not IP literals or wildcards).
pub fn grant_names(grants: &[String]) -> Vec<String> {
    let mut out = BTreeSet::new();
    for g in grants {
        if let Some((host, _)) = split_grant(g) {
            if !host.contains('*') && host.parse::<IpAddr>().is_err() && valid_name(&host) {
                out.insert(host);
            }
        }
    }
    out.into_iter().collect()
}

/// A host name that can be given to `--add-host`.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        && !name.starts_with(['-', '.'])
}

/// Resolve `names` on this machine. A name that does not resolve is left out.
pub async fn resolve_names(names: &[String]) -> BTreeMap<String, Vec<IpAddr>> {
    let mut out = BTreeMap::new();
    for name in names {
        let looked = tokio::time::timeout(RESOLVE_LIMIT, tokio::net::lookup_host((name.as_str(), 0))).await;
        if let Ok(Ok(addrs)) = looked {
            let ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
            if !ips.is_empty() {
                out.insert(name.clone(), ips);
            }
        }
    }
    out
}

/// The first policy rule refusing `host` (`addr`) on `port`, or `None` if permitted.
fn port_refusal(policy: &Policy, host: &str, port: u16, addr: IpAddr) -> Option<String> {
    let v = policy.check_addr(host, port, addr, "granted");
    if !v.allowed {
        return Some(v.rule);
    }
    if policy.matches_reference(host, port) {
        let nv = policy.check_name(host, port);
        if !nv.allowed {
            return Some(nv.rule);
        }
    }
    None
}

/// The first policy rule refusing `host` (`addr`) on `port` (or any port when `None`).
fn first_refusal(policy: &Policy, host: &str, port: Option<u16>, addr: IpAddr) -> Option<String> {
    match port {
        Some(p) => port_refusal(policy, host, p, addr),
        None => (0..=u16::MAX).find_map(|p| port_refusal(policy, host, p, addr)),
    }
}

/// What `grants` allow the box, under `policy`, with names resolved to `resolved` (I4).
pub fn plan_egress(grants: &[String], policy: &Policy, resolved: &BTreeMap<String, Vec<IpAddr>>) -> Egress {
    let mut plan = Egress::default();
    for grant in grants {
        let Some((host, port)) = split_grant(grant) else {
            plan.skipped.push(format!("{grant}: not a host the box can use"));
            continue;
        };
        if host.contains('*') {
            plan.wildcards.push(grant.trim().to_string());
            continue;
        }
        let literal = host.parse::<IpAddr>().ok();
        let addrs: Vec<IpAddr> = match literal {
            Some(ip) => vec![ip],
            None if valid_name(&host) => resolved.get(&host).cloned().unwrap_or_default(),
            None => {
                plan.skipped.push(format!("{grant}: not a host name the box can use"));
                continue;
            }
        };
        if addrs.is_empty() {
            plan.skipped.push(format!("{grant}: the name did not resolve"));
            continue;
        }
        for addr in addrs {
            let IpAddr::V4(v4) = addr else {
                plan.skipped.push(format!("{grant}: {addr} is IPv6, and the box network has none"));
                continue;
            };
            if let Some(why) = first_refusal(policy, &host, port, addr) {
                plan.skipped.push(format!("{grant}: {addr} is refused by the network policy ({why})"));
                continue;
            }
            plan.allowed.insert(Allowed { ip: v4, port });
            if literal.is_none() {
                plan.hosts.entry(host.clone()).or_default().insert(v4);
            }
        }
    }
    plan.wildcards.sort();
    plan.wildcards.dedup();
    plan
}

// ---- the Docker host -----------------------------------------------------------------------------

/// What a docker command printed.
#[derive(Debug)]
pub struct DockerOut {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: String,
}

impl DockerOut {
    pub fn ok(&self) -> bool {
        self.code == 0
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).trim().to_string()
    }
    /// The error text, or the status when there is none.
    pub fn why(&self) -> String {
        let e = self.stderr.trim();
        if e.is_empty() {
            format!("docker exited with status {}", self.code)
        } else {
            crate::preview(e, 600)
        }
    }
}

struct Forward {
    task: tokio::task::JoinHandle<()>,
    stop: Arc<tokio::sync::Notify>,
}

/// The connection to one Docker host. Shared by the whole daemon.
pub struct DockerHost {
    pub cfg: BoxCfg,
    home: PathBuf,
    cli: PathBuf,
    socket: PathBuf,
    /// The absolute path of `ssh` (resolved once, at start), when the socket is forwarded.
    ssh_program: String,
    /// `HOME` and `DOCKER_CONFIG` of the docker client: an empty directory of the daemon's own.
    docker_dir: PathBuf,
    /// Where the launcher processes start: a directory of the daemon's own.
    run_dir: PathBuf,
    /// Hardened seccomp JSON profile written under `<ferret home>/keys`, read by the CLI host.
    seccomp_profile: PathBuf,
    forward: Mutex<Option<Forward>>,
    last_ssh_error: Arc<StdMutex<String>>,
    /// One lock per mission (by `Names::short`) that every change of its box takes (R1).
    locks: StdMutex<HashMap<String, Arc<Mutex<()>>>>,
    /// Milliseconds between two looks at the rules of a running box.
    recheck_ms: AtomicU64,
    /// Milliseconds before the second try of a failed rules check.
    retry_ms: AtomicU64,
}

/// `name` as an absolute path to an executable file. A name with a `/` is taken as it is; a bare name is
/// looked for in `search` (a `PATH` value) now, and the answer is what is used from then on.
fn resolve_program(name: &str, what: &str, search: &OsStr) -> Result<PathBuf, String> {
    let executable = |p: &Path| {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    if name.contains('/') {
        let p = PathBuf::from(name);
        return if !p.is_absolute() {
            Err(format!(
                "{what} {name} is a relative path. Give a bare name to look for on the daemon's PATH, or a full path."
            ))
        } else if executable(&p) {
            Ok(p)
        } else {
            Err(format!("{what} {name} is not an executable file. Install it or give its full path."))
        };
    }
    std::env::split_paths(search)
        .filter(|d| d.is_absolute())
        .map(|d| d.join(name))
        .find(|p| executable(p))
        .ok_or_else(|| format!("{what} `{name}` was not found on the daemon's PATH. Install it or give its full path."))
}

/// Atomically write [`BOX_SECCOMP_PROFILE`] as `0600` under `<ferret home>/keys`.
fn write_seccomp_profile(keys: &Path) -> Result<PathBuf, String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let path = keys.join(SECCOMP_FILE);
    let tmp = keys.join(format!(".{SECCOMP_FILE}.{}.{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    let res = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(BOX_SECCOMP_PROFILE.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, &path)
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("The box seccomp profile {} cannot be written: {e}", path.display()));
    }
    Ok(path)
}

impl DockerHost {
    /// Prepare the connection (nothing is started yet). `ferret_home` is where `keys/box.sock` lives.
    pub fn new(cfg: &BoxCfg, ferret_home: &Path) -> Result<Arc<DockerHost>, String> {
        let search = std::env::var_os("PATH").unwrap_or_default();
        Self::new_in(cfg, ferret_home, &search)
    }

    /// [`DockerHost::new`] looking for `docker_cli` and `ssh` in `search` (a `PATH` value) instead of the
    /// daemon's. Both are resolved here, once; nothing is looked up by name later. A program that is not
    /// found refuses the start of the box with a sentence.
    pub fn new_in(cfg: &BoxCfg, ferret_home: &Path, search: &OsStr) -> Result<Arc<DockerHost>, String> {
        let cli = resolve_program(&cfg.docker_cli, "box.docker_cli", search)?;
        let ssh_program = if cfg.docker_socket.is_empty() {
            resolve_program("ssh", "The ssh program (box.ssh_host needs it)", search)?.display().to_string()
        } else {
            String::new()
        };
        let socket = if cfg.docker_socket.is_empty() {
            ferret_home.join("keys").join("box.sock")
        } else {
            PathBuf::from(&cfg.docker_socket)
        };
        if socket.as_os_str().len() > SOCKET_PATH_MAX {
            return Err(format!(
                "The Docker socket path {} is longer than {SOCKET_PATH_MAX} bytes, which a unix socket cannot have. Use a shorter ferret home.",
                socket.display()
            ));
        }
        let keys = ferret_home.join("keys");
        let (docker_dir, run_dir) = (keys.join(DOCKER_DIR), keys.join(RUN_DIR));
        for dir in [&keys, &docker_dir, &run_dir] {
            ferret_core::config::ensure_private_dir(dir)
                .map_err(|e| format!("The box's private directory {} cannot be made: {e}", dir.display()))?;
        }
        let seccomp_profile = write_seccomp_profile(&keys)?;
        Ok(Arc::new(DockerHost {
            cfg: cfg.clone(),
            home: ferret_home.to_path_buf(),
            cli,
            socket,
            ssh_program,
            docker_dir,
            run_dir,
            seccomp_profile,
            forward: Mutex::new(None),
            last_ssh_error: Arc::new(StdMutex::new(String::new())),
            locks: StdMutex::new(HashMap::new()),
            recheck_ms: AtomicU64::new(u64::try_from(RULES_RECHECK.as_millis()).unwrap_or(u64::MAX)),
            retry_ms: AtomicU64::new(u64::try_from(RULES_RETRY_DELAY.as_millis()).unwrap_or(u64::MAX)),
        }))
    }

    /// The path to the hardened seccomp JSON profile on the CLI host.
    pub fn seccomp_profile(&self) -> &Path {
        &self.seccomp_profile
    }

    /// The lock that serializes everything done to one mission's box: creating, resetting, re-ruling,
    /// removing, and what reconcile removes. It is shared by every handle for the same mission (R1).
    fn mission_lock(&self, short: &str) -> Arc<Mutex<()>> {
        let mut locks = self.locks.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        locks.entry(short.to_string()).or_default().clone()
    }

    /// Look at the rules of a running box this often (tests make it shorter).
    #[cfg(any(test, feature = "testutil"))]
    pub fn set_recheck(&self, every: Duration) {
        self.recheck_ms.store(u64::try_from(every.as_millis()).unwrap_or(u64::MAX), Ordering::SeqCst);
    }

    /// Wait this long before the second try of a failed rules check (tests make it shorter).
    #[cfg(any(test, feature = "testutil"))]
    pub fn set_retry_delay(&self, delay: Duration) {
        self.retry_ms.store(u64::try_from(delay.as_millis()).unwrap_or(u64::MAX), Ordering::SeqCst);
    }

    fn retry_delay(&self) -> Duration {
        Duration::from_millis(self.retry_ms.load(Ordering::SeqCst))
    }

    fn recheck_every(&self) -> Duration {
        Duration::from_millis(self.recheck_ms.load(Ordering::SeqCst))
    }

    pub fn home_hash(&self) -> String {
        home_hash(&self.home)
    }

    pub fn socket(&self) -> &Path {
        &self.socket
    }

    pub fn cli(&self) -> &Path {
        &self.cli
    }

    /// The program and the whole argv (host option first) of one docker command.
    pub fn argv(&self, args: &[String]) -> (String, Vec<String>) {
        let mut full = vec!["--host".to_string(), format!("unix://{}", self.socket.display())];
        full.extend(args.iter().cloned());
        (self.cli.display().to_string(), full)
    }

    /// The whole environment of the docker client: a fixed `PATH`, and `HOME` and `DOCKER_CONFIG` in an
    /// empty directory of the daemon's own, so that no configuration, credential helper or plugin of the
    /// operator's account is read, and nothing of the agent's or of this process's environment is passed.
    pub fn docker_env(&self) -> BTreeMap<String, String> {
        let dir = self.docker_dir.display().to_string();
        BTreeMap::from([
            ("PATH".to_string(), SYSTEM_PATH.to_string()),
            ("HOME".to_string(), dir.clone()),
            ("DOCKER_CONFIG".to_string(), dir),
        ])
    }

    /// The environment of `ssh`: a fixed `PATH` and the operator's own `HOME`, where its configuration is.
    fn ssh_env() -> Vec<(&'static str, String)> {
        let mut env = vec![("PATH", SYSTEM_PATH.to_string())];
        env.extend(std::env::var("HOME").ok().map(|h| ("HOME", h)));
        env
    }

    /// The directory the launcher processes start in.
    pub fn run_dir(&self) -> &Path {
        &self.run_dir
    }

    /// The absolute path of the `ssh` program that was resolved at start (empty with a local socket).
    pub fn ssh_program(&self) -> &str {
        &self.ssh_program
    }

    /// Make sure the socket can be used: start the ssh forward when one is configured.
    pub async fn ensure_forward(&self) -> Result<(), String> {
        if self.cfg.docker_socket.is_empty() {
            let mut guard = self.forward.lock().await;
            if guard.is_none() {
                *guard = Some(self.start_forward());
            }
            drop(guard);
        }
        let until = Instant::now() + FORWARD_WAIT;
        loop {
            if std::fs::symlink_metadata(&self.socket).is_ok() {
                return Ok(());
            }
            if !self.cfg.docker_socket.is_empty() {
                return Err(format!(
                    "The Docker socket {} does not exist. Start Docker there, or fix box.docker_socket.",
                    self.socket.display()
                ));
            }
            if Instant::now() >= until {
                let why = self.last_ssh_error.lock().map(|e| e.clone()).unwrap_or_default();
                let why = if why.is_empty() { "it did not come up in time".to_string() } else { why };
                return Err(format!(
                    "The ssh forward to {} did not come up ({why}). The daemon runs `ssh` in batch mode: check that `ssh {}` works without a prompt from the daemon's account.",
                    self.cfg.ssh_host, self.cfg.ssh_host
                ));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn start_forward(&self) -> Forward {
        let stop = Arc::new(tokio::sync::Notify::new());
        let (program, args, socket, run_dir) =
            (self.ssh_program.clone(), ssh_args(&self.cfg, &self.socket), self.socket.clone(), self.run_dir.clone());
        let (stop2, errors) = (stop.clone(), self.last_ssh_error.clone());
        let task = tokio::spawn(async move {
            let mut backoff = Duration::from_secs(1);
            loop {
                let _ = std::fs::remove_file(&socket);
                let started = Instant::now();
                let mut cmd = tokio::process::Command::new(&program);
                cmd.args(&args)
                    .env_clear()
                    .envs(DockerHost::ssh_env())
                    .current_dir(&run_dir)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true);
                match cmd.spawn() {
                    Ok(mut child) => {
                        let stopped = tokio::select! {
                            _ = child.wait() => false,
                            () = stop2.notified() => { let _ = child.kill().await; true }
                        };
                        let mut text = String::new();
                        if let Some(mut e) = child.stderr.take() {
                            let _ = tokio::time::timeout(
                                Duration::from_millis(200),
                                (&mut e).take(4096).read_to_string(&mut text),
                            )
                            .await;
                        }
                        if let Ok(mut last) = errors.lock() {
                            *last = text.trim().to_string();
                        }
                        if stopped {
                            break;
                        }
                        tracing::warn!("box: the ssh forward ended: {}", text.trim());
                    }
                    Err(e) => {
                        if let Ok(mut last) = errors.lock() {
                            *last = format!("{program} could not be started: {e}");
                        }
                    }
                }
                let _ = std::fs::remove_file(&socket);
                if started.elapsed() > Duration::from_secs(60) {
                    backoff = Duration::from_secs(1);
                }
                tokio::select! {
                    () = tokio::time::sleep(backoff) => {}
                    () = stop2.notified() => break,
                }
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
            let _ = std::fs::remove_file(&socket);
        });
        Forward { task, stop }
    }

    /// Stop the forward and remove its socket.
    pub async fn shutdown(&self) {
        let forward = self.forward.lock().await.take();
        if let Some(f) = forward {
            f.stop.notify_waiters();
            f.stop.notify_one();
            if tokio::time::timeout(Duration::from_secs(5), f.task).await.is_err() {
                tracing::warn!("box: the ssh forward did not stop in time");
            }
        }
        if self.cfg.docker_socket.is_empty() {
            let _ = std::fs::remove_file(&self.socket);
        }
    }

    /// Run one docker command (the forward is started first).
    pub async fn docker(&self, args: &[String], stdin: Option<Vec<u8>>, max_out: usize) -> Result<DockerOut, String> {
        self.ensure_forward().await?;
        let (program, full) = self.argv(args);
        let mut cmd = tokio::process::Command::new(program);
        cmd.args(full)
            .env_clear()
            .envs(self.docker_env())
            .current_dir(&self.run_dir)
            .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd.spawn().map_err(|e| format!("The docker command line client could not be run ({e})."))?;
        let mut sin = child.stdin.take();
        let mut sout = child.stdout.take().ok_or("docker gave no output pipe")?;
        let mut serr = child.stderr.take().ok_or("docker gave no error pipe")?;
        let (big_tx, mut big_rx) = tokio::sync::oneshot::channel::<()>();
        let out_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            let r = (&mut sout).take(max_out as u64 + 1).read_to_end(&mut buf).await;
            if buf.len() > max_out {
                let _ = big_tx.send(());
            }
            r.map(|_| buf)
        });
        let err_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = (&mut serr).take(64 * 1024).read_to_end(&mut buf).await;
            String::from_utf8_lossy(&buf).to_string()
        });
        let in_task = tokio::spawn(async move {
            if let (Some(mut pipe), Some(bytes)) = (sin.take(), stdin) {
                let _ = pipe.write_all(&bytes).await;
                let _ = pipe.shutdown().await;
            }
        });
        let waited = tokio::time::timeout(DOCKER_LIMIT, async {
            tokio::select! {
                status = child.wait() => Ok(status),
                Ok(()) = &mut big_rx => {
                    let _ = child.kill().await;
                    Err(format!("docker printed more than {max_out} bytes, which is more than allowed here"))
                }
            }
        })
        .await;
        let status = match waited {
            Ok(Ok(status)) => status.map_err(|e| format!("docker could not be waited for ({e})"))?,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                let _ = child.kill().await;
                return Err("The docker command took longer than ten minutes and was stopped.".to_string());
            }
        };
        let _ = in_task.await;
        let stdout = out_task
            .await
            .map_err(|e| format!("docker's output could not be read ({e})"))?
            .map_err(|e| format!("docker's output could not be read ({e})"))?;
        if stdout.len() > max_out {
            return Err(format!("docker printed more than {max_out} bytes, which is more than allowed here"));
        }
        let stderr = err_task.await.unwrap_or_default();
        Ok(DockerOut { code: status.code().unwrap_or(-1), stdout, stderr })
    }

    /// `docker` with a short answer; a failure is an error with docker's own text.
    async fn run_ok(&self, what: &str, args: &[String], stdin: Option<Vec<u8>>) -> Result<DockerOut, String> {
        let out = self.docker(args, stdin, SMALL_OUT).await?;
        if out.ok() {
            Ok(out)
        } else {
            Err(format!("{what} failed on the Docker host: {}", out.why()))
        }
    }
}

// ---- one mission's box ---------------------------------------------------------------------------

/// The mission's granted hosts and the effective network policy of its sessions, now.
pub type EgressSource = Arc<dyn Fn() -> Result<(Vec<String>, Policy), String> + Send + Sync>;

#[derive(Default)]
struct State {
    up: bool,
    pushed: Manifest,
    /// When the rules of the running container were last known to be in place.
    verified: Option<Instant>,
    /// The container is paused because its rules could not be checked or put back (L2).
    paused: bool,
    /// The mission's box was torn down through this handle; it makes nothing again (L1). `forget` keeps it.
    closed: bool,
    /// Whether `/tmp/ferret-ca.pem` has been staged into the currently running container.
    ca_staged: bool,
    /// The names and addresses the running container was created with (its `/etc/hosts`).
    created_hosts: Hosts,
    /// The names and addresses the grants give now, as of the last time the rules were brought to them.
    wanted_hosts: Hosts,
}

impl State {
    fn forget(&mut self) {
        self.paused = false;
        self.up = false;
        self.ca_staged = false;
        self.pushed.clear();
        self.verified = None;
        self.created_hosts.clear();
        self.wanted_hosts.clear();
    }
}

/// What a push did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PushReport {
    pub files: usize,
    pub bytes: u64,
    pub notes: Vec<String>,
}

/// Maximum concurrent TCP proxy connections bridged from one local `[box]` container.
const MAX_LOCAL_BRIDGE_CONNS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ForwardTarget {
    Remote { gw: Ipv4Addr, bridge_port: u16, proxy_port: u16 },
    LocalGateway { gw: Ipv4Addr, bridge_port: u16, proxy_port: u16 },
    LocalHostGateway { bridge_port: u16, proxy_port: u16 },
}

struct ProxyForwardHandle {
    target: ForwardTarget,
    forward: Forward,
}

/// One mission's container, network and rules. All changes are made one at a time, and the lock that
/// orders them is the host's lock of the mission, so it holds across every handle of the same mission
/// and against [`teardown_mission`] and [`reconcile`] (R1).
pub struct MissionBox {
    host: Arc<DockerHost>,
    names: Names,
    home: String,
    source: EgressSource,
    bridge: Option<BoxProxyBridge>,
    /// Resolved bridge with a concrete IPv4 gateway (populated from explicit config or `docker network inspect`).
    resolved_bridge: StdMutex<Option<BoxProxyBridge>>,
    /// Supervised reverse SSH tunnel (remote mode) or local TCP bridge forwarder (local mode); stopped on teardown & drop.
    proxy_forward: StdMutex<Option<ProxyForwardHandle>>,
    /// The mission's lock on the host: held by everything that creates, changes or removes the box.
    lifecycle: Arc<Mutex<()>>,
    state: Mutex<State>,
    wildcards: StdMutex<Vec<String>>,
    told: StdMutex<HashSet<String>>,
    /// The counters at the last poll, by rule (see *Counters*).
    counted: StdMutex<BTreeMap<String, (u64, u64)>>,
    /// Deltas read just before the rules were installed again, for the next poll to report.
    banked: StdMutex<Vec<RuleCount>>,
    /// Whether a poll has run: only then does an install read and bank the counters it is about to reset.
    polling: AtomicBool,
    /// Held by a poll from its read of the counters to its deltas, and by an install from its read to the reset of
    /// the baseline, so a poll never combines a reading of the old chain with the baseline of the new one.
    counter_gate: Mutex<()>,
}

impl Drop for MissionBox {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.proxy_forward.lock() {
            if let Some(h) = guard.take() {
                h.forward.stop.notify_waiters();
                h.forward.stop.notify_one();
                h.forward.task.abort();
            }
        }
    }
}

impl MissionBox {
    pub fn new(host: Arc<DockerHost>, mission: &str, source: EgressSource) -> Arc<MissionBox> {
        Self::new_with_bridge(host, mission, source, None)
    }

    /// Like [`MissionBox::new`], optionally wiring a [`BoxProxyBridge`] for bridged `ferret-net` proxy
    /// access, reverse SSH forwarding (remote mode) or local TCP forwarding (local socket mode),
    /// dynamic per-mission Docker bridge gateway discovery, tightly-scoped `INPUT 1` firewall rule,
    /// read-only `/tmp/ferret-ca.pem` staging, and container proxy/CA environment injection.
    pub fn new_with_bridge(
        host: Arc<DockerHost>,
        mission: &str,
        source: EgressSource,
        bridge: Option<BoxProxyBridge>,
    ) -> Arc<MissionBox> {
        let home = host.home_hash();
        let names = names(mission);
        let initial_resolved = bridge.as_ref().filter(|b| !b.bridge_gateway_ip.trim().is_empty()).cloned();
        Arc::new(MissionBox {
            lifecycle: host.mission_lock(&names.short),
            names,
            home,
            host,
            source,
            bridge,
            resolved_bridge: StdMutex::new(initial_resolved),
            proxy_forward: StdMutex::new(None),
            state: Mutex::new(State::default()),
            wildcards: StdMutex::new(Vec::new()),
            told: StdMutex::new(HashSet::new()),
            counted: StdMutex::new(BTreeMap::new()),
            banked: StdMutex::new(Vec::new()),
            polling: AtomicBool::new(false),
            counter_gate: Mutex::new(()),
        })
    }

    /// The counters of the chain now, as printed.
    async fn read_counts(&self) -> Result<Vec<RuleCount>, String> {
        let out = self
            .host
            .run_ok("Reading the box's rule counters", &rules_counters_args(&self.host.cfg, &self.names), None)
            .await?;
        Ok(parse_counters(&String::from_utf8_lossy(&out.stdout)))
    }

    /// What the rules of the mission's chain counted since the last poll; see *Counters* in the module contract.
    pub async fn poll_counters(&self) -> Result<Option<Vec<RuleCount>>, String> {
        {
            let st = self.state.lock().await;
            if !st.up || st.closed {
                return Ok(None);
            }
        }
        let _gate = self.counter_gate.lock().await;
        let now = self.read_counts().await?;
        self.polling.store(true, Ordering::SeqCst);
        let banked = std::mem::take(&mut *self.banked.lock().unwrap_or_else(|p| p.into_inner()));
        let fresh = counter_deltas(&mut self.counted.lock().unwrap_or_else(|p| p.into_inner()), &now);
        let mut deltas: Vec<RuleCount> = Vec::new();
        for d in banked.into_iter().chain(fresh) {
            match deltas.iter_mut().find(|x| x.rule == d.rule) {
                Some(same) => {
                    same.packets = same.packets.saturating_add(d.packets);
                    same.bytes = same.bytes.saturating_add(d.bytes);
                }
                None => deltas.push(d),
            }
        }
        deltas.sort_by(|a, b| a.rule.cmp(&b.rule));
        Ok(Some(deltas))
    }

    pub fn proxy_bridge(&self) -> Option<&BoxProxyBridge> {
        self.bridge.as_ref()
    }

    /// The resolved [`BoxProxyBridge`] with a concrete IPv4 bridge gateway (available immediately when
    /// configured explicitly, or after `ready()` discovers the per-mission Docker bridge IPAM gateway).
    pub fn resolved_proxy_bridge(&self) -> Option<BoxProxyBridge> {
        self.resolved_bridge.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    fn effective_bridge(&self) -> Option<BoxProxyBridge> {
        self.resolved_proxy_bridge()
            .or_else(|| self.bridge.as_ref().filter(|b| !b.bridge_gateway_ip.trim().is_empty()).cloned())
    }

    /// Resolve the bridge gateway IP (from explicit config or `docker network inspect`) after the mission's
    /// Docker bridge network exists.
    async fn resolve_bridge_locked(&self) -> Result<Option<BoxProxyBridge>, String> {
        let Some(cfg_bridge) = &self.bridge else {
            return Ok(None);
        };
        let gw = match cfg_bridge.validate_config()? {
            Some(ip) => ip,
            None => {
                let looked = self.host.docker(&network_inspect_args(&self.names), None, SMALL_OUT).await?;
                if !looked.ok() {
                    return Err(format!(
                        "Inspecting the box network {} for its bridge gateway failed: {}",
                        self.names.network,
                        looked.why()
                    ));
                }
                inspect_network_gateway(&looked.stdout)?
            }
        };
        let mut resolved = cfg_bridge.clone();
        resolved.bridge_gateway_ip = gw.to_string();
        *self.resolved_bridge.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(resolved.clone());
        Ok(Some(resolved))
    }

    pub fn names(&self) -> &Names {
        &self.names
    }

    pub fn cfg(&self) -> &BoxCfg {
        &self.host.cfg
    }

    async fn run_ok(&self, what: &str, args: Vec<String>) -> Result<DockerOut, String> {
        self.host.run_ok(what, &args, None).await
    }

    fn spawn_local_forwarder(&self, listener: tokio::net::TcpListener, proxy_port: u16) -> Forward {
        let upstream = std::net::SocketAddr::from(([127, 0, 0, 1], proxy_port));
        let stop = Arc::new(tokio::sync::Notify::new());
        let stop2 = stop.clone();
        let mission = self.names.mission.clone();
        let task = tokio::spawn(async move {
            let sem = Arc::new(tokio::sync::Semaphore::new(MAX_LOCAL_BRIDGE_CONNS));
            loop {
                let accepted = tokio::select! {
                    biased;
                    () = stop2.notified() => break,
                    res = listener.accept() => res,
                };
                let Ok((mut inbound, _peer)) = accepted else {
                    continue;
                };
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    drop(inbound);
                    continue;
                };
                let conn_stop = stop2.clone();
                let mission_c = mission.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let Ok(mut out) = tokio::net::TcpStream::connect(upstream).await else {
                        tracing::debug!(mission = %mission_c, "box proxy bridge: failed to connect to local proxy {upstream}");
                        return;
                    };
                    let _ = tokio::select! {
                        biased;
                        () = conn_stop.notified() => Ok((0, 0)),
                        res = tokio::io::copy_bidirectional(&mut inbound, &mut out) => res,
                    };
                });
            }
        });
        Forward { task, stop }
    }

    fn forward_is_alive(&self, want: ForwardTarget) -> bool {
        let guard = self.proxy_forward.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.as_ref().is_some_and(|existing| existing.target == want && !existing.forward.task.is_finished())
    }

    /// Start (or restart if target changed) the proxy bridge forwarder:
    /// - Remote SSH mode (`docker_socket == ""`): supervised `ssh -N -R <gw>:<bridge_port>:127.0.0.1:<proxy_port>`.
    /// - Local Docker socket mode (`docker_socket != ""`): supervised local Tokio TCP listener on
    ///   `<gw>:<bridge_port>` forwarding bidirectionally to `127.0.0.1:<proxy_port>`, falling back cleanly on
    ///   `AddrNotAvailable` (`EADDRNOTAVAIL`, e.g. macOS OrbStack / Docker Desktop / Colima) to binding
    ///   `127.0.0.1:<bridge_port>` and routing the container via `host.docker.internal:<bridge_port>`.
    async fn ensure_proxy_forward(&self, bridge: Option<BoxProxyBridge>) -> Result<Option<BoxProxyBridge>, String> {
        let Some(mut bridge) = bridge else {
            return Ok(None);
        };
        if self.host.cfg.docker_socket.is_empty() {
            let gw = bridge.validate()?;
            let want = ForwardTarget::Remote { gw, bridge_port: bridge.bridge_port, proxy_port: bridge.proxy_port };
            if self.forward_is_alive(want) {
                *self.resolved_bridge.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(bridge.clone());
                return Ok(Some(bridge));
            }
            self.stop_proxy_forward().await;
            let args = reverse_proxy_forward_args(&self.host.cfg, &bridge)?;
            let stop = Arc::new(tokio::sync::Notify::new());
            let (program, run_dir, stop2, mission) =
                (self.host.ssh_program.clone(), self.host.run_dir.clone(), stop.clone(), self.names.mission.clone());
            let task = tokio::spawn(async move {
                let mut backoff = Duration::from_secs(1);
                loop {
                    let started = Instant::now();
                    let mut cmd = tokio::process::Command::new(&program);
                    cmd.args(&args)
                        .env_clear()
                        .envs(DockerHost::ssh_env())
                        .current_dir(&run_dir)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::piped())
                        .kill_on_drop(true);
                    match cmd.spawn() {
                        Ok(mut child) => {
                            let stopped = tokio::select! {
                                _ = child.wait() => false,
                                () = stop2.notified() => { let _ = child.kill().await; true }
                            };
                            if stopped {
                                break;
                            }
                            tracing::warn!(mission = %mission, "box: the reverse proxy ssh forward ended");
                        }
                        Err(e) => {
                            tracing::warn!(mission = %mission, "box: reverse proxy ssh could not start: {e}");
                        }
                    }
                    if started.elapsed() > Duration::from_secs(60) {
                        backoff = Duration::from_secs(1);
                    }
                    tokio::select! {
                        () = tokio::time::sleep(backoff) => {}
                        () = stop2.notified() => break,
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            });
            let forward = Forward { task, stop };
            *self.proxy_forward.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some(ProxyForwardHandle { target: want, forward });
            *self.resolved_bridge.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(bridge.clone());
            return Ok(Some(bridge));
        }

        let (want, listener) = match bridge.validate_endpoint()? {
            BridgeEndpoint::HostGateway => {
                let want =
                    ForwardTarget::LocalHostGateway { bridge_port: bridge.bridge_port, proxy_port: bridge.proxy_port };
                if self.forward_is_alive(want) {
                    *self.resolved_bridge.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
                        Some(bridge.clone());
                    return Ok(Some(bridge));
                }
                self.stop_proxy_forward().await;
                let fallback_addr = std::net::SocketAddr::from(([127, 0, 0, 1], bridge.bridge_port));
                let listener = tokio::net::TcpListener::bind(fallback_addr).await.map_err(|e| {
                    format!(
                        "Binding the local box proxy bridge fallback listener on {fallback_addr} failed: {e}. Check box.proxy_bridge_port."
                    )
                })?;
                (want, listener)
            }
            BridgeEndpoint::Gateway(gw) => {
                let direct_want =
                    ForwardTarget::LocalGateway { gw, bridge_port: bridge.bridge_port, proxy_port: bridge.proxy_port };
                if self.forward_is_alive(direct_want) {
                    *self.resolved_bridge.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
                        Some(bridge.clone());
                    return Ok(Some(bridge));
                }
                let bind_addr = std::net::SocketAddr::from((gw, bridge.bridge_port));
                match tokio::net::TcpListener::bind(bind_addr).await {
                    Ok(listener) => {
                        self.stop_proxy_forward().await;
                        (direct_want, listener)
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => {
                        bridge.bridge_gateway_ip = HOST_DOCKER_INTERNAL.to_string();
                        let fallback_want = ForwardTarget::LocalHostGateway {
                            bridge_port: bridge.bridge_port,
                            proxy_port: bridge.proxy_port,
                        };
                        if self.forward_is_alive(fallback_want) {
                            *self.resolved_bridge.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
                                Some(bridge.clone());
                            return Ok(Some(bridge));
                        }
                        self.stop_proxy_forward().await;
                        let fallback_addr = std::net::SocketAddr::from(([127, 0, 0, 1], bridge.bridge_port));
                        let listener = tokio::net::TcpListener::bind(fallback_addr).await.map_err(|e2| {
                            format!(
                                "Binding the local box proxy bridge fallback listener on {fallback_addr} (after {bind_addr} was unavailable on this host: {e}) failed: {e2}. Check box.proxy_bridge_port."
                            )
                        })?;
                        tracing::info!(
                            mission = %self.names.mission,
                            gateway = %gw,
                            bridge_port = bridge.bridge_port,
                            "box: bridge gateway lives inside local Docker VM; forwarding via 127.0.0.1 and host.docker.internal"
                        );
                        (fallback_want, listener)
                    }
                    Err(e) => {
                        return Err(format!(
                            "Binding the local box proxy bridge listener on {bind_addr} failed: {e}. Check box.proxy_bridge_port and bridge gateway reachability."
                        ));
                    }
                }
            }
        };

        let forward = self.spawn_local_forwarder(listener, bridge.proxy_port);
        *self.proxy_forward.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(ProxyForwardHandle { target: want, forward });
        *self.resolved_bridge.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(bridge.clone());
        Ok(Some(bridge))
    }

    async fn stop_proxy_forward(&self) {
        let handle = {
            let mut guard = self.proxy_forward.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.take()
        };
        if let Some(h) = handle {
            h.forward.stop.notify_waiters();
            h.forward.stop.notify_one();
            if tokio::time::timeout(Duration::from_secs(5), h.forward.task).await.is_err() {
                tracing::warn!(mission = %self.names.mission, "box: proxy bridge forwarder did not stop in time");
            }
        }
    }

    /// Stage `/tmp/ferret-ca.pem` (`0444`, read-only tar into `/tmp` tmpfs) if the bridge has a CA cert.
    async fn stage_ca_if_needed(&self, st: &mut State) -> Result<(), String> {
        if st.ca_staged {
            return Ok(());
        }
        let Some(pem) = self.bridge.as_ref().and_then(|b| b.ca_pem.as_deref()) else {
            return Ok(());
        };
        self.host
            .run_ok("Staging the proxy CA certificate", &stage_ca_args(&self.names), Some(ca_tar_bytes(pem)))
            .await?;
        st.ca_staged = true;
        Ok(())
    }

    /// Whether the container exists and is running now.
    pub async fn running(&self) -> bool {
        self.is_running().await
    }

    async fn is_running(&self) -> bool {
        match self.host.docker(&running_args(&self.names), None, SMALL_OUT).await {
            Ok(o) => o.ok() && o.text() == "true",
            Err(_) => false,
        }
    }

    /// The plan for the grants of this moment.
    async fn plan(&self) -> Result<Egress, String> {
        let (grants, policy) = (self.source)()?;
        let resolved = resolve_names(&grant_names(&grants)).await;
        let plan = plan_egress(&grants, &policy, &resolved);
        if let Ok(mut w) = self.wildcards.lock() {
            w.clone_from(&plan.wildcards);
        }
        for s in &plan.skipped {
            tracing::info!(mission = %self.names.mission, "box egress: {s}");
        }
        Ok(plan)
    }

    async fn install_rules(&self, plan: &Egress) -> Result<(), String> {
        let bridge = self.effective_bridge();
        let args = rules_args_with_bridge(&self.host.cfg, &self.names, bridge.as_ref())?;
        let text = rules_text(&self.names, &plan.allowed).into_bytes();
        // The install flushes the chain and so resets its counters: what they counted since the last poll is
        // read first (only once polling has begun), and banked for the next one.
        let _gate = self.counter_gate.lock().await;
        if self.polling.load(Ordering::SeqCst) {
            if let Ok(now) = self.read_counts().await {
                let fresh = counter_deltas(&mut self.counted.lock().unwrap_or_else(|p| p.into_inner()), &now);
                self.banked.lock().unwrap_or_else(|p| p.into_inner()).extend(fresh);
            }
        }
        let done = self.host.run_ok("Installing the egress rules", &args, Some(text)).await.map(|_| ());
        if done.is_ok() {
            self.counted.lock().unwrap_or_else(|p| p.into_inner()).clear();
        }
        done
    }

    /// Remove the container so that it never runs with rules that are not the grants' (best effort).
    async fn remove_container(&self, st: &mut State) {
        let _ = self.host.docker(&rm_args(&self.names), None, SMALL_OUT).await;
        st.forget();
    }

    async fn create_network(&self) -> Result<DockerOut, String> {
        let args = network_args(&self.names, &self.home);
        self.host.docker(&args, None, SMALL_OUT).await
    }

    /// Make the mission's network, or adopt the one that is there when it is this mission's own (R5): its
    /// labels name this ferret home and mission, it is a bridge without IPv6, and its bridge interface is the
    /// one the rules name. Any other network of that name is removed and made again, unless something is
    /// attached to it, in which case it is left alone and the call fails.
    async fn make_network(&self) -> Result<(), String> {
        let made = self.create_network().await?;
        if made.ok() {
            return Ok(());
        }
        if !made.stderr.contains("already exists") {
            return Err(format!("Creating the box network failed on the Docker host: {}", made.why()));
        }
        let looked = self.host.docker(&network_inspect_args(&self.names), None, SMALL_OUT).await?;
        if !looked.ok() {
            return Err(format!(
                "The existing network {} could not be inspected: {}",
                self.names.network,
                looked.why()
            ));
        }
        let found = inspect_network(&looked.stdout, &self.names, &self.home)?;
        match found {
            Found::Ours => Ok(()),
            Found::Foreign { attached: 0, why } => {
                tracing::warn!(mission = %self.names.mission, "box: replacing the network {}: {why}", self.names.network);
                self.run_ok("Removing a network that is not the box's", network_rm_args(&self.names)).await?;
                let again = self.create_network().await?;
                if again.ok() {
                    Ok(())
                } else {
                    Err(format!("Creating the box network failed on the Docker host: {}", again.why()))
                }
            }
            Found::Foreign { attached, why } => Err(format!(
                "A network named {} already exists on the Docker host and is not this box's ({why}), and {attached} container(s) are attached to it, so it was left alone and no box was made. Remove or rename that network on the Docker host.",
                self.names.network
            )),
        }
    }

    /// Whether the rules of the running container are all there, and if not, put them back, at most once per
    /// `recheck_every` (R4). A try that fails is made once more after `retry_delay` (a helper that failed
    /// once is not a reason to lose `/work`). When the rules still cannot be put back the container is
    /// paused, not removed, and the call fails (L2); a later check or install that works unpauses it.
    async fn verify_rules(&self, st: &mut State) -> Result<(), String> {
        if !st.paused && st.verified.is_some_and(|t| t.elapsed() < self.host.recheck_every()) {
            return Ok(());
        }
        let mut last = String::new();
        for attempt in 0..2 {
            if attempt > 0 {
                tokio::time::sleep(self.host.retry_delay()).await;
            }
            let bridge = self.effective_bridge();
            let args = rules_check_args_with_bridge(&self.host.cfg, &self.names, bridge.as_ref())?;
            if matches!(self.host.docker(&args, None, SMALL_OUT).await, Ok(o) if o.ok()) {
                return self.rules_ok(st).await;
            }
            tracing::warn!(mission = %self.names.mission, "box: its egress rules are not all in place; installing them again");
            let again = async {
                let plan = self.plan().await?;
                self.install_rules(&plan).await?;
                Ok::<_, String>(plan.hosts)
            }
            .await;
            match again {
                Ok(hosts) => {
                    st.wanted_hosts = hosts;
                    return self.rules_ok(st).await;
                }
                Err(e) => last = e,
            }
        }
        // Fail closed without losing the work: a paused container runs nothing and keeps `/work`.
        let paused = matches!(self.host.docker(&pause_args(&self.names), None, SMALL_OUT).await, Ok(o) if o.ok());
        if paused {
            st.paused = true;
            st.verified = None;
            Err(format!(
                "The egress rules of the box were not all in place and could not be put back ({last}), so the box was paused and the command was not run. The next box_exec checks the rules again and continues when they are back."
            ))
        } else {
            self.remove_container(st).await;
            Err(format!(
                "The egress rules of the box were not all in place and could not be put back ({last}), and the box could not be paused, so it was removed and the command was not run. The next box_exec makes a new box."
            ))
        }
    }

    /// The rules are in place: note it, and let a paused container run again.
    async fn rules_ok(&self, st: &mut State) -> Result<(), String> {
        if st.paused {
            match self.host.docker(&unpause_args(&self.names), None, SMALL_OUT).await {
                Ok(o) if o.ok() => st.paused = false,
                Ok(o) => return Err(format!("The box is paused and could not be resumed: {}", o.why())),
                Err(e) => return Err(e),
            }
        }
        st.verified = Some(Instant::now());
        Ok(())
    }

    /// The body of `ready` and `reset`; the mission's lock and the state are held by the caller.
    async fn ensure_locked(&self, st: &mut State) -> Result<(), String> {
        if st.closed {
            return Err(BOX_CLOSED.to_string());
        }
        if let Some(b) = &self.bridge {
            b.validate_config()?;
        }
        self.host.ensure_forward().await?;
        if st.up {
            if self.is_running().await {
                let resolved = match self.effective_bridge() {
                    Some(b) => Some(b),
                    None => self.resolve_bridge_locked().await?,
                };
                self.ensure_proxy_forward(resolved).await?;
                self.verify_rules(st).await?;
                self.stage_ca_if_needed(st).await?;
                return Ok(());
            }
            st.forget();
        }
        let plan = self.plan().await?;
        let inspected = self.host.docker(&container_inspect_args(&self.names), None, SMALL_OUT).await?;
        if inspected.ok() {
            match inspect_container(&inspected.stdout, &self.names, &self.home, &self.host.cfg)? {
                ContainerFound::Ours { paused } => {
                    let resolved = self.resolve_bridge_locked().await?;
                    let resolved = self.ensure_proxy_forward(resolved).await?;
                    if resolved.as_ref().is_some_and(BoxProxyBridge::uses_host_gateway)
                        && !container_has_host_gateway(&inspected.stdout)
                    {
                        tracing::warn!(
                            mission = %self.names.mission,
                            "box: replacing container {} lacking host.docker.internal:host-gateway",
                            self.names.container
                        );
                    } else {
                        // A box from before a restart of the daemon: bring its rules to the grants of now
                        // and resume it if it had been paused for missing rules.
                        st.forget();
                        st.up = true;
                        st.paused = paused;
                        // What it was created with is not known: its names count as pending until `box_reset`.
                        st.wanted_hosts = plan.hosts.clone();
                        self.install_rules(&plan).await?;
                        self.rules_ok(st).await?;
                        self.stage_ca_if_needed(st).await?;
                        return Ok(());
                    }
                }
                ContainerFound::Stale(why) => {
                    tracing::warn!(
                        mission = %self.names.mission,
                        "box: replacing stale container {}: {why}",
                        self.names.container
                    );
                }
                ContainerFound::Foreign(why) => {
                    return Err(foreign_container_err(&self.names.container, &why));
                }
            }
        } else if !inspected.stderr.contains("No such object") && !inspected.stderr.contains("No such container") {
            return Err(format!(
                "Inspecting the box container {} failed on the Docker host: {}",
                self.names.container,
                inspected.why()
            ));
        }
        // Leftovers of an earlier box of this mission (stopped container, network).
        let _ = self.host.docker(&rm_args(&self.names), None, SMALL_OUT).await;
        // 1. Create or adopt the mission's bridge network first so its IPAM gateway exists.
        self.make_network().await?;
        // 2. Discover/validate the concrete bridge gateway IP, then start the proxy forwarder.
        let resolved = self.resolve_bridge_locked().await?;
        let resolved = self.ensure_proxy_forward(resolved).await?;
        // 3. The container starts only once the rules that confine it are in place.
        self.install_rules(&plan).await?;
        self.run_ok(
            "Starting the box",
            run_args_with_bridge(
                &self.host.cfg,
                &self.names,
                &self.home,
                &plan.hosts,
                Some(self.host.seccomp_profile()),
                resolved.as_ref(),
            ),
        )
        .await?;
        st.forget();
        st.up = true;
        st.created_hosts.clone_from(&plan.hosts);
        st.wanted_hosts = plan.hosts;
        st.verified = Some(Instant::now());
        self.stage_ca_if_needed(st).await?;
        Ok(())
    }

    /// Make sure the container is running, creating it (network, rules, container) when it is not.
    pub async fn ready(&self) -> Result<(), String> {
        let _life = self.lifecycle.lock().await;
        let mut st = self.state.lock().await;
        self.ensure_locked(&mut st).await
    }

    /// Remove the container and make a new one. What was in `/work` is gone.
    pub async fn reset(&self) -> Result<(), String> {
        let _life = self.lifecycle.lock().await;
        let mut st = self.state.lock().await;
        if st.closed {
            return Err(BOX_CLOSED.to_string());
        }
        self.host.ensure_forward().await?;
        if !st.up {
            let inspected = self.host.docker(&container_inspect_args(&self.names), None, SMALL_OUT).await?;
            if inspected.ok() {
                if let ContainerFound::Foreign(why) =
                    inspect_container(&inspected.stdout, &self.names, &self.home, &self.host.cfg)?
                {
                    return Err(foreign_container_err(&self.names.container, &why));
                }
            } else if !inspected.stderr.contains("No such object") && !inspected.stderr.contains("No such container") {
                return Err(format!(
                    "Inspecting the box container {} failed on the Docker host: {}",
                    self.names.container,
                    inspected.why()
                ));
            }
        }
        match self.host.docker(&rm_args(&self.names), None, SMALL_OUT).await? {
            o if o.ok() || o.stderr.contains("No such container") => {}
            o => return Err(format!("Removing the box failed on the Docker host: {}", o.why())),
        }
        st.forget();
        self.ensure_locked(&mut st).await
    }

    /// Bring the rules to the mission's grants as they are now, if the box exists. When that cannot be
    /// done the container is removed, so that it never has more than the grants allow.
    pub async fn resync(&self) {
        let _life = self.lifecycle.lock().await;
        let mut st = self.state.lock().await;
        if self.host.ensure_forward().await.is_err() || !self.is_running().await {
            return;
        }
        let applied = async {
            let plan = self.plan().await?;
            self.install_rules(&plan).await?;
            Ok::<_, String>(plan.hosts)
        }
        .await;
        match applied {
            Ok(hosts) => {
                st.wanted_hosts = hosts;
                st.verified = Some(Instant::now());
            }
            Err(e) => {
                tracing::warn!(mission = %self.names.mission, "box: the egress rules could not be updated, so the box is removed: {e}");
                self.remove_container(&mut st).await;
            }
        }
    }

    /// Remove the container, the network and the chain, in that order (best effort, logged).
    pub async fn teardown(&self) {
        let _life = self.lifecycle.lock().await;
        let mut st = self.state.lock().await;
        st.forget();
        st.closed = true;
        self.stop_proxy_forward().await;
        let bridge = self.effective_bridge();
        teardown_names_locked_with_bridge(&self.host, &self.names, bridge.as_ref()).await;
    }

    /// The granted names whose addresses differ from what the running container was created with: their rules
    /// are in place, but the container's `/etc/hosts` (written by Docker at creation) lacks them until
    /// `reset`. Name and addresses, sorted.
    pub async fn pending_hosts(&self) -> Vec<(String, Vec<Ipv4Addr>)> {
        let st = self.state.lock().await;
        if !st.up {
            return Vec::new();
        }
        st.wanted_hosts
            .iter()
            .filter(|(name, ips)| st.created_hosts.get(*name) != Some(*ips))
            .map(|(name, ips)| (name.clone(), ips.iter().copied().collect()))
            .collect()
    }

    /// The one-time note about grants the box does not apply, for the first call of `session`.
    pub fn take_notice(&self, session: &str) -> Option<String> {
        let wildcards = self.wildcards.lock().ok()?.clone();
        if wildcards.is_empty() {
            return None;
        }
        let mut told = self.told.lock().ok()?;
        if !told.insert(session.to_string()) {
            return None;
        }
        Some(format!(
            "the box reaches only exact hosts and IP addresses that were granted, and these wildcard grants are not applied to it: {}. Ask for the exact host with request_scope if the box needs it.",
            wildcards.join(", ")
        ))
    }

    /// Copy the files of the workspace that changed since the last push into `/work` (I6).
    pub async fn push(&self, sandbox: Arc<Sandbox>, workspace: PathBuf) -> Result<PushReport, String> {
        let _life = self.lifecycle.lock().await;
        let mut st = self.state.lock().await;
        if st.closed {
            return Err(BOX_CLOSED.to_string());
        }
        let cfg = &self.host.cfg;
        let limits = boxfs::PushLimits {
            total: cfg.sync_max_mb.saturating_mul(1 << 20),
            file: cfg.sync_file_max_mb.saturating_mul(1 << 20),
        };
        let prev = std::mem::take(&mut st.pushed);
        let built = {
            let prev = prev.clone();
            tokio::task::spawn_blocking(move || boxfs::build_push(&sandbox, &workspace, &prev, limits)).await
        };
        let push = match built {
            Ok(Ok(p)) => p,
            Ok(Err(e)) => {
                st.pushed = prev;
                return Err(e);
            }
            Err(e) => {
                st.pushed = prev;
                return Err(format!("The workspace could not be read for copying ({e})."));
            }
        };
        let report = PushReport { files: push.sent, bytes: push.bytes, notes: push.notes };
        if push.sent == 0 {
            st.pushed = push.manifest;
            return Ok(report);
        }
        match self.host.docker(&push_args(&self.names), Some(push.tar), SMALL_OUT).await {
            Ok(o) if o.ok() => {
                st.pushed = push.manifest;
                Ok(report)
            }
            Ok(o) => {
                st.pushed = prev;
                Err(format!("Copying the workspace files into the box failed (the image needs {TAR}): {}", o.why()))
            }
            Err(e) => {
                st.pushed = prev;
                Err(e)
            }
        }
    }

    /// The tar stream of `path` from `docker exec ... tar --create`, at most `max` bytes: the read stops and the
    /// docker client is killed there, nothing more is buffered (I7 reads it).
    pub async fn get_tar(&self, path: &str, max: usize) -> Result<Vec<u8>, String> {
        let _life = self.lifecycle.lock().await;
        let st = self.state.lock().await;
        if st.closed {
            return Err(BOX_CLOSED.to_string());
        }
        if !path.starts_with('/') || path.contains('\0') {
            return Err(format!("The path `{path}` is not absolute in the box."));
        }
        let out = self.host.docker(&get_args(&self.names, path)?, None, max).await?;
        if !out.ok() {
            return Err(format!("Reading {path} from the box failed: {}", out.why()));
        }
        Ok(out.stdout)
    }

    /// The program that runs one command in the box (I1). `cwd` is relative to `/work`.
    pub fn launcher(&self, call_id: &str, cwd: Option<&str>, script: &str) -> Result<Launcher, String> {
        let dir = work_dir(cwd)?;
        let bridge = self.effective_bridge();
        let (program, args) =
            self.host.argv(&exec_args_with_bridge(&self.names, call_id, &dir, script, bridge.as_ref()));
        let pid = pid_file(call_id);
        let (host, n) = (self.host.clone(), self.names.clone());
        let stop = move |sig: i32| {
            let name = if sig == libc::SIGKILL { "KILL" } else { "TERM" };
            let (program, args) = host.argv(&kill_args(&n, &pid, name));
            let wait = sig == libc::SIGKILL && crate::proc::awaiting_remote_stop();
            // Detached unless `Running::kill` asked to await remote SIGKILL on a blocking worker.
            if let Ok(mut child) = std::process::Command::new(program)
                .args(args)
                .env_clear()
                .envs(host.docker_env())
                .current_dir(host.run_dir())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                if wait {
                    let deadline = Instant::now() + Duration::from_secs(5);
                    loop {
                        match child.try_wait() {
                            Ok(Some(_)) | Err(_) => return,
                            Ok(None) if Instant::now() >= deadline => break,
                            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                        }
                    }
                }
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
            }
        };
        Ok(Launcher { program, args, remote_stop: Some(RemoteStop(Arc::new(stop))) })
    }

    /// [`MissionBox::launcher`] with where it starts (a directory of the daemon's own, never the session's
    /// scratch directory) and the whole environment of the docker client (R9).
    pub fn launch(&self, call_id: &str, cwd: Option<&str>, script: &str) -> Result<Launch, String> {
        Ok(Launch {
            launcher: self.launcher(call_id, cwd, script)?,
            cwd: self.host.run_dir().to_path_buf(),
            env: self.host.docker_env(),
        })
    }
}

/// What `docker inspect --type container --format '{{json .}}'` says about an existing container.
#[derive(Debug, PartialEq, Eq)]
enum ContainerFound {
    Ours { paused: bool },
    Stale(String),
    Foreign(String),
}

fn foreign_container_err(container: &str, why: &str) -> String {
    format!(
        "A container named {container} already exists on the Docker host and is not this box's ({why}), so it was left alone and no box was made. Remove or rename that container on the Docker host."
    )
}

/// True when `docker inspect` JSON shows `host.docker.internal:host-gateway` in `/HostConfig/ExtraHosts`.
fn container_has_host_gateway(json: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(json) else { return false };
    let Some(arr) = v.pointer("/HostConfig/ExtraHosts").and_then(serde_json::Value::as_array) else { return false };
    arr.iter()
        .filter_map(serde_json::Value::as_str)
        .any(|h| h.trim().eq_ignore_ascii_case("host.docker.internal:host-gateway"))
}

/// Judge the JSON of `docker inspect --type container --format '{{json .}}'`.
fn inspect_container(json: &[u8], n: &Names, home: &str, cfg: &BoxCfg) -> Result<ContainerFound, String> {
    let v: serde_json::Value = serde_json::from_slice(json)
        .map_err(|e| format!("The existing box container {} could not be understood ({e}).", n.container))?;
    let label = |key: &str| v.pointer("/Config/Labels").and_then(|l| l.get(key)).and_then(|x| x.as_str());
    if label("ferret.home") != Some(home) {
        return Ok(ContainerFound::Foreign("it is not labelled with this ferret home".to_string()));
    }
    if label("ferret.mission") != Some(n.mission.as_str()) {
        return Ok(ContainerFound::Foreign("it is not labelled with this mission".to_string()));
    }
    if v.pointer("/State/Running").and_then(serde_json::Value::as_bool) != Some(true) {
        return Ok(ContainerFound::Stale("it is not running".to_string()));
    }
    if v.pointer("/Config/Image").and_then(serde_json::Value::as_str) != Some(cfg.image.as_str()) {
        return Ok(ContainerFound::Stale("its image changed".to_string()));
    }
    if v.pointer("/Config/User").and_then(serde_json::Value::as_str) != Some(BOX_USER) {
        return Ok(ContainerFound::Stale(format!("its user is not {BOX_USER}")));
    }
    let nets = v.pointer("/NetworkSettings/Networks").and_then(serde_json::Value::as_object);
    if !nets.is_some_and(|m| m.len() == 1 && m.contains_key(&n.network)) {
        return Ok(ContainerFound::Stale(format!("its network is not {}", n.network)));
    }
    let Some(hc) = v.pointer("/HostConfig").and_then(serde_json::Value::as_object) else {
        return Ok(ContainerFound::Stale("its host config is missing".to_string()));
    };
    if hc.get("Privileged").and_then(serde_json::Value::as_bool) != Some(false) {
        return Ok(ContainerFound::Stale("it is privileged".to_string()));
    }
    if hc.get("ReadonlyRootfs").and_then(serde_json::Value::as_bool) != Some(true) {
        return Ok(ContainerFound::Stale("its rootfs is not read-only".to_string()));
    }
    let sec_opts: Vec<&str> = match hc.get("SecurityOpt") {
        Some(serde_json::Value::Array(arr)) => arr.iter().filter_map(serde_json::Value::as_str).collect(),
        _ => return Ok(ContainerFound::Stale("its security options are missing".to_string())),
    };
    let has_no_new_privs = sec_opts.iter().any(|opt| {
        let low = opt.trim().to_ascii_lowercase();
        matches!(low.as_str(), "no-new-privileges" | "no-new-privileges:true" | "no-new-privileges=true")
    });
    if !has_no_new_privs {
        return Ok(ContainerFound::Stale("it lacks no-new-privileges".to_string()));
    }
    let seccomp_unconfined = sec_opts.iter().any(|opt| {
        let low = opt.trim().to_ascii_lowercase();
        low == "seccomp=unconfined" || low == "seccomp:unconfined"
    });
    if seccomp_unconfined {
        return Ok(ContainerFound::Stale("it disables seccomp".to_string()));
    }
    match hc.get("PidMode") {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::String(s)) if s.is_empty() => {}
        _ => return Ok(ContainerFound::Stale("its pid namespace is not private".to_string())),
    }
    match hc.get("IpcMode") {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::String(s)) if s.is_empty() || s == "private" => {}
        _ => return Ok(ContainerFound::Stale("its ipc namespace is not private".to_string())),
    }
    match hc.get("Binds") {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::Array(arr)) if arr.is_empty() => {}
        _ => return Ok(ContainerFound::Stale("it has host bind mounts".to_string())),
    }
    let drops_all = match hc.get("CapDrop") {
        Some(serde_json::Value::Array(arr)) => {
            arr.iter().filter_map(serde_json::Value::as_str).map(normalize_cap).any(|c| c == "ALL")
        }
        _ => false,
    };
    if !drops_all {
        return Ok(ContainerFound::Stale("it does not drop ALL capabilities".to_string()));
    }
    let got: BTreeSet<String> = match hc.get("CapAdd") {
        None | Some(serde_json::Value::Null) => BTreeSet::new(),
        Some(serde_json::Value::Array(arr)) => {
            arr.iter().filter_map(serde_json::Value::as_str).map(normalize_cap).collect()
        }
        Some(_) => return Ok(ContainerFound::Stale("its capabilities could not be read".to_string())),
    };
    let want: BTreeSet<String> = cfg.caps().into_iter().collect();
    if got != want {
        return Ok(ContainerFound::Stale("its capabilities changed".to_string()));
    }
    let paused = v.pointer("/State/Paused").and_then(serde_json::Value::as_bool).unwrap_or(false);
    Ok(ContainerFound::Ours { paused })
}

/// What `docker network inspect` says about a network that is in the way.
#[derive(Debug, PartialEq, Eq)]
enum Found {
    Ours,
    Foreign { attached: usize, why: String },
}

/// Extract the IPv4 bridge gateway address from `docker network inspect --format '{{json .}}'`
/// (`/IPAM/Config/*/Gateway`).
pub fn inspect_network_gateway(json: &[u8]) -> Result<Ipv4Addr, String> {
    let parsed: serde_json::Value = serde_json::from_slice(json)
        .map_err(|e| format!("Docker network inspect JSON could not be parsed for bridge gateway: {e}."))?;
    let obj = match &parsed {
        serde_json::Value::Array(arr) => arr.first().unwrap_or(&parsed),
        other => other,
    };
    let configs = obj
        .pointer("/IPAM/Config")
        .and_then(serde_json::Value::as_array)
        .ok_or("Docker network inspect JSON has no `/IPAM/Config` array for bridge gateway discovery.")?;
    for cfg in configs {
        if let Some(gw) = cfg.get("Gateway").and_then(serde_json::Value::as_str) {
            if let Ok(ip) = gw.trim().parse::<Ipv4Addr>() {
                if !ip.is_unspecified() {
                    return Ok(ip);
                }
            }
        }
    }
    Err("Docker network inspect JSON contained no usable IPv4 IPAM gateway address.".into())
}

/// Judge the JSON of `docker network inspect --format '{{json .}}'` (R5).
fn inspect_network(json: &[u8], n: &Names, home: &str) -> Result<Found, String> {
    let v: serde_json::Value = serde_json::from_slice(json)
        .map_err(|e| format!("The existing network {} could not be understood ({e}).", n.network))?;
    let text = |obj: &str, key: &str| v.get(obj).and_then(|o| o.get(key)).and_then(|x| x.as_str()).unwrap_or("");
    let attached = v.get("Containers").and_then(|c| c.as_object()).map_or(0, serde_json::Map::len);
    let checks = [
        (v.get("Driver").and_then(|d| d.as_str()) == Some("bridge"), "it is not a bridge network".to_string()),
        (!v.get("EnableIPv6").and_then(serde_json::Value::as_bool).unwrap_or(false), "it has IPv6 on".to_string()),
        (text("Labels", "ferret.home") == home, "it is not labelled with this ferret home".to_string()),
        (text("Labels", "ferret.mission") == n.mission, "it is not labelled with this mission".to_string()),
        (
            text("Options", "com.docker.network.bridge.name") == n.iface,
            format!("its bridge interface is not {}", n.iface),
        ),
    ];
    match checks.into_iter().find(|(ok, _)| !ok) {
        None => Ok(Found::Ours),
        Some((_, why)) => Ok(Found::Foreign { attached, why }),
    }
}

/// Remove one mission's container, network and chain. The caller holds the mission's lock. The chain goes
/// last, and only when the container is gone and the network is gone or was not there: while either exists
/// the chain (and `FERRET-ALL` behind it) is what confines the bridge (R1).
async fn teardown_names_locked(host: &DockerHost, n: &Names) {
    teardown_names_locked_with_bridge(host, n, None).await;
}

async fn teardown_names_locked_with_bridge(host: &DockerHost, n: &Names, bridge: Option<&BoxProxyBridge>) {
    let container = host.docker(&rm_args(n), None, SMALL_OUT).await;
    match container {
        Ok(o) if o.ok() || o.stderr.contains("No such container") => {}
        Ok(o) => {
            tracing::warn!(mission = %n.mission, "box: the container was not removed, so its rules stay: {}", o.why());
            return;
        }
        Err(e) => {
            tracing::warn!(mission = %n.mission, "box: the container was not removed, so its rules stay: {e}");
            return;
        }
    }
    match host.docker(&network_rm_args(n), None, SMALL_OUT).await {
        Ok(o) if o.ok() || o.stderr.contains("not found") || o.stderr.contains("No such network") => {}
        Ok(o) => {
            tracing::warn!(mission = %n.mission, "box: the network was not removed, so its rules stay: {}", o.why());
            return;
        }
        Err(e) => {
            tracing::warn!(mission = %n.mission, "box: the network was not removed, so its rules stay: {e}");
            return;
        }
    }
    let rm_rules_args =
        rules_remove_args_with_bridge(&host.cfg, n, bridge).unwrap_or_else(|_| rules_remove_args(&host.cfg, n));
    match host.docker(&rm_rules_args, None, SMALL_OUT).await {
        Ok(o) if o.ok() => {}
        Ok(o) => tracing::warn!(mission = %n.mission, "box: the egress chain was not removed: {}", o.why()),
        Err(e) => tracing::warn!(mission = %n.mission, "box: the egress chain was not removed: {e}"),
    }
}

/// Remove the container, network and chain of one mission by name (best effort, logged), once nothing else
/// is changing that mission's box.
pub async fn teardown_mission(host: &DockerHost, mission: &str) {
    let n = names(mission);
    let lock = host.mission_lock(&n.short);
    let _life = lock.lock().await;
    teardown_names_locked(host, &n).await;
}

/// Remove what boxes of this ferret home leave on the Docker host for missions that `keep` does not name
/// (I5): containers, networks and chains. Best effort; returns the missions that were cleaned. `keep` is
/// asked for each mission after that mission's lock is taken, so a mission that started in the meantime is
/// not touched.
pub async fn reconcile(host: &DockerHost, keep: &(dyn Fn(&str) -> bool + Sync)) -> Vec<String> {
    let home = host.home_hash();
    let mut found: BTreeSet<String> = BTreeSet::new();
    for args in [ps_args(&home), network_ls_args(&home)] {
        match host.docker(&args, None, SMALL_OUT).await {
            Ok(o) if o.ok() => {
                found.extend(o.text().lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()));
            }
            Ok(o) => tracing::warn!("box: listing leftovers failed: {}", o.why()),
            Err(e) => tracing::warn!("box: listing leftovers failed: {e}"),
        }
    }
    let mut cleaned = Vec::new();
    for mission in found {
        let plain = mission.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
        if !plain {
            continue;
        }
        let n = names(&mission);
        let lock = host.mission_lock(&n.short);
        let _life = lock.lock().await;
        if keep(&mission) {
            continue;
        }
        teardown_names_locked(host, &n).await;
        cleaned.push(mission);
    }
    cleaned
}

// ---- test support --------------------------------------------------------------------------------

/// A fake `docker` command line client for tests, in a directory of its own: it appends its argv to a
/// log and emulates `run`, `rm`, `inspect`, `network`, `cp`, `ps` and `exec` just enough (an `exec` of a
/// command runs the command on this machine, as the container would, in `<dir>/work`). Nothing here
/// reaches a real Docker daemon.
#[cfg(any(test, feature = "testutil"))]
pub mod fake {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    pub struct FakeDocker {
        pub dir: PathBuf,
        pub cli: PathBuf,
        pub socket: PathBuf,
    }

    const SCRIPT: &str = r##"#!/bin/sh
D="@DIR@"
env > "$D/docker.env"; pwd -P > "$D/docker.cwd"
entry=$(for a in "$@"; do printf '%s\n' "$a"; done; echo '----'); until mkdir "$D/log.lock" 2>/dev/null; do :; done; printf '%s\n' "$entry" >> "$D/docker.log"; rmdir "$D/log.lock"
[ -f "$D/fail.$3" ] && { echo "boom: $3 failed" >&2; exit 1; }
shift 2
sub=$1; shift
case "$sub" in
  run)
    case " $* " in
      *" --entrypoint /bin/sh "*)
        # The helper: the arguments after `_` are chain, iface (and optional gateway IP + port for bridge mode).
        seen_us=0; chain=""; iface=""
        for a in "$@"; do
          if [ "$seen_us" = "1" ]; then chain="$a"; seen_us=2
          elif [ "$seen_us" = "2" ]; then iface="$a"; seen_us=3
          elif [ "$a" = "_" ]; then seen_us=1; fi
        done
        [ -f "$D/rules.fail" ] && { echo "iptables: failed" >&2; exit 1; }
        if [ -f "$D/rules.fail.count" ]; then n=$(cat "$D/rules.fail.count"); if [ "$n" -gt 0 ]; then echo $((n-1)) > "$D/rules.fail.count"; echo "iptables: transient" >&2; exit 1; fi; fi
        case "$*" in
          *": ferret-rules-check;"*)
            [ -f "$D/chain-$chain" ] || { echo "iptables: Bad rule (does a matching rule exist in that chain?)" >&2; exit 1; }
            exit 0;;
          *": ferret-rules-counters;"*)
            [ -f "$D/chain-$chain" ] || { echo "iptables: No chain/target/match by that name." >&2; exit 1; }
            [ -f "$D/counters-$chain" ] && cat "$D/counters-$chain"
            exit 0;;
          *": ferret-rules-remove;"*)
            [ -f "$D/slow.remove" ] && sleep 1
            rm -f "$D/chain-$chain"; exit 0;;
        esac
        case " $* " in *" --interactive "*) cat > "$D/rules.in.$$"; mv "$D/rules.in.$$" "$D/rules.in";; esac
        touch "$D/chain-$chain"
        exit 0;;
    esac
    jesc() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }
    name=""; net=""; h=""; m=""; img=""; caps=""; drops=""; secopts=""; extrahosts=""; user=""; ipc=""; ro="false"; prev=""; after_ep=0
    for a in "$@"; do
      if [ "$after_ep" = "1" ]; then
        img="$a"; after_ep=2
      else
        case "$a" in
          --read-only) ro="true";;
          --add-host=*) eh="${a#--add-host=}"; if [ -z "$extrahosts" ]; then extrahosts="\"$(jesc "$eh")\""; else extrahosts="$extrahosts,\"$(jesc "$eh")\""; fi;;
        esac
        case "$prev" in
          --name) name="$a";;
          --network) net="$a";;
          --user) user="$a";;
          --ipc) ipc="$a";;
          --label) case "$a" in ferret.home=*) h="${a#ferret.home=}";; ferret.mission=*) m="${a#ferret.mission=}";; esac;;
          --add-host) if [ -z "$extrahosts" ]; then extrahosts="\"$(jesc "$a")\""; else extrahosts="$extrahosts,\"$(jesc "$a")\""; fi;;
          --cap-add) if [ -z "$caps" ]; then caps="\"$(jesc "$a")\""; else caps="$caps,\"$(jesc "$a")\""; fi;;
          --cap-drop) if [ -z "$drops" ]; then drops="\"$(jesc "$a")\""; else drops="$drops,\"$(jesc "$a")\""; fi;;
          --security-opt) if [ -z "$secopts" ]; then secopts="\"$(jesc "$a")\""; else secopts="$secopts,\"$(jesc "$a")\""; fi;;
          --entrypoint) after_ep=1;;
        esac
      fi
      prev="$a"
    done
    # A container that starts while the chain of its bridge is not there is a hole: note it.
    if [ -f "$D/netif-$net" ]; then short=$(sed 's/^fb-//' "$D/netif-$net"); [ -f "$D/chain-FERRET-$short" ] || echo "$name" >> "$D/violations"; fi
    touch "$D/ctr-$name"
    printf '{"State":{"Running":true,"Paused":false},"Config":{"Image":"%s","User":"%s","Labels":{"ferret.home":"%s","ferret.mission":"%s"}},"HostConfig":{"Privileged":false,"ReadonlyRootfs":%s,"CapDrop":[%s],"CapAdd":[%s],"SecurityOpt":[%s],"ExtraHosts":[%s],"PidMode":"","IpcMode":"%s","Binds":[]},"NetworkSettings":{"Networks":{"%s":{}}}}\n' "$(jesc "$img")" "$(jesc "$user")" "$(jesc "$h")" "$(jesc "$m")" "$ro" "$drops" "$caps" "$secopts" "$extrahosts" "$(jesc "$ipc")" "$(jesc "$net")" > "$D/ctrjson-$name"
    echo "fakeid"; exit 0;;
  rm) for a in "$@"; do last="$a"; done
      if [ -f "$D/ctr-$last" ]; then rm -f "$D/ctr-$last" "$D/paused-$last" "$D/ctrjson-$last"; exit 0; fi
      echo "Error: No such container: $last" >&2; exit 1;;
  pause) for a in "$@"; do last="$a"; done
      if [ -f "$D/ctr-$last" ]; then touch "$D/paused-$last"; echo "$last"; exit 0; fi
      echo "Error: No such container: $last" >&2; exit 1;;
  unpause) for a in "$@"; do last="$a"; done
      if [ -f "$D/paused-$last" ]; then rm -f "$D/paused-$last"; echo "$last"; exit 0; fi
      echo "Error response from daemon: Container $last is not paused" >&2; exit 1;;
  inspect)
      fmt=""; prev=""; last=""
      for a in "$@"; do [ "$prev" = "--format" ] && fmt="$a"; prev="$a"; last="$a"; done
      if [ ! -f "$D/ctr-$last" ]; then echo "Error: No such object: $last" >&2; exit 1; fi
      paused=false; [ -f "$D/paused-$last" ] && paused=true
      case "$fmt" in
        "{{.State.Paused}}") echo "$paused"; exit 0;;
        "{{json .}}")
          if [ -f "$D/ctrjson-$last" ]; then
            if [ "$paused" = "true" ]; then
              sed 's/"Paused":false/"Paused":true/' "$D/ctrjson-$last"
            else
              cat "$D/ctrjson-$last"
            fi
          else
            printf '{"State":{"Running":true,"Paused":%s},"Config":{"Image":"","Labels":null},"NetworkSettings":{"Networks":{}}}\n' "$paused"
          fi
          exit 0;;
        *) echo true; exit 0;;
      esac;;
  network)
    case "$1" in
      create) h=""; m=""; iface=""; prev=""; last=""
              for a in "$@"; do
                case "$prev" in
                  --label) case "$a" in ferret.home=*) h="${a#ferret.home=}";; ferret.mission=*) m="${a#ferret.mission=}";; esac;;
                  --opt) case "$a" in com.docker.network.bridge.name=*) iface="${a#*=}";; esac;;
                esac
                prev="$a"; last="$a"
              done
              if [ -f "$D/net-$last" ]; then echo "Error response from daemon: network with name $last already exists" >&2; exit 1; fi
              touch "$D/net-$last"; echo "$iface" > "$D/netif-$last"
              gw="127.0.0.1"; [ -f "$D/net.gateway" ] && gw=$(cat "$D/net.gateway")
              printf '{"Name":"%s","Driver":"bridge","EnableIPv6":false,"Labels":{"ferret.home":"%s","ferret.mission":"%s"},"Options":{"com.docker.network.bridge.name":"%s"},"IPAM":{"Config":[{"Subnet":"127.0.0.0/8","Gateway":"%s"}]},"Containers":{}}\n' "$last" "$h" "$m" "$iface" "$gw" > "$D/netjson-$last"
              echo netid; exit 0;;
      inspect) for a in "$@"; do last="$a"; done
              if [ -f "$D/netjson-$last" ]; then cat "$D/netjson-$last"; exit 0; fi
              if [ -f "$D/net-$last" ]; then echo '{"Driver":"bridge","Labels":null,"Options":{},"Containers":{}}'; exit 0; fi
              echo "Error: No such network: $last" >&2; exit 1;;
      rm) [ -f "$D/netrm.fail" ] && { echo "Error response from daemon: error while removing network: network $2 has active endpoints" >&2; exit 1; }
          if [ -f "$D/net-$2" ]; then rm -f "$D/net-$2" "$D/netif-$2" "$D/netjson-$2"; exit 0; fi
          echo "Error response from daemon: network $2 not found" >&2; exit 1;;
      ls) [ -f "$D/net.txt" ] && cat "$D/net.txt"; exit 0;;
    esac;;
  ps) [ -f "$D/ps.txt" ] && cat "$D/ps.txt"; exit 0;;
  cp)
    echo "Error response from daemon: container rootfs is marked read-only" >&2; exit 1;;
  exec)
    stdin=0
    while [ $# -gt 0 ]; do
      case "$1" in --interactive) stdin=1; shift;; --user|--workdir|--env) shift 2;; *) break;; esac
    done
    ctr=$1; shift
    if [ ! -f "$D/ctr-$ctr" ]; then echo "Error: No such container: $ctr" >&2; exit 1; fi
    if [ -f "$D/paused-$ctr" ]; then echo "Error response from daemon: Container $ctr is paused, unpause the container before exec" >&2; exit 1; fi
    mkdir -p "$D/work"; cd "$D/work" || exit 1
    if [ "$1" = "/usr/bin/tar" ]; then
      # The container's /work is $D/work here. A test can plant a stream for the next `--create`.
      case " $* " in *" --create "*) [ -f "$D/tar-out.tar" ] && { cat "$D/tar-out.tar"; exit 0; };; esac
      shift; cnt=$#
      while [ "$cnt" -gt 0 ]; do
        a=$1; shift; cnt=$((cnt-1))
        case "$a" in
          --directory=/) a="--directory=$D";;
          --directory=/work*) a="--directory=$D${a#--directory=}";;
          --directory=/tmp*) mkdir -p "$D/tmp"; a="--directory=$D${a#--directory=}";;
        esac
        set -- "$@" "$a"
      done
      COPYFILE_DISABLE=1 exec tar "$@"
    fi
    command -v setsid >/dev/null 2>&1 || PATH="$D/bin:$PATH"
    export PATH
    # Like `docker exec`, the command leads its own process group (a real `setsid` then forks).
    exec /usr/bin/perl -e 'setpgrp(0, 0); exec { $ARGV[0] } @ARGV or die "exec: $!"' "$@";;
esac
exit 0
"##;

    impl FakeDocker {
        pub fn new(dir: &Path) -> FakeDocker {
            let dir = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
            std::fs::create_dir_all(&dir).expect("fake docker dir");
            let cli = dir.join("docker");
            std::fs::write(&cli, SCRIPT.replace("@DIR@", &dir.display().to_string())).expect("write fake docker");
            std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755)).expect("chmod fake docker");
            let socket = dir.join("docker.sock");
            std::fs::write(&socket, b"").expect("socket placeholder");
            // Hosts without a `setsid` command (macOS) get one that behaves the same for the box's wrapper.
            std::fs::create_dir_all(dir.join("bin")).expect("fake bin");
            let setsid = dir.join("bin/setsid");
            std::fs::write(&setsid, "#!/usr/bin/perl\nuse POSIX;\nshift @ARGV if @ARGV && $ARGV[0] eq \"-w\";\nPOSIX::setsid();\nexec { $ARGV[0] } @ARGV;\n")
                .expect("write setsid");
            std::fs::set_permissions(&setsid, std::fs::Permissions::from_mode(0o755)).expect("chmod setsid");
            FakeDocker { dir, cli, socket }
        }

        /// A box config that uses this fake.
        pub fn cfg(&self) -> BoxCfg {
            let digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
            BoxCfg {
                enabled: true,
                docker_socket: self.socket.display().to_string(),
                docker_cli: self.cli.display().to_string(),
                image: digest.to_string(),
                helper_image: format!("helper@{digest}"),
                ..BoxCfg::default()
            }
        }

        /// Every call so far, each as its argv (the host option included).
        pub fn calls(&self) -> Vec<Vec<String>> {
            let text = std::fs::read_to_string(self.dir.join("docker.log")).unwrap_or_default();
            let mut calls = Vec::new();
            let mut cur = Vec::new();
            for line in text.lines() {
                if line == "----" {
                    calls.push(std::mem::take(&mut cur));
                } else {
                    cur.push(line.to_string());
                }
            }
            calls
        }

        /// The calls of one docker subcommand (the argv after `--host <x>`).
        pub fn sub(&self, name: &str) -> Vec<Vec<String>> {
            self.calls()
                .into_iter()
                .filter_map(|c| c.get(2..).map(<[String]>::to_vec))
                .filter(|c| c.first().is_some_and(|s| s == name))
                .collect()
        }

        pub fn running(&self, container: &str) -> bool {
            self.dir.join(format!("ctr-{container}")).exists()
        }

        pub fn paused(&self, container: &str) -> bool {
            self.dir.join(format!("paused-{container}")).exists()
        }

        pub fn host(&self) -> Arc<DockerHost> {
            DockerHost::new(&self.cfg(), &self.dir).expect("fake host")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::FakeDocker;
    use super::*;
    use ferret_core::config::{NetworkCfg, NetworkMode};

    const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn sample_hosts() -> Hosts {
        let mut h = Hosts::new();
        // Inserted out of order: the argv is sorted by name, then address.
        h.entry("b.test".into()).or_default().insert("198.51.100.9".parse().unwrap());
        h.entry("a.test".into()).or_default().insert("203.0.113.60".parse().unwrap());
        h.entry("a.test".into()).or_default().insert("203.0.113.5".parse().unwrap());
        h
    }

    fn sample_cfg() -> BoxCfg {
        BoxCfg {
            enabled: true,
            ssh_host: "ferret-box".into(),
            remote_socket: "/var/run/docker.sock".into(),
            image: DIGEST.into(),
            helper_image: format!("helper@{DIGEST}"),
            cap_add: vec!["SYS_PTRACE".into(), "cap_net_raw".into()],
            ..BoxCfg::default()
        }
    }

    fn policy(allow_private: &[&str], deny: &[&str]) -> Policy {
        Policy::new(&NetworkCfg {
            mode: NetworkMode::DenyAll,
            allow_private: allow_private.iter().map(|s| s.to_string()).collect(),
            deny: deny.iter().map(|s| s.to_string()).collect(),
            ..NetworkCfg::default()
        })
        .unwrap()
    }

    fn grants(g: &[&str]) -> Vec<String> {
        g.iter().map(|s| s.to_string()).collect()
    }

    fn resolved(pairs: &[(&str, &[&str])]) -> BTreeMap<String, Vec<IpAddr>> {
        pairs.iter().map(|(n, ips)| (n.to_string(), ips.iter().map(|i| i.parse().unwrap()).collect())).collect()
    }

    #[test]
    fn names_are_derived_from_the_mission_and_are_safe() {
        let n = names("m-0123abc");
        assert_eq!(n.container, "ferret-m-0123abc");
        assert_eq!(n.network, "ferret-m-0123abc");
        assert_eq!(n.short.len(), 12);
        assert_eq!(n.chain, format!("FERRET-{}", n.short));
        assert_eq!(n.iface, format!("fb-{}", n.short));
        assert!(n.iface.len() <= 15 && n.chain.len() <= 28);
        // An id that is not a plain Docker name is not used in one.
        let odd = names("m-x; docker ps");
        assert_eq!(odd.container, format!("ferret-{}", odd.short));
        assert_eq!(names("").container, format!("ferret-{}", names("").short));
        assert_ne!(names("m-1").short, names("m-2").short);
        assert_eq!(home_hash(Path::new("/h")), home_hash(Path::new("/h")));
        assert_ne!(home_hash(Path::new("/h")), home_hash(Path::new("/h2")));
    }

    #[test]
    fn i2_the_docker_run_argv_is_exactly_this() {
        let n = names("m-1");
        let args = run_args(&sample_cfg(), &n, "HOMEHASH", &sample_hosts());
        let expected: Vec<String> = [
            "run",
            "--detach",
            "--init",
            "--name",
            "ferret-m-1",
            "--label",
            "ferret.home=HOMEHASH",
            "--label",
            "ferret.mission=m-1",
            "--network",
            "ferret-m-1",
            "--dns",
            "192.0.2.1",
            "--add-host",
            "a.test:203.0.113.5",
            "--add-host",
            "a.test:203.0.113.60",
            "--add-host",
            "b.test:198.51.100.9",
            "--cap-drop",
            "ALL",
            "--cap-add",
            "SYS_PTRACE",
            "--cap-add",
            "NET_RAW",
            "--security-opt",
            "no-new-privileges",
            "--sysctl",
            "net.ipv6.conf.all.disable_ipv6=1",
            "--sysctl",
            "net.ipv6.conf.default.disable_ipv6=1",
            "--pids-limit",
            "512",
            "--memory",
            "8192m",
            "--memory-swap",
            "8192m",
            "--cpus",
            "4",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,exec,nosuid,nodev,size=1024m,uid=1000,gid=1000,mode=1777",
            "--tmpfs",
            "/work:rw,exec,nosuid,nodev,size=4096m,uid=1000,gid=1000,mode=0755",
            "--tmpfs",
            SHM_TMPFS,
            "--user",
            "1000:1000",
            "--workdir",
            "/work",
            "--ipc",
            "private",
            "--restart",
            "no",
            "--entrypoint",
            "/bin/sleep",
            DIGEST,
            "2147483647",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(args, expected);
        // With an explicit seccomp profile path, `--security-opt seccomp=<path>` follows `no-new-privileges`.
        let with_seccomp = run_args_with_seccomp(
            &sample_cfg(),
            &n,
            "HOMEHASH",
            &sample_hosts(),
            Some(Path::new("/k/box-seccomp.json")),
        );
        assert!(
            with_seccomp.windows(2).any(|w| w == ["--security-opt", "seccomp=/k/box-seccomp.json"]),
            "{with_seccomp:?}"
        );
        assert!(with_seccomp.windows(2).any(|w| w == ["--tmpfs", SHM_TMPFS]), "{with_seccomp:?}");
        // What must never appear, whatever the configuration.
        for forbidden in
            ["--privileged", "-v", "--volume", "--mount", "--device", "--pid", "--uts", "--userns", "--cap-add=ALL"]
        {
            assert!(!args.iter().any(|a| a == forbidden), "{forbidden}");
        }
        for (i, a) in args.iter().enumerate() {
            if matches!(a.as_str(), "--network" | "--ipc") {
                assert!(!matches!(args[i + 1].as_str(), "host" | "none"), "{a} {}", args[i + 1]);
            }
            assert!(!a.starts_with("container:") && !a.contains("docker.sock"), "{a}");
        }
        // No cap_add: nothing is added back.
        let plain = run_args(&BoxCfg { cap_add: vec![], ..sample_cfg() }, &n, "H", &Hosts::new());
        assert!(!plain.iter().any(|a| a == "--cap-add"));
        assert!(plain.windows(2).any(|w| w == ["--cap-drop", "ALL"]));
    }

    #[test]
    fn i1_a_hostile_script_is_one_argv_element_and_nothing_else_changes() {
        let n = names("m-1");
        let plain = exec_args(&n, "call-1", "/work", "echo hi");
        let hostile = [
            "'; docker ps; '",
            "--privileged",
            "$(docker run --privileged x)",
            "line one\nline two\n; docker rm -f everything",
            "`id`; -- --user 0 /bin/sh",
            "",
        ];
        for script in hostile {
            let a = exec_args(&n, "call-1", "/work", script);
            assert_eq!(a.len(), plain.len(), "{script:?} changed the number of arguments");
            assert_eq!(a.last().map(String::as_str), Some(script), "the script is the last argument, verbatim");
            assert_eq!(
                a[..a.len() - 1],
                plain[..plain.len() - 1],
                "{script:?} changed an argument that is not its own"
            );
        }
        let expected: Vec<String> = [
            "exec",
            "--user",
            "1000:1000",
            "--workdir",
            "/work",
            "--env",
            "HOME=/tmp",
            "--env",
            "TERM=dumb",
            "--env",
            "PYTHONSAFEPATH=1",
            "--env",
            "PYTHONDONTWRITEBYTECODE=1",
            "ferret-m-1",
            "/bin/bash",
            "-c",
            EXEC_WRAP,
            "_",
            "/tmp/.ferret-call-1.pid",
            "echo hi",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(plain, expected);
        // The call id cannot change the shape of the argument it ends up in.
        assert_eq!(pid_file("a/../b c;`x`"), "/tmp/.ferret-a____b_c__x_.pid");
        // The directory is relative to /work and never leaves it.
        assert_eq!(work_dir(None).unwrap(), "/work");
        assert_eq!(work_dir(Some("sub/dir")).unwrap(), "/work/sub/dir");
        assert_eq!(work_dir(Some("./a//b/")).unwrap(), "/work/a/b");
        assert!(work_dir(Some("../etc")).is_err());
        assert!(work_dir(Some("a/../../b")).is_err());
    }

    #[test]
    fn the_kill_tar_network_and_rm_argv_are_exactly_this() {
        let n = names("m-1");
        let kill = kill_args(&n, "/tmp/.ferret-c.pid", "TERM");
        assert_eq!(kill[..6], ["exec", "--user", "1000:1000", "ferret-m-1", "/bin/sh", "-c"]);
        assert!(kill[6].starts_with("kill -TERM "), "{}", kill[6]);
        assert_eq!(kill[7], "/tmp/.ferret-c.pid");
        assert_eq!(kill_args(&n, "/p", "KILL")[6], kill[6].replace("kill -TERM ", "kill -KILL "));
        assert_eq!(kill_args(&n, "/p", "x; rm")[6], kill[6], "the signal is one of two fixed words");
        assert_eq!(
            container_inspect_args(&n),
            ["inspect", "--type", "container", "--format", "{{json .}}", "ferret-m-1"]
        );
        assert_eq!(network_inspect_args(&n), ["network", "inspect", "--format", "{{json .}}", "ferret-m-1"]);
        assert_eq!(
            push_args(&n),
            [
                "exec",
                "--interactive",
                "--user",
                "1000:1000",
                "--env",
                "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                "ferret-m-1",
                "/usr/bin/tar",
                "--extract",
                "--file=-",
                "--directory=/work",
                "--no-same-owner"
            ]
        );
        assert_eq!(
            get_args(&n, "/work/out").unwrap(),
            [
                "exec",
                "--user",
                "1000:1000",
                "--env",
                "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                "ferret-m-1",
                "/usr/bin/tar",
                "--create",
                "--file=-",
                "--format=pax",
                "--directory=/work",
                "--",
                "out"
            ]
        );
        // The path parts are single elements, the last after `--`: nothing in them is an option.
        let hostile = get_args(&n, "/work/--checkpoint-action=exec=sh x/ --to-command=id").unwrap();
        assert_eq!(
            hostile[hostile.len() - 3..],
            ["--directory=/work/--checkpoint-action=exec=sh x", "--", " --to-command=id"]
        );
        let dash = get_args(&n, "/work/-rf/").unwrap();
        assert_eq!(dash[dash.len() - 3..], ["--directory=/work", "--", "-rf"]);
        let top = get_args(&n, "/work").unwrap();
        assert_eq!(top[top.len() - 3..], ["--directory=/", "--", "work"]);
        assert!(get_args(&n, "/").is_err() && get_args(&n, "rel").is_err());
        assert_eq!(rm_args(&n), ["rm", "--force", "--volumes", "ferret-m-1"]);
        assert_eq!(network_rm_args(&n), ["network", "rm", "ferret-m-1"]);
        assert_eq!(
            network_args(&n, "H"),
            [
                "network",
                "create",
                "--driver",
                "bridge",
                "--ipv6=false",
                "--opt",
                &format!("com.docker.network.bridge.name={}", n.iface),
                "--label",
                "ferret.home=H",
                "--label",
                "ferret.mission=m-1",
                "ferret-m-1"
            ]
        );
    }

    #[test]
    fn i4_the_plan_applies_exact_hosts_and_ips_under_the_policy() {
        let g = grants(&[
            "203.0.113.7",      // public IP literal, all ports
            "198.51.100.9:443", // public IP literal with a port
            "target.test:8080", // a name with a port
            "both.test",        // a name that resolves to a v4 and a v6 address
            "10.1.2.3",         // private literal: refused
            "internal.test",    // resolves to a private address: refused
            "*.wild.test",      // wildcard: not applied
            "*",                // wildcard: not applied
            "[2001:db8::1]:80", // IPv6 literal: skipped
            "gone.test",        // does not resolve
        ]);
        let res = resolved(&[
            ("target.test", &["203.0.113.50"]),
            ("both.test", &["203.0.113.60", "2001:db8::60"]),
            ("internal.test", &["10.9.9.9"]),
        ]);
        let plan = plan_egress(&g, &policy(&[], &[]), &res);
        let a = |ip: &str, port: Option<u16>| Allowed { ip: ip.parse().unwrap(), port };
        let want: BTreeSet<Allowed> = [
            a("203.0.113.7", None),
            a("198.51.100.9", Some(443)),
            a("203.0.113.50", Some(8080)),
            a("203.0.113.60", None),
        ]
        .into_iter()
        .collect();
        assert_eq!(plan.allowed, want);
        assert_eq!(plan.wildcards, ["*", "*.wild.test"]);
        let skipped = plan.skipped.join("\n");
        assert!(skipped.contains("10.1.2.3") && skipped.contains("refused by the network policy"), "{skipped}");
        assert!(skipped.contains("internal.test") && skipped.contains("10.9.9.9"), "{skipped}");
        assert!(skipped.contains("2001:db8::1") && skipped.contains("IPv6"), "{skipped}");
        assert!(skipped.contains("2001:db8::60") && skipped.contains("IPv6"), "{skipped}");
        assert!(skipped.contains("gone.test") && skipped.contains("did not resolve"), "{skipped}");
        // Only names are given to the container, with the addresses that passed.
        assert_eq!(plan.hosts.keys().map(String::as_str).collect::<Vec<_>>(), ["both.test", "target.test"]);
        assert_eq!(plan.hosts["both.test"].iter().map(ToString::to_string).collect::<Vec<_>>(), ["203.0.113.60"]);
        // The names to resolve: exact names only.
        assert_eq!(grant_names(&g), ["both.test", "gone.test", "internal.test", "target.test"]);
    }

    #[test]
    fn i4_private_addresses_need_allow_private_exactly_as_for_the_proxy() {
        let g = grants(&["10.1.2.3", "internal.test:22", "172.16.0.5"]);
        let res = resolved(&[("internal.test", &["10.9.9.9"])]);
        assert!(plan_egress(&g, &policy(&[], &[]), &res).allowed.is_empty());
        // A CIDR block allows the literal and (on its ports) the name's address.
        let plan = plan_egress(&g, &policy(&["10.0.0.0/8"], &[]), &res);
        let ips: Vec<String> = plan.allowed.iter().map(|a| format!("{}:{:?}", a.ip, a.port)).collect();
        assert_eq!(ips, ["10.1.2.3:None", "10.9.9.9:Some(22)"]);
        // A deny entry still wins over a grant, and one that names ports refuses a grant of all ports.
        let plan =
            plan_egress(&grants(&["203.0.113.7", "203.0.113.8:22"]), &policy(&[], &["203.0.113.7"]), &BTreeMap::new());
        assert_eq!(plan.allowed.iter().map(|a| a.ip.to_string()).collect::<Vec<_>>(), ["203.0.113.8"]);
        let plan = plan_egress(
            &grants(&["203.0.113.7", "203.0.113.7:80"]),
            &policy(&[], &["203.0.113.7:22"]),
            &BTreeMap::new(),
        );
        assert_eq!(
            plan.allowed.iter().map(|a| a.port).collect::<Vec<_>>(),
            [Some(80)],
            "all ports are refused when one is denied"
        );
    }

    #[test]
    fn i4_reference_hosts_cannot_be_granted_into_box_egress() {
        let g = grants(&[
            "docs.internal.test",
            "docs.internal.test:80",
            "api.ref.test",
            "api.ref.test:443",
            "api.ref.test:80",
            "203.0.113.44",
            "203.0.113.44:8443",
            "203.0.113.44:80",
            "ok.test",
        ]);
        let res = resolved(&[
            ("docs.internal.test", &["203.0.113.10"]),
            ("api.ref.test", &["203.0.113.20"]),
            ("ok.test", &["203.0.113.30"]),
        ]);
        let cfg = NetworkCfg {
            mode: NetworkMode::Open,
            reference_hosts: vec!["docs.internal.test".into(), "*.ref.test:443".into(), "203.0.113.44:8443".into()],
            ..NetworkCfg::default()
        };
        for pol in [Policy::new(&cfg).unwrap(), Policy::with_hosts(&cfg, &g).unwrap()] {
            let plan = plan_egress(&g, &pol, &res);
            let a = |ip: &str, port: Option<u16>| Allowed { ip: ip.parse().unwrap(), port };
            let want: BTreeSet<Allowed> =
                [a("203.0.113.20", Some(80)), a("203.0.113.30", None), a("203.0.113.44", Some(80))]
                    .into_iter()
                    .collect();
            assert_eq!(plan.allowed, want);
            assert_eq!(plan.hosts.keys().map(String::as_str).collect::<Vec<_>>(), ["api.ref.test", "ok.test"]);
            let skipped = plan.skipped.join("\n");
            for blocked in
                ["docs.internal.test", "api.ref.test:", "api.ref.test:443", "203.0.113.44:", "203.0.113.44:8443"]
            {
                assert!(skipped.contains(blocked), "expected {blocked} to be skipped:\n{skipped}");
            }
            assert!(skipped.contains("reference host requires the in-process GET client"), "{skipped}");
        }
    }

    #[test]
    fn i4_the_rules_text_and_the_helper_run_are_exactly_this() {
        let n = names("m-1");
        let allowed: BTreeSet<Allowed> = [
            Allowed { ip: "203.0.113.7".parse().unwrap(), port: None },
            Allowed { ip: "203.0.113.50".parse().unwrap(), port: Some(8080) },
        ]
        .into_iter()
        .collect();
        let c = &n.chain;
        assert_eq!(
            rules_text(&n, &allowed),
            format!(
                "*filter\n:{c} - [0:0]\n-F {c}\n\
                 -A {c} -d 203.0.113.7/32 -p tcp -j ACCEPT\n-A {c} -d 203.0.113.7/32 -p udp -j ACCEPT\n\
                 -A {c} -d 203.0.113.50/32 -p tcp -m tcp --dport 8080 -j ACCEPT\n\
                 -A {c} -d 203.0.113.50/32 -p udp -m udp --dport 8080 -j ACCEPT\n-A {c} -j DROP\nCOMMIT\n"
            )
        );
        // Nothing allowed: only the DROP.
        let none = rules_text(&n, &BTreeSet::new());
        assert!(none.ends_with(&format!("-A {c} -j DROP\nCOMMIT\n")) && !none.contains(" -d "), "{none}");
        let cfg = sample_cfg();
        let run = rules_args(&cfg, &n);
        assert_eq!(
            run[..run.len() - 3],
            [
                "run",
                "--rm",
                "--interactive",
                "--network",
                "host",
                "--cap-drop",
                "ALL",
                "--cap-add",
                "NET_ADMIN",
                "--security-opt",
                "no-new-privileges",
                "--read-only",
                "--entrypoint",
                "/bin/sh",
                &cfg.helper_image,
                "-c",
                RULES_APPLY
            ]
        );
        assert_eq!(run[run.len() - 3..], ["_".to_string(), n.chain.clone(), n.iface.clone()]);
        let rm = rules_remove_args(&cfg, &n);
        assert!(!rm.iter().any(|a| a == "--interactive") && rm.iter().any(|a| a == RULES_REMOVE));
        // The only mission-dependent words are derived from a hash.
        assert!(
            n.chain.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && n.iface.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        );
    }

    #[test]
    fn the_ssh_forward_argv_is_exactly_this() {
        let cfg = sample_cfg();
        let a = ssh_args(&cfg, Path::new("/h/keys/box.sock"));
        assert_eq!(
            a,
            [
                "-o",
                "BatchMode=yes",
                "-o",
                "ExitOnForwardFailure=yes",
                "-o",
                "ControlPath=none",
                "-o",
                "ForwardAgent=no",
                "-o",
                "ServerAliveInterval=15",
                "-N",
                "-L",
                "/h/keys/box.sock:/var/run/docker.sock",
                "--",
                "ferret-box"
            ]
        );
    }

    #[test]
    fn i1_the_socket_lives_under_keys_and_a_long_path_is_refused() {
        let cfg = sample_cfg();
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap().join(".ferret");
        let (search, _ssh) = fake_ssh_dir(dir.path());
        let host = DockerHost::new_in(&BoxCfg { docker_cli: "/bin/sh".into(), ..cfg.clone() }, &home, &search).unwrap();
        assert_eq!(host.socket(), home.join("keys/box.sock"));
        let (program, argv) = host.argv(&["ps".into()]);
        assert_eq!(program, "/bin/sh");
        assert_eq!(
            argv,
            ["--host".to_string(), format!("unix://{}", home.join("keys/box.sock").display()), "ps".to_string()]
        );
        let long = format!("/{}", "a".repeat(120));
        let err =
            DockerHost::new_in(&BoxCfg { docker_cli: "/bin/sh".into(), ..cfg.clone() }, Path::new(&long), &search)
                .err()
                .unwrap();
        assert!(err.contains("longer than"), "{err}");
        let err = DockerHost::new_in(&BoxCfg { docker_cli: "no-such-docker-cli".into(), ..cfg }, &home, &search)
            .err()
            .unwrap();
        assert!(err.contains("not found on the daemon's PATH"), "{err}");
    }

    /// A directory with an executable `ssh` in it (that does nothing), as a `PATH` value, and its path.
    fn fake_ssh_dir(base: &Path) -> (std::ffi::OsString, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let bin = base.canonicalize().unwrap().join("ssh-bin");
        std::fs::create_dir_all(&bin).unwrap();
        let ssh = bin.join("ssh");
        std::fs::write(&ssh, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
        (bin.into_os_string(), ssh)
    }

    fn source(g: &[&str]) -> EgressSource {
        let g = grants(g);
        Arc::new(move || Ok((g.clone(), policy(&[], &[]))))
    }

    fn subs(f: &FakeDocker) -> Vec<String> {
        f.calls().iter().filter_map(|c| c.get(2).cloned()).collect()
    }

    #[tokio::test]
    async fn a_box_is_created_lazily_with_its_rules_in_place_before_the_container() {
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let b = MissionBox::new(f.host(), "m-1", source(&["203.0.113.7", "*.wild.test"]));
        assert!(f.calls().is_empty(), "nothing is done before the first use");
        b.ready().await.unwrap();
        // inspect (is one there?) -> rm leftovers -> network -> rules (helper) -> container; no exec at all
        assert_eq!(subs(&f), ["inspect", "rm", "network", "run", "run"]);
        let runs = f.sub("run");
        assert!(
            runs[0].iter().any(|a| a == "--entrypoint") && runs[0].iter().any(|a| a == "/bin/sh"),
            "the helper comes first"
        );
        assert!(runs[1].iter().any(|a| a == "--name"), "then the container");
        let rules = std::fs::read_to_string(f.dir.join("rules.in")).unwrap();
        assert!(rules.contains("-d 203.0.113.7/32 -p tcp -j ACCEPT") && rules.contains("-j DROP"), "{rules}");
        assert!(!f.calls().iter().any(|c| c.iter().any(|a| a.contains("/etc/hosts"))), "no root writer remains");
        // A second call finds it running and does nothing more.
        let before = f.calls().len();
        b.ready().await.unwrap();
        assert_eq!(f.calls().len(), before + 1, "one inspect");
        // The wildcard is told once per session.
        let notice = b.take_notice("s-1").unwrap();
        assert!(notice.contains("*.wild.test") && notice.contains("request_scope"), "{notice}");
        assert!(b.take_notice("s-1").is_none());
        assert!(b.take_notice("s-2").is_some());
        // Every docker call went through the one socket, and none carries an agent word.
        for c in f.calls() {
            assert_eq!(&c[..2], ["--host".to_string(), format!("unix://{}", f.socket.display())]);
        }
    }

    /// Grants that can be changed while a box exists.
    fn live_source(g: &Arc<StdMutex<Vec<String>>>) -> EgressSource {
        let g = g.clone();
        Arc::new(move || Ok((g.lock().unwrap().clone(), policy(&["127.0.0.0/8"], &[]))))
    }

    #[tokio::test]
    async fn a_name_granted_after_creation_is_pending_until_reset_and_its_address_works_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let grants = Arc::new(StdMutex::new(vec!["203.0.113.7".to_string()]));
        let b = MissionBox::new(f.host(), "m-1", live_source(&grants));
        b.ready().await.unwrap();
        assert!(b.pending_hosts().await.is_empty());
        // A grant after creation: the rules follow at once, the name resolves only after a reset.
        // With a port: some ports of this machine's loopback are infrastructure (E1), so a name that resolves there
        // cannot be granted on every port.
        grants.lock().unwrap().push("localhost:8080".to_string());
        b.resync().await;
        let rules = std::fs::read_to_string(f.dir.join("rules.in")).unwrap();
        assert!(rules.contains("-d 127.0.0.1/32 -p tcp -m tcp --dport 8080 -j ACCEPT"), "{rules}");
        let pending = b.pending_hosts().await;
        assert_eq!(pending, [("localhost".to_string(), vec!["127.0.0.1".parse::<Ipv4Addr>().unwrap()])]);
        // A second resync does not change that.
        b.resync().await;
        assert_eq!(b.pending_hosts().await, pending);
        // The reset makes the container with every current name.
        b.reset().await.unwrap();
        assert!(b.pending_hosts().await.is_empty());
        let runs = f.sub("run");
        let container = runs.last().unwrap();
        assert!(container.windows(2).any(|w| w == ["--add-host", "localhost:127.0.0.1"]), "{container:?}");
        // No call is ever a root exec or touches /etc/hosts.
        for c in f.calls() {
            assert!(!c.iter().any(|a| a.contains("/etc/hosts")), "{c:?}");
            assert!(!(c.get(2).map(String::as_str) == Some("exec") && c.iter().any(|a| a == "0")), "{c:?}");
        }
        assert!(!subs(&f).iter().any(|s| s == "exec"));
    }

    #[test]
    fn a_hostile_grant_cannot_become_a_flag() {
        let n = names("m-1");
        let g = grants(&[
            "--privileged",
            "-v",
            "evil.test --privileged",
            "x.test:--cap-add=ALL",
            "a.test,--network=host",
            "ok.test",
        ]);
        let res = resolved(&[
            ("--privileged", &["203.0.113.1"]),
            ("-v", &["203.0.113.2"]),
            ("evil.test --privileged", &["203.0.113.3"]),
            ("x.test", &["203.0.113.4"]),
            ("ok.test", &["203.0.113.5"]),
        ]);
        let plan = plan_egress(&g, &policy(&[], &[]), &res);
        let plain = run_args(&sample_cfg(), &n, "H", &Hosts::new());
        let args = run_args(&sample_cfg(), &n, "H", &plan.hosts);
        let adds: Vec<&str> = args.windows(2).filter(|w| w[0] == "--add-host").map(|w| w[1].as_str()).collect();
        assert_eq!(adds, ["ok.test:203.0.113.5"], "only the valid name, as one `name:ip` value");
        assert_eq!(args.len(), plain.len() + 2, "nothing else was added: no flag came from a grant");
        // A hostile map that bypassed the plan is still filtered by the name check.
        let mut bad = Hosts::new();
        bad.entry("--privileged".into()).or_default().insert("203.0.113.1".parse().unwrap());
        bad.entry("a b".into()).or_default().insert("203.0.113.2".parse().unwrap());
        assert_eq!(run_args(&sample_cfg(), &n, "H", &bad), plain);
    }

    #[tokio::test]
    async fn a_failed_rules_install_leaves_no_container() {
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        std::fs::write(f.dir.join("rules.fail"), "").unwrap();
        let b = MissionBox::new(f.host(), "m-1", source(&["203.0.113.7"]));
        let err = b.ready().await.unwrap_err();
        assert!(err.contains("egress rules") && err.contains("iptables: failed"), "{err}");
        assert!(!f.running("ferret-m-1"), "the container is never started without its rules");
    }

    #[tokio::test]
    async fn reset_replaces_the_container_and_resync_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let b = MissionBox::new(f.host(), "m-1", source(&["203.0.113.7"]));
        b.ready().await.unwrap();
        let runs_before = f.sub("run").len();
        b.reset().await.unwrap();
        assert_eq!(f.sub("run").len(), runs_before + 2, "rules and container again");
        assert!(f.running("ferret-m-1"));
        // Resync applies the current grants to a box that exists.
        let helper_runs = f.sub("run").len();
        b.resync().await;
        assert_eq!(f.sub("run").len(), helper_runs + 1);
        // When the rules cannot be updated the box is removed rather than left with old rules.
        std::fs::write(f.dir.join("rules.fail"), "").unwrap();
        b.resync().await;
        assert!(!f.running("ferret-m-1"));
        // Resync of a box that does not exist does nothing.
        let n = f.calls().len();
        std::fs::remove_file(f.dir.join("rules.fail")).unwrap();
        b.resync().await;
        assert!(f.sub("run").iter().all(|r| r.iter().any(|a| a == "--entrypoint" || a == "--name")));
        assert!(f.calls().len() <= n + 2);
    }

    #[tokio::test]
    async fn reset_recreates_the_box_when_no_container_exists_yet() {
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let b = MissionBox::new(f.host(), "m-1", source(&["203.0.113.7"]));
        // Cold reset before any container exists ignores "No such container" and creates the box.
        b.reset().await.unwrap();
        assert!(f.running("ferret-m-1"));
        // External removal while `st.up == true` is also handled cleanly by reset.
        std::fs::remove_file(f.dir.join("ctr-ferret-m-1")).unwrap();
        std::fs::remove_file(f.dir.join("ctrjson-ferret-m-1")).unwrap();
        b.reset().await.unwrap();
        assert!(f.running("ferret-m-1"));
        // Real rm failures still surface.
        std::fs::write(f.dir.join("fail.rm"), "").unwrap();
        let err = b.reset().await.unwrap_err();
        assert!(err.contains("Removing the box failed") && err.contains("boom: rm failed"), "{err}");
    }

    #[tokio::test]
    async fn i5_teardown_removes_the_container_then_the_network_then_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let b = MissionBox::new(f.host(), "m-1", source(&[]));
        b.ready().await.unwrap();
        let mark = f.calls().len();
        b.teardown().await;
        let after: Vec<Vec<String>> = f.calls()[mark..].iter().map(|c| c[2..].to_vec()).collect();
        assert_eq!(after[0], rm_args(b.names()));
        assert_eq!(after[1], network_rm_args(b.names()));
        assert_eq!(after[2], rules_remove_args(&f.cfg(), b.names()));
        assert_eq!(after.len(), 3);
        assert!(!f.running("ferret-m-1"));
        // A container that cannot be removed keeps its chain.
        let b2 = MissionBox::new(f.host(), "m-2", source(&[]));
        b2.ready().await.unwrap();
        std::fs::write(f.dir.join("fail.rm"), "").unwrap();
        let mark = f.calls().len();
        b2.teardown().await;
        let after: Vec<String> = f.calls()[mark..].iter().map(|c| c[2].clone()).collect();
        assert_eq!(after, ["rm"], "the network and chain stay while the container is there");
    }

    #[tokio::test]
    async fn i5_reconcile_removes_boxes_of_missions_that_are_not_running() {
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let host = f.host();
        for m in ["m-live", "m-dead", "m-orphan-net"] {
            std::fs::write(f.dir.join(format!("ctr-{}", names(m).container)), "").unwrap();
        }
        std::fs::write(f.dir.join("ps.txt"), "m-live\nm-dead\nm-bad; x\n").unwrap();
        std::fs::write(f.dir.join("net.txt"), "m-live\nm-dead\nm-orphan-net\n").unwrap();
        let cleaned = reconcile(&host, &|m| m == "m-live").await;
        assert_eq!(cleaned, ["m-dead", "m-orphan-net"]);
        assert!(f.running("ferret-m-live"), "a running mission keeps its box");
        assert!(!f.running("ferret-m-dead") && !f.running("ferret-m-orphan-net"));
        // The lists are asked for this ferret home only.
        let listing = f.sub("ps");
        assert!(listing[0].iter().any(|a| a == &format!("label=ferret.home={}", host.home_hash())), "{listing:?}");
        // A chain was removed for each cleaned mission.
        let helper = f.sub("run");
        assert_eq!(helper.len(), 2);
        assert!(helper.iter().all(|r| !r.iter().any(|a| a == "--interactive")));
    }

    #[tokio::test]
    async fn the_ssh_forward_is_started_lazily_replaced_after_an_exit_and_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("keys")).unwrap();
        // A fake ssh: records its argv, makes the socket file, and exits on the first run only.
        let ssh = root.join("ssh");
        let script = format!(
            "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done >> '{r}/ssh.log'\necho -- >> '{r}/ssh.log'\n\
             sock=''; prev=''; for a in \"$@\"; do [ \"$prev\" = '-L' ] && sock=\"${{a%%:*}}\"; prev=\"$a\"; done\n\
             : > \"$sock\"\nn=$(wc -l < '{r}/starts' 2>/dev/null || echo 0); echo x >> '{r}/starts'\n\
             if [ \"$n\" -lt 1 ]; then echo 'first run dies' >&2; exit 3; fi\nexec sleep 300\n",
            r = root.display()
        );
        std::fs::write(&ssh, script).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let cfg = BoxCfg { docker_cli: "/bin/sh".into(), ..sample_cfg() };
        let host = DockerHost::new_in(&cfg, &root, root.as_os_str()).unwrap();
        assert_eq!(host.ssh_program(), ssh.display().to_string(), "ssh is resolved to an absolute path at start");
        assert!(std::fs::read_to_string(root.join("ssh.log")).is_err(), "nothing runs before the first use");
        // A stale socket from an earlier daemon is removed before ssh starts (the fake recreates it).
        std::fs::write(root.join("keys/box.sock"), "stale").unwrap();
        host.ensure_forward().await.unwrap();
        // The first run exits at once; the supervisor starts it again after a backoff.
        let mut starts = 0;
        for _ in 0..80 {
            starts = std::fs::read_to_string(root.join("starts")).map(|s| s.lines().count()).unwrap_or(0);
            if starts >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(starts >= 2, "restarted after an exit: {starts}");
        let log = std::fs::read_to_string(root.join("ssh.log")).unwrap();
        let want = ssh_args(&cfg, host.socket());
        let got: Vec<&str> = log.lines().take(want.len()).collect();
        assert_eq!(got, want.iter().map(String::as_str).collect::<Vec<_>>());
        host.shutdown().await;
        assert!(!host.socket().exists(), "the socket is removed at shutdown");
    }

    // ---- a command in the box, through the job machinery ----------------------------------------

    use crate::bash::run_launched;
    use crate::testutil::env_with;
    use ferret_core::config::{SandboxCfg, SandboxMode, ToolsCfg};
    use ferret_core::event::{ToolStatus, META_JOB};
    use serde_json::{json, Map, Value};

    fn args(v: Value) -> Map<String, Value> {
        v.as_object().cloned().unwrap_or_default()
    }

    fn pid_alive(pid: i32) -> bool {
        // SAFETY: signal 0 only tests for existence.
        unsafe { libc::kill(pid, 0) == 0 }
    }

    async fn read_pid(path: &str) -> i32 {
        for _ in 0..200 {
            if let Some(p) = std::fs::read_to_string(path).ok().and_then(|t| t.trim().parse().ok()) {
                return p;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("no pid in {path}");
    }

    async fn gone(pid: i32) -> bool {
        for _ in 0..100 {
            if !pid_alive(pid) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }

    #[tokio::test]
    async fn a_box_command_runs_as_a_job_and_the_script_arrives_verbatim() {
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let b = MissionBox::new(f.host(), "m-1", source(&[]));
        b.ready().await.unwrap();
        let e = env_with(ToolsCfg::default(), SandboxCfg { mode: SandboxMode::None, ..SandboxCfg::default() });
        let script = "echo \"hello $((1+2))\"; echo '; docker ps; '; echo --privileged";
        let launch = b.launch("call-run", None, script).unwrap();
        let out = run_launched(&e.ctx, &args(json!({"command": script})), &launch).await;
        assert_eq!(out.status, ToolStatus::Ok, "{out:?}");
        assert_eq!(out.outcome, "exit 0");
        let body = match &out.body {
            crate::Body::Raw(b) => String::from_utf8_lossy(b).to_string(),
            other => panic!("{other:?}"),
        };
        assert_eq!(body, "hello 3\n; docker ps; \n--privileged\n");
        // The docker call the daemon made for it has the script as its last argument, and no other call has it.
        let exec = f.sub("exec").into_iter().find(|c| c.last().is_some_and(|l| l == script)).expect("the exec call");
        assert_eq!(
            exec[..exec.len() - 1],
            exec_args(b.names(), "call-run", "/work", script)
                [..exec_args(b.names(), "call-run", "/work", script).len() - 1]
        );
        assert_eq!(f.calls().iter().filter(|c| c.iter().any(|a| a == script)).count(), 1);
        // The exit status of the command in the box is the job's.
        let launch = b.launch("call-exit", None, "exit 7").unwrap();
        let out = run_launched(&e.ctx, &args(json!({"command": "exit 7"})), &launch).await;
        assert_eq!((out.status, out.outcome.as_str()), (ToolStatus::Error, "exit 7"));
    }

    #[tokio::test]
    async fn killing_a_box_job_stops_the_command_in_the_container_term_then_kill() {
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let b = MissionBox::new(f.host(), "m-1", source(&[]));
        b.ready().await.unwrap();
        let e = env_with(
            ToolsCfg { kill_grace_s: 1, ..ToolsCfg::default() },
            SandboxCfg { mode: SandboxMode::None, ..SandboxCfg::default() },
        );
        let tag = std::process::id();
        for (call, script, expect_sigs) in [
            (format!("killtest-term-{tag}"), "sleep 300 & wait", vec!["TERM"]),
            (format!("killtest-kill-{tag}"), "trap '' TERM; (trap '' TERM; sleep 300) & wait", vec!["TERM", "KILL"]),
        ] {
            let call = call.as_str();
            let _ = std::fs::remove_file(pid_file(call));
            let launch = b.launch(call, None, script).unwrap();
            let started = run_launched(&e.ctx, &args(json!({"command": script, "background": true})), &launch).await;
            let job = started.meta.get(META_JOB).and_then(Value::as_str).unwrap().to_string();
            let pgid = read_pid(&pid_file(call)).await;
            assert!(pid_alive(pgid), "the command runs in the container (the fake)");
            let killed = crate::Tool::run(&crate::bash::JobKill, &e.ctx, &args(json!({"job": job}))).await;
            assert!(killed.outcome.contains("killed") || killed.outcome.contains("stopped"), "{killed:?}");
            assert!(gone(pgid).await, "{call}: the process group in the container is gone");
            // Which signals reached the container, in order.
            let sigs: Vec<String> = f
                .sub("exec")
                .into_iter()
                .filter(|c| c.iter().any(|a| a == &pid_file(call)) && c.iter().any(|a| a.starts_with("kill -")))
                .map(|c| {
                    c.iter()
                        .find(|a| a.starts_with("kill -"))
                        .map(|a| a[6..].split(' ').next().unwrap_or("").to_string())
                        .unwrap_or_default()
                })
                .collect();
            let mut seen = sigs.clone();
            seen.dedup();
            assert_eq!(seen, expect_sigs, "{call}: {sigs:?}");
        }
    }

    #[tokio::test]
    async fn a_foreground_command_that_takes_a_while_keeps_its_output_and_exit_status() {
        // Under `docker exec` the command leads its process group, so `setsid` forks; without `-w` the call
        // would end at once with status 0 and no output while the command ran on in the container.
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let b = MissionBox::new(f.host(), "m-1", source(&[]));
        b.ready().await.unwrap();
        let e = env_with(ToolsCfg::default(), SandboxCfg { mode: SandboxMode::None, ..SandboxCfg::default() });
        let script = "sleep 1; echo late; exit 3";
        let launch = b.launch("call-late", None, script).unwrap();
        let out = run_launched(&e.ctx, &args(json!({"command": script})), &launch).await;
        assert_eq!((out.status, out.outcome.as_str()), (ToolStatus::Error, "exit 3"), "{out:?}");
        let body = match &out.body {
            crate::Body::Raw(b) => String::from_utf8_lossy(b).to_string(),
            other => panic!("{other:?}"),
        };
        assert_eq!(body, "late\n");
    }

    #[tokio::test]
    async fn a_timeout_in_the_foreground_stops_the_command_in_the_container() {
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let b = MissionBox::new(f.host(), "m-1", source(&[]));
        b.ready().await.unwrap();
        let e = env_with(
            ToolsCfg { kill_grace_s: 1, ..ToolsCfg::default() },
            SandboxCfg { mode: SandboxMode::None, ..SandboxCfg::default() },
        );
        let script = "sleep 300";
        let call = format!("timeout-test-{}", std::process::id());
        let _ = std::fs::remove_file(pid_file(&call));
        let launch = b.launch(&call, None, script).unwrap();
        let out = run_launched(&e.ctx, &args(json!({"command": script, "timeout_s": 1})), &launch).await;
        assert_eq!(out.status, ToolStatus::Timeout, "{out:?}");
        let pgid = read_pid(&pid_file(&call)).await;
        assert!(gone(pgid).await, "the command in the container was stopped with the call");
    }

    // ---- R1 to R5, R9: the lifecycle lock, the static chain, the checks, the environment ----------

    /// What one logged docker call was: `apply`, `check` or `remove` for the helper, `container` for the
    /// box's own `docker run`, otherwise the subcommand.
    fn kind(call: &[String]) -> String {
        if let Some(script) = call.iter().find(|a| a.starts_with(": ferret-rules-")) {
            return script.trim_start_matches(": ferret-rules-").split(';').next().unwrap_or_default().to_string();
        }
        match call.get(2).map(String::as_str) {
            Some("run") => "container".to_string(),
            other => other.unwrap_or_default().to_string(),
        }
    }

    fn kinds_since(f: &FakeDocker, mark: usize) -> Vec<String> {
        f.calls()[mark..].iter().map(|c| kind(c)).collect()
    }

    fn net_ops(f: &FakeDocker) -> Vec<String> {
        f.calls()
            .iter()
            .filter(|c| c.get(2).is_some_and(|s| s == "network"))
            .filter_map(|c| c.get(3).cloned())
            .collect()
    }

    #[tokio::test]
    async fn r1_a_teardown_racing_a_recreate_never_runs_the_container_without_its_chain() {
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let host = f.host();
        let old = MissionBox::new(host.clone(), "m-1", source(&["203.0.113.7"]));
        old.ready().await.unwrap();
        let chain_file = f.dir.join(format!("chain-{}", old.names().chain));
        assert!(chain_file.exists());
        // Removing the chain takes a second on the Docker host.
        std::fs::write(f.dir.join("slow.remove"), "").unwrap();
        let mark = f.calls().len();
        let teardown = tokio::spawn({
            let old = old.clone();
            async move { old.teardown().await }
        });
        for _ in 0..300 {
            if !f.running("ferret-m-1") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!f.running("ferret-m-1"), "the teardown has removed the container and is on its way to the chain");
        // Another handle for the same mission (the runtime makes one after a stop) wants the box now.
        let fresh = MissionBox::new(host.clone(), "m-1", source(&["203.0.113.7"]));
        fresh.ready().await.unwrap();
        teardown.await.unwrap();
        assert!(f.running("ferret-m-1"), "the box that was asked for is there");
        assert!(chain_file.exists(), "and its chain is: the teardown's late removal did not take it away");
        assert!(!f.dir.join("violations").exists(), "the container never started without its chain");
        let kinds = kinds_since(&f, mark);
        let at = |k: &str| kinds.iter().position(|x| x == k).unwrap_or(usize::MAX);
        assert!(at("remove") < at("apply") && at("apply") < at("container"), "{kinds:?}");
    }

    #[tokio::test]
    async fn r1_reconcile_and_teardown_by_name_take_the_missions_lock_too() {
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let host = f.host();
        let b = MissionBox::new(host.clone(), "m-1", source(&[]));
        b.ready().await.unwrap();
        std::fs::write(f.dir.join("ps.txt"), "m-1\n").unwrap();
        // While the mission's lock is held (here by a stand-in for a creation), neither one gets to touch it.
        let lock = host.mission_lock(&b.names().short);
        let guard = lock.lock().await;
        let by_name = tokio::spawn({
            let host = host.clone();
            async move { teardown_mission(&host, "m-1").await }
        });
        let swept = tokio::spawn({
            let host = host.clone();
            async move { reconcile(&host, &|_| false).await }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(f.running("ferret-m-1"), "nothing was removed while the lock was held");
        assert!(!by_name.is_finished() && !swept.is_finished());
        drop(guard);
        by_name.await.unwrap();
        let cleaned = swept.await.unwrap();
        assert!(!f.running("ferret-m-1"));
        // The sweep asked the keep rule only after it had the lock, and a mission it keeps is left alone.
        assert_eq!(cleaned, ["m-1"]);
        let b2 = MissionBox::new(host.clone(), "m-1", source(&[]));
        b2.ready().await.unwrap();
        assert!(reconcile(&host, &|m| m == "m-1").await.is_empty());
        assert!(f.running("ferret-m-1"));
    }

    #[tokio::test]
    async fn r1_the_chain_stays_until_the_container_and_the_network_are_gone() {
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let host = f.host();
        let b = MissionBox::new(host.clone(), "m-1", source(&[]));
        b.ready().await.unwrap();
        let chain_file = f.dir.join(format!("chain-{}", b.names().chain));
        // The network cannot be removed: the container is gone but the chain stays, with its jump.
        std::fs::write(f.dir.join("netrm.fail"), "").unwrap();
        let mark = f.calls().len();
        b.teardown().await;
        assert_eq!(kinds_since(&f, mark), ["rm", "network"], "no helper run that removes the chain");
        assert!(chain_file.exists() && !f.running("ferret-m-1"));
        // The network is gone by the time the next try is made ("not found" counts as gone): now the chain goes.
        std::fs::remove_file(f.dir.join("netrm.fail")).unwrap();
        std::fs::remove_file(f.dir.join("net-ferret-m-1")).unwrap();
        let mark = f.calls().len();
        teardown_mission(&host, "m-1").await;
        assert_eq!(kinds_since(&f, mark), ["rm", "network", "remove"]);
        assert!(!chain_file.exists());
    }

    /// Stands in for `iptables`, `ip6tables` and `iptables-restore`: rules and chains are lines in files.
    const IPTABLES_STUB: &str = r##"#!/bin/sh
S="@S@"
T=$(basename "$0")
if [ "$T" = iptables-restore ]; then
  while IFS= read -r line; do
    case "$line" in
      :*) c=${line#:}; c=${c%% *}
          # --noflush: a declared chain that exists is kept as it is (only an explicit -F empties it).
          grep -qxF "$c" "$S/iptables.chains" || echo "$c" >> "$S/iptables.chains";;
      -F*) set -- $line; c=$2; grep -v "^$c|" "$S/iptables.rules" > "$S/t"; mv "$S/t" "$S/iptables.rules";;
      -A*) set -- $line; shift; c=$1; shift; echo "$c|$*" >> "$S/iptables.rules";;
    esac
  done
  exit 0
fi
F="$S/$T.rules"; C="$S/$T.chains"
[ "$1" = "-w" ] && shift 2
op=$1; c=$2; shift 2
has() { grep -qxF "$1" "$C"; }
case "$op" in
  -N) has "$c" && exit 1; echo "$c" >> "$C"; exit 0;;
  -C) grep -qxF "$c|$*" "$F"; exit $?;;
  -A) has "$c" || exit 1; echo "$c|$*" >> "$F"; exit 0;;
  -I) case "$1" in [0-9]*) shift;; esac; has "$c" || exit 1; { echo "$c|$*"; cat "$F"; } > "$S/t"; mv "$S/t" "$F"; exit 0;;
  -D) grep -qxF "$c|$*" "$F" || exit 1; grep -vxF "$c|$*" "$F" > "$S/t"; mv "$S/t" "$F"; exit 0;;
  -S) has "$c" || exit 1; grep "^$c|" "$F" | while IFS= read -r l; do printf '%s\n' "-A $c ${l#*|}"; done; exit 0;;
  -F) has "$c" || exit 1; grep -v "^$c|" "$F" > "$S/t"; mv "$S/t" "$F"; exit 0;;
  -X) has "$c" || exit 1; grep -q "^$c|" "$F" && exit 1; grep -vxF "$c" "$C" > "$S/t"; mv "$S/t" "$C"; exit 0;;
esac
exit 2
"##;

    struct Tables {
        dir: PathBuf,
        _keep: tempfile::TempDir,
    }

    impl Tables {
        fn new() -> Tables {
            use std::os::unix::fs::PermissionsExt;
            let keep = tempfile::tempdir().unwrap();
            let dir = keep.path().canonicalize().unwrap();
            for name in ["iptables", "ip6tables", "iptables-restore"] {
                let path = dir.join(name);
                std::fs::write(&path, IPTABLES_STUB.replace("@S@", &dir.display().to_string())).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            std::fs::write(dir.join("iptables.chains"), "DOCKER-USER\nINPUT\nFORWARD\n").unwrap();
            std::fs::write(dir.join("ip6tables.chains"), "INPUT\nFORWARD\n").unwrap();
            std::fs::write(dir.join("iptables.rules"), "").unwrap();
            std::fs::write(dir.join("ip6tables.rules"), "").unwrap();
            Tables { dir, _keep: keep }
        }

        /// Run one of the helper's scripts the way the helper container does, with the stub tools.
        fn run(&self, script: &str, n: &Names, stdin: &str) -> bool {
            self.run_with_extra(script, n, &[], stdin)
        }

        fn run_with_extra(&self, script: &str, n: &Names, extra: &[&str], stdin: &str) -> bool {
            use std::io::Write;
            let mut cmd = std::process::Command::new("/bin/sh");
            cmd.arg("-c").arg(script).arg("_").arg(&n.chain).arg(&n.iface);
            for e in extra {
                cmd.arg(e);
            }
            let mut child = cmd
                .env_clear()
                .env("PATH", format!("{}:/usr/bin:/bin", self.dir.display()))
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
            child.wait().unwrap().success()
        }

        /// The rules of one chain of one table, top first.
        fn chain(&self, table: &str, chain: &str) -> Vec<String> {
            let text = std::fs::read_to_string(self.dir.join(format!("{table}.rules"))).unwrap();
            let prefix = format!("{chain}|");
            text.lines().filter_map(|l| l.strip_prefix(&prefix)).map(str::to_string).collect()
        }
    }

    #[test]
    fn r1_r2_the_scripts_keep_ferret_all_with_its_final_drop_and_drop_ipv6() {
        let t = Tables::new();
        let (m1, m2) = (names("m-1"), names("m-2"));
        let allowed: BTreeSet<Allowed> =
            [Allowed { ip: "203.0.113.7".parse().unwrap(), port: None }].into_iter().collect();
        let to_all = |n: &Names| format!("-i {} -j {}", n.iface, n.chain);
        // One mission: its chain, its jump above FERRET-ALL's DROP, DOCKER-USER -> FERRET-ALL,
        // unconditional INPUT -i fb-+ -j DROP, and static IPv6 catch-all FERRET-ALL6 + per-iface drops.
        assert!(t.run(RULES_APPLY, &m1, &rules_text(&m1, &allowed)));
        assert_eq!(t.chain("iptables", ALL_CHAIN), [to_all(&m1), "-j DROP".to_string()]);
        assert_eq!(t.chain("iptables", "DOCKER-USER"), ["-i fb-+ -j FERRET-ALL"]);
        assert_eq!(t.chain("iptables", "INPUT"), ["-i fb-+ -j DROP"]);
        let own = t.chain("iptables", &m1.chain);
        assert!(!own.iter().any(|l| l.contains("ESTABLISHED") || l.contains("conntrack")), "{own:?}");
        assert!(own.first().unwrap().contains("-d 203.0.113.7/32") && own.last().unwrap() == "-j DROP", "{own:?}");
        assert!(own.iter().any(|l| l.contains("-d 203.0.113.7/32 -p tcp -j ACCEPT")), "{own:?}");
        assert_eq!(t.chain("ip6tables", ALL_CHAIN6), ["-j DROP"]);
        for c in ["INPUT", "FORWARD"] {
            assert_eq!(
                t.chain("ip6tables", c),
                [format!("-i {} -j DROP", m1.iface), "-i fb-+ -j FERRET-ALL6".to_string()],
                "{c}"
            );
        }
        // Legacy INPUT -> FERRET-ALL jump is detected by RULES_CHECK and stripped by RULES_APPLY.
        {
            let p = t.dir.join("iptables.rules");
            let cur = std::fs::read_to_string(&p).unwrap();
            std::fs::write(&p, format!("INPUT|-i fb-+ -j FERRET-ALL\n{cur}")).unwrap();
            assert!(!t.run(RULES_CHECK, &m1, ""), "legacy INPUT -> FERRET-ALL jump must fail check");
            assert!(t.run(RULES_APPLY, &m1, &rules_text(&m1, &allowed)));
            assert_eq!(t.chain("iptables", "INPUT"), ["-i fb-+ -j DROP"]);
            assert!(t.run(RULES_CHECK, &m1, ""));
        }
        // Again: nothing doubles. A second mission goes above the DROP, not below it.
        assert!(t.run(RULES_APPLY, &m1, &rules_text(&m1, &allowed)));
        assert_eq!(t.chain("iptables", ALL_CHAIN), [to_all(&m1), "-j DROP".to_string()]);
        assert_eq!(t.chain("iptables", "DOCKER-USER").len(), 1);
        assert!(t.run(RULES_APPLY, &m2, &rules_text(&m2, &BTreeSet::new())));
        assert_eq!(t.chain("iptables", ALL_CHAIN), [to_all(&m2), to_all(&m1), "-j DROP".to_string()]);
        assert_eq!(t.chain("iptables", "INPUT"), ["-i fb-+ -j DROP"]);
        assert_eq!(t.chain("ip6tables", "FORWARD").len(), 3);
        // The check passes while everything is there, and fails when an IPv6 drop or FERRET-ALL6 jump is gone.
        assert!(t.run(RULES_CHECK, &m1, ""));
        let rules = std::fs::read_to_string(t.dir.join("ip6tables.rules")).unwrap();
        let without = rules.lines().filter(|l| *l != format!("FORWARD|-i {} -j DROP", m1.iface)).collect::<Vec<_>>();
        std::fs::write(t.dir.join("ip6tables.rules"), without.join("\n") + "\n").unwrap();
        assert!(!t.run(RULES_CHECK, &m1, ""), "an IPv6 drop is missing");
        assert!(t.run(RULES_APPLY, &m1, &rules_text(&m1, &allowed)) && t.run(RULES_CHECK, &m1, ""));
        // Removing one mission removes its own jump, chain and per-iface IPv6 drops, and nothing static.
        assert!(t.run(RULES_REMOVE, &m1, ""));
        assert_eq!(t.chain("iptables", ALL_CHAIN), [to_all(&m2), "-j DROP".to_string()]);
        assert!(t.chain("iptables", &m1.chain).is_empty());
        assert!(!std::fs::read_to_string(t.dir.join("iptables.chains")).unwrap().contains(&m1.chain));
        assert_eq!(
            t.chain("ip6tables", "INPUT"),
            [format!("-i {} -j DROP", m2.iface), "-i fb-+ -j FERRET-ALL6".to_string()]
        );
        assert_eq!(t.chain("iptables", "DOCKER-USER"), ["-i fb-+ -j FERRET-ALL"], "the static jumps stay");
        assert!(!t.run(RULES_CHECK, &m1, ""));
        // The last mission leaves FERRET-ALL, INPUT DROP, and FERRET-ALL6 intact: any orphan fb-+ bridge is dropped.
        assert!(t.run(RULES_REMOVE, &m2, ""));
        assert_eq!(t.chain("iptables", ALL_CHAIN), ["-j DROP"]);
        assert_eq!(t.chain("iptables", "INPUT"), ["-i fb-+ -j DROP"]);
        assert_eq!(t.chain("ip6tables", ALL_CHAIN6), ["-j DROP"]);
        assert_eq!(t.chain("ip6tables", "INPUT"), ["-i fb-+ -j FERRET-ALL6"]);
        assert_eq!(t.chain("ip6tables", "FORWARD"), ["-i fb-+ -j FERRET-ALL6"]);
        // The scripts never flush or delete the static chains or their final DROPs.
        for script in [RULES_APPLY, RULES_REMOVE] {
            assert!(
                !script.contains("-F FERRET-ALL")
                    && !script.contains("-X FERRET-ALL")
                    && !script.contains("-D FERRET-ALL -j")
                    && !script.contains("-F FERRET-ALL6")
                    && !script.contains("-X FERRET-ALL6")
                    && !script.contains("-D FERRET-ALL6 -j")
                    && !script.contains("-D INPUT -i 'fb-+' -j DROP")
            );
        }
    }

    #[test]
    fn m1_a_revoked_destination_is_gone_from_the_chain_and_its_open_flows_are_cut() {
        let t = Tables::new();
        let m = names("m-1");
        let both: BTreeSet<Allowed> = [
            Allowed { ip: "203.0.113.7".parse().unwrap(), port: None },
            Allowed { ip: "203.0.113.9".parse().unwrap(), port: None },
        ]
        .into_iter()
        .collect();
        let only: BTreeSet<Allowed> =
            [Allowed { ip: "203.0.113.7".parse().unwrap(), port: None }].into_iter().collect();
        // The text itself: an explicit flush after the declaration, and no rule for established traffic.
        let text = rules_text(&m, &both);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[..3], ["*filter".to_string(), format!(":{} - [0:0]", m.chain), format!("-F {}", m.chain)]);
        assert!(!text.contains("ESTABLISHED") && !text.contains("conntrack"), "{text}");
        // Applied twice with a grant revoked in between (the stub does not flush a declared chain by itself):
        // the revoked address no longer has a rule, so nothing of its open flows is accepted.
        assert!(t.run(RULES_APPLY, &m, &text));
        assert!(t.chain("iptables", &m.chain).iter().any(|l| l.contains("203.0.113.9/32")));
        assert!(t.run(RULES_APPLY, &m, &rules_text(&m, &only)));
        let own = t.chain("iptables", &m.chain);
        assert!(!own.iter().any(|l| l.contains("203.0.113.9")), "{own:?}");
        assert!(own.iter().any(|l| l.contains("203.0.113.7/32")) && own.last().unwrap() == "-j DROP", "{own:?}");
        assert!(!own.iter().any(|l| l.contains("ESTABLISHED")), "{own:?}");
    }

    const COUNTERS: &str = "Chain FERRET-abc (1 references)\n    pkts      bytes target     prot opt in     out     source               destination\n       3      180 ACCEPT     tcp  --  *      *       0.0.0.0/0            203.0.113.7          tcp dpt:443\n       0        0 ACCEPT     udp  --  *      *       0.0.0.0/0            203.0.113.7          udp dpt:443\n      12      720 DROP       all  --  *      *       0.0.0.0/0            0.0.0.0/0           \n";

    #[test]
    fn counters_are_parsed_from_the_listing_and_read_as_deltas() {
        let now = parse_counters(COUNTERS);
        assert_eq!(now.len(), 3, "{now:?}");
        assert_eq!(
            now[0],
            RuleCount { rule: "ACCEPT tcp 203.0.113.7 tcp dpt:443".into(), packets: 3, bytes: 180, drop: false }
        );
        assert_eq!(now[2], RuleCount { rule: "DROP all 0.0.0.0/0".into(), packets: 12, bytes: 720, drop: true });
        // Protocols written as numbers (iptables-nft) read as names; junk lines and a missing header read as nothing.
        let numeric =
            COUNTERS.replace(" tcp  --", " 6    --").replace(" udp  --", " 17   --").replace(" all  --", " 0    --");
        assert_eq!(parse_counters(&numeric), now);
        assert!(parse_counters("iptables: No chain/target/match by that name.\n3 180 ACCEPT tcp -- * * a b").is_empty());
        assert!(parse_counters("").is_empty());
        // First reading: everything counted so far (a rule that counted nothing is left out). Unchanged: nothing. Growth: the difference. A reset: from zero.
        let mut prev = BTreeMap::new();
        assert_eq!(counter_deltas(&mut prev, &now).len(), 2, "the rule that counted nothing is not a delta");
        assert!(counter_deltas(&mut prev, &now).is_empty());
        let mut grown = now.clone();
        grown[2].packets = 20;
        grown[2].bytes = 1200;
        let d = counter_deltas(&mut prev, &grown);
        assert_eq!(d, vec![RuleCount { rule: "DROP all 0.0.0.0/0".into(), packets: 8, bytes: 480, drop: true }]);
        let mut reset = now.clone();
        reset[0].packets = 1;
        reset[0].bytes = 60;
        let d = counter_deltas(&mut prev, &reset);
        assert!(d.iter().any(|r| r.rule.starts_with("ACCEPT tcp") && r.packets == 1 && r.bytes == 60), "{d:?}");
        // The helper's argv is fixed: the chain is an argument of a fixed script, never text in it.
        let cfg = FakeDocker::new(tempfile::tempdir().unwrap().path()).cfg();
        let args = rules_counters_args(&cfg, &names("m-1"));
        assert!(args.iter().any(|a| a.starts_with(": ferret-rules-counters;")), "{args:?}");
        assert_eq!(args[args.len() - 2], names("m-1").chain);
    }

    #[tokio::test]
    async fn the_counters_of_a_running_box_are_polled_as_deltas_and_survive_an_install() {
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let host = f.host();
        let b = MissionBox::new(host.clone(), "m-1", source(&["203.0.113.7"]));
        // No box yet: nothing to poll, and no docker call made.
        let mark = f.calls().len();
        assert_eq!(b.poll_counters().await.unwrap(), None);
        assert_eq!(f.calls().len(), mark);
        b.ready().await.unwrap();
        let counters = f.dir.join(format!("counters-{}", b.names().chain));
        let tcp = "ACCEPT tcp 203.0.113.7 tcp dpt:443";
        std::fs::write(&counters, COUNTERS).unwrap();
        let first = b.poll_counters().await.unwrap().unwrap();
        assert_eq!(first.len(), 2, "{first:?}");
        assert!(b.poll_counters().await.unwrap().unwrap().is_empty(), "nothing moved");
        // Growth since the last poll, then an install (a grant changed) that resets the chain's counters: what
        // the old chain counted after the last poll is banked and reported with what the new chain counts.
        std::fs::write(&counters, COUNTERS.replace("       3      180", "       9      540")).unwrap();
        b.resync().await;
        std::fs::write(&counters, COUNTERS.replace("       3      180", "       2      120")).unwrap();
        let after = b.poll_counters().await.unwrap().unwrap();
        let tcp_row = after.iter().find(|r| r.rule == tcp).unwrap_or_else(|| panic!("{after:?}"));
        assert_eq!((tcp_row.packets, tcp_row.bytes), (6 + 2, 360 + 120), "{after:?}");
        assert!(after.iter().all(|r| r.rule == tcp || r.drop || r.packets > 0), "{after:?}");
        // A chain that is gone is an error with a sentence, not an empty answer.
        std::fs::remove_file(f.dir.join(format!("chain-{}", b.names().chain))).unwrap();
        let err = b.poll_counters().await.unwrap_err();
        assert!(err.contains("rule counters") && err.contains("No chain"), "{err}");
        // A torn-down box has nothing to poll.
        b.teardown().await;
        assert_eq!(b.poll_counters().await.unwrap(), None);
    }

    #[tokio::test]
    async fn counters_survive_two_installs_between_polls_and_a_poll_waits_for_an_install() {
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let b = MissionBox::new(f.host(), "m-1", source(&["203.0.113.7"]));
        b.ready().await.unwrap();
        let counters = f.dir.join(format!("counters-{}", b.names().chain));
        let tcp = "ACCEPT tcp 203.0.113.7 tcp dpt:443";
        let with = |packets: u64| COUNTERS.replace("       3      180", &format!("{packets:>8} {:>8}", packets * 60));
        std::fs::write(&counters, with(3)).unwrap();
        b.poll_counters().await.unwrap();
        // The old chain counted 6 more, then an install; the new chain counted 4, then a second install; the
        // newest chain counted 1: the poll reports every window, not only the first.
        std::fs::write(&counters, with(9)).unwrap();
        b.resync().await;
        std::fs::write(&counters, with(4)).unwrap();
        b.resync().await;
        std::fs::write(&counters, with(1)).unwrap();
        let after = b.poll_counters().await.unwrap().unwrap();
        let row = after.iter().find(|r| r.rule == tcp).unwrap_or_else(|| panic!("{after:?}"));
        assert_eq!((row.packets, row.bytes), (6 + 4 + 1, 660), "{after:?}");
        // A poll and an install exclude each other: while one holds the gate the other waits.
        let gate = b.counter_gate.lock().await;
        let waiting = tokio::time::timeout(Duration::from_millis(300), b.poll_counters()).await;
        assert!(waiting.is_err(), "a poll read the counters while an install held the gate");
        drop(gate);
        assert!(b.poll_counters().await.is_ok());
    }

    #[tokio::test]
    async fn r4_a_running_box_has_its_rules_checked_again_and_put_back_or_the_command_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let host = f.host();
        let b = MissionBox::new(host.clone(), "m-1", source(&["203.0.113.7"]));
        b.ready().await.unwrap();
        let chain_file = f.dir.join(format!("chain-{}", b.names().chain));
        // Inside the interval nothing is looked at.
        let mark = f.calls().len();
        b.ready().await.unwrap();
        assert_eq!(kinds_since(&f, mark), ["inspect"]);
        // Once the interval is over the rules are checked; present, nothing else happens.
        host.set_recheck(Duration::ZERO);
        let mark = f.calls().len();
        b.ready().await.unwrap();
        assert_eq!(kinds_since(&f, mark), ["inspect", "check"]);
        // The chain went missing: it is installed again before the command may run.
        std::fs::remove_file(&chain_file).unwrap();
        let mark = f.calls().len();
        b.ready().await.unwrap();
        assert_eq!(kinds_since(&f, mark), ["inspect", "check", "apply"]);
        assert!(chain_file.exists() && f.running("ferret-m-1"));
        assert!(std::fs::read_to_string(f.dir.join("rules.in")).unwrap().contains("-d 203.0.113.7/32"));
        // Missing and not to be put back (L2): the command is refused, the box is paused, not removed, and
        // `/work` stays; both tries (check, install) are made twice.
        host.set_retry_delay(Duration::ZERO);
        std::fs::remove_file(&chain_file).unwrap();
        std::fs::write(f.dir.join("rules.fail"), "").unwrap();
        let mark = f.calls().len();
        let err = b.ready().await.unwrap_err();
        assert!(
            err.contains("not all in place") && err.contains("command was not run") && err.contains("paused"),
            "{err}"
        );
        assert_eq!(kinds_since(&f, mark), ["inspect", "check", "apply", "check", "apply", "pause"]);
        assert!(f.running("ferret-m-1") && f.paused("ferret-m-1"), "paused, not removed");
        // Still failing: still refused (even inside the recheck interval), still paused.
        host.set_recheck(Duration::from_secs(3600));
        assert!(b.ready().await.is_err() && f.paused("ferret-m-1"));
        // The helper works again: the rules are put back and the box runs again (L2).
        std::fs::remove_file(f.dir.join("rules.fail")).unwrap();
        let mark = f.calls().len();
        b.ready().await.unwrap();
        assert_eq!(kinds_since(&f, mark), ["inspect", "check", "apply", "unpause"]);
        assert!(f.running("ferret-m-1") && !f.paused("ferret-m-1") && chain_file.exists());
        // A check that passes also unpauses.
        host.set_recheck(Duration::ZERO);
        std::fs::write(f.dir.join("rules.fail.count"), "4").unwrap();
        std::fs::remove_file(&chain_file).unwrap();
        assert!(b.ready().await.is_err() && f.paused("ferret-m-1"));
        std::fs::write(&chain_file, "").unwrap();
        let mark = f.calls().len();
        b.ready().await.unwrap();
        assert_eq!(kinds_since(&f, mark), ["inspect", "check", "unpause"]);
        assert!(!f.paused("ferret-m-1"));
    }

    #[tokio::test]
    async fn l2_a_helper_that_fails_once_does_not_cost_the_box_and_a_paused_box_can_be_torn_down() {
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let host = f.host();
        host.set_recheck(Duration::ZERO);
        host.set_retry_delay(Duration::ZERO);
        let b = MissionBox::new(host.clone(), "m-1", source(&["203.0.113.7"]));
        b.ready().await.unwrap();
        // The chain is gone and the helper fails twice (the check and the install of the first try): the
        // second try puts the rules back, and nothing is paused or removed.
        std::fs::remove_file(f.dir.join(format!("chain-{}", b.names().chain))).unwrap();
        std::fs::write(f.dir.join("rules.fail.count"), "2").unwrap();
        let mark = f.calls().len();
        b.ready().await.unwrap();
        assert_eq!(kinds_since(&f, mark), ["inspect", "check", "apply", "check", "apply"]);
        assert!(f.running("ferret-m-1") && !f.paused("ferret-m-1"));
        assert!(!subs(&f).iter().any(|s| s == "pause"));
        // A paused box goes away with the mission: `docker rm --force` removes a paused container.
        std::fs::remove_file(f.dir.join(format!("chain-{}", b.names().chain))).unwrap();
        std::fs::write(f.dir.join("rules.fail"), "").unwrap();
        assert!(b.ready().await.is_err());
        assert!(f.paused("ferret-m-1"));
        std::fs::remove_file(f.dir.join("rules.fail")).unwrap();
        b.teardown().await;
        assert!(!f.running("ferret-m-1") && !f.paused("ferret-m-1"));
        assert_eq!(rm_args(b.names())[..2], ["rm", "--force"]);
    }

    #[tokio::test]
    async fn l1_a_handle_of_a_torn_down_box_makes_nothing_again() {
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let host = f.host();
        let b = MissionBox::new(host.clone(), "m-1", source(&[]));
        b.ready().await.unwrap();
        b.teardown().await;
        assert!(!f.running("ferret-m-1"));
        let runs = f.sub("run").len();
        let e = env_with(ToolsCfg::default(), SandboxCfg { mode: SandboxMode::None, ..SandboxCfg::default() });
        assert_eq!(b.ready().await.unwrap_err(), BOX_CLOSED);
        assert_eq!(b.reset().await.unwrap_err(), BOX_CLOSED);
        assert_eq!(b.push(e.ctx.sandbox.clone(), e.ctx.workspace.clone()).await.unwrap_err(), BOX_CLOSED);
        assert_eq!(b.get_tar("/work", 1024).await.unwrap_err(), BOX_CLOSED);
        assert_eq!(f.sub("run").len(), runs, "no docker run: nothing was made");
        assert!(!f.running("ferret-m-1"));
        // A new handle (the mission was resumed) is a new box.
        let again = MissionBox::new(host, "m-1", source(&[]));
        again.ready().await.unwrap();
        assert!(f.running("ferret-m-1"));
    }

    #[tokio::test]
    async fn r5_an_existing_network_is_adopted_only_when_it_is_the_missions_own() {
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let host = f.host();
        // Our own network left by an earlier box: adopted after an inspect, not removed.
        let b = MissionBox::new(host.clone(), "m-1", source(&[]));
        b.ready().await.unwrap();
        b.reset().await.unwrap();
        assert_eq!(net_ops(&f), ["create", "create", "inspect"], "{:?}", net_ops(&f));
        assert!(f.running("ferret-m-1"));
        // A foreign network of that name (no labels), or one with the labels but another bridge: replaced.
        let home = host.home_hash();
        let foreign = [
            r#"{"Driver":"bridge","EnableIPv6":false,"Labels":{"x":"y"},"Options":{},"Containers":{}}"#.to_string(),
            format!(
                r#"{{"Driver":"bridge","EnableIPv6":false,"Labels":{{"ferret.home":"{home}","ferret.mission":"m-2"}},"Options":{{"com.docker.network.bridge.name":"docker0"}},"Containers":{{}}}}"#
            ),
        ];
        for (i, json) in foreign.iter().enumerate() {
            let mission = format!("m-{}", i + 2);
            let n = names(&mission);
            std::fs::write(f.dir.join(format!("net-{}", n.network)), "").unwrap();
            std::fs::write(f.dir.join(format!("netjson-{}", n.network)), json).unwrap();
            let mark = net_ops(&f).len();
            let b = MissionBox::new(host.clone(), &mission, source(&[]));
            b.ready().await.unwrap();
            assert_eq!(net_ops(&f)[mark..], ["create", "inspect", "rm", "create"], "{mission}");
            let made = std::fs::read_to_string(f.dir.join(format!("netjson-{}", n.network))).unwrap();
            assert!(made.contains(&format!("\"ferret.mission\":\"{mission}\"")) && made.contains(&n.iface), "{made}");
        }
        // A foreign network with a container attached is left alone, and no box is made.
        let n = names("m-9");
        std::fs::write(f.dir.join(format!("net-{}", n.network)), "").unwrap();
        std::fs::write(
            f.dir.join(format!("netjson-{}", n.network)),
            r#"{"Driver":"bridge","EnableIPv6":false,"Labels":null,"Options":{},"Containers":{"abc":{}}}"#,
        )
        .unwrap();
        let mark = net_ops(&f).len();
        let b = MissionBox::new(host.clone(), "m-9", source(&[]));
        let err = b.ready().await.unwrap_err();
        assert!(err.contains("left alone") && err.contains("1 container"), "{err}");
        assert_eq!(net_ops(&f)[mark..], ["create", "inspect"]);
        assert!(!f.running(&n.container));
    }

    #[test]
    fn r5_inspect_judges_driver_ipv6_labels_and_the_bridge_name() {
        let n = names("m-1");
        let json = |driver: &str, v6: bool, home: &str, mission: &str, bridge: &str, containers: &str| {
            format!(
                r#"{{"Driver":"{driver}","EnableIPv6":{v6},"Labels":{{"ferret.home":"{home}","ferret.mission":"{mission}"}},"Options":{{"com.docker.network.bridge.name":"{bridge}"}},"Containers":{containers}}}"#
            )
        };
        let ours = json("bridge", false, "H", "m-1", &n.iface, "{}");
        assert_eq!(inspect_network(ours.as_bytes(), &n, "H").unwrap(), Found::Ours);
        for (bad, why) in [
            (json("overlay", false, "H", "m-1", &n.iface, "{}"), "not a bridge"),
            (json("bridge", true, "H", "m-1", &n.iface, "{}"), "IPv6"),
            (json("bridge", false, "other", "m-1", &n.iface, "{}"), "ferret home"),
            (json("bridge", false, "H", "m-2", &n.iface, "{}"), "this mission"),
            (json("bridge", false, "H", "m-1", "br-x", r#"{"a":{},"b":{}}"#), "bridge interface"),
        ] {
            match inspect_network(bad.as_bytes(), &n, "H").unwrap() {
                Found::Foreign { why: w, .. } => assert!(w.contains(why), "{w}"),
                Found::Ours => panic!("{bad} was taken as ours"),
            }
        }
        assert!(inspect_network(b"not json", &n, "H").is_err());
    }

    #[test]
    fn r9_programs_are_absolute_from_the_start_and_the_private_directories_exist() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap().join("home");
        let (search, ssh) = fake_ssh_dir(dir.path());
        let cfg = BoxCfg { docker_cli: "/bin/sh".into(), ..sample_cfg() };
        let host = DockerHost::new_in(&cfg, &home, &search).unwrap();
        assert_eq!(host.ssh_program(), ssh.display().to_string());
        assert_eq!(host.cli(), Path::new("/bin/sh"));
        for sub in ["box-docker", "box-run"] {
            let mode = std::fs::metadata(home.join("keys").join(sub)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{sub}");
            assert_eq!(std::fs::read_dir(home.join("keys").join(sub)).unwrap().count(), 0, "{sub} is empty");
        }
        // A bare name is looked for once, in the search path; a relative path is never taken.
        let empty = tempfile::tempdir().unwrap();
        let err = DockerHost::new_in(&cfg, &home, empty.path().as_os_str()).err().unwrap();
        assert!(err.contains("ssh") && err.contains("not found on the daemon's PATH"), "{err}");
        let err = DockerHost::new_in(&BoxCfg { docker_cli: "bin/docker".into(), ..cfg.clone() }, &home, &search)
            .err()
            .unwrap();
        assert!(err.contains("relative path"), "{err}");
        let relative_dir = DockerHost::new_in(&cfg, &home, std::ffi::OsStr::new("relative/dir")).err().unwrap();
        assert!(relative_dir.contains("not found"), "a relative PATH entry is not searched: {relative_dir}");
        // A local socket needs no ssh at all.
        let local = BoxCfg { docker_cli: "/bin/sh".into(), docker_socket: "/s.sock".into(), ..BoxCfg::default() };
        assert!(DockerHost::new_in(&local, &home, empty.path().as_os_str()).is_ok());
    }

    #[tokio::test]
    async fn r9_the_docker_client_gets_exactly_a_fixed_environment_and_a_private_directory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let b = MissionBox::new(f.host(), "m-1", source(&[]));
        b.ready().await.unwrap();
        let e = env_with(ToolsCfg::default(), SandboxCfg { mode: SandboxMode::None, ..SandboxCfg::default() });
        // A command through the job machinery: the launcher process and the docker client under it.
        let launch = b.launch("call-env", None, "true").unwrap();
        assert_eq!(launch.cwd, f.dir.join("keys/box-run"), "not the session's scratch directory");
        assert_ne!(launch.cwd, e.ctx.tmp_dir);
        assert_eq!(launch.env, f.host().docker_env());
        let out = run_launched(&e.ctx, &args(json!({"command": "true"})), &launch).await;
        assert_eq!(out.status, ToolStatus::Ok, "{out:?}");
        let text = std::fs::read_to_string(f.dir.join("docker.env")).unwrap();
        let seen: BTreeMap<String, String> = text
            .lines()
            .filter_map(|l| l.split_once('='))
            .filter(|(k, _)| !matches!(*k, "PWD" | "OLDPWD" | "SHLVL" | "_"))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let keys = f.dir.join("keys");
        let expected: BTreeMap<String, String> = [
            ("PATH", SYSTEM_PATH.to_string()),
            ("HOME", keys.join("box-docker").display().to_string()),
            ("DOCKER_CONFIG", keys.join("box-docker").display().to_string()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        assert_eq!(seen, expected, "the environment of the docker client");
        assert!(SYSTEM_PATH.split(':').all(|d| d.starts_with('/')), "only absolute directories");
        assert_eq!(
            std::fs::read_to_string(f.dir.join("docker.cwd")).unwrap().trim(),
            keys.join("box-run").display().to_string()
        );
        assert_eq!(std::fs::metadata(keys.join("box-docker")).unwrap().permissions().mode() & 0o777, 0o700);
        // The docker calls the daemon makes itself (not through a job) have the same environment.
        b.teardown().await;
        let text = std::fs::read_to_string(f.dir.join("docker.env")).unwrap();
        assert!(text.lines().any(|l| l == format!("DOCKER_CONFIG={}", keys.join("box-docker").display())), "{text}");
        assert!(
            !text.lines().any(|l| l.starts_with("FERRET") || l.starts_with("RUST") || l.starts_with("CARGO")),
            "{text}"
        );
    }

    #[tokio::test]
    async fn cold_adoption_recovers_paused_box_and_verifies_labels_image_and_network() {
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let host = f.host();
        host.set_recheck(Duration::ZERO);
        host.set_retry_delay(Duration::ZERO);

        // 1. Paused before daemon restart -> fresh MissionBox adopts, installs rules, and unpauses.
        let b1 = MissionBox::new(host.clone(), "m-paused", source(&["203.0.113.7"]));
        b1.ready().await.unwrap();
        std::fs::remove_file(f.dir.join(format!("chain-{}", b1.names().chain))).unwrap();
        std::fs::write(f.dir.join("rules.fail"), "").unwrap();
        assert!(b1.ready().await.is_err() && f.paused("ferret-m-paused"));
        drop(b1);

        // If rules still fail across restart, the restarted handle stays paused and fails closed.
        let b2 = MissionBox::new(host.clone(), "m-paused", source(&["203.0.113.7"]));
        assert!(b2.ready().await.is_err());
        assert!(f.paused("ferret-m-paused"));

        // Once rules succeed again, even a brand-new handle unpauses the container on ready().
        std::fs::remove_file(f.dir.join("rules.fail")).unwrap();
        let b3 = MissionBox::new(host.clone(), "m-paused", source(&["203.0.113.7"]));
        let mark = f.calls().len();
        b3.ready().await.unwrap();
        assert!(!f.paused("ferret-m-paused") && f.running("ferret-m-paused"));
        assert!(kinds_since(&f, mark).contains(&"unpause".to_string()));

        // 2. Foreign container (different ferret.home) is refused and left untouched by ready() and reset().
        let foreign_n = names("m-foreign");
        std::fs::write(f.dir.join(format!("ctr-{}", foreign_n.container)), "").unwrap();
        std::fs::write(
            f.dir.join(format!("ctrjson-{}", foreign_n.container)),
            format!(
                r#"{{"State":{{"Running":true,"Paused":false}},"Config":{{"Image":"{}","Labels":{{"ferret.home":"other-home","ferret.mission":"m-foreign"}}}},"NetworkSettings":{{"Networks":{{"{}":{{}}}}}}}}"#,
                f.cfg().image,
                foreign_n.network
            ),
        )
        .unwrap();
        let mark = f.calls().len();
        let foreign_box = MissionBox::new(host.clone(), "m-foreign", source(&[]));
        let err = foreign_box.ready().await.unwrap_err();
        assert!(err.contains("left alone") && err.contains("ferret home"), "{err}");
        let err_reset = foreign_box.reset().await.unwrap_err();
        assert!(err_reset.contains("left alone"), "{err_reset}");
        assert!(f.running(&foreign_n.container));
        assert!(!subs(&f)[mark..].iter().any(|s| s == "rm"), "foreign container must not be removed");

        // 3. Own container with wrong/extra network or stale image is replaced with a fresh one.
        let home = host.home_hash();
        for (mission, bad_json) in [
            (
                "m-badnet",
                format!(
                    r#"{{"State":{{"Running":true,"Paused":false}},"Config":{{"Image":"{}","Labels":{{"ferret.home":"{home}","ferret.mission":"m-badnet"}}}},"NetworkSettings":{{"Networks":{{"ferret-m-badnet":{{}},"bridge":{{}}}}}}}}"#,
                    f.cfg().image
                ),
            ),
            (
                "m-badimg",
                format!(
                    r#"{{"State":{{"Running":true,"Paused":false}},"Config":{{"Image":"stale:old","Labels":{{"ferret.home":"{home}","ferret.mission":"m-badimg"}}}},"NetworkSettings":{{"Networks":{{"ferret-m-badimg":{{}}}}}}}}"#
                ),
            ),
        ] {
            let n = names(mission);
            std::fs::write(f.dir.join(format!("ctr-{}", n.container)), "").unwrap();
            std::fs::write(f.dir.join(format!("ctrjson-{}", n.container)), bad_json).unwrap();
            let b = MissionBox::new(host.clone(), mission, source(&[]));
            let mark = f.calls().len();
            b.ready().await.unwrap();
            assert!(kinds_since(&f, mark).contains(&"rm".to_string()), "{mission}");
            assert!(kinds_since(&f, mark).contains(&"container".to_string()), "{mission}");
            let updated = std::fs::read_to_string(f.dir.join(format!("ctrjson-{}", n.container))).unwrap();
            assert!(updated.contains(&f.cfg().image) && !updated.contains("\"bridge\""), "{updated}");
        }
    }

    #[tokio::test]
    async fn early_kill_before_pid_file_is_written_aborts_exec_wrap_via_stop_marker() {
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let host = f.host();
        let b = MissionBox::new(host.clone(), "m-1", source(&[]));
        b.ready().await.unwrap();
        let call = format!("early-stop-{}", std::process::id());
        let pf = pid_file(&call);
        let marker = format!("{pf}.stop");
        let ran = f.dir.join("should-not-run");
        let _ = std::fs::remove_file(&pf);
        let _ = std::fs::remove_file(&marker);

        let (prog, kargs) = host.argv(&kill_args(b.names(), &pf, "TERM"));
        let env = host.docker_env();
        let run_dir = host.run_dir().to_path_buf();
        let killer = tokio::spawn(async move {
            tokio::process::Command::new(prog)
                .args(kargs)
                .env_clear()
                .envs(env)
                .current_dir(run_dir)
                .status()
                .await
                .unwrap()
        });
        // Wait until `.stop` is planted before starting `exec_args` (simulating a kill racing `EXEC_WRAP`).
        for _ in 0..100 {
            if Path::new(&marker).exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(Path::new(&marker).exists());
        let script = format!("touch '{}'; sleep 300", ran.display());
        let out = host.docker(&exec_args(b.names(), &call, "/work", &script), None, SMALL_OUT).await.unwrap();
        assert!(out.code == 143 || out.code == -1, "{out:?}");
        assert!(!ran.exists(), "user script must not start once .stop was planted");
        assert!(killer.await.unwrap().success());
        assert!(std::fs::read_to_string(&pf).is_ok_and(|s| s.trim().parse::<i32>().is_ok()));
        let _ = std::fs::remove_file(&pf);
        let _ = std::fs::remove_file(&marker);
    }

    #[test]
    fn box_seccomp_profile_is_valid_json_and_blocks_dangerous_syscalls() {
        let parsed: serde_json::Value = serde_json::from_str(BOX_SECCOMP_PROFILE).expect("valid seccomp JSON");
        assert_eq!(parsed["defaultAction"], "SCMP_ACT_ERRNO");
        let syscalls = parsed["syscalls"].as_array().expect("syscalls array");
        let mut allowed_names: BTreeSet<String> = BTreeSet::new();
        for rule in syscalls {
            if rule["action"] == "SCMP_ACT_ALLOW" {
                for name in rule["names"].as_array().into_iter().flatten().filter_map(serde_json::Value::as_str) {
                    allowed_names.insert(name.to_string());
                }
            }
        }
        for forbidden in [
            "io_uring_setup",
            "io_uring_enter",
            "io_uring_register",
            "userfaultfd",
            "bpf",
            "keyctl",
            "add_key",
            "request_key",
            "ptrace",
            "process_vm_readv",
            "process_vm_writev",
            "unshare",
            "setns",
            "mount",
            "umount2",
            "init_module",
            "finit_module",
            "delete_module",
            "kexec_load",
            "kexec_file_load",
            "reboot",
            "perf_event_open",
            "open_by_handle_at",
            "pivot_root",
            "chroot",
            "syslog",
            "vmsplice",
        ] {
            assert!(!allowed_names.contains(forbidden), "{forbidden} must not be allowed in box seccomp");
        }
        // `clone3` returns ENOSYS (38) so glibc falls back cleanly to filtered `clone`.
        let clone3 = syscalls
            .iter()
            .find(|r| r["names"].as_array().is_some_and(|n| n.iter().any(|x| x == "clone3")))
            .expect("clone3 rule");
        assert_eq!(clone3["action"], "SCMP_ACT_ERRNO");
        assert_eq!(clone3["errnoRet"], 38);
    }

    #[tokio::test]
    async fn box_ready_writes_private_seccomp_profile_and_passes_it_with_noexec_shm() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let host = f.host();
        let seccomp = host.seccomp_profile();
        assert!(seccomp.starts_with(f.dir.join("keys")));
        assert_eq!(std::fs::metadata(seccomp).unwrap().permissions().mode() & 0o777, 0o600);
        let _: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(seccomp).unwrap()).unwrap();

        let b = MissionBox::new(host.clone(), "m-seccomp", source(&[]));
        b.ready().await.unwrap();
        let runs = f.sub("run");
        let container = runs.last().unwrap();
        let want_opt = format!("seccomp={}", seccomp.display());
        assert!(container.windows(2).any(|w| w == ["--security-opt", &want_opt]), "{container:?}");
        assert!(container.windows(2).any(|w| w == ["--tmpfs", SHM_TMPFS]), "{container:?}");
    }

    #[test]
    fn inspect_container_enforces_full_hardening_invariants() {
        let n = names("m-1");
        let cfg = BoxCfg { image: DIGEST.into(), cap_add: vec!["NET_RAW".into()], ..BoxCfg::default() };
        let base = || {
            serde_json::json!({
                "State": {"Running": true, "Paused": false},
                "Config": {
                    "Image": DIGEST,
                    "User": "1000:1000",
                    "Labels": {"ferret.home": "H", "ferret.mission": "m-1"}
                },
                "HostConfig": {
                    "Privileged": false,
                    "ReadonlyRootfs": true,
                    "SecurityOpt": ["no-new-privileges", "seccomp=/k/box-seccomp.json"],
                    "PidMode": "",
                    "IpcMode": "private",
                    "Binds": [],
                    "CapDrop": ["ALL"],
                    "CapAdd": ["NET_RAW"]
                },
                "NetworkSettings": {"Networks": {"ferret-m-1": {}}}
            })
        };
        let check = |v: serde_json::Value| inspect_container(&serde_json::to_vec(&v).unwrap(), &n, "H", &cfg).unwrap();
        assert_eq!(check(base()), ContainerFound::Ours { paused: false });
        // Empty IpcMode is also accepted.
        let mut empty_ipc = base();
        empty_ipc["HostConfig"]["IpcMode"] = serde_json::json!("");
        assert_eq!(check(empty_ipc), ContainerFound::Ours { paused: false });

        type Mutator = fn(&mut serde_json::Value);
        let cases: Vec<(&str, Mutator)> = vec![
            ("missing HostConfig", |v| {
                v.as_object_mut().unwrap().remove("HostConfig");
            }),
            ("privileged", |v| {
                v["HostConfig"]["Privileged"] = serde_json::json!(true);
            }),
            ("writable rootfs", |v| {
                v["HostConfig"]["ReadonlyRootfs"] = serde_json::json!(false);
            }),
            ("missing no-new-privileges", |v| {
                v["HostConfig"]["SecurityOpt"] = serde_json::json!([]);
            }),
            ("seccomp unconfined", |v| {
                v["HostConfig"]["SecurityOpt"] = serde_json::json!(["no-new-privileges", "seccomp=unconfined"]);
            }),
            ("host pid mode", |v| {
                v["HostConfig"]["PidMode"] = serde_json::json!("host");
            }),
            ("host ipc mode", |v| {
                v["HostConfig"]["IpcMode"] = serde_json::json!("host");
            }),
            ("host bind mount", |v| {
                v["HostConfig"]["Binds"] = serde_json::json!(["/etc:/host-etc"]);
            }),
            ("wrong user", |v| {
                v["Config"]["User"] = serde_json::json!("0:0");
            }),
            ("missing CapDrop ALL", |v| {
                v["HostConfig"]["CapDrop"] = serde_json::json!(["NET_ADMIN"]);
            }),
            ("extra CapAdd", |v| {
                v["HostConfig"]["CapAdd"] = serde_json::json!(["NET_RAW", "SYS_ADMIN"]);
            }),
        ];
        for (label, mutate) in cases {
            let mut v = base();
            mutate(&mut v);
            assert!(matches!(check(v), ContainerFound::Stale(_)), "expected Stale for {label}");
        }
    }

    /// The bridge port follows the lead's proxy port, which is new in every daemon life: a box adopted after a restart
    /// gets its rules applied again with another port. The accept rule of the old port goes (Linux's canonical `-S`
    /// form too), so the interface keeps one accept rule; the check fails while another accept rule of the interface
    /// is there, and a sibling mission's rule is never touched.
    #[test]
    fn a_bridge_port_that_changed_leaves_no_stale_accept_rule() {
        let t = Tables::new();
        let (n, n2) = (names("m-bridge"), names("m-bridge-other"));
        let gw = "172.28.0.1";
        let rule = |port: &str| format!("-i {} -p tcp -d {gw} --dport {port} -j ACCEPT", n.iface);
        let sibling = format!("-i {} -p tcp -d 172.29.0.1 --dport 18081 -j ACCEPT", n2.iface);
        assert!(t.run_with_extra(
            RULES_APPLY_BRIDGE,
            &n2,
            &["172.29.0.1", "18081"],
            &rules_text(&n2, &BTreeSet::new())
        ));
        assert!(t.run_with_extra(RULES_APPLY_BRIDGE, &n, &[gw, "18080"], &rules_text(&n, &BTreeSet::new())));
        // The next daemon life: the same box, another bridge port.
        assert!(t.run_with_extra(RULES_APPLY_BRIDGE, &n, &[gw, "18090"], &rules_text(&n, &BTreeSet::new())));
        assert_eq!(t.chain("iptables", "INPUT"), [rule("18090"), sibling.clone(), "-i fb-+ -j DROP".to_string()]);
        assert!(t.run_with_extra(RULES_CHECK_BRIDGE, &n, &[gw, "18090"], ""));
        // An accept rule of the interface that is not the bridge's (here in Linux's canonical form) fails the check, and
        // the next apply sweeps it.
        {
            let p = t.dir.join("iptables.rules");
            let cur = std::fs::read_to_string(&p).unwrap();
            let stale = format!("INPUT|-d {gw}/32 -i {} -p tcp -m tcp --dport 18080 -j ACCEPT\n{cur}", n.iface);
            std::fs::write(&p, stale).unwrap();
        }
        assert!(!t.run_with_extra(RULES_CHECK_BRIDGE, &n, &[gw, "18090"], ""), "a second accept rule of the interface");
        assert!(t.run_with_extra(RULES_APPLY_BRIDGE, &n, &[gw, "18090"], &rules_text(&n, &BTreeSet::new())));
        assert_eq!(t.chain("iptables", "INPUT"), [rule("18090"), sibling, "-i fb-+ -j DROP".to_string()]);
        assert!(t.run_with_extra(RULES_CHECK_BRIDGE, &n, &[gw, "18090"], ""));
        assert!(t.run_with_extra(RULES_CHECK_BRIDGE, &n2, &["172.29.0.1", "18081"], ""));
    }

    #[test]
    fn proxy_bridge_iptables_rule_order_and_cleanup_preserve_host_isolation() {
        let t = Tables::new();
        let n = names("m-bridge");
        let n2 = names("m-bridge-other");
        let allowed: BTreeSet<Allowed> =
            [Allowed { ip: "203.0.113.7".parse().unwrap(), port: Some(443) }].into_iter().collect();
        let gw = "172.28.0.1";
        let port = "18080";
        let gw2 = "172.29.0.1";
        let port2 = "18081";
        let bridge_rule = format!("-i {} -p tcp -d {gw} --dport {port} -j ACCEPT", n.iface);
        let bridge_rule2 = format!("-i {} -p tcp -d {gw2} --dport {port2} -j ACCEPT", n2.iface);

        // Apply bridge rules: tightly-scoped INPUT 1 ACCEPT lands strictly BEFORE unconditional INPUT -i fb-+ -j DROP.
        assert!(t.run_with_extra(RULES_APPLY_BRIDGE, &n, &[gw, port], &rules_text(&n, &allowed)));
        assert_eq!(t.chain("iptables", "INPUT"), [bridge_rule.clone(), "-i fb-+ -j DROP".to_string()]);
        // IPv6 remains unconditionally dropped in both INPUT and FORWARD.
        assert_eq!(t.chain("ip6tables", ALL_CHAIN6), ["-j DROP"]);
        assert_eq!(
            t.chain("ip6tables", "INPUT"),
            [format!("-i {} -j DROP", n.iface), "-i fb-+ -j FERRET-ALL6".to_string()]
        );
        assert!(t.run_with_extra(RULES_CHECK_BRIDGE, &n, &[gw, port], ""));

        // Re-applying is idempotent and keeps exact order (no duplicates).
        assert!(t.run_with_extra(RULES_APPLY_BRIDGE, &n, &[gw, port], &rules_text(&n, &allowed)));
        assert_eq!(t.chain("iptables", "INPUT"), [bridge_rule.clone(), "-i fb-+ -j DROP".to_string()]);

        // Add a second mission bridge rule so we can prove cleanup never touches sibling missions.
        assert!(t.run_with_extra(RULES_APPLY_BRIDGE, &n2, &[gw2, port2], &rules_text(&n2, &BTreeSet::new())));
        assert_eq!(
            t.chain("iptables", "INPUT"),
            [bridge_rule2.clone(), bridge_rule.clone(), "-i fb-+ -j DROP".to_string()]
        );

        // Removing via RULES_REMOVE_BRIDGE removes ONLY m1's rule, leaving m2 and INPUT -i fb-+ -j DROP intact.
        assert!(t.run_with_extra(RULES_REMOVE_BRIDGE, &n, &[gw, port], ""));
        assert_eq!(t.chain("iptables", "INPUT"), [bridge_rule2.clone(), "-i fb-+ -j DROP".to_string()]);
        assert_eq!(t.chain("ip6tables", ALL_CHAIN6), ["-j DROP"]);
        assert!(!t.run_with_extra(RULES_CHECK_BRIDGE, &n, &[gw, port], ""));

        // Plain RULES_REMOVE (used by `teardown_mission` / `reconcile` without knowing the bridge port/gw)
        // ALSO sweeps any `INPUT -i <iface> ... -j ACCEPT` rule, including Linux canonical `-S` flag order!
        {
            let p = t.dir.join("iptables.rules");
            let cur = std::fs::read_to_string(&p).unwrap();
            let linux_canonical =
                format!("INPUT|-d 172.30.0.1/32 -i {} -p tcp -m tcp --dport 39000 -j ACCEPT\n{cur}", n2.iface);
            std::fs::write(&p, linux_canonical).unwrap();
        }
        assert!(t.run(RULES_REMOVE, &n2, ""));
        assert_eq!(t.chain("iptables", "INPUT"), ["-i fb-+ -j DROP"]);
        assert_eq!(t.chain("ip6tables", ALL_CHAIN6), ["-j DROP"]);

        // Non-bridge helpers remain byte-for-byte identical.
        let cfg = sample_cfg();
        assert_eq!(rules_args_with_bridge(&cfg, &n, None).unwrap(), rules_args(&cfg, &n));
        assert_eq!(rules_check_args_with_bridge(&cfg, &n, None).unwrap(), rules_check_args(&cfg, &n));
        assert_eq!(rules_remove_args_with_bridge(&cfg, &n, None).unwrap(), rules_remove_args(&cfg, &n));
        assert_eq!(exec_args_with_bridge(&n, "c1", "/work", "id", None), exec_args(&n, "c1", "/work", "id"));
    }

    #[test]
    fn reverse_proxy_forward_args_auth_debug_and_gateway_inspection_work() {
        let cfg = sample_cfg();
        let bridge = BoxProxyBridge {
            proxy_port: 31280,
            proxy_auth: Some(("sess-user".into(), "top-secret-pw-9876".into())),
            bridge_port: 18080,
            bridge_gateway_ip: "172.28.0.1".into(),
            ca_pem: Some(b"PEM".to_vec()),
        };
        // Custom Debug MUST redact the proxy password and never leak it.
        let dbg = format!("{bridge:?}");
        assert!(!dbg.contains("top-secret-pw-9876"), "password leaked in Debug: {dbg}");
        assert!(dbg.contains("[redacted]") && dbg.contains("sess-user"), "{dbg}");

        // proxy_url embeds Basic auth credentials when configured.
        assert_eq!(bridge.proxy_url(), "http://sess-user:top-secret-pw-9876@172.28.0.1:18080");
        assert_eq!(BoxProxyBridge { proxy_auth: None, ..bridge.clone() }.proxy_url(), "http://172.28.0.1:18080");

        // validate_config allows empty bridge_gateway_ip (auto-discovery), whereas validate requires a concrete IP.
        let auto = BoxProxyBridge { bridge_gateway_ip: String::new(), ..bridge.clone() };
        assert_eq!(auto.validate_config().unwrap(), None);
        assert!(auto.validate().is_err());

        // Bad auth chars / empty user/pass are rejected.
        for bad_auth in [
            Some(("".into(), "pw".into())),
            Some(("u".into(), "".into())),
            Some(("u@bad".into(), "pw".into())),
            Some(("u".into(), "p:w".into())),
            Some(("u".into(), "p/w".into())),
            Some(("u".into(), "p w".into())),
            Some(("u".into(), "p\nw".into())),
        ] {
            assert!(BoxProxyBridge { proxy_auth: bad_auth, ..bridge.clone() }.validate_config().is_err());
        }

        // inspect_network_gateway parses Docker IPAM Config Gateway (object or array) and rejects missing/0.0.0.0.
        assert_eq!(
            inspect_network_gateway(br#"{"IPAM":{"Config":[{"Subnet":"172.21.0.0/16","Gateway":"172.21.0.1"}]}}"#)
                .unwrap(),
            Ipv4Addr::new(172, 21, 0, 1)
        );
        assert_eq!(
            inspect_network_gateway(br#"[{"IPAM":{"Config":[{"Gateway":"172.25.0.1"}]}}]"#).unwrap(),
            Ipv4Addr::new(172, 25, 0, 1)
        );
        assert!(inspect_network_gateway(br#"{"IPAM":{"Config":[{"Gateway":"0.0.0.0"}]}}"#).is_err());
        assert!(inspect_network_gateway(br#"{"IPAM":{"Config":[]}}"#).is_err());

        assert_eq!(
            reverse_proxy_forward_args(&cfg, &bridge).unwrap(),
            [
                "-N",
                "-o",
                "BatchMode=yes",
                "-o",
                "ExitOnForwardFailure=yes",
                "-o",
                "ControlPath=none",
                "-o",
                "ForwardAgent=no",
                "-o",
                "ServerAliveInterval=15",
                "-R",
                "172.28.0.1:18080:127.0.0.1:31280",
                "--",
                "ferret-box",
            ]
        );
        // Invalid gateway / port / ssh_host are rejected before touching argv.
        assert!(reverse_proxy_forward_args(
            &cfg,
            &BoxProxyBridge { bridge_gateway_ip: "172.28.0.1; id".into(), ..bridge.clone() }
        )
        .is_err());
        assert!(reverse_proxy_forward_args(&cfg, &BoxProxyBridge { bridge_port: 0, ..bridge.clone() }).is_err());
        assert!(reverse_proxy_forward_args(&cfg, &BoxProxyBridge { proxy_port: 0, ..bridge.clone() }).is_err());
        assert!(reverse_proxy_forward_args(&BoxCfg { ssh_host: String::new(), ..cfg }, &bridge).is_err());
    }

    fn free_loopback_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn proxy_bridge_discovers_gateway_stages_readonly_ca_injects_auth_env_and_restages_on_reset() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let pem = b"-----BEGIN CERTIFICATE-----\nMIIFakeFerretCA==\n-----END CERTIFICATE-----\n".to_vec();
        let bridge_port = free_loopback_port();
        let bridge = BoxProxyBridge {
            proxy_port: 31280,
            proxy_auth: Some(("boxuser".into(), "boxpass123".into())),
            bridge_port,
            bridge_gateway_ip: String::new(), // auto-discover via `docker network inspect`
            ca_pem: Some(pem.clone()),
        };
        let b = MissionBox::new_with_bridge(f.host(), "m-br", source(&["203.0.113.7"]), Some(bridge));
        assert!(b.resolved_proxy_bridge().is_none(), "not yet discovered before ready()");
        b.ready().await.unwrap();

        // 0. Gateway dynamically discovered from `docker network inspect` IPAM Config.
        let resolved = b.resolved_proxy_bridge().expect("resolved bridge after ready()");
        assert_eq!(resolved.bridge_gateway_ip, "127.0.0.1");
        let want_proxy_url = format!("http://boxuser:boxpass123@127.0.0.1:{bridge_port}");
        assert_eq!(resolved.proxy_url(), want_proxy_url);

        // 1. Helper call used RULES_APPLY_BRIDGE with the discovered gateway IP & bridge port arguments.
        let runs = f.sub("run");
        let helper = &runs[0];
        assert!(helper.iter().any(|a| a == RULES_APPLY_BRIDGE), "{helper:?}");
        assert_eq!(&helper[helper.len() - 2..], ["127.0.0.1", &bridge_port.to_string()]);

        // 2. CA certificate was staged via tar exec into /tmp/ferret-ca.pem with mode 0444 (never `docker cp`).
        assert!(f.sub("cp").is_empty(), "must never invoke docker cp on read-only rootfs");
        let staged_path = f.dir.join("tmp/ferret-ca.pem");
        assert_eq!(std::fs::read(&staged_path).unwrap(), pem);
        assert_eq!(std::fs::metadata(&staged_path).unwrap().permissions().mode() & 0o777, 0o444);

        // 3. Container exec argv injects all authenticated proxy + all 7 BUNDLE_ENV CA environment variables.
        let launch = b.launch("call-br", None, "true").unwrap();
        let argv = &launch.launcher.args;
        for (k, v) in [
            ("HTTP_PROXY", want_proxy_url.as_str()),
            ("HTTPS_PROXY", want_proxy_url.as_str()),
            ("ALL_PROXY", want_proxy_url.as_str()),
            ("http_proxy", want_proxy_url.as_str()),
            ("https_proxy", want_proxy_url.as_str()),
            ("all_proxy", want_proxy_url.as_str()),
            ("NO_PROXY", "localhost,127.0.0.1"),
            ("no_proxy", "localhost,127.0.0.1"),
            ("SSL_CERT_FILE", "/tmp/ferret-ca.pem"),
            ("REQUESTS_CA_BUNDLE", "/tmp/ferret-ca.pem"),
            ("CURL_CA_BUNDLE", "/tmp/ferret-ca.pem"),
            ("NODE_EXTRA_CA_CERTS", "/tmp/ferret-ca.pem"),
            ("GIT_SSL_CAINFO", "/tmp/ferret-ca.pem"),
            ("PIP_CERT", "/tmp/ferret-ca.pem"),
            ("AWS_CA_BUNDLE", "/tmp/ferret-ca.pem"),
        ] {
            let pair = format!("{k}={v}");
            assert!(argv.windows(2).any(|w| w == ["--env", pair.as_str()]), "missing --env {pair} in {argv:?}");
        }

        // 4. Reset removes & recreates the container and re-stages /tmp/ferret-ca.pem.
        let stage_count_before = f.sub("exec").iter().filter(|c| c.iter().any(|a| a == "--directory=/tmp")).count();
        assert_eq!(stage_count_before, 1);
        b.reset().await.unwrap();
        let stage_count_after = f.sub("exec").iter().filter(|c| c.iter().any(|a| a == "--directory=/tmp")).count();
        assert_eq!(stage_count_after, 2, "CA must be re-staged after box reset");
        assert_eq!(std::fs::read(&staged_path).unwrap(), pem);

        // 5. Teardown calls RULES_REMOVE_BRIDGE with the discovered bridge gateway IP and port and stops listener.
        let mark = f.calls().len();
        b.teardown().await;
        assert!(b.proxy_forward.lock().unwrap().is_none(), "local TCP bridge listener must stop on teardown");
        let all_calls = f.calls();
        let remove_call = all_calls[mark..]
            .iter()
            .find(|c| c.iter().any(|a| a == RULES_REMOVE_BRIDGE))
            .expect("bridge remove helper call");
        assert_eq!(&remove_call[remove_call.len() - 2..], ["127.0.0.1", &bridge_port.to_string()]);

        // 6. Verify non-bridge mode does ZERO CA staging and injects ZERO proxy/CA env vars.
        let plain = MissionBox::new(f.host(), "m-plain", source(&[]));
        let mark = f.calls().len();
        plain.ready().await.unwrap();
        assert!(
            !f.calls()[mark..].iter().any(|c| c.iter().any(|a| a == "--directory=/tmp")),
            "non-bridge mode must not stage CA"
        );
        let plain_launch = plain.launch("call-plain", None, "true").unwrap();
        assert!(
            !plain_launch.launcher.args.iter().any(|a| a.contains("HTTP_PROXY") || a.contains("SSL_CERT_FILE")),
            "{:?}",
            plain_launch.launcher.args
        );
    }

    #[tokio::test]
    async fn local_proxy_bridge_forwards_real_http_traffic_through_ferret_net_proxy_with_basic_auth() {
        use axum::{routing::get, Router};
        use ferret_core::SessionId;

        // 1. Start a real target HTTP server on loopback.
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_app = Router::new().route("/hello", get(|| async { "proxied-through-box-bridge" }));
        let target_srv = tokio::spawn(async move { axum::serve(target_listener, target_app).await.unwrap() });

        // 2. Start a real `ferret-net::proxy::Proxy` and issue a session grant allowing `127.0.0.1:<target_port>`.
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let proxy = ferret_net::proxy::Proxy::start(0, tx).await.unwrap();
        let net_cfg = NetworkCfg {
            mode: NetworkMode::Allowlist,
            allow_private: vec!["127.0.0.0/8".into()],
            allow: vec![format!("127.0.0.1:{}", target_addr.port())],
            ..NetworkCfg::default()
        };
        let pol = Policy::new(&net_cfg).unwrap();
        let grant = proxy.grant(&SessionId::from("s-box-bridge"), pol).unwrap();

        // 3. Bring up a local-socket MissionBox with dynamic gateway discovery (`""` -> `127.0.0.1`) + Basic auth.
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        let bridge_port = free_loopback_port();
        let bridge = BoxProxyBridge {
            proxy_port: grant.port,
            proxy_auth: Some((grant.user.clone(), grant.password.clone())),
            bridge_port,
            bridge_gateway_ip: String::new(),
            ca_pem: None,
        };
        let b = MissionBox::new_with_bridge(f.host(), "m-e2e-bridge", source(&[]), Some(bridge));
        b.ready().await.unwrap();
        let resolved = b.resolved_proxy_bridge().expect("resolved bridge");
        assert_eq!(resolved.bridge_gateway_ip, "127.0.0.1");

        // 4. Send a real HTTP request using the bridge's authenticated `proxy_url()` -> 200 OK from target!
        let authed_client = reqwest::Client::builder()
            .no_proxy()
            .proxy(reqwest::Proxy::all(resolved.proxy_url()).unwrap())
            .build()
            .unwrap();
        let resp = authed_client.get(format!("http://{target_addr}/hello")).send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(resp.text().await.unwrap(), "proxied-through-box-bridge");

        // 5. Same bridge WITHOUT proxy credentials gets 407 Proxy Authentication Required from `ferret-net::Proxy`.
        let unauthed_client = reqwest::Client::builder()
            .no_proxy()
            .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{bridge_port}")).unwrap())
            .build()
            .unwrap();
        let denied = unauthed_client.get(format!("http://{target_addr}/hello")).send().await.unwrap();
        assert_eq!(denied.status().as_u16(), 407);

        // 6. Teardown cleanly stops the local bridge forwarder so the port closes.
        b.teardown().await;
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", bridge_port)).await.is_err(),
            "local bridge listener should close after teardown"
        );
        proxy.shutdown();
        target_srv.abort();
    }

    #[tokio::test]
    async fn remote_ssh_proxy_bridge_discovers_non_loopback_gateway_and_stops_on_teardown() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let fake_docker = FakeDocker::new(&root.join("docker-fake"));
        // Simulate a real per-mission Docker bridge gateway (e.g. 172.22.0.1, NOT docker0's 172.17.0.1).
        std::fs::write(fake_docker.dir.join("net.gateway"), "172.22.0.1").unwrap();
        std::fs::create_dir_all(root.join("keys")).unwrap();

        // Fake ssh: handles both `-L` (docker socket forward) and `-R` (reverse proxy bridge forward).
        let ssh = root.join("ssh");
        let script = format!(
            "#!/bin/sh\nfor a in \"$@\"; do printf '%s ' \"$a\"; done >> '{r}/ssh.calls'\necho '' >> '{r}/ssh.calls'\n\
             sock=''; prev=''; for a in \"$@\"; do [ \"$prev\" = '-L' ] && sock=\"${{a%%:*}}\"; prev=\"$a\"; done\n\
             [ -n \"$sock\" ] && : > \"$sock\"\nexec sleep 300\n",
            r = root.display()
        );
        std::fs::write(&ssh, script).unwrap();
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();

        let cfg = BoxCfg {
            enabled: true,
            ssh_host: "ferret-box".into(),
            remote_socket: "/var/run/docker.sock".into(),
            docker_socket: String::new(),
            docker_cli: fake_docker.cli.display().to_string(),
            image: DIGEST.into(),
            helper_image: format!("helper@{DIGEST}"),
            ..BoxCfg::default()
        };
        let host = DockerHost::new_in(&cfg, &root, root.as_os_str()).unwrap();
        let bridge = BoxProxyBridge {
            proxy_port: 31280,
            proxy_auth: Some(("s1".into(), "pw1".into())),
            bridge_port: 18080,
            bridge_gateway_ip: String::new(), // auto-discover 172.22.0.1 from `docker network inspect`
            ca_pem: None,
        };
        let b = MissionBox::new_with_bridge(host.clone(), "m-ssh-br", source(&[]), Some(bridge));
        b.ready().await.unwrap();

        let resolved = b.resolved_proxy_bridge().expect("resolved bridge");
        assert_eq!(resolved.bridge_gateway_ip, "172.22.0.1");
        assert_eq!(resolved.proxy_url(), "http://s1:pw1@172.22.0.1:18080");

        // Wait briefly for the spawned reverse `-R` ssh invocation to log its argv with discovered 172.22.0.1.
        let mut saw_reverse = false;
        for _ in 0..40 {
            if let Ok(log) = std::fs::read_to_string(root.join("ssh.calls")) {
                if log.contains("-R 172.22.0.1:18080:127.0.0.1:31280 -- ferret-box") {
                    saw_reverse = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(saw_reverse, "expected reverse proxy ssh forward invocation with discovered 172.22.0.1");

        b.teardown().await;
        assert!(b.proxy_forward.lock().unwrap().is_none(), "reverse proxy forward must stop on teardown");
        host.shutdown().await;
    }

    #[test]
    fn box_proxy_bridge_exec_env_exports_all_seven_bundle_env_vars() {
        let with_ca = BoxProxyBridge {
            proxy_port: 31280,
            proxy_auth: Some(("u".into(), "p".into())),
            bridge_port: 18080,
            bridge_gateway_ip: "172.28.0.1".into(),
            ca_pem: Some(b"PEM".to_vec()),
        };
        let env = with_ca.exec_env();
        assert_eq!(ferret_net::tls::BUNDLE_ENV.len(), 7);
        for key in ferret_net::tls::BUNDLE_ENV {
            assert!(
                env.iter().any(|(k, v)| k == key && v == CA_CONTAINER_PATH),
                "exec_env missing {key}={CA_CONTAINER_PATH}: {env:?}"
            );
        }
        let without_ca = BoxProxyBridge { ca_pem: None, ..with_ca };
        let plain_env = without_ca.exec_env();
        for key in ferret_net::tls::BUNDLE_ENV {
            assert!(!plain_env.iter().any(|(k, _)| k == key), "unexpected {key} when ca_pem is None");
        }
    }

    #[test]
    fn proxy_bridge_host_gateway_iptables_rules_scope_input_and_forwarded_host_ip() {
        let t = Tables::new();
        let n = names("m-hostgw");
        let port = "18080";
        let allowed: BTreeSet<Allowed> =
            [Allowed { ip: "203.0.113.7".parse().unwrap(), port: Some(443) }].into_iter().collect();
        let hosts_file = t.dir.join("hosts.test");
        std::fs::write(
            &hosts_file,
            "# comment\n127.0.0.1 localhost\n192.168.65.254 host.docker.internal gateway.docker.internal\n",
        )
        .unwrap();

        let run_hgw = |script: &str, stdin: &str| -> bool {
            use std::io::Write;
            let mut child = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(script)
                .arg("_")
                .arg(&n.chain)
                .arg(&n.iface)
                .arg(HOST_DOCKER_INTERNAL)
                .arg(port)
                .env_clear()
                .env("PATH", format!("{}:/usr/bin:/bin", t.dir.display()))
                .env("FERRET_HOSTS_FILE", &hosts_file)
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
            child.wait().unwrap().success()
        };

        assert!(run_hgw(RULES_APPLY_BRIDGE_HOSTGW, &rules_text(&n, &allowed)));
        assert_eq!(
            t.chain("iptables", "INPUT"),
            [format!("-i {} -p tcp --dport {port} -j ACCEPT", n.iface), "-i fb-+ -j DROP".to_string()]
        );
        let own = t.chain("iptables", &n.chain);
        assert_eq!(own.first().unwrap(), &format!("-d 192.168.65.254/32 -p tcp -m tcp --dport {port} -j ACCEPT"));
        assert_eq!(own.last().unwrap(), "-j DROP");
        assert!(run_hgw(RULES_CHECK_BRIDGE_HOSTGW, ""));
        // As with the gateway bridge (E4), another accept rule of the interface fails the check, and the next apply
        // sweeps it.
        {
            let p = t.dir.join("iptables.rules");
            let cur = std::fs::read_to_string(&p).unwrap();
            let stale = format!("INPUT|-i {} -p tcp -m tcp --dport 18070 -j ACCEPT\n{cur}", n.iface);
            std::fs::write(&p, stale).unwrap();
        }
        assert!(!run_hgw(RULES_CHECK_BRIDGE_HOSTGW, ""), "a second accept rule of the interface");

        // Re-applying is idempotent and never duplicates either INPUT or FERRET-<short> rules.
        assert!(run_hgw(RULES_APPLY_BRIDGE_HOSTGW, &rules_text(&n, &allowed)));
        assert_eq!(t.chain("iptables", "INPUT").len(), 2);
        assert_eq!(t.chain("iptables", &n.chain).iter().filter(|r| r.contains("192.168.65.254/32")).count(), 1);

        // Removing via rules_remove_args_with_bridge (which delegates to RULES_REMOVE) cleans INPUT and FERRET-<short>.
        assert!(t.run(RULES_REMOVE, &n, ""));
        assert_eq!(t.chain("iptables", "INPUT"), ["-i fb-+ -j DROP"]);
        assert!(t.chain("iptables", &n.chain).is_empty());
        assert!(!run_hgw(RULES_CHECK_BRIDGE_HOSTGW, ""));
    }

    #[tokio::test]
    async fn local_proxy_bridge_eaddrnotavail_falls_back_to_loopback_and_host_docker_internal() {
        use axum::{routing::get, Router};
        use ferret_core::SessionId;

        // 1. Real target server + real `ferret-net::Proxy` on loopback.
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_app = Router::new().route("/vm", get(|| async { "proxied-via-macos-vm-fallback" }));
        let target_srv = tokio::spawn(async move { axum::serve(target_listener, target_app).await.unwrap() });

        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let proxy = ferret_net::proxy::Proxy::start(0, tx).await.unwrap();
        let net_cfg = NetworkCfg {
            mode: NetworkMode::Allowlist,
            allow_private: vec!["127.0.0.0/8".into()],
            allow: vec![format!("127.0.0.1:{}", target_addr.port())],
            ..NetworkCfg::default()
        };
        let pol = Policy::new(&net_cfg).unwrap();
        let grant = proxy.grant(&SessionId::from("s-vm-fallback"), pol).unwrap();

        // 2. Configure FakeDocker in local socket mode with a non-local bridge gateway (`198.51.100.1`, RFC 5737),
        //    so `TcpListener::bind(("198.51.100.1", bridge_port))` deterministically fails with `AddrNotAvailable`
        //    (`EADDRNOTAVAIL`), matching macOS OrbStack / Docker Desktop / Colima where `172.x.x.1` lives inside the VM.
        let dir = tempfile::tempdir().unwrap();
        let f = FakeDocker::new(dir.path());
        std::fs::write(f.dir.join("net.gateway"), "198.51.100.1").unwrap();
        let bridge_port = free_loopback_port();
        let pem = b"-----BEGIN CERTIFICATE-----\nMIIFakeBundle==\n-----END CERTIFICATE-----\n".to_vec();
        let bridge = BoxProxyBridge {
            proxy_port: grant.port,
            proxy_auth: Some((grant.user.clone(), grant.password.clone())),
            bridge_port,
            bridge_gateway_ip: String::new(),
            ca_pem: Some(pem),
        };
        let b = MissionBox::new_with_bridge(f.host(), "m-vm-fallback", source(&["203.0.113.7"]), Some(bridge));
        b.ready().await.unwrap();

        // 3. Resolved bridge fell back to `host.docker.internal:<bridge_port>`.
        let resolved = b.resolved_proxy_bridge().expect("resolved bridge");
        assert!(resolved.uses_host_gateway());
        assert_eq!(resolved.bridge_gateway_ip, HOST_DOCKER_INTERNAL);
        let want_proxy_url = format!("http://{}:{}@host.docker.internal:{bridge_port}", grant.user, grant.password);
        assert_eq!(resolved.proxy_url(), want_proxy_url);

        // 4. Container `docker run` received `--add-host=host.docker.internal:host-gateway` and helper used HOSTGW script.
        let runs = f.sub("run");
        let helper = &runs[0];
        assert!(helper.iter().any(|a| a == RULES_APPLY_BRIDGE_HOSTGW), "{helper:?}");
        assert!(helper.iter().any(|a| a == HOST_GATEWAY_ADD_HOST), "{helper:?}");
        let container = &runs[1];
        assert!(container.iter().any(|a| a == HOST_GATEWAY_ADD_HOST), "{container:?}");

        // Granted host attempting to shadow `host.docker.internal` is stripped in host-gateway mode.
        let mut shadow_hosts = Hosts::new();
        shadow_hosts.entry("host.docker.internal".into()).or_default().insert("203.0.113.99".parse().unwrap());
        shadow_hosts.entry("ok.test".into()).or_default().insert("203.0.113.5".parse().unwrap());
        let shadow_args = run_args_with_bridge(&f.cfg(), b.names(), "H", &shadow_hosts, None, Some(&resolved));
        assert!(shadow_args.iter().any(|a| a == HOST_GATEWAY_ADD_HOST), "{shadow_args:?}");
        assert!(!shadow_args.iter().any(|a| a.contains("203.0.113.99")), "{shadow_args:?}");
        assert!(shadow_args.windows(2).any(|w| w == ["--add-host", "ok.test:203.0.113.5"]), "{shadow_args:?}");

        // 5. Container `exec` injects `host.docker.internal` proxy URL and all 7 BUNDLE_ENV CA variables.
        let launch = b.launch("call-vm", None, "true").unwrap();
        let argv = &launch.launcher.args;
        assert!(argv.windows(2).any(|w| w == ["--env", &format!("HTTP_PROXY={want_proxy_url}")]), "{argv:?}");
        for key in ferret_net::tls::BUNDLE_ENV {
            let pair = format!("{key}={CA_CONTAINER_PATH}");
            assert!(argv.windows(2).any(|w| w == ["--env", pair.as_str()]), "missing {pair} in {argv:?}");
        }

        // 6. Real HTTP traffic through the `127.0.0.1:<bridge_port>` fallback forwarder reaches `ferret-net::Proxy` -> target.
        let loopback_proxy = format!("http://{}:{}@127.0.0.1:{bridge_port}", grant.user, grant.password);
        let client =
            reqwest::Client::builder().no_proxy().proxy(reqwest::Proxy::all(loopback_proxy).unwrap()).build().unwrap();
        let resp = client.get(format!("http://{target_addr}/vm")).send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(resp.text().await.unwrap(), "proxied-via-macos-vm-fallback");

        // 7. Warm `ready()` and `reset()` preserve the fallback listener and `host.docker.internal` wiring.
        b.ready().await.unwrap();
        b.reset().await.unwrap();
        assert_eq!(b.resolved_proxy_bridge().unwrap().bridge_gateway_ip, HOST_DOCKER_INTERNAL);
        let resp2 = client.get(format!("http://{target_addr}/vm")).send().await.unwrap();
        assert_eq!(resp2.status().as_u16(), 200);

        // 8. Non-AddrNotAvailable bind errors (such as AddrInUse on 127.0.0.1:<occupied_port>) still fail closed.
        let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied_port = occupied.local_addr().unwrap().port();
        let dir2 = tempfile::tempdir().unwrap();
        let f2 = FakeDocker::new(dir2.path());
        let bad_bridge = BoxProxyBridge {
            proxy_port: grant.port,
            proxy_auth: None,
            bridge_port: occupied_port,
            bridge_gateway_ip: "127.0.0.1".into(),
            ca_pem: None,
        };
        let b_busy = MissionBox::new_with_bridge(f2.host(), "m-busy", source(&[]), Some(bad_bridge));
        let busy_err = b_busy.ready().await.unwrap_err();
        assert!(busy_err.contains("Binding the local box proxy bridge listener"), "{busy_err}");

        // 9. Teardown stops the fallback listener cleanly.
        b.teardown().await;
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", bridge_port)).await.is_err(),
            "fallback loopback listener must close on teardown"
        );
        drop(occupied);
        proxy.shutdown();
        target_srv.abort();
    }
}
