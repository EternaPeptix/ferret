//! Linux Landlock (ABI 1-6) and `SECCOMP_RET_USER_NOTIF` loopback network confinement.
//!
//! CONTRACT.
//!
//! Provides zero-userns, zero-`bwrap` Linux command confinement for `[sandbox] mode = "landlock"`:
//! - **Filesystem (Landlock ABI 1+):** Landlock is allow-only (no deny rules). [`expand_grants`]
//!   computes an allowlist around carved-out read-only paths (`protected`, `git_dirs`) and denied
//!   paths (`unreadable`, `credentials`, `ferret_home`, `<workspace>/.ferret`), re-granting explicit
//!   exceptions (`tmp_dir`, `analysis_dir`, `.ferret/uploads`, replay staging) underneath. Symlinks
//!   inside expanded directories are skipped (failing closed). Writable roots are opened with
//!   `O_PATH | O_NOFOLLOW | O_CLOEXEC` before `landlock_add_rule`. On Landlock ABI 6+,
//!   `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL` isolates signals and abstract
//!   Unix sockets as well.
//! - **Network (Landlock ABI 4+ + `SECCOMP_RET_USER_NOTIF` + `pidfd_getfd`):**
//!   - In `offline` mode (`bash { offline: true }`), Landlock denies all TCP connect/bind and the
//!     strict deny-all seccomp filter blocks all socket syscalls plus kernel-escape syscalls.
//!   - Otherwise, Landlock restricts TCP ports, a seccomp socket filter blocks non-TCP IP sockets
//!     (UDP, raw, `AF_PACKET`, etc.) and kernel-escape syscalls (`io_uring_setup`, `userfaultfd`,
//!     `ptrace`, `bpf`, `keyctl`, `add_key`, `request_key`, `process_vm_readv`, `process_vm_writev`),
//!     and a `SECCOMP_RET_USER_NOTIF` supervisor outside the child intercepts `connect`, `bind`, and
//!     `listen`. Using `pidfd_getfd` + `SECCOMP_IOCTL_NOTIF_ID_VALID`, the supervisor executes allowed
//!     loopback `connect` and `listen` calls itself on the duplicated socket descriptor (preventing
//!     memory-swap TOCTOU), enforcing loopback-only addresses, allowed ports, `daemon_port` exclusion,
//!     and explicit `unix_sockets`.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use serde::{Deserialize, Serialize};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// System read-only paths required to run ordinary programs under Linux `strict_reads = true`.
pub(super) const LINUX_STRICT_READ_SYSTEM: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/pki",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/host.conf",
    "/etc/gai.conf",
    "/etc/nsswitch.conf",
    "/etc/passwd",
    "/etc/group",
    "/etc/localtime",
    "/etc/timezone",
    "/etc/os-release",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/alternatives",
    "/sys",
    "/proc",
];

/// Standard Linux device files commands need to open for I/O and PTYs.
pub(super) const LINUX_DEVICE_WRITES: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
    "/dev/pts",
    "/dev/ptmx",
    "/dev/shm",
];

// `LANDLOCK_ACCESS_FS_*` from `<linux/landlock.h>`.
const FS_EXECUTE: u64 = 1 << 0;
const FS_WRITE_FILE: u64 = 1 << 1;
const FS_READ_FILE: u64 = 1 << 2;
const FS_READ_DIR: u64 = 1 << 3;
const FS_REFER: u64 = 1 << 13; // ABI 2
const FS_TRUNCATE: u64 = 1 << 14; // ABI 3
const FS_IOCTL_DEV: u64 = 1 << 15; // ABI 5
/// The thirteen rights present since Landlock ABI 1 (`EXECUTE` through `MAKE_SYM`).
const FS_ABI1: u64 = (1 << 13) - 1;
/// Rights valid on a non-directory file entry.
const FS_FILE: u64 = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV;
/// Read-only rights: execute, read file, list directory.
const FS_READ: u64 = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR;

/// First Landlock ABI that governs TCP (`LANDLOCK_ACCESS_NET_*`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) const NET_ABI: u32 = 4;

/// Every filesystem right a Landlock ABI version supports.
pub(super) fn handled_fs(version: u32) -> u64 {
    let mut mask = if version >= 1 { FS_ABI1 } else { 0 };
    if version >= 2 {
        mask |= FS_REFER;
    }
    if version >= 3 {
        mask |= FS_TRUNCATE;
    }
    if version >= 5 {
        mask |= FS_IOCTL_DEV;
    }
    mask
}

/// Rights granted to one path rule under Landlock `version`.
pub(super) fn fs_rights(version: u32, write: bool, directory: bool) -> u64 {
    let rights = if write { handled_fs(version) } else { FS_READ & handled_fs(version) };
    if directory { rights } else { rights & FS_FILE }
}

/// Serializable confinement specification written into protected `<ferret home>/sandbox/` for the
/// `ferret __ferret-sandbox landlock --spec <file>` helper process.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct LandlockSpec {
    pub read_roots: Vec<PathBuf>,
    pub write_roots: Vec<PathBuf>,
    /// Paths carved down to read-only (`protected_paths`, `git_dirs`).
    pub keep_readonly: Vec<PathBuf>,
    /// Paths carved out completely (`unreadable`, `credentials`, `ferret_home`, `<workspace>/.ferret`).
    pub deny_paths: Vec<PathBuf>,
    /// Explicitly readable paths beneath a `deny_paths` ancestor (`analysis_dir`, replay workspace, `.ferret/uploads`).
    pub reopen_read: Vec<PathBuf>,
    /// Explicitly writable paths beneath a `deny_paths` ancestor (`tmp_dir` inside `ferret_home`).
    pub reopen_write: Vec<PathBuf>,
    pub offline: bool,
    pub loopback_all: bool,
    pub loopback_ports: Vec<u16>,
    pub daemon_port: Option<u16>,
    pub unix_sockets: Vec<PathBuf>,
}

/// Network policy enforced by the `SECCOMP_RET_USER_NOTIF` supervisor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct NetPolicy {
    pub loopback_all: bool,
    pub loopback_ports: Vec<u16>,
    pub daemon_port: Option<u16>,
    pub unix_sockets: Vec<PathBuf>,
}

impl NetPolicy {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn from_spec(spec: &LandlockSpec) -> Self {
        Self {
            loopback_all: spec.loopback_all,
            loopback_ports: spec.loopback_ports.clone(),
            daemon_port: spec.daemon_port,
            unix_sockets: spec.unix_sockets.clone(),
        }
    }

    pub(super) fn allows_tcp_port(&self, port: u16) -> bool {
        if port == 0 || self.daemon_port == Some(port) {
            return false;
        }
        self.loopback_all || self.loopback_ports.contains(&port)
    }

    pub(super) fn allows_unix_path(&self, raw: &[u8]) -> bool {
        // Abstract sockets start with NUL (`\0...`): always denied.
        if raw.is_empty() || raw[0] == 0 {
            return false;
        }
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        let Ok(s) = std::str::from_utf8(&raw[..end]) else {
            return false;
        };
        let p = Path::new(s);
        let canon = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        self.unix_sockets.iter().any(|allowed| allowed == p || allowed == &canon)
    }
}

/// Decision for a `sockaddr` inspected from `connect(2)` / `bind(2)` / `getsockname(2)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SockAddrVerdict {
    /// Loopback IPv4/IPv6 with extracted port.
    LoopbackInet { port: u16 },
    /// Non-loopback IPv4/IPv6 or `AF_UNSPEC` (always refused).
    NonLoopbackInet,
    /// `AF_UNIX` filesystem socket (caller checks `allows_unix_path` for `connect`; allowed for local `bind`/`listen`).
    Unix,
    /// `AF_NETLINK` (allowed for libc interface enumeration; cannot leave the host).
    Netlink,
    /// Any other or malformed socket address family (denied fail-closed).
    Other,
}

/// Classify a raw Linux/POSIX `sockaddr` buffer (`sa_family` in native endian, port in network endian).
pub(super) fn classify_sockaddr(addr: &[u8]) -> SockAddrVerdict {
    if addr.len() < 2 {
        return SockAddrVerdict::Other;
    }
    let family = i32::from(u16::from_ne_bytes([addr[0], addr[1]]));
    match family {
        libc::AF_UNSPEC => SockAddrVerdict::NonLoopbackInet,
        libc::AF_INET => {
            if addr.len() < 8 {
                return SockAddrVerdict::NonLoopbackInet;
            }
            let port = u16::from_be_bytes([addr[2], addr[3]]);
            let ip = Ipv4Addr::new(addr[4], addr[5], addr[6], addr[7]);
            if ip.is_loopback() {
                SockAddrVerdict::LoopbackInet { port }
            } else {
                SockAddrVerdict::NonLoopbackInet
            }
        }
        libc::AF_INET6 => {
            if addr.len() < 24 {
                return SockAddrVerdict::NonLoopbackInet;
            }
            let port = u16::from_be_bytes([addr[2], addr[3]]);
            let octets: [u8; 16] = match addr[8..24].try_into() {
                Ok(o) => o,
                Err(_) => return SockAddrVerdict::NonLoopbackInet,
            };
            let ip = Ipv6Addr::from(octets);
            let is_lo = match ip.to_ipv4_mapped() {
                Some(v4) => v4.is_loopback(),
                None => ip.is_loopback(),
            };
            if is_lo {
                SockAddrVerdict::LoopbackInet { port }
            } else {
                SockAddrVerdict::NonLoopbackInet
            }
        }
        libc::AF_UNIX => SockAddrVerdict::Unix,
        #[cfg(target_os = "linux")]
        libc::AF_NETLINK => SockAddrVerdict::Netlink,
        #[cfg(not(target_os = "linux"))]
        16 => SockAddrVerdict::Netlink, // Linux `AF_NETLINK` value for cross-platform tests
        _ => SockAddrVerdict::Other,
    }
}

/// Check whether `connect(2)` to `addr` is permitted under `policy`.
pub(super) fn allow_connect_sockaddr(addr: &[u8], policy: &NetPolicy) -> bool {
    match classify_sockaddr(addr) {
        SockAddrVerdict::LoopbackInet { port } => policy.allows_tcp_port(port),
        SockAddrVerdict::Unix => addr.len() > 2 && policy.allows_unix_path(&addr[2..]),
        SockAddrVerdict::Netlink => true,
        SockAddrVerdict::NonLoopbackInet | SockAddrVerdict::Other => false,
    }
}

/// Check whether `bind(2)` / `listen(2)` on `addr` is permitted (loopback only for IP).
pub(super) fn allow_bind_sockaddr(addr: &[u8], policy: &NetPolicy) -> bool {
    match classify_sockaddr(addr) {
        SockAddrVerdict::LoopbackInet { port } => policy.daemon_port != Some(port),
        SockAddrVerdict::Unix | SockAddrVerdict::Netlink => true,
        SockAddrVerdict::NonLoopbackInet | SockAddrVerdict::Other => false,
    }
}

/// Whether `path` is strictly beneath `root`.
fn strictly_under(path: &Path, root: &Path) -> bool {
    path != root && path.starts_with(root)
}

fn path_depth(path: &Path) -> usize {
    path.components().count()
}

/// Effective access level (`0` = denied, `1` = read-only, `2` = read-write) of `path` under `spec`.
/// Deepest matching rule wins; at identical depth, narrower rules win (`deny_paths` < `keep_readonly`
/// < `reopen_read` < `reopen_write` < `write_roots` < `read_roots`, with `keep_readonly` beating
/// `write_roots`/`reopen_write` and `deny_paths` beating everything).
pub(super) fn effective_level(spec: &LandlockSpec, path: &Path) -> u8 {
    // `(depth, priority, level)`: highest `(depth, priority)` wins.
    let mut best: Option<(usize, u8, u8)> = None;
    let mut consider = |rules: &[PathBuf], priority: u8, level: u8| {
        for r in rules {
            if path.starts_with(r) {
                let cand = (path_depth(r), priority, level);
                if best.is_none_or(|b| (cand.0, cand.1) > (b.0, b.1)) {
                    best = Some(cand);
                }
            }
        }
    };
    consider(&spec.read_roots, 1, 1);
    consider(&spec.write_roots, 2, 2);
    consider(&spec.reopen_write, 3, 2);
    consider(&spec.reopen_read, 4, 1);
    consider(&spec.keep_readonly, 5, 1);
    consider(&spec.deny_paths, 6, 0);
    best.map_or(0, |(_, _, level)| level)
}

/// Expand allow-only Landlock grants around carved-out read-only (`keep_readonly`) and denied
/// (`deny_paths`) subtrees.
///
/// Any granted directory that strictly contains a narrower anchor is not granted directly; instead
/// its immediate non-symlink entries are enumerated and granted (recursing only down directories
/// along the path to a carve-out). Fails closed (`ENOTDIR` or `EACCES`) if an ancestor of a
/// carve-out is not a readable directory.
pub(super) fn expand_grants(spec: &LandlockSpec) -> io::Result<(Vec<PathBuf>, Vec<PathBuf>)> {
    let mut anchors: Vec<(PathBuf, u8)> = Vec::new();
    let all_paths = spec
        .read_roots
        .iter()
        .chain(&spec.write_roots)
        .chain(&spec.keep_readonly)
        .chain(&spec.deny_paths)
        .chain(&spec.reopen_read)
        .chain(&spec.reopen_write);
    for p in all_paths {
        if !anchors.iter().any(|(existing, _)| existing == p) {
            let level = effective_level(spec, p);
            anchors.push((p.clone(), level));
        }
    }
    // Sort shallowest first for deterministic rule order.
    anchors.sort_by(|a, b| path_depth(&a.0).cmp(&path_depth(&b.0)).then_with(|| a.0.cmp(&b.0)));

    let mut read_out: Vec<PathBuf> = Vec::new();
    let mut write_out: Vec<PathBuf> = Vec::new();
    let mut push_grant = |path: PathBuf, level: u8| {
        let target = if level >= 2 { &mut write_out } else { &mut read_out };
        if !target.contains(&path) {
            target.push(path);
        }
    };

    fn apart(
        dir: &Path,
        level: u8,
        narrower: &[&Path],
        anchors: &[(PathBuf, u8)],
        push_grant: &mut dyn FnMut(PathBuf, u8),
    ) -> io::Result<()> {
        let mut entries: Vec<std::fs::DirEntry> = std::fs::read_dir(dir)?.collect::<Result<_, _>>()?;
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            // Skip explicit anchors (handled at their own effective level) and symlinks (a Landlock
            // rule on a symlink follows its target, which could escape the carved tree).
            if anchors.iter().any(|(a, _)| a == &path) || entry.file_type().is_ok_and(|t| t.is_symlink()) {
                continue;
            }
            let beneath: Vec<&Path> = narrower.iter().copied().filter(|n| strictly_under(n, &path)).collect();
            if beneath.is_empty() {
                push_grant(path, level);
            } else if path.is_dir() {
                apart(&path, level, &beneath, anchors, push_grant)?;
            } else if !beneath.iter().any(|n| std::fs::symlink_metadata(n).is_ok()) {
                // A non-directory cannot hold a child path (e.g. `~/.docker` is a regular file while
                // `CREDENTIAL_PATHS` names `~/.docker/config.json`): grant the file itself safely.
                push_grant(path, level);
            } else {
                return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
            }
        }
        Ok(())
    }

    for (path, level) in &anchors {
        if *level == 0 {
            continue;
        }
        let narrower: Vec<&Path> = anchors
            .iter()
            .filter(|(other, other_level)| strictly_under(other, path) && other_level < level)
            .map(|(other, _)| other.as_path())
            .collect();
        if narrower.is_empty() {
            push_grant(path.clone(), *level);
        } else if path.is_dir() {
            apart(path, *level, &narrower, &anchors, &mut push_grant)?;
        } else if std::fs::symlink_metadata(path).is_ok() {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        }
    }
    Ok((read_out, write_out))
}

/// Classic BPF instruction matching Linux `struct sock_filter` (8 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BpfArch {
    X86_64,
    Aarch64,
}

// Classic BPF opcodes & seccomp constants from `<linux/filter.h>` and `<linux/seccomp.h>`.
const LD_W_ABS: u16 = 0x20;
const JMP_JEQ_K: u16 = 0x15;
const JMP_JGE_K: u16 = 0x35;
const ALU_AND_K: u16 = 0x54;
const RET_K: u16 = 0x06;

const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;
const OFFSET_ARGS: u32 = 16;

const X32_BIT: u32 = 0x4000_0000;
const SOCK_TYPE_MASK: u32 = 0xF;

const RET_ALLOW: u32 = 0x7FFF_0000;
const RET_USER_NOTIF: u32 = 0x7FC0_0000;
const RET_ERRNO: u32 = 0x0005_0000;
const LINUX_EPERM: u32 = 1;
const LINUX_EACCES: u32 = 13;

// Linux socket constants (identical on x86_64 and aarch64).
const LINUX_AF_UNIX: u32 = 1;
const LINUX_AF_INET: u32 = 2;
const LINUX_AF_INET6: u32 = 10;
const LINUX_AF_NETLINK: u32 = 16;
const LINUX_SOCK_STREAM: u32 = 1;
const LINUX_IPPROTO_TCP: u32 = 6;

enum Step {
    Insn(u16, Jump, Jump, u32),
    Label(&'static str),
}

#[derive(Clone, Copy)]
enum Jump {
    By(u8),
    To(&'static str),
}

fn assemble(body: &[Step]) -> Vec<SockFilter> {
    let mut labels: Vec<(&str, usize)> = Vec::new();
    let mut count = 0usize;
    for step in body {
        match step {
            Step::Label(name) => labels.push((name, count)),
            Step::Insn(..) => count += 1,
        }
    }
    let resolve = |at: usize, to: Jump| -> u8 {
        match to {
            Jump::By(n) => n,
            Jump::To(name) => {
                let target = labels.iter().find(|(n, _)| *n == name).map_or(at + 1, |(_, idx)| *idx);
                u8::try_from(target.saturating_sub(at + 1)).unwrap_or(0)
            }
        }
    };
    body.iter()
        .filter_map(|s| match s {
            Step::Insn(code, jt, jf, k) => Some((*code, *jt, *jf, *k)),
            Step::Label(_) => None,
        })
        .enumerate()
        .map(|(at, (code, jt, jf, k))| SockFilter { code, jt: resolve(at, jt), jf: resolve(at, jf), k })
        .collect()
}

fn syscall_table(arch: BpfArch) -> (u32, u32, u32, u32, u32, &'static [u32]) {
    // Returns `(audit_arch, socket_nr, connect_nr, bind_nr, listen_nr, kernel_escape_nrs)`.
    match arch {
        BpfArch::X86_64 => (
            0xC000_003E,
            41,  // socket
            42,  // connect
            49,  // bind
            50,  // listen
            &[
                425, // io_uring_setup
                323, // userfaultfd
                101, // ptrace
                321, // bpf
                250, // keyctl
                248, // add_key
                249, // request_key
                310, // process_vm_readv
                311, // process_vm_writev
            ],
        ),
        BpfArch::Aarch64 => (
            0xC000_00B7,
            198, // socket
            203, // connect
            200, // bind
            201, // listen
            &[
                425, // io_uring_setup
                282, // userfaultfd
                117, // ptrace
                280, // bpf
                219, // keyctl
                217, // add_key
                218, // request_key
                270, // process_vm_readv
                271, // process_vm_writev
            ],
        ),
    }
}

/// Seccomp filter refusing foreign architectures, x32, kernel-escape syscalls (`EPERM`), and every
/// `socket(2)` except Unix, Netlink, and IPv4/IPv6 TCP (`EACCES`).
pub(super) fn socket_program(arch: BpfArch) -> Vec<SockFilter> {
    use Jump::{By, To};
    let (audit_arch, nr_socket, _, _, _, escapes) = syscall_table(arch);
    let mut body = vec![
        Step::Insn(LD_W_ABS, By(0), By(0), OFFSET_ARCH),
        Step::Insn(JMP_JEQ_K, By(0), To("eperm"), audit_arch),
        Step::Insn(LD_W_ABS, By(0), By(0), OFFSET_NR),
    ];
    if arch == BpfArch::X86_64 {
        body.push(Step::Insn(JMP_JGE_K, To("eperm"), By(0), X32_BIT));
    }
    for &nr in escapes {
        body.push(Step::Insn(JMP_JEQ_K, To("eperm"), By(0), nr));
    }
    body.extend([
        Step::Insn(JMP_JEQ_K, By(0), To("allow"), nr_socket),
        Step::Insn(LD_W_ABS, By(0), By(0), OFFSET_ARGS), // domain
        Step::Insn(JMP_JEQ_K, To("allow"), By(0), LINUX_AF_UNIX),
        Step::Insn(JMP_JEQ_K, To("allow"), By(0), LINUX_AF_NETLINK),
        Step::Insn(JMP_JEQ_K, To("inet"), By(0), LINUX_AF_INET),
        Step::Insn(JMP_JEQ_K, By(0), To("eacces"), LINUX_AF_INET6),
        Step::Label("inet"),
        Step::Insn(LD_W_ABS, By(0), By(0), OFFSET_ARGS + 8), // type
        Step::Insn(ALU_AND_K, By(0), By(0), SOCK_TYPE_MASK),
        Step::Insn(JMP_JEQ_K, By(0), To("eacces"), LINUX_SOCK_STREAM),
        Step::Insn(LD_W_ABS, By(0), By(0), OFFSET_ARGS + 16), // protocol
        Step::Insn(JMP_JEQ_K, To("allow"), By(0), 0),
        Step::Insn(JMP_JEQ_K, To("allow"), To("eacces"), LINUX_IPPROTO_TCP),
        Step::Label("allow"),
        Step::Insn(RET_K, By(0), By(0), RET_ALLOW),
        Step::Label("eacces"),
        Step::Insn(RET_K, By(0), By(0), RET_ERRNO | LINUX_EACCES),
        Step::Label("eperm"),
        Step::Insn(RET_K, By(0), By(0), RET_ERRNO | LINUX_EPERM),
    ]);
    assemble(&body)
}

/// Seccomp filter sending every `connect`, `bind`, and `listen` to `SECCOMP_RET_USER_NOTIF`.
pub(super) fn notify_program(arch: BpfArch) -> Vec<SockFilter> {
    use Jump::{By, To};
    let (audit_arch, _, nr_connect, nr_bind, nr_listen, _) = syscall_table(arch);
    let mut body = vec![
        Step::Insn(LD_W_ABS, By(0), By(0), OFFSET_ARCH),
        Step::Insn(JMP_JEQ_K, By(0), To("deny"), audit_arch),
        Step::Insn(LD_W_ABS, By(0), By(0), OFFSET_NR),
    ];
    if arch == BpfArch::X86_64 {
        body.push(Step::Insn(JMP_JGE_K, To("deny"), By(0), X32_BIT));
    }
    body.extend([
        Step::Insn(JMP_JEQ_K, To("notify"), By(0), nr_connect),
        Step::Insn(JMP_JEQ_K, To("notify"), By(0), nr_bind),
        Step::Insn(JMP_JEQ_K, To("notify"), By(0), nr_listen),
        Step::Insn(RET_K, By(0), By(0), RET_ALLOW),
        Step::Label("notify"),
        Step::Insn(RET_K, By(0), By(0), RET_USER_NOTIF),
        Step::Label("deny"),
        Step::Insn(RET_K, By(0), By(0), RET_ERRNO | LINUX_EACCES),
    ]);
    assemble(&body)
}

/// Linux `struct seccomp_notif` (80 bytes) and `struct seccomp_notif_resp` (24 bytes).
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct SeccompNotif {
    pub id: u64,
    pub pid: u32,
    pub flags: u32,
    pub nr: i32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct SeccompNotifResp {
    pub id: u64,
    pub val: i64,
    pub error: i32,
    pub flags: u32,
}

const NOTIF_SIZE: usize = 80;
const RESP_SIZE: usize = 24;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const DATA_SIZE: usize = 64;

const fn seccomp_iowr(nr: u64, size: u64, read: bool) -> u64 {
    ((if read { 3 } else { 1 }) << 30) | (size << 16) | ((b'!' as u64) << 8) | nr
}

const IOCTL_NOTIF_RECV: u64 = seccomp_iowr(0, NOTIF_SIZE as u64, true);
const IOCTL_NOTIF_SEND: u64 = seccomp_iowr(1, RESP_SIZE as u64, true);
const IOCTL_NOTIF_ID_VALID: u64 = seccomp_iowr(2, 8, false);

static NEXT_SPEC: AtomicU64 = AtomicU64::new(0);

/// Harness-owned JSON spec file inside `<ferret home>/sandbox/`, deleted on drop.
#[derive(Debug)]
pub(super) struct SpecFile {
    path: PathBuf,
}

impl SpecFile {
    pub(super) fn write(ferret_home: &Path, spec: &LandlockSpec) -> io::Result<Self> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let dir = ferret_home.join("sandbox");
        ferret_core::config::ensure_private_dir(&dir)?;
        let seq = NEXT_SPEC.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = dir.join(format!("landlock-{pid}-{seq}.json"));
        let tmp = dir.join(format!(".landlock-{pid}-{seq}.json"));
        let bytes = serde_json::to_vec(spec).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        let res = (|| {
            f.write_all(&bytes)?;
            f.sync_all()?;
            std::fs::rename(&tmp, &path)
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        res?;
        Ok(Self { path })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SpecFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Build the `ferret __ferret-sandbox landlock --spec <spec> -- /bin/bash -c <script>` command.
pub(super) fn command(spec_path: &Path, helper_exe: &Path, script: &str) -> (String, Vec<String>) {
    (
        helper_exe.display().to_string(),
        vec![
            "__ferret-sandbox".to_string(),
            "landlock".to_string(),
            "--spec".to_string(),
            spec_path.display().to_string(),
            "--".to_string(),
            "/bin/bash".to_string(),
            "-c".to_string(),
            script.to_string(),
        ],
    )
}

pub(super) fn preflight(linux: bool) -> Result<(), String> {
    if !linux {
        return Err("[sandbox] mode = \"landlock\" requires Linux (kernel 6.7+ with Landlock ABI 4+ and seccomp user notifications). Use seatbelt on macOS or explicitly choose unconfined mode = \"none\".".to_string());
    }
    #[cfg(target_os = "linux")]
    {
        native::preflight_kernel()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(())
    }
}

/// Entrypoint for `ferret __ferret-sandbox landlock --spec <file> -- <program> <args…>`.
pub(super) fn run_helper(spec_path: &Path, argv: &[std::ffi::OsString]) -> i32 {
    #[cfg(target_os = "linux")]
    {
        native::run_spec(spec_path, argv)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (spec_path, argv);
        eprintln!("ferret sandbox landlock: Landlock confinement is supported on Linux only");
        126
    }
}

#[cfg(target_os = "linux")]
mod native {
    use super::*;
    use std::ffi::{CString, OsString};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::AtomicI32;
    use std::sync::OnceLock;

    const NR_CREATE_RULESET: libc::c_long = 444;
    const NR_ADD_RULE: libc::c_long = 445;
    const NR_RESTRICT_SELF: libc::c_long = 446;
    const CREATE_RULESET_VERSION: u32 = 1 << 0;
    const RULE_PATH_BENEATH: libc::c_int = 1;
    const RULE_NET_PORT: libc::c_int = 2;

    const NET_BIND_TCP: u64 = 1 << 0;
    const NET_CONNECT_TCP: u64 = 1 << 1;

    const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
    const SCOPE_SIGNAL: u64 = 1 << 1;
    const SCOPE_ABI: u32 = 6;

    const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;
    const SECCOMP_GET_ACTION_AVAIL: libc::c_uint = 2;
    const SECCOMP_GET_NOTIF_SIZES: libc::c_uint = 3;
    const FILTER_FLAG_NEW_LISTENER: libc::c_uint = 1 << 3;
    const USER_NOTIF_FLAG_CONTINUE: u32 = 1;

    const SOCKADDR_MAX: usize = 128;
    const PIDFD_THREAD: libc::c_uint = libc::O_EXCL as libc::c_uint;

    #[cfg(target_arch = "x86_64")]
    const CURRENT_ARCH: BpfArch = BpfArch::X86_64;
    #[cfg(target_arch = "aarch64")]
    const CURRENT_ARCH: BpfArch = BpfArch::Aarch64;

    #[cfg(target_arch = "x86_64")]
    const NR_SECCOMP: libc::c_long = 317;
    #[cfg(target_arch = "aarch64")]
    const NR_SECCOMP: libc::c_long = 277;

    const NR_PIDFD_OPEN: libc::c_long = 434;
    const NR_PIDFD_GETFD: libc::c_long = 438;

    #[repr(C, packed)]
    struct PathBeneath {
        allowed_access: u64,
        parent_fd: i32,
    }

    #[repr(C)]
    struct NetPort {
        allowed_access: u64,
        port: u64,
    }

    #[repr(C)]
    struct RulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
        scoped: u64,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    pub(super) fn abi() -> u32 {
        static ABI: OnceLock<u32> = OnceLock::new();
        *ABI.get_or_init(|| {
            // SAFETY: querying Landlock ABI version passes NULL attr and 0 size.
            let done = unsafe {
                libc::syscall(NR_CREATE_RULESET, std::ptr::null::<libc::c_void>(), 0usize, CREATE_RULESET_VERSION)
            };
            u32::try_from(done).unwrap_or(0)
        })
    }

    fn notifiable() -> bool {
        let action = RET_USER_NOTIF;
        // SAFETY: `action` points to a valid u32 for `SECCOMP_GET_ACTION_AVAIL`.
        if unsafe { libc::syscall(NR_SECCOMP, SECCOMP_GET_ACTION_AVAIL, 0, &action as *const u32) } != 0 {
            return false;
        }
        let mut sizes = [0u16; 3];
        // SAFETY: `sizes` is a 3-element u16 buffer matching `struct seccomp_notif_sizes`.
        if unsafe { libc::syscall(NR_SECCOMP, SECCOMP_GET_NOTIF_SIZES, 0, sizes.as_mut_ptr()) } != 0 {
            return false;
        }
        sizes == [NOTIF_SIZE as u16, RESP_SIZE as u16, DATA_SIZE as u16]
    }

    fn pidfd_open(pid: libc::pid_t, flags: libc::c_uint) -> io::Result<OwnedFd> {
        // SAFETY: integer syscall arguments only.
        let fd = unsafe { libc::syscall(NR_PIDFD_OPEN, pid, flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fresh kernel fd owned exclusively here.
        Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
    }

    fn pidfd_getfd(pidfd: &OwnedFd, target_fd: RawFd) -> Result<OwnedFd, i32> {
        // SAFETY: integer syscall arguments only.
        let fd = unsafe { libc::syscall(NR_PIDFD_GETFD, pidfd.as_raw_fd(), target_fd, 0u32) };
        if fd < 0 {
            return Err(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
        }
        // SAFETY: fresh kernel fd owned exclusively here.
        Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
    }

    fn supervisable() -> bool {
        if let Ok(text) = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope") {
            if text.trim().parse::<i64>().is_ok_and(|scope| scope >= 2) {
                return false;
            }
        }
        let Ok(pfd) = pidfd_open(std::process::id() as libc::pid_t, 0) else {
            return false;
        };
        pidfd_getfd(&pfd, pfd.as_raw_fd()).is_ok()
    }

    pub(super) fn preflight_kernel() -> Result<(), String> {
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            return Err("[sandbox] mode = \"landlock\" supports x86_64 and aarch64 Linux only.".to_string());
        }
        let v = abi();
        if v < NET_ABI {
            return Err(format!(
                "[sandbox] mode = \"landlock\" needs Linux kernel Landlock ABI >= {NET_ABI} for network confinement (this kernel reports ABI {v}). Use [sandbox] mode = \"bubblewrap\" or upgrade the kernel."
            ));
        }
        if !notifiable() {
            return Err("[sandbox] mode = \"landlock\" needs kernel support for SECCOMP_RET_USER_NOTIF. Use [sandbox] mode = \"bubblewrap\" instead.".to_string());
        }
        if !supervisable() {
            return Err("[sandbox] mode = \"landlock\" needs pidfd_getfd with kernel.yama.ptrace_scope < 2 for loopback network supervision. Use [sandbox] mode = \"bubblewrap\" instead.".to_string());
        }
        Ok(())
    }

    fn load_seccomp(prog: &[SockFilter], flags: libc::c_uint) -> io::Result<libc::c_long> {
        // SAFETY: integer arguments only.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let fprog = SockFprog { len: u16::try_from(prog.len()).unwrap_or(0), filter: prog.as_ptr() };
        // SAFETY: `fprog` and `prog` remain valid for the duration of the syscall.
        let ret = unsafe { libc::syscall(NR_SECCOMP, SECCOMP_SET_MODE_FILTER, flags, &fprog as *const SockFprog) };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(ret)
    }

    fn open_o_path(path: &Path, nofollow: bool) -> io::Result<Option<OwnedFd>> {
        let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
            return Ok(None);
        };
        let mut flags = libc::O_PATH | libc::O_CLOEXEC;
        if nofollow {
            flags |= libc::O_NOFOLLOW;
        }
        // SAFETY: `cpath` is NUL-terminated.
        let fd = unsafe { libc::open(cpath.as_ptr(), flags) };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR | libc::EACCES | libc::ELOOP)) {
                return Ok(None);
            }
            return Err(err);
        }
        // SAFETY: fresh fd owned exclusively here.
        Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    fn add_path_rule(ruleset: &OwnedFd, fd: RawFd, version: u32, write: bool) -> io::Result<()> {
        // SAFETY: zeroed `libc::stat` is overwritten by `fstat`.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `st` is valid out-memory.
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        let rule = PathBeneath { allowed_access: fs_rights(version, write, is_dir), parent_fd: fd };
        // SAFETY: `rule` lives for the syscall.
        let done = unsafe {
            libc::syscall(NR_ADD_RULE, ruleset.as_raw_fd(), RULE_PATH_BENEATH, &rule as *const PathBeneath, 0u32)
        };
        if done < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn restrict_landlock(
        read_paths: &[PathBuf],
        write_fds: &[OwnedFd],
        spec: &LandlockSpec,
    ) -> io::Result<()> {
        let version = abi();
        if version < NET_ABI {
            return Err(io::Error::other(format!("Landlock ABI {version} < required {NET_ABI}")));
        }
        let scoped = if version >= SCOPE_ABI { SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL } else { 0 };
        let attr = RulesetAttr {
            handled_access_fs: handled_fs(version),
            handled_access_net: NET_BIND_TCP | NET_CONNECT_TCP,
            scoped,
        };
        let size = if scoped != 0 { 24usize } else { 16usize };
        // SAFETY: `attr` is at least `size` bytes.
        let fd = unsafe { libc::syscall(NR_CREATE_RULESET, &attr as *const RulesetAttr, size, 0u32) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fresh kernel fd owned exclusively here.
        let ruleset = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
        for p in read_paths {
            if let Some(held) = open_o_path(p, false)? {
                add_path_rule(&ruleset, held.as_raw_fd(), version, false)?;
            }
        }
        for held in write_fds {
            add_path_rule(&ruleset, held.as_raw_fd(), version, true)?;
        }
        if !spec.offline {
            // Allow TCP bind on ephemeral port 0 (loopback-checked by seccomp_unotify).
            let bind0 = NetPort { allowed_access: NET_BIND_TCP, port: 0 };
            // SAFETY: `bind0` lives for the syscall.
            if unsafe {
                libc::syscall(NR_ADD_RULE, ruleset.as_raw_fd(), RULE_NET_PORT, &bind0 as *const NetPort, 0u32)
            } < 0
            {
                return Err(io::Error::last_os_error());
            }
            if spec.loopback_all {
                // `loopback_all` relies on `seccomp_unotify` for loopback-only + daemon_port exclusion,
                // so skip `NET_CONNECT_TCP` port-level restriction by allowing connect through a second
                // ruleset or rebuilding without `NET_CONNECT_TCP`. Simpler: when `loopback_all` is true,
                // handle only `NET_BIND_TCP` in Landlock and let `seccomp_unotify` enforce `connect`.
                // Wait: `handled_access_net` above already included `NET_CONNECT_TCP`, so we set
                // `handled_access_net` conditionally below instead.
            } else {
                for &port in &spec.loopback_ports {
                    if port == 0 || spec.daemon_port == Some(port) {
                        continue;
                    }
                    let rule = NetPort { allowed_access: NET_CONNECT_TCP, port: u64::from(port) };
                    // SAFETY: `rule` lives for the syscall.
                    if unsafe {
                        libc::syscall(NR_ADD_RULE, ruleset.as_raw_fd(), RULE_NET_PORT, &rule as *const NetPort, 0u32)
                    } < 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                }
            }
        }
        // SAFETY: integer arguments only.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `ruleset` is an open Landlock ruleset fd.
        if unsafe { libc::syscall(NR_RESTRICT_SELF, ruleset.as_raw_fd(), 0u32) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn restrict_landlock_checked(
        read_paths: &[PathBuf],
        write_fds: &[OwnedFd],
        spec: &LandlockSpec,
    ) -> io::Result<()> {
        if !spec.offline && spec.loopback_all {
            // In `loopback_all` mode, TCP `connect` port filtering is enforced by the `seccomp_unotify`
            // supervisor (which allows any non-daemon loopback port and blocks all non-loopback IPs),
            // while Landlock still governs filesystem, signal/abstract-unix scope, and `NET_BIND_TCP`.
            let version = abi();
            if version < NET_ABI {
                return Err(io::Error::other(format!("Landlock ABI {version} < required {NET_ABI}")));
            }
            let scoped = if version >= SCOPE_ABI { SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL } else { 0 };
            let attr = RulesetAttr {
                handled_access_fs: handled_fs(version),
                handled_access_net: NET_BIND_TCP,
                scoped,
            };
            let size = if scoped != 0 { 24usize } else { 16usize };
            // SAFETY: `attr` is at least `size` bytes.
            let fd = unsafe { libc::syscall(NR_CREATE_RULESET, &attr as *const RulesetAttr, size, 0u32) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: fresh kernel fd owned exclusively here.
            let ruleset = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
            for p in read_paths {
                if let Some(held) = open_o_path(p, false)? {
                    add_path_rule(&ruleset, held.as_raw_fd(), version, false)?;
                }
            }
            for held in write_fds {
                add_path_rule(&ruleset, held.as_raw_fd(), version, true)?;
            }
            let bind0 = NetPort { allowed_access: NET_BIND_TCP, port: 0 };
            // SAFETY: `bind0` lives for the syscall.
            if unsafe {
                libc::syscall(NR_ADD_RULE, ruleset.as_raw_fd(), RULE_NET_PORT, &bind0 as *const NetPort, 0u32)
            } < 0
            {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: integer arguments only.
            if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `ruleset` is an open Landlock ruleset fd.
            if unsafe { libc::syscall(NR_RESTRICT_SELF, ruleset.as_raw_fd(), 0u32) } < 0 {
                return Err(io::Error::last_os_error());
            }
            return Ok(());
        }
        restrict_landlock(read_paths, write_fds, spec)
    }

    fn notif_ioctl(fd: RawFd, req: u64, arg: *mut libc::c_void) -> io::Result<()> {
        // SAFETY: `arg` points to the kernel struct corresponding to `req`.
        if unsafe { libc::ioctl(fd, req as libc::c_ulong, arg) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn notif_valid(listener: &OwnedFd, id: u64) -> bool {
        let mut cookie = id;
        notif_ioctl(listener.as_raw_fd(), IOCTL_NOTIF_ID_VALID, (&mut cookie as *mut u64).cast()).is_ok()
    }

    fn notif_respond(listener: &OwnedFd, id: u64, val: i64, error: i32, flags: u32) {
        let mut resp = SeccompNotifResp { id, val, error, flags };
        let _ = notif_ioctl(listener.as_raw_fd(), IOCTL_NOTIF_SEND, (&mut resp as *mut SeccompNotifResp).cast());
    }

    fn thread_pidfd(tid: u32) -> io::Result<OwnedFd> {
        let tid = tid as libc::pid_t;
        if let Ok(fd) = pidfd_open(tid, PIDFD_THREAD) {
            return Ok(fd);
        }
        let status = std::fs::read(format!("/proc/{tid}/status"))?;
        let text = String::from_utf8_lossy(&status[..status.len().min(4096)]);
        let tgid = text
            .lines()
            .find_map(|line| line.strip_prefix("Tgid:"))
            .and_then(|rest| rest.trim().parse().ok())
            .unwrap_or(tid);
        pidfd_open(tgid, 0)
    }

    fn read_tracee_mem(pid: u32, remote_addr: u64, len: usize) -> io::Result<Vec<u8>> {
        let mut buf = vec![0u8; len];
        if len == 0 {
            return Ok(buf);
        }
        let local = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: len };
        let remote = libc::iovec { iov_base: remote_addr as *mut libc::c_void, iov_len: len };
        // SAFETY: `local` points to `buf` of length `len`; `remote` is read by the kernel in `pid`.
        let n = unsafe { libc::process_vm_readv(pid as libc::pid_t, &local, 1, &remote, 1, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        buf.truncate(n as usize);
        Ok(buf)
    }

    fn handle_notif(listener: &OwnedFd, notif: &SeccompNotif, policy: &NetPolicy) {
        let (_, _, nr_connect, nr_bind, nr_listen, _) = syscall_table(CURRENT_ARCH);
        let nr = notif.nr as u32;
        if nr == nr_connect {
            let fd = notif.args[0] as RawFd;
            let addr_ptr = notif.args[1];
            let Ok(len) = usize::try_from(notif.args[2] as i32) else {
                notif_respond(listener, notif.id, 0, -libc::EINVAL, 0);
                return;
            };
            if len == 0 || len > SOCKADDR_MAX {
                notif_respond(listener, notif.id, 0, -libc::EINVAL, 0);
                return;
            }
            let Ok(addr) = read_tracee_mem(notif.pid, addr_ptr, len) else {
                notif_respond(listener, notif.id, 0, -libc::EFAULT, 0);
                return;
            };
            if !notif_valid(listener, notif.id) {
                return;
            }
            if !allow_connect_sockaddr(&addr, policy) {
                notif_respond(listener, notif.id, 0, -libc::EACCES, 0);
                return;
            }
            if classify_sockaddr(&addr) == SockAddrVerdict::Netlink {
                notif_respond(listener, notif.id, 0, 0, USER_NOTIF_FLAG_CONTINUE);
                return;
            }
            // Execute `connect(2)` from the supervisor on the duplicated fd so a concurrent tracee
            // thread cannot swap `sockaddr` in memory after validation (zero TOCTOU).
            let Ok(pfd) = thread_pidfd(notif.pid) else {
                notif_respond(listener, notif.id, 0, -libc::EACCES, 0);
                return;
            };
            if !notif_valid(listener, notif.id) {
                return;
            }
            let held = match pidfd_getfd(&pfd, fd) {
                Ok(h) => h,
                Err(libc::EBADF) => {
                    notif_respond(listener, notif.id, 0, -libc::EBADF, 0);
                    return;
                }
                Err(_) => {
                    notif_respond(listener, notif.id, 0, -libc::EACCES, 0);
                    return;
                }
            };
            // SAFETY: `addr` is our private validated copy of length `addr.len()`.
            let rc = unsafe {
                libc::connect(held.as_raw_fd(), addr.as_ptr().cast::<libc::sockaddr>(), addr.len() as libc::socklen_t)
            };
            if rc == 0 {
                notif_respond(listener, notif.id, 0, 0, 0);
            } else {
                let err = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
                notif_respond(listener, notif.id, 0, -err, 0);
            }
            return;
        }
        if nr == nr_bind {
            let addr_ptr = notif.args[1];
            let Ok(len) = usize::try_from(notif.args[2] as i32) else {
                notif_respond(listener, notif.id, 0, 0, USER_NOTIF_FLAG_CONTINUE);
                return;
            };
            if len > SOCKADDR_MAX {
                notif_respond(listener, notif.id, 0, 0, USER_NOTIF_FLAG_CONTINUE);
                return;
            }
            let Ok(addr) = read_tracee_mem(notif.pid, addr_ptr, len) else {
                notif_respond(listener, notif.id, 0, 0, USER_NOTIF_FLAG_CONTINUE);
                return;
            };
            if !notif_valid(listener, notif.id) {
                return;
            }
            if !allow_bind_sockaddr(&addr, policy) {
                notif_respond(listener, notif.id, 0, -libc::EACCES, 0);
            } else {
                notif_respond(listener, notif.id, 0, 0, USER_NOTIF_FLAG_CONTINUE);
            }
            return;
        }
        if nr == nr_listen {
            let fd = notif.args[0] as RawFd;
            let backlog = notif.args[1] as libc::c_int;
            let Ok(pfd) = thread_pidfd(notif.pid) else {
                notif_respond(listener, notif.id, 0, -libc::EACCES, 0);
                return;
            };
            if !notif_valid(listener, notif.id) {
                return;
            }
            let held = match pidfd_getfd(&pfd, fd) {
                Ok(h) => h,
                Err(libc::EBADF) => {
                    notif_respond(listener, notif.id, 0, -libc::EBADF, 0);
                    return;
                }
                Err(_) => {
                    notif_respond(listener, notif.id, 0, -libc::EACCES, 0);
                    return;
                }
            };
            let mut name = [0u8; SOCKADDR_MAX];
            let mut size = SOCKADDR_MAX as libc::socklen_t;
            // SAFETY: `name` holds `SOCKADDR_MAX` bytes.
            if unsafe { libc::getsockname(held.as_raw_fd(), name.as_mut_ptr().cast(), &mut size) } != 0 {
                let err = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
                notif_respond(listener, notif.id, 0, -err, 0);
                return;
            }
            let bound = &name[..(size as usize).min(SOCKADDR_MAX)];
            if !allow_bind_sockaddr(bound, policy) {
                notif_respond(listener, notif.id, 0, -libc::EACCES, 0);
                return;
            }
            // SAFETY: integer arguments only.
            if unsafe { libc::listen(held.as_raw_fd(), backlog) } != 0 {
                let err = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
                notif_respond(listener, notif.id, 0, -err, 0);
                return;
            }
            notif_respond(listener, notif.id, 0, 0, 0);
            return;
        }
        notif_respond(listener, notif.id, 0, -libc::ENOSYS, 0);
    }

    fn supervise(listener: OwnedFd, policy: NetPolicy) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || loop {
            let mut pfd = libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: valid single `pollfd`.
            if unsafe { libc::poll(&mut pfd, 1, -1) } < 0 {
                if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            if pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                break;
            }
            if pfd.revents & libc::POLLIN == 0 {
                continue;
            }
            let mut notif = SeccompNotif::default();
            if let Err(err) =
                notif_ioctl(listener.as_raw_fd(), IOCTL_NOTIF_RECV, (&mut notif as *mut SeccompNotif).cast())
            {
                if matches!(err.raw_os_error(), Some(libc::ENOENT | libc::EINTR)) {
                    continue;
                }
                break;
            }
            handle_notif(&listener, &notif, &policy);
        })
    }

    fn send_fd(sock: RawFd, fd: RawFd) -> io::Result<()> {
        let mut byte = [0u8; 1];
        let mut iov = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
        // SAFETY: aligned CMSG buffer sized via `CMSG_SPACE`.
        let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
        let mut cmsg_buf = vec![0u8; cmsg_space];
        // SAFETY: zeroed `msghdr` initialized field by field.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_space;
        // SAFETY: `msg` has valid `msg_control` buffer of `cmsg_space` bytes.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if cmsg.is_null() {
                return Err(io::Error::other("CMSG_FIRSTHDR returned null"));
            }
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as usize;
            std::ptr::copy_nonoverlapping(&fd as *const RawFd as *const u8, libc::CMSG_DATA(cmsg), std::mem::size_of::<RawFd>());
            if libc::sendmsg(sock, &msg, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    fn recv_fd(sock: RawFd) -> io::Result<OwnedFd> {
        let mut byte = [0u8; 1];
        let mut iov = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
        // SAFETY: `CMSG_SPACE` for one `RawFd`.
        let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
        let mut cmsg_buf = vec![0u8; cmsg_space];
        // SAFETY: zeroed `msghdr` initialized field by field.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_space;
        // SAFETY: valid buffers for `recvmsg`.
        let n = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if n <= 0 {
            return Err(if n == 0 {
                io::Error::new(io::ErrorKind::UnexpectedEof, "child closed handoff socket before sending listener")
            } else {
                io::Error::last_os_error()
            });
        }
        // SAFETY: `msg` was populated by `recvmsg`.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                    let mut received: RawFd = -1;
                    std::ptr::copy_nonoverlapping(
                        libc::CMSG_DATA(cmsg),
                        &mut received as *mut RawFd as *mut u8,
                        std::mem::size_of::<RawFd>(),
                    );
                    if received >= 0 {
                        return Ok(OwnedFd::from_raw_fd(received));
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
        Err(io::Error::other("no file descriptor received via SCM_RIGHTS"))
    }

    static CHILD_PID: AtomicI32 = AtomicI32::new(0);

    extern "C" fn forward_signal(sig: libc::c_int) {
        let pid = CHILD_PID.load(Ordering::SeqCst);
        if pid > 0 {
            // SAFETY: `kill(2)` is async-signal-safe.
            unsafe {
                libc::kill(pid, sig);
            }
        }
    }

    fn load_verified_spec(path: &Path) -> io::Result<LandlockSpec> {
        let meta = std::fs::symlink_metadata(path)?;
        if !meta.file_type().is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Landlock spec must be a regular file"));
        }
        // SAFETY: `geteuid(2)` has no preconditions.
        let uid = unsafe { libc::geteuid() };
        if meta.uid() != uid {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "Landlock spec is not owned by this user"));
        }
        let bytes = std::fs::read(path)?;
        serde_json::from_slice(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    pub(super) fn run_spec(spec_path: &Path, argv: &[OsString]) -> i32 {
        if argv.is_empty() {
            eprintln!("ferret sandbox landlock: missing target command");
            return 126;
        }
        if let Err(why) = preflight_kernel() {
            eprintln!("ferret sandbox landlock: {why}");
            return 126;
        }
        let spec = match load_verified_spec(spec_path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("ferret sandbox landlock: cannot load spec {}: {e}", spec_path.display());
                return 126;
            }
        };
        let (read_paths, write_paths) = match expand_grants(&spec) {
            Ok(g) => g,
            Err(e) => {
                eprintln!("ferret sandbox landlock: cannot expand filesystem grants: {e}");
                return 126;
            }
        };
        let mut write_fds = Vec::with_capacity(write_paths.len());
        for p in &write_paths {
            match open_o_path(p, true) {
                Ok(Some(fd)) => write_fds.push(fd),
                Ok(None) => {}
                Err(e) => {
                    eprintln!("ferret sandbox landlock: cannot pin writable path {}: {e}", p.display());
                    return 126;
                }
            }
        }
        // Prepare `execvp` CStrings before forking.
        let cargs: Vec<CString> = match argv.iter().map(|a| CString::new(a.as_bytes())).collect() {
            Ok(v) => v,
            Err(_) => {
                eprintln!("ferret sandbox landlock: command argument contains NUL");
                return 126;
            }
        };
        let mut arg_ptrs: Vec<*const libc::c_char> = cargs.iter().map(|s| s.as_ptr()).collect();
        arg_ptrs.push(std::ptr::null());

        // Become subreaper so detached children remain descendants reachable by `pidfd_getfd`.
        // SAFETY: integer arguments only.
        if !spec.offline && unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } != 0 {
            eprintln!("ferret sandbox landlock: prctl(PR_SET_CHILD_SUBREAPER) failed: {}", io::Error::last_os_error());
            return 126;
        }

        // Socketpair for `SCM_RIGHTS` seccomp listener handoff (only when `!spec.offline`).
        let mut socks = [-1i32; 2];
        if !spec.offline {
            // SAFETY: `socks` is a 2-element i32 array.
            if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, socks.as_mut_ptr()) }
                != 0
            {
                eprintln!("ferret sandbox landlock: socketpair failed: {}", io::Error::last_os_error());
                return 126;
            }
        }
        // Error pipe (`O_CLOEXEC`) so any child failure before `execvp` surfaces clearly.
        let mut err_pipe = [-1i32; 2];
        // SAFETY: `err_pipe` is a 2-element i32 array.
        if unsafe { libc::pipe2(err_pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            eprintln!("ferret sandbox landlock: pipe2 failed: {}", io::Error::last_os_error());
            return 126;
        }

        // SAFETY: `getpid(2)` has no preconditions.
        let parent_pid = unsafe { libc::getpid() };
        // SAFETY: this helper runs single-threaded before Tokio starts; child performs confinement and `execvp`.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            eprintln!("ferret sandbox landlock: fork failed: {}", io::Error::last_os_error());
            return 126;
        }

        if pid == 0 {
            // Child process.
            // SAFETY: closing parent pipe/socket ends in child.
            unsafe {
                libc::close(err_pipe[0]);
                if socks[0] >= 0 {
                    libc::close(socks[0]);
                }
            }
            let fail = |msg: &str, code: i32| -> ! {
                // SAFETY: writing error message to `err_pipe[1]` before `_exit`.
                unsafe {
                    let _ = libc::write(err_pipe[1], msg.as_ptr().cast(), msg.len());
                    libc::_exit(code);
                }
            };
            // SAFETY: integer arguments only.
            if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0
                || unsafe { libc::getppid() } != parent_pid
            {
                fail("parent exited before confinement", 126);
            }

            if spec.offline {
                // Offline: deny-all seccomp filter + Landlock empty TCP ruleset.
                let deny_bytes = super::super::linux::filter_for_current_arch();
                let filters: Vec<SockFilter> = deny_bytes
                    .chunks_exact(8)
                    .map(|c| SockFilter {
                        code: u16::from_ne_bytes([c[0], c[1]]),
                        jt: c[2],
                        jf: c[3],
                        k: u32::from_ne_bytes([c[4], c[5], c[6], c[7]]),
                    })
                    .collect();
                if let Err(e) = load_seccomp(&filters, 0) {
                    fail(&format!("offline seccomp failed: {e}"), 126);
                }
            } else {
                // Install socket/escape filter, then `SECCOMP_RET_USER_NOTIF` listener and hand it to parent.
                if let Err(e) = load_seccomp(&socket_program(CURRENT_ARCH), 0) {
                    fail(&format!("socket seccomp filter failed: {e}"), 126);
                }
                let listener_fd = match load_seccomp(&notify_program(CURRENT_ARCH), FILTER_FLAG_NEW_LISTENER) {
                    Ok(fd) => fd as RawFd,
                    Err(e) => fail(&format!("seccomp_unotify listener failed: {e}"), 126),
                };
                if let Err(e) = send_fd(socks[1], listener_fd) {
                    fail(&format!("listener handoff failed: {e}"), 126);
                }
                // SAFETY: closing listener fd in child now that parent owns a copy.
                unsafe {
                    libc::close(listener_fd);
                }
                // Wait for 1-byte ACK confirming supervisor thread is running before `execvp`.
                let mut ack = [0u8; 1];
                // SAFETY: `ack` is 1 byte on stack.
                if unsafe { libc::read(socks[1], ack.as_mut_ptr().cast(), 1) } != 1 {
                    fail("parent supervisor did not acknowledge listener", 126);
                }
                // SAFETY: done with handoff socket.
                unsafe {
                    libc::close(socks[1]);
                }
            }

            if let Err(e) = restrict_landlock_checked(&read_paths, &write_fds, &spec) {
                fail(&format!("landlock_restrict_self failed: {e}"), 126);
            }
            drop(write_fds);

            // SAFETY: `arg_ptrs` is NUL-terminated array of valid CStrings.
            unsafe {
                libc::execvp(arg_ptrs[0], arg_ptrs.as_ptr());
            }
            let err = io::Error::last_os_error();
            fail(&format!("exec {} failed: {err}", cargs[0].to_string_lossy()), 127);
        }

        // Parent process.
        // SAFETY: closing child ends of pipe/socket.
        unsafe {
            libc::close(err_pipe[1]);
            if socks[1] >= 0 {
                libc::close(socks[1]);
            }
        }
        drop(write_fds);

        let supervisor = if !spec.offline {
            match recv_fd(socks[0]) {
                Ok(listener) => {
                    let handle = supervise(listener, NetPolicy::from_spec(&spec));
                    let ack = [1u8; 1];
                    // SAFETY: writing 1-byte ACK to child.
                    let _ = unsafe { libc::write(socks[0], ack.as_ptr().cast(), 1) };
                    // SAFETY: done with handoff socket.
                    unsafe {
                        libc::close(socks[0]);
                    }
                    Some(handle)
                }
                Err(e) => {
                    // SAFETY: cleaning up socket and killing child on failed handoff.
                    unsafe {
                        libc::close(socks[0]);
                        libc::kill(pid, libc::SIGKILL);
                    }
                    eprintln!("ferret sandbox landlock: {e}");
                    None
                }
            }
        } else {
            None
        };

        // Read any confinement/exec error message from the child before waiting.
        let mut err_buf = Vec::new();
        let mut chunk = [0u8; 256];
        loop {
            // SAFETY: reading from `err_pipe[0]` into `chunk`.
            let n = unsafe { libc::read(err_pipe[0], chunk.as_mut_ptr().cast(), chunk.len()) };
            if n <= 0 {
                break;
            }
            err_buf.extend_from_slice(&chunk[..n as usize]);
        }
        // SAFETY: done reading error pipe.
        unsafe {
            libc::close(err_pipe[0]);
        }
        if !err_buf.is_empty() {
            eprintln!("ferret sandbox landlock: {}", String::from_utf8_lossy(&err_buf));
        }

        CHILD_PID.store(pid, Ordering::SeqCst);
        for sig in [libc::SIGTERM, libc::SIGQUIT, libc::SIGHUP] {
            // SAFETY: `forward_signal` calls only async-signal-safe `kill(2)` and atomic load.
            unsafe {
                libc::signal(sig, forward_signal as *const () as libc::sighandler_t);
            }
        }

        let code = loop {
            let mut status: libc::c_int = 0;
            // Reap any subreaper orphans until `pid` itself finishes.
            // SAFETY: valid out-pointer `status`.
            let done = unsafe { libc::waitpid(-1, &mut status, 0) };
            if done < 0 {
                if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break 1;
            }
            if done == pid {
                if libc::WIFEXITED(status) {
                    break libc::WEXITSTATUS(status);
                }
                if libc::WIFSIGNALED(status) {
                    break 128 + libc::WTERMSIG(status);
                }
            }
        };
        CHILD_PID.store(0, Ordering::SeqCst);
        if let Some(handle) = supervisor {
            let _ = handle.join();
        }
        code
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inet4(ip: [u8; 4], port: u16) -> Vec<u8> {
        let mut out = (libc::AF_INET as u16).to_ne_bytes().to_vec();
        out.extend(port.to_be_bytes());
        out.extend(ip);
        out.extend([0u8; 8]);
        out
    }

    fn inet6(ip: Ipv6Addr, port: u16) -> Vec<u8> {
        let mut out = (libc::AF_INET6 as u16).to_ne_bytes().to_vec();
        out.extend(port.to_be_bytes());
        out.extend([0u8; 4]); // flowinfo
        out.extend(ip.octets());
        out.extend([0u8; 4]); // scope_id
        out
    }

    fn unix_addr(path: &str) -> Vec<u8> {
        let mut out = (libc::AF_UNIX as u16).to_ne_bytes().to_vec();
        out.extend(path.as_bytes());
        out.push(0);
        out
    }

    #[test]
    fn landlock_rights_and_seccomp_structs_match_kernel_abi() {
        assert_eq!(handled_fs(0), 0);
        assert_eq!(handled_fs(1), (1 << 13) - 1);
        assert_eq!(handled_fs(2), (1 << 14) - 1);
        assert_eq!(handled_fs(4), (1 << 15) - 1);
        assert_eq!(handled_fs(5), (1 << 16) - 1);
        assert_eq!(fs_rights(5, false, true), FS_READ);
        assert_eq!(fs_rights(5, false, false), FS_EXECUTE | FS_READ_FILE);
        assert_eq!(fs_rights(5, true, false), FS_FILE);

        assert_eq!(std::mem::size_of::<SeccompNotif>(), NOTIF_SIZE);
        assert_eq!(std::mem::size_of::<SeccompNotifResp>(), RESP_SIZE);
        assert_eq!(IOCTL_NOTIF_RECV, 0xC050_2100);
        assert_eq!(IOCTL_NOTIF_SEND, 0xC018_2101);
        assert_eq!(IOCTL_NOTIF_ID_VALID, 0x4008_2102);
    }

    #[test]
    fn seccomp_programs_assemble_for_x86_64_and_aarch64() {
        for arch in [BpfArch::X86_64, BpfArch::Aarch64] {
            let sock = socket_program(arch);
            assert!(sock.iter().any(|i| i.k == (RET_ERRNO | LINUX_EPERM)));
            assert!(sock.iter().any(|i| i.k == (RET_ERRNO | LINUX_EACCES)));
            assert!(sock.iter().any(|i| i.k == RET_ALLOW));
            // `io_uring_setup` (425) must be denied on both architectures.
            assert!(sock.iter().any(|i| i.code == JMP_JEQ_K && i.k == 425));

            let notif = notify_program(arch);
            assert!(notif.iter().any(|i| i.k == RET_USER_NOTIF));
            assert!(notif.iter().any(|i| i.k == RET_ALLOW));
            let (_, _, nr_connect, nr_bind, nr_listen, _) = syscall_table(arch);
            for nr in [nr_connect, nr_bind, nr_listen] {
                assert!(notif.iter().any(|i| i.code == JMP_JEQ_K && i.k == nr));
            }
        }
    }

    #[test]
    fn sockaddr_policy_enforces_loopback_ports_daemon_port_and_unix_sockets() {
        let policy = NetPolicy {
            loopback_all: false,
            loopback_ports: vec![18080, 5432],
            daemon_port: Some(7878),
            unix_sockets: vec![PathBuf::from("/run/allowed.sock")],
        };
        assert!(allow_connect_sockaddr(&inet4([127, 0, 0, 1], 18080), &policy));
        assert!(allow_connect_sockaddr(&inet6(Ipv6Addr::LOCALHOST, 5432), &policy));
        assert!(allow_connect_sockaddr(&inet6(Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped(), 18080), &policy));
        // Wrong port, daemon port, or non-loopback IP on allowed port must all be denied.
        assert!(!allow_connect_sockaddr(&inet4([127, 0, 0, 1], 9999), &policy));
        assert!(!allow_connect_sockaddr(&inet4([127, 0, 0, 1], 7878), &policy));
        assert!(!allow_connect_sockaddr(&inet4([10, 0, 0, 1], 18080), &policy));
        assert!(!allow_connect_sockaddr(&inet4([0, 0, 0, 0], 18080), &policy));
        assert!(!allow_connect_sockaddr(&inet6(Ipv6Addr::UNSPECIFIED, 18080), &policy));
        assert!(!allow_connect_sockaddr(&(libc::AF_UNSPEC as u16).to_ne_bytes(), &policy));
        // Unix sockets: only allowlisted filesystem path, never abstract sockets.
        assert!(allow_connect_sockaddr(&unix_addr("/run/allowed.sock"), &policy));
        assert!(!allow_connect_sockaddr(&unix_addr("/run/docker.sock"), &policy));
        let mut abstract_unix = (libc::AF_UNIX as u16).to_ne_bytes().to_vec();
        abstract_unix.extend(b"\0abstract");
        assert!(!allow_connect_sockaddr(&abstract_unix, &policy));

        // `loopback_all` still blocks daemon_port and non-loopback IPs.
        let all = NetPolicy { loopback_all: true, ..policy.clone() };
        assert!(allow_connect_sockaddr(&inet4([127, 0, 0, 1], 9999), &all));
        assert!(!allow_connect_sockaddr(&inet4([127, 0, 0, 1], 7878), &all));
        assert!(!allow_connect_sockaddr(&inet4([192, 168, 1, 1], 9999), &all));

        // `bind`/`listen`: loopback allowed (except daemon_port), non-loopback denied.
        assert!(allow_bind_sockaddr(&inet4([127, 0, 0, 1], 0), &policy));
        assert!(allow_bind_sockaddr(&inet6(Ipv6Addr::LOCALHOST, 8000), &policy));
        assert!(!allow_bind_sockaddr(&inet4([0, 0, 0, 0], 8000), &policy));
        assert!(!allow_bind_sockaddr(&inet4([127, 0, 0, 1], 7878), &policy));
    }

    #[test]
    fn expand_grants_carves_protected_and_denied_trees_and_reopens_exceptions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("canon");
        let ws = root.join("ws");
        let home = root.join("ferret-home");
        let tmp = home.join("sessions/s1/tmp");
        let analysis = home.join("sessions/s1/analysis");
        for d in [
            ws.join("src"),
            ws.join(".git/hooks"),
            ws.join(".ferret/uploads"),
            ws.join(".ferret/oracle-secrets"),
            ws.join("locked"),
            home.join("keys"),
            tmp.clone(),
            analysis.clone(),
        ] {
            std::fs::create_dir_all(d).expect("mkdir");
        }
        std::fs::write(ws.join("src/main.rs"), "fn main() {}").expect("write");
        std::fs::write(ws.join("README.md"), "hi").expect("write");
        std::fs::write(home.join("token"), "secret").expect("write");
        // Plant a symlink at top level of `ws`: must never be granted directly.
        std::os::unix::fs::symlink(home.join("token"), ws.join("escape_link")).expect("symlink");

        let spec = LandlockSpec {
            read_roots: vec![root.clone()],
            write_roots: vec![ws.clone()],
            keep_readonly: vec![ws.join(".git"), ws.join("locked")],
            deny_paths: vec![home.clone(), ws.join(".ferret")],
            reopen_read: vec![analysis.clone(), ws.join(".ferret/uploads")],
            reopen_write: vec![tmp.clone()],
            offline: false,
            loopback_all: false,
            loopback_ports: vec![18080],
            daemon_port: Some(7878),
            unix_sockets: Vec::new(),
        };
        let (read, write) = expand_grants(&spec).expect("expand");

        // Workspace src/ and README.md stay writable; `.git`, `locked`, `.ferret`, and symlink are excluded from write.
        assert!(write.contains(&ws.join("src")), "{write:?}");
        assert!(write.contains(&ws.join("README.md")), "{write:?}");
        assert!(write.contains(&tmp), "{write:?}");
        assert!(!write.contains(&ws), "{write:?}");
        assert!(!write.contains(&ws.join(".git")), "{write:?}");
        assert!(!write.contains(&ws.join("locked")), "{write:?}");
        assert!(!write.contains(&ws.join(".ferret")), "{write:?}");
        assert!(!write.contains(&ws.join("escape_link")), "{write:?}");

        // `.git`, `locked`, `.ferret/uploads`, and `analysis` are readable; `ferret-home` and `.ferret/oracle-secrets` are not.
        assert!(read.contains(&ws.join(".git")), "{read:?}");
        assert!(read.contains(&ws.join("locked")), "{read:?}");
        assert!(read.contains(&ws.join(".ferret/uploads")), "{read:?}");
        assert!(read.contains(&analysis), "{read:?}");
        assert!(!read.contains(&home), "{read:?}");
        assert!(!read.contains(&home.join("token")), "{read:?}");
        assert!(!read.contains(&ws.join(".ferret")), "{read:?}");
        assert!(!read.contains(&ws.join(".ferret/oracle-secrets")), "{read:?}");
    }
}
