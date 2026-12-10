//! Loopback TCP <-> Unix-socket relay for crossing Linux Bubblewrap's isolated network namespace.
//!
//! CONTRACT.
//!
//! Under `bwrap --unshare-all`, the confined process runs in a private network namespace whose
//! loopback interface (`127.0.0.1`) reaches nothing on the host. A Unix domain socket named by a
//! filesystem path crosses network namespaces when its parent directory is bind-mounted into the
//! sandbox.
//!
//! - **Outside (`Relay::start`)**: owned by the daemon (`Arc<Relay>` on [`super::Sandbox`]). Creates
//!   a private `0700` directory (keeping the socket path well below `SUN_LEN`), binds one `0600`
//!   Unix socket `out-<port>.sock` for each allowed loopback TCP port (never `0` and never
//!   `daemon_port`), and forwards accepted Unix streams to `127.0.0.1:<port>` on the host.
//!   Dropping the last `Arc<Relay>` shuts down every listener and deletes the relay directory.
//! - **Inside (`run_inside`)**: invoked inside the `bwrap` namespace as
//!   `/run/ferret-helper __ferret-sandbox bwrap-relay --dir /run/ferret-relay -- <program> <args…>`.
//!   Scans `--dir` for `out-<port>.sock`, binds `127.0.0.1:<port>` (and `[::1]:<port>` best-effort)
//!   inside the isolated namespace, forwards connections across `out-<port>.sock`, spawns `<program>`,
//!   propagates termination signals, and exits with `<program>`'s status.

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// Conservative maximum relay directory path length so `<dir>/out-65535.sock` fits `sun_path`
/// on both Linux (108 bytes) and macOS (104 bytes) with room to spare.
const MAX_RELAY_DIR_LEN: usize = 84;

/// Maximum time a relay connection waits for the far listener to appear during startup races.
const DIAL_PATIENCE: Duration = Duration::from_secs(10);

static NEXT_RELAY: AtomicU64 = AtomicU64::new(0);

enum Stream {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl Stream {
    fn try_clone(&self) -> io::Result<Self> {
        match self {
            Self::Tcp(s) => s.try_clone().map(Self::Tcp),
            Self::Unix(s) => s.try_clone().map(Self::Unix),
        }
    }

    fn shutdown(&self, how: Shutdown) {
        let _ = match self {
            Self::Tcp(s) => s.shutdown(how),
            Self::Unix(s) => s.shutdown(how),
        };
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.read(buf),
            Self::Unix(s) => s.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.write(buf),
            Self::Unix(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.flush(),
            Self::Unix(s) => s.flush(),
        }
    }
}

enum Listener {
    Tcp(TcpListener),
    Unix(UnixListener),
}

impl Listener {
    fn accept(&self) -> io::Result<Stream> {
        match self {
            Self::Tcp(l) => l.accept().map(|(s, _)| Stream::Tcp(s)),
            Self::Unix(l) => l.accept().map(|(s, _)| Stream::Unix(s)),
        }
    }

    fn raw_fd(&self) -> i32 {
        match self {
            Self::Tcp(l) => l.as_raw_fd(),
            Self::Unix(l) => l.as_raw_fd(),
        }
    }
}

#[derive(Clone)]
enum Far {
    Tcp(u16),
    Unix(PathBuf),
}

impl Far {
    fn dial(&self) -> io::Result<Stream> {
        let until = Instant::now() + DIAL_PATIENCE;
        loop {
            let tried = match self {
                Self::Tcp(port) => TcpStream::connect(("127.0.0.1", *port)).map(Stream::Tcp),
                Self::Unix(path) => UnixStream::connect(path).map(Stream::Unix),
            };
            match tried {
                Err(err)
                    if matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ECONNREFUSED))
                        && Instant::now() < until =>
                {
                    thread::sleep(Duration::from_millis(25));
                }
                done => return done,
            }
        }
    }
}

/// One active listener forwarding accepted streams bidirectionally to `far`.
pub(super) struct Bridge {
    listener: Arc<Listener>,
}

impl std::fmt::Debug for Bridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bridge").field("fd", &self.listener.raw_fd()).finish()
    }
}

impl Bridge {
    fn start(listener: Listener, far: Far) -> Self {
        let listener = Arc::new(listener);
        let taking = Arc::clone(&listener);
        let _ = thread::Builder::new().name("ferret-relay-accept".into()).spawn(move || {
            while let Ok(client) = taking.accept() {
                let far = far.clone();
                let _ = thread::Builder::new().name("ferret-relay-conn".into()).spawn(move || {
                    if let Ok(dialled) = far.dial() {
                        splice(client, dialled);
                    }
                });
            }
        });
        Self { listener }
    }

    fn stop(&self) {
        // SAFETY: `raw_fd()` belongs to the open listener socket held by `self.listener`; shutting it
        // down wakes any blocked `accept(2)` so the acceptor thread exits promptly.
        unsafe {
            libc::shutdown(self.listener.raw_fd(), libc::SHUT_RDWR);
        }
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.stop();
    }
}

fn splice(one: Stream, other: Stream) {
    let (Ok(one_back), Ok(other_back)) = (one.try_clone(), other.try_clone()) else {
        return;
    };
    let back = thread::spawn(move || pump(other_back, one_back));
    pump(one, other);
    let _ = back.join();
}

fn pump(mut src: Stream, mut dst: Stream) {
    match io::copy(&mut src, &mut dst) {
        Ok(_) => dst.shutdown(Shutdown::Write),
        Err(_) => {
            src.shutdown(Shutdown::Both);
            dst.shutdown(Shutdown::Both);
        }
    }
}

/// Filter allowed loopback ports, stripping `0`, duplicates, and the daemon's own port.
pub(super) fn effective_ports(ports: &[u16], daemon_port: Option<u16>) -> Vec<u16> {
    let mut out = Vec::new();
    for &p in ports {
        if p == 0 || daemon_port == Some(p) || out.contains(&p) {
            continue;
        }
        out.push(p);
    }
    out
}

/// Create a private `0700` relay directory short enough for Unix socket paths.
fn create_relay_dir(ferret_home: &Path) -> io::Result<PathBuf> {
    let seq = NEXT_RELAY.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let preferred_parent = ferret_home.join("sandbox");
    let preferred = preferred_parent.join(format!("r-{pid}-{seq}"));
    let candidate = if preferred.as_os_str().len() <= MAX_RELAY_DIR_LEN {
        ferret_core::config::ensure_private_dir(&preferred_parent)?;
        preferred
    } else {
        // SAFETY: `getuid` has no preconditions and cannot fail.
        let uid = unsafe { libc::getuid() };
        PathBuf::from(format!("/tmp/fr-{uid}-{pid}-{seq}"))
    };
    std::fs::DirBuilder::new().mode(0o700).create(&candidate)?;
    std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o700))?;
    std::fs::canonicalize(&candidate)
}

/// Host-side loopback relay owned by a `Sandbox` for the lifetime of a Linux Bubblewrap session.
#[derive(Debug)]
pub(super) struct Relay {
    dir: PathBuf,
    ports: Vec<u16>,
    bridges: Vec<Bridge>,
}

impl Relay {
    /// Start outside Unix-socket listeners for each allowed loopback port (excluding `daemon_port`).
    pub(super) fn start(ferret_home: &Path, ports: &[u16], daemon_port: Option<u16>) -> io::Result<Self> {
        let allowed = effective_ports(ports, daemon_port);
        if allowed.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Bubblewrap loopback relay requires at least one allowed non-daemon port.",
            ));
        }
        let dir = create_relay_dir(ferret_home)?;
        let mut bridges = Vec::with_capacity(allowed.len());
        for &port in &allowed {
            let sock = dir.join(format!("out-{port}.sock"));
            let listener = match UnixListener::bind(&sock) {
                Ok(l) => l,
                Err(e) => {
                    drop(bridges);
                    let _ = std::fs::remove_dir_all(&dir);
                    return Err(e);
                }
            };
            if let Err(e) = std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)) {
                drop(listener);
                drop(bridges);
                let _ = std::fs::remove_dir_all(&dir);
                return Err(e);
            }
            bridges.push(Bridge::start(Listener::Unix(listener), Far::Tcp(port)));
        }
        Ok(Self { dir, ports: allowed, bridges })
    }

    pub(super) fn dir(&self) -> &Path {
        &self.dir
    }

    pub(super) fn ports(&self) -> &[u16] {
        &self.ports
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        for bridge in &self.bridges {
            bridge.stop();
        }
        self.bridges.clear();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Start inside-namespace TCP listeners for every `out-<port>.sock` present in `dir`.
pub(super) fn start_inside(dir: &Path) -> io::Result<Vec<Bridge>> {
    let mut names: Vec<String> = std::fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    let mut bridges = Vec::new();
    for name in names {
        let Some(port) = name
            .strip_prefix("out-")
            .and_then(|rest| rest.strip_suffix(".sock"))
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|&p| p > 0)
        else {
            continue;
        };
        let sock = dir.join(&name);
        let v4 = TcpListener::bind(("127.0.0.1", port))?;
        bridges.push(Bridge::start(Listener::Tcp(v4), Far::Unix(sock.clone())));
        // Best-effort IPv6 loopback listener so `http://[::1]:<port>` also works when IPv6 lo is up.
        if let Ok(v6) = TcpListener::bind(("::1", port)) {
            bridges.push(Bridge::start(Listener::Tcp(v6), Far::Unix(sock)));
        }
    }
    Ok(bridges)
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

/// Entrypoint for `ferret __ferret-sandbox bwrap-relay --dir <dir> -- <program> <args…>`.
pub(super) fn run_inside(dir: &Path, argv: &[OsString]) -> i32 {
    if argv.is_empty() {
        eprintln!("ferret sandbox relay: missing target command");
        return 126;
    }
    #[cfg(target_os = "linux")]
    {
        // Re-assert PDEATHSIG inside the bwrap child because AppArmor transitions on `bwrap` clear it.
        // SAFETY: `prctl(PR_SET_PDEATHSIG, SIGKILL)` takes integer arguments only.
        unsafe {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
        }
    }
    let bridges = match start_inside(dir) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("ferret sandbox relay: cannot bind loopback bridge in {}: {e}", dir.display());
            return 126;
        }
    };
    let mut cmd = std::process::Command::new(&argv[0]);
    cmd.args(&argv[1..]);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `getpid(2)` has no preconditions.
        let relay_pid = unsafe { libc::getpid() };
        // SAFETY: closure invokes only async-signal-safe `prctl(2)` and `getppid(2)`.
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != relay_pid {
                    return Err(io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ferret sandbox relay: cannot execute {}: {e}", Path::new(&argv[0]).display());
            return 127;
        }
    };
    let pid = i32::try_from(child.id()).unwrap_or(0);
    CHILD_PID.store(pid, Ordering::SeqCst);
    for sig in [libc::SIGTERM, libc::SIGQUIT, libc::SIGHUP] {
        // SAFETY: `forward_signal` calls only async-signal-safe `kill(2)` and atomic load.
        unsafe {
            libc::signal(sig, forward_signal as *const () as libc::sighandler_t);
        }
    }
    let code = match child.wait() {
        Ok(status) => status.code().unwrap_or_else(|| status.signal().map(|s| 128 + s).unwrap_or(1)),
        Err(_) => 1,
    };
    CHILD_PID.store(0, Ordering::SeqCst);
    drop(bridges);
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start_echo_server() -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind echo");
        let port = listener.local_addr().expect("addr").port();
        thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                thread::spawn(move || {
                    if let Ok(mut out) = stream.try_clone() {
                        let _ = io::copy(&mut stream, &mut out);
                    }
                });
            }
        });
        port
    }

    fn free_port() -> u16 {
        TcpListener::bind(("127.0.0.1", 0)).expect("bind free").local_addr().expect("addr").port()
    }

    #[test]
    fn effective_ports_strips_zero_duplicates_and_daemon_port() {
        assert_eq!(effective_ports(&[0, 8080, 7878, 8080, 9000], Some(7878)), vec![8080, 9000]);
        assert!(effective_ports(&[0, 7878], Some(7878)).is_empty());
    }

    #[test]
    fn outside_and_inside_relay_carries_loopback_traffic_end_to_end() {
        let dir = tempfile::tempdir().expect("tempdir");
        let echo_port = start_echo_server();
        let relay = Relay::start(dir.path(), &[echo_port, 7878], Some(7878)).expect("start outside relay");
        assert_eq!(relay.ports(), &[echo_port]);
        assert!(relay.dir().join(format!("out-{echo_port}.sock")).exists());
        assert!(!relay.dir().join("out-7878.sock").exists());

        // Direct test of outside Unix socket -> host TCP echo server.
        let mut unix_client = UnixStream::connect(relay.dir().join(format!("out-{echo_port}.sock"))).expect("unix");
        unix_client.write_all(b"ferret-relay-ok").expect("write");
        unix_client.shutdown(Shutdown::Write).expect("shutdown");
        let mut echoed = Vec::new();
        unix_client.read_to_end(&mut echoed).expect("read");
        assert_eq!(echoed, b"ferret-relay-ok");

        // End-to-end test of inside TCP listener -> outside Unix socket -> host TCP echo server
        // (using a distinct port inside so both can coexist in the same test netns).
        let inside_port = free_port();
        let inside_dir = tempfile::Builder::new().prefix("fr-in-").tempdir_in("/tmp").expect("short tmp");
        let outer_sock = inside_dir.path().join(format!("out-{inside_port}.sock"));
        let outer_listener = UnixListener::bind(&outer_sock).expect("bind outer");
        let outer_bridge = Bridge::start(Listener::Unix(outer_listener), Far::Tcp(echo_port));

        let inside_bridges = start_inside(inside_dir.path()).expect("start inside");
        assert!(!inside_bridges.is_empty());

        let mut tcp_client = TcpStream::connect(("127.0.0.1", inside_port)).expect("tcp connect");
        tcp_client.write_all(b"through-both-halves").expect("write tcp");
        tcp_client.shutdown(Shutdown::Write).expect("shutdown tcp");
        let mut reply = Vec::new();
        tcp_client.read_to_end(&mut reply).expect("read tcp");
        assert_eq!(reply, b"through-both-halves");

        drop(inside_bridges);
        drop(outer_bridge);
        let relay_dir = relay.dir().to_path_buf();
        drop(relay);
        assert!(!relay_dir.exists(), "relay dir must be cleaned up on drop");
    }
}
