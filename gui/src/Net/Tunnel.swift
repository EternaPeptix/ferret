import Foundation
import Darwin

/// Manages the SSH port-forward to a daemon that binds loopback on another host, and the token fetch.
/// See gui/DESIGN.md "Tunnel". Exactly one tunnel is alive at a time.
///
/// - `open(_:)` for a `.sshTunnel` connection: derive the browser URL and the ssh forward from ONE validated
///   `Forward` endpoint (same port at both ends), wait for the child the last `close()` stopped to exit, then
///   spawn `/bin/sh -c 'exec 3<&0; (exec <&3 3<&- >/dev/null 2>&1; cat; kill -TERM $$ 2>/dev/null) & exec 3<&- /usr/bin/ssh "$@" </dev/null' -- <args>`
///   with `standardInput` bound to a watchdog `Pipe` held by `Tunnel` (so `ferret-desk` crash/`SIGKILL` delivers
///   kernel pipe EOF -> `SIGTERM` to `ssh`, while `ssh` exiting on its own still fires `terminationHandler` immediately),
///   using `-L 127.0.0.1:<port>:127.0.0.1:<port>` (the SAME port number at both ends, because the daemon only
///   accepts its own port in the Host/Origin headers; a busy port is an error, never a different port), wait
///   (poll-connect, ~10 s) until the forward answers, then (if `.fetchOverSsh`) `ssh -o BatchMode=yes
///   -o ClearAllForwardings=yes <sshHost> cat ~/.ferret/token` (multiplexing off too), extract the last non-empty
///   line and validate it, and check the child is still running. Returns `Ready(baseURL: "http://127.0.0.1:<port>", token:)`
///   or throws a `TunnelError` whose message includes ssh stderr.
/// - `close()` SIGTERMs the ssh child, SIGKILLs after a short grace. Idempotent.
/// - A `.direct` connection does not use this type.
final class Tunnel: @unchecked Sendable {
    struct Ready { let baseURL: String; let token: String? }

    enum TunnelError: Error, CustomStringConvertible {
        case spawnFailed(String)
        case forwardTimedOut(String, permanent: Bool = false)
        case badToken(String, permanent: Bool = true)
        case portBusy(Int)
        case exited(String, permanent: Bool = false)

        /// True when retrying automatically with backoff cannot help (busy port, bad config, SSH auth/host-key
        /// failure, invalid/missing remote token) and would only wipe diagnostics or hammer the SSH server.
        var isPermanent: Bool {
            switch self {
            case .spawnFailed, .portBusy: return true
            case .forwardTimedOut(_, let p), .badToken(_, let p), .exited(_, let p): return p
            }
        }

        var description: String {
            switch self {
            case .spawnFailed(let s): return "could not start the SSH tunnel: \(s)"
            case .forwardTimedOut(let s, _): return "the SSH tunnel did not come up: \(s)"
            case .badToken(let s, _): return "could not read the daemon token: \(s)"
            case .portBusy(let p):
                return "local port \(p) is already in use. ferret-desk needs 127.0.0.1:\(p) free for this connection: "
                    + "the daemon accepts only its own port number, so any forward must use port \(p) on both ends. "
                    + "Stop whatever is listening on port \(p) (`lsof -nP -iTCP:\(p) -sTCP:LISTEN` names it; a leftover "
                    + "ssh from an earlier ferret-desk run can hold it), or move one of the daemons to another port with "
                    + "[daemon] bind in its config (if you move the remote one, change this connection's port to match)."
            case .exited(let s, _): return "the SSH tunnel closed: \(s)"
            }
        }
    }

    /// Thread-safe accumulator for a child's stderr.
    private final class Sink: @unchecked Sendable {
        private let lock = NSLock()
        private var data = Data()
        private var ended = false
        func append(_ d: Data) { lock.lock(); data.append(d); if data.count > 65_536 { data = data.suffix(32_768) }; lock.unlock() }
        /// The pipe reached end-of-file: everything the child printed is in.
        func end() { lock.withLock { ended = true } }
        /// Blocks up to ~0.5 s for end-of-file, so the line ssh prints as it exits is not missed.
        func waitForEnd() {
            for _ in 0..<50 {
                if lock.withLock({ ended }) { return }
                usleep(10_000)
            }
        }
        /// `waitForEnd()` for async callers.
        func awaitEnd() async {
            for _ in 0..<50 {
                if lock.withLock({ ended }) || Task.isCancelled { return }
                try? await Task.sleep(nanoseconds: 10_000_000)
            }
        }
        /// The last non-empty line, for a one-line disconnect reason.
        var lastLine: String {
            lock.lock(); defer { lock.unlock() }
            let lines = String(decoding: data, as: UTF8.self).split(whereSeparator: \.isNewline)
            return lines.last(where: { !$0.trimmingCharacters(in: .whitespaces).isEmpty })
                .map { $0.trimmingCharacters(in: .whitespaces) } ?? ""
        }
        var text: String {
            lock.lock(); defer { lock.unlock() }
            // ssh repeats itself (one "open failed" per probe): keep each distinct line once, last few only.
            var seen = Set<String>(), lines: [String] = []
            for l in String(decoding: data, as: UTF8.self).split(whereSeparator: \.isNewline) {
                let t = l.trimmingCharacters(in: .whitespaces)
                if !t.isEmpty && seen.insert(t).inserted { lines.append(t) }
            }
            return lines.suffix(3).joined(separator: "; ")
        }
    }

    private let lock = NSLock()
    private var ssh: Process?
    private var stderrSink: Sink?
    private var closing = false
    /// Monotonic generation bumped on every `open()`, `close()`, and `closeBlocking()` so an older
    /// `open()` suspended across `waitForExitingChild()` can never overwrite a newer `ssh` child.
    private var openGen: UInt64 = 0
    /// All tunnel children stopped by `close()` / `close(only:)` until they have exited: their
    /// listener may hold the port for a moment, and `closeBlocking()` must ensure every one dies on quit.
    private var stopping: [ObjectIdentifier: Process] = [:]
    /// Write-ends of the parent-EOF watchdog pipes keyed by tunnel `Process` identity.
    private var watchdogPipes: [ObjectIdentifier: FileHandle] = [:]
    /// Active one-shot `fetchToken` children so app quit/teardown kills them too.
    private var tokenProcs: [UUID: Process] = [:]
    private var _onUnexpectedExit: (@Sendable (String, @escaping @Sendable () -> Bool) -> Void)?

    /// Called (on an arbitrary thread) with the reason if the ssh child exits without `close()` having been
    /// asked, and a check the receiver runs again when it acts on the report (after any hop to another
    /// thread): true only while that child is still this tunnel's current one.
    var onUnexpectedExit: (@Sendable (String, @escaping @Sendable () -> Bool) -> Void)? {
        get { lock.withLock { _onUnexpectedExit } }
        set { lock.withLock { _onUnexpectedExit = newValue } }
    }

    static let forwardDeadline: TimeInterval = 10

    /// The daemon checks the port in Host and Origin, so the browser-visible and remote ports must
    /// match. Keep the URL and ssh arguments derived from the same validated endpoint.
    struct Forward: Sendable {
        let port: Int

        init?(remotePort: Int) {
            guard (1...65535).contains(remotePort) else { return nil }
            port = remotePort
        }

        var baseURL: String { "http://127.0.0.1:\(port)" }

        func arguments(host: String) -> [String] { Tunnel.tunnelArguments(host: host, port: port) }

        var unavailable: String { TunnelError.portBusy(port).description }

        func failure(_ stderr: String) -> String {
            Tunnel.isBindFailure(stderr, port: port) ? stderr + " — " + unavailable : stderr
        }
    }

    enum HealthzProbe: Equatable, Sendable {
        case ok
        case httpStatus(Int)
        case unreachable
    }

    func open(_ connection: Connection, fetchRemoteToken: Bool? = nil) async throws -> Ready {
        guard connection.mode == .sshTunnel else {
            throw TunnelError.spawnFailed("not an SSH connection")
        }
        guard ConnectionStore.isValidSSHHost(connection.sshHost) else {
            throw TunnelError.spawnFailed("the SSH host is empty or malformed")
        }
        guard let forward = Forward(remotePort: connection.remotePort) else {
            throw TunnelError.spawnFailed("the remote port is out of range")
        }
        let myGen = beginOpen()
        await waitForExitingChild()
        if Task.isCancelled || !isCurrentOpenGen(myGen) { throw CancellationError() }
        if Tunnel.canConnect(port: forward.port) { throw TunnelError.portBusy(forward.port) }

        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sh")
        p.arguments = Tunnel.watchdogShellArguments(sshArguments: forward.arguments(host: connection.sshHost))
        let err = Pipe()
        let watchdog = Pipe()
        let sink = Sink()
        err.fileHandleForReading.readabilityHandler = { h in
            let d = h.availableData
            if d.isEmpty { h.readabilityHandler = nil; sink.end() } else { sink.append(d) }
        }
        p.standardError = err
        p.standardOutput = FileHandle.nullDevice
        p.standardInput = watchdog
        p.terminationHandler = { [weak self] proc in
            guard let self else { return }
            self.closeWatchdogPipe(for: proc)
            self.lock.lock()
            let intentional = self.closing || self.ssh !== proc
            self.lock.unlock()
            if !intentional {
                // Off Foundation's queue: let the pipe drain so the line ssh prints as it died is in.
                let isCurrent: @Sendable () -> Bool = { [weak self] in self?.isCurrent(proc) ?? false }
                DispatchQueue.global().async {
                    sink.waitForEnd()
                    // A close() or a newer open() during the wait makes this exit someone else's business.
                    guard isCurrent() else { return }
                    let msg = forward.failure(sink.lastLine)
                    self.onUnexpectedExit?(msg.isEmpty ? "ssh exited with status \(proc.terminationStatus)" : msg, isCurrent)
                }
            }
        }
        let superseded: Bool = lock.withLock {
            guard self.openGen == myGen, !Task.isCancelled else { return true }
            closing = false
            ssh = p
            stderrSink = sink
            watchdogPipes[ObjectIdentifier(p)] = watchdog.fileHandleForWriting
            return false
        }
        if superseded {
            err.fileHandleForReading.readabilityHandler = nil
            try? err.fileHandleForReading.close()
            try? err.fileHandleForWriting.close()
            try? watchdog.fileHandleForReading.close()
            try? watchdog.fileHandleForWriting.close()
            sink.end()
            throw CancellationError()
        }
        do { try p.run() } catch {
            err.fileHandleForReading.readabilityHandler = nil
            try? err.fileHandleForReading.close()
            try? err.fileHandleForWriting.close()
            try? watchdog.fileHandleForReading.close()
            closeWatchdogPipe(for: p)
            sink.end()
            lock.withLock {
                if ssh === p { ssh = nil; stderrSink = nil }
            }
            throw TunnelError.spawnFailed(error.localizedDescription)
        }
        // If close() or a newer open() raced while p.run() was launching, terminate p immediately.
        let racedAfterLaunch: Bool = lock.withLock { self.openGen != myGen || self.ssh !== p }
        if racedAfterLaunch {
            close(only: p)
            throw CancellationError()
        }

        // Wait for the forward, and for the daemon behind it to answer /healthz.
        let deadline = Date().addingTimeInterval(Tunnel.forwardDeadline)
        var portUp = false
        var lastHTTPStatus: Int? = nil
        while true {
            try await failIfExited(p, sink: sink, port: forward.port, host: connection.sshHost)
            if Tunnel.canConnect(port: forward.port) {
                portUp = true
                switch await Tunnel.probeHealthz(port: forward.port) {
                case .ok:
                    lastHTTPStatus = 200
                case .httpStatus(let code):
                    lastHTTPStatus = code
                case .unreachable:
                    break
                }
                // Stop immediately on 200 (ready) or 403 (Host/port refusal — verifyIdentity will report it clearly).
                if lastHTTPStatus == 200 || lastHTTPStatus == 403 { break }
            }
            try await failIfExited(p, sink: sink, port: forward.port, host: connection.sshHost)
            if Date() >= deadline {
                let msg = sink.text
                close(only: p)
                let why: String
                if let code = lastHTTPStatus {
                    why = "the forward is up and \(connection.sshHost):\(connection.remotePort) answered HTTP \(code) instead of 200 (is something else listening on that port?)"
                } else if portUp {
                    why = "the forward is up but nothing answered on \(connection.sshHost):\(connection.remotePort) (is the daemon running?)"
                } else {
                    why = "no answer within \(Int(Tunnel.forwardDeadline)) s"
                }
                throw TunnelError.forwardTimedOut(msg.isEmpty ? why : "\(why) — \(msg)", permanent: false)
            }
            try? await Task.sleep(nanoseconds: 150_000_000)
        }

        var token: String? = nil
        let shouldFetch = fetchRemoteToken ?? (connection.tokenSource == .fetchOverSsh)
        if shouldFetch && lastHTTPStatus == 200 {
            do { token = try await fetchToken(host: connection.sshHost) } catch {
                close(only: p)
                throw error
            }
        }
        if Task.isCancelled || !isCurrentOpenGen(myGen) { close(only: p); throw CancellationError() }
        // The forward may have died during the token fetch; the caller only learns of an exit from here.
        if !p.isRunning {
            await sink.awaitEnd()
            let msg = sink.lastLine
            close(only: p)
            let perm = Tunnel.isBindFailure(msg, port: forward.port)
                || msg.lowercased().contains("address already in use")
                || Tunnel.sshAuthHint(stderr: msg, host: connection.sshHost) != nil
            throw TunnelError.exited(msg.isEmpty ? "ssh exited with status \(p.terminationStatus)" : msg, permanent: perm)
        }
        return Ready(baseURL: forward.baseURL, token: token)
    }

    private func closeWatchdogPipe(for proc: Process) {
        let handle: FileHandle? = lock.withLock { watchdogPipes.removeValue(forKey: ObjectIdentifier(proc)) }
        try? handle?.close()
    }

    private func beginOpen() -> UInt64 {
        let (gen, prev): (UInt64, Process?) = lock.withLock {
            openGen &+= 1
            closing = true
            let p = ssh
            ssh = nil
            stderrSink = nil
            if let p { stopping[ObjectIdentifier(p)] = p }
            return (openGen, p)
        }
        if let prev { stop(prev) }
        return gen
    }

    private func isCurrentOpenGen(_ gen: UInt64) -> Bool {
        lock.withLock { openGen == gen }
    }

    private func failIfExited(_ p: Process, sink: Sink, port: Int, host: String) async throws {
        if Task.isCancelled { close(only: p); throw CancellationError() }
        if !p.isRunning {
            await sink.awaitEnd()
            let msg = sink.text
            close(only: p)
            if Tunnel.isBindFailure(msg, port: port) { throw TunnelError.portBusy(port) }
            let base = msg.isEmpty ? "ssh exited with status \(p.terminationStatus)" : msg
            if let hint = Tunnel.sshAuthHint(stderr: base, host: host) {
                throw TunnelError.forwardTimedOut("\(base) — \(hint)", permanent: true)
            }
            // An unrelated `LocalForward` collision in ~/.ssh/config is permanent too, surfaced verbatim.
            let otherBindBusy = base.lowercased().contains("address already in use")
            throw TunnelError.forwardTimedOut(base, permanent: otherBindBusy)
        }
    }

    /// True while the ssh child of the current tunnel is still running.
    var isRunning: Bool { lock.withLock { ssh?.isRunning ?? false } }

    /// The last line the current child wrote to stderr ("" when none or no child): why it exited.
    var lastErrorLine: String { lock.withLock { stderrSink?.lastLine ?? "" } }

    /// True while `p` is the current child and no `close()` has been asked.
    private func isCurrent(_ p: Process) -> Bool { lock.withLock { ssh === p && !closing } }

    func close() { close(only: nil) }

    /// Stops the current child. With `only`, stops exactly that child: when it is still the current one the
    /// tunnel is closed as usual; when it is not (a newer `open()` or a `close()` came first) just that
    /// process is stopped and the current state is left alone, so a superseded `open()` never leaves its own
    /// ssh running and never stops the tunnel a newer `open()` started.
    private func close(only: Process?) {
        lock.lock()
        if let only, ssh !== only {
            if only.isRunning { stopping[ObjectIdentifier(only)] = only }
            lock.unlock()
            stop(only)
            return
        }
        openGen &+= 1
        closing = true
        let p = ssh
        ssh = nil
        stderrSink = nil
        if let p { stopping[ObjectIdentifier(p)] = p }
        lock.unlock()
        guard let p else { return }
        stop(p)
    }

    /// SIGTERM, then SIGKILL after a short grace (off the caller's thread).
    private func stop(_ p: Process) {
        let key = ObjectIdentifier(p)
        closeWatchdogPipe(for: p)
        if p.isRunning {
            lock.withLock { stopping[key] = p }
            p.terminate()
            let pid = p.processIdentifier
            // Escalate off the caller's thread so quit/teardown never blocks on a stuck ssh.
            DispatchQueue.global().async { [weak self] in
                for _ in 0..<20 {                     // ~2 s grace
                    if !p.isRunning {
                        self?.lock.withLock { _ = self?.stopping.removeValue(forKey: key) }
                        return
                    }
                    usleep(100_000)
                }
                if p.isRunning {
                    kill(pid, SIGKILL)
                    for _ in 0..<10 {
                        if !p.isRunning { break }
                        usleep(20_000)
                    }
                }
                self?.lock.withLock {
                    if !p.isRunning { _ = self?.stopping.removeValue(forKey: key) }
                }
            }
        } else {
            lock.withLock { _ = stopping.removeValue(forKey: key) }
        }
    }

    /// Synchronous variant for app quit: SIGTERM, brief wait, SIGKILL on all tracked children.
    func closeBlocking() {
        let (tracked, pipes): ([Process], [FileHandle]) = lock.withLock {
            openGen &+= 1
            closing = true
            var procs: [ObjectIdentifier: Process] = stopping
            if let p = ssh {
                procs[ObjectIdentifier(p)] = p
                stopping[ObjectIdentifier(p)] = p
                ssh = nil
                stderrSink = nil
            }
            for p in tokenProcs.values { procs[ObjectIdentifier(p)] = p }
            let handles = Array(watchdogPipes.values)
            watchdogPipes.removeAll()
            return (Array(procs.values), handles)
        }
        for h in pipes { try? h.close() }
        let alive = tracked.filter { $0.isRunning }
        if alive.isEmpty {
            lock.withLock {
                stopping = stopping.filter { $0.value.isRunning }
                tokenProcs = tokenProcs.filter { $0.value.isRunning }
            }
            return
        }
        let targets = alive.map { ($0, $0.processIdentifier) }
        for (p, _) in targets { p.terminate() }
        for _ in 0..<10 {
            if !targets.contains(where: { $0.0.isRunning }) { break }
            usleep(100_000)
        }
        var killed = false
        for (p, pid) in targets where p.isRunning {
            kill(pid, SIGKILL)
            killed = true
        }
        if killed {
            for _ in 0..<10 {
                if !targets.contains(where: { $0.0.isRunning }) { break }
                usleep(10_000)
            }
        }
        lock.withLock {
            stopping = stopping.filter { $0.value.isRunning }
            tokenProcs = tokenProcs.filter { $0.value.isRunning }
        }
    }

    /// Waits for children stopped by `close()` / `close(only:)` to exit (bounded: `stop()` SIGKILLs
    /// after ~2 s), so that only a listener that is not ferret-desk's own is reported as a busy port.
    private func waitForExitingChild() async {
        let pending = lock.withLock { Array(stopping.values) }
        guard !pending.isEmpty else { return }
        for _ in 0..<60 {
            if Task.isCancelled || !pending.contains(where: { $0.isRunning }) { break }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        lock.withLock { stopping = stopping.filter { $0.value.isRunning } }
    }

    // MARK: token

    static func tokenFetchArguments(host: String) -> [String] {
        ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ClearAllForwardings=yes"]
            + noMultiplexing + ["--", host, "cat ~/.ferret/token"]
    }

    /// Extracts the 64-character lowercase-hex token from the last non-empty stdout line so non-interactive
    /// remote shell banners do not cause token validation to fail.
    static func extractFetchedToken(from stdout: String) -> String? {
        let candidate = stdout
            .split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .last(where: { !$0.isEmpty })
        guard let candidate, ConnectionStore.isValidToken(candidate) else { return nil }
        return candidate
    }

    func fetchToken(host: String) async throws -> String {
        let tokenID = UUID()
        let r = await Tunnel.runCapture("/usr/bin/ssh",
                                        Tunnel.tokenFetchArguments(host: host),
                                        timeout: 20) { [weak self] proc in
            guard let self else { return }
            self.lock.withLock {
                if let proc { self.tokenProcs[tokenID] = proc } else { self.tokenProcs.removeValue(forKey: tokenID) }
            }
        }
        if Task.isCancelled { throw CancellationError() }
        guard r.status == 0 else {
            let m = r.stderr.isEmpty ? "ssh exited with status \(r.status)" : r.stderr
            if let hint = Tunnel.sshAuthHint(stderr: m, host: host) {
                throw TunnelError.badToken("\(m) — \(hint)", permanent: true)
            }
            throw TunnelError.badToken(m, permanent: Tunnel.isPermanentTokenFetchFailure(stderr: m))
        }
        guard let t = Tunnel.extractFetchedToken(from: r.stdout) else {
            throw TunnelError.badToken("~/.ferret/token on \(host) is not 64 lowercase hex characters", permanent: true)
        }
        return t
    }

    /// Non-destructive pre-flight check for `ConnectionEditor`: verifies non-interactive SSH access, token
    /// availability (`.fetchOverSsh` or `.manual`), and remote loopback `/healthz?nonce=` HMAC proof without
    /// binding a local port or disturbing `AppState.active`.
    static func testSSHConnection(host: String,
                                  port: Int,
                                  tokenSource: Connection.TokenSource,
                                  manualToken: String?) async throws -> String {
        guard ConnectionStore.isValidSSHHost(host) else {
            throw TunnelError.spawnFailed("the SSH host is empty or malformed")
        }
        guard (1...65535).contains(port) else {
            throw TunnelError.spawnFailed("the remote port must be 1–65535")
        }
        let tok: String
        if tokenSource == .fetchOverSsh {
            let probeTunnel = Tunnel()
            tok = try await probeTunnel.fetchToken(host: host)
        } else {
            guard let manualToken, ConnectionStore.isValidToken(manualToken) else {
                throw TunnelError.badToken("no valid 64-character hex token provided", permanent: true)
            }
            tok = manualToken
        }
        guard let nonce = DaemonClient.randomNonce() else {
            throw TunnelError.forwardTimedOut("could not generate random nonce", permanent: false)
        }
        let remoteURL = "http://127.0.0.1:\(port)/healthz?nonce=\(nonce)"
        let script = """
        if command -v curl >/dev/null 2>&1; then \
        curl -sS -m 5 -H 'Host: 127.0.0.1:\(port)' -w '\\n%{http_code}' '\(remoteURL)'; \
        elif command -v python3 >/dev/null 2>&1; then \
        python3 -c 'import sys,urllib.request,urllib.error
        u=sys.argv[1]
        try:
         r=urllib.request.urlopen(u,timeout=5)
         sys.stdout.write(r.read().decode("utf-8","replace")+"\\n"+str(r.status))
        except urllib.error.HTTPError as e:
         sys.stdout.write(e.read().decode("utf-8","replace")+"\\n"+str(e.code))' '\(remoteURL)'; \
        elif command -v wget >/dev/null 2>&1; then \
        b=$(wget -qO- -T 5 '\(remoteURL)') && printf '%s\\n200' "$b"; \
        else echo '__NO_HTTP_TOOL__'; fi
        """
        let args = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ClearAllForwardings=yes"]
            + noMultiplexing + ["--", host, script]
        let r = await runCapture("/usr/bin/ssh", args, timeout: 15)
        if Task.isCancelled { throw CancellationError() }
        guard r.status == 0 else {
            let detail = r.stderr.isEmpty ? "could not reach \(host):\(port) (exit \(r.status))" : r.stderr
            if let hint = sshAuthHint(stderr: detail, host: host) {
                throw TunnelError.forwardTimedOut("\(detail) — \(hint)", permanent: true)
            }
            throw TunnelError.forwardTimedOut("SSH reached \(host), but \(host):\(port) did not answer (\(detail)). Is ferret running there?", permanent: false)
        }
        let trimmed = r.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed == "__NO_HTTP_TOOL__" {
            return "SSH and token verified on \(host) (install curl or python3 there to pre-verify port \(port))."
        }
        let lines = trimmed.split(whereSeparator: \.isNewline)
        guard let last = lines.last, let code = Int(last.trimmingCharacters(in: .whitespaces)) else {
            throw TunnelError.forwardTimedOut("SSH reached \(host), but \(host):\(port) returned an unexpected answer.", permanent: false)
        }
        let body = lines.dropLast().joined(separator: "\n")
        let outcome = DaemonClient.classifyIdentity(
            status: code,
            data: Data(body.utf8),
            token: tok,
            nonce: nonce,
            baseURL: "http://127.0.0.1:\(port)"
        )
        if let fail = outcome.failure {
            throw TunnelError.forwardTimedOut(fail, permanent: true)
        }
        return "Verified ferret daemon on \(host):\(port)."
    }

    /// True when `cat ~/.ferret/token` over SSH failed due to a missing/unreadable file rather than a
    /// transient SSH transport/network timeout.
    static func isPermanentTokenFetchFailure(stderr: String) -> Bool {
        let low = stderr.lowercased()
        return low.contains("no such file or directory")
            || low.contains("cannot open")
            || low.contains("is a directory")
            || (low.contains("permission denied") && low.contains("token"))
    }

    struct Captured { var status: Int32; var stdout: String; var stderr: String }

    private static func terminateWithEscalation(_ p: Process, graceSeconds: Double = 1.0) {
        guard p.isRunning else { return }
        let pid = p.processIdentifier
        p.terminate()
        DispatchQueue.global().async {
            let steps = max(1, Int(graceSeconds / 0.1))
            for _ in 0..<steps {
                if !p.isRunning { return }
                usleep(100_000)
            }
            if p.isRunning { kill(pid, SIGKILL) }
        }
    }

    /// Run a short-lived child, capture its output, kill it after `timeout` seconds or on Task cancellation.
    static func runCapture(_ path: String,
                           _ args: [String],
                           timeout: TimeInterval,
                           onProcess: (@Sendable (Process?) -> Void)? = nil) async -> Captured {
        if Task.isCancelled {
            return Captured(status: -1, stdout: "", stderr: "cancelled")
        }
        final class Box: @unchecked Sendable {
            let lock = NSLock()
            var proc: Process?
            var cancelled = false
            var finished = false
        }
        final class DataBox: @unchecked Sendable {
            private let lock = NSLock()
            private var value = Data()
            func set(_ d: Data) { lock.withLock { value = d } }
            func get() -> Data { lock.withLock { value } }
        }
        let box = Box()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { (cont: CheckedContinuation<Captured, Never>) in
                DispatchQueue.global().async {
                    let earlyCancel: Bool = box.lock.withLock {
                        if box.cancelled {
                            box.finished = true
                            return true
                        }
                        return false
                    }
                    if earlyCancel {
                        cont.resume(returning: Captured(status: -1, stdout: "", stderr: "cancelled"))
                        return
                    }
                    let p = Process()
                    p.executableURL = URL(fileURLWithPath: path)
                    p.arguments = args
                    let o = Pipe(), e = Pipe()
                    p.standardOutput = o
                    p.standardError = e
                    p.standardInput = FileHandle.nullDevice
                    do { try p.run() } catch {
                        try? o.fileHandleForReading.close(); try? o.fileHandleForWriting.close()
                        try? e.fileHandleForReading.close(); try? e.fileHandleForWriting.close()
                        box.lock.withLock { box.finished = true }
                        cont.resume(returning: Captured(status: -1, stdout: "", stderr: error.localizedDescription))
                        return
                    }
                    let cancelAfterLaunch: Bool = box.lock.withLock {
                        box.proc = p
                        return box.cancelled
                    }
                    onProcess?(p)
                    if cancelAfterLaunch {
                        terminateWithEscalation(p)
                    }
                    let timer = DispatchSource.makeTimerSource(queue: .global())
                    timer.schedule(deadline: .now() + timeout)
                    timer.setEventHandler { terminateWithEscalation(p) }
                    timer.resume()
                    let group = DispatchGroup()
                    let outBox = DataBox(), errBox = DataBox()
                    group.enter()
                    DispatchQueue.global().async { outBox.set(o.fileHandleForReading.readDataToEndOfFile()); group.leave() }
                    group.enter()
                    DispatchQueue.global().async { errBox.set(e.fileHandleForReading.readDataToEndOfFile()); group.leave() }
                    group.wait()
                    p.waitUntilExit()
                    timer.cancel()
                    onProcess?(nil)
                    box.lock.withLock { box.proc = nil; box.finished = true }
                    cont.resume(returning: Captured(
                        status: p.terminationStatus,
                        stdout: String(decoding: outBox.get().prefix(65_536), as: UTF8.self),
                        stderr: String(decoding: errBox.get().prefix(16_384), as: UTF8.self)
                            .trimmingCharacters(in: .whitespacesAndNewlines)))
                }
            }
        } onCancel: {
            let proc: Process? = box.lock.withLock {
                box.cancelled = true
                return box.finished ? nil : box.proc
            }
            if let proc { terminateWithEscalation(proc) }
        }
    }

    // MARK: ports

    /// The `-L` argument: the local end uses the daemon's own port number, so the Host and Origin the page
    /// presents are the ones the daemon accepts.
    static func forwardSpec(port: Int) -> String { "127.0.0.1:\(port):127.0.0.1:\(port)" }

    /// No connection sharing: with a ControlMaster/ControlPersist from the operator's ssh config the
    /// forward's listener would live in a master that outlives the child ferret-desk tracks and stops.
    static let noMultiplexing = ["-o", "ControlMaster=no", "-o", "ControlPath=none"]

    /// The tunnel child's `/usr/bin/ssh` arguments.
    static func tunnelArguments(host: String, port: Int) -> [String] {
        ["-N", "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes",
         "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=2"]
            + noMultiplexing + ["-L", forwardSpec(port: port), "--", host]
    }

    /// POSIX `/bin/sh` parent-EOF watchdog wrapper around `/usr/bin/ssh`:
    /// Non-interactive `/bin/sh` redirects `fd 0` of asynchronous `&` subshells to `/dev/null`
    /// (IEEE Std 1003.1 §2.9.3.1), so duplicate the watchdog pipe read-end onto `fd 3` first (`exec 3<&0`),
    /// restore `<&3` and close stdout/stderr in the background `cat` subshell (so `Sink` still sees immediate
    /// stderr EOF when `ssh` exits on its own), and `exec /usr/bin/ssh "$@" </dev/null` in the main shell so
    /// `Process` tracks `ssh` directly while `ferret-desk` crash/`SIGKILL` delivers kernel pipe EOF -> `SIGTERM`.
    static func watchdogShellScript(executable: String = "/usr/bin/ssh") -> String {
        "exec 3<&0; (exec <&3 3<&- >/dev/null 2>&1; cat; kill -TERM $$ 2>/dev/null) & exec 3<&- \(executable) \"$@\" </dev/null"
    }

    static func watchdogShellArguments(executable: String = "/usr/bin/ssh", sshArguments: [String]) -> [String] {
        ["-c", watchdogShellScript(executable: executable), "--"] + sshArguments
    }

    /// Actionable hint for common non-interactive (`BatchMode=yes`) SSH failures.
    static func sshAuthHint(stderr: String, host: String) -> String? {
        let low = stderr.lowercased()
        if low.contains("host key verification failed") {
            return "Run `ssh \(host)` once in Terminal to verify and trust its host key."
        }
        // Exclude local privileged-port bind failures (`bind [127.0.0.1]:80: Permission denied`).
        if low.contains("permission denied") && !low.contains("bind") && !low.contains("cannot listen to port") {
            return "Non-interactive SSH failed — test `ssh \(host)` in Terminal or load your key with `ssh-add --apple-use-keychain`."
        }
        return nil
    }

    /// True when ssh's stderr says the local end of *this* forward (`port`) is already in use.
    /// Unrelated `LocalForward` collisions from `~/.ssh/config` (e.g. port 8000) and privileged-port
    /// failures ("Permission denied") return false so ssh's own stderr is reported without blaming `port`.
    static func isBindFailure(_ stderr: String, port: Int) -> Bool {
        guard (1...65535).contains(port) else { return false }
        let low = stderr.lowercased()
        guard low.contains("address already in use") else { return false }
        let tokens = ["]:\(port)", "127.0.0.1:\(port)", "localhost:\(port)", "port: \(port)", "port \(port)"]
        for tok in tokens {
            var search = low.startIndex..<low.endIndex
            while let r = low.range(of: tok, range: search) {
                if r.upperBound == low.endIndex || !low[r.upperBound].isNumber {
                    return true
                }
                search = r.upperBound..<low.endIndex
            }
        }
        return false
    }

    /// Reserve a loopback address until the caller closes the returned descriptor. Port 0 is used
    /// only by isolated self-checks. ssh makes the final bind with ExitOnForwardFailure, so a race
    /// after the preflight still fails explicitly rather than changing ports.
    private static func bindLoopback(port: Int) -> Int32? {
        guard (0...65535).contains(port) else { return nil }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        var reuse: Int32 = 1
        guard setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            Darwin.close(fd)
            return nil
        }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(port).bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0 else { Darwin.close(fd); return nil }
        return fd
    }

    private static func localPort(_ fd: Int32) -> Int? {
        var out = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let got = withUnsafeMutablePointer(to: &out) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
        }
        guard got == 0 else { return nil }
        let port = Int(UInt16(bigEndian: out.sin_port))
        return port > 0 ? port : nil
    }

    /// One blocking connect attempt to 127.0.0.1:port (loopback: returns immediately).
    static func canConnect(port: Int) -> Bool {
        guard (1...65535).contains(port) else { return false }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(port).bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let r = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        return r == 0
    }

    private final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
        func urlSession(_ session: URLSession,
                        task: URLSessionTask,
                        willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest,
                        completionHandler: @escaping (URLRequest?) -> Void) {
            completionHandler(nil)
        }
    }

    /// `GET /healthz` (no token needed) through the forward, distinguishing HTTP errors from unreachable.
    static func probeHealthz(port: Int) async -> HealthzProbe {
        guard let url = URL(string: "http://127.0.0.1:\(port)/healthz") else { return .unreachable }
        var req = URLRequest(url: url)
        req.timeoutInterval = 2
        req.cachePolicy = .reloadIgnoringLocalCacheData
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 2
        cfg.httpShouldSetCookies = false
        cfg.httpCookieAcceptPolicy = .never
        let session = URLSession(configuration: cfg, delegate: NoRedirectDelegate(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        guard let (_, resp) = try? await session.data(for: req),
              let http = resp as? HTTPURLResponse else { return .unreachable }
        return http.statusCode == 200 ? .ok : .httpStatus(http.statusCode)
    }

    /// `GET /healthz` (no token needed) through the forward: true only when the daemon answers 200.
    static func healthz(port: Int) async -> Bool {
        await probeHealthz(port: port) == .ok
    }

    static func selfCheck() -> [String] {
        var f: [String] = []
        if forwardSpec(port: 7878) != "127.0.0.1:7878:127.0.0.1:7878" { f.append("Tunnel: forwardSpec \(forwardSpec(port: 7878))") }
        let args = tunnelArguments(host: "studio", port: 7979)
        func check(_ condition: Bool, _ message: String) { if !condition { f.append("Tunnel: " + message) } }
        if let i = args.firstIndex(of: "-L"), i + 1 < args.count {
            if args[i + 1] != "127.0.0.1:7979:127.0.0.1:7979" { f.append("Tunnel: -L \(args[i + 1]) (ports must be equal)") }
        } else { f.append("Tunnel: no -L in the arguments") }
        if Array(args.suffix(2)) != ["--", "studio"] { f.append("Tunnel: host is not last after --") }
        if !args.contains("ControlPath=none") || !args.contains("ControlMaster=no") { f.append("Tunnel: multiplexing not off") }
        check(args.contains("ServerAliveCountMax=2"), "ServerAliveCountMax=2 missing")
        check(sshAuthHint(stderr: "Host key verification failed.", host: "studio")?.contains("ssh studio") == true, "missing host key hint")
        check(sshAuthHint(stderr: "Permission denied (publickey).", host: "studio")?.contains("ssh-add") == true, "missing auth hint")
        check(sshAuthHint(stderr: "bind [127.0.0.1]:80: Permission denied", host: "studio") == nil, "bind permission error misclassified as auth")
        check(TunnelError.portBusy(7878).isPermanent, "portBusy must be permanent")
        check(TunnelError.spawnFailed("bad host").isPermanent, "spawnFailed must be permanent")
        check(TunnelError.badToken("no file", permanent: true).isPermanent, "permanent badToken must be permanent")
        check(!TunnelError.badToken("Connection timed out", permanent: false).isPermanent, "transient token fetch timeout must be retryable")
        check(TunnelError.forwardTimedOut("auth failed", permanent: true).isPermanent, "permanent forwardTimedOut must be permanent")
        check(!TunnelError.forwardTimedOut("no answer", permanent: false).isPermanent, "transient forwardTimedOut must be retryable")
        check(isPermanentTokenFetchFailure(stderr: "cat: /home/u/.ferret/token: No such file or directory"), "missing remote token not permanent")
        check(!isPermanentTokenFetchFailure(stderr: "ssh: connect to host studio port 22: Operation timed out"), "ssh timeout wrongly marked permanent")
        let genTunnel = Tunnel()
        let g1 = genTunnel.beginOpen()
        let g2 = genTunnel.beginOpen()
        check(g2 != g1 && !genTunnel.isCurrentOpenGen(g1) && genTunnel.isCurrentOpenGen(g2), "openGen did not invalidate older open")
        genTunnel.close()
        check(!genTunnel.isCurrentOpenGen(g2), "close did not invalidate openGen")
        if !isBindFailure("bind [127.0.0.1]:7878: Address already in use", port: 7878) { f.append("Tunnel: bind failure not recognised") }
        check(isBindFailure("bind [::1]:7878: Address already in use", port: 7878), "IPv6 bind failure not recognised")
        check(isBindFailure("Address already in use; channel_setup_fwd_listener_tcpip: cannot listen to port: 7878", port: 7878),
              "cannot listen to port bind failure not recognised")
        check(!isBindFailure("bind [127.0.0.1]:8000: Address already in use; cannot listen to port: 8000", port: 7878),
              "unrelated LocalForward port 8000 misattributed to 7878")
        check(!isBindFailure("bind [127.0.0.1]:78780: Address already in use", port: 7878), "port prefix 78780 misclassified")
        check(!isBindFailure("bind [127.0.0.1]:17878: Address already in use", port: 7878), "port suffix 17878 misclassified")
        check(!isBindFailure("bind [::1]:8000: Address already in use", port: 1), "IPv6 ::1 misclassified as port 1")
        check(!isBindFailure("bind [/tmp/agent.sock]: Address already in use", port: 7878), "unix socket bind misattributed to port")
        if isBindFailure("Permission denied (publickey).", port: 7878) { f.append("Tunnel: auth failure taken for bind failure") }
        if isBindFailure("bind [127.0.0.1]:80: Permission denied; channel_setup_fwd_listener_tcpip: cannot listen to port: 80; "
                         + "Could not request local forwarding.", port: 80) { f.append("Tunnel: privileged port taken for a busy one") }
        // Token fetch hardening: ClearAllForwardings=yes + last-line extraction across login banners.
        let tfArgs = tokenFetchArguments(host: "studio")
        check(tfArgs.contains("ClearAllForwardings=yes"), "tokenFetchArguments missing ClearAllForwardings=yes")
        let goodTok = String(repeating: "ab12", count: 16)
        check(extractFetchedToken(from: goodTok + "\n") == goodTok, "extractFetchedToken plain failed")
        check(extractFetchedToken(from: "Welcome to host\nLast login: Mon\n" + goodTok + "\n\n") == goodTok,
              "extractFetchedToken failed after login banner")
        check(extractFetchedToken(from: "Welcome to host\nnot-a-valid-token\n") == nil,
              "extractFetchedToken accepted invalid last line")
        // POSIX parent-EOF subshell watchdog: stays alive while pipe write-end is open, SIGTERMs child on pipe EOF,
        // and does not hold child or stderr alive when child exits on its own.
        do {
            let wd = Pipe()
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/bin/sh")
            p.arguments = watchdogShellArguments(executable: "/bin/sleep", sshArguments: ["10"])
            p.standardInput = wd
            p.standardOutput = FileHandle.nullDevice
            p.standardError = FileHandle.nullDevice
            try p.run()
            usleep(120_000)
            check(p.isRunning, "watchdog child died prematurely while pipe write-end was open (POSIX & stdin trap)")
            try? wd.fileHandleForWriting.close()
            for _ in 0..<40 {
                if !p.isRunning { break }
                usleep(25_000)
            }
            if p.isRunning {
                kill(p.processIdentifier, SIGKILL)
                p.waitUntilExit()
                f.append("Tunnel: watchdog child did not exit on pipe EOF")
            } else {
                p.waitUntilExit()
                check(p.terminationReason == .uncaughtSignal && p.terminationStatus == SIGTERM,
                      "watchdog expected SIGTERM on pipe EOF, got reason=\(p.terminationReason.rawValue) status=\(p.terminationStatus)")
            }

            let wd2 = Pipe(), err2 = Pipe()
            let p2 = Process()
            p2.executableURL = URL(fileURLWithPath: "/bin/sh")
            p2.arguments = watchdogShellArguments(
                executable: "/bin/sh",
                sshArguments: ["-c", "echo 'bind [127.0.0.1]:7878: Address already in use' >&2; exit 255"]
            )
            p2.standardInput = wd2
            p2.standardOutput = FileHandle.nullDevice
            p2.standardError = err2
            try p2.run()
            for _ in 0..<40 {
                if !p2.isRunning { break }
                usleep(25_000)
            }
            check(!p2.isRunning, "watchdog subshell blocked child exit while pipe write-end remained open")
            if p2.isRunning { kill(p2.processIdentifier, SIGKILL) }
            p2.waitUntilExit()
            let errText = String(decoding: err2.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            try? wd2.fileHandleForWriting.close()
            check(p2.terminationStatus == 255 && errText.contains("Address already in use"),
                  "watchdog did not preserve child status/stderr on self-exit")
        } catch {
            f.append("Tunnel: watchdog self-check failed to spawn: \(error)")
        }
        let busy = Tunnel.TunnelError.portBusy(7878).description
        if !busy.contains("port 7878") { f.append("Tunnel: portBusy message lacks the port") }
        // A forward on another local port is always refused (the daemon checks the port in Host), so the
        // message must not suggest one, and must say how to free or change the port.
        if busy.contains("ssh -L") || busy.contains("Direct connection") { f.append("Tunnel: portBusy suggests a forward on another port") }
        if !busy.contains("port 7878 on both ends") { f.append("Tunnel: portBusy does not say both ends use the daemon's port") }
        if !busy.contains("[daemon] bind") || !busy.contains("change this connection's port") {
            f.append("Tunnel: portBusy does not say how to move a daemon")
        }
        for port in [1, 7878, 65535] {
            guard let forward = Forward(remotePort: port) else { f.append("Tunnel: valid port refused"); continue }
            check(forward.port == port, "forward changed the daemon port")
            check(forward.baseURL == "http://127.0.0.1:\(port)", "base URL port differs")
            check(forward.arguments(host: "fixture") == tunnelArguments(host: "fixture", port: port), "forward arguments differ from the tunnel's")
            check(forward.arguments(host: "fixture").contains("127.0.0.1:\(port):127.0.0.1:\(port)"), "forward ports differ")
            check(forward.failure("bind [127.0.0.1]:\(port): Address already in use").contains(forward.unavailable),
                  "bind race has no actionable conflict message")
        }
        check(Forward(remotePort: 0) == nil && Forward(remotePort: 65536) == nil && Forward(remotePort: -1) == nil, "invalid forward port accepted")
        if let fd = bindLoopback(port: 0) {
            defer { Darwin.close(fd) }
            if let port = localPort(fd) {
                check(listen(fd, 1) == 0, "fixture listener could not start")
                check(canConnect(port: port), "fixture listener was not reachable")
                if let collision = bindLoopback(port: port) {
                    Darwin.close(collision)
                    f.append("Tunnel: occupied port was accepted")
                }
            } else { f.append("Tunnel: fixture listener has no port") }
        } else { f.append("Tunnel: fixture port reservation failed") }
        return f
    }
}
