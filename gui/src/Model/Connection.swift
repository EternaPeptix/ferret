import Foundation
import Darwin
import Security

/// A saved way to reach one ferret daemon. See gui/DESIGN.md "Connection model".
/// Secrets (the bearer token) are NOT stored here — they live in the Keychain, keyed by `id`.
struct Connection: Codable, Identifiable, Equatable, Sendable {
    enum Mode: String, Codable, Sendable { case sshTunnel, direct }
    enum TokenSource: String, Codable, Sendable { case fetchOverSsh, manual, localFile }

    var id: UUID = UUID()
    var name: String = ""

    var mode: Mode = .sshTunnel
    // .sshTunnel
    var sshHost: String = ""
    var remotePort: Int = 7878
    var tokenSource: TokenSource = .fetchOverSsh
    // .direct
    var baseURL: String = "http://127.0.0.1:7878"

    /// Human-readable label that never falls back to a blank `sshHost` on Direct connections.
    var displayName: String {
        let n = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if !n.isEmpty { return n }
        switch mode {
        case .sshTunnel:
            let h = sshHost.trimmingCharacters(in: .whitespacesAndNewlines)
            return h.isEmpty ? "(unnamed)" : h
        case .direct:
            let u = baseURL.trimmingCharacters(in: .whitespacesAndNewlines)
            return u.isEmpty ? "(unnamed)" : u
        }
    }

    /// True when two connections describe the same transport and token source (ignoring `id` and `name`).
    func hasSameTransport(as other: Connection) -> Bool {
        guard mode == other.mode else { return false }
        switch mode {
        case .sshTunnel:
            return sshHost.trimmingCharacters(in: .whitespaces) == other.sshHost.trimmingCharacters(in: .whitespaces)
                && remotePort == other.remotePort
                && tokenSource == other.tokenSource
        case .direct:
            let a = ConnectionStore.normalizedBaseURL(baseURL) ?? baseURL.trimmingCharacters(in: .whitespacesAndNewlines)
            let b = ConnectionStore.normalizedBaseURL(other.baseURL) ?? other.baseURL.trimmingCharacters(in: .whitespacesAndNewlines)
            return a == b && tokenSource == other.tokenSource
        }
    }
}

/// Load/save the connection list and the per-connection token.
///
/// CONTRACT for the implementer:
/// - `load()` reads `~/Library/Application Support/ferret-desk/connections.json` (empty list when
///   missing or unreadable — never throws to the UI). `save(_:)` writes it with file mode 0600,
///   creating the directory (0700).
/// - `token(for:)` / `setToken(_:for:)` / `clearToken(for:)` use the login Keychain
///   (`kSecClassGenericPassword`, service `com.ferret.desk`, account = connection id string). A token is
///   64 lowercase hex characters; reject anything else in `setToken`.
enum ConnectionStore {
    static let keychainService = "com.ferret.desk"

    /// `~/Library/Application Support/ferret-desk`
    static var directory: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory() + "/Library/Application Support")
        return base.appendingPathComponent("ferret-desk", isDirectory: true)
    }
    static var fileURL: URL { directory.appendingPathComponent("connections.json") }

    private struct Lossy<T: Decodable>: Decodable {
        let value: T?
        init(from decoder: Decoder) throws { value = try? T(from: decoder) }
    }

    /// Empty when the file is missing or unreadable. Never throws.
    static func load() -> [Connection] {
        load(from: fileURL)
    }

    /// Writes the list (never any token) with mode 0600 into a 0700 directory. Returns false on failure.
    @discardableResult
    static func save(_ connections: [Connection]) -> Bool {
        save(connections, to: fileURL)
    }

    static func load(from url: URL) -> [Connection] {
        guard let data = try? Data(contentsOf: url) else { return [] }
        if let exact = try? JSONDecoder().decode([Connection].self, from: data) {
            return exact
        }
        // Preserve corrupt/unparseable JSON before a future save() overwrites the file.
        let dir = url.deletingLastPathComponent()
        let backup = dir.appendingPathComponent(url.lastPathComponent + ".corrupt")
        try? ensurePrivateDirectory(dir)
        try? writeAtomic0600(data, to: backup)
        if let boxes = try? JSONDecoder().decode([Lossy<Connection>].self, from: data) {
            return boxes.compactMap { $0.value }
        }
        return []
    }

    @discardableResult
    static func save(_ connections: [Connection], to url: URL) -> Bool {
        do {
            try ensurePrivateDirectory(url.deletingLastPathComponent())
            let enc = JSONEncoder()
            enc.outputFormatting = [.prettyPrinted, .sortedKeys]
            let data = try enc.encode(connections)
            try writeAtomic0600(data, to: url)
            return true
        } catch {
            return false
        }
    }

    private static func ensurePrivateDirectory(_ dir: URL) throws {
        try FileManager.default.createDirectory(
            at: dir, withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
    }

    private static func writeAtomic0600(_ data: Data, to url: URL) throws {
        let dir = url.deletingLastPathComponent()
        let tmp = dir.appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString).tmp")
        var cleanup = true
        defer { if cleanup { try? FileManager.default.removeItem(at: tmp) } }
        guard FileManager.default.createFile(
            atPath: tmp.path, contents: data,
            attributes: [.posixPermissions: 0o600]) else {
            throw CocoaError(.fileWriteUnknown)
        }
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: tmp.path)
        if Darwin.rename(tmp.path, url.path) != 0 {
            let e = Int(errno)
            throw NSError(domain: NSPOSIXErrorDomain, code: e)
        }
        cleanup = false
    }

    private static func query(_ id: UUID) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: keychainService,
         kSecAttrAccount as String: id.uuidString]
    }

    /// True when a Keychain entry exists for `id` without reading or decrypting the secret payload.
    static func hasToken(for id: UUID) -> Bool {
        var q = query(id)
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        q[kSecReturnAttributes as String] = true
        var out: CFTypeRef?
        return SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess
    }

    static func token(for id: UUID) -> String? {
        var q = query(id)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess,
              let data = out as? Data,
              let s = String(data: data, encoding: .utf8) else { return nil }
        return s
    }

    /// Stores a valid token (updating in place when present; if macOS Keychain rejects the update with
    /// an ACL/auth error after an ad-hoc rebuild, replaces the stale entry once we already hold the
    /// validated replacement token). Returns `errSecSuccess` or the underlying `OSStatus`.
    static func setTokenDetailed(_ token: String, for id: UUID) -> OSStatus {
        guard isValidToken(token) else { return errSecParam }
        let q = query(id)
        let data = Data(token.utf8)
        let status = SecItemUpdate(q as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecSuccess { return errSecSuccess }
        var add = q
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlocked
        if status == errSecItemNotFound {
            return SecItemAdd(add as CFDictionary, nil)
        }
        // Ad-hoc rebuilds change the binary CDHash and can cause SecItemUpdate on an older item to fail
        // with an ACL/auth error. Only delete when we already hold a validated replacement token.
        let del = SecItemDelete(q as CFDictionary)
        if del == errSecSuccess || del == errSecItemNotFound {
            return SecItemAdd(add as CFDictionary, nil)
        }
        return status
    }

    /// Stores a valid token (updating in place when present, replacing stale-ACL entries if needed).
    /// Returns false for an invalid token or a Keychain failure.
    @discardableResult
    static func setToken(_ token: String, for id: UUID) -> Bool {
        setTokenDetailed(token, for: id) == errSecSuccess
    }

    static func keychainFailureMessage(status: OSStatus, action: String) -> String {
        let detail = (SecCopyErrorMessageString(status, nil) as String?)
            .map { "\($0) (OSStatus \(status))" } ?? "OSStatus \(status)"
        return "could not \(action) in the Keychain (\(detail)). If you rebuilt ad-hoc, sign with FERRET_CODESIGN_ID or delete the old com.ferret.desk item in Keychain Access."
    }

    static func clearToken(for id: UUID) {
        SecItemDelete(query(id) as CFDictionary)
    }

    /// True for exactly 64 lowercase hex characters.
    static func isValidToken(_ s: String) -> Bool {
        s.utf8.count == 64 && s.utf8.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }
    }

    /// An ssh destination must not look like an option (`-oProxyCommand=...`) or hold whitespace.
    static func isValidSSHHost(_ s: String) -> Bool {
        !s.isEmpty && !s.hasPrefix("-") && !s.contains(where: { $0.isWhitespace || $0.isNewline })
    }

    /// Why a `.direct` base URL cannot be used, or nil when it can. http is allowed only for a loopback
    /// host (127.0.0.1, localhost, [::1]): the token travels in every request, so any other host must
    /// use https.
    static func baseURLProblem(_ s: String) -> String? {
        var t = s.trimmingCharacters(in: .whitespacesAndNewlines)
        while t.hasSuffix("/") { t.removeLast() }
        guard !t.hasSuffix(":"),
              let u = URL(string: t), let c = URLComponents(string: t),
              let scheme = u.scheme?.lowercased(), scheme == "http" || scheme == "https",
              let host = u.host?.lowercased(), !host.isEmpty,
              u.user == nil, u.password == nil, u.query == nil, u.fragment == nil, u.path.isEmpty,
              c.user == nil, c.password == nil, c.query == nil, c.fragment == nil, c.path.isEmpty else {
            return "Base URL must look like http://127.0.0.1:7878 or https://host:port (no path, credentials, query or fragment)."
        }
        if let port = u.port ?? c.port, !(1...65535).contains(port) {
            return "Base URL port must be 1–65535."
        }
        if scheme == "http" && !["127.0.0.1", "localhost", "::1", "[::1]"].contains(host) {
            return "http is allowed only for 127.0.0.1, localhost or [::1]; any other host must use https (the token would travel in clear text)."
        }
        return nil
    }

    /// The trimmed base URL when `baseURLProblem` has nothing to say, else nil.
    static func normalizedBaseURL(_ s: String) -> String? {
        guard baseURLProblem(s) == nil else { return nil }
        var t = s.trimmingCharacters(in: .whitespacesAndNewlines)
        while t.hasSuffix("/") { t.removeLast() }
        return t
    }

    // MARK: local daemon discovery (~/.ferret)

    struct LocalDaemonInfo: Equatable, Sendable {
        var baseURL: String
        var hasToken: Bool
        var pid: Int?
    }

    /// The daemon's local home (`$FERRET_HOME` if set and non-empty, else `~/.ferret`).
    static var ferretHome: URL {
        if let env = ProcessInfo.processInfo.environment["FERRET_HOME"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !env.isEmpty {
            let expanded = (env as NSString).expandingTildeInPath
            return URL(fileURLWithPath: expanded, isDirectory: true)
        }
        return URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true).appendingPathComponent(".ferret", isDirectory: true)
    }

    /// Convert a daemon `bind` address (`127.0.0.1:7878`, `[::1]:7878`, `localhost:7878`, or full URL)
    /// into a validated loopback `http://...` base URL.
    static func parseBindAddress(_ bind: String) -> String? {
        let trimmed = bind.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let candidate = trimmed.contains("://") ? trimmed : "http://" + trimmed
        return normalizedBaseURL(candidate)
    }

    /// Reads and validates `<home>/token` (never logs or exposes invalid content).
    static func readLocalToken(in home: URL = ferretHome) -> String? {
        let url = home.appendingPathComponent("token")
        guard let raw = try? String(contentsOf: url, encoding: .utf8) else { return nil }
        let t = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return isValidToken(t) ? t : nil
    }

    /// True when `pid` refers to a currently running local process (guards against stale `daemon.json`).
    static func isLocalProcessAlive(_ pid: Int) -> Bool {
        guard pid > 0, pid <= Int(Int32.max) else { return false }
        return Darwin.kill(pid_t(pid), 0) == 0 || errno == EPERM
    }

    /// True when probing `candidate` would hit our own active/opening SSH tunnel on that loopback port.
    static func matchesActiveSSHTunnel(candidate: String, activeSSHTunnelPort: Int?) -> Bool {
        guard let port = activeSSHTunnelPort,
              let norm = normalizedBaseURL(candidate),
              let u = URL(string: norm),
              let host = u.host?.lowercased(),
              ["127.0.0.1", "localhost", "::1", "[::1]"].contains(host) else { return false }
        let effectivePort = u.port ?? (u.scheme?.lowercased() == "https" ? 443 : 80)
        return effectivePort == port
    }

    /// Inspects `<home>/daemon.json` and `<home>/token` (without reading the secret into UI state) to
    /// describe a local daemon for one-click onboarding. Ignores stale `daemon.json` whose PID is gone.
    static func localDaemonFromHome(_ home: URL = ferretHome,
                                    isProcessAlive: (Int) -> Bool = isLocalProcessAlive) -> LocalDaemonInfo? {
        struct DaemonFileLite: Decodable { var pid: Int?; var bind: String? }
        let tokenPath = home.appendingPathComponent("token").path
        let hasToken = FileManager.default.isReadableFile(atPath: tokenPath)
        let daemonURL = home.appendingPathComponent("daemon.json")
        if let data = try? Data(contentsOf: daemonURL),
           let info = try? JSONDecoder().decode(DaemonFileLite.self, from: data),
           let bind = info.bind,
           let base = parseBindAddress(bind) {
            if let pid = info.pid, !isProcessAlive(pid) {
                return nil
            }
            return LocalDaemonInfo(baseURL: base, hasToken: hasToken, pid: info.pid)
        }
        return nil
    }

    /// Read-only snapshot of an existing `~/.ferret` installation when `ferretd` is not currently running.
    struct StoppedLocalHomeInfo: Equatable, Sendable {
        var homeURL: URL
        var logURL: URL?
        var logTail: String
        var hasToken: Bool
    }

    static let logTailMaxLines = 15
    static let logTailMaxBytes = 1_048_576

    /// Strip ANSI CSI/OSC sequences and terminal control/format scalars (keeping `\n` and `\t`) without
    /// modifying the log file on disk.
    static func stripLogControls(_ data: Data) -> String {
        let text = String(decoding: data, as: UTF8.self)
        let scalars = Array(text.unicodeScalars)
        var out = String.UnicodeScalarView()
        out.reserveCapacity(scalars.count)
        var i = 0
        while i < scalars.count {
            let s = scalars[i]
            if s.value == 0x1B {
                i += 1
                guard i < scalars.count else { break }
                let kind = scalars[i].value
                if kind == 0x5B { // '[' CSI ... '@'..='~'
                    i += 1
                    while i < scalars.count {
                        let c = scalars[i].value
                        i += 1
                        if (0x40...0x7E).contains(c) { break }
                    }
                } else if kind == 0x5D { // ']' OSC ... BEL or ESC '\'
                    i += 1
                    var sawEsc = false
                    while i < scalars.count {
                        let c = scalars[i].value
                        i += 1
                        if c == 0x07 || (sawEsc && c == 0x5C) { break }
                        sawEsc = (c == 0x1B)
                    }
                } else {
                    i += 1
                }
            } else if s.value == 0x0D {
                i += 1
            } else if s.value == 0x0A || s.value == 0x09 {
                out.append(s)
                i += 1
            } else {
                switch s.properties.generalCategory {
                case .control, .format, .lineSeparator, .paragraphSeparator:
                    break
                default:
                    out.append(s)
                }
                i += 1
            }
        }
        return String(out)
    }

    /// Reads up to `maxBytes` from the end of `url`, strips ANSI/control sequences, and returns the last
    /// `maxLines` lines. Never throws.
    static func readLogTail(at url: URL,
                            maxLines: Int = logTailMaxLines,
                            maxBytes: Int = logTailMaxBytes) -> String {
        guard maxLines > 0, maxBytes > 0,
              let fh = try? FileHandle(forReadingFrom: url) else { return "" }
        defer { try? fh.close() }
        let total = (try? fh.seekToEnd()) ?? 0
        let startOffset = total > UInt64(maxBytes) ? total - UInt64(maxBytes) : 0
        try? fh.seek(toOffset: startOffset)
        guard let chunk = try? fh.readToEnd(), !chunk.isEmpty else { return "" }
        var plain = stripLogControls(chunk)
        if plain.hasSuffix("\n") { plain.removeLast() }
        if plain.isEmpty { return "" }
        let lines = plain.split(separator: "\n", omittingEmptySubsequences: false)
        return lines.suffix(maxLines).joined(separator: "\n")
    }

    /// Detects an existing local `~/.ferret` home (or launchd plist) when the daemon is stopped/crashed,
    /// returning a strictly read-only summary with the last 15 ANSI-stripped lines of `logs/ferretd.log`.
    static func stoppedLocalHome(_ home: URL = ferretHome,
                                 launchAgentsDir: URL? = nil) -> StoppedLocalHomeInfo? {
        let fm = FileManager.default
        let markers = [
            home.appendingPathComponent("config.toml").path,
            home.appendingPathComponent("token").path,
            home.appendingPathComponent("daemon.json").path,
            home.appendingPathComponent("logs/ferretd.log").path,
        ]
        let launchDir = launchAgentsDir
            ?? URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true).appendingPathComponent("Library/LaunchAgents", isDirectory: true)
        let plistPath = launchDir.appendingPathComponent("dev.ferret.daemon.plist").path
        let checkPlist = launchAgentsDir != nil || ProcessInfo.processInfo.environment["FERRET_HOME"] == nil
        let foundMarker = markers.contains(where: { fm.fileExists(atPath: $0) })
            || (checkPlist && fm.fileExists(atPath: plistPath))
        guard foundMarker else { return nil }
        let logCandidate = home.appendingPathComponent("logs/ferretd.log")
        let hasLog = fm.isReadableFile(atPath: logCandidate.path)
        let tail = hasLog ? readLogTail(at: logCandidate) : ""
        let hasToken = fm.isReadableFile(atPath: home.appendingPathComponent("token").path)
        return StoppedLocalHomeInfo(
            homeURL: home,
            logURL: hasLog ? logCandidate : nil,
            logTail: tail,
            hasToken: hasToken
        )
    }

    static func selfCheck() -> [String] {
        var f: [String] = []
        func chk(_ c: Bool, _ m: String) { if !c { f.append("ConnectionStore: " + m) } }
        let good = String(repeating: "ab12", count: 16)
        chk(isValidToken(good), "valid token rejected")
        chk(!isValidToken(String(good.dropLast())), "63 chars accepted")
        chk(!isValidToken(good.uppercased()), "uppercase accepted")
        chk(!isValidToken(String(repeating: "g", count: 64)), "non-hex accepted")
        chk(!isValidToken(good + "\n"), "trailing newline accepted")
        chk(!isValidSSHHost("-oProxyCommand=x"), "option-like host accepted")
        chk(isValidSSHHost("user@studio"), "plain host rejected")
        chk(Connection(name: "", mode: .direct, baseURL: "http://127.0.0.1:7878").displayName == "http://127.0.0.1:7878",
            "direct displayName fell back to blank")
        chk(Connection(name: "", mode: .sshTunnel, sshHost: "studio").displayName == "studio", "ssh displayName")
        chk(Connection(name: "lab", mode: .direct, baseURL: "http://127.0.0.1:7878").displayName == "lab", "named displayName")
        chk(parseBindAddress("127.0.0.1:7878") == "http://127.0.0.1:7878", "parseBindAddress ipv4")
        chk(parseBindAddress("[::1]:7878") == "http://[::1]:7878", "parseBindAddress ipv6")
        chk(parseBindAddress("10.0.0.5:7878") == nil, "parseBindAddress accepted non-loopback http")
        chk(normalizedBaseURL("http://127.0.0.1:7878/") == "http://127.0.0.1:7878", "base url normalize")
        chk(normalizedBaseURL("file:///etc") == nil, "file url accepted")
        for ok in ["http://127.0.0.1:7878", "http://localhost:7878", "http://[::1]:7878", "https://studio.example.com:7878",
                   "HTTP://LOCALHOST:1"] {
            chk(baseURLProblem(ok) == nil, "rejected \(ok): \(baseURLProblem(ok) ?? "")")
        }
        for bad in ["http://studio.example.com:7878", "http://10.0.0.5:7878", "http://127.0.0.1.evil.com", "http://localhost.evil.com",
                    "http://127.0.0.1@evil.com", "http://@127.0.0.1:7878", "http://127.0.0.1:7878?", "http://127.0.0.1:7878#",
                    "http://127.0.0.1:0", "http://127.0.0.1:65536", "http://127.0.0.1:99999", "https://studio.example.com:0",
                    "http://127.0.0.1:", "ftp://localhost"] {
            chk(baseURLProblem(bad) != nil, "accepted \(bad)")
        }
        chk(baseURLProblem("http://10.0.0.5:7878")?.contains("https") == true, "message does not name https")

        // Atomic 0600 persistence, local home detection & corrupt-JSON backup preservation.
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("ferret-conn-check-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        try? FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        let myPID = Int(getpid())
        try? Data("{\"pid\":\(myPID),\"bind\":\"127.0.0.1:7979\",\"started_ms\":1}".utf8)
            .write(to: tmpDir.appendingPathComponent("daemon.json"))
        try? Data((good + "\n").utf8).write(to: tmpDir.appendingPathComponent("token"))
        let detected = localDaemonFromHome(tmpDir)
        chk(detected == LocalDaemonInfo(baseURL: "http://127.0.0.1:7979", hasToken: true, pid: myPID), "localDaemonFromHome live pid failed")
        chk(localDaemonFromHome(tmpDir, isProcessAlive: { _ in false }) == nil, "localDaemonFromHome accepted dead pid")
        chk(isLocalProcessAlive(myPID), "current process reported dead")
        chk(!isLocalProcessAlive(0) && !isLocalProcessAlive(-1), "invalid pid reported alive")
        chk(matchesActiveSSHTunnel(candidate: "http://127.0.0.1:7878", activeSSHTunnelPort: 7878), "active tunnel port 7878 not excluded")
        chk(matchesActiveSSHTunnel(candidate: "http://localhost:7878", activeSSHTunnelPort: 7878), "active tunnel localhost:7878 not excluded")
        chk(!matchesActiveSSHTunnel(candidate: "http://127.0.0.1:7979", activeSSHTunnelPort: 7878), "other port wrongly excluded")
        chk(!matchesActiveSSHTunnel(candidate: "http://127.0.0.1:7878", activeSSHTunnelPort: nil), "nil tunnel port wrongly excluded")
        chk(keychainFailureMessage(status: errSecAuthFailed, action: "store token").contains("FERRET_CODESIGN_ID"), "keychain failure missing hint")
        chk(readLocalToken(in: tmpDir) == good, "readLocalToken failed")
        let jsonURL = tmpDir.appendingPathComponent("connections.json")
        let sample = Connection(name: "studio", mode: .sshTunnel, sshHost: "studio", remotePort: 7878)
        chk(save([sample], to: jsonURL), "save to temp dir failed")
        let dirMode = (try? FileManager.default.attributesOfItem(atPath: tmpDir.path)[.posixPermissions] as? NSNumber)?.intValue
        let fileMode = (try? FileManager.default.attributesOfItem(atPath: jsonURL.path)[.posixPermissions] as? NSNumber)?.intValue
        chk(dirMode == 0o700, "directory mode not 0700: \(String(describing: dirMode))")
        chk(fileMode == 0o600, "file mode not 0600: \(String(describing: fileMode))")
        chk(load(from: jsonURL) == [sample], "round-trip load failed")
        try? Data("{corrupt".utf8).write(to: jsonURL)
        chk(load(from: jsonURL).isEmpty, "corrupt json returned items")
        let backupURL = tmpDir.appendingPathComponent("connections.json.corrupt")
        chk(FileManager.default.fileExists(atPath: backupURL.path), "corrupt backup not created")
        let backupMode = (try? FileManager.default.attributesOfItem(atPath: backupURL.path)[.posixPermissions] as? NSNumber)?.intValue
        chk(backupMode == 0o600, "corrupt backup mode not 0600: \(String(describing: backupMode))")

        // Transport equality (rename-only vs endpoint/auth edits).
        let baseConn = Connection(name: "studio", mode: .sshTunnel, sshHost: "studio", remotePort: 7878, tokenSource: .fetchOverSsh)
        var renamedConn = baseConn; renamedConn.name = "prod-studio"
        chk(baseConn.hasSameTransport(as: renamedConn), "rename-only changed transport equality")
        var diffHost = baseConn; diffHost.sshHost = "other"
        chk(!baseConn.hasSameTransport(as: diffHost), "different sshHost treated as same transport")
        var diffPort = baseConn; diffPort.remotePort = 7979
        chk(!baseConn.hasSameTransport(as: diffPort), "different port treated as same transport")
        var diffMode = baseConn; diffMode.mode = .direct
        chk(!baseConn.hasSameTransport(as: diffMode), "different mode treated as same transport")

        // Stopped ~/.ferret home detection & ANSI-stripped 15-line log tail.
        let emptyHome = tmpDir.appendingPathComponent("empty-home", isDirectory: true)
        let emptyLA = tmpDir.appendingPathComponent("empty-la", isDirectory: true)
        try? FileManager.default.createDirectory(at: emptyHome, withIntermediateDirectories: true)
        try? FileManager.default.createDirectory(at: emptyLA, withIntermediateDirectories: true)
        chk(stoppedLocalHome(emptyHome, launchAgentsDir: emptyLA) == nil, "empty home falsely detected as stopped ferret home")
        let logsDir = tmpDir.appendingPathComponent("logs", isDirectory: true)
        try? FileManager.default.createDirectory(at: logsDir, withIntermediateDirectories: true)
        let logURL = logsDir.appendingPathComponent("ferretd.log")
        let rawLines = (1...20).map { i in "\u{001B}[32mINFO\u{001B}[0m \u{001B}]8;;https://example.test\u{0007}line-\(i)\u{001B}]8;;\u{0007}\u{202E}" }
            .joined(separator: "\r\n") + "\r\n"
        try? Data(rawLines.utf8).write(to: logURL)
        let stopped = stoppedLocalHome(tmpDir, launchAgentsDir: emptyLA)
        chk(stopped != nil && stopped?.hasToken == true && stopped?.logURL == logURL, "stoppedLocalHome failed to detect home + log")
        let tailLines = (stopped?.logTail ?? "").split(separator: "\n", omittingEmptySubsequences: false)
        chk(tailLines.count == 15 && tailLines.first == "INFO line-6" && tailLines.last == "INFO line-20",
            "readLogTail expected lines 6..20 stripped of ANSI/OSC/bidi, got: \(stopped?.logTail ?? "")")
        return f
    }
}
