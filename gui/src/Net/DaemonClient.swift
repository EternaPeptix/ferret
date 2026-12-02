import Foundation
import CryptoKit
import Security

/// Read-only client to the active daemon: derives the menu-bar counts and fires notifications when a
/// mission needs a human. See gui/DESIGN.md "Daemon client". It never writes to the daemon — answering
/// and stopping happen in the web UI.
///
/// Wire facts (checked against the daemon source and a live daemon, they differ from the design text):
/// - `/api/events` frames carry only `data:` lines (no `event:`); the kind is the JSON `type` field:
///   `session` {info: SessionInfo}, `status` {session, status}, `record` {session, record{kind,…}},
///   `settled`, `error`, `lagged`, and (only with `?deltas=true`) `delta`. `net` events are always sent.
/// - There is NO inbox event. An inbox item opens as a `record` whose `kind` is `inbox_opened` and
///   closes as `inbox_resolved`; a `status` carries `open_inbox`. So an inbox change is a trigger to
///   re-read `GET /api/inbox` (entries: {session, mission, title, opened_ms, item{item_id, item_kind,
///   text, options, blocking, …}}), which is the source of truth for the open set.
final class DaemonClient: @unchecked Sendable {
    // MARK: wire types (tolerant: every field optional, unknown fields ignored)

    struct StatusLite: Decodable, Equatable {
        var phase: String?
        var open_inbox: Int?
    }

    struct SessionLite: Decodable, Equatable {
        var id: String
        var title: String?
        var parent: String?
        var archived: Bool?
        var status: StatusLite?
        var phase: String? { status?.phase }
    }

    struct ItemLite: Decodable, Equatable {
        var item_id: String
        var item_kind: String?
        var text: String?
        var blocking: Bool?
        var call_id: String? = nil
        /// For a scope request, the hosts it asks for.
        var options: [String]? = nil
        /// A scope request is a non-blocking approval item whose options are the hosts. It waits for
        /// the operator without stopping the session; the page has the Approve button.
        var isScopeRequest: Bool {
            item_kind == "approval" && blocking == false && !(options ?? []).isEmpty
        }
        /// An explicit `blocking` wins; when absent, the kinds that need a human count as blocking.
        var isBlocking: Bool {
            if let b = blocking { return b }
            switch item_kind ?? "" {
            case "approval", "question", "blocker", "parked": return true
            default: return false
            }
        }
    }

    struct InboxLite: Decodable, Equatable {
        var session: String
        var title: String?
        var item: ItemLite
    }

    /// One thing that needs the operator, handed to the app to notify. Keyed by `itemId` so a repeat
    /// replaces its banner and a resolve can withdraw it.
    struct InboxNotice: Sendable, Equatable {
        var itemId: String
        var session: String
        var title: String
        var text: String
        var isScope: Bool
    }

    struct RecordLite: Decodable { var kind: String? }

    struct BusEvent: Decodable {
        var type: String
        var info: SessionLite?
        var session: String?
        var status: StatusLite?
        var record: RecordLite?
    }

    /// Decode an array, dropping elements that do not parse instead of failing the whole list.
    private struct Lossy<T: Decodable>: Decodable {
        let value: T?
        init(from decoder: Decoder) throws { value = try? T(from: decoder) }
    }

    static func decodeList<T: Decodable>(_ type: T.Type, from data: Data) -> [T]? {
        guard let boxes = try? JSONDecoder().decode([Lossy<T>].self, from: data) else { return nil }
        return boxes.compactMap { $0.value }
    }

    // MARK: web login (one-time code)

    enum LoginOutcome: Equatable {
        case code(String)       // a fresh single-use code
        case failed(String)     // a sentence for the operator
    }

    /// `{"code": "<hex>", "expires_in_s": 60}` -> the code, or nil when it is missing or not hex.
    static func parseLoginCode(_ data: Data) -> String? {
        struct Answer: Decodable { var code: String? }
        guard let a = try? JSONDecoder().decode(Answer.self, from: data), let c = a.code,
              (8...256).contains(c.utf8.count),
              c.utf8.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) || ($0 >= 0x41 && $0 <= 0x46) })
        else { return nil }
        return c
    }

    /// `<base>/#code=<code>` (or `<base>/#code=<code>&next=/...`): the page exchanges the code itself
    /// and replaces the fragment onto `#<next>` so no spent `#code=` stays in history; no token is in the URL.
    static func codeEntryURL(base: String, code: String, next: String? = nil) -> URL? {
        guard var c = URLComponents(string: base) else { return nil }
        c.path = "/"; c.query = nil
        if let next, next.hasPrefix("/"), next != "/",
           !next.contains("\n"), !next.contains("\r"), !next.contains(" ") {
            let safeNext = next
                .replacingOccurrences(of: "&", with: "%26")
                .replacingOccurrences(of: "#", with: "%23")
            c.percentEncodedFragment = "code=" + code + "&next=" + safeNext
        } else {
            c.percentEncodedFragment = "code=" + code
        }
        return c.url
    }

    /// SSE subscription path: passes `?client=ferret-desk` on loopback HTTP when macOS notifications are
    /// `.authorized` so `ferretd` suppresses duplicate fallback `/usr/bin/osascript` banners.
    static func eventsPath(baseURL: String, notificationsAuthorized: Bool) -> String {
        (notificationsAuthorized && isLoopbackHTTP(baseURL)) ? "/api/events?client=ferret-desk" : "/api/events"
    }

    /// Principle 4 authorship prefixes mirroring `crates/ferret-agent/src/runtime.rs:5324-5362`.
    static let unverifiedTitlePrefix = "unverified: "
    static let unverifiedTextPrefix = "[From the agent, unverified] "
    static let openHeading = "Still open:"

    /// Child session titles were written by a model (`agent_spawn`), so notifications mark them `unverified: `.
    static func formatNoticeTitle(_ rawTitle: String?, session: String, isChild: Bool) -> String {
        let base = (rawTitle?.isEmpty == false) ? rawTitle! : session
        return isChild ? unverifiedTitlePrefix + base : base
    }

    /// Items opened by a model tool call (`call_id != nil`) carry `[From the agent, unverified] ` at the start;
    /// harness-opened items (`call_id == nil`) carry the label only on `Still open:` paragraphs quoting the ledger.
    static func formatNoticeText(for item: ItemLite) -> String {
        let raw = item.text ?? ""
        let body: String
        if item.isScopeRequest {
            let hosts = (item.options ?? []).joined(separator: ", ")
            if hosts.isEmpty {
                body = raw
            } else if raw.isEmpty {
                body = "Wants network access to \(hosts)."
            } else if raw.contains(hosts) {
                body = raw
            } else {
                body = "Wants network access to \(hosts). \(raw)"
            }
        } else {
            body = raw
        }
        if item.call_id != nil {
            return unverifiedTextPrefix + body
        }
        return body
            .components(separatedBy: "\n\n")
            .map { $0.hasPrefix(openHeading) ? unverifiedTextPrefix + $0 : $0 }
            .joined(separator: "\n\n")
    }

    /// The only text the app puts on the pasteboard: scheme, host and port of the daemon, nothing that
    /// could be a code or a token (path, query, fragment and credentials are dropped).
    static func addressForPasteboard(base: String) -> String {
        guard var c = URLComponents(string: base) else { return "" }
        c.user = nil; c.password = nil; c.path = ""; c.query = nil; c.fragment = nil
        return c.string ?? ""
    }

    /// `POST <base>/api/login-codes` with the bearer token. A fresh code is needed for every page load.
    static func requestLoginCode(baseURL: String, token: String) async -> LoginOutcome {
        guard let url = URL(string: baseURL + "/api/login-codes") else { return .failed("the daemon address is not a valid URL") }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.timeoutInterval = 5
        req.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 5
        cfg.httpShouldSetCookies = false
        cfg.httpCookieAcceptPolicy = .never
        let session = URLSession(configuration: cfg, delegate: NoRedirectDelegate(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        do {
            let (data, resp) = try await session.data(for: req)
            guard let http = resp as? HTTPURLResponse else { return .failed("the daemon sent no HTTP answer") }
            switch http.statusCode {
            case 200:
                if let c = parseLoginCode(data) { return .code(c) }
                return .failed("the daemon answered the login request without a usable code. Update ferret-desk and the daemon to matching versions.")
            case 404:
                return .failed("the daemon has no login-code route, so it is older than this app. Restart it on the new version.")
            case 401, 403:
                return .failed("the daemon rejected the token (HTTP \(http.statusCode)). Edit the connection and reconnect.")
            default: return .failed("the daemon refused the login request (HTTP \(http.statusCode)). Reconnect to retry.")
            }
        } catch {
            return .failed("could not reach the daemon for a login code: \(error.localizedDescription). Reconnect to retry.")
        }
    }

    // MARK: daemon identity (before the token is sent anywhere)

    enum IdentityOutcome: Equatable {
        case proven
        case mismatch(String)       // answered, but did not prove it is this token's daemon, or refused the address
                                    // (a 403): a sentence for the operator; the link fails, no retry
        case unreachable(String)    // no usable answer (network error, 5xx, no proof JSON): the error text; retry later

        /// The sentence a one-shot caller (connect, a login-code request) shows when the token must not be
        /// sent, nil when proven. Such a caller does not retry by itself, so the operator is told to.
        var failure: String? {
            switch self {
            case .proven: return nil
            case .mismatch(let m): return m
            case .unreachable(let e):
                return "could not reach the daemon to check its identity: \(e). Reconnect to retry."
            }
        }
    }

    /// `onMode` text prefix for "the identity check could not reach the daemon" (the client's runner only:
    /// it does retry).
    static let unreachableModePrefix = "daemon unreachable, retrying"

    static func unreachableMessage(_ error: String) -> String { "\(unreachableModePrefix) (\(error))" }

    /// Sorts one answer of `/healthz?nonce=`. A 403 means the daemon refused the address (its Host check:
    /// the local port differs from its own); it is a mismatch with `refusedAddressMessage`, so the link
    /// fails and is not retried, whatever the body says. Otherwise 5xx, or a non-200 without proof JSON (a
    /// restarting daemon behind a TLS proxy), is unreachable; a 200 whose proof is missing or wrong, or any
    /// other non-5xx answer carrying proof JSON (right or wrong: only a 200 proves), is a mismatch. The token
    /// is sent in none of these cases.
    static func classifyIdentity(status: Int, data: Data, token: String, nonce: String, baseURL: String) -> IdentityOutcome {
        if status == 403 { return .mismatch(refusedAddressMessage(data, baseURL: baseURL)) }
        let proof = parseIdentityProof(data)
        if status >= 500 || (status != 200 && proof == nil) { return .unreachable("HTTP \(status)") }
        guard status == 200, let proof,
              constantTimeEqual(proof.lowercased(), identityProof(token: token, nonce: nonce))
        else { return .mismatch(identityMismatchMessage(baseURL)) }
        return .proven
    }

    /// 64 random hexadecimal characters (32 bytes from the system generator), or nil if it fails.
    static func randomNonce() -> String? {
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { return nil }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    /// `HMAC-SHA256(key: the token's bytes, message: "ferret-healthz-v1:" + nonce)` as lowercase hex.
    static func identityProof(token: String, nonce: String) -> String {
        let mac = HMAC<SHA256>.authenticationCode(for: Data(("ferret-healthz-v1:" + nonce).utf8),
                                                  using: SymmetricKey(data: Data(token.utf8)))
        return mac.map { String(format: "%02x", $0) }.joined()
    }

    /// Equality without an early exit on the first differing byte. Different lengths are unequal at once
    /// (the length of a proof is public).
    static func constantTimeEqual(_ a: String, _ b: String) -> Bool {
        let x = Array(a.utf8), y = Array(b.utf8)
        guard x.count == y.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<x.count { diff |= x[i] ^ y[i] }
        return diff == 0
    }

    /// `{"ok": true, "proof": "<hex>"}` -> the proof, nil when it is missing or `ok` is not true.
    static func parseIdentityProof(_ data: Data) -> String? {
        struct Answer: Decodable { var ok: Bool?; var proof: String? }
        guard let a = try? JSONDecoder().decode(Answer.self, from: data), a.ok == true else { return nil }
        return a.proof
    }

    /// `onMode` text prefix for "the address no longer belongs to this token's daemon".
    static let identityModePrefix = "identity: "

    static func identityMismatchMessage(_ base: String) -> String {
        "something answered on \(base) but did not prove it is the ferret daemon for this token, so the token was not sent. "
            + "If the daemon is older than this app, restart it on the new version; otherwise check the address and the token."
    }

    /// A 403 from `/healthz`. The daemon sends one, with `{"error": "<sentence>"}`, when the `Host` names a
    /// port other than its own (an address on a different local port). The port is blamed only for a
    /// loopback http address (a tunnel, or a Direct connection to this machine): behind an https proxy the
    /// cause is the Host the proxy forwards, and anything else may answer 403 too. The responder has proven
    /// nothing, so its words are quoted only through `refusalText` (bounded, no control characters).
    static func refusedAddressMessage(_ data: Data, baseURL: String) -> String {
        let said = refusalText(data)
        let quote = said.map { s in " It said: \"\(s)\"" + (s.last.map { ".!?".contains($0) } == true ? "" : ".") } ?? ""
        if isLoopbackHTTP(baseURL) {
            if said != nil {
                return "the daemon refused this address (HTTP 403): the local port must be the same as the daemon's port, "
                    + "so the token was not sent." + quote
            }
            return "something on \(baseURL) refused this address (HTTP 403), so the token was not sent. "
                + "If it is the ferret daemon, the local port must be the same as the daemon's port."
        }
        return "something on \(baseURL) refused the request (HTTP 403), so the token was not sent. Check the address." + quote
    }

    /// The most of a refusal's text that is shown.
    static let refusalTextLimit = 200

    /// The `error` sentence of a `{"error": "..."}` body, made safe to show: control and format characters
    /// (newlines, escapes, bidirectional overrides) become spaces, runs of whitespace one space, and the
    /// result is cut to `refusalTextLimit` characters (then "…"). Nil when there is no such text.
    static func refusalText(_ data: Data) -> String? {
        struct Body: Decodable { var error: String? }
        guard let raw = (try? JSONDecoder().decode(Body.self, from: data))?.error else { return nil }
        var shown = String.UnicodeScalarView()
        for s in raw.unicodeScalars {
            switch s.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator: shown.append(" ")
            default: shown.append(s)
            }
        }
        let text = String(shown).split(whereSeparator: { $0.isWhitespace }).joined(separator: " ")
        if text.isEmpty { return nil }
        return text.count > refusalTextLimit ? String(text.prefix(refusalTextLimit)) + "…" : text
    }

    /// Plain http to this machine (127.0.0.1, localhost, [::1]): a tunnel's address, or a Direct
    /// connection to a daemon here.
    static func isLoopbackHTTP(_ base: String) -> Bool {
        guard let u = URL(string: base), u.scheme?.lowercased() == "http", let h = u.host?.lowercased() else { return false }
        return ["127.0.0.1", "localhost", "::1", "[::1]"].contains(h)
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

    /// Fast, unauthenticated `/healthz` reachability probe (used on system wake / network return and
    /// local daemon detection). Never sends a token and never follows redirects.
    static func quickHealthz(baseURL: String, timeout: TimeInterval = 2.5) async -> Bool {
        guard let url = URL(string: baseURL + "/healthz") else { return false }
        var req = URLRequest(url: url)
        req.timeoutInterval = timeout
        req.cachePolicy = .reloadIgnoringLocalCacheData
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = timeout
        cfg.httpShouldSetCookies = false
        cfg.httpCookieAcceptPolicy = .never
        let session = URLSession(configuration: cfg, delegate: NoRedirectDelegate(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        guard let (_, resp) = try? await session.data(for: req),
              let http = resp as? HTTPURLResponse else { return false }
        return http.statusCode == 200
    }

    /// True when an identity mismatch came from HTTP 403 (Host/port refusal) rather than a rotated token.
    static func isHostRefusal(_ outcome: IdentityOutcome) -> Bool {
        if case .mismatch(let msg) = outcome { return msg.contains("(HTTP 403)") }
        return false
    }

    /// Tolerant decode of `GET /api/status` daemon instance identity (`pid` + `started_ms` or `started_at_ms`),
    /// so `ferret-desk` detects daemon restarts even when `~/.ferret/token` stayed the same.
    static func parseStatusInstanceKey(_ data: Data) -> String? {
        struct StatusIdentityLite: Decodable {
            var pid: UInt64?
            var started_ms: UInt64?
            var started_at_ms: UInt64?
        }
        guard let s = try? JSONDecoder().decode(StatusIdentityLite.self, from: data) else { return nil }
        let started = s.started_ms ?? s.started_at_ms
        if let pid = s.pid, let started { return "\(pid):\(started)" }
        if let pid = s.pid { return "\(pid)" }
        if let started { return "started:\(started)" }
        return nil
    }

    /// `GET <base>/healthz?nonce=<N>` (no token is sent): the daemon must answer with the HMAC proof for
    /// this token. Call before every use of the token.
    static func verifyIdentity(baseURL: String, token: String) async -> IdentityOutcome {
        guard let nonce = randomNonce() else { return .unreachable("could not get random bytes from the system to check the daemon") }
        guard var c = URLComponents(string: baseURL + "/healthz") else { return .mismatch("the daemon address is not a valid URL") }
        c.queryItems = [URLQueryItem(name: "nonce", value: nonce)]
        guard let url = c.url else { return .mismatch("the daemon address is not a valid URL") }
        var req = URLRequest(url: url)
        req.timeoutInterval = 5
        req.cachePolicy = .reloadIgnoringLocalCacheData
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 5
        cfg.httpShouldSetCookies = false
        cfg.httpCookieAcceptPolicy = .never
        let session = URLSession(configuration: cfg, delegate: NoRedirectDelegate(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        do {
            let (data, resp) = try await session.data(for: req)
            guard let http = resp as? HTTPURLResponse else { return .unreachable("no HTTP answer") }
            return classifyIdentity(status: http.statusCode, data: data, token: token, nonce: nonce, baseURL: baseURL)
        } catch {
            return .unreachable(error.localizedDescription)
        }
    }

    // MARK: model (pure)

    struct Model: Equatable {
        var sessions: [String: SessionLite] = [:]
        var inbox: [String: InboxLite] = [:]      // keyed by item_id

        var counts: Counts { DaemonClient.derive(sessions: Array(sessions.values), inbox: Array(inbox.values)) }

        struct Refresh: OptionSet {
            let rawValue: Int
            static let inbox = Refresh(rawValue: 1)
            static let sessions = Refresh(rawValue: 2)
        }

        mutating func replaceSessions(_ list: [SessionLite]) {
            sessions = Dictionary(list.filter { $0.archived != true }.map { ($0.id, $0) },
                                  uniquingKeysWith: { _, b in b })
        }
        mutating func replaceInbox(_ list: [InboxLite]) {
            inbox = Dictionary(list.map { ($0.item.item_id, $0) }, uniquingKeysWith: { _, b in b })
        }

        /// Fold one stream event in; says what must be re-read from the API.
        mutating func apply(_ ev: BusEvent) -> Refresh {
            switch ev.type {
            case "session":
                if let info = ev.info {
                    let before = sessions[info.id]?.status?.open_inbox ?? 0
                    if info.archived == true {
                        sessions[info.id] = nil
                        return [.inbox]
                    }
                    sessions[info.id] = info
                    let open = info.status?.open_inbox ?? 0
                    return (open > 0 || open != before) ? [.inbox] : []
                }
                return [.sessions]
            case "status":
                guard let id = ev.session, let st = ev.status else { return [] }
                guard var s = sessions[id] else { return [.sessions, .inbox] }
                let before = s.status?.open_inbox ?? 0
                s.status = st
                sessions[id] = s
                return (st.open_inbox ?? 0) != before ? [.inbox] : []
            case "record":
                if let k = ev.record?.kind, k.hasPrefix("inbox") {
                    return sessions[ev.session ?? ""] == nil ? [.sessions, .inbox] : [.inbox]
                }
                return []
            case "settled", "lagged":
                return [.sessions, .inbox]
            default:
                return []
            }
        }
    }

    /// Derive counts from the current sessions and open inbox items. Pure helper.
    /// Missions are root sessions; agents are counted separately. Waiting counts blocking inbox items.
    static func derive(sessions: [SessionLite], inbox: [InboxLite]) -> Counts {
        let live = sessions.filter { $0.archived != true }
        let missions = live.filter { $0.parent == nil }
        let byID = Dictionary(live.map { ($0.id, $0) }, uniquingKeysWith: { _, b in b })
        var runningMissions = Set(missions.filter { $0.phase == "running" }.map(\.id))
        for agent in live where agent.parent != nil && agent.phase == "running" {
            var cursor: SessionLite? = agent
            var visited = Set<String>()
            while let current = cursor, visited.insert(current.id).inserted {
                guard let parent = current.parent else {
                    runningMissions.insert(current.id)
                    break
                }
                cursor = byID[parent]
            }
        }
        return Counts(running: runningMissions.count,
                      waiting: inbox.filter { $0.item.isBlocking }.count,
                      active: missions.filter { $0.phase != "ended" }.count,
                      requests: inbox.filter { $0.item.isScopeRequest }.count,
                      runningAgents: live.filter { $0.parent != nil && $0.phase == "running" }.count)
    }

    /// Snapshot validity is separate from transport mode and from mission attention.
    struct FeedStatus: Equatable {
        enum Mode: String { case connecting, live, polling }
        var mode: Mode = .connecting
        var lastUpdated: Date?
        private var pending: Set<String> = ["sessions", "inbox"]
        private var failures: [String: String] = [:]

        var stale: Bool { !pending.isEmpty || !failures.isEmpty }
        var needsSessionsRefresh: Bool { pending.contains("sessions") || failures["sessions"] != nil }
        var detail: String { failures.keys.sorted().compactMap { failures[$0] }.joined(separator: "; ") }

        mutating func succeeded(_ resource: String, at now: Date) {
            pending.remove(resource)
            failures[resource] = nil
            if !stale { lastUpdated = now }
        }

        mutating func failed(_ resource: String, reason: String) {
            failures[resource] = reason
        }

        mutating func unreachable(reason: String) {
            mode = .polling
            failed("stream", reason: reason)
        }

        mutating func recoveredSnapshot(at now: Date) {
            failures["stream"] = nil
            if !stale { lastUpdated = now }
        }

        mutating func receivedEvent(at now: Date) {
            if !stale { lastUpdated = now }
        }

        func label(at now: Date) -> String {
            if stale {
                guard let lastUpdated else { return "State unknown · reconnecting" }
                return "Reconnecting · last update \(Self.age(now.timeIntervalSince(lastUpdated)))"
            }
            if mode == .live { return "Live" }
            return mode == .polling ? "Polling" : "Connecting stream"
        }

        private static func age(_ interval: TimeInterval) -> String {
            guard interval.isFinite else { return "unknown" }
            let seconds = Int(max(0, min(interval, 315_360_000)))
            if seconds < 5 { return "just now" }
            if seconds < 60 { return "\(seconds)s ago" }
            if seconds < 3600 { return "\(seconds / 60)m ago" }
            return "\(seconds / 3600)h ago"
        }
    }

    // MARK: SSE parsing (pure)

    /// The `data:` payload of one frame (the lines between blank lines), or nil when it has none
    /// (comments such as `: keep-alive`, `id:`/`retry:` only). Multiple `data:` lines join with "\n".
    static func parseFrame(_ frame: String) -> String? {
        var parts: [String] = []
        for raw in frame.split(separator: "\n", omittingEmptySubsequences: true) {
            var line = Substring(raw)
            if line.hasSuffix("\r") { line = line.dropLast() }
            if line.hasPrefix(":") { continue }
            if line == "data" { parts.append(""); continue }
            if line.hasPrefix("data:") {
                var v = line.dropFirst(5)
                if v.hasPrefix(" ") { v = v.dropFirst() }
                parts.append(String(v))
            }
        }
        return parts.isEmpty ? nil : parts.joined(separator: "\n")
    }

    /// Append a chunk to `buffer` and return the `data:` payloads of every frame it completes; the
    /// incomplete tail stays in `buffer`. CRLF is accepted (including across chunk boundaries). Pure helper.
    static func sseEvents(appending chunk: String, to buffer: inout String) -> [String] {
        buffer += chunk
        buffer = buffer.replacingOccurrences(of: "\r\n", with: "\n")
        var out: [String] = []
        while let r = buffer.range(of: "\n\n") {
            let frame = String(buffer[buffer.startIndex..<r.lowerBound])
            buffer.removeSubrange(buffer.startIndex..<r.upperBound)
            if let d = parseFrame(frame) { out.append(d) }
        }
        return out
    }

    /// Preserved across reconnects of the SAME connection so resolved items still withdraw their
    /// banners and blocking items opened while disconnected are not swallowed by `seeded = false`.
    struct NotificationSeed: Sendable, Equatable {
        var seen: Set<String>
        var notified: Set<String>
        var seeded: Bool
    }

    // MARK: lifecycle

    private let lock = NSLock()
    private var task: Task<Void, Never>?

    /// `onMode` is diagnostic text; `onFeedStatus` reports whether the retained counts are current.
    func start(baseURL: String,
               token: String?,
               initialNotifications: NotificationSeed? = nil,
               notificationsAuthorized: @escaping @Sendable () -> Bool = { false },
               onCounts: @escaping @Sendable (Counts) -> Void,
               onNotify: @escaping @Sendable (InboxNotice) -> Void,
               onResolve: @escaping @Sendable (_ itemId: String) -> Void = { _ in },
               onMode: @escaping @Sendable (String) -> Void = { _ in },
               onFeedStatus: @escaping @Sendable (FeedStatus) -> Void = { _ in },
               onNotificationState: @escaping @Sendable (NotificationSeed) -> Void = { _ in },
               onDaemonRestart: @escaping @Sendable () -> Void = {}) {
        stop()
        let runner = Runner(baseURL: baseURL, token: token,
                            initialNotifications: initialNotifications,
                            notificationsAuthorized: notificationsAuthorized,
                            onCounts: onCounts, onNotify: onNotify, onResolve: onResolve, onMode: onMode,
                            onFeedStatus: onFeedStatus,
                            onNotificationState: onNotificationState,
                            onDaemonRestart: onDaemonRestart)
        let t = Task.detached { await runner.run() }
        lock.lock(); task = t; lock.unlock()
    }

    func stop() {
        lock.lock(); let t = task; task = nil; lock.unlock()
        t?.cancel()
    }

    /// Coordinated model + feed + notification state with monotonic fetch sequence numbers so an older
    /// periodic poll response never overwrites a newer SSE-triggered refresh or withdraws new notices.
    struct SyncState {
        var model = Model()
        var feed = FeedStatus()
        var seen = Set<String>()
        var notified = Set<String>()   // items we raised a notification for, to withdraw on resolve
        var seeded = false
        var lastCounts: Counts?
        private var sessionsSeq: UInt64 = 0
        private var inboxSeq: UInt64 = 0

        mutating func beginSessionsFetch() -> UInt64 {
            sessionsSeq &+= 1
            return sessionsSeq
        }

        mutating func completeSessionsFetch(seq: UInt64, list: [SessionLite], at now: Date) -> Bool {
            guard seq == sessionsSeq else { return false }
            model.replaceSessions(list)
            feed.succeeded("sessions", at: now)
            return true
        }

        mutating func failSessionsFetch(seq: UInt64, reason: String) {
            guard seq == sessionsSeq else { return }
            feed.failed("sessions", reason: reason)
        }

        mutating func beginInboxFetch() -> UInt64 {
            inboxSeq &+= 1
            return inboxSeq
        }

        mutating func completeInboxFetch(seq: UInt64, list: [InboxLite], at now: Date) -> (fresh: [InboxNotice], resolved: [String])? {
            guard seq == inboxSeq else { return nil }
            model.replaceInbox(list)
            feed.succeeded("inbox", at: now)
            let present = Set(list.map { $0.item.item_id })
            // Items we notified that are no longer open have been answered/dismissed: withdraw them.
            let gone = notified.subtracting(present)
            notified.subtract(gone)
            // New items that need a human: blocking questions and scope requests (an agent
            // waiting for host approval). The first snapshot seeds silently so a reconnect does
            // not re-announce what was already open.
            var fresh: [InboxNotice] = []
            if seeded {
                for e in list where (e.item.isBlocking || e.item.isScopeRequest) && !seen.contains(e.item.item_id) {
                    fresh.append(notice(for: e))
                    notified.insert(e.item.item_id)
                }
            }
            for e in list { seen.insert(e.item.item_id) }
            seeded = true
            return (fresh, Array(gone))
        }

        mutating func failInboxFetch(seq: UInt64, reason: String) {
            guard seq == inboxSeq else { return }
            feed.failed("inbox", reason: reason)
        }

        /// Build the notice for an inbox item, enforcing Principle 4 model-authorship prefixes (`runtime.rs:5324-5362`).
        func notice(for e: InboxLite) -> InboxNotice {
            let isChild = model.sessions[e.session]?.parent != nil
            let title = DaemonClient.formatNoticeTitle(e.title, session: e.session, isChild: isChild)
            let text = DaemonClient.formatNoticeText(for: e.item)
            return InboxNotice(itemId: e.item.item_id, session: e.session, title: title, text: text, isScope: e.item.isScopeRequest)
        }
    }

    // MARK: runner

    private final class Runner: @unchecked Sendable {
        let baseURL: String
        let token: String?
        let notificationsAuthorized: @Sendable () -> Bool
        let onCounts: @Sendable (Counts) -> Void
        let onNotify: @Sendable (InboxNotice) -> Void
        let onResolve: @Sendable (String) -> Void
        let onMode: @Sendable (String) -> Void
        let onFeedStatus: @Sendable (FeedStatus) -> Void
        let onNotificationState: @Sendable (NotificationSeed) -> Void
        let onDaemonRestart: @Sendable () -> Void
        let session: URLSession

        private let lock = NSLock()
        private var sync = SyncState()
        private var lastInstanceKey: String? = nil

        init(baseURL: String, token: String?,
             initialNotifications: NotificationSeed?,
             notificationsAuthorized: @escaping @Sendable () -> Bool,
             onCounts: @escaping @Sendable (Counts) -> Void,
             onNotify: @escaping @Sendable (InboxNotice) -> Void,
             onResolve: @escaping @Sendable (String) -> Void,
             onMode: @escaping @Sendable (String) -> Void,
             onFeedStatus: @escaping @Sendable (FeedStatus) -> Void,
             onNotificationState: @escaping @Sendable (NotificationSeed) -> Void,
             onDaemonRestart: @escaping @Sendable () -> Void) {
            self.baseURL = baseURL; self.token = token
            self.notificationsAuthorized = notificationsAuthorized
            self.onCounts = onCounts; self.onNotify = onNotify; self.onResolve = onResolve; self.onMode = onMode
            self.onFeedStatus = onFeedStatus
            self.onNotificationState = onNotificationState
            self.onDaemonRestart = onDaemonRestart
            if let initialNotifications {
                self.sync.seen = initialNotifications.seen
                self.sync.notified = initialNotifications.notified
                self.sync.seeded = initialNotifications.seeded
            }
            let cfg = URLSessionConfiguration.ephemeral
            cfg.timeoutIntervalForRequest = 45      // the stream sends a keep-alive every 15 s
            cfg.httpShouldSetCookies = false
            cfg.httpCookieAcceptPolicy = .never
            session = URLSession(configuration: cfg, delegate: NoRedirectDelegate(), delegateQueue: nil)
        }

        func request(_ path: String) -> URLRequest? {
            guard let url = URL(string: baseURL + path) else { return nil }
            var r = URLRequest(url: url)
            r.httpMethod = "GET"                    // read-only, always
            r.cachePolicy = .reloadIgnoringLocalCacheData
            if let token { r.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
            return r
        }

        func get(_ path: String) async throws -> Data {
            guard let r = request(path) else { throw URLError(.badURL) }
            let (data, resp) = try await session.data(for: r)
            if let h = resp as? HTTPURLResponse, h.statusCode != 200 { throw HTTPError(status: h.statusCode) }
            return data
        }

        struct HTTPError: Error, LocalizedError, CustomStringConvertible {
            var status: Int
            var description: String { status == 401 ? "the daemon rejected the token (401)" : "HTTP \(status)" }
            var errorDescription: String? { description }
        }

        private static func isCancellation(_ error: Error) -> Bool {
            error is CancellationError || (error as? URLError)?.code == .cancelled || Task.isCancelled
        }

        /// The token goes out only to a daemon that has just proven it holds it. On failure reports it
        /// (a wrong answer with `identityModePrefix`, so the app can mark the link; no usable answer as
        /// `unreachableMessage`, since this loop does try again), marks the feed stale, waits, and says false.
        private func proven() async -> Bool {
            guard let token else { return true }
            let outcome = await DaemonClient.verifyIdentity(baseURL: baseURL, token: token)
            if case .proven = outcome { return true }
            if Task.isCancelled { return false }
            switch outcome {
            case .mismatch(let why):
                lock.withLock { sync.feed.failed("stream", reason: why) }
                publishFeed()
                onMode(DaemonClient.identityModePrefix + why)
            case .unreachable(let e):
                lock.withLock { sync.feed.unreachable(reason: e) }
                publishFeed()
                onMode(DaemonClient.unreachableMessage(e))
            case .proven: break
            }
            try? await Task.sleep(nanoseconds: 4_000_000_000)
            return false
        }

        /// Poll `/api/status` (tolerant: errors ignored) to detect daemon restarts (`pid`/`started_ms` changed)
        /// even when the API token on disk stayed unchanged.
        func checkDaemonInstance() async {
            guard let data = try? await get("/api/status"),
                  let key = DaemonClient.parseStatusInstanceKey(data) else { return }
            let restarted: Bool = lock.withLock {
                let prev = lastInstanceKey
                lastInstanceKey = key
                return prev != nil && prev != key
            }
            if restarted { onDaemonRestart() }
        }

        func run() async {
            while !Task.isCancelled {
                var reason = "stream ended"
                if !(await proven()) { continue }
                do {
                    try await stream()
                } catch is CancellationError {
                    break
                } catch {
                    reason = (error as? HTTPError)?.description ?? error.localizedDescription
                }
                if Task.isCancelled { break }
                lock.withLock {
                    sync.feed.mode = .polling
                    sync.feed.failed("stream", reason: reason)
                }
                publishFeed()
                // Whatever ended the stream may have freed the port for another listener: prove the daemon
                // again before the snapshot below sends the token.
                if !(await proven()) { continue }
                onMode("polling (\(reason))")
                await checkDaemonInstance()
                await refresh(sessions: true, inbox: true)
                try? await Task.sleep(nanoseconds: 4_000_000_000)
            }
            session.invalidateAndCancel()
        }

        func stream() async throws {
            let path = DaemonClient.eventsPath(baseURL: baseURL, notificationsAuthorized: notificationsAuthorized())
            guard let r = request(path) else { throw URLError(.badURL) }
            // URLSession hands back the response only once the first body bytes arrive, and an idle
            // daemon sends none for up to 15 s (the keep-alive). Take a snapshot meanwhile so the
            // counts are right at once; a second one below closes the gap before the stream opened.
            async let early: Void = refresh(sessions: true, inbox: true)
            let (bytes, resp) = try await session.bytes(for: r)
            await early
            if let h = resp as? HTTPURLResponse, h.statusCode != 200 { throw HTTPError(status: h.statusCode) }
            // Subscribed, then snapshot again: nothing between the first snapshot and now is lost.
            await checkDaemonInstance()
            await refresh(sessions: true, inbox: true)
            lock.withLock { sync.feed.mode = .live }
            publishFeed()
            onMode("live")
            try await withThrowingTaskGroup(of: Void.self) { group in
                group.addTask { [self] in
                    // Belt and braces: the inbox set is re-read now and then even if no event says so,
                    // and a failed/pending sessions snapshot is retried so live status can recover.
                    while !Task.isCancelled {
                        try await Task.sleep(nanoseconds: 20_000_000_000)
                        let needSessions = lock.withLock { sync.feed.needsSessionsRefresh }
                        await refresh(sessions: needSessions, inbox: true)
                    }
                }
                group.addTask { [self] in
                    var pending = [UInt8]()
                    for try await b in bytes {
                        if b == 0x0D { continue }
                        pending.append(b)
                        if pending.count >= 2, pending[pending.count - 1] == 0x0A, pending[pending.count - 2] == 0x0A {
                            let frame = String(decoding: pending, as: UTF8.self)
                            pending.removeAll(keepingCapacity: true)
                            if let payload = DaemonClient.parseFrame(frame) { await handle(payload) }
                        } else if pending.count > 4_000_000 {
                            pending.removeAll()     // a runaway frame: drop it rather than grow
                        }
                    }
                    throw URLError(.networkConnectionLost)
                }
                _ = try await group.next()
                group.cancelAll()
            }
        }

        func handle(_ payload: String) async {
            guard let ev = try? JSONDecoder().decode(BusEvent.self, from: Data(payload.utf8)) else { return }
            let need = lock.withLock {
                let n = sync.model.apply(ev)
                sync.feed.receivedEvent(at: Date())
                return n
            }
            publish()
            publishFeed()
            if !need.isEmpty { await refresh(sessions: need.contains(.sessions), inbox: need.contains(.inbox)) }
        }

        func refresh(sessions: Bool, inbox: Bool) async {
            var complete = true
            if sessions {
                let seq = lock.withLock { sync.beginSessionsFetch() }
                do {
                    let data = try await get("/api/sessions")
                    guard let list = DaemonClient.decodeList(SessionLite.self, from: data) else {
                        throw URLError(.cannotParseResponse)
                    }
                    let applied = lock.withLock { sync.completeSessionsFetch(seq: seq, list: list, at: Date()) }
                    if !applied { complete = false }
                } catch {
                    complete = false
                    if !Self.isCancellation(error) {
                        let reason = (error as? HTTPError)?.description ?? error.localizedDescription
                        lock.withLock { sync.failSessionsFetch(seq: seq, reason: "Session refresh failed: \(reason)") }
                    }
                }
            }
            if inbox {
                let seq = lock.withLock { sync.beginInboxFetch() }
                do {
                    let data = try await get("/api/inbox")
                    guard let list = DaemonClient.decodeList(InboxLite.self, from: data) else {
                        throw URLError(.cannotParseResponse)
                    }
                    let (result, seed): (([InboxNotice], [String])?, NotificationSeed) = lock.withLock {
                        let res = sync.completeInboxFetch(seq: seq, list: list, at: Date())
                        let s = NotificationSeed(seen: sync.seen, notified: sync.notified, seeded: sync.seeded)
                        return (res, s)
                    }
                    if let (fresh, resolved) = result {
                        onNotificationState(seed)
                        for n in fresh { onNotify(n) }
                        for id in resolved { onResolve(id) }
                    } else {
                        complete = false
                    }
                } catch {
                    complete = false
                    if !Self.isCancellation(error) {
                        let reason = (error as? HTTPError)?.description ?? error.localizedDescription
                        lock.withLock { sync.failInboxFetch(seq: seq, reason: "Inbox refresh failed: \(reason)") }
                    }
                }
            }
            if sessions && inbox && complete { lock.withLock { sync.feed.recoveredSnapshot(at: Date()) } }
            publish()
            publishFeed()
        }

        func publishFeed() { onFeedStatus(lock.withLock { sync.feed }) }

        func publish() {
            let (c, changed): (Counts, Bool) = lock.withLock {
                let c = sync.model.counts
                let ch = c != sync.lastCounts
                if ch { sync.lastCounts = c }
                return (c, ch)
            }
            if changed { onCounts(c) }
        }
    }

    // MARK: self-checks

    static func selfCheck() -> [String] {
        var f: [String] = []
        func chk(_ c: Bool, _ m: String) { if !c { f.append("DaemonClient: " + m) } }

        // SSE framing, including a frame split across chunks, comments and CRLF.
        var buf = ""
        var out = sseEvents(appending: ": keep-alive\n\ndata: {\"a\":1}\n\nda", to: &buf)
        chk(out == ["{\"a\":1}"], "frame + comment: \(out)")
        out = sseEvents(appending: "ta: x\r\ndata: y\r\n\r\n", to: &buf)
        chk(out == ["x\ny"], "split chunk / multi data / CRLF: \(out)")
        chk(buf.isEmpty, "buffer not drained: \(buf)")
        chk(parseFrame("id: 4\ndata:no-space") == "no-space", "data without space")
        chk(parseFrame(": only a comment") == nil, "comment frame yielded data")
        var splitBuf = ""
        chk(sseEvents(appending: "data: a\r\n\r", to: &splitBuf).isEmpty, "incomplete split CRLF frame emitted early")
        chk(sseEvents(appending: "\n", to: &splitBuf) == ["a"] && splitBuf.isEmpty, "split \\r\\n\\r + \\n frame failed")
        chk(sseEvents(appending: "data: b\r", to: &splitBuf).isEmpty, "incomplete trailing CR emitted early")
        chk(sseEvents(appending: "\n\r\n", to: &splitBuf) == ["b"] && splitBuf.isEmpty, "split \\r + \\n\\r\\n frame failed")

        // Counts derivation from real-shaped JSON.
        let sessions = Data("""
        [{"id":"s1","title":"a","archived":false,"active":true,"extra":1,"status":{"phase":"running","open_inbox":1}},
         {"id":"s2","archived":false,"status":{"phase":"idle","open_inbox":0}},
         {"id":"s3","archived":false,"status":{"phase":"ended"}},
         {"nope":true}]
        """.utf8)
        let inbox = Data("""
        [{"session":"s1","mission":"m","title":"t","opened_ms":1,"item":{"item_id":"i1","item_kind":"question","text":"q?","blocking":true}},
         {"session":"s3","title":"t","item":{"item_id":"i2","item_kind":"finished","text":"done","blocking":false}},
         {"session":"s1","title":"t","item":{"item_id":"i3","item_kind":"approval","text":"needs a host","blocking":false,"options":["a.example.test"]}}]
        """.utf8)
        let ss = decodeList(SessionLite.self, from: sessions) ?? []
        let ii = decodeList(InboxLite.self, from: inbox) ?? []
        chk(ss.count == 3, "lossy session decode kept \(ss.count)")
        chk(ii.count == 3, "inbox decode kept \(ii.count)")
        let c = derive(sessions: ss, inbox: ii)
        chk(c == Counts(running: 1, waiting: 1, active: 2, requests: 1), "derive: \(c)")
        let agents = Data("""
        [{"id":"lead","parent":null,"status":{"phase":"idle"}},
         {"id":"worker","parent":"lead","status":{"phase":"running"}},
         {"id":"verifier","parent":"lead","status":{"phase":"idle"}},
         {"id":"archived","parent":"lead","archived":true,"status":{"phase":"running"}}]
        """.utf8)
        let splitCounts = derive(sessions: decodeList(SessionLite.self, from: agents) ?? [], inbox: [])
        chk(splitCounts == Counts(running: 1, waiting: 0, active: 1, runningAgents: 1), "mission / agent counts: \(splitCounts)")

        // Partial refreshes, live events, and reconnection must not hide a stale resource.
        let initial = Date(timeIntervalSince1970: 100)
        var feed = FeedStatus()
        chk(feed.stale && feed.lastUpdated == nil, "initial state must be unknown")
        feed.succeeded("sessions", at: initial)
        chk(feed.stale, "one initial resource must not make the snapshot current")
        feed.succeeded("inbox", at: initial)
        feed.mode = .live
        chk(!feed.stale && feed.label(at: initial) == "Live", "complete live snapshot")
        feed.failed("inbox", reason: "offline")
        feed.receivedEvent(at: initial.addingTimeInterval(30))
        chk(feed.stale && feed.lastUpdated == initial, "live event must not clear failed inbox refresh")
        chk(feed.label(at: initial.addingTimeInterval(45)) == "Reconnecting · last update 45s ago", "stale snapshot age")
        feed.succeeded("inbox", at: initial.addingTimeInterval(50))
        chk(!feed.stale, "successful resource refresh must recover its error")
        feed.mode = .polling
        feed.failed("stream", reason: "stream ended")
        feed.succeeded("inbox", at: initial.addingTimeInterval(60))
        chk(feed.stale, "partial refresh must not recover a disconnected stream")
        feed.succeeded("sessions", at: initial.addingTimeInterval(60))
        feed.recoveredSnapshot(at: initial.addingTimeInterval(60))
        chk(!feed.stale && feed.label(at: initial) == "Polling", "complete polling snapshot recovers counts")
        feed.failed("sessions", reason: "offline")
        chk(feed.needsSessionsRefresh, "failed sessions refresh must request retry")
        feed.succeeded("inbox", at: initial.addingTimeInterval(70))
        chk(feed.stale && feed.lastUpdated == initial.addingTimeInterval(60), "inbox success must retain failed sessions and their last-known age")
        feed.succeeded("sessions", at: initial.addingTimeInterval(75))
        chk(!feed.stale && !feed.needsSessionsRefresh, "sessions recovery clears retry flag")
        feed.unreachable(reason: "connection refused")
        chk(feed.stale && feed.lastUpdated == initial.addingTimeInterval(75)
            && feed.label(at: initial.addingTimeInterval(90)) == "Reconnecting · last update 15s ago",
            "unreachable proven() must mark feed stale while retaining last-known timestamp")

        // Concurrent fetch ordering: older periodic poll must not overwrite newer SSE refresh or withdraw notices.
        var sync = SyncState()
        let seedSeq = sync.beginInboxFetch()
        let seedRes = sync.completeInboxFetch(seq: seedSeq, list: [], at: initial)
        chk(seedRes?.fresh.isEmpty == true && sync.seeded, "initial empty inbox seed")
        let pollSeq = sync.beginInboxFetch()
        let sseSeq = sync.beginInboxFetch()
        let newBlocking = InboxLite(session: "s1", title: "Mission", item: ItemLite(item_id: "i9", item_kind: "question", text: "Go?", blocking: true, options: nil))
        let sseRes = sync.completeInboxFetch(seq: sseSeq, list: [newBlocking], at: initial.addingTimeInterval(5))
        chk(sseRes?.fresh.count == 1 && sseRes?.fresh.first?.itemId == "i9" && sseRes?.resolved.isEmpty == true,
            "newer SSE inbox refresh must notify new item")
        let stalePollRes = sync.completeInboxFetch(seq: pollSeq, list: [], at: initial.addingTimeInterval(6))
        chk(stalePollRes == nil && sync.model.inbox["i9"] != nil && sync.notified.contains("i9"),
            "older periodic poll must be discarded instead of withdrawing/suppressing i9")
        let sPollSeq = sync.beginSessionsFetch()
        let sSseSeq = sync.beginSessionsFetch()
        chk(sync.completeSessionsFetch(seq: sSseSeq, list: ss, at: initial.addingTimeInterval(7)), "newer sessions refresh accepted")
        chk(!sync.completeSessionsFetch(seq: sPollSeq, list: [], at: initial.addingTimeInterval(8)) && sync.model.sessions.count == 3,
            "older sessions poll must be discarded")

        // Event folding.
        var m = Model()
        m.replaceSessions(ss); m.replaceInbox(ii)
        let st = try? JSONDecoder().decode(BusEvent.self, from: Data(
            "{\"type\":\"status\",\"session\":\"s1\",\"status\":{\"phase\":\"idle\",\"open_inbox\":0}}".utf8))
        if let st {
            let need = m.apply(st)
            chk(need.contains(.inbox), "status with open_inbox change must refresh inbox")
            chk(m.counts.running == 0, "status event did not update phase")
        } else { f.append("DaemonClient: status event did not decode") }
        let rec = try? JSONDecoder().decode(BusEvent.self, from: Data(
            "{\"type\":\"record\",\"session\":\"s1\",\"record\":{\"seq\":3,\"kind\":\"inbox_opened\",\"x\":1}}".utf8))
        if let rec { var m2 = m; chk(m2.apply(rec).contains(.inbox), "inbox_opened must refresh inbox") }
        else { f.append("DaemonClient: record event did not decode") }
        let arch = try? JSONDecoder().decode(BusEvent.self, from: Data(
            "{\"type\":\"session\",\"info\":{\"id\":\"s1\",\"archived\":true,\"status\":{\"phase\":\"idle\",\"open_inbox\":0}}}".utf8))
        if let arch {
            var m3 = m
            let need = m3.apply(arch)
            chk(need.contains(.inbox) && m3.sessions["s1"] == nil, "archived session event must remove session and refresh inbox")
        } else { f.append("DaemonClient: archived session event did not decode") }

        // Login entry URL: it carries a code (and optional &next=/...), never the token.
        chk(codeEntryURL(base: "http://127.0.0.1:7878", code: "0a1b2c")?.absoluteString == "http://127.0.0.1:7878/#code=0a1b2c",
            "code url: \(codeEntryURL(base: "http://127.0.0.1:7878", code: "0a1b2c")?.absoluteString ?? "nil")")
        chk(codeEntryURL(base: "http://127.0.0.1:7878", code: "0a1b2c", next: "/s/s-1/evidence")?.absoluteString
            == "http://127.0.0.1:7878/#code=0a1b2c&next=/s/s-1/evidence",
            "code url with next failed: \(codeEntryURL(base: "http://127.0.0.1:7878", code: "0a1b2c", next: "/s/s-1/evidence")?.absoluteString ?? "nil")")
        chk(codeEntryURL(base: "http://127.0.0.1:7878", code: "0a1b2c", next: "/")?.absoluteString == "http://127.0.0.1:7878/#code=0a1b2c",
            "code url root next should omit &next=/")
        chk(codeEntryURL(base: "http://127.0.0.1:7878", code: "0a1b2c", next: "https://evil.example")?.absoluteString
            == "http://127.0.0.1:7878/#code=0a1b2c",
            "code url accepted non-relative next")
        chk(!(codeEntryURL(base: "http://127.0.0.1:7878", code: "0a1b2c")?.absoluteString.contains("token") ?? true), "code url mentions token")
        chk(eventsPath(baseURL: "http://127.0.0.1:7878", notificationsAuthorized: true) == "/api/events?client=ferret-desk",
            "eventsPath loopback authorized")
        chk(eventsPath(baseURL: "http://127.0.0.1:7878", notificationsAuthorized: false) == "/api/events",
            "eventsPath loopback unauthorized")
        chk(eventsPath(baseURL: "https://studio.example.com:7878", notificationsAuthorized: true) == "/api/events",
            "eventsPath non-loopback https must stay /api/events")

        // Principle 4 model-authorship prefixes on notifications (runtime.rs:5324-5362).
        var authSync = SyncState()
        authSync.model.replaceSessions([
            SessionLite(id: "lead", title: "Audit API", parent: nil, archived: false, status: nil),
            SessionLite(id: "scout-1", title: "Check OIDC", parent: "lead", archived: false, status: nil),
        ])
        let decodedCallItem = try? JSONDecoder().decode(
            InboxLite.self,
            from: Data("{\"session\":\"scout-1\",\"title\":\"Check OIDC\",\"item\":{\"item_id\":\"ic1\",\"item_kind\":\"question\",\"text\":\"Proceed with fuzzing?\",\"blocking\":true,\"call_id\":\"call_42\"}}".utf8)
        )
        if let decodedCallItem {
            chk(decodedCallItem.item.call_id == "call_42", "ItemLite did not decode call_id")
            let childNotice = authSync.notice(for: decodedCallItem)
            chk(childNotice.title == "unverified: Check OIDC", "child notice title missing unverified prefix: \(childNotice.title)")
            chk(childNotice.text == "[From the agent, unverified] Proceed with fuzzing?",
                "call_id notice text missing unverified prefix: \(childNotice.text)")
        } else {
            f.append("DaemonClient: InboxLite with call_id failed to decode")
        }
        let harnessGateItem = InboxLite(
            session: "lead",
            title: "Audit API",
            item: ItemLite(
                item_id: "ig1",
                item_kind: "parked",
                text: "Step budget exhausted.\n\nStill open:\nquestion q1 (waiting for the operator): confirm prod host",
                blocking: true,
                call_id: nil
            )
        )
        let gateNotice = authSync.notice(for: harnessGateItem)
        chk(gateNotice.title == "Audit API", "root session title wrongly prefixed: \(gateNotice.title)")
        chk(gateNotice.text == "Step budget exhausted.\n\n[From the agent, unverified] Still open:\nquestion q1 (waiting for the operator): confirm prod host",
            "Still open paragraph not prefixed cleanly: \(gateNotice.text)")
        let scopeCallItem = InboxLite(
            session: "scout-1",
            title: "Check OIDC",
            item: ItemLite(
                item_id: "is1",
                item_kind: "approval",
                text: "Need OIDC discovery doc",
                blocking: false,
                call_id: "call_99",
                options: ["idp.example.test"]
            )
        )
        let scopeNotice = authSync.notice(for: scopeCallItem)
        chk(scopeNotice.title == "unverified: Check OIDC"
            && scopeNotice.text == "[From the agent, unverified] Wants network access to idp.example.test. Need OIDC discovery doc",
            "scope notice authorship formatting failed: \(scopeNotice)")
        chk(parseLoginCode(Data("{\"code\":\"00ff00ff00ff00ff\",\"expires_in_s\":60}".utf8)) == "00ff00ff00ff00ff", "login code parse")
        chk(parseLoginCode(Data("{\"code\":\"zz\",\"expires_in_s\":60}".utf8)) == nil, "short login code accepted")
        chk(parseLoginCode(Data("{\"code\":\"00ff00ff00ff00zz\",\"expires_in_s\":60}".utf8)) == nil, "non-hex login code accepted")
        chk(parseLoginCode(Data("{\"expires_in_s\":60}".utf8)) == nil, "missing login code accepted")

        chk(addressForPasteboard(base: "http://127.0.0.1:7878") == "http://127.0.0.1:7878", "copied address")
        chk(addressForPasteboard(base: "https://u:p@h.example:1/x?token=t#code=c") == "https://h.example:1", "copied address keeps a secret")

        // Daemon identity proof: a known token and nonce, constant-time comparison, answer parsing.
        let ptok = String(repeating: "ab12", count: 16)
        let pnonce = String(repeating: "0123456789abcdef", count: 4)
        let want = "25b6f1d8a513e5a83fa9f07345d8ee1b45d872f6ee16c39fb84d38f89a9417a6"
        chk(identityProof(token: ptok, nonce: pnonce) == want, "identity proof: \(identityProof(token: ptok, nonce: pnonce))")
        chk(identityProof(token: ptok, nonce: pnonce + "0") != want, "proof ignores the nonce")
        chk(constantTimeEqual(want, want), "equal proofs differ")
        chk(!constantTimeEqual(want, String(want.dropLast()) + "c"), "near miss accepted")
        chk(!constantTimeEqual(want, String(want.dropLast())), "shorter proof accepted")
        chk(!constantTimeEqual(want, ""), "empty proof accepted")
        chk(parseIdentityProof(Data("{\"ok\":true,\"proof\":\"\(want)\"}".utf8)) == want, "proof parse")
        chk(parseIdentityProof(Data("{\"ok\":true}".utf8)) == nil, "missing proof accepted")
        let okBody = Data("{\"ok\":true,\"proof\":\"\(want)\"}".utf8), noProof = Data("{\"ok\":true}".utf8)
        func cls(_ st: Int, _ d: Data, _ n: String = pnonce) -> IdentityOutcome {
            classifyIdentity(status: st, data: d, token: ptok, nonce: n, baseURL: "http://h")
        }
        chk(cls(200, okBody) == .proven, "identity 200 proof")
        chk(cls(200, noProof) == .mismatch(identityMismatchMessage("http://h")), "identity 200 without proof")
        chk(cls(200, okBody, pnonce + "0") == .mismatch(identityMismatchMessage("http://h")), "identity 200 wrong proof")
        chk(cls(502, Data()) == .unreachable("HTTP 502"), "identity 502")
        chk(cls(503, okBody) == .unreachable("HTTP 503"), "identity 503 with body")
        chk(cls(404, Data("nope".utf8)) == .unreachable("HTTP 404"), "identity 404 no proof")
        chk(cls(404, okBody) == .mismatch(identityMismatchMessage("http://h")), "identity 404 with a right proof")
        chk(IdentityOutcome.unreachable("x").failure == "could not reach the daemon to check its identity: x. Reconnect to retry.",
            "unreachable one-shot text")
        chk(unreachableMessage("x") == "daemon unreachable, retrying (x)", "unreachable runner text")
        chk(unreachableMessage("x").hasPrefix(unreachableModePrefix), "runner text carries its prefix")
        chk(IdentityOutcome.mismatch("m").failure == "m", "mismatch text")
        chk(IdentityOutcome.proven.failure == nil, "proven has no failure")
        chk(parseIdentityProof(Data("{\"ok\":false,\"proof\":\"\(want)\"}".utf8)) == nil, "ok=false accepted")
        let n1 = randomNonce(), n2 = randomNonce()
        chk(n1?.count == 64 && n1 != n2 && n1?.utf8.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }) == true,
            "nonce: \(n1 ?? "nil")")
        // A 403: the address is refused, the link fails (a mismatch, never retried), whatever the body says.
        let hostRefusal = Data("{\"error\":\"This address is not the ferret daemon's own (Host header).\"}".utf8)
        let lo = "http://127.0.0.1:7878"
        chk(cls(403, Data()) == .mismatch(refusedAddressMessage(Data(), baseURL: "http://h")), "identity 403 refused")
        chk(cls(403, okBody) == .mismatch(refusedAddressMessage(okBody, baseURL: "http://h")), "identity 403 never proves")
        chk(classifyIdentity(status: 403, data: hostRefusal, token: ptok, nonce: pnonce, baseURL: lo)
            == .mismatch(refusedAddressMessage(hostRefusal, baseURL: lo)), "identity 403 from the daemon")
        let r403 = refusedAddressMessage(hostRefusal, baseURL: lo)
        chk(r403.hasPrefix("the daemon refused this address (HTTP 403): the local port must be the same as the daemon's port")
            && r403.contains("the token was not sent"), "403 on loopback: \(r403)")
        chk(r403.hasSuffix(" It said: \"This address is not the ferret daemon's own (Host header).\""), "403 quote: \(r403)")
        chk(!r403.contains(".\".") && !r403.contains(".)."), "403 doubled period: \(r403)")
        chk(!r403.contains("older than this app"), "403 is not a version problem")
        chk(refusedAddressMessage(Data("{\"error\":\"bad Host\"}".utf8), baseURL: lo).hasSuffix(" It said: \"bad Host\"."),
            "403 quote without a period")
        let r403bare = refusedAddressMessage(Data(), baseURL: lo)
        chk(r403bare.contains("If it is the ferret daemon, the local port must be the same") && !r403bare.contains("It said"),
            "403 on loopback without the daemon's body: \(r403bare)")
        let r403proxy = refusedAddressMessage(hostRefusal, baseURL: "https://studio.example.com")
        chk(!r403proxy.contains("local port") && r403proxy.contains("refused the request (HTTP 403)"), "403 over https: \(r403proxy)")
        // What a 403's body says is bounded and stripped of control characters before it is shown.
        let longBody = Data("{\"error\":\"\(String(repeating: "x", count: 1000))\"}".utf8)
        let longText = refusalText(longBody)
        chk(longText?.count == refusalTextLimit + 1 && longText?.hasSuffix("…") == true, "refusal text not bounded: \(longText?.count ?? -1)")
        chk(refusedAddressMessage(longBody, baseURL: lo).count < refusalTextLimit + 200, "403 message not bounded")
        let odd = refusalText(Data("{\"error\":\"a\\nb\\u001b[31mc\\u202ed\\t e\\u2028f\"}".utf8))
        chk(odd == "a b [31mc d e f", "refusal text not cleaned: \(odd ?? "nil")")
        chk(refusalText(Data("{\"error\":\" \\n \"}".utf8)) == nil, "blank refusal text kept")
        chk(refusalText(Data("{\"message\":\"m\"}".utf8)) == nil && refusalText(Data("<html>".utf8)) == nil, "not the daemon's body")
        chk(isLoopbackHTTP(lo) && isLoopbackHTTP("http://[::1]:7878") && isLoopbackHTTP("http://LOCALHOST:1"), "loopback http")
        chk(!isLoopbackHTTP("https://127.0.0.1:7878") && !isLoopbackHTTP("http://127.0.0.1.evil.com") && !isLoopbackHTTP("http://h"),
            "not loopback http")
        chk(identityMismatchMessage("http://127.0.0.1:7878").contains("restart it on the new version"), "mismatch message")
        chk(parseStatusInstanceKey(Data("{\"pid\":123,\"started_ms\":456}".utf8)) == "123:456", "status instance key started_ms")
        chk(parseStatusInstanceKey(Data("{\"pid\":123,\"started_at_ms\":789}".utf8)) == "123:789", "status instance key started_at_ms")
        chk(parseStatusInstanceKey(Data("{\"version\":\"0.1\"}".utf8)) == nil, "status instance key missing")
        chk(isHostRefusal(cls(403, hostRefusal)), "403 not recognized as host refusal")
        chk(!isHostRefusal(cls(200, noProof)), "proof mismatch misclassified as host refusal")
        // Seeded SyncState carried across same-connection reconnect withdraws resolved items and notifies new ones.
        var reconSync = SyncState()
        reconSync.seen = ["i1"]
        reconSync.notified = ["i1"]
        reconSync.seeded = true
        let reconSeq = reconSync.beginInboxFetch()
        let i2 = InboxLite(session: "s1", title: "Mission", item: ItemLite(item_id: "i2", item_kind: "question", text: "New?", blocking: true, options: nil))
        let reconRes = reconSync.completeInboxFetch(seq: reconSeq, list: [i2], at: initial)
        chk(reconRes?.fresh.map(\.itemId) == ["i2"] && reconRes?.resolved == ["i1"], "reconnect seed sync failed")
        return f
    }
}
