import AppKit
import SwiftUI
import WebKit

/// What the web view is doing, for the overlay in `RootView`.
enum WebState: Equatable {
    case idle
    case loading
    case loaded
    case failed(String)
}

/// A `WKWebView` that shows the daemon's own web UI over the tunnel. See gui/DESIGN.md "Web pane".
///
/// - each web view loads exactly one entry URL (`<baseURL>/#code=<one-time code>` or
///   `<baseURL>/#code=<one-time code>&next=/...`: the page exchanges the code itself and replaces the
///   fragment directly onto `#<next>`; the app sets no cookie and never puts the token in a URL). A new
///   view calls `onCreated`; AppState then makes the daemon prove its identity, mints a code, bumps
///   `entryTick`, and the view takes the URL once through `takeEntry`. A reload builds a new view, so
///   every load is a full document load, never a fragment change in the old one. Reports loading /
///   loaded / failed through `onState`.
/// - restricts main-frame navigation to the entry URL's origin at the SPA root (`/`), cancelling same-origin
///   `/api/...` or asset main-frame navigations so unauthenticated loads never trigger `.authRefused(401)`;
///   any other http(s) origin is cancelled and opened in the default browser, other schemes are cancelled
///   (except page-initiated blob:/data: downloads).
/// - navigates to `#/s/<id>`, `#/inbox`, or a preserved `#/...` SPA fragment via `routeTick` / `takeRoute`
///   (no script injection).
/// - never injects scripts or reads page contents (only observes WebKit navigation/metadata properties:
///   HTTP status, `title`, `url`, `canGoBack`, `canGoForward`).
/// - uses a per-connection non-persistent data store, so nothing the page stores touches disk and nothing
///   from another daemon on the same loopback host can be replayed.
/// Minimal `WKWebView` subclass for desktop integration without JS injection:
/// - routes WebKit's native context-menu "Reload" through `AppState.reload()` (fresh login code + route restore)
/// - routes trackpad pinch magnification into reflowing CSS `pageZoom` (optical bitmap magnification stays disabled)
/// - keeps the backing surface synced to Ferret's dark `#111520` / light `#FFFFFF` palette on appearance changes.
@MainActor
final class FerretWebView: WKWebView {
    var onReloadRequested: (() -> Void)?
    var onPinchZoom: ((CGFloat) -> Void)?
    private var pinchZoom = WebPane.PinchZoomAccumulator()

    func syncBackingAppearance() {
        underPageBackgroundColor = WebPane.adaptivePageNSColor
        wantsLayer = true
        effectiveAppearance.performAsCurrentDrawingAppearance {
            self.layer?.backgroundColor = WebPane.adaptivePageNSColor.cgColor
        }
    }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        syncBackingAppearance()
    }

    override func magnify(with event: NSEvent) {
        if abs(magnification - 1.0) > 0.001 {
            magnification = 1.0
        }
        let phase = event.phase
        let isStart = phase.contains(.began)
        let isCancelled = phase.contains(.cancelled)
        let isEnd = phase.contains(.ended) || isCancelled
        if let next = pinchZoom.handle(
            delta: event.magnification,
            currentZoom: pageZoom,
            isStart: isStart,
            isEnd: isEnd,
            isCancelled: isCancelled
        ) {
            pageZoom = next
            onPinchZoom?(next)
        }
    }

    override func willOpenMenu(_ menu: NSMenu, with event: NSEvent) {
        super.willOpenMenu(menu, with: event)
        for item in menu.items {
            let isReloadID = item.identifier?.rawValue == "WKMenuItemIdentifierReload"
            let isReloadAction = item.action == #selector(WKWebView.reload(_:))
                || item.action == #selector(WKWebView.reloadFromOrigin(_:))
            if isReloadID || isReloadAction {
                item.target = self
                item.action = #selector(handleContextReload(_:))
            }
        }
    }

    @objc private func handleContextReload(_ sender: Any?) {
        onReloadRequested?()
    }
}

struct WebPane: NSViewRepresentable {
    enum Route: Equatable {
        case session(String)
        case inbox
        case fragment(String)

        /// Percent-encoded SPA route path starting with `/` (e.g. `/inbox`, `/s/m1`, `/s/m1/evidence`),
        /// safe to embed as `&next=<path>` in `#code=<hex>&next=<path>`.
        var percentEncodedPath: String? {
            switch self {
            case .inbox:
                return "/inbox"
            case .session(let id):
                let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))
                guard let encoded = id.addingPercentEncoding(withAllowedCharacters: allowed), !encoded.isEmpty else {
                    return nil
                }
                return "/s/" + encoded
            case .fragment(let frag):
                guard frag.hasPrefix("/"),
                      !frag.contains("\n"), !frag.contains("\r"), !frag.contains(" ") else { return nil }
                return frag
                    .replacingOccurrences(of: "&", with: "%26")
                    .replacingOccurrences(of: "#", with: "%23")
            }
        }
    }

    enum FindAction: Equatable {
        case find(query: String, backwards: Bool)
        case clear
    }

    enum NavAction: Equatable {
        case back
        case forward
        case focus
        case resetZoom
    }

    /// Accumulates trackpad `NSEvent.magnification` deltas into clamped, 5%-snapped `pageZoom` updates.
    /// Multiplicative `exp(delta)` keeps pinch-out / pinch-in symmetric and prevents negative scale values.
    struct PinchZoomAccumulator: Equatable {
        private(set) var active = false
        private(set) var rawZoom: CGFloat = 1.0

        nonisolated mutating func handle(delta: CGFloat,
                                         currentZoom: CGFloat,
                                         isStart: Bool,
                                         isEnd: Bool,
                                         isCancelled: Bool) -> CGFloat? {
            if isCancelled {
                active = false
                return nil
            }
            let base = AppState.clampedZoom(currentZoom)
            let diverged = active && abs(AppState.snappedZoom(rawZoom, step: AppState.pinchZoomStep) - base) > 0.001
            if isStart || !active || diverged {
                active = true
                rawZoom = base
            }
            if delta.isFinite && delta != 0 {
                let scaled = rawZoom * CGFloat(exp(Double(delta)))
                rawZoom = AppState.clampedZoom(scaled)
            }
            let snapped = AppState.snappedZoom(rawZoom, step: AppState.pinchZoomStep)
            if isEnd {
                active = false
            }
            return abs(snapped - base) > 0.001 ? snapped : nil
        }
    }

    /// Cross-layer UA token (`FerretDesk/<version>`) so the Web UI recognizes embedded mode without JS injection.
    static var userAgentAppName: String {
        let ver = (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return "FerretDesk/\((ver?.isEmpty == false) ? ver! : "0.1.0")"
    }

    /// Shared dark `#111520` (Ferret midnight-indigo) / light `#FFFFFF` backing surface matching `ui/style.css`.
    static let darkPageNSColor = NSColor(srgbRed: 0x11 / 255.0, green: 0x15 / 255.0, blue: 0x20 / 255.0, alpha: 1.0)
    static let lightPageNSColor = NSColor(srgbRed: 1.0, green: 1.0, blue: 1.0, alpha: 1.0)
    static let adaptivePageNSColor = NSColor(name: NSColor.Name("FerretPageBackground")) { appearance in
        let match = appearance.bestMatch(from: [.darkAqua, .aqua])
        return match == .darkAqua ? darkPageNSColor : lightPageNSColor
    }
    static var adaptivePageColor: Color { Color(nsColor: adaptivePageNSColor) }

    /// Per-connection ephemeral data store (preserved across reloads of the same connection, cleared on switch/disconnect).
    let dataStore: WKWebsiteDataStore
    /// Native page zoom factor (persisted in UserDefaults on AppState).
    let pageZoom: CGFloat
    /// Bumped when a fresh entry URL waits in `takeEntry`.
    let entryTick: Int
    /// Bumped when a notification click, badge tap, or reload restoration requests an SPA route in `takeRoute`.
    let routeTick: Int
    /// Bumped when Find Next / Previous / Clear waits in `takeFindAction`.
    let findTick: Int
    /// Bumped when Back / Forward / Focus / ZoomReset actions wait in `takeNavActions`.
    let navTick: Int
    /// True while the native Find bar is open so `didFinish` does not steal focus from the Find input.
    var isFindBarOpen: Bool = false
    /// Hands out the entry URL once (nil when there is none).
    var takeEntry: () -> URL? = { nil }
    /// Hands out the requested SPA route once (nil when there is none).
    var takeRoute: () -> Route? = { nil }
    /// Hands out a pending Find command once.
    var takeFindAction: () -> FindAction? = { nil }
    /// Hands out all queued Back/Forward/Focus/ZoomReset actions in FIFO order.
    var takeNavActions: () -> [NavAction] = { [] }
    /// Checked immediately before any navigation load against a tunneled daemon.
    var isTunnelAlive: () -> Bool = { true }
    /// Called once per created web view, which needs a fresh one-time code before it can load.
    var onCreated: () -> Void = {}
    var onState: (WebState) -> Void = { _ in }
    var onRouteChanged: (String) -> Void = { _ in }
    var onSessionExpired: () -> Void = {}
    var onProcessTerminated: () -> Void = {}
    var onReloadRequested: () -> Void = {}
    var onPinchZoom: (CGFloat) -> Void = { _ in }
    var onNavCapability: (Bool, Bool) -> Void = { _, _ in }
    var onFindResult: (Bool) -> Void = { _ in }
    var onDownloadNotice: (String?, URL?) -> Void = { _, _ in }
    var onActiveDownloadsChanged: (Int) -> Void = { _ in }

    func makeNSView(context: Context) -> FerretWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = dataStore
        config.applicationNameForUserAgent = WebPane.userAgentAppName
        let view = FerretWebView(frame: .zero, configuration: config)
        view.navigationDelegate = context.coordinator
        view.uiDelegate = context.coordinator
        view.allowsBackForwardNavigationGestures = true
        view.allowsMagnification = false
        view.magnification = 1.0
        view.pageZoom = pageZoom
        view.syncBackingAppearance()
        #if DEBUG
        view.isInspectable = true
        #endif
        let coord = context.coordinator
        view.onReloadRequested = { [weak coord] in coord?.onReloadRequested() }
        view.onPinchZoom = { [weak coord] zoom in coord?.onPinchZoom(zoom) }
        coord.attachObservers(to: view)
        let created = onCreated
        DispatchQueue.main.async { created() }   // after this view update, which must not publish changes
        return view
    }

    func updateNSView(_ view: FerretWebView, context: Context) {
        let c = context.coordinator
        c.onState = onState
        c.isTunnelAlive = isTunnelAlive
        c.isFindBarOpen = isFindBarOpen
        c.onRouteChanged = onRouteChanged
        c.onSessionExpired = onSessionExpired
        c.onProcessTerminated = onProcessTerminated
        c.onReloadRequested = onReloadRequested
        c.onPinchZoom = onPinchZoom
        c.onNavCapability = onNavCapability
        c.onFindResult = onFindResult
        c.onDownloadNotice = onDownloadNotice
        c.onActiveDownloadsChanged = onActiveDownloadsChanged
        if abs(view.magnification - 1.0) > 0.001 {
            view.magnification = 1.0
        }
        if abs(view.pageZoom - pageZoom) > 0.001 {
            view.pageZoom = pageZoom
        }
        if entryTick != c.entryTick {
            c.entryTick = entryTick
            if let url = takeEntry() { c.load(url, into: view) }
        }
        if routeTick != c.routeTick {
            c.routeTick = routeTick
            if let route = takeRoute() { c.navigate(route, in: view) }
        }
        if findTick != c.findTick {
            c.findTick = findTick
            if let action = takeFindAction() { c.performFind(action, in: view) }
        }
        if navTick != c.navTick {
            c.navTick = navTick
            for action in takeNavActions() {
                c.performNav(action, in: view)
            }
        }
    }

    // `entryTick` starts at the current tick so an earlier view's URL is not taken; `routeTick` starts at
    // 0 so a pending notification or reload-preserved route is still consumed on mount.
    func makeCoordinator() -> Coordinator {
        Coordinator(entryTick: entryTick, routeTick: 0, findTick: findTick, navTick: navTick, isTunnelAlive: isTunnelAlive)
    }

    // MARK: pure helpers

    /// Same scheme, host and (effective) port.
    static func isSameOrigin(_ a: URL, _ b: URL) -> Bool {
        func port(_ u: URL) -> Int? { u.port ?? (u.scheme?.lowercased() == "https" ? 443 : u.scheme?.lowercased() == "http" ? 80 : nil) }
        guard let sa = a.scheme?.lowercased(), let sb = b.scheme?.lowercased(), sa == sb,
              let ha = a.host?.lowercased(), let hb = b.host?.lowercased(), ha == hb else { return false }
        return port(a) == port(b)
    }

    private static func fragmentURL(origin: URL, percentEncodedFragment: String) -> URL? {
        guard var c = URLComponents(url: origin, resolvingAgainstBaseURL: false) else { return nil }
        c.path = "/"; c.query = nil
        c.percentEncodedFragment = percentEncodedFragment
        return c.url
    }

    /// `<origin>/#/s/<id>` — the web UI's own route for a session.
    static func sessionURL(origin: URL, session: String) -> URL? {
        let encoded = session.addingPercentEncoding(withAllowedCharacters: CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))) ?? ""
        return fragmentURL(origin: origin, percentEncodedFragment: "/s/" + encoded)
    }

    /// `<origin>/#/inbox` — the web UI's inbox view.
    static func inboxURL(origin: URL) -> URL? {
        fragmentURL(origin: origin, percentEncodedFragment: "/inbox")
    }

    /// Extract a safe restorable SPA route fragment (starts with `/`, never a `#code=` login fragment).
    static func restorableFragment(from url: URL) -> String? {
        guard let c = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let frag = c.percentEncodedFragment,
              frag.hasPrefix("/"),
              !frag.contains("\n"), !frag.contains("\r") else { return nil }
        return frag
    }

    static func routeURL(origin: URL, route: Route) -> URL? {
        guard let path = route.percentEncodedPath else { return nil }
        return fragmentURL(origin: origin, percentEncodedFragment: path)
    }

    /// Rewrites a `<origin>/#code=<hex>` entry URL to carry `&next=<route>` so `ui/app.js` `replaceState`s
    /// directly onto `#<route>` after redeeming the code, keeping spent `#code=` fragments out of history.
    static func applyingNextRoute(_ route: Route, toEntryURL url: URL) -> URL {
        guard let next = route.percentEncodedPath, next != "/",
              var c = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let frag = c.percentEncodedFragment,
              frag.hasPrefix("code=") else { return url }
        let codePart = String(frag.split(separator: "&", maxSplits: 1, omittingEmptySubsequences: false).first ?? Substring(frag))
        c.percentEncodedFragment = codePart + "&next=" + next
        return c.url ?? url
    }

    /// Extracts the `&next=/...` SPA route embedded in a `#code=<hex>&next=/...` entry URL, if present.
    static func entryNextRoute(from url: URL?) -> String? {
        guard let url,
              let c = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let frag = c.percentEncodedFragment,
              frag.hasPrefix("code="),
              let range = frag.range(of: "&next=") else { return nil }
        let next = String(frag[range.upperBound...])
        return next.hasPrefix("/") ? next : nil
    }

    /// True when `target` is an allowed in-pane navigation on `origin`.
    /// Main-frame navigations on `origin` are restricted strictly to the SPA root (`""` or `"/"`) so clicking a
    /// same-origin `/api/...` or static-asset link never triggers an unauthenticated load and `.authRefused(401)`.
    static func isAllowedSameOriginNavigation(_ target: URL, origin: URL, isMainFrame: Bool) -> Bool {
        guard isSameOrigin(target, origin) else { return false }
        guard isMainFrame else { return true }
        guard let c = URLComponents(url: target, resolvingAgainstBaseURL: false) else { return false }
        return c.path.isEmpty || c.path == "/"
    }

    /// True when `current` and `target` match in origin, path, query, and fragment so calling `WKWebView.load`
    /// can be skipped instead of triggering a reload.
    static func isSameDocumentTarget(_ current: URL, _ target: URL) -> Bool {
        guard isSameOrigin(current, target),
              let a = URLComponents(url: current, resolvingAgainstBaseURL: false),
              let b = URLComponents(url: target, resolvingAgainstBaseURL: false) else { return false }
        let pa = a.path.isEmpty ? "/" : a.path
        let pb = b.path.isEmpty ? "/" : b.path
        return pa == pb && a.query == b.query && (a.fragment ?? "") == (b.fragment ?? "")
    }

    /// Policy decision for an HTTP navigation response so 4xx/5xx JSON errors never open NSSavePanel.
    enum HTTPResponseAction: Equatable {
        case allow
        case download
        case authRefused(Int)
        case downloadFailed(Int)
    }

    static func classifyHTTPResponse(statusCode: Int,
                                     isMainFrame: Bool,
                                     canShowMIMEType: Bool,
                                     contentDisposition: String?) -> HTTPResponseAction {
        if isMainFrame && (statusCode == 401 || statusCode == 403) {
            return .authRefused(statusCode)
        }
        let wantsDownload = isAttachmentDisposition(contentDisposition) || !canShowMIMEType
        if wantsDownload {
            if (200..<300).contains(statusCode) { return .download }
            if statusCode >= 400 { return .downloadFailed(statusCode) }
            return .allow
        }
        return .allow
    }

    /// True when a navigation response carries `Content-Disposition: attachment`.
    static func isAttachmentDisposition(_ header: String?) -> Bool {
        guard let header else { return false }
        let first = header.split(separator: ";", maxSplits: 1).first?
            .trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return first == "attachment"
    }

    /// True when a download URL is allowed from the current same-origin document.
    static func isAllowedDownloadTarget(_ target: URL, origin: URL?) -> Bool {
        if let scheme = target.scheme?.lowercased(), scheme == "blob" || scheme == "data" { return true }
        if let origin, isSameOrigin(target, origin) { return true }
        return false
    }

    /// Redirect policy for an active `WKDownload`, gated by `isAllowedDownloadTarget`.
    static func downloadRedirectPolicy(for target: URL?, origin: URL?) -> WKDownload.RedirectPolicy {
        guard let target, isAllowedDownloadTarget(target, origin: origin) else { return .cancel }
        return .allow
    }

    /// `WKDownloadDelegate` (`WKDownloadDelegate.h:67-69`) requires the destination path not to exist yet.
    /// When the operator confirms **Replace** in `NSSavePanel`, AppKit leaves the existing file in place,
    /// so unlink any existing non-directory item before handing `dest` to WebKit.
    static func prepareDownloadDestination(_ dest: URL) throws {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: dest.path) else { return }
        if (attrs[.type] as? FileAttributeType) == .typeDirectory {
            throw NSError(
                domain: NSCocoaErrorDomain,
                code: NSFileWriteNoPermissionError,
                userInfo: [NSLocalizedDescriptionKey: "Cannot overwrite folder “\(dest.lastPathComponent)”."]
            )
        }
        try FileManager.default.removeItem(at: dest)
    }

    /// Strip path separators and control characters from a server-suggested filename.
    static func safeDownloadFilename(_ raw: String) -> String {
        let last = (raw as NSString).lastPathComponent
        let cleaned = last.unicodeScalars.filter { scalar in
            scalar != "/" && scalar != ":" && scalar.properties.generalCategory != .control
        }
        let s = String(String.UnicodeScalarView(cleaned)).trimmingCharacters(in: .whitespacesAndNewlines)
        return (s.isEmpty || s == "." || s == "..") ? "download" : s
    }

    /// The exact document title `ui/app.js` sets in `lost()` when the web-session secret expires.
    static let notSignedInTitle = "ferret · not signed in"

    @MainActor
    final class Coordinator: NSObject, WKNavigationDelegate, WKUIDelegate, WKDownloadDelegate {
        private var origin: URL?
        private var pageLoaded = false
        private var pendingRoute: WebPane.Route?
        private var reportedExpired = false
        private var observations: [NSKeyValueObservation] = []
        private var activeDownloads: [ObjectIdentifier: WKDownload] = [:]
        private var downloadDestinations: [ObjectIdentifier: URL] = [:]
        private weak var webView: WKWebView?
        /// The `entryTick` this view has seen; a URL is taken only when it moves on.
        var entryTick: Int
        var routeTick: Int
        var findTick: Int
        var navTick: Int
        var isFindBarOpen = false
        var isTunnelAlive: () -> Bool
        var onState: (WebState) -> Void = { _ in }
        var onRouteChanged: (String) -> Void = { _ in }
        var onSessionExpired: () -> Void = {}
        var onProcessTerminated: () -> Void = {}
        var onReloadRequested: () -> Void = {}
        var onPinchZoom: (CGFloat) -> Void = { _ in }
        var onNavCapability: (Bool, Bool) -> Void = { _, _ in }
        var onFindResult: (Bool) -> Void = { _ in }
        var onDownloadNotice: (String?, URL?) -> Void = { _, _ in }
        var onActiveDownloadsChanged: (Int) -> Void = { _ in }

        init(entryTick: Int, routeTick: Int, findTick: Int, navTick: Int, isTunnelAlive: @escaping () -> Bool) {
            self.entryTick = entryTick
            self.routeTick = routeTick
            self.findTick = findTick
            self.navTick = navTick
            self.isTunnelAlive = isTunnelAlive
            super.init()
        }

        deinit {
            observations.forEach { $0.invalidate() }
        }

        /// Observe navigation/document metadata only (no script injection or DOM reads per DESIGN.md).
        func attachObservers(to view: WKWebView) {
            webView = view
            observations.forEach { $0.invalidate() }
            observations = [
                view.observe(\.title, options: [.new]) { [weak self] wv, _ in
                    let title = wv.title
                    Task { @MainActor [weak self] in
                        guard let self else { return }
                        if title == WebPane.notSignedInTitle {
                            if !self.reportedExpired {
                                self.reportedExpired = true
                                self.onSessionExpired()
                            }
                        } else if title != nil {
                            self.reportedExpired = false
                        }
                    }
                },
                view.observe(\.url, options: [.new]) { [weak self] wv, _ in
                    let url = wv.url
                    Task { @MainActor [weak self] in
                        guard let self, let url, let origin = self.origin, WebPane.isSameOrigin(url, origin) else { return }
                        if let frag = WebPane.restorableFragment(from: url) {
                            self.onRouteChanged(frag)
                        }
                    }
                },
                view.observe(\.canGoBack, options: [.initial, .new]) { [weak self] wv, _ in
                    let back = wv.canGoBack, fwd = wv.canGoForward
                    Task { @MainActor [weak self] in self?.onNavCapability(back, fwd) }
                },
                view.observe(\.canGoForward, options: [.initial, .new]) { [weak self] wv, _ in
                    let back = wv.canGoBack, fwd = wv.canGoForward
                    Task { @MainActor [weak self] in self?.onNavCapability(back, fwd) }
                },
            ]
        }

        /// The view's one load: a fresh view has no document, so this is always a full load.
        /// Any route queued before the entry URL arrived is folded into `#code=<hex>&next=/...` so
        /// `didFinish` never pushes a spent `#code=` fragment onto `WKWebView.backForwardList`.
        func load(_ url: URL, into view: WKWebView) {
            guard origin == nil else { return }
            let targetURL: URL
            if let queued = pendingRoute {
                pendingRoute = nil
                targetURL = WebPane.applyingNextRoute(queued, toEntryURL: url)
            } else {
                targetURL = url
            }
            origin = targetURL
            reportedExpired = false
            report(.loading)
            view.load(URLRequest(url: targetURL))
        }

        /// Until the page has loaded (the URL may still be on its way) the route waits for `didFinish`.
        func navigate(_ route: WebPane.Route, in view: WKWebView) {
            guard pageLoaded, let origin else { pendingRoute = route; return }
            guard isTunnelAlive() else { return }
            guard let u = WebPane.routeURL(origin: origin, route: route) else { return }
            if let current = view.url, WebPane.isSameDocumentTarget(current, u) { return }
            view.load(URLRequest(url: u))
        }

        func performFind(_ action: FindAction, in view: WKWebView) {
            switch action {
            case .find(let query, let backwards):
                let trimmed = query.trimmingCharacters(in: .newlines)
                guard !trimmed.isEmpty else {
                    onFindResult(true)
                    return
                }
                let cfg = WKFindConfiguration()
                cfg.backwards = backwards
                cfg.caseSensitive = false
                cfg.wraps = true
                view.find(trimmed, configuration: cfg) { [weak self] result in
                    Task { @MainActor [weak self] in
                        self?.onFindResult(result.matchFound)
                    }
                }
            case .clear:
                let cfg = WKFindConfiguration()
                view.find("", configuration: cfg) { _ in }
                onFindResult(true)
            }
        }

        func performNav(_ action: NavAction, in view: WKWebView) {
            switch action {
            case .back:
                if view.canGoBack { view.goBack() }
                focusWebView(view)
            case .forward:
                if view.canGoForward { view.goForward() }
                focusWebView(view)
            case .focus:
                focusWebView(view)
            case .resetZoom:
                view.pageZoom = 1.0
                view.magnification = 1.0
            }
        }

        private func focusWebView(_ view: WKWebView) {
            guard !isFindBarOpen, let window = view.window, window.attachedSheet == nil else { return }
            window.makeFirstResponder(view)
        }

        private func report(_ s: WebState) {
            let cb = onState
            DispatchQueue.main.async { cb(s) }
        }

        // MARK: navigation policy

        func webView(_ webView: WKWebView,
                     decidePolicyFor navigationAction: WKNavigationAction,
                     decisionHandler: @escaping @MainActor (WKNavigationActionPolicy) -> Void) {
            guard let target = navigationAction.request.url else { decisionHandler(.cancel); return }
            if navigationAction.shouldPerformDownload {
                if WebPane.isAllowedDownloadTarget(target, origin: origin) {
                    decisionHandler(.download)
                } else {
                    decisionHandler(.cancel)
                    openExternally(target)
                }
                return
            }
            if target.absoluteString == "about:blank" { decisionHandler(.allow); return }
            if let origin, WebPane.isSameOrigin(target, origin) {
                let isMainFrame = navigationAction.targetFrame?.isMainFrame ?? true
                decisionHandler(WebPane.isAllowedSameOriginNavigation(target, origin: origin, isMainFrame: isMainFrame) ? .allow : .cancel)
                return
            }
            decisionHandler(.cancel)
            openExternally(target)
        }

        func webView(_ webView: WKWebView,
                     decidePolicyFor navigationResponse: WKNavigationResponse,
                     decisionHandler: @escaping @MainActor (WKNavigationResponsePolicy) -> Void) {
            if let http = navigationResponse.response as? HTTPURLResponse {
                switch WebPane.classifyHTTPResponse(statusCode: http.statusCode,
                                                    isMainFrame: navigationResponse.isForMainFrame,
                                                    canShowMIMEType: navigationResponse.canShowMIMEType,
                                                    contentDisposition: http.value(forHTTPHeaderField: "Content-Disposition")) {
                case .authRefused(let code):
                    report(.failed("the daemon refused the page (HTTP \(code)). Reconnect for a fresh login code."))
                    decisionHandler(.cancel)
                case .download:
                    decisionHandler(.download)
                case .downloadFailed(let code):
                    onDownloadNotice("Download failed (HTTP \(code))", nil)
                    decisionHandler(.cancel)
                case .allow:
                    decisionHandler(.allow)
                }
                return
            }
            if !navigationResponse.canShowMIMEType {
                decisionHandler(.download)
                return
            }
            decisionHandler(.allow)
        }

        func webView(_ webView: WKWebView, navigationAction: WKNavigationAction, didBecome download: WKDownload) {
            trackDownload(download)
        }

        func webView(_ webView: WKWebView, navigationResponse: WKNavigationResponse, didBecome download: WKDownload) {
            trackDownload(download)
        }

        private func trackDownload(_ download: WKDownload) {
            download.delegate = self
            activeDownloads[ObjectIdentifier(download)] = download
            onActiveDownloadsChanged(activeDownloads.count)
        }

        // MARK: WKDownloadDelegate

        func download(_ download: WKDownload,
                      willPerformHTTPRedirection response: HTTPURLResponse,
                      newRequest request: URLRequest,
                      decisionHandler: @escaping @MainActor (WKDownload.RedirectPolicy) -> Void) {
            decisionHandler(WebPane.downloadRedirectPolicy(for: request.url, origin: origin))
        }

        func download(_ download: WKDownload,
                      decideDestinationUsing response: URLResponse,
                      suggestedFilename: String,
                      completionHandler: @escaping @MainActor (URL?) -> Void) {
            let panel = NSSavePanel()
            panel.canCreateDirectories = true
            panel.nameFieldStringValue = WebPane.safeDownloadFilename(suggestedFilename)
            panel.directoryURL = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first
            let finish: (NSApplication.ModalResponse) -> Void = { [weak self] resp in
                let key = ObjectIdentifier(download)
                guard resp == .OK, let dest = panel.url else {
                    self?.activeDownloads.removeValue(forKey: key)
                    if let self { self.onActiveDownloadsChanged(self.activeDownloads.count) }
                    completionHandler(nil)
                    return
                }
                do {
                    try WebPane.prepareDownloadDestination(dest)
                    self?.downloadDestinations[key] = dest
                    completionHandler(dest)
                } catch {
                    self?.activeDownloads.removeValue(forKey: key)
                    if let self { self.onActiveDownloadsChanged(self.activeDownloads.count) }
                    self?.onDownloadNotice("Download failed: \(error.localizedDescription)", nil)
                    completionHandler(nil)
                }
            }
            if let window = webView?.window {
                panel.beginSheetModal(for: window, completionHandler: finish)
            } else {
                panel.begin(completionHandler: finish)
            }
        }

        func downloadDidFinish(_ download: WKDownload) {
            let key = ObjectIdentifier(download)
            activeDownloads.removeValue(forKey: key)
            onActiveDownloadsChanged(activeDownloads.count)
            if let dest = downloadDestinations.removeValue(forKey: key) {
                onDownloadNotice("Saved \(dest.lastPathComponent)", dest)
            }
        }

        func download(_ download: WKDownload, didFailWithError error: Error, resumeData: Data?) {
            let key = ObjectIdentifier(download)
            activeDownloads.removeValue(forKey: key)
            onActiveDownloadsChanged(activeDownloads.count)
            downloadDestinations.removeValue(forKey: key)
            let ns = error as NSError
            if ns.domain == NSURLErrorDomain && ns.code == NSURLErrorCancelled { return }
            onDownloadNotice("Download failed: \(error.localizedDescription)", nil)
        }

        // MARK: WKUIDelegate

        // File uploads (`<input type="file">`): macOS WKWebView silently cancels uploads unless implemented.
        func webView(_ webView: WKWebView,
                     runOpenPanelWith parameters: WKOpenPanelParameters,
                     initiatedByFrame frame: WKFrameInfo,
                     completionHandler: @escaping @MainActor ([URL]?) -> Void) {
            let panel = NSOpenPanel()
            panel.canChooseFiles = true
            panel.canChooseDirectories = parameters.allowsDirectories
            panel.allowsMultipleSelection = parameters.allowsMultipleSelection
            let finish: (NSApplication.ModalResponse) -> Void = { resp in
                completionHandler(resp == .OK ? panel.urls : nil)
            }
            if let window = webView.window {
                panel.beginSheetModal(for: window, completionHandler: finish)
            } else {
                panel.begin(completionHandler: finish)
            }
        }

        // target=_blank / window.open: same-origin SPA root loads in this view, non-root (/api/*) is ignored,
        // and any other origin goes to the default browser.
        func webView(_ webView: WKWebView,
                     createWebViewWith configuration: WKWebViewConfiguration,
                     for navigationAction: WKNavigationAction,
                     windowFeatures: WKWindowFeatures) -> WKWebView? {
            if let target = navigationAction.request.url {
                if let origin, WebPane.isSameOrigin(target, origin) {
                    if WebPane.isAllowedSameOriginNavigation(target, origin: origin, isMainFrame: true),
                       isTunnelAlive() {
                        webView.load(URLRequest(url: target))
                    }
                } else {
                    openExternally(target)
                }
            }
            return nil
        }

        // Defensive JS dialog handlers so alert/confirm/prompt never silently fail if invoked by the page.
        func webView(_ webView: WKWebView,
                     runJavaScriptAlertPanelWithMessage message: String,
                     initiatedByFrame frame: WKFrameInfo,
                     completionHandler: @escaping @MainActor () -> Void) {
            let alert = NSAlert()
            alert.messageText = "ferret"
            alert.informativeText = message
            alert.addButton(withTitle: "OK")
            if let window = webView.window {
                alert.beginSheetModal(for: window) { _ in completionHandler() }
            } else {
                alert.runModal()
                completionHandler()
            }
        }

        func webView(_ webView: WKWebView,
                     runJavaScriptConfirmPanelWithMessage message: String,
                     initiatedByFrame frame: WKFrameInfo,
                     completionHandler: @escaping @MainActor (Bool) -> Void) {
            let alert = NSAlert()
            alert.messageText = "ferret"
            alert.informativeText = message
            alert.addButton(withTitle: "OK")
            alert.addButton(withTitle: "Cancel")
            if let window = webView.window {
                alert.beginSheetModal(for: window) { resp in completionHandler(resp == .alertFirstButtonReturn) }
            } else {
                completionHandler(alert.runModal() == .alertFirstButtonReturn)
            }
        }

        func webView(_ webView: WKWebView,
                     runJavaScriptTextInputPanelWithPrompt prompt: String,
                     defaultText: String?,
                     initiatedByFrame frame: WKFrameInfo,
                     completionHandler: @escaping @MainActor (String?) -> Void) {
            let alert = NSAlert()
            alert.messageText = prompt
            alert.addButton(withTitle: "OK")
            alert.addButton(withTitle: "Cancel")
            let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 280, height: 24))
            field.stringValue = defaultText ?? ""
            alert.accessoryView = field
            if let window = webView.window {
                alert.beginSheetModal(for: window) { resp in
                    completionHandler(resp == .alertFirstButtonReturn ? field.stringValue : nil)
                }
            } else {
                completionHandler(alert.runModal() == .alertFirstButtonReturn ? field.stringValue : nil)
            }
        }

        private func openExternally(_ url: URL) {
            guard let s = url.scheme?.lowercased(), s == "http" || s == "https" || s == "mailto" else { return }
            DispatchQueue.main.async { NSWorkspace.shared.open(url) }
        }

        // MARK: load state

        func webView(_ webView: WKWebView, didStartProvisionalNavigation navigation: WKNavigation!) {
            report(.loading)
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            pageLoaded = true
            report(.loaded)
            onNavCapability(webView.canGoBack, webView.canGoForward)
            if let route = pendingRoute {
                pendingRoute = nil
                // Skip a second load when the entry URL already carried `#code=<hex>&next=<route>`.
                if route.percentEncodedPath != WebPane.entryNextRoute(from: origin) {
                    navigate(route, in: webView)
                }
            }
            focusWebView(webView)
        }

        func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
            fail(error)
        }

        func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
            fail(error)
        }

        func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
            onProcessTerminated()
        }

        private func fail(_ error: Error) {
            let ns = error as NSError
            // A navigation we cancelled ourselves (foreign origin) or replaced is not a failure.
            if ns.domain == NSURLErrorDomain && ns.code == NSURLErrorCancelled { return }
            if ns.domain == "WebKitErrorDomain" && ns.code == 102 { return }
            report(.failed(error.localizedDescription))
        }
    }

    static func selfCheck() -> [String] {
        var f: [String] = []
        func chk(_ c: Bool, _ m: String) { if !c { f.append("WebPane: " + m) } }
        guard let a = URL(string: "http://127.0.0.1:5000/#code=x"),
              let b = URL(string: "http://127.0.0.1:5000/app.js"),
              let c = URL(string: "http://127.0.0.1:5001/"),
              let d = URL(string: "http://localhost:5000/"),
              let e = URL(string: "https://127.0.0.1:5000/") else { return ["WebPane: bad fixtures"] }
        chk(isSameOrigin(a, b), "same origin rejected")
        chk(!isSameOrigin(a, c), "other port accepted")
        chk(!isSameOrigin(a, d), "other host accepted")
        chk(!isSameOrigin(a, e), "other scheme accepted")
        chk(sessionURL(origin: a, session: "s-1")?.absoluteString == "http://127.0.0.1:5000/#/s/s-1",
            "session url: \(sessionURL(origin: a, session: "s-1")?.absoluteString ?? "nil")")
        chk(inboxURL(origin: a)?.absoluteString == "http://127.0.0.1:5000/#/inbox",
            "inbox url: \(inboxURL(origin: a)?.absoluteString ?? "nil")")
        chk(routeURL(origin: a, route: .inbox)?.absoluteString == "http://127.0.0.1:5000/#/inbox", "routeURL inbox")
        chk(routeURL(origin: a, route: .session("s-1"))?.absoluteString == "http://127.0.0.1:5000/#/s/s-1", "routeURL session")
        chk(routeURL(origin: a, route: .fragment("/s/s-1/evidence"))?.absoluteString == "http://127.0.0.1:5000/#/s/s-1/evidence",
            "routeURL fragment")
        chk(routeURL(origin: a, route: .fragment("code=abc")) == nil, "routeURL accepted non-slash fragment")
        chk(restorableFragment(from: a) == nil, "code fragment treated as restorable")
        if let ev = URL(string: "http://127.0.0.1:5000/#/s/s-1/evidence") {
            chk(restorableFragment(from: ev) == "/s/s-1/evidence", "restorableFragment missed route")
        }
        chk(isAttachmentDisposition("attachment; filename=\"out-123\""), "attachment disposition missed")
        chk(!isAttachmentDisposition("inline"), "inline disposition misclassified")
        chk(classifyHTTPResponse(statusCode: 200, isMainFrame: true, canShowMIMEType: false, contentDisposition: nil) == .download,
            "200 unshowable not downloaded")
        chk(classifyHTTPResponse(statusCode: 200, isMainFrame: true, canShowMIMEType: true, contentDisposition: "attachment; filename=\"a.har\"") == .download,
            "200 attachment not downloaded")
        chk(classifyHTTPResponse(statusCode: 404, isMainFrame: true, canShowMIMEType: false, contentDisposition: nil) == .downloadFailed(404),
            "404 JSON error opened save panel instead of failing")
        chk(classifyHTTPResponse(statusCode: 500, isMainFrame: false, canShowMIMEType: false, contentDisposition: "attachment") == .downloadFailed(500),
            "500 attachment opened save panel")
        chk(classifyHTTPResponse(statusCode: 401, isMainFrame: true, canShowMIMEType: false, contentDisposition: nil) == .authRefused(401),
            "401 main frame not treated as auth refused")
        if let blob = URL(string: "blob:http://127.0.0.1:5000/abc"),
           let ext = URL(string: "https://example.com/a.zip") {
            chk(isAllowedDownloadTarget(blob, origin: a), "blob download rejected")
            chk(isAllowedDownloadTarget(b, origin: a), "same-origin download rejected")
            chk(!isAllowedDownloadTarget(ext, origin: a), "foreign download allowed")
            chk(downloadRedirectPolicy(for: b, origin: a) == .allow, "same-origin download redirect blocked")
            chk(downloadRedirectPolicy(for: ext, origin: a) == .cancel, "foreign download redirect allowed")
            chk(downloadRedirectPolicy(for: nil, origin: a) == .cancel, "nil download redirect allowed")
        }
        chk(Coordinator.instancesRespond(to: NSSelectorFromString("download:willPerformHTTPRedirection:newRequest:decisionHandler:")),
            "Coordinator missing WKDownloadDelegate redirect selector")
        // Download overwrite destination unlink (WKDownloadDelegate.h:67-69).
        let dlDir = FileManager.default.temporaryDirectory.appendingPathComponent("ferret-dl-check-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dlDir) }
        try? FileManager.default.createDirectory(at: dlDir, withIntermediateDirectories: true)
        let existingFile = dlDir.appendingPathComponent("mission.sarif.json")
        try? Data("{}".utf8).write(to: existingFile)
        chk(FileManager.default.fileExists(atPath: existingFile.path), "fixture download file not created")
        do {
            try prepareDownloadDestination(existingFile)
            chk(!FileManager.default.fileExists(atPath: existingFile.path), "existing download file was not unlinked for Replace")
            try prepareDownloadDestination(existingFile)   // non-existent path is a no-op
        } catch {
            f.append("WebPane: prepareDownloadDestination threw on file: \(error)")
        }
        var refusedDir = false
        do { try prepareDownloadDestination(dlDir) } catch { refusedDir = true }
        chk(refusedDir && FileManager.default.fileExists(atPath: dlDir.path), "prepareDownloadDestination did not refuse directory")

        // Same-origin main-frame navigations restricted strictly to SPA root ("/" or "").
        if let spaRoot = URL(string: "http://127.0.0.1:5000/"),
           let spaBare = URL(string: "http://127.0.0.1:5000"),
           let spaRoute = URL(string: "http://127.0.0.1:5000/#/s/s-1"),
           let apiPath = URL(string: "http://127.0.0.1:5000/api/status"),
           let apiSarif = URL(string: "http://127.0.0.1:5000/api/missions/m1/sarif"),
           let doubleSlash = URL(string: "http://127.0.0.1:5000//api/status") {
            chk(isAllowedSameOriginNavigation(spaRoot, origin: a, isMainFrame: true), "SPA root / blocked")
            chk(isAllowedSameOriginNavigation(spaBare, origin: a, isMainFrame: true), "SPA bare origin blocked")
            chk(isAllowedSameOriginNavigation(spaRoute, origin: a, isMainFrame: true), "SPA hash route blocked")
            chk(!isAllowedSameOriginNavigation(apiPath, origin: a, isMainFrame: true), "/api/status allowed on main frame")
            chk(!isAllowedSameOriginNavigation(apiSarif, origin: a, isMainFrame: true), "/api/missions/.../sarif allowed on main frame")
            chk(!isAllowedSameOriginNavigation(b, origin: a, isMainFrame: true), "/app.js allowed on main frame")
            chk(!isAllowedSameOriginNavigation(doubleSlash, origin: a, isMainFrame: true), "//api/status allowed on main frame")
            chk(!isAllowedSameOriginNavigation(c, origin: a, isMainFrame: true), "different port allowed")
        }

        // #code=<hex>&next=<route> folding & extraction.
        let entryRewritten = applyingNextRoute(.fragment("/s/s-1/evidence"), toEntryURL: a)
        chk(entryRewritten.absoluteString == "http://127.0.0.1:5000/#code=x&next=/s/s-1/evidence",
            "applyingNextRoute failed: \(entryRewritten.absoluteString)")
        chk(entryNextRoute(from: entryRewritten) == "/s/s-1/evidence", "entryNextRoute failed")
        chk(entryNextRoute(from: a) == nil, "entryNextRoute returned non-nil without &next=")
        let entryReplaced = applyingNextRoute(.inbox, toEntryURL: entryRewritten)
        chk(entryReplaced.absoluteString == "http://127.0.0.1:5000/#code=x&next=/inbox",
            "applyingNextRoute did not replace existing &next=: \(entryReplaced.absoluteString)")
        chk(safeDownloadFilename("../../secret.har") == "secret.har", "filename traversal not stripped")
        chk(safeDownloadFilename("") == "download", "empty filename fallback")
        if let s1 = URL(string: "http://127.0.0.1:5000/#/s/s-1"),
           let s1o = URL(string: "http://127.0.0.1:5000/#/s/s-1/overview"),
           let root = URL(string: "http://127.0.0.1:5000/") {
            chk(isSameDocumentTarget(s1, s1), "identical session route not recognized")
            chk(!isSameDocumentTarget(s1o, s1), "different section treated as identical")
            chk(!isSameDocumentTarget(root, s1), "root treated as identical to session")
        }
        chk(userAgentAppName.hasPrefix("FerretDesk/") && userAgentAppName.count > "FerretDesk/".count,
            "UA app token invalid: \(userAgentAppName)")
        if let dark = darkPageNSColor.usingColorSpace(.sRGB) {
            chk(Int((dark.redComponent * 255).rounded()) == 0x11
                && Int((dark.greenComponent * 255).rounded()) == 0x15
                && Int((dark.blueComponent * 255).rounded()) == 0x20,
                "dark page backing color is not #111520")
        } else {
            f.append("WebPane: darkPageNSColor not convertible to sRGB")
        }
        if let light = lightPageNSColor.usingColorSpace(.sRGB) {
            chk(Int((light.redComponent * 255).rounded()) == 0xFF
                && Int((light.greenComponent * 255).rounded()) == 0xFF
                && Int((light.blueComponent * 255).rounded()) == 0xFF,
                "light page backing color is not #FFFFFF")
        } else {
            f.append("WebPane: lightPageNSColor not convertible to sRGB")
        }
        // Pinch zoom accumulation: sub-step accumulation, symmetry, bounds clamping, ceiling reversal, cancel & external resync.
        var pinch = PinchZoomAccumulator()
        var z: CGFloat = 1.0
        chk(pinch.handle(delta: 0.01, currentZoom: z, isStart: true, isEnd: false, isCancelled: false) == nil,
            "pinch emitted before crossing 5% threshold")
        if let step1 = pinch.handle(delta: 0.025, currentZoom: z, isStart: false, isEnd: false, isCancelled: false) {
            chk(abs(step1 - 1.05) < 0.001, "pinch accumulated step expected 1.05, got \(step1)")
            z = step1
        } else {
            f.append("WebPane: pinch failed to emit 1.05 after accumulating 0.035")
        }
        if let back = pinch.handle(delta: -0.035, currentZoom: z, isStart: false, isEnd: true, isCancelled: false) {
            chk(abs(back - 1.0) < 0.001, "pinch symmetry expected 1.0, got \(back)")
            z = back
        } else {
            f.append("WebPane: pinch symmetry failed to return to 1.0")
        }
        chk(!pinch.active, "pinch stayed active after isEnd")
        if let hi = pinch.handle(delta: 3.0, currentZoom: z, isStart: true, isEnd: false, isCancelled: false) {
            chk(abs(hi - AppState.maxZoom) < 0.001, "pinch upper clamp expected 2.0, got \(hi)")
            z = hi
        } else {
            f.append("WebPane: pinch upper clamp did not emit 2.0")
        }
        // Reversing immediately at ceiling should respond without dead-zone lag.
        if let rev = pinch.handle(delta: -0.04, currentZoom: z, isStart: false, isEnd: false, isCancelled: false) {
            chk(rev < AppState.maxZoom, "pinch reversal at ceiling stayed stuck at 2.0")
            z = rev
        } else {
            f.append("WebPane: pinch reversal at ceiling lagged")
        }
        // External zoom reset (⌘0) while gesture state was active must resync rather than jumping back.
        chk(pinch.handle(delta: 0.0, currentZoom: 1.0, isStart: false, isEnd: false, isCancelled: false) == nil,
            "pinch did not resync on external zoom change")
        chk(abs(pinch.rawZoom - 1.0) < 0.001, "pinch rawZoom not resynced to 1.0")
        // Lower clamp and non-finite delta guard.
        if let lo = pinch.handle(delta: -5.0, currentZoom: 1.0, isStart: true, isEnd: false, isCancelled: false) {
            chk(abs(lo - AppState.minZoom) < 0.001, "pinch lower clamp expected 0.5, got \(lo)")
        } else {
            f.append("WebPane: pinch lower clamp did not emit 0.5")
        }
        chk(pinch.handle(delta: .nan, currentZoom: 0.5, isStart: false, isEnd: false, isCancelled: false) == nil,
            "pinch emitted on NaN delta")
        chk(pinch.handle(delta: 0.2, currentZoom: 0.5, isStart: false, isEnd: true, isCancelled: true) == nil && !pinch.active,
            "pinch cancel did not clear active state")
        return f
    }
}
