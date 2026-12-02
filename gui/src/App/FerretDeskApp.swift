import SwiftUI
import UserNotifications

/// ferret-desk: a menu-bar macOS app around a ferret daemon's web UI. See gui/DESIGN.md (normative).
@main
struct FerretDeskApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @ObservedObject private var state = AppState.shared

    init() {
        if CommandLine.arguments.contains("--self-check") { exit(SelfCheck.run()) }
        if let i = CommandLine.arguments.firstIndex(of: "--tunnel-check"), i + 1 < CommandLine.arguments.count {
            exit(SelfCheck.tunnel(host: CommandLine.arguments[i + 1]))
        }
        if let i = CommandLine.arguments.firstIndex(of: "--live-check"), i + 1 < CommandLine.arguments.count {
            exit(SelfCheck.live(baseURL: CommandLine.arguments[i + 1], token: ProcessInfo.processInfo.environment["FERRET_TOKEN"]))
        }
    }

    var body: some Scene {
        // The main window, opened on demand and on first launch. A single `Window`, so "Open ferret"
        // and notification activation always find the same one.
        Window("ferret", id: "main") {
            RootView()
                .environmentObject(state)
                .frame(minWidth: 480, minHeight: 480)
                .navigationTitle(state.windowTitle)
        }
        .windowToolbarStyle(.unifiedCompact(showsTitle: false))
        .defaultSize(width: 1200, height: 800)
        .commands {
            CommandGroup(replacing: .appSettings) {
                Button("Connections…") { state.openConnectionsManager() }
                    .keyboardShortcut(",", modifiers: .command)
            }
            CommandGroup(before: .windowList) {
                Button("Show ferret") { state.openWindow() }
                    .keyboardShortcut("1", modifiers: [.command, .option])
                Divider()
            }
            CommandGroup(after: .textEditing) {
                Divider()
                Button("Find…") { state.openFind() }
                    .keyboardShortcut("f", modifiers: .command)
                    .disabled(!state.isConnected)
                Button("Find Next") { state.findNext() }
                    .keyboardShortcut("g", modifiers: .command)
                    .disabled(!state.isConnected || state.findQuery.isEmpty)
                Button("Find Previous") { state.findPrevious() }
                    .keyboardShortcut("g", modifiers: [.command, .shift])
                    .disabled(!state.isConnected || state.findQuery.isEmpty)
            }
            CommandGroup(after: .toolbar) {
                Button("Reload") { state.reload() }
                    .keyboardShortcut("r", modifiers: .command)
                    .disabled(!state.isConnected)
                Divider()
                Button("Back") { state.goBack() }
                    .keyboardShortcut("[", modifiers: .command)
                    .disabled(!state.isConnected || !state.canGoBack)
                Button("Forward") { state.goForward() }
                    .keyboardShortcut("]", modifiers: .command)
                    .disabled(!state.isConnected || !state.canGoForward)
                Divider()
                Button("Actual Size") { state.zoomReset() }
                    .keyboardShortcut("0", modifiers: .command)
                    .disabled(!state.isConnected)
                Button("Zoom In") { state.zoomIn() }
                    .keyboardShortcut("=", modifiers: .command)
                    .disabled(!state.isConnected)
                Button("Zoom Out") { state.zoomOut() }
                    .keyboardShortcut("-", modifiers: .command)
                    .disabled(!state.isConnected)
                Divider()
                Button("Open Inbox") { state.openWindowToInbox() }
                    .keyboardShortcut("i", modifiers: [.command, .shift])
                    .disabled(!state.isConnected)
                Button("Copy Address") { state.copyAddress() }
                    .keyboardShortcut("c", modifiers: [.command, .shift])
                    .disabled(!state.isConnected)
                Button("Open in Default Browser") { state.openInDefaultBrowser() }
                    .keyboardShortcut("o", modifiers: [.command, .shift])
                    .disabled(!state.isConnected)
            }
        }

        // The menu-bar presence: counts + quick actions. Lives even with no window open.
        MenuBarExtra {
            MenuBarMenu()
                .environmentObject(state)
        } label: {
            MenuBarLabel().environmentObject(state)
        }
    }
}

/// The menu-bar label. It is alive for the whole run, so it also owns "open the window" requests
/// that come from AppKit callbacks (notification activation) where `openWindow` is not reachable.
struct MenuBarLabel: View {
    @EnvironmentObject var state: AppState
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        content
            .onChange(of: state.openWindowTick) { _, _ in openWindow(id: "main") }
    }

    // A failed or connecting link is named, not folded into "state unknown" (which means a live link
    // whose feed went quiet): the operator can tell a dead tunnel from a self-healing gap.
    private var label: (text: String, spoken: String, urgent: Bool) {
        let compact = state.compactMenuBar
        switch state.link {
        case .failed:
            return (compact ? "ferret · off" : "ferret · disconnected", "ferret · disconnected", false)
        case .connecting:
            return (compact ? "ferret · …" : "ferret · connecting…", "ferret · connecting…", false)
        default:
            let stale = (state.feedStatus.stale || state.daemonUnreachable) && state.link != .none
            if stale {
                return (compact ? "ferret · ?" : "ferret · state unknown", "ferret · state unknown", false)
            }
            let spoken = state.counts.menuLabel
            let shown = compact ? state.counts.compactMenuLabel : spoken
            return (shown, spoken, state.counts.waiting > 0)
        }
    }

    /// Caches the rendered non-template red NSImage by `(text, scale)` so unrelated `AppState` updates
    /// (e.g. typing in FindBar) never re-run `ImageRenderer` on every keystroke.
    @MainActor
    private enum UrgentBadgeCache {
        private struct Key: Equatable { let text: String; let scale: CGFloat }
        private static var lastKey: Key?
        private static var lastImage: NSImage?

        static func image(for text: String) -> NSImage? {
            let scale = NSScreen.screens.map(\.backingScaleFactor).max() ?? 2
            let key = Key(text: text, scale: scale)
            if key == lastKey, let img = lastImage { return img }
            let r = ImageRenderer(content: Text(text)
                .font(.system(size: 13, weight: .semibold))
                .foregroundColor(.red)
                .padding(.horizontal, 2))
            r.scale = scale
            guard let img = r.nsImage else { return nil }
            img.isTemplate = false
            lastKey = key
            lastImage = img
            return img
        }
    }

    @ViewBuilder private var content: some View {
        let (text, spoken, urgent) = label
        if urgent {
            // The menu bar tints plain text as a template; a rendered, non-template image keeps the red.
            if let img = UrgentBadgeCache.image(for: text) {
                // Always speak the full verbose label for VoiceOver.
                Image(nsImage: img).accessibilityLabel(spoken)
            } else {
                Text(text).foregroundStyle(.red).accessibilityLabel(spoken)
            }
        } else {
            Text(text).accessibilityLabel(spoken)
        }
    }
}

/// The menu-bar dropdown: connection + status, Open, Open Inbox, switch/manage, Disconnect, Quit.
struct MenuBarMenu: View {
    @EnvironmentObject var state: AppState

    var body: some View {
        Group {
            Text(state.active.map { "Connection: \($0.displayName)" } ?? "No connection")
            if !state.isConnected || state.daemonUnreachable {
                Text(state.status)
            }
            if state.isConnected {
                if !state.daemonUnreachable || state.feedStatus.lastUpdated != nil {
                    TimelineView(.periodic(from: .now, by: 5)) { context in
                        Text(state.feedStatus.label(at: context.date))
                    }
                }
                if state.feedStatus.lastUpdated != nil {
                    let stale = state.feedStatus.stale || state.daemonUnreachable
                    Text((stale ? "Last known: " : "") + state.counts.menuSummary)
                }
            }
            Divider()
            Button("Open ferret") { state.openWindow() }
            if state.isConnected {
                Button(state.counts.inboxActionTitle) {
                    state.openWindowToInbox()
                }
                Button("Open in Default Browser") { state.openInDefaultBrowser() }
            }
            if case .failed = state.link, let a = state.active {
                Button("Reconnect \(a.displayName)") { state.connect(a) }
            }
            Menu("Connections") {
                ForEach(state.connections) { c in
                    let isActive = state.isCurrentlyActive(c)
                    // A tap on a currently connecting/connected entry is ignored so a stray click
                    // cannot tear down an active link; disconnected/failed entries always reconnect.
                    Button { if !isActive { state.connect(c) } } label: {
                        Label(c.displayName, systemImage: isActive ? "checkmark" : "")
                    }
                }
                if !state.connections.isEmpty { Divider() }
                Button("Manage Connections…") { state.openConnectionsManager() }
            }
            if state.link != .none {
                Button("Disconnect") { state.disconnect() }
            }
            Divider()
            Toggle("Compact menu bar", isOn: $state.compactMenuBar)
            // Reflect the OS permission and guide the operator out of a denied dead end (where asking
            // again silently does nothing — macOS only re-prompts from its own Settings).
            switch state.notifStatus {
            case .denied:
                Button("Notifications are off — open Settings") {
                    if let u = URL(string: "x-apple.systempreferences:com.apple.preference.notifications") {
                        NSWorkspace.shared.open(u)
                    }
                }
            case .authorized, .provisional, .ephemeral:
                Text("Notifications: on")
            default:
                Button("Enable notifications…") { Notifier.requestAuthorization() }
            }
            Divider()
            Button("Quit ferret-desk") { NSApp.terminate(nil) }
        }
    }
}

/// Lifecycle: notification setup, restore the last connection, tear the tunnel down on quit.
final class AppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        if Bundle.main.bundleURL.pathExtension == "app" {
            UNUserNotificationCenter.current().delegate = self
        }
        MainActor.assumeIsolated {
            AppState.shared.restoreLast()
            AppState.shared.refreshNotificationStatus()
            AppState.shared.beginWatching()
        }
    }

    // The operator may flip the permission in System Settings while the app runs; re-read it on focus.
    func applicationDidBecomeActive(_ notification: Notification) {
        Task { @MainActor in AppState.shared.refreshNotificationStatus() }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag {
            Task { @MainActor in AppState.shared.openWindow() }
        }
        return true
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        let inFlight = MainActor.assumeIsolated { AppState.shared.activeDownloadCount }
        guard inFlight > 0 else { return .terminateNow }
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = inFlight == 1 ? "A download is still in progress" : "\(inFlight) downloads are still in progress"
        alert.informativeText = "Quitting ferret-desk now will cancel any unfinished download."
        alert.addButton(withTitle: "Quit Anyway")
        alert.addButton(withTitle: "Cancel")
        return alert.runModal() == .alertFirstButtonReturn ? .terminateNow : .terminateCancel
    }

    func applicationWillTerminate(_ notification: Notification) {
        // Runs on the main thread; kill the ssh child before the process goes.
        MainActor.assumeIsolated { AppState.shared.shutdown() }
    }

    // Show banners even while the app is frontmost.
    func userNotificationCenter(_ center: UNUserNotificationCenter,
                                willPresent notification: UNNotification,
                                withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
        completionHandler([.banner, .sound])
    }

    // Activation: foreground the window and navigate the pane to the session.
    func userNotificationCenter(_ center: UNUserNotificationCenter,
                                didReceive response: UNNotificationResponse,
                                withCompletionHandler completionHandler: @escaping () -> Void) {
        let session = response.notification.request.content.userInfo["session"] as? String
        Task { @MainActor in
            AppState.shared.openWindow(focus: session)
        }
        completionHandler()
    }
}
