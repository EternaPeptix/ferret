import AppKit
import SwiftUI

/// Shown when nothing is connected (and inside the `⌘,` Manage Connections sheet): the saved connections,
/// local daemon auto-detection (excluding any active SSH forward), and add / edit / delete / connect actions.
/// See gui/DESIGN.md "Connections".
struct ConnectionsView: View {
    @EnvironmentObject var state: AppState
    var inSheet: Bool = false
    var onDismiss: (() -> Void)? = nil

    @State private var editing: Connection? = nil
    @State private var deleting: Connection? = nil
    @State private var selectedID: UUID? = nil
    @State private var localDaemon: ConnectionStore.LocalDaemonInfo? = nil
    @State private var stoppedLocalHome: ConnectionStore.StoppedLocalHomeInfo? = nil
    @State private var probedLocal = false
    /// Async-cached Keychain token presence so `List` body never runs synchronous Keychain IPC on `@MainActor`.
    @State private var tokenPresent: [UUID: Bool] = [:]

    private var localAlreadySaved: Bool {
        guard let local = localDaemon else { return false }
        return state.connections.contains {
            $0.mode == .direct && ConnectionStore.normalizedBaseURL($0.baseURL) == local.baseURL
        }
    }

    var body: some View {
        Group {
            if inSheet {
                content
            } else {
                VStack(spacing: 0) {
                    Spacer(minLength: 16)
                    content
                        .frame(maxWidth: 620, maxHeight: 540)
                        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
                        .overlay(
                            RoundedRectangle(cornerRadius: 12)
                                .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
                        )
                    Spacer(minLength: 16)
                }
                .padding(24)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(WebPane.adaptivePageColor)
            }
        }
        .task {
            await probeLocalDaemon()
            // First run: only auto-open the blank add sheet if neither a live local daemon nor a stopped
            // ~/.ferret installation was detected on this machine.
            if !inSheet && state.connections.isEmpty && !state.offeredFirstRun
                && localDaemon == nil && stoppedLocalHome == nil {
                state.offeredFirstRun = true
                editing = Connection(name: "")
            } else if !inSheet && state.connections.isEmpty && (localDaemon != nil || stoppedLocalHome != nil) {
                state.offeredFirstRun = true
            }
        }
        .task(id: state.connections) {
            await refreshTokenCache()
        }
        .onChange(of: state.tokenPresenceEpoch) { _, _ in
            Task { await refreshTokenCache() }
        }
        .sheet(item: $editing) { c in
            let isNew = !state.connections.contains(where: { $0.id == c.id })
            let isActive = state.isCurrentlyActive(c)
            ConnectionEditor(
                original: c,
                isNew: isNew,
                offerConnect: isNew || !isActive,
                liveActive: isActive ? state.active : nil
            ) { saved, token, clearToken, connectNow in
                state.upsert(saved, token: token, clearToken: clearToken)
                editing = nil
                if connectNow {
                    state.connect(saved)
                    onDismiss?()
                }
            } onCancel: { editing = nil }
            .environmentObject(state)
        }
        .confirmationDialog("Delete this connection?", isPresented: Binding(
            get: { deleting != nil }, set: { if !$0 { deleting = nil } }), presenting: deleting) { c in
            let label = c.displayName
            Button("Delete \(label)", role: .destructive) { state.remove(c); deleting = nil }
            Button("Cancel", role: .cancel) { deleting = nil }
        } message: { _ in
            Text("This also removes its token from the Keychain.")
        }
    }

    private var content: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Connections").font(.title3.weight(.semibold))
                    if !inSheet {
                        Text("Connect to a local or remote ferret daemon over SSH.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer()
                Button {
                    editing = Connection(name: "")
                } label: {
                    Label("Add", systemImage: "plus")
                }
                .help("Add a connection")
                .accessibilityLabel("Add a connection")
                if inSheet, let onDismiss {
                    Button("Done", action: onDismiss)
                        .keyboardShortcut(.cancelAction)
                }
            }
            if let err = state.storageError {
                Text(err).font(.caption).foregroundStyle(.red)
            }
            if let local = localDaemon, !localAlreadySaved {
                HStack(spacing: 10) {
                    Image(systemName: "desktopcomputer")
                        .font(.title3)
                        .foregroundStyle(.secondary)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Local daemon detected at \(local.baseURL)")
                            .font(.subheadline.weight(.medium))
                        Text(local.hasToken
                             ? "Reads ~/.ferret/token automatically — no manual copy-paste needed."
                             : "Token file ~/.ferret/token not readable; you can paste the token in the editor.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button(local.hasToken ? "Connect locally" : "Configure…") {
                        connectToDetectedLocal(local)
                    }
                    .buttonStyle(.borderedProminent)
                }
                .padding(10)
                .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
            } else if localDaemon == nil, let stopped = stoppedLocalHome {
                StoppedLocalHomeCard(info: stopped) {
                    probedLocal = false
                    Task { await probeLocalDaemon() }
                }
            }
            if state.connections.isEmpty {
                VStack(alignment: .leading, spacing: 12) {
                    Text("No saved connections yet. Add one that points at a ferret daemon — directly if it is on this machine, or over SSH if it runs on another.")
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: 520, alignment: .leading)
                    Button("Add connection") {
                        editing = Connection(name: "")
                    }
                    .buttonStyle(.borderedProminent)
                }
                .padding(.top, 8)
            } else {
                List(state.connections, selection: $selectedID) { c in
                    connectionRow(c)
                        .tag(c.id)
                }
                .listStyle(.inset)
                .scrollContentBackground(inSheet ? .automatic : .hidden)
                .onKeyPress(.return) {
                    guard let id = selectedID ?? state.connections.first?.id,
                          let c = state.connections.first(where: { $0.id == id }),
                          invalidReason(c) == nil,
                          !isConnecting(c) else { return .ignored }
                    state.connect(c)
                    onDismiss?()
                    return .handled
                }
            }
            if inSheet { Spacer(minLength: 0) }
        }
        .padding(18)
    }

    @ViewBuilder
    private func connectionRow(_ c: Connection) -> some View {
        let bad = invalidReason(c)
        let connecting = isConnecting(c)
        let connected = isConnected(c)
        let failed = isFailed(c)
        HStack(spacing: 10) {
            Image(systemName: c.mode == .sshTunnel ? "terminal" : "network")
                .font(.body)
                .foregroundStyle(.secondary)
                .frame(width: 20)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(c.displayName).font(.body.weight(.medium))
                    if connected {
                        statusCapsule("Active", color: .green)
                    } else if connecting {
                        statusCapsule("Connecting…", color: .orange)
                    } else if failed {
                        statusCapsule("Failed", color: .red)
                    }
                }
                Text(verbatim: subtitle(c))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                if let bad {
                    Text(bad).font(.caption).foregroundStyle(.red)
                }
            }
            Spacer(minLength: 8)
            Button(connecting ? "Connecting…" : (connected ? "Reconnect" : "Connect")) {
                state.connect(c)
                onDismiss?()
            }
            .buttonStyle(.borderedProminent)
            .disabled(bad != nil || connecting)
            Menu {
                Button("Edit…") { editing = c }
                Divider()
                Button("Delete…", role: .destructive) { deleting = c }
            } label: {
                Image(systemName: "ellipsis.circle")
                    .foregroundStyle(.secondary)
                    .padding(4)
                    .contentShape(Rectangle())
            }
            .menuStyle(.borderlessButton)
            .fixedSize()
            .help("Edit or delete \(c.displayName)")
            .accessibilityLabel("More actions for \(c.displayName)")
        }
        .padding(.vertical, 4)
        .contentShape(Rectangle())
        .onTapGesture(count: 2) {
            guard bad == nil, !connecting else { return }
            state.connect(c)
            onDismiss?()
        }
        .contextMenu {
            Button(connected ? "Reconnect" : "Connect") {
                state.connect(c)
                onDismiss?()
            }
            .disabled(bad != nil || connecting)
            Button("Edit…") { editing = c }
            Divider()
            Button("Delete…", role: .destructive) { deleting = c }
        }
    }

    private func statusCapsule(_ label: String, color: Color) -> some View {
        Text(label)
            .font(.caption2.weight(.medium))
            .foregroundStyle(color)
            .padding(.horizontal, 6)
            .padding(.vertical, 1)
            .background(color.opacity(0.16), in: Capsule())
    }

    private func isConnecting(_ c: Connection) -> Bool {
        guard state.active?.id == c.id else { return false }
        if case .connecting = state.link { return true }
        return false
    }

    private func isConnected(_ c: Connection) -> Bool {
        guard state.active?.id == c.id else { return false }
        if case .connected = state.link { return true }
        return false
    }

    private func isFailed(_ c: Connection) -> Bool {
        guard state.active?.id == c.id else { return false }
        if case .failed = state.link { return true }
        return false
    }

    private func refreshTokenCache() async {
        let idsToCheck = state.connections.compactMap { c -> UUID? in
            switch c.mode {
            case .direct: return c.tokenSource == .localFile ? nil : c.id
            case .sshTunnel: return c.tokenSource == .manual ? c.id : nil
            }
        }
        guard !idsToCheck.isEmpty else {
            tokenPresent = [:]
            return
        }
        let result = await Task.detached(priority: .userInitiated) {
            var map: [UUID: Bool] = [:]
            for id in idsToCheck {
                map[id] = ConnectionStore.hasToken(for: id)
            }
            return map
        }.value
        tokenPresent = result
    }

    private func probeLocalDaemon() async {
        guard !probedLocal else { return }
        probedLocal = true
        let activeSSHPort: Int? = (state.active?.mode == .sshTunnel && state.link != .none)
            ? state.active?.remotePort
            : nil
        if let info = ConnectionStore.localDaemonFromHome(),
           !ConnectionStore.matchesActiveSSHTunnel(candidate: info.baseURL, activeSSHTunnelPort: activeSSHPort) {
            if await DaemonClient.quickHealthz(baseURL: info.baseURL, timeout: 1.5) {
                localDaemon = info
                stoppedLocalHome = nil
                return
            }
        }
        let defaultBase = "http://127.0.0.1:7878"
        if !ConnectionStore.matchesActiveSSHTunnel(candidate: defaultBase, activeSSHTunnelPort: activeSSHPort),
           await DaemonClient.quickHealthz(baseURL: defaultBase, timeout: 1.5) {
            let hasToken = FileManager.default.isReadableFile(atPath: ConnectionStore.ferretHome.appendingPathComponent("token").path)
            localDaemon = ConnectionStore.LocalDaemonInfo(baseURL: defaultBase, hasToken: hasToken, pid: nil)
            stoppedLocalHome = nil
            return
        }
        localDaemon = nil
        stoppedLocalHome = await Task.detached(priority: .utility) {
            ConnectionStore.stoppedLocalHome()
        }.value
    }

    private func connectToDetectedLocal(_ local: ConnectionStore.LocalDaemonInfo) {
        if local.hasToken {
            let c = Connection(name: "local", mode: .direct, tokenSource: .localFile, baseURL: local.baseURL)
            state.upsert(c, token: nil, clearToken: false)
            state.connect(c)
            onDismiss?()
        } else {
            editing = Connection(name: "local", mode: .direct, tokenSource: .manual, baseURL: local.baseURL)
        }
    }

    /// Validates saved connections so broken Direct URLs, invalid SSH hosts, or cleared-token profiles
    /// show an actionable reason and disable Connect until edited.
    private func invalidReason(_ c: Connection) -> String? {
        switch c.mode {
        case .direct:
            if let bad = ConnectionStore.baseURLProblem(c.baseURL) { return bad }
            if c.tokenSource == .localFile { return nil }
            if tokenPresent[c.id] == false {
                return "No token stored — click Edit to paste one or read ~/.ferret/token."
            }
            return nil
        case .sshTunnel:
            if !ConnectionStore.isValidSSHHost(c.sshHost) {
                return "Invalid SSH host — click Edit to fix it."
            }
            if !(1...65535).contains(c.remotePort) {
                return "Remote port must be 1–65535."
            }
            if c.tokenSource == .manual && tokenPresent[c.id] == false {
                return "No token stored — click Edit to paste one or switch to Fetch over SSH."
            }
            return nil
        }
    }

    private func subtitle(_ c: Connection) -> String {
        switch c.mode {
        case .sshTunnel: return "ssh \(c.sshHost) → 127.0.0.1:\(c.remotePort)"
        case .direct:
            return c.tokenSource == .localFile ? "\(c.baseURL) · ~/.ferret/token" : c.baseURL
        }
    }
}

/// Strictly read-only diagnostic card shown when `~/.ferret` exists locally without a running daemon.
/// Never spawns processes (`gui/DESIGN.md:155-156`); offers `Copy "ferret up"`, `Reveal in Finder`,
/// and the last 15 ANSI-stripped lines of `logs/ferretd.log`.
struct StoppedLocalHomeCard: View {
    let info: ConnectionStore.StoppedLocalHomeInfo
    var onRecheck: (() -> Void)? = nil

    @State private var copiedCommand = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: "terminal")
                    .font(.title3)
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Local ferret home found (daemon not running)")
                        .font(.subheadline.weight(.medium))
                    Text(verbatim: "\(info.homeURL.path) — run `ferret up` in Terminal to start it.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 8)
                HStack(spacing: 6) {
                    Button(copiedCommand ? "Copied" : "Copy \"ferret up\"") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString("ferret up", forType: .string)
                        copiedCommand = true
                        Task {
                            try? await Task.sleep(for: .seconds(1.5))
                            copiedCommand = false
                        }
                    }
                    .controlSize(.small)
                    Button("Reveal in Finder") {
                        NSWorkspace.shared.activateFileViewerSelecting([info.logURL ?? info.homeURL])
                    }
                    .controlSize(.small)
                    if let onRecheck {
                        Button("Check again", action: onRecheck)
                            .controlSize(.small)
                    }
                }
            }
            if !info.logTail.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Last lines of logs/ferretd.log:")
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.secondary)
                    ScrollView {
                        Text(verbatim: info.logTail)
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(6)
                    }
                    .frame(maxHeight: 132)
                    .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 6))
                }
            }
        }
        .padding(10)
        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
    }
}

/// The add / edit sheet. The token field is write-only: it is never filled from the Keychain.
struct ConnectionEditor: View {
    private enum Field: Hashable { case name }

    private enum TestState: Equatable {
        case idle
        case testing
        case passed(String)
        case failed(String)
    }

    @EnvironmentObject private var state: AppState

    let original: Connection
    let isNew: Bool
    let offerConnect: Bool
    /// Non-nil when editing the currently live (`.connecting` / `.connected`) connection.
    let liveActive: Connection?
    let onSave: (Connection, String?, Bool, Bool) -> Void
    let onCancel: () -> Void

    @State private var draft: Connection
    @State private var token = ""
    @State private var portText: String
    @State private var hasStoredToken: Bool
    @State private var checkedStoredToken: Bool
    @State private var clearStoredToken = false
    @State private var showValidation = false
    @State private var localTokenNote: String? = nil
    @State private var testState: TestState = .idle
    @State private var testTask: Task<Void, Never>? = nil
    @FocusState private var focusedField: Field?

    init(original: Connection,
         isNew: Bool,
         offerConnect: Bool = false,
         liveActive: Connection? = nil,
         onSave: @escaping (Connection, String?, Bool, Bool) -> Void,
         onCancel: @escaping () -> Void) {
        self.original = original; self.isNew = isNew; self.offerConnect = offerConnect
        self.liveActive = liveActive
        self.onSave = onSave; self.onCancel = onCancel
        var normalized = original
        // Backwards compatibility: legacy Direct profiles stored tokenSource = .fetchOverSsh.
        if normalized.mode == .direct && normalized.tokenSource == .fetchOverSsh {
            normalized.tokenSource = .manual
        }
        _draft = State(initialValue: normalized)
        _portText = State(initialValue: String(original.remotePort))
        let origNeedsToken = (normalized.mode == .direct && normalized.tokenSource != .localFile)
            || (normalized.mode == .sshTunnel && normalized.tokenSource == .manual)
        let checkOnInit = !isNew && origNeedsToken
        _hasStoredToken = State(initialValue: checkOnInit ? ConnectionStore.hasToken(for: original.id) : false)
        _checkedStoredToken = State(initialValue: checkOnInit)
    }

    private var normalizedCandidate: Connection {
        var c = draft
        c.name = c.name.trimmingCharacters(in: .whitespaces)
        c.sshHost = c.sshHost.trimmingCharacters(in: .whitespaces)
        c.remotePort = port ?? c.remotePort
        if c.mode == .direct { c.baseURL = ConnectionStore.normalizedBaseURL(c.baseURL) ?? c.baseURL }
        return c
    }

    /// True when editing a live connection and transport/auth fields differ from the live tunnel/client.
    private var activeTransportOrAuthChanged: Bool {
        guard let liveActive else { return false }
        let candidate = normalizedCandidate
        let manualAuthEdited = needsManualToken
            && (!token.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || clearStoredToken)
        return !candidate.hasSameTransport(as: liveActive)
            || !candidate.hasSameTransport(as: original)
            || manualAuthEdited
    }

    private var needsManualToken: Bool {
        switch draft.mode {
        case .sshTunnel: return draft.tokenSource == .manual
        case .direct: return draft.tokenSource != .localFile
        }
    }

    private var port: Int? {
        Int(portText.trimmingCharacters(in: .whitespacesAndNewlines)).flatMap { (1...65535).contains($0) ? $0 : nil }
    }

    private var canConnectAfterSave: Bool {
        if problem != nil { return false }
        if needsManualToken {
            let t = token.trimmingCharacters(in: .whitespacesAndNewlines)
            if t.isEmpty && (!hasStoredToken || clearStoredToken) { return false }
        }
        return true
    }

    private var problem: String? {
        if draft.name.trimmingCharacters(in: .whitespaces).isEmpty { return "Give the connection a name." }
        switch draft.mode {
        case .sshTunnel:
            if !ConnectionStore.isValidSSHHost(draft.sshHost.trimmingCharacters(in: .whitespaces)) {
                return "SSH host must be a host alias or user@host (no spaces, not starting with “-”)."
            }
            if port == nil { return "Remote port must be 1–65535." }
        case .direct:
            if let m = ConnectionStore.baseURLProblem(draft.baseURL) { return m }
        }
        if needsManualToken {
            let t = token.trimmingCharacters(in: .whitespacesAndNewlines)
            if t.isEmpty && !hasStoredToken && !clearStoredToken { return "Paste the daemon token (64 lowercase hex characters)." }
            if !t.isEmpty && !ConnectionStore.isValidToken(t) { return "The token must be exactly 64 lowercase hex characters." }
        }
        return nil
    }

    private var localTokenReadable: Bool {
        FileManager.default.isReadableFile(atPath: ConnectionStore.ferretHome.appendingPathComponent("token").path)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(isNew ? "Add connection" : "Edit connection").font(.title3)
            Form {
                TextField("Name", text: $draft.name, prompt: Text("studio"))
                    .focused($focusedField, equals: .name)
                Picker("Reach it", selection: $draft.mode) {
                    Text("Over SSH").tag(Connection.Mode.sshTunnel)
                    Text("Direct URL").tag(Connection.Mode.direct)
                }
                .pickerStyle(.segmented)
                if draft.mode == .sshTunnel {
                    TextField("SSH host", text: $draft.sshHost, prompt: Text("alias or user@host"))
                    TextField("Remote port", text: $portText, prompt: Text("7878"))
                    Picker("Token", selection: $draft.tokenSource) {
                        Text("Fetch over SSH (~/.ferret/token)").tag(Connection.TokenSource.fetchOverSsh)
                        Text("Enter manually").tag(Connection.TokenSource.manual)
                    }
                    if draft.tokenSource == .fetchOverSsh {
                        Text("Uses non-interactive SSH (`BatchMode=yes`) — key or ssh-agent authentication must succeed without prompts.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                } else {
                    TextField("Base URL", text: $draft.baseURL, prompt: Text("http://127.0.0.1:7878"))
                    Picker("Token", selection: $draft.tokenSource) {
                        Text("Read local ~/.ferret/token").tag(Connection.TokenSource.localFile)
                        Text("Enter manually").tag(Connection.TokenSource.manual)
                    }
                    if draft.tokenSource == .localFile {
                        Text(verbatim: "Reads \(ConnectionStore.ferretHome.appendingPathComponent("token").path) on connect.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                if needsManualToken {
                    HStack {
                        SecureField("Token", text: $token,
                                    prompt: Text(hasStoredToken ? "stored in Keychain — leave blank to keep"
                                                 : clearStoredToken ? "saved token will be cleared on Save" : "64 hex characters"))
                        if hasStoredToken {
                            Button("Clear saved token", role: .destructive) {
                                clearStoredToken = true
                                hasStoredToken = false
                                token = ""
                                showValidation = true
                            }
                            .buttonStyle(.borderless)
                        } else if draft.mode == .direct && localTokenReadable {
                            Button("Read ~/.ferret/token") {
                                if let local = ConnectionStore.readLocalToken() {
                                    token = local
                                    clearStoredToken = false
                                    localTokenNote = "Loaded token from ~/.ferret/token."
                                } else {
                                    localTokenNote = "~/.ferret/token does not contain a valid 64-character hex token."
                                }
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                    if clearStoredToken && token.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        Text("Saving without a token will disable Connect until a new token is entered.")
                            .font(.caption).foregroundStyle(.orange)
                    } else if let note = localTokenNote {
                        Text(note).font(.caption).foregroundStyle(.secondary)
                    } else {
                        Text("The daemon writes its token to ~/.ferret/token on its host (`ferret` reads it there).")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            if (showValidation || !isNew), let p = problem {
                Text(p).font(.caption).foregroundStyle(.red)
            }
            if liveActive != nil && activeTransportOrAuthChanged && canConnectAfterSave {
                Text("This connection is active — Save & Reconnect switches immediately; Save applies on next connect.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            switch testState {
            case .idle:
                EmptyView()
            case .testing:
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text("Testing connection…").font(.caption).foregroundStyle(.secondary)
                }
            case .passed(let msg):
                Label(msg, systemImage: "checkmark.circle.fill")
                    .font(.caption)
                    .foregroundStyle(.green)
                    .textSelection(.enabled)
            case .failed(let msg):
                Label(msg, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .textSelection(.enabled)
            }
            HStack {
                Button(testState == .testing ? "Testing…" : "Test") {
                    startTest()
                }
                .disabled(!canConnectAfterSave || testState == .testing)
                .help("Verify daemon reachability and token proof without tearing down any active tunnel")

                Spacer()
                Button("Cancel") {
                    cancelTest()
                    onCancel()
                }
                .keyboardShortcut(.cancelAction)

                if liveActive != nil {
                    if activeTransportOrAuthChanged && canConnectAfterSave {
                        Button("Save") { commit(connectNow: false) }
                            .disabled(problem != nil)
                        Button("Save & Reconnect") { commit(connectNow: true) }
                            .buttonStyle(.borderedProminent)
                            .keyboardShortcut(.defaultAction)
                    } else {
                        Button("Save") { commit(connectNow: false) }
                            .buttonStyle(.borderedProminent)
                            .keyboardShortcut(.defaultAction)
                            .disabled(problem != nil)
                    }
                } else if offerConnect && canConnectAfterSave {
                    Button("Save") { commit(connectNow: false) }
                        .disabled(problem != nil)
                    Button("Save & Connect") { commit(connectNow: true) }
                        .buttonStyle(.borderedProminent)
                        .keyboardShortcut(.defaultAction)
                        .disabled(!canConnectAfterSave)
                } else {
                    Button("Save") { commit(connectNow: false) }
                        .keyboardShortcut(.defaultAction)
                        .disabled(problem != nil)
                }
            }
        }
        .padding(24)
        .frame(width: 480)
        .onAppear { focusedField = .name }
        .onDisappear { cancelTest() }
        .onChange(of: draft.mode) { _, newMode in
            switch newMode {
            case .sshTunnel:
                if draft.tokenSource == .localFile { draft.tokenSource = .fetchOverSsh }
            case .direct:
                if draft.tokenSource == .fetchOverSsh {
                    draft.tokenSource = (isNew && localTokenReadable) ? .localFile : .manual
                }
            }
            showValidation = true
            resetTest()
        }
        .onChange(of: draft) { _, _ in showValidation = true; resetTest() }
        .onChange(of: portText) { _, _ in showValidation = true; resetTest() }
        .onChange(of: token) { _, _ in showValidation = true; localTokenNote = nil; resetTest() }
        .onChange(of: clearStoredToken) { _, _ in resetTest() }
        .onChange(of: needsManualToken) { _, needs in
            if needs && !isNew && !checkedStoredToken && !clearStoredToken {
                checkedStoredToken = true
                hasStoredToken = ConnectionStore.hasToken(for: original.id)
            }
        }
    }

    private func cancelTest() {
        testTask?.cancel()
        testTask = nil
    }

    private func resetTest() {
        cancelTest()
        if testState != .idle { testState = .idle }
    }

    private func startTest() {
        guard canConnectAfterSave else { showValidation = true; return }
        cancelTest()
        let c = normalizedCandidate
        let typedToken = token.trimmingCharacters(in: .whitespacesAndNewlines)
        let origID = original.id
        let activeSnapshot = state.active
        let activeLink = state.link
        testState = .testing
        testTask = Task {
            switch c.mode {
            case .direct:
                let resolvedTok: String?
                if c.tokenSource == .localFile {
                    resolvedTok = await Task.detached(priority: .userInitiated) {
                        ConnectionStore.readLocalToken()
                    }.value
                } else if !typedToken.isEmpty {
                    resolvedTok = typedToken
                } else {
                    resolvedTok = await Task.detached(priority: .userInitiated) {
                        ConnectionStore.token(for: origID)
                    }.value
                }
                guard !Task.isCancelled else { return }
                guard let tok = resolvedTok, ConnectionStore.isValidToken(tok) else {
                    testState = .failed(c.tokenSource == .localFile
                        ? "Could not read a valid 64-character hex token from ~/.ferret/token."
                        : "Could not read a valid 64-character hex token from the Keychain.")
                    return
                }
                let outcome = await DaemonClient.verifyIdentity(baseURL: c.baseURL, token: tok)
                guard !Task.isCancelled else { return }
                switch outcome {
                case .proven:
                    testState = .passed("Verified ferret daemon at \(c.baseURL).")
                case .mismatch(let m):
                    testState = .failed(m)
                case .unreachable(let e):
                    testState = .failed("Could not reach \(c.baseURL): \(e)")
                }
            case .sshTunnel:
                let manualTok: String?
                if c.tokenSource == .manual {
                    if !typedToken.isEmpty {
                        manualTok = typedToken
                    } else {
                        manualTok = await Task.detached(priority: .userInitiated) {
                            ConnectionStore.token(for: origID)
                        }.value
                    }
                } else {
                    manualTok = nil
                }
                guard !Task.isCancelled else { return }
                do {
                    let msg = try await Tunnel.testSSHConnection(
                        host: c.sshHost,
                        port: c.remotePort,
                        tokenSource: c.tokenSource,
                        manualToken: manualTok
                    )
                    guard !Task.isCancelled else { return }
                    let heldByActive = activeSnapshot?.mode == .sshTunnel
                        && activeSnapshot?.remotePort == c.remotePort
                        && activeLink != .none
                    if heldByActive {
                        if activeSnapshot?.id == origID {
                            testState = .passed(msg)
                        } else {
                            testState = .passed("\(msg) Connecting will hand over local port \(c.remotePort).")
                        }
                    } else if Tunnel.canConnect(port: c.remotePort) {
                        testState = .failed("\(msg) However, local port \(c.remotePort) on this Mac is already in use — free 127.0.0.1:\(c.remotePort) before connecting.")
                    } else {
                        testState = .passed(msg)
                    }
                } catch is CancellationError {
                    return
                } catch {
                    guard !Task.isCancelled else { return }
                    let desc = (error as? Tunnel.TunnelError)?.description ?? error.localizedDescription
                    testState = .failed(desc)
                }
            }
        }
    }

    private func commit(connectNow: Bool) {
        cancelTest()
        let c = normalizedCandidate
        let t = token.trimmingCharacters(in: .whitespacesAndNewlines)
        let newTok = needsManualToken && !t.isEmpty ? t : nil
        onSave(c, newTok, newTok == nil && clearStoredToken, connectNow)
    }
}
