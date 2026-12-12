import AppKit
import MotherCapture
import ServiceManagement
import SwiftUI

/// What the user has chosen. Who may read the history is not here but encrypted with it, as any program can change these.
enum Preferences {
    /// Goes on watching when the window is closed.
    static var staysOpen: Bool {
        get { UserDefaults.standard.bool(forKey: "StaysOpen") }
        set { UserDefaults.standard.set(newValue, forKey: "StaysOpen") }
    }
    static var showsInMenuBar: Bool {
        get { UserDefaults.standard.object(forKey: "ShowsInMenuBar") as? Bool ?? true }
        set { UserDefaults.standard.set(newValue, forKey: "ShowsInMenuBar") }
    }
    /// How long history is kept. 0 saves nothing.
    static var days: Int {
        get { (UserDefaults.standard.object(forKey: "HistoryDays") as? Int).map { min(max($0, 0), Archive.mostDays) } ?? Archive.mostDays }
        set { UserDefaults.standard.set(newValue, forKey: "HistoryDays") }
    }
    /// Asks GitHub for new versions without being told to.
    static var looksForUpdates: Bool {
        get { UserDefaults.standard.object(forKey: "LooksForUpdates") as? Bool ?? true }
        set { UserDefaults.standard.set(newValue, forKey: "LooksForUpdates") }
    }
    static var lastLook: Date? {
        get { UserDefaults.standard.object(forKey: "LastLookForUpdates") as? Date }
        set { UserDefaults.standard.set(newValue, forKey: "LastLookForUpdates") }
    }
    static var skippedVersion: String? {
        get { UserDefaults.standard.string(forKey: "SkippedVersion") }
        set { UserDefaults.standard.set(newValue, forKey: "SkippedVersion") }
    }
    /// Kept while Mother starts again, to tell that it went well.
    static var installingVersion: String? {
        get { UserDefaults.standard.string(forKey: "InstallingVersion") }
        set { UserDefaults.standard.set(newValue, forKey: "InstallingVersion") }
    }
}

/// What the settings show and change. Read again every second while they are open, as much of it changes by itself.
@MainActor
final class SettingsModel: ObservableObject {
    struct Program: Identifiable { let asker: Asker?, name: String, origin: String, mayRead: Bool; var id: String { name + origin } }

    private let monitor: Monitor?, archive: Archive?, updater: Updater?
    @Published var opensAtLogin = false
    @Published var staysOpen = false
    @Published var showsInMenuBar = true
    var onMenuBar: (() -> Void)?
    @Published var days = 30
    @Published var helper = ""
    @Published var helperIsReading = false
    @Published var hasHelper = false
    @Published var isAsking = false
    @Published var saved = ""
    @Published var trouble: String?
    @Published var programs: [Program] = []
    @Published var problem: String?
    @Published var hasCopied = false
    @Published var version = ""
    @Published var updates = ""
    @Published var looksForUpdates = true
    @Published var hasUpdate = false
    @Published var canLook = false
    /// Simulated traffic has no helper and no history.
    var isReal: Bool { monitor != nil || isSample }
    private var isSample = false

    init(_ monitor: Monitor?, _ archive: Archive?, _ updater: Updater?) {
        self.updater = updater
        self.monitor = monitor
        self.archive = archive
        refresh()
    }

    static var sample: SettingsModel {
        let m = SettingsModel(nil, nil, nil)
        m.isSample = true
        m.helper = "On. Names, DNS and encryption are shown."; m.helperIsReading = true; m.hasHelper = true
        m.version = "0.1.0"; m.updates = "Mother 0.2.0 is available."; m.hasUpdate = true; m.canLook = true
        m.saved = "Since 12 Nov 2026, 214 MB"
        m.programs = [Program(asker: nil, name: "claude", origin: "com.example.assistant, ABCDE12345", mayRead: true), Program(asker: nil, name: "Helper", origin: "com.example.helper, FGHIJ67890", mayRead: false)]
        return m
    }

    func refresh() {
        guard !isSample else { return }
        // Only when something is new, or the whole form would be laid out every second.
        func set<T: Equatable>(_ path: ReferenceWritableKeyPath<SettingsModel, T>, _ value: T) { if self[keyPath: path] != value { self[keyPath: path] = value } }
        set(\.opensAtLogin, SMAppService.mainApp.status == .enabled)
        set(\.staysOpen, Preferences.staysOpen)
        set(\.showsInMenuBar, Preferences.showsInMenuBar)
        set(\.days, Preferences.days)
        if let monitor {
            let state = monitor.packets
            set(\.hasHelper, monitor.hasHelper)
            set(\.isAsking, state == .asking || state == .starting)
            if case .reading = state { set(\.helperIsReading, true) } else { set(\.helperIsReading, false) }
            let words = switch state {
            case .off: "Off. Mother shows addresses instead of names."
            case .asking: "Waiting for the password…"
            case .starting: "Connecting…"
            case .reading: "On. Names, DNS and encryption are shown."
            case .outdated: "The helper is of another version than this Mother."
            case .failed(let reason): reason
            }
            set(\.helper, words)
        }
        if let updater {
            set(\.version, Updates.current ?? "")
            set(\.updates, updater.status)
            set(\.looksForUpdates, Preferences.looksForUpdates)
            if case .found = updater.state { set(\.hasUpdate, true) } else { set(\.hasUpdate, false) }
            switch updater.state { case .looking, .installing: set(\.canLook, false); default: set(\.canLook, Updater.canLook) }
        }
        if let archive {
            set(\.trouble, archive.trouble)
            let summary = archive.summary(), size = Int64(summary.bytes).formatted(.byteCount(style: .file))
            set(\.saved, summary.since.map { "Since \(Date(timeIntervalSince1970: $0).formatted(date: .abbreviated, time: .omitted)), \(size)" } ?? "Nothing yet")
            let new = summary.programs.map { Program(asker: $0.key, name: $0.key.name, origin: $0.key.origin, mayRead: $0.value) }
                .sorted { ($0.name, $0.origin) < ($1.name, $1.origin) }
            if new.map(\.id) != programs.map(\.id) || new.map(\.mayRead) != programs.map(\.mayRead) { programs = new }
        }
    }

    func openAtLogin(_ on: Bool) {
        problem = nil
        do { if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() } } catch { problem = "macOS said no: \(error.localizedDescription)" }
        if on, SMAppService.mainApp.status == .requiresApproval { problem = "Allow Mother in System Settings, under Login Items." }
        refresh()
    }

    func stayOpen(_ on: Bool) { Preferences.staysOpen = on; refresh() }
    func lookForUpdates(_ on: Bool) { Preferences.looksForUpdates = on; refresh() }
    func look() { updater?.look { [weak self] in self?.refresh() }; refresh() }
    func update() { updater?.offer() }
    func showInMenuBar(_ on: Bool) { Preferences.showsInMenuBar = on; refresh(); onMenuBar?() }

    /// Asks first when something would be lost.
    func keep(_ new: Int, in window: NSWindow?) {
        guard new != days else { return }
        let apply = { [self] in Preferences.days = new; archive?.keep(days: new); refresh() }
        let since = archive?.summary().since ?? .infinity
        guard new > 0, since < Date().timeIntervalSince1970 - Double(new) * 86400 else { return apply() }
        confirm("Erase what is older than \(new) days?", "This cannot be undone.", "Erase", in: window, then: apply)
    }

    func erase(in window: NSWindow?) {
        confirm("Erase all history?", "This cannot be undone. Who may read it is forgotten too.", "Erase", in: window) { [self] in
            archive?.erase()
            monitor?.forgetHistory()
            monitor?.say("All history has been erased.")
            archive?.finish()
            refresh()
        }
    }

    private func confirm(_ title: String, _ text: String, _ action: String, in window: NSWindow?, then: @escaping () -> Void) {
        guard let window else { return }
        let alert = NSAlert()
        alert.alertStyle = .critical
        alert.messageText = title
        alert.informativeText = text
        alert.addButton(withTitle: "Cancel")
        alert.addButton(withTitle: action).hasDestructiveAction = true
        // The choice on screen goes back when the answer is no.
        alert.beginSheetModal(for: window) { [self] answer in if answer == .alertSecondButtonReturn { then() } else { objectWillChange.send() } }
    }

    func tryAgain() { archive?.tryAgain() }
    func turnOnHelper() { monitor?.readNames(); refresh() }
    func removeHelper() { monitor?.removeHelper() }

    func allow(_ program: Program, _ mayRead: Bool) {
        guard let archive, let asker = program.asker else { return }
        archive.remember(asker, mayRead: mayRead)
        archive.finish()
        refresh()
    }
    func forget(_ program: Program) {
        guard let archive, let asker = program.asker else { return }
        archive.forget(asker)
        archive.finish()
        refresh()
    }

    static var command: String {
        let path = Bundle.main.executablePath ?? "/Applications/Mother.app/Contents/MacOS/Mother"
        return "claude mcp add --scope user mother -- '\(path.replacingOccurrences(of: "'", with: "'\\''"))' --mcp"
    }
    func copyCommand() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(Self.command, forType: .string)
        hasCopied = true
    }
}

struct SettingsView: View {
    @ObservedObject var model: SettingsModel
    let window: () -> NSWindow?

    var body: some View {
        Form {
            Section("General") {
                Toggle("Open Mother at login", isOn: Binding { model.opensAtLogin } set: { model.openAtLogin($0) })
                Toggle(isOn: Binding { model.staysOpen } set: { model.stayOpen($0) }) {
                    Text("Keep watching when the window is closed")
                    Text("Otherwise Mother quits. Nothing is saved while it is not running.")
                }
                if model.isReal { Toggle("Show Mother in the menu bar", isOn: Binding { model.showsInMenuBar } set: { model.showInMenuBar($0) }) }
                if let problem = model.problem { Text(problem).foregroundStyle(.orange) }
            }
            if model.isReal {
                Section("Updates") {
                    LabeledContent {
                        if model.hasUpdate { Button("Update…") { model.update() }.disabled(!model.canLook) }
                        else { Button("Check Now") { model.look() }.disabled(!model.canLook) }
                    } label: {
                        Text("Mother \(model.version)")
                        Text(model.updates)
                    }
                    Toggle(isOn: Binding { model.looksForUpdates } set: { model.lookForUpdates($0) }) {
                        Text("Check for updates")
                        Text("Asks GitHub at start and once a day. Nothing is installed by itself.")
                    }
                }
                Section("Names") {
                    LabeledContent {
                        if model.hasHelper {
                            if !model.helperIsReading { Button("Turn On…") { model.turnOnHelper() }.disabled(model.isAsking) }
                            Button("Remove…") { model.removeHelper() }.disabled(model.isAsking)
                        } else {
                            Button("Install…") { model.turnOnHelper() }.disabled(model.isAsking)
                        }
                    } label: {
                        Text("Helper")
                        Text(model.helper)
                    }
                }
                Section {
                    Picker("Keep history for", selection: Binding { model.days } set: { model.keep($0, in: window()) }) {
                        Text("30 days").tag(30)
                        Text("7 days").tag(7)
                        Divider()
                        Text("Save nothing new").tag(0)
                    }
                    LabeledContent {
                        Button("Erase…", role: .destructive) { model.erase(in: window()) }
                    } label: {
                        Text("Saved")
                        Text(model.saved)
                    }
                    if let trouble = model.trouble {
                        LabeledContent {
                            Button("Try Again") { model.tryAgain() }
                        } label: {
                            Text("Not saving").foregroundStyle(.orange)
                            Text("\(trouble). If macOS asks about the key “Mother history”, choose Always Allow.")
                        }
                    }
                } header: { Text("History") } footer: {
                    note("Stays on this Mac. Names of apps, sites and addresses are encrypted, with a key that macOS only gives to Mother.")
                }
                Section {
                    ForEach(model.programs) { program in
                        HStack(alignment: .top) {
                            Toggle(isOn: Binding { program.mayRead } set: { model.allow(program, $0) }) {
                                Text(program.name)
                                Text(program.origin)
                            }
                            Button("Forget", systemImage: "xmark.circle.fill") { model.forget(program) }
                                .labelStyle(.iconOnly).buttonStyle(.borderless).foregroundStyle(.secondary).help("Forget the answer, and ask again the next time")
                        }
                    }
                    if model.programs.isEmpty { Text("No program has asked to read the history.").foregroundStyle(.secondary) }
                    LabeledContent {
                        Button(model.hasCopied ? "Copied" : "Copy Command") { model.copyCommand() }
                    } label: {
                        Text("Add Mother to Claude Code")
                        Text("Run the command in Terminal. Mother never adds itself to other programs.")
                    }
                } header: { Text("AI assistants") } footer: {
                    note("Those that are on may read the saved history. What they read is sent to the company behind them.")
                }
            }
        }
        .formStyle(.grouped)
        .frame(width: 540)
        .fixedSize(horizontal: true, vertical: false)
    }

    private func note(_ text: String) -> some View {
        Text(text).font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.leading).frame(maxWidth: .infinity, alignment: .leading)
    }
}

@MainActor
final class SettingsWindow: NSObject, NSWindowDelegate {
    private let model: SettingsModel, window: NSWindow
    private var timer: Timer?

    init(_ model: SettingsModel) {
        self.model = model
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 540, height: model.isReal ? min(911, (NSScreen.main?.visibleFrame.height ?? 1000) - 40) : 170), styleMask: [.titled, .closable], backing: .buffered, defer: true)
        super.init()
        window.title = "Settings"
        window.appearance = NSAppearance(named: .darkAqua)
        window.isReleasedWhenClosed = false
        window.delegate = self
        let view = NSHostingView(rootView: SettingsView(model: model) { [weak window] in window })
        view.sizingOptions = []
        window.contentView = view
        window.center()
    }

    func show() {
        model.hasCopied = false
        model.problem = nil
        model.refresh()
        NSApp.activate()
        window.makeKeyAndOrderFront(nil)
        guard timer == nil else { return }
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in MainActor.assumeIsolated { self?.model.refresh() } }
    }

    func windowWillClose(_ notification: Notification) { timer?.invalidate(); timer = nil }

    /// Without showing the window.
    func picture() -> NSBitmapImageRep {
        let view = window.contentView!
        view.layoutSubtreeIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.5))
        let picture = view.bitmapImageRepForCachingDisplay(in: view.bounds)!
        view.cacheDisplay(in: view.bounds, to: picture)
        return picture
    }
}

enum About {
    @MainActor static func credits(countries: Date?, owners: Date?) -> NSAttributedString {
        let center = NSMutableParagraphStyle()
        center.alignment = .center
        center.paragraphSpacing = 6
        let plain: [NSAttributedString.Key: Any] = [.font: NSFont.systemFont(ofSize: NSFont.smallSystemFontSize), .foregroundColor: NSColor.labelColor, .paragraphStyle: center]
        let text = NSMutableAttributedString(string: "Shows what your Mac is talking to.\n", attributes: plain)
        func link(_ title: String, _ address: String) { text.append(NSAttributedString(string: title, attributes: plain.merging([.link: URL(string: address)!]) { $1 })) }
        link("Source code", "https://github.com/alexvikman/mother")
        if let made = [countries, owners].compactMap({ $0 }).min() {
            let what = countries == nil ? "Owners" : owners == nil ? "Countries" : "Countries and owners"
            text.append(NSAttributedString(string: "\n\(what) from ", attributes: plain))
            link("ip-location-db", "https://github.com/sapics/ip-location-db")
            text.append(NSAttributedString(string: ", \(made.formatted(date: .abbreviated, time: .omitted))", attributes: plain))
        }
        return text
    }
}
