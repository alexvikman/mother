import AppKit
import MotherCapture
import MotherCore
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
    /// Which lists of trackers and harmful sites to fetch, by their id.
    static var lists: Set<String> {
        get { Set(UserDefaults.standard.stringArray(forKey: "Lists") ?? []) }
        set { UserDefaults.standard.set(newValue.sorted(), forKey: "Lists") }
    }
    /// Shows what happened when the user comes back.
    static var tellsOfAbsence: Bool {
        get { UserDefaults.standard.object(forKey: "TellsOfAbsence") as? Bool ?? true }
        set { UserDefaults.standard.set(newValue, forKey: "TellsOfAbsence") }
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
    struct Program: Identifiable, Equatable { let asker: Asker?, id: UInt64, name: String, details: String, isAllowed: Bool }
    struct List: Identifiable, Equatable { let id: String, name: String, what: String, status: String, isOn: Bool, canChange: Bool }
    struct Wish: Identifiable, Equatable { let id: UUID, title: String, details: String, issue: String? }
    struct Network: Identifiable, Equatable { let id: String, title: String, name: String, limit: Double, details: String }

    private let monitor: Monitor?, archive: Archive?, updater: Updater?, permits: Permits?, notifier: Notifier?, keeper: ListKeeper?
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
    @Published var isLost = false
    @Published var programs: [Program] = []
    @Published var problem: String?
    @Published var hasCopied = false
    @Published var version = ""
    @Published var updates = ""
    @Published var looksForUpdates = true
    @Published var hasUpdate = false
    @Published var canLook = false
    @Published var topics: Set<Notifier.Topic> = Set(Notifier.Topic.allCases)
    @Published var isSilenced = false
    @Published var lists: [List] = []
    @Published var hasKey = false
    @Published var keyStatus = ""
    @Published var typedKey = ""
    @Published var keyProblem: String?
    @Published var tellsOfAbsence = true
    @Published var wishes: [Wish] = []
    // What is being filled in for a new one
    @Published var newFilter = ""
    @Published var newEvent = Watched.Event.contact
    @Published var newLimit = 1_000_000_000.0
    @Published var wishProblem: String?
    var findsHarm: Bool { lists.contains { $0.isOn && $0.id != "trackers" } }
    @Published var networks: [Network] = []
    /// Simulated traffic has no helper and no history.
    var isReal: Bool { monitor != nil || isSample }
    private var isSample = false

    init(_ monitor: Monitor?, _ archive: Archive?, _ updater: Updater?, _ permits: Permits?, _ notifier: Notifier?, _ lists: ListKeeper?) {
        self.permits = permits
        self.notifier = notifier
        keeper = lists
        self.updater = updater
        self.monitor = monitor
        self.archive = archive
        refresh()
    }

    static var sample: SettingsModel {
        let m = SettingsModel(nil, nil, nil, nil, nil, nil)
        m.isSample = true
        m.helper = "On. Names, DNS and encryption are shown."; m.helperIsReading = true; m.hasHelper = true
        m.version = "0.1.0"; m.updates = "Mother 0.2.0 is available."; m.hasUpdate = true; m.canLook = true
m.keyStatus = "For URLhaus and ThreatFox."
        m.lists = Lists.sources.map { List(id: $0.id, name: $0.name, what: Self.what($0), status: $0.needsKey ? "Needs a key from abuse.ch" : "87,679 names from 12 Dec 2026, 09:41", isOn: !$0.needsKey, canChange: !$0.needsKey) }
        m.wishes = [Wish(id: UUID(), title: "example.com", details: "Tells when it is contacted.", issue: nil), Wish(id: UUID(), title: "Dropbox", details: "Tells when it has sent more than 1 GB in a day. 312.0 MB today.", issue: nil)]
        m.networks = [Network(id: "1", title: "Wi-Fi, 192.168.1.1", name: "Home", limit: 0, details: "In use. 41.2 GB this month"), Network(id: "2", title: "Phone hotspot", name: "", limit: 10_000_000_000, details: "6.1 GB this month")]
        m.saved = "Since 12 Nov 2026, 214 MB"
        m.programs = [Program(asker: nil, id: 1, name: "claude", details: "com.example.assistant, ABCDE12345. Since 09:12, last asked 09:41", isAllowed: true), Program(asker: nil, id: 2, name: "Helper", details: "com.example.helper, FGHIJ67890. Since 10:03, last asked 10:03", isAllowed: false)]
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
            case .stranger: "The helper was installed by another copy of Mother, and does not talk to this one."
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
        set(\.topics, Set(Notifier.Topic.allCases.filter(\.isOn)))
        set(\.tellsOfAbsence, Preferences.tellsOfAbsence)
        if let monitor {
            let list = monitor.watchlist
            set(\.wishes, list.all.map { item in
                let used = item.event == .contact ? "" : " \(Format.bytes(list.used(item, day: Monitor.day(Date().timeIntervalSince1970)))) today."
                return Wish(id: item.id, title: item.name, details: "Tells \(item.condition).\(used)", issue: list.issue(item))
            })
        }
        set(\.isSilenced, notifier?.isDenied ?? false)
        if let keeper {
            keeper.recallKey()
            set(\.hasKey, keeper.hasKey)
            set(\.keyStatus, keeper.keyStatus)
            let chosen = Preferences.lists
            set(\.lists, Lists.sources.map { List(id: $0.id, name: $0.name, what: Self.what($0), status: keeper.status($0), isOn: chosen.contains($0.id), canChange: !$0.needsKey || keeper.hasKey || chosen.contains($0.id)) })
        }
        if let monitor {
            let month = monitor.month
            set(\.networks, monitor.networks.prefix(12).map { n in
                let used = "\(Format.bytes(n.used(in: month).sum)) this month"
                return Network(id: n.id, title: n.title, name: n.name, limit: n.limit, details: monitor.usage.current.contains(n.id) ? "In use. \(used)" : used)
            })
        }
        if let archive {
            set(\.trouble, archive.trouble)
            set(\.isLost, archive.isLost)
            let summary = archive.summary(), size = Int64(summary.bytes).formatted(.byteCount(style: .file))
            set(\.saved, summary.since.map { "Since \(Date(timeIntervalSince1970: $0).formatted(date: .abbreviated, time: .omitted)), \(size)" } ?? "Nothing yet")
        }
        if let permits {
            func time(_ seconds: Double) -> String { Date(timeIntervalSince1970: seconds).formatted(date: .omitted, time: .shortened) }
            set(\.programs, permits.answered.map {
                Program(asker: $0.asker, id: $0.id, name: $0.asker.name, details: "\($0.asker.origin). Since \(time($0.since)), last asked \(time($0.lastAsked))", isAllowed: $0.answer == .yes)
            })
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
    func notify(_ topic: Notifier.Topic, _ on: Bool) { topic.isOn = on; refresh() }
    func tellOfAbsence(_ on: Bool) { Preferences.tellsOfAbsence = on; refresh() }
    func addWish() {
        let text = newFilter.trimmingCharacters(in: .whitespaces), filter = ConnectionFilter(text)
        if let issue = filter.issue { wishProblem = "\(issue)." } else if filter.isEmpty { wishProblem = "Write an app, a site or a filter first." }
        else if monitor?.watch(Watched(filter: text, event: newEvent, limit: newEvent == .contact ? 0 : newLimit)) == false { wishProblem = "It is there already, or there are \(Watchlist.most) of them, which is the most." }
        else { wishProblem = nil; newFilter = "" }
        refresh()
    }
    func removeWish(_ wish: Wish) { monitor?.unwatch(wish.id); refresh() }
    func lookAtNotifications() { notifier?.look() }
    func openNotificationSettings() {
        guard let id = Bundle.main.bundleIdentifier, let url = URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension?id=\(id)") else { return }
        NSWorkspace.shared.open(url)
    }
    static func what(_ source: Lists.Source) -> String {
        switch source.id {
        case "trackers": "Trackers and advertising."
        case "phishing": "Sites that trick people out of passwords."
        case "urlhaus": "Sites that spread malware."
        default: "Servers that spread or control malware."
        }
    }
    func use(_ list: List, _ on: Bool) {
        if let source = Lists.sources.first(where: { $0.id == list.id }) { keeper?.use(source, on) }
        refresh()
    }
    func saveKey() {
        keyProblem = keeper?.use(key: typedKey) == false ? "That does not look like a key from abuse.ch." : nil
        if keyProblem == nil { typedKey = "" }
        refresh()
    }
    func removeKey() { _ = keeper?.use(key: nil); keyProblem = nil; refresh() }
    func getKey() { NSWorkspace.shared.open(URL(string: "https://auth.abuse.ch/")!) }
    func name(_ network: Network, _ name: String) { monitor?.choose(network.id, name: name); refresh() }
    func limit(_ network: Network, _ limit: Double) { monitor?.choose(network.id, limit: limit); refresh() }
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
        confirm("Erase all history?", "This cannot be undone. AI assistants have to be let in again.", "Erase", in: window) { [self] in
            archive?.erase()
            keeper?.keepKey()
            permits?.forgetAll()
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

    func allow(_ program: Program, _ isAllowed: Bool) {
        guard let permits, let asker = program.asker else { return }
        permits.answer(asker, isAllowed)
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
                Section("Notifications") {
                    topic(.apps, "New and changed apps, and open ports", "When a program uses the network for the first time, is signed by someone else than before, or lets others connect to it.")
                    topic(.devices, "New devices", model.hasHelper ? "When something that has not been there before turns up on a network you use, and says what it is called." : "Needs the helper above.")
                    topic(.settings, "Changed proxy or name servers", "When what this Mac sends starts to go through someone else.")
                    topic(.harmful, "Harmful sites", model.findsHarm ? "When something contacts a site that is known for phishing or malware." : "Needs one of the lists of such sites below.")
                    Toggle(isOn: Binding { model.tellsOfAbsence } set: { model.tellOfAbsence($0) }) {
                        Text("What happened while you were away")
                        Text("Shown in Mother’s window, not as a notification, when the screen has been locked or off for ten minutes or more.")
                    }
                    if model.isSilenced {
                        LabeledContent {
                            Button("Open System Settings…") { model.openNotificationSettings() }
                        } label: {
                            Text("Notifications are turned off").foregroundStyle(.orange)
                            Text("macOS does not let Mother show any. What is new is still shown in Health.")
                        }
                    }
                }
                Section {
                    ForEach(model.wishes) { wish in
                        LabeledContent {
                            Button("Remove") { model.removeWish(wish) }
                        } label: {
                            Text(wish.title)
                            Text(wish.details)
                            if let issue = wish.issue { Text(issue).foregroundStyle(.orange) }
                        }
                    }
                    LabeledContent {
                        Picker("When", selection: $model.newEvent) {
                            Text("is contacted").tag(Watched.Event.contact)
                            Text("sends more than").tag(Watched.Event.sent)
                            Text("receives more than").tag(Watched.Event.received)
                            Text("uses more than").tag(Watched.Event.used)
                        }.labelsHidden().fixedSize()
                        if model.newEvent != .contact {
                            Picker("Limit", selection: $model.newLimit) { ForEach(Self.amounts, id: \.self) { Text("\(Watched.size($0)) a day").tag($0) } }.labelsHidden().fixedSize()
                        }
                        Button("Add") { model.addWish() }.disabled(model.newFilter.isEmpty)
                    } label: {
                        TextField("Filter", text: $model.newFilter, prompt: Text("App, site or filter")).labelsHidden().onSubmit { model.addWish() }
                    }
                    if let problem = model.wishProblem { Text(problem).foregroundStyle(.orange) }
                } header: { Text("Your own alerts") } footer: {
                    note("Written as in the filter, such as host:example.com, kind:telemetry or process:dropbox. Or press F on a connection. You are told once a day for each app. They are saved encrypted with the history, but stay when you erase it.")
                }
                Section {
                    ForEach(model.lists) { list in
                        Toggle(isOn: Binding { list.isOn } set: { model.use(list, $0) }) {
                            Text(list.name)
                            Text("\(list.what) \(list.status)")
                        }.disabled(!list.canChange)
                    }
                    LabeledContent {
                        if model.hasKey { Button("Remove Key") { model.removeKey() } } else {
                            SecureField("Key", text: $model.typedKey, prompt: Text("Auth-Key")).labelsHidden().frame(width: 130).onSubmit { model.saveKey() }
                            Button("Save") { model.saveKey() }.disabled(model.typedKey.isEmpty)
                            Button("Get a Key…") { model.getKey() }
                        }
                    } label: {
                        Text("Key to abuse.ch")
                        Text(model.keyStatus)
                    }
                    if let problem = model.keyProblem { Text(problem).foregroundStyle(.orange) }
                } header: { Text("Trackers and harmful sites") } footer: {
                    note("What this Mac contacts is looked up here, and never sent to anyone. The first two are fetched from GitHub every third day, around 6 MB. The last two come from abuse.ch four times a day, with a key that is free if you are not using it commercially. Companies may have to pay. The key is saved encrypted and only sent to abuse.ch.")
                }
                Section {
                    ForEach(model.networks) { network in NetworkRow(network: network, model: model) }
                    if model.networks.isEmpty { Text("No network has been used yet.").foregroundStyle(.secondary) }
                } header: { Text("Networks") } footer: {
                    note("Counts all that goes through each network while Mother is open. Mother tells you at 80% of a limit and when it is reached, but does not stop the traffic.")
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
                    if model.isLost {
                        Text("The key to what had been saved was gone or had been replaced when Mother started, so the history started over. If you did not do it, another program may have.").foregroundStyle(.orange)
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
                    note("Stays on this Mac. Names of apps, sites and addresses are encrypted, with a key that \(model.hasHelper ? "Mother's helper" : "macOS") only gives to Mother.")
                }
                Section {
                    ForEach(model.programs) { program in
                        Toggle(isOn: Binding { program.isAllowed } set: { model.allow(program, $0) }) {
                            Text(program.name)
                            Text(program.details)
                        }
                    }
                    if model.programs.isEmpty { Text("No program that is running has asked.").foregroundStyle(.secondary) }
                    LabeledContent {
                        Button(model.hasCopied ? "Copied" : "Copy Command") { model.copyCommand() }
                    } label: {
                        Text("Add Mother to Claude Code")
                        Text("Run the command in Terminal. Mother never adds itself to other programs.")
                    }
                } header: { Text("AI assistants") } footer: {
                    note("Mother asks for each new session. Those that are on may see the traffic and the saved history until they end. What they see is sent to the company behind them.")
                }
            }
        }
        .formStyle(.grouped)
        .frame(width: 540)
        .fixedSize(horizontal: true, vertical: false)
    }

    private static let amounts = [100.0, 500, 1000, 2000, 5000, 10_000, 50_000, 100_000].map { $0 * 1_000_000 }

    private func topic(_ topic: Notifier.Topic, _ title: String, _ text: String) -> some View {
        Toggle(isOn: Binding { model.topics.contains(topic) } set: { model.notify(topic, $0) }) {
            Text(title)
            Text(text)
        }
    }

    private func note(_ text: String) -> some View {
        Text(text).font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.leading).frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// A network with a name that can be changed, and how much may be used.
private struct NetworkRow: View {
    let network: SettingsModel.Network
    @ObservedObject var model: SettingsModel

    private static let limits = [1.0, 2, 5, 10, 20, 50, 100, 200, 500].map { $0 * 1_000_000_000 }

    var body: some View {
        LabeledContent {
            Picker("Limit", selection: Binding { network.limit } set: { model.limit(network, $0) }) {
                Text("No limit").tag(0.0)
                Divider()
                ForEach(Self.limits, id: \.self) { Text("\(Int($0 / 1_000_000_000)) GB a month").tag($0) }
            }.labelsHidden().fixedSize()
        } label: {
            TextField("Name", text: Binding { network.name } set: { model.name(network, $0) }, prompt: Text(network.title)).labelsHidden().textFieldStyle(.plain)
            Text(network.name.isEmpty ? network.details : "\(network.title). \(network.details)")
        }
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
        model.typedKey = ""
        model.keyProblem = nil
        model.wishProblem = nil
        model.problem = nil
        model.lookAtNotifications()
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
        // Tall enough for everything, which the window itself scrolls through.
        view.setFrameSize(NSSize(width: 540, height: 2700))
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
        text.append(NSAttributedString(string: "\nKinds of services partly from ", attributes: plain))
        link("domain-list-community", "https://github.com/v2fly/domain-list-community")
        let chosen = Lists.sources.filter { Preferences.lists.contains($0.id) }
        for (i, source) in chosen.enumerated() {
            text.append(NSAttributedString(string: i == 0 ? "\nTrackers and harmful sites from " : i == chosen.count - 1 ? " and " : ", ", attributes: plain))
            link(source.name, source.home)
        }
        return text
    }
}
