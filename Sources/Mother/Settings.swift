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
    /// Remembered, so that the names do not come back when Mother starts again in the middle of a meeting.
    static var hidesNames: Bool {
        get { UserDefaults.standard.bool(forKey: "HidesNames") }
        set { UserDefaults.standard.set(newValue, forKey: "HidesNames") }
    }
    static var theme: Theme {
        get { UserDefaults.standard.string(forKey: "Theme").flatMap(Theme.init(rawValue:)) ?? .standard }
        set { UserDefaults.standard.set(newValue.rawValue, forKey: "Theme") }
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
    /// Release channel: Stable (`vX.Y.Z`) or rolling Nightly builds from `main`.
    static var updateChannel: Updates.Channel {
        get {
            if let saved = UserDefaults.standard.string(forKey: "UpdateChannel").flatMap(Updates.Channel.init(rawValue:)) { return saved }
            return Updates.nightlyCommit != nil ? .nightly : .stable
        }
        set { UserDefaults.standard.set(newValue.rawValue, forKey: "UpdateChannel") }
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
    struct Network: Identifiable, Equatable { let id: String, title: String, name: String, limit: Double, details: String }

    private let monitor: Monitor?, archive: Archive?, updater: Updater?, permits: Permits?, notifier: Notifier?, keeper: ListKeeper?
    @Published var opensAtLogin = false
    @Published var staysOpen = false
    @Published var showsInMenuBar = true
    @Published var theme = Theme.standard
    var onTheme: ((Theme) -> Void)?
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
    @Published var copied: Assistant?
    @Published var version = ""
    @Published var updates = ""
    @Published var looksForUpdates = true
    @Published var updateChannel = Updates.Channel.stable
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
    @Published var rules = ""
    var onRules: (() -> Void)?
    var findsHarm: Bool { lists.contains { $0.isOn && $0.id != "trackers" } }
    @Published var networks: [Network] = []
    /// Simulated traffic has no helper and no history.
    var isReal: Bool { monitor != nil || isSample }
    private var isSample = false
    private var summaryTask: Task<Void, Never>?
    private var eraseTask: Task<Void, Never>?
    @Published var section = SettingsSection.general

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
        m.rules = "3 rules."
        m.networks = [Network(id: "1", title: "Wi-Fi, 192.168.1.1", name: "Home", limit: 0, details: "In use. 41.2 GB this month"), Network(id: "2", title: "Phone hotspot", name: "", limit: 10_000_000_000, details: "6.1 GB this month")]
        m.saved = "Since 12 Nov 2026, 214 MB"
        m.programs = [Program(asker: nil, id: 1, name: "claude", details: "com.example.assistant, ABCDE12345. Since 09:12, last asked 09:41", isAllowed: true), Program(asker: nil, id: 2, name: "Helper", details: "com.example.helper, FGHIJ67890. Since 10:03, last asked 10:03", isAllowed: false)]
        return m
    }

    func refresh() {
        guard !isSample else { return }
        // Only when something is new, or the whole form would be laid out every second.
        func set<T: Equatable>(_ path: ReferenceWritableKeyPath<SettingsModel, T>, _ value: T) { if self[keyPath: path] != value { self[keyPath: path] = value } }
        if section == .general { set(\.opensAtLogin, SMAppService.mainApp.status == .enabled) }
        set(\.staysOpen, Preferences.staysOpen)
        set(\.showsInMenuBar, Preferences.showsInMenuBar)
        set(\.days, Preferences.days)
        if let monitor {
            let state = monitor.packets
            set(\.hasHelper, monitor.hasHelper)
            set(\.isAsking, state == .asking || state == .starting)
            if case .reading = state { set(\.helperIsReading, true) } else { set(\.helperIsReading, false) }
            let words = switch state {
            case .off: "Off. Mother shows addresses instead of names, and only your own programs."
            case .asking: "Waiting for the password…"
            case .starting: "Connecting…"
            case .reading: monitor.seesSystem ? "On. Names, DNS and encryption are shown, and what macOS itself does." : "On. Names, DNS and encryption are shown, but only for your own programs."
            case .outdated: "The helper is of another version than this Mother."
            case .stranger: "The helper was installed by another copy of Mother, and does not talk to this one."
            case .failed(let reason): reason
            }
            set(\.helper, words)
        }
        if let updater {
            set(\.version, Updates.currentLabel ?? Updates.current ?? "")
            set(\.updates, updater.status)
            set(\.looksForUpdates, Preferences.looksForUpdates)
            set(\.updateChannel, Preferences.updateChannel)
            if case .found = updater.state { set(\.hasUpdate, true) } else { set(\.hasUpdate, false) }
            switch updater.state { case .looking, .installing: set(\.canLook, false); default: set(\.canLook, Updater.canLook) }
        }
        set(\.theme, Palette.theme)
        set(\.topics, Set(Notifier.Topic.allCases.filter(\.isOn)))
        set(\.tellsOfAbsence, Preferences.tellsOfAbsence)
        if let monitor {
            let count = monitor.watchlist.all.count, off = monitor.watchlist.all.count { !$0.isOn }
            set(\.rules, count == 0 ? "None yet. Tells you about an app, a site, a country or an amount." : "\(count) \(count == 1 ? "rule" : "rules")\(off == 0 ? "" : ", \(off) turned off").")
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
                return Network(id: n.id, title: n.title, name: n.name, limit: n.limit, details: monitor.currentNetworks.contains(n.id) ? "In use. \(used)" : used)
            })
        }
        if let archive {
            set(\.trouble, archive.trouble)
            set(\.isLost, archive.isLost)
            if section == .history { refreshSummary() }
        }
        if let permits {
            func time(_ seconds: Double) -> String { Date(timeIntervalSince1970: seconds).formatted(date: .omitted, time: .shortened) }
            set(\.programs, permits.answered.map {
                Program(asker: $0.asker, id: $0.id, name: $0.asker.name, details: "\($0.asker.origin). Since \(time($0.since)), last asked \(time($0.lastAsked))", isAllowed: $0.answer == .yes)
            })
        }
    }

    /// When the settings come up. What was left from last time is of no use.
    func begin() {
        copied = nil
        typedKey = ""
        keyProblem = nil
        problem = nil
        lookAtNotifications()
        refresh()
    }

    func openAtLogin(_ on: Bool) {
        problem = nil
        do { if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() } } catch { problem = "macOS said no: \(error.localizedDescription)" }
        if on, SMAppService.mainApp.status == .requiresApproval { problem = "Allow Mother in System Settings, under Login Items." }
        refresh()
    }

    func wear(_ theme: Theme) { onTheme?(theme); refresh() }
    func stayOpen(_ on: Bool) { Preferences.staysOpen = on; refresh() }
    func lookForUpdates(_ on: Bool) { Preferences.looksForUpdates = on; refresh() }
    func chooseChannel(_ channel: Updates.Channel) {
        guard channel != updateChannel else { return }
        if isSample { updateChannel = channel; return }
        updater?.switchChannel(to: channel) { [weak self] in self?.refresh() }
        refresh()
    }
    func notify(_ topic: Notifier.Topic, _ on: Bool) { topic.isOn = on; refresh() }
    func tellOfAbsence(_ on: Bool) { Preferences.tellsOfAbsence = on; refresh() }
    func showRules() { onRules?() }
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
    func name(_ network: Network, _ name: String) {
        // The field is empty in privacy mode, and what is in it must not take the place of the real name.
        guard monitor?.hidesNames != true else { return }
        monitor?.choose(network.id, name: name)
        refresh()
    }
    func limit(_ network: Network, _ limit: Double) { monitor?.choose(network.id, limit: limit); refresh() }
    func look() { updater?.look { [weak self] in self?.refresh() }; refresh() }
    func update() { updater?.offer() }
    func showInMenuBar(_ on: Bool) { Preferences.showsInMenuBar = on; refresh(); onMenuBar?() }

    private func refreshSummary(force: Bool = false) {
        guard let archive else { return }
        if !force, summaryTask != nil { return }
        summaryTask?.cancel()
        summaryTask = Task { @MainActor [weak self] in
            defer { self?.summaryTask = nil }
            let summary = await archive.summaryAsync()
            guard !Task.isCancelled, let self else { return }
            let size = Int64(summary.bytes).formatted(.byteCount(style: .file))
            let text = summary.since.map { "Since \(Date(timeIntervalSince1970: $0).formatted(date: .abbreviated, time: .omitted)), \(size)" } ?? "Nothing yet"
            if self.saved != text { self.saved = text }
        }
    }

    /// Asks first when something would be lost.
    func keep(_ new: Int, in window: NSWindow?) {
        guard new != days else { return }
        let apply = { [self] in
            Preferences.days = new
            archive?.keep(days: new)
            refresh()
            refreshSummary(force: true)
        }
        guard new > 0, let archive else { return apply() }
        Task { @MainActor [weak self] in
            let since = await archive.summaryAsync().since ?? .infinity
            guard let self else { return }
            guard since < Date().timeIntervalSince1970 - Double(new) * 86400 else { return apply() }
            self.confirm("Erase what is older than \(new) days?", "This cannot be undone.", "Erase", in: window, then: apply)
        }
    }

    func erase(in window: NSWindow?) {
        confirm("Erase all history?", "This cannot be undone. AI assistants have to be let in again.", "Erase", in: window) { [self] in
            archive?.erase()
            keeper?.keepKey()
            permits?.forgetAll()
            monitor?.forgetHistory()
            monitor?.say("All history has been erased.")
            refresh()
            eraseTask?.cancel()
            eraseTask = Task { @MainActor [weak self] in
                await self?.archive?.whenFinished()
                guard !Task.isCancelled, let self else { return }
                self.refresh()
                self.refreshSummary(force: true)
            }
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

    /// Those with a command that adds an MCP server. Others are told how in the README.
    enum Assistant: CaseIterable {
        case claude, codex, antigravity
        var name: String {
            switch self {
            case .claude: "Claude Code"
            case .codex: "Codex"
            case .antigravity: "Antigravity"
            }
        }
        /// Claude Code does not replace one that is there already, such as a copy of Mother that has been moved.
        var start: String {
            switch self {
            case .claude: "claude mcp remove --scope user mother >/dev/null 2>&1; claude mcp add --scope user mother"
            case .codex: "codex mcp add mother"
            case .antigravity: "agy mcp add mother"
            }
        }
        var note: String {
            switch self {
            case .claude: "Run the command in Terminal. Mother never adds itself to other programs."
            case .codex: "Also for the ChatGPT app, which uses the same settings."
            case .antigravity: "Also for the Antigravity app and IDE, which share the same settings."
            }
        }
    }
    static func command(_ assistant: Assistant) -> String {
        let path = Bundle.main.executablePath ?? "/Applications/Mother.app/Contents/MacOS/Mother"
        return "\(assistant.start) -- '\(path.replacingOccurrences(of: "'", with: "'\\''"))' --mcp"
    }
    func copyCommand(_ assistant: Assistant) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(Self.command(assistant), forType: .string)
        copied = assistant
    }
}

struct SettingsView: View {
    @ObservedObject var model: SettingsModel
    let window: () -> NSWindow?

    var body: some View {
        Form {
            switch model.section {
            case .general: general
            case .names: names
            case .notifications: notifications
            case .lists: lists
            case .networks: networks
            case .history: history
            case .assistants: assistants
            }
        }
        .formStyle(.grouped)
        // Mother shows through, with what moves in it.
        .scrollContentBackground(.hidden)
        .fontDesign(model.theme == .standard ? nil : .monospaced)
        .textCase(model.theme.isCapitals ? .uppercase : nil)
        .tint(model.theme == .standard ? nil : Color(Palette.green))
        // What is white or grey gets the colour of the theme, and keeps how bright it is compared to the rest.
        .colorMultiply(model.theme == .standard ? .white : Color(Palette.primary))
        // Starts at the top each time.
        .id(model.section)
    }

    @ViewBuilder private var general: some View {
        Section("General") {
            Toggle("Open Mother at login", isOn: Binding { model.opensAtLogin } set: { model.openAtLogin($0) })
            Toggle(isOn: Binding { model.staysOpen } set: { model.stayOpen($0) }) {
                Text("Keep watching when the window is closed")
                Text("Otherwise Mother quits. Nothing is saved while it is not running.")
            }
            if model.isReal { Toggle("Show Mother in the menu bar", isOn: Binding { model.showsInMenuBar } set: { model.showInMenuBar($0) }) }
            Picker("Theme", selection: Binding { model.theme } set: { model.wear($0) }) {
                ForEach(Theme.allCases, id: \.self) { Text($0.title).tag($0) }
            }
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
                Picker(selection: Binding { model.updateChannel } set: { model.chooseChannel($0) }) {
                    ForEach(Updates.Channel.allCases, id: \.self) { Text($0.title).tag($0) }
                } label: {
                    Text("Release channel")
                    Text(model.updateChannel == .nightly
                        ? "Automatic builds from main, signed with a separate nightly key. Switch back to Stable any time."
                        : "Signed releases reviewed and approved before publishing.")
                }
                Toggle(isOn: Binding { model.looksForUpdates } set: { model.lookForUpdates($0) }) {
                    Text("Check for updates")
                    Text("Asks GitHub at start and once a day. Nothing is installed by itself.")
                }
            }
        }
    }

    @ViewBuilder private var names: some View {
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
    }

    @ViewBuilder private var notifications: some View {
        Section("Notifications") {
            topic(.apps, "New and changed apps, and open ports", "When a program uses the network for the first time, is signed by someone else than before, lets others connect to it, or goes straight to the network card.")
            topic(.devices, "New devices", model.hasHelper ? "When something that has not been there before turns up on a network you use, and says what it is called." : "Needs the helper, under Names.")
            topic(.settings, "Changed proxy, name servers or protection", "When what this Mac sends starts to go through someone else, or macOS itself is less protected than before.")
            topic(.harmful, "Harmful sites", model.findsHarm ? "When something contacts a site that is known for phishing or malware." : "Needs one of the lists of such sites, under Trackers.")
            topic(.unusual, "Unusual amounts", "When an app sends or receives far more in a day than it has before. Needs a few days of history to know what is usual.")
            topic(.crowded, "Slow connection", "When an app sends or receives so much that all others have to wait.")
            LabeledContent {
                Button("Show Rules…") { model.showRules() }
            } label: {
                Text("Your own rules")
                Text(model.rules)
            }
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
    }

    @ViewBuilder private var lists: some View {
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
            note("The first two are fetched from GitHub every third day, around 6 MB. The last two come from abuse.ch four times a day, with a key that is free if you are not using it commercially. Companies may have to pay. The key is saved encrypted.")
        }
    }

    @ViewBuilder private var networks: some View {
        Section {
            ForEach(model.networks) { network in NetworkRow(network: network, model: model) }
            if model.networks.isEmpty { Text("No network has been used yet.").foregroundStyle(.secondary) }
        } header: { Text("Networks") } footer: {
            note("Counts all that goes through each network while Mother is open. Mother tells you at 80% of a limit and when it is reached, but does not stop the traffic.")
        }
    }

    @ViewBuilder private var history: some View {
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
            note("Names of apps, sites and addresses are encrypted, with a key that \(model.hasHelper ? "Mother's helper" : "macOS") only gives to Mother.")
        }
    }

    @ViewBuilder private var assistants: some View {
        Section {
            ForEach(model.programs) { program in
                Toggle(isOn: Binding { program.isAllowed } set: { model.allow(program, $0) }) {
                    Text(program.name)
                    Text(program.details)
                }
            }
            if model.programs.isEmpty { Text("No program that is running has asked.").foregroundStyle(.secondary) }
            ForEach(SettingsModel.Assistant.allCases, id: \.self) { assistant in
                LabeledContent {
                    Button(model.copied == assistant ? "Copied" : "Copy Command") { model.copyCommand(assistant) }
                } label: {
                    Text("Add Mother to \(assistant.name)")
                    Text(assistant.note)
                }
            }
        } header: { Text("AI assistants") } footer: {
            note("Mother asks for each new session. Those that are on may see the traffic and the saved history until they end, and what they see is sent to the company behind them. They can suggest alerts, but you have to say yes to each.")
        }
    }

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

/// The form of the section that is chosen, which lies on top of Mother's own view while Settings is shown.
@MainActor
final class SettingsPane {
    let model: SettingsModel
    private let view: NSHostingView<SettingsView>
    private var timer: Timer?

    init(_ model: SettingsModel) {
        self.model = model
        weak var shown: NSView?
        view = NSHostingView(rootView: SettingsView(model: model) { shown?.window })
        shown = view
        view.appearance = NSAppearance(named: .darkAqua)
        view.sizingOptions = []
    }

    /// Takes it away without a place to be in.
    func place(_ r: Rect?, _ section: SettingsSection, in console: NSView) {
        guard let r else {
            guard view.superview != nil else { return }
            timer?.invalidate()
            timer = nil
            // Or keys would go to a field that is gone.
            if let focus = console.window?.firstResponder as? NSView, focus.isDescendant(of: view) { console.window?.makeFirstResponder(console) }
            return view.removeFromSuperview()
        }
        if model.section != section {
            model.section = section
            model.refresh()
        }
        view.frame = NSRect(r)
        guard view.superview == nil else { return }
        model.begin()
        console.addSubview(view)
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated {
                if !NSApp.isHidden, self?.view.window?.occlusionState.contains(.visible) == true { self?.model.refresh() }
            }
        }
    }

    /// Without showing it, to put in a picture of the rest.
    func picture(_ r: Rect, _ section: SettingsSection, scale: CGFloat) -> NSBitmapImageRep {
        model.section = section
        model.theme = Palette.theme
        view.frame = NSRect(origin: .zero, size: NSRect(r).size)
        view.layoutSubtreeIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.5))
        let picture = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(view.bounds.width * scale), pixelsHigh: Int(view.bounds.height * scale), bitsPerSample: 8,
                                       samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
        picture.size = view.bounds.size
        view.cacheDisplay(in: view.bounds, to: picture)
        return picture
    }
}

private extension NSRect {
    init(_ r: Rect) { self.init(x: CGFloat(r.x), y: CGFloat(r.y), width: CGFloat(r.w), height: CGFloat(r.h)) }
}

private extension Color {
    init(_ c: SIMD3<Float>) { self.init(.sRGB, red: Double(c.x), green: Double(c.y), blue: Double(c.z)) }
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
