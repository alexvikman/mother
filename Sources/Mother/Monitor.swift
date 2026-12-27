import Foundation
import MotherCapture
import MotherCore
import simd

enum Tab: Int, CaseIterable {
    case overview = 1, details, activity, graphs, health, sockets, interfaces, dns, rules, privacy, settings
    var title: String { self == .dns ? "DNS" : "\(self)".capitalized }
}

/// What Settings is divided into, so that each part can be seen whole.
enum SettingsSection: CaseIterable {
    case general, names, notifications, lists, networks, history, assistants
    var title: String {
        switch self {
        case .lists: "Trackers"
        case .assistants: "AI assistants"
        default: "\(self)".capitalized
        }
    }
}

enum Key: Equatable {
    case character(Character)
    case up, down, left, right, pageUp, pageDown, home, end, enter, escape, backspace, tab, backTab
}

/// A change the user can pick for the selected connection.
struct RuleChoice {
    enum Change { case set(RuleTarget, RuleAction), remove(RuleTarget), watch(Watched), unwatch(Watched) }
    let title: String
    let detail: String
    let change: Change
    var blocks: Bool { if case .set(_, .block) = change { true } else { false } }
}

/// Column the apps in Activity are sorted by.
enum ActivityColumn: CaseIterable { case name, share, now, peak, total, connections, blocked, destinations }

/// One line in the table of connections.
enum TableLine {
    case group(ConnectionGroup), connection(Connection, nested: Bool)
}

/// What the connections in Overview are folded by.
enum Grouping: CaseIterable {
    case app, kind, domain, owner, country
    var title: String { "\(self)".capitalized }
}

/// The way to a server, while it is being found and after.
struct Route {
    let host: String, ip: String
    var hops: [RouteTracer.Hop] = []
    var isDone = false
    var problem: String?
}

/// The connections of one app, or of something else they have in common, folded into a line.
struct ConnectionGroup {
    let name: String
    var members: [Connection] = []
    var rate = Usage()
    var open = 0, tcp = 0, blocked = 0
    var resent = 0.0
    var isHeld = false
    /// What they are for, as far as that is known.
    var kinds: Set<Kind> = []

    mutating func add(_ c: Connection) {
        members.append(c)
        if let service = c.flow.service { kinds.insert(service.kind) }
        rate += Usage(down: c.stats.rateIn, up: c.stats.rateOut)
        resent += c.stats.resentBytes
        if c.isOpen { open += 1 }
        if c.flow.transport == .tcp { tcp += 1 }
        if c.status == .blocked { blocked += 1 }
        if c.status == .held { isHeld = true }
    }

    /// The open connections added together.
    var trend: Trend {
        let open = members.filter(\.isOpen), count = open.map(\.trend.count).max() ?? 0
        var sums = [Float](repeating: 0, count: count)
        for c in open {
            // Counted from the newest, as they started at different times.
            for i in 0..<c.trend.count { sums[count - c.trend.count + i] += c.trend[i] }
        }
        var trend = Trend(capacity: 120)
        sums.forEach { trend.append($0) }
        return trend
    }
}

/// The whole state behind the screen: traffic, rules, navigation and what the renderer should draw.
/// Has no knowledge of windows or Metal, so it can also run headless.
@MainActor
final class Monitor {
    enum Mode { case normal, filter, command, help, route, away, explain, choose(app: String, host: String?, [RuleChoice]) }
    enum Hit {
        case tab(Tab), connection(UInt64), process(String), rule(RuleTarget), sort(SortKey)
        case own(UUID), measured(String), newRule, editRule, switchRule, deleteRule
        case hold(RuleAction, remember: Bool), choice(Int), chooseRule, filterProcess(String), dismiss
        case filterField, clearFilter, suggestion(Int), hideNames, pause
        case groupBy(Grouping), traceRoute, copyRoute, explain, copyExplanation, showExplained, alert(Alert), period(Int), toggleHistory, group(String), copy(String)
        case direction(Direction), activitySort(ActivityColumn)
        case listener(UInt64), interface(String), evidence(Finding.Evidence), finding(String), unfold(String), showAbsence, dismissAbsence, bar(Int), focus(UseLog.Focus)
        case section(SettingsSection), savedHistory, stopRecording, readPackets, installHelper, removeHelper, timeline(Int), window(Double), toggleAddresses
    }

    static let maxInput = 200
    var isTyping: Bool {
        switch mode { case .filter, .command: true; default: false }
    }

    // Read by the renderer
    private(set) var size: SIMD2<Float>
    var canvas: Canvas
    /// Called when there is something new to draw.
    var onChange: (() -> Void)?
    var onCopy: ((String) -> Void)?
    var onSavedHistory: (() -> Void)?
    /// Opens the form for a rule, with one to begin with.
    var onEditRule: ((Watched?) -> Void)?
    var onTheme: ((Theme) -> Void)?
    let recorder = Recorder()

    // Traffic
    /// One of these is running: real traffic, which cannot be blocked yet, or made-up traffic, which can.
    private var capture: KernelCapture?
    // What has names in it has two of each from here on: the real one, which is private, and the one to show.
    private var openPorts: [Listener] = []
    private var localConnections: [LocalLink] = []
    private var cards = InterfaceTracker(step: 1)
    /// Those that go straight to the network card. Nil when macOS does not say.
    var packetReaders: [PacketReader]? { hidesNames ? capture?.packetReaders?.map { veil.cover($0) } : capture?.packetReaders }
    /// How well the kernel is protected, and how many seconds ago that was looked at.
    private var protection: Protection?, sinceProtection = 60
    var listeners: [Listener] { hidesNames ? openPorts.map { veil.cover($0) } : openPorts }
    var localLinks: [LocalLink] { hidesNames ? localConnections.map { veil.cover($0) } : localConnections }
    var interfaces: InterfaceTracker { hidesNames ? veil.cover(cards) : cards }
    private var sinceInterfaces = 0.0
    /// Where real traffic is saved. Nil when trying things out.
    private var archive: Archive?
    private var sinceSaved = 0.0, saves = 0
    private(set) var archiveTrouble: String?
    private var hasToldOfLoss = false
    private(set) var packets = PacketEngine.State.off
    /// Stands in for the packet engine when trying things out.
    var rehearsal: [PacketNews] = []
    /// Whether names, DNS and resets are known.
    var seesPackets: Bool { live.seesPackets }
    /// Whether programs of macOS itself, and those that run with all rights, can be seen.
    var seesSystem: Bool { capture?.seesSystem ?? false }
    var hasHelper: Bool { capture?.hasHelper ?? false }
    /// When the database of countries was made.
    var countriesFrom: Date? { capture?.countriesFrom }
    var ownersFrom: Date? { capture?.ownersFrom }
    var knowsOwners: Bool { isSimulated || capture?.ownersFrom != nil }
    var knowsCountries: Bool { isSimulated || capture?.countriesFrom != nil }
    private var simulator: TrafficSimulator?
    private var live: ConnectionTracker { didSet { if hidesNames { covered = nil }; if snapshot == nil { trackerRevision &+= 1 } } }
    private var snapshot: ConnectionTracker? { didSet { covered = nil; trackerRevision &+= 1 } }
    /// Monotonic counter bumped whenever the displayed tracker changes; avoids recomputing sorted lists and health findings on scroll/hover.
    private var trackerRevision: UInt64 = 0
    private var cachedList: (revision: UInt64, sortKey: SortKey, descending: Bool, showsHistory: Bool, filter: ConnectionFilter, items: [Connection])?
    private var cachedFindings: (revision: UInt64, window: Double, items: [Finding])?
    /// Shows made-up names instead of real ones, for when others are looking. Only changes what is shown.
    private(set) var hidesNames = false
    var onHidesNames: ((Bool) -> Void)?
    private var veil = Veil()
    /// Made again when something has happened.
    private var covered: ConnectionTracker?
    private var sinceSimulation = 0.0
    var tracker: ConnectionTracker {
        guard hidesNames else { return snapshot ?? live }
        if let covered { return covered }
        let new = (snapshot ?? live).covered(by: &veil)
        covered = new
        return new
    }
    var isPaused: Bool { snapshot != nil }
    var isSimulated: Bool { simulator != nil }
    var rules: RuleStore { simulator?.rules ?? RuleStore() }
    var held: Flow? { simulator?.pending.map { hidesNames ? veil.cover($0) : $0 } }
    /// Seconds between readings of the traffic.
    let step: Double
    private var heldSince = 0.0

    private struct ProgramKey: Hashable { let path: String, pid: Int32 }
    // What is new
    /// Told about since Mother started, the latest last.
    private var told: [Alert] = []
    var alerts: [Alert] { hidesNames ? told.map { veil.cover($0) } : told }
    /// Called with those that have just come.
    var onAlerts: (([Alert]) -> Void)?
    private var novelty = Novelty(), knownPrograms: KnownPrograms?
    /// Programs that have not been compared with what is known yet.
    private var unjudged: [String: Flow] = [:]
    /// Whether what was saved earlier has been fetched. Until then nothing is saved, as that would replace it.
    private var hasRecalled = false, sinceRecall = Double.infinity
    /// Programs whose maker has not been compared with the one before, and those that have, once each time they run.
    private var unchecked: [String: Flow] = [:], checked: Set<ProgramKey> = []
    /// What the user wants to be told about.
    private(set) var watchlist = Watchlist()
    private var hasRecalledWatchlist = false, triedWatchlist = 0.0, today = ""
    private var absence: Absence?
    /// What happened while the user was away, until the next time.
    private var report: Absence.Report?
    var awayReport: Absence.Report? { hidesNames ? report.map { veil.cover($0) } : report }
    /// Whether it is shown above everything else.
    private(set) var tellsOfAbsence = false
    private var surroundings = { var s = Surroundings(); s.makers = { Makers.standard.name(of: $0) }; return s }(), usage = NetworkUsage()
    var devices: [Device] { hidesNames ? surroundings.devices.map { veil.cover($0) } : surroundings.devices }
    private let reader: NetworkReader?
    private var sinceReading = 0.0, harmfulUntil = -Double.infinity, icmpUntil = -Double.infinity, rawUntil = -Double.infinity, l2Until = -Double.infinity
    private var sinceScanCheck = 0
    private var toldHarmful: Set<String> = [], toldThreats: Set<String> = [], checkedInjection: Set<Int32> = []
    private var historyGeneration = 0
    private var habitsTask: Task<Void, Never>?, logTask: Task<Void, Never>?
    private(set) var route: Route?
    private var tracing: Task<Void, Never>?
    /// What is being explained. Without an explanation, it is being looked up.
    private(set) var explained: (name: String, explanation: Explanation?, filter: String)?
    private var explaining: Task<Void, Never>?

    private var programs: [ProgramKey: ProgramFacts] = [:], lookedUp: Set<ProgramKey> = []

    // Navigation
    private(set) var tab = Tab.overview
    var mode = Mode.normal
    private(set) var section = SettingsSection.general
    /// Where the form of that section goes, while there is one to show. It is an ordinary view on top of what is drawn here.
    var pane: Rect?
    /// Made-up traffic has no helper, history or lists. For pictures of the settings.
    var hasEverySetting = false
    var sections: [SettingsSection] { isSimulated && !hasEverySetting ? [.general] : SettingsSection.allCases }
    var connection: UInt64?
    /// Remembered so the details stay readable after the connection is gone.
    var subject: Connection?
    var selectedIndex = 0
    private(set) var isGrouped = false
    private(set) var grouping = Grouping.app
    /// Worked out once for each host, address or country.
    private var groupNames: [String: String] = [:]
    private(set) var showsHistory = false
    private(set) var expanded: Set<String> = []
    /// Name of the group whose line is selected, instead of a connection.
    var group: String?
    private var historyCache = HistoryCache()
    private(set) var direction = Direction.down
    private(set) var activitySort = ActivityColumn.share
    private(set) var activityDescending = true
    var process: String?
    var listener: UInt64?
    var interface: String?
    /// In Health: the line that is selected, or else the title of the finding, and which findings show all they have.
    var evidence: Finding.Evidence?
    var finding: String?
    private(set) var unfolded: Set<String> = []
    /// How far back Health looks, in seconds.
    private(set) var window = 300.0
    /// How far back Graphs looks: one of `Span.all`.
    private(set) var timeline = 0
    /// What was used hour by hour. Nil until it has been fetched.
    private var past: UseLog? { didSet { shownPast = nil } }
    private var shownPast: UseLog?
    var useLog: UseLog? {
        guard hidesNames, let past else { return past }
        if let shownPast { return shownPast }
        shownPast = past.covered(by: &veil)
        return shownPast
    }
    private var logVersion = 0, sinceLog = Double.infinity, isFetchingLog = false
    /// The steps of time that have been chosen in the graph, or nil for all of it.
    private(set) var chosenSteps: Range<Int>?
    private(set) var focus: UseLog.Focus?
    private var graphed = Graphed(), dragged: (bar: Int, area: Rect)?
    /// Where the bars are. They are the same in each graph.
    var barAreas: [Rect] = []
    var span: Span { Span.all[timeline] }
    /// Addresses instead of names.
    private(set) var showsAddresses = false
    /// In Privacy: the app that is selected, and how many days back it looks.
    var measured: String?
    private(set) var privacyDays = 7
    private var measuring: (version: Int, days: Int, today: Int, all: [Measuring])?
    /// In Rules: one of the user's own, or one of those that block simulated traffic.
    var own: UUID?
    var rule: RuleTarget?
    /// What each of the user's own would have done so far.
    private(set) var trials: [UUID: RuleTrial] = [:]
    private var trying: Task<Void, Never>?, sinceTrials = Double.infinity
    /// Taken away just now, and can be put back.
    private var removed: Watched?
    private(set) var sortKey = SortKey.process
    private(set) var sortDescending = false
    private(set) var filterText = ""
    var filter = ConnectionFilter()
    var input = ""
    /// Ways to go on with the filter that is being written, and the one chosen with the arrows.
    private(set) var suggestions: [ConnectionFilter.Suggestion] = [], suggested: Int?
    /// What has been seen in each field, read once for every time the filter is opened.
    private var knownValues: [ConnectionFilter.Field: [String]] = [:]
    private var pastCommands: [String] = []
    private var recallIndex: Int?
    var pointer: SIMD2<Float>?

    // Filled in while drawing, used by the keyboard and mouse
    enum Row: Equatable { case own(UUID), measured(String), connection(UInt64), group(String), process(String), rule(RuleTarget), listener(UInt64), interface(String), evidence(Finding.Evidence), finding(String), share(UseLog.Focus) }
    var rows: [Row] = []
    var hits: [(rect: Rect, hit: Hit)] = []
    var scroll = 0
    var visibleRows = 1
    /// Lines that can be scrolled in the current view.
    var lineCount = 0
    var followSelection = true

    /// Why there is nothing to show.
    private(set) var failure: String?
    private var events: [(verb: String, flow: Flow, color: SIMD3<Float>)] = []
    var log: [(verb: String, flow: Flow, color: SIMD3<Float>)] { hidesNames ? events.map { ($0.verb, veil.cover($0.flow), $0.color) } : events }
    private(set) var message: (text: String, color: SIMD3<Float>, until: Double)?
    /// Something changed that the canvas does not show yet.
    private(set) var isDirty = true { didSet { if isDirty { onChange?() } } }

    init(size: SIMD2<Float>, fonts: [FontMetrics], simulated: Bool, seed: UInt64 = 1999) {
        self.size = size
        step = simulated ? 0.1 : KernelCapture.step
        reader = simulated ? nil : NetworkReader()
        live = ConnectionTracker(step: step, seesPackets: simulated)
        canvas = Canvas(fonts: fonts)
        if simulated {
            simulator = TrafficSimulator(seed: seed)
            live.date = Date().timeIntervalSince1970
            receive(simulator!.prefill(), quiet: true)
            say("Simulated traffic. Your real network is not touched.")
            for item in [Watched(name: "Outside Europe and the US", filter: "to:internet country not in (eu, us, gb, unknown)"), Watched(name: "Large uploads", filter: "to:internet", event: .sent, limit: 1_000_000_000),
                         Watched(name: "Trackers and advertising", filter: "list:tracker or kind:advertising or kind:analytics", action: .block)] { _ = watchlist.add(item) }
        } else {
            do { capture = try KernelCapture() } catch { failure = "This Mac's traffic cannot be read: \(error)" }
            live.leastLatency = capture?.leastLatency ?? [:]
            live.lists = { Lists.standard.look(up: $0) }
        }
        live.services = .standard
        rebuild()
    }

    func resize(_ newSize: SIMD2<Float>) {
        guard newSize != size, newSize.x > 0, newSize.y > 0 else { return }
        size = newSize
        isDirty = true
    }

    // MARK: - Time

    /// Runs traffic. Called from a timer even when the window is hidden.
    func simulate(_ dt: Double) {
        sinceSimulation += dt
        // Timers are never exact.
        guard sinceSimulation >= step * 0.9 else { return }
        let before = held?.id
        // Made up traffic can run faster than the clock.
        live.date = isSimulated && live.date > 0 ? live.date + sinceSimulation : Date().timeIntervalSince1970
        today = Self.day(live.date)
        receive(simulator?.tick(sinceSimulation) ?? capture?.poll(adding: rehearsal) ?? [], quiet: false)
        rehearsal.removeAll()
        readNetwork(sinceSimulation)
        live.advance(sinceSimulation)
        save(sinceSimulation)
        fetchLog(sinceSimulation)
        tryRules(sinceSimulation)
        lookAgain(sinceSimulation)
        if let held, held.id != before { heldSince = live.clock }
        sinceSimulation = 0
        if let message, message.until < live.clock { self.message = nil }
        isDirty = true
    }

    /// Saves from now on, and fetches what was saved before into the history.
    func keep(in archive: Archive) {
        self.archive = archive
        fetchPast()
    }

    private var hasPast = false
    private func fetchPast() {
        archive?.latest(ConnectionTracker.historyLimit, clock: live.clock) { [weak self] past in Task { @MainActor in self?.restore(past) } }
    }

    private func restore(_ past: [Connection]) {
        guard !hasPast else { return }
        hasPast = true
        live.restore(past)
        // Some that are open may have got their names back.
        if !watchlist.isEmpty { showWatchlist() }
        isDirty = true
    }

    private func save(_ dt: Double) {
        guard let archive else { return }
        sinceSaved += dt
        // Soon after the start as well, so that little is lost if it ends abruptly.
        if sinceSaved >= 30 {
            sinceSaved = 0
            archive.save(live, open: saves % 10 == 0)
            saves += 1
            saveNews()
            saveWatchlist()
        }
        recall(dt)
        recallWatchlist()
        let before = archiveTrouble
        archiveTrouble = archive.trouble
        if let archiveTrouble, archiveTrouble != before { say(archiveTrouble, Palette.amber) }
        if archive.isLost, !hasToldOfLoss {
            hasToldOfLoss = true
            say("The key to the saved history was gone or had been replaced, so the history starts over", Palette.amber)
        }
    }

    private func saveNews() {
        guard let archive, hasRecalled, archive.days > 0 else { return }
        archive.save(novelty.takeUnsaved(), forgotten: novelty.takeForgotten(), usage.takeChanged(), at: live.date)
    }

    private func recallWatchlist() {
        guard let archive, !hasRecalledWatchlist, live.date - triedWatchlist >= 1 else { return }
        triedWatchlist = live.date
        archive.secret(for: Self.watchlistName) { [weak self] found in Task { @MainActor in self?.restoreWatchlist(found) } }
    }

    private func restoreWatchlist(_ text: String?) {
        guard !hasRecalledWatchlist else { return }
        hasRecalledWatchlist = true
        if let text { watchlist.restore(text) }
        showWatchlist()
    }

    private static let watchlistName = "watched"
    /// Not before what was there has been read, as that would replace it.
    private func saveWatchlist() {
        guard let archive, hasRecalledWatchlist, watchlist.isUnsaved else { return }
        archive.keep(secret: watchlist.takeText(), for: Self.watchlistName)
    }

    /// Lets it find out which of the open connections it is about.
    private func showWatchlist() {
        tell(live.openConnections.flatMap { watchlist.see($0, day: today, date: live.date) })
        isDirty = true
    }

    private var habits: Habits?, habitsDay = "", habitsMinute = 0, isLearning = false
    /// About once a minute. What is usual is worked out again each day.
    private func lookAtHabits() {
        let minute = Int(live.date / 60)
        guard let archive, hasRecalled, archive.days > 0 else { habits = nil; habitsDay = ""; return }
        if habitsDay != today, !isLearning {
            (isLearning, habits, habitsDay, habitsMinute) = (true, nil, today, minute)
            archive.save(live, open: true)
            let generation = historyGeneration
            habitsTask?.cancel()
            habitsTask = Task { [weak self] in
                let log = await archive.useLog()
                guard !Task.isCancelled, let self, self.historyGeneration == generation else { return }
                let now = live.date
                let new = await Task.detached { log.map { Habits($0, days: UseLog.days(Habits.days + 1, until: now)) } }.value
                guard !Task.isCancelled, self.historyGeneration == generation else { return }
                isLearning = false
                habits = new
            }
        }
        guard habits != nil, minute > habitsMinute, let log = live.recent.logs.last else { return }
        let new = log.internet([max(habitsMinute, minute - Recent.length + 1)..<minute]).mapValues { $0[0] }
        habitsMinute = minute
        tell(habits!.take(new, date: live.date))
    }

    private var sinceLooked = 0.0
    /// Some rules are about what changes while a connection is open, such as how long it has lasted.
    private func lookAgain(_ dt: Double) {
        sinceLooked += dt
        guard sinceLooked >= 5 else { return }
        sinceLooked = 0
        lookAtHabits()
        if !isSimulated { tell(live.takeCrowding()) }
        if watchlist.canChange { tell(live.openConnections.flatMap { watchlist.see($0, day: today, date: live.date) }) }
    }

    /// False when it is there already, or there is no more room.
    @discardableResult
    func watch(_ item: Watched) -> Bool {
        guard watchlist.add(item) else { return false }
        showWatchlist()
        saveWatchlist()
        return true
    }

    /// What a rule would have done with everything that is saved, or with what has been seen when nothing is. Nil when it was cancelled.
    func trial(of item: Watched) async -> RuleTrial? { await trials(of: [item])?.first }

    func trials(of items: [Watched]) async -> [RuleTrial]? {
        guard !items.isEmpty else { return [] }
        if let archive, archive.days > 0 {
            archive.save(live, open: true)
            if let trials = await archive.trials(items) { return trials }
            guard !Task.isCancelled else { return nil }
        }
        let seen = live.watched
        return await Task.detached {
            items.map { item in
                var trial = RuleTrial(item)
                for c in seen { trial.look(at: c) }
                trial.finish()
                return trial
            }
        }.value
    }

    func unwatch(_ id: UUID) {
        watchlist.remove(id)
        showWatchlist()
        saveWatchlist()
    }

    /// Fetches what is known from before. The key to it may come later than Mother starts.
    private func recall(_ dt: Double) {
        guard let archive, !hasRecalled || !hasPast else { return }
        // With nothing saved, everything is new, and then nothing is said about it for a day.
        if archive.days == 0 { if knownPrograms == nil { knownPrograms = KnownPrograms([], now: live.date) }; return }
        sinceRecall += dt
        // Soon, as who signed a program is replaced when its next connection is saved.
        guard sinceRecall >= 1 else { return }
        sinceRecall = 0
        if !hasPast { fetchPast() }
        archive.recall { [weak self] memory in Task { @MainActor in self?.remember(memory) } }
    }

    private func remember(_ memory: Archive.Memory) {
        guard !hasRecalled else { return }
        hasRecalled = true
        knownPrograms = KnownPrograms(memory.programs, now: live.date)
        novelty.restore(memory.seen)
        sinceProtection = 60
        usage.restore(memory.networks)
    }

    /// The last thing that happens.
    func saveEverything() {
        tracing?.cancel()
        saveNews()
        saveWatchlist()
        archive?.save(live, open: true)
        archive?.finish()
    }

    /// Takes away what was restored, after the file has been erased.
    func forgetHistory() {
        historyGeneration += 1
        habitsTask?.cancel(); habitsTask = nil; isLearning = false
        logTask?.cancel(); logTask = nil; isFetchingLog = false
        trying?.cancel(); trying = nil
        snapshot = nil
        live.clear()
        historyCache = HistoryCache()
        past = nil
        (habits, habitsDay) = (nil, "")
        trials = [:]
        sinceTrials = .infinity
        logVersion += 1
        sinceLog = .infinity
        told = []
        toldHarmful.removeAll()
        toldThreats.removeAll()
        novelty = Novelty()
        knownPrograms = KnownPrograms([], now: live.date)
        usage.forget()
        hasRecalled = true
        hasPast = true
        hasRecalledWatchlist = true
        watchlist.forget()
        saveWatchlist()
        showWatchlist()
        report = nil
        tellsOfAbsence = false
        absence = nil
        isDirty = true
    }

    // MARK: - What is new

    private func tell(_ new: [Alert]) {
        guard !new.isEmpty else { return }
        told = Array((told + new).suffix(200))
        let new = hidesNames ? new.map { veil.cover($0) } : new
        say(new.count == 1 ? new[0].title : "\(new.last!.title), and \(new.count - 1) more. See Health.", Palette.amber)
        onAlerts?(new)
    }

    /// Shows what an alert is about.
    func show(_ alert: Alert?) {
        mode = .normal
        show(.health)
        if let alert { explain(alert) }
    }

    /// After lists have been fetched or taken away.
    func listsChanged() {
        live.lists = { Lists.standard.look(up: $0) }
        snapshot?.lists = live.lists
        isDirty = true
    }

    /// About once a second.
    private func lookForNews(_ readings: [InterfaceReading]) {
        guard let reader else { return }
        if seesSystem { novelty.begin(.port, Seen.system, at: live.date) }
        for (path, flow) in unjudged where knownPrograms != nil {
            unjudged[path] = nil
            guard !knownPrograms!.isKnown(path) else { continue }
            let systemCame = novelty.start(.port, Seen.system, at: live.date)
            Task { [weak self] in
                // Checking the signature takes a moment.
                let facts = await ProgramDesk.shared.facts(path, flow.pid), signature = facts.signature
                guard let self, knownPrograms?.isNew(path, flow.app, signature, at: live.date) == true else { return }
                // Those of the system came into sight later than the others. What was running by then is not new.
                if let systemCame, let started = facts.startedOn, started < systemCame, facts.user != NSUserName() { return }
                tell([.newApp(flow.app, path: path, signature: signature, destination: flow.destination, date: live.date)])
            }
        }
        // One at a time, as checking a large program takes a while.
        if knownPrograms != nil, let (path, flow) = unchecked.popFirst(), knownPrograms!.isKnown(path) { compareMaker(path, flow) }
        for item in capture?.listeners ?? [] {
            guard let mark = item.mark else { continue }
            novelty.begin(mark.kind, mark.scope, at: live.date)
            guard novelty.isNew(mark, at: live.date) else { continue }
            Task { [weak self] in
                let signature = await ProgramDesk.shared.facts(item.path, item.pid).signature
                guard let self, item.isWorthTelling(signature) else { return }
                tell([.newPort(item, signature: signature, date: live.date)])
            }
        }
        if let readers = capture?.packetReaders {
            novelty.begin(.packets, "", at: live.date)
            for item in readers {
                guard let mark = item.mark, novelty.isNew(mark, at: live.date) else { continue }
                Task { [weak self] in
                    let signature = await ProgramDesk.shared.facts(item.path, item.pid).signature
                    guard let self, item.isWorthTelling(signature) else { return }
                    tell([.packets(item, signature: signature, date: live.date)])
                }
            }
        }
        sinceProtection += 1
        if sinceProtection >= 60 {
            sinceProtection = 0
            Task { [weak self] in
                let (found, startup) = await Task.detached(priority: .utility) {
                    (ProtectionReader.read(), ProgramInspector.startupItems())
                }.value
                guard let self else { return }
                protection = found
                novelty.begin(.protection, "", at: live.date)
                novelty.keep(only: Set(found.marks.map(\.seen.value)), .protection, "")
                tell(found.marks.filter { self.novelty.isNew($0.seen, at: self.live.date) }.map { $0.alert(self.live.date) })
                novelty.begin(.startup, "", at: live.date)
                novelty.keep(only: Set(startup.map(\.mark)), .startup, "")
                tell(startup.filter { self.novelty.isNew(Seen(.startup, "", $0.mark), at: self.live.date) }.map { .newStartup($0, date: self.live.date) })
                novelty.begin(.fileShare, "", at: live.date)
            }
        }
        for (time, flow) in live.harmful.reversed() {
            guard time > harmfulUntil else { break }
            if rememberHarmful("\(flow.app) \(flow.destination)") { tell([.harmful(flow, date: live.date)]) }
        }
        harmfulUntil = max(harmfulUntil, live.harmful.last?.time ?? harmfulUntil)
        for (time, _, item) in live.icmpActivity.reversed() {
            guard time > icmpUntil else { break }
            if rememberThreat("icmp \(item.ip)") { tell([.icmp(item, date: live.date)]) }
        }
        icmpUntil = max(icmpUntil, live.icmpActivity.last?.time ?? icmpUntil)
        for (time, _, item) in live.rawProtocols.reversed() {
            guard time > rawUntil else { break }
            if rememberThreat("raw \(item.ip) \(item.proto)") { tell([.rawProtocol(item, date: live.date)]) }
        }
        rawUntil = max(rawUntil, live.rawProtocols.last?.time ?? rawUntil)
        for (time, _, item) in live.l2Activity.reversed() {
            guard time > l2Until else { break }
            if rememberThreat("l2 \(item.etherType) \(item.destination)") { tell([.l2(item, date: live.date)]) }
        }
        l2Until = max(l2Until, live.l2Activity.last?.time ?? l2Until)
        for c in live.openConnections {
            let f = c.flow
            if f.isHostMismatch, rememberThreat("mismatch \(f.app) \(f.destination)") {
                tell([.hostMismatch(f, date: live.date)])
            }
            if f.host == nil, live.clock - c.openedAt >= 3 {
                checkDestination(f)
                checkFileShare(f)
            }
            if let ja4 = f.ja4, !f.path.isEmpty, !SecurityCheck.dohNormalApps.contains(f.appKey) {
                let parts = ja4.split(separator: "_")
                if parts.count == 3 {
                    // Track each program's cipher/extension TLS profile in Novelty (persisted in SQLite) with 1-day learning.
                    let profile = "\(ja4.prefix(1))_\(parts[1])_\(parts[2])"
                    let seen = Seen(.fingerprint, KnownPrograms.place(f.path), profile)
                    if novelty.isNew(seen, at: live.date), rememberThreat("ja4 \(seen.scope) \(profile)") {
                        tell([.newFingerprint(f, ja4: ja4, date: live.date)])
                    }
                }
            }
            if f.pid > 0, !f.path.isEmpty, checkedInjection.insert(f.pid).inserted {
                if checkedInjection.count > 2000 { checkedInjection.removeAll() }
                Task { [weak self] in
                    let facts = await ProgramDesk.shared.facts(f.path, f.pid)
                    guard let self, !facts.injectedBy.isEmpty else { return }
                    if rememberThreat("inject \(f.path) \(facts.injectedBy.joined(separator: ","))") {
                        tell([.injected(f.app, path: f.path, variables: facts.injectedBy, date: live.date)])
                    }
                }
            }
        }
        sinceScanCheck += 1
        if sinceScanCheck >= 5 {
            sinceScanCheck = 0
            let recent = live.watched.filter { live.clock - $0.openedAt <= 65 }
            for scan in SecurityCheck.scans(in: recent) {
                if rememberThreat("scan \(scan.kind.rawValue) \(scan.app) \(scan.target)") {
                    tell([.scan(scan, date: live.date)])
                }
            }
        }
        for (ip, name) in capture?.takeNames() ?? [:] { surroundings.hear(name, for: ip) }
        for (ip, card) in capture?.takeCards() ?? [:] { surroundings.see(card, at: ip) }
        sinceReading += 1
        if sinceReading >= 5 || !surroundings.isSettled {
            sinceReading = 0
            tell(surroundings.take(reader.state(), at: live.date, &novelty))
        }
        tell(usage.take(readings, surroundings.state.places, day: Self.day(live.date), at: live.date))
    }

    private func rememberHarmful(_ key: String) -> Bool {
        if toldHarmful.count >= 5_000 { toldHarmful.removeAll(keepingCapacity: true) }
        return toldHarmful.insert(key).inserted
    }

    private func rememberThreat(_ key: String) -> Bool {
        if toldThreats.count >= 5_000 { toldThreats.removeAll(keepingCapacity: true) }
        return toldThreats.insert(key).inserted
    }

    /// Alerts when a supply-chain-sensitive tool (interpreter, shell, package manager) contacts a new external domain or IP.
    private func checkDestination(_ flow: Flow) {
        guard hasRecalled, let dest = Alert.destinationMark(for: flow) else { return }
        novelty.begin(dest.seen.kind, dest.seen.scope, at: live.date)
        if novelty.isNew(dest.seen, at: live.date), rememberThreat("dest \(dest.seen.scope) \(dest.label)") {
            tell([.newDestination(flow, destination: dest.label, date: live.date)])
        }
    }

    /// Alerts when a program opens an outbound file-sharing connection (SMB/NFS/AFP) to a server not recently seen.
    private func checkFileShare(_ flow: Flow) {
        guard hasRecalled, let share = Alert.fileShareMark(for: flow) else { return }
        novelty.begin(share.seen.kind, share.seen.scope, at: live.date)
        if novelty.isNew(share.seen, at: live.date), toldThreats.insert("share \(share.seen.value)").inserted {
            tell([.fileShare(flow, target: share.target, date: live.date)])
        }
    }

    /// Tells if someone else has signed a program since the last time.
    private func compareMaker(_ path: String, _ flow: Flow) {
        Task { [weak self] in
            guard let self else { return }
            let first = await ProgramDesk.shared.facts(path, 0).signature
            guard knownPrograms?.otherMaker(path, first) != nil else { return }
            // It may be in the middle of an update, and not whole yet.
            try? await Task.sleep(for: .seconds(30))
            let signature = await ProgramDesk.shared.facts(path, 0).signature
            guard let before = knownPrograms?.otherMaker(path, signature) else { return }
            knownPrograms?.accept(path, flow.app, signature)
            // So that it is not told again the next time Mother starts.
            archive?.checkSignaturesAgain()
            tell([.changedApp(flow.app, path: path, before: before, signature: signature, date: live.date)])
        }
    }

    // MARK: - Away

    /// The screen has been locked or turned off.
    func leave(at date: Double = Date().timeIntervalSince1970) { if absence == nil { absence = Absence(live, at: date) } }

    func comeBack(at date: Double = Date().timeIntervalSince1970, tells: Bool = true) {
        guard let absence else { return }
        self.absence = nil
        let new = absence.report(live, told, at: date)
        guard new.isWorthTelling else { return }
        report = new
        tellsOfAbsence = tells
        isDirty = true
    }

    func showAbsence() {
        guard report != nil else { return }
        tellsOfAbsence = false
        mode = .away
        isDirty = true
    }

    /// Such as 2026-12-31, where the Mac is.
    static func day(_ date: Double) -> String {
        var seconds = time_t(date), parts = tm()
        localtime_r(&seconds, &parts)
        return String(format: "%04d-%02d-%02d", parts.tm_year + 1900, parts.tm_mon + 1, parts.tm_mday)
    }
    var networks: [NetworkUsage.Network] { let all = usage.sorted(month: month); return hidesNames ? all.map { veil.cover($0) } : all }
    var currentNetworks: Set<String> { usage.current }
    var month: String { String(Self.day(live.date).prefix(7)) }
    func choose(_ network: String, name: String? = nil, limit: Double? = nil) {
        usage.choose(network, name: name, limit: limit)
        isDirty = true
    }

    // MARK: - Looking back

    private func look(at index: Int) {
        timeline = index
        chosenSteps = nil
        sinceLog = .infinity
        fetchLog(0)
    }

    /// Only while it is being looked at, as a month takes a moment to read.
    private func fetchLog(_ dt: Double) {
        sinceLog += dt
        guard tab == .graphs && span.recent == nil || tab == .privacy, sinceLog >= 30, !isFetchingLog, !isPaused || past == nil else { return }
        sinceLog = 0
        guard let archive else {
            if isSimulated, past == nil { past = .sample(until: Date().timeIntervalSince1970); logVersion += 1 }
            return
        }
        isFetchingLog = true
        // What is open has only been saved up to five minutes ago.
        archive.save(live, open: true)
        let generation = historyGeneration
        logTask?.cancel()
        logTask = Task { [weak self] in
            let new = await archive.useLog()
            guard !Task.isCancelled, let self, self.historyGeneration == generation else { return }
            isFetchingLog = false
            past = new ?? UseLog()
            logVersion += 1
            isDirty = true
        }
    }

    static let privacyPeriods = [1, 7, 30]
    /// The days that Privacy looks at, and as many before them if there is something from then.
    func measuredApps() -> [Measuring] {
        guard let useLog else { return [] }
        let today = Int(tracker.date / 3600)
        if let measuring, measuring.version == logVersion, measuring.days == privacyDays, measuring.today == today { return measuring.all }
        let hours = privacyDays * 24, steps = today - hours + 1..<today + 1, before = steps.lowerBound - hours..<steps.lowerBound
        let all = useLog.measuring(steps, before: (useLog.first ?? .max) <= before.lowerBound + hours / 4 ? before : nil)
        measuring = (logVersion, privacyDays, today, all)
        return all
    }
    static func measuring(_ app: String) -> String { "process:\(Alert.quoted(app.lowercased())) kind in (telemetry, analytics, advertising)" }

    var whyNoPast: String {
        if past == nil, archive != nil { return "Reading…" }
        if let archiveTrouble { return "Nothing is being saved: \(archiveTrouble)" }
        return archive?.days == 0 ? "Nothing is being saved. Choose how long to keep history in Settings." : "Nothing has been saved yet. It fills up while Mother is open."
    }

    func lookBack() -> Graphed {
        let now = tracker.date, recent = span.recent, version = recent == nil ? logVersion : 0
        // Only whole seconds, as the one that goes on now would look like a dip.
        let last = recent == nil ? Int(now / 3600) : tracker.recent.second > 0 ? tracker.recent.second : Int(now) - 1
        guard graphed.version != version || graphed.span != timeline || graphed.chosen != chosenSteps || graphed.focus != focus || graphed.last != last else { return graphed }
        let stretches = span.count.map { UseLog.steps($0, until: recent == nil ? last : last / span.step) } ?? UseLog.days(30, until: now)
        // What has been chosen may have moved out of the picture.
        let indices = stretches.indices.filter { i in chosenSteps.map { stretches[i].overlaps($0) } ?? true }
        let range = indices.first.map { $0...indices.last! }
        if range == nil { chosenSteps = nil }
        graphed = Graphed(stretches: stretches, version: version, span: timeline, chosen: chosenSteps, focus: focus, last: last)
        graphed.picture = (recent.map { tracker.recent.logs[$0] } ?? useLog ?? UseLog()).picture(stretches, chosen: range, focus: focus)
        return graphed
    }

    private func chooseBar(_ step: Int) {
        let all = lookBack().stretches
        let now = chosenSteps.flatMap { chosen in step < 0 ? all.firstIndex { $0.overlaps(chosen) } : all.lastIndex { $0.overlaps(chosen) } }
        chosenSteps = all[min(max((now ?? (step < 0 ? all.count : -1)) + step, 0), all.count - 1)]
    }

    // MARK: - In plain words

    /// Says what is selected is, and whether it is worth caring about.
    private func explain() {
        guard mayName() else { return }
        if tab == .health { return explainFinding() }
        var app: String?, path = "", process = "", pid: Int32 = 0, one: Connection?, openPort: Listener?
        switch tab {
        case .activity: app = self.process
        case .privacy: app = measured
        case .graphs: if focus?.part == .app { app = focus?.name }
        case .sockets:
            if let l = listeners.first(where: { $0.id == listener }) { openPort = l; app = l.app; path = l.path; process = l.process; pid = l.pid }
        case .overview, .details:
            if let group { if grouping == .app { app = group } } else { one = connection.flatMap { tracker.connection($0) ?? (subject?.id == $0 ? subject : nil) } }
        default: break
        }
        if let one { app = one.flow.app; path = one.flow.path; process = one.flow.process; pid = one.flow.pid }
        guard let app else { return say("Select a connection or an app first.", Palette.amber) }
        let known = tracker.watched.filter { $0.flow.app == app }
        // An app can consist of several programs. The one that uses the network most says the most about it.
        if path.isEmpty, one == nil, let most = known.max(by: { $0.stats.bytes < $1.stats.bytes })?.flow { path = most.path; process = most.process; pid = most.pid }
        explaining?.cancel()
        explained = (app, nil, "")
        mode = .explain
        let hasNames = seesPackets, tracker = tracker, listeners = listeners, readers = packetReaders ?? [], other = one.flatMap { device(of: $0.flow) }
        let callers = openPort.map { l in localLinks.filter { $0.serverPID == l.pid && $0.port == l.port } } ?? []
        func finish(_ facts: ProgramFacts?, _ signs: [Sign]) {
            let text: Explanation = if let one { .of(one, facts: facts, signs: signs, hasNames: hasNames, device: other) }
                else if let openPort { .of(openPort, facts: facts, signs: signs, localCallers: callers) }
                else { .of(app, known, facts: facts, signs: signs) }
            explained = (app, text, "")
            isDirty = true
        }
        if isSimulated { return finish(nil, []) }
        // Reading who signed a large app takes a moment.
        explaining = Task {
            var facts = await ProgramDesk.shared.facts(path, pid)
            if let one {
                if facts.ancestors.isEmpty { facts.ancestors = one.flow.ancestors }
                if facts.script.isEmpty { facts.script = one.flow.script }
            }
            let signs = await ProgramDesk.shared.signs(tracker, listeners, readers, path: path, process: process)
            guard !Task.isCancelled, explained?.name == app else { return }
            finish(facts, signs)
        }
    }

    private func explainFinding() {
        guard let finding = findings(window: window).first(where: { found in evidence.map(found.evidence.contains) ?? (found.title == finding) }) else { return say("Select a line first.", Palette.amber) }
        if let evidence, finding.title == Alert.finding(alerts, time: Self.clock)?.title, let i = finding.evidence.firstIndex(of: evidence) { return explain(alerts[alerts.count - 1 - i]) }
        guard let explanation = Explanation.of(finding, evidence) else { return say("Mother has nothing to add about that.", Palette.amber) }
        explained = (finding.title, explanation, evidence?.filter ?? "")
        mode = .explain
    }

    private func explain(_ alert: Alert) {
        guard mayName() else { return }
        explained = (alert.title, .of(alert), alert.filter)
        mode = .explain
        isDirty = true
    }

    /// The connections behind what is being explained.
    private func showExplained() {
        guard let filter = explained?.filter, !filter.isEmpty else { return }
        closePanel()
        mode = .normal
        setFilter(filter)
        showsHistory = true
        show(.overview)
    }

    private func copyExplanation() {
        guard let explanation = explained?.explanation else { return }
        onCopy?(explanation.text)
        say("Copied the explanation")
    }

    // MARK: - The way to a server

    /// The address to trace. Nil when there is nothing to find out, as on the local network.
    func traceable(_ flow: Flow) -> String? {
        guard !isSimulated, !flow.ip.isEmpty, !flow.isNearby, !flow.ip.hasPrefix("127."), flow.ip != "::1", flow.ip != "::", !flow.ip.hasPrefix("0.") else { return nil }
        return flow.ip
    }

    /// Mother sends something itself here, so it is only done when asked for.
    private func trace() {
        guard mayName() else { return }
        guard let flow = connection.flatMap({ tracker.connection($0)?.flow ?? subject?.flow }) else { return say("Select a connection first.", Palette.amber) }
        guard let ip = traceable(flow) else { return say(isSimulated ? "Only with real traffic." : "There is no route to show on the local network.", Palette.amber) }
        tracing?.cancel()
        route = Route(host: flow.host ?? "", ip: ip)
        mode = .route
        tracing = Task { [weak self] in
            do {
                let hops = try await RouteTracer.trace(to: ip) { hops in Task { @MainActor in self?.take(hops, ip) } }
                guard !Task.isCancelled else { return }
                self?.take(hops, ip, isDone: true)
            } catch is CancellationError {} catch { self?.take(nil, ip, isDone: true, problem: error.localizedDescription) }
        }
    }

    private func take(_ hops: [RouteTracer.Hop]?, _ ip: String, isDone: Bool = false, problem: String? = nil) {
        // What comes late must not replace what is whole.
        guard route?.ip == ip, route?.isDone == false else { return }
        if let hops { route!.hops = hops }
        route!.isDone = isDone
        route!.problem = problem
        isDirty = true
    }

    private func closePanel() {
        if case .route = mode { tracing?.cancel(); tracing = nil; route = nil }
        if case .explain = mode { explaining?.cancel(); explaining = nil; explained = nil }
        mode = .normal
    }

    /// For pasting into a message.
    private func copyRoute() {
        guard let route else { return }
        let lines = route.hops.map { hop in
            "\(hop.number)\t\(hop.address ?? "no answer")\t\(hop.milliseconds.map { Format.milliseconds($0) } ?? "")\t\(hop.place.owner)\t\(hop.place.country)"
        }
        onCopy?((["Route to \(route.host.isEmpty ? route.ip : "\(route.host), \(route.ip)")"] + lines).joined(separator: "\n"))
        say("Copied the route")
    }

    /// Everything about the Mac's network that is not connections.
    private func readNetwork(_ dt: Double) {
        guard capture != nil else { return }
        recorder.look()
        let before = packets
        packets = capture!.packets
        if case .reading = packets { live.seesPackets = true } else if packets == .off, before != .off { live.seesPackets = false }
        if packets != before, case .reading = packets { archive?.helperIsReady() }
        if packets != before, tab != .dns {
            switch packets {
            // It goes without saying when the helper was there from the start.
            case .reading where before == .asking: say("New connections now show names.", Palette.green)
            case .failed(let reason): say(reason, Palette.amber)
            default: break
            }
        }
        sinceInterfaces += dt
        if !isPaused { openPorts = capture!.listeners; localConnections = capture!.localLinks }
        // Costs more than all connections together, and once a second is plenty.
        guard sinceInterfaces >= 0.95 || cards.all.isEmpty else { return }
        let readings = capture!.readInterfaces()
        // A paused picture stands still, but what is new is told anyway.
        if !isPaused { cards.take(readings, sinceInterfaces) }
        lookForNews(readings)
        sinceInterfaces = 0
    }

    /// What is known now, also when the picture is paused.
    var watch: Watch {
        var watch = Watch(tracker: live, listeners: capture?.listeners ?? [], interfaces: cards.all, engine: capture?.packets ?? .off, source: "Mother, which is open")
        let month = month
        watch.seesSystem = seesSystem
        watch.readers = capture?.packetReaders
        watch.protection = protection
        watch.localLinks = capture?.localLinks ?? []
        watch.alerts = told
        watch.devices = surroundings.devices
        watch.own = watchlist.all.map { ($0, watchlist.used($0, day: today, date: live.date), watchlist.hits($0, day: today)) }
        watch.networks = usage.sorted(month: month).map { ($0.label, $0.used(in: month), $0.limit, usage.current.contains($0.id)) }
        return watch
    }

    /// What the list shows, for saving to a file.
    var shown: [Connection] { listed(where: filter) }

    /// Who is at the other end, on the local network.
    func device(of flow: Flow) -> Device? { flow.isNearby && !hidesNames && !isSimulated ? surroundings.device(at: flow.ip) : nil }

    /// What is known about the program behind a connection. Nil while it is being looked up, which takes a moment as its
    /// signature is checked.
    func facts(of flow: Flow) -> ProgramFacts? {
        guard !hidesNames else { return nil }
        let key = ProgramKey(path: flow.path, pid: flow.pid)
        if let known = programs[key] { return known }
        guard lookedUp.insert(key).inserted else { return nil }
        Task { [weak self] in
            let facts = await ProgramDesk.shared.facts(key.path, key.pid)
            guard let self else { return }
            if programs.count >= 200 { programs.removeAll() }
            programs[key] = facts
            lookedUp.remove(key)
            isDirty = true
        }
        return nil
    }

    func readNames() { capture?.readPackets(); packets = capture?.packets ?? .off }
    func installHelper() { capture?.installHelper(); packets = capture?.packets ?? .off }
    func removeHelper() { capture?.removeHelper() }

    /// Called once the window is there, so that it is clear who is asking.
    func offerHelper() { capture?.offerHelper() }

    /// Starts as if the packet engine was running, for trying things out.
    func rehearse(_ news: [PacketNews]) {
        live.seesPackets = true
        rehearsal += news
    }

    private func receive(_ events: [FlowEvent], quiet: Bool) {
        for event in events {
            follow(event)
            if case .dns(let answer) = event { archive?.add(answer, at: live.date) }
            if case .opened(let flow) = event, !isSimulated, !flow.path.isEmpty, knownPrograms?.isKnown(flow.path) != true, unjudged.count < 500 { unjudged[flow.path] = flow }
            guard !quiet else { continue }
            switch event {
            case .opened(let flow): record("Opened", flow, Palette.tertiary)
            case .blocked(let flow): record("Blocked", flow, Palette.red)
            case .undecided(let flow):
                record("Waiting", flow, Palette.amber)
                snapshot = nil   // A question must never hide behind a paused picture
            case .closed(let id, let reason) where reason.isFailure:
                if let flow = live.connections[id]?.flow { record(reason.rawValue, flow, Palette.amber) }
            default: break
            }
        }
    }

    /// Hands the event on, and looks at what the user wants to know about it.
    private func follow(_ event: FlowEvent) {
        switch event {
        case .opened(let flow), .existing(let flow, _, _):
            live.handle(event)
            if !isSimulated, !flow.path.isEmpty, checked.insert(ProgramKey(path: flow.path, pid: flow.pid)).inserted {
                if checked.count > 5000 { checked.removeAll() }
                if unchecked.count < 500 { unchecked[flow.path] = flow }
            }
            if !watchlist.isEmpty, let c = live.connections[flow.id] { tell(watchlist.see(c, day: today, date: live.date)) }
        case .identified(let id, _):
            live.handle(event)
            if !isSimulated, let c = live.connections[id] {
                if !watchlist.isEmpty { tell(watchlist.see(c, day: today, date: live.date)) }
                if c.flow.host != nil {
                    checkDestination(c.flow)
                    checkFileShare(c.flow)
                }
            } else if !watchlist.isEmpty, let c = live.connections[id] {
                tell(watchlist.see(c, day: today, date: live.date))
            }
        case .updated(let id, _) where !watchlist.isEmpty:
            let before = live.connections[id]?.counted ?? Usage()
            live.handle(event)
            let after = live.connections[id]?.counted ?? before
            tell(watchlist.count(id, Usage(down: after.down - before.down, up: after.up - before.up), day: today, date: live.date))
        case .closed(let id, _):
            if let c = live.connections[id] {
                if watchlist.canChange { tell(watchlist.see(c, day: today, date: live.date)) }
                if !isSimulated, c.flow.host == nil || !seesPackets {
                    checkDestination(c.flow)
                    checkFileShare(c.flow)
                }
            }
            live.handle(event)
            watchlist.end(id)
        default: live.handle(event)
        }
    }

    private func record(_ verb: String, _ flow: Flow, _ color: SIMD3<Float>) {
        events.append((verb, flow, color))
        if events.count > 40 { events.removeFirst(events.count - 40) }
    }

    func say(_ text: String, _ color: SIMD3<Float> = Palette.secondary) {
        message = (text, color, live.clock + 6)
        isDirty = true
    }

    /// Rebuilds the canvas. Returns false when the picture is already up to date.
    @discardableResult
    func rebuild() -> Bool {
        guard isDirty else { return false }
        isDirty = false
        draw()
        return true
    }

    // MARK: - Navigation

    // For the menu bar. What goes on now, also when the picture is paused.
    var totalRates: (down: Double, up: Double) { (live.totalIn, live.totalOut) }
    private var now: ConnectionTracker { hidesNames ? tracker : live }
    func rate(of app: String) -> Double { now.processes[app]?.rate.sum ?? 0 }
    func busiest(_ count: Int) -> [String] {
        now.processes.values.filter { $0.rate.sum >= 1 }.sorted { ($1.rate.sum, $0.name) < ($0.rate.sum, $1.name) }.prefix(count).map(\.name)
    }
    func show(app: String) { open(.process(app)) }

    func show(_ next: Tab) {
        guard next != tab else { return }
        tab = next
        sinceLog = .infinity
        fetchLog(0)
        scroll = 0
        followSelection = true
        isDirty = true
    }

    func show(_ next: SettingsSection) {
        mode = .normal
        section = next
        show(.settings)
        isDirty = true
    }

    private func moveSection(_ by: Int) {
        let i = (sections.firstIndex(of: section) ?? 0) + by
        if sections.indices.contains(i) { section = sections[i] }
    }

    var selectedRow: Int? {
        rows.firstIndex {
            switch $0 {
            case .connection(let id): id == connection
            case .group(let app): app == group
            case .process(let name): name == process
            case .rule(let target): target == rule
            case .own(let id): id == own
            case .measured(let app): app == measured
            case .listener(let id): id == listener
            case .interface(let name): name == interface
            case .evidence(let item): item == evidence
            case .finding(let title): evidence == nil && title == finding
            case .share(let item): item == focus
            }
        }
    }

    private func select(_ index: Int) {
        guard !rows.isEmpty else { return }
        switch rows[min(max(index, 0), rows.count - 1)] {
        case .connection(let id): connection = id; group = nil
        case .group(let app): group = app; connection = nil
        case .process(let name): process = name
        case .rule(let target): rule = target; own = nil
        case .own(let id): own = id; rule = nil
        case .measured(let app): measured = app
        case .listener(let id): listener = id
        case .interface(let name): interface = name
        case .evidence(let item): evidence = item; finding = nil
        case .finding(let title): finding = title; evidence = nil
        case .share(let item): focus = item
        }
        followSelection = true
        isDirty = true
    }

    func scroll(by lines: Int) {
        scroll = min(max(scroll + lines, 0), max(lineCount - visibleRows, 0))
        followSelection = false
        isDirty = true
    }

    func sort(by key: SortKey) {
        if key == sortKey { sortDescending.toggle() } else {
            sortKey = key
            sortDescending = key.startsDescending
        }
        isDirty = true
    }

    func setFilter(_ text: String) {
        filterText = text
        filter = ConnectionFilter(text)
        scroll = 0
        isDirty = true
    }

    // MARK: - Groups and history

    /// The connections to show, in order. Cached across scroll/hover frames until tracker state or view options change.
    func listed(where filter: ConnectionFilter) -> [Connection] {
        if let cached = cachedList,
           cached.revision == trackerRevision, cached.sortKey == sortKey, cached.descending == sortDescending,
           cached.showsHistory == showsHistory, cached.filter == filter {
            return cached.items
        }
        let items = showsHistory
            ? tracker.sortedWithHistory(by: sortKey, descending: sortDescending, where: filter, cache: &historyCache)
            : tracker.sorted(by: sortKey, descending: sortDescending, where: filter)
        cachedList = (trackerRevision, sortKey, sortDescending, showsHistory, filter, items)
        return items
    }

    /// Cached tracker health findings for the current revision and window.
    func trackerFindings(window: Double = 300) -> [Finding] {
        if let cached = cachedFindings, cached.revision == trackerRevision, cached.window == window {
            return cached.items
        }
        let items = tracker.findings(window: window)
        cachedFindings = (trackerRevision, window, items)
        return items
    }

    /// What a connection is folded under.
    func groupName(_ f: Flow) -> String {
        func named(_ key: String, _ name: () -> String) -> String {
            if let known = groupNames[key] { return known }
            if groupNames.count >= 10_000 { groupNames.removeAll() }
            let new = name()
            groupNames[key] = new
            return new
        }
        switch grouping {
        case .app: return f.app
        case .kind: return f.kindName
        case .domain:
            if let host = f.host { return named(host) { TargetResolver.baseDomain(host) } }
            return f.isNearby ? "Local network" : "No domain name"
        case .owner: return !f.owner.isEmpty ? f.owner : f.isNearby ? "Local network" : "Unknown owner"
        case .country:
            let code = f.country
            return code.isEmpty ? f.isNearby ? "Local network" : "Unknown country" : named("country " + code) { countryName(code) }
        }
    }

    /// Folds the list by what they have in common. Sorting by traffic puts the busiest app first, everything else goes by name.
    func grouped(_ list: [Connection]) -> [TableLine] {
        var groups: [String: ConnectionGroup] = [:]
        for c in list {
            let name = groupName(c.flow)
            groups[name, default: ConnectionGroup(name: name)].add(c)
        }
        let direction: Direction? = sortKey == .down ? .down : sortKey == .up ? .up : nil
        let backwards = sortDescending && (direction != nil || sortKey == .process)
        let sorted = groups.values.sorted { a, b in
            if a.isHeld != b.isHeld { return a.isHeld }
            if let direction, a.rate[direction] != b.rate[direction] { return (a.rate[direction] > b.rate[direction]) == backwards }
            return Self.alphabetical(a.name, b.name) != (backwards && direction == nil)
        }
        return sorted.flatMap { group in
            [.group(group)] + (expanded.contains(group.name) ? group.members.map { .connection($0, nested: true) } : [])
        }
    }

    /// Ignores case, except between names that differ in nothing else.
    static func alphabetical(_ a: String, _ b: String) -> Bool { (a.lowercased(), a) < (b.lowercased(), b) }

    /// Choosing the one that is in use already shows every connection again.
    private func group(by new: Grouping) {
        isGrouped = !isGrouped || new != grouping
        let flow = (connection ?? (group == nil ? nil : subject?.id)).flatMap { tracker.connection($0)?.flow }
        if new != grouping { grouping = new; expanded.removeAll() }
        group = isGrouped ? flow.map(groupName) : nil
        connection = nil
        scroll = 0
        followSelection = true
    }

    /// Those that something is known about.
    var groupings: [Grouping] { Grouping.allCases.filter { $0 == .owner ? knowsOwners : $0 == .country ? knowsCountries : true } }

    private func toggleHistory() {
        showsHistory.toggle()
        historyCache = HistoryCache()
    }

    /// Opens or closes the line of a group. Without `open`, it does the opposite of what it is.
    private func fold(_ app: String, open: Bool? = nil) {
        if open ?? !expanded.contains(app) { expanded.insert(app) } else {
            expanded.remove(app)
            group = app
            connection = nil
        }
        followSelection = true
    }

    /// The group whose line or connection is selected in the grouped table.
    private var foldable: String? {
        guard isGrouped, tab == .overview else { return nil }
        return group ?? connection.flatMap { tracker.connection($0).map { groupName($0.flow) } }
    }

    // MARK: - Copying

    func copy(_ text: String) {
        onCopy?(text)
        say("Copied \(text)")
    }

    func copySelection() {
        switch tab {
        case _ where isTyping: if !input.isEmpty { copy(input) }
        case .rules where !mayName(): break
        case .rules: if let rule { copy(rule.host ?? name(of: rule)) } else if let item = ownRule { copy(item.filter) }
        case .activity: if let process { copy(process) }
        case .privacy: if let measured { copy(measured) }
        case .sockets: if let item = listeners.first(where: { $0.id == listener }) { copy("\(item.port)") }
        case .interfaces: if let address = interfaces.all.first(where: { $0.id == interface })?.latest.addresses.first { copy(address) }
        case .health:
            if let evidence { copy(evidence.subject) } else if let found = findings(window: window).first(where: { $0.title == finding }) { copy("\(found.title): \(found.verdict). \(found.summary) (\(found.window))") }
        default:
            if let group { return copy(group) }
            guard let flow = connection.flatMap({ tracker.connection($0)?.flow ?? subject?.flow }) else {
                return say("Select something to copy first.", Palette.amber)
            }
            copy(flow.endpoint)
        }
    }

    private func open(_ row: Row) {
        switch row {
        case .connection(let id): connection = id; group = nil; show(.details)
        case .group(let app): fold(app)
        case .process(let name):
            closePanel()
            setFilter("process:\(Alert.quoted(name.lowercased()))")
            show(.overview)
        case .own: editRule()
        case .measured(let app):
            setFilter(Self.measuring(app))
            showsHistory = true
            show(.overview)
        case .listener: explain()
        case .rule, .interface: break
        case .share(let item): open(.process(item.name))
        case .finding: explainFinding()
        case .evidence(let item):
            guard !item.filter.isEmpty else { return explainFinding() }
            setFilter(item.filter)
            // What failed has usually ended.
            if !tracker.connections.values.contains(where: filter.matches) { showsHistory = true }
            show(.overview)
        }
    }

    // MARK: - Keyboard

    func press(_ key: Key) {
        isDirty = true
        switch mode {
        case .filter: editFilter(key)
        case .command: editCommand(key)
        case .away where key == .character("e") && awayReport?.alerts.isEmpty == false: explain(awayReport!.alerts.last!)
        case .help, .away: mode = .normal
        case .route: if key == .character("c") { copyRoute() } else { closePanel() }
        case .explain: if key == .character("c") { copyExplanation() } else if key == .enter, explained?.filter.isEmpty == false { showExplained() } else { closePanel() }
        case .choose(_, _, let choices):
            if case .character(let c) = key, let n = c.wholeNumberValue, choices.indices.contains(n - 1) {
                choose(n - 1)
            } else if key == .escape {
                mode = .normal
            }
        case .normal: navigate(key)
        }
    }

    private func navigate(_ key: Key) {
        let row = selectedRow
        switch key {
        case .up where tab == .settings, .character("k") where tab == .settings: moveSection(-1)
        case .down where tab == .settings, .character("j") where tab == .settings: moveSection(1)
        case .up, .character("k"): select((row ?? rows.count) - 1)
        case .down, .character("j"): select((row ?? -1) + 1)
        case .left where tab == .graphs: chooseBar(-1)
        case .right where tab == .graphs: chooseBar(1)
        case .left: if let app = foldable { fold(app, open: false) }
        case .right: if let app = foldable { fold(app, open: true) }
        case .pageUp: select((row ?? 0) - visibleRows)
        case .pageDown: select((row ?? 0) + visibleRows)
        case .home: select(0)
        case .end: select(rows.count - 1)
        case .enter: if let row { open(rows[row]) }
        case .tab: show(Tab(rawValue: tab.rawValue % Tab.allCases.count + 1)!)
        case .backTab: show(Tab(rawValue: (tab.rawValue + Tab.allCases.count - 2) % Tab.allCases.count + 1)!)
        case .escape:
            if tab == .graphs, chosenSteps != nil || focus != nil { chosenSteps = nil; focus = nil }
            else if tab != .overview { show(.overview) } else if !filterText.isEmpty { setFilter("") } else { connection = nil; group = nil }
        case .backspace: deleteRule()
        case .character(let c):
            if let n = c.wholeNumberValue, let tab = Tab(rawValue: n == 0 ? 10 : n) { return show(tab) }
            command(c)
        }
    }

    private func command(_ c: Character) {
        switch c {
        case "y": decide(.allow, remember: false)
        case "Y": decide(.allow, remember: true)
        case ",": show(.settings)
        case "n" where (tab == .rules || tab == .privacy) && held == nil: newRule()
        case "w" where tab == .privacy: privacyDays = Self.privacyPeriods[(Self.privacyPeriods.firstIndex(of: privacyDays)! + 1) % Self.privacyPeriods.count]
        case "u" where tab == .rules: putBack()
        case "n": decide(.block, remember: false)
        case "N": decide(.block, remember: true)
        case "/": startFilter()
        case ":": mode = .command; input = ""; recallIndex = nil
        case "?", "h": mode = .help
        case "b": chooseRule()
        case "f": chooseWatch()
        case "e": explain()
        case "a": show(.overview); group(by: grouping)
        case "A":
            show(.overview)
            let all = groupings
            group(by: isGrouped ? all[(all.firstIndex(of: grouping)! + 1) % all.count] : grouping)
        case "v": if tab == .overview || tab == .details { trace() }
        case "t": toggleHistory()
        case "c": copySelection()
        case "i": showsAddresses.toggle()
        case "x": clear()
        case "w" where tab == .health:
            let windows = ConnectionTracker.windows
            window = windows[(windows.firstIndex(of: window)! + 1) % windows.count]
        case "w" where tab == .graphs: look(at: (timeline + 1) % Span.all.count)
        case " " where tab == .health: if let evidence { toggleFinding(of: evidence) } else if let finding { toggleFinding(finding) }
        case "d" where tab == .activity: direction = direction == .down ? .up : .down
        case "s" where tab == .activity:
            let columns = ActivityColumn.allCases.filter { isSimulated || $0 != .blocked }
            sortActivity(by: columns[(columns.firstIndex(of: activitySort)! + 1) % columns.count])
        case "r" where tab == .activity: activityDescending.toggle()
        case " " where tab == .overview: if let app = foldable { fold(app) }
        case "s":
            let keys = SortKey.allCases
            sort(by: keys[(keys.firstIndex(of: sortKey)! + 1) % keys.count])
        case "r": sortDescending.toggle()
        case "p": togglePause()
        case "z": hideNames(!hidesNames)
        case "d" where tab == .rules: deleteRule()
        case " " where tab == .rules && own != nil: switchRule()
        case " " where tab == .rules:
            if let rule, let current = rules.all.first(where: { $0.target == rule }) {
                apply(.set(rule, current.action == .block ? .allow : .block))
            }
        default: break
        }
    }

    /// Counts from now on. Open connections, rules and settings stay.
    private func clear() {
        snapshot = nil
        archive?.saveAndRestart(live)
        live.clear()
        cards.clear()
        historyCache = HistoryCache()
        events.removeAll()
        say("Statistics cleared.")
    }

    private func toggleFinding(of item: Finding.Evidence) {
        guard let finding = findings(window: window).first(where: { $0.evidence.contains(item) }) else { return }
        toggleFinding(finding.title)
    }

    private func toggleFinding(_ title: String) {
        if unfolded.remove(title) == nil { unfolded.insert(title) }
    }

    /// What the tracker finds, and the interfaces.
    func findings(window: Double = 300) -> [Finding] {
        trackerFindings(window: window) + (isSimulated ? [] : [interfaces.finding] + (protection.map { [$0.finding] } ?? [])) + (Alert.finding(alerts, time: Self.clock).map { [$0] } ?? [])
    }

    /// In hours and minutes, with the day when it was not today.
    static func clock(_ date: Double) -> String {
        let when = Date(timeIntervalSince1970: date)
        if Calendar.current.isDateInToday(when) { return when.formatted(.dateTime.hour().minute()) }
        return when.formatted(when.timeIntervalSinceNow > -6 * 86400 ? .dateTime.weekday(.abbreviated).hour().minute() : .dateTime.day().month(.abbreviated).hour().minute())
    }

    private func sortActivity(by column: ActivityColumn) {
        if column == activitySort { activityDescending.toggle() } else {
            activitySort = column
            activityDescending = column != .name
        }
    }

    private func startFilter() {
        show(.overview)
        mode = .filter
        input = filterText
        knownValues = [:]
        (suggestions, suggested) = ([], nil)
    }

    private func suggest() {
        suggested = nil
        suggestions = input.count >= Self.maxInput ? [] : ConnectionFilter.suggestions(for: input) { field in
            if let known = knownValues[field] { return known }
            let known = tracker.known(field)
            knownValues[field] = known
            return known
        }
    }

    private func accept(_ index: Int) {
        guard suggestions.indices.contains(index), suggestions[index].text.count <= Self.maxInput else { return }
        mode = .filter
        input = suggestions[index].text
        setFilter(input)
        suggest()
    }

    // MARK: - Names

    /// Everything that has been chosen by name is let go of, as the names are others now.
    func hideNames(_ hides: Bool) {
        guard hides != hidesNames else { return }
        closePanel()
        hidesNames = hides
        (covered, shownPast) = (nil, nil)
        trackerRevision &+= 1
        filterText = ""
        filter = ConnectionFilter()
        input = ""
        (suggestions, suggested, knownValues) = ([], nil, [:])
        pastCommands.removeAll()
        recallIndex = nil
        subject = nil
        (group, process, measured, focus, evidence, finding) = (nil, nil, nil, nil, nil, nil)
        expanded.removeAll()
        groupNames.removeAll()
        historyCache = HistoryCache()
        // Made from names as well.
        measuring = nil
        graphed = Graphed()
        hits.removeAll()
        barAreas.removeAll()
        programs.removeAll()
        say(hides ? "Privacy mode on" : "Privacy mode off", hides ? Palette.amber : Palette.secondary)
        onHidesNames?(hides)
    }

    /// For what would not work with made-up names, or would give away the real ones.
    private func mayName() -> Bool {
        if hidesNames { say("Not in privacy mode", Palette.amber) }
        return !hidesNames
    }

    private func togglePause() { snapshot = snapshot == nil ? live : nil }

    private func editFilter(_ key: Key) {
        switch key {
        case .tab: accept(suggested ?? 0)
        case .enter where suggested != nil: accept(suggested!)
        case .down where !suggestions.isEmpty: suggested = min((suggested ?? -1) + 1, suggestions.count - 1)
        case .up where suggested != nil: suggested = suggested == 0 ? nil : suggested! - 1
        case .enter: mode = .normal; if connection == nil { select(0) }
        case .escape: mode = .normal; setFilter("")
        case .up, .down: mode = .normal; navigate(key)
        default: if edit(key) { setFilter(input); suggest() }
        }
    }

    private func editCommand(_ key: Key) {
        switch key {
        case .escape: mode = .normal
        case .up, .down:
            guard !pastCommands.isEmpty else { return }
            let next = (recallIndex ?? pastCommands.count) + (key == .up ? -1 : 1)
            recallIndex = min(max(next, 0), pastCommands.count)
            input = recallIndex! < pastCommands.count ? pastCommands[recallIndex!] : ""
        case .enter:
            mode = .normal
            guard input.contains(where: { $0 != " " }) else { return }
            pastCommands.append(input)
            run(input)
        default: _ = edit(key)
        }
    }

    private func edit(_ key: Key) -> Bool {
        switch key {
        case .character(let c) where c >= " " && c <= "~" && input.count < Self.maxInput: input.append(c)
        case .backspace: _ = input.popLast()
        default: return false
        }
        return true
    }

    // MARK: - Mouse

    func move(to point: SIMD2<Float>?) {
        let before = pointed
        pointer = point
        // Most movement changes nothing on screen.
        if pointed != before { isDirty = true }
    }

    /// The button is still held down. Chooses everything between where it went down and here.
    func drag(to point: SIMD2<Float>) {
        move(to: point)
        guard let dragged, tab == .graphs, graphed.stretches.indices.contains(dragged.bar) else { return }
        let here = bar(at: point.x, in: dragged.area)
        guard here != dragged.bar || chosenSteps != nil else { return }
        let new = graphed.stretches[min(here, dragged.bar)].lowerBound..<graphed.stretches[max(here, dragged.bar)].upperBound
        if new != chosenSteps { chosenSteps = new; isDirty = true }
    }
    func release() { dragged = nil }

    /// The bar under the pointer, in any of the graphs.
    func bar(at point: SIMD2<Float>) -> Int? {
        guard tab == .graphs, case .normal = mode, !graphed.stretches.isEmpty else { return nil }
        return barAreas.first { $0.contains(point) }.map { bar(at: point.x, in: $0) }
    }
    /// Beside the graph, the one nearest.
    private func bar(at x: Float, in area: Rect) -> Int { min(max(Int((x - area.x) / area.w * Float(graphed.stretches.count)), 0), graphed.stretches.count - 1) }

    /// What can be clicked under the pointer.
    private var pointed: Rect? { pointer.flatMap { p in hits.last { $0.rect.contains(p) }?.rect } }

    /// Returns false when there is nothing to click there.
    @discardableResult
    func click(_ point: SIMD2<Float>) -> Bool {
        move(to: point)
        isDirty = true
        guard let hit = hit(at: pointer) else {
            if case .filter = mode { mode = .normal }
            return false
        }
        // Clicking elsewhere finishes the filter, as in any text field.
        if case .filter = mode { mode = .normal }
        switch hit {
        case .tab(let tab): show(tab)
        case .connection(let id):
            // The second click on a row opens it.
            if connection == id, tab == .overview { open(.connection(id)) } else { connection = id; group = nil; followSelection = true }
        case .group(let app): if group == app { fold(app) } else { group = app; connection = nil; followSelection = true }
        case .groupBy(let new): group(by: new)
        case .traceRoute: trace()
        case .copyRoute: copyRoute()
        case .explain: explain()
        case .copyExplanation: copyExplanation()
        case .showExplained: showExplained()
        case .alert(let alert): explain(alert)
        case .period(let days): privacyDays = days
        case .toggleHistory: toggleHistory()
        case .copy(let text): copy(text)
        case .direction(let new): direction = new
        case .activitySort(let column): sortActivity(by: column)
        case .listener(let id): listener = id; followSelection = true
        case .interface(let name): interface = name; followSelection = true
        case .evidence(let item): if evidence == item { open(.evidence(item)) } else { evidence = item; finding = nil; followSelection = true }
        case .finding(let title): if finding == title { open(.finding(title)) } else { finding = title; evidence = nil; followSelection = true }
        case .unfold(let title): toggleFinding(title)
        case .section(let next): section = next
        case .savedHistory: onSavedHistory?()
        case .stopRecording: recorder.stop()
        case .readPackets: readNames()
        case .installHelper: installHelper()
        case .removeHelper: removeHelper()
        case .timeline(let index): look(at: index)
        case .bar(let index):
            guard graphed.stretches.indices.contains(index) else { break }
            dragged = pointer.flatMap { p in barAreas.first { $0.contains(p) } }.map { (index, $0) }
            // A second click on the only one that is chosen shows everything again.
            chosenSteps = chosenSteps == graphed.stretches[index] ? nil : graphed.stretches[index]
        case .focus(let item): focus = focus == item ? nil : item
        case .window(let seconds): window = seconds
        case .toggleAddresses: showsAddresses.toggle()
        case .process(let name): if process == name { open(.process(name)) } else { process = name }
        case .filterProcess(let name): open(.process(name))
        case .rule(let target): rule = target; own = nil
        case .own(let id): if own == id { editRule() } else { own = id; rule = nil }
        case .newRule: newRule()
        case .measured(let app): if measured == app { open(.measured(app)) } else { measured = app; followSelection = true }
        case .editRule: editRule()
        case .switchRule: switchRule()
        case .deleteRule: deleteRule()
        case .sort(let key): sort(by: key)
        case .hold(let action, let remember): decide(action, remember: remember)
        case .choice(let index): choose(index)
        case .chooseRule: chooseRule()
        case .showAbsence: showAbsence()
        case .dismissAbsence: tellsOfAbsence = false
        case .dismiss: closePanel()
        case .filterField: startFilter()
        case .clearFilter: setFilter("")
        case .suggestion(let index): accept(index)
        case .hideNames: hideNames(!hidesNames)
        case .pause: togglePause()
        }
        return true
    }

    private func hit(at p: SIMD2<Float>?) -> Hit? {
        p.flatMap { p in hits.last { $0.rect.contains(p) }?.hit }
    }

    // MARK: - Rules

    private func decide(_ action: RuleAction, remember: Bool) {
        // A short grace period keeps a key already on its way from answering by accident.
        guard held != nil, live.clock - heldSince > 0.6 else { return }
        receive(simulator?.decide(action, remember: remember) ?? [], quiet: false)
        isDirty = true
    }

    private static let cannotBlock = "Mother can only watch real traffic so far. Blocking needs the network filter."

    /// Offers the changes that make sense for what is selected, narrowest first.
    private func chooseRule() {
        guard isSimulated else { return say(Self.cannotBlock, Palette.amber) }
        guard mayName() else { return }
        if tab == .activity, let process { return chooseRule(forApp: process) }
        if let group {
            switch grouping {
            case .app: return chooseRule(forApp: group)
            case .domain where group.contains("."): return chooseRule(forDomain: group)
            default: return say("Rules are for apps and domains. Open the line and select a connection.", Palette.amber)
            }
        }
        guard let id = connection, let flow = tracker.connection(id)?.flow ?? (subject?.id == id ? subject?.flow : nil) else {
            return say("Select a connection first.", Palette.amber)
        }
        if flow.id == held?.id { return say("Answer the question above first.", Palette.amber) }
        let app = flow.app, host = flow.destination
        var choices: [RuleChoice] = []
        let match = rules.match(app: app, destination: host)
        if let match { choices.append(removal(of: match.target, match.action)) }
        if match?.action == .block {
            // Pointless when the rule is already this narrow: removing it does the same.
            let exact = RuleTarget(app: app, host: host)
            if match?.target != exact {
                choices.append(.init(title: "Make an exception", detail: "Allow \(app) → \(host)", change: .set(exact, .allow)))
            }
        } else {
            let wide = RuleStore.isAddress(host) ? host : TargetResolver.baseDomain(host)
            choices.append(.init(title: "Block for this app", detail: "\(app) → \(host)",
                                 change: .set(RuleTarget(app: app, host: host), .block)))
            choices.append(.init(title: "Block for all apps", detail: RuleStore.isAddress(host) ? host : "\(wide) and everything under it",
                                 change: .set(RuleTarget(host: wide), .block)))
            choices.append(blocking(app))
        }
        mode = .choose(app: app, host: host, choices)
    }

    /// Offers to tell about what is selected, or to stop doing so.
    private func chooseWatch() {
        guard mayName() else { return }
        var app: String?, host: String?
        if tab == .activity { app = process } else if tab == .graphs {
            if focus?.part == .app { app = focus?.name } else if focus?.part == .place { host = focus?.name }
        } else if let group {
            if grouping == .app { app = group } else if grouping == .domain { host = group }
        } else if let flow = connection.flatMap({ tracker.connection($0)?.flow ?? (subject?.id == $0 ? subject?.flow : nil) }) {
            app = flow.app
            host = flow.host.map(TargetResolver.baseDomain) ?? flow.ip
        }
        // Such as Local network, which is no name to look for.
        if let name = host, !name.contains("."), !name.contains(":") { host = nil }
        guard app != nil || host != nil else { return say("Select an app or a site first.", Palette.amber) }
        var choices: [RuleChoice] = []
        func offer(_ item: Watched, _ title: String, _ detail: String) {
            if let old = watchlist.all.first(where: item.isSame) {
                choices.append(.init(title: "Stop telling me", detail: detail, change: .unwatch(old)))
            } else { choices.append(.init(title: title, detail: detail, change: .watch(item))) }
        }
        let byApp = app.map { "process:\(Alert.quoted($0.lowercased()))" }, byHost = host.map { "host:\(Alert.quoted($0))" }
        if let host, let byHost {
            offer(Watched(name: host, filter: byHost), "Tell me", "When any app contacts \(host)")
            if let app, let byApp { offer(Watched(name: "\(app) to \(host)", filter: "\(byApp) \(byHost)"), "Tell me", "When \(app) contacts \(host)") }
        }
        if let app, let byApp {
            offer(Watched(name: app, filter: byApp, event: .sent, limit: 1_000_000_000), "Tell me", "When \(app) has sent more than 1 GB in a day")
            offer(Watched(name: app, filter: byApp, event: .received, limit: 10_000_000_000), "Tell me", "When \(app) has received more than 10 GB in a day")
        }
        mode = .choose(app: app ?? host!, host: app == nil ? "" : host ?? "", choices)
    }

    private func chooseRule(forApp app: String) {
        let rule = rules.all.first { $0.target == RuleTarget(app: app) }
        var choices = rule.map { [removal(of: $0.target, $0.action)] } ?? []
        if rule?.action != .block { choices.append(blocking(app)) }
        mode = .choose(app: app, host: nil, choices)
    }

    private func chooseRule(forDomain domain: String) {
        let target = RuleTarget(host: domain), rule = rules.all.first { $0.target == target }
        var choices = rule.map { [removal(of: $0.target, $0.action)] } ?? []
        if rule?.action != .block { choices.append(.init(title: "Block for all apps", detail: "\(domain) and everything under it", change: .set(target, .block))) }
        mode = .choose(app: domain, host: nil, choices)
    }

    private func blocking(_ app: String) -> RuleChoice {
        .init(title: "Block the whole app", detail: "Everything from \(app)", change: .set(RuleTarget(app: app), .block))
    }

    private func removal(of target: RuleTarget, _ action: RuleAction) -> RuleChoice {
        .init(title: "Remove the rule", detail: "\(action == .block ? "Block" : "Allow") \(describe(target))", change: .remove(target))
    }

    private func choose(_ index: Int) {
        guard case .choose(_, _, let choices) = mode, choices.indices.contains(index) else { return }
        mode = .normal
        apply(choices[index].change)
    }

    private func deleteRule() {
        guard tab == .rules, mayName() else { return }
        let index = selectedRow ?? 0
        if let item = ownRule {
            unwatch(item.id)
            removed = item
            trials[item.id] = nil
            own = nil
            say("Removed \(item.name). Press u to put it back.")
        } else if let rule {
            apply(.remove(rule))
            self.rule = nil
        } else { return }
        rows = ruleRows
        select(index)
    }

    /// The user's own, and then those that block simulated traffic.
    var ruleRows: [Row] { watchlist.all.map { .own($0.id) } + rules.all.map { .rule($0.target) } }
    var ownRule: Watched? { own.flatMap { id in watchlist.all.first { $0.id == id } } }

    private func putBack() {
        guard mayName() else { return }
        guard let item = removed, watch(item) else { return }
        removed = nil
        own = item.id; rule = nil
    }

    /// Beginning with what is selected, if anything is.
    private func newRule() { guard mayName() else { return }; onEditRule?(tab == .privacy ? measured.map { Watched(name: "What \($0) tells others", filter: Self.measuring($0), action: .block) } : nil) }

    private func editRule() { guard mayName() else { return }; if let item = ownRule { onEditRule?(item) } }

    private func switchRule() {
        guard mayName() else { return }
        guard var item = ownRule else { return }
        item.isOn.toggle()
        watch(item)
    }

    /// From the form. Says why not, when it cannot be saved.
    func save(_ item: Watched) -> String? {
        guard watch(item) else { return watchlist.all.count >= Watchlist.most ? "There are \(Watchlist.most) rules, which is the most." : "There is a rule that does the same already." }
        own = item.id; rule = nil
        show(.rules)
        return nil
    }

    /// Tries all of them again when one is new, and now and then.
    private func tryRules(_ dt: Double) {
        sinceTrials += dt
        guard tab == .rules, trying == nil, sinceTrials >= 300 || watchlist.all.contains(where: { !(trials[$0.id]?.item.isSame(as: $0) ?? false) }) else { return }
        sinceTrials = 0
        let items = watchlist.all
        let generation = historyGeneration
        trying = Task { [weak self] in
            let new = await self?.trials(of: items)
            guard !Task.isCancelled, let self, self.historyGeneration == generation else { return }
            trying = nil
            for trial in new ?? [] { trials[trial.item.id] = trial }
            isDirty = true
        }
    }

    private func apply(_ change: RuleChoice.Change) {
        switch change {
        case .set(let target, let action):
            say("\(action == .block ? "Blocking" : "Allowing") \(describe(target))", action == .block ? Palette.red : Palette.green)
            receive(simulator?.apply([target], action) ?? [], quiet: false)
            // A narrower rule may still decide, and then this one has no effect where the user is looking.
            if let flow = connection.flatMap({ live.connections[$0]?.flow }), target.host != nil || target.app == flow.app.lowercased(),
               let match = rules.match(app: flow.app, destination: flow.destination),
               match.target != target, match.action != action, Self.covers(target, flow) {
                say("Saved, but the narrower rule for \(describe(match.target)) decides here.", Palette.amber)
            }
        case .watch(let item):
            if watch(item) { say("Mother will tell you. It is under Rules, where you can change it.") } else { say("There is no room for more. Take some away under Rules.", Palette.amber) }
        case .unwatch(let item):
            unwatch(item.id)
            say("Mother will not tell you about that any more.")
        case .remove(let target):
            simulator?.removeRule(target)
            say("Removed the rule for \(describe(target))")
        }
        isDirty = true
    }

    private static func covers(_ target: RuleTarget, _ flow: Flow) -> Bool {
        var only = RuleStore()
        only.set(target, .block)
        return only.action(app: flow.app, destination: flow.destination) != nil
    }

    func describe(_ target: RuleTarget) -> String {
        "\(name(of: target)) → \(target.host ?? "everything")"
    }

    /// Rules store names in lower case. This gives back the app's own spelling.
    func name(of target: RuleTarget) -> String {
        guard let app = target.app else { return "all apps" }
        return simulator?.appNames.first { $0.lowercased() == app } ?? app
    }

    // MARK: - Commands

    func run(_ line: String) {
        guard let command = Command.parse(line) else { return say("Unknown command. Press ? for help.", Palette.amber) }
        switch command {
        case .rule, .ask:
            guard simulator != nil else { return say(Self.cannotBlock, Palette.amber) }
            guard mayName() else { return }
            runSimulated(command)
        case .filter(let text):
            setFilter(text)
            show(.overview)
        case .theme(let name):
            guard let theme = Theme(called: name) else { return say("The themes are default, mu-th-ur and matrix.", Palette.amber) }
            onTheme?(theme)
        case .help:
            mode = .help
        }
    }

    /// After the theme has changed. What has been given a colour already gets the one that means the same now.
    func themeChanged(from old: Theme.Colors, fonts: [FontMetrics]) {
        canvas = Canvas(fonts: fonts)
        func now(_ color: SIMD3<Float>) -> SIMD3<Float> { old.all.firstIndex(of: color).map { Palette.colors.all[$0] } ?? color }
        for i in events.indices { events[i].color = now(events[i].color) }
        if let m = message { message = (m.text, now(m.color), m.until) }
        isDirty = true
    }

    private func runSimulated(_ command: Command) {
        switch command {
        case .rule(let action, let text):
            let targets = TargetResolver.resolve(text, apps: simulator?.appNames ?? [], hosts: simulator?.knownHosts ?? [])
            guard !targets.isEmpty else { return say("No app or domain matches \(text).", Palette.amber) }
            targets.forEach { apply(.set($0, action)) }
        case .ask:
            let events = simulator?.askNow() ?? []
            if events.isEmpty { say("Nothing more to ask about.", Palette.amber) }
            heldSince = live.clock
            receive(events, quiet: false)
        default: break
        }
    }
}
