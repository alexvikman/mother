import Foundation

/// A rule of the user's own: which connections it is about, how much it takes, and what Mother should do then.
public struct Watched: Sendable, Equatable, Hashable, Codable, Identifiable {
    /// When it happens at all, or when there are more than `limit` bytes or connections in a day or an hour.
    public enum Event: String, Sendable, Codable, CaseIterable { case contact, sent, received, used, connections
        public var isAmount: Bool { [.sent, .received, .used].contains(self) }
    }
    /// Mother cannot block real traffic yet, so until then a rule that blocks only counts what it would have stopped.
    public enum Action: String, Sendable, Codable, CaseIterable { case tell, block }
    public enum Period: String, Sendable, Codable, CaseIterable { case day, hour }

    public let id: UUID
    /// For people, such as Dropbox.
    public let name: String
    /// Which connections it is about.
    public let filter: String
    public let event: Event, limit: Double, period: Period, action: Action
    public var isOn: Bool

    public init(id: UUID = UUID(), name: String = "", filter: String, event: Event = .contact, limit: Double = 0, period: Period = .day, action: Action = .tell, isOn: Bool = true) {
        self.id = id; self.filter = filter; self.action = action; self.isOn = isOn
        // Something is either blocked or not, however much there has been of it.
        self.event = action == .block ? .contact : event
        self.limit = self.event == .contact ? 0 : limit
        self.period = self.event == .contact ? .day : period
        self.name = Alert.tidy(name.isEmpty ? filter : name, 80)
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        // What came later is missing in what was kept by older versions.
        self.init(id: try c.decode(UUID.self, forKey: .id), name: try c.decode(String.self, forKey: .name), filter: try c.decode(String.self, forKey: .filter), event: try c.decode(Event.self, forKey: .event),
                  limit: try c.decode(Double.self, forKey: .limit), period: try c.decodeIfPresent(Period.self, forKey: .period) ?? .day, action: try c.decodeIfPresent(Action.self, forKey: .action) ?? .tell,
                  isOn: try c.decodeIfPresent(Bool.self, forKey: .isOn) ?? true)
    }

    /// Whether they do the same, whatever they are called.
    public func isSame(as other: Watched) -> Bool { (filter, event, limit, period, action) == (other.filter, other.event, other.limit, other.period, other.action) }

    public static func size(_ bytes: Double) -> String { bytes >= 1_000_000_000 ? "\((bytes / 1_000_000_000).formatted(.number.locale(Locale(identifier: "en")))) GB" : "\((bytes / 1_000_000).formatted(.number.precision(.fractionLength(0...1)).locale(Locale(identifier: "en")))) MB" }

    /// What it takes, such as: “dropbox” has sent more than 1 GB in a day. Goes on from "when". Made from what the rule does, and never from its name.
    public var condition: String {
        let filter = ConnectionFilter(filter)
        guard event != .contact else {
            if let (app, site) = Self.plain(filter) { return site.map { "\(app ?? "any app") contacts \($0)" } ?? "\(app!) uses the network" }
            return filter.words
        }
        let size = event == .connections ? "\(Int(limit)) connections" : Self.size(limit), time = period == .day ? "in a day" : "within an hour"
        let verb = event == .sent ? "sent" : event == .received ? "received" : event == .connections ? "made" : "used"
        guard let (app, site) = Self.plain(filter) else { return (event == .connections ? "there have been more than \(size)" : "more than \(size) has been \(verb)") + " \(time), counting connections where \(filter.words)" }
        let to = site.map { (event == .received ? " from " : event == .used ? " with " : " to ") + $0 } ?? ""
        return "\(app.map { "\($0) has" } ?? "all apps together have") \(verb) more than \(size)\(to) \(time)"
    }

    /// The names, when it is only about an app, a site or both.
    private static func plain(_ filter: ConnectionFilter) -> (app: String?, site: String?)? {
        guard let groups = filter.groups, groups.count == 1, groups[0].allSatisfy({ !$0.isNot && $0.values.count == 1 }) else { return nil }
        let apps = groups[0].filter { $0.field == .process }, sites = groups[0].filter { $0.field == .host && !$0.values[0].contains("/") }
        guard apps.count + sites.count == groups[0].count, apps.count <= 1, sites.count <= 1 else { return nil }
        func quoted(_ clause: ConnectionFilter.Clause) -> String { "“\(Alert.tidy(clause.values[0], 120))”" }
        return (apps.first.map(quoted), sites.first.map(quoted))
    }
}

/// Counts what has happened within the last hour, a minute at a time.
struct LastHour: Sendable {
    private var minutes: [(minute: Int, amount: Double)] = []
    private var sum = 0.0
    /// What is left of it later on, also when nothing has been added.
    func sum(at date: Double) -> Double { let minute = Int(date / 60); return minutes.reduce(0) { $1.minute > minute - 60 ? $0 + $1.amount : $0 } }
    /// What there is after this.
    mutating func add(_ amount: Double, at date: Double) -> Double {
        let minute = Int(date / 60)
        while let first = minutes.first, first.minute <= minute - 60 { sum -= first.amount; minutes.removeFirst() }
        if minutes.last?.minute == minute { minutes[minutes.count - 1].amount += amount } else { minutes.append((minute, amount)) }
        sum = minutes.count == 1 ? minutes[0].amount : sum + amount
        return sum
    }
}

/// Follows the user's rules. Each is only told about once a day, for each app that does it.
public struct Watchlist: Sendable {
    public static let most = 50
    /// One that this version cannot read is left out, and not all of them with it.
    private struct Maybe: Codable { let item: Watched?
        init(_ item: Watched) { self.item = item }
        init(from decoder: Decoder) throws { item = try? Watched(from: decoder) }
        func encode(to encoder: Encoder) throws { try item?.encode(to: encoder) }
    }
    private struct Saved: Codable { var all: [Maybe], day: String, used: [UUID: Double], told: Set<String>, hits: [UUID: Int]? }
    public private(set) var all: [Watched] = []
    private var day = "", used: [UUID: Double] = [:], told: Set<String> = [], hits: [UUID: Int] = [:]
    private var hours: [UUID: LastHour] = [:]
    private var filters: [UUID: ConnectionFilter] = [:]
    /// Which rules each open connection belongs to, so that it only has to be found out once, and is only counted once.
    private var fitting: [UInt64: [Watched]] = [:]
    /// Whether something has changed since it was last kept.
    public private(set) var isUnsaved = false
    /// Whether open connections have to be looked at again now and then, as they can come to match later.
    public private(set) var canChange = false

    public init() {}
    public var isEmpty: Bool { all.isEmpty }
    /// How much there has been today, or within the last hour for a rule that looks at that. In bytes or connections.
    public func used(_ item: Watched, day: String, date: Double) -> Double { item.period == .hour ? hours[item.id]?.sum(at: date) ?? 0 : day == self.day ? used[item.id] ?? 0 : 0 }
    /// How many connections it has been about today.
    public func hits(_ item: Watched, day: String) -> Int { day == self.day ? hits[item.id] ?? 0 : 0 }
    /// Why a filter does not work.
    public func issue(_ item: Watched) -> String? { filters[item.id]?.issue }

    private mutating func learn() {
        filters = Dictionary(uniqueKeysWithValues: all.map { ($0.id, filters[$0.id] ?? ConnectionFilter($0.filter)) })
        canChange = all.contains { $0.isOn && filters[$0.id]!.canChange }
    }

    /// Takes the place of the one with the same id, if there is one. False when there are too many, or one that does the same already.
    /// Show it the open connections afterwards.
    public mutating func add(_ item: Watched) -> Bool {
        let place = all.firstIndex { $0.id == item.id }
        guard !all.contains(where: { $0.id != item.id && $0.isSame(as: item) }) else { return false }
        if let place {
            if !all[place].isSame(as: item) { forget(item.id) }
            all[place] = item
            for key in fitting.keys { if let i = fitting[key]!.firstIndex(where: { $0.id == item.id }) { if item.isOn { fitting[key]![i] = item } else { fitting[key]!.remove(at: i) } } }
        } else {
            guard all.count < Self.most else { return false }
            all.append(item)
        }
        learn()
        isUnsaved = true
        return true
    }

    private mutating func forget(_ id: UUID) {
        filters[id] = nil; used[id] = nil; hits[id] = nil; hours[id] = nil
        told = told.filter { !$0.hasPrefix(id.uuidString) }
        for key in fitting.keys { fitting[key]!.removeAll { $0.id == id } }
    }

    public mutating func remove(_ id: UUID) {
        all.removeAll { $0.id == id }
        forget(id)
        learn()
        isUnsaved = true
    }

    // MARK: - Keeping

    /// For the next time. Names apps and sites, so it has to be kept as safe as the history.
    public mutating func takeText() -> String? {
        isUnsaved = false
        return (try? JSONEncoder().encode(Saved(all: all.map(Maybe.init), day: day, used: used, told: told, hits: hits))).map { String(decoding: $0, as: UTF8.self) }
    }

    /// Adds what was kept. What the user has had time to add before that stays.
    public mutating func restore(_ text: String) {
        guard let old = try? JSONDecoder().decode(Saved.self, from: Data(text.utf8)) else { return }
        let before = old.all.compactMap(\.item), new = all
        all = Array((before + new.filter { item in !before.contains { $0.id == item.id } }).prefix(Self.most))
        if day.isEmpty || day == old.day {
            day = old.day
            told.formUnion(old.told)
            used.merge(old.used, uniquingKeysWith: +)
            hits.merge(old.hits ?? [:], uniquingKeysWith: +)
        }
        learn()
    }

    /// Keeps what the user wants to know, but not what has happened.
    public mutating func forget() { used = [:]; told = []; hits = [:]; hours = [:]; isUnsaved = !isEmpty }

    // MARK: - Following

    private mutating func turn(_ day: String) {
        guard day != self.day else { return }
        self.day = day; used = [:]; told = []; hits = [:]
        isUnsaved = true
    }

    private func fits(_ item: Watched, _ c: Connection) -> Bool { item.isOn && filters[item.id].map { !$0.isEmpty && $0.matches(c) } ?? false }

    /// Whether the user wants to know when it happens. For marking it in lists.
    public func isFavourite(_ c: Connection) -> Bool {
        c.status == .live ? fitting[c.id]?.contains { $0.event == .contact && $0.action == .tell } ?? false : all.contains { $0.event == .contact && $0.action == .tell && fits($0, c) }
    }

    /// A connection that is new, or that more is known about. Show it all that are open after adding or removing something, and now and then if they can change.
    public mutating func see(_ c: Connection, day: String, date: Double) -> [Alert] {
        guard !isEmpty else { fitting.removeAll(); return [] }
        guard c.status == .live else { return [] }
        turn(day)
        let before = fitting[c.id] ?? [], now = all.filter { fits($0, c) }
        fitting[c.id] = now.isEmpty ? nil : now
        return now.compactMap { item in
            if !before.contains(where: { $0.id == item.id }) {
                hits[item.id, default: 0] += 1
                isUnsaved = true
                // Only those that are opened while someone is looking, or they would count again each time Mother starts.
                if item.event == .connections, c.isNew { return count(1, for: item, date) }
            }
            guard item.event == .contact, item.action == .tell, told.count < 5000, told.insert("\(item.id.uuidString) \(c.flow.app)").inserted else { return nil }
            isUnsaved = true
            return .wanted(item, c.flow, date: date)
        }
    }

    private mutating func count(_ amount: Double, for item: Watched, _ date: Double) -> Alert? {
        isUnsaved = true
        let now: Double
        if item.period == .hour { now = hours[item.id, default: LastHour()].add(amount, at: date) } else { used[item.id, default: 0] += amount; now = used[item.id]! }
        guard now > item.limit, told.insert(item.id.uuidString).inserted else { return nil }
        return .reached(item, date: date)
    }

    public mutating func count(_ id: UInt64, _ used: Usage, day: String, date: Double) -> [Alert] {
        guard used.sum > 0, let items = fitting[id] else { return [] }
        turn(day)
        return items.compactMap { item in
            guard item.event.isAmount else { return nil }
            return count(item.event == .sent ? used.up : item.event == .received ? used.down : used.sum, for: item, date)
        }
    }

    public mutating func end(_ id: UInt64) { fitting[id] = nil }
}

/// What a rule would have done with what has been saved.
public struct RuleTrial: Sendable {
    public struct App: Sendable {
        public let name: String
        init(name: String) { self.name = name }
        /// Of its connections, how many the rule is about, and how many there are in all.
        public var matched = 0, total = 0
        public var used = Usage(), last = 0.0
        /// Where those went, and how many times.
        public var places: [String: Int] = [:]
    }
    public let item: Watched
    private let filter: ConnectionFilter
    private var byApp: [String: App] = [:]
    /// For amounts: when, and how much.
    private var amounts: [(date: Double, amount: Double)] = []
    private var told: Set<String> = []
    public private(set) var matched = 0, total = 0, since = Double.infinity
    /// How many of those that went to the internet had no name, so that a rule about sites cannot find them.
    public private(set) var nameless = 0
    /// Whether that matters.
    public var needsNames: Bool { filter.terms.contains { term in [.kind, .service, .list].contains(term.field) || term.field == .host && !term.values.allSatisfy { RuleStore.isAddress($0) || $0.contains("/") } } }
    /// When Mother would have told about it, the first time each day.
    public private(set) var times: [Double] = []
    /// Too slow, so that the answer is not whole.
    public var issue: String? { filter.issue }

    public init(_ item: Watched) { self.item = item; filter = ConnectionFilter(item.filter) }

    /// In any order.
    public mutating func look(at c: Connection) {
        let app = c.flow.app, date = c.endedOn ?? c.openedOn
        total += 1
        if c.flow.host == nil, !c.flow.isNearby { nameless += 1 }
        since = min(since, c.openedOn)
        byApp[app, default: App(name: app)].total += 1
        guard !filter.isEmpty, filter.matches(c) else { return }
        matched += 1
        byApp[app]!.matched += 1
        byApp[app]!.used += Usage(down: c.stats.bytesIn, up: c.stats.bytesOut)
        byApp[app]!.last = max(byApp[app]!.last, date)
        if byApp[app]!.places.count < 1000 { byApp[app]!.places[c.flow.placeName, default: 0] += 1 }
        switch item.event {
        case .contact: if told.insert("\(Self.day(c.openedOn)) \(app)").inserted { times.append(c.openedOn) }
        case .connections: amounts.append((c.openedOn, 1))
        case .sent: amounts.append((date, c.stats.bytesOut))
        case .received: amounts.append((date, c.stats.bytesIn))
        case .used: amounts.append((date, c.stats.bytes))
        }
    }

    /// When there are no more.
    public mutating func finish() {
        defer { times.sort(); amounts = [] }
        guard item.event != .contact else { return }
        var sums: [Int: Double] = [:], hour = LastHour()
        for (date, amount) in amounts.sorted(by: { $0.date < $1.date }) {
            let day = Self.day(date)
            if item.period == .day { sums[day, default: 0] += amount }
            let now = item.period == .day ? sums[day]! : hour.add(amount, at: date)
            if now > item.limit, told.insert("\(day)").inserted { times.append(date) }
        }
    }

    private static func day(_ date: Double) -> Int { Int(((date + Double(TimeZone.current.secondsFromGMT(for: Date(timeIntervalSince1970: date)))) / 86400).rounded(.down)) }

    /// The apps it is about, those with the most connections first.
    public var apps: [App] { byApp.values.filter { $0.matched > 0 }.sorted { ($1.matched, $0.name) < ($0.matched, $1.name) } }

    /// In a sentence or two, for someone who is about to say yes to it. `days` is how far back there is something to go by.
    public var summary: String {
        guard total > 0 else { return "There is nothing saved to try it on yet." }
        func times(_ n: Int) -> String { n == 1 ? "once" : "\(n) times" }
        let count = matched == 1 ? "1 connection" : "\(matched) connections", from = apps.count == 1 ? "from \(Alert.tidy(apps[0].name, 60))" : "from \(apps.count) apps"
        if matched == 0 { return "Nothing that has been saved matches." }
        if item.action == .block { return "It would have stopped \(count) of \(total), \(from)." }
        return self.times.isEmpty ? "\(count) matched, but never enough for Mother to tell you." : "Mother would have told you \(times(self.times.count)), about \(count) \(from)."
    }
}

extension Alert {
    static func wanted(_ item: Watched, _ flow: Flow, date: Double) -> Alert {
        Alert(.wanted, title: "\(flow.app) has contacted \(flow.destination)", text: "You asked to be told about “\(item.name)”. Mother tells you once a day for each app.",
              app: flow.app, subject: flow.destination, filter: item.filter, date: date)
    }

    static func reached(_ item: Watched, date: Double) -> Alert {
        let what = item.event == .sent ? "sent" : item.event == .received ? "received" : item.event == .connections ? "made" : "used"
        let size = item.event == .connections ? "\(Int(item.limit)) connections" : Watched.size(item.limit)
        return Alert(.wanted, title: "\(item.name): more than \(size) \(what) \(item.period == .day ? "today" : "within an hour")", text: "You asked to be told when it goes over that. Mother tells you once a day.",
                     subject: item.name, filter: item.filter, date: date)
    }
}
