import Foundation

/// Something that the user wants to be told about.
public struct Watched: Sendable, Equatable, Codable, Identifiable {
    /// When it happens at all, or when more than `limit` bytes have been used in a day.
    public enum Event: String, Sendable, Codable, CaseIterable { case contact, sent, received, used }
    public let id: UUID
    /// For people, such as Dropbox.
    public let name: String
    /// Which connections it is about.
    public let filter: String
    public let event: Event, limit: Double

    public init(name: String = "", filter: String, event: Event = .contact, limit: Double = 0) {
        id = UUID(); self.filter = filter; self.event = event; self.limit = limit
        self.name = Alert.tidy(name.isEmpty ? filter : name, 80)
    }

    public static func size(_ bytes: Double) -> String { bytes >= 1_000_000_000 ? "\((bytes / 1_000_000_000).formatted(.number.locale(Locale(identifier: "en")))) GB" : "\(Int(bytes / 1_000_000)) MB" }

    /// Such as: when it has sent more than 1 GB in a day.
    public var condition: String {
        switch event {
        case .contact: "when it is contacted"
        case .sent: "when it has sent more than \(Self.size(limit)) in a day"
        case .received: "when it has received more than \(Self.size(limit)) in a day"
        case .used: "when it has used more than \(Self.size(limit)) in a day"
        }
    }
}

/// Follows what the user wants to be told about. Each is only told once a day, for each app that does it.
public struct Watchlist: Sendable {
    public static let most = 50
    private struct Saved: Codable { var all: [Watched], day: String, used: [UUID: Double], told: Set<String> }
    private var saved = Saved(all: [], day: "", used: [:], told: [])
    private var filters: [UUID: ConnectionFilter] = [:]
    /// Which of those with a limit each open connection counts for, so that it only has to be found out once.
    private var counts: [UInt64: [Watched]] = [:]
    /// The open connections that the user wants to know about when they happen. Asked for every row that is drawn.
    private var marked: Set<UInt64> = []
    /// Whether something has changed since it was last kept.
    public private(set) var isUnsaved = false

    public init() {}
    public var all: [Watched] { saved.all }
    public var isEmpty: Bool { saved.all.isEmpty }
    public func used(_ item: Watched, day: String) -> Double { day == saved.day ? saved.used[item.id] ?? 0 : 0 }
    /// Why a filter does not work.
    public func issue(_ item: Watched) -> String? { filters[item.id]?.issue }

    /// False when there are too many, or it is there already. Show it the open connections afterwards.
    public mutating func add(_ item: Watched) -> Bool {
        guard saved.all.count < Self.most, !saved.all.contains(where: { $0.filter == item.filter && $0.event == item.event && $0.limit == item.limit }) else { return false }
        saved.all.append(item)
        filters[item.id] = ConnectionFilter(item.filter)
        isUnsaved = true
        return true
    }

    public mutating func remove(_ id: UUID) {
        saved.all.removeAll { $0.id == id }
        filters[id] = nil
        saved.used[id] = nil
        saved.told = saved.told.filter { !$0.hasPrefix(id.uuidString) }
        for key in counts.keys { counts[key]!.removeAll { $0.id == id } }
        isUnsaved = true
    }

    // MARK: - Keeping

    /// For the next time. Names apps and sites, so it has to be kept as safe as the history.
    public mutating func takeText() -> String? {
        isUnsaved = false
        return (try? JSONEncoder().encode(saved)).map { String(decoding: $0, as: UTF8.self) }
    }

    /// Adds what was kept. What the user has had time to add before that stays.
    public mutating func restore(_ text: String) {
        guard let old = try? JSONDecoder().decode(Saved.self, from: Data(text.utf8)) else { return }
        let new = saved.all
        saved.all = Array((old.all + new.filter { item in !old.all.contains { $0.id == item.id } }).prefix(Self.most))
        if saved.day.isEmpty || saved.day == old.day {
            saved.day = old.day
            saved.told.formUnion(old.told)
            saved.used.merge(old.used, uniquingKeysWith: +)
        }
        for item in saved.all { filters[item.id] = ConnectionFilter(item.filter) }
    }

    /// Keeps what the user wants to know, but not what has happened.
    public mutating func forget() { saved.used = [:]; saved.told = []; isUnsaved = !isEmpty }

    // MARK: - Following

    private mutating func turn(_ day: String) {
        guard day != saved.day else { return }
        saved.day = day; saved.used = [:]; saved.told = []
        isUnsaved = true
    }

    private func fits(_ item: Watched, _ c: Connection) -> Bool { filters[item.id].map { !$0.isEmpty && $0.matches(c) } ?? false }

    /// Whether the user wants to know when it happens. For marking it in lists.
    public func isFavourite(_ c: Connection) -> Bool { c.status == .live ? marked.contains(c.id) : saved.all.contains { $0.event == .contact && fits($0, c) } }

    /// A connection that is new, or that more is known about. Show it all that are open after adding or removing something.
    public mutating func see(_ c: Connection, day: String, date: Double) -> [Alert] {
        guard !isEmpty else { marked.removeAll(); return [] }
        guard c.status == .live else { return [] }
        turn(day)
        counts[c.id] = saved.all.filter { $0.event != .contact && fits($0, c) }
        let wanted = saved.all.filter { $0.event == .contact && fits($0, c) }
        if wanted.isEmpty { marked.remove(c.id) } else { marked.insert(c.id) }
        return wanted.compactMap { item in
            guard saved.told.count < 5000, saved.told.insert("\(item.id.uuidString) \(c.flow.app)").inserted else { return nil }
            isUnsaved = true
            return .wanted(item, c.flow, date: date)
        }
    }

    public mutating func count(_ id: UInt64, _ used: Usage, day: String, date: Double) -> [Alert] {
        guard used.sum > 0, let items = counts[id], !items.isEmpty else { return [] }
        turn(day)
        isUnsaved = true
        return items.compactMap { item in
            let before = saved.used[item.id] ?? 0, now = before + (item.event == .sent ? used.up : item.event == .received ? used.down : used.sum)
            saved.used[item.id] = now
            guard now >= item.limit, saved.told.insert(item.id.uuidString).inserted else { return nil }
            return .reached(item, date: date)
        }
    }

    public mutating func end(_ id: UInt64) { counts[id] = nil; marked.remove(id) }
}

extension Alert {
    static func wanted(_ item: Watched, _ flow: Flow, date: Double) -> Alert {
        Alert(.wanted, title: "\(flow.app) has contacted \(flow.destination)", text: "You asked to be told about \(item.name). Mother tells you once a day for each app.",
              app: flow.app, subject: flow.destination, filter: item.filter, date: date)
    }

    static func reached(_ item: Watched, date: Double) -> Alert {
        let what = item.event == .sent ? "sent" : item.event == .received ? "received" : "used"
        return Alert(.wanted, title: "\(item.name): more than \(Watched.size(item.limit)) \(what) today", text: "You asked to be told when it goes over that.",
                     subject: item.name, filter: item.filter, date: date)
    }
}
