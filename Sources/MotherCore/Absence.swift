/// What the Mac did with the network while nobody was looking.
public struct Absence: Sendable {
    /// Shorter than this is not being away.
    public static let least = 600.0

    public struct App: Sendable, Equatable {
        public let name: String, used: Usage
        /// The busiest first.
        public let places: [String]
    }
    public struct Report: Sendable {
        public let from, to: Double
        public let used: Usage
        /// The busiest first.
        public let apps: [App]
        /// What was new.
        public let alerts: [Alert]
        /// Little goes on all the time, and is not worth telling about.
        public var isWorthTelling: Bool { to - from >= Absence.least && (used.sum >= 1_000_000 || !alerts.isEmpty) }
    }

    public let from: Double
    private let before: [String: ProcessSummary]

    public init(_ tracker: ConnectionTracker, at date: Double) { from = date; before = tracker.processes }

    private static func rest(_ now: Usage, _ before: Usage?) -> Usage { Usage(down: max(now.down - (before?.down ?? 0), 0), up: max(now.up - (before?.up ?? 0), 0)) }

    public func report(_ tracker: ConnectionTracker, _ alerts: [Alert], at date: Double) -> Report {
        var used = Usage()
        let apps = tracker.processes.values.compactMap { p -> App? in
            let old = before[p.name], new = Self.rest(p.total, old?.total)
            guard new.sum > 0 else { return nil }
            used += new
            let places = p.destinations.map { ($0.key, Self.rest($0.value.usage, old?.destinations[$0.key]?.usage).sum) }.filter { $0.1 > 0 }
            return App(name: p.name, used: new, places: places.sorted { ($1.1, $0.0) < ($0.1, $1.0) }.prefix(5).map(\.0))
        }
        return Report(from: from, to: date, used: used, apps: apps.sorted { ($1.used.sum, $0.name) < ($0.used.sum, $1.name) }, alerts: alerts.filter { $0.date >= from })
    }
}
