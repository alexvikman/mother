import Foundation

/// What is usual for each app, so that what is not stands out. Only the internet counts, as a backup to a disk at home can be of any size.
public struct Habits: Sendable {
    /// How many days before today are looked at, and how many of them an app has to have been used to be judged.
    public static let days = 28, leastDays = 5
    /// Less than this is never worth telling, whatever is usual.
    static let least = Usage(down: 2_000_000_000, up: 100_000_000)

    public struct Usual: Sendable, Equatable {
        /// An ordinary day, and the most there has been in one. In one direction.
        public let ordinary: Double, most: Double
        /// What it takes to be told about.
        let limit: Double

        /// Nil when there is too little to go by. Days when the app was not used are left out.
        init?(_ past: [Double], least: Double) {
            let used = past.filter { $0 > 0 }.sorted()
            guard used.count >= Habits.leastDays else { return nil }
            ordinary = used[used.count / 2]
            most = used.last!
            limit = max(ordinary * 10, most * 2, least)
        }
    }
    private var down: [String: Usual] = [:], up: [String: Usual] = [:]
    private var today: [String: Usage] = [:], told: Set<String> = []

    /// From what was saved hour by hour. The last of `days` is today.
    public init(_ log: UseLog, days: [Range<Int>]) {
        for (app, used) in log.internet(days) {
            down[app] = Usual(used.dropLast().map(\.down), least: Self.least.down)
            up[app] = Usual(used.dropLast().map(\.up), least: Self.least.up)
            today[app] = used.last
            // Told about before Mother was started again.
            for (name, usual, now) in [("down", down[app], used.last!.down), ("up", up[app], used.last!.up)] { if let usual, now >= usual.limit { told.insert("\(name) \(app)") } }
        }
    }

    /// What apps have used since the last time.
    public mutating func take(_ new: [String: Usage], date: Double) -> [Alert] {
        new.sorted { $0.key < $1.key }.flatMap { app, used -> [Alert] in
            today[app, default: Usage()] += used
            let now = today[app]!
            return [("up", up[app], now.up), ("down", down[app], now.down)].compactMap { name, usual, amount in
                guard let usual, amount >= usual.limit, told.insert("\(name) \(app)").inserted else { return nil }
                return .unusual(app, isSent: name == "up", amount, usual, date: date)
            }
        }
    }
}

extension Alert {
    static func unusual(_ app: String, isSent: Bool, _ amount: Double, _ usual: Habits.Usual, date: Double) -> Alert {
        let verb = isSent ? "sent" : "received", often = usual.ordinary < 100_000 ? "almost nothing" : "around \(Watched.size(usual.ordinary))"
        return Alert(.unusual, title: "\(app) has \(verb) much more than usual today", text: "It has \(verb) more than \(Watched.size(amount)). On an ordinary day it is \(often), and the most in a day during the last \(Habits.days) days was \(usual.most < 100_000 ? "less than 0.1 MB" : Watched.size(usual.most)).",
                     app: app, subject: "\(Watched.size(amount)) \(verb)", filter: "process:\(quoted(app.lowercased())) to:internet", date: date)
    }
}

// MARK: - Who gets to know

/// What an app sends about how it is used, rather than what it needs to work.
public struct Measuring: Sendable {
    public struct Receiver: Sendable { public let place: String, kind: String; public var used = Usage(), opened = 0.0 }
    public let app: String
    public internal(set) var receivers: [Receiver] = []
    public internal(set) var used = Usage(), opened = 0.0
    /// The same before that, for comparing. Nil when nothing is known from then.
    public internal(set) var before: Double?
    /// Everything the app has sent, also what it needs to work.
    public internal(set) var sent = 0.0
}

extension UseLog {
    private static let nearby = "Local network"

    /// What each app has used on the internet in each stretch of time.
    public func internet(_ stretches: [Range<Int>]) -> [String: [Usage]] {
        var all: [String: [Usage]] = [:]
        visit(stretches) { i, app, kind, _, measure in if kind != Self.nearby, measure.used.sum > 0 { all[app, default: [Usage](repeating: Usage(), count: stretches.count)][i] += measure.used } }
        return all
    }

    /// The apps that send telemetry, analytics or advertising during `steps`, those with the most connections first.
    public func measuring(_ steps: Range<Int>, before: Range<Int>?) -> [Measuring] {
        struct Key: Hashable { let app, place: String }
        let kinds = Set(Kind.allCases.filter(\.isMeasuring).map(\.title))
        var apps: [String: Measuring] = [:], receivers: [Key: Measuring.Receiver] = [:], earlier: [String: Double] = [:], sent: [String: Double] = [:]
        visit([before ?? steps.lowerBound..<steps.lowerBound, steps]) { i, app, kind, place, measure in
            if i == 1 { sent[app, default: 0] += measure.used.up }
            guard kinds.contains(kind) else { return }
            if i == 0 { earlier[app, default: 0] += measure.opened; return }
            apps[app, default: Measuring(app: app)].used += measure.used
            apps[app]!.opened += measure.opened
            receivers[Key(app: app, place: place), default: Measuring.Receiver(place: place, kind: kind)].used += measure.used
            receivers[Key(app: app, place: place)]!.opened += measure.opened
        }
        for (key, receiver) in receivers { apps[key.app]!.receivers.append(receiver) }
        return apps.values.map { item in
            var item = item
            item.receivers.sort { ($1.opened, $0.place) < ($0.opened, $1.place) }
            item.before = before == nil ? nil : earlier[item.app] ?? 0
            item.sent = sent[item.app] ?? 0
            return item
        }.sorted { ($1.opened, $1.used.up, $0.app) < ($0.opened, $0.used.up, $1.app) }
    }
}
