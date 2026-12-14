import Foundation

/// Notices when an app sends or receives so much that all others have to wait for their answers. What does not fit waits in line in the
/// router or the modem, and everything that comes after it waits just as long.
public struct Crowding: Sendable {
    /// One time that it happened.
    public struct Episode: Sendable {
        public let direction: Direction
        /// By the tracker's clock.
        public let start: Double
        public internal(set) var end: Double
        /// What each app has sent or received meanwhile, in bytes.
        var amounts: [String: Double] = [:]
        var usual = 0.0, taken = 0.0, seconds = 0.0

        /// The one that used the most.
        public var app: String { amounts.max { ($0.value, $1.key) < ($1.value, $0.key) }?.key ?? "" }
        /// Bytes per second of that app.
        public var rate: Double { (amounts[app] ?? 0) / max(seconds, 1) }
        /// How long an answer takes otherwise, and how long it took, in milliseconds.
        public var before: Double { usual / max(seconds, 1) }
        public var during: Double { taken / max(seconds, 1) }
    }
    private struct Answer: Sendable { let time: Double, openedAt: Double, app: String, least: Double, added: Double }

    /// Milliseconds that are added before it can be felt, as in a call.
    static let least = 100.0
    /// Bytes per second that can fill a slow line. The way out is often much narrower than the way in.
    static let enough = Usage(down: 500_000, up: 100_000)
    /// How many places other apps have to wait for. With fewer it can be the fault of a server.
    static let places = 3
    /// How long an answer says something about now, and how long it takes for a line to be empty again.
    private static let fresh = 10.0, rest = 15.0
    /// Seconds before it shows in Health, and before it is worth a notification.
    static let shown = 10.0, told = 30.0

    public private(set) var episodes: [Episode] = []
    private var current: Episode?
    /// The latest from each address.
    private var answers: [String: Answer] = [:]
    /// What is added when the line is not in use, as by a weak Wi-Fi.
    private var calm = 0.0
    /// When much was last sent or received, and when that began.
    private var lastBusy = -Double.infinity, busySince = 0.0
    /// When each app was last told about, in seconds since 1970.
    private var toldOn: [String: Double] = [:]
    private var waiting: [Alert] = []

    /// How long the latest answers took. The kernel gives a mean, where each new answer counts for an eighth.
    static func latest(_ before: Double?, _ now: Double, packets: Double) -> Double {
        guard let before else { return now }
        // There are at most as many answers as packets, so this is rather too little than too much.
        return min(max(before + (now - before) / (1 - pow(0.875, max(packets, 1))), 0), 10_000)
    }

    /// `old` and `new` are what is known about a connection before and after something happened. `least` is the soonest it has been answered.
    mutating func take(_ flow: Flow, _ old: FlowStats, _ new: FlowStats, openedAt: Double, least: Double, at clock: Double) {
        // Only measured when something has been sent.
        guard let now = new.roundTrip, now != old.roundTrip, new.packetsOut > old.packetsOut, !flow.isNearby, !flow.ip.isEmpty else { return }
        if answers.count >= 2000 { answers.removeAll(keepingCapacity: true) }
        answers[flow.ip] = Answer(time: clock, openedAt: openedAt, app: flow.app, least: least, added: max(Self.latest(old.roundTrip, now, packets: new.packetsOut - old.packetsOut) - least, 0))
    }

    /// Once a second. `rates` is what each app sends and receives.
    mutating func advance(_ rates: [String: Usage], _ dt: Double, at clock: Double, date: Double) {
        answers = answers.filter { clock - $0.value.time < Self.fresh }
        let sum = rates.values.reduce(into: Usage()) { $0 += $1 }
        // A large download also sends a little, to say what has come.
        let up = sum.up / Self.enough.up, down = sum.down / Self.enough.down, direction: Direction? = max(up, down) < 1 ? nil : up > down ? .up : .down
        if direction != nil {
            if clock - lastBusy > Self.rest { busySince = clock - dt }
            lastBusy = clock
        }

        // Those that the app itself talks to may be slow for other reasons, such as when it sends to many homes.
        let largest = direction.flatMap { way in rates.max { ($0.value[way], $1.key) < ($1.value[way], $0.key) }?.key }
        // Connections that have been opened since it began do not know how fast it was before.
        let others = answers.values.filter { $0.app != largest && (direction == nil || $0.openedAt <= busySince) }
        guard others.count >= Self.places else { return finish(at: clock) }
        let added = others.map(\.added).sorted()[others.count / 2]
        guard let direction else {
            if clock - lastBusy > Self.rest { calm = added }
            return finish(at: clock)
        }
        guard added - calm >= Self.least else { return finish(at: clock) }

        var item = current?.direction == direction ? current! : Episode(direction: direction, start: clock - dt, end: clock)
        item.end = clock
        item.seconds += dt
        for (app, rate) in rates where rate[direction] > 0 { item.amounts[app, default: 0] += rate[direction] * dt }
        let usual = others.map(\.least).sorted()[others.count / 2]
        item.usual += usual * dt
        item.taken += (usual + added) * dt
        current = item
        guard item.seconds >= Self.shown else { return }
        if episodes.last?.start == item.start { episodes[episodes.count - 1] = item } else { episodes.append(item) }
        if episodes.count > 200 { episodes.removeFirst(100) }
        // Once a day is enough, as a backup can do this every hour.
        guard item.seconds >= Self.told, date - (toldOn[item.app] ?? -.infinity) > 86400 else { return }
        toldOn[item.app] = date
        waiting.append(.crowded(item, date: date))
    }

    /// A short pause is part of it.
    private mutating func finish(at clock: Double) {
        if let item = current, clock - item.end > 5 { current = nil }
    }

    /// What there is to tell since last time.
    mutating func takeAlerts() -> [Alert] {
        defer { waiting = [] }
        return waiting
    }

    func covered(by veil: inout Veil) -> Crowding {
        var new = Crowding()
        new.episodes = episodes.map { old in
            var item = old
            item.amounts = [:]
            for app in old.amounts.keys.sorted() { item.amounts[veil.app(app), default: 0] += old.amounts[app]! }
            return item
        }
        return new
    }
}

extension Crowding.Episode {
    /// Such as "sends 2.0 MB/s".
    var what: String { "\(direction == .up ? "sends" : "receives") \(Watched.size(rate))/s" }
    /// Such as "22 → 340 ms".
    var change: String { "\(Int(before.rounded())) → \(Int(during.rounded())) ms" }
}

extension Alert {
    static func crowded(_ e: Crowding.Episode, date: Double) -> Alert {
        Alert(.crowded, title: "\(e.app) slows down everything else",
              text: "It \(e.what), and what others send has to wait in line behind it. Answers now take \(Int(e.during.rounded())) ms instead of \(Int(e.before.rounded())) ms, which can be felt in calls and games.",
              app: e.app, subject: e.change, filter: "process:\(quoted(e.app.lowercased()))", date: date)
    }
}
