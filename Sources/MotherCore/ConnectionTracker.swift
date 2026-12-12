/// One connection as the console shows it, including a while after it ended.
public struct Connection: Sendable, Identifiable {
    public enum Status: Sendable, Equatable { case held, live, closed(CloseReason), blocked }

    public internal(set) var flow: Flow
    /// Bytes since Mother started, unlike `stats`, which counts from when the connection was opened.
    var counted = Usage()
    public internal(set) var stats = FlowStats()
    public internal(set) var status: Status
    public let openedAt: Double
    public internal(set) var endedAt: Double?
    /// The same by the calendar, in seconds since 1970. The clock above stands still while the Mac sleeps.
    public internal(set) var openedOn = 0.0, endedOn: Double?
    /// Total rate, one sample per half second.
    public internal(set) var trend = Trend(capacity: 120)

    /// Made from what was saved, a moment `ago` by the tracker's clock.
    public init(restored flow: Flow, stats: FlowStats, status: Status, openedOn: Double, endedOn: Double, now: Double, clock: Double) {
        self.flow = flow
        self.stats = stats
        self.status = status
        self.openedOn = openedOn
        self.endedOn = endedOn
        openedAt = clock - (now - openedOn)
        endedAt = clock - (now - endedOn)
    }
    init(flow: Flow, status: Status, openedAt: Double, openedOn: Double) {
        self.flow = flow; self.status = status; self.openedAt = openedAt; self.openedOn = openedOn
    }

    /// Where the numbers of restored connections begin, far above what is given to new ones.
    public static let restoredIDs: UInt64 = 1 << 48
    public var isRestored: Bool { flow.id >= Self.restoredIDs }

    public var id: UInt64 { flow.id }
    public var isOpen: Bool { status == .live || status == .held }

    public var stateName: String {
        switch status {
        case .held: "Waiting"
        case .live: stats.state.rawValue
        case .closed(let reason): reason.rawValue
        case .blocked: "Blocked"
        }
    }
}

/// The latest values of something, oldest first. Constant memory.
public struct Trend: Sendable {
    private var storage: [Float] = []
    private var start = 0
    public let capacity: Int

    public init(capacity: Int) { self.capacity = capacity }
    public var count: Int { storage.count }
    public subscript(i: Int) -> Float { storage[(start + i) % storage.count] }
    public var last: Float { storage.isEmpty ? 0 : self[count - 1] }
    public var peak: Float { storage.max() ?? 0 }
    public var sum: Float { storage.reduce(0, +) }

    public mutating func append(_ value: Float) {
        if storage.count < capacity { storage.append(value) } else {
            storage[start] = value
            start = (start + 1) % capacity
        }
    }
}

public struct ProcessSummary: Sendable, Identifiable {
    public struct Destination: Sendable {
        public let country: String
        public let ip: String
        public internal(set) var usage = Usage()
        public internal(set) var connections = 0
        public internal(set) var blocked = 0
    }
    static let maxDestinations = 256, maxPIDs = 64

    public let name: String
    public internal(set) var open = 0
    public internal(set) var rate = Usage()
    public internal(set) var peak = Usage()
    // Since Mother started
    public internal(set) var total = Usage()
    public internal(set) var connections = 0
    public internal(set) var blocked = 0
    /// The busiest ones, if there have been more than fit.
    public internal(set) var destinations: [String: Destination] = [:]
    public internal(set) var hasMoreDestinations = false
    public internal(set) var pids: [Int32: Usage] = [:]
    /// Mean rate per half second.
    public internal(set) var trendIn = Trend(capacity: 120), trendOut = Trend(capacity: 120)
    var totalAtHalf = Usage()

    public var id: String { name }

    public func trend(_ direction: Direction) -> Trend { direction == .down ? trendIn : trendOut }
    /// Bytes during the last minute.
    public func lastMinute(_ direction: Direction) -> Double { Double(trend(direction).sum) / 2 }

    mutating func add(_ flow: Flow) {
        connections += 1
        if destinations[flow.destination] == nil {
            if destinations.count >= Self.maxDestinations, let least = destinations.min(by: { $0.value.usage.sum < $1.value.usage.sum }) {
                destinations[least.key] = nil
                hasMoreDestinations = true
            }
            destinations[flow.destination] = Destination(country: flow.country, ip: flow.ip)
        }
        destinations[flow.destination]!.connections += 1
        if pids[flow.pid] == nil {
            if pids.count >= Self.maxPIDs, let least = pids.min(by: { $0.value.sum < $1.value.sum }) { pids[least.key] = nil }
            pids[flow.pid] = Usage()
        }
    }
}

extension ProcessSummary {
    mutating func move(_ used: Usage, from old: Flow, to new: Flow, blocked wasBlocked: Bool) {
        if var left = destinations[old.destination] {
            left.usage = Usage(down: max(left.usage.down - used.down, 0), up: max(left.usage.up - used.up, 0))
            left.connections -= 1
            if wasBlocked { left.blocked -= 1 }
            destinations[old.destination] = left.connections > 0 ? left : nil
        }
        var item = destinations[new.destination] ?? Destination(country: new.country, ip: new.ip)
        item.usage += used
        item.connections += 1
        if wasBlocked { item.blocked += 1 }
        destinations[new.destination] = item
    }
}

public enum Direction: Sendable { case down, up }

/// Something measured in both directions: bytes, or bytes per second.
public struct Usage: Sendable, Equatable {
    public var down = 0.0, up = 0.0
    public init(down: Double = 0, up: Double = 0) { self.down = down; self.up = up }
    public var sum: Double { down + up }
    public subscript(direction: Direction) -> Double { direction == .down ? down : up }
    public static func += (a: inout Usage, b: Usage) { a.down += b.down; a.up += b.up }
}

/// Turns the stream of events into the tables, graphs and findings on screen.
/// A value type on purpose: pausing the display is simply keeping a copy.
public struct ConnectionTracker: Sendable {
    /// How long ended connections stay visible, in seconds.
    public static let linger = 12.0
    /// How many ended connections are kept after that.
    public static let historyLimit = 5000
    /// What Health can look back on, in seconds.
    public static let windows = [60.0, 300, 3600]
    private static let mostEvents = 5000

    struct Handshake: Sendable { let time: Double, flow: Flow, outcome: CloseReason? }
    struct Lookup: Sendable { let time: Double, answer: DNSAnswer }

    public private(set) var clock = 0.0
    /// Seconds since 1970, set by whoever feeds the tracker. What happens is dated with it.
    public var date = 0.0 { didSet { if since == 0 { since = date } } }
    /// When watching started.
    public private(set) var since = 0.0
    public private(set) var connections: [UInt64: Connection] = [:]
    /// Ended connections that have left the live table, oldest first.
    public private(set) var history: [Connection] = []
    /// How many have ever been moved to the history. Tells whether it has changed.
    public private(set) var archived = 0
    /// How many times the oldest have been thrown away.
    private var trimmed = 0
    public private(set) var processes: [String: ProcessSummary] = [:]
    /// The last minute, one sample per step.
    public private(set) var rateIn, rateOut: Trend
    /// A minute, ten minutes and an hour.
    public private(set) var timelines = [Timeline(length: 60, bucket: 1), Timeline(length: 600, bucket: 5), Timeline(length: 3600, bucket: 30)]
    public private(set) var resolvers: [String: ResolverSummary] = [:]
    /// The latest answers, oldest first.
    public private(set) var answers: [DNSAnswer] = []
    public private(set) var totalIn = 0.0, totalOut = 0.0
    public private(set) var packetsPerSecond = 0.0
    public private(set) var packets = 0.0
    public private(set) var blockedCount = 0
    private(set) var handshakes: [Handshake] = []
    private(set) var lookups: [Lookup] = []
    private var resets: [(time: Double, flow: Flow)] = []
    private var openedNow = 0.0, closedNow = 0.0, resentNow = 0.0
    private var sinceSecond = 0.0, sinceHalf = 0.0
    private var used = Usage()
    /// Whether the source reads packets, and so knows about DNS and why connections end.
    public var seesPackets: Bool
    /// The soonest an answer could come from each country, in milliseconds. Those nearby are missing.
    public var leastLatency: [String: Double] = [:]
    /// The soonest an answer has come from each address.
    private var fastest: [String: Double] = [:]
    private let step: Double

    /// `step` is the time between calls to `advance`.
    public init(step: Double = 0.1, seesPackets: Bool = true) {
        rateIn = Trend(capacity: Int((60 / step).rounded()))
        rateOut = rateIn
        self.seesPackets = seesPackets
        self.step = step
    }

    /// Starts counting from nothing. Open connections stay.
    public mutating func clear() {
        var new = ConnectionTracker(step: step, seesPackets: seesPackets)
        new.clock = clock
        new.date = date
        new.leastLatency = leastLatency
        new.fastest = fastest
        for c in connections.values where c.isOpen {
            new.add(c.flow, c.status, age: clock - c.openedAt)
            new.connections[c.id]?.stats = c.stats
            new.connections[c.id]?.openedOn = c.openedOn
        }
        // Tells lists that were made from the old history.
        new.trimmed = trimmed + 1
        self = new
    }

    /// Shows ended connections from earlier times in the history. They are not counted in anything else.
    public mutating func restore(_ past: [Connection]) {
        let room = max(Self.historyLimit - history.count, 0)
        history = past.suffix(room) + history
        trimmed += 1
    }

    /// Everything seen since watching started, without what was restored.
    public var watched: [Connection] { Array(connections.values) + history.filter { !$0.isRestored } }

    public var openConnections: some Sequence<Connection> { connections.values.lazy.filter(\.isOpen) }

    // MARK: - Input

    public mutating func handle(_ event: FlowEvent) {
        switch event {
        case .opened(let flow):
            if connections[flow.id] == nil {
                add(flow, .live)
            } else {
                connections[flow.id]?.status = .live   // Was on hold and has been let in
            }
            openedNow += 1

        case .existing(let flow, let stats, let age):
            add(flow, .live, age: age)
            connections[flow.id]?.stats = stats
            time(flow, stats)

        case .updated(let id, let stats):
            guard var item = connections[id] else { return }
            if item.stats.state == .connecting, stats.state != .connecting, item.flow.transport == .tcp {
                handshakes.append(Handshake(time: clock, flow: item.flow, outcome: nil))
            }
            let used = Usage(down: stats.bytesIn - item.stats.bytesIn, up: stats.bytesOut - item.stats.bytesOut)
            self.used += used
            item.counted += used
            resentNow += max(stats.resentBytes - item.stats.resentBytes, 0)
            processes[item.flow.app]?.total += used
            processes[item.flow.app]?.destinations[item.flow.destination]?.usage += used
            processes[item.flow.app]?.pids[item.flow.pid]? += used
            packets += stats.packetsIn - item.stats.packetsIn + stats.packetsOut - item.stats.packetsOut
            item.stats = stats
            connections[id] = item
            time(item.flow, stats)

        case .identified(let id, let identity): identify(id, identity)

        case .closed(let id, let reason):
            guard let item = connections[id] else { return }
            if item.stats.state == .connecting, item.flow.transport == .tcp, reason.isFailure {
                handshakes.append(Handshake(time: clock, flow: item.flow, outcome: reason))
            } else if reason == .reset {
                resets.append((clock, item.flow))
            }
            end(id, .closed(reason))
            closedNow += 1

        case .blocked(let flow):
            if connections[flow.id] == nil { add(flow, .blocked) }
            end(flow.id, .blocked)
            blockedCount += 1
            processes[flow.app]?.blocked += 1
            processes[flow.app]?.destinations[flow.destination]?.blocked += 1

        case .undecided(let flow):
            add(flow, .held)

        case .dns(let answer):
            lookups.append(Lookup(time: clock, answer: answer))
            resolvers[answer.server, default: ResolverSummary(server: answer.server)].add(answer)
            answers.append(answer)
            if answers.count >= 1000 { answers.removeFirst(500) }
        }
    }

    public mutating func advance(_ dt: Double) {
        clock += dt
        let expired = connections.values.filter { $0.endedAt.map { clock - $0 > Self.linger } ?? false }
        if !expired.isEmpty {
            for item in expired { connections[item.id] = nil }
            history += expired.sorted { $0.id < $1.id }
            archived += expired.count
            // Trimmed now and then instead of moving thousands of items every time.
            if history.count >= Self.historyLimit + 500 {
                history.removeFirst(history.count - Self.historyLimit)
                trimmed += 1
            }
        }

        for name in processes.keys {
            processes[name]!.open = 0
            processes[name]!.rate = Usage()
        }
        var sumIn = 0.0, sumOut = 0.0
        for item in connections.values where item.isOpen {
            sumIn += item.stats.rateIn
            sumOut += item.stats.rateOut
            processes[item.flow.app]?.open += 1
            processes[item.flow.app]?.rate += Usage(down: item.stats.rateIn, up: item.stats.rateOut)
        }
        for name in processes.keys {
            let rate = processes[name]!.rate
            processes[name]!.peak.down = max(processes[name]!.peak.down, rate.down)
            processes[name]!.peak.up = max(processes[name]!.peak.up, rate.up)
        }
        totalIn = sumIn
        totalOut = sumOut
        // From the bytes, as some connections come and go within a step.
        if dt > 0 {
            rateIn.append(Float(used.down / dt))
            rateOut.append(Float(used.up / dt))
        }
        let latency = meanRoundTrip
        for i in timelines.indices {
            timelines[i].add(dt, used, opened: openedNow, closed: closedNow, resent: resentNow, latency: latency)
        }
        used = Usage()
        (openedNow, closedNow, resentNow) = (0, 0, 0)

        sinceHalf += dt
        if sinceHalf >= 0.45 {   // Steps are never exactly as long as asked for
            for id in connections.keys where connections[id]!.isOpen {
                connections[id]!.trend.append(Float(connections[id]!.stats.rate))
            }
            for name in processes.keys {
                let total = processes[name]!.total, before = processes[name]!.totalAtHalf
                processes[name]!.trendIn.append(Float((total.down - before.down) / sinceHalf))
                processes[name]!.trendOut.append(Float((total.up - before.up) / sinceHalf))
                processes[name]!.totalAtHalf = total
            }
            sinceHalf = 0
        }
        sinceSecond += dt
        if sinceSecond >= 0.95 {
            packetsPerSecond = (packets - packetsAtSecond) / sinceSecond
            packetsAtSecond = packets
            sinceSecond = 0
            let oldest = clock - Self.windows.last!
            func trim<T>(_ list: inout [T], _ time: (T) -> Double) {
                // The list is in order of time, so only the beginning has to be looked at.
                let old = max(list.firstIndex { time($0) >= oldest } ?? list.count, list.count - Self.mostEvents)
                if old > 0 { list.removeFirst(old) }
            }
            trim(&handshakes) { $0.time }
            trim(&resets) { $0.time }
            trim(&lookups) { $0.time }
        }
    }
    private var packetsAtSecond = 0.0

    private mutating func add(_ flow: Flow, _ status: Connection.Status, age: Double = 0) {
        connections[flow.id] = Connection(flow: flow, status: status, openedAt: clock - age, openedOn: date - age)
        processes[flow.app, default: ProcessSummary(name: flow.app)].add(flow)
    }

    private mutating func time(_ flow: Flow, _ stats: FlowStats) {
        guard !leastLatency.isEmpty, !flow.ip.isEmpty, let latency = stats.roundTrip, latency > 0, latency < fastest[flow.ip] ?? .infinity else { return }
        if fastest.count >= 10_000 { fastest.removeAll(keepingCapacity: true) }
        fastest[flow.ip] = latency
    }

    /// Whether an address answers sooner than light could make the trip to the country it is registered in.
    public func isElsewhere(_ ip: String, than country: String) -> Bool {
        guard let least = leastLatency[country], let latency = fastest[ip] else { return false }
        return latency < least
    }

    private mutating func identify(_ id: UInt64, _ identity: Identity) {
        // It may have ended just before.
        let past = connections[id] == nil ? history.suffix(200).lastIndex { $0.id == id } : nil
        guard var item = connections[id] ?? past.map({ history[$0] }) else { return }
        let before = item.flow
        item.flow.apply(identity)
        if let past { history[past] = item; trimmed += 1 } else { connections[id] = item }
        guard item.flow.destination != before.destination else { return }

        // Moves what it has used over to the new name.
        processes[before.app]?.move(item.counted, from: before, to: item.flow, blocked: item.status == .blocked)
    }

    private mutating func end(_ id: UInt64, _ status: Connection.Status) {
        connections[id]?.status = status
        connections[id]?.endedAt = clock
        connections[id]?.endedOn = date
        connections[id]?.stats.rateIn = 0
        connections[id]?.stats.rateOut = 0
    }

    // MARK: - Summaries

    public func connection(_ id: UInt64) -> Connection? { connections[id] ?? history.last { $0.id == id } }

    public func sorted(by key: SortKey, descending: Bool, where filter: ConnectionFilter = ConnectionFilter()) -> [Connection] {
        let order = SortOrder(key: key, descending: descending)
        return connections.values.filter(filter.matches).sorted(by: order.precedes)
    }

    /// The same, with the history mixed in. Ended connections never change, so their part is only sorted when it has to be.
    public func sortedWithHistory(by key: SortKey, descending: Bool, where filter: ConnectionFilter, cache: inout HistoryCache) -> [Connection] {
        let order = SortOrder(key: key, descending: descending)
        if cache.trimmed != trimmed || cache.order != order || cache.filter != filter {
            cache.items = history.filter(filter.matches).sorted(by: order.precedes)
        } else if cache.archived != archived {
            // Only what has ended since last time needs a place.
            let new = history.suffix(archived - cache.archived).filter(filter.matches).sorted(by: order.precedes)
            cache.items = Self.merge(cache.items, new, order)
        }
        cache.archived = archived
        cache.trimmed = trimmed
        cache.order = order
        cache.filter = filter
        return Self.merge(sorted(by: key, descending: descending, where: filter), cache.items, order)
    }

    /// Joins two lists that are already in order.
    private static func merge(_ a: [Connection], _ b: [Connection], _ order: SortOrder) -> [Connection] {
        var result: [Connection] = []
        result.reserveCapacity(a.count + b.count)
        var i = 0, j = 0
        while i < a.count, j < b.count {
            if order.precedes(b[j], a[i]) { result.append(b[j]); j += 1 } else { result.append(a[i]); i += 1 }
        }
        result += a[i...]
        result += b[j...]
        return result
    }

    public func share(of proto: AppProtocol) -> Double {
        let total = openConnections.reduce(0) { n, _ in n + 1 }
        return total == 0 ? 0 : Double(openConnections.reduce(0) { $0 + ($1.flow.proto == proto ? 1 : 0) }) / Double(total)
    }

    /// Mean over open connections that have been measured.
    public var meanRoundTrip: Double? {
        let values = openConnections.compactMap(\.stats.roundTrip)
        return values.isEmpty ? nil : values.reduce(0, +) / Double(values.count)
    }


    // MARK: - Health

    /// Leaves out what the source cannot know, instead of calling it healthy.
    public func findings(window: Double = 300) -> [Finding] {
        let since = clock - window, name = window < 120 ? "\(Int(window)) s" : window < 3600 ? "\(Int(window / 60)) min" : "\(Int(window / 3600)) h"
        let common = [handshakeFinding(since, name), qualityFinding, cleartextFinding]
        return seesPackets ? common + [resetFinding(since, name), dnsFinding(since, name), weakFinding] : common
    }

    private func handshakeFinding(_ since: Double, _ window: String) -> Finding {
        let handshakes = handshakes.filter { $0.time >= since }
        let failed = handshakes.filter { $0.outcome != nil }
        let share = handshakes.isEmpty ? 0 : Double(failed.count) / Double(handshakes.count)
        return Finding(
            title: "TCP handshakes", severity: failed.isEmpty ? .good : share > 0.1 && failed.count > 2 ? .bad : .warning,
            verdict: failed.isEmpty ? "Healthy" : "Failing",
            summary: "\(failed.count) of \(handshakes.count) failed", window: window,
            evidence: grouped(failed.map { ($0.flow, $0.outcome!.rawValue) }))
    }

    private func resetFinding(_ since: Double, _ window: String) -> Finding {
        let resets = resets.filter { $0.time >= since }
        return Finding(title: "Resets", severity: resets.isEmpty ? .good : .warning, verdict: resets.isEmpty ? "None" : "Seen",
                summary: "\(Self.count(resets.count, "open connection")) cut by the other side", window: window,
                evidence: grouped(resets.map { ($0.flow, "Reset") }))
    }

    private var qualityFinding: Finding {
        let poor = openConnections.filter(\.stats.isLossy).sorted { $0.stats.resentBytes > $1.stats.resentBytes }
        let sent = openConnections.reduce(0) { $0 + $1.stats.bytesOut }, resent = openConnections.reduce(0) { $0 + $1.stats.resentBytes }
        return Finding(title: "Flow quality", severity: poor.isEmpty ? .good : .warning, verdict: poor.isEmpty ? "Good" : "Lossy",
                       summary: String(format: "%.1f%% of what was sent had to be sent again", sent > 0 ? resent / sent * 100 : 0), window: "open now",
                       evidence: poor.map { .init(app: $0.flow.app, subject: $0.flow.endpoint,
                                                  detail: String(format: "%.0f%% resent", min($0.stats.resentBytes / max($0.stats.bytesOut, 1), 1) * 100), filter: Self.filter($0.flow)) })
    }

    private func dnsFinding(_ since: Double, _ window: String) -> Finding {
        let lookups = lookups.filter { $0.time >= since }
        let latencies = lookups.filter { $0.answer.outcome != .timeout }.map(\.answer.latency).sorted()
        // A name that does not exist is an answer too.
        let failed = lookups.filter { $0.answer.outcome == .serverFailure || $0.answer.outcome == .timeout }
        let share = lookups.isEmpty ? 0 : Double(failed.count) / Double(lookups.count)
        let latency = latencies.isEmpty ? "" : ", 95% answered within \(Int(latencies[min(latencies.count * 95 / 100, latencies.count - 1)])) ms"
        return Finding(title: "DNS", severity: failed.isEmpty ? .good : share > 0.2 ? .bad : .warning,
                       verdict: failed.isEmpty ? "Responsive" : "Failures",
                       summary: "\(Self.count(lookups.count, "lookup")), \(failed.count) failed\(latency)", window: window,
                       evidence: failed.map { .init(app: $0.answer.app, subject: $0.answer.host, detail: $0.answer.outcome.rawValue, filter: "") })
    }

    private var cleartextFinding: Finding {
        let open = openConnections.filter { $0.flow.proto == .http }
        return Finding(title: "Unencrypted", severity: open.isEmpty ? .good : .warning, verdict: open.isEmpty ? "None" : "In use",
                       summary: "\(Self.count(open.count, "connection")) without encryption", window: "open now",
                       evidence: grouped(open.map { ($0.flow, "HTTP") }))
    }

    private var weakFinding: Finding {
        let weak = openConnections.filter { $0.flow.security?.isWeak == true }
        return Finding(title: "Old encryption", severity: weak.isEmpty ? .good : .warning, verdict: weak.isEmpty ? "None" : "In use",
                       summary: "\(Self.count(weak.count, "connection")) with a version that is no longer safe", window: "open now",
                       evidence: grouped(weak.map { ($0.flow, $0.flow.security!.description) }))
    }

    /// Finds the connections that a piece of evidence is about.
    private static func filter(_ flow: Flow) -> String { "process:\"\(flow.app)\" host:\"\(flow.destination)\" dport:\(flow.port)" }

    private static func count(_ n: Int, _ noun: String) -> String { "\(n) \(noun)\(n == 1 ? "" : "s")" }

    private func grouped(_ items: [(Flow, String)]) -> [Finding.Evidence] {
        var counts: [Finding.Evidence: Int] = [:]
        for (flow, detail) in items {
            counts[.init(app: flow.app, subject: flow.endpoint, detail: detail, filter: Self.filter(flow)), default: 0] += 1
        }
        return counts.sorted { ($1.value, $0.key.subject, $0.key.detail) < ($0.value, $1.key.subject, $1.key.detail) }
            .map { .init(app: $0.key.app, subject: $0.key.subject, detail: $0.value == 1 ? $0.key.detail : "\($0.key.detail) ×\($0.value)", filter: $0.key.filter) }
    }
}

public struct Finding: Sendable {
    public enum Severity: Int, Sendable { case good, warning, bad }
    public struct Evidence: Sendable, Hashable {
        public let app, subject, detail: String
        /// Shows the connections it is about. Empty when there are none.
        public let filter: String
    }
    public let title: String
    public let severity: Severity
    public let verdict, summary, window: String
    public let evidence: [Evidence]
}

public struct HistoryCache: Sendable {
    var archived = 0, trimmed = -1
    var order = SortOrder(key: .process, descending: false)
    var filter = ConnectionFilter()
    var items: [Connection] = []

    public init() {}
}

struct SortOrder: Sendable, Equatable {
    let key: SortKey, descending: Bool

    func precedes(_ a: Connection, _ b: Connection) -> Bool {
        // What waits for an answer is always on top.
        if (a.status == .held) != (b.status == .held) { return a.status == .held }
        return switch key.compare(a, b) {
        case 0: a.id < b.id
        case let order: descending ? order > 0 : order < 0
        }
    }
}

public enum SortKey: String, Sendable, CaseIterable {
    case process, remote, proto, state, roundTrip, down, up, age

    /// Busiest first feels natural for numbers, A to Z for names.
    public var startsDescending: Bool { self == .down || self == .up || self == .roundTrip }

    func compare(_ a: Connection, _ b: Connection) -> Int {
        func order<T: Comparable>(_ x: T, _ y: T) -> Int { x < y ? -1 : x > y ? 1 : 0 }
        return switch self {
        // Two apps may differ only in case, such as Claude and claude.
        case .process: a.flow.appKey == b.flow.appKey ? order(a.flow.app, b.flow.app) : order(a.flow.appKey, b.flow.appKey)
        case .remote: order(a.flow.destination, b.flow.destination)
        case .proto: order(a.flow.proto.rawValue, b.flow.proto.rawValue)
        case .state: order(a.stateName, b.stateName)
        case .roundTrip: order(a.stats.roundTrip ?? -1, b.stats.roundTrip ?? -1)
        case .down: order(a.stats.rateIn, b.stats.rateIn)
        case .up: order(a.stats.rateOut, b.stats.rateOut)
        case .age: order(a.openedAt, b.openedAt)
        }
    }
}
