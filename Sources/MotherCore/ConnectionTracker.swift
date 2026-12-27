/// One connection as the console shows it, including a while after it ended.
public struct Connection: Sendable, Identifiable {
    public enum Status: Sendable, Equatable { case held, live, closed(CloseReason), blocked }

    public internal(set) var flow: Flow
    /// Bytes since Mother started, unlike `stats`, which counts from when the connection was opened.
    public internal(set) var counted = Usage()
    /// Bytes sent again since Mother started.
    public internal(set) var resent = 0.0
    /// Whether Mother saw it being opened.
    public internal(set) var isNew = false
    /// How much of it has been taken up in what happened recently.
    var noted = Measure()
    public internal(set) var stats = FlowStats()
    public internal(set) var status: Status
    public let openedAt: Double
    public internal(set) var endedAt: Double?
    /// The same by the calendar, in seconds since 1970. The clock above stands still while the Mac sleeps.
    public internal(set) var openedOn = 0.0, endedOn: Double?
    /// Total rate, one sample per half second.
    public internal(set) var trend = Trend(capacity: 120)
    /// The most the other side has had room for, in bytes, and since when it has had none while nothing got through.
    private var mostRoom = 0.0, fullSince: Double?
    /// The soonest it has been answered, in milliseconds.
    private(set) var soonest = Double.infinity

    /// Whether the other side has stopped receiving. What is sent has to wait until it has read what it already has.
    public func isStalled(at clock: Double) -> Bool { status == .live && fullSince.map { clock - $0 >= 2 } ?? false }

    /// `stats` are the newest numbers, and not yet those of the connection.
    mutating func followRoom(_ stats: FlowStats, at clock: Double) {
        mostRoom = max(mostRoom, stats.window)
        // Seldom exactly zero: what is left may be too little for a packet.
        let isFull = stats.state == .established && stats.window < 8192 && mostRoom >= 16 * max(stats.window, 1024)
        fullSince = !isFull ? nil : stats.bytesOut != self.stats.bytesOut ? clock : fullSince ?? clock
    }

    mutating func followLatency(_ stats: FlowStats) { soonest = min(soonest, stats.roundTrip ?? .infinity, stats.leastRoundTrip ?? .infinity) }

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
        public let country: String, owner: String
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
            destinations[flow.destination] = Destination(country: flow.country, owner: flow.owner, ip: flow.ip)
        }
        destinations[flow.destination]!.connections += 1
        if pids[flow.pid] == nil {
            if pids.count >= Self.maxPIDs, let least = pids.min(by: { $0.value.sum < $1.value.sum }) { pids[least.key] = nil }
            pids[flow.pid] = Usage()
        }
    }
}

extension ProcessSummary {
    func renamed(_ name: String) -> ProcessSummary {
        var new = ProcessSummary(name: name)
        new.open = open; new.rate = rate; new.peak = peak; new.total = total; new.connections = connections; new.blocked = blocked
        new.destinations = destinations; new.hasMoreDestinations = hasMoreDestinations; new.pids = pids; new.trendIn = trendIn; new.trendOut = trendOut; new.totalAtHalf = totalAtHalf
        return new
    }

    mutating func move(_ used: Usage, from old: Flow, to new: Flow, blocked wasBlocked: Bool) {
        if var left = destinations[old.destination] {
            left.usage = Usage(down: max(left.usage.down - used.down, 0), up: max(left.usage.up - used.up, 0))
            left.connections -= 1
            if wasBlocked { left.blocked -= 1 }
            destinations[old.destination] = left.connections > 0 ? left : nil
        }
        var item = destinations[new.destination] ?? Destination(country: new.country, owner: new.owner, ip: new.ip)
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
    /// What has happened during the last hour, for Graphs.
    public private(set) var recent = Recent()
    public private(set) var resolvers: [String: ResolverSummary] = [:]
    /// The latest answers, oldest first.
    public private(set) var answers: [DNSAnswer] = []
    public private(set) var totalIn = 0.0, totalOut = 0.0
    public private(set) var packetsPerSecond = 0.0
    public private(set) var packets = 0.0
    public private(set) var blockedCount = 0
    private(set) var handshakes: [Handshake] = []
    private(set) var lookups: [Lookup] = []
    private(set) var resets: [(time: Double, flow: Flow)] = []
    private(set) var notices: [(time: Double, flow: Flow, notice: Notice)] = []
    private(set) var conflicts: [(time: Double, conflict: Conflict)] = []
    public private(set) var icmpActivity: [(time: Double, date: Double, item: IcmpActivity)] = []
    public private(set) var rawProtocols: [(time: Double, date: Double, item: RawProtocolActivity)] = []
    public private(set) var l2Activity: [(time: Double, date: Double, item: L2Activity)] = []
    public private(set) var unmatchedPackets: [(time: Double, date: Double, item: UnmatchedPacket)] = []
    /// Connections to what is on a list of harmful names.
    public private(set) var harmful: [(time: Double, flow: Flow)] = []
    /// Lookups during the last hour that seem to carry data. Takes some work, so it is only done now and then.
    public private(set) var tunnels: [DNSTunnel] = []
    private var sinceTunnels = 0.0, hasNewLookups = false
    /// When one app has made the others wait.
    public private(set) var crowding = Crowding()
    private var sinceSecond = 0.0, sinceHalf = 0.0
    private var used = Usage()
    /// Whether the source reads packets, and so knows about DNS and why connections end.
    public var seesPackets: Bool
    /// The soonest an answer could come from each country, in milliseconds. Those nearby are missing.
    public var leastLatency: [String: Double] = [:]
    /// The soonest an answer has come from each address.
    private var fastest: [String: Double] = [:]
    private let step: Double
    /// What public lists say about a host.
    public var lists: @Sendable (String) -> Listed? = { _ in nil } { didSet { markListed() } }
    /// What hosts are for.
    public var services = ServiceBook() { didSet { markListed() } }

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
        new.lists = lists
        new.services = services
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
        markListed()
        for c in connections.values where c.isOpen { recognise(c) }
    }

    /// A name is only said when a connection begins. One that was open already when Mother started may have been seen by the Mother before.
    private mutating func recognise(_ c: Connection) {
        let f = c.flow
        guard !f.ip.isEmpty, f.localPort > 0, let i = history.lastIndex(where: {
            // Two connections cannot have the same ends at the same time.
            $0.isRestored && $0.flow.localPort == f.localPort && $0.flow.pid == f.pid && $0.flow.ip == f.ip && $0.flow.port == f.port && $0.flow.transport == f.transport
                && $0.flow.path == f.path && c.openedOn > $0.openedOn - 2 && c.openedOn < ($0.endedOn ?? 0) + 2
        }) else { return }
        let old = history.remove(at: i).flow
        trimmed += 1
        var identity = Identity(host: f.host == nil ? old.host : nil, proto: f.host == nil ? old.proto : nil, security: f.security == nil ? old.security : nil)
        if f.opener == nil { identity.opener = old.opener }
        identify(f.id, identity)
    }

    /// Looks everything up again, as when a list has been fetched.
    private mutating func markListed() {
        var i = connections.startIndex
        while i != connections.endIndex {
            mark(&connections.values[i].flow)
            connections.formIndex(after: &i)
        }
        for j in history.indices { mark(&history[j].flow) }
        trimmed += 1
    }

    private func mark(_ flow: inout Flow) {
        flow.listed = flow.host.flatMap(lists)
        flow.service = services.find(host: flow.host, address: flow.ip, owner: flow.owner)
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
            connections[flow.id]?.isNew = true

        case .existing(let flow, let stats, let age):
            add(flow, .live, age: age)
            connections[flow.id]?.stats = stats
            connections[flow.id]?.followLatency(stats)
            time(flow, stats)
            if let c = connections[flow.id] { recognise(c) }

        case .updated(let id, let stats):
            guard var item = connections[id] else { return }
            if item.stats.state == .connecting, stats.state != .connecting, item.flow.transport == .tcp {
                handshakes.append(Handshake(time: clock, flow: item.flow, outcome: nil))
            }
            let used = Usage(down: max(stats.bytesIn - item.stats.bytesIn, 0), up: max(stats.bytesOut - item.stats.bytesOut, 0))
            self.used += used
            item.counted += used
            item.resent += max(stats.resentBytes - item.stats.resentBytes, 0)
            processes[item.flow.app]?.total += used
            processes[item.flow.app]?.destinations[item.flow.destination]?.usage += used
            processes[item.flow.app]?.pids[item.flow.pid]? += used
            packets += max(stats.packetsIn - item.stats.packetsIn, 0) + max(stats.packetsOut - item.stats.packetsOut, 0)
            if item.flow.transport == .tcp {
                item.followRoom(stats, at: clock)
                item.followLatency(stats)
                crowding.take(item.flow, item.stats, stats, openedAt: item.openedAt, least: item.soonest, at: clock)
            }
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
            hasNewLookups = true
            if resolvers[answer.server] != nil || resolvers.count < 500 { resolvers[answer.server, default: ResolverSummary(server: answer.server)].add(answer) }
            answers.append(answer)
            if answers.count >= 1000 { answers.removeFirst(500) }

        case .noticed(let id, let notice):
            if let flow = connection(id)?.flow { notices.append((clock, flow, notice)) }

        case .conflict(let conflict): conflicts.append((clock, conflict))
        case .icmp(let item): icmpActivity.append((clock, date, item))
        case .rawProtocol(let item): rawProtocols.append((clock, date, item))
        case .l2(let item): l2Activity.append((clock, date, item))
        case .unmatched(let item):
            unmatchedPackets.append((clock, date, item))
            if unmatchedPackets.count > 500 { unmatchedPackets.removeFirst(unmatchedPackets.count - 500) }
        }
    }

    public mutating func advance(_ dt: Double) {
        clock += dt
        var expired: [Connection] = []
        for item in connections.values where item.endedAt.map({ clock - $0 > Self.linger }) ?? false {
            expired.append(item)
        }
        if !expired.isEmpty {
            for item in expired { connections[item.id] = nil }
            expired.sort { $0.id < $1.id }
            history += expired
            archived += expired.count
            // Trimmed now and then instead of moving thousands of items every time.
            if history.count >= Self.historyLimit + 500 {
                history.removeFirst(history.count - Self.historyLimit)
                trimmed += 1
            }
        }

        // Mutate values in-place by index to avoid Copy-on-Write clones of the dictionary buffer.
        var pi = processes.startIndex
        while pi != processes.endIndex {
            processes.values[pi].open = 0
            processes.values[pi].rate = Usage()
            processes.formIndex(after: &pi)
        }
        var sumIn = 0.0, sumOut = 0.0
        for item in connections.values where item.isOpen {
            sumIn += item.stats.rateIn
            sumOut += item.stats.rateOut
            if let index = processes.index(forKey: item.flow.app) {
                processes.values[index].open += 1
                processes.values[index].rate.down += item.stats.rateIn
                processes.values[index].rate.up += item.stats.rateOut
            }
        }
        pi = processes.startIndex
        while pi != processes.endIndex {
            let rate = processes.values[pi].rate
            if rate.down > processes.values[pi].peak.down { processes.values[pi].peak.down = rate.down }
            if rate.up > processes.values[pi].peak.up { processes.values[pi].peak.up = rate.up }
            processes.formIndex(after: &pi)
        }
        totalIn = sumIn
        totalOut = sumOut
        // From the bytes, as some connections come and go within a step.
        if dt > 0 {
            rateIn.append(Float(used.down / dt))
            rateOut.append(Float(used.up / dt))
        }
        used = Usage()
        note()

        sinceHalf += dt
        if sinceHalf >= 0.45 {   // Steps are never exactly as long as asked for
            var ci = connections.startIndex
            while ci != connections.endIndex {
                if connections.values[ci].isOpen {
                    let rate = Float(connections.values[ci].stats.rate)
                    connections.values[ci].trend.append(rate)
                }
                connections.formIndex(after: &ci)
            }
            var idx = processes.startIndex
            while idx != processes.endIndex {
                let total = processes.values[idx].total, before = processes.values[idx].totalAtHalf
                processes.values[idx].trendIn.append(Float((total.down - before.down) / sinceHalf))
                processes.values[idx].trendOut.append(Float((total.up - before.up) / sinceHalf))
                processes.values[idx].totalAtHalf = total
                processes.formIndex(after: &idx)
            }
            sinceHalf = 0
        }
        sinceSecond += dt
        if sinceSecond >= 0.95 {
            packetsPerSecond = (packets - packetsAtSecond) / sinceSecond
            packetsAtSecond = packets
            var rates: [String: Usage] = [:]
            // What goes through a VPN is seen once more on its way out.
            for item in connections.values where item.isOpen && item.stats.rate > 0 && item.flow.proto != .wireguard && item.flow.proto != .openvpn {
                rates[item.flow.app, default: Usage()] += Usage(down: item.stats.rateIn, up: item.stats.rateOut)
            }
            crowding.advance(rates, sinceSecond, at: clock, date: date)
            sinceSecond = 0
            let oldest = clock - Self.windows.last!
            func trim<T>(_ list: inout [T], _ time: (T) -> Double) {
                // The list is in order of time, so only the beginning has to be looked at.
                guard !list.isEmpty else { return }
                if list.count <= Self.mostEvents && time(list[0]) >= oldest { return }
                let old = max(list.firstIndex { time($0) >= oldest } ?? list.count, list.count - Self.mostEvents)
                if old > 0 { list.removeFirst(old) }
            }
            trim(&handshakes) { $0.time }
            trim(&resets) { $0.time }
            trim(&lookups) { $0.time }
            trim(&notices) { $0.time }
            trim(&conflicts) { $0.time }
            trim(&icmpActivity) { $0.time }
            trim(&rawProtocols) { $0.time }
            trim(&l2Activity) { $0.time }
            trim(&unmatchedPackets) { $0.time }
            trim(&harmful) { $0.time }
            sinceTunnels += 1
            if sinceTunnels >= 20, hasNewLookups {
                tunnels = DNSTunnel.find(in: lookups.lazy.map(\.answer))
                (sinceTunnels, hasNewLookups) = (0, false)
            }
        }
    }
    private var packetsAtSecond = 0.0

    /// What there is to tell about apps that make others wait, since last time.
    public mutating func takeCrowding() -> [Alert] { crowding.takeAlerts() }

    /// Takes up what each connection has done since last time, once for every second by the calendar.
    private mutating func note() {
        let second = Int(date) - 1
        guard second != recent.second else { return }
        var items: [(Flow, Measure)] = []
        var ci = connections.startIndex
        while ci != connections.endIndex {
            let c = connections.values[ci]
            let isClosed = if case .closed = c.status { true } else { false }
            var now = Measure(c.counted, opened: c.isNew ? 1 : 0, closed: isClosed ? 1 : 0, resent: c.resent)
            if now != c.noted {
                connections.values[ci].noted = now
                now.used = Usage(down: now.used.down - c.noted.used.down, up: now.used.up - c.noted.used.up)
                now.opened -= c.noted.opened; now.closed -= c.noted.closed; now.resent -= c.noted.resent
                // Only of those that are in use, as it is not measured anew for the others.
                if now.used.sum > 0, let latency = c.stats.roundTrip { now.latency = latency; now.measured = 1 }
                items.append((c.flow, now))
            }
            connections.formIndex(after: &ci)
        }
        recent.add(items, at: second)
    }

    private mutating func add(_ flow: Flow, _ status: Connection.Status, age: Double = 0) {
        var flow = flow
        mark(&flow)
        if flow.listed?.isHarmful == true { harmful.append((clock, flow)) }
        connections[flow.id] = Connection(flow: flow, status: status, openedAt: clock - age, openedOn: date - age)
        if processes[flow.app] == nil, processes.count >= 2_000 {
            processes = processes.filter { $0.value.open > 0 }
        }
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
        if item.flow.host == nil, item.flow.ip != before.ip { mark(&item.flow) }
        if item.flow.host != before.host {
            mark(&item.flow)
            if item.flow.listed?.isHarmful == true { harmful.append((clock, item.flow)) }
        }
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
        if cache.trimmed != trimmed || cache.archived > archived || cache.order != order || cache.filter != filter {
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
}

extension ConnectionTracker {
    /// A copy to show, with made-up names. `VeilTests` finds what has been forgotten here.
    public func covered(by veil: inout Veil) -> ConnectionTracker {
        var new = self
        func cover(_ c: Connection) -> Connection { var c = c; c.flow = veil.cover(c.flow); return c }
        // In the order they came, so that the numbers do not depend on chance.
        for id in connections.keys.sorted() { new.connections[id] = cover(connections[id]!) }
        new.history = history.map(cover)
        new.processes = [:]
        for name in processes.keys.sorted() { let p = veil.cover(processes[name]!); new.processes[p.name] = p }
        new.recent = recent.covered(by: &veil)
        new.resolvers = [:]
        for (server, r) in resolvers {
            var other = ResolverSummary(server: veil.place(server))
            other.count = r.count; other.failed = r.failed; other.missing = r.missing; other.timedOut = r.timedOut; other.latencies = r.latencies
            new.resolvers[other.server] = other
        }
        new.answers = answers.map { veil.cover($0) }
        new.handshakes = handshakes.map { Handshake(time: $0.time, flow: veil.cover($0.flow), outcome: $0.outcome) }
        new.lookups = lookups.map { Lookup(time: $0.time, answer: veil.cover($0.answer)) }
        new.resets = resets.map { ($0.time, veil.cover($0.flow)) }
        new.notices = notices.map { ($0.time, veil.cover($0.flow), $0.notice) }
        new.conflicts = conflicts.map { ($0.time, veil.cover($0.conflict)) }
        new.icmpActivity = icmpActivity.map { ($0.time, $0.date, veil.cover($0.item)) }
        new.rawProtocols = rawProtocols.map { ($0.time, $0.date, veil.cover($0.item)) }
        new.l2Activity = l2Activity.map { ($0.time, $0.date, veil.cover($0.item)) }
        new.unmatchedPackets = unmatchedPackets.map { ($0.time, $0.date, veil.cover($0.item)) }
        new.harmful = harmful.map { ($0.time, veil.cover($0.flow)) }
        new.tunnels = tunnels.map { veil.cover($0) }
        new.crowding = crowding.covered(by: &veil)
        new.fastest = [:]
        for (ip, latency) in fastest { new.fastest[veil.ip(ip)] = latency }
        return new
    }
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
