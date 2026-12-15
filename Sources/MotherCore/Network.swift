/// A port that a program on this Mac has open for others.
public struct Listener: Sendable, Identifiable, Equatable {
    public enum Reach: Sendable, Hashable { case everyone, thisMac, address(String) }

    public let id: UInt64
    public let app: String, process: String, path: String
    public let pid: Int32
    public let transport: Transport
    public let port: UInt16
    public let reach: Reach
    /// Only the helper can see it.
    public let isSystem: Bool
    /// Seconds since it was opened, when it was last read.
    public var age: Double

    init?(_ r: SocketReading) {
        guard r.remoteIP.isEmpty, r.localPort > 0, r.state == .listen || r.transport == .udp else { return nil }
        id = r.id; app = r.app; process = r.process; path = r.path; pid = r.pid; transport = r.transport; port = r.localPort; age = r.age; isSystem = r.isSystem
        reach = r.localIP.hasPrefix("127.") || r.localIP == "::1" ? .thisMac : r.localIP.isEmpty ? .everyone : .address(r.localIP)
    }

    private init(_ old: Listener, _ app: String, _ process: String, _ reach: Reach) {
        id = old.id; pid = old.pid; transport = old.transport; port = old.port; age = old.age; isSystem = old.isSystem; path = ""
        self.app = app; self.process = process; self.reach = reach
    }
    /// The same with other names, and without saying where the program is.
    func renamed(app: String, process: String, reach: Reach) -> Listener { Listener(self, app, process, reach) }
}

/// An active loopback connection between two different programs on this Mac, such as an app talking through a local proxy or SSH tunnel.
public struct LocalLink: Sendable, Hashable {
    public let clientApp: String, clientProcess: String, clientPID: Int32, clientPath: String
    public let serverApp: String, serverProcess: String, serverPID: Int32, serverPath: String
    public let port: UInt16

    public init(clientApp: String, clientProcess: String, clientPID: Int32, clientPath: String = "",
                serverApp: String, serverProcess: String, serverPID: Int32, serverPath: String = "", port: UInt16) {
        self.clientApp = clientApp; self.clientProcess = clientProcess; self.clientPID = clientPID; self.clientPath = clientPath
        self.serverApp = serverApp; self.serverProcess = serverProcess; self.serverPID = serverPID; self.serverPath = serverPath
        self.port = port
    }
}

/// Counters of a network interface since the Mac started.
public struct InterfaceReading: Sendable {
    public var name: String, title: String
    public var index: UInt32 = 0
    public var isUp = false
    public var addresses: [String] = []
    public var mtu = 0
    /// Bits per second. 0 when it is not known.
    public var speed = 0.0
    public var bytes = Usage(), packets = Usage(), errors = Usage()
    /// Packets thrown away on arrival because there was no room.
    public var dropped = 0.0

    public init(name: String, title: String) { self.name = name; self.title = title }
}

public struct InterfaceSummary: Sendable, Identifiable {
    public internal(set) var latest: InterfaceReading
    public internal(set) var rate = Usage(), packetRate = Usage(), peak = Usage()
    /// Since Mother started.
    public internal(set) var total = Usage(), errors = Usage()
    public internal(set) var dropped = 0.0
    /// Last minute.
    public internal(set) var trendIn: Trend, trendOut: Trend
    public var id: String { latest.name }
    public var hasProblems: Bool { errors.sum + dropped > 0 }
}

/// Turns counters of interfaces into rates.
public struct InterfaceTracker: Sendable {
    public internal(set) var all: [InterfaceSummary] = []
    private let step: Double

    public init(step: Double) { self.step = step }

    public mutating func take(_ readings: [InterfaceReading], _ dt: Double) {
        guard dt > 0 else { return }
        all = readings.map { new in
            guard var s = all.first(where: { $0.id == new.name }) else {
                let trend = Trend(capacity: Int((60 / step).rounded()))
                return InterfaceSummary(latest: new, trendIn: trend, trendOut: trend)
            }
            func change(_ a: Usage, _ b: Usage) -> Usage { Usage(down: Self.change(a.down, b.down), up: Self.change(a.up, b.up)) }
            let old = s.latest, bytes = change(old.bytes, new.bytes), packets = change(old.packets, new.packets)
            s.latest = new
            s.rate = Usage(down: bytes.down / dt, up: bytes.up / dt)
            s.packetRate = Usage(down: packets.down / dt, up: packets.up / dt)
            s.peak = Usage(down: max(s.peak.down, s.rate.down), up: max(s.peak.up, s.rate.up))
            s.total += bytes
            s.errors += change(old.errors, new.errors)
            s.dropped += Self.change(old.dropped, new.dropped)
            s.trendIn.append(Float(s.rate.down))
            s.trendOut.append(Float(s.rate.up))
            return s
        }
    }

    /// Some counters start over at 4 GB, and all do when an interface is made anew.
    static func change(_ before: Double, _ now: Double) -> Double {
        if now >= before { return now - before }
        let wrapped = now + 4_294_967_296 - before
        return before < 4_294_967_296 && wrapped < 2_147_483_648 ? wrapped : 0
    }

    public mutating func clear() {
        for i in all.indices {
            all[i].peak = Usage(); all[i].total = Usage(); all[i].errors = Usage(); all[i].dropped = 0
        }
    }

    public func title(of index: UInt32) -> String? {
        all.first { $0.latest.index == index }.map { $0.latest.title == $0.id ? $0.id : "\($0.latest.title) (\($0.id))" }
    }

    public var finding: Finding {
        let bad = all.filter(\.hasProblems)
        return Finding(title: "Interfaces", severity: bad.isEmpty ? .good : .warning, verdict: bad.isEmpty ? "Good" : "Errors",
                       summary: bad.isEmpty ? "No errors or lost packets" : "Errors or lost packets on \(bad.count)", window: "since start",
                       evidence: bad.map { .init(app: $0.latest.title, subject: $0.id,
                                                 detail: "\(Int($0.errors.sum)) errors, \(Int($0.dropped)) dropped", filter: "") })
    }
}

/// How a name server has been answering since Mother started.
public struct ResolverSummary: Sendable, Identifiable {
    public let server: String
    public internal(set) var count = 0, failed = 0, missing = 0, timedOut = 0
    /// Milliseconds, the latest ones.
    var latencies: [Double] = []
    public var id: String { server }

    mutating func add(_ answer: DNSAnswer) {
        count += 1
        switch answer.outcome {
        case .ok: break
        case .notFound: missing += 1
        case .serverFailure: failed += 1
        case .timeout: timedOut += 1
        }
        guard answer.outcome != .timeout else { return }
        if latencies.count >= 500 { latencies.removeFirst(100) }
        latencies.append(answer.latency)
    }

    /// `share` 0.5 is the median.
    public func latency(_ share: Double) -> Double? {
        let sorted = latencies.sorted()
        return sorted.isEmpty ? nil : sorted[min(Int(Double(sorted.count) * share), sorted.count - 1)]
    }
}
