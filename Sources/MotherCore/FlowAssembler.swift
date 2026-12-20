/// What the system says about one socket at one moment. Counters run from when the socket was made.
public struct SocketReading: Sendable, Equatable {
    public enum TCPState: String, Sendable {
        case closed = "Closed", listen = "Listen", synSent = "SynSent", synReceived = "SynReceived", established = "Established"
        case closeWait = "CloseWait", finWait1 = "FinWait1", closing = "Closing", lastAck = "LastAck", finWait2 = "FinWait2", timeWait = "TimeWait"
    }

    /// Identifies the socket while it exists.
    public var id: UInt64
    public var app = "", process = "", path = ""
    public var ancestors: [String] = []
    public var script = ""
    public var pid: Int32 = 0
    /// The number of the process that is never used again, and when the socket was made, in the kernel's own unit. 0 when not known.
    public var unique: UInt64 = 0, started: UInt64 = 0
    /// Only the helper can see it, as it belongs to macOS or to a program that runs with all rights.
    public var isSystem = false
    public var transport = Transport.tcp
    public var localIP = "", remoteIP = ""
    public var localPort: UInt16 = 0, remotePort: UInt16 = 0
    /// Stays inside the computer.
    public var isLocal = false
    /// Only for TCP.
    public var state: TCPState?
    public var bytesIn = 0.0, bytesOut = 0.0, packetsIn = 0.0, packetsOut = 0.0
    public var resentBytes = 0.0, outOfOrderBytes = 0.0
    /// Milliseconds.
    public var roundTrip: Double?, leastRoundTrip: Double?
    public var window = 0.0
    public var interface: UInt32 = 0
    /// Seconds since the socket was made, and when this was read.
    public var age = 0.0, time = 0.0

    public init(id: UInt64) { self.id = id }
}

/// Turns readings of sockets into connections that open, change and close.
public struct FlowAssembler: Sendable {
    private struct Sample { let time, bytesIn, bytesOut: Double }
    private struct Open {
        let flow: Flow
        var stats = FlowStats()
        var samples: [Sample]
        var isConnected: Bool
        var age: Double
    }

    /// Giving up sooner than this says nothing about the other side: apps race several addresses and drop the losers.
    static let patience = 3.0

    /// When watching started. Older sockets were there already.
    private let start: Double
    private var open: [UInt64: Open] = [:]
    /// Bytes so far on sockets that are not tied to one address, and so are shown only when they are used.
    private var loose: [UInt64: Double] = [:]
    /// Open ports, by socket.
    public private(set) var listeners: [UInt64: Listener] = [:]
    /// Loopback TCP client sockets, kept only to correlate apps using local proxies or tunnels.
    private struct LocalClient { let app, process, path: String; let pid: Int32; let remotePort: UInt16 }
    private var localClients: [UInt64: LocalClient] = [:]
    /// Ports that were closed lately, and when. Some programs close theirs as soon as someone has come in.
    private var shut: [(listener: Listener, time: Double)] = []
    private var nextID: UInt64 = 1

    public init(start: Double) { self.start = start }

    /// Takes the latest reading of each socket, and which sockets are gone.
    public mutating func take(_ readings: [SocketReading], removed: [UInt64]) -> [FlowEvent] {
        var events: [FlowEvent] = []
        // First, as they tell who opened the others.
        for reading in readings { listeners[reading.id] = Listener(reading) }
        if let now = readings.last?.time { shut.removeAll { now - $0.time > 5 } }
        for reading in readings { take(reading, &events) }
        for id in removed {
            loose[id] = nil
            localClients[id] = nil
            if let listener = listeners.removeValue(forKey: id), listener.transport == .tcp, let now = readings.last?.time { shut.append((listener, now)) }
            if let item = open.removeValue(forKey: id) { events.append(.closed(item.flow.id, Self.reason(item))) }
        }
        return events
    }

    /// Active loopback links between different programs on this Mac (such as an app connecting through an SSH tunnel or local proxy).
    public var localLinks: [LocalLink] {
        guard !localClients.isEmpty else { return [] }
        var byPort: [UInt16: [Listener]] = [:]
        for l in listeners.values where l.transport == .tcp { byPort[l.port, default: []].append(l) }
        var seen = Set<LocalLink>()
        for c in localClients.values {
            guard let servers = byPort[c.remotePort] else { continue }
            for s in servers where s.pid != c.pid {
                seen.insert(LocalLink(clientApp: c.app, clientProcess: c.process, clientPID: c.pid, clientPath: c.path,
                                      serverApp: s.app, serverProcess: s.process, serverPID: s.pid, serverPath: s.path, port: c.remotePort))
            }
        }
        return seen.sorted { ($0.serverApp, $0.port, $0.clientApp, $0.clientPID) < ($1.serverApp, $1.port, $1.clientApp, $1.clientPID) }
    }

    private mutating func take(_ r: SocketReading, _ events: inout [FlowEvent]) {
        if r.isLocal {
            if r.transport == .tcp, r.state != .listen, !r.remoteIP.isEmpty, r.remotePort > 0, !r.app.isEmpty {
                localClients[r.id] = LocalClient(app: r.app, process: r.process, path: r.path, pid: r.pid, remotePort: r.remotePort)
            }
            return
        }
        guard r.state != .listen else { return }
        let hasRemote = !r.remoteIP.isEmpty
        if let current = open[r.id], hasRemote, (current.flow.ip, current.flow.port) != (r.remoteIP, r.remotePort) {
            // The socket was pointed at someone else.
            events.append(.closed(current.flow.id, Self.reason(current)))
            open[r.id] = nil
        }
        if open[r.id] == nil {
            if !hasRemote {
                guard r.transport == .udp else { return }
                let bytes = r.bytesIn + r.bytesOut
                let before = loose.updateValue(bytes, forKey: r.id) ?? (r.age > r.time - start ? bytes : 0)
                guard bytes > before else { return }
            }
            loose[r.id] = nil
            add(r, &events)
        }
        update(r, &events)
    }

    private mutating func add(_ r: SocketReading, _ events: inout [FlowEvent]) {
        let guess = AppProtocol(guessedFrom: r.remotePort, r.transport)
        var flow = Flow(id: nextID, app: r.app, process: r.process, pid: r.pid, transport: r.transport,
                        proto: guess == .unknown ? AppProtocol(guessedFrom: r.localPort, r.transport) : guess,
                        host: nil, ip: r.remoteIP, port: r.remotePort, localIP: r.localIP, localPort: r.localPort,
                        path: r.path, ancestors: r.ancestors, script: r.script)
        flow.opener = opener(r)
        nextID += 1
        // What was sent before Mother started watching is not counted as traffic now.
        let isOld = r.age > r.time - start
        open[r.id] = Open(flow: flow, samples: [isOld ? Sample(time: r.time, bytesIn: r.bytesIn, bytesOut: r.bytesOut)
                                                      : Sample(time: r.time - r.age, bytesIn: 0, bytesOut: 0)],
                          isConnected: false, age: r.age)
        if isOld {
            let stats = Self.stats(r, &open[r.id]!)
            open[r.id]!.stats = stats
            events.append(.existing(flow, stats, age: r.age))
        } else {
            events.append(.opened(flow))
        }
    }

    /// The kernel does not say who opened a connection. The packets do, when they are read, and this is for when they are not.
    private func opener(_ r: SocketReading) -> Opener? {
        guard r.transport == .tcp else { return nil }
        if r.state == .synSent { return .here }
        func isDoor(_ l: Listener) -> Bool {
            guard l.transport == .tcp, l.port == r.localPort else { return false }
            return switch l.reach { case .everyone: true; case .thisMac: false; case .address(let ip): ip == r.localIP }
        }
        if r.state == .synReceived || listeners.values.contains(where: isDoor) || shut.contains(where: { isDoor($0.listener) }) { return .there }
        // Ports for going out are picked from the highest, and those that wait for others are seldom there.
        return r.localPort >= 49152 && r.remotePort < 49152 ? .here : nil
    }

    private mutating func update(_ r: SocketReading, _ events: inout [FlowEvent]) {
        guard var item = open[r.id] else { return }
        let stats = Self.stats(r, &item)
        if stats != item.stats { events.append(.updated(item.flow.id, stats)) }
        item.stats = stats
        item.age = r.age
        open[r.id] = item
    }

    private static func stats(_ r: SocketReading, _ item: inout Open) -> FlowStats {
        if r.transport == .udp || r.bytesIn > 0 || r.state == .established || r.state == .closeWait { item.isConnected = true }
        // Bytes during the last second. A shorter time would turn a few bytes into a high speed.
        let now = Sample(time: r.time, bytesIn: r.bytesIn, bytesOut: r.bytesOut)
        if let last = item.samples.last, now.time > last.time { item.samples.append(now) }
        while item.samples.count > 2, now.time - item.samples[1].time >= 0.95 { item.samples.removeFirst() }
        let base = item.samples[0], elapsed = max(now.time - base.time, 1)

        var s = FlowStats()
        s.state = if r.transport == .udp { .active } else if !item.isConnected { .connecting } else if r.state == .established { .established } else { .closing }
        s.bytesIn = r.bytesIn; s.bytesOut = r.bytesOut
        s.packetsIn = r.packetsIn; s.packetsOut = r.packetsOut
        s.rateIn = max(now.bytesIn - base.bytesIn, 0) / elapsed
        s.rateOut = max(now.bytesOut - base.bytesOut, 0) / elapsed
        s.roundTrip = r.roundTrip
        s.leastRoundTrip = r.leastRoundTrip
        s.resentBytes = r.resentBytes
        s.outOfOrderBytes = r.outOfOrderBytes
        s.window = r.window
        s.interface = r.interface
        return s
    }

    /// The counters do not tell why a connection ended, only whether it ever came through.
    private static func reason(_ item: Open) -> CloseReason {
        item.isConnected ? .finished : item.age >= patience ? .timedOut : .abandoned
    }
}

extension AppProtocol {
    /// The usual meaning of a port, which is all there is to go by without reading packets.
    public init(guessedFrom port: UInt16, _ transport: Transport) {
        self = switch (port, transport) {
        case (443, .tcp): .https
        case (443, .udp): .quic
        case (80, .tcp): .http
        case (53, _), (853, _): .dns
        case (5353, .udp): .mdns
        case (123, .udp): .ntp
        case (22, .tcp): .ssh
        case (143, .tcp), (993, .tcp): .imap
        case (25, .tcp), (465, .tcp), (587, .tcp): .smtp
        case (3478...3481, _), (19302, .udp): .stun
        case (5432, .tcp): .postgres
        case (5223, .tcp): .push
        case (21, .tcp): .ftp
        case (23, .tcp): .telnet
        case (110, .tcp), (995, .tcp): .pop3
        case (3306, .tcp): .mysql
        case (6379, .tcp): .redis
        case (1883, .tcp), (8883, .tcp): .mqtt
        case (51820, .udp): .wireguard
        case (1194, _): .openvpn
        case (445, .tcp): .smb
        case (2049, _): .nfs
        case (548, .tcp): .afp
        default: .unknown
        }
    }
}
