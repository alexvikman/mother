/// The two ends of a connection, which is all a packet says about which connection it belongs to.
public struct Endpoints: Sendable, Hashable {
    public let transport: Transport
    public let localIP: String, localPort: UInt16, remoteIP: String, remotePort: UInt16

    public init(_ transport: Transport, _ localIP: String, _ localPort: UInt16, _ remoteIP: String, _ remotePort: UInt16) {
        self.transport = transport
        self.localIP = localIP; self.localPort = localPort
        self.remoteIP = remoteIP; self.remotePort = remotePort
    }

    init(_ flow: Flow) { self.init(flow.transport, flow.localIP, flow.localPort, flow.ip, flow.port) }
}

/// The encryption two ends agreed on.
public struct Security: Sendable, Equatable {
    public let version: UInt16, cipher: UInt16
    public init(version: UInt16, cipher: UInt16) { self.version = version; self.cipher = cipher }

    /// Versions that should not be used any more.
    public var isWeak: Bool { version < 0x0303 }

    public var description: String {
        let name = switch version {
        case 0x0300: "SSL 3.0"
        case 0x0301: "TLS 1.0"
        case 0x0302: "TLS 1.1"
        case 0x0303: "TLS 1.2"
        case 0x0304: "TLS 1.3"
        default: "TLS"
        }
        let cipher: String? = switch cipher {
        case 0x1301, 0xc02b, 0xc02f, 0x009c, 0x009e: "AES-128-GCM"
        case 0x1302, 0xc02c, 0xc030, 0x009d, 0x009f: "AES-256-GCM"
        case 0x1303, 0xcca8, 0xcca9: "ChaCha20"
        case 0xc009, 0xc013, 0xc023, 0xc027, 0x002f, 0x003c: "AES-128-CBC"
        case 0xc00a, 0xc014, 0xc024, 0xc028, 0x0035, 0x003d: "AES-256-CBC"
        default: nil
        }
        return cipher.map { "\(name), \($0)" } ?? name
    }
}

/// What the packet engine reports, one line of text each.
public enum PacketNews: Sendable, Equatable {
    case name(Endpoints, String, AppProtocol)
    case secure(Endpoints, Security)
    case reset(Endpoints)
    /// Someone uses a UDP port that is open to anyone.
    case peer(Endpoints)
    case dns(DNSAnswer)
    /// Of the helper. Comes first.
    case version(Int)
    case reading([String])
    case failed(String)

    public init?(line: String) {
        let parts = line.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
        guard parts.count >= 2 else { return nil }
        switch parts[0] {
        case "status":
            switch parts[1] {
            case "version":
                guard parts.count == 3, let version = Int(parts[2]) else { return nil }
                self = .version(version)
            case "reading": self = .reading(parts.count > 2 ? parts[2].split(separator: ",").map(String.init) : [])
            case "failed": self = .failed(parts.count > 2 ? parts[2] : "Unknown error")
            default: return nil
            }
        case "dns":
            guard parts.count == 7, let milliseconds = Double(parts[3]) else { return nil }
            let outcome: DNSAnswer.Outcome = switch parts[2] {
            case "ok": .ok
            case "missing": .notFound
            case "timeout": .timeout
            default: .serverFailure
            }
            self = .dns(DNSAnswer(host: parts[5], kind: parts[4], outcome: outcome, latency: milliseconds, server: parts[1],
                                  addresses: parts[6].split(separator: ",").map(String.init)))
        default:
            guard parts.count >= 6, let local = UInt16(parts[3]), let remote = UInt16(parts[5]) else { return nil }
            let ends = Endpoints(parts[1] == "udp" ? .udp : .tcp, parts[2], local, parts[4], remote)
            switch parts[0] {
            case "reset": self = .reset(ends)
            case "peer": self = .peer(ends)
            case "name":
                guard parts.count == 8 else { return nil }
                let proto: AppProtocol = switch parts[7] { case "quic": .quic; case "http": .http; default: remote == 443 ? .https : .tls }
                self = .name(ends, parts[6], proto)
            case "secure":
                guard parts.count == 8, let version = UInt16(parts[6], radix: 16), let cipher = UInt16(parts[7], radix: 16) else { return nil }
                self = .secure(ends, Security(version: version, cipher: cipher))
            default: return nil
            }
        }
    }
}

/// Puts what packets say together with the connections they belong to, whichever is heard of first.
public struct Annotator: Sendable {
    private struct Known {
        let id: UInt64
        var endedAt: Double?
    }
    private struct Early { var identity = Identity(); var isCut = false; var time: Double }

    private var flows: [Endpoints: Known] = [:]
    private var ends: [UInt64: Endpoints] = [:]
    /// About connections not heard of yet.
    private var early: [Endpoints: Early] = [:]
    /// The latest name each address was given as an answer for.
    private var names: [String: String] = [:]
    /// Connections that were cut by the other side.
    private var cut: Set<UInt64> = []
    private struct Loose { let pid: Int32, localIP: String; var seen: [String] = [] }
    /// Connections without a known other end, by local port.
    private var loose: [UInt16: [UInt64: Loose]] = [:]
    /// Who used ports that no connection is known for yet, and when. Short ones are over before the kernel tells of them.
    private var strangers: [UInt16: (key: Endpoints, time: Double)] = [:]

    static let mostNames = 20_000
    private let country: @Sendable (String) -> String?

    /// `country` tells which country an address is in.
    public init(country: @escaping @Sendable (String) -> String? = { _ in nil }) { self.country = country }

    /// `time` is in seconds.
    public mutating func take(_ events: [FlowEvent], _ news: [PacketNews], time: Double) -> [FlowEvent] {
        var result: [FlowEvent] = []
        for item in news { take(item, time, &result) }
        for event in events { take(event, time, &result) }
        // News is slightly late or early at most.
        for (key, known) in flows where known.endedAt.map({ time - $0 > 10 }) ?? false {
            flows[key] = nil
            if ends[known.id] == key { ends[known.id] = nil }
        }
        early = early.filter { time - $0.value.time < 10 }
        strangers = strangers.filter { time - $0.value.time < 3 }
        return result
    }

    private mutating func take(_ news: PacketNews, _ time: Double, _ result: inout [FlowEvent]) {
        func identify(_ key: Endpoints, _ change: (inout Identity) -> Void) {
            if let known = flows[key] {
                var identity = Identity()
                change(&identity)
                result.append(.identified(known.id, identity))
            } else {
                change(&early[key, default: Early(time: time)].identity)
            }
        }
        switch news {
        case .name(let key, let host, let proto): identify(key) { $0.host = host; $0.proto = proto }
        case .secure(let key, let security): identify(key) { $0.security = security }
        case .reset(let key):
            if let known = flows[key] { cut.insert(known.id) } else { early[key, default: Early(time: time)].isCut = true }
        case .peer(let key):
            if loose[key.localPort] == nil, flows[key] == nil { strangers[key.localPort] = (key, time) }
            guard let sockets = loose[key.localPort]?.filter({ $0.value.localIP.isEmpty || $0.value.localIP == key.localIP }),
                  // Programs can share a port, and then there is no telling them apart.
                  Set(sockets.values.map(\.pid)).count == 1 else { return }
            let name = "\(key.remoteIP) \(key.remotePort)"
            for (id, var item) in sockets where !item.seen.contains(name) && item.seen.count <= Peer.most {
                item.seen.append(name)
                loose[key.localPort]?[id] = item
                let first = item.seen[0].split(separator: " ")
                let peer = Peer(ip: String(first[0]), port: UInt16(first[1]) ?? 0, others: item.seen.count - 1, country: country(String(first[0])) ?? "")
                result.append(.identified(id, Identity(host: item.seen.count == 1 ? names[key.remoteIP] : nil, peer: peer)))
            }
        case .dns(let answer):
            if names.count >= Self.mostNames { names.removeAll(keepingCapacity: true) }
            for address in answer.addresses { names[address] = answer.host }
            result.append(.dns(answer))
        case .version, .reading, .failed: break
        }
    }

    private mutating func take(_ event: FlowEvent, _ time: Double, _ result: inout [FlowEvent]) {
        switch event {
        case .opened(var flow):
            let key = Endpoints(flow), known = early.removeValue(forKey: key)
            if known?.isCut == true { cut.insert(flow.id) }
            // What the app itself asked for is certain. What the address was last called is a good guess.
            flow.apply(known?.identity ?? Identity())
            if flow.host == nil { flow.host = names[flow.ip] }
            flow.country = country(flow.ip) ?? ""
            remember(flow, key)
            result.append(.opened(flow))
            if flow.ip.isEmpty, let peer = strangers.removeValue(forKey: flow.localPort) { take(.peer(peer.key), time, &result) }
        case .existing(var flow, let stats, let age):
            flow.country = country(flow.ip) ?? ""
            remember(flow, Endpoints(flow))
            result.append(.existing(flow, stats, age: age))
        case .closed(let id, let reason):
            if let key = ends[id] {
                flows[key]?.endedAt = time
                loose[key.localPort]?[id] = nil
                if loose[key.localPort]?.isEmpty == true { loose[key.localPort] = nil }
            }
            let wasCut = cut.remove(id) != nil
            result.append(.closed(id, !wasCut ? reason : reason == .finished ? .reset : .refused))
        default: result.append(event)
        }
    }

    private mutating func remember(_ flow: Flow, _ key: Endpoints) {
        flows[key] = Known(id: flow.id)
        ends[flow.id] = key
        if flow.transport == .udp, flow.ip.isEmpty { loose[flow.localPort, default: [:]][flow.id] = Loose(pid: flow.pid, localIP: flow.localIP) }
    }
}
