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

    /// Versions and ciphers that should not be used any more.
    public var isWeak: Bool { version < 0x0303 || flaw != nil }

    /// What is wrong with the cipher. Nil for those that hold.
    private var flaw: String? {
        switch cipher {
        case 0x0000...0x0002, 0x002c...0x002e, 0x003b, 0x00b0, 0x00b1, 0x00b4, 0x00b5, 0x00b8, 0x00b9, 0xc001, 0xc006, 0xc00b, 0xc010, 0xc015, 0xc039...0xc03b, 0xc0b4, 0xc0b5: "nothing is encrypted"
        case 0x0003, 0x0006, 0x0008, 0x000b, 0x000e, 0x0011, 0x0014, 0x0017, 0x0019, 0x0026...0x002b: "weakened for export"
        case 0x0018, 0x001a, 0x001b, 0x0034, 0x003a, 0x0046, 0x006c, 0x006d, 0x0089, 0x009b, 0x00a6, 0x00a7, 0x00bf, 0x00c5, 0xc016...0xc019: "nobody vouches for the server"
        case 0x0004, 0x0005, 0x0020, 0x0024, 0x008a, 0x008e, 0x0092, 0xc002, 0xc007, 0xc00c, 0xc011, 0xc033: "RC4"
        case 0x000a, 0x000d, 0x0010, 0x0013, 0x0016, 0x001f, 0x0023, 0x008b, 0x008f, 0x0093, 0xc003, 0xc008, 0xc00d, 0xc012, 0xc01a...0xc01c, 0xc034: "3DES"
        case 0x0009, 0x000c, 0x000f, 0x0012, 0x0015, 0x001e, 0x0022: "DES"
        case 0x0007, 0x0021, 0x0025: "IDEA"
        default: nil
        }
    }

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
        default: flaw
        }
        return cipher.map { "\(name), \($0)" } ?? name
    }
}

/// The encryption of an SSH connection.
public struct Shell: Sendable, Equatable {
    /// Empty for the first version of SSH.
    public let cipher: String
    /// What should not be used any more.
    public let weak: [String]
    public init(cipher: String, weak: [String] = []) { self.cipher = cipher; self.weak = weak }
    /// Nil when there is nothing to say.
    var weakness: String? { weak.isEmpty ? nil : weak.map { $0 == "terrapin" ? "open to the Terrapin attack" : $0 }.joined(separator: ", ") }
    public var description: String { cipher.isEmpty ? "SSH 1" : "SSH, \(cipher.split(separator: "@").first.map(String.init) ?? cipher)" }
}

/// What the packet engine reports, one line of text each.
public enum PacketNews: Sendable, Equatable {
    case name(Endpoints, String, AppProtocol)
    case secure(Endpoints, Security)
    case reset(Endpoints)
    /// Someone uses a UDP port that is open to anyone.
    case peer(Endpoints)
    case dns(DNSAnswer)
    case speaks(Endpoints, AppProtocol)
    case shell(Endpoints, Shell)
    case noticed(Endpoints, Notice)
    case tunnel(Endpoints, AppProtocol, isAnswered: Bool)
    case conflict(Conflict)
    /// What a device on the local network says that it is called.
    case device(ip: String, name: String)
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
        case "conflict":
            guard parts.count == 3 else { return nil }
            self = .conflict(Conflict(ip: parts[1], devices: parts[2].split(separator: ",").map(String.init)))
        case "device":
            guard parts.count == 3 else { return nil }
            self = .device(ip: parts[1], name: parts[2])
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
            case "speaks":
                guard parts.count == 7, let proto = Self.protocols[parts[6]] else { return nil }
                self = .speaks(ends, proto)
            case "shell":
                guard parts.count == 8 else { return nil }
                self = .shell(ends, Shell(cipher: parts[6], weak: parts[7].split(separator: ",").map(String.init)))
            case "password":
                guard parts.count == 7 else { return nil }
                self = .noticed(ends, .password(parts[6]))
            case "weberror":
                guard parts.count == 7, let code = Int(parts[6]) else { return nil }
                self = .noticed(ends, .webError(code))
            case "undelivered":
                guard parts.count == 7, let reason = Undelivered(rawValue: parts[6]) else { return nil }
                self = .noticed(ends, .undelivered(reason))
            case "tunnel":
                guard parts.count == 8, let proto = Self.protocols[parts[6]] else { return nil }
                self = .tunnel(ends, proto, isAnswered: parts[7] == "ok")
            default: return nil
            }
        }
    }

    private static let protocols: [String: AppProtocol] = [
        "ssh": .ssh, "mysql": .mysql, "postgres": .postgres, "redis": .redis, "mqtt": .mqtt, "wireguard": .wireguard, "openvpn": .openvpn,
    ]
}

/// Puts what packets say together with the connections they belong to, whichever is heard of first.
public struct Annotator: Sendable {
    private struct Known {
        let id: UInt64
        var hasName: Bool
        var endedAt: Double?
    }
    private struct Early { var identity = Identity(); var isCut = false; var notices: [Notice] = []; var time: Double }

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
    /// What strangers send should not be able to fill the memory.
    static let mostEarly = 20_000
    private let place: @Sendable (String) -> Place

    /// `place` tells where an address is and who owns it.
    public init(place: @escaping @Sendable (String) -> Place = { _ in Place() }) { self.place = place }

    /// `time` is in seconds.
    public mutating func take(_ events: [FlowEvent], _ news: [PacketNews], time: Double) -> [FlowEvent] {
        var result: [FlowEvent] = []
        for item in news {
            if early.count >= Self.mostEarly { early.removeAll() }
            take(item, time, &result)
        }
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
            if let id = connection(key) {
                var identity = Identity()
                change(&identity)
                if identity.host != nil { flows[key]?.hasName = true }
                result.append(.identified(id, identity))
            } else {
                change(&early[key, default: Early(time: time)].identity)
            }
        }
        func notice(_ key: Endpoints, _ notice: Notice) {
            if let id = connection(key) { result.append(.noticed(id, notice)) }
            else if early[key]?.notices.count ?? 0 < 8 { early[key, default: Early(time: time)].notices.append(notice) }
        }
        switch news {
        case .speaks(let key, let proto): identify(key) { $0.proto = proto }
        case .shell(let key, let shell): identify(key) { $0.shell = shell; $0.proto = .ssh }
        case .noticed(let key, let what): notice(key, what)
        case .tunnel(let key, let proto, let isAnswered):
            identify(key) { $0.proto = proto }
            notice(key, .tunnel(isAnswered: isAnswered))
        case .device(let ip, let name):
            // A name that someone has looked up says more.
            guard names[ip]?.hasSuffix(".local") ?? true else { return }
            remember(name, for: ip)
            for (key, known) in flows where key.remoteIP == ip && !known.hasName {
                flows[key]?.hasName = true
                result.append(.identified(known.id, Identity(host: name)))
            }
        case .conflict(let conflict): result.append(.conflict(conflict))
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
                let peer = Peer(ip: String(first[0]), port: UInt16(first[1]) ?? 0, others: item.seen.count - 1, place: place(String(first[0])))
                result.append(.identified(id, Identity(host: item.seen.count == 1 ? names[key.remoteIP] : nil, peer: peer)))
            }
        case .dns(let answer):
            for address in answer.addresses { remember(answer.host, for: address) }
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
            flow.place = place(flow.ip)
            remember(flow, key)
            result.append(.opened(flow))
            result += (known?.notices ?? []).map { .noticed(flow.id, $0) }
            if flow.ip.isEmpty, let peer = strangers.removeValue(forKey: flow.localPort) {
                take(.peer(peer.key), time, &result)
                if let known = early.removeValue(forKey: peer.key) {
                    result.append(.identified(flow.id, known.identity))
                    result += known.notices.map { .noticed(flow.id, $0) }
                }
            }
        case .existing(var flow, let stats, let age):
            flow.place = place(flow.ip)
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

    private mutating func remember(_ name: String, for address: String) {
        if names.count >= Self.mostNames { names.removeAll(keepingCapacity: true) }
        names[address] = name
    }

    /// Which connection a packet belongs to. For UDP the kernel may only know the port, which is enough if one program has it.
    private func connection(_ key: Endpoints) -> UInt64? {
        if let known = flows[key] { return known.id }
        guard key.transport == .udp, let sockets = loose[key.localPort]?.filter({ $0.value.localIP.isEmpty || $0.value.localIP == key.localIP }),
              Set(sockets.values.map(\.pid)).count == 1 else { return nil }
        let name = "\(key.remoteIP) \(key.remotePort)"
        return sockets.filter { $0.value.seen.contains(name) }.keys.min() ?? sockets.keys.min()
    }

    private mutating func remember(_ flow: Flow, _ key: Endpoints) {
        flows[key] = Known(id: flow.id, hasName: flow.host != nil)
        ends[flow.id] = key
        if flow.transport == .udp, flow.ip.isEmpty { loose[flow.localPort, default: [:]][flow.id] = Loose(pid: flow.pid, localIP: flow.localIP) }
    }
}
