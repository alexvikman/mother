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
    /// How the keys were agreed on. 0 when it is not known, as before TLS 1.3.
    public let group: UInt16
    public let flaws: Flaws

    /// What is wrong besides the version and the cipher.
    public struct Flaws: OptionSet, Sendable {
        public let rawValue: Int
        public init(rawValue: Int) { self.rawValue = rawValue }
        /// Both ends can do better, but did not.
        public static let downgraded = Flaws(rawValue: 1)
        /// What is sent gives away secrets by its length.
        public static let compressed = Flaws(rawValue: 2)
    }

    public init(version: UInt16, cipher: UInt16, group: UInt16 = 0, flaws: Flaws = []) {
        self.version = version; self.cipher = cipher; self.group = group; self.flaws = flaws
    }

    /// Something worse that has been seen is not forgotten for something better that comes after, which may be made up.
    static func learn(_ new: Security, _ known: inout Security?) { if known?.weakness == nil || new.weakness != nil { known = new } }

    /// What should not be used any more. Nil when all is well.
    public var weakness: String? {
        var all: [String] = []
        if flaws.contains(.downgraded) { all.append("an older version than both ends can do") }
        if flaws.contains(.compressed) { all.append("compressed, which gives away secrets") }
        return !all.isEmpty ? all.joined(separator: ", ") : version < 0x0303 || flaw != nil ? description : nil
    }

    /// How the keys were agreed on, and how long that holds. Nil when it is not known.
    public var keyExchange: String? {
        let quantum = [0x11ec: "X25519 and ML-KEM-768", 0x11eb: "P-256 and ML-KEM-768", 0x11ed: "P-384 and ML-KEM-1024", 0x0200: "ML-KEM-512", 0x0201: "ML-KEM-768", 0x0202: "ML-KEM-1024",
                       0x6399: "X25519 and Kyber-768", 0x639a: "P-256 and Kyber-768"] as [UInt16: String]
        let ordinary = [0x0017: "P-256", 0x0018: "P-384", 0x0019: "P-521", 0x001d: "X25519", 0x001e: "X448", 0x0100: "FFDHE-2048", 0x0101: "FFDHE-3072", 0x0102: "FFDHE-4096",
                        0x0103: "FFDHE-6144", 0x0104: "FFDHE-8192"] as [UInt16: String]
        if let name = quantum[group] { return "\(name), made to withstand quantum computers" }
        if let name = ordinary[group] { return "\(name), not safe from future quantum computers" }
        guard group == 0, version < 0x0304 else { return nil }
        return isReadableLater ? "The same key every time, so whoever gets it can read old traffic" : hasNewKeys ? "New keys every time, not safe from future quantum computers" : nil
    }

    /// The key of the server opens everything that has been recorded.
    public var isReadableLater: Bool {
        guard version < 0x0304 else { return false }
        return switch cipher {
        case 0x0001...0x000a, 0x002f, 0x0035, 0x003b...0x003d, 0x0041, 0x0084, 0x0096, 0x009c, 0x009d, 0x00ba, 0x00c0, 0xc050, 0xc051, 0xc09c, 0xc09d, 0xc0a0, 0xc0a1: true
        case 0xc001...0xc005, 0xc00b...0xc00f, 0xc025, 0xc026, 0xc029, 0xc02a, 0xc02d, 0xc02e, 0xc031, 0xc032: true
        default: false
        }
    }
    private var hasNewKeys: Bool {
        switch cipher {
        case 0x0011...0x0016, 0x0032, 0x0033, 0x0038, 0x0039, 0x0040, 0x0067, 0x006a, 0x006b, 0x009e, 0x009f, 0x00a2, 0x00a3: true
        case 0xc006...0xc00a, 0xc010...0xc014, 0xc023, 0xc024, 0xc027, 0xc028, 0xc02b, 0xc02c, 0xc02f, 0xc030, 0xc09e, 0xc09f, 0xc0a2, 0xc0a3, 0xc0ac...0xc0af, 0xcca8...0xccaa: true
        default: false
        }
    }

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

/// Why there was no encrypted connection, and who gave up.
public struct Refusal: Sendable, Equatable {
    /// As numbered in TLS.
    public let code: Int
    public let opener: Opener
    public init(code: Int, by opener: Opener) { self.code = code; self.opener = opener }

    /// It may be someone in between who shows a certificate of their own.
    public var isDistrust: Bool { [42, 43, 44, 45, 46, 48].contains(code) }

    public var description: String {
        let who = opener == .here ? "This Mac" : "The other side"
        return switch code {
        case 44: "\(who) says that the certificate has been revoked"
        case 45: "\(who) says that the certificate has expired"
        case 42, 43, 46, 48: "\(who) does not trust the certificate"
        case 40, 71: "\(who) accepts none of the encryption it was offered"
        case 70: "\(who) accepts none of the TLS versions it was offered"
        case 112: "\(who) does not know the name"
        case 116: "\(who) wants a certificate"
        case 120: "\(who) speaks none of the protocols it was offered"
        case 49: "\(who) denies access"
        case 80: "\(who) failed, for a reason of its own"
        default: "\(who) gave up, with TLS error \(code)"
        }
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
    case refused(Endpoints, Refusal)
    case opened(Endpoints, Opener)
    /// The app has encrypted the name it asks for.
    case hidden(Endpoints)
    /// JA4 TLS/QUIC client fingerprint from a ClientHello.
    case ja4(Endpoints, String)
    case reset(Endpoints)
    /// Someone uses a UDP port that is open to anyone.
    case peer(Endpoints)
    case dns(DNSAnswer)
    case speaks(Endpoints, AppProtocol)
    case shell(Endpoints, Shell)
    case noticed(Endpoints, Notice)
    case tunnel(Endpoints, AppProtocol, isAnswered: Bool)
    case conflict(Conflict)
    case icmp(IcmpActivity)
    case rawProtocol(RawProtocolActivity)
    case l2(L2Activity)
    /// What a device on the local network says that it is called.
    case device(ip: String, name: String)
    /// Which network card has an address on the local network.
    case card(ip: String, card: String)
    /// Of the helper. Comes first.
    case version(Int)
    case reading([String])
    case failed(String)

    public init?(line: String) {
        let parts = line.split(separator: "\t", omittingEmptySubsequences: false)
        guard parts.count >= 2 else { return nil }
        switch parts[0] {
        case "status":
            switch parts[1] {
            case "version":
                guard parts.count == 3, let version = Int(parts[2]) else { return nil }
                self = .version(version)
            case "reading": self = .reading(parts.count > 2 ? parts[2].split(separator: ",").map(String.init) : [])
            case "failed": self = .failed(parts.count > 2 ? String(parts[2]) : "Unknown error")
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
            self = .dns(DNSAnswer(host: String(parts[5]), kind: String(parts[4]), outcome: outcome, latency: milliseconds, server: String(parts[1]),
                                  addresses: parts[6].split(separator: ",").map(String.init)))
        case "conflict":
            guard parts.count == 3 else { return nil }
            self = .conflict(Conflict(ip: String(parts[1]), devices: parts[2].split(separator: ",").map(String.init)))
        case "device":
            guard parts.count == 3 else { return nil }
            self = .device(ip: String(parts[1]), name: String(parts[2]))
        case "card":
            guard parts.count == 3 else { return nil }
            self = .card(ip: String(parts[1]), card: String(parts[2]))
        case "icmp":
            guard parts.count == 5 || parts.count == 6, let packets = Int(parts[2]), let bytes = Int(parts[3]), let maxPayload = Int(parts[4]) else { return nil }
            let interface = parts.count == 6 ? String(parts[5]) : ""
            self = .icmp(IcmpActivity(ip: String(parts[1]), packets: packets, bytes: bytes, maxPayload: maxPayload, interface: interface))
        case "rawproto":
            guard parts.count == 5 || parts.count == 6, let proto = Int(parts[2]), let packets = Int(parts[3]), let bytes = Int(parts[4]) else { return nil }
            let interface = parts.count == 6 ? String(parts[5]) : ""
            self = .rawProtocol(RawProtocolActivity(ip: String(parts[1]), proto: proto, packets: packets, bytes: bytes, interface: interface))
        case "l2":
            guard parts.count == 5 || parts.count == 6, let etherType = UInt16(parts[1], radix: 16), let packets = Int(parts[3]), let bytes = Int(parts[4]) else { return nil }
            let interface = parts.count == 6 ? String(parts[5]) : ""
            self = .l2(L2Activity(etherType: etherType, destination: String(parts[2]), packets: packets, bytes: bytes, interface: interface))
        default:
            guard parts.count >= 6, !parts[4].isEmpty, let local = UInt16(parts[3]), let remote = UInt16(parts[5]) else { return nil }
            let ends = Endpoints(parts[1] == "udp" ? .udp : .tcp, String(parts[2]), local, String(parts[4]), remote)
            switch parts[0] {
            case "reset": self = .reset(ends)
            case "peer": self = .peer(ends)
            case "name":
                guard parts.count == 8 else { return nil }
                let proto: AppProtocol = switch parts[7] { case "quic": .quic; case "http": .http; default: remote == 443 ? .https : .tls }
                self = .name(ends, String(parts[6]), proto)
            case "secure":
                guard parts.count == 10, let version = UInt16(parts[6], radix: 16), let cipher = UInt16(parts[7], radix: 16), let group = UInt16(parts[8], radix: 16) else { return nil }
                var flaws: Security.Flaws = []
                if parts[9].contains("downgraded") { flaws.insert(.downgraded) }
                if parts[9].contains("compressed") { flaws.insert(.compressed) }
                self = .secure(ends, Security(version: version, cipher: cipher, group: group, flaws: flaws))
            case "alert":
                guard parts.count == 8, let code = UInt8(parts[6]), parts[7] == "here" || parts[7] == "there" else { return nil }
                self = .refused(ends, Refusal(code: Int(code), by: parts[7] == "here" ? .here : .there))
            case "opened":
                guard parts.count == 7, parts[6] == "in" || parts[6] == "out" else { return nil }
                self = .opened(ends, parts[6] == "in" ? .there : .here)
            case "hidden": self = .hidden(ends)
            case "ja4":
                guard parts.count == 7, !parts[6].isEmpty else { return nil }
                self = .ja4(ends, String(parts[6]))
            case "speaks":
                guard parts.count == 7, let proto = Self.protocols[String(parts[6])] else { return nil }
                self = .speaks(ends, proto)
            case "shell":
                guard parts.count == 8 else { return nil }
                self = .shell(ends, Shell(cipher: String(parts[6]), weak: parts[7].split(separator: ",").map(String.init)))
            case "password":
                guard parts.count == 7 else { return nil }
                self = .noticed(ends, .password(String(parts[6])))
            case "weberror":
                guard parts.count == 7, let code = Int(parts[6]) else { return nil }
                self = .noticed(ends, .webError(code))
            case "undelivered":
                guard parts.count == 7, let reason = Undelivered(rawValue: String(parts[6])) else { return nil }
                self = .noticed(ends, .undelivered(reason))
            case "tunnel":
                guard parts.count == 8, let proto = Self.protocols[String(parts[6])] else { return nil }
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
    private struct Early { var identity = Identity(); var isCut = false; var isOutgoing = false; var notices: [Notice] = []; var time: Double }

    private var flows: [Endpoints: Known] = [:]
    private var ends: [UInt64: Endpoints] = [:]
    /// About connections not heard of yet.
    private var early: [Endpoints: Early] = [:]
    /// The latest name each address was given as an answer for.
    private var names: [String: String] = [:]
    /// Base domains resolved to each address via DNS, to spot when TLS SNI asks for an unrelated domain.
    private var dnsDomains: [String: Set<String>] = [:]
    /// Connections that were cut by the other side, and when. Anyone can send something that looks like it, so it only explains why
    /// a connection ended if it did so at once.
    private var cut: [UInt64: Double] = [:]
    private static let cutPatience = 10.0
    /// The servers that this Mac is set to ask about names. Only their answers give names to addresses, as a program could otherwise
    /// ask a server of its own, and have it call an address anything. Empty when it is not known.
    public var resolvers: Set<String> = []
    /// Local IP address -> interface name (e.g. `en0`, `utun4`), used to tag unmatched outgoing packets for BPF correlation.
    public var interfaceByIP: [String: String] = [:]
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
        var expiredFlows: [(Endpoints, UInt64)] = []
        for (key, known) in flows where known.endedAt.map({ time - $0 > 10 }) ?? false {
            expiredFlows.append((key, known.id))
        }
        for (key, id) in expiredFlows {
            flows[key] = nil
            if ends[id] == key { ends[id] = nil }
        }
        if !early.isEmpty, early.values.contains(where: { time - $0.time >= 10 }) {
            for (key, item) in early where time - item.time >= 10 {
                if item.isOutgoing, let iface = interfaceByIP[key.localIP], !iface.isEmpty {
                    result.append(.unmatched(UnmatchedPacket(transport: key.transport, remoteIP: key.remoteIP, remotePort: key.remotePort, interface: iface)))
                }
            }
            early = early.filter { time - $0.value.time < 10 }
        }
        if !strangers.isEmpty, strangers.values.contains(where: { time - $0.time >= 3 }) {
            for (port, item) in strangers where time - item.time >= 3 {
                if loose[port] == nil, flows[item.key] == nil, let iface = interfaceByIP[item.key.localIP], !iface.isEmpty {
                    result.append(.unmatched(UnmatchedPacket(transport: item.key.transport, remoteIP: item.key.remoteIP, remotePort: item.key.remotePort, interface: iface)))
                }
            }
            strangers = strangers.filter { time - $0.value.time < 3 }
        }
        return result
    }

    private mutating func take(_ news: PacketNews, _ time: Double, _ result: inout [FlowEvent]) {
        func identify(_ key: Endpoints, outgoing: Bool = false, _ change: (inout Identity) -> Void) {
            if let id = connection(key) {
                var identity = Identity()
                change(&identity)
                if identity.host != nil { flows[key]?.hasName = true }
                result.append(.identified(id, identity))
            } else {
                var item = early[key] ?? Early(time: time)
                change(&item.identity)
                if outgoing { item.isOutgoing = true }
                early[key] = item
            }
        }
        func notice(_ key: Endpoints, _ notice: Notice) {
            if let id = connection(key) { result.append(.noticed(id, notice)) }
            else if early[key]?.notices.count ?? 0 < 8 { early[key, default: Early(time: time)].notices.append(notice) }
        }
        switch news {
        case .speaks(let key, let proto): identify(key, outgoing: true) { $0.proto = proto }
        case .shell(let key, let shell): identify(key) { $0.shell = shell; $0.proto = .ssh }
        case .noticed(let key, let what): notice(key, what)
        case .tunnel(let key, let proto, let isAnswered):
            identify(key, outgoing: true) { $0.proto = proto }
            notice(key, .tunnel(isAnswered: isAnswered))
        case .device(let ip, let name):
            // A name that someone has looked up says more.
            guard names[ip]?.hasSuffix(".local") ?? true else { return }
            remember(name, for: ip)
            for (key, known) in flows where key.remoteIP == ip && !known.hasName {
                flows[key]?.hasName = true
                result.append(.identified(known.id, Identity(host: name)))
            }
        // Nothing that changes a connection.
        case .card: break
        case .conflict(let conflict): result.append(.conflict(conflict))
        case .icmp(let item): result.append(.icmp(item))
        case .rawProtocol(let item): result.append(.rawProtocol(item))
        case .l2(let item): result.append(.l2(item))
        case .name(let key, let host, let proto):
            let base = TargetResolver.baseDomain(host)
            let mismatch = (proto == .https || proto == .tls || proto == .quic)
                && (dnsDomains[key.remoteIP].map { !$0.isEmpty && $0.count <= 3 && !$0.contains(base) } ?? false)
            identify(key, outgoing: true) { $0.host = host; $0.proto = proto; if mismatch { $0.isHostMismatch = true } }
        case .secure(let key, let security): identify(key) { Security.learn(security, &$0.security) }
        case .refused(let key, let refusal):
            identify(key) { $0.refusal = refusal }
            notice(key, .refused(refusal))
        case .opened(let key, let opener): identify(key, outgoing: opener == .here) { Opener.learn(opener, &$0.opener) }
        case .hidden(let key): identify(key, outgoing: true) { $0.isNameHidden = true }
        case .ja4(let key, let fp): identify(key, outgoing: true) { $0.ja4 = fp }
        case .reset(let key):
            if let known = flows[key] { cut[known.id] = time } else { early[key, default: Early(time: time)].isCut = true }
        case .peer(let key):
            if loose[key.localPort] == nil, flows[key] == nil { strangers[key.localPort] = (key, time) }
            guard let sockets = loose[key.localPort]?.filter({ $0.value.localIP.isEmpty || $0.value.localIP == key.localIP }),
                  // Programs can share a port, and then there is no telling them apart.
                  Set(sockets.values.map(\.pid)).count == 1 else { return }
            let name = "\(key.remoteIP) \(key.remotePort)"
            for (id, var item) in sockets where !item.seen.contains(name) && item.seen.count <= Peer.most {
                item.seen.append(name)
                loose[key.localPort]?[id] = item
                let first = item.seen[0].split(separator: " ", omittingEmptySubsequences: false)
                guard first.count >= 2 else { continue }
                let peer = Peer(ip: String(first[0]), port: UInt16(first[1]) ?? 0, others: item.seen.count - 1, place: place(String(first[0])))
                result.append(.identified(id, Identity(host: item.seen.count == 1 ? names[key.remoteIP] : nil, peer: peer)))
            }
        case .dns(let answer):
            if resolvers.isEmpty || resolvers.contains(answer.server) {
                let base = TargetResolver.baseDomain(answer.host)
                for address in answer.addresses {
                    remember(answer.host, for: address)
                    if dnsDomains.count >= Self.mostNames { dnsDomains.removeAll(keepingCapacity: true) }
                    if dnsDomains[address, default: []].count < 8 { dnsDomains[address, default: []].insert(base) }
                }
            }
            result.append(.dns(answer))
        case .version, .reading, .failed: break
        }
    }

    private mutating func take(_ event: FlowEvent, _ time: Double, _ result: inout [FlowEvent]) {
        switch event {
        case .opened(var flow):
            let key = Endpoints(flow), known = early.removeValue(forKey: key)
            if let known, known.isCut { cut[flow.id] = known.time }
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
            if let key = ends.removeValue(forKey: id) {
                if flows[key]?.id == id { flows[key]?.endedAt = time }
                loose[key.localPort]?[id] = nil
                if loose[key.localPort]?.isEmpty == true { loose[key.localPort] = nil }
            }
            let wasCut = cut.removeValue(forKey: id).map { time - $0 < Self.cutPatience } ?? false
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
        if let previous = flows[key], previous.id != flow.id, ends[previous.id] == key {
            ends[previous.id] = nil
        }
        flows[key] = Known(id: flow.id, hasName: flow.host != nil)
        ends[flow.id] = key
        if flow.transport == .udp, flow.ip.isEmpty { loose[flow.localPort, default: [:]][flow.id] = Loose(pid: flow.pid, localIP: flow.localIP) }
    }
}
