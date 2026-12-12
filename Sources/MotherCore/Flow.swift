public enum Transport: String, Sendable { case tcp = "TCP", udp = "UDP" }

/// What the connection speaks.
public enum AppProtocol: String, Sendable, CaseIterable {
    case https = "HTTPS", quic = "QUIC", http = "HTTP", ssh = "SSH", imap = "IMAP", smtp = "SMTP"
    case stun = "STUN", postgres = "PostgreSQL", push = "APNs", dns = "DNS", mdns = "mDNS", ntp = "NTP", tls = "TLS", unknown = "Unknown"
}

public enum ConnectionState: String, Sendable {
    case connecting = "Connecting", established = "Established", active = "Active", closing = "Closing"
}

public enum CloseReason: String, Sendable {
    case finished = "Closed", reset = "Reset", refused = "Refused", timedOut = "Timed out"
    /// Given up before there was an answer, for a reason that is not known.
    case abandoned = "Not connected"
    public var isFailure: Bool { self != .finished && self != .abandoned }
}

/// What has been learned about a connection after it was opened. Only what is new is filled in.
public struct Identity: Sendable, Equatable {
    public var host: String?
    public var proto: AppProtocol?
    public var security: Security?
    /// For connections that the kernel knows no address for.
    public var peer: Peer?
    public init(host: String? = nil, proto: AppProtocol? = nil, security: Security? = nil, peer: Peer? = nil) {
        self.host = host; self.proto = proto; self.security = security; self.peer = peer
    }
}

public struct Peer: Sendable, Equatable {
    public let ip: String, port: UInt16
    /// How many more there are.
    public let others: Int
    /// Where the first one is.
    public let country: String
    static let most = 15
}

/// A network connection, regardless of whether it is simulated or real.
public struct Flow: Sendable, Identifiable, Equatable {
    public let id: UInt64
    public let app: String
    /// The name in lower case, kept because tables are sorted by it many times a second.
    let appKey: String
    /// The program itself, which may be a helper of the app.
    public let process: String
    public let pid: Int32
    /// Where the program is. Empty when it is not known.
    public let path: String
    public let transport: Transport
    public internal(set) var proto: AppProtocol
    /// Missing when the app connects straight to an IP address, or when the name is not known.
    public internal(set) var host: String?
    /// Missing when the connection is not encrypted, or when that is not known.
    public internal(set) var security: Security?
    /// Empty when it is not known, as for a UDP port that can send to anyone.
    public internal(set) var ip: String
    public internal(set) var port: UInt16
    /// How many other addresses have been seen at the other end.
    public internal(set) var otherPeers = 0
    public let localIP: String
    public let localPort: UInt16
    /// Two letters. Empty when it is not known.
    public internal(set) var country: String

    public init(id: UInt64, app: String, process: String? = nil, pid: Int32 = 0, transport: Transport = .tcp, proto: AppProtocol = .https,
                host: String?, ip: String, port: UInt16 = 443, localIP: String = "", localPort: UInt16 = 0, country: String = "", path: String = "") {
        self.id = id
        self.app = app
        appKey = app.lowercased()
        self.process = process ?? app
        self.pid = pid
        self.path = path
        self.transport = transport
        self.proto = proto
        self.host = host
        self.ip = ip
        self.port = port
        self.localIP = localIP
        self.localPort = localPort
        self.country = country
    }

    /// The same, with what was learned about it later.
    public init(id: UInt64, app: String, process: String, pid: Int32, transport: Transport, proto: AppProtocol, host: String?, ip: String, port: UInt16,
                localPort: UInt16, country: String, path: String, security: Security?) {
        self.init(id: id, app: app, process: process, pid: pid, transport: transport, proto: proto, host: host, ip: ip, port: port,
                  localPort: localPort, country: country, path: path)
        self.security = security
    }

    mutating func apply(_ identity: Identity) {
        if let host = identity.host { self.host = host }
        if let proto = identity.proto { self.proto = proto }
        if let security = identity.security { self.security = security }
        if let peer = identity.peer { ip = peer.ip; port = peer.port; otherPeers = peer.others; country = peer.country }
    }

    public var destination: String { host ?? address }
    /// On the same network, rather than on the internet.
    public var isNearby: Bool {
        let parts = ip.split(separator: ".").compactMap { UInt8($0) }
        if parts.count == 4 {
            return switch (parts[0], parts[1]) {
            case (10, _), (192, 168), (169, 254), (172, 16...31), (100, 64...127), (224..., _): true
            default: false
            }
        }
        let start = ip.lowercased().prefix(2)
        return ip.contains(":") && ["fe", "fc", "fd", "ff"].contains(start)
    }

    public var address: String {
        ip.isEmpty ? "Not known" : ip + others
    }
    private var others: String { otherPeers == 0 ? "" : " and \(otherPeers)\(otherPeers >= Peer.most ? "+" : "") more" }
    /// Destination and port, written the way it can be pasted elsewhere.
    public var endpoint: String { host.map { Self.join($0, port) } ?? remoteAddress }
    public var remoteAddress: String { ip.isEmpty ? address : Self.join(ip, port) + others }
    public var localAddress: String { localIP.isEmpty ? "Any, port \(localPort)" : Self.join(localIP, localPort) }

    private static func join(_ place: String, _ port: UInt16) -> String {
        port == 0 ? place : place.contains(":") ? "[\(place)]:\(port)" : "\(place):\(port)"
    }

    /// Such as "TCP · HTTPS", or only "TCP" when nothing more is known.
    public var protocolName: String { proto == .unknown ? transport.rawValue : "\(transport.rawValue) · \(proto.rawValue)" }
}

public struct FlowStats: Sendable, Equatable {
    public var state = ConnectionState.connecting
    public var bytesIn: Double = 0
    public var bytesOut: Double = 0
    /// Bytes per second.
    public var rateIn: Double = 0
    public var rateOut: Double = 0
    public var packetsIn: Double = 0
    public var packetsOut: Double = 0
    /// Milliseconds. Missing until it has been measured.
    public var roundTrip: Double?
    /// Sent again because it got lost, and received in the wrong order.
    public var resentBytes = 0.0
    public var outOfOrderBytes = 0.0
    /// How much the other side has room for, in bytes.
    public var window = 0.0
    /// Number of the network interface in use. 0 when it is not known.
    public var interface: UInt32 = 0

    public init() {}
    public var rate: Double { rateIn + rateOut }
    public var bytes: Double { bytesIn + bytesOut }
    /// Enough is lost to be felt. A single lost packet is normal.
    public var isLossy: Bool { resentBytes > 4000 && resentBytes > bytesOut * 0.02 }
}

public struct DNSAnswer: Sendable, Equatable {
    public enum Outcome: String, Sendable { case ok = "OK", notFound = "No such name", serverFailure = "Server failure", timeout = "Timed out" }
    /// Empty when it is not known: macOS asks on behalf of apps.
    public let app: String
    public let host: String
    /// Such as A or AAAA.
    public let kind: String
    public let outcome: Outcome
    /// Milliseconds.
    public let latency: Double
    public let server: String
    public let addresses: [String]

    public init(app: String = "", host: String, kind: String = "A", outcome: Outcome, latency: Double, server: String = "", addresses: [String] = []) {
        self.app = app
        self.host = host
        self.kind = kind
        self.outcome = outcome
        self.latency = latency
        self.server = server
        self.addresses = addresses
    }
}

/// Everything the interface learns about traffic. Simulated and real traffic arrive the same way.
public enum FlowEvent: Sendable {
    case opened(Flow)
    /// Was open before Mother started watching. `age` is in seconds.
    case existing(Flow, FlowStats, age: Double)
    case updated(UInt64, FlowStats)
    /// More is known about who is at the other end.
    case identified(UInt64, Identity)
    case closed(UInt64, CloseReason)
    /// Refused by a rule, or cut while it was open.
    case blocked(Flow)
    /// No rule exists: the user has to answer.
    case undecided(Flow)
    case dns(DNSAnswer)
}
