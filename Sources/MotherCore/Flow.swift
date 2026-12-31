public enum Transport: String, Sendable { case tcp = "TCP", udp = "UDP" }

/// What the connection speaks.
public enum AppProtocol: String, Sendable, CaseIterable {
    case https = "HTTPS", quic = "QUIC", http = "HTTP", ssh = "SSH", imap = "IMAP", smtp = "SMTP"
    case stun = "STUN", postgres = "PostgreSQL", push = "APNs", dns = "DNS", mdns = "mDNS", ntp = "NTP", tls = "TLS", unknown = "Unknown"
    case ftp = "FTP", telnet = "Telnet", pop3 = "POP3", mysql = "MySQL", redis = "Redis", mqtt = "MQTT", wireguard = "WireGuard", openvpn = "OpenVPN"
    case smb = "SMB", nfs = "NFS", afp = "AFP"

    /// Those that never encrypt anything by themselves.
    public var isCleartext: Bool { [.http, .ftp, .telnet].contains(self) }
    /// Network file-sharing protocols.
    public var isFileSharing: Bool { [.smb, .nfs, .afp].contains(self) }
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

/// Which end something comes from: this Mac or the other one.
public enum Opener: Sendable {
    case here, there

    /// Once the other side is known to have opened a connection, it stays so. It could otherwise send a packet that makes
    /// it look as if this Mac did, and hide from the security check.
    static func learn(_ new: Opener, _ known: inout Opener?) { if known != .there { known = new } }
}

/// What has been learned about a connection after it was opened. Only what is new is filled in.
public struct Identity: Sendable, Equatable {
    public var host: String?
    public var proto: AppProtocol?
    public var security: Security?
    public var shell: Shell?
    public var refusal: Refusal?
    public var opener: Opener?
    public var isNameHidden = false
    /// JA4 TLS/QUIC client fingerprint when seen on this connection.
    public var ja4: String?
    /// True when the SNI host does not match the DNS name resolved for this IP.
    public var isHostMismatch = false
    /// For connections that the kernel knows no address for.
    public var peer: Peer?
    public init(host: String? = nil, proto: AppProtocol? = nil, security: Security? = nil, shell: Shell? = nil, ja4: String? = nil, peer: Peer? = nil) {
        self.host = host; self.proto = proto; self.security = security; self.shell = shell; self.ja4 = ja4; self.peer = peer
    }
}

public struct Peer: Sendable, Equatable {
    public let ip: String, port: UInt16
    /// How many more there are.
    public let others: Int
    /// Where the first one is.
    public let place: Place
    static let most = 15
}

/// What is known about an address without asking anyone.
public struct Place: Sendable, Equatable {
    /// Two letters. Empty when it is not known.
    public var country: String
    /// Who runs the network. Empty when it is not known.
    public var owner: String
    public init(country: String = "", owner: String = "") { self.country = country; self.owner = owner }
}

/// A network connection, regardless of whether it is simulated or real.
public struct Flow: Sendable, Identifiable, Equatable {
    public let id: UInt64
    public let app: String
    /// The name in lower case, kept because tables are sorted by it many times a second.
    public let appKey: String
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
    /// The same for SSH.
    public internal(set) var shell: Shell?
    /// Why there was no encryption. Missing when nobody gave up.
    public internal(set) var refusal: Refusal?
    /// Who asked for the connection. Missing when it is not known, and for UDP, which has no beginning.
    public internal(set) var opener: Opener?
    /// The app has encrypted the name it asks for, so the host is at best a guess.
    public internal(set) var isNameHidden = false
    /// JA4 TLS/QUIC client fingerprint, when packets were read.
    public internal(set) var ja4: String?
    /// True when the name asked for in TLS/QUIC did not match what DNS returned for the address.
    public internal(set) var isHostMismatch = false
    /// Empty when it is not known, as for a UDP port that can send to anyone.
    public internal(set) var ip: String
    public internal(set) var port: UInt16
    /// How many other addresses have been seen at the other end.
    public internal(set) var otherPeers = 0
    public let localIP: String
    public let localPort: UInt16
    public internal(set) var place: Place
    /// What public lists say about the host. Missing when they say nothing, or are not used.
    public internal(set) var listed: Listed?
    /// Who is at the other end and what for. Missing when it is not known.
    public internal(set) var service: Service?
    /// Parent process chain captured when the socket was opened, so short-lived processes keep their origin.
    public var ancestors: [String] = []
    /// Script file or inline marker captured when an interpreter or shell opened the socket.
    public var script = ""
    public var country: String { place.country }
    public var owner: String { place.owner }

    public init(id: UInt64, app: String, process: String? = nil, pid: Int32 = 0, transport: Transport = .tcp, proto: AppProtocol = .https,
                host: String?, ip: String, port: UInt16 = 443, localIP: String = "", localPort: UInt16 = 0, country: String = "", owner: String = "", path: String = "",
                ancestors: [String] = [], script: String = "") {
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
        place = Place(country: country, owner: owner)
        self.ancestors = ancestors
        self.script = script
    }

    /// The same, with what was learned about it later.
    public init(listed: Listed? = nil, service: Service? = nil, id: UInt64, app: String, process: String, pid: Int32, transport: Transport, proto: AppProtocol, host: String?, ip: String, port: UInt16,
                localPort: UInt16, country: String, owner: String, path: String, security: Security?, opener: Opener? = nil, ja4: String? = nil,
                ancestors: [String] = [], script: String = "") {
        self.init(id: id, app: app, process: process, pid: pid, transport: transport, proto: proto, host: host, ip: ip, port: port,
                  localPort: localPort, country: country, owner: owner, path: path, ancestors: ancestors, script: script)
        self.security = security
        self.opener = opener
        self.ja4 = ja4
        self.listed = listed
        self.service = service
    }

    mutating func apply(_ identity: Identity) {
        if let host = identity.host { self.host = host }
        // Mail and databases are also encrypted with TLS, which says less about them.
        if let proto = identity.proto, proto != .tls || self.proto == .unknown { self.proto = proto }
        if let security = identity.security { Security.learn(security, &self.security) }
        if let shell = identity.shell { self.shell = shell }
        if let refusal = identity.refusal { self.refusal = refusal }
        if let opener = identity.opener { Opener.learn(opener, &self.opener) }
        if identity.isNameHidden { isNameHidden = true }
        if let ja4 = identity.ja4 { self.ja4 = ja4 }
        if identity.isHostMismatch { isHostMismatch = true }
        if let peer = identity.peer { ip = peer.ip; port = peer.port; otherPeers = peer.others; place = peer.place }
    }

    /// Nil when it is not known, or when there is none.
    public var encryption: String? { security?.description ?? shell?.description }
    /// What is no longer safe about the encryption.
    public var weakness: String? { security?.weakness ?? shell?.weakness }
    /// The encryption, and what is wrong with it when that cannot be seen from its name.
    public var encryptionNote: String? {
        guard let encryption, let weakness, weakness != encryption else { return encryption }
        return "\(encryption) (\(weakness))"
    }
    public var isCleartext: Bool { proto.isCleartext && encryption == nil }
    /// Without names, what it speaks is told from the port, so then it is only likely.
    public var looksEncrypted: Bool { encryption != nil || [.https, .quic, .ssh, .tls, .wireguard, .openvpn].contains(proto) }

    public var destination: String { host ?? address }
    /// On the same network, rather than on the internet.
    public var isNearby: Bool { Self.isNearby(ip) }
    public static func isNearby(_ ip: String) -> Bool {
        var octet = 0, digits = 0, partCount = 0
        var p0: UInt8 = 0, p1: UInt8 = 0
        var hasColon = false, validV4 = true
        var firstHextet: UInt16 = 0, firstHexDigits = 0, firstHextetValid = true
        for byte in ip.utf8 {
            if byte == 58 { // ':'
                hasColon = true
                validV4 = false
            } else {
                if !hasColon && firstHextetValid {
                    let nibble: UInt16? = switch byte {
                    case 48...57: UInt16(byte - 48)
                    case 65...70: UInt16(byte - 55)
                    case 97...102: UInt16(byte - 87)
                    default: nil
                    }
                    if let nibble, firstHexDigits < 4 {
                        firstHextet = (firstHextet << 4) | nibble
                        firstHexDigits += 1
                    } else {
                        firstHextetValid = false
                    }
                }
                if validV4 {
                    if byte == 46 { // '.'
                        if digits == 0 {
                            validV4 = false
                        } else {
                            if partCount == 0 { p0 = UInt8(octet) }
                            else if partCount == 1 { p1 = UInt8(octet) }
                            partCount += 1
                            if partCount >= 4 { validV4 = false }
                            octet = 0; digits = 0
                        }
                    } else if byte >= 48 && byte <= 57 {
                        octet = octet * 10 + Int(byte - 48)
                        digits += 1
                        if octet > 255 { validV4 = false }
                    } else {
                        validV4 = false
                    }
                }
            }
        }
        if validV4 && digits > 0 {
            if partCount == 0 { p0 = UInt8(octet) }
            else if partCount == 1 { p1 = UInt8(octet) }
            partCount += 1
        }
        if validV4 && partCount == 4 {
            return switch (p0, p1) {
            case (10, _), (192, 168), (169, 254), (172, 16...31), (100, 64...127), (224..., _): true
            default: false
            }
        }
        guard hasColon, firstHextetValid, firstHexDigits > 0 else { return false }
        // Link-local (fe80::/10), unique local (fc00::/7), or multicast (ff00::/8).
        return (firstHextet & 0xffc0) == 0xfe80 || (firstHextet & 0xfe00) == 0xfc00 || (firstHextet & 0xff00) == 0xff00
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
    /// The shortest there has been lately.
    public var leastRoundTrip: Double?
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

/// Something worth knowing that happened on a connection.
public enum Notice: Sendable, Equatable {
    /// Sent so that anyone along the way could read it. Says how, such as FTP.
    case password(String)
    /// The number of a web answer, from 400 and up.
    case webError(Int)
    /// An attempt to open a tunnel, and whether the other side answered.
    case tunnel(isAnswered: Bool)
    /// Something along the way said that what was sent could not be delivered.
    case undelivered(Undelivered)
    /// One side gave up before there was any encryption.
    case refused(Refusal)
}

public enum Undelivered: String, Sendable {
    case network, host, port, refused, lost

    public var description: String {
        switch self {
        case .network: "No way to its network"
        case .host: "Cannot be reached"
        case .port: "Nobody listens on the port"
        case .refused: "Refused by a firewall"
        case .lost: "Lost on the way"
        }
    }
}

/// Two devices on the local network that use the same address at the same time.
public struct Conflict: Sendable, Equatable {
    public let ip: String, devices: [String]
    public init(ip: String, devices: [String]) { self.ip = ip; self.devices = devices }
}

/// Unusual ICMP Echo traffic (large payloads or sustained volume) reported by the packet engine.
public struct IcmpActivity: Sendable, Equatable {
    public let ip: String, packets: Int, bytes: Int, maxPayload: Int, interface: String
    public init(ip: String, packets: Int, bytes: Int, maxPayload: Int, interface: String = "") {
        self.ip = ip; self.packets = packets; self.bytes = bytes; self.maxPayload = maxPayload; self.interface = interface
    }
}

/// Unusual IP protocol traffic outside TCP, UDP and ICMP (such as GRE or IP-in-IP tunnels).
public struct RawProtocolActivity: Sendable, Equatable {
    public let ip: String, proto: Int, packets: Int, bytes: Int, interface: String
    public init(ip: String, proto: Int, packets: Int, bytes: Int, interface: String = "") {
        self.ip = ip; self.proto = proto; self.packets = packets; self.bytes = bytes; self.interface = interface
    }
    public var name: String {
        switch proto {
        case 4: "IP-in-IP"
        case 41: "IPv6-in-IPv4"
        case 47: "GRE"
        case 50: "ESP (IPsec)"
        case 51: "AH"
        case 89: "OSPF"
        case 132: "SCTP"
        default: "IP protocol \(proto)"
        }
    }
}

/// Unusual non-IP, non-ARP Ethernet frame traffic reported by the packet engine.
public struct L2Activity: Sendable, Equatable {
    public let etherType: UInt16, destination: String, packets: Int, bytes: Int, interface: String
    public init(etherType: UInt16, destination: String, packets: Int, bytes: Int, interface: String = "") {
        self.etherType = etherType; self.destination = destination; self.packets = packets; self.bytes = bytes; self.interface = interface
    }
    public var hex: String { String(format: "0x%04x", etherType) }
    public var name: String {
        switch etherType {
        case 0x0842: "Wake-on-LAN (\(hex))"
        case 0x88a2: "ATA over Ethernet (\(hex))"
        case 0x88b5, 0x88b6: "IEEE local experimental (\(hex))"
        case 0x88e5: "MACsec (\(hex))"
        default: "EtherType \(hex)"
        }
    }
}

/// Outgoing TCP/UDP packet activity on an interface that never matched any known kernel socket.
/// Used only for interface+time correlation with contemporary raw BPF senders, never flagged alone.
public struct UnmatchedPacket: Sendable, Equatable {
    public let transport: Transport, remoteIP: String, remotePort: UInt16, interface: String
    public init(transport: Transport, remoteIP: String, remotePort: UInt16, interface: String = "") {
        self.transport = transport; self.remoteIP = remoteIP; self.remotePort = remotePort; self.interface = interface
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
    case noticed(UInt64, Notice)
    case conflict(Conflict)
    case icmp(IcmpActivity)
    case rawProtocol(RawProtocolActivity)
    case l2(L2Activity)
    case unmatched(UnmatchedPacket)
}
