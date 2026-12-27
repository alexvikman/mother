import Foundation
import MotherCore
import os
import SystemConfiguration

/// The real traffic on this Mac, as events. It can watch but not block.
public struct KernelCapture {
    /// Seconds between readings. Short connections are reported by the kernel anyway, so this only decides how fresh numbers are.
    public static let step = 0.5

    private let statistics: KernelStatistics
    private let engine: PacketEngine
    private let system = SystemSockets()
    private var merge = SocketMerge()
    private var access = PacketAccess(), lookedAtAccess = -Double.infinity
    /// Programs that read or send packets straight through the network card, also those that have stopped. Nil when the kernel does not say.
    public var packetReaders: [PacketReader]? { access.all }
    private var assembler: FlowAssembler
    private var annotator: Annotator
    /// When the databases of countries and owners were made. Nil when there is none.
    public let countriesFrom: Date?, ownersFrom: Date?
    /// Milliseconds by country, see `Distances`.
    public let leastLatency: [String: Double]
    private var reader = InterfaceReader()
    private var askedForResolvers = -Double.infinity
    /// What devices on the local network have said that they are called since it was last taken.
    private var called: [String: String] = [:]
    /// The same for which network card has which address.
    private var cards: [String: String] = [:]

    /// Without `hasNames` it only tells what any program can ask the kernel about.
    public init(hasNames: Bool = true) throws {
        engine = PacketEngine(isIdle: !hasNames)
        assembler = FlowAssembler(start: KernelStatistics.now)
        let countries = AddressBook.countries, owners = AddressBook.owners
        countriesFrom = countries?.built
        ownersFrom = owners?.built
        leastLatency = countries == nil ? [:] : Distances.leastLatency()
        let placeCache = OSAllocatedUnfairLock<[String: Place]>(initialState: [:])
        annotator = Annotator { ip in
            guard !ip.isEmpty else { return Place() }
            if let cached = placeCache.withLock({ $0[ip] }) { return cached }
            let place = Place(country: countries?.country(of: ip) ?? "", owner: owners?.owner(of: ip) ?? "")
            placeCache.withLock { cache in
                if cache.count >= 4096 { cache.removeAll(keepingCapacity: true) }
                cache[ip] = place
            }
            return place
        }
        statistics = try KernelStatistics()
    }

    /// `news` is added to what the packet engine says, for trying things out without it.
    public mutating func poll(adding news: [PacketNews] = []) -> [FlowEvent] {
        let now = KernelStatistics.now
        // The helper is asked when it is known to let this Mother in.
        if case .reading = engine.state { system.start(now) } else { system.stop() }
        let sockets = merge.take(statistics.poll(), system.poll(now), time: now)
        if now - lookedAtAccess > 0.9 {
            lookedAtAccess = now
            access.look(Date().timeIntervalSince1970)
        }
        if now - askedForResolvers > 5 {
            askedForResolvers = now
            let ifMap = Self.ownInterfaces()
            annotator.interfaceByIP = ifMap
            annotator.resolvers = Self.resolvers(own: Set(ifMap.keys))
        }
        let news = engine.drain() + news
        for case .device(let ip, let name) in news where called.count < 1000 { called[ip] = name }
        for case .card(let ip, let card) in news where cards.count < 1000 { cards[ip] = card }
        return annotator.take(assembler.take(sockets.readings, removed: sockets.removed), news, time: now)
    }

    public mutating func takeNames() -> [String: String] {
        defer { called.removeAll() }
        return called
    }

    public mutating func takeCards() -> [String: String] {
        defer { cards.removeAll() }
        return cards
    }

    /// The servers that macOS asks about names, from all networks and VPNs. Empty when they cannot be told, or when one is a program on
    /// this Mac, as that one asks others in its turn.
    private static func resolvers(in folder: String = "/etc/resolver", own: Set<String>) -> Set<String> {
        guard let store = SCDynamicStoreCreate(nil, "Mother" as CFString, nil, nil),
              let all = SCDynamicStoreCopyMultiple(store, nil, ["State:/Network/(Global|Service/[^/]+)/DNS"] as CFArray) as? [String: [String: Any]] else { return [] }
        var found = Set(all.values.flatMap { $0["ServerAddresses"] as? [String] ?? [] })
        // For single domains
        for name in (try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? [] {
            for line in ((try? String(contentsOfFile: folder + "/" + name, encoding: .utf8)) ?? "").split(separator: "\n") {
                let parts = line.split(whereSeparator: \.isWhitespace)
                if parts.count > 1, parts[0] == "nameserver" { found.insert(String(parts[1])) }
            }
        }
        return resolvers(found, own: own)
    }

    static func resolvers(_ found: Set<String>, own: Set<String>) -> Set<String> {
        let all = Set(found.compactMap(plain))
        return all.contains { $0.hasPrefix("127.") || $0 == "::1" || own.contains($0) } ? [] : all
    }

    /// An address as the helper writes it, as the same IPv6 address can be written in many ways. Without the interface.
    private static func plain(_ address: String) -> String? {
        let text = String(address.prefix { $0 != "%" })
        var bytes = in6_addr(), small = in_addr(), room = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        if inet_pton(AF_INET, text, &small) == 1 { return text }
        guard inet_pton(AF_INET6, text, &bytes) == 1, inet_ntop(AF_INET6, &bytes, &room, socklen_t(room.count)) != nil else { return nil }
        return string(room)
    }

    private static func string(_ room: [CChar]) -> String { String(decoding: room.prefix { $0 != 0 }.map(UInt8.init(bitPattern:)), as: UTF8.self) }

    /// Maps each normalized local IPv4/IPv6 address on this Mac to its interface name (e.g. `en0`, `utun4`).
    private static func ownInterfaces() -> [String: String] {
        var list: UnsafeMutablePointer<ifaddrs>?, found: [String: String] = [:]
        guard getifaddrs(&list) == 0 else { return [:] }
        defer { freeifaddrs(list) }
        var next = list
        while let item = next {
            next = item.pointee.ifa_next
            guard let address = item.pointee.ifa_addr, [AF_INET, AF_INET6].contains(Int32(address.pointee.sa_family)) else { continue }
            var room = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(address, socklen_t(address.pointee.sa_len), &room, socklen_t(room.count), nil, 0, NI_NUMERICHOST) == 0,
                  let ip = plain(string(room)) else { continue }
            let iface = item.pointee.ifa_name.map { String(cString: $0) } ?? ""
            if !iface.isEmpty { found[ip] = iface }
        }
        return found
    }

    public var listeners: [Listener] { Array(assembler.listeners.values) }
    /// Active loopback TCP links between two programs on this Mac (local proxies and tunnels).
    public var localLinks: [LocalLink] { assembler.localLinks }
    public mutating func readInterfaces() -> [InterfaceReading] { reader.read() }

    public var packets: PacketEngine.State { engine.state }
    /// Whether programs of macOS itself, and those that run with all rights, can be seen.
    public var seesSystem: Bool { system.isWatching }
    public var hasHelper: Bool { engine.isInstalled }
    /// For when Mother starts: asks for the password at once if it is needed and has not been refused.
    public func offerHelper() { engine.offer() }
    /// macOS asks for an administrator's password if the helper has to be installed.
    public func readPackets() { engine.start() }
    public func installHelper() { engine.install() }
    public func removeHelper() { engine.remove() }
}
