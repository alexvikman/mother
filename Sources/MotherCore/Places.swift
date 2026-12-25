import Foundation

/// A network that this Mac is on, through one of its interfaces.
public struct NetworkPlace: Sendable, Equatable {
    /// The same each time the Mac is here: the address of the router and of its network card.
    public let id: String
    public let interface: String
    public let router: String
    /// Such as Wi-Fi.
    public let title: String
    /// What is sent costs something, as with a phone that shares its connection.
    public var isMetered = false
    public init(id: String, interface: String, router: String, title: String, isMetered: Bool = false) {
        self.id = id; self.interface = interface; self.router = router; self.title = title; self.isMetered = isMetered
    }
}

/// How this Mac is set to reach others.
public struct NetworkState: Sendable, Equatable {
    /// The most important first.
    public var places: [NetworkPlace] = []
    /// Who is asked about names.
    public var servers: [String] = []
    /// Empty when there is none.
    public var proxy = ""
    public init(places: [NetworkPlace] = [], servers: [String] = [], proxy: String = "") { self.places = places; self.servers = servers; self.proxy = proxy }
}

/// Something on the same network as this Mac. Phones, printers, TVs and computers say what they are called, for AirDrop, AirPlay and the
/// like. The rest are known by who made their network card.
public struct Device: Sendable, Identifiable, Equatable {
    /// Empty when it has not said any.
    public let name: String
    public let network: String
    public internal(set) var addresses: [String] = []
    /// When it was first heard since Mother started, in seconds since 1970.
    public let first: Double
    /// Who made its network card. Empty when that is not known.
    public internal(set) var maker = ""
    /// It has made up the address of its card, as phones do, so nothing tells who made it.
    public internal(set) var isHiding = false
    public var isRouter = false
    public var id: String { "\(network)\t\(name.isEmpty ? address : name)" }
    /// What is known about it besides its name. Empty when that is nothing.
    public var about: String { [isRouter ? "Router" : "", maker.isEmpty ? "" : isRouter ? "made by \(maker)" : "Made by \(maker)"].filter { !$0.isEmpty }.joined(separator: ", ") }
    /// The short kind of address says the most.
    public var address: String { addresses.first { !$0.contains(":") } ?? addresses.first ?? "" }

    /// The name without the end that all have. Nil for those that browsers make up, which are new each time.
    /// Anyone on the network can choose one, also to mislead an assistant that reads it. Real ones have no spaces, so none is left to write with.
    static func name(_ text: String) -> String? {
        let name = String(Alert.tidy(text.hasSuffix(".local") ? String(text.dropLast(6)) : text, 63).map { $0.isLetter || $0.isNumber || "-_.".contains($0) ? $0 : "-" })
        return name.isEmpty || UUID(uuidString: name) != nil ? nil : name
    }

    /// When two are called the same, or one has not noticed that it has come back, it gets a number at the end.
    static func lasting(_ name: String) -> String {
        guard let dash = name.lastIndex(of: "-"), dash != name.startIndex else { return name.lowercased() }
        let end = name[name.index(after: dash)...]
        return (!end.isEmpty && end.count <= 3 && end.allSatisfy(\.isNumber) ? String(name[..<dash]) : name).lowercased()
    }
}

/// Follows how the Mac's networks, and those who are on them, change.
public struct Surroundings: Sendable {
    public private(set) var state = NetworkState()
    private var candidate: NetworkState?
    private var all: [String: Device] = [:]
    /// Said since it was last looked at.
    private var heard: [(name: String, ip: String)] = []
    /// The network cards on each network, by address, and those that have been seen since it was last looked at.
    private struct Card: Sendable { let address: String, maker: String, first: Double }
    private var cards: [String: [String: Card]] = [:]
    private var seen: [String: String] = [:]
    /// Who made a network card.
    public var makers: @Sendable (String) -> String? = { _ in nil }
    private static let mostDevices = 1000
    /// How many have been told about on each network, and since when. A café has new faces all the time.
    private var told: [String: (since: Double, count: Int)] = [:]
    static let mostTold = 5

    public init() {}
    /// Whether the same has been read twice.
    public var isSettled: Bool { candidate == state }

    /// Those on the network the Mac is on now, in order of name. Last come those that have none.
    public private(set) var devices: [Device] = []
    public func device(at ip: String) -> Device? { devices.first { $0.addresses.contains(ip) } }

    private func listed() -> [Device] {
        guard let place = state.places.first else { return [] }
        let cards = cards[place.id] ?? [:]
        func about(_ device: Device) -> Device {
            var device = device
            device.isRouter = device.addresses.contains(place.router)
            guard let card = device.addresses.lazy.compactMap({ cards[$0] }).first else { return device }
            device.maker = card.maker
            device.isHiding = Makers.isMadeUp(card.address)
            return device
        }
        let named = all.values.filter { $0.network == place.id }.sorted { ($0.name.lowercased(), $0.name) < ($1.name.lowercased(), $1.name) }
        let known = Set(named.flatMap(\.addresses)), rest = Dictionary(grouping: cards.filter { !known.contains($0.key) }, by: \.value.address)
        func order(_ ip: String) -> UInt32 { ip.split(separator: ".").reduce(0) { $0 << 8 | (UInt32($1) ?? 0) } }
        let nameless = rest.values.map { items in
            var device = Device(name: "", network: place.id, first: items.map(\.value.first).min()!)
            device.addresses = items.map(\.key).sorted { order($0) < order($1) }
            return device
        }
        return (named + nameless.sorted { order($0.address) < order($1.address) }).map(about)
    }

    /// What a device says that it is called.
    public mutating func hear(_ name: String, for ip: String) {
        guard heard.count < Self.mostDevices, let name = Device.name(name) else { return }
        heard.append((name, ip))
    }

    /// Which network card has an address.
    public mutating func see(_ card: String, at ip: String) { if seen.count < Self.mostDevices || seen[ip] != nil { seen[ip] = card } }

    /// While the Mac moves between networks, what is read is a little of both. So it has to be the same twice.
    public mutating func take(_ new: NetworkState, at date: Double, _ novelty: inout Novelty) -> [Alert] {
        var alerts: [Alert] = []
        defer {
            candidate = new
            devices = listed()
        }
        if new == candidate {
            state = new
            alerts += judge(new, date, &novelty)
        }
        guard state == new, let place = new.places.first else { return alerts }
        novelty.begin(.device, place.id, at: date)
        for (name, ip) in heard {
            let id = Device(name: name, network: place.id, first: date).id, isFirst = all[id] == nil
            if isFirst {
                guard all.count < Self.mostDevices else { continue }
                all[id] = Device(name: name, network: place.id, first: date)
            }
            if !all[id]!.addresses.contains(ip), all[id]!.addresses.count < 20 { all[id]!.addresses.append(ip) }
        }
        heard.removeAll()
        for (ip, card) in seen where cards[place.id]?[ip]?.address != card {
            guard cards[place.id, default: [:]].count < Self.mostDevices || cards[place.id]![ip] != nil else { continue }
            cards[place.id, default: [:]][ip] = Card(address: card, maker: makers(card) ?? "", first: date)
        }
        seen.removeAll()
        if cards.count > 50 { cards = cards.filter { $0.key == place.id } }
        // Also those that were here before, as that shows that they still are.
        for device in listed() where !device.name.isEmpty && novelty.isNew(Seen(.device, place.id, Device.lasting(device.name)), at: date) {
            var count = told[place.id] ?? (date, 0)
            if date - count.since > 86400 { count = (date, 0) }
            count.count += 1
            told[place.id] = count
            guard count.count <= Self.mostTold else { continue }
            alerts.append(Alert(.device, title: "New device on the network: \(device.name)",
                                text: "It has not been seen on \(place.title) before. \(device.maker.isEmpty ? "" : "Its network card is made by \(device.maker). ")Address \(device.address). If you do not know what it is, check who can use your network.\(count.count == Self.mostTold ? " There are many new ones here today, so Mother tells about no more of them until tomorrow." : "")",
                                subject: "\(device.name), \(device.address)", filter: device.address.isEmpty ? "" : "host:\(device.address)", date: date))
        }
        return alerts
    }

    private func judge(_ new: NetworkState, _ date: Double, _ novelty: inout Novelty) -> [Alert] {
        guard let place = new.places.first else { return [] }
        var alerts: [Alert] = []
        let servers = new.servers.filter { novelty.isNew(Seen(.server, place.id, $0), at: date) }
        if !servers.isEmpty {
            alerts.append(Alert(.settings, title: "New name server on \(place.title)",
                                text: "This Mac now asks \(servers.joined(separator: " and ")) where things are. Whoever runs a name server sees what you visit and can send you elsewhere. Turning on a VPN does this. If you did not change anything, check DNS in System Settings.",
                                subject: "Name server \(servers.joined(separator: ", "))", filter: servers.count == 1 ? "host:\(servers[0])" : "", date: date))
        }
        // The settings for a proxy go with the Mac from one network to another. With none, there is only something to learn.
        if novelty.isNew(Seen(.proxy, "", new.proxy), at: date) {
            alerts.append(Alert(.settings, title: "This Mac has been set to use a proxy",
                                text: "What apps send now goes through \(new.proxy). If you did not change it, check Proxies in System Settings, as malware does this to read and change what you visit.",
                                subject: "Proxy \(new.proxy)", date: date))
        }
        return alerts
    }
}

/// How much each network has been used this month.
public struct NetworkUsage: Sendable {
    public struct Network: Sendable, Identifiable, Equatable {
        public let id: String
        public internal(set) var title: String
        /// Given by the user. Empty when it has none.
        public var name = ""
        /// Bytes a month. 0 when there is no limit.
        public var limit = 0.0
        /// The month and the share of the limit that the user has been told about, such as "2026-12 80".
        public internal(set) var told = ""
        /// By day, such as "2026-12-31".
        public internal(set) var days: [String: Usage] = [:]
        public internal(set) var last = 0.0
        public var label: String { name.isEmpty ? title : name }
        public var isChosen: Bool { !name.isEmpty || limit > 0 }

        public init(id: String, title: String, name: String = "", limit: Double = 0, told: String = "", days: [String: Usage] = [:], last: Double = 0) {
            self.id = id; self.title = title; self.name = name; self.limit = limit; self.told = told; self.days = days; self.last = last
        }
        /// `month` is such as "2026-12".
        public func used(in month: String) -> Usage { days.reduce(into: Usage()) { if $1.key.hasPrefix(month) { $0 += $1.value } } }
    }

    /// All that are shared by phones count as one, as it is usually the same plan that pays, and phones look like a new network each time.
    public static let metered = "metered"
    public private(set) var all: [String: Network] = [:]
    public private(set) var current: Set<String> = []
    private var counters: [String: Usage] = [:]
    public private(set) var changed: Set<String> = []
    private static let most = 500

    public init() {}

    public static func id(of place: NetworkPlace) -> String { place.isMetered ? metered : place.id }

    /// From earlier times. What has been counted since the start is added.
    public mutating func restore(_ past: [Network]) {
        for var item in past {
            if let now = all[item.id] {
                for (day, usage) in now.days { item.days[day, default: Usage()] += usage }
                if now.isChosen { item.name = now.name; item.limit = now.limit }
                item.last = now.last
                changed.insert(item.id)
            }
            all[item.id] = item
        }
    }

    /// The counters of interfaces, about once a second. `day` is such as "2026-12-31". Gives those that have reached a limit.
    public mutating func take(_ readings: [InterfaceReading], _ places: [NetworkPlace], day: String, at date: Double) -> [Alert] {
        var alerts: [Alert] = []
        current = Set(places.map(Self.id))
        let interfaces = Dictionary(places.map { ($0.interface, $0) }, uniquingKeysWith: { a, _ in a })
        for reading in readings {
            let before = counters.updateValue(reading.bytes, forKey: reading.name)
            guard let place = interfaces[reading.name] else { continue }
            let id = Self.id(of: place)
            if all[id] == nil {
                guard all.count < Self.most else { continue }
                all[id] = Network(id: id, title: "")
                changed.insert(id)
            }
            all[id]!.title = place.isMetered ? "Phone hotspot" : "\(place.title), \(place.router)"
            all[id]!.last = date
            guard let before else { continue }
            let used = Usage(down: InterfaceTracker.change(before.down, reading.bytes.down), up: InterfaceTracker.change(before.up, reading.bytes.up))
            guard used.sum > 0 else { continue }
            all[id]!.days[day, default: Usage()] += used
            changed.insert(id)
            if let alert = check(id, String(day.prefix(7)), date) { alerts.append(alert) }
        }
        return alerts
    }

    private mutating func check(_ id: String, _ month: String, _ date: Double) -> Alert? {
        let network = all[id]!
        guard network.limit > 0 else { return nil }
        let used = network.used(in: month).sum, share = used / network.limit, level = share >= 1 ? 100 : share >= 0.8 ? 80 : 0
        let parts = network.told.split(separator: " "), told = parts.first.map { $0 == month } == true ? parts.last.flatMap { Int($0) } ?? 0 : 0
        guard level > told else { return nil }
        all[id]!.told = "\(month) \(level)"
        func size(_ bytes: Double) -> String { String(format: "%.1f GB", bytes / 1_000_000_000) }
        return Alert(.limit, title: level == 100 ? "The limit for \(network.label) has been reached" : "\(network.label) is close to its limit",
                     text: "\(size(used)) of \(size(network.limit)) has been used this month, while Mother was open. Mother does not stop the traffic.", subject: "\(network.label), \(size(used)) of \(size(network.limit))", date: date)
    }

    public mutating func choose(_ id: String, name: String? = nil, limit: Double? = nil) {
        guard all[id] != nil else { return }
        if let name { all[id]!.name = Alert.tidy(name, 40) }
        // Something new to tell about.
        if let limit, limit != all[id]!.limit { all[id]!.limit = limit; all[id]!.told = "" }
        changed.insert(id)
    }

    /// Only what the user has chosen stays.
    public mutating func forget() {
        all = all.filter { $0.value.isChosen }
        for id in all.keys { all[id]!.days = [:]; all[id]!.told = "" }
        changed = Set(all.keys)
    }

    public mutating func takeChanged() -> [Network] {
        defer { changed.removeAll() }
        return changed.compactMap { all[$0] }
    }

    /// Those that are in use now first, then those that have been used most this month.
    public func sorted(month: String) -> [Network] {
        all.values.map { ($0, $0.used(in: month).sum) }.filter { $0.1 > 0 || current.contains($0.0.id) || $0.0.isChosen }.sorted {
            let a = current.contains($0.0.id), b = current.contains($1.0.id)
            return a != b ? a : ($1.1, $0.0.id) < ($0.1, $1.0.id)
        }.map(\.0)
    }
}
