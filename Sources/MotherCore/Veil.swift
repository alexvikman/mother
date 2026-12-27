import Foundation

/// Made-up names in place of real ones, so that Mother can be shown to others. The same thing has the same name for as long as Mother runs.
///
/// What is left as it is: kinds, countries, protocols, ports, process ids, times and amounts. Anything new that could say who someone is has to
/// be covered here. `VeilTests` goes through everything in a tracker and stops at what is not.
public struct Veil: Sendable {
    private enum Part: Sendable { case app, site, device, owner, network, near4, near6, far4, far6, group }
    private struct Name: Sendable, Hashable { let part: Part, text: String }
    private var numbers: [Name: Int] = [:], counts: [Part: Int] = [:]
    /// The parts of each site that have been given a number.
    private var servers: [Int: [String: Int]] = [:]
    /// What has been answered before, as the same few names are asked for thousands of times each second.
    private var apps: [String: String] = [:], hosts: [String: String] = [:], addresses: [String: String] = [:], places: [String: String] = [:]
    /// Most connections in a tracker have ended, and stay as they are.
    private var flows: [UInt64: (real: Flow, made: Flow)] = [:]

    public init() {}

    private static let mostMemo = 20_000, mostNumbers = 50_000

    private mutating func number(_ part: Part, _ text: String) -> Int {
        let name = Name(part: part, text: text)
        if let known = numbers[name] { return known }
        if numbers.count >= Self.mostNumbers { numbers.removeAll(keepingCapacity: true) }
        counts[part, default: 0] += 1
        numbers[name] = counts[part]!
        return counts[part]!
    }

    // MARK: - Names

    public mutating func app(_ name: String) -> String {
        if let known = apps[name] { return known }
        if apps.count >= Self.mostMemo { apps.removeAll(keepingCapacity: true) }
        let new = name.isEmpty ? "" : "App \(number(.app, name))"
        apps[name] = new
        return new
    }
    public mutating func owner(_ name: String) -> String { name.isEmpty ? "" : "Company \(number(.owner, name))" }
    public mutating func network(_ id: String) -> String { "Network \(number(.network, id))" }

    /// Servers of the same site can still be told to belong together.
    public mutating func host(_ name: String) -> String {
        if let known = hosts[name] { return known }
        if hosts.count >= Self.mostMemo { hosts.removeAll(keepingCapacity: true) }
        let new = newHost(name)
        hosts[name] = new
        return new
    }

    private mutating func newHost(_ name: String) -> String {
        guard !name.isEmpty else { return "" }
        let name = name.lowercased()
        if Self.isAddress(name) { return ip(name) }
        guard name.contains("."), !name.hasSuffix(".local") else { return "device-\(number(.device, Self.short(name))).local" }
        let base = TargetResolver.baseDomain(name), site = number(.site, base)
        guard name != base else { return "site-\(site).example" }
        let server = servers[site]?[name] ?? (servers[site]?.count ?? 0) + 1
        if servers[site] == nil, servers.count >= Self.mostMemo { servers.removeAll(keepingCapacity: true) }
        servers[site, default: [:]][name] = server
        return "s\(server).site-\(site).example"
    }

    /// Devices are written both with and without the end that all have.
    private static func short(_ name: String) -> String { let name = name.lowercased(); return name.hasSuffix(".local") ? String(name.dropLast(6)) : name }

    /// Of the same sort as the real one. Those on the internet are from ranges that nobody has: 198.18.0.0/15 and 2001:db8::/32.
    public mutating func ip(_ address: String) -> String {
        if let known = addresses[address] { return known }
        if addresses.count >= Self.mostMemo { addresses.removeAll(keepingCapacity: true) }
        let new = newAddress(address)
        addresses[address] = new
        return new
    }

    private mutating func newAddress(_ address: String) -> String {
        // These are the same on every Mac.
        if address.isEmpty || address.hasPrefix("127.") || ["::1", "::", "0.0.0.0", "255.255.255.255"].contains(address) { return address }
        let isNear = Flow.isNearby(address)
        if address.contains(":") {
            let start = address.lowercased()
            if start.hasPrefix("ff") { return "ff02::\(String(number(.group, start), radix: 16))" }
            return (isNear ? "fe80::" : "2001:db8::") + String(number(isNear ? .near6 : .far6, start), radix: 16)
        }
        if let first = address.split(separator: ".").first.flatMap({ Int($0) }), first >= 224 { return "239.255.0.\(number(.group, address) % 256)" }
        let n = number(isNear ? .near4 : .far4, address)
        return isNear ? "10.\(n >> 16 & 255).\(n >> 8 & 255).\(n & 255)" : "198.\(18 + n >> 16 & 1).\(n >> 8 & 255).\(n & 255)"
    }

    private static func isAddress(_ text: String) -> Bool {
        var four = in_addr(), six = in6_addr()
        let text = String(text.prefix { $0 != "%" })
        return inet_pton(AF_INET, text, &four) == 1 || inet_pton(AF_INET6, text, &six) == 1
    }

    /// Where something goes, which can be a site, an address or the one who owns it.
    public mutating func place(_ name: String) -> String {
        if let known = places[name] { return known }
        let new = if ["", "Local network", "Not known"].contains(name) { name }
            else if Self.isAddress(String(name.prefix { $0 != " " })) || name.contains(".") && !name.contains(" ") { destination(name) }
            else { owner(name) }
        places[name] = new
        return new
    }

    /// The same when it is known not to be an owner.
    private mutating func destination(_ name: String) -> String {
        if name == "Not known" { return name }
        // Such as 10.0.0.1 and 3 more.
        let address = String(name.prefix { $0 != " " })
        return Self.isAddress(address) ? ip(address) + name.dropFirst(address.count) : host(name)
    }

    // MARK: - What holds names

    public mutating func cover(_ f: Flow) -> Flow {
        if let known = flows[f.id], known.real == f { return known.made }
        let new = made(f)
        if flows.count >= 20_000 { flows.removeAll() }
        flows[f.id] = (f, new)
        return new
    }

    private mutating func made(_ f: Flow) -> Flow {
        let name = app(f.app)
        var new = Flow(id: f.id, app: name, process: f.process == f.app ? name : app(f.process), pid: f.pid, transport: f.transport, proto: f.proto, host: f.host.map { host($0) }, ip: ip(f.ip), port: f.port,
                       localIP: ip(f.localIP), localPort: f.localPort, country: f.country, owner: owner(f.owner))
        new.security = f.security; new.refusal = f.refusal; new.opener = f.opener; new.isNameHidden = f.isNameHidden; new.ja4 = f.ja4; new.isHostMismatch = f.isHostMismatch; new.otherPeers = f.otherPeers; new.listed = f.listed
        new.shell = f.shell
        new.service = f.service.map { Service(name: "", kind: $0.kind) }
        new.ancestors = f.ancestors.map { $0 == "launchd" ? "launchd" : app($0) }
        new.script = f.script.isEmpty ? "" : "script"
        return new
    }

    public mutating func cover(_ a: DNSAnswer) -> DNSAnswer {
        DNSAnswer(app: app(a.app), host: host(a.host), kind: a.kind, outcome: a.outcome, latency: a.latency, server: place(a.server), addresses: a.addresses.map { place($0) })
    }

    public mutating func cover(_ c: Conflict) -> Conflict { Conflict(ip: ip(c.ip), devices: c.devices.map { "Device \(number(.device, $0))" }) }

    public mutating func cover(_ i: IcmpActivity) -> IcmpActivity { IcmpActivity(ip: ip(i.ip), packets: i.packets, bytes: i.bytes, maxPayload: i.maxPayload, interface: i.interface) }

    public mutating func cover(_ r: RawProtocolActivity) -> RawProtocolActivity { RawProtocolActivity(ip: ip(r.ip), proto: r.proto, packets: r.packets, bytes: r.bytes, interface: r.interface) }

    public mutating func cover(_ l: L2Activity) -> L2Activity {
        let dst = l.destination.lowercased() == "ff:ff:ff:ff:ff:ff" ? l.destination : "Device \(number(.device, l.destination))"
        return L2Activity(etherType: l.etherType, destination: dst, packets: l.packets, bytes: l.bytes, interface: l.interface)
    }

    public mutating func cover(_ u: UnmatchedPacket) -> UnmatchedPacket {
        UnmatchedPacket(transport: u.transport, remoteIP: ip(u.remoteIP), remotePort: u.remotePort, interface: u.interface)
    }

    public mutating func cover(_ link: LocalLink) -> LocalLink {
        let client = app(link.clientApp), server = app(link.serverApp)
        return LocalLink(clientApp: client, clientProcess: link.clientProcess == link.clientApp ? client : app(link.clientProcess), clientPID: link.clientPID,
                         serverApp: server, serverProcess: link.serverProcess == link.serverApp ? server : app(link.serverProcess), serverPID: link.serverPID, port: link.port)
    }

    public mutating func cover(_ t: DNSTunnel) -> DNSTunnel { DNSTunnel(domain: host(t.domain), names: t.names, letters: t.letters, kinds: t.kinds, example: "") }

    public mutating func cover(_ p: ProcessSummary) -> ProcessSummary {
        var new = p.renamed(app(p.name))
        new.destinations = [:]
        for (name, d) in p.destinations {
            var to = ProcessSummary.Destination(country: d.country, owner: owner(d.owner), ip: ip(d.ip))
            let name = destination(name)
            // Two can have got the same name, such as when they differ only in case.
            to.usage = d.usage; to.connections = d.connections; to.blocked = d.blocked
            if let same = new.destinations[name] { to.usage += same.usage; to.connections += same.connections; to.blocked += same.blocked }
            new.destinations[name] = to
        }
        return new
    }

    public mutating func cover(_ l: Listener) -> Listener {
        let reach: Listener.Reach = if case .address(let ip) = l.reach { .address(self.ip(ip)) } else { l.reach }
        return l.renamed(app: app(l.app), process: app(l.process), reach: reach)
    }

    /// What a network card is called can be the name of a VPN, so only its short name is left.
    public mutating func cover(_ t: InterfaceTracker) -> InterfaceTracker {
        var new = t
        for i in new.all.indices {
            new.all[i].latest.title = new.all[i].latest.name
            new.all[i].latest.addresses = new.all[i].latest.addresses.map { ip($0) }
        }
        return new
    }

    public mutating func cover(_ n: NetworkUsage.Network) -> NetworkUsage.Network {
        var new = n
        new.title = network(n.id)
        new.name = ""
        return new
    }

    public mutating func cover(_ d: Device) -> Device {
        var new = Device(name: d.name.isEmpty ? "" : "device-\(number(.device, Self.short(d.name)))", network: network(d.network), addresses: d.addresses.map { ip($0) }, first: d.first)
        new.maker = owner(d.maker); new.isHiding = d.isHiding; new.isRouter = d.isRouter
        return new
    }

    public mutating func cover(_ r: PacketReader) -> PacketReader {
        var new = r
        if !r.isMother { new.app = app(r.app); new.process = r.process == r.app ? new.app : app(r.process); new.path = "" }
        return new
    }

    /// Says what sort of thing it is, but not what.
    public mutating func cover(_ a: Alert) -> Alert {
        let title = switch a.kind {
        case .app: "An app uses the network for the first time"
        case .changed: "An app is signed by someone else than before"
        case .port: "An app has opened a port"
        case .device: "There is a new device on the network"
        case .settings: "Network settings have changed"
        case .harmful: "An app has contacted a site on a list of harmful ones"
        case .limit: "Much has been used"
        case .wanted: "Something that one of your rules is about has happened"
        case .unusual: "An app uses the network more than usual"
        case .crowded: "An app slows down everything else"
        case .packets: "An app has direct access to the network card"
        case .protection: "A protection in macOS is lower than before"
        case .threat: "Something unusual was seen on the network"
        }
        return Alert(a.kind, title: title, text: "Privacy mode hides the rest.", app: app(a.app), subject: "Hidden", date: a.date)
    }

    public mutating func cover(_ r: Absence.Report) -> Absence.Report {
        Absence.Report(from: r.from, to: r.to, used: r.used, apps: r.apps.map { Absence.App(name: app($0.name), used: $0.used, places: $0.places.map { place($0) }) }, alerts: r.alerts.map { cover($0) })
    }
}
