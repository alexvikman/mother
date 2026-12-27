import Foundation
import Testing
@testable import MotherCore

@Suite struct VeilTests {
    /// Every text anywhere inside something.
    private func texts(in value: Any, _ found: inout Set<String>) {
        if let text = value as? String { found.insert(text); return }
        if value is ServiceBook { return }
        for child in Mirror(reflecting: value).children { texts(in: child.value, &found) }
    }

    private let secrets = ["dropbox", "safari", "alexander", "acme", "9.9.9.9", "1.1.1.1", "192.168.1.7", "2a00", "fd12", "66:77", "datadog", "evil", "nordic"]

    private func leaks(_ value: Any) -> [String] {
        var found: Set<String> = []
        texts(in: value, &found)
        #expect(found.count > 1)
        return found.filter { text in secrets.contains { text.lowercased().contains($0) } }.sorted()
    }

    /// Something of everything a tracker can hold.
    private func busyTracker() -> ConnectionTracker {
        var t = ConnectionTracker(step: 1)
        t.lists = { $0.contains("acme") ? .malware : nil }
        t.leastLatency = ["US": 1]
        t.date = 1_000_000
        func flow(_ id: UInt64, _ app: String, _ host: String?, _ ip: String) -> Flow {
            Flow(id: id, app: app, process: app + " Helper", pid: 7, host: host, ip: ip, localIP: "192.168.1.7", localPort: 5000, country: "US", owner: "Nordic Datadog, Inc.", path: "/Users/alexander/\(app)", ancestors: ["Dropbox", "launchd"], script: "/Users/alexander/evil.py")
        }
        var stats = FlowStats()
        stats.roundTrip = 20; stats.bytesIn = 5000; stats.bytesOut = 100
        let all = [flow(1, "Dropbox", "api.acme.com", "9.9.9.9"), flow(2, "Safari", "www.acme.com", "2a00::9"), flow(3, "Safari", "alexanders-mac.local", "fd12::1"), flow(4, "Dropbox", nil, "9.9.9.9"), flow(5, "Safari", "acme.com", "9.9.9.9")]
        for f in all { t.handle(.opened(f)) }
        t.advance(1)
        stats.state = .established
        for f in all { t.handle(.updated(f.id, stats)) }
        t.date += 1; t.advance(1)
        t.date += 1; t.advance(1)
        let letters = Array("abcdefghijklmnopqrstuvwxyz234567")
        for i in 0..<60 {
            let code = String((0..<30).map { (n: Int) -> Character in letters[(i * 7 + n * n * 5 + i * n) % 32] }), host = "\(code)\(i).evil.com"
            t.handle(.dns(DNSAnswer(app: "Dropbox", host: host, kind: "TXT", outcome: .ok, latency: Double(i), server: "1.1.1.1", addresses: ["9.9.9.9", "cdn.acme.com"])))
        }
        t.handle(.noticed(1, .password("FTP")))
        t.handle(.conflict(Conflict(ip: "192.168.1.7", devices: ["22:33:44:55:66:77"])))
        t.handle(.icmp(IcmpActivity(ip: "9.9.9.9", packets: 40, bytes: 12_000, maxPayload: 300, interface: "en0")))
        t.handle(.rawProtocol(RawProtocolActivity(ip: "9.9.9.9", proto: 47, packets: 5, bytes: 600, interface: "en0")))
        t.handle(.l2(L2Activity(etherType: 0x88b5, destination: "22:33:44:55:66:77", packets: 8, bytes: 960, interface: "en0")))
        t.handle(.unmatched(UnmatchedPacket(transport: .udp, remoteIP: "9.9.9.9", remotePort: 9999, interface: "en0")))
        t.handle(.closed(2, .reset))
        t.handle(.blocked(flow(6, "Safari", "ads.acme.com", "9.9.9.9")))
        t.handle(.closed(5, .finished))
        for _ in 0..<30 { t.date += 1; t.advance(1) }
        return t
    }

    @Test func nothingInATrackerIsLeft() {
        let t = busyTracker()
        #expect(!leaks(t).isEmpty && !t.tunnels.isEmpty && !t.harmful.isEmpty && !t.history.isEmpty && !t.recent.logs[0].isEmpty)
        var veil = Veil()
        let covered = t.covered(by: &veil)
        #expect(leaks(covered) == [])
        #expect(covered.findings(window: 3600).flatMap { f in f.evidence.map { "\($0.app) \($0.subject) \($0.detail) \($0.filter)" } + [f.summary, f.verdict] }.filter { text in secrets.contains { text.lowercased().contains($0) } } == [])
        // The numbers are the same.
        #expect(covered.connections.count == t.connections.count && covered.history.count == t.history.count && covered.processes.count == t.processes.count)
        #expect(covered.processes.values.map(\.total.down).sorted() == t.processes.values.map(\.total.down).sorted())
        #expect(covered.connections[1]?.flow.service?.kind == t.connections[1]?.flow.service?.kind && covered.connections[1]?.flow.country == "US")
        // Filters, such as those of findings, look for the new names.
        let flow = covered.connections[1]!.flow
        #expect(covered.sorted(by: .process, descending: false, where: ConnectionFilter("process:\"\(flow.app)\" host:\(flow.host!)")).map(\.id) == [1])
        #expect(covered.processes[flow.app]?.destinations[flow.destination] != nil)
        #expect(covered.known(.process).allSatisfy { $0.hasPrefix("App ") })
    }

    @Test func theSameThingKeepsItsName() {
        var veil = Veil()
        let t = busyTracker(), first = t.covered(by: &veil), second = t.covered(by: &veil)
        #expect(first.connections.mapValues(\.flow) == second.connections.mapValues(\.flow))
        #expect(veil.app("Dropbox") == veil.app("Dropbox") && veil.app("Dropbox") != veil.app("Safari"))
        let (www, api) = (veil.host("www.acme.com"), veil.host("API.acme.com"))
        #expect(www != api && TargetResolver.baseDomain(www) == TargetResolver.baseDomain(api) && TargetResolver.baseDomain(www) == veil.host("acme.com"))
        #expect(veil.host("Alexanders-iPhone.local") == veil.host("alexanders-iphone") && veil.place("Nordic Datadog, Inc.") == veil.owner("Nordic Datadog, Inc."))
    }

    @Test func addressesStayOfTheSameSort() {
        var veil = Veil()
        for ip in ["192.168.1.7", "10.0.0.1", "fe80::1%en0", "fd12::1", "9.9.9.9", "2a00::9", "224.0.0.251", "ff02::fb", "127.0.0.1", "::1", ""] {
            let new = veil.ip(ip)
            #expect(Flow.isNearby(new) == Flow.isNearby(ip) && new.contains(":") == ip.contains(":"), "\(ip) \(new)")
        }
        #expect(veil.ip("127.0.0.1") == "127.0.0.1" && veil.place("9.9.9.9 and 3 more") == veil.ip("9.9.9.9") + " and 3 more")
        let many = Set((0..<70_000).map { veil.ip("8.\($0 >> 16).\($0 >> 8 & 255).\($0 & 255)") })
        #expect(many.count == 70_000 && many.allSatisfy { $0.hasPrefix("198.18.") || $0.hasPrefix("198.19.") })
    }

    @Test func coversWhatIsBesideTheTracker() {
        var veil = Veil()
        for kind in [Alert.Kind.app, .changed, .port, .device, .settings, .harmful, .limit, .wanted, .unusual, .crowded, .packets, .protection, .threat] {
            #expect(leaks(veil.cover(Alert(kind, title: "Dropbox", text: "Alexander", app: "Dropbox", subject: "acme.com", filter: "app:dropbox", date: 1))) == [])
        }
        var interfaces = InterfaceTracker(step: 1), reading = InterfaceReading(name: "utun4", title: "Acme VPN")
        reading.addresses = ["192.168.1.7", "2a00::1"]
        interfaces.take([reading], 1)
        #expect(leaks(veil.cover(interfaces)) == [])
        #expect(leaks(veil.cover(Device(name: "Alexanders-iPhone", network: "acme", addresses: ["192.168.1.7"], first: 1))) == [])
        var bulb = Device(name: "", network: "acme", addresses: ["192.168.1.7"], first: 1)
        bulb.maker = "Acme Bulbs"
        #expect(leaks(veil.cover(bulb)) == [] && veil.cover(bulb).name == "" && !veil.cover(bulb).maker.isEmpty)
        var socket = SocketReading(id: 1)
        socket.app = "Dropbox"; socket.process = "Dropbox Helper"; socket.path = "/Users/alexander/Dropbox"; socket.localPort = 80; socket.state = .listen; socket.localIP = "192.168.1.7"
        let listener = Listener(socket)!
        #expect(leaks(veil.cover(listener)) == [] && veil.cover(listener).port == 80 && veil.cover(listener).id == listener.id)
        let report = Absence.Report(from: 0, to: 1, used: Usage(), apps: [.init(name: "Dropbox", used: Usage(), places: ["api.acme.com", "9.9.9.9 and 3 more"])], alerts: [Alert(.app, title: "Dropbox", text: "x", subject: "y", date: 1)])
        #expect(leaks(veil.cover(report)) == [])
    }
}
