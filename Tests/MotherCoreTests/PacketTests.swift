import Testing
@testable import MotherCore

@Suite struct PacketTests {
    private func flow(_ id: UInt64, ip: String = "9.9.9.9", localPort: UInt16 = 5000, host: String? = nil) -> Flow {
        Flow(id: id, app: "Safari", process: "Safari", pid: 1, transport: .tcp, proto: .https, host: host, ip: ip, port: 443,
             localIP: "10.0.0.2", localPort: localPort)
    }
    private func stats(bytesIn: Double, bytesOut: Double) -> FlowStats {
        var s = FlowStats()
        s.bytesIn = bytesIn; s.bytesOut = bytesOut
        return s
    }
    private let key = Endpoints(.tcp, "10.0.0.2", 5000, "9.9.9.9", 443)

    @Test func readsLines() {
        #expect(PacketNews(line: "name\ttcp\t10.0.0.2\t5000\t9.9.9.9\t443\ta.se\ttls") == .name(key, "a.se", .https))
        #expect(PacketNews(line: "secure\ttcp\t10.0.0.2\t5000\t9.9.9.9\t443\t0304\t1301\t11ec\t") == .secure(key, Security(version: 0x304, cipher: 0x1301, group: 0x11ec)))
        #expect(PacketNews(line: "reset\ttcp\t10.0.0.2\t5000\t9.9.9.9\t443") == .reset(key))
        #expect(PacketNews(line: "status\treading\ten0,utun3") == .reading(["en0", "utun3"]))
        #expect(PacketNews(line: "status\treading\t") == .reading([]))
        #expect(PacketNews(line: "status\tversion\t3") == .version(3))
        #expect(PacketNews(line: "dns\t1.1.1.1\tmissing\t12.5\tA\tno.se\t") ==
            .dns(DNSAnswer(host: "no.se", kind: "A", outcome: .notFound, latency: 12.5, server: "1.1.1.1")))
        for bad in ["", "name", "name\ttcp\tx\t99999\ty\t1\tz\ttls", "dns\t1\tok\tx\tA\tb\t", "status\tother", "junk\t1\t2\t3\t4\t5"] {
            #expect(PacketNews(line: bad) == nil)
        }
    }

    private func hosts(_ events: [FlowEvent]) -> [String?] {
        events.map { switch $0 { case .opened(let f): f.host; case .identified(_, let i): i.host; default: "other" } }
    }

    @Test func namesArriveInAnyOrder() {
        var a = Annotator()
        #expect(hosts(a.take([.opened(flow(1))], [], time: 1)) == [nil])
        #expect(hosts(a.take([], [.name(key, "a.se", .https)], time: 2)) == ["a.se"])
        // The name first, then the connection
        let second = Endpoints(.tcp, "10.0.0.2", 5001, "9.9.9.9", 443)
        #expect(a.take([], [.name(second, "b.se", .https)], time: 3).isEmpty)
        #expect(hosts(a.take([.opened(flow(2, localPort: 5001))], [], time: 3.5)) == ["b.se"])
    }

    @Test func dnsIsAGuessAndTheHelloIsCertain() {
        var a = Annotator()
        _ = a.take([], [.dns(DNSAnswer(host: "guess.se", outcome: .ok, latency: 1, addresses: ["9.9.9.9"]))], time: 1)
        #expect(hosts(a.take([.opened(flow(1))], [], time: 2)) == ["guess.se"])
        #expect(hosts(a.take([.opened(flow(2))], [.name(key, "sure.se", .https)], time: 3)).contains("sure.se"))
    }

    @Test func reusedPortsDoNotInheritNames() {
        var a = Annotator()
        _ = a.take([.opened(flow(1))], [.name(key, "old.se", .https)], time: 1)
        _ = a.take([.closed(1, .finished)], [], time: 2)
        #expect(hosts(a.take([.opened(flow(2))], [], time: 3)) == [nil])
    }

    @Test func openPortsGetTheirReceiversFromPackets() {
        func socket(_ id: UInt64, pid: Int32) -> Flow {
            Flow(id: id, app: "WireGuard", pid: pid, transport: .udp, proto: .unknown, host: nil, ip: "", port: 0, localIP: "", localPort: 58470)
        }
        func news(_ ip: String) -> PacketNews { PacketNews(line: "peer\tudp\t10.0.0.2\t58470\t\(ip)\t51820")! }
        var a = Annotator(), t = ConnectionTracker(step: 1, seesPackets: true)
        func play(_ events: [FlowEvent], _ news: [PacketNews]) { for e in a.take(events, news, time: 1) { t.handle(e) } }
        play([.opened(socket(1, pid: 7))], [])
        #expect(t.connections[1]?.flow.destination == "Not known")
        play([], [news("9.9.9.9"), news("9.9.9.9")])
        #expect(t.connections[1]?.flow.endpoint == "9.9.9.9:51820")
        #expect(t.processes["WireGuard"]?.destinations.keys.sorted() == ["9.9.9.9"])
        play([], [news("8.8.8.8")])
        #expect(t.connections[1]?.flow.destination == "9.9.9.9 and 1 more")
        // The packet can come before the connection is known.
        var early = Annotator()
        #expect(early.take([], [news("6.6.6.6")], time: 1).isEmpty)
        let events = early.take([.opened(socket(3, pid: 9))], [], time: 1.5)
        guard case .identified(3, let identity)? = events.last else { Issue.record("No receiver"); return }
        #expect(identity.peer?.ip == "6.6.6.6")
        // Another program on the same port: nobody knows whose packet it is.
        play([.opened(socket(2, pid: 8))], [news("7.7.7.7")])
        #expect(t.connections[2]?.flow.destination == "Not known")
    }

    @Test func resetsExplainWhyItEnded() {
        func reason(_ given: CloseReason) -> CloseReason? {
            var a = Annotator()
            _ = a.take([.opened(flow(1))], [], time: 1)
            for case .closed(_, let reason) in a.take([.closed(1, given)], [.reset(key)], time: 2) { return reason }
            return nil
        }
        #expect(reason(.finished) == .reset)
        #expect(reason(.abandoned) == .refused)
    }

    @Test func aNameMovesWhatWasCounted() throws {
        var t = ConnectionTracker(step: 1, seesPackets: true)
        t.handle(.opened(flow(1)))
        t.handle(.updated(1, stats(bytesIn: 1000, bytesOut: 50)))
        t.advance(1)
        t.handle(.identified(1, Identity(host: "a.se", security: Security(version: 0x301, cipher: 0x2f))))
        let p = try #require(t.processes["Safari"])
        #expect(p.destinations["9.9.9.9"] == nil)
        #expect(p.destinations["a.se"]?.usage.down == 1000)
        #expect(p.destinations["a.se"]?.connections == 1)
        #expect(t.findings().first { $0.title == "Old encryption" }?.severity == .warning)
    }

    @Test func clearingKeepsOpenConnections() {
        var t = ConnectionTracker(step: 1, seesPackets: true)
        t.handle(.opened(flow(1))); t.handle(.opened(flow(2)))
        t.handle(.updated(1, stats(bytesIn: 1000, bytesOut: 0)))
        t.handle(.closed(2, .finished))
        for _ in 0..<30 { t.advance(1) }
        t.clear()
        #expect(t.connections.count == 1 && t.history.isEmpty)
        #expect(t.processes["Safari"]?.total.sum ?? 0 == 0)
        // Only what comes after counts
        t.handle(.updated(1, stats(bytesIn: 1500, bytesOut: 0)))
        t.advance(1)
        #expect(t.processes["Safari"]?.total.down == 500)
    }

    @Test func healthLooksBackAsFarAsAsked() {
        var t = ConnectionTracker(step: 1, seesPackets: true)
        t.handle(.dns(DNSAnswer(host: "a.se", outcome: .timeout, latency: 0)))
        for _ in 0..<120 { t.advance(1) }
        func failures(_ window: Double) -> Int { t.findings(window: window).first { $0.title == "DNS" }?.evidence.count ?? -1 }
        #expect(failures(60) == 0)
        #expect(failures(300) == 1)
    }

    @Test func timelinesCoverTheirLength() {
        var t = ConnectionTracker(step: 0.5, seesPackets: true)
        for _ in 0..<(2 * 600) { t.advance(0.5) }
        #expect(t.timelines[0].down.count == 60)
        #expect(t.timelines[1].down.count == 120)
        #expect(t.timelines[2].down.count == 20)
    }

    @Test func interfaceCounters() {
        #expect(InterfaceTracker.change(100, 150) == 50)
        #expect(InterfaceTracker.change(4_294_967_290, 10) == 16)   // Wrapped
        #expect(InterfaceTracker.change(1_000_000, 10) == 0)        // Made anew
        var i = InterfaceTracker(step: 1), r = InterfaceReading(name: "en0", title: "Wi-Fi")
        r.bytes = Usage(down: 1000, up: 0)
        i.take([r], 1)
        #expect(i.all[0].total.sum == 0)
        r.bytes.down = 3000; r.dropped = 2
        i.take([r], 2)
        #expect(i.all[0].rate.down == 1000)
        #expect(i.finding.severity == .warning)
    }
}
