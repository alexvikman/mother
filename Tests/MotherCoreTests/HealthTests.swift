import Foundation
import Testing
@testable import MotherCapture
@testable import MotherCore

@Suite struct HealthTests {
    private let ends = "tcp\t10.0.0.2\t5000\t9.9.9.9\t2222"

    private func flow(_ id: UInt64 = 1, _ transport: Transport = .tcp, ip: String = "9.9.9.9", port: UInt16 = 2222, localPort: UInt16 = 5000, proto: AppProtocol = .unknown) -> Flow {
        Flow(id: id, app: "App", pid: 7, transport: transport, proto: proto, host: nil, ip: ip, port: port, localIP: ip.isEmpty ? "" : "10.0.0.2", localPort: localPort)
    }

    private func run(_ events: [FlowEvent], _ lines: [String]) -> (Annotator, ConnectionTracker) {
        var a = Annotator(), t = ConnectionTracker(step: 1, seesPackets: true)
        for event in a.take(events, lines.map { PacketNews(line: $0)! }, time: 1) { t.handle(event) }
        return (a, t)
    }

    private func finding(_ t: ConnectionTracker, _ title: String) -> Finding? { t.findings().first { $0.title == title } }

    @Test func readsWhatTheHelperSays() {
        let key = Endpoints(.tcp, "10.0.0.2", 5000, "9.9.9.9", 2222)
        #expect(PacketNews(line: "speaks\t\(ends)\tmysql") == .speaks(key, .mysql))
        #expect(PacketNews(line: "shell\t\(ends)\taes128-cbc\taes128-cbc,ssh-rsa") == .shell(key, Shell(cipher: "aes128-cbc", weak: ["aes128-cbc", "ssh-rsa"])))
        #expect(PacketNews(line: "password\t\(ends)\tFTP") == .noticed(key, .password("FTP")))
        #expect(PacketNews(line: "weberror\t\(ends)\t404") == .noticed(key, .webError(404)))
        #expect(PacketNews(line: "tunnel\t\(ends)\twireguard\ttimeout") == .tunnel(key, .wireguard, isAnswered: false))
        #expect(PacketNews(line: "conflict\t10.0.0.1\ta,b") == .conflict(Conflict(ip: "10.0.0.1", devices: ["a", "b"])))
        for bad in ["speaks\t\(ends)\tklingon", "speaks\t\(ends)", "weberror\t\(ends)\tx", "conflict\t1"] { #expect(PacketNews(line: bad) == nil) }
    }

    @Test func knowsProtocolsByContent() {
        // Heard of before the connection, and after
        #expect(run([.opened(flow())], ["speaks\t\(ends)\tredis"]).1.connection(1)?.flow.proto == .redis)
        var (a, t) = run([.opened(flow(proto: .postgres))], [])
        for event in a.take([], [PacketNews(line: "name\t\(ends)\tdb.se\ttls")!, PacketNews(line: "secure\t\(ends)\t0304\t1301\t001d\t")!], time: 2) { t.handle(event) }
        // Encrypted, but still a database
        #expect(t.connection(1)?.flow.proto == .postgres && t.connection(1)?.flow.host == "db.se" && t.connection(1)?.flow.encryption != nil)
        #expect(AppProtocol(guessedFrom: 6379, .tcp) == .redis)
    }

    @Test func findsOldSSH() {
        let good = run([.opened(flow())], ["shell\t\(ends)\tchacha20-poly1305@openssh.com\t"]).1
        #expect(good.connection(1)?.flow.encryption == "SSH, chacha20-poly1305")
        #expect(good.connection(1)?.flow.proto == .ssh && finding(good, "Old encryption")?.severity == .good)
        let old = run([.opened(flow())], ["shell\t\(ends)\taes128-cbc\taes128-cbc"]).1
        #expect(finding(old, "Old encryption")?.evidence.first?.detail == "aes128-cbc")
    }

    @Test func findsBrokenCiphers() {
        func weakness(_ version: UInt16, _ cipher: UInt16) -> String? {
            run([.opened(flow())], ["secure\t\(ends)\t\(String(version, radix: 16))\t\(String(cipher, radix: 16))\t0\t"]).1.connection(1)?.flow.weakness
        }
        #expect(weakness(0x0303, 0x000a) == "TLS 1.2, 3DES" && weakness(0x0303, 0xc011) == "TLS 1.2, RC4" && weakness(0x0303, 0x003b) == "TLS 1.2, nothing is encrypted")
        #expect(weakness(0x0301, 0xc013) == "TLS 1.0, AES-128-CBC")
        for good: UInt16 in [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca8, 0xcca9, 0x002f, 0x0035, 0x009c, 0xc013, 0xc014] { #expect(weakness(0x0303, good) == nil) }
        let terrapin = run([.opened(flow())], ["shell\t\(ends)\tchacha20-poly1305@openssh.com\tterrapin"]).1.connection(1)?.flow
        #expect(terrapin?.weakness == "open to the Terrapin attack" && terrapin?.encryptionNote == "SSH, chacha20-poly1305 (open to the Terrapin attack)")
    }

    @Test func tellsHowKeysWereAgreedOn() {
        func keys(_ version: UInt16, _ cipher: UInt16, _ group: UInt16 = 0) -> String? { Security(version: version, cipher: cipher, group: group).keyExchange }
        #expect(keys(0x0304, 0x1301, 0x11ec) == "X25519 and ML-KEM-768, made to withstand quantum computers")
        #expect(keys(0x0304, 0x1301, 0x001d) == "X25519, not safe from future quantum computers")
        #expect(keys(0x0304, 0x1301) == nil && keys(0x0304, 0x1301, 0x7777) == nil && keys(0x0303, 0x9999) == nil)
        #expect(keys(0x0303, 0xc02f)?.hasPrefix("New keys every time") == true && keys(0x0303, 0x009c)?.hasPrefix("The same key every time") == true)
        #expect(Security(version: 0x0303, cipher: 0x002f).isReadableLater && !Security(version: 0x0303, cipher: 0xc013).isReadableLater && !Security(version: 0x0304, cipher: 0x1301).isReadableLater)
    }

    @Test func noticesForcedVersionsAndCompression() {
        func found(_ flaws: String) -> ConnectionTracker { run([.opened(flow())], ["secure\t\(ends)\t0303\tc02f\t0000\t\(flaws)"]).1 }
        #expect(found("").connection(1)?.flow.weakness == nil && finding(found(""), "Old encryption")?.severity == .good)
        #expect(found("downgraded").connection(1)?.flow.encryptionNote == "TLS 1.2, AES-128-GCM (an older version than both ends can do)")
        #expect(finding(found("compressed"), "Old encryption")?.evidence.first?.detail == "compressed, which gives away secrets")
        #expect(PacketNews(line: "secure\t\(ends)\t0303\tc02f") == nil)
    }

    @Test func tellsWhyThereWasNoEncryption() {
        func found(_ lines: String...) -> ConnectionTracker { run([.opened(flow())], lines.map { "alert\t\(ends)\t\($0)" }).1 }
        let distrust = found("48\there")
        #expect(distrust.connection(1)?.flow.refusal?.description == "This Mac does not trust the certificate")
        #expect(finding(distrust, "Failed encryption")?.severity == .warning && finding(distrust, "Failed encryption")?.verdict == "Not trusted")
        // It happens, and is nothing to do anything about.
        #expect(finding(found("40\tthere"), "Failed encryption")?.severity == .good && finding(found("40\tthere"), "Failed encryption")?.verdict == "A few")
        #expect(finding(found("48\tthere"), "Failed encryption")?.severity == .good)
        for bad in ["48", "x\there", "48\tnowhere", "999\there"] { #expect(PacketNews(line: "alert\t\(ends)\t\(bad)") == nil) }
    }

    @Test func tellsWhoOpenedAndWhatIsHidden() {
        let (_, t) = run([.opened(flow())], ["opened\t\(ends)\tin", "hidden\t\(ends)"])
        let item = t.connection(1)!
        #expect(item.flow.opener == .there && item.flow.isNameHidden)
        #expect(ConnectionFilter("direction:in").matches(item) && !ConnectionFilter("dir:out").matches(item) && !ConnectionFilter("!direction:in").matches(item))
        let unknown = run([.opened(flow())], []).1.connection(1)!
        #expect(unknown.flow.opener == nil && !ConnectionFilter("direction:in").matches(unknown) && !ConnectionFilter("direction:out").matches(unknown))
        #expect(PacketNews(line: "opened\t\(ends)\tup") == nil)
    }

    @Test func visitorsCanNotPassAsOutgoing() {
        let visit = "opened\t\(ends)\tin", forged = "opened\t\(ends)\tout"
        #expect(run([.opened(flow())], [visit, forged]).1.connection(1)?.flow.opener == .there)
        // What the packets say often comes before the kernel tells of the connection.
        var annotator = Annotator(), t = ConnectionTracker(step: 1)
        for event in annotator.take([], [visit, forged].compactMap { PacketNews(line: $0) }, time: 1) + annotator.take([.opened(flow())], [], time: 2) { t.handle(event) }
        #expect(t.connection(1)?.flow.opener == .there)
        // Known from the open ports, as it was there before Mother
        var door = flow()
        door.opener = .there
        #expect(run([.opened(door)], [forged]).1.connection(1)?.flow.opener == .there)
        // A guess that it was this Mac is corrected.
        door.opener = .here
        #expect(run([.opened(door)], [visit]).1.connection(1)?.flow.opener == .there)
    }

    @Test func somethingBetterDoesNotHideSomethingWorse() {
        let weak = "secure\t\(ends)\t0301\t0005\t0000\t", good = "secure\t\(ends)\t0304\t1301\t001d\t"
        for lines in [[weak, good], [good, weak]] { #expect(run([.opened(flow())], lines).1.connection(1)?.flow.weakness != nil) }
    }

    @Test func aForgedResetExplainsNothingLater() {
        func reason(closedAt time: Double) -> FlowEvent? {
            var a = Annotator()
            _ = a.take([.opened(flow())], [.reset(Endpoints(.tcp, "10.0.0.2", 5000, "9.9.9.9", 2222))], time: 1)
            _ = a.take([.opened(flow())], [.reset(Endpoints(.tcp, "10.0.0.2", 5000, "9.9.9.9", 2222))], time: 1.5)
            return a.take([.closed(1, .finished)], [], time: time).first
        }
        if case .closed(_, let reason)? = reason(closedAt: 2) { #expect(reason == .reset) } else { Issue.record("Not closed") }
        if case .closed(_, let reason)? = reason(closedAt: 60) { #expect(reason == .finished) } else { Issue.record("Not closed") }
    }

    @Test func readsWhichServersAreInUse() {
        #expect(KernelCapture.resolvers(["1.1.1.1", "2001:4860:4860:0:0:0:0:8888", "FE80::1%en0", "nonsense"], own: ["10.0.0.2"]) == ["1.1.1.1", "2001:4860:4860::8888", "fe80::1"])
        // A program on this Mac asks others in its turn, and it is not known whom.
        for local in ["127.0.0.1", "::1", "10.0.0.2"] { #expect(KernelCapture.resolvers(["1.1.1.1", local], own: ["10.0.0.2"]).isEmpty) }
    }

    @Test func onlyServersInUseNameAddresses() {
        func name(_ server: String, _ resolvers: Set<String>) -> String? {
            var a = Annotator(), t = ConnectionTracker(step: 1, seesPackets: true)
            a.resolvers = resolvers
            for event in a.take([.opened(flow())], [.dns(DNSAnswer(host: "www.apple.com", outcome: .ok, latency: 1, server: server, addresses: ["9.9.9.9"]))], time: 1) { t.handle(event) }
            return t.connection(1)?.flow.host
        }
        #expect(name("1.1.1.1", ["1.1.1.1"]) == "www.apple.com" && name("1.1.1.1", []) == "www.apple.com")
        #expect(name("6.6.6.6", ["1.1.1.1"]) == nil)
    }

    @Test func tellsWhatWasTurnedAway() {
        func found(_ reason: String) -> Finding? { finding(run([.opened(flow())], ["undelivered\t\(ends)\t\(reason)"]).1, "Undelivered") }
        #expect(found("host")?.severity == .warning && found("host")?.evidence.first?.detail == "Cannot be reached")
        #expect(found("port")?.severity == .good && found("port")?.verdict == "A few")
        #expect(PacketNews(line: "undelivered\t\(ends)\tmagic") == nil)
        #expect(finding(run([], []).1, "Undelivered")?.verdict == "None")
    }

    @Test func noticesFullReceivers() {
        var t = ConnectionTracker(step: 1)
        t.handle(.opened(flow()))
        func hear(_ window: Double, sent: Double, state: ConnectionState = .established) {
            var s = FlowStats()
            (s.window, s.bytesOut, s.state) = (window, sent, state)
            t.handle(.updated(1, s))
        }
        func isStalled() -> Bool { t.connection(1)!.isStalled(at: t.clock) }
        hear(130_000, sent: 1000); t.advance(5)
        #expect(!isStalled())
        hear(0, sent: 90_000); t.advance(1)
        #expect(!isStalled())
        t.advance(1)   // Nothing new from the kernel, as nothing happens
        #expect(isStalled() && finding(t, "Flow quality")?.verdict == "Stalled")
        #expect(finding(t, "Flow quality")?.evidence.first?.detail == "The receiver is full")
        hear(0, sent: 91_000)   // A little got through
        #expect(!isStalled())
        t.advance(3)
        #expect(isStalled())
        hear(130_000, sent: 91_000)
        #expect(!isStalled() && finding(t, "Flow quality")?.verdict == "Good")
        // Someone who never has much room
        var small = ConnectionTracker(step: 1)
        small.handle(.opened(flow()))
        var s = FlowStats()
        (s.window, s.state) = (2000, .established)
        small.handle(.updated(1, s)); small.advance(10)
        #expect(!small.connection(1)!.isStalled(at: small.clock))
    }

    @Test func warnsAboutPasswords() {
        let far = run([.opened(flow())], ["password\t\(ends)\tFTP", "password\t\(ends)\tHTTP"]).1
        #expect(finding(far, "Passwords")?.severity == .bad && finding(far, "Passwords")?.evidence.count == 2)
        #expect(finding(far, "Passwords")?.summary == "1 connection sent one without encryption")
        let near = run([.opened(flow(ip: "10.0.0.9"))], ["password\ttcp\t10.0.0.2\t5000\t10.0.0.9\t2222\tFTP"]).1
        #expect(finding(near, "Passwords")?.severity == .warning)
        #expect(finding(run([], []).1, "Passwords")?.verdict == "Safe")
    }

    @Test func toleratesAFewWebErrors() {
        func severity(_ codes: [Int]) -> Finding.Severity? {
            finding(run([.opened(flow())], []).1, "Web servers").flatMap { _ in
                var (a, t) = run([.opened(flow())], [])
                for event in a.take([], codes.map { PacketNews(line: "weberror\t\(ends)\t\($0)")! }, time: 2) { t.handle(event) }
                return finding(t, "Web servers")?.severity
            }
        }
        #expect(severity([404]) == .good)
        #expect(severity([Int](repeating: 404, count: 10)) == .warning)
        #expect(severity([503]) == .warning)
    }

    @Test func noticesSilentTunnels() {
        let udp = "udp\t10.0.0.2\t51820\t9.9.9.9\t51820"
        // The kernel only knows the port, whichever is heard of first.
        let open = FlowEvent.opened(flow(1, .udp, ip: "", port: 0, localPort: 51820))
        let early = run([open], ["peer\t\(udp)", "tunnel\t\(udp)\twireguard\ttimeout"]).1
        #expect(early.connection(1)?.flow.proto == .wireguard && finding(early, "VPN")?.severity == .bad)
        var (a, t) = run([open], [])
        #expect(finding(t, "VPN") == nil)
        for event in a.take([], ["peer\t\(udp)", "tunnel\t\(udp)\twireguard\ttimeout", "tunnel\t\(udp)\twireguard\tok"].map { PacketNews(line: $0)! }, time: 2) { t.handle(event) }
        #expect(finding(t, "VPN")?.severity == .warning && finding(t, "VPN")?.summary == "1 of 2 handshakes got no answer")
    }

    @Test func devicesSayWhatTheyAreCalled() {
        func hosts(_ first: Flow, _ lines: [String]) -> [String?] {
            var a = Annotator(), t = ConnectionTracker(step: 1)
            for event in a.take([.opened(first)], [], time: 1) + a.take([], lines.map { PacketNews(line: $0)! }, time: 2) + a.take([.opened(flow(9, ip: "10.0.0.9"))], [], time: 3) { t.handle(event) }
            return [t.connection(1)?.flow.host, t.connection(9)?.flow.host]
        }
        let device = "device\t10.0.0.9\tprinter.local", near = flow(ip: "10.0.0.9")
        #expect(hosts(near, [device]) == ["printer.local", "printer.local"])
        // What an app asked for is certain, and what someone has looked up says more.
        var named = near
        named.host = "nas.a.se"
        #expect(hosts(named, [device]) == ["nas.a.se", "printer.local"])
        #expect(hosts(near, ["dns\t1.1.1.1\tok\t1\tA\tnas.a.se\t10.0.0.9", device]) == [nil, "nas.a.se"])
    }

    @Test func noticesManyUnknownNames() {
        func tracker(_ count: Int, every seconds: Double) -> ConnectionTracker {
            var t = ConnectionTracker(step: 1)
            for i in 0..<count {
                t.handle(.dns(DNSAnswer(host: "x\(i).evil.com", outcome: .notFound, latency: 1)))
                t.advance(seconds)
            }
            return t
        }
        #expect(finding(tracker(25, every: 1), "Unknown names")?.evidence.first?.subject == "*.evil.com")
        #expect(finding(tracker(25, every: 1), "Unknown names")?.severity == .warning)
        #expect(finding(tracker(25, every: 8), "Unknown names")?.severity == .good)
        // A few are shown one by one, with the latest first, and say so when it is only macOS that asks.
        var few = ConnectionTracker(step: 1)
        #expect(finding(few, "Unknown names")?.summary == "All names that were looked up in the last 5 min exist")
        for host in ["typo.se", "b._dns-sd._udp.localdomain", "typo.se", "b._dns-sd._udp.localdomain"] { few.handle(.dns(DNSAnswer(host: host, outcome: .notFound, latency: 1))) }
        few.handle(.dns(DNSAnswer(host: "wrong.se", outcome: .notFound, latency: 1)))
        let names = finding(few, "Unknown names")!
        #expect(names.severity == .good && names.evidence.map(\.subject) == ["wrong.se", "b._dns-sd._udp.localdomain", "typo.se"])
        #expect(names.evidence.map(\.detail) == ["No such name", "macOS looks for shared services ×2", "No such name ×2"])
        #expect(Explanation.of(names, names.evidence[1])!.text.contains("Every Mac") && !Explanation.of(names, names.evidence[0])!.text.contains("Every Mac"))
        // The same name again and again is only one guess.
        var t = ConnectionTracker(step: 1)
        for _ in 0..<50 { t.handle(.dns(DNSAnswer(host: "a.se", outcome: .notFound, latency: 1))) }
        for i in 0..<50 { t.handle(.dns(DNSAnswer(host: "\(i).0.0.10.in-addr.arpa", kind: "PTR", outcome: .notFound, latency: 1))) }
        #expect(finding(t, "Unknown names")?.severity == .good)
    }

    @Test func graphsHaveRoundMarks() {
        #expect(Scale.marks(to: 38_500, share: 0.2) == [10_000, 20_000, 30_000])
        #expect(Scale.marks(to: 606_600, share: 0.2) == [200_000, 400_000, 600_000])
        #expect(Scale.marks(to: 66, share: 0.3) == [20, 40, 60] && Scale.marks(to: 12, share: 0.3) == [5, 10])
        #expect(Scale.marks(to: 1, share: 0.3) == [1] && Scale.marks(to: 2, share: 0.1) == [1, 2])
        for none in [0, 0.4, -5, .infinity, .nan] { #expect(Scale.marks(to: none, share: 0.2).isEmpty) }
        for i in 0..<200 {
            let peak = pow(1.17, Double(i)), marks = Scale.marks(to: peak, share: 0.2)
            #expect(marks.count <= 5 && marks.last! <= peak, "\(peak)")
        }
    }

    @Test func noticesConflicts() {
        let t = run([], ["conflict\t10.0.0.1\ta1,b2"]).1
        #expect(finding(t, "Local network")?.evidence.first?.detail == "a1 and b2")
        let signs = SecurityCheck(tracker: t, listeners: [], startup: [], past: [], facts: { _, _ in ProgramFacts() }).run()
        #expect(signs.contains { $0.title.hasPrefix("Two devices") })
    }
}
