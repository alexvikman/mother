import Testing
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
        for event in a.take([], [PacketNews(line: "name\t\(ends)\tdb.se\ttls")!, PacketNews(line: "secure\t\(ends)\t0304\t1301")!], time: 2) { t.handle(event) }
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
        // The same name again and again is only one guess.
        var t = ConnectionTracker(step: 1)
        for _ in 0..<50 { t.handle(.dns(DNSAnswer(host: "a.se", outcome: .notFound, latency: 1))) }
        for i in 0..<50 { t.handle(.dns(DNSAnswer(host: "\(i).0.0.10.in-addr.arpa", kind: "PTR", outcome: .notFound, latency: 1))) }
        #expect(finding(t, "Unknown names")?.severity == .good)
    }

    @Test func noticesConflicts() {
        let t = run([], ["conflict\t10.0.0.1\ta1,b2"]).1
        #expect(finding(t, "Local network")?.evidence.first?.detail == "a1 and b2")
        let signs = SecurityCheck(tracker: t, listeners: [], startup: [], past: [], facts: { _, _ in ProgramFacts() }).run()
        #expect(signs.contains { $0.title.hasPrefix("Two devices") })
    }
}
