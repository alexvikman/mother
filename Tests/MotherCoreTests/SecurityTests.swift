import Foundation
import Testing
@testable import MotherCapture
@testable import MotherCore

@Suite struct SecurityTests {
    private func check(_ path: String, _ signature: Signature, ip: String = "9.9.9.9", port: UInt16 = 443, host: String? = "example.com", localPort: UInt16 = 50000,
                       opened: [Double] = [1000], down: Double = 100, up: Double = 100, listens: [UInt16] = [], names: Bool = true,
                       change: (inout ProgramFacts) -> Void = { _ in }) -> [Sign] {
        var t = ConnectionTracker(step: 1, seesPackets: names)
        t.date = 900
        let process = ProcessNames.program(in: path)
        for (i, time) in opened.enumerated() {
            t.date = time
            let id = UInt64(i + 1)
            t.handle(.opened(Flow(id: id, app: process, pid: 7, host: host, ip: ip, port: port, localPort: localPort, country: "US", path: path)))
            var s = FlowStats()
            s.state = .established; s.bytesIn = down; s.bytesOut = up
            t.handle(.updated(id, s))
        }
        var reading = SocketReading(id: 99)
        reading.process = process; reading.app = process; reading.path = path; reading.pid = 7; reading.state = .listen
        let listeners = listens.compactMap { port in reading.localPort = port; return Listener(reading) }
        var facts = ProgramFacts(path: path, signature: signature)
        facts.isRunning = true
        change(&facts)
        return SecurityCheck(tracker: t, listeners: listeners, startup: []) { _, _ in facts }.run()
    }
    private let app = "/Applications/Nice.app/Contents/MacOS/Nice"
    private let developer = Signature.developer("Nice Inc", notarized: true)

    @Test func ordinaryAppsAreLeftAlone() {
        #expect(check(app, developer).isEmpty)
        #expect(check("/usr/libexec/trustd", .apple, host: nil).isEmpty)
        #expect(check("/Users/x/.local/share/claude/versions/2.1.0", developer).isEmpty, "A hidden folder is fine for someone who is known")
        #expect(check("/Users/x/dev/server", .adHoc, ip: "192.168.1.5").isEmpty, "Stays on the local network")
    }

    @Test func nobodyCanPassForTheHelper() {
        func signs(_ file: String, _ program: String, isProtected: Bool = true) -> [Sign] {
            let item = StartupItem(label: "local.mother.engine", file: file, program: program, isRoot: file.hasPrefix("/Library/LaunchDaemons"))
            return SecurityCheck(tracker: ConnectionTracker(step: 1), listeners: [], startup: [item]) { path, _ in
                var f = ProgramFacts(path: path, signature: .adHoc)
                f.isProtected = isProtected
                return f
            }.run()
        }
        let file = "/Library/LaunchDaemons/local.mother.engine.plist", program = "/Library/PrivilegedHelperTools/local.mother.engine"
        #expect(Helper.program == program && Helper.settings == file)
        #expect(signs(file, program).map(\.title) == ["Mother's own helper"])
        #expect(signs(file, program, isProtected: false).map(\.level) == [.high])
        for other in [signs("/Users/v/Library/LaunchAgents/x.plist", "/Users/v/.cache/evil"), signs(file, "/Users/v/evil"), signs("/Users/v/Library/LaunchAgents/x.plist", program), signs("/Users/v/Library/LaunchAgents/x.plist", "/usr/bin/env")] {
            #expect(other.map(\.level) == [.medium] && other[0].title != "Mother's own helper")
        }
    }

    @Test func cannotHideBehindUDPOrManyNames() {
        func has(_ signs: [Sign], _ title: String) -> Bool { signs.contains { $0.title.contains(title) } }
        var t = ConnectionTracker(step: 1, seesPackets: true), facts = ProgramFacts(path: "/Users/x/tool", signature: .adHoc)
        facts.isRunning = true
        func run() -> [Sign] { SecurityCheck(tracker: t, listeners: [], startup: []) { _, _ in facts }.run() }
        var s = FlowStats(); s.bytesOut = 90_000_000
        t.handle(.opened(Flow(id: 1, app: "tool", pid: 7, transport: .udp, host: nil, ip: "", port: 0, localPort: 6000, path: "/Users/x/tool")))
        #expect(!has(run(), "not known to whom"), "Has sent nothing yet")
        t.handle(.updated(1, s))
        #expect(has(run(), "not known to whom"))
        facts.signature = developer
        #expect(run().isEmpty)

        facts.signature = .adHoc
        t = ConnectionTracker(step: 1, seesPackets: true)
        for i in 0..<10 {
            t.date = 1000 + Double(i) * 60
            t.handle(.opened(Flow(id: UInt64(i + 1), app: "tool", pid: 7, host: "a\(i).apple.com", ip: "9.9.9.9", port: 443, localPort: 50_000 + UInt16(i), path: "/Users/x/tool")))
            s.bytesOut = 8_000_000
            t.handle(.updated(UInt64(i + 1), s))
        }
        #expect(has(run(), "steady interval") && has(run(), "far more"))
        #expect(run().contains { $0.evidence.contains { $0.contains("9.9.9.9, under 10 names") } })
    }

    @Test func findsWhatStandsOut() {
        func worst(_ signs: [Sign]) -> Sign.Level? { signs.map(\.level).max() }
        func has(_ signs: [Sign], _ title: String, _ level: Sign.Level) -> Bool { signs.contains { $0.title.contains(title) && $0.level == level } }
        #expect(has(check("/bin/bash", .apple), "shell", .high), "Apple's signature does not clear a shell")
        #expect(has(check("/usr/bin/nc", .apple, listens: [4444]), "Others on the network", .high))
        #expect(has(check("/opt/homebrew/bin/python3.13", .adHoc) { $0.script = "/tmp/x.py" }, "script uses", .low))
        #expect(has(check("/private/tmp/updater", .adHoc), "temporary files", .medium))
        #expect(has(check("/Users/x/tool", .none), "Nobody vouches", .medium))
        #expect(has(check("/opt/homebrew/bin/gh", .adHoc), "Nobody vouches", .low))
        #expect(has(check(app, .broken), "changed after", .high))
        #expect(has(check("/Library/x/softwareupdated", developer) { $0.identifier = "com.apple.softwareupdated" }, "by Apple", .high))
        #expect(!has(check(app, .appStore("K36")) { $0.identifier = "com.apple.RemoteDesktop" }, "by Apple", .high))
        #expect(has(check("/Users/x/tool", .adHoc, port: 4444), "remote control", .high))
        #expect(has(check("/Users/x/tool", .adHoc, host: nil), "bare addresses", .medium))
        #expect(!has(check("/Users/x/tool", .adHoc, host: nil, names: false), "bare addresses", .medium), "Nothing has a name when names are off")
        #expect(has(check(app, developer, localPort: 8080, listens: [8080]), "connected to this Mac", .high))
        #expect(has(check("/Users/x/tool", .adHoc, down: 1_000_000, up: 90_000_000), "far more", .medium))
        #expect(has(check(app, .adHoc) { $0.fileExists = false }, "file is gone", .medium))
        #expect(has(check("/Users/x/tool", .adHoc, opened: (0..<10).map { 1000 + Double($0) * 60 }), "steady interval", .medium))
        #expect(has(check("", .unknown, down: 500, up: 500), "could not be checked", .low))
        #expect(has(check("", .unknown, down: 50_000, up: 80_000), "could not be checked", .medium))
        #expect(RawProtocolActivity(ip: "9.9.9.9", proto: 50, packets: 3, bytes: 600).name == "ESP (IPsec)")
        let signs = check("/bin/bash", .apple, port: 4444)
        #expect(signs.map(\.level) == signs.map(\.level).sorted(by: >) && worst(signs) == .high)
    }

    @Test func reportsWhetherOpenPortsSawIncomingConnections() throws {
        var t = ConnectionTracker(step: 1, seesPackets: true)
        t.date = 1000
        // ARDAgent listens on TCP 3283, but only talks UDP out to reid.local:3283.
        t.handle(.opened(Flow(id: 1, app: "ARDAgent", process: "ARDAgent", pid: 7, transport: .udp, proto: .unknown, host: "reid.local", ip: "172.16.12.34", port: 3283, localPort: 55123, country: "", owner: "", path: "/System/ARDAgent", security: nil, opener: nil)))
        var ardListen = SocketReading(id: 10)
        ardListen.app = "ARDAgent"; ardListen.process = "ARDAgent"; ardListen.path = "/System/ARDAgent"; ardListen.pid = 7; ardListen.localPort = 3283; ardListen.state = .listen

        // Screen Sharing (launchd) listens on TCP 5900 and receives one local incoming connection.
        t.handle(.opened(Flow(id: 2, app: "launchd", process: "launchd", pid: 1, transport: .tcp, proto: .unknown, host: "peer.local", ip: "172.16.12.34", port: 49500, localPort: 5900, country: "", owner: "", path: "/sbin/launchd", security: nil, opener: .there)))
        var vncListen = SocketReading(id: 11)
        vncListen.app = "launchd"; vncListen.process = "launchd"; vncListen.path = "/sbin/launchd"; vncListen.pid = 1; vncListen.localPort = 5900; vncListen.state = .listen

        // A third-party server listens on TCP 8080 and receives one connection from the internet.
        t.handle(.opened(Flow(id: 3, app: "Server", process: "Server", pid: 20, transport: .tcp, proto: .unknown, host: nil, ip: "9.9.9.9", port: 51000, localPort: 8080, country: "US", owner: "", path: "/Applications/Server", security: nil, opener: .there)))
        var srvListen = SocketReading(id: 12)
        srvListen.app = "Server"; srvListen.process = "Server"; srvListen.path = "/Applications/Server"; srvListen.pid = 20; srvListen.localPort = 8080; srvListen.state = .listen

        let listeners = [ardListen, vncListen, srvListen].compactMap(Listener.init)
        let signs = SecurityCheck(tracker: t, listeners: listeners, startup: []) { path, _ in
            var f = ProgramFacts(path: path, signature: path.hasPrefix("/Applications/") ? developer : .apple)
            f.isRunning = true
            return f
        }.run()

        let ardSign = try #require(signs.first { $0.app == "ARDAgent" && $0.title == "Remote access is turned on" })
        #expect(ardSign.evidence.contains("No incoming TCP connections seen"))

        let vncSign = try #require(signs.first { $0.app == "launchd" && $0.title == "Remote access is turned on" })
        #expect(vncSign.evidence.contains("Incoming TCP connections seen: 1 from the local network"))

        let srvSign = try #require(signs.first { $0.app == "Server" && $0.title == "Others on the network can connect to this program" })
        #expect(srvSign.evidence.contains("Incoming TCP connections seen: 1 from the internet"))
    }

    @Test func tellsClockworkFromPeople() throws {
        let steady = try #require(SecurityCheck.interval(of: (0..<20).map { Double($0) * 60 + Double($0 % 3) }))
        #expect((58...62).contains(steady.seconds) && steady.count == 20)
        #expect(SecurityCheck.interval(of: [0, 5, 90, 100, 400, 410, 900, 1500, 1503.5]) == nil)
        #expect(SecurityCheck.interval(of: [0, 60, 120]) == nil, "Too few to tell")
        // Several at once are one contact, and one that is missed is forgiven.
        #expect(SecurityCheck.interval(of: [0, 0.1, 30, 30.2, 60, 90, 90.5, 150, 180, 210]) != nil)
    }

    @Test func looksAtWhatStartsByItself() {
        func sign(_ item: StartupItem, _ signature: Signature, change: (inout ProgramFacts) -> Void = { _ in }) -> Sign? {
            var f = ProgramFacts(path: item.program, signature: signature)
            change(&f)
            return SecurityCheck(tracker: ConnectionTracker(), listeners: [], startup: [item]) { _, _ in f }.run().first
        }
        func item(_ label: String, _ program: String, root: Bool = false) -> StartupItem { StartupItem(label: label, file: "/Library/LaunchDaemons/x.plist", program: program, isRoot: root) }
        #expect(sign(item("com.nice", "/Library/Nice/helper", root: true), developer) == nil)
        #expect(sign(item("com.nice", "/Users/x/helper", root: true), developer) { $0.isProtected = false }?.level == .high)
        #expect(sign(item("com.apple.updater", "/Library/x"), .adHoc)?.level == .high)
        #expect(sign(item("x", "/bin/bash"), .apple)?.level == .medium)
        #expect(sign(item("x", "/Users/x/y"), .none)?.level == .medium)
        #expect(sign(item("x", "/opt/homebrew/opt/redis/bin/redis-server"), .adHoc)?.level == .low)
    }

    @Test func noticesOddLookups() {
        var t = ConnectionTracker()
        for i in 0..<12 { t.handle(.dns(DNSAnswer(host: "x\(i)kqzvbnmwrt\(i).com", outcome: .notFound, latency: 1))) }
        for i in 0..<25 { t.handle(.dns(DNSAnswer(host: String(repeating: "a7f3", count: 12) + "\(i).evil.example", outcome: .ok, latency: 1))) }
        for word in ["images", "analytics", "fonts", "developer", "accounts"] { t.handle(.dns(DNSAnswer(host: "\(word).example.org", outcome: .notFound, latency: 1))) }
        #expect(SecurityCheck(tracker: t, listeners: [], startup: []) { _, _ in ProgramFacts() }.run().count == 2)
        for name in ["images.example.org", "stackoverflow.com", "developer.apple.com"] { #expect(!SecurityCheck.looksRandom(name), "\(name)") }
    }

    @Test func inspectsPrograms() throws {
        #expect(ProgramInspector.signature("/usr/bin/ssh").0 == .apple)
        #expect(ProgramInspector.isProtected("/usr/bin/ssh"))
        let copy = NSTemporaryDirectory() + "m\(UInt32.random(in: 0...(.max)))"
        defer { try? FileManager.default.removeItem(atPath: copy) }
        try Data("#!/bin/sh\n".utf8).write(to: URL(filePath: copy))
        #expect(ProgramInspector.signature(copy).0 == .none)
        #expect(!ProgramInspector.isProtected(copy))
        // A user-owned symlink pointing to a root-owned binary is still controllable by the user, and missing paths must fail closed.
        let link = NSTemporaryDirectory() + "mlink\(UInt32.random(in: 0...(.max)))"
        defer { try? FileManager.default.removeItem(atPath: link) }
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: "/usr/bin/true")
        #expect(!ProgramInspector.isProtected(link))
        #expect(!ProgramInspector.isProtected("/no/such/protected/file"))
        let me = ProgramInspector().facts(try #require(ProcessNames.path(of: getpid())), getpid())
        #expect(me.isRunning && me.user == NSUserName() && me.ancestors.last == "launchd")
        #expect(!ProgramInspector().facts("/usr/bin/ssh", getpid()).isRunning, "The number belongs to another program now")
        #expect(ProgramInspector().facts("/no/such/file", 0).fileExists == false)
    }

    @Test func tellsTheScriptButNothingMore() {
        func script(_ arguments: String...) -> String {
            var bytes: [UInt8] = [UInt8(arguments.count), 0, 0, 0] + Array("/usr/bin/python3".utf8) + [0, 0, 0]
            for a in arguments + ["SECRET=1"] { bytes += Array(a.utf8) + [0] }
            return ProgramInspector.script(in: bytes[...])
        }
        #expect(script("python3", "-u", "/Users/x/run.py", "--password=hunter2") == "/Users/x/run.py")
        #expect(script("python3", "-c", "print('hunter2')") == "code or a module given on the command line")
        #expect(script("python3") == "")
        #expect(script("python3", "hunter2") == "")
        for n in 0..<6 { #expect(ProgramInspector.script(in: [9, 0, 0, 0, 1, 0][..<n]) == "") }
    }

    @Test func readsStartupItems() throws {
        let folder = NSTemporaryDirectory() + "m\(UInt32.random(in: 0...(.max)))/LaunchDaemons"
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: folder) }
        func write(_ name: String, _ all: [String: Any]) throws {
            try PropertyListSerialization.data(fromPropertyList: all, format: .binary, options: 0).write(to: URL(filePath: folder + "/" + name))
        }
        try write("a.plist", ["Label": "a", "ProgramArguments": ["/bin/x", "y"]])
        try write("b.plist", ["Label": "b", "Program": "/bin/z", "UserName": "someone"])
        try Data("junk".utf8).write(to: URL(filePath: folder + "/c.plist"))
        let items = ProgramInspector.startupItems(in: [folder, "/nowhere"])
        #expect(items.map(\.program) == ["/bin/x", "/bin/z", ""])
        #expect(items.map(\.isRoot) == [true, false, true])
        #expect(items[2].label == "c")
    }
}
