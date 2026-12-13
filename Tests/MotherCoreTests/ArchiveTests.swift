import CryptoKit
import Foundation
import Testing
@testable import MotherCapture
@testable import MotherCore

@Suite struct ArchiveTests {
    private final class Keys: @unchecked Sendable {
        var key: SymmetricKey?, isRefused = false
        var store: KeyStore {
            KeyStore {
                if self.isRefused { throw KeyStore.Refused() }
                return self.key
            } make: { self.key = SymmetricKey(size: .bits256); return self.key! }
        }
    }
    private let folder = NSTemporaryDirectory() + "mother-\(UUID().uuidString)", keys = Keys()
    private var path: String { folder + "/history.sqlite" }
    private let now = Date().timeIntervalSince1970

    private func archive(session: Int64 = 1, _ signature: Signature = .adHoc) -> Archive { Archive(path: path, keys: keys.store, session: session) { _ in signature } }
    private func reader() throws -> ArchiveReader { try openReader() }
    private func openReader() throws -> ArchiveReader {
        let key = try #require(keys.key), reader = try ArchiveReader(path, Sealer(key))
        return try #require(reader)
    }
    private func tracker(at date: Double) -> ConnectionTracker {
        var t = ConnectionTracker(step: 1, seesPackets: true)
        t.date = date
        return t
    }
    private func flow(_ id: UInt64, _ host: String? = "secret-site.example", app: String = "Hush", pid: Int32 = 7, ip: String = "9.8.7.6", port: UInt16 = 443, localPort: UInt16 = 50_000) -> Flow {
        Flow(id: id, app: app, process: app + "Helper", pid: pid, transport: .tcp, proto: .https, host: host, ip: ip, port: port, localPort: localPort, country: "SE", owner: "",
             path: "/opt/hidden/\(app)", security: Security(version: 0x0304, cipher: 0x1302))
    }
    private func all(_ r: ArchiveReader) throws -> [Connection] {
        var all: [Connection] = []
        try r.connections(from: 0, to: .greatestFiniteMagnitude, now: now) { all.append($0); return true }
        return all
    }
    private func clean() { try? FileManager.default.removeItem(atPath: folder) }

    @Test func savesAndGivesBack() throws {
        defer { clean() }
        let a = archive()
        var t = tracker(at: now - 100)
        t.handle(.opened(flow(1))); t.handle(.opened(flow(2, "open.example", localPort: 50_001)))
        var stats = FlowStats(); stats.bytesIn = 1234; stats.bytesOut = 56
        t.handle(.updated(1, stats)); t.handle(.closed(1, .reset))
        for _ in 0..<15 { t.date += 1; t.advance(1) }
        #expect(t.archived == 1)
        a.add(DNSAnswer(host: "asked.example", outcome: .notFound, latency: 3, server: "1.1.1.1", addresses: ["4.4.4.4"]), at: now)
        a.save(t, open: true); a.save(t, open: true)
        #expect(a.finish(seconds: 10) && a.trouble == nil)
        let saved = try all(reader())
        #expect(saved.count == 2, "Saving twice does not make two")
        let first = try #require(saved.first { $0.flow.host == "secret-site.example" })
        #expect(first.flow.app == "Hush" && first.flow.process == "HushHelper" && first.flow.path == "/opt/hidden/Hush" && first.flow.ip == "9.8.7.6" && first.flow.country == "SE")
        #expect(first.status == .closed(.reset) && first.stats.bytesIn == 1234 && first.stats.bytesOut == 56 && first.flow.security == flow(1).security && first.isRestored)
        #expect(abs(first.openedOn - (now - 100)) < 0.01)
        var names: [String] = []
        try reader().lookups(from: 0, to: .greatestFiniteMagnitude) { time, answer in names.append("\(answer.host) \(answer.outcome.rawValue) \(answer.addresses)"); return true }
        #expect(names == ["asked.example No such name [\"4.4.4.4\"]"])
        #expect(try reader().programs().map(\.signature) == [.adHoc])
    }

    @Test func nobodyElseCanReadNames() throws {
        defer { clean() }
        let a = archive()
        var t = tracker(at: now)
        t.handle(.opened(flow(1)))
        a.add(DNSAnswer(host: "asked.example", outcome: .ok, latency: 3, server: "1.1.1.1", addresses: ["4.4.4.4"]), at: now)
        a.save(t, open: true)
        a.remember(Asker(identity: "team:X:claude", name: "claude", signature: ""), mayRead: true)
        #expect(a.finish(seconds: 10))
        for file in try FileManager.default.contentsOfDirectory(atPath: folder) {
            let data = try Data(contentsOf: URL(filePath: folder + "/" + file))
            for secret in ["secret-site", "Hush", "hidden", "9.8.7.6", "asked.example", "4.4.4.4", "claude"] { #expect(data.range(of: Data(secret.utf8)) == nil, "\(secret) can be read in \(file)") }
            #expect(try FileManager.default.attributesOfItem(atPath: folder + "/" + file)[.posixPermissions] as? Int == 0o600)
        }
        let stranger = try #require(try ArchiveReader(path, Sealer(SymmetricKey(size: .bits256))))
        #expect(try all(stranger).allSatisfy { $0.flow.host == nil && $0.flow.app.isEmpty && $0.flow.ip.isEmpty })
    }

    @Test func canBeReadWhenMotherIsClosed() throws {
        defer { clean() }
        do {
            let a = archive()
            var t = tracker(at: now)
            t.handle(.opened(flow(1)))
            a.save(t, open: true)
            #expect(a.finish(seconds: 10))
        }
        // The extra files may be left behind or not.
        for end in ["", "-shm"] {
            if !end.isEmpty { try? FileManager.default.removeItem(atPath: path + end) }
            let r = try reader()
            try r.leaveOut([], session: 0)
            #expect(try all(r).map(\.flow.host) == ["secret-site.example"])
        }
    }

    @Test func survivesARestart() throws {
        defer { clean() }
        var t = tracker(at: now - 100)
        t.handle(.opened(flow(1))); t.handle(.opened(flow(2, "gone.example", localPort: 50_001)))
        let first = archive(session: 1)
        first.save(t, open: true)
        #expect(first.finish(seconds: 10))
        // Mother starts again. One is still open, with another number. The other ended in between.
        var u = tracker(at: now)
        u.handle(.existing(flow(9), FlowStats(), age: 100))
        let second = archive(session: Int64(now * 1000))
        let r = try reader()
        try r.leaveOut(u.watched, session: second.session)
        #expect(try all(r).map(\.flow.host) == ["gone.example"], "Not again what is being watched")
        second.save(u, open: true)
        #expect(second.finish(seconds: 10))
        #expect(try all(reader()).count == 2)
        u.restore(try reader().latest(5000, before: second.session, clock: u.clock))
        #expect(u.history.contains { $0.flow.host == "gone.example" } && !u.watched.contains { $0.isRestored } && u.processes["Hush"]?.connections == 1)
        // Restored ones are not saved as new.
        let before = try all(reader()).count
        second.save(u, open: true)
        #expect(second.finish(seconds: 10))
        #expect(try all(reader()).count == before)
    }

    @Test func forgetsAfterThirtyDays() throws {
        defer { clean() }
        let a = archive()
        var old = tracker(at: now - 31 * 86400)
        old.handle(.opened(flow(1, app: "Old"))); old.handle(.closed(1, .finished))
        a.add(DNSAnswer(host: "old.example", outcome: .ok, latency: 1), at: now - 31 * 86400)
        a.save(old, open: true)
        var new = tracker(at: now)
        new.handle(.opened(flow(2, app: "New")))
        a.save(new, open: true)
        #expect(a.finish(seconds: 10))
        // Also when Mother has been closed for long.
        let next = archive(session: 2)
        #expect(next.finish(seconds: 10))
        #expect(try all(reader()).map(\.flow.app) == ["New"])
        #expect(try reader().programs().map(\.app) == ["New"])
        var lookups = 0
        try reader().lookups(from: 0, to: .greatestFiniteMagnitude) { _, _ in lookups += 1; return true }
        #expect(lookups == 0)
    }

    @Test func keepsAsLongAsItIsTold() throws {
        defer { clean() }
        let a = archive()
        for (i, days) in [20.0, 10, 1].enumerated() {
            var t = tracker(at: now - days * 86400)
            t.handle(.opened(flow(UInt64(i + 1), "day\(Int(days)).example", localPort: UInt16(50_000 + i)))); t.handle(.closed(UInt64(i + 1), .finished))
            a.save(t, open: true)
        }
        #expect(a.finish(seconds: 10))
        #expect(try all(reader()).count == 3)
        a.keep(days: 7)
        #expect(a.finish(seconds: 10))
        #expect(try all(reader()).map(\.flow.host) == ["day1.example"])
        a.keep(days: 0)
        var t = tracker(at: now)
        t.handle(.opened(flow(9, "unseen.example")))
        a.add(DNSAnswer(host: "unseen.example", outcome: .ok, latency: 1), at: now)
        a.save(t, open: true)
        #expect(a.finish(seconds: 10) && a.trouble == nil)
        #expect(try all(reader()).map(\.flow.host) == ["day1.example"], "Saves nothing new, and loses nothing")
        a.save(tracker(at: now + 40 * 86400), open: true)
        #expect(a.finish(seconds: 10))
        #expect(try all(reader()).isEmpty, "But what is there still grows old")
    }

    @Test func erasesForGood() throws {
        defer { clean() }
        let a = archive()
        var t = tracker(at: now)
        t.handle(.opened(flow(1)))
        a.save(t, open: true)
        a.remember(Asker(identity: "x", name: "x", signature: ""), mayRead: true)
        #expect(a.finish(seconds: 10))
        let old = try #require(keys.key)
        a.erase()
        #expect(a.finish(seconds: 10) && a.trouble == nil)
        #expect(keys.key != old)
        #expect(try all(reader()).isEmpty)
        #expect(try reader().askers.isEmpty)
        t.clear()
        a.save(t, open: true)
        #expect(a.finish(seconds: 10))
        #expect(try all(reader()).count == 1, "Goes on saving")
    }

    @Test func startsOverWithoutItsKey() throws {
        defer { clean() }
        var t = tracker(at: now)
        t.handle(.opened(flow(1)))
        for change in [{ keys.key = nil }, { keys.key = SymmetricKey(size: .bits256) }] {
            let a = archive()
            a.save(t, open: true)
            #expect(a.finish(seconds: 10))
            change()
            let b = archive()
            #expect(b.finish(seconds: 10) && b.trouble == nil)
            #expect(try all(reader()).isEmpty)
        }
    }

    @Test func aNoLosesNothing() throws {
        defer { clean() }
        var t = tracker(at: now)
        t.handle(.opened(flow(1)))
        let a = archive()
        a.save(t, open: true)
        #expect(a.finish(seconds: 10))
        keys.isRefused = true
        let b = archive(session: 2)
        b.save(t, open: true)
        #expect(b.finish(seconds: 10) && b.trouble != nil && b.reader() == nil)
        keys.isRefused = false
        b.tryAgain()
        #expect(b.finish(seconds: 10) && b.trouble == nil)
        #expect(try all(reader()).count == 1)
    }

    @Test func onlyThoseAllowedMayRead() throws {
        defer { clean() }
        let a = archive(), claude = Asker(identity: "team:X:claude", name: "claude", signature: ""), other = Asker(identity: "file:1234", name: "claude", signature: "")
        a.remember(claude, mayRead: true)
        #expect(a.finish(seconds: 10))
        #expect(try reader().mayRead(claude) == true)
        #expect(try reader().mayRead(other) == nil, "A name is not enough")
        a.remember(claude, mayRead: false)
        #expect(a.finish(seconds: 10))
        #expect(try reader().mayRead(claude) == false)
        // Someone who writes yes without the key gets nowhere.
        let forger = Sealer(SymmetricKey(size: .bits256)), file = try Database(path)
        try file.run("INSERT INTO askers VALUES(?, ?)", [.data(Sealer(keys.key!).mark([other.identity], "askers")), .data(forger.close([other.identity, "claude", "yes"], "askers"))])
        #expect(try reader().mayRead(other) == nil)
        #expect(try reader().askers.map { "\($0.key.name) \($0.value)" } == ["claude false"])
        a.forget(claude)
        #expect(a.finish(seconds: 10))
        #expect(try reader().mayRead(claude) == nil)
    }

    @Test func letsFewAsk() throws {
        // What comes with macOS can be used by anyone for anything, and a script can be changed by anyone.
        for (file, arguments) in [("/bin/sleep", ["20"]), ("/bin/sh", ["-c", "sleep 20; true"])] {
            let process = Process()
            process.executableURL = URL(filePath: file); process.arguments = arguments
            try process.run()
            defer { process.terminate() }
            usleep(200_000)
            #expect(Asker.of(process.processIdentifier) == nil)
        }
        #expect(Asker.of(1) == nil)
        #expect(SecurityCheck.kind(of: "node") == .interpreter && SecurityCheck.kind(of: "claude-code") == .other)
    }

    /// A program starts Mother and then turns into one that is trusted.
    @Test func isNotFooledByADisguise() throws {
        func starter(_ script: String) throws -> (pid_t?, Process) {
            let shell = Process(), out = Pipe()
            shell.executableURL = URL(filePath: "/bin/sh"); shell.arguments = ["-c", script]; shell.standardOutput = out
            try shell.run()
            usleep(600_000)
            let text = String(decoding: out.fileHandleForReading.availableData, as: UTF8.self)
            return (Asker.unchangedParent(of: try #require(Int32(text.trimmingCharacters(in: .whitespacesAndNewlines)))), shell)
        }
        let (disguised, shell) = try starter("sleep 5 >/dev/null & echo $!; exec sleep 5 >/dev/null")
        defer { shell.terminate() }
        #expect(ProcessNames.path(of: shell.processIdentifier) == "/bin/sleep", "It looks like the one it has turned into")
        #expect(disguised == nil)
        // One that has not changed, which here is the one that runs the tests.
        let child = Process()
        child.executableURL = URL(filePath: "/bin/sleep"); child.arguments = ["5"]
        try child.run()
        defer { child.terminate() }
        usleep(100_000)
        #expect(Asker.unchangedParent(of: child.processIdentifier) == getpid())
    }

    @Test func asksTheUserFirst() throws {
        defer { clean() }
        let a = archive(), socket = NSTemporaryDirectory() + "m\(UInt32.random(in: 0...(.max)))/ask.sock"
        var past = tracker(at: now - 86400)
        past.handle(.opened(flow(1, "yesterday.example"))); past.handle(.closed(1, .finished))
        a.save(past, open: true)
        #expect(a.finish(seconds: 10))
        var t = tracker(at: now)
        t.handle(.opened(flow(5, "today.example", localPort: 50_009)))
        let w = Watch(tracker: t, listeners: [], interfaces: [], engine: .reading(["en0"]), source: "a test")
        final class Asked: @unchecked Sendable { var all: [Asker] = [] }
        let asked = Asked()
        let desk = try #require(InquiryDesk(path: socket, inquiry: Inquiry { [] }, archive: a, wantsToRead: { asked.all.append($0) }) { w })
        defer { withExtendedLifetime(desk) { try? FileManager.default.removeItem(atPath: (socket as NSString).deletingLastPathComponent) } }
        let sealer = Sealer(try #require(keys.key)), claude = Asker(identity: "team:X:claude", name: "claude", signature: "")
        func ask(_ tool: String, _ arguments: [String: Any] = [:]) throws -> String { try #require(InquiryDesk.ask(socket, tool, arguments, sealer: sealer, asker: claude)).get() }
        let earlier: [String: Any] = ["from": "2020-01-01"]
        #expect(try ask("network_overview").contains("today.example") == false && asked.all.isEmpty, "Only asks when it matters")
        let before = try ask("list_connections", earlier)
        #expect(before.contains("today.example") && !before.contains("yesterday.example") && before.contains("asking the user"))
        a.remember(try #require(asked.all.first), mayRead: false)
        #expect(a.finish(seconds: 10))
        #expect(try !ask("list_connections", earlier).contains("yesterday.example"))
        #expect(throws: Inquiry.Mistake.self) { try ask("history") }
        a.remember(asked.all[0], mayRead: true)
        #expect(a.finish(seconds: 10))
        let after = try ask("list_connections", earlier)
        #expect(after.contains("today.example") && after.contains("yesterday.example") && asked.all == [claude])
        // Those without the key get what is happening now, whoever they say they are.
        let plain = try #require(InquiryDesk.ask(socket, "list_connections", earlier, asker: claude)).get()
        #expect(plain.contains("today.example") && !plain.contains("yesterday.example"))
        let forged = try #require(InquiryDesk.ask(socket, "list_connections", earlier, sealer: Sealer(SymmetricKey(size: .bits256)), asker: claude)).get()
        #expect(!forged.contains("yesterday.example"))
        let nobody = try #require(InquiryDesk.ask(socket, "list_connections", earlier, sealer: sealer)).get()
        #expect(!nobody.contains("yesterday.example") && nobody.contains("cannot be sure"))
        // Someone who listens in on the socket sees neither question nor answer.
        let wire = try #require(LocalSocket.connect(socket)), question = try sealer.close(["1", "list_connections", "{\"from\":\"2020-01-01\"}", claude.identity, "claude", ""], "question")
        try wire.write(contentsOf: Data("{\"sealed\":\"\(question.base64EncodedString())\"}\n".utf8))
        let heard = String(decoding: try #require(try wire.readToEnd()), as: UTF8.self)
        #expect(heard.contains("sealed") && !heard.contains("example") && !heard.contains("Hush"))
        #expect(try ask("list_connections", ["from": "2020-01-01", "to": "2020-01-02"]).contains("\"matching\":0"))
        #expect(try ask("inspect_program", ["name": "hush"]).contains("yesterday.example"))
        #expect(try ask("history", ["from": "2020-01-01"]).contains("\"first_seen_in_period_count\":1"))
        #expect(throws: Inquiry.Mistake.self) { try ask("history", ["from": "last tuesday"]) }
    }

    @Test func remembersWhoOpenedAlsoInOldFiles() throws {
        defer { clean() }
        // A file from before Mother kept track of it
        func columns() throws -> Double? { try Database(path).number("SELECT count(*) FROM pragma_table_info('connections')") }
        let old = archive()
        old.save({ var t = tracker(at: now - 50); t.handle(.opened(flow(1, "old.example"))); t.handle(.closed(1, .finished)); return t }(), open: true)
        #expect(old.finish(seconds: 10) && old.trouble == nil)
        do {
            let file = try Database(path)
            for column in Archive.newer { try file.execute("ALTER TABLE connections DROP COLUMN \(column)") }
        }
        #expect(try columns() == 19 && all(reader()).map(\.flow.opener) == [nil])
        #expect(try reader().contacts().count == 1)

        let a = archive(session: 2)
        var t = tracker(at: now - 20), door = flow(2, nil, app: "nc", ip: "8.8.8.8", port: 40_000, localPort: 55_555)
        door.opener = .there
        door.security = Security(version: 0x0303, cipher: 0xc02f, group: 0x11ec, flaws: .downgraded)
        t.handle(.opened(door))
        var stats = FlowStats(); stats.bytesIn = 10
        t.handle(.updated(2, stats)); t.handle(.closed(2, .finished))
        a.save(t, open: true)
        #expect(a.finish(seconds: 10) && a.trouble == nil)
        let saved = try all(reader()), new = try #require(saved.first { $0.flow.app == "nc" })
        #expect(try columns() == 22 && saved.count == 2 && new.flow.opener == .there && new.flow.security == door.security)
        // Nobody listens on the port any more, but someone came in.
        let quiet = Watch(tracker: tracker(at: now), listeners: [], interfaces: [], engine: .reading(["en0"]), source: "a test")
        let text = try Inquiry { [] }.answer("security_check", [:], quiet, past: .open(reader()))
        #expect(text.contains("Someone on the internet has connected to this Mac") && text.contains("to port 55555"))
    }

    @Test func findsABackDoorThatHasGone() throws {
        defer { clean() }
        let a = archive()
        var t = tracker(at: now - 20 * 86400)
        // Every six hours, and then it deleted itself.
        for i in 0..<40 {
            t.handle(.opened(flow(UInt64(i + 1), "home.example", app: "updater", pid: Int32(100 + i), localPort: UInt16(50_000 + i))))
            t.handle(.closed(UInt64(i + 1), .finished))
            t.date += 6 * 3600; t.advance(20)
        }
        a.save(t, open: true)
        #expect(a.finish(seconds: 10))
        let quiet = Watch(tracker: tracker(at: now), listeners: [], interfaces: [], engine: .reading(["en0"]), source: "a test")
        let text = try Inquiry { [] }.answer("security_check", [:], quiet, past: .open(reader()))
        #expect(text.contains("Calls the same place at a steady interval") && text.contains("40 times, every 360 min") && text.contains("Nobody vouches"))
        #expect(try !Inquiry { [] }.answer("security_check", [:], quiet).contains("home.example"))
    }

    @Test func readsTimes() throws {
        let day = try #require(Inquiry.date("2026-01-31", isEnd: false))
        #expect(Inquiry.date("2026-01-31", isEnd: true) == day + 86400 && Inquiry.date("2026-01-31T22:00", isEnd: false) == day + 22 * 3600)
        #expect(Inquiry.date("2026-01-31T12:00:00Z", isEnd: false) == 1_769_860_800)
        #expect(Inquiry.date("yesterday", isEnd: false) == nil)
    }
}
