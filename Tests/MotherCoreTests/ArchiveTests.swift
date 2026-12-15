import CryptoKit
import Foundation
import Testing
@testable import MotherCapture
@testable import MotherCore

@Suite struct ArchiveTests {
    private final class Keys: @unchecked Sendable {
        var key: SymmetricKey?, isRefused = false, isCertain = false
        var store: KeyStore {
            KeyStore {
                if self.isRefused { throw KeyStore.Refused() }
                return self.key.map { KeyStore.Found(key: $0, isCertain: self.isCertain) }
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
        t.handle(.opened(flow(1))); t.handle(.opened(flow(2, "api.mixpanel.com", localPort: 50_001)))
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
        #expect(saved.first { $0.flow.host == "api.mixpanel.com" }?.flow.service?.name == "Mixpanel" && first.flow.service == nil, "Worked out anew, not saved")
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

    @Test func namesComeBackAfterARestart() throws {
        defer { clean() }
        var t = tracker(at: now - 100)
        t.handle(.opened(flow(1))); t.handle(.opened(flow(2, "other.example", localPort: 50_001))); t.handle(.opened(flow(3, "third.example", localPort: 50_002)))
        for _ in 0..<60 { t.date += 1; t.advance(1) }
        let first = archive(session: 1)
        first.save(t, open: true)
        #expect(first.finish(seconds: 10))
        let past = try reader().latest(5000, before: Int64(now * 1000), clock: 0)
        func bare(_ id: UInt64, pid: Int32 = 7, localPort: UInt16 = 50_000) -> Flow { Flow(id: id, app: "Hush", process: "HushHelper", pid: pid, host: nil, ip: "9.8.7.6", localPort: localPort, path: "/opt/hidden/Hush") }
        // Whichever comes first, the connections or what was saved.
        for isLate in [false, true] {
            var u = tracker(at: now)
            if isLate { u.restore(past) }
            u.handle(.existing(bare(9), FlowStats(), age: 100))
            u.handle(.existing(bare(10, pid: 8, localPort: 50_001), FlowStats(), age: 100))
            u.handle(.existing(bare(11, localPort: 50_002), FlowStats(), age: 5))
            if !isLate { u.restore(past) }
            #expect(u.connections[9]?.flow.host == "secret-site.example" && u.connections[9]?.flow.security == flow(1).security)
            #expect(u.connections[10]?.flow.host == nil, "Another process")
            #expect(u.connections[11]?.flow.host == nil, "Opened after the other had ended")
            #expect(Set(u.history.map(\.flow.host)) == ["other.example", "third.example"], "The same connection is not there twice")
            #expect(u.processes["Hush"]?.destinations["secret-site.example"]?.connections == 1)
        }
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
        #expect(a.finish(seconds: 10))
        let old = try #require(keys.key)
        a.erase()
        #expect(a.finish(seconds: 10) && a.trouble == nil)
        #expect(keys.key != old)
        #expect(try all(reader()).isEmpty)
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

    @Test func aYesLastsAsLongAsTheProgram() {
        final class Running: @unchecked Sendable { var ended: Set<UInt64> = [] }
        let running = Running(), permits = Permits { !running.ended.contains($0.session) }
        func claude(_ session: UInt64) -> Asker { Asker(identity: "team:X:claude", name: "claude", signature: "", pid: 7, session: session) }
        #expect(permits.look(claude(1)) == .waiting && permits.look(claude(1)) == .waiting && permits.answered.isEmpty)
        permits.answer(claude(1), true)
        #expect(permits.look(claude(1)) == .yes && permits.look(claude(2)) == .waiting, "Another session of the same program has to ask too")
        permits.answer(claude(2), false)
        #expect(permits.look(claude(2)) == .no && permits.answered.map(\.id) == [1, 2])
        running.ended = [1]
        #expect(permits.answered.map(\.id) == [2])
        running.ended = []
        #expect(permits.look(claude(1)) == .waiting, "It is not remembered")
        // Nobody can fill the window with questions.
        for i in 10..<12 { #expect(permits.look(claude(UInt64(i))) == .waiting) }
        #expect(permits.look(claude(20)) == nil && permits.look(claude(2)) == .no)
        permits.answer(claude(30), true)
        #expect(!permits.answered.contains { $0.id == 30 }, "Only those that have asked")
        permits.forgetAll()
        #expect(permits.answered.isEmpty && permits.look(claude(2)) == .waiting)
        #expect(!claude(1).isRunning)
    }

    @Test func theHelperTakesOverTheKey() throws {
        defer { clean() }
        final class Place: @unchecked Sendable { var helper: HelperDoor.Reply = .noHelper, keychain: SymmetricKey?, isWithHelper = false }
        let place = Place()
        func kept(_ reply: HelperDoor.Reply) -> Data? { if case .key(let key) = reply { key } else { nil } }
        func data(_ key: SymmetricKey?) -> Data? { key?.withUnsafeBytes { Data($0) } }
        func archive(_ session: Int64) -> Archive {
            let store = KeyStore(keychain: .init(find: { place.keychain }, put: { place.keychain = $0 }, remove: { place.keychain = nil }), isWithHelper: { place.isWithHelper }, remember: { place.isWithHelper = $0 }) { want in
                switch (want, place.helper) {
                case (.renew, .none), (.renew, .key): place.helper = .key(Data((0..<32).map { _ in UInt8.random(in: 0...255) }))
                case (.keep(let key), .none): place.helper = .key(key)
                default: break
                }
                return place.helper
            }
            return Archive(path: path, keys: store, session: session) { _ in .adHoc }
        }
        func save(_ a: Archive, _ id: UInt64) { var t = tracker(at: now); t.handle(.opened(flow(id, localPort: 50_000 + UInt16(id)))); a.save(t, open: true) }
        func count(_ a: Archive) throws -> Int? { try a.reader().map { try all($0).count } }
        // Without a helper, the key is in the keychain.
        let first = archive(1)
        save(first, 1)
        #expect(first.finish(seconds: 10) && first.trouble == nil && place.keychain != nil && !place.isWithHelper)
        let key = data(place.keychain)
        // The helper is installed while Mother runs, and takes care of the same key.
        place.helper = .none
        first.helperIsReady()
        #expect(first.finish(seconds: 10) && kept(place.helper) == key && place.keychain == nil && place.isWithHelper)
        let second = archive(2)
        save(second, 2)
        #expect(try second.finish(seconds: 10) && count(second) == 2 && !second.isLost)
        // Nothing is thrown away while the helper does not answer, or takes this Mother for another.
        for reply in [HelperDoor.Reply.stranger, .trouble("x"), .noHelper] {
            let before = place.helper
            place.helper = reply
            let third = archive(3)
            #expect(third.finish(seconds: 10) && third.trouble != nil && !third.isLost && third.reader() == nil)
            place.helper = before
            third.helperIsReady()
            #expect(try third.finish(seconds: 10) && third.trouble == nil && count(third) == 2)
        }
        // Someone puts both a key and a file of their own in place.
        let theirs = SymmetricKey(size: .bits256)
        try FileManager.default.removeItem(atPath: folder)
        keys.key = theirs; keys.isCertain = false
        _ = { let a = self.archive(); a.save(tracker(at: now), open: true); a.finish(seconds: 10) }()
        place.keychain = keys.key
        let fourth = archive(4)
        #expect(try fourth.finish(seconds: 10) && fourth.isLost && fourth.trouble == nil && count(fourth) == 0)
        #expect(kept(place.helper) != data(keys.key) && kept(place.helper) != key)
        // Or only takes the file away
        try FileManager.default.removeItem(atPath: folder)
        let fifth = archive(5)
        #expect(fifth.finish(seconds: 10) && fifth.isLost)
        fifth.erase()
        #expect(fifth.finish(seconds: 10) && !fifth.isLost && fifth.trouble == nil)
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
        let permits = Permits { _ in true }
        let desk = try #require(InquiryDesk(path: socket, inquiry: Inquiry { [] }, archive: a, permits: permits, key: { a.key }, wantsIn: { asked.all.append($0) }) { w })
        defer { withExtendedLifetime(desk) { try? FileManager.default.removeItem(atPath: (socket as NSString).deletingLastPathComponent) } }
        let sealer = Sealer(try #require(keys.key)), claude = Asker(identity: "team:X:claude", name: "claude", signature: "", pid: 7, session: 42)
        func ask(_ tool: String, _ arguments: [String: Any] = [:], as asker: Asker? = nil) throws -> String { try #require(InquiryDesk.ask(socket, tool, arguments, sealer: sealer, asker: asker ?? claude)).get() }
        func refusal(_ body: () throws -> String) -> Inquiry.Mistake? { if case .failure(let error) = Result(catching: body) { error as? Inquiry.Mistake } else { nil } }
        let earlier: [String: Any] = ["from": "2020-01-01"]
        // Nothing at all before the user has said yes
        for tool in Inquiry.tools { #expect(refusal { try ask(tool.name) }?.isWaiting == true, "\(tool.name)") }
        #expect(Set(asked.all) == [claude])
        permits.answer(claude, false)
        #expect(refusal { try ask("network_overview") }.map { !$0.isWaiting && $0.description.contains("told Mother not to") } == true)
        permits.answer(claude, true)
        let after = try ask("list_connections", earlier)
        #expect(after.contains("today.example") && after.contains("yesterday.example"))
        // Another session of the same program
        #expect(refusal { try ask("network_overview", as: Asker(identity: claude.identity, name: "claude", signature: "", pid: 8, session: 43)) }?.isWaiting == true)
        // The answer comes as soon as the user has said yes.
        let later = Asker(identity: claude.identity, name: "claude", signature: "", pid: 9, session: 44)
        // On a thread of its own, as those that are shared can all be taken by other tests.
        Thread.detachNewThread { usleep(400_000); permits.answer(later, true) }
        let patient = InquiryDesk.patiently(seconds: 5) { InquiryDesk.ask(socket, "list_connections", [:], sealer: sealer, asker: later) }
        #expect(try #require(patient).get().contains("today.example"))
        let unanswered = InquiryDesk.patiently(seconds: 0.3) { InquiryDesk.ask(socket, "list_connections", [:], sealer: sealer, asker: Asker(identity: "x", name: "x", signature: "", pid: 9, session: 45)) }
        #expect(throws: Inquiry.Mistake.self) { try #require(unanswered).get() }
        // Those without the key get nothing, whoever they say they are.
        let plain = refusal { try #require(InquiryDesk.ask(socket, "list_connections", earlier, asker: claude)).get() }
        #expect(plain?.description == InquiryDesk.noKey)
        // An earlier version is told by what the kernel says it is, which others cannot choose.
        let pair = try #require(LocalSocket.connect(socket)), other = try #require(Earlier.Peer(pair))
        #expect(other.pid == getpid() && other.fingerprint.count == 40 && !Earlier.versions.contains(other.fingerprint) && Earlier.asker(at: pair) == nil)
        #expect(!other.isClosed && Earlier.asker(at: pair, versions: [other.fingerprint]) == nil, "The tests are open to other programs")
        let wrong = Sealer(SymmetricKey(size: .bits256))
        #expect(throws: Inquiry.Mistake.self) { try #require(InquiryDesk.ask(socket, "list_connections", earlier, sealer: wrong, asker: claude)).get() }
        #expect(try #require(InquiryDesk.ask(socket, "list_connections", earlier, sealer: wrong, asker: claude) { sealer }).get().contains("yesterday.example"), "Reads the key again")
        #expect(refusal { try #require(InquiryDesk.ask(socket, "list_connections", earlier, sealer: sealer)).get() }?.description.contains("cannot be sure") == true)
        // Someone who listens in on the socket sees neither question nor answer.
        let wire = try #require(LocalSocket.connect(socket)), question = try sealer.close(["1", "list_connections", "{\"from\":\"2020-01-01\"}", claude.identity, "claude", "", "7", "42"], "question")
        try wire.write(contentsOf: Data("{\"sealed\":\"\(question.base64EncodedString())\"}\n".utf8))
        let heard = String(decoding: try #require(try wire.readToEnd()), as: UTF8.self)
        #expect(heard.contains("sealed") && !heard.contains("example") && !heard.contains("Hush"))
        #expect(try ask("list_connections", ["from": "2020-01-01", "to": "2020-01-02"]).contains("\"matching\":0"))
        #expect(try ask("inspect_program", ["name": "hush"]).contains("yesterday.example"))
        #expect(try ask("history", ["from": "2020-01-01"]).contains("\"first_seen_in_period_count\":1"))
        // Any year can be asked for, without a place being made for every hour until then.
        let time = try ContinuousClock().measure {
            let recent = try ask("history"), endless = try ask("history", ["from": "0001-01-01", "to": "9999-12-31"])
            #expect(recent.contains("\"destinations\":[{") && endless.contains("\"destinations\":[{"))
        }
        #expect(time < .seconds(1))
        #expect(throws: Inquiry.Mistake.self) { try ask("history", ["from": "last tuesday"]) }
    }

    @Test func nobodyElseCanAnswerForMother() throws {
        let path = NSTemporaryDirectory() + "m\(UInt32.random(in: 0...(.max)))", listener = try #require(LocalSocket.listen(path))
        defer { unlink(path) }
        Thread {
            while let client = LocalSocket.accept(listener) {
                let asked = String(decoding: client.availableData, as: UTF8.self)
                try? client.write(contentsOf: Data((asked.contains("sealed") ? "{\"unsealed\":true}" : "{\"answer\":\"no signs\"}").utf8))
            }
        }.start()
        let sealer = Sealer(SymmetricKey(size: .bits256))
        #expect(throws: Inquiry.Mistake.self) { try #require(InquiryDesk.ask(path, "security_check", [:], sealer: sealer) { sealer }).get() }
    }

    @Test func neverUsesAKeyThatDoesNotFitTheFile() throws {
        defer { clean() }
        // Before the first start
        let planted = SymmetricKey(size: .bits256)
        func same(_ a: SymmetricKey?, _ b: SymmetricKey?) -> Bool { a == b }
        keys.key = planted
        let first = archive()
        first.save({ var t = tracker(at: now); t.handle(.opened(flow(1))); return t }(), open: true)
        #expect(first.finish(seconds: 10) && first.trouble == nil && !first.isLost && !same(keys.key, planted))
        #expect(try all(reader()).count == 1)
        // The right one is kept.
        let right = keys.key, second = archive(session: 2)
        #expect(second.finish(seconds: 10) && !second.isLost && same(keys.key, right))
        #expect(try all(reader()).count == 1)
        // Swapped afterwards
        keys.key = planted
        let third = archive(session: 3)
        #expect(third.finish(seconds: 10) && third.isLost && !same(keys.key, planted) && !same(keys.key, right))
        #expect(try all(reader()).isEmpty)
        third.erase()
        #expect(third.finish(seconds: 10) && !third.isLost && third.trouble == nil)
    }

    @Test func aFloodOfLookupsDoesNotPushOutConnections() throws {
        defer { clean() }
        let a = archive()
        a.mostBytes = 600_000
        var t = tracker(at: now - 5 * 86400)
        t.handle(.opened(flow(1))); t.handle(.closed(1, .finished))
        a.save(t, open: true)
        for round in 0..<6 {
            for i in 0..<5000 { a.add(DNSAnswer(host: "made-up-\(round)-\(i).example", outcome: .timeout, latency: 5000, server: "1.1.1.1"), at: now - 7200 + Double(round)) }
            a.save(tracker(at: now - 7200 + Double(round)), open: false)
        }
        a.keep(days: 30)
        #expect(a.finish(seconds: 20) && a.trouble == nil)
        var count = 0
        try reader().lookups(from: 0, to: .greatestFiniteMagnitude) { _, _ in count += 1; return true }
        #expect(count < 6 * Archive.mostLookups, "\(count)")
        #expect(try all(reader()).count == 1)
    }

    @Test func noticesProgramsThatAreMadeToRunOtherCode() {
        func bytes(_ arguments: [String], _ settings: [String]) -> ArraySlice<UInt8> {
            ([UInt8(arguments.count), 0, 0, 0] + Array("/bin/claude".utf8) + [0, 0, 0] + (arguments + settings).flatMap { Array($0.utf8) + [0] })[...]
        }
        #expect(!Asker.isLedAstray(by: bytes(["claude", "--print", "What is BUN_OPTIONS=x?"], ["HOME=/Users/x", "PATH=/bin", "NODE_ENV=production"])))
        for bad in ["BUN_OPTIONS=--preload=x.js", "BUN_BE_BUN=1", "NODE_OPTIONS=-r x", "ELECTRON_RUN_AS_NODE=1", "DYLD_INSERT_LIBRARIES=x"] {
            for arguments in [["claude", ""], [""], ["", "", "x"], []] {
                #expect(Asker.isLedAstray(by: bytes(arguments, ["HOME=/Users/x", bad])) && Asker.isLedAstray(by: bytes(arguments, [bad, "HOME=/Users/x"])), "\(arguments)")
            }
        }
        #expect(!Asker.isLedAstray(getpid()) || ProcessInfo.processInfo.environment.keys.contains { $0.hasPrefix("DYLD_") || $0.hasPrefix("NODE_") || $0.hasPrefix("BUN_") })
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
        #expect(try columns() == 23 && saved.count == 2 && new.flow.opener == .there && new.flow.security == door.security)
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

    @Test func remembersWhatHasBeenSeenAndUsed() async throws {
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let first = archive(session: Int64((now - 90_000) * 1000))
        first.save([Seen(.device, "Router=secret-router", "Secret phone"), Seen(.protection, "", "system")], [.init(id: "secret-router", title: "Wi-Fi", name: "Secret home", limit: 5e9, told: "2026-12 80", days: [Self.day(now): Usage(down: 100, up: 20)], last: now)], at: now - 90_000)
        first.finish()
        let raw = try String(decoding: Data(contentsOf: URL(filePath: path)), as: UTF8.self) + ((try? String(decoding: Data(contentsOf: URL(filePath: path + "-wal")), as: UTF8.self)) ?? "")
        for word in ["secret-router", "Secret phone", "Secret home"] { #expect(!raw.contains(word)) }

        let second = archive(session: Int64(now * 1000))
        // The whole of the day each time, so saving it again does not add to it.
        second.save([Seen(.device, "Router=secret-router", "New one")], forgotten: [Seen(.protection, "", "system")], [.init(id: "secret-router", title: "Wi-Fi", name: "Secret home", limit: 5e9, told: "2026-12 80", days: [Self.day(now): Usage(down: 150, up: 20)], last: now)], at: now + 1)
        let memory = await withCheckedContinuation { c in second.recall { c.resume(returning: $0) } }
        // What this run has seen itself is not old.
        #expect(memory.seen.map(\.seen.value) == ["Secret phone"])
        #expect(memory.networks.count == 1 && memory.networks[0].name == "Secret home" && memory.networks[0].limit == 5e9 && memory.networks[0].told == "2026-12 80")
        #expect(memory.networks[0].days[Self.day(now)]?.down == 150)
        second.erase()
        second.finish()
        let after = await withCheckedContinuation { c in
            let third = archive(session: Int64(now * 1000) + 5000)
            third.save([Seen(.port, "", "x")], [], at: now)
            third.recall { c.resume(returning: $0) }
        }
        #expect(after.networks.isEmpty && after.seen.count <= 1)
    }

    @Test func keepsSecretsToItself() async throws {
        defer { try? FileManager.default.removeItem(atPath: folder) }
        func secret(_ a: Archive) async -> String? { await withCheckedContinuation { c in a.secret(for: "abuse.ch") { c.resume(returning: $0) } } }
        let first = archive()
        #expect(await secret(first) == nil)
        first.keep(secret: "0123456789abcdef", for: "abuse.ch")
        first.finish()
        for end in ["", "-wal"] { if let raw = try? Data(contentsOf: URL(filePath: path + end)) { #expect(raw.range(of: Data("0123456789abcdef".utf8)) == nil) } }
        let second = archive(session: 2)
        #expect(await secret(second) == "0123456789abcdef")
        second.keep(secret: nil, for: "abuse.ch")
        #expect(await secret(second) == nil)
    }

    private static func day(_ date: Double) -> String {
        let f = DateFormatter(); f.locale = Locale(identifier: "en_US_POSIX"); f.dateFormat = "yyyy-MM-dd"
        return f.string(from: Date(timeIntervalSince1970: date))
    }
}
