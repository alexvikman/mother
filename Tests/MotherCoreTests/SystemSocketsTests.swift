import Darwin
import Foundation
import Testing
@testable import MotherCapture
@testable import MotherCore

@Suite struct SocketMergeTests {
    private func socket(_ id: UInt64, made: UInt64, _ transport: Transport = .tcp) -> SocketReading {
        var r = SocketReading(id: id)
        r.started = made; r.transport = transport
        return r
    }
    private func ids(_ news: SocketMerge.News) -> [UInt64] { news.readings.map(\.id) }

    @Test func theSameSocketIsShownOnce() {
        var m = SocketMerge()
        let first = m.take(([socket(1, made: 10)], []), ([socket(91, made: 10), socket(92, made: 20), socket(93, made: 10, .udp)], []), time: 0)
        #expect(ids(first) == [1, 92, 93])
        #expect(first.readings.map(\.isSystem) == [false, true, true])
        // It ends here first. The helper has not noticed yet, and then says so.
        #expect(m.take(([], [1]), ([socket(91, made: 10), socket(92, made: 20)], []), time: 1) == ([socket(92, made: 20)].map { var r = $0; r.isSystem = true; return r }, [1]))
        #expect(m.take(([], []), ([], [91, 92]), time: 2).removed == [92])
        #expect(m.take(([], []), ([], [92, 93, 94]), time: 3).removed == [93])
    }

    @Test func keepsItsNumberWhenTheHelperIsFirst() {
        var m = SocketMerge()
        #expect(ids(m.take(([], []), ([socket(91, made: 10)], []), time: 0)) == [91])
        let both = m.take(([socket(1, made: 10)], []), ([socket(91, made: 10)], []), time: 1)
        #expect(ids(both) == [91] && both.removed.isEmpty && !both.readings[0].isSystem)
        // The helper goes away, and nothing happens to what is seen without it.
        #expect(m.take(([socket(1, made: 10)], []), ([], [91]), time: 2).removed.isEmpty)
        #expect(m.take(([], [1]), ([], []), time: 3).removed == [91])
    }

    @Test func forgetsWhatHasEnded() {
        var m = SocketMerge()
        _ = m.take(([socket(1, made: 10)], []), ([], []), time: 0)
        _ = m.take(([], [1]), ([], []), time: 1)
        #expect(ids(m.take(([], []), ([socket(91, made: 10)], []), time: 5)).isEmpty)
        _ = m.take(([], []), ([], []), time: 12)
        #expect(ids(m.take(([], []), ([socket(91, made: 10)], []), time: 13)) == [91])
    }

    @Test func sharedCreationTickAndZeroStartedSocketsDoNotCollide() {
        var m = SocketMerge()
        // Two sockets created on the same 24 MHz tick; closing one must not expose a duplicate while the other stays live.
        _ = m.take(([socket(1, made: 10), socket(2, made: 10)], []), ([socket(91, made: 10)], []), time: 0)
        _ = m.take(([socket(2, made: 10)], [1]), ([socket(91, made: 10)], []), time: 1)
        let afterPatience = m.take(([socket(2, made: 10)], []), ([socket(91, made: 10)], []), time: 15)
        #expect(ids(afterPatience) == [2])
        // System sockets with started == 0 pass through independently without colliding.
        let zeros = m.take(([], []), ([socket(201, made: 0), socket(202, made: 0)], []), time: 16)
        #expect(ids(zeros) == [201, 202])
        #expect(m.take(([], []), ([], [201]), time: 17).removed == [201])
    }
}

@Suite struct SystemSocketsTests {
    /// As the helper writes it: `launchd` with port 5900 open to everyone.
    private func line(_ id: Int, state: String = "Listen", remote: String = "10020000000000000000000000000000", down: Int = 0) -> String {
        "socket\t\(id)\tTCP\t1\t1\tlaunchd\t24000000\t1002170c000000000000000000000000\t\(remote)\t\t\(state)\t0\t\(down)\t7\t1\t2\t3\t4\t0.012\t0.01\t65535\n"
    }

    @Test func theHelperAgreesOnWhatIsTold() throws {
        let source = try String(contentsOf: URL(filePath: #filePath).deletingLastPathComponent().appending(path: "../../Engine/src/sockets.rs"), encoding: .utf8)
        let list = try #require(source.firstRange(of: "const KEYS: [&str; \(SystemSockets.keys.count)] = [")), end = try #require(source[list.upperBound...].firstIndex(of: "]"))
        #expect(source[list.upperBound..<end].split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines.union(["\""])) }.filter { !$0.isEmpty } == SystemSockets.keys)
    }

    @Test func readsALine() throws {
        let words = line(3, state: "Established", remote: "100201bb010203040000000000000000", down: 500).dropLast().split(separator: "\t", omittingEmptySubsequences: false)
        let r = try #require(SystemSockets.reading(words.dropFirst(2), 3))
        #expect(r.pid == 1 && r.unique == 1 && r.process == "launchd" && r.started == 24_000_000 && r.transport == .tcp && r.state == .established)
        #expect(r.localIP == "" && r.localPort == 5900 && r.remoteIP == "1.2.3.4" && r.remotePort == 443 && !r.isLocal)
        #expect(r.bytesIn == 500 && r.bytesOut == 7 && r.packetsIn == 1 && r.packetsOut == 2 && r.resentBytes == 3 && r.outOfOrderBytes == 4 && r.roundTrip == 12 && r.window == 65535)
        #expect(SystemSockets.reading(words.dropFirst(3), 3) == nil)
        // Nonsense is no address and no number.
        let odd = SystemSockets.reading(words.dropFirst(2).map { _ in Substring("x") }[...], 3)
        #expect(odd.map { $0.localPort == 0 && $0.remoteIP.isEmpty && $0.bytesIn == 0 } != false)
    }

    @Test func followsWhatTheHelperTells() async throws {
        let path = NSTemporaryDirectory() + "s\(UInt32.random(in: 0...(.max)))"
        defer { unlink(path) }
        let server = try #require(LocalSocket.listen(path)), sockets = SystemSockets(socket: path)
        sockets.start(0)
        let client = accept(server.fileDescriptor, nil, nil)
        defer { close(client) }
        func say(_ text: String) { _ = text.withCString { write(client, $0, strlen($0)) } }
        func until(_ isRight: () -> Bool) async throws {
            for _ in 0..<300 where !isRight() { try await Task.sleep(for: .milliseconds(10)) }
            #expect(isRight())
        }
        say("status\tversion\t\(Helper.version)\nstatus\tquestion\t\(String(repeating: "0f", count: 16))\n")
        var bytes = [UInt8](repeating: 0, count: 500)
        let length = read(client, &bytes, 500)
        #expect(String(decoding: bytes.prefix(max(length, 0)), as: UTF8.self).hasPrefix("mother\t0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f\tsockets\t-\t"))
        #expect(!sockets.isWatching)
        say("status\twatching\n" + line(1) + line(2).prefix(30))
        try await until { sockets.isWatching && sockets.poll(100).readings.count == 1 }
        let first = try #require(sockets.poll(100).readings.first)
        #expect(first.app == "launchd" && first.path == "/sbin/launchd" && first.time == 100 && first.age > 0 && first.age < 100)
        // What is known is told each time, as an app that has gone quiet would otherwise keep its speed.
        #expect(sockets.poll(101).readings.map(\.id) == [first.id])
        // One that has come and gone in between is told all the same.
        say(line(2).dropFirst(30) + "gone\t2\ngone\t9\n")
        var seen: SocketMerge.News = ([], [])
        try await until {
            if seen.removed.isEmpty { seen = sockets.poll(102) }
            return !seen.removed.isEmpty
        }
        #expect(seen.readings.count == 2 && seen.removed.count == 1 && sockets.poll(103).readings.count == 1)
        // Nothing is known when the helper has gone.
        shutdown(client, SHUT_RDWR)
        try await until { !sockets.isWatching }
        let last = sockets.poll(104)
        #expect(last.removed == [first.id] && sockets.poll(105).readings.isEmpty)
    }

    @Test func opensNothingForAnotherVersion() async throws {
        let path = NSTemporaryDirectory() + "s\(UInt32.random(in: 0...(.max)))"
        defer { unlink(path) }
        let server = try #require(LocalSocket.listen(path)), sockets = SystemSockets(socket: path)
        sockets.start(0)
        let client = accept(server.fileDescriptor, nil, nil)
        defer { close(client) }
        _ = "status\tversion\t\(Helper.version + 1)\n".withCString { write(client, $0, strlen($0)) }
        // It hangs up, and does not try again at once.
        var byte: UInt8 = 0
        #expect(read(client, &byte, 1) == 0)
        sockets.start(1)
        #expect(poll([pollfd(fd: server.fileDescriptor, events: Int16(POLLIN), revents: 0)], 1, 100) == 0)
    }

    private func poll(_ files: [pollfd], _ count: UInt32, _ time: Int32) -> Int32 { var files = files; return Darwin.poll(&files, count, time) }

    @Test func portsOfTheSystemAreLearnedByThemselves() throws {
        var r = SocketReading(id: 1)
        r.app = "launchd"; r.localPort = 5900; r.state = .listen
        let own = try #require(Listener(r)?.mark)
        r.isSystem = true
        let system = try #require(Listener(r)?.mark), day = 86400.0
        #expect(own != system)
        var n = Novelty()
        n.begin(.port, "", at: 0)
        // Mother has been used for long when the helper starts to tell about them.
        #expect(n.start(.port, Seen.system, at: 10 * day) == nil)
        n.begin(.port, Seen.system, at: 10 * day)
        let first = n.isNew(system, at: 10 * day)
        #expect(!first)
        #expect(n.start(.port, Seen.system, at: 10.5 * day) == 10 * day && n.start(.port, Seen.system, at: 11 * day) == nil)
        let later = n.isNew(Seen(.port, Seen.system, "launchd\t22"), at: 12 * day)
        #expect(later, "Remote Login was turned on")
    }
}

private func == (a: SocketMerge.News, b: SocketMerge.News) -> Bool { a.readings == b.readings && a.removed == b.removed }
