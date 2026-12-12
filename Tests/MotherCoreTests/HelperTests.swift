import Foundation
import Testing
@testable import MotherCapture
@testable import MotherCore

@Suite struct HelperTests {
    @Test func bothSidesAgreeOnTheVersion() throws {
        let main = URL(filePath: #filePath).deletingLastPathComponent().appending(path: "../../Engine/src/main.rs").standardized
        #expect(try String(contentsOf: main, encoding: .utf8).contains("pub const VERSION: u32 = \(Helper.version);"))
    }

    @Test func takesNoForAnAnswer() {
        let now = Helper.version
        #expect(Helper.shouldAsk(.off, declined: nil))
        #expect(!Helper.shouldAsk(.off, declined: now))
        #expect(!Helper.shouldAsk(.off, declined: now - 1), "A newer helper is no reason to ask someone who never wanted one")
        #expect(Helper.shouldAsk(.outdated, declined: nil))
        #expect(Helper.shouldAsk(.outdated, declined: now - 1))
        #expect(!Helper.shouldAsk(.outdated, declined: now))
        for state in [PacketEngine.State.asking, .starting, .reading(["en0"]), .failed("x")] { #expect(!Helper.shouldAsk(state, declined: nil)) }
    }

    @Test func onlyTheOwnerGetsIn() throws {
        let text = try Helper.description(owner: 501)
        let all = try #require(try PropertyListSerialization.propertyList(from: Data(text.utf8), format: nil) as? [String: Any])
        #expect(all["ProgramArguments"] as? [String] == ["/Library/PrivilegedHelperTools/local.mother.engine", "serve", "501"])
        let listener = try #require((all["Sockets"] as? [String: [String: Any]])?["Listener"])
        #expect(listener["SockPathOwner"] as? Int == 501)
        #expect(listener["SockPathMode"] as? Int == 0o600)
        #expect((all["inetdCompatibility"] as? [String: Bool]) == ["Wait": false])
    }

    @Test func scriptsAreValid() throws {
        for script in [Helper.install, Helper.remove] {
            let shell = Process()
            shell.executableURL = URL(filePath: "/bin/sh")
            shell.arguments = ["-n", "-c", script]
            try shell.run()
            shell.waitUntilExit()
            #expect(shell.terminationStatus == 0)
        }
    }

    /// The program can be changed while the password is typed.
    @Test func onlyInstallsWhatWasAskedFor() throws {
        let copy = FileManager.default.temporaryDirectory.appending(path: "a copy \(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: copy) }
        func check(_ checksum: String) throws -> Int32 {
            let shell = Process()
            shell.executableURL = URL(filePath: "/bin/sh")
            shell.arguments = ["-c", "set -e\n" + Helper.check("$1", is: "$2"), "mother", copy.path, checksum]
            shell.standardError = FileHandle.nullDevice
            try shell.run()
            shell.waitUntilExit()
            return shell.terminationStatus
        }
        try Data("the helper".utf8).write(to: copy)
        let checksum = try #require(Helper.checksum(of: copy))
        #expect(checksum.count == 64)
        #expect(try check(checksum) == 0 && FileManager.default.fileExists(atPath: copy.path))
        try Data("something else".utf8).write(to: copy)
        #expect(try check(checksum) == 1 && !FileManager.default.fileExists(atPath: copy.path))
        #expect(try check(checksum) == 1, "Nothing is not the helper either")
        #expect(Helper.install.contains("\(Helper.program).new\" | ") || Helper.install.contains("< \"\(Helper.program).new\""))
    }

    @Test func missingSocketIsNoConnection() {
        #expect(LocalSocket.connect("/nowhere/at/all") == nil)
        #expect(LocalSocket.connect(String(repeating: "x", count: 500)) == nil)
    }

    /// Listens as launchd does, and answers with `text`.
    private func stand(in text: String, _ body: (PacketEngine, Int32) async throws -> Void) async throws {
        let path = NSTemporaryDirectory() + "m\(UInt32.random(in: 0...(.max)))"
        defer { unlink(path) }
        let server = socket(AF_UNIX, SOCK_STREAM, 0)
        defer { close(server) }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: path.utf8) }
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(server, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        try #require(bound == 0 && listen(server, 1) == 0)
        let engine = PacketEngine(socket: path)
        let client = accept(server, nil, nil)
        defer { close(client) }
        _ = text.withCString { write(client, $0, strlen($0)) }
        try await body(engine, client)
    }

    private func wait(_ engine: PacketEngine, for state: PacketEngine.State) async throws {
        for _ in 0..<200 where engine.state != state { try await Task.sleep(for: .milliseconds(10)) }
        #expect(engine.state == state)
    }

    @Test func readsWhatTheHelperSays() async throws {
        try await stand(in: "status\tversion\t\(Helper.version)\nstatus\treading\ten0\nreset\ttcp\t1.1.1.1\t1\t2.2.2.2\t2\nhalf a li") { engine, client in
            try await wait(engine, for: .reading(["en0"]))
            #expect(engine.drain() == [.reset(Endpoints(.tcp, "1.1.1.1", 1, "2.2.2.2", 2))])
            shutdown(client, SHUT_RDWR)
            try await wait(engine, for: .failed("The helper stopped."))
        }
        try await stand(in: "status\tversion\t\(Helper.version + 1)\nstatus\treading\ten0\n") { engine, client in
            try await wait(engine, for: .outdated)
            // Hanging up is what makes the helper end.
            var byte: UInt8 = 0
            #expect(read(client, &byte, 1) == 0)
        }
        try await stand(in: "status\tversion\t\(Helper.version)\nstatus\tfailed\tno luck\n") { engine, _ in
            try await wait(engine, for: .failed("Packets cannot be read: no luck"))
        }
    }
}
