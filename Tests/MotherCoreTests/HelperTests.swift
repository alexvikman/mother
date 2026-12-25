import Foundation
import Testing
@testable import MotherCapture
@testable import MotherCore

@Suite struct HelperTests {
    @Test func bothSidesAgreeOnTheVersion() throws {
        let main = URL(filePath: #filePath).deletingLastPathComponent().appending(path: "../../Engine/src/main.rs").standardized
        #expect(try String(contentsOf: main, encoding: .utf8).contains("pub const VERSION: u32 = \(Helper.version);"))
    }

    @Test func bothSidesAgreeOnWhoToLetIn() throws {
        let file = URL(filePath: #filePath).deletingLastPathComponent().appending(path: "../../Engine/src/identity.rs").standardized, text = try String(contentsOf: file, encoding: .utf8)
        for key in Updates.keys { #expect(text.contains("\"\(key.split(separator: " ")[1])\"")) }
        let list = try #require(text.components(separatedBy: "const KEYS: &[&str] = &[").last?.components(separatedBy: "];").first)
        #expect(list.split(separator: ",").count == Updates.keys.count, "No others")
        #expect(text.contains("FOLDER: &str = \"\(Helper.folder)\"") && text.contains("NAMESPACE: &str = \"\(Fingerprint.namespace)\"") && text.contains("\"Mother {a}.{b}.{c} {}\\n\""))
        #expect(Fingerprint.statement("1.2.3", "ab") == "Mother 1.2.3 ab\n")
        let release = try String(contentsOf: file.appending(path: "../../../.github/workflows/release.yml").standardized, encoding: .utf8)
        #expect(release.contains("-n \(Fingerprint.namespace) dist/FINGERPRINT"))
    }

    @Test func answersTheHelper() throws {
        let number = String(repeating: "0f", count: 16)
        #expect(HelperDoor.answer(number, .packets, version: "1.2.3", proof: nil) == "mother\t\(number)\tpackets\t-\t1.2.3\t-\n")
        #expect(HelperDoor.answer(number, .keep(Data([1, 255])), version: "1.2.3", proof: "ab") == "mother\t\(number)\tkeep\t01ff\t1.2.3\tab\n")
        for bad in ["", "0f", number + "\n", String(repeating: "x", count: 32)] { #expect(HelperDoor.answer(bad, .packets) == nil) }
        // The kernel and codesign agree on what a program is called.
        #expect(Fingerprint.of(URL(filePath: "/bin/ls"))?.count == 40 && Fingerprint.of(URL(filePath: "/etc/hosts")) == nil)
        #expect(Data(hex: "00ff") == Data([0, 255]) && Data(hex: "0") == nil && Data(hex: "+1") == nil && Data(hex: "zz") == nil)
        let file = NSTemporaryDirectory() + UUID().uuidString, signature = Data((0..<64).map { UInt8($0) })
        defer { try? FileManager.default.removeItem(atPath: file) }
        try Fingerprint.Proof(version: "1.2.3", signature: signature).save(file)
        #expect(Fingerprint.Proof.saved(file, for: "1.2.3") == Fingerprint.hex(Array(signature)) && Fingerprint.Proof.saved(file, for: "1.2.4") == nil)
    }

    @Test func fetchesTheKeyFromTheHelper() throws {
        let key = String(repeating: "5a", count: 32), question = "status\tversion\t\(Helper.version)\nstatus\tquestion\t\(String(repeating: "0f", count: 16))\n"
        func ask(_ first: String, _ second: String = "") throws -> (HelperDoor.Reply, String) {
            let path = NSTemporaryDirectory() + "m\(UInt32.random(in: 0...(.max)))", listener = try #require(LocalSocket.listen(path))
            defer { unlink(path) }
            final class Heard: @unchecked Sendable { var text = "" }
            let heard = Heard(), done = DispatchSemaphore(value: 0)
            Thread {
                if let client = LocalSocket.accept(listener) {
                    try? client.write(contentsOf: Data(first.utf8))
                    if !second.isEmpty { heard.text = String(decoding: client.availableData, as: UTF8.self); try? client.write(contentsOf: Data(second.utf8)) }
                }
                done.signal()
            }.start()
            let reply = HelperDoor.ask(.key, path, isInstalled: true)
            done.wait()
            return (reply, heard.text)
        }
        let good = try ask(question, "status\tkey\t\(key)\n")
        #expect(good.0 == .key(Data(repeating: 0x5a, count: 32)) && good.1.hasPrefix("mother\t0f0f") && good.1.contains("\tkey\t-\t"))
        #expect(try ask(question, "status\tkey\tnone\n").0 == .none)
        #expect(try ask(question, "status\tstranger\n").0 == .stranger)
        #expect(try ask("status\tversion\t5\nstatus\treading\ten0\n").0 == .noHelper, "From before it kept keys")
        for (first, second) in [("status\tversion\t\(Helper.version + 1)\n", ""), (question, "status\tkey\tabc\n"), (question, "status\tfailed\tno luck\n"), ("", "")] {
            guard case .trouble = try ask(first, second).0 else { Issue.record("\(first)"); continue }
        }
        #expect(HelperDoor.ask(.key, "/nowhere", isInstalled: false) == .noHelper)
    }

    @Test func takesNoForAnAnswer() {
        let now = Helper.version
        #expect(Helper.shouldAsk(.off, declined: nil))
        #expect(!Helper.shouldAsk(.off, declined: now))
        #expect(!Helper.shouldAsk(.off, declined: now - 1), "A newer helper is no reason to ask someone who never wanted one")
        #expect(Helper.shouldAsk(.outdated, declined: nil))
        #expect(Helper.shouldAsk(.outdated, declined: now - 1))
        #expect(!Helper.shouldAsk(.outdated, declined: now))
        #expect(Helper.shouldAsk(.stranger, declined: now, declinedBuild: nil, build: "a") && Helper.shouldAsk(.stranger, declined: nil, declinedBuild: "b", build: "a"))
        #expect(!Helper.shouldAsk(.stranger, declined: nil, declinedBuild: "a", build: "a"))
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

    /// Someone who can change the program in Mother.app must not be able to change the copy, or have something secret copied for all to read.
    @Test func rightsDoNotComeAlong() throws {
        let folder = FileManager.default.temporaryDirectory.appending(path: "copies \(UUID().uuidString)"), original = folder.appending(path: "original"), copy = folder.appending(path: "copy")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        func run(_ program: String, _ arguments: [String]) throws -> Int32 {
            let process = Process()
            process.executableURL = URL(filePath: program)
            process.arguments = arguments
            process.standardError = FileHandle.nullDevice
            try process.run()
            process.waitUntilExit()
            return process.terminationStatus
        }
        func make() throws -> Int32 { try run("/bin/sh", ["-c", "set -e\numask 022\n" + Helper.copy("$1", to: "$2"), "mother", original.path, copy.path]) }
        try Data("the helper".utf8).write(to: original)
        #expect(try run("/bin/chmod", ["755", original.path]) == 0 && !ProgramInspector.letsOthersIn(original.path))
        #expect(try run("/bin/chmod", ["+a", "user:\(NSUserName()) allow write,append", original.path]) == 0 && ProgramInspector.letsOthersIn(original.path))
        #expect(try make() == 0 && !ProgramInspector.letsOthersIn(copy.path))
        #expect(try Data(contentsOf: copy) == Data("the helper".utf8))
        #expect(try FileManager.default.attributesOfItem(atPath: copy.path)[.posixPermissions] as? Int == 0o600, "Nobody else may read it before it has been checked")
        // Rights on a copy from before, and a link in its place
        #expect(try run("/bin/chmod", ["+a", "user:\(NSUserName()) allow write", copy.path]) == 0)
        #expect(try make() == 0 && !ProgramInspector.letsOthersIn(copy.path))
        try FileManager.default.removeItem(at: original)
        #expect(try make() != 0, "Nothing to copy")
        for word in ["/usr/bin/install", "/bin/cp", "ditto"] { #expect(!Helper.install.contains(word)) }
        // What others may not do is no right.
        #expect(!ProgramInspector.letsOthersIn(NSHomeDirectory()) && !ProgramInspector.isProtected(folder.path) && ProgramInspector.isProtected("/usr/bin/true"))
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
        try await stand(in: "status\tversion\t\(Helper.version)\nstatus\tquestion\t\(String(repeating: "0f", count: 16))\n") { engine, client in
            var bytes = [UInt8](repeating: 0, count: 500)
            let length = read(client, &bytes, 500)
            #expect(String(decoding: bytes.prefix(max(length, 0)), as: UTF8.self).hasPrefix("mother\t0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f\tpackets\t-\t"))
            _ = "status\tstranger\n".withCString { write(client, $0, strlen($0)) }
            try await wait(engine, for: .stranger)
        }
        try await stand(in: "status\tversion\t\(Helper.version)\nstatus\tfailed\tno luck\n") { engine, _ in
            try await wait(engine, for: .failed("Packets cannot be read: no luck"))
        }
    }

    @Test func closingSocketStreamDuringTrafficDoesNotCrash() async throws {
        let path = NSTemporaryDirectory() + "m\(UInt32.random(in: 0...(.max)))"
        defer { unlink(path) }
        let server = try #require(LocalSocket.listen(path))
        let stream = try #require(LocalSocket.connectStream(path))
        let client = accept(server.fileDescriptor, nil, nil)
        defer { close(client) }
        stream.start { _ in }
        let payload = Data(repeating: 65, count: 4096)
        payload.withUnsafeBytes { _ = write(client, $0.baseAddress, payload.count) }
        stream.close()
        stream.close()
        try await Task.sleep(for: .milliseconds(30))
    }
}
