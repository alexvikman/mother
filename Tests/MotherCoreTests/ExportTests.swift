import Foundation
import Testing
@testable import MotherCapture
@testable import MotherCore

@Suite struct ExportTests {
    private let connections: [Connection] = {
        var t = ConnectionTracker(step: 1)
        t.date = 1_700_000_000
        t.handle(.opened(Flow(id: 1, app: "=Evil, \"Inc\"", pid: 5, host: "a.se", ip: "9.9.9.9", localIP: "10.0.0.2", localPort: 5000, country: "SE", owner: "Quad9")))
        t.handle(.opened(Flow(id: 2, app: "B", transport: .udp, proto: .unknown, host: nil, ip: "", port: 0, localPort: 7)))
        var s = FlowStats()
        s.state = .established; s.bytesIn = 1234; s.roundTrip = 12.3456
        t.handle(.updated(1, s))
        return t.sorted(by: .age, descending: false)
    }()

    @Test func writesTables() throws {
        let lines = String(decoding: Export.csv(connections), as: UTF8.self).components(separatedBy: "\r\n")
        #expect(lines.count == 4 && lines[3].isEmpty && lines[0].hasPrefix("app,process,pid"))
        // Not a formula, and still one field
        let row = try #require(lines.first { $0.contains("a.se") })
        #expect(row.hasPrefix("\"'=Evil, \"\"Inc\"\"\",") && row.contains(",1234,") && row.hasSuffix(",12.35"))
        // Nothing where nothing is known
        #expect(try #require(lines.first { $0.hasPrefix("B,") }).hasPrefix("B,B,0,UDP,,,,,,7,,,,,,,,"))
        #expect(lines.dropLast().dropFirst(2).allSatisfy { !$0.contains("nil") && !$0.contains("Optional") })
    }

    @Test func namesAreNeverFormulas() {
        func written(_ app: String) -> String {
            var t = ConnectionTracker(step: 1)
            t.handle(.opened(Flow(id: 1, app: app, pid: 5, host: nil, ip: "9.9.9.9", port: 1)))
            return String(decoding: Export.csv(t.sorted(by: .age, descending: false)), as: UTF8.self).components(separatedBy: "\r\n")[1]
        }
        #expect(written("=\u{301}cmd()").utf8.starts(with: "'=".utf8))
        #expect(written("a;=cmd()").hasPrefix("\"a;'=cmd()\""))
        #expect(written("a; b").hasPrefix("\"a; b\""))
    }

    @Test func writesJSON() throws {
        let list = try #require(try JSONSerialization.jsonObject(with: Export.json(connections)) as? [[String: Any]])
        let known = try #require(list.first { $0["host"] as? String == "a.se" })
        #expect(known["bytes_down"] as? Int == 1234 && known["owner"] as? String == "Quad9" && known["app"] as? String == "=Evil, \"Inc\"")
        #expect(list.contains { $0["address"] == nil && $0["app"] as? String == "B" })
        #expect(try JSONSerialization.jsonObject(with: Export.json([])) as? [String] == [])
    }

    /// With something harmless in the place of tcpdump, and without being root.
    @Test(arguments: ["stopped", "time", "gone", "full", "failed", "stuck"]) func recordingEnds(how: String) throws {
        let folder = FileManager.default.temporaryDirectory.appending(path: "recorder \(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let program = folder.appending(path: "dump"), file = folder.appending(path: "it's a file"), marker = folder.appending(path: "on")
        // tcpdump on macOS goes on when it is told to end. The file comes last, as it can be told as soon as there is one.
        let onSignal = how == "stuck" ? "" : "echo end >> \"$1\"; exit 0"
        let body = how == "failed" ? "echo 'no such device' >&2; exit 3"
            : "while [ $# -gt 1 ]; do shift; done; trap '\(onSignal)' TERM; echo packets > \"$1\"; while :; do sleep 0.1; done"
        try "#!/bin/sh\n\(body)\n".write(to: program, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: program.path)
        FileManager.default.createFile(atPath: marker.path, contents: nil)
        var arguments = Recorder.arguments(file, marker)
        if how == "time" { arguments[3] = "2" }
        if how == "gone" { arguments[4] = "99999999" }
        if how == "full" { arguments[5] = "5" }
        let shell = Process(), errors = Pipe()
        shell.executableURL = URL(filePath: "/bin/sh")
        shell.arguments = ["-c", Recorder.script(program.path), "mother"] + arguments
        shell.standardError = errors
        let start = Date()
        try shell.run()
        if ["stopped", "stuck"].contains(how) { Thread.sleep(forTimeInterval: 1); #expect(shell.isRunning); try FileManager.default.removeItem(at: marker) }
        shell.waitUntilExit()
        #expect(Date().timeIntervalSince(start) < 6)
        if how == "failed" {
            #expect(shell.terminationStatus == 3 && String(decoding: errors.fileHandleForReading.availableData, as: UTF8.self).contains("no such device"))
        } else {
            // It was told to end, and had time to finish the file.
            #expect(shell.terminationStatus == 0 && (how == "gone" || (try? String(contentsOf: file, encoding: .utf8)) == (how == "stuck" ? "packets\n" : "packets\nend\n")))
            #expect(kill(shell.processIdentifier, 0) != 0)
            if how != "gone" { #expect(try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? Int == 0o600, "Only for the user") }
        }
    }
}
