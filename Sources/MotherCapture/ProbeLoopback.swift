import CryptoKit
import Darwin
import Foundation
import MotherCore
import os

/// Structured result of one headless probe phase.
public struct ProbePhaseReport: Sendable {
    public let phase: String
    public let passed: Bool
    public let elapsedMs: Int
    public let metrics: [String: String]
    public let diagnostics: [String]
    public let failures: [String]

    public init(phase: String, passed: Bool, elapsedMs: Int, metrics: [String: String], diagnostics: [String], failures: [String]) {
        self.phase = phase
        self.passed = passed
        self.elapsedMs = elapsedMs
        self.metrics = metrics
        self.diagnostics = diagnostics
        self.failures = failures
    }
}

/// Self-contained IPC, Unix-socket, MCP, Archive, and core-pipeline loopback harness.
///
/// Uses ephemeral temporary directories, ephemeral Unix domain sockets, and in-memory keys so
/// nothing touches Keychain, `~/Library/Application Support/Mother`, or live network interfaces.
public enum ProbeLoopback {
    private static func ms(since start: ContinuousClock.Instant) -> Int {
        Int(((ContinuousClock.now - start) / .milliseconds(1)).rounded())
    }

    private static func waitUntil(timeout: Double = 5.0, _ cond: () -> Bool) -> Bool {
        let end = ContinuousClock.now + .seconds(timeout)
        while ContinuousClock.now < end {
            if cond() { return true }
            Thread.sleep(forTimeInterval: 0.005)
        }
        return cond()
    }

    private static func writeAll(_ fd: Int32, _ data: Data) -> Bool {
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return true }
            var sent = 0
            while sent < data.count {
                let n = Darwin.write(fd, base + sent, data.count - sent)
                if n > 0 { sent += n }
                else if n < 0, errno == EINTR { continue }
                else { return false }
            }
            return true
        }
    }

    private static func writeChunked(_ fd: Int32, _ text: String, chunkSize: Int) -> Bool {
        let bytes = Array(text.utf8)
        var i = 0
        while i < bytes.count {
            let end = min(i + chunkSize, bytes.count)
            guard writeAll(fd, Data(bytes[i..<end])) else { return false }
            i = end
        }
        return true
    }

    private static func readLine(_ fd: Int32, timeout: Double = 3.0) -> String? {
        var time = timeval(tv_sec: Int(timeout.rounded(.up)), tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &time, socklen_t(MemoryLayout<timeval>.size))
        var buf = Data()
        var chunk = [UInt8](repeating: 0, count: 1024)
        while !buf.contains(10), buf.count < 65_536 {
            let n = Darwin.read(fd, &chunk, chunk.count)
            if n < 0, errno == EINTR { continue }
            guard n > 0 else { break }
            buf.append(contentsOf: chunk[..<n])
        }
        guard let nl = buf.firstIndex(of: 10) else { return nil }
        return String(decoding: buf[..<nl], as: UTF8.self)
    }

    // MARK: - 1. PacketEngine Unix-Socket Loopback (chunked framing, auth states, backpressure)

    public static func runPacketEngineLoopback() -> ProbePhaseReport {
        let t0 = ContinuousClock.now
        var diagnostics: [String] = []
        var failures: [String] = []
        var drainedBurst = 0

        // 1a. Full handshake + 1-byte and 7-byte chunked framing + burst backpressure (>50k limit).
        do {
            let path = NSTemporaryDirectory() + "m-pe-\(UUID().uuidString.prefix(12)).sock"
            defer { unlink(path) }
            guard let listener = LocalSocket.listen(path) else {
                failures.append("failed to bind temporary PacketEngine loopback socket")
                return ProbePhaseReport(phase: "packet_engine_loopback", passed: false, elapsedMs: ms(since: t0), metrics: [:], diagnostics: diagnostics, failures: failures)
            }
            let engine = PacketEngine(socket: path)
            var clientFD = Darwin.accept(listener.fileDescriptor, nil, nil)
            guard clientFD >= 0 else {
                failures.append("PacketEngine did not connect to loopback socket")
                return ProbePhaseReport(phase: "packet_engine_loopback", passed: false, elapsedMs: ms(since: t0), metrics: [:], diagnostics: diagnostics, failures: failures)
            }
            defer { if clientFD >= 0 { Darwin.close(clientFD) } }

            let challenge = String(repeating: "ab", count: 16)
            _ = writeChunked(clientFD, "status\tversion\t\(Helper.version)\nstatus\tquestion\t\(challenge)\n", chunkSize: 3)
            let answer = readLine(clientFD) ?? ""
            if !answer.hasPrefix("mother\t\(challenge)\tpackets\t-\t") {
                failures.append("unexpected PacketEngine handshake answer: \(answer)")
            }

            _ = writeChunked(clientFD, "status\treading\ten0,utun4\n", chunkSize: 1)
            if !waitUntil({ engine.state == .reading(["en0", "utun4"]) }) {
                failures.append("PacketEngine did not enter .reading([en0, utun4]); got \(engine.state)")
            }

            // Send representative PacketNews events split into adversarial 1-byte and 7-byte chunks.
            let sampleLines = [
                "name\ttcp\t10.0.0.2\t51000\t9.9.9.9\t443\tsplit.example.com\ttls",
                "ja4\ttcp\t10.0.0.2\t51000\t9.9.9.9\t443\tt13d1516h2_8daaf6152771_e5627efa2ab1",
                "secure\ttcp\t10.0.0.2\t51000\t9.9.9.9\t443\t0303\tc02f\t0000\tdowngraded",
                "dns\t9.9.9.9\tok\t12.50\tA\tsplit.example.com\t9.9.9.9",
                "shell\ttcp\t10.0.0.2\t51001\t9.9.9.9\t22\taes128-cbc\tdiffie-hellman-group14-sha1,terrapin",
                "password\ttcp\t10.0.0.2\t51002\t9.9.9.9\t80\tHTTP",
                "weberror\ttcp\t10.0.0.2\t51002\t9.9.9.9\t80\t503",
                "icmp\t9.9.9.9\t4\t1024\t256\ten0",
                "conflict\t10.0.0.1\t02:11:22:33:44:55,02:66:77:88:99:aa",
            ]
            for (idx, line) in sampleLines.enumerated() {
                _ = writeChunked(clientFD, line + "\n", chunkSize: idx.isMultiple(of: 2) ? 1 : 7)
            }
            var received: [PacketNews] = []
            _ = waitUntil {
                received.append(contentsOf: engine.drain())
                return received.count >= sampleLines.count
            }
            if received.count != sampleLines.count {
                failures.append("1B/7B chunked PacketNews mismatch: expected \(sampleLines.count), got \(received.count)")
            }

            // Backpressure test: burst 55,000 lines (> 50,000 cap) without draining, then drain cleanly.
            var burstBuf = Data()
            let oneLine = Data("reset\ttcp\t10.0.0.2\t52000\t9.9.9.9\t443\n".utf8)
            burstBuf.reserveCapacity(oneLine.count * 55_000)
            for _ in 0..<55_000 { burstBuf.append(oneLine) }
            let burst = burstBuf
            let writerDone = DispatchSemaphore(value: 0)
            let writeOk = OSAllocatedUnfairLock(initialState: false)
            let writeFD = clientFD
            Thread {
                let ok = writeAll(writeFD, burst)
                writeOk.withLock { $0 = ok }
                writerDone.signal()
            }.start()
            _ = writerDone.wait(timeout: .now() + 5)
            if !writeOk.withLock({ $0 }) {
                failures.append("failed writing 55k backpressure burst to loopback socket")
            }
            _ = waitUntil(timeout: 3.0) {
                drainedBurst += engine.drain().count
                return drainedBurst >= 50_000
            }
            if drainedBurst == 0 || drainedBurst > 55_000 {
                failures.append("unexpected burst drain count: \(drainedBurst)")
            }

            // Abrupt EOF transitions cleanly out of .reading without crashing.
            Darwin.close(clientFD)
            clientFD = -1
            if !waitUntil({ if case .failed = engine.state { return true }; return false }) {
                failures.append("PacketEngine did not transition to .failed after EOF; state=\(engine.state)")
            }
        }

        // 1b. Outdated version and stranger rejection states.
        for (statusLine, expected, label) in [
            ("status\tversion\t\(Helper.version + 99)\n", PacketEngine.State.outdated, "outdated"),
            ("status\tversion\t\(Helper.version)\nstatus\tstranger\n", PacketEngine.State.stranger, "stranger"),
        ] {
            let path = NSTemporaryDirectory() + "m-pe-\(label)-\(UUID().uuidString.prefix(8)).sock"
            defer { unlink(path) }
            if let listener = LocalSocket.listen(path) {
                let engine = PacketEngine(socket: path)
                let clientFD = Darwin.accept(listener.fileDescriptor, nil, nil)
                if clientFD >= 0 {
                    _ = writeAll(clientFD, Data(statusLine.utf8))
                    if !waitUntil({ engine.state == expected }) {
                        failures.append("PacketEngine failed \(label) state transition; got \(engine.state)")
                    }
                    Darwin.close(clientFD)
                } else {
                    failures.append("PacketEngine did not connect for \(label) check")
                }
            }
        }

        let elapsed = ms(since: t0)
        if failures.isEmpty {
            diagnostics.push("OK: handshake, 1B/7B chunked framing, 55k burst backpressure (\(drainedBurst) drained), EOF, outdated, and stranger states verified")
        }
        return ProbePhaseReport(
            phase: "packet_engine_loopback",
            passed: failures.isEmpty,
            elapsedMs: elapsed,
            metrics: ["burst_drained": "\(drainedBurst)"],
            diagnostics: diagnostics,
            failures: failures
        )
    }

    // MARK: - 2. SystemSockets + SocketMerge Unix-Socket Loopback

    public static func runSystemSocketsLoopback() -> ProbePhaseReport {
        let t0 = ContinuousClock.now
        var diagnostics: [String] = []
        var failures: [String] = []

        let path = NSTemporaryDirectory() + "m-ss-\(UUID().uuidString.prefix(12)).sock"
        defer { unlink(path) }
        guard let listener = LocalSocket.listen(path) else {
            return ProbePhaseReport(phase: "system_sockets_loopback", passed: false, elapsedMs: ms(since: t0), metrics: [:], diagnostics: [], failures: ["failed to bind SystemSockets loopback socket"])
        }
        let sockets = SystemSockets(socket: path)
        sockets.start(0)
        var clientFD = Darwin.accept(listener.fileDescriptor, nil, nil)
        guard clientFD >= 0 else {
            return ProbePhaseReport(phase: "system_sockets_loopback", passed: false, elapsedMs: ms(since: t0), metrics: [:], diagnostics: [], failures: ["SystemSockets did not connect"])
        }
        defer { if clientFD >= 0 { Darwin.close(clientFD) } }

        let challenge = String(repeating: "cd", count: 16)
        _ = writeChunked(clientFD, "status\tversion\t\(Helper.version)\nstatus\tquestion\t\(challenge)\n", chunkSize: 5)
        let answer = readLine(clientFD) ?? ""
        if !answer.hasPrefix("mother\t\(challenge)\tsockets\t-\t") {
            failures.append("unexpected SystemSockets handshake answer: \(answer)")
        }

        func socketLine(_ id: Int, started: Int, down: Int) -> String {
            "socket\t\(id)\tTCP\t1\t1\tmDNSResponder\t\(started)\t100214e9000000000000000000000000\t100201bb010203040000000000000000\t0\tEstablished\t0\t\(down)\t64\t1\t1\t0\t0\t0.01\t0.01\t65535\n"
        }

        _ = writeChunked(clientFD, "status\twatching\n" + socketLine(10, started: 1000, down: 512) + socketLine(11, started: 2000, down: 1024), chunkSize: 3)
        var sysPoll: SocketMerge.News = ([], [])
        if !waitUntil({
            sysPoll = sockets.poll(10.0)
            return sockets.isWatching && sysPoll.readings.count == 2
        }) {
            failures.append("SystemSockets did not deliver 2 chunked socket records (watching=\(sockets.isWatching), count=\(sysPoll.readings.count))")
        }

        // Verify SocketMerge deduplicates a user-visible socket sharing the same started tick.
        var merge = SocketMerge()
        var userSock = SocketReading(id: 1)
        userSock.started = 1000
        userSock.transport = .tcp
        let merged = merge.take(([userSock], []), sysPoll, time: 10.0)
        if merged.readings.count != 2 || merged.readings.filter(\.isSystem).count != 1 {
            failures.append("SocketMerge deduplication mismatch: total=\(merged.readings.count), system=\(merged.readings.filter(\.isSystem).count)")
        }

        // Test `gone` event and abrupt disconnect cleanup (SystemSockets encodes run + high bit in IDs).
        _ = writeChunked(clientFD, "gone\t11\n", chunkSize: 2)
        if !waitUntil({ sockets.poll(11.0).removed.contains { ($0 & 0xffff_ffff_ffff) == 11 } }) {
            failures.append("SystemSockets did not report gone socket 11")
        }
        Darwin.close(clientFD)
        clientFD = -1
        if !waitUntil({ !sockets.isWatching }) {
            failures.append("SystemSockets did not clear isWatching after disconnect")
        }

        let elapsed = ms(since: t0)
        if failures.isEmpty {
            diagnostics.push("OK: SystemSockets handshake, 3B chunked stream, SocketMerge deduplication, gone, and EOF recovery verified")
        }
        return ProbePhaseReport(
            phase: "system_sockets_loopback",
            passed: failures.isEmpty,
            elapsedMs: elapsed,
            metrics: ["merged_sockets": "\(merged.readings.count)"],
            diagnostics: diagnostics,
            failures: failures
        )
    }

    // MARK: - 3. InquiryDesk + Sealer Encrypted Unix-Socket Loopback

    public static func runInquiryDeskLoopback() -> ProbePhaseReport {
        let t0 = ContinuousClock.now
        var diagnostics: [String] = []
        var failures: [String] = []

        let path = NSTemporaryDirectory() + "m-iq-\(UUID().uuidString.prefix(12)).sock"
        defer { unlink(path) }

        let key = SymmetricKey(size: .bits256)
        let sealer = Sealer(key)
        let wrongSealer = Sealer(SymmetricKey(size: .bits256))
        let permits = Permits(isRunning: { _ in true })
        let asker = Asker(identity: "probe.client", name: "ProbeClient", signature: "Apple", pid: getpid(), session: 1)
        _ = permits.look(asker)
        permits.answer(asker, true)

        var tracker = ConnectionTracker(step: 1, seesPackets: true)
        tracker.date = 1_750_000_000
        tracker.handle(.opened(Flow(id: 1, app: "ProbeApp", pid: 42, host: "api.probe.test", ip: "198.51.100.10", country: "SE", path: "/usr/bin/true")))
        let watch = Watch(tracker: tracker, listeners: [], interfaces: [], engine: .reading(["en0"]), source: "loopback probe")

        guard let desk = InquiryDesk(path: path, inquiry: Inquiry { [] }, permits: permits, key: { sealer }, watch: { watch }) else {
            return ProbePhaseReport(phase: "inquiry_desk_loopback", passed: false, elapsedMs: ms(since: t0), metrics: [:], diagnostics: [], failures: ["failed to start InquiryDesk"])
        }
        defer { _ = desk }

        // 3a. Valid encrypted request.
        let okRes = InquiryDesk.ask(path, "list_connections", ["limit": 10], sealer: sealer, asker: asker)
        switch okRes {
        case .success(let body):
            if !body.contains("api.probe.test") {
                failures.append("InquiryDesk list_connections missing expected host")
            }
        default:
            failures.append("InquiryDesk valid sealed query failed: \(String(describing: okRes))")
        }

        // 3b. Wrong key must be rejected fail-closed.
        let badRes = InquiryDesk.ask(path, "network_overview", [:], sealer: wrongSealer, asker: asker)
        if case .success = badRes {
            failures.append("security violation: InquiryDesk accepted request sealed with wrong key")
        }

        // 3c. Head-of-line non-blocking check: one stalled client must NOT block fast concurrent queries.
        // Use dedicated Threads rather than DispatchQueue.global so blocking socket I/O cannot starve
        // GCD's shared thread pool when running alongside other parallel test suites.
        let stalledClient = LocalSocket.connect(path)
        _ = stalledClient?.write(Data("{\"partial\":".utf8))
        let fastStart = ContinuousClock.now
        let group = DispatchGroup()
        let concurrentFailures = OSAllocatedUnfairLock(initialState: 0)
        for i in 0..<16 {
            group.enter()
            let t = Thread {
                defer { group.leave() }
                let tool = i.isMultiple(of: 2) ? "network_overview" : "list_connections"
                let res = InquiryDesk.ask(path, tool, [:], sealer: sealer, asker: asker)
                if case .success = res { return }
                concurrentFailures.withLock { $0 += 1 }
            }
            t.start()
        }
        _ = group.wait(timeout: .now() + 10)
        let fastMs = ms(since: fastStart)
        try? stalledClient?.close()
        let concErrs = concurrentFailures.withLock { $0 }
        if concErrs > 0 {
            failures.append("InquiryDesk concurrent encrypted callers failed: \(concErrs)/16")
        }
        if fastMs > 2_000 {
            failures.append("InquiryDesk head-of-line blocked by stalled client: 16 concurrent queries took \(fastMs) ms")
        }

        // 3d. Concurrent ProgramInspector cache thread-safety stress (guards against Watcher/MCP data races).
        let inspector = ProgramInspector()
        let inspectGroup = DispatchGroup()
        let inspectBad = OSAllocatedUnfairLock(initialState: 0)
        let binaries = ["/bin/ls", "/bin/sh", "/usr/bin/true", "/usr/bin/curl"]
        for i in 0..<8 {
            inspectGroup.enter()
            let t = Thread {
                defer { inspectGroup.leave() }
                for j in 0..<8 {
                    let bin = binaries[(i + j) % binaries.count]
                    let f = inspector.facts(bin, 0)
                    if !f.fileExists || f.signature == .unknown {
                        inspectBad.withLock { $0 += 1 }
                    }
                }
            }
            t.start()
        }
        _ = inspectGroup.wait(timeout: .now() + 10)
        let inspErrs = inspectBad.withLock { $0 }
        if inspErrs > 0 {
            failures.append("ProgramInspector concurrent lookup errors: \(inspErrs)")
        }

        let elapsed = ms(since: t0)
        if failures.isEmpty {
            diagnostics.push("OK: InquiryDesk sealed roundtrip, wrong-key rejection, 16 concurrent callers while stalled (\(fastMs) ms), and concurrent ProgramInspector verified")
        }
        return ProbePhaseReport(
            phase: "inquiry_desk_loopback",
            passed: failures.isEmpty,
            elapsedMs: elapsed,
            metrics: ["concurrent_callers": "16", "concurrent_failures": "\(concErrs)", "concurrent_ms_with_stalled": "\(fastMs)"],
            diagnostics: diagnostics,
            failures: failures
        )
    }

    // MARK: - 4. MCPServer Concurrent Dispatch, Cancellation & Framing Loopback

    public static func runMCPServerLoopback() -> ProbePhaseReport {
        let t0 = ContinuousClock.now
        var diagnostics: [String] = []
        var failures: [String] = []

        let startedSeen = OSAllocatedUnfairLock(initialState: false)
        let cancelledSeen = OSAllocatedUnfairLock(initialState: false)
        let server = MCPServer(askWithCancel: { tool, args, isCancelled in
            if tool == "security_check", args["slow"] != nil {
                startedSeen.withLock { $0 = true }
                for _ in 0..<500 {
                    if isCancelled() {
                        cancelledSeen.withLock { $0 = true }
                        throw CancellationError()
                    }
                    Thread.sleep(forTimeInterval: 0.01)
                }
                return "{\"slow\":\"done\"}"
            }
            return "{\"tool\":\"\(tool)\"}"
        })

        // 4a. Initialize + tools/list + malformed JSON + unknown tool.
        let replies = OSAllocatedUnfairLock(initialState: [String]())
        let sem = DispatchSemaphore(value: 0)
        func sendSync(_ json: String) -> String? {
            let box = OSAllocatedUnfairLock<String?>(initialState: nil)
            let done = DispatchSemaphore(value: 0)
            server.dispatch(line: json) { reply in
                box.withLock { $0 = reply }
                done.signal()
            }
            _ = done.wait(timeout: .now() + 2)
            return box.withLock { $0 }
        }

        if let initReply = sendSync(#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#) {
            if !initReply.contains("\"protocolVersion\":\"2025-11-25\"") {
                failures.append("MCP initialize version mismatch: \(initReply)")
            }
        } else {
            failures.append("MCP initialize returned no reply")
        }
        if let errReply = sendSync("{malformed"), !errReply.contains("-32700") {
            failures.append("MCP malformed JSON did not return -32700: \(errReply)")
        }
        if let unkReply = sendSync(#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"does_not_exist"}}"#), !unkReply.contains("-32602") {
            failures.append("MCP unknown tool did not return -32602: \(unkReply)")
        }

        // 4b. Slow tool call + concurrent ping (must not block) + notifications/cancelled.
        server.dispatch(line: #"{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"security_check","arguments":{"slow":true}}}"#) { reply in
            replies.withLock { $0.append(reply) }
            sem.signal()
        }
        if !waitUntil(timeout: 3.0, { startedSeen.withLock { $0 } }) {
            failures.append("MCP slow tool call 99 did not start within 3s")
        }
        let pingStart = ContinuousClock.now
        let pingReply = sendSync(#"{"jsonrpc":"2.0","id":100,"method":"ping"}"#)
        let pingMs = ms(since: pingStart)
        if pingReply?.contains("\"id\":100") != true || pingMs > 500 {
            failures.append("MCP ping blocked or failed during slow tool call (pingMs=\(pingMs), reply=\(pingReply ?? "nil"))")
        }
        server.dispatch(line: #"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":99}}"#) { _ in }
        if !waitUntil(timeout: 3.0, { cancelledSeen.withLock { $0 } }) {
            failures.append("MCP notifications/cancelled did not cancel in-flight tool call 99")
        }

        // 4c. Fragmented POSIX pipe framing + message-boundary handover check.
        // Write a full message plus half of the second; handover callback (`beforeNext`) must NOT
        // fire mid-message, only when `waiting` is empty at message boundaries.
        let pipe = Pipe()
        let fd = pipe.fileHandleForReading.fileDescriptor
        var seenLines: [String] = []
        var pauses = 0
        pipe.fileHandleForWriting.write(Data("{\"a\":1}\n{\"b\":".utf8))
        server.read(from: fd, beforeNext: { pauses += 1 }) { line in
            seenLines.append(line)
            if line == "{\"a\":1}" {
                pipe.fileHandleForWriting.write(Data("2}".utf8))
                try? pipe.fileHandleForWriting.close()
            }
        }
        if seenLines != ["{\"a\":1}", "{\"b\":2}"] || pauses != 1 {
            failures.append("MCP pipe framing/handover mismatch: lines=\(seenLines), pauses=\(pauses)")
        }

        let elapsed = ms(since: t0)
        if failures.isEmpty {
            diagnostics.push("OK: MCP JSON-RPC, non-blocking ping (\(pingMs) ms), cancellation, error codes, and pipe handover verified")
        }
        return ProbePhaseReport(
            phase: "mcp_server_loopback",
            passed: failures.isEmpty,
            elapsedMs: elapsed,
            metrics: ["ping_ms_under_load": "\(pingMs)", "handover_pauses": "\(pauses)"],
            diagnostics: diagnostics,
            failures: failures
        )
    }

    // MARK: - 5. Archive (SQLite + CryptoKit) Stress & Confidentiality Probe

    public static func runArchiveStressLoopback() -> ProbePhaseReport {
        let t0 = ContinuousClock.now
        var diagnostics: [String] = []
        var failures: [String] = []

        let folder = NSTemporaryDirectory() + "mother-probe-archive-\(UUID().uuidString.prefix(12))"
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let dbPath = folder + "/history.sqlite"

        final class MemoryKeys: @unchecked Sendable {
            var key: SymmetricKey?
            var store: KeyStore {
                KeyStore {
                    self.key.map { KeyStore.Found(key: $0, isCertain: true) }
                } make: {
                    let k = SymmetricKey(size: .bits256)
                    self.key = k
                    return k
                }
            }
        }
        let keys = MemoryKeys()
        let archive = Archive(path: dbPath, keys: keys.store, session: 1) { _ in .apple }

        let now = Date().timeIntervalSince1970
        var tracker = ConnectionTracker(step: 1, seesPackets: true)
        tracker.date = now - 300
        let flowCount = 1_500
        for i in 1...flowCount {
            let id = UInt64(i)
            let f = Flow(id: id, app: "SecretApp\(i % 12)", process: "SecretProc", pid: Int32(100 + (i % 20)), transport: .tcp, proto: .https,
                         host: "confidential-\(i).probe.test", ip: "198.51.100.\((i % 250) + 1)", port: 443, localPort: UInt16(40_000 + (i % 20_000)),
                         country: "SE", owner: "ProbeNet", path: "/Applications/SecretApp.app", security: Security(version: 0x0304, cipher: 0x1301))
            tracker.handle(.opened(f))
            var st = FlowStats()
            st.bytesIn = Double(i * 128)
            st.bytesOut = Double(i * 32)
            tracker.handle(.updated(id, st))
            if i % 2 == 0 { tracker.handle(.closed(id, .finished)) }
        }
        for _ in 0..<15 { tracker.date += 1; tracker.advance(1) }
        for i in 0..<300 {
            archive.add(DNSAnswer(host: "dns-secret-\(i).probe.test", outcome: i % 10 == 0 ? .notFound : .ok, latency: 4.2, server: "1.1.1.1", addresses: ["198.51.100.9"]), at: now)
        }

        let writeStart = ContinuousClock.now
        archive.save(tracker, open: true)
        let flushed = archive.finish(seconds: 15)
        let writeMs = ms(since: writeStart)
        if !flushed || archive.trouble != nil {
            failures.append("Archive flush failed: flushed=\(flushed), trouble=\(archive.trouble ?? "nil")")
        }

        // Verify confidentiality on disk: zero plaintext secrets in sqlite/wal/shm files.
        if let files = try? FileManager.default.contentsOfDirectory(atPath: folder) {
            for file in files {
                if let data = try? Data(contentsOf: URL(filePath: folder + "/" + file)) {
                    for secret in ["confidential-", "SecretApp", "dns-secret-", "198.51.100."] {
                        if data.range(of: Data(secret.utf8)) != nil {
                            failures.append("security violation: plaintext '\(secret)' found on disk in \(file)")
                        }
                    }
                }
            }
        }

        // Read back with valid key & verify wrong key gets blanked fields.
        var readMs = 0
        var restoredCount = 0
        if let k = keys.key {
            let readStart = ContinuousClock.now
            do {
                if let reader = try ArchiveReader(dbPath, Sealer(k)) {
                    try reader.connections(from: 0, to: .greatestFiniteMagnitude, now: now) { _ in
                        restoredCount += 1
                        return true
                    }
                } else {
                    failures.append("ArchiveReader returned nil for valid key")
                }
            } catch {
                failures.append("ArchiveReader threw: \(error)")
            }
            readMs = ms(since: readStart)
            if restoredCount != flowCount {
                failures.append("Archive restored \(restoredCount) flows, expected \(flowCount)")
            }
            do {
                if let wrong = try ArchiveReader(dbPath, Sealer(SymmetricKey(size: .bits256))) {
                    var leaked = 0
                    try wrong.connections(from: 0, to: .greatestFiniteMagnitude, now: now) { conn in
                        if conn.flow.host != nil || !conn.flow.app.isEmpty || !conn.flow.ip.isEmpty { leaked += 1 }
                        return true
                    }
                    if leaked > 0 {
                        failures.append("security violation: wrong-key ArchiveReader decrypted \(leaked) rows")
                    }
                }
            } catch {
                failures.append("wrong-key ArchiveReader threw unexpectedly: \(error)")
            }
        } else {
            failures.append("Archive never generated encryption key")
        }

        let elapsed = ms(since: t0)
        if failures.isEmpty {
            diagnostics.push("OK: encrypted write of \(flowCount) flows + 300 DNS records in \(writeMs) ms, full read in \(readMs) ms, zero plaintext leakage")
        }
        return ProbePhaseReport(
            phase: "archive_stress_and_crypto",
            passed: failures.isEmpty,
            elapsedMs: elapsed,
            metrics: ["flows": "\(flowCount)", "write_ms": "\(writeMs)", "read_ms": "\(readMs)", "restored": "\(restoredCount)"],
            diagnostics: diagnostics,
            failures: failures
        )
    }

    // MARK: - 6. Core Pipeline Throughput + Real PacketNews Replay + SecurityCheck

    public static func runPipelineAndNewsReplay(newsPath: String? = nil, expectDocker: Bool = false) -> ProbePhaseReport {
        let t0 = ContinuousClock.now
        var diagnostics: [String] = []
        var failures: [String] = []

        // 6a. Real PacketNews stream ingestion (e.g. captured from Docker lab via mother-engine --probe --pcap).
        var replayedLines = 0
        var parsedNews = 0
        var replayedFlows = 0
        var replayedDNS = 0
        if let newsPath {
            do {
                let raw = try String(contentsOfFile: newsPath, encoding: .utf8)
                let lines = raw.split(separator: "\n").map(String.init)
                replayedLines = lines.count
                let news = lines.compactMap { PacketNews(line: $0) }
                parsedNews = news.count
                if parsedNews != replayedLines {
                    failures.append("Swift PacketNews(line:) dropped \(replayedLines - parsedNews)/\(replayedLines) engine lines")
                }

                // Synthesize matching SocketReadings for every unique endpoint observed in PacketNews so
                // FlowAssembler + Annotator + ConnectionTracker + SecurityCheck correlate real wire events.
                var uniqueEnds: [Endpoints] = []
                var seenEnds = Set<Endpoints>()
                for item in news {
                    let ep: Endpoints? = switch item {
                    case .name(let e, _, _), .secure(let e, _), .refused(let e, _), .opened(let e, _),
                         .hidden(let e), .ja4(let e, _), .reset(let e), .peer(let e),
                         .speaks(let e, _), .shell(let e, _), .noticed(let e, _), .tunnel(let e, _, _): e
                    default: nil
                    }
                    if let ep, seenEnds.insert(ep).inserted { uniqueEnds.append(ep) }
                }

                var readings: [SocketReading] = []
                let baseTime = 1000.0
                for (idx, ep) in uniqueEnds.enumerated() {
                    var r = SocketReading(id: UInt64(idx + 1))
                    r.app = "LabClient"
                    r.process = "lab-client"
                    r.path = "/usr/bin/curl"
                    r.pid = 777
                    r.transport = ep.transport
                    r.localIP = ep.localIP
                    r.localPort = ep.localPort
                    r.remoteIP = ep.remoteIP
                    r.remotePort = ep.remotePort
                    r.state = ep.transport == .tcp ? .established : nil
                    r.bytesIn = 4096
                    r.bytesOut = 1024
                    r.time = baseTime
                    r.age = 0.2
                    readings.append(r)
                }

                var assembler = FlowAssembler(start: baseTime - 10)
                var annotator = Annotator { _ in Place(country: "SE", owner: "LabNet") }
                var tracker = ConnectionTracker(step: 0.5, seesPackets: true)
                tracker.date = Date().timeIntervalSince1970

                let assembled = assembler.take(readings, removed: [])
                let annotated = annotator.take(assembled, news, time: baseTime)
                for ev in annotated { tracker.handle(ev) }
                tracker.advance(0.5)

                let allFlows = Array(tracker.connections.values.map(\.flow)) + tracker.history.map(\.flow)
                replayedFlows = allFlows.count
                replayedDNS = tracker.answers.count

                if expectDocker {
                    let hosts = Set(allFlows.compactMap(\.host))
                    let dnsHosts = Set(tracker.answers.map(\.host))
                    let hasJA4 = allFlows.contains { $0.ja4 != nil }
                    let hasSecurity = allFlows.contains { $0.security != nil }
                    let hasWeakSSH = allFlows.contains { $0.shell?.weak.isEmpty == false }
                    let hasPasswordNotice = annotated.contains { ev in
                        if case .noticed(_, .password) = ev { return true }
                        return false
                    }
                    let hasWebError = annotated.contains { ev in
                        if case .noticed(_, .webError) = ev { return true }
                        return false
                    }
                    let hasICMP = !tracker.icmpActivity.isEmpty
                    let hasRefusal = allFlows.contains { $0.refusal != nil }
                    let findings = tracker.findings()
                    let expectedChecks: [(String, Bool)] = [
                        ("Correlated TLS host web.mother.test", hosts.contains("web.mother.test")),
                        ("Correlated split TLS host split.mother.test", hosts.contains("split.mother.test")),
                        ("Correlated QUIC HTTP/3 host quic.mother.test", hosts.contains("quic.mother.test")),
                        ("Correlated alt-port QUIC host alt-quic.mother.test", hosts.contains("alt-quic.mother.test")),
                        ("Correlated HTTP host plain.mother.test", hosts.contains("plain.mother.test")),
                        ("Correlated split POST host post.mother.test", hosts.contains("post.mother.test")),
                        ("Correlated DNS lookup web.mother.test", dnsHosts.contains("web.mother.test")),
                        ("Correlated DNS NXDOMAIN missing.mother.test", tracker.answers.contains { $0.host == "missing.mother.test" && $0.outcome == .notFound }),
                        ("Correlated TLS JA4 fingerprint", hasJA4),
                        ("Correlated TLS Security metadata", hasSecurity),
                        ("Correlated TLS fatal alert refusal", hasRefusal),
                        ("Correlated weak SSH negotiation", hasWeakSSH),
                        ("Correlated cleartext password notice", hasPasswordNotice),
                        ("Correlated HTTP 4xx/5xx error notice", hasWebError),
                        ("Correlated covert ICMP activity", hasICMP),
                        ("Health findings generated from real Docker traffic", !findings.isEmpty),
                    ]
                    for (label, ok) in expectedChecks where !ok {
                        failures.append("Swift pipeline Docker correlation missing: \(label)")
                    }
                }
            } catch {
                failures.append("failed to read --news-in \(newsPath): \(error)")
            }
        }

        // 6b. High-volume FlowAssembler + ConnectionTracker + ConnectionFilter + SecurityCheck benchmark.
        let benchStart = ContinuousClock.now
        let burstFlows = 3_000
        var tracker = ConnectionTracker(step: 0.5, seesPackets: true)
        tracker.date = Date().timeIntervalSince1970
        for i in 1...burstFlows {
            let id = UInt64(i)
            let isOdd = i % 100 == 0
            let flow = Flow(
                id: id,
                app: isOdd ? "bash" : "App\(i % 25)",
                process: isOdd ? "bash" : "App\(i % 25)",
                pid: Int32(200 + (i % 40)),
                transport: i % 5 == 0 ? .udp : .tcp,
                proto: i % 5 == 0 ? .quic : .https,
                host: isOdd ? nil : "svc-\(i % 80).example.com",
                ip: "198.51.\((i / 250) % 255).\((i % 250) + 1)",
                port: i % 7 == 0 ? 80 : 443,
                localPort: UInt16(30_000 + (i % 30_000)),
                country: i % 3 == 0 ? "SE" : "US",
                owner: "ExampleNet",
                path: isOdd ? "/tmp/odd-shell" : "/Applications/App.app"
            )
            tracker.handle(.opened(flow))
            if i % 3 != 0 { tracker.handle(.closed(id, .finished)) }
        }
        tracker.advance(0.5)
        let filter = ConnectionFilter("to:internet (proto:https or proto:quic)")
        let matched = tracker.connections.values.filter { filter.matches($0) }.count
        let secStart = ContinuousClock.now
        let watch = Watch(tracker: tracker, listeners: [], interfaces: [], engine: .reading(["en0"]), source: "probe")
        let secJSON = (try? Inquiry { [] }.answer("security_check", [:], watch)) ?? ""
        let secMs = ms(since: secStart)
        let benchMs = max(ms(since: benchStart), 1)
        let flowsPerSec = Int((Double(burstFlows) / (Double(benchMs) / 1000.0)).rounded())

        if secJSON.isEmpty {
            failures.append("Inquiry security_check produced empty output")
        }
        if matched == 0 {
            failures.append("ConnectionFilter matched 0 flows during pipeline stress")
        }

        let elapsed = ms(since: t0)
        if failures.isEmpty {
            let replayNote = newsPath != nil ? " + replayed \(parsedNews) engine events into \(replayedFlows) flows & \(replayedDNS) DNS lookups" : ""
            diagnostics.push("OK: ingested \(burstFlows) flows (\(flowsPerSec) flows/s), filter matched \(matched), security_check in \(secMs) ms\(replayNote)")
        }
        return ProbePhaseReport(
            phase: "pipeline_and_news_replay",
            passed: failures.isEmpty,
            elapsedMs: elapsed,
            metrics: [
                "burst_flows": "\(burstFlows)",
                "flows_per_sec": "\(flowsPerSec)",
                "security_check_ms": "\(secMs)",
                "replayed_lines": "\(replayedLines)",
                "replayed_flows": "\(replayedFlows)",
                "replayed_dns": "\(replayedDNS)",
            ],
            diagnostics: diagnostics,
            failures: failures
        )
    }
}

private extension Array where Element == String {
    mutating func push(_ value: String) { append(value) }
}
