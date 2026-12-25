import Foundation
import MotherCore
import os

/// The sockets of macOS itself and of programs that run with all rights, which the kernel only shows to root.
///
/// The helper tells about them, in a process of its own that never reads a packet. It tells about every socket on the Mac, as it does not know
/// which of them Mother sees anyway.
final class SystemSockets: Sendable {
    /// What is told about each, in this order. `KEYS` in `sockets.rs` has to be the same.
    static let keys = ["provider", "processID", "uniqueProcessID", "processName", "startAbsoluteTime", "localAddress", "remoteAddress", "ifLoopback", "TCPState", "interface",
                       "rxBytes", "txBytes", "rxPackets", "txPackets", "txRetransmittedBytes", "rxOutOfOrderBytes", "rttAverage", "rttMinimum", "txWindow"]

    private struct Inner {
        var connection: LocalSocket.Stream?
        var isWatching = false
        /// Tells a connection from the one before it.
        var run: UInt64 = 0
        var tried = -Double.infinity
        var rest = Data()
        /// The latest about each. Only changes are told.
        var known: [UInt64: SocketReading] = [:]
        /// Those that have ended since they were last collected.
        var gone: [UInt64] = []
        var names = ProcessNames()
    }
    private let inner = OSAllocatedUnfairLock(uncheckedState: Inner())
    private let socket: String

    init(socket: String = Helper.socket) { self.socket = socket }
    deinit { stop() }

    var isWatching: Bool { inner.withLockUnchecked { $0.isWatching } }

    /// Connects if that has not been done. Tries again now and then when it does not work.
    func start(_ now: Double) {
        let expected: UInt64? = inner.withLockUnchecked { state in
            guard state.connection == nil, now - state.tried > 10 else { return nil }
            state.tried = now
            state.run += 1
            return state.run
        }
        guard let run = expected, let connection = LocalSocket.connectStream(socket) else { return }
        let installed = inner.withLockUnchecked { state -> Bool in
            guard state.run == run, state.connection == nil else { return false }
            state.connection = connection
            return true
        }
        guard installed else { connection.close(); return }
        connection.start { [weak self] data in self?.take(data, run) }
    }

    /// Ends the connection, and with it the helper's process. Nothing more is known about the sockets.
    func stop() {
        let old: LocalSocket.Stream? = inner.withLockUnchecked { state in
            guard state.connection != nil else { return nil }
            defer { state.connection = nil; state.isWatching = false; state.rest = Data(); state.run += 1; state.gone = Array(state.known.keys) }
            return state.connection
        }
        old?.close()
    }

    /// All that is known now, and which have ended since last time.
    func poll(_ now: Double) -> SocketMerge.News {
        inner.withLockUnchecked { state in
            guard !state.known.isEmpty else { state.gone.removeAll(); return ([], []) }
            let readings = state.known.values.map { r in
                var r = r
                r.time = now
                r.age = max(now - Double(r.started) * KernelStatistics.secondsPerTick, 0)
                return r
            }
            let gone = state.gone
            for id in gone { state.known[id] = nil }
            state.gone.removeAll()
            return (readings.sorted { $0.id < $1.id }, gone)
        }
    }

    private func take(_ data: Data, _ run: UInt64) {
        let (isOver, question): (Bool, String?) = inner.withLockUnchecked { state in
            guard state.run == run else { return (false, nil) }
            guard !data.isEmpty else { return (true, nil) }
            if state.rest.count + data.count > 1_048_576 { state.rest = Data(); return (true, nil) }
            var question: String?
            state.rest.append(data)
            var start = state.rest.startIndex
            while let end = state.rest[start...].firstIndex(of: 10) {
                let words = String(decoding: state.rest[start..<end], as: UTF8.self).split(separator: "\t", omittingEmptySubsequences: false)
                start = end + 1
                switch (words[0], words.count > 1 ? words[1] : "") {
                case ("socket", let number):
                    guard let id = Self.id(number, run), var r = Self.reading(words.dropFirst(2), id) else { continue }
                    if let existing = state.known[id], existing.pid == r.pid, existing.unique == r.unique {
                        r.app = existing.app; r.process = existing.process; r.path = existing.path; r.ancestors = existing.ancestors; r.script = existing.script
                    } else {
                        let name = state.names.name(pid: r.pid, unique: r.unique, fallback: r.process)
                        r.app = name.app; r.process = name.process; r.path = name.path; r.ancestors = name.ancestors; r.script = name.script
                    }
                    state.known[id] = r
                case ("gone", let number): if let id = Self.id(number, run), state.known[id] != nil { state.gone.append(id) }
                case ("status", "watching"): state.isWatching = true
                case ("status", "question") where words.count == 3: question = String(words[2])
                // The other connection says the same, and asks for the password.
                case ("status", "version") where words.count == 3 && words[2] != "\(Helper.version)": return (true, nil)
                case ("status", "stranger"), ("status", "failed"): return (true, nil)
                default: break
                }
            }
            state.rest = Data(state.rest[start...])
            return (false, question)
        }
        if let question, let answer = HelperDoor.answer(question, .sockets) {
            inner.withLockUnchecked { $0.run == run ? $0.connection : nil }?.write(Data(answer.utf8))
        }
        if isOver { stop() }
    }

    /// Apart from the numbers that Mother gives those it sees by itself, and from those of earlier connections.
    private static func id(_ number: Substring, _ run: UInt64) -> UInt64? { UInt64(number).map { 1 << 63 | (run & 0x7fff) << 48 | $0 & 0xffff_ffff_ffff } }

    static func reading(_ values: ArraySlice<Substring>, _ id: UInt64) -> SocketReading? {
        guard values.count == keys.count else { return nil }
        let base = values.startIndex
        let provider = values[base]
        guard !provider.isEmpty else { return nil }
        var r = SocketReading(id: id)
        r.transport = provider.hasPrefix("UDP") ? .udp : .tcp
        r.pid = Int32(values[base + 1]) ?? 0
        r.unique = UInt64(values[base + 2]) ?? 0
        r.process = String(values[base + 3])
        r.started = UInt64(values[base + 4]) ?? 0
        (r.localIP, r.localPort) = address(fromHex: values[base + 5])
        (r.remoteIP, r.remotePort) = address(fromHex: values[base + 6])
        let loopback = values[base + 7]
        r.isLocal = loopback == "1" || r.remoteIP == "::1" || r.remoteIP.hasPrefix("127.")
            || (!r.remoteIP.isEmpty && r.remoteIP == r.localIP)
        if r.transport == .tcp, !values[base + 8].isEmpty {
            r.state = SocketReading.TCPState(rawValue: String(values[base + 8]))
        }
        r.interface = UInt32(values[base + 9]) ?? 0
        r.bytesIn = Double(values[base + 10]) ?? 0
        r.bytesOut = Double(values[base + 11]) ?? 0
        r.packetsIn = Double(values[base + 12]) ?? 0
        r.packetsOut = Double(values[base + 13]) ?? 0
        r.resentBytes = Double(values[base + 14]) ?? 0
        r.outOfOrderBytes = Double(values[base + 15]) ?? 0
        let roundTrip = Double(values[base + 16]) ?? 0
        let least = Double(values[base + 17]) ?? 0
        r.roundTrip = roundTrip > 0 ? roundTrip * 1000 : nil
        r.leastRoundTrip = least > 0 ? least * 1000 : nil
        r.window = Double(values[base + 18]) ?? 0
        r.time = KernelStatistics.now
        return r
    }

    /// Decodes a hex-encoded `sockaddr` directly on the stack without allocating `Data` or `NSMutableDictionary`.
    private static func address(fromHex hex: Substring) -> (ip: String, port: UInt16) {
        let utf8 = hex.utf8
        let byteCount = utf8.count / 2
        guard utf8.count % 2 == 0, byteCount >= MemoryLayout<sockaddr_in>.size, byteCount <= 128 else { return ("", 0) }
        func nibble(_ c: UInt8) -> UInt8? {
            switch c {
            case 48...57: c - 48
            case 97...102: c - 87
            case 65...70: c - 55
            default: nil
            }
        }
        return withUnsafeTemporaryAllocation(of: UInt8.self, capacity: byteCount) { buf in
            var i = utf8.startIndex, out = 0
            while out < byteCount {
                let hi = utf8[i]
                utf8.formIndex(after: &i)
                let lo = utf8[i]
                utf8.formIndex(after: &i)
                guard let h = nibble(hi), let l = nibble(lo) else { return ("", 0) }
                buf[out] = (h << 4) | l
                out += 1
            }
            return KernelStatistics.address(UnsafeRawBufferPointer(buf))
        }
    }
}
