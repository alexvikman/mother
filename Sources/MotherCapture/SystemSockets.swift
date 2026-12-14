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
    private static let texts: Set = ["provider", "processName", "TCPState"], addresses: Set = ["localAddress", "remoteAddress"]

    private struct Inner {
        var connection: FileHandle?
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
        let isDue = inner.withLockUnchecked { state in
            guard state.connection == nil, now - state.tried > 10 else { return false }
            state.tried = now
            return true
        }
        guard isDue, let connection = LocalSocket.connect(socket) else { return }
        let run = inner.withLockUnchecked { $0.connection = connection; $0.run += 1; return $0.run }
        connection.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            if data.isEmpty { handle.readabilityHandler = nil }
            self?.take(data, run)
        }
    }

    /// Ends the connection, and with it the helper's process. Nothing more is known about the sockets.
    func stop() {
        let old: FileHandle? = inner.withLockUnchecked { state in
            guard state.connection != nil else { return nil }
            defer { state.connection = nil; state.isWatching = false; state.rest = Data(); state.run += 1; state.gone = Array(state.known.keys) }
            return state.connection
        }
        old?.readabilityHandler = nil
        try? old?.close()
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
            var question: String?
            state.rest.append(data)
            var start = state.rest.startIndex
            while let end = state.rest[start...].firstIndex(of: 10) {
                let words = String(decoding: state.rest[start..<end], as: UTF8.self).split(separator: "\t", omittingEmptySubsequences: false)
                start = end + 1
                switch (words[0], words.count > 1 ? words[1] : "") {
                case ("socket", let number):
                    guard let id = Self.id(number, run), var r = Self.reading(words.dropFirst(2), id) else { continue }
                    let name = state.names.name(pid: r.pid, unique: r.unique, fallback: r.process)
                    r.app = name.app; r.process = name.process; r.path = name.path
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
            try? inner.withLockUnchecked { $0.run == run ? $0.connection : nil }?.write(contentsOf: Data(answer.utf8))
        }
        if isOver { stop() }
    }

    /// Apart from the numbers that Mother gives those it sees by itself, and from those of earlier connections.
    private static func id(_ number: Substring, _ run: UInt64) -> UInt64? { UInt64(number).map { 1 << 63 | (run & 0x7fff) << 48 | $0 & 0xffff_ffff_ffff } }

    static func reading(_ values: ArraySlice<Substring>, _ id: UInt64) -> SocketReading? {
        guard values.count == keys.count else { return nil }
        let about = NSMutableDictionary(capacity: keys.count)
        for (key, value) in zip(keys, values) where !value.isEmpty {
            about[key] = texts.contains(key) ? String(value) : addresses.contains(key) ? Data(hex: String(value)) : Int64(value).map { NSNumber(value: $0) } ?? Double(value).map { NSNumber(value: $0) }
        }
        return KernelStatistics.read(about, id)
    }
}
