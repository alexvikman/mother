import Darwin
import Foundation
import MotherCore

/// Keeps track of which programs have the network card open through BPF, which is how all programs on macOS read and send raw packets. Any
/// program may ask the kernel for the list.
struct PacketAccess {
    struct Device: Equatable { let pid: Int32, interface: String, sent: UInt64 }

    private var open: [Int32: PacketReader] = [:], ended: [PacketReader] = []
    /// Last observed `sent` counter per open PID and interface, used to detect active sending increases.
    private var previousSent: [Int32: [String: UInt64]] = [:]
    private let names = ProcessNames()
    /// Nil until the kernel has answered.
    private(set) var all: [PacketReader]?

    mutating func look(_ date: Double) { take(Self.read(), date) }

    mutating func take(_ devices: [Device]?, _ date: Double) {
        guard let devices else { all = nil; return }
        let now = Dictionary(grouping: devices, by: \.pid)
        for (pid, old) in open where now[pid] == nil {
            open[pid] = nil
            previousSent[pid] = nil
            var old = old
            old.isOpen = false
            ended.append(old)
            if ended.count > 200 { ended.removeFirst() }
        }
        for (pid, devices) in now {
            var r: PacketReader
            if let old = open[pid] { r = old } else {
                let name = names.look(up: pid, "")
                r = PacketReader(app: name.app, process: name.process, path: name.path, pid: pid, date: date)
                if r.isMother { r.app = "Mother's helper" }
            }
            r.interfaces = Set(devices.map(\.interface).filter { !$0.isEmpty }).sorted()
            var byInterface: [String: UInt64] = [:]
            for device in devices where !device.interface.isEmpty {
                byInterface[device.interface, default: 0] += device.sent
            }
            let prev = previousSent[pid] ?? [:]
            for (iface, count) in byInterface {
                r.noteSent(count, on: iface, at: date, increased: count > (prev[iface] ?? 0))
            }
            previousSent[pid] = byInterface
            // The count starts over when it turns to another interface.
            r.sent = max(r.sent, devices.reduce(0) { $0 + $1.sent })
            r.last = date
            open[pid] = r
        }
        all = open.values.sorted { ($0.first, $0.pid) < ($1.first, $1.pid) } + ended.reversed()
    }

    static func read() -> [Device]? {
        var size = 0
        guard sysctlbyname("debug.bpf_stats", nil, &size, nil, 0) == 0 else { return nil }
        guard size > 0 else { return [] }
        // One more may be opened in between.
        size += 4096
        var bytes = [UInt8](repeating: 0, count: size)
        guard sysctlbyname("debug.bpf_stats", &bytes, &size, nil, 0) == 0 else { return nil }
        return devices(in: bytes.prefix(size))
    }

    /// `xbpf_d` in the kernel, which is not in the headers. Each begins with its own length. Nil when it does not look like it.
    static func devices(in bytes: ArraySlice<UInt8>) -> [Device]? {
        bytes.withUnsafeBytes { b in
            guard b.count > 0 else { return [] }
            guard b.count >= 4 else { return nil }
            let length = Int(b.loadUnaligned(as: UInt32.self))
            guard length >= 96, b.count % length == 0 else { return nil }
            return stride(from: 0, to: b.count, by: length).map { i in
                let name = b[(i + 80)..<(i + 96)].prefix { $0 != 0 }
                return Device(pid: b.loadUnaligned(fromByteOffset: i + 24, as: Int32.self), interface: String(decoding: name, as: UTF8.self), sent: b.loadUnaligned(fromByteOffset: i + 64, as: UInt64.self))
            }
        }
    }
}
