import CoreFoundation
import Darwin
import Foundation
import MotherCore
import os

/// Reads the counters the kernel keeps for every socket, the same ones Activity Monitor and nettop show.
/// Needs no special rights and costs nothing per packet, but gives neither content nor domain names.
///
/// NetworkStatistics is a private framework, so its functions are looked up when Mother starts
/// and a system without them gives an error instead of a crash.
public final class KernelStatistics: Sendable {
    public struct Unavailable: Error, CustomStringConvertible {
        public let description: String
    }

    private typealias Manager = OpaquePointer
    private typealias Source = OpaquePointer
    private typealias Found = @convention(block) (Source, UnsafeMutableRawPointer?) -> Void
    private typealias Described = @convention(block) (CFDictionary) -> Void
    private typealias Done = @convention(block) () -> Void

    private struct Functions: @unchecked Sendable {
        let create: @convention(c) (CFAllocator?, DispatchQueue, @escaping Found) -> Manager?
        let destroy: @convention(c) (Manager) -> Void
        let addTCP: @convention(c) (Manager, Int64, Int64) -> Void
        let addUDP: @convention(c) (Manager, Int64, Int64) -> Void
        let queryAll: @convention(c) (Manager, @escaping Done) -> Void
        let onDescription: @convention(c) (Source, @escaping Described) -> Void
        let onRemoved: @convention(c) (Source, @escaping Done) -> Void

        init() throws {
            let path = "/System/Library/PrivateFrameworks/NetworkStatistics.framework/NetworkStatistics"
            guard let library = dlopen(path, RTLD_NOW) else { throw Unavailable(description: "NetworkStatistics is missing") }
            func find<T>(_ name: String, _: T.Type = T.self) throws -> T {
                guard let symbol = dlsym(library, name) else { throw Unavailable(description: "\(name) is missing") }
                return unsafeBitCast(symbol, to: T.self)
            }
            create = try find("NStatManagerCreate")
            destroy = try find("NStatManagerDestroy")
            addTCP = try find("NStatManagerAddAllTCPWithFilter")
            addUDP = try find("NStatManagerAddAllUDPWithFilter")
            queryAll = try find("NStatManagerQueryAllSourcesUpdate")
            onDescription = try find("NStatSourceSetDescriptionBlock")
            onRemoved = try find("NStatSourceSetRemovedBlock")
        }
    }

    private struct Pending {
        var readings: [UInt64: SocketReading] = [:]
        var removed: [UInt64] = []
        var isAsking = false
    }

    /// Only touched on the queue.
    private final class Reader: @unchecked Sendable {
        var names = ProcessNames()
        var nextID: UInt64 = 1
    }
    private final class Identity: @unchecked Sendable { var name: ProcessNames.Name? }

    private let functions: Functions
    private let manager: ManagerBox
    private struct ManagerBox: @unchecked Sendable { let value: Manager }
    private let pending: OSAllocatedUnfairLock<Pending>
    private let queue = DispatchQueue(label: "mother.kernel-statistics", qos: .utility)

    public init() throws {
        let functions = try Functions()
        let pending = OSAllocatedUnfairLock(initialState: Pending())
        let reader = Reader()
        let found: Found = { source, _ in
            let id = reader.nextID, identity = Identity()
            reader.nextID += 1
            functions.onDescription(source) { description in
                guard let reading = Self.read(description as NSDictionary, id, identity, reader) else { return }
                pending.withLock { $0.readings[id] = reading }
            }
            functions.onRemoved(source) { pending.withLock { $0.removed.append(id) } }
        }
        guard let manager = functions.create(nil, queue, found) else {
            throw Unavailable(description: "The system refused to share its network statistics")
        }
        self.functions = functions
        self.pending = pending
        self.manager = ManagerBox(value: manager)
        functions.addTCP(manager, 0, 0)
        functions.addUDP(manager, 0, 0)
        ask()
    }

    deinit { functions.destroy(manager.value) }

    /// What has changed since last time. Also asks for new values, which are there the next time.
    public func poll() -> (readings: [SocketReading], removed: [UInt64]) {
        let news = pending.withLock { state in
            defer { state.readings.removeAll(keepingCapacity: true); state.removed.removeAll(keepingCapacity: true) }
            return (state.readings.values.sorted { $0.id < $1.id }, state.removed)
        }
        ask()
        return news
    }

    private func ask() {
        // Never more than one question at a time, however slow the answer.
        guard pending.withLock({ state in
            defer { state.isAsking = true }
            return !state.isAsking
        }) else { return }
        let pending = pending
        functions.queryAll(manager.value) { pending.withLock { $0.isAsking = false } }
    }

    // MARK: - Reading

    public static var now: Double { Double(clock_gettime_nsec_np(CLOCK_UPTIME_RAW)) / 1e9 }

    static let secondsPerTick: Double = {
        var base = mach_timebase_info()
        mach_timebase_info(&base)
        return Double(base.numer) / Double(base.denom) / 1e9
    }()

    private static func read(_ d: NSDictionary, _ id: UInt64, _ identity: Identity, _ reader: Reader) -> SocketReading? {
        guard var r = read(d, id) else { return nil }
        // Traffic within the Mac is not shown, except to resolve names for local ports and established TCP loopback links (proxies/tunnels).
        if !r.isLocal || r.remoteIP.isEmpty || (r.transport == .tcp && r.state == .established) {
            // Looked up once, while the process is most likely still running.
            if identity.name == nil { identity.name = reader.names.name(pid: r.pid, unique: r.unique, fallback: r.process) }
            r.app = identity.name!.app
            r.process = identity.name!.process
            r.path = identity.name!.path
            r.ancestors = identity.name!.ancestors
            r.script = identity.name!.script
        }
        return r
    }

    private struct Keys: @unchecked Sendable {
        let provider = "provider" as NSString
        let processID = "processID" as NSString
        let uniqueProcessID = "uniqueProcessID" as NSString
        let startAbsoluteTime = "startAbsoluteTime" as NSString
        let processName = "processName" as NSString
        let localAddress = "localAddress" as NSString
        let remoteAddress = "remoteAddress" as NSString
        let ifLoopback = "ifLoopback" as NSString
        let tcpState = "TCPState" as NSString
        let rxBytes = "rxBytes" as NSString
        let txBytes = "txBytes" as NSString
        let rxPackets = "rxPackets" as NSString
        let txPackets = "txPackets" as NSString
        let txRetransmittedBytes = "txRetransmittedBytes" as NSString
        let rxOutOfOrderBytes = "rxOutOfOrderBytes" as NSString
        let rttAverage = "rttAverage" as NSString
        let rttMinimum = "rttMinimum" as NSString
        let durationAbsoluteTime = "durationAbsoluteTime" as NSString
        let txWindow = "txWindow" as NSString
        let interface = "interface" as NSString
    }
    private static let keys = Keys()

    /// With the name that the kernel has for the process, which is short.
    static func read(_ d: NSDictionary, _ id: UInt64) -> SocketReading? {
        let k = keys
        func number(_ key: NSString) -> Double { (d.object(forKey: key) as? NSNumber)?.doubleValue ?? 0 }
        guard let provider = d.object(forKey: k.provider) as? String else { return nil }
        var r = SocketReading(id: id)
        r.transport = provider.hasPrefix("UDP") ? .udp : .tcp
        r.pid = (d.object(forKey: k.processID) as? NSNumber)?.int32Value ?? 0
        r.unique = (d.object(forKey: k.uniqueProcessID) as? NSNumber)?.uint64Value ?? 0
        r.started = (d.object(forKey: k.startAbsoluteTime) as? NSNumber)?.uint64Value ?? 0
        r.process = d.object(forKey: k.processName) as? String ?? ""
        (r.localIP, r.localPort) = address(d.object(forKey: k.localAddress) as? Data)
        (r.remoteIP, r.remotePort) = address(d.object(forKey: k.remoteAddress) as? Data)
        r.isLocal = (d.object(forKey: k.ifLoopback) as? Bool) == true || r.remoteIP == "::1" || r.remoteIP.hasPrefix("127.")
            || (!r.remoteIP.isEmpty && r.remoteIP == r.localIP)
        if r.transport == .tcp { r.state = (d.object(forKey: k.tcpState) as? String).flatMap(SocketReading.TCPState.init) }
        r.bytesIn = number(k.rxBytes); r.bytesOut = number(k.txBytes)
        r.packetsIn = number(k.rxPackets); r.packetsOut = number(k.txPackets)
        r.resentBytes = number(k.txRetransmittedBytes)
        r.outOfOrderBytes = number(k.rxOutOfOrderBytes)
        let roundTrip = number(k.rttAverage), least = number(k.rttMinimum)
        r.roundTrip = roundTrip > 0 ? roundTrip * 1000 : nil
        r.leastRoundTrip = least > 0 ? least * 1000 : nil
        r.age = number(k.durationAbsoluteTime) * secondsPerTick
        r.time = now
        r.window = number(k.txWindow)
        r.interface = (d.object(forKey: k.interface) as? NSNumber)?.uint32Value ?? 0
        return r
    }

    /// Empty when the socket is not tied to an address.
    static func address(_ data: Data?) -> (ip: String, port: UInt16) {
        guard let data, data.count >= MemoryLayout<sockaddr_in>.size else { return ("", 0) }
        return data.withUnsafeBytes { address($0) }
    }

    static func address(_ raw: UnsafeRawBufferPointer) -> (ip: String, port: UInt16) {
        guard raw.count >= MemoryLayout<sockaddr_in>.size else { return ("", 0) }
        switch Int32(raw.loadUnaligned(as: sockaddr.self).sa_family) {
        case AF_INET:
            let a = raw.loadUnaligned(as: sockaddr_in.self)
            var ip = a.sin_addr
            guard ip.s_addr != 0 else { return ("", UInt16(bigEndian: a.sin_port)) }
            return withUnsafeTemporaryAllocation(of: CChar.self, capacity: Int(INET6_ADDRSTRLEN)) { buf in
                guard inet_ntop(AF_INET, &ip, buf.baseAddress, socklen_t(buf.count)) != nil else { return ("", UInt16(bigEndian: a.sin_port)) }
                return (String(cString: buf.baseAddress!), UInt16(bigEndian: a.sin_port))
            }
        case AF_INET6 where raw.count >= MemoryLayout<sockaddr_in6>.size:
            let a = raw.loadUnaligned(as: sockaddr_in6.self)
            var ip = a.sin6_addr
            guard withUnsafeBytes(of: ip, { $0.contains { $0 != 0 } }) else { return ("", UInt16(bigEndian: a.sin6_port)) }
            return withUnsafeTemporaryAllocation(of: CChar.self, capacity: Int(INET6_ADDRSTRLEN)) { buf in
                guard inet_ntop(AF_INET6, &ip, buf.baseAddress, socklen_t(buf.count)) != nil else { return ("", UInt16(bigEndian: a.sin6_port)) }
                let full = String(cString: buf.baseAddress!)
                return (full.hasPrefix("::ffff:") && full.contains(".") ? String(full.dropFirst(7)) : full, UInt16(bigEndian: a.sin6_port))
            }
        default: return ("", 0)
        }
    }
}
