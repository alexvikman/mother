import Darwin
import Foundation
import MotherCore

/// Finds the way to an address: which routers pass the traffic on, and how long it takes to each.
///
/// This is one of the few things where Mother sends something itself, so it is only done when the user asks for it. Each packet is allowed to go
/// one step further than the one before, and the router where it has to stop says so.
public enum RouteTracer {
    public struct Hop: Sendable, Equatable {
        public let number: Int
        /// Nil when nobody answered.
        public var address: String?
        public var milliseconds: Double?
        public var place = Place()
        public var isTarget = false
        /// The target, or a router that says that it cannot be reached.
        var isEnd = false
        public init(number: Int) { self.number = number }
    }
    public static let most = 30
    private static let tries = 2
    /// How long to wait for the last answers, in seconds.
    private static let patience = 1.2

    /// What an answer is about.
    enum Reply: Equatable { case passing(Int), target(Int), unreachable(Int) }

    /// `update` is called each time more is known, from another thread. Nothing is sent after the task has been cancelled.
    public static func trace(to ip: String, update: @escaping @Sendable ([Hop]) -> Void) async throws -> [Hop] {
        let worker = Task.detached(priority: .userInitiated) { try run(to: ip, update) }
        return try await withTaskCancellationHandler { try await worker.value } onCancel: { worker.cancel() }
    }

    private static func run(to ip: String, _ update: ([Hop]) -> Void) throws -> [Hop] {
        let isSix = ip.contains(":")
        var four = sockaddr_in(), six = sockaddr_in6()
        four.sin_len = UInt8(MemoryLayout<sockaddr_in>.size); four.sin_family = sa_family_t(AF_INET)
        six.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size); six.sin6_family = sa_family_t(AF_INET6)
        guard isSix ? inet_pton(AF_INET6, ip, &six.sin6_addr) == 1 : inet_pton(AF_INET, ip, &four.sin_addr) == 1 else { throw Updates.Problem("\(ip) is not an address.") }
        // macOS lets any program send pings this way, without rights.
        let socket = Darwin.socket(isSix ? AF_INET6 : AF_INET, SOCK_DGRAM, isSix ? IPPROTO_ICMPV6 : IPPROTO_ICMP)
        guard socket >= 0 else { throw Updates.Problem("macOS does not let Mother send: \(String(cString: strerror(errno))).") }
        defer { close(socket) }
        _ = fcntl(socket, F_SETFL, O_NONBLOCK)

        let id = UInt16.random(in: 1...UInt16.max)
        var hops: [Hop] = [], sent: [Int: Double] = [:], isOver = false, failure: Int32 = 0
        func now() -> Double { Double(clock_gettime_nsec_np(CLOCK_UPTIME_RAW)) / 1e9 }
        // The number of a packet tells both how far it may go and which try it is.
        func send(_ step: Int, _ attempt: Int) {
            var limit = Int32(step)
            setsockopt(socket, isSix ? Int32(IPPROTO_IPV6) : Int32(IPPROTO_IP), isSix ? IPV6_UNICAST_HOPS : IP_TTL, &limit, socklen_t(MemoryLayout<Int32>.size))
            let number = attempt * 100 + step, packet = question(id, UInt16(number), isSix: isSix)
            sent[number] = now()
            let size = socklen_t(isSix ? MemoryLayout<sockaddr_in6>.size : MemoryLayout<sockaddr_in>.size)
            func post(_ address: UnsafePointer<sockaddr>) -> Int { sendto(socket, packet, packet.count, 0, address, size) }
            let result = isSix ? withUnsafePointer(to: &six) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1, post) } : withUnsafePointer(to: &four) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1, post) }
            if result < 0 { failure = errno }
        }
        func take(_ bytes: [UInt8], _ from: String, _ time: Double) {
            guard let reply = read(bytes, id: id, isSix: isSix) else { return }
            let (number, isTarget, isEnd) = switch reply {
            case .passing(let n): (n, false, false)
            case .target(let n): (n, true, true)
            case .unreachable(let n): (n, false, true)
            }
            let step = number % 100
            guard let start = sent[number], hops.indices.contains(step - 1), hops[step - 1].address == nil, !isTarget || from == ip || isSix else { return }
            hops[step - 1].address = from
            hops[step - 1].milliseconds = (time - start) * 1000
            hops[step - 1].place = Place(country: AddressBook.countries?.country(of: from) ?? "", owner: AddressBook.owners?.owner(of: from) ?? "")
            hops[step - 1].isTarget = isTarget || from == ip
            hops[step - 1].isEnd = isEnd
            if isEnd || from == ip { isOver = true; hops.removeLast(hops.count - step) }
            update(hops)
        }
        /// Reads what comes until a moment, or until `isDone`.
        func listen(until end: Double, _ isDone: () -> Bool = { false }) throws {
            while !isDone() {
                try Task.checkCancellation()
                let left = end - now()
                guard left > 0 else { return }
                var item = pollfd(fd: socket, events: Int16(POLLIN), revents: 0)
                guard poll(&item, 1, Int32(min(left, 0.1) * 1000) + 1) > 0 else { continue }
                var bytes = [UInt8](repeating: 0, count: 2048), from = sockaddr_storage(), size = socklen_t(MemoryLayout<sockaddr_storage>.size)
                let length = withUnsafeMutablePointer(to: &from) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(socket, &bytes, bytes.count, 0, $0, &size) } }
                if length > 0, let address = text(&from, size) { take(Array(bytes[..<length]), address, now()) }
            }
        }

        // A few at a time, so that little is sent beyond the target.
        for step in 1...most where !isOver {
            hops.append(Hop(number: step))
            send(step, 0)
            try listen(until: now() + (step % 4 == 0 ? 0.25 : 0.03)) { isOver }
            // When many in a row say nothing, the rest most likely do not either.
            if step > 12, hops.suffix(10).allSatisfy({ $0.address == nil }) { break }
        }
        if hops.allSatisfy({ $0.address == nil }), failure != 0 { throw Updates.Problem("Nothing could be sent: \(String(cString: strerror(failure))).") }
        for attempt in 1..<tries {
            try listen(until: now() + patience) { hops.allSatisfy { $0.address != nil } }
            for hop in hops where hop.address == nil { send(hop.number, attempt); try listen(until: now() + 0.02) }
        }
        try listen(until: now() + patience) { hops.allSatisfy { $0.address != nil } }
        // Nobody answered from there on.
        while hops.count > 1, hops.last!.address == nil, hops[hops.count - 2].address == nil { hops.removeLast() }
        update(hops)
        return hops
    }

    private static func text(_ address: inout sockaddr_storage, _ size: socklen_t) -> String? {
        var room = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let result = withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getnameinfo($0, size, &room, socklen_t(room.count), nil, 0, NI_NUMERICHOST) } }
        guard result == 0 else { return nil }
        return String(String(decoding: room.prefix { $0 != 0 }.map(UInt8.init(bitPattern:)), as: UTF8.self).prefix { $0 != "%" })
    }

    /// An echo request, with nothing in it that says anything about the Mac.
    static func question(_ id: UInt16, _ number: UInt16, isSix: Bool) -> [UInt8] {
        var b: [UInt8] = [isSix ? 128 : 8, 0, 0, 0, UInt8(id >> 8), UInt8(id & 255), UInt8(number >> 8), UInt8(number & 255)] + [UInt8](repeating: 0, count: 24)
        // For IPv6 the kernel does it, as the addresses are part of it.
        if !isSix {
            var sum = stride(from: 0, to: b.count, by: 2).reduce(UInt32(0)) { $0 + UInt32(b[$1]) << 8 + UInt32(b[$1 + 1]) }
            while sum >> 16 != 0 { sum = sum & 0xffff + sum >> 16 }
            b[2] = UInt8(~sum >> 8 & 255); b[3] = UInt8(~sum & 255)
        }
        return b
    }

    /// Which of our questions an answer is about. Anyone can send us anything, so all of it is checked.
    static func read(_ b: [UInt8], id: UInt16, isSix: Bool) -> Reply? {
        func number(_ at: Int) -> Int? { at + 1 < b.count ? Int(b[at]) << 8 | Int(b[at + 1]) : nil }
        /// The question itself, or the copy of it that a router sends back.
        func ours(_ at: Int) -> Int? { number(at + 4) == Int(id) ? number(at + 6) : nil }
        // With IPv4, the header comes along.
        var at = 0
        if !isSix {
            guard let first = b.first, first >> 4 == 4 else { return nil }
            at = Int(first & 15) * 4
        }
        guard at >= 0, at + 8 <= b.count else { return nil }
        let kind = b[at], inner = at + 8
        func copy() -> Int? {
            guard inner < b.count else { return nil }
            let start = inner + (isSix ? 40 : Int(b[inner] & 15) * 4), protocolAt = inner + (isSix ? 6 : 9)
            // The header can say that it is shorter than it has to be.
            guard start > protocolAt, start < b.count, b[protocolAt] == (isSix ? 58 : 1), b[start] == (isSix ? 128 : 8) else { return nil }
            return ours(start)
        }
        switch (kind, isSix) {
        case (0, false), (129, true): return ours(at).map(Reply.target)
        case (11, false), (3, true): return copy().map(Reply.passing)
        case (3, false), (1, true): return copy().map(Reply.unreachable)
        default: return nil
        }
    }
}
