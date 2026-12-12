import Darwin
import Foundation
import MotherCore
import SystemConfiguration

/// Reads the counters of the network interfaces.
struct InterfaceReader {
    private var titles: [String: String] = [:]
    private var buffer: [UInt8] = []
    private var addresses: [String: [String]] = [:]
    private var count = 0

    mutating func read() -> [InterfaceReading] {
        var query: [Int32] = [CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, 0]
        var length = 0
        guard sysctl(&query, 6, nil, &length, nil, 0) == 0 else { return [] }
        // Something may be added between the two questions.
        length += 4096
        if buffer.count < length { buffer = [UInt8](repeating: 0, count: length) }
        guard sysctl(&query, 6, &buffer, &length, nil, 0) == 0 else { return [] }

        // Asking for addresses costs many times more than the counters, and they seldom change.
        if count % 10 == 0 { addresses = Self.addresses() }
        count += 1
        var result: [InterfaceReading] = []
        buffer.withUnsafeBytes { raw in
            var at = 0
            while at + MemoryLayout<if_msghdr>.size <= length {
                let size = Int(raw.loadUnaligned(fromByteOffset: at, as: UInt16.self))
                guard size > 0 else { break }
                defer { at += size }
                guard raw[at + 3] == UInt8(RTM_IFINFO2), at + MemoryLayout<if_msghdr2>.size <= length else { continue }
                let m = raw.loadUnaligned(fromByteOffset: at, as: if_msghdr2.self)
                var text = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
                guard m.ifm_flags & IFF_LOOPBACK == 0, if_indextoname(UInt32(m.ifm_index), &text) != nil else { continue }
                let name = String(decoding: text.prefix { $0 != 0 }.map(UInt8.init(bitPattern:)), as: UTF8.self)
                let own = addresses[name] ?? [], data = m.ifm_data
                // Most interfaces on a Mac are spare parts. Those that neither have an address nor have been used are left out.
                guard !own.isEmpty || data.ifi_ibytes + data.ifi_obytes > 0 else { continue }
                var r = InterfaceReading(name: name, title: title(of: name))
                r.index = UInt32(m.ifm_index)
                r.isUp = m.ifm_flags & IFF_UP != 0 && m.ifm_flags & IFF_RUNNING != 0
                r.addresses = own
                r.mtu = Int(data.ifi_mtu)
                r.speed = Double(data.ifi_baudrate)
                r.bytes = Usage(down: Double(data.ifi_ibytes), up: Double(data.ifi_obytes))
                r.packets = Usage(down: Double(data.ifi_ipackets), up: Double(data.ifi_opackets))
                r.errors = Usage(down: Double(data.ifi_ierrors), up: Double(data.ifi_oerrors))
                r.dropped = Double(data.ifi_iqdrops)
                result.append(r)
            }
        }
        // Those that lead somewhere first. A Mac has many that only have the address they gave themselves.
        func rank(_ r: InterfaceReading) -> Int { r.addresses.first.map { Self.isLinkLocal($0) ? 1 : 0 } ?? 2 }
        return result.enumerated().sorted { (rank($0.element), $0.offset) < (rank($1.element), $1.offset) }.map(\.element)
    }

    private mutating func title(of name: String) -> String {
        if let title = titles[name] { return title }
        for item in SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] ?? [] {
            if let name = SCNetworkInterfaceGetBSDName(item) as String?, let title = SCNetworkInterfaceGetLocalizedDisplayName(item) as String? {
                titles[name] = title
            }
        }
        let known = ["utun": "Tunnel", "ipsec": "VPN", "ppp": "VPN", "awdl": "AirDrop", "llw": "AirDrop, low latency", "ap": "Hotspot",
                     "bridge": "Bridge", "vmenet": "Virtual machine", "anpi": "Internal", "nan": "Wi-Fi Aware"]
        let title = titles[name] ?? known[String(name.prefix { !$0.isNumber })] ?? name
        titles[name] = title
        return title
    }

    private static func addresses() -> [String: [String]] {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { return [:] }
        defer { freeifaddrs(list) }
        var result: [String: [String]] = [:]
        for item in sequence(first: list, next: { $0?.pointee.ifa_next }) {
            guard let item, let address = item.pointee.ifa_addr, [AF_INET, AF_INET6].contains(Int32(address.pointee.sa_family)) else { continue }
            var text = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(address, socklen_t(address.pointee.sa_len), &text, socklen_t(text.count), nil, 0, NI_NUMERICHOST) == 0 else { continue }
            let full = String(decoding: text.prefix { $0 != 0 }.map(UInt8.init(bitPattern:)), as: UTF8.self)
            result[String(cString: item.pointee.ifa_name), default: []].append(String(full.prefix { $0 != "%" }))
        }
        // The address others use, rather than the one it gave itself, and the short kind before the long.
        func rank(_ a: String) -> Int { isLinkLocal(a) ? 2 : a.contains(":") ? 1 : 0 }
        return result.mapValues { $0.enumerated().sorted { (rank($0.element), $0.offset) < (rank($1.element), $1.offset) }.map(\.element) }
    }

    private static func isLinkLocal(_ address: String) -> Bool { address.hasPrefix("fe80:") || address.hasPrefix("169.254.") }
}
