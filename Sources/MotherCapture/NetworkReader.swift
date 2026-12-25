import Darwin
import Foundation
import MotherCore
import Network
import SystemConfiguration
import os

/// Reads which networks the Mac is on, and how it is set to reach others. Any program may ask macOS about this,
/// and nothing is sent to anyone to find out.
public final class NetworkReader: @unchecked Sendable {
    private let store = SCDynamicStoreCreate(nil, "Mother" as CFString, nil, nil)
    private let monitor = NWPathMonitor()
    private let isMetered = OSAllocatedUnfairLock(initialState: false)
    private let lock = NSLock()
    private var titles: [String: String] = [:]

    public init() {
        monitor.pathUpdateHandler = { [isMetered] path in isMetered.withLock { $0 = path.isExpensive } }
        monitor.start(queue: .global(qos: .utility))
    }

    deinit { monitor.cancel() }

    public func state() -> NetworkState {
        let pattern = "State:/Network/(Global/(IPv4|DNS|Proxies)|Service/[^/]+/IPv[46])"
        let all: [String: [String: Any]]? = lock.withLock {
            guard let store else { return nil }
            return SCDynamicStoreCopyMultiple(store, nil, [pattern] as CFArray) as? [String: [String: Any]]
        }
        guard let all else { return NetworkState() }
        var found: [String: NetworkPlace] = [:], own: [String] = []
        // IPv4 says the most, so it goes first.
        for key in all.keys.sorted() where key.hasPrefix("State:/Network/Service/") {
            let item = all[key]!
            own += item["Addresses"] as? [String] ?? []
            // Without a signature it is a VPN, or has no router.
            guard let id = item["NetworkSignature"] as? String, let interface = item["InterfaceName"] as? String, let router = item["Router"] as? String,
                  found[interface] == nil || !key.hasSuffix("IPv6") && found[interface]!.router.contains(":") else { continue }
            found[interface] = NetworkPlace(id: id, interface: interface, router: router, title: title(of: interface))
        }
        let primary = all["State:/Network/Global/IPv4"]?["PrimaryInterface"] as? String
        var places = found.values.sorted { ($0.interface == primary ? 0 : 1, $0.interface) < ($1.interface == primary ? 0 : 1, $1.interface) }
        if !places.isEmpty, isMetered.withLock({ $0 }) { places[0].isMetered = true }
        let servers = Set((all["State:/Network/Global/DNS"]?["ServerAddresses"] as? [String] ?? []).map { Self.plain($0, own: own) })
        return NetworkState(places: places, servers: servers.sorted(), proxy: Self.proxy(all["State:/Network/Global/Proxies"] ?? [:]))
    }

    private func title(of interface: String) -> String {
        if let known = lock.withLock({ titles[interface] }) { return known }
        let item = (SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] ?? []).first { SCNetworkInterfaceGetBSDName($0) as String? == interface }
        let title = item.flatMap { SCNetworkInterfaceGetLocalizedDisplayName($0) as String? } ?? interface
        lock.withLock { titles[interface] = title }
        return title
    }

    /// Many are given new IPv6 addresses by their provider now and then, also for the router. What is nearby is therefore told by the end of it.
    static func plain(_ server: String, own: [String]) -> String {
        func bytes(_ text: String) -> [UInt8]? {
            var six = in6_addr()
            guard inet_pton(AF_INET6, String(text.prefix { $0 != "%" }), &six) == 1 else { return nil }
            return withUnsafeBytes(of: &six) { Array($0) }
        }
        guard var address = bytes(server), own.contains(where: { bytes($0)?.prefix(8) == address.prefix(8) }) else { return String(server.prefix { $0 != "%" }) }
        address.replaceSubrange(0..<8, with: [UInt8](repeating: 0, count: 8))
        var room = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &address, &room, socklen_t(room.count)) != nil else { return server }
        return String(decoding: room.prefix { $0 != 0 }.map(UInt8.init(bitPattern:)), as: UTF8.self)
    }

    /// In words. An address for settings can hold a password, so only what says where it leads is kept.
    static func proxy(_ settings: [String: Any]) -> String {
        func isOn(_ key: String) -> Bool { (settings[key] as? NSNumber)?.boolValue ?? false }
        var all: [String] = []
        for kind in ["HTTP", "HTTPS", "SOCKS"] where isOn(kind + "Enable") {
            guard let host = settings[kind + "Proxy"] as? String else { continue }
            all.append("\(host)\((settings[kind + "Port"] as? NSNumber).map { ":\($0)" } ?? "") for \(kind)")
        }
        if isOn("ProxyAutoConfigEnable") {
            let address = settings["ProxyAutoConfigURLString"] as? String, parts = address.flatMap(URLComponents.init(string:))
            all.append("the settings at \(parts.map { ($0.host ?? "") + $0.path } ?? "an address that cannot be read")")
        }
        if isOn("ProxyAutoDiscoveryEnable") { all.append("what the network suggests") }
        return all.joined(separator: ", ")
    }
}
