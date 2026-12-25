import Foundation
import IOKit
import IOKit.kext
import MotherCore
import Security

/// Asks macOS how well its kernel is protected. Any program may ask. Takes about ten milliseconds.
public enum ProtectionReader {
    public static func read() -> Protection {
        var p = Protection()
        typealias Active = @convention(c) (UnsafeMutablePointer<UInt32>) -> Int32
        var flags: UInt32 = 0
        // `csrutil status` asks the same.
        if let f = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "csr_get_active_config"), unsafeBitCast(f, to: Active.self)(&flags) == 0 { apply(flags, to: &p) }
        // What was chosen in recovery, as `bputil` shows it. Only on Apple's own chips.
        let place = IORegistryEntryFromPath(kIOMainPortDefault, "IODeviceTree:/chosen/asmb")
        if place != 0 {
            defer { IOObjectRelease(place) }
            apply(isSet: { name in
                let value = IORegistryEntryCreateCFProperty(place, "lp-\(name)" as CFString, nil, 0)?.takeRetainedValue() as? Data
                return value?.contains { $0 != 0 } ?? false
            }, to: &p)
        }
        var size = 0
        if sysctlbyname("kern.bootargs", nil, &size, nil, 0) == 0, size > 1 {
            var bytes = [UInt8](repeating: 0, count: size)
            if sysctlbyname("kern.bootargs", &bytes, &size, nil, 0) == 0 { p.arguments = Alert.tidy(String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self), 400).trimmingCharacters(in: .whitespaces) }
        }
        let loaded = KextManagerCopyLoadedKextInfo(nil, ["CFBundleIdentifier", "OSBundlePath"] as CFArray)?.takeRetainedValue() as? [String: [String: Any]] ?? [:]
        p.extensions = loaded.compactMap { name, about in
            let path = about["OSBundlePath"] as? String ?? ""
            return isFromOthers(name, path) ? .init(name: Alert.tidy(name, 120), path: Alert.tidy(path.isEmpty ? "not known where it is" : path, 300)) : nil
        }.sorted { $0.name < $1.name }
        p.systemExtensions = readSystemExtensions()
        p.trustedCertificates = readTrustedCertificates()
        p.isFirewallOn = readFirewallState()
        p.hostOverrides = readHostOverrides()
        p.networkVolumes = readMountedNetworkVolumes()
        return p
    }

    /// Reads macOS' world-readable database of system extensions without starting another process.
    static func readSystemExtensions(at path: String = "/Library/SystemExtensions/db.plist") -> [Protection.SystemExtension] {
        guard let data = try? Data(contentsOf: URL(filePath: path)),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              let list = plist["extensions"] as? [[String: Any]] else { return [] }
        var found: [Protection.SystemExtension] = [], seen = Set<String>()
        for entry in list {
            let state = (entry["state"] as? String ?? "").lowercased()
            guard state.hasPrefix("activated") || state.hasPrefix("activating") else { continue }
            let id = entry["identifier"] as? String ?? ""
            let team = entry["teamID"] as? String ?? ""
            guard !id.isEmpty, !id.hasPrefix("com.apple."), team.lowercased() != "apple" else { continue }
            let container = (entry["container"] as? [String: Any])?["bundlePath"] as? String ?? (entry["originPath"] as? String ?? "")
            let rawCategory = (entry["categories"] as? [String])?.first ?? ""
            let category = categoryName(rawCategory)
            let key = "\(id)\t\(team)"
            guard seen.insert(key).inserted else { continue }
            found.append(.init(name: Alert.tidy(id, 120), team: Alert.tidy(team, 40), path: Alert.tidy(container, 300), category: category))
        }
        return found.sorted { ($0.name, $0.team) < ($1.name, $1.team) }
    }

    private static func categoryName(_ raw: String) -> String {
        switch raw.split(separator: ".").last.map(String.init) ?? "" {
        case "network_extension": "network extension"
        case "endpoint_security": "endpoint security"
        case "driver_extension": "driver extension"
        case let other where !other.isEmpty: other.replacingOccurrences(of: "_", with: " ")
        default: "system extension"
        }
    }

    /// Custom certificates trusted by the administrator or the current user. Denied ones are skipped.
    static func readTrustedCertificates() -> [String] {
        var names = Set<String>()
        for domain in [SecTrustSettingsDomain.admin, .user] {
            var list: CFArray?
            guard SecTrustSettingsCopyCertificates(domain, &list) == errSecSuccess, let certs = list as? [SecCertificate] else { continue }
            for cert in certs {
                guard isTrusted(cert, in: domain) else { continue }
                let summary = (SecCertificateCopySubjectSummary(cert) as String?) ?? ""
                let clean = Alert.tidy(summary, 160).trimmingCharacters(in: .whitespaces)
                if !clean.isEmpty { names.insert(clean) }
            }
        }
        return names.sorted()
    }

    /// An empty trust settings list means unconditional trust on macOS; only explicit denials are excluded.
    private static func isTrusted(_ cert: SecCertificate, in domain: SecTrustSettingsDomain) -> Bool {
        var settings: CFArray?
        let status = SecTrustSettingsCopyTrustSettings(cert, domain, &settings)
        guard status == errSecSuccess else { return false }
        guard let list = settings as? [[String: Any]], !list.isEmpty else { return true }
        return list.contains { item in
            let result = (item[kSecTrustSettingsResult as String] as? NSNumber)?.uint32Value ?? SecTrustSettingsResult.trustRoot.rawValue
            return result == SecTrustSettingsResult.trustRoot.rawValue || result == SecTrustSettingsResult.trustAsRoot.rawValue
        }
    }

    /// Reads the macOS Application Firewall state. Needs no special rights.
    static func readFirewallState(executable: String = "/usr/libexec/ApplicationFirewall/socketfilterfw") -> Bool? {
        guard FileManager.default.isExecutableFile(atPath: executable) else { return nil }
        let process = Process(), pipe = Pipe()
        process.executableURL = URL(filePath: executable)
        process.arguments = ["--getglobalstate"]
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        do { try process.run() } catch { return nil }
        let data = (try? pipe.fileHandleForReading.readToEnd()) ?? Data()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { return nil }
        let text = String(decoding: data, as: UTF8.self)
        return parseFirewallState(text)
    }

    static func parseFirewallState(_ text: String) -> Bool? {
        if text.contains("State = 0") || text.localizedCaseInsensitiveContains("disabled") { return false }
        if text.contains("State = 1") || text.contains("State = 2") || text.localizedCaseInsensitiveContains("enabled") { return true }
        return nil
    }

    /// Entries in `/etc/hosts` other than the standard loopback defaults.
    static func readHostOverrides(at path: String = "/etc/hosts") -> [Protection.HostOverride] {
        guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { return [] }
        return parseHosts(text)
    }

    static func parseHosts(_ text: String) -> [Protection.HostOverride] {
        let defaults: Set<String> = ["localhost", "broadcasthost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"]
        var found: [Protection.HostOverride] = [], seen = Set<String>()
        for line in text.split(whereSeparator: \.isNewline) {
            let clean = line.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
            let parts = clean.split(whereSeparator: \.isWhitespace).map(String.init)
            guard parts.count >= 2 else { continue }
            let address = Alert.tidy(parts[0], 64)
            for rawHost in parts.dropFirst() {
                let host = Alert.tidy(rawHost.lowercased(), 253)
                guard !host.isEmpty, !defaults.contains(host) else { continue }
                let key = "\(host)\t\(address)"
                if seen.insert(key).inserted { found.append(.init(host: host, address: address)) }
            }
        }
        return found.sorted { ($0.host, $0.address) < ($1.host, $1.address) }
    }

    static let networkFSTypes: Set<String> = ["smbfs", "nfs", "afpfs", "webdav", "cifs", "ftp"]

    /// Reads mounted network filesystems straight from the kernel mount table via `getfsstat(MNT_NOWAIT)`.
    /// Never touches `/Volumes`, never blocks on unresponsive shares, and never triggers TCC prompts.
    static func readMountedNetworkVolumes() -> [Protection.MountedVolume] {
        let count = getfsstat(nil, 0, MNT_NOWAIT)
        guard count > 0 else { return [] }
        var entries = Array(repeating: Darwin.statfs(), count: Int(count) + 8)
        let actual = getfsstat(&entries, Int32(entries.count * MemoryLayout<Darwin.statfs>.stride), MNT_NOWAIT)
        guard actual > 0 else { return [] }
        func text<T>(_ tuple: T) -> String {
            withUnsafeBytes(of: tuple) { raw in
                let bytes = raw.prefix { $0 != 0 }
                return String(decoding: bytes, as: UTF8.self)
            }
        }
        let raw = entries.prefix(Int(actual)).map { entry in
            (type: text(entry.f_fstypename), source: text(entry.f_mntfromname), mountPoint: text(entry.f_mntonname))
        }
        return parseMountedVolumes(raw)
    }

    static func parseMountedVolumes(_ raw: [(type: String, source: String, mountPoint: String)]) -> [Protection.MountedVolume] {
        var found: [Protection.MountedVolume] = [], seen = Set<String>()
        for item in raw {
            let type = Alert.tidy(item.type.lowercased(), 32)
            guard networkFSTypes.contains(type) else { continue }
            let source = Alert.tidy(item.source, 240), mountPoint = Alert.tidy(item.mountPoint, 240)
            guard !mountPoint.isEmpty else { continue }
            let key = "\(type)\t\(mountPoint)\t\(source)"
            if seen.insert(key).inserted { found.append(.init(type: type, source: source, mountPoint: mountPoint)) }
        }
        return found.sorted { ($0.mountPoint, $0.source) < ($1.mountPoint, $1.source) }
    }

    /// The flags in `csr.h`. Two of them are only meant for recovery, and never count.
    static func apply(_ flags: UInt32, to p: inout Protection) {
        let disk: UInt32 = 1 << 11, recovery: UInt32 = 1 << 7 | 1 << 8
        p.isDiskSealed = flags & disk == 0
        p.isSystemProtected = flags & ~(disk | recovery) == 0
    }

    static func apply(isSet: (String) -> Bool, to p: inout Protection) {
        p.startup = isSet("smb1") ? .permissive : isSet("smb0") ? .reduced : .full
        p.allowsExtensions = isSet("smb2")
        if isSet("sip1") { p.isDiskSealed = false }
        if isSet("sip2") { p.isKernelLocked = false }
    }

    /// Its name is what it says itself, so where it lies counts too. `/System` cannot be changed.
    static func isFromOthers(_ name: String, _ path: String) -> Bool {
        if name == "__kernel__" { return false }
        if path.hasPrefix("/Library/Apple/") || path.hasPrefix("/System/") { return false }
        return !name.hasPrefix("com.apple.") || ["/Library/", "/Users/", "/private/", "/Applications/"].contains { path.hasPrefix($0) }
    }
}
