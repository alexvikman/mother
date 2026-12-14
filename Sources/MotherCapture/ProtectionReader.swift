import Foundation
import IOKit
import IOKit.kext
import MotherCore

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
        return p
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
