import Foundation

/// A program that reads or sends packets straight through the network card, without a connection of its own. It takes administrator rights, and
/// can see what all other programs send and receive.
public struct PacketReader: Sendable, Equatable {
    /// Raw-packet sending activity observed on one network interface via `debug.bpf_stats`.
    public struct RawSend: Sendable, Equatable {
        public let interface: String
        public var count: UInt64
        /// Wall-clock timestamps (seconds since 1970) when `sent` was observed increasing on this interface.
        public var times: [Double]

        public init(interface: String, count: UInt64, times: [Double] = []) {
            self.interface = interface; self.count = count; self.times = times
        }
    }

    public var app: String, process: String, path: String
    public let pid: Int32
    /// Those it listens to now. Empty when it has opened the way in but not chosen any.
    public var interfaces: [String] = []
    /// How many packets it has sent past the ordinary connections. macOS does not attribute destinations to raw BPF writes.
    public var sent: UInt64 = 0
    /// Per-interface raw sending counters and timestamps when `sent` increased.
    public var sends: [String: RawSend] = [:]
    /// When it was first and last seen, in seconds since 1970.
    public var first: Double, last: Double
    public var isOpen = true

    public init(app: String, process: String, path: String, pid: Int32, date: Double) {
        self.app = app; self.process = process; self.path = path; self.pid = pid; first = date; last = date
    }

    /// Records raw packet sending observed on `interface` at wall-clock `date`.
    public mutating func noteSent(_ count: UInt64, on interface: String, at date: Double, increased: Bool) {
        guard !interface.isEmpty else { return }
        var entry = sends[interface] ?? RawSend(interface: interface, count: 0)
        entry.count = max(entry.count, count)
        if increased {
            if let previous = entry.times.last, date - previous < 2 {
                entry.times[entry.times.count - 1] = date
            } else {
                entry.times.append(date)
                if entry.times.count > 120 { entry.times.removeFirst() }
            }
        }
        sends[interface] = entry
    }

    /// Whether this process had an observed BPF `sent` increase on `interface` within `window` seconds of `date`.
    public func sentNear(_ date: Double, on interface: String, within window: Double = 30) -> Bool {
        guard !interface.isEmpty, let entry = sends[interface], entry.count > 0 else { return false }
        return entry.times.contains { abs(date - $0) <= window }
    }

    /// Only an administrator can put something where the helper is.
    public var isMother: Bool { path == SecurityCheck.helper.program }
    public var mark: Seen? { isMother ? nil : Seen(.packets, "", path.isEmpty ? process : path) }
    /// Parts of macOS ask for an address or look for other devices like this. The tools that come with it are for whoever runs them, and so are
    /// shells and interpreters, wherever they lie.
    public func isWorthTelling(_ signature: Signature) -> Bool { signature != .apple || SecurityCheck.kind(of: path) != .other || path.hasPrefix("/usr/sbin/") || path.hasPrefix("/usr/bin/") }
    public var places: String {
        switch interfaces.count { case 0: "none yet"; case 1, 2: interfaces.joined(separator: " and "); default: "\(interfaces[0]) and \(interfaces.count - 1) more" }
    }
}

/// What keeps the innermost part of macOS from being changed. Mother gets all it knows from there, so it cannot tell for sure if someone has
/// already taken it over, but it can tell whether the doors are locked.
public struct Protection: Sendable, Equatable {
    public enum Startup: String, Sendable { case full = "Full Security", reduced = "Reduced Security", permissive = "Permissive Security" }
    public struct Extension: Sendable, Equatable {
        public let name: String, path: String
        public init(name: String, path: String) { self.name = name; self.path = path }
    }
    /// A system extension from another developer, such as a network filter or security agent.
    public struct SystemExtension: Sendable, Equatable {
        public let name: String, team: String, path: String, category: String
        public init(name: String, team: String, path: String, category: String) {
            self.name = name; self.team = team; self.path = path; self.category = category
        }
    }
    /// An entry in `/etc/hosts` other than macOS' own localhost lines.
    public struct HostOverride: Sendable, Equatable {
        public let host: String, address: String
        public init(host: String, address: String) { self.host = host; self.address = address }
        /// Sending a name to a public address is more unusual than local development or blocking to 0.0.0.0.
        public var isPublic: Bool {
            !address.isEmpty && !Flow.isNearby(address) && !address.hasPrefix("127.") && !["::1", "::", "0.0.0.0"].contains(address)
        }
        /// Blocking a name by pointing it to nothing or this Mac.
        public var isSinkhole: Bool { ["0.0.0.0", "::", "127.0.0.1", "::1"].contains(address) }
    }
    /// A network filesystem mounted in the kernel (read passively via getfsstat, without touching /Volumes or triggering TCC).
    public struct MountedVolume: Sendable, Equatable {
        public let type: String, source: String, mountPoint: String
        public init(type: String, source: String, mountPoint: String) {
            self.type = type; self.source = source; self.mountPoint = mountPoint
        }
    }
    /// System Integrity Protection.
    public var isSystemProtected = true
    /// Whether macOS checks that the disk it starts from is as Apple made it.
    public var isDiskSealed = true
    /// Whether the kernel's own code is locked once it has started.
    public var isKernelLocked = true
    /// Nil on a Mac without Apple's own chip, where it cannot be told.
    public var startup: Startup?
    public var allowsExtensions = false
    /// Settings that the kernel was started with, normally none.
    public var arguments = ""
    /// Those in the kernel now that do not come from Apple.
    public var extensions: [Extension] = []
    /// Active system extensions from other developers.
    public var systemExtensions: [SystemExtension] = []
    /// Root or custom certificates added to this Mac's trust store.
    public var trustedCertificates: [String] = []
    /// Whether macOS' own application firewall is turned on. Nil when it could not be read.
    public var isFirewallOn: Bool?
    /// Non-default entries in `/etc/hosts`.
    public var hostOverrides: [HostOverride] = []
    /// Network filesystems currently mounted in the kernel (SMB, NFS, AFP, WebDAV).
    public var networkVolumes: [MountedVolume] = []

    public init() {}

    struct Weakness {
        /// The same from one time to the next.
        let mark: String
        let level: Sign.Level
        let title: String, evidence: String, meaning: String
    }

    var weaknesses: [Weakness] {
        var all: [Weakness] = []
        func add(_ mark: String, _ level: Sign.Level, _ title: String, _ evidence: String, _ meaning: String) {
            all.append(Weakness(mark: mark, level: level, title: title, evidence: evidence, meaning: meaning))
        }
        let restart = "It can only be changed by someone who sits at the Mac and starts it in recovery."
        if !isSystemProtected {
            add("system", .medium, "System Integrity Protection is off", "Off, or partly off", "Programs with all rights can change macOS itself and hide there. Some developers turn it off on purpose. \(restart) Turn it on there with csrutil enable.")
        }
        if !isDiskSealed {
            add("disk", .medium, "macOS does not check its own disk", "The seal is not required", "Changes to macOS are not noticed when the Mac starts. \(restart) Turn it on there with csrutil authenticated-root enable.")
        }
        if !isKernelLocked { add("lock", .medium, "The kernel can be changed while it runs", "Its lock is off", "Only those who develop for the kernel need this. \(restart)") }
        if startup == .permissive {
            add("startup", .medium, "The Mac can start a system that Apple has not signed", Startup.permissive.rawValue, "This is the lowest level, for those who build their own kernel. \(restart) It is called Startup Security Utility.")
        }
        if !arguments.isEmpty {
            // Known words only, as macOS ignores the others unless the protection is lowered.
            add("arguments \(arguments)", isSystemProtected && startup != .permissive ? .low : .medium, "The kernel was started with special settings", String(arguments.prefix(200)), "They can turn protections off. They are also used for finding faults, such as -v, which only shows more text when the Mac starts.")
        }
        for item in extensions {
            add("extension \(item.name) \(item.path)", .medium, "An extension from someone else runs in the kernel", "\(item.name), \(item.path)", "It can see and change everything on the Mac, also what Mother is told. Drivers, disk tools and virtual machines from before 2020 work like this. Remove the app it belongs to if you do not use it.")
        }
        if extensions.isEmpty, allowsExtensions {
            add("allowed", .low, "Extensions from others are allowed in the kernel", "None is loaded. Startup security: \(startup?.rawValue ?? "lowered")", "An app that brings one still needs your yes and a restart. \(restart) Choose Full Security there if you no longer use an app that needs it.")
        }
        for item in systemExtensions {
            let team = item.team.isEmpty ? "" : ", team \(item.team)"
            let place = item.path.isEmpty ? "" : ", \(item.path)"
            add("sysext \(item.name) \(item.team)", .low, "A system extension from someone else is active", "\(item.name) (\(item.category))\(team)\(place)",
                "It runs with system rights and can filter or inspect traffic or programs. Security tools, VPNs and virtual machines work like this. Remove the app it belongs to if you do not recognise it.")
        }
        for cert in trustedCertificates {
            add("cert \(cert)", .low, "A custom certificate is trusted on this Mac", cert,
                "Any site signed with it is trusted without warning, which lets whoever holds its key read encrypted traffic. Local development tools and company networks also install these.")
        }
        if isFirewallOn == false {
            add("firewall", .low, "macOS firewall is off", "Incoming connections are not blocked by macOS",
                "Turn it on under Network, Firewall in System Settings so that programs on this Mac cannot be reached from the network by mistake.")
        }
        // Large ad-blocking hosts files contain thousands of sinkholes; surface real redirects individually and summarise bulk sinkholes.
        let redirects = hostOverrides.filter { !$0.isSinkhole }, sinkholes = hostOverrides.filter(\.isSinkhole)
        for item in redirects.prefix(20) {
            add("host \(item.host) \(item.address)", item.isPublic ? .medium : .low,
                item.isPublic ? "A domain is pointed to a public address in /etc/hosts" : "A name is set in /etc/hosts",
                "\(item.host) -> \(item.address)",
                item.isPublic ? "Lookups for this name skip DNS and go straight to that address. Malware uses this to divert traffic to its own servers." : "Lookups for this name skip DNS. Developers often add local addresses here.")
        }
        if redirects.count > 20 {
            add("host-extra \(redirects.count)", .low, "More custom entries in /etc/hosts", "\(redirects.count) redirects in all",
                "Lookups for these names skip DNS. Check /etc/hosts if you did not add them.")
        }
        if sinkholes.count <= 20 {
            for item in sinkholes {
                add("host \(item.host) \(item.address)", .low, "A name is blocked in /etc/hosts", "\(item.host) -> \(item.address)",
                    "Lookups for this name are sent to \(item.address). Ad blockers and malware both use this to stop apps from reaching a site.")
            }
        } else {
            add("host-sinkholes \(sinkholes.count)", .low, "Many names are blocked in /etc/hosts", "\(sinkholes.count) names pointed to nothing or localhost",
                "Common when using a hosts-based blocker. Check /etc/hosts if you did not set one up.")
        }
        for volume in networkVolumes {
            add("volume \(volume.type) \(volume.mountPoint) \(volume.source)", .low,
                "A network volume is mounted (\(volume.type))",
                "\(volume.mountPoint) from \(volume.source)",
                "Files on this remote share are reachable through the filesystem. Unmount it if you did not connect to it.")
        }
        return all
    }

    public var marks: [(seen: Seen, alert: (Double) -> Alert)] {
        weaknesses.map { w in
            (Seen(.protection, "", w.mark), { Alert(.protection, title: w.title, text: "\(w.evidence). \(w.meaning)", subject: w.title, date: $0) })
        }
    }

    public var signs: [Sign] { weaknesses.map { Sign(level: $0.level, title: $0.title, app: "", path: "", evidence: [$0.evidence], meaning: $0.meaning) } }

    /// For Health.
    public var finding: Finding {
        let all = weaknesses, isGood = all.allSatisfy { $0.level == .low }
        return Finding(title: "Protection", severity: isGood ? .good : .warning, verdict: isGood ? "On" : "Lowered",
                       summary: isGood ? "The kernel is protected from being changed\(all.isEmpty ? "" : ", but it could be stricter")" : "\(all.count) \(all.count == 1 ? "thing makes" : "things make") it easier to change macOS", window: "now",
                       evidence: all.map { .init(app: "", subject: $0.title, detail: $0.evidence, filter: "") })
    }
}

extension Alert {
    public static func packets(_ r: PacketReader, signature: Signature, date: Double) -> Alert {
        Alert(.packets, title: "\(r.app) has direct access to the network card",
              text: "It can read what all programs on this Mac send and receive, apart from what is encrypted, and send packets that do not show up as connections. That takes administrator rights. Signed by: \(signature).\(r.path.isEmpty ? "" : " It is at \(r.path).")",
              app: r.app, subject: r.places, date: date)
    }
}
