import Foundation

/// Who vouches for a program.
public enum Signature: Sendable, Equatable {
    /// Part of macOS, or made by Apple.
    case apple
    case appStore(String)
    /// A company or person with a Developer ID from Apple. Notarized means that Apple has also scanned the program for
    /// known malware. Without the internet, that can only be told when the proof came with the program.
    case developer(String, notarized: Bool)
    /// A certificate for development, or one that has nothing to do with Apple.
    case other(String)
    /// Signed by nobody in particular, as programs built on the Mac itself or by Homebrew are.
    case adHoc
    case none
    /// Changed after it was signed.
    case broken
    /// The file cannot be read, or is gone.
    case unknown

    public var isTrusted: Bool {
        switch self { case .apple, .appStore, .developer: true; default: false }
    }

    /// For keeping what was found, as the program may be gone the next time.
    public var code: String {
        switch self {
        case .apple: "apple"
        case .appStore(let name): "store:\(name)"
        case .developer(let name, let notarized): (notarized ? "notarized:" : "developer:") + name
        case .other(let name): "other:\(name)"
        case .adHoc: "adhoc"
        case .none: "none"
        case .broken: "broken"
        case .unknown: "unknown"
        }
    }

    public init(code: String) {
        let parts = code.split(separator: ":", maxSplits: 1).map(String.init), name = parts.count > 1 ? parts[1] : ""
        self = switch parts.first {
        case "apple": .apple
        case "store": .appStore(name)
        case "notarized": .developer(name, notarized: true)
        case "developer": .developer(name, notarized: false)
        case "other": .other(name)
        case "adhoc": .adHoc
        case "none": .none
        case "broken": .broken
        default: .unknown
        }
    }

    public var description: String {
        switch self {
        case .apple: "Apple"
        case .appStore(let name): "App Store, \(name)"
        case .developer(let name, let notarized): "\(name), \(notarized ? "notarized by Apple" : "Developer ID, no proof of notarization found")"
        case .other(let name): "\(name), not meant for giving to others"
        case .adHoc: "ad hoc: signed by nobody, as programs built locally or by Homebrew are"
        case .none: "unsigned"
        case .broken: "BROKEN: the file does not match its signature"
        case .unknown: "could not be read"
        }
    }
}

/// What can be found out about a program on disk and the process running it.
public struct ProgramFacts: Sendable, Equatable {
    public var path = ""
    public var signature = Signature.unknown
    /// What the signature says the program is called, such as com.apple.Safari.
    public var identifier = ""
    public var fileExists = true
    /// When the file was last changed, in seconds since 1970.
    public var changed: Double?
    /// Whether only an administrator can change it.
    public var isProtected = true
    public var isRunning = false
    public var startedOn: Double?
    public var user = ""
    /// The file that an interpreter such as Python runs.
    public var script = ""
    /// The program that started it, the one that started that, and so on.
    public var ancestors: [String] = []
    /// Whether macOS keeps other programs out of its memory.
    public var isHardened = true
    /// Signing rights that let other code into the process, such as DYLD environment variables or debugging.
    public var looseEntitlements: [String] = []
    /// Names of environment settings that can load external code into this running process, never their values.
    public var injectedBy: [String] = []
    /// What Homebrew says about it, if that is where it lies.
    public var package: Package?
    public struct Package: Sendable, Equatable {
        /// Empty when it does not say.
        public let about: String, site: String
        public init(about: String, site: String) { self.about = about; self.site = site }
    }

    public init(path: String = "", signature: Signature = .unknown) { self.path = path; self.signature = signature }
}

/// One or more connections from a program to the same place.
public struct Contact: Sendable {
    /// One of them, standing in for the rest.
    public var flow: Flow
    public var count = 1, open = 0
    public var down = 0.0, up = 0.0
    /// When they were opened, in seconds since 1970. Only the latest ones, when there are very many.
    public var times: [Double]
    public var first: Double, last: Double
    /// Whether a name would have been known, had there been one.
    public var couldBeNamed = false
    /// How long the longest has been open, in seconds.
    public var longest = 0.0

    public init(flow: Flow, count: Int, down: Double, up: Double, times: [Double], first: Double, last: Double, couldBeNamed: Bool, longest: Double = 0) {
        self.flow = flow; self.count = count; self.down = down; self.up = up
        self.times = times; self.first = first; self.last = last; self.couldBeNamed = couldBeNamed; self.longest = longest
    }

    /// Puts together what went to the same place.
    public mutating func add(_ other: Contact) {
        count += other.count; open += other.open; down += other.down; up += other.up
        times += other.times
        first = min(first, other.first); last = max(last, other.last)
        couldBeNamed = couldBeNamed && other.couldBeNamed
        longest = max(longest, other.longest)
    }

    public init(_ c: Connection, in tracker: ConnectionTracker) {
        flow = c.flow
        open = c.isOpen ? 1 : 0
        down = c.stats.bytesIn; up = c.stats.bytesOut
        times = [c.openedOn]; first = c.openedOn; last = c.openedOn
        // Names are only known for what was opened while packets were read.
        couldBeNamed = tracker.seesPackets && c.openedOn > tracker.since + 5
        longest = max((c.endedOn ?? tracker.date) - c.openedOn, 0)
    }
}

/// Something that macOS starts by itself, at login or when the Mac starts.
public struct StartupItem: Sendable, Equatable {
    public enum Kind: String, Sendable { case launch, cron, shell }
    public let label: String, file: String, program: String
    /// Additional target or script summary from ProgramArguments, cron or a shell startup file.
    public let arguments: String
    /// Environment variables in a launch item that inject code, such as DYLD_INSERT_LIBRARIES.
    public let injectedBy: [String]
    public let kind: Kind
    /// When the description was last changed, in seconds since 1970.
    public let changed: Double?
    /// Whether it runs with all rights.
    public let isRoot: Bool
    public init(label: String, file: String, program: String, changed: Double? = nil, isRoot: Bool = false, arguments: String = "", injectedBy: [String] = [], kind: Kind = .launch) {
        self.label = label; self.file = file; self.program = program; self.changed = changed; self.isRoot = isRoot
        self.arguments = arguments; self.injectedBy = injectedBy; self.kind = kind
    }

    /// Stable key for tracking new or modified persistence items over time.
    public var mark: String {
        [kind.rawValue, label, file, program, arguments, injectedBy.joined(separator: ",")].joined(separator: "\t")
    }
}

/// Something worth a closer look. It is a reason to ask, not proof of anything.
public struct Sign: Sendable, Equatable {
    public enum Level: Int, Sendable, Comparable {
        case low, medium, high
        public static func < (a: Level, b: Level) -> Bool { a.rawValue < b.rawValue }
        public var name: String { switch self { case .low: "low"; case .medium: "medium"; case .high: "high" } }
    }
    public var level: Level
    public let title: String
    public let app: String, path: String
    public let evidence: [String]
    /// What it would mean if it was bad, and when it is not.
    public let meaning: String
}

/// Looks for what back doors and other unwanted programs tend to have in common.
public struct SecurityCheck {
    public let tracker: ConnectionTracker
    public let listeners: [Listener]
    public let startup: [StartupItem]
    /// From before watching started.
    public let past: [Contact]
    /// Also from before.
    public let pastLookups: [DNSAnswer]
    /// Those that go straight to the network card, and how well the kernel is protected. Nil when it is not known.
    public let readers: [PacketReader], protection: Protection?
    /// By path and process id. The id is 0 for what is not running.
    public let facts: (String, Int32) -> ProgramFacts

    public init(tracker: ConnectionTracker, listeners: [Listener], startup: [StartupItem], past: [Contact] = [], pastLookups: [DNSAnswer] = [], readers: [PacketReader] = [], protection: Protection? = nil, facts: @escaping (String, Int32) -> ProgramFacts) {
        self.tracker = tracker; self.listeners = listeners; self.startup = startup; self.past = past; self.pastLookups = pastLookups; self.readers = readers; self.protection = protection; self.facts = facts
    }

    // MARK: - Kinds of programs

    /// Programs that hand over the keyboard to whoever is at the other end.
    static let shells: Set<String> = ["sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "nc", "ncat", "netcat", "socat", "telnet", "osascript"]
    /// Programs that run what others have written, so that their own signature says nothing.
    static let interpreters: Set<String> = ["python", "perl", "ruby", "php", "node", "deno", "bun", "java", "lua", "tclsh", "expect"]
    /// Programs that only start another one, so that their own signature says nothing about what runs.
    static let starters: Set<String> = ["env", "nohup", "caffeinate", "open", "launchctl", "arch", "sudo", "xargs"]
    /// Where Mother's own helper is. Others can use its name, but only an administrator can put something here.
    static let helper = (label: "local.mother.engine", file: "/Library/LaunchDaemons/local.mother.engine.plist", program: "/Library/PrivilegedHelperTools/local.mother.engine")
    /// Ports that macOS opens for controlling the Mac or reading its files.
    public static let remoteAccess: [UInt16: String] = [22: "Remote Login (SSH)", 5900: "Screen Sharing", 3283: "Remote Management", 445: "File Sharing", 548: "File Sharing (AFP)", 3031: "Remote Apple Events"]
    /// Where tools for taking over computers listen unless told otherwise, and where Tor and IRC are.
    static let oddPorts: Set<UInt16> = [1337, 4444, 4445, 5555, 6660, 6661, 6662, 6663, 6664, 6665, 6666, 6667, 6668, 6669, 6697, 9001, 9030, 9050, 12345, 31337]

    /// How long a connection has to have been open to stand out, in seconds.
    static let long = 12 * 3600.0

    /// `python3.13` is python.
    static func kind(_ process: String) -> String {
        String(process.lowercased().prefix { $0.isLetter })
    }

    /// Package managers, build tools and CLI fetchers where an unexpected new external domain is a strong supply-chain signal.
    static let packageTools: Set<String> = [
        "cargo", "rustup", "npm", "npx", "pnpm", "pn", "pnpx", "yarn", "pip", "uv", "poetry", "pdm",
        "gem", "bundle", "bundler", "composer", "brew", "go", "curl", "wget", "gh", "git-remote-http", "git-remote-https",
        "swift", "pod", "mvn", "gradle",
    ]

    public enum Kind: Sendable { case shell, interpreter, other }
    public static func kind(of path: String) -> Kind {
        let name = kind(path.split(separator: "/").last.map(String.init) ?? path)
        return shells.contains(name) ? .shell : interpreters.contains(name) ? .interpreter : .other
    }

    /// Whether a program runs scripts, installs packages or fetches artifacts on behalf of builds and agents.
    public static func isSupplyChainSensitive(_ path: String) -> Bool {
        guard !path.isEmpty else { return false }
        let base = (path.split(separator: "/").last.map(String.init) ?? path).lowercased()
        let stemmed = kind(base)
        return shells.contains(stemmed) || interpreters.contains(stemmed) || packageTools.contains(base) || packageTools.contains(stemmed)
    }

    /// Why a place is an odd one for a program to run from. Nil when it is not.
    public static func oddPlace(_ path: String) -> String? {
        let parts = path.split(separator: "/")
        for start in ["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/private/var/folders/", "/var/folders/"] where path.hasPrefix(start) {
            return "a folder for temporary files"
        }
        if path.hasPrefix("/Users/Shared/") { return "a folder that every user can write to" }
        if path.hasPrefix("/Users/"), parts.count > 2, ["Downloads", "Public", ".Trash"].contains(parts[2]) { return "the folder \(parts[2])" }
        if let hidden = parts.dropLast().first(where: { $0.hasPrefix(".") }) { return "the hidden folder \(hidden)" }
        if parts.last?.hasPrefix(".") == true { return "a hidden file" }
        return nil
    }

    /// Known DNS-over-HTTPS resolver domains and addresses. Traffic here bypasses macOS' system DNS.
    static let dohHosts: Set<String> = [
        "dns.google", "dns.google.com", "cloudflare-dns.com", "mozilla.cloudflare-dns.com", "one.one.one.one",
        "dns.quad9.net", "dns9.quad9.net", "dns.nextdns.io", "doh.opendns.com", "dns.adguard-dns.com",
        "doh.cleanbrowsing.org", "dns.mullvad.net", "doh.mullvad.net", "dns.controld.com", "dns.alidns.com",
    ]
    static let dohHostSuffixes: [String] = dohHosts.map { "." + $0 }
    static let dohIPs: Set<String> = [
        "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
        "2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe",
    ]
    /// Apps that normally use encrypted DNS of their own, so DoH/DoT from them is routine.
    public static let dohNormalApps: Set<String> = [
        "safari", "google chrome", "firefox", "arc", "brave browser", "microsoft edge", "orion", "vivaldi", "opera", "zen",
        "mdnsresponder", "trustd", "cloudd",
    ]

    /// Whether a flow uses DNS-over-HTTPS (port 443 to a known resolver) or DNS-over-TLS (port 853).
    public static func isEncryptedDNS(_ flow: Flow) -> Bool {
        if flow.port == 853 { return true }
        guard flow.port == 443 else { return false }
        if let rawHost = flow.host {
            let host = rawHost.utf8.contains(where: { $0 >= 65 && $0 <= 90 }) ? rawHost.lowercased() : rawHost
            if dohHosts.contains(host) { return true }
            return dohHostSuffixes.contains { host.hasSuffix($0) }
        }
        let ip = flow.ip.utf8.contains(where: { $0 >= 65 && $0 <= 90 }) ? flow.ip.lowercased() : flow.ip
        return dohIPs.contains(ip)
    }

    /// A detected burst of port probing or local host discovery by one program.
    public struct Scan: Sendable, Equatable {
        public enum Kind: String, Sendable { case ports = "port scan", hosts = "network scan" }
        public let kind: Kind, app: String, path: String, target: String, count: Int
    }

    /// Detects vertical port scanning (>= 15 distinct ports on one host within 60 s) and horizontal local network scanning (>= 12 distinct local IPs within 60 s).
    public static func scans(in connections: [Connection], window: Double = 60) -> [Scan] {
        guard connections.count >= 12 else { return [] }
        var found: [Scan] = []
        let byApp = Dictionary(grouping: connections) { $0.flow.path.isEmpty ? "?" + $0.flow.app : $0.flow.path }
        for group in byApp.values where group.count >= 12 {
            let sorted = group.sorted { $0.openedAt < $1.openedAt }
            let app = sorted[0].flow.app, path = sorted[0].flow.path
            // Vertical: many distinct destination ports to a single IP in a 60 s window (O(N) sliding window).
            var bestPort: (ip: String, count: Int)?
            var byIP: [String: [Connection]] = [:]
            for c in sorted where !c.flow.ip.isEmpty && c.flow.port > 0 {
                byIP[c.flow.ip, default: []].append(c)
            }
            for (ip, list) in byIP where list.count >= 15 {
                var start = 0
                var counts: [UInt16: Int] = [:]
                for end in list.indices {
                    counts[list[end].flow.port, default: 0] += 1
                    while list[end].openedAt - list[start].openedAt > window {
                        let old = list[start].flow.port
                        if let n = counts[old] { counts[old] = n > 1 ? n - 1 : nil }
                        start += 1
                    }
                    if counts.count >= 15, counts.count > (bestPort?.count ?? 0) {
                        bestPort = (ip, counts.count)
                    }
                }
            }
            if let bestPort { found.append(Scan(kind: .ports, app: app, path: path, target: bestPort.ip, count: bestPort.count)) }
            // Horizontal: many distinct local/nearby IPs contacted within 60 s (O(N) sliding window).
            let local = sorted.filter { !$0.flow.ip.isEmpty && $0.flow.port != 5353 && $0.flow.port != 1900 && $0.flow.isNearby }
            var bestHost = 0
            if local.count >= 12 {
                var start = 0
                var counts: [String: Int] = [:]
                for end in local.indices {
                    counts[local[end].flow.ip, default: 0] += 1
                    while local[end].openedAt - local[start].openedAt > window {
                        let old = local[start].flow.ip
                        if let n = counts[old] { counts[old] = n > 1 ? n - 1 : nil }
                        start += 1
                    }
                    if counts.count > bestHost { bestHost = counts.count }
                }
            }
            if bestHost >= 12 { found.append(Scan(kind: .hosts, app: app, path: path, target: "local network", count: bestHost)) }
        }
        return found.sorted { ($1.count, $0.app) < ($0.count, $1.app) }
    }

    /// How often something happens, when it happens with clockwork regularity or steady jittered beaconing. Seconds.
    public static func interval(of times: [Double]) -> (seconds: Double, count: Int)? {
        beacon(of: times).map { ($0.seconds, $0.count) }
    }

    /// Detects both strict clockwork intervals (>= 6 contacts within ±15%) and jittered beacons (>= 8 contacts with <= 35% jitter).
    public static func beacon(of times: [Double]) -> (seconds: Double, count: Int, isJittered: Bool)? {
        // Apps often open several connections at once. That is one contact.
        var contacts: [Double] = []
        for time in times.sorted() where time - (contacts.last ?? -.infinity) > 2 { contacts.append(time) }
        guard contacts.count >= 6 else { return nil }
        let gaps = zip(contacts.dropFirst(), contacts).map { $0 - $1 }, middle = gaps.sorted()[gaps.count / 2]
        let close = gaps.filter { abs($0 - middle) <= max(middle * 0.15, 1) }.count
        if middle >= 5 && Double(close) >= Double(gaps.count) * 0.8 { return (middle, contacts.count, false) }
        // Jitter-tolerant check: C2 frameworks commonly add 20–40% random jitter around a base interval.
        guard contacts.count >= 8, middle >= 10 else { return nil }
        let mean = gaps.reduce(0, +) / Double(gaps.count)
        guard mean >= 10 else { return nil }
        let variance = gaps.reduce(0) { $0 + ($1 - mean) * ($1 - mean) } / Double(gaps.count)
        let cv = variance.squareRoot() / mean
        let bounded = gaps.filter { $0 >= middle * 0.5 && $0 <= middle * 1.5 }.count
        return cv <= 0.35 && Double(bounded) >= Double(gaps.count) * 0.8 ? (middle, contacts.count, true) : nil
    }

    /// The App Store only lets Apple use Apple's names.
    private static func isUnlikeApple(_ signature: Signature) -> Bool {
        switch signature { case .apple, .appStore, .unknown, .broken: false; default: true }
    }

    static let unvouched = "Nobody vouches for this program, and it uses the internet"
    private static func homebrew(_ path: String) -> Bool { ["/opt/homebrew/", "/usr/local/", "/opt/local/"].contains { path.hasPrefix($0) } }

    // MARK: - The check

    private struct Program {
        let app: String, process: String
        var path: String
        var latest = -Double.infinity
        var pids: Set<Int32> = []
        var contacts: [Contact] = []
        var listeners: [Listener] = []
        /// Reached out of the local network.
        var outside: [Contact] { contacts.filter { !$0.flow.ip.isEmpty && !$0.flow.isNearby } }
        /// Has sent something, but macOS does not say where. Asking who is on the local network is left out.
        var unknown: [Contact] { contacts.filter { $0.flow.ip.isEmpty && $0.flow.transport == .udp && $0.up > 0 && ![5353, 1900, 137, 138].contains($0.flow.localPort) } }
    }

    /// The most serious first. With `only`, what is about that program and nothing else.
    public func run(only: (path: String, process: String)? = nil) -> [Sign] {
        var programs: [String: Program] = [:]
        // Normalise versioned paths (such as Homebrew Cellar or self-updating tools) so old versions do not create duplicate signs.
        func key(_ path: String, _ process: String) -> String { path.isEmpty ? "?" + process : KnownPrograms.place(path) }
        let wanted = only.map { key($0.path, $0.process) }
        for c in tracker.watched.map({ Contact($0, in: tracker) }) + past {
            let f = c.flow, k = key(f.path, f.process)
            guard wanted == nil || wanted == k else { continue }
            if programs[k] == nil {
                programs[k] = Program(app: f.app, process: f.process, path: f.path, latest: c.last)
            } else if c.last > programs[k]!.latest, !f.path.isEmpty {
                programs[k]!.path = f.path
                programs[k]!.latest = c.last
            }
            programs[k]!.contacts.append(c)
            programs[k]!.pids.insert(f.pid)
        }
        for l in listeners where wanted == nil || wanted == key(l.path, l.process) {
            let k = key(l.path, l.process)
            if programs[k] == nil {
                programs[k] = Program(app: l.app, process: l.process, path: l.path, latest: .infinity)
            } else if !l.path.isEmpty {
                programs[k]!.path = l.path
                programs[k]!.latest = .infinity
            }
            programs[k]!.listeners.append(l)
            programs[k]!.pids.insert(l.pid)
        }
        var signs: [Sign] = []
        for program in programs.values { signs += look(at: program) }
        signs += startup.filter { wanted == nil || key($0.program, "") == wanted }.compactMap { item in look(at: item, isOnline: programs[key(item.program, "")]?.outside.isEmpty == false) }
        // Run many times, it is still the same program.
        for group in Dictionary(grouping: readers.filter { !$0.isMother && (wanted == nil || wanted == key($0.path, $0.process)) }, by: { key($0.path, $0.process) }).values { signs.append(look(at: group)) }
        guard wanted == nil else { return signs.sorted { ($1.level, $0.title) < ($0.level, $1.title) } }
        signs += lookups() + (protection?.signs ?? [])
        for conflict in Dictionary(tracker.conflicts.map { ($0.conflict.ip, $0.conflict) }, uniquingKeysWith: { $1 }).values {
            signs.append(Sign(level: .medium, title: "Two devices use the same address on the local network", app: "", path: "", evidence: ["\(conflict.ip): \(conflict.devices.joined(separator: " and "))"],
                              meaning: "Someone who wants to listen in pretends to be the router like this. A wrong setting in the network, or a device that answers for one that sleeps, looks the same. Compare with the router's address."))
        }
        let nonMotherReaders = readers.filter { !$0.isMother }
        for entry in Dictionary(tracker.icmpActivity.map { ("\($0.item.interface)\t\($0.item.ip)", $0) }, uniquingKeysWith: { a, b in b.item.bytes > a.item.bytes ? b : a }).values {
            let item = entry.item
            let level: Sign.Level = item.maxPayload > 256 || item.bytes >= 16_384 ? .high : .medium
            let via = item.interface.isEmpty ? "" : " on \(item.interface)"
            var evidence = ["\(item.ip)\(via): \(item.packets) packets, \(Self.megabytes(Double(item.bytes))), largest payload \(item.maxPayload) bytes"]
            evidence += correlatedReaders(for: item.interface, at: entry.date, in: nonMotherReaders)
            signs.append(Sign(level: level, title: "Unusual amount of data carried in ICMP (ping)", app: "", path: "",
                              evidence: evidence,
                              meaning: "Normal ping packets carry 56 bytes. Large or sustained ICMP payloads are used to smuggle data past firewalls without opening TCP or UDP connections."))
        }
        for entry in Dictionary(tracker.rawProtocols.map { ("\($0.item.interface)\t\($0.item.ip)\t\($0.item.proto)", $0) }, uniquingKeysWith: { a, b in b.item.bytes > a.item.bytes ? b : a }).values {
            let item = entry.item
            let via = item.interface.isEmpty ? "" : " on \(item.interface)"
            var evidence = ["\(item.ip)\(via): \(item.name), \(item.packets) packets, \(Self.megabytes(Double(item.bytes)))"]
            evidence += correlatedReaders(for: item.interface, at: entry.date, in: nonMotherReaders)
            signs.append(Sign(level: .medium, title: "Traffic using an unusual IP protocol (\(item.name))", app: "", path: "",
                              evidence: evidence,
                              meaning: "Ordinary apps use TCP and UDP. Raw IP protocols such as GRE or IP-in-IP are used for tunnels and can bypass normal socket monitoring."))
        }
        for entry in Dictionary(tracker.l2Activity.map { ("\($0.item.interface)\t\($0.item.etherType)\t\($0.item.destination)", $0) }, uniquingKeysWith: { a, b in b.item.bytes > a.item.bytes ? b : a }).values {
            let item = entry.item
            let via = item.interface.isEmpty ? "" : " on \(item.interface)"
            var evidence = ["\(item.name) to \(item.destination)\(via): \(item.packets) packets, \(Self.megabytes(Double(item.bytes)))"]
            evidence += correlatedReaders(for: item.interface, at: entry.date, in: nonMotherReaders)
            signs.append(Sign(level: .medium, title: "Traffic using an unusual link-layer protocol (\(item.name))", app: "", path: "",
                              evidence: evidence,
                              meaning: "Ordinary network traffic uses IPv4, IPv6 and ARP. Non-standard Ethernet EtherTypes are used by hardware utilities and raw packet tools, and can carry covert traffic without IP sockets."))
        }
        for scan in Self.scans(in: tracker.watched) {
            let f = facts(scan.path, 0), kind = Self.kind(scan.app)
            let level: Sign.Level = !f.signature.isTrusted || Self.shells.contains(kind) ? .high : f.signature == .apple ? .low : .medium
            let title = scan.kind == .ports ? "Probed many ports on one address" : "Probed many devices on the local network"
            let detail = scan.kind == .ports ? "\(scan.count) distinct ports on \(scan.target) within a minute" : "\(scan.count) distinct local addresses within a minute"
            signs.append(Sign(level: level, title: title, app: scan.app, path: scan.path, evidence: [detail, "Signature: \(f.signature.description)"],
                              meaning: "Malware and compromised tools scan the network to find open services on nearby devices. Network scanners and discovery tools also do this."))
        }
        return signs.sorted { ($1.level, $0.app, $0.title) < ($0.level, $1.app, $1.title) }
    }

    private func look(at p: Program) -> [Sign] {
        var signs: [Sign] = []
        func add(_ level: Sign.Level, _ title: String, _ evidence: [String], _ meaning: String) {
            signs.append(Sign(level: level, title: title, app: p.app, path: p.path, evidence: evidence, meaning: meaning))
        }
        // Programs that run often have had many numbers. Only the latest can be running still.
        let all = p.pids.sorted().suffix(200).map { facts(p.path, $0) }, f = all.first { $0.isRunning } ?? all.first ?? ProgramFacts()
        let outside = p.outside, kind = Self.kind(p.process), isTrusted = f.signature.isTrusted
        let isShell = Self.shells.contains(kind), isInterpreter = Self.interpreters.contains(kind)
        let places = Self.summary(outside)
        let origin = f.ancestors.isEmpty ? [] : ["Started by \(f.ancestors.joined(separator: " < "))"]
        let script = f.script.isEmpty ? [] : ["Runs \(f.script)"]

        // The file itself
        if f.signature == .broken {
            add(.high, "Program changed after it was signed", places + origin, "Malware that has got into another program looks like this. An update that is half done, or a program that someone has altered on purpose, does too.")
        }
        let injected = Array(Set(all.flatMap(\.injectedBy))).sorted()
        if !injected.isEmpty, !outside.isEmpty || !p.listeners.isEmpty {
            add(.high, "Program was started with settings that can load other code",
                ["Settings: \(injected.joined(separator: ", "))", "Signature: \(f.signature.description)"] + places + origin,
                "Another program can inject code into a trusted app like this so that its traffic appears to come from the app. Developers also use these settings when debugging.")
        } else if isTrusted, !outside.isEmpty, !f.looseEntitlements.isEmpty {
            add(.low, "Trusted app allows other code to be loaded into it",
                ["Entitlements: \(f.looseEntitlements.joined(separator: ", "))", "Signature: \(f.signature.description)"] + places + origin,
                "These entitlements weaken the hardened runtime and make it easier for another program to inject code into this app. Some developer tools and plugins need them.")
        }
        if f.identifier.hasPrefix("com.apple."), Self.isUnlikeApple(f.signature) {
            add(.high, "Claims to be made by Apple, but is not signed by Apple", ["Calls itself \(f.identifier)", "Signature: \(f.signature.description)"] + places + origin, "Malware often borrows Apple's names. There is seldom an innocent reason.")
        }
        if !p.path.isEmpty, !f.fileExists, f.isRunning {
            add(outside.isEmpty ? .low : .medium, "Runs, but its file is gone", places + origin, "Malware deletes itself to leave no traces. Far more often the app has been updated while it was running, and is fine after a restart.")
        }
        if let place = Self.oddPlace(p.path), !outside.isEmpty || !p.listeners.isEmpty, !isTrusted {
            add(.medium, "Runs from \(place)", ["Signature: \(f.signature.description)"] + places + origin, "Unwanted programs often live here, as no password is needed to put them there. Developer tools do too.")
        } else if !outside.isEmpty, [.adHoc, .none].contains(f.signature) || { if case .other = f.signature { true } else { false } }() {
            add(Self.homebrew(p.path) ? .low : .medium, Self.unvouched, ["Signature: \(f.signature.description)"] + places + origin,
                "Most malware for Mac is unsigned or signed ad hoc. So is what you build yourself or install with Homebrew.")
        } else if !outside.isEmpty, f.signature == .unknown {
            let total = outside.reduce(0.0) { $0 + $1.up + $1.down }, count = outside.reduce(0) { $0 + $1.count }
            add(total >= 100_000 || count >= 10 ? .medium : .low, "Used the internet, but its file could not be checked",
                ["Signature: \(f.signature.description)"] + places + origin,
                "The program ended before Mother could read its file, or only an administrator can read it. Short-lived system helpers and malware that closes or deletes itself quickly look the same.")
        }

        // Who it talks to
        if isShell, !outside.isEmpty {
            add(.high, "A shell or network tool has its own connection to the internet", places + script + origin, "This is how a reverse shell looks: someone else types the commands. Someone may also be using the tool in Terminal.")
        } else if isInterpreter, !outside.isEmpty {
            add(.low, "A script uses the internet", places + script + origin, "The signature is that of the interpreter and says nothing about the script. Check which script it is.")
        }
        let odd = outside.filter { $0.flow.transport == .tcp && Self.oddPorts.contains($0.flow.port) }
        if !odd.isEmpty {
            add(isTrusted ? .low : .high, "Connects to a port that is common for remote control", Self.summary(odd) + origin, "Tools for taking over computers, Tor and IRC use these ports. So do some games and development servers.")
        }
        let unknown = p.unknown, sent = unknown.reduce(0) { $0 + $1.up }
        if !unknown.isEmpty, !isTrusted || isShell || isInterpreter {
            add(isShell || sent > 1_000_000 && !Self.homebrew(p.path) ? .medium : .low, "Sends to someone, but not known to whom",
                ["\(Self.megabytes(sent)) sent over UDP from port \(Set(unknown.map(\.flow.localPort)).sorted().prefix(6).map(String.init).joined(separator: ", "))"] + script + origin,
                "macOS does not say who is at the other end of an open UDP port, and a program can keep out of sight that way. It may also be on the local network only. Games, calls, VPNs and file sharing work like this.")
        }
        // A program chooses itself which name it says that it wants. One that nobody vouches for is therefore also judged by address.
        let sameAddress = isTrusted ? [:] : Dictionary(grouping: outside, by: \.flow.ip).filter { Set($0.value.map(\.flow.destination)).count > 1 }
            .reduce(into: [:]) { $0["\($1.key), under \(Set($1.value.map(\.flow.destination)).count) names"] = $1.value }
        let destinations = Dictionary(grouping: outside, by: \.flow.destination).merging(sameAddress) { $1 }
        for (place, contacts) in destinations where f.signature != .apple {
            guard let rhythm = Self.beacon(of: contacts.flatMap(\.times)) else { continue }
            let how = rhythm.isJittered ? "about every \(Self.duration(rhythm.seconds)) (with jitter)" : "every \(Self.duration(rhythm.seconds))"
            add(isTrusted ? .low : .medium, "Calls the same place at a steady interval", ["\(place): \(rhythm.count) times, \(how)"] + origin,
                "Back doors call home on a schedule to ask for orders, often with slight random delays. So do update checks, monitoring and apps that fetch news.")
        }
        // DNS-over-HTTPS / DNS-over-TLS bypasses macOS' DNS so Mother cannot see the lookups.
        let doh = outside.filter { Self.isEncryptedDNS($0.flow) }
        let isNormalDoH = isTrusted && (Self.dohNormalApps.contains(p.app.lowercased()) || Self.dohNormalApps.contains(p.process.lowercased()))
        if !doh.isEmpty, !isNormalDoH {
            add(!isTrusted || isShell ? .high : .medium, "Bypasses system DNS with encrypted DNS", Self.summary(doh) + script + origin,
                "This app talks directly to an encrypted DNS server instead of using macOS DNS, which hides what names it looks up from Mother and from DNS filters. Privacy apps and some VPNs also do this.")
        }
        // TLS SNI did not match the domain DNS returned for the address.
        let mismatched = outside.filter(\.flow.isHostMismatch)
        if !mismatched.isEmpty {
            add(isTrusted ? .low : .medium, "Asked for a different name than DNS gave for this address", Self.summary(mismatched) + origin,
                "Domain fronting and spoofed server names look like this. Content networks that host many unrelated sites on one address can also trigger it.")
        }
        // Multiple unrelated TLS stacks (cipher/extension hashes) inside one non-browser process.
        let tlsStacks = Set(outside.compactMap(\.flow.ja4).compactMap { fp -> String? in
            let parts = fp.split(separator: "_")
            return parts.count == 3 && fp.hasPrefix("t") ? "\(parts[1])_\(parts[2])" : nil
        })
        if tlsStacks.count >= 3, !Self.dohNormalApps.contains(p.app.lowercased()) {
            add(isTrusted ? .low : .medium, "Uses several different TLS fingerprints",
                ["\(tlsStacks.count) distinct JA4 cipher/extension profiles: \(tlsStacks.sorted().prefix(4).joined(separator: ", "))"] + origin,
                "One program normally uses a single TLS library. Different fingerprints from the same binary can mean injected code or bundled tools.")
        }
        let nameless = outside.filter { $0.flow.host == nil && $0.flow.opener != .there && $0.flow.transport == .tcp && $0.couldBeNamed && $0.down > 0 }
        if !isTrusted, !nameless.isEmpty {
            add(.medium, "Connects to bare addresses, without a name", Self.summary(nameless) + origin, "Ordinary services have names. Malware often skips them, but so do file sharing, VPNs and some developer tools.")
        }
        for (place, contacts) in destinations {
            let up = contacts.reduce(0) { $0 + $1.up }, down = contacts.reduce(0) { $0 + $1.down }
            guard up > 50_000_000, up > down * 5 else { continue }
            add(isTrusted ? .low : .medium, "Has sent far more than it has received", ["\(place): \(Self.megabytes(up)) sent, \(Self.megabytes(down)) received"] + origin,
                "Stolen files leave this way. So do backups, synced folders, video calls and uploads you have made yourself.")
        }

        for (listed, meaning) in [
            (Listed.malware, "The name is on a public list of sites that spread malware or control computers that have it. Such lists are sometimes wrong, and some name a site that was broken into and has been put right since. Find out which program it was and what it fetched."),
            (.phishing, "The name is on a public list of sites that trick people out of passwords. Such lists are sometimes wrong, and a link in a mail is enough to end up there. What matters is whether something was typed in or downloaded."),
        ] {
            let found = outside.filter { $0.flow.listed == listed }
            if !found.isEmpty { add(isTrusted ? .medium : .high, "Has contacted a site that is known for \(listed.what)", Self.summary(found) + origin, meaning) }
        }
        // Others are kept open by design, as by apps for messages.
        let lasting = outside.filter { $0.flow.transport == .tcp && $0.longest >= Self.long }
        if !lasting.isEmpty, !isTrusted || isShell || isInterpreter {
            add(isShell ? .high : .medium, "Keeps a connection open for a long time", ["The longest for \(Int((lasting.map(\.longest).max() ?? 0) / 3600)) hours"] + Self.summary(lasting) + script + origin,
                "Someone who controls a computer wants to stay connected. So do tools for developers, VPNs and apps for messages.")
        }
        // Lookups are tiny. macOS makes them for the apps, so one that makes its own and sends a lot is after something else.
        let chatty = outside.filter { $0.flow.port == 53 }, asked = chatty.reduce(0) { $0 + $1.up }
        if asked > 1_000_000, f.signature != .apple {
            add(.medium, "Sends a lot over DNS", ["\(Self.megabytes(asked)) sent to port 53"] + Self.summary(chatty) + origin, "DNS is let through nearly everywhere, so data can be smuggled out in it. DNS servers, ad blockers and some VPNs also send a lot.")
        }

        // Who can reach it
        let open = p.listeners.filter { $0.reach != .thisMac }, ports = Set(open.filter { $0.transport == .tcp }.map(\.port))
        let visitors = outside.filter { $0.flow.transport == .tcp && ($0.flow.opener.map { $0 == .there } ?? ports.contains($0.flow.localPort)) && $0.down > 0 }
        if !visitors.isEmpty {
            add(.high, "Someone on the internet has connected to this Mac", visitors.prefix(8).map { "\($0.flow.remoteAddress) \($0.flow.country) to port \($0.flow.localPort)" } + origin,
                "This is only right if you run a server that others are meant to reach.")
        }
        func incomingSummary(to listeningPorts: Set<UInt16>) -> String {
            let incoming = p.contacts.filter { c in
                c.flow.transport == .tcp && listeningPorts.contains(c.flow.localPort)
                    && (c.flow.opener.map { $0 == .there } ?? (c.down > 0))
            }
            let total = incoming.reduce(0) { $0 + $1.count }
            guard total > 0 else { return "No incoming TCP connections seen" }
            let fromInternet = incoming.filter { !$0.flow.ip.isEmpty && !$0.flow.isNearby }.reduce(0) { $0 + $1.count }
            let fromLocal = incoming.filter { !$0.flow.ip.isEmpty && $0.flow.isNearby }.reduce(0) { $0 + $1.count }
            let parts = [
                fromInternet > 0 ? "\(fromInternet) from the internet" : nil,
                fromLocal > 0 ? "\(fromLocal) from the local network" : nil,
            ].compactMap { $0 }
            return "Incoming TCP connections seen: \(parts.isEmpty ? "\(total)" : parts.joined(separator: ", "))"
        }
        let remoteOpen = open.filter { $0.transport == .tcp && Self.remoteAccess[$0.port] != nil }
        let remote = Array(Set(remoteOpen.compactMap { l in Self.remoteAccess[l.port].map { "\($0), port \(l.port)" } })).sorted()
        if f.signature == .apple, !remote.isEmpty {
            add(.low, "Remote access is turned on", remote + [incomingSummary(to: Set(remoteOpen.map(\.port)))],
                "Others can sign in to or read from this Mac with the right password. Turn it off under General, Sharing in System Settings if you do not use it.")
        }
        if !ports.isEmpty, f.signature != .apple || isShell || isInterpreter {
            add(isShell ? .high : isTrusted || Self.homebrew(p.path) ? .low : .medium, "Others on the network can connect to this program",
                ["Open ports: \(ports.sorted().prefix(12).map(String.init).joined(separator: ", "))", incomingSummary(to: ports)] + script + origin,
                "A back door can wait for its owner like this. So do development servers, file sharing and apps that talk to your phone.")
        }
        return signs
    }

    /// One program that goes straight to the network card, each time it has done so.
    private func look(at group: [PacketReader]) -> Sign {
        let r = group.last { $0.isOpen } ?? group[0], f = facts(r.path, r.isOpen ? r.pid : 0), kind = Self.kind(r.process), sent = group.reduce(0) { $0 + $1.sent }
        let isKnown = f.signature.isTrusted && !Self.shells.contains(kind) && !Self.interpreters.contains(kind) && !r.path.isEmpty
        var evidence = [r.isOpen ? "Listens on \(r.places)" : "Has stopped", "Signature: \(f.signature.description)"]
        let correlated = correlatedWireActivity(for: group)
        if sent > 0 {
            let byInterface = group.reduce(into: [String: UInt64]()) { map, item in
                for (iface, s) in item.sends where s.count > 0 { map[iface, default: 0] += s.count }
            }
            let whereSent = byInterface.isEmpty ? "" : " on \(byInterface.keys.sorted().joined(separator: ", "))"
            if correlated.isEmpty {
                evidence.append("Has sent \(sent) raw \(sent == 1 ? "packet" : "packets")\(whereSent) outside normal sockets (macOS does not expose destinations for raw BPF writes; no wire anomaly correlated on the same interface)")
            } else {
                evidence.append("Has sent \(sent) raw \(sent == 1 ? "packet" : "packets")\(whereSent) outside normal sockets (macOS does not attribute raw BPF writes to a PID)")
                evidence += correlated
            }
        }
        if r.path.isEmpty { evidence.append("The program that opened it is gone, but something still uses it") }
        if !f.script.isEmpty { evidence.append("Runs \(f.script)") }
        if !f.ancestors.isEmpty { evidence.append("Started by \(f.ancestors.joined(separator: " < "))") }
        return Sign(level: isKnown ? .low : sent > 0 && !Self.homebrew(r.path) ? .high : .medium, title: "Goes straight to the network card", app: r.app, path: r.path, evidence: evidence,
                    meaning: "It can read what all programs send and receive, apart from what is encrypted, and send raw packets without opening a socket. It takes administrator rights. Tools for examining networks, some VPNs, virtual machines and parts of macOS do this.")
    }

    /// Time window (seconds) for correlating BPF raw sends with contemporary wire anomalies on the same interface.
    public static let rawCorrelationWindow = 30.0

    /// Contemporary wire anomalies on the same interface and time window as a process's increasing BPF `sent` counter.
    /// Always labelled as correlated (not proven kernel PID attribution).
    public func correlatedWireActivity(for group: [PacketReader]) -> [String] {
        func matches(_ interface: String, _ date: Double) -> Bool {
            guard !interface.isEmpty else { return false }
            return group.contains { $0.sentNear(date, on: interface, within: Self.rawCorrelationWindow) }
        }
        var lines: [String] = []
        var seen = Set<String>()
        func add(_ key: String, _ line: String) {
            if seen.insert(key).inserted, lines.count < 8 { lines.append(line) }
        }
        for entry in tracker.rawProtocols where matches(entry.item.interface, entry.date) {
            let item = entry.item
            add("raw:\(item.interface):\(item.ip):\(item.proto)",
                "Correlated (same interface \(item.interface) and time window, not kernel-attributed PID): unusual IP protocol \(item.name) to \(item.ip) (\(item.packets) packets)")
        }
        for entry in tracker.icmpActivity where matches(entry.item.interface, entry.date) {
            let item = entry.item
            add("icmp:\(item.interface):\(item.ip)",
                "Correlated (same interface \(item.interface) and time window, not kernel-attributed PID): unusual ICMP traffic with \(item.ip) (\(item.packets) packets, max \(item.maxPayload) B)")
        }
        for entry in tracker.l2Activity where matches(entry.item.interface, entry.date) {
            let item = entry.item
            add("l2:\(item.interface):\(item.etherType):\(item.destination)",
                "Correlated (same interface \(item.interface) and time window, not kernel-attributed PID): unusual L2 \(item.name) to \(item.destination) (\(item.packets) packets)")
        }
        for entry in tracker.unmatchedPackets where matches(entry.item.interface, entry.date) {
            let item = entry.item
            add("unmatched:\(item.interface):\(item.transport.rawValue):\(item.remoteIP):\(item.remotePort)",
                "Correlated (same interface \(item.interface) and time window, not kernel-attributed PID): outgoing \(item.transport.rawValue) to \(item.remoteIP):\(item.remotePort) with no matching socket")
        }
        return lines
    }

    private func correlatedReaders(for interface: String, at date: Double, in readers: [PacketReader]) -> [String] {
        guard !interface.isEmpty else { return [] }
        let matching = readers.filter { $0.sentNear(date, on: interface, within: Self.rawCorrelationWindow) }
        var seen = Set<String>()
        return matching.compactMap { r in
            let key = "\(r.app)\t\(r.pid)"
            guard seen.insert(key).inserted else { return nil }
            return "Correlated (same interface \(interface) and time window, not kernel-attributed PID): \(r.app) (PID \(r.pid)) sent raw packets on \(interface)"
        }
    }

    private func look(at item: StartupItem, isOnline: Bool) -> Sign? {
        if item.kind == .cron {
            return Sign(level: .medium, title: "Scheduled task runs through cron", app: item.label, path: item.program,
                        evidence: ["Described in \(item.file)", item.arguments.isEmpty ? item.program : item.arguments],
                        meaning: "Cron jobs survive restarts and run in the background without showing up in LaunchAgents. Check that you added it yourself.")
        }
        if item.kind == .shell {
            return Sign(level: .medium, title: "Shell startup file runs a command that stands out", app: item.label, path: item.file,
                        evidence: ["In \(item.file)", item.arguments],
                        meaning: "Commands placed in shell startup files run whenever a terminal opens. Malware uses this to stay on the Mac or fetch code quietly.")
        }
        let f = facts(item.program, 0)
        guard !item.program.isEmpty else { return nil }
        var evidence = ["Described in \(item.file)", "Signature: \(f.signature.description)"]
        if !item.arguments.isEmpty { evidence.append("Runs \(item.arguments)") }
        if !item.injectedBy.isEmpty { evidence.append("Sets \(item.injectedBy.joined(separator: ", "))") }
        if isOnline { evidence.append("It also uses the internet") }
        let name = item.program.split(separator: "/").last.map(String.init) ?? item.program, kind = Self.kind(name)
        func sign(_ level: Sign.Level, _ title: String, _ meaning: String) -> Sign {
            Sign(level: level, title: title, app: item.label, path: item.program, evidence: evidence, meaning: meaning)
        }
        if !item.injectedBy.isEmpty {
            return sign(.high, "Starts by itself with settings that inject code", "Setting DYLD or runtime injection variables in a launch item lets code load into another program on every start.")
        }
        if item.label == Self.helper.label, item.file == Self.helper.file, item.program == Self.helper.program, f.isProtected {
            return sign(.low, "Mother's own helper", "It reads names for Mother, and is there because you let Mother install it.")
        }
        if item.isRoot, f.fileExists, !f.isProtected {
            return sign(.high, "Runs with all rights, but can be changed without a password", "Any program you run could replace it, and would then control the whole Mac after the next restart. It need not have happened, but should be mended: the program belongs in a folder that only an administrator can write to.")
        }
        if item.label.hasPrefix("com.apple."), Self.isUnlikeApple(f.signature) {
            return sign(.high, "Starts by itself under an Apple name, but is not Apple's", "Apple's own are kept elsewhere, in /System. Malware uses such names to be overlooked.")
        }
        if !f.fileExists { return sign(.low, "Set to start by itself, but the program is gone", "Usually left behind by an app that has been removed.") }
        if Self.starters.contains(kind) {
            return sign(.medium, "Starts by itself through another program", "\(name) only starts something else, and its signature says nothing about that. Read the description to see what it is.")
        }
        if Self.shells.contains(kind) || Self.interpreters.contains(kind) {
            return sign(.medium, "A script starts by itself", "A common way for malware to survive a restart, and for tools to run in the background. Read the description to see which script it is.")
        }
        if f.signature.isTrusted { return nil }
        if f.signature == .unknown { return sign(.low, "Starts by itself, and could not be checked", "The file can only be read by an administrator.") }
        let isOdd = Self.oddPlace(item.program) != nil
        return sign(f.signature == .broken || isOdd && isOnline ? .high : Self.homebrew(item.program) ? .low : .medium, "Starts by itself, and nobody vouches for it",
                    "Malware arranges to be started again after a restart. Homebrew services and programs of your own look the same.")
    }

    /// Signs in what has been looked up. Who asked is not known.
    private func lookups() -> [Sign] {
        var signs: [Sign] = []
        let missing = Set(tracker.answers.filter { $0.outcome == .notFound }.map(\.host)), random = missing.filter { Self.looksRandom($0) }
        if random.count >= 10 {
            signs.append(Sign(level: .medium, title: "Many names that look random and do not exist", app: "", path: "", evidence: ["\(random.count) names, such as \(random.sorted().prefix(5).joined(separator: ", "))"],
                              meaning: "Some malware tries made-up names until one answers. Chromium browsers also look up a few random names when they start."))
        }
        let tunnels = DNSTunnel.find(in: pastLookups + tracker.answers).prefix(10)
        for (domain, hosts) in Dictionary(grouping: Set(tracker.answers.map(\.host)), by: TargetResolver.baseDomain) where !tunnels.contains(where: { $0.domain == domain }) {
            let long = hosts.filter { $0.count - domain.count > 40 }
            guard long.count >= 20 else { continue }
            signs.append(Sign(level: .medium, title: "Many long names under one domain", app: "", path: "", evidence: ["\(long.count) different names under \(domain)"],
                              meaning: "Data can be smuggled out inside lookups. Security products and some content networks also use long names."))
        }
        for tunnel in tunnels {
            signs.append(Sign(level: tunnel.kinds.isEmpty ? .medium : .high, title: "Data may be hidden in DNS lookups", app: "", path: "",
                              evidence: ["\(tunnel.names) different names under \(tunnel.domain), holding \(Self.megabytes(Double(tunnel.letters)))", "Such as \(tunnel.example)"]
                                + (tunnel.kinds.isEmpty ? [] : ["Asks for \(tunnel.kinds.joined(separator: ", ")), which can bring a lot back"]),
                              meaning: "Names that are long, made up and never the same carry data past firewalls, in both directions. Security products and some content networks also use such names. Look up who has the domain."))
        }
        return signs
    }

    /// Long first labels with hardly any vowels, or with digits all over.
    static func looksRandom(_ host: String) -> Bool {
        guard let label = host.split(separator: ".").first?.lowercased(), label.count >= 8, !label.contains("-"), !label.contains("_") else { return false }
        let vowels = label.filter { "aeiouy".contains($0) }.count, digits = label.filter(\.isNumber).count
        return Double(vowels) / Double(label.count) < 0.2 || digits >= 3 && digits < label.count && label.count >= 12
    }

    // MARK: - Words

    /// The places that have been used most, one line each.
    static func summary(_ contacts: [Contact]) -> [String] {
        func count(_ items: [Contact]) -> Int { items.reduce(0) { $0 + $1.count } }
        let places = Dictionary(grouping: contacts) { 
            let known = [$0.flow.country, $0.flow.owner].filter { !$0.isEmpty }.joined(separator: ", ")
            return $0.flow.endpoint + (known.isEmpty ? "" : " (\(known))")
        }
            .sorted { (count($1.value), $0.key) < (count($0.value), $1.key) }
        return places.prefix(6).map { place, items in
            let open = items.reduce(0) { $0 + $1.open }, all = count(items)
            let last = open > 0 ? "\(open) open" : "last " + Date(timeIntervalSince1970: items.map(\.last).max() ?? 0).formatted(.iso8601.year().month().day().dateSeparator(.dash))
            return "\(place): \(all) connection\(all == 1 ? "" : "s"), \(last)"
        } + (places.count > 6 ? ["and \(places.count - 6) more places"] : [])
    }

    static func megabytes(_ bytes: Double) -> String { String(format: "%.1f MB", bytes / 1_000_000) }
    static func duration(_ seconds: Double) -> String { seconds < 120 ? "\(Int(seconds.rounded())) s" : "\(Int((seconds / 60).rounded())) min" }
}
