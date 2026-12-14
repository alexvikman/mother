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
    public let label: String, file: String, program: String
    /// When the description was last changed, in seconds since 1970.
    public let changed: Double?
    /// Whether it runs with all rights.
    public let isRoot: Bool
    public init(label: String, file: String, program: String, changed: Double? = nil, isRoot: Bool = false) {
        self.label = label; self.file = file; self.program = program; self.changed = changed; self.isRoot = isRoot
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

    public enum Kind: Sendable { case shell, interpreter, other }
    public static func kind(of path: String) -> Kind {
        let name = kind(path.split(separator: "/").last.map(String.init) ?? path)
        return shells.contains(name) ? .shell : interpreters.contains(name) ? .interpreter : .other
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

    /// How often something happens, when it happens with clockwork regularity. Seconds.
    public static func interval(of times: [Double]) -> (seconds: Double, count: Int)? {
        // Apps often open several connections at once. That is one contact.
        var contacts: [Double] = []
        for time in times.sorted() where time - (contacts.last ?? -.infinity) > 2 { contacts.append(time) }
        guard contacts.count >= 6 else { return nil }
        let gaps = zip(contacts.dropFirst(), contacts).map { $0 - $1 }, middle = gaps.sorted()[gaps.count / 2]
        let close = gaps.filter { abs($0 - middle) <= max(middle * 0.15, 1) }.count
        return middle >= 5 && Double(close) >= Double(gaps.count) * 0.8 ? (middle, contacts.count) : nil
    }

    /// The App Store only lets Apple use Apple's names.
    private static func isUnlikeApple(_ signature: Signature) -> Bool {
        switch signature { case .apple, .appStore, .unknown, .broken: false; default: true }
    }

    static let unvouched = "Nobody vouches for this program, and it uses the internet"
    private static func homebrew(_ path: String) -> Bool { ["/opt/homebrew/", "/usr/local/", "/opt/local/"].contains { path.hasPrefix($0) } }

    // MARK: - The check

    private struct Program {
        let app: String, process: String, path: String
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
        func key(_ path: String, _ process: String) -> String { path.isEmpty ? "?" + process : path }
        let wanted = only.map { key($0.path, $0.process) }
        for c in tracker.watched.map({ Contact($0, in: tracker) }) + past {
            let f = c.flow
            guard wanted == nil || wanted == key(f.path, f.process) else { continue }
            programs[key(f.path, f.process), default: Program(app: f.app, process: f.process, path: f.path)].contacts.append(c)
            programs[key(f.path, f.process)]!.pids.insert(f.pid)
        }
        for l in listeners where wanted == nil || wanted == key(l.path, l.process) {
            programs[key(l.path, l.process), default: Program(app: l.app, process: l.process, path: l.path)].listeners.append(l)
            programs[key(l.path, l.process)]!.pids.insert(l.pid)
        }
        var signs: [Sign] = []
        for program in programs.values { signs += look(at: program) }
        signs += startup.filter { wanted == nil || $0.program == wanted }.compactMap { item in look(at: item, isOnline: programs[item.program]?.outside.isEmpty == false) }
        // Run many times, it is still the same program.
        for group in Dictionary(grouping: readers.filter { !$0.isMother && (wanted == nil || wanted == key($0.path, $0.process)) }, by: { key($0.path, $0.process) }).values { signs.append(look(at: group)) }
        guard wanted == nil else { return signs.sorted { ($1.level, $0.title) < ($0.level, $1.title) } }
        signs += lookups() + (protection?.signs ?? [])
        for conflict in Dictionary(tracker.conflicts.map { ($0.conflict.ip, $0.conflict) }, uniquingKeysWith: { $1 }).values {
            signs.append(Sign(level: .medium, title: "Two devices use the same address on the local network", app: "", path: "", evidence: ["\(conflict.ip): \(conflict.devices.joined(separator: " and "))"],
                              meaning: "Someone who wants to listen in pretends to be the router like this. A wrong setting in the network, or a device that answers for one that sleeps, looks the same. Compare with the router's address."))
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
            guard let rhythm = Self.interval(of: contacts.flatMap(\.times)) else { continue }
            add(isTrusted ? .low : .medium, "Calls the same place at a steady interval", ["\(place): \(rhythm.count) times, every \(Self.duration(rhythm.seconds))"] + origin,
                "Back doors call home on a schedule to ask for orders. So do update checks, monitoring and apps that fetch news.")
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
        let remote = open.filter { $0.transport == .tcp }.compactMap { l in Self.remoteAccess[l.port].map { "\($0), port \(l.port)" } }
        if f.signature == .apple, !remote.isEmpty {
            add(.low, "Remote access is turned on", Array(Set(remote)).sorted(), "Others can sign in to or read from this Mac with the right password. Turn it off under General, Sharing in System Settings if you do not use it.")
        }
        if !ports.isEmpty, f.signature != .apple || isShell || isInterpreter {
            add(isShell ? .high : isTrusted || Self.homebrew(p.path) ? .low : .medium, "Others on the network can connect to this program",
                ["Open ports: \(ports.sorted().prefix(12).map(String.init).joined(separator: ", "))"] + script + origin,
                "A back door can wait for its owner like this. So do development servers, file sharing and apps that talk to your phone.")
        }
        return signs
    }

    /// One program that goes straight to the network card, each time it has done so.
    private func look(at group: [PacketReader]) -> Sign {
        let r = group.last { $0.isOpen } ?? group[0], f = facts(r.path, r.isOpen ? r.pid : 0), kind = Self.kind(r.process), sent = group.reduce(0) { $0 + $1.sent }
        let isKnown = f.signature.isTrusted && !Self.shells.contains(kind) && !Self.interpreters.contains(kind) && !r.path.isEmpty
        var evidence = [r.isOpen ? "Listens on \(r.places)" : "Has stopped", "Signature: \(f.signature.description)"]
        if sent > 0 { evidence.append("Has sent \(sent) \(sent == 1 ? "packet" : "packets") that do not show up as connections. Where to is not known") }
        if r.path.isEmpty { evidence.append("The program that opened it is gone, but something still uses it") }
        if !f.script.isEmpty { evidence.append("Runs \(f.script)") }
        if !f.ancestors.isEmpty { evidence.append("Started by \(f.ancestors.joined(separator: " < "))") }
        return Sign(level: isKnown ? .low : sent > 0 && !Self.homebrew(r.path) ? .high : .medium, title: "Goes straight to the network card", app: r.app, path: r.path, evidence: evidence,
                    meaning: "It can read what all programs send and receive, apart from what is encrypted, and needs no open port to take orders. It takes administrator rights. Tools for examining networks, some VPNs, virtual machines and parts of macOS do this.")
    }

    private func look(at item: StartupItem, isOnline: Bool) -> Sign? {
        let f = facts(item.program, 0)
        guard !item.program.isEmpty else { return nil }
        var evidence = ["Described in \(item.file)", "Signature: \(f.signature.description)"]
        if isOnline { evidence.append("It also uses the internet") }
        let name = item.program.split(separator: "/").last.map(String.init) ?? item.program, kind = Self.kind(name)
        func sign(_ level: Sign.Level, _ title: String, _ meaning: String) -> Sign {
            Sign(level: level, title: title, app: item.label, path: item.program, evidence: evidence, meaning: meaning)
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
