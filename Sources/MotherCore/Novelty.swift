import Foundation

/// Something that the user may want to know at once.
public struct Alert: Sendable, Equatable {
    public enum Kind: String, Sendable, CaseIterable { case app, changed, port, device, settings, harmful, limit, wanted, unusual, crowded, packets, protection, threat }
    public let kind: Kind
    public let title: String, text: String
    /// For one line in a list: which app, if any, and what it is about.
    public let app: String, subject: String
    /// Shows the connections it is about. Empty when there are none.
    public let filter: String
    /// In seconds since 1970.
    public let date: Double

    /// Names are chosen by others, so they are kept short and on one line.
    public init(_ kind: Kind, title: String, text: String, app: String = "", subject: String, filter: String = "", date: Double) {
        self.kind = kind; self.date = date
        self.title = Self.tidy(title, 120); self.text = Self.tidy(text, 400)
        self.app = Self.tidy(app, 80); self.subject = Self.tidy(subject, 120); self.filter = filter
    }

    public static func tidy(_ text: String, _ most: Int) -> String {
        let safe = text.unicodeScalars.filter { ![.control, .format, .lineSeparator, .paragraphSeparator].contains($0.properties.generalCategory) }
        return String(String(String.UnicodeScalarView(safe)).prefix(most))
    }

    /// For a filter, which looks for a part of the name. A quote would end it early, and a backslash cannot be written at the end.
    public static func quoted(_ text: String) -> String { "\"" + text.prefix { $0 != "\\" }.replacingOccurrences(of: "\"", with: "\\\"") + "\"" }
}

/// Something that is the same from one time to the next, so that a new one stands out.
public struct Seen: Sendable, Hashable {
    public enum Kind: String, Sendable { case port, device, server, proxy, packets, protection, fingerprint, destination, startup, fileShare }
    public let kind: Kind
    /// Where it belongs, such as one network. What is new in one place may be old in another.
    public let scope: String
    public let value: String
    /// The scope for what only the helper can see.
    public static let system = "system"
    public init(_ kind: Kind, _ scope: String, _ value: String) { self.kind = kind; self.scope = scope; self.value = value }
}

/// Tells what is new from what has been there before. In a place that is itself new, everything is, so nothing is said until it has been known for a while.
public struct Novelty: Sendable {
    private struct Scope: Hashable { let kind: Seen.Kind, name: String }
    private var known: [Seen: Double] = [:]
    private var since: [Scope: Double] = [:], counts: [Scope: Int] = [:]
    /// What has been seen since it was last saved.
    public private(set) var unsaved: [Seen] = []
    /// What is no longer so, and should not be remembered the next time either.
    private var forgotten: [Seen] = []

    /// Someone on the network can make up as many devices as they like.
    static let mostInScope = 1000
    /// How long a place has to have been known, in seconds. Settings are there from the start. Devices and ports come and go.
    static func patience(_ kind: Seen.Kind) -> Double { [.server, .proxy, .protection, .startup, .fileShare].contains(kind) ? 3600 : 86400 }

    public init() {}

    /// From earlier times, with when each was first seen, in seconds since 1970. What has been seen while waiting for this is judged again, or
    /// what changed while Mother was closed would be taken for old.
    public mutating func restore(_ past: [(seen: Seen, first: Double)]) {
        known = [:]; counts = [:]; unsaved = []; forgotten = []
        for (item, first) in past {
            let scope = Scope(kind: item.kind, name: item.scope)
            since[scope] = min(since[scope] ?? .infinity, first)
            // Not touched yet, so that it is saved again the first time it is seen.
            if known[item] == nil { known[item] = -.infinity; counts[scope, default: 0] += 1 }
        }
    }

    /// Starts to learn what a place is like, if it is not known already.
    public mutating func begin(_ kind: Seen.Kind, _ scope: String, at date: Double) { _ = isNew(Seen(kind, scope, ""), at: date) }

    /// Remembers it. True if it stands out.
    public mutating func isNew(_ item: Seen, at date: Double) -> Bool {
        let scope = Scope(kind: item.kind, name: item.scope)
        if let touched = known[item] {
            // Once a day is enough to show that it is still in use.
            if date - touched > 86400 { known[item] = date; unsaved.append(item) }
            return false
        }
        guard counts[scope, default: 0] < Self.mostInScope else { return false }
        let start = since[scope] ?? date
        since[scope] = start
        known[item] = date
        counts[scope, default: 0] += 1
        unsaved.append(item)
        return !item.value.isEmpty && date - start >= Self.patience(item.kind)
    }

    /// When a place that has not been known for long came into sight. Nil when it is known well enough to tell what is new there, or not at all.
    public func start(_ kind: Seen.Kind, _ scope: String, at date: Double) -> Double? {
        since[Scope(kind: kind, name: scope)].flatMap { date - $0 < Self.patience(kind) ? $0 : nil }
    }

    /// For what is either so or not. All else in the place is forgotten, so that it is new again if it comes back.
    public mutating func keep(only values: Set<String>, _ kind: Seen.Kind, _ scope: String) {
        for item in known.keys where item.kind == kind && item.scope == scope && !item.value.isEmpty && !values.contains(item.value) {
            known[item] = nil
            counts[Scope(kind: kind, name: scope), default: 1] -= 1
            unsaved.removeAll { $0 == item }
            forgotten.append(item)
        }
    }

    public mutating func takeForgotten() -> [Seen] {
        defer { forgotten.removeAll() }
        return forgotten
    }

    public mutating func takeUnsaved() -> [Seen] {
        defer { unsaved.removeAll() }
        return unsaved
    }
}

extension Listener {
    /// The same port each time, as far as that can be told: many apps take any that is free. Nil when nobody else can reach it. Ports for UDP are
    /// opened for each lookup and call, so they say little.
    public var mark: Seen? {
        guard transport == .tcp, reach != .thisMac else { return nil }
        // Those of the system came into sight later than the others, and were not new then.
        return Seen(.port, isSystem ? Seen.system : "", "\(app)\t\(port >= 49152 ? "any" : "\(port)")")
    }

    /// macOS opens ports by itself for AirPlay, Handoff and the like. Those that let someone sign in are another matter.
    public func isWorthTelling(_ signature: Signature) -> Bool { signature != .apple || SecurityCheck.remoteAccess[port] != nil || SecurityCheck.kind(of: path) == .shell }
}

extension Alert {
    public static func newApp(_ app: String, path: String, signature: Signature, destination: String, date: Double) -> Alert {
        Alert(.app, title: "\(app) uses the network for the first time", text: "It contacted \(destination). Signed by: \(signature). It is at \(path).",
              app: app, subject: destination, filter: "process:\(quoted(app.lowercased()))", date: date)
    }

    /// `before` is who signed it the last time.
    public static func changedApp(_ app: String, path: String, before: Signature, signature: Signature, date: Double) -> Alert {
        Alert(.changed, title: "\(app) is not signed by the same maker as before",
              text: "It was signed by: \(before). Now: \(signature). That happens when an app changes hands, or when you have built or patched it yourself. If you know of nothing like that, someone may have replaced it. It is at \(path).",
              app: app, subject: "Now signed by: \(signature)", filter: "process:\(quoted(app.lowercased()))", date: date)
    }

    public static func newPort(_ l: Listener, signature: Signature, date: Double) -> Alert {
        let what = SecurityCheck.remoteAccess[l.port].map { "This is \($0). " } ?? ""
        return Alert(.port, title: "\(l.app) has opened port \(l.port)", text: "\(what)Others on the network can connect to it, unless a firewall stops them. Signed by: \(signature).",
                     app: l.app, subject: "Port \(l.port)", filter: "process:\(quoted(l.app.lowercased()))", date: date)
    }

    public static func harmful(_ flow: Flow, date: Double) -> Alert {
        let isMalware = flow.listed == .malware
        return Alert(.harmful, title: "\(flow.app) has contacted a site known for \(isMalware ? "malware" : "phishing")",
                     text: "\(flow.destination) is on a public list of sites that \(isMalware ? "spread malware or control computers that have it. Do not open anything that came from there" : "trick people out of passwords. If you opened it from a mail or a message, do not type anything there"). Lists are sometimes wrong.",
                     app: flow.app, subject: flow.destination, filter: "host:\(quoted(flow.destination))", date: date)
    }

    public static func scan(_ scan: SecurityCheck.Scan, date: Double) -> Alert {
        let what = scan.kind == .ports ? "probed \(scan.count) ports on \(scan.target)" : "probed \(scan.count) devices on the local network"
        return Alert(.threat, title: "\(scan.app) \(what)",
                     text: "Scanning many ports or local addresses within a minute is unusual outside network scanners and discovery tools.",
                     app: scan.app, subject: scan.target, filter: "process:\(quoted(scan.app.lowercased()))", date: date)
    }

    public static func icmp(_ item: IcmpActivity, date: Double) -> Alert {
        let via = item.interface.isEmpty ? "" : " on \(item.interface)"
        return Alert(.threat, title: "Unusual data carried in ICMP (ping) with \(item.ip)",
              text: "\(item.packets) packets carrying \(item.bytes) bytes\(via), largest payload \(item.maxPayload) bytes. Normal ping carries 56 bytes.",
              subject: item.ip, date: date)
    }

    public static func rawProtocol(_ item: RawProtocolActivity, date: Double) -> Alert {
        let via = item.interface.isEmpty ? "" : " on \(item.interface)"
        return Alert(.threat, title: "Unusual IP protocol (\(item.name)) with \(item.ip)",
              text: "\(item.packets) packets (\(item.bytes) bytes)\(via) outside TCP and UDP. Raw IP protocols can bypass ordinary socket monitoring.",
              subject: "\(item.name) · \(item.ip)", date: date)
    }

    public static func l2(_ item: L2Activity, date: Double) -> Alert {
        let via = item.interface.isEmpty ? "" : " on \(item.interface)"
        return Alert(.threat, title: "Unusual link-layer protocol (\(item.name))",
              text: "\(item.packets) frames (\(item.bytes) bytes) to \(item.destination)\(via) outside IPv4, IPv6 and ARP. Raw Ethernet frames can bypass normal socket monitoring.",
              subject: "\(item.name) · \(item.destination)", date: date)
    }

    public static func hostMismatch(_ flow: Flow, date: Double) -> Alert {
        Alert(.threat, title: "\(flow.app) asked for a name that differed from DNS",
              text: "TLS asked for \(flow.destination) on \(flow.ip), which DNS resolved to another domain. Domain fronting and shared CDNs look like this.",
              app: flow.app, subject: flow.destination, filter: "process:\(quoted(flow.app.lowercased())) mismatch:yes", date: date)
    }

    public static func injected(_ app: String, path: String, variables: [String], date: Double) -> Alert {
        Alert(.threat, title: "\(app) started with code-injection settings",
              text: "Started with \(variables.joined(separator: ", ")), which can load external code into a trusted app. It is at \(path).",
              app: app, subject: variables.joined(separator: ", "), filter: "process:\(quoted(app.lowercased()))", date: date)
    }

    public static func newFingerprint(_ flow: Flow, ja4: String, date: Double) -> Alert {
        Alert(.threat, title: "\(flow.app) used a new TLS fingerprint",
              text: "Contacted \(flow.destination) with JA4 \(ja4), which this program has not used before. That happens after an update or when different code runs inside it.",
              app: flow.app, subject: ja4, filter: "ja4:\(ja4)", date: date)
    }

    /// Novelty key for per-program external destinations on supply-chain-sensitive tools (interpreters, shells, package managers).
    public static func destinationMark(for flow: Flow) -> (seen: Seen, label: String)? {
        guard !flow.isNearby, !flow.ip.isEmpty, !flow.path.isEmpty, SecurityCheck.isSupplyChainSensitive(flow.path) else { return nil }
        let label: String
        if let host = flow.host, !host.isEmpty {
            label = TargetResolver.baseDomain(host.lowercased())
        } else {
            label = flow.ip
        }
        guard !label.isEmpty else { return nil }
        return (Seen(.destination, KnownPrograms.place(flow.path), label), label)
    }

    public static func newDestination(_ flow: Flow, destination: String, date: Double) -> Alert {
        var extra: [String] = []
        if !flow.script.isEmpty { extra.append("Runs \(tidy(flow.script, 120)).") }
        if !flow.ancestors.isEmpty { extra.append("Started by \(tidy(flow.ancestors.joined(separator: " < "), 120)).") }
        let tail = extra.isEmpty ? "" : " " + extra.joined(separator: " ")
        return Alert(.threat, title: "\(flow.app) contacted \(destination) for the first time",
                     text: "This tool runs code or installs packages and contacted \(destination), which it has not used before.\(tail)",
                     app: flow.app, subject: destination, filter: "process:\(quoted(flow.app.lowercased())) host:\(quoted(destination))", date: date)
    }

    public static func newStartup(_ item: StartupItem, date: Double) -> Alert {
        let title: String
        switch item.kind {
        case .launch: title = "New startup item: \(item.label)"
        case .cron: title = "New cron job: \(item.program)"
        case .shell: title = "Unusual command added to \(item.label)"
        }
        var details = ["Described in \(item.file)."]
        if !item.program.isEmpty, item.program != item.file { details.append("Runs \(item.program).") }
        if !item.arguments.isEmpty { details.append("Arguments: \(item.arguments).") }
        if !item.injectedBy.isEmpty { details.append("Injection settings: \(item.injectedBy.joined(separator: ", ")).") }
        details.append("Persistence items survive restarts; verify that you added or installed it.")
        return Alert(.protection, title: title, text: details.joined(separator: " "), subject: item.label, date: date)
    }

    /// Novelty key for outbound file-sharing traffic (SMB/NFS/AFP) to a remote server.
    public static func fileShareMark(for flow: Flow) -> (seen: Seen, target: String)? {
        guard flow.opener != .there, !flow.ip.isEmpty else { return nil }
        let proto: AppProtocol
        if flow.proto.isFileSharing {
            proto = flow.proto
        } else {
            switch flow.port {
            case 445: proto = .smb
            case 2049: proto = .nfs
            case 548: proto = .afp
            default: return nil
            }
        }
        let target = flow.host.flatMap { $0.isEmpty ? nil : $0 } ?? flow.ip
        return (Seen(.fileShare, "", "\(proto.rawValue)\t\(target.lowercased())"), target)
    }

    public static func fileShare(_ flow: Flow, target: String, date: Double) -> Alert {
        let proto = flow.proto.isFileSharing ? flow.proto.rawValue : (flow.port == 445 ? "SMB" : flow.port == 2049 ? "NFS" : "AFP")
        let origin = flow.ancestors.isEmpty ? "" : " Started by \(tidy(flow.ancestors.joined(separator: " < "), 120))."
        return Alert(.threat, title: "\(flow.app) contacted file server \(target) over \(proto)",
                     text: "Outbound file-sharing connection (\(proto), port \(flow.port)) to \(target), which this Mac has not contacted recently.\(origin)",
                     app: flow.app, subject: "\(proto) · \(target)", filter: "dport:\(flow.port)", date: date)
    }

    /// For Health. Nil when nothing has happened.
    public static func finding(_ alerts: [Alert], time: (Double) -> String) -> Finding? {
        guard !alerts.isEmpty else { return nil }
        let isSerious = alerts.contains { [.changed, .settings, .harmful, .limit, .unusual, .crowded, .packets, .protection, .threat].contains($0.kind) }
        let names: [(Kind, String)] = [(.app, "app"), (.changed, "changed app"), (.port, "port"), (.device, "device"), (.settings, "setting"), (.harmful, "harmful site"), (.limit, "limit"), (.wanted, "that you asked for"), (.unusual, "unusual amount"), (.crowded, "slowdown"), (.packets, "packet reader"), (.protection, "lowered protection"), (.threat, "suspicious event")]
        let parts = names.compactMap { kind, name in
            let n = alerts.count { $0.kind == kind }
            return n == 0 ? nil : "\(n) \(name)\(n == 1 || kind == .wanted ? "" : "s")"
        }
        return Finding(title: "What is new", severity: isSerious ? .warning : .good, verdict: "\(alerts.count) new", summary: parts.joined(separator: ", "), window: "since start",
                       evidence: alerts.reversed().map { .init(app: $0.app, subject: $0.subject, detail: "\($0.headline), \(time($0.date))", filter: $0.filter) }, isOccasional: true)
    }

    private var headline: String {
        switch kind {
        case .app: "First time"
        case .changed: "Other signature"
        case .port: "New port"
        case .device: "New device"
        case .settings: "Changed"
        case .harmful: "Known as harmful"
        case .limit: "Used up"
        case .wanted: "Asked for"
        case .unusual: "More than usual"
        case .crowded: "Others wait"
        case .packets: "Reads packets"
        case .protection: "Lowered"
        case .threat: "Suspicious"
        }
    }
}

/// Tells programs that have not used the network before from those that have.
public struct KnownPrograms: Sendable {
    public struct Past: Sendable {
        public let path: String, app: String, signature: Signature, first: Double, last: Double
        public init(path: String, app: String, signature: Signature, first: Double, last: Double? = nil) { self.path = path; self.app = app; self.signature = signature; self.first = first; self.last = last ?? first }
    }
    /// Who signed what is in each place, the last time it could be told.
    private var places: [String: Signature] = [:], makers: Set<String> = []
    /// When the oldest that is known was first seen. Every program is new on the first day.
    private let since: Double

    public init(_ past: [Past], now: Double) {
        since = past.map(\.first).min() ?? now
        for item in past.sorted(by: { $0.last < $1.last }) { remember(item.path, item.app, item.signature) }
    }

    private mutating func remember(_ path: String, _ app: String, _ signature: Signature) {
        let place = Self.place(path)
        if signature != .unknown || places[place] == nil { places[place] = signature }
        if signature.isTrusted { makers.insert(Self.maker(app, signature)) }
    }

    /// The same app from the same maker. A name alone can be borrowed.
    private static func maker(_ app: String, _ signature: Signature) -> String {
        switch signature {
        // Whether Apple has scanned it is not always known.
        case .developer(let name, _): "\(app)\t\(name)"
        default: "\(app)\t\(signature.code)"
        }
    }

    /// Where a program is, without the version that some have in their path, or they would be new after every update.
    public static func place(_ path: String) -> String {
        path.split(separator: "/", omittingEmptySubsequences: false).map { part in
            let digits = part.filter(\.isNumber).count
            // Such as 22.1.0, v5.2 or 1.4-beta, but not 1Password.app.
            let numbers = (part.first == "v" ? part.dropFirst() : part).split(separator: ".", maxSplits: 1, omittingEmptySubsequences: false)
            let isVersion = numbers.count == 2 && !numbers[0].isEmpty && numbers[0].allSatisfy(\.isNumber) && numbers[1].first?.isNumber == true
            let isMadeUp = part.count >= 16 && digits >= 3 && part.allSatisfy { $0.isHexDigit || $0 == "-" }
            return isVersion || isMadeUp ? "*" : String(part)
        }.joined(separator: "/")
    }

    /// Whether nothing more has to be found out about it.
    public func isKnown(_ path: String) -> Bool { places[Self.place(path)] != nil }

    /// Who signed it before, if that was someone else. An update from the same maker is nothing to tell about, and neither is something that
    /// was never signed by anyone. A program from Apple in the place of someone else's counts too, as it could be a shell.
    public func otherMaker(_ path: String, _ signature: Signature) -> Signature? {
        guard let before = places[Self.place(path)], before.isTrusted, signature != .unknown, Self.team(before) != Self.team(signature) else { return nil }
        return before
    }

    /// Remembers who signs it now.
    public mutating func accept(_ path: String, _ app: String, _ signature: Signature) { remember(path, app, signature) }

    /// Apple's number for the maker, which stays when a company changes its name or starts to sell in the App Store.
    private static func team(_ signature: Signature) -> String {
        switch signature {
        case .developer(let name, _), .appStore(let name):
            guard name.hasSuffix(")"), let start = name.lastIndex(of: "(") else { return name }
            return String(name[name.index(after: start)...].dropLast())
        default: return signature.code
        }
    }

    /// Remembers it. True if it is new and worth telling about. Parts of macOS come and go by themselves, so only those that can be used for anything are.
    public mutating func isNew(_ path: String, _ app: String, _ signature: Signature, at date: Double) -> Bool {
        guard !isKnown(path) else { return false }
        let isUpdate = signature.isTrusted && makers.contains(Self.maker(app, signature))
        remember(path, app, signature)
        return !isUpdate && date - since >= 86400 && (signature != .apple || SecurityCheck.kind(of: path) == .shell)
    }
}
