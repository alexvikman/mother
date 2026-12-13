import Foundation

/// What traffic is for, as far as that can be told from where it goes.
public enum Kind: String, Sendable, CaseIterable {
    case telemetry, analytics, advertising, ai, development, communication, social, media, games, storage, work, identity, security, remote
    case updates, system, network, delivery, cloud, finance, shopping, news, search, home

    /// What apps tell others about how they are used, rather than what they need to work.
    public var isMeasuring: Bool { self == .telemetry || self == .analytics || self == .advertising }

    public var title: String {
        switch self {
        case .ai: "AI"
        case .social: "Social media"
        case .media: "Music and video"
        case .storage: "File storage"
        case .identity: "Sign-in"
        case .remote: "Remote access"
        case .system: "System services"
        case .network: "Network services"
        case .delivery: "Content delivery"
        case .cloud: "Cloud hosting"
        case .home: "Smart home"
        default: rawValue.capitalized
        }
    }
}

/// Who a connection goes to, and what for.
public struct Service: Sendable, Equatable {
    /// Empty when only the kind is known.
    public let name: String
    public let kind: Kind
    public init(name: String, kind: Kind) { self.name = name; self.kind = kind }

    public var description: String { name.isEmpty ? kind.title : "\(name), \(kind == .ai ? kind.title : kind.title.lowercased())" }
}

/// Tells what a host is for, from its name. It says what a service is mostly used for, not what is in a connection.
public struct ServiceBook: Sendable {
    private struct Entry { let kind: Kind, name: UInt16 }
    /// New each time, so that nobody can make up a name that gets the same number as another and passes for it.
    private static let seed = UInt64.random(in: .min ... .max)
    private static func number(_ name: some Sequence<UInt8>) -> UInt64 { HostList.number(name, seed: seed) }
    // By numbers made from the names, which take less room and are faster to find.
    private var domains: [UInt64: Entry] = [:], exact: [UInt64: Entry] = [:]
    private var owners: [String: Service] = [:]
    private var names = [""]
    public private(set) var count = 0
    /// Lines that could not be read, or that say something else than one before them.
    private(set) var mistakes: [String] = []

    public init() {}

    /// What was added first goes before the rest. `[kind]` begins a part, with `Name: domain domain` or a domain on each line.
    public mutating func add(_ text: String) {
        let hadNames = names.count, before = (domains: domains, exact: exact)
        var kind: Kind?, isOwners = false
        for line in text.utf8.split(separator: 10) {
            guard let first = line.first(where: { $0 != 32 }), first != 35 else { continue }
            func fail() { mistakes.append(String(Substring(line))) }
            if first == 91 {
                let title = String(Substring(line)).trimmingCharacters(in: CharacterSet(charactersIn: "[] \r"))
                kind = Kind(rawValue: title)
                isOwners = title == "owners"
                if kind == nil, !isOwners { fail() }
                continue
            }
            if isOwners {
                let parts = String(Substring(line)).components(separatedBy: " = "), words = parts.last!.components(separatedBy: ", ")
                guard parts.count == 2, words.count == 2, let kind = Kind(rawValue: words[1].trimmingCharacters(in: .whitespaces)) else { fail(); continue }
                owners[parts[0].lowercased()] = Service(name: words[0], kind: kind)
                continue
            }
            guard let kind else { fail(); continue }
            var rest = line[...], name: UInt16 = 0
            if let colon = line.firstIndex(of: 58) {
                let title = String(Substring(line[..<colon]))
                if let known = names.lastIndex(of: title), known >= hadNames { name = UInt16(known) } else if names.count < UInt16.max {
                    name = UInt16(names.count)
                    names.append(title)
                }
                rest = line[line.index(after: colon)...]
            }
            for word in rest.split(whereSeparator: { $0 == 32 || $0 == 13 }) {
                let isExact = word.first == 61, number = Self.number(isExact ? word.dropFirst() : word)
                guard (isExact ? before.exact : before.domains)[number] == nil else { continue }
                let entry = Entry(kind: kind, name: name)
                if (isExact ? exact.updateValue(entry, forKey: number) : domains.updateValue(entry, forKey: number)) != nil { fail() }
            }
        }
        count = domains.count + exact.count
    }

    /// Parts of a name that say what it is for whoever it belongs to, as many run such things themselves.
    private static let telling: [String: Kind] = [
        "telemetry": .telemetry, "metrics": .telemetry, "crash": .telemetry, "crashes": .telemetry, "crashlytics": .telemetry, "crashreport": .telemetry,
        "crashreports": .telemetry, "diagnostics": .telemetry, "sentry": .telemetry, "analytics": .analytics, "statsig": .analytics, "ads": .advertising,
    ]
    private static let tellingNumbers = Dictionary(uniqueKeysWithValues: telling.map { (number(Array($0.key.utf8)[...]), $0.value) })

    /// Nil when nothing is known. Without a name, the address or the owner of the network can say enough.
    public func find(host: String?, address: String = "", owner: String = "") -> Service? {
        guard var host else {
            if let entry = exact[Self.number(address.utf8)] { return Service(name: names[Int(entry.name)], kind: entry.kind) }
            return owner.isEmpty ? nil : owners[owner.lowercased()]
        }
        guard !domains.isEmpty else { return nil }
        if host.utf8.contains(where: { (65...90).contains($0) }) { host = host.lowercased() }
        return host.withUTF8 { find(UnsafeRawBufferPointer($0)) }
    }

    private func find(_ host: UnsafeRawBufferPointer) -> Service? {
        guard host.count <= 253 else { return nil }
        var kind: Kind?, name: UInt16 = 0, start = 0
        let whole = exact[Self.number(host[...])]
        if let whole { kind = whole.kind; name = whole.name }
        while name == 0 || kind == nil {
            guard let dot = host[start...].firstIndex(of: 46) else { break }
            // The most exact one that says what it is for wins, and then the most exact one with a name.
            if let entry = domains[Self.number(host[start...])] {
                if name == 0, entry.name != 0 {
                    // Those who live off measuring do so for others, who are not at the other end. Those who lend out servers are, but what
                    // is on them is someone else's.
                    if entry.kind.isMeasuring { kind = entry.kind } else if let kind, kind != entry.kind, entry.kind == .cloud || entry.kind == .delivery { break }
                    name = entry.name
                }
                if kind == nil { kind = entry.kind }
            }
            // Not the last two parts, as those are the name of someone and not of something they have.
            if kind == nil, host[(dot + 1)...].contains(46) {
                for part in host[start..<dot].split(separator: 45) { if let told = Self.tellingNumbers[Self.number(part)] { kind = told; break } }
            }
            start = dot + 1
        }
        return kind.map { Service(name: names[Int(name)], kind: $0) }
    }
}
