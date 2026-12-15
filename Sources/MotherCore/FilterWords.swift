import Foundation

extension ConnectionFilter {
    /// What it means, such as: the app is “dropbox” and the country is not China. Goes on from "when".
    public var words: String { root.map { words($0, isInside: false) } ?? "anything happens" }

    private func words(_ node: Node, isInside: Bool) -> String {
        switch node {
        case .term(let i): return Self.words(terms[i])
        case .not(let node): return "it is not so that (\(words(node, isInside: false)))"
        case .all(let nodes): return nodes.map { words($0, isInside: true) }.joined(separator: " and ")
        case .any(let nodes):
            let text = nodes.map { node in if case .all = node { "(\(words(node, isInside: true)))" } else { words(node, isInside: true) } }.joined(separator: " or ")
            return isInside ? "(\(text))" : text
        }
    }

    private static func either(_ all: [String]) -> String { all.count < 2 ? all.first ?? "" : all.dropLast().joined(separator: ", ") + " or " + all.last! }

    private static func words(_ t: Term) -> String {
        if case .regex = t.patterns.first { return "\(t.field.title.lowercased()) \(t.negated ? "does not match" : "matches") /\(t.values.first ?? "")/" }
        let quoted = either(t.values.map { "“\(Alert.tidy($0, 120))”" }), isNot = t.negated ? " not" : "", has = t.negated ? "has not" : "has"
        switch t.field {
        case .any: return "\(quoted) is\(isNot) in its name or address"
        case .process: return "the app is\(isNot) \(quoted)"
        case .path: return "the program is\(isNot) in \(quoted)"
        case .host: return t.patterns.allSatisfy { if case .network = $0 { true } else { false } } ? "the address is\(isNot) in \(either(t.values))" : "the site is\(isNot) \(quoted)"
        case .port, .remotePort: return "the port is\(isNot) \(numbers(t))"
        case .localPort: return "the port on this Mac is\(isNot) \(numbers(t))"
        case .source: return "the address of this Mac is\(isNot) \(quoted)"
        case .proto: return "the protocol is\(isNot) \(quoted)"
        case .state: return "the state is\(isNot) \(quoted)"
        case .owner: return "the network does\(isNot)\(t.negated ? " belong" : "") to \(quoted)".replacingOccurrences(of: "does to", with: "belongs to")
        case .pid: return "the process id is\(isNot) \(numbers(t))"
        case .service: return "the service is\(isNot) \(quoted)"
        case .country:
            return "the country is\(isNot) " + either(t.values.map { value in
                if value.lowercased() == "eu" { return "an EU country" }
                if value.lowercased() == "unknown" { return "unknown" }
                let names = Countries.find(value.lowercased()).map(Countries.name).sorted()
                return names.count > 5 ? "any of \(names.count) with “\(value)” in their name" : either(names)
            })
        case .opener: return "it was\(isNot) opened by " + either(t.values.map { $0.lowercased() == "in" ? "the other side" : "this Mac" })
        case .list: return "the site is\(isNot) on the list of " + either(t.values.map { ["tracker": "trackers", "harmful": "harmful sites", "phishing": "phishing", "malware": "malware"][$0.lowercased()] ?? "“\($0)”" })
        case .kind:
            let kinds = t.patterns.flatMap { pattern in Kind.allCases.filter { kind in if case .text(let value) = pattern { kind.rawValue.contains(value) || kind.title.lowercased().contains(value) } else { false } } }
            return "it is\(isNot) for " + either(kinds.map { $0 == .ai ? $0.title : $0.title.lowercased() })
        case .to:
            let isLocal = t.values.first?.lowercased() == "local"
            return t.values.count > 1 ? "it goes anywhere" : isLocal != t.negated ? "it stays on the local network" : "it goes to the internet"
        case .encrypted: return t.values.count > 1 ? "it is known if it is encrypted" : "it is\((t.values.first?.lowercased() == "no") != t.negated ? " not" : "") encrypted"
        case .ja4: return "the TLS fingerprint is\(isNot) \(quoted)"
        case .mismatch: return t.values.count > 1 ? "the server name is checked" : "the server name \((t.values.first?.lowercased() == "no") != t.negated ? "matches" : "differs from") DNS"
        case .doh: return t.values.count > 1 ? "encrypted DNS is checked" : "it \((t.values.first?.lowercased() == "no") != t.negated ? "does not use" : "uses") encrypted DNS"
        case .sent: return "it \(has) sent \(numbers(t))"
        case .received: return "it \(has) received \(numbers(t))"
        case .used: return "it \(has) used \(numbers(t))"
        case .lasted: return "it \(has) lasted \(numbers(t))"
        case .day: return "it\(t.negated ? " does not start" : " starts") on " + either(t.values.map { value in
            let parts = value.split(separator: "-").map { $0.prefix(3).capitalized }
            return value.lowercased().hasPrefix("weekend") ? "weekends" : value.lowercased().hasPrefix("weekday") ? "weekdays" : parts.joined(separator: " to ")
        })
        case .hour: return "it\(t.negated ? " does not start" : " starts") " + either(t.values.map { value in
            let parts = value.split(separator: "-").compactMap { Int($0) }
            return parts.count == 2 ? "between \(parts[0]):00 and \(parts[1]):00" : "between \(parts.first ?? 0):00 and \((parts.first ?? 0) + 1):00"
        })
        }
    }

    private static func numbers(_ t: Term) -> String {
        either(t.values.map { value in
            let rest = value.drop { "<>=".contains($0) }, sign = value[..<rest.startIndex]
            func amount(_ text: Substring) -> String {
                switch t.field {
                case .sent, .received, .used: size(Substring(text.lowercased())).map { $0 < 1e6 ? "\(Int($0 / 1000)) KB" : Watched.size($0) } ?? String(text)
                case .lasted:
                    { let digits = text.prefix { $0.isNumber || $0 == "." }, unit = text[digits.endIndex...].lowercased()
                        let name = ["": "second", "s": "second", "m": "minute", "min": "minute", "h": "hour", "d": "day"][unit] ?? unit
                        return "\(digits) \(name)\(digits == "1" ? "" : "s")" }()
                default: String(text)
                }
            }
            let parts = rest.split(separator: "-")
            if sign.isEmpty, parts.count == 2 { return "between \(amount(parts[0])) and \(amount(parts[1]))" }
            return (["<": "less than ", ">": "more than ", "<=": "at most ", ">=": "at least "][String(sign)] ?? "") + amount(rest)
        })
    }
}

extension ConnectionFilter.Field {
    /// For choosing it in a list.
    public var title: String {
        switch self {
        case .any: "Name or address"
        case .process: "App"
        case .path: "Where the program is"
        case .host: "Site"
        case .port: "Port"
        case .localPort: "Port on this Mac"
        case .remotePort: "Port at the other end"
        case .source: "Address of this Mac"
        case .proto: "Protocol"
        case .state: "State"
        case .country: "Country"
        case .owner: "Owner of the network"
        case .pid: "Process ID"
        case .opener: "Opened by"
        case .list: "On a list of"
        case .kind: "What it is for"
        case .service: "Service"
        case .to: "Goes to"
        case .encrypted: "Encrypted"
        case .ja4: "TLS fingerprint (JA4)"
        case .mismatch: "SNI differs from DNS"
        case .doh: "Encrypted DNS (DoH/DoT)"
        case .sent: "Sent in one connection"
        case .received: "Received in one connection"
        case .used: "Used in one connection"
        case .lasted: "Has lasted"
        case .day: "Day"
        case .hour: "Hour"
        }
    }
}

// MARK: - Put together from parts

extension ConnectionFilter {
    /// One line in a form: a field, whether it is or is not, and what. One of several values is enough.
    public struct Clause: Sendable, Equatable {
        public var field: Field, isNot: Bool, values: [String]
        public init(_ field: Field, isNot: Bool = false, _ values: String...) { self.field = field; self.isNot = isNot; self.values = values }
        init(_ field: Field, isNot: Bool, all values: [String]) { self.field = field; self.isNot = isNot; self.values = values }

        /// As in a filter. Empty when nothing has been filled in.
        var text: String {
            let pieces = values.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
            guard !pieces.isEmpty else { return "" }
            return (isNot ? "!" : "") + (field == .any ? "" : "\(field == .process ? "app" : field == .host ? "site" : field.rawValue):") + pieces.map { ConnectionFilter.written($0, field) }.joined(separator: ",")
        }
    }

    /// A value the way it has to be written in a filter, in quotes when it needs them.
    static func written(_ piece: String, _ field: Field) -> String {
        // Words that mean something by themselves, and what would end it early.
        let isPlain = !piece.contains { " ,\"()!/\\:{}".contains($0) } && !["and", "or", "not"].contains(piece.lowercased())
        let isAddress = field == .host && !piece.contains { " ,\"()!\\{}".contains($0) } && piece.first != "/"
        return isPlain || isAddress ? piece : "\"" + piece.replacingOccurrences(of: "\\", with: "").replacingOccurrences(of: "\"", with: "\\\"") + "\""
    }

    /// The lines of a form. All of one group have to match, and one of the groups. Nil when it is put together in a way that such a form cannot show.
    public var groups: [[Clause]]? {
        guard !hasExpressions, issue == nil else { return nil }
        func clause(_ node: Node) -> Clause? {
            guard case .term(let i) = node else { return nil }
            let t = terms[i]
            return Clause(t.field, isNot: t.negated, all: t.values)
        }
        func group(_ node: Node) -> [Clause]? {
            guard case .all(let nodes) = node else { return clause(node).map { [$0] } }
            let all = nodes.compactMap(clause)
            return all.count == nodes.count ? all : nil
        }
        switch root {
        case nil: return []
        case .any(let nodes):
            let all = nodes.compactMap(group)
            return all.count == nodes.count ? all : nil
        case let node?: return group(node).map { [$0] }
        }
    }

    public static func text(_ groups: [[Clause]]) -> String {
        groups.map { $0.map(\.text).filter { !$0.isEmpty }.joined(separator: " ") }.filter { !$0.isEmpty }.joined(separator: " or ")
    }
}
