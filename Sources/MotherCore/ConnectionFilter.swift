import Foundation
import os

/// Live filter such as `process:safari port:443 !country:us`. Every term has to match.
/// A term without a field is searched for in the process, host, address, protocol and state.
/// Values with spaces go in quotes, and `/.../` is a regular expression.
public struct ConnectionFilter: Sendable, Equatable {
    enum Field: Sendable { case any, process, host, port, localPort, remotePort, source, proto, state, country, owner, pid, opener, list, kind, service }
    enum Pattern: Sendable { case text(String), regex(Expression) }
    struct Term: Sendable { let field: Field, pattern: Pattern, negated: Bool }

    /// A regular expression that gives up. Some take longer than the age of the universe for a short text, and both the one who writes
    /// them and the one who chooses the names they are tried on may be someone else than the user.
    final class Expression: Sendable {
        private let regex: NSRegularExpression
        /// Nanoseconds that slow matches have worked. Not how long they took, as that also depends on what else the Mac is doing.
        private let spent = OSAllocatedUnfairLock<UInt64>(initialState: 0)
        private static let most: UInt64 = 200_000_000
        init(_ regex: NSRegularExpression) { self.regex = regex }

        /// After this, nothing matches.
        var isTooSlow: Bool { spent.withLock { $0 } >= Self.most }

        private static func worked() -> UInt64 { clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID) }

        func matches(_ text: String) -> Bool {
            let before = spent.withLock { $0 }
            guard before < Self.most else { return false }
            // Looking at the clock costs more than an ordinary match, so that is only done for those that take long enough to report progress.
            var isFound = false, start: UInt64?
            regex.enumerateMatches(in: text, options: .reportProgress, range: NSRange(text.startIndex..., in: text)) { match, _, stop in
                if match != nil {
                    isFound = true
                    stop.pointee = true
                } else if let start {
                    if before + Self.worked() - start >= Self.most { stop.pointee = true }
                } else { start = Self.worked() }
            }
            // Ordinary ones take a few millionths of a second, and may go on for as long as they like.
            if let start {
                let time = Self.worked() - start
                if time > 5_000_000 || before + time >= Self.most { spent.withLock { $0 += time } }
            }
            return isFound
        }
    }

    private static let fields: [String: Field] = [
        "process": .process, "proc": .process, "app": .process, "host": .host, "sni": .host, "ip": .host, "dst": .host,
        "port": .port, "sport": .localPort, "dport": .remotePort, "src": .source,
        "proto": .proto, "state": .state, "country": .country, "owner": .owner, "pid": .pid, "direction": .opener, "dir": .opener, "list": .list,
        "kind": .kind, "category": .kind, "service": .service,
    ]

    private let text: String
    let terms: [Term]
    /// Why part of the filter is left out, if it is.
    public var issue: String? {
        mistake ?? (terms.contains { if case .regex(let e) = $0.pattern { e.isTooSlow } else { false } } ? "The regular expression takes too long" : nil)
    }
    private let mistake: String?

    public static func == (a: Self, b: Self) -> Bool { a.text == b.text }

    public init(_ text: String = "") {
        self.text = text
        var terms: [Term] = [], issue: String?
        var rest = text[...]
        while true {
            rest = rest.drop { $0 == " " }
            guard !rest.isEmpty else { break }
            let negated = rest.first == "!"
            if negated { rest.removeFirst() }
            var field = Field.any
            if let colon = rest.prefix(while: { $0 != " " }).firstIndex(of: ":"), let known = Self.fields[rest[..<colon].lowercased()] {
                field = known
                rest = rest[rest.index(after: colon)...]
            }
            switch rest.first {
            case "/":
                rest.removeFirst()
                guard let pattern = Self.take(until: "/", from: &rest) else { issue = "The regular expression needs a closing /"; continue }
                // An empty or broken expression should not hide everything while it is being typed.
                guard !pattern.isEmpty else { continue }
                guard let regex = try? NSRegularExpression(pattern: pattern, options: .caseInsensitive) else {
                    issue = "The regular expression is not valid"
                    continue
                }
                terms.append(Term(field: field, pattern: .regex(Expression(regex)), negated: negated))
            case "\"":
                rest.removeFirst()
                let value = Self.take(until: "\"", from: &rest) ?? { defer { rest = "" }; return String(rest) }()
                if !value.isEmpty { terms.append(Term(field: field, pattern: .text(value.lowercased()), negated: negated)) }
            default:
                let value = rest.prefix { $0 != " " }
                rest = rest[value.endIndex...]
                if !value.isEmpty { terms.append(Term(field: field, pattern: .text(value.lowercased()), negated: negated)) }
            }
        }
        self.terms = terms
        mistake = issue
    }

    /// Reads up to an ending that is not escaped. Returns nil, and empties the rest, if there is none.
    private static func take(until end: Character, from rest: inout Substring) -> String? {
        var result = "", escaped = false
        while let c = rest.popFirst() {
            if escaped {
                if c != end { result.append("\\") }
                escaped = false
            } else if c == "\\" {
                escaped = true
                continue
            } else if c == end {
                return result
            }
            result.append(c)
        }
        if end == "\"" { rest = Substring(result) }
        return nil
    }

    public var isEmpty: Bool { terms.isEmpty }

    public func matches(_ c: Connection) -> Bool {
        terms.allSatisfy { Self.matches($0, c) != $0.negated }
    }

    private static func matches(_ term: Term, _ c: Connection) -> Bool {
        func has(_ text: String) -> Bool {
            switch term.pattern {
            case .text(let value): text.lowercased().contains(value)
            case .regex(let regex): regex.matches(text)
            }
        }
        /// For numbers and codes, where part of a value means something else.
        func equals(_ text: String) -> Bool {
            if case .text(let value) = term.pattern { text.lowercased() == value } else { has(text) }
        }
        func hasHost() -> Bool { has(c.flow.ip) || has(c.flow.host ?? "") }
        func hasProto() -> Bool { has(c.flow.proto.rawValue) || has(c.flow.transport.rawValue) }
        return switch term.field {
        case .process: has(c.flow.app) || has(c.flow.process)
        case .host: hasHost()
        case .port: equals(String(c.flow.port)) || equals(String(c.flow.localPort))
        case .localPort: equals(String(c.flow.localPort))
        case .remotePort: equals(String(c.flow.port))
        case .source: has(c.flow.localIP)
        case .proto: hasProto()
        case .state: has(c.stateName)
        case .country: equals(c.flow.country)
        case .owner: has(c.flow.owner)
        case .pid: equals(String(c.flow.pid))
        case .opener: c.flow.opener.map { equals($0 == .here ? "out" : "in") } ?? false
        case .list: c.flow.listed.map { has($0.rawValue) || $0.isHarmful && has("harmful") } ?? false
        case .kind: c.flow.service.map { has($0.kind.rawValue) || has($0.kind.title) } ?? false
        case .service: c.flow.service.map { has($0.name) } ?? false
        case .any: has(c.flow.app) || has(c.flow.process) || hasHost() || hasProto() || has(c.stateName)
        }
    }
}
