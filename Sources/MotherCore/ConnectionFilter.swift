import Foundation
import os

/// Which connections something is about, such as `process:safari (port:443 or country:us)`. Used for looking in lists and for the user's rules.
///
/// Terms beside each other all have to match. `or` is between those where one is enough, `!` or `not` leaves out, and parentheses hold together.
/// A term without a field is searched for in the process, host, address, protocol and state. A field can have several values with commas
/// between them, also written as `country in (se, no)` and `country not in (se, no)`, and numbers can be `>1024`, `<1024` or `1-1024`. Values with spaces go in quotes, and `/.../` is a regular expression.
public struct ConnectionFilter: Sendable, Equatable {
    public enum Field: String, Sendable, CaseIterable {
        case any, process, path, host, port, localPort = "sport", remotePort = "dport", source = "src", proto, state, country, owner, pid, opener = "direction", list, kind, service
        case to, encrypted, ja4, mismatch, doh, sent, received, used, lasted, day, hour
    }
    enum NetworkPrefix: Sendable {
        case v4(UInt32, mask: UInt32)
        case v6(UInt64, UInt64, maskHi: UInt64, maskLo: UInt64)

        func matches(_ ip: String) -> Bool {
            switch self {
            case .v4(let net, let mask):
                guard !ip.isEmpty, !ip.utf8.contains(58) else { return false }
                var four = in_addr()
                guard inet_pton(AF_INET, ip, &four) == 1 else { return false }
                return (UInt32(bigEndian: four.s_addr) & mask) == net
            case .v6(let hi, let lo, let mHi, let mLo):
                guard ip.utf8.contains(58) else { return false }
                var six = in6_addr()
                guard inet_pton(AF_INET6, ip, &six) == 1 else { return false }
                return withUnsafeBytes(of: &six) { raw in
                    let aHi = UInt64(bigEndian: raw.loadUnaligned(fromByteOffset: 0, as: UInt64.self))
                    let aLo = UInt64(bigEndian: raw.loadUnaligned(fromByteOffset: 8, as: UInt64.self))
                    return (aHi & mHi) == hi && (aLo & mLo) == lo
                }
            }
        }
    }
    enum Pattern: Sendable {
        case text(String), regex(Expression)
        /// Two letters each. Empty for a country that is not known.
        case countries(Set<String>)
        case numbers(ClosedRange<Double>)
        /// Addresses that begin the same.
        case network(NetworkPrefix)
        /// Days are counted from Sunday, which is 0. Hours may go past midnight.
        case days(Set<Int>), hours(Int, Int)
    }
    struct Term: Sendable {
        let field: Field
        /// One of them is enough.
        let patterns: [Pattern]
        let negated: Bool
        /// As they were written, without quotes.
        let values: [String]
    }
    indirect enum Node: Sendable { case term(Int), all([Node]), any([Node]), not(Node) }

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

    static let fields: [String: Field] = Dictionary(uniqueKeysWithValues: Field.allCases.filter { $0 != .any }.map { ($0.rawValue, $0) } + [
        ("proc", .process), ("app", .process), ("sni", .host), ("ip", .host), ("dst", .host), ("site", .host), ("dir", .opener), ("category", .kind),
    ])

    private let text: String
    let terms: [Term]
    let root: Node?
    /// Why part of the filter is left out, if it is.
    public var issue: String? {
        mistake ?? (terms.contains { $0.patterns.contains { if case .regex(let e) = $0 { e.isTooSlow } else { false } } } ? "The regular expression takes too long" : nil)
    }
    private let mistake: String?
    /// Something that looks like a field but is not one, which is searched for as it is. Most likely a mistake when it is in a rule.
    public let unknownField: String?

    public static func == (a: Self, b: Self) -> Bool { a.text == b.text }

    public init(_ text: String = "") {
        self.text = text
        var reader = Reader(rest: text[...])
        root = reader.either(0)
        terms = reader.terms
        mistake = reader.issue
        unknownField = reader.unknownField
    }

    public var isEmpty: Bool { root == nil }
    public var hasExpressions: Bool { terms.contains { $0.patterns.contains { if case .regex = $0 { true } else { false } } } }
    /// Whether an open connection that does not match now may do so later, without anything new being known about what it is.
    public var canChange: Bool { terms.contains { [.sent, .received, .used, .lasted, .state, .any].contains($0.field) } }

    // MARK: - Reading

    private struct Reader {
        var rest: Substring
        var terms: [Term] = [], issue: String?, unknownField: String?
        private var depth = 0
        init(rest: Substring) { self.rest = rest }

        private static let mostDepth = 20, mostTerms = 200
        private mutating func skip() { rest = rest.drop { $0 == " " } }

        /// Whether the next word is one of these, which is then passed.
        private mutating func take(_ words: [String]) -> Bool {
            skip()
            let word = rest.prefix { $0 != " " && $0 != "(" && $0 != ")" }
            guard words.contains(word.lowercased()) else { return false }
            rest = rest[word.endIndex...]
            return true
        }

        mutating func either(_ level: Int) -> Node? {
            var all: [Node] = []
            repeat { if let node = both(level) { all.append(node) } } while take(["or", "||"])
            return all.count < 2 ? all.first : .any(all)
        }

        private mutating func both(_ level: Int) -> Node? {
            var all: [Node] = []
            while true {
                while take(["and", "&&"]) {}
                let here = rest
                if rest.isEmpty || take(["or", "||"]) { rest = here; break }
                if rest.first == ")" {
                    if level > 0 { break }
                    // One too many, such as while it is being changed.
                    issue = issue ?? "There is a ) too many"
                    rest.removeFirst()
                    continue
                }
                if let node = one(level) { all.append(node) }
            }
            return all.count < 2 ? all.first : .all(all)
        }

        private mutating func one(_ level: Int) -> Node? {
            var negated = false
            while true {
                if take(["not"]) { negated.toggle() } else if rest.first == "!" { rest.removeFirst(); negated.toggle(); skip() } else { break }
            }
            guard rest.first == "(" else { return term(negated) }
            rest.removeFirst()
            guard level < Self.mostDepth else { issue = "There are too many parentheses"; rest = ""; return nil }
            let node = either(level + 1)
            skip()
            if rest.first == ")" { rest.removeFirst() } else { issue = issue ?? "A ( needs a )" }
            return node.map { negated ? .not($0) : $0 }
        }

        private mutating func term(_ negated: Bool) -> Node? {
            func ends(_ c: Character) -> Bool { c == " " || c == ")" }
            if let list = list(negated) { return list }
            var field = Field.any
            if let colon = rest.prefix(while: { $0 != " " && $0 != "\"" && $0 != "/" }).firstIndex(of: ":") {
                let name = rest[..<colon].lowercased()
                if let known = ConnectionFilter.fields[name] {
                    field = known
                    rest = rest[rest.index(after: colon)...]
                } else if name.contains(where: { $0.isLetter && !$0.isHexDigit }), name.allSatisfy(\.isLetter) { unknownField = unknownField ?? name }
            }
            var values: [String] = [], patterns: [Pattern] = []
            if rest.first == "/" {
                rest.removeFirst()
                guard let pattern = ConnectionFilter.take(until: "/", from: &rest) else { issue = "The regular expression needs a closing /"; return nil }
                // An empty or broken expression should not hide everything while it is being typed.
                guard !pattern.isEmpty else { return nil }
                guard let regex = try? NSRegularExpression(pattern: pattern, options: .caseInsensitive) else {
                    issue = "The regular expression is not valid"
                    return nil
                }
                values = [pattern]
                patterns = [.regex(Expression(regex))]
            } else {
                while true {
                    if rest.first == "\"" {
                        rest.removeFirst()
                        values.append(ConnectionFilter.take(until: "\"", from: &rest) ?? { defer { rest = "" }; return String(rest) }())
                    } else {
                        let word = rest.prefix { !ends($0) && (field == .any || $0 != ",") }
                        rest = rest[word.endIndex...]
                        values.append(String(word))
                    }
                    guard field != .any, rest.first == "," else { break }
                    rest.removeFirst()
                }
                values.removeAll(where: \.isEmpty)
                patterns = read(values, field)
            }
            return add(field, patterns, negated, values)
        }

        private mutating func add(_ field: Field, _ patterns: [Pattern], _ negated: Bool, _ values: [String]) -> Node? {
            guard !patterns.isEmpty else { return nil }
            guard terms.count < Self.mostTerms else { issue = "The filter is too long"; return nil }
            terms.append(Term(field: field, patterns: patterns, negated: negated, values: values))
            return .term(terms.count - 1)
        }

        /// Such as `country in (se, no)`. Nil, with nothing read, when it is something else.
        private mutating func list(_ negated: Bool) -> Node? {
            let start = rest, word = rest.prefix(while: \.isLetter)
            guard let field = ConnectionFilter.fields[word.lowercased()], rest[word.endIndex...].first == " " else { return nil }
            rest = rest[word.endIndex...]
            let isNot = take(["not"])
            guard take(["in"]) else { rest = start; return nil }
            skip()
            guard let opening = rest.first, opening == "(" || opening == "{" else { rest = start; return nil }
            rest.removeFirst()
            let end: Character = opening == "(" ? ")" : "}"
            var values: [String] = []
            while true {
                rest = rest.drop { $0 == " " || $0 == "," }
                guard let next = rest.first else { issue = issue ?? "A \(opening) needs a \(end)"; break }
                if next == end { rest.removeFirst(); break }
                if next == "\"" {
                    rest.removeFirst()
                    values.append(ConnectionFilter.take(until: "\"", from: &rest) ?? { defer { rest = "" }; return String(rest) }())
                } else {
                    let value = rest.prefix { $0 != " " && $0 != "," && $0 != end }
                    rest = rest[value.endIndex...]
                    values.append(String(value))
                }
            }
            values.removeAll(where: \.isEmpty)
            if values.isEmpty { issue = issue ?? "The list is empty" }
            return add(field, read(values, field), negated != isNot, values)
        }

        private mutating func read(_ values: [String], _ field: Field) -> [Pattern] {
            values.compactMap { value in
                switch ConnectionFilter.pattern(value.lowercased(), field) {
                case .success(let pattern): return pattern
                case .failure(let problem): issue = issue ?? problem.description; return nil
                }
            }
        }
    }

    private struct Problem: Error { let description: String }

    /// What one value of a field looks for. The value is in lower case.
    private static func pattern(_ value: String, _ field: Field) -> Result<Pattern, Problem> {
        func oneOf(_ known: [String]) -> Result<Pattern, Problem> {
            known.contains(value) ? .success(.text(value)) : .failure(Problem(description: "\(field.rawValue): can be \(known.joined(separator: ", "))"))
        }
        switch field {
        case .country:
            let codes = Countries.find(value)
            return codes.isEmpty ? .failure(Problem(description: "There is no country called \(value)")) : .success(.countries(codes))
        case .to: return oneOf(["internet", "local"])
        case .encrypted, .mismatch, .doh: return oneOf(["yes", "no"])
        case .opener: return oneOf(["in", "out"])
        case .kind:
            // Still being typed is fine, but something that can never be found is not.
            return Kind.allCases.contains { $0.rawValue.contains(value) || $0.title.lowercased().contains(value) } ? .success(.text(value)) : .failure(Problem(description: "There is no kind called \(value)"))
        case .host:
            guard let network = network(value) else { return .success(.text(value)) }
            return .success(network)
        case .port, .localPort, .remotePort, .pid:
            guard let range = range(value, number: { Double($0) }, isWhole: true) else { return .failure(Problem(description: "\(field.rawValue): needs a number, such as 443, >1024 or 1-1024")) }
            return .success(range)
        case .sent, .received, .used:
            guard value.first == ">" || value.first == "<" || value.contains("-"), let range = range(value, number: size) else { return .failure(Problem(description: "\(field.rawValue): needs an amount, such as >10MB")) }
            return .success(range)
        case .lasted:
            guard value.first == ">" || value.first == "<" || value.contains("-"), let range = range(value, number: seconds) else { return .failure(Problem(description: "lasted: needs a time, such as >30m or >8h")) }
            return .success(range)
        case .day: return days(value).map { .success(.days($0)) } ?? .failure(Problem(description: "day: can be such as sat, mon-fri or weekend"))
        case .hour:
            let parts = value.split(separator: "-", omittingEmptySubsequences: false).map { Int($0) ?? -1 }
            guard (1...2).contains(parts.count), parts.allSatisfy({ (0...24).contains($0) }), parts[0] < 24 else { return .failure(Problem(description: "hour: needs hours from 0 to 24, such as 22-6")) }
            return .success(.hours(parts[0], parts.count == 2 ? parts[1] : parts[0] + 1))
        default: return .success(.text(value))
        }
    }

    /// Such as `>5`, `<=5`, `5-10` or `5`.
    private static func range(_ text: String, number: (Substring) -> Double?, isWhole: Bool = false) -> Pattern? {
        let rest = text.drop { "<>=".contains($0) }, sign = text[..<rest.startIndex]
        let parts = sign.isEmpty ? rest.split(separator: "-", omittingEmptySubsequences: false) : [rest]
        let numbers = parts.compactMap(number)
        guard numbers.count == parts.count, let first = numbers.first, first.isFinite, first >= 0 else { return nil }
        // Half a port is none, and less than half of one would be a range that ends before it begins, which Swift stops at.
        guard !isWhole || numbers.allSatisfy({ $0 == $0.rounded() }) else { return nil }
        switch sign {
        case ">": return .numbers((isWhole ? first + 1 : first.nextUp)...Double.infinity)
        case ">=": return .numbers(first...Double.infinity)
        case "<": return first == 0 ? nil : .numbers(0...(isWhole ? first - 1 : first.nextDown))
        case "<=": return .numbers(0...first)
        case "", "=": return numbers.count == 1 ? .numbers(first...first) : numbers.count == 2 && numbers[1] >= first && numbers[1].isFinite ? .numbers(first...numbers[1]) : nil
        default: return nil
        }
    }

    private static func measure(_ text: Substring, _ units: [String: Double]) -> Double? {
        let digits = text.prefix { $0.isASCII && $0.isNumber || $0 == "." }
        guard let number = Double(digits), let unit = units[String(text[digits.endIndex...])] else { return nil }
        return number * unit
    }
    /// The same units as everywhere else in Mother, where 1 KB is 1000 bytes.
    static func size(_ text: Substring) -> Double? { measure(text, ["": 1, "b": 1, "kb": 1e3, "k": 1e3, "mb": 1e6, "m": 1e6, "gb": 1e9, "g": 1e9, "tb": 1e12]) }
    private static func seconds(_ text: Substring) -> Double? { measure(text, ["": 1, "s": 1, "m": 60, "min": 60, "h": 3600, "d": 86400]) }

    private static let dayNames = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"]
    private static func days(_ value: String) -> Set<Int>? {
        if value == "weekend" || value == "weekends" { return [0, 6] }
        if value == "weekday" || value == "weekdays" { return [1, 2, 3, 4, 5] }
        let parts = value.split(separator: "-", omittingEmptySubsequences: false).map { part in part.count < 3 ? nil : dayNames.firstIndex { part.hasPrefix($0) } }
        guard (1...2).contains(parts.count), let first = parts[0], let last = parts.last! else { return nil }
        return Set((0...(last - first + 7) % 7).map { (first + $0) % 7 })
    }

    /// Such as 10.0.0.0/8 or 2606:4700::/32. Nil when it is something else.
    private static func network(_ value: String) -> Pattern? {
        let parts = value.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let bits = Int(parts[1]) else { return nil }
        let address = String(parts[0])
        var four = in_addr(), six = in6_addr()
        if inet_pton(AF_INET, address, &four) == 1 {
            guard (0...32).contains(bits) else { return nil }
            let mask: UInt32 = bits == 0 ? 0 : ~UInt32(0) << (32 - bits)
            return .network(.v4(UInt32(bigEndian: four.s_addr) & mask, mask: mask))
        }
        if inet_pton(AF_INET6, address, &six) == 1 {
            guard (0...128).contains(bits) else { return nil }
            let mHi: UInt64 = bits == 0 ? 0 : bits >= 64 ? ~UInt64(0) : ~UInt64(0) << (64 - bits)
            let mLo: UInt64 = bits <= 64 ? 0 : bits == 128 ? ~UInt64(0) : ~UInt64(0) << (128 - bits)
            return withUnsafeBytes(of: &six) { raw in
                let hi = UInt64(bigEndian: raw.loadUnaligned(fromByteOffset: 0, as: UInt64.self)) & mHi
                let lo = UInt64(bigEndian: raw.loadUnaligned(fromByteOffset: 8, as: UInt64.self)) & mLo
                return .network(.v6(hi, lo, maskHi: mHi, maskLo: mLo))
            }
        }
        return nil
    }

    /// Reads up to an ending that is not escaped. Returns nil, and empties the rest, if there is none.
    static func take(until end: Character, from rest: inout Substring) -> String? {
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

    // MARK: - Matching

    public func matches(_ c: Connection) -> Bool { root.map { matches($0, c) } ?? true }

    private func matches(_ node: Node, _ c: Connection) -> Bool {
        switch node {
        case .term(let i): terms[i].patterns.contains { Self.matches(terms[i].field, $0, c) } != terms[i].negated
        case .all(let nodes): nodes.allSatisfy { matches($0, c) }
        case .any(let nodes): nodes.contains { matches($0, c) }
        case .not(let node): !matches(node, c)
        }
    }

    private static func matches(_ field: Field, _ pattern: Pattern, _ c: Connection) -> Bool {
        func has(_ text: String) -> Bool {
            switch pattern {
            case .text(let value): containsLowercased(text, value)
            case .regex(let regex): regex.matches(text)
            default: false
            }
        }
        /// For codes, where part of a value means something else.
        func equals(_ text: String) -> Bool {
            switch pattern {
            case .text(let value): return equalsLowercased(text, value)
            case .countries(let codes):
                if text.utf8.allSatisfy({ $0 < 97 || $0 > 122 }) { return codes.contains(text) }
                return codes.contains(text.uppercased())
            default: return has(text)
            }
        }
        func number(_ value: @autoclosure () -> Double, _ text: @autoclosure () -> String = "") -> Bool { if case .numbers(let range) = pattern { range.contains(value()) } else { has(text()) } }
        func port(_ value: UInt16) -> Bool { number(Double(value), String(value)) }
        func hasHost() -> Bool {
            if case .network(let prefix) = pattern { return prefix.matches(c.flow.ip) }
            if has(c.flow.ip) { return true }
            if let host = c.flow.host { return has(host) }
            return false
        }
        func hasProto() -> Bool { has(c.flow.proto.rawValue) || has(c.flow.transport.rawValue) }
        func isYes(_ yes: Bool, _ word: String) -> Bool { if case .text(let value) = pattern { (value == word) == yes } else { false } }
        return switch field {
        case .process: has(c.flow.app) || (c.flow.process != c.flow.app && has(c.flow.process))
        case .path: has(c.flow.path)
        case .host: hasHost()
        case .port:
            // This Mac's own port is almost always a high number picked at random, so it says nothing about what is more or less than something.
            if case .numbers(let range) = pattern, range.lowerBound != range.upperBound { port(c.flow.port) } else { port(c.flow.port) || port(c.flow.localPort) }
        case .localPort: port(c.flow.localPort)
        case .remotePort: port(c.flow.port)
        case .source: has(c.flow.localIP)
        case .proto: hasProto()
        case .state: has(c.stateName)
        case .country: equals(c.flow.country)
        case .owner: has(c.flow.owner)
        case .pid: number(Double(c.flow.pid), String(c.flow.pid))
        case .opener: c.flow.opener.map { equals($0 == .here ? "out" : "in") } ?? false
        case .list: c.flow.listed.map { has($0.rawValue) || $0.isHarmful && has("harmful") } ?? false
        case .kind: c.flow.service.map { has($0.kind.rawValue) || has($0.kind.title) } ?? false
        case .service: c.flow.service.map { has($0.name) } ?? false
        case .to: !c.flow.ip.isEmpty && isYes(c.flow.isNearby, "local")
        // When it is not known, it is neither.
        case .encrypted: c.flow.isCleartext ? isYes(false, "yes") : c.flow.looksEncrypted && isYes(true, "yes")
        case .ja4: c.flow.ja4.map(has) ?? false
        case .mismatch: isYes(c.flow.isHostMismatch, "yes")
        case .doh: isYes(SecurityCheck.isEncryptedDNS(c.flow), "yes")
        case .sent: number(c.stats.bytesOut)
        case .received: number(c.stats.bytesIn)
        case .used: number(c.stats.bytes)
        case .lasted: number(max((c.endedOn ?? Date().timeIntervalSince1970) - c.openedOn, 0))
        case .day: if case .days(let days) = pattern { days.contains(localTime(c.openedOn).day) } else { false }
        case .hour:
            if case .hours(let from, let to) = pattern { { hour in from < to ? hour >= from && hour < to : hour >= from || hour < to }(localTime(c.openedOn).hour) } else { false }
        case .any: has(c.flow.app) || (c.flow.process != c.flow.app && has(c.flow.process)) || hasHost() || hasProto() || has(c.stateName)
        }
    }

    /// Zero-allocation ASCII case-insensitive substring check (`needle` is already lowercased), with Unicode fallback.
    private static func containsLowercased(_ haystack: String, _ needle: String) -> Bool {
        if needle.isEmpty { return true }
        let h = haystack.utf8, n = needle.utf8
        if n.count > h.count {
            if h.allSatisfy({ $0 < 128 }) && n.allSatisfy({ $0 < 128 }) { return false }
            return haystack.lowercased().contains(needle)
        }
        guard h.allSatisfy({ $0 < 128 }) && n.allSatisfy({ $0 < 128 }) else {
            return haystack.lowercased().contains(needle)
        }
        let result: Bool?? = h.withContiguousStorageIfAvailable { hBuf in
            n.withContiguousStorageIfAvailable { nBuf in
                let hCount = hBuf.count, nCount = nBuf.count
                let first = nBuf[0]
                let limit = hCount - nCount
                var i = 0
                while i <= limit {
                    var b = hBuf[i]
                    if b >= 65 && b <= 90 { b &+= 32 }
                    if b == first {
                        var j = 1
                        while j < nCount {
                            var hb = hBuf[i + j]
                            if hb >= 65 && hb <= 90 { hb &+= 32 }
                            if hb != nBuf[j] { break }
                            j += 1
                        }
                        if j == nCount { return true }
                    }
                    i += 1
                }
                return false
            }
        }
        return (result ?? nil) ?? haystack.lowercased().contains(needle)
    }

    /// Zero-allocation ASCII case-insensitive equality (`needle` is already lowercased), with Unicode fallback.
    private static func equalsLowercased(_ text: String, _ needle: String) -> Bool {
        let a = text.utf8, b = needle.utf8
        guard a.allSatisfy({ $0 < 128 }) && b.allSatisfy({ $0 < 128 }) else {
            return text.lowercased() == needle
        }
        guard a.count == b.count else { return false }
        var ai = a.startIndex, bi = b.startIndex
        while ai < a.endIndex {
            var c = a[ai]
            if c >= 65 && c <= 90 { c &+= 32 }
            if c != b[bi] { return false }
            a.formIndex(after: &ai); b.formIndex(after: &bi)
        }
        return true
    }

    /// The hour and the day of the week where the Mac is. Worked out without a calendar, as it may be asked for every line of a long history.
    private static func localTime(_ date: Double) -> (hour: Int, day: Int) {
        var seconds = time_t(date.isFinite ? date.rounded(.down) : 0), parts = tm()
        localtime_r(&seconds, &parts)
        return (Int(parts.tm_hour), Int(parts.tm_wday))
    }
}

/// Finds countries by code or name, in English and in the user's language.
enum Countries {
    private static let names: [(name: String, code: String)] = {
        let codes = Locale.Region.isoRegions.map(\.identifier).filter { $0.count == 2 && $0.allSatisfy(\.isLetter) }
        return [Locale(identifier: "en"), Locale.current].flatMap { locale in codes.compactMap { code in locale.localizedString(forRegionCode: code).map { ($0.lowercased(), code) } } }
            // macOS calls it China mainland, and some others by longer names than most do.
            + [("china", "CN"), ("kina", "CN"), ("usa", "US"), ("holland", "NL"), ("hong kong", "HK"), ("macao", "MO")]
    }()
    /// The members of the European Union.
    static let union: Set<String> = ["AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE"]

    /// Codes in lower case, and what macOS calls them in English.
    static let all: [(value: String, detail: String)] = Set(names.map(\.code)).sorted().map { ($0.lowercased(), name($0)) }.sorted { $0.1 < $1.1 }

    /// `text` is in lower case. Empty when there is none.
    static func find(_ text: String) -> Set<String> {
        switch text {
        case "eu": return union
        case "uk": return ["GB"]
        case "unknown": return [""]
        case _ where text.count == 1 || text.count == 2 && text.allSatisfy { $0.isASCII && $0.isLetter }: return [text.uppercased()]
        default:
            let exact = names.filter { $0.name == text }
            return Set((exact.isEmpty ? names.filter { $0.name.contains(text) } : exact).map(\.code))
        }
    }

    static func name(_ code: String) -> String { code.isEmpty ? "not known" : code == "CN" ? "China" : Locale(identifier: "en").localizedString(forRegionCode: code) ?? code }
}
