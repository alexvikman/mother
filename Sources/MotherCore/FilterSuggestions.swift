import Foundation

extension ConnectionFilter {
    /// A way to go on with what is being written.
    public struct Suggestion: Sendable, Equatable {
        /// What would be written, such as `process:` or `Dropbox`.
        public let title: String
        /// What that is, when it does not say so itself.
        public let detail: String
        /// The whole text with this in it.
        public let text: String
    }

    /// What the end of a text is in the middle of: a word that may belong to a field.
    private struct Ending { var field: Field?, start: String.Index, word: String }

    /// Looks at what is being written at the end of `text`. `known` gives the values that have been seen in a field, the most common first.
    public static func suggestions(for text: String, most: Int = 8, known: (Field) -> [String]) -> [Suggestion] {
        guard let ending = ending(of: text), most > 0 else { return [] }
        func suggestion(_ title: String, _ detail: String, _ written: String) -> Suggestion { Suggestion(title: title, detail: detail, text: text[..<ending.start] + written) }
        if let field = ending.field {
            return values(of: field, like: ending.word, most: most, known: known).map { suggestion($0.value, $0.detail, written($0.value, field)) }
        }
        let word = ending.word.lowercased()
        guard !word.isEmpty else { return [] }
        var all = Field.allCases.compactMap { field in spellings(field).first { $0.hasPrefix(word) }.map { suggestion($0 + ":", field.title, $0 + ":") } }
        all = Array(all.prefix(most))
        // One letter is in nearly everything.
        for field in [Field.process, .host] where word.count > 1 {
            all += values(of: field, like: word, most: 4, known: known).map { let text = "\(field.rawValue):\(written($0.value, field))"; return suggestion(text, field.title, text) }
        }
        return Array(all.prefix(most))
    }

    /// Values that begin with a word, then those that have it somewhere. Without a word, the most common ones.
    public static func values(of field: Field, like word: String, most: Int, known: (Field) -> [String]) -> [(value: String, detail: String)] {
        let word = word.lowercased()
        var first: [(value: String, detail: String)] = [], second = first, seen: Set<String> = []
        for (value, detail) in choices(field, known) {
            let name = value.lowercased(), about = detail.lowercased()
            // What is already there in full is no suggestion.
            guard name != word, !name.isEmpty, seen.insert(name).inserted else { continue }
            if name.hasPrefix(word) || about.hasPrefix(word) { first.append((value, detail)) } else if name.contains(word) || about.contains(word) { second.append((value, detail)) }
            if first.count >= most { break }
        }
        return Array((first + second).prefix(most))
    }

    private static func choices(_ field: Field, _ known: (Field) -> [String]) -> [(value: String, detail: String)] {
        func plain(_ values: [String]) -> [(value: String, detail: String)] { values.map { ($0, "") } }
        switch field {
        case .kind: return Kind.allCases.map { ($0.rawValue, $0.title.lowercased() == $0.rawValue ? "" : $0.title) }.sorted { $0.0 < $1.0 }
        case .list: return [("tracker", "Trackers"), ("harmful", "Harmful sites"), ("phishing", ""), ("malware", "")]
        case .to: return [("internet", ""), ("local", "The local network")]
        case .encrypted, .mismatch, .doh: return plain(["yes", "no"])
        case .opener: return [("in", "The other side"), ("out", "This Mac")]
        case .country: return known(.country).map { ($0.lowercased(), Countries.name($0)) } + [("eu", "The European Union"), ("unknown", "")] + Countries.all
        case .day: return plain(["weekend", "weekday", "mon", "tue", "wed", "thu", "fri", "sat", "sun", "mon-fri"])
        case .hour: return plain(["22-6", "8-17"])
        case .sent, .received, .used: return plain([">1MB", ">10MB", ">100MB", ">1GB"])
        case .lasted: return plain([">10m", ">1h", ">8h"])
        case .any, .path, .source, .pid, .localPort: return []
        case .process, .host, .port, .remotePort, .proto, .state, .owner, .service, .ja4: return plain(known(field))
        }
    }

    /// The field's own name, and then others that mean the same.
    private static func spellings(_ field: Field) -> [String] {
        field == .any ? [] : [field.rawValue] + fields.filter { $0.value == field && $0.key != field.rawValue }.keys.sorted()
    }

    /// Nil when there is nothing to go on with, such as after a space or inside a regular expression.
    private static func ending(of text: String) -> Ending? {
        var at = text.startIndex, last: [String] = []
        /// The field of a list in parentheses, such as after `country in (`.
        var list: (field: Field, end: Character)?
        while true {
            while at < text.endIndex, text[at] == " " || list != nil && text[at] == "," { at = text.index(after: at) }
            guard at < text.endIndex else { return list.map { Ending(field: $0.field, start: at, word: "") } }
            let c = text[at]
            if let open = list, c == open.end { list = nil; last = []; at = text.index(after: at); continue }
            if list == nil, "(){!".contains(c) {
                if c == "(" || c == "{", last.last == "in", let field = fields[last.dropLast().last { $0 != "not" } ?? ""] { list = (field, c == "(" ? ")" : "}") }
                last = []
                at = text.index(after: at)
                continue
            }
            // One word, which may be a field and several values.
            var field = list?.field, start = at
            func ends(_ c: Character) -> Bool { c == " " || c == (list?.end ?? ")") || c == "," && list != nil }
            while at < text.endIndex, !ends(text[at]) {
                if text[at] == ":", field == nil, let known = fields[text[start..<at].lowercased()] {
                    field = known
                    start = text.index(after: at)
                } else if text[at] == ",", field != nil { start = text.index(after: at) } else if at == start, text[at] == "\"" || text[at] == "/" && list == nil {
                    let mark = text[at]
                    var rest = text[text.index(after: at)...]
                    guard take(until: mark, from: &rest) != nil else {
                        return mark == "/" ? nil : Ending(field: field, start: start, word: String(text[text.index(after: at)...]))
                    }
                    at = rest.startIndex
                    // Nothing can be added to what has been closed.
                    if at == text.endIndex { return nil }
                    continue
                }
                at = text.index(after: at)
            }
            if at == text.endIndex { return Ending(field: field, start: start, word: String(text[start...])) }
            last.append(text[start..<at].lowercased())
        }
    }
}

extension ConnectionTracker {
    /// What has been seen in a field, the most common first.
    public func known(_ field: ConnectionFilter.Field) -> [String] {
        var counts: [String: Int] = [:]
        func count(_ c: Connection) {
            let f = c.flow
            switch field {
            case .process: counts[f.app, default: 0] += 1
            case .host:
                guard let host = f.host else { return }
                counts[host, default: 0] += 1
                let base = TargetResolver.baseDomain(host)
                if base != host { counts[base, default: 0] += 1 }
            case .port, .remotePort: if f.port > 0 { counts["\(f.port)", default: 0] += 1 }
            case .proto: counts[f.proto == .unknown ? f.transport.rawValue : f.proto.rawValue, default: 0] += 1
            case .state: counts[c.stateName, default: 0] += 1
            case .country: counts[f.country, default: 0] += 1
            case .owner: counts[f.owner, default: 0] += 1
            case .service: counts[f.service?.name ?? "", default: 0] += 1
            case .ja4: if let fp = f.ja4 { counts[fp, default: 0] += 1 }
            default: break
            }
        }
        connections.values.forEach(count)
        history.forEach(count)
        counts[""] = nil
        return counts.sorted { ($1.value, $0.key) < ($0.value, $1.key) }.map(\.key)
    }
}
