import Foundation


/// Data hidden in lookups: each one carries a little in the name itself, and the answers bring some back.
public struct DNSTunnel: Sendable, Equatable {
    public let domain: String
    /// Different names, and how many letters they have held besides the domain.
    public let names: Int, letters: Int
    /// Kinds of questions that can bring a lot back, such as TXT.
    public let kinds: [String]
    public let example: String

    /// Fewer than this is an ordinary site with odd names. Advertising makes up some too, but does not send much that way.
    static let fewest = 40
    /// Ordinary lookups only want an address.
    private static let roomy: Set<String> = ["TXT", "NULL", "TYPE10", "CNAME", "MX", "SRV", "TYPE65399"]

    private struct Domain { var names: Set<String> = [], roomy: [String: Int] = [:] }

    /// The worst first. Names are never the same twice in a tunnel, they are long, and they look like nothing a person would think of.
    public static func find(in answers: some Sequence<DNSAnswer>) -> [DNSTunnel] {
        var domains: [String: Domain] = [:]
        for answer in answers {
            let host = answer.host.lowercased()
            // Looking for names of addresses and of things on the local network.
            guard !host.hasSuffix(".arpa"), !host.hasSuffix(".local") else { continue }
            let base = TargetResolver.baseDomain(host)
            guard host.count > base.count + 1, domains[base]?.names.contains(host) != true else { continue }
            domains[base, default: Domain()].names.insert(host)
            if roomy.contains(answer.kind) { domains[base]!.roomy[answer.kind, default: 0] += 1 }
        }
        return domains.compactMap { base, found -> DNSTunnel? in
            guard found.names.count >= fewest else { return nil }
            let parts = found.names.map { String($0.dropLast(base.count + 1)) }
            // The part that differs. Servers in data centres have long names too, but made of many short parts.
            let labels = parts.map { part -> String in
                let pieces: [Substring] = part.split(separator: ".")
                return String(pieces.max { $0.count < $1.count } ?? "")
            }
            let odd = labels.filter { $0.count >= 24 && spread($0) >= 3.3 }, roomy = found.roomy.values.reduce(0, +)
            // Long names for most of it, or shorter ones that ask for a lot back.
            let isLong = odd.count >= fewest && odd.count * 2 >= parts.count && odd.reduce(0) { $0 + $1.count } >= 3000
            let isRoomy = roomy >= fewest && labels.count { $0.count >= 12 && spread($0) >= 3 } * 2 >= parts.count
            guard isLong || isRoomy else { return nil }
            return DNSTunnel(domain: base, names: parts.count, letters: parts.reduce(0) { $0 + $1.count }, kinds: found.roomy.keys.sorted(), example: found.names.max { ($0.count, $1) < ($1.count, $0) } ?? "")
        }.sorted { ($1.letters, $0.domain) < ($0.letters, $1.domain) }
    }

    /// Bits per letter. Words have around 3, and what is encoded nears 5 as it gets longer.
    static func spread(_ text: String) -> Double {
        var counts = [Int](repeating: 0, count: 128), all = 0
        for c in text.utf8 where c != 46 && c < 128 { counts[Int(c)] += 1; all += 1 }
        guard all > 0 else { return 0 }
        return counts.reduce(0.0) { sum, n in
            guard n > 0 else { return sum }
            let share = Double(n) / Double(all)
            return sum - share * log2(share)
        }
    }
}
