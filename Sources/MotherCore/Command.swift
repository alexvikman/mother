public enum Command: Equatable, Sendable {
    case rule(RuleAction, String)
    case filter(String)
    case theme(String)
    case ask
    case help

    /// Returns nil if the line cannot be understood.
    public static func parse(_ line: String) -> Command? {
        let parts = line.lowercased().split(separator: " ", maxSplits: 1).map(String.init)
        guard let verb = parts.first else { return nil }
        let argument = parts.count > 1 ? parts[1].trimmed : ""

        switch verb {
        case "block": return argument.isEmpty ? nil : .rule(.block, argument)
        case "allow": return argument.isEmpty ? nil : .rule(.allow, argument)
        case "filter": return .filter(argument)
        case "theme": return argument.isEmpty ? nil : .theme(argument)
        case "ask": return .ask
        case "help", "?": return .help
        default: return nil
        }
    }
}

public enum TargetResolver {
    /// Turns what the user typed into rules: an app, a domain, or a word found in known domains.
    public static func resolve(_ text: String, apps: [String], hosts: [String]) -> [RuleTarget] {
        let text = text.lowercased()
        if let app = matchApp(text, in: apps) { return [RuleTarget(app: app)] }
        if text.contains(".") { return [RuleTarget(host: text)] }

        let domains = Set(hosts.filter { !RuleStore.isAddress($0) }.map(baseDomain))
        return domains
            .filter { $0.split(separator: ".").first?.contains(text) == true }
            .sorted()
            .map { RuleTarget(host: $0) }
    }

    public static func matchApp(_ text: String, in apps: [String]) -> String? {
        let text = text.lowercased()
        guard !text.isEmpty else { return nil }
        return apps.first { $0.lowercased() == text } ?? apps.first { $0.lowercased().hasPrefix(text) }
    }

    /// What someone can own, such as example.com or example.co.uk. Goes by how countries usually divide their names, which is right for nearly
    /// all. The full list of exceptions is long and changes every week.
    public static func baseDomain(_ host: String) -> String {
        let parts = host.lowercased().split(separator: ".")
        let isDivided = parts.count > 2 && parts[parts.count - 1].utf8.count == 2 && shared.contains(String(parts[parts.count - 2]))
        return parts.suffix(isDivided ? 3 : 2).joined(separator: ".")
    }

    /// What countries put before their own two letters for companies, schools and so on.
    private static let shared: Set<String> = ["co", "com", "net", "org", "edu", "gov", "gob", "gouv", "gub", "govt", "go", "mil", "ac", "or", "ne", "nom", "ltd", "plc", "sch", "nhs", "police", "asn", "id", "ad", "ed", "gr", "lg", "gen", "school", "ind", "firm", "res", "nic"]
}

extension String {
    var trimmed: String {
        var s = Substring(self)
        while s.first == " " { s.removeFirst() }
        while s.last == " " { s.removeLast() }
        return String(s)
    }
}
