public enum RuleAction: Sendable { case allow, block }

/// What a rule applies to. A host name also covers all of its subdomains.
public struct RuleTarget: Hashable, Sendable {
    public let app: String?
    public let host: String?

    public init(app: String? = nil, host: String? = nil) {
        self.app = app?.lowercased()
        self.host = host?.lowercased()
    }
}

/// Simple rule book for the prototype. The most specific rule wins:
/// longest matching domain first, and for the same domain an app's own rule beats the general one.
/// Rules that only name an app are tried last.
public struct RuleStore: Sendable {
    private var rules: [RuleTarget: RuleAction] = [:]

    public init() {}
    public var count: Int { rules.count }

    /// Every rule in a stable order: app rules grouped together, general ones first.
    public var all: [(target: RuleTarget, action: RuleAction)] {
        rules.map { ($0.key, $0.value) }.sorted {
            ($0.0.app ?? "", $0.0.host ?? "") < ($1.0.app ?? "", $1.0.host ?? "")
        }
    }

    public mutating func remove(_ target: RuleTarget) { rules[target] = nil }

    public mutating func set(_ target: RuleTarget, _ action: RuleAction) {
        rules[target] = action
    }

    public func action(app: String, destination: String) -> RuleAction? {
        match(app: app, destination: destination)?.action
    }

    /// The rule that decides, together with what it says.
    public func match(app: String, destination: String) -> (target: RuleTarget, action: RuleAction)? {
        let app = app.lowercased()
        let host = destination.lowercased()
        var rest = Substring(host)
        while true {
            let suffix = String(rest)
            for target in [RuleTarget(app: app, host: suffix), RuleTarget(host: suffix)] {
                if let action = rules[target] { return (target, action) }
            }
            // An IP address has no parent domains.
            guard !Self.isAddress(host), let dot = rest.firstIndex(of: ".") else { break }
            rest = rest[rest.index(after: dot)...]
        }
        let target = RuleTarget(app: app)
        return rules[target].map { (target, $0) }
    }

    public static func isAddress(_ s: String) -> Bool {
        s.contains(":") || (!s.isEmpty && s.allSatisfy { $0 == "." || ("0"..."9").contains($0) })
    }
}
