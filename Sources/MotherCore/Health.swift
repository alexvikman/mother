/// What the traffic says about how well things work.
extension ConnectionTracker {
    /// Leaves out what the source cannot know, instead of calling it healthy.
    public func findings(window: Double = 300) -> [Finding] {
        let since = clock - window, name = window < 120 ? "\(Int(window)) s" : window < 3600 ? "\(Int(window / 60)) min" : "\(Int(window / 3600)) h"
        // Single pass over live connections and non-restored history instead of repeatedly materializing `watched` and scanning `openConnections`.
        var poor: [Connection] = [], stalled: [Connection] = [], sent = 0.0, resent = 0.0
        var cleartext: [Connection] = [], weak: [Connection] = [], trackers: [Connection] = []
        var recentWatched: [Connection] = [], dohFound: [Connection] = [], sniMismatched: [Connection] = []
        for c in connections.values {
            if c.isOpen {
                if c.stats.isLossy { poor.append(c) }
                sent += c.stats.bytesOut; resent += c.stats.resentBytes
                if c.isStalled(at: clock) { stalled.append(c) }
                if c.flow.isCleartext { cleartext.append(c) }
                if seesPackets && c.flow.weakness != nil { weak.append(c) }
                if c.flow.listed == .tracker { trackers.append(c) }
            }
            if c.openedAt >= since {
                recentWatched.append(c)
                if SecurityCheck.isEncryptedDNS(c.flow) && !SecurityCheck.dohNormalApps.contains(c.flow.appKey) { dohFound.append(c) }
                if seesPackets && c.flow.isHostMismatch { sniMismatched.append(c) }
            }
        }
        for c in history where !c.isRestored {
            if c.openedAt >= since {
                recentWatched.append(c)
                if SecurityCheck.isEncryptedDNS(c.flow) && !SecurityCheck.dohNormalApps.contains(c.flow.appKey) { dohFound.append(c) }
                if seesPackets && c.flow.isHostMismatch { sniMismatched.append(c) }
            }
        }
        let common = [handshakeFinding(since, name), qualityFinding(poor: poor, stalled: stalled, sent: sent, resent: resent), crowdingFinding(since, name), cleartextFinding(cleartext)]
        guard seesPackets else {
            return common + [scanFinding(recentWatched, name), dohFinding(dohFound, name), listFinding(since, name, trackers: trackers)].compactMap { $0 }
        }
        // Single pass over notices instead of five separate scans.
        var refusals: [(Flow, Refusal)] = [], passwords: [(Flow, String)] = [], webErrors: [(Flow, Int)] = []
        var undelivered: [(Flow, Undelivered)] = [], tunnelTries: [(flow: Flow, isAnswered: Bool)] = []
        for item in notices where item.time >= since {
            switch item.notice {
            case .refused(let why): refusals.append((item.flow, why))
            case .password(let how): passwords.append((item.flow, how))
            case .webError(let code): webErrors.append((item.flow, code))
            case .undelivered(let why): undelivered.append((item.flow, why))
            case .tunnel(let isAnswered): tunnelTries.append((item.flow, isAnswered))
            }
        }
        return common + [resetFinding(since, name), dnsFinding(since, name), weakFinding(weak), refusalFinding(refusals, name), passwordFinding(passwords, name), webFinding(webErrors, name), guessFinding(since, name), undeliveredFinding(undelivered, name),
                         conflictFinding(since, name)] + [tunnelFinding(tunnelTries, name), smuggleFinding, icmpFinding(since, name), dohFinding(dohFound, name), sniMismatchFinding(sniMismatched, name), scanFinding(recentWatched, name), listFinding(since, name, trackers: trackers)].compactMap { $0 }
    }

    private func handshakeFinding(_ since: Double, _ window: String) -> Finding {
        let handshakes = handshakes.filter { $0.time >= since }
        let failed = handshakes.filter { $0.outcome != nil }
        let share = handshakes.isEmpty ? 0 : Double(failed.count) / Double(handshakes.count)
        return Finding(
            title: "TCP handshakes", severity: failed.isEmpty ? .good : share > 0.1 && failed.count > 2 ? .bad : .warning,
            verdict: failed.isEmpty ? "Healthy" : "Failing",
            summary: "\(failed.count) of \(handshakes.count) failed", window: window,
            evidence: grouped(failed.map { ($0.flow, $0.outcome!.rawValue) }))
    }

    private func resetFinding(_ since: Double, _ window: String) -> Finding {
        let resets = resets.filter { $0.time >= since }
        return Finding(title: "Resets", severity: resets.isEmpty ? .good : .warning, verdict: resets.isEmpty ? "None" : "Seen",
                summary: "\(Self.count(resets.count, "open connection")) cut by the other side", window: window,
                evidence: grouped(resets.map { ($0.flow, "Reset") }))
    }

    private func qualityFinding(poor: [Connection], stalled: [Connection], sent: Double, resent: Double) -> Finding {
        let poor = poor.sorted { $0.stats.resentBytes > $1.stats.resentBytes }
        return Finding(title: "Flow quality", severity: poor.isEmpty && stalled.isEmpty ? .good : .warning, verdict: !stalled.isEmpty ? "Stalled" : poor.isEmpty ? "Good" : "Lossy",
                       summary: String(format: "%.1f%% of what was sent had to be sent again", sent > 0 ? resent / sent * 100 : 0)
                           + (stalled.isEmpty ? "" : ", \(Self.count(stalled.count, "connection")) \(stalled.count == 1 ? "waits" : "wait") for a receiver that is full"), window: "open now",
                       evidence: grouped(stalled.map { ($0.flow, "The receiver is full") }) + poor.map { .init(app: $0.flow.app, subject: $0.flow.endpoint,
                                                  detail: String(format: "%.0f%% resent", min($0.stats.resentBytes / max($0.stats.bytesOut, 1), 1) * 100), filter: Self.filter($0.flow)) })
    }

    /// One app that makes all others wait.
    private func crowdingFinding(_ since: Double, _ window: String) -> Finding {
        let times = crowding.episodes.filter { $0.end >= since }.sorted { $0.during - $0.before > $1.during - $1.before }
        return Finding(title: "Under load", severity: times.isEmpty ? .good : .warning, verdict: times.isEmpty ? "Good" : "Slow",
                       summary: times.first.map { "Answers took \(Int($0.during.rounded())) ms instead of \(Int($0.before.rounded())) ms while \($0.app) \($0.direction == .up ? "sent" : "received") much" } ?? "No app has made the others wait", window: window,
                       evidence: times.map { .init(app: $0.app, subject: $0.what.prefix(1).uppercased() + $0.what.dropFirst(), detail: "\($0.change), \($0.seconds < 90 ? "\(Int($0.seconds)) s" : "\(Int(($0.seconds / 60).rounded())) min")", filter: "process:\(Alert.quoted($0.app))") }, isOccasional: true)
    }

    private func dnsFinding(_ since: Double, _ window: String) -> Finding {
        let lookups = lookups.filter { $0.time >= since }
        let latencies = lookups.filter { $0.answer.outcome != .timeout }.map(\.answer.latency).sorted()
        // A name that does not exist is an answer too.
        let failed = lookups.filter { $0.answer.outcome == .serverFailure || $0.answer.outcome == .timeout }
        let share = lookups.isEmpty ? 0 : Double(failed.count) / Double(lookups.count)
        let latency = latencies.isEmpty ? "" : ", 95% answered within \(Int(latencies[min(latencies.count * 95 / 100, latencies.count - 1)])) ms"
        return Finding(title: "DNS", severity: failed.isEmpty ? .good : share > 0.2 ? .bad : .warning,
                       verdict: failed.isEmpty ? "Responsive" : "Failures",
                       summary: "\(Self.count(lookups.count, "lookup")), \(failed.count) failed\(latency)", window: window,
                       evidence: failed.map { .init(app: $0.answer.app, subject: $0.answer.host, detail: $0.answer.outcome.rawValue, filter: "") })
    }

    private func cleartextFinding(_ open: [Connection]) -> Finding {
        return Finding(title: "Unencrypted", severity: open.isEmpty ? .good : .warning, verdict: open.isEmpty ? "None" : "In use",
                       summary: "\(Self.count(open.count, "connection")) without encryption", window: "open now",
                       evidence: grouped(open.map { ($0.flow, $0.flow.proto.rawValue) }))
    }

    private func weakFinding(_ weak: [Connection]) -> Finding {
        return Finding(title: "Old encryption", severity: weak.isEmpty ? .good : .warning, verdict: weak.isEmpty ? "None" : "In use",
                       summary: "\(Self.count(weak.count, "connection")) with encryption that is no longer safe", window: "open now",
                       evidence: grouped(weak.map { ($0.flow, $0.flow.weakness!) }))
    }

    /// An app that does not trust a certificate is worth a look, as someone in between may be showing their own. A server that says no now and then is not.
    private func refusalFinding(_ failed: [(Flow, Refusal)], _ window: String) -> Finding {
        let distrusted = failed.count { $0.1.isDistrust && $0.1.opener == .here }, isGood = distrusted == 0 && failed.count < 10
        return Finding(title: "Failed encryption", severity: isGood ? .good : .warning, verdict: failed.isEmpty ? "None" : isGood ? "A few" : distrusted > 0 ? "Not trusted" : "Seen",
                       summary: failed.isEmpty ? "No encrypted connections have been refused" : "\(Self.count(failed.count, "connection")) refused"
                           + (distrusted > 0 ? ", \(distrusted) as this Mac did not trust the certificate" : ""), window: window,
                       evidence: grouped(failed.map { ($0.0, $0.1.description) }), isOccasional: true)
    }

    /// Passwords that anyone along the way could have read.
    private func passwordFinding(_ sent: [(Flow, String)], _ window: String) -> Finding {
        return Finding(title: "Passwords", severity: sent.isEmpty ? .good : sent.contains { !$0.0.isNearby } ? .bad : .warning, verdict: sent.isEmpty ? "Safe" : "Exposed",
                       summary: sent.isEmpty ? "None seen without encryption" : "\(Self.count(Set(sent.map(\.0.id)).count, "connection")) sent one without encryption", window: window,
                       evidence: grouped(sent), isOccasional: true)
    }

    /// Only what is sent without encryption can be read, so this is far from all.
    private func webFinding(_ errors: [(Flow, Int)], _ window: String) -> Finding {
        let broken = errors.count { $0.1 >= 500 }, refused = errors.count - broken
        // A page that is missing now and then is nothing to worry about.
        let isGood = broken == 0 && refused < 10
        return Finding(title: "Web servers", severity: isGood ? .good : .warning, verdict: errors.isEmpty ? "Good" : isGood ? "A few errors" : "Errors",
                       summary: errors.isEmpty ? "No errors from those without encryption" : "\(broken) failed and \(refused) refused, of those without encryption", window: window,
                       evidence: grouped(errors.map { ($0.0, "\($0.1)\(Self.webErrors[$0.1].map { " " + $0 } ?? "")") }), isOccasional: true)
    }
    private static let webErrors = [400: "Bad request", 401: "Not signed in", 403: "Forbidden", 404: "Not found", 429: "Too many requests", 500: "Server error", 502: "Bad gateway", 503: "Unavailable", 504: "Gateway timeout"]

    /// A port where nobody listens is part of everyday life. The rest should not happen.
    private func undeliveredFinding(_ lost: [(Flow, Undelivered)], _ window: String) -> Finding {
        let connections = Set(lost.map(\.0.id)).count, isGood = connections < 10 && !lost.contains { $0.1 != .port }
        return Finding(title: "Undelivered", severity: isGood ? .good : .warning, verdict: lost.isEmpty ? "None" : isGood ? "A few" : "Seen",
                       summary: lost.isEmpty ? "The network has not turned anything away" : "The network turned away what \(Self.count(connections, "connection")) sent", window: window,
                       evidence: grouped(lost.map { ($0.0, $0.1.description) }), isOccasional: true)
    }

    /// Nil when no tunnel has been opened, which is most of the time.
    private func tunnelFinding(_ tries: [(flow: Flow, isAnswered: Bool)], _ window: String) -> Finding? {
        guard !tries.isEmpty else { return nil }
        let failed = tries.filter { !$0.isAnswered }
        // It may have been answered since.
        var latest: [UInt64: Bool] = [:]
        for item in tries { latest[item.flow.id] = item.isAnswered }
        return Finding(title: "VPN", severity: failed.isEmpty ? .good : latest.values.contains(false) ? .bad : .warning, verdict: failed.isEmpty ? "Answers" : "No answer",
                       summary: "\(failed.count) of \(Self.count(tries.count, "handshake")) got no answer", window: window,
                       evidence: grouped(failed.map { ($0.flow, "No answer, \($0.flow.proto.rawValue)") }), isOccasional: true)
    }

    /// Nil when nothing that has been contacted is on a list, or when there are no lists.
    private func listFinding(_ since: Double, _ window: String, trackers: [Connection]) -> Finding? {
        let harmful = harmful.filter { $0.time >= since }
        guard !harmful.isEmpty || !trackers.isEmpty else { return nil }
        func words(_ n: Int, _ what: String) -> String { "\(Self.count(n, "connection")) to \(what)" }
        return Finding(title: "Known names", severity: harmful.isEmpty ? .good : .bad, verdict: harmful.isEmpty ? "Trackers" : "Harmful",
                       summary: [harmful.isEmpty ? nil : words(harmful.count, "sites known for phishing or malware"), trackers.isEmpty ? nil : words(trackers.count, "known trackers")].compactMap { $0 }.joined(separator: ", "), window: harmful.isEmpty ? "open now" : window,
                       evidence: grouped(harmful.map { ($0.flow, "Known for \($0.flow.listed?.what ?? "harm")") }) + grouped(trackers.map { ($0.flow, "Tracker") }), isOccasional: true)
    }

    /// Nil when no lookups look like it, which is nearly always.
    private var smuggleFinding: Finding? {
        guard !tunnels.isEmpty else { return nil }
        return Finding(title: "Data in lookups", severity: .warning, verdict: "Suspected", summary: "Many long names that look made up, as when data is hidden in DNS", window: "1 h",
                       evidence: tunnels.map { .init(app: "", subject: "*.\($0.domain)", detail: Self.count($0.names, "name"), filter: "host:\($0.domain)") }, isOccasional: true)
    }

    /// Malware tries made-up names until one exists.
    private func guessFinding(_ since: Double, _ window: String) -> Finding {
        // Few addresses have a name, so looking for one in vain is normal.
        let missing = lookups.filter { $0.time >= since && $0.answer.outcome == .notFound && !$0.answer.host.hasSuffix(".arpa") }
        // The most names in any minute
        var counts: [String: Int] = [:], most = 0, first = 0
        for item in missing {
            counts[item.answer.host, default: 0] += 1
            while item.time - missing[first].time > 60 {
                let old = missing[first].answer.host
                counts[old] = counts[old] == 1 ? nil : counts[old]! - 1
                first += 1
            }
            most = max(most, counts.count)
        }
        let names = Set(missing.map(\.answer.host)), isMany = most >= Self.manyGuesses
        let places = Dictionary(grouping: names, by: TargetResolver.baseDomain).sorted { ($1.value.count, $0.key) < ($0.value.count, $1.key) }
        // A few can be read one by one, with the latest first. Of many, what they have in common says more.
        var latest: [String] = [], times: [String: Int] = [:]
        for item in missing.reversed() {
            if times[item.answer.host] == nil { latest.append(item.answer.host) }
            times[item.answer.host, default: 0] += 1
        }
        let few = latest.map { Finding.Evidence(app: "", subject: $0, detail: (Self.isSearch($0) ? "macOS looks for shared services" : "No such name") + (times[$0]! > 1 ? " ×\(times[$0]!)" : ""), filter: "") }
        return Finding(title: "Unknown names", severity: isMany ? .warning : .good, verdict: isMany ? "Many" : "Normal",
                       summary: names.isEmpty ? "All names that were looked up in the last \(window) exist" : "\(Self.count(names.count, "name")) that \(names.count == 1 ? "does" : "do") not exist" + (isMany ? ", \(most) within a minute" : ""), window: window,
                       evidence: !isMany ? few : places.map { .init(app: "", subject: $0.value.count == 1 ? $0.value[0] : "*.\($0.key)", detail: Self.count($0.value.count, "name"), filter: "") }, isOccasional: true)
    }

    /// Asked by macOS now and then, to find out if the network has a list of printers and the like. Few have.
    static func isSearch(_ name: String) -> Bool { ["b.", "db.", "lb.", "r.", "dr."].contains { name.lowercased().hasPrefix($0 + "_dns-sd._udp.") } }

    private static let manyGuesses = 20

    private func conflictFinding(_ since: Double, _ window: String) -> Finding {
        let found = conflicts.filter { $0.time >= since }
        let addresses = Dictionary(found.map { ($0.conflict.ip, $0.conflict) }, uniquingKeysWith: { $1 })
        return Finding(title: "Local network", severity: found.isEmpty ? .good : .bad, verdict: found.isEmpty ? "Good" : "Conflict",
                       summary: found.isEmpty ? "No devices use the same address" : "\(Self.count(addresses.count, "address", "addresses")) used by two devices at once", window: window,
                       evidence: addresses.values.sorted { $0.ip < $1.ip }.map { .init(app: "", subject: $0.ip, detail: $0.devices.joined(separator: " and "), filter: "") }, isOccasional: true)
    }

    /// Nil when no unusual ICMP, raw IP protocol or unusual link-layer traffic has been seen.
    private func icmpFinding(_ since: Double, _ window: String) -> Finding? {
        let icmp = icmpActivity.filter { $0.time >= since }, raw = rawProtocols.filter { $0.time >= since }, l2 = l2Activity.filter { $0.time >= since }
        guard !icmp.isEmpty || !raw.isEmpty || !l2.isEmpty else { return nil }
        let evidence = icmp.map { Finding.Evidence(app: "", subject: $0.item.ip, detail: "ICMP: \($0.item.packets) packets, max \($0.item.maxPayload) B", filter: "") }
            + raw.map { Finding.Evidence(app: "", subject: $0.item.ip, detail: "\($0.item.name): \($0.item.packets) packets", filter: "") }
            + l2.map { Finding.Evidence(app: "", subject: $0.item.name, detail: "to \($0.item.destination): \($0.item.packets) packets", filter: "") }
        return Finding(title: "Unusual IP traffic", severity: .warning, verdict: "Seen",
                       summary: "\(Self.count(icmp.count + raw.count + l2.count, "event")) outside normal TCP and UDP", window: window,
                       evidence: evidence, isOccasional: true)
    }

    /// Nil when only browsers or system DNS use encrypted DNS.
    private func dohFinding(_ found: [Connection], _ window: String) -> Finding? {
        guard !found.isEmpty else { return nil }
        return Finding(title: "DNS bypass", severity: .warning, verdict: "Encrypted",
                       summary: "\(Self.count(Set(found.map(\.flow.app)).count, "app")) bypassed macOS DNS with DoH or DoT", window: window,
                       evidence: grouped(found.map { ($0.flow, $0.flow.port == 853 ? "DNS-over-TLS" : "DNS-over-HTTPS") }), isOccasional: true)
    }

    /// Nil when TLS server names match DNS lookups.
    private func sniMismatchFinding(_ found: [Connection], _ window: String) -> Finding? {
        guard !found.isEmpty else { return nil }
        return Finding(title: "Name mismatch", severity: .warning, verdict: "Seen",
                       summary: "\(Self.count(found.count, "connection")) asked for a name that differed from DNS", window: window,
                       evidence: grouped(found.map { ($0.flow, "SNI differs from DNS") }), isOccasional: true)
    }

    /// Nil when no program has probed many ports or local hosts.
    private func scanFinding(_ recent: [Connection], _ window: String) -> Finding? {
        let found = SecurityCheck.scans(in: recent)
        guard !found.isEmpty else { return nil }
        return Finding(title: "Network scanning", severity: .warning, verdict: "Detected",
                       summary: "\(Self.count(found.count, "scan")) seen on the network", window: window,
                       evidence: found.map { .init(app: $0.app, subject: $0.target, detail: "\($0.count) \($0.kind == .ports ? "ports" : "hosts") in 1 min", filter: "process:\(Alert.quoted($0.app))") }, isOccasional: true)
    }

    /// Finds the connections that a piece of evidence is about.
    private static func filter(_ flow: Flow) -> String { "process:\"\(flow.app)\" host:\"\(flow.destination)\" dport:\(flow.port)" }

    private static func count(_ n: Int, _ noun: String, _ many: String? = nil) -> String { "\(n) \(n == 1 ? noun : many ?? noun + "s")" }

    private func grouped(_ items: [(Flow, String)]) -> [Finding.Evidence] {
        var counts: [Finding.Evidence: Int] = [:]
        for (flow, detail) in items {
            counts[.init(app: flow.app, subject: flow.endpoint, detail: detail, filter: Self.filter(flow)), default: 0] += 1
        }
        return counts.sorted { ($1.value, $0.key.subject, $0.key.detail) < ($0.value, $1.key.subject, $1.key.detail) }
            .map { .init(app: $0.key.app, subject: $0.key.subject, detail: $0.value == 1 ? $0.key.detail : "\($0.key.detail) ×\($0.value)", filter: $0.key.filter) }
    }
}

public struct Finding: Sendable {
    public enum Severity: Int, Sendable { case good, warning, bad }
    public struct Evidence: Sendable, Hashable {
        public let app, subject, detail: String
        /// Shows the connections it is about. Empty when there are none.
        public let filter: String
    }
    public let title: String
    public let severity: Severity
    public let verdict, summary, window: String
    public let evidence: [Evidence]
    /// Only worth a line in a summary when something has been found.
    public var isOccasional = false
}
