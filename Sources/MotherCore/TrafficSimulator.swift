import Foundation

/// Small, fast and repeatable random number generator.
public struct SplitMix64: RandomNumberGenerator, Sendable {
    private var state: UInt64
    public init(seed: UInt64) { state = seed }
    public mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

/// Made-up traffic that behaves roughly like an ordinary Mac. Reads nothing from the real network.
public struct TrafficSimulator: Sendable {
    enum Profile: Sendable { case stream, burst, chat, upload }

    struct Endpoint: Sendable {
        let host: String?
        let ip: String
        let country: String
        var owner = ""
        let profile: Profile
        var port: UInt16 = 443
        var transport = Transport.tcp
        var proto = AppProtocol.https
        /// How connecting fails, when it does.
        var failure: CloseReason?
    }

    struct AppModel: Sendable {
        let name: String
        /// Connections are spread over these.
        let pids: [Int32]
        /// Approximate number of simultaneous connections.
        let target: Int
        var endpoints: [Endpoint]
    }

    struct Live: Sendable {
        let flow: Flow
        let profile: Profile
        let base: Double
        /// Milliseconds.
        let distance: Double
        let failure: CloseReason?
        var age = 0.0
        let lifetime: Double
        var stats = FlowStats()
    }

    public private(set) var rules: RuleStore
    public private(set) var pending: Flow?
    private var pendingEndpoint: Endpoint?
    private var apps: [AppModel]
    private var unknown: [(app: String, endpoint: Endpoint)]
    private var live: [UInt64: Live] = [:]
    private var rng: SplitMix64
    private var nextID: UInt64 = 1
    private var untilAsk: Double
    private var nextPort: UInt16 = 49_152

    public init(seed: UInt64 = 1999, firstAskAfter: Double = 14) {
        rng = SplitMix64(seed: seed)
        apps = Self.defaultApps
        unknown = Self.defaultUnknown
        untilAsk = firstAskAfter
        rules = RuleStore()
        for host in ["doubleclick.net", "app-measurement.com", "scorecardresearch.com"] {
            rules.set(RuleTarget(host: host), .block)
        }
    }

    public var appNames: [String] { apps.map(\.name) }
    public var knownHosts: [String] {
        apps.flatMap { $0.endpoints.compactMap(\.host) } + unknown.compactMap(\.endpoint.host)
    }

    // MARK: - Time step

    public mutating func tick(_ dt: Double) -> [FlowEvent] {
        var events: [FlowEvent] = []

        for id in live.keys.sorted() {
            guard var item = live[id] else { continue }
            item.age += dt
            if item.age >= item.lifetime {
                live[id] = nil
                let dropped = Double.random(in: 0..<1, using: &rng) < 0.03
                events.append(.closed(id, item.failure ?? (dropped ? .reset : .finished)))
                continue
            }
            updateStats(&item, dt)
            live[id] = item
            events.append(.updated(id, item.stats))
        }

        var counts: [String: Int] = [:]
        for item in live.values { counts[item.flow.app, default: 0] += 1 }
        for app in apps {
            let missing = app.target - counts[app.name, default: 0]
            // The fewer connections the app has, the likelier it is to open a new one.
            let chance = (0.03 + Double(max(missing, 0)) * 0.25) * dt
            if Double.random(in: 0..<1, using: &rng) < chance {
                open(app, &events)
            }
        }

        if pending == nil {
            untilAsk -= dt
            if untilAsk <= 0 { events += askNow() }
        }
        return events
    }

    /// Fills up to the normal level at once, so the interface does not start empty.
    public mutating func prefill() -> [FlowEvent] {
        var events: [FlowEvent] = []
        for app in apps {
            for _ in 0..<app.target { open(app, &events) }
        }
        return events
    }

    // MARK: - Rules and decisions

    public mutating func removeRule(_ target: RuleTarget) { rules.remove(target) }

    /// Adds rules and cuts open connections that are no longer allowed.
    public mutating func apply(_ targets: [RuleTarget], _ action: RuleAction) -> [FlowEvent] {
        for target in targets { rules.set(target, action) }
        var events: [FlowEvent] = []
        for id in live.keys.sorted() {
            guard let flow = live[id]?.flow,
                  rules.action(app: flow.app, destination: flow.destination) == .block else { continue }
            live[id] = nil
            events.append(.blocked(flow))
        }
        // A rule may answer the pending question.
        if let flow = pending, let verdict = rules.action(app: flow.app, destination: flow.destination) {
            events += decide(verdict, remember: false)
        }
        return events
    }

    public mutating func askNow() -> [FlowEvent] {
        guard pending == nil else { return [] }
        guard let index = unknown.firstIndex(where: {
            rules.action(app: $0.app, destination: $0.endpoint.host ?? $0.endpoint.ip) == nil
        }) else {
            untilAsk = .infinity
            return []
        }
        let (app, endpoint) = unknown.remove(at: index)
        let flow = makeFlow(app, endpoint)
        pending = flow
        pendingEndpoint = endpoint
        return [.undecided(flow)]
    }

    public mutating func decide(_ action: RuleAction, remember: Bool) -> [FlowEvent] {
        guard let flow = pending, let endpoint = pendingEndpoint else { return [] }
        pending = nil
        pendingEndpoint = nil
        untilAsk = Double.random(in: 40...70, using: &rng)

        if remember {
            rules.set(RuleTarget(app: flow.app, host: flow.destination), action)
            // The app keeps trying, so the rule is visible in practice.
            if let i = apps.firstIndex(where: { $0.name == flow.app }) { apps[i].endpoints.append(endpoint) }
        } else {
            unknown.append((flow.app, endpoint))
        }
        guard action == .allow else { return [.blocked(flow)] }
        start(flow, endpoint)
        return [.opened(flow)]
    }

    // MARK: - Internals

    private mutating func makeFlow(_ app: String, _ e: Endpoint) -> Flow {
        nextPort = nextPort == .max ? 49_152 : nextPort + 1
        defer { nextID += 1 }
        let pids = apps.first { $0.name == app }?.pids ?? [0]
        return Flow(id: nextID, app: app, pid: pids[Int(nextID % UInt64(pids.count))], transport: e.transport, proto: e.proto,
                    host: e.host, ip: e.ip, port: e.port, localIP: "192.168.1.20", localPort: nextPort, country: e.country, owner: e.owner)
    }

    private mutating func open(_ app: AppModel, _ events: inout [FlowEvent]) {
        guard let endpoint = app.endpoints.randomElement(using: &rng) else { return }
        let flow = makeFlow(app.name, endpoint)
        if let host = endpoint.host { events.append(.dns(lookUp(host, app.name))) }
        if rules.action(app: flow.app, destination: flow.destination) == .block {
            events.append(.blocked(flow))
        } else {
            start(flow, endpoint)
            events.append(.opened(flow))
        }
    }

    private mutating func lookUp(_ host: String, _ app: String) -> DNSAnswer {
        let roll = Double.random(in: 0..<1, using: &rng)
        let outcome: DNSAnswer.Outcome = roll < 0.01 ? .timeout : roll < 0.025 ? .serverFailure : .ok
        let latency = outcome == .timeout ? 5000 : Double.random(in: 4...38, using: &rng)
        return DNSAnswer(app: app, host: host, outcome: outcome, latency: latency, server: "192.168.1.1")
    }

    private mutating func start(_ flow: Flow, _ endpoint: Endpoint) {
        let profile = endpoint.profile
        let spread = Double.random(in: 0.3...1.8, using: &rng)
        let (base, life): (Double, ClosedRange<Double>) = switch profile {
        case .stream: (700_000, 40...140)
        case .burst: (2_400_000, 8...40)
        case .chat: (2_500, 30...160)
        case .upload: (420_000, 25...90)
        }
        let distance = Self.distances[flow.country, default: 90] * Double.random(in: 0.9...1.3, using: &rng)
        // A refusal comes back at once, silence takes a few seconds to give up on.
        let lifetime = switch endpoint.failure {
        case .refused: 0.3
        case .timedOut: 6.0
        default: Double.random(in: life, using: &rng)
        }
        live[flow.id] = Live(flow: flow, profile: profile, base: base * spread, distance: distance,
                             failure: endpoint.failure, lifetime: lifetime)
    }

    private mutating func updateStats(_ item: inout Live, _ dt: Double) {
        guard item.failure == nil, item.age * 1000 >= item.distance else { return }
        item.stats.state = item.flow.transport == .tcp ? .established : .active
        let jitter = item.distance * Double.random(in: 0.95...1.25, using: &rng)
        item.stats.roundTrip = item.stats.roundTrip.map { $0 + (jitter - $0) * 0.1 } ?? jitter
        let noise = Double.random(in: 0.6...1.4, using: &rng)
        let level: Double = switch item.profile {
        case .stream, .upload: item.base * noise
        case .burst: item.base * noise * exp(-item.age / 4) + 300
        case .chat: Double.random(in: 0..<1, using: &rng) < 0.04 ? item.base * 14 : item.base * 0.1 * noise
        }
        let outShare = item.profile == .upload ? 0.95 : 0.06
        // Smooth the values, otherwise the numbers jump too much to be readable.
        let k = min(1, dt * 3)
        item.stats.rateIn += (level * (1 - outShare) - item.stats.rateIn) * k
        item.stats.rateOut += (level * outShare - item.stats.rateOut) * k
        item.stats.bytesIn += item.stats.rateIn * dt
        item.stats.bytesOut += item.stats.rateOut * dt
        item.stats.packetsIn += (item.stats.rateIn / 1300 + item.stats.rateOut / 2600) * dt
        item.stats.packetsOut += (item.stats.rateOut / 1300 + item.stats.rateIn / 2600) * dt
        // Long distances and fast transfers lose more.
        let loss = (item.distance / 4000 + item.stats.rate / 4e7) * dt
        if item.flow.transport == .tcp, Double.random(in: 0..<1, using: &rng) < loss {
            if Bool.random(using: &rng) { item.stats.resentBytes += 1300 } else { item.stats.outOfOrderBytes += 1300 }
        }
    }
}

extension TrafficSimulator {
    /// Round trip in milliseconds, as seen from Sweden.
    static let distances: [String: Double] = [
        "SE": 4, "DE": 24, "NL": 27, "BE": 29, "IE": 38, "RU": 46, "US": 112, "PA": 168, "CN": 260,
    ]

    private static func e(_ host: String, _ country: String, _ profile: Profile, _ port: UInt16 = 443,
                          _ proto: AppProtocol = .https, _ transport: Transport = .tcp,
                          fails failure: CloseReason? = nil) -> Endpoint {
        // A stable but made-up address per host name.
        var h: UInt64 = 0xcbf2_9ce4_8422_2325
        for byte in host.utf8 { h = (h ^ UInt64(byte)) &* 0x100_0000_01b3 }
        let ip = "\(23 + h % 170).\((h >> 8) % 256).\((h >> 16) % 256).\(1 + (h >> 24) % 254)"
        return Endpoint(host: host, ip: ip, country: country, profile: profile, port: port,
                        transport: transport, proto: proto, failure: failure)
    }

    static let defaultApps: [AppModel] = [
        AppModel(name: "Safari", pids: [812, 829], target: 16, endpoints: [
            e("www.apple.com", "US", .burst), e("www.svt.se", "SE", .burst), e("www.dn.se", "SE", .burst), e("neverssl.com", "US", .burst, 80, .http),
            e("sv.wikipedia.org", "NL", .burst), e("static.xx.fbcdn.net", "IE", .burst),
            e("graph.facebook.com", "IE", .chat), e("connect.facebook.net", "IE", .chat),
            e("stats.g.doubleclick.net", "US", .chat), e("sb.scorecardresearch.com", "US", .chat),
        ]),
        AppModel(name: "Chrome", pids: [1440, 1452, 1467], target: 15, endpoints: [
            e("www.youtube.com", "US", .burst, 443, .quic, .udp), e("rr3.googlevideo.com", "SE", .stream, 443, .quic, .udp),
            e("fonts.gstatic.com", "US", .burst), e("github.com", "DE", .burst),
            e("api.github.com", "DE", .chat), e("ad.doubleclick.net", "US", .chat),
            e("app-measurement.com", "US", .chat),
        ]),
        AppModel(name: "Spotify", pids: [2207], target: 7, endpoints: [
            e("audio-fa.scdn.co", "SE", .stream), e("i.scdn.co", "SE", .burst),
            e("api-partner.spotify.com", "US", .chat), e("gew4-dealer.spotify.com", "BE", .chat),
        ]),
        AppModel(name: "Slack", pids: [1893], target: 7, endpoints: [
            e("wss-primary.slack.com", "US", .chat), e("files.slack.com", "US", .burst),
            e("edgeapi.slack.com", "IE", .chat),
        ]),
        AppModel(name: "Dropbox", pids: [701], target: 6, endpoints: [
            e("content.dropboxapi.com", "US", .upload), e("notify.dropboxapi.com", "US", .chat),
            e("lan-sync.example", "SE", .chat, 17500, .unknown, fails: .timedOut),
        ]),
        AppModel(name: "Mail", pids: [655], target: 5, endpoints: [
            e("imap.mail.me.com", "US", .chat, 993, .imap), e("smtp.mail.me.com", "US", .chat, 587, .smtp),
            e("outlook.office365.com", "IE", .chat),
        ]),
        AppModel(name: "Teams", pids: [3120], target: 8, endpoints: [
            e("teams.microsoft.com", "IE", .chat), e("worldaz.tr.teams.microsoft.com", "NL", .stream, 3478, .stun, .udp),
            e("upload.media.teams.microsoft.com", "NL", .upload),
        ]),
        AppModel(name: "Docker", pids: [4018, 4033], target: 5, endpoints: [
            e("registry-1.docker.io", "US", .burst), e("production.cloudflare.docker.com", "SE", .stream),
        ]),
        AppModel(name: "iCloud", pids: [388], target: 8, endpoints: [
            e("gateway.icloud.com", "US", .chat), e("p62-content.icloud.com", "SE", .upload),
            e("bag.itunes.apple.com", "SE", .burst), e("1-courier.push.apple.com", "IE", .chat, 5223, .push),
        ]),
        AppModel(name: "Terminal", pids: [5561], target: 4, endpoints: [
            e("ssh.github.com", "DE", .chat, 22, .ssh), e("registry.npmjs.org", "US", .burst),
            e("formulae.brew.sh", "US", .burst),
            e("db.staging.example", "DE", .chat, 5432, .postgres, fails: .refused),
        ]),
    ]

    static let defaultUnknown: [(app: String, endpoint: Endpoint)] = [
        ("Spotify", Endpoint(host: nil, ip: "35.186.224.25", country: "US", owner: "Google LLC", profile: .chat)),
        ("Mail", e("pixel.mailtrack.example", "RU", .chat)),
        ("Docker", e("telemetry.unknown-host.example", "CN", .upload)),
        ("Chrome", e("cdn.cryptominer.example", "PA", .stream)),
    ]
}
