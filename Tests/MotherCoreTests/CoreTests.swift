import Foundation
import Testing
@testable import MotherCore

@Suite struct RuleTests {
    @Test func aFilterGivesUpInTime() {
        func item(_ host: String) -> Connection {
            var t = ConnectionTracker(step: 1)
            t.handle(.opened(Flow(id: 1, app: "App", pid: 7, host: host, ip: "9.9.9.9", port: 443)))
            return t.connection(1)!
        }
        let evil = ConnectionFilter("host:/^(a+)+$/"), name = item(String(repeating: "a", count: 60) + ".example")
        // How long it has worked, as the test may have to wait for others.
        let start = clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID)
        #expect(evil.issue == nil)
        for _ in 0..<100 { #expect(!evil.matches(name)) }
        #expect(clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID) - start < 1_000_000_000)
        #expect(evil.issue?.contains("too long") == true)
        // It does not start over after a while.
        Thread.sleep(forTimeInterval: 0.3)
        #expect(evil.issue?.contains("too long") == true && !evil.matches(name))
        let good = ConnectionFilter("host:/^a+\\.example$/")
        for _ in 0..<10_000 { _ = good.matches(name) }
        #expect(good.matches(name) && good.issue == nil)
    }

    @Test func hostRuleCoversSubdomainsOnly() {
        var rules = RuleStore()
        rules.set(RuleTarget(host: "facebook.com"), .block)
        #expect(rules.action(app: "Safari", destination: "graph.facebook.com") == .block)
        #expect(rules.action(app: "Safari", destination: "FACEBOOK.com") == .block)
        #expect(rules.action(app: "Safari", destination: "notfacebook.com") == nil)
    }

    @Test func mostSpecificRuleWins() {
        var rules = RuleStore()
        rules.set(RuleTarget(app: "Safari"), .block)
        rules.set(RuleTarget(host: "apple.com"), .allow)
        rules.set(RuleTarget(app: "Safari", host: "ads.apple.com"), .block)
        #expect(rules.action(app: "Safari", destination: "www.apple.com") == .allow)
        #expect(rules.action(app: "Safari", destination: "ads.apple.com") == .block)
        #expect(rules.action(app: "Mail", destination: "ads.apple.com") == .allow)
        #expect(rules.action(app: "Safari", destination: "svt.se") == .block)
    }

    @Test func addressesHaveNoParentDomain() {
        var rules = RuleStore()
        rules.set(RuleTarget(host: "224.25"), .block)
        #expect(rules.action(app: "X", destination: "35.186.224.25") == nil)
    }
}

@Suite struct CommandTests {
    @Test func parses() {
        #expect(Command.parse("block  Facebook ") == .rule(.block, "facebook"))
        #expect(Command.parse("allow svt.se") == .rule(.allow, "svt.se"))
        #expect(Command.parse("filter") == .filter(""))
        #expect(Command.parse("filter port:443 safari") == .filter("port:443 safari"))
        #expect(Command.parse("theme Matrix") == .theme("matrix") && Command.parse("theme") == nil)
        #expect(Command.parse("block") == nil)
        #expect(Command.parse("") == nil)
    }

    @Test func resolvesAppThenDomainThenWord() {
        let apps = ["Safari", "Spotify"], hosts = ["graph.facebook.com", "connect.facebook.net", "1.2.3.4"]
        #expect(TargetResolver.resolve("spot", apps: apps, hosts: hosts) == [RuleTarget(app: "spotify")])
        #expect(TargetResolver.resolve("x.se", apps: apps, hosts: hosts) == [RuleTarget(host: "x.se")])
        #expect(TargetResolver.resolve("facebook", apps: apps, hosts: hosts)
            == [RuleTarget(host: "facebook.com"), RuleTarget(host: "facebook.net")])
        #expect(TargetResolver.resolve("nonsense", apps: apps, hosts: hosts).isEmpty)
    }
}

@Suite struct SimulatorTests {
    @Test func sameSeedGivesSameTraffic() {
        func run() -> [UInt64] {
            var sim = TrafficSimulator(seed: 7)
            var ids: [UInt64] = []
            for _ in 0..<300 { for case .opened(let f) in sim.tick(0.1) { ids.append(f.id) } }
            return ids
        }
        #expect(run() == run())
        #expect(!run().isEmpty)
    }

    @Test func blockingCutsLiveFlowsAndStopsNewOnes() {
        var sim = TrafficSimulator()
        _ = sim.prefill()
        let cut = sim.apply([RuleTarget(app: "Safari")], .block)
        #expect(!cut.isEmpty)
        for _ in 0..<600 {
            for case .opened(let f) in sim.tick(0.1) { #expect(f.app != "Safari") }
        }
    }

    @Test func rememberedDecisionIsNotAskedAgain() {
        var sim = TrafficSimulator()
        guard case .undecided(let flow)? = sim.askNow().first else { Issue.record("no question"); return }
        #expect(sim.askNow().isEmpty)
        guard case .blocked? = sim.decide(.block, remember: true).first else { Issue.record("not blocked"); return }
        #expect(sim.pending == nil)
        #expect(sim.rules.action(app: flow.app, destination: flow.destination) == .block)
    }

    @Test func aRuleAnswersThePendingQuestion() {
        var sim = TrafficSimulator()
        guard case .undecided(let flow)? = sim.askNow().first else { Issue.record("no question"); return }
        _ = sim.apply([RuleTarget(app: flow.app)], .block)
        #expect(sim.pending == nil)
    }
}

@Suite struct RuleListTests {
    @Test func removedRuleNoLongerApplies() {
        var rules = RuleStore()
        let target = RuleTarget(app: "Safari", host: "svt.se")
        rules.set(target, .block)
        #expect(rules.match(app: "Safari", destination: "www.svt.se")?.target == target)
        rules.remove(target)
        #expect(rules.action(app: "Safari", destination: "www.svt.se") == nil)
        #expect(rules.all.isEmpty)
    }
}

@Suite struct TrackerTests {
    func flow(_ id: UInt64, _ app: String = "Safari", host: String? = "www.svt.se", port: UInt16 = 443,
              country: String = "SE", proto: AppProtocol = .https) -> Flow {
        Flow(id: id, app: app, pid: 1, proto: proto, host: host, ip: "1.2.3.4", port: port, country: country)
    }

    func stats(_ rateIn: Double, _ bytesIn: Double) -> FlowStats {
        var s = FlowStats()
        s.state = .established; s.rateIn = rateIn; s.bytesIn = bytesIn
        return s
    }

    @Test func endedConnectionsLingerThenDisappear() {
        var t = ConnectionTracker()
        t.handle(.opened(flow(1)))
        t.handle(.updated(1, stats(500, 1000)))
        t.advance(0.1)
        #expect(t.totalIn == 500)
        t.handle(.closed(1, .finished))
        t.advance(0.1)
        #expect(t.totalIn == 0)
        #expect(t.connections[1]?.stateName == "Closed")
        t.advance(ConnectionTracker.linger + 1)
        #expect(t.connections.isEmpty)
        #expect(t.processes["Safari"]?.total.down == 1000)
    }

    @Test func heldConnectionsComeFirstAndCanBeLetIn() {
        var t = ConnectionTracker()
        t.handle(.opened(flow(1, "Aaa")))
        t.handle(.undecided(flow(2, "Zzz")))
        #expect(t.sorted(by: .process, descending: false).map(\.id) == [2, 1])
        t.handle(.opened(flow(2, "Zzz")))
        #expect(t.sorted(by: .process, descending: false).map(\.id) == [1, 2])
    }

    @Test func failedHandshakeIsReportedButAnOrdinaryCloseIsNot() {
        var t = ConnectionTracker()
        t.handle(.opened(flow(1))); t.handle(.updated(1, stats(1, 1))); t.handle(.closed(1, .finished))
        #expect(t.findings()[0].severity == .good)
        t.handle(.opened(flow(2))); t.handle(.closed(2, .refused))
        #expect(t.findings()[0].severity == .warning)
        #expect(t.findings()[0].evidence.first?.detail == "Refused")
        // One failure can be anything. Several are a problem.
        for id in 3...4 as ClosedRange<UInt64> { t.handle(.opened(flow(id))); t.handle(.closed(id, .timedOut)) }
        #expect(t.findings()[0].severity == .bad)
    }

    @Test func blockedCountsOncePerConnection() {
        var t = ConnectionTracker()
        t.handle(.blocked(flow(1)))
        t.handle(.opened(flow(2))); t.handle(.blocked(flow(2)))
        #expect(t.blockedCount == 2)
        #expect(t.processes["Safari"]?.blocked == 2)
    }

    @Test func filters() {
        var t = ConnectionTracker()
        t.handle(.opened(flow(1)))
        t.handle(.opened(flow(2, "Chrome", host: "github.com", country: "DE")))
        t.handle(.opened(flow(3, "Terminal", host: nil, port: 22, country: "DE", proto: .ssh)))
        func ids(_ text: String) -> [UInt64] {
            t.sorted(by: .age, descending: false, where: ConnectionFilter(text)).map(\.id)
        }
        #expect(ids("") == [1, 2, 3])
        #expect(ids("process:chrome") == [2])
        #expect(ids("country:de !proto:ssh") == [2])
        #expect(ids("port:44") == [])
        #expect(ids("1.2.3.4") == [1, 2, 3])
        #expect(ids("SSH") == [3])
        #expect(ids("process:") == [1, 2, 3])
    }

    @Test func filtersByRegexQuotesAndPorts() {
        var t = ConnectionTracker()
        t.handle(.opened(flow(1)))
        t.handle(.opened(flow(2, "Microsoft Teams", host: "api.github.com")))
        t.handle(.opened(Flow(id: 3, app: "Chrome", host: "github.com", ip: "9.9.9.9", port: 8443, localIP: "10.0.0.2", localPort: 50_443)))
        func ids(_ text: String) -> [UInt64] {
            t.sorted(by: .age, descending: false, where: ConnectionFilter(text)).map(\.id)
        }
        #expect(ids("host:/^git/") == [3])
        #expect(ids("/GITHUB\\.com$/") == [2, 3])
        #expect(ids("process:/(safari|chrome)/ !port:8443") == [1])
        #expect(ids("port:/443/") == [1, 2, 3])
        #expect(ids("process:\"microsoft teams\"") == [2])
        #expect(ids("process:\"microsoft t") == [2])
        #expect(ids("sport:50443") == [3])
        #expect(ids("dport:50443") == [])
        #expect(ids("src:10.0") == [3])
        // Unfinished expressions must not hide anything.
        #expect(ids("host:/^gi") == [1, 2, 3])
        #expect(ConnectionFilter("host:/^gi").issue != nil)
        #expect(ids("/(/") == [1, 2, 3])
        #expect(ConnectionFilter("/(/").issue != nil)
        #expect(ConnectionFilter("host:/a\\/b/ x").issue == nil)
    }

    @Test func endedConnectionsMoveToTheHistory() {
        var t = ConnectionTracker(), cache = HistoryCache()
        for id in 1...4 as ClosedRange<UInt64> { t.handle(.opened(flow(id, ["Delta", "alpha", "Charlie", "bravo"][Int(id) - 1]))) }
        t.handle(.closed(1, .finished)); t.handle(.closed(4, .reset))
        t.advance(ConnectionTracker.linger + 1)
        #expect(t.connections.count == 2)
        #expect(t.connection(4)?.stateName == "Reset")
        func names(_ text: String = "") -> [String] {
            t.sortedWithHistory(by: .process, descending: false, where: ConnectionFilter(text), cache: &cache).map(\.flow.app)
        }
        #expect(names() == ["alpha", "bravo", "Charlie", "Delta"])
        #expect(names("state:reset") == ["bravo"])
        t.handle(.closed(2, .finished))
        t.advance(ConnectionTracker.linger + 1)
        #expect(names() == ["alpha", "bravo", "Charlie", "Delta"])
        #expect(t.history.map(\.id) == [1, 4, 2])
    }

    @Test func historyHasALimit() {
        var t = ConnectionTracker()
        for id in 1...UInt64(ConnectionTracker.historyLimit + 600) { t.handle(.blocked(flow(id))) }
        t.advance(ConnectionTracker.linger + 1)
        #expect(t.history.count == ConnectionTracker.historyLimit)
        #expect(t.history.first?.id == 601)
    }

    /// The list is kept up to date piece by piece and has to end up like one made from scratch.
    @Test func keptHistoryMatchesAFreshOne() {
        var t = ConnectionTracker(), kept = HistoryCache(), id: UInt64 = 0
        for round in 0..<40 {
            for _ in 0..<200 {
                id += 1
                t.handle(.opened(flow(id, "app\(id * 7919 % 23)")))
                if id % 5 != 0 { t.handle(.closed(id, id % 3 == 0 ? .reset : .finished)) }
            }
            t.advance(ConnectionTracker.linger + 1)
            let filter = ConnectionFilter(round > 15 ? "state:reset" : "")
            var fresh = HistoryCache()
            let a = t.sortedWithHistory(by: .process, descending: round > 8, where: filter, cache: &kept).map(\.id)
            let b = t.sortedWithHistory(by: .process, descending: round > 8, where: filter, cache: &fresh).map(\.id)
            #expect(a == b)
            #expect(Set(a).count == a.count)
        }
    }

    @Test func usageIsSplitByDestinationAndProcess() {
        var t = ConnectionTracker()
        t.handle(.opened(Flow(id: 1, app: "Chrome", pid: 10, host: "a.se", ip: "1.1.1.1")))
        t.handle(.opened(Flow(id: 2, app: "Chrome", pid: 11, host: "b.se", ip: "2.2.2.2")))
        t.handle(.updated(1, stats(500, 1000)))
        t.handle(.updated(2, stats(100, 200)))
        t.advance(0.5)
        let p = t.processes["Chrome"]!
        #expect(p.total.down == 1200)
        #expect(p.destinations["a.se"]?.usage.down == 1000)
        #expect(p.pids[11]?.down == 200)
        #expect(p.peak.down == 600)
        #expect(p.lastMinute(.down) == 1200)
        #expect(p.connections == 2)
    }

    @Test func trendKeepsTheLatestValuesInOrder() {
        var trend = Trend(capacity: 3)
        for v in 1...5 { trend.append(Float(v)) }
        #expect((0..<trend.count).map { trend[$0] } == [3, 4, 5])
        #expect(trend.last == 5)
    }

    @Test func isNearbyChecksExactIPv6PrefixesAndRejectsMalformedIPv4() {
        for near in ["10.0.0.1", "192.168.1.1", "172.16.0.1", "100.64.0.1", "fe80::1", "febf::1", "fc00::1", "fd12::1", "ff02::1"] {
            #expect(Flow.isNearby(near), "\(near)")
        }
        for far in ["fe::1", "fc::1", "fc1::1", "fd::1", "ff::1", "fe00::1", "fe7f::1", "10..0.0.1", "192.168..1", "::1", "1.1.1.1"] {
            #expect(!Flow.isNearby(far), "\(far)")
        }
    }

    @Test func trackerClampsNegativeDeltasAndHandlesStaleHistoryCache() {
        var t = ConnectionTracker()
        t.handle(.opened(Flow(id: 1, app: "Safari", pid: 10, host: "example.com", ip: "1.1.1.1")))
        var high = FlowStats(); high.bytesIn = 1000; high.bytesOut = 500; high.packetsIn = 10; high.packetsOut = 5
        var low = FlowStats(); low.bytesIn = 200; low.bytesOut = 100; low.packetsIn = 2; low.packetsOut = 1
        t.handle(.updated(1, high))
        t.handle(.updated(1, low))
        let total = t.processes["Safari"]!.total
        #expect(total.down == 1000 && total.up == 500 && t.packets == 15)

        var bigger = ConnectionTracker(), cache = HistoryCache()
        for i: UInt64 in 1...5 {
            bigger.handle(.opened(flow(i, "App")))
            bigger.handle(.closed(i, .finished))
        }
        bigger.advance(ConnectionTracker.linger + 1)
        _ = bigger.sortedWithHistory(by: .process, descending: false, where: ConnectionFilter(), cache: &cache)
        // Reusing a cache with cache.archived > archived must recompute instead of trapping in suffix(_:).
        let fresh = t.sortedWithHistory(by: .process, descending: false, where: ConnectionFilter(), cache: &cache)
        #expect(fresh.map(\.id) == [1])
    }

    @Test func annotatorDoesNotEvictNewFlowWhenOldFlowOnSameTupleCloses() {
        var a = Annotator()
        let f1 = Flow(id: 1, app: "curl", pid: 1, transport: .udp, host: nil, ip: "1.1.1.1", port: 443, localIP: "10.0.0.2", localPort: 50000)
        let f2 = Flow(id: 2, app: "curl", pid: 1, transport: .udp, host: nil, ip: "1.1.1.1", port: 443, localIP: "10.0.0.2", localPort: 50000)
        let key = Endpoints(.udp, "10.0.0.2", 50000, "1.1.1.1", 443)
        _ = a.take([.opened(f1)], [], time: 0)
        _ = a.take([.opened(f2)], [], time: 1)
        // Closing flow 1 after flow 2 reused the same 4-tuple must not mark flow 2 as ended.
        _ = a.take([.closed(1, .finished)], [], time: 2)
        let late = a.take([], [.name(key, "example.com", .quic)], time: 20)
        #expect(late.contains { if case .identified(2, let id) = $0 { return id.host == "example.com" }; return false })
    }
}
