import Foundation
import Testing
@testable import MotherCapture
@testable import MotherCore

/// Holds what changes, as it cannot be changed inside of #expect.
private final class Followed {
    var list = Watchlist(), tracker = ConnectionTracker(step: 1)
    var all: [Watched] { list.all }
    var canChange: Bool { list.canChange }
    func add(_ item: Watched) -> Bool { list.add(item) }
    func see(_ c: Connection, day: String, date: Double = 0) -> [Alert] { list.see(c, day: day, date: date) }
    func used(_ item: Watched, at date: Double = 0) -> Double { list.used(item, day: "1", date: date) }
    func hits(_ item: Watched) -> Int { list.hits(item, day: "1") }
    func takeText() -> String? { list.takeText() }
    func live(_ id: UInt64, _ app: String = "a", country: String = "US") -> Connection {
        tracker.handle(.opened(Flow(id: id, app: app, host: "x.test", ip: "9.9.9.9", country: country)))
        return tracker.connections[id]!
    }
}

@Suite struct OwnRuleTests {
    private static let noon = Calendar.current.startOfDay(for: Date(timeIntervalSince1970: 1_780_000_000)).timeIntervalSince1970 + 12 * 3600
    private func connection(_ id: UInt64, _ app: String = "Dropbox", country: String = "US", sent: Double = 0, at: Double = noon, kind: Kind? = nil) -> Connection {
        let flow = Flow(service: kind.map { Service(name: "Someone", kind: $0) }, id: id, app: app, process: app, pid: 1, transport: .tcp, proto: .https, host: "example.com", ip: "9.9.9.9", port: 443, localPort: 50_000, country: country, owner: "", path: "", security: nil)
        var stats = FlowStats()
        stats.bytesOut = sent
        return Connection(restored: flow, stats: stats, status: .closed(.finished), openedOn: at, endedOn: at + 10, now: at, clock: 0)
    }
    @Test func countsConnectionsWithinAnHour() {
        let list = Followed()
        let item = Watched(filter: "app:a", event: .connections, limit: 2, period: .hour)
        #expect(list.add(item))
        var told: [Int] = []
        // Two, a long pause, and then three close together.
        for (i, minute) in [0, 30, 100, 110, 120, 121].enumerated() {
            let c = list.live(UInt64(i + 1))
            for _ in 0..<2 where !list.see(c, day: "1", date: Double(minute) * 60).isEmpty { told.append(minute) }
        }
        #expect(told == [120] && list.used(item, at: 121 * 60) == 4 && list.hits(item) == 6)
        #expect(list.used(item, at: 175 * 60) == 2 && list.used(item, at: 400 * 60) == 0, "It goes down by itself")
        #expect(list.see(list.live(9), day: "2", date: 125 * 60).count == 1, "Once a day")
    }

    @Test func blocksNothingButCounts() throws {
        let list = Followed()
        let item = Watched(filter: "country in (cn, ru)", event: .sent, limit: 5, action: .block)
        #expect(item.event == .contact && item.limit == 0 && list.add(item))
        let russia = list.live(1, country: "RU")
        #expect(list.see(russia, day: "1", date: 0).isEmpty && list.see(list.live(2), day: "1", date: 0).isEmpty && list.hits(item) == 1 && !list.list.isFavourite(russia))
        // Turned off, it does nothing, and it can be changed without becoming another.
        var off = item
        off.isOn = false
        #expect(list.add(off) && list.all.count == 1 && list.see(list.live(3, country: "CN"), day: "1", date: 0).isEmpty && list.hits(off) == 1)
        let changed = Watched(id: item.id, filter: "country:us")
        #expect(list.add(changed) && list.all == [changed] && list.hits(changed) == 0 && list.see(list.live(4), day: "1", date: 0).count == 1)
        #expect(!list.add(Watched(filter: "country:us")), "Does the same")
    }

    @Test func keepsRulesFromOlderAndNewerVersions() throws {
        let list = Followed()
        let id = UUID(), other = UUID()
        list.list.restore("""
            {"all":[{"id":"\(id)","name":"a","filter":"process:a","event":"sent","limit":5000000},{"id":"\(other)","name":"b","filter":"b","event":"danced","limit":0}],"day":"1","used":[],"told":[]}
            """)
        #expect(list.all == [Watched(id: id, name: "a", filter: "process:a", event: .sent, limit: 5_000_000)])
        let more = Watched(name: "c", filter: "x or y", event: .connections, limit: 9, period: .hour, isOn: false)
        #expect(list.add(more))
        var next = Watchlist()
        next.restore(try #require(list.takeText()))
        #expect(next.all == list.all)
    }

    @Test func looksAgainAtWhatCanChange() {
        let list = Followed()
        #expect(list.add(Watched(filter: "app:a")) && !list.canChange && list.add(Watched(filter: "sent:>1MB")) && list.canChange)
        var c = list.live(1, "b")
        #expect(list.see(c, day: "1", date: 0).isEmpty)
        c.stats.bytesOut = 2_000_000
        #expect(list.see(c, day: "1", date: 0).count == 1 && list.see(c, day: "1", date: 0).isEmpty)
    }

    private func trial(_ item: Watched, _ all: [Connection]) -> RuleTrial {
        var trial = RuleTrial(item)
        for c in all { trial.look(at: c) }
        trial.finish()
        return trial
    }

    @Test func triesRulesOnThePast() {
        let day = 86_400.0, n = Self.noon
        let all = [connection(1, country: "CN"), connection(2, country: "CN", at: n + 60), connection(3, "Safari", country: "CN", at: n - day), connection(4, "Safari"), connection(5, "Mail")]
        let told = trial(Watched(filter: "country:cn"), all)
        #expect(told.matched == 3 && told.total == 5 && told.times == [n - day, n] && told.apps.map(\.name) == ["Dropbox", "Safari"] && told.apps[1].total == 2)
        #expect(told.summary == "Mother would have told you 2 times, about 3 connections from 2 apps.")
        #expect(trial(Watched(filter: "country:cn", action: .block), all).summary == "It would have stopped 3 connections of 5, from 2 apps.")
        #expect(trial(Watched(filter: "country:no"), all).summary.contains("Nothing") && trial(Watched(filter: "a"), []).summary.contains("nothing saved"))

        let sent = [connection(1, sent: 40e6), connection(2, sent: 70e6, at: n + 3 * 3600), connection(3, sent: 10e6, at: n + day), connection(4, sent: 200e6, at: n - day)]
        #expect(trial(Watched(filter: "app:dropbox", event: .sent, limit: 100e6), sent).times.count == 2)
        #expect(trial(Watched(filter: "app:dropbox", event: .sent, limit: 100e6, period: .hour), sent).times.count == 1)
        #expect(trial(Watched(filter: "app:dropbox", event: .sent, limit: 1e9), sent).summary == "4 connections matched, but never enough for Mother to tell you.")
    }

    @Test func doesTheSameLiveAsInATrial() {
        let list = Followed()
        let item = Watched(filter: "(app:a or app:b) !country:us", event: .connections, limit: 2)
        #expect(list.add(item))
        var alerts = 0, all: [Connection] = []
        for (i, (app, country)) in [("a", "SE"), ("b", "US"), ("c", "SE"), ("b", "NO"), ("a", "SE")].enumerated() {
            let c = list.live(UInt64(i + 1), app, country: country)
            alerts += list.see(c, day: "1", date: 0).count
            all.append(connection(UInt64(i + 1), app, country: country))
        }
        let tried = trial(item, all)
        #expect(alerts == 1 && tried.times.count == 1 && tried.matched == 3 && list.used(item) == 3)
    }

    @Test func learnsWhatIsUsual() {
        let days = (0..<29).map { $0 * 24..<($0 + 1) * 24 }
        func habits(_ sent: [Double], kind: Kind? = nil, ip: String = "9.9.9.9", today: Double = 0) -> Habits {
            var log = UseLog()
            for (i, bytes) in (sent + [today]).enumerated() where bytes > 0 { log.add(at: (29 - sent.count - 1 + i) * 24 + 5, Flow(id: 1, app: "a", host: nil, ip: ip), Measure(Usage(up: bytes))) }
            return Habits(log, days: days)
        }
        func sends(_ megabytes: Double, _ h: Habits) -> Int { var h = h; return h.take(["a": Usage(up: megabytes * 1e6)], date: 0).count + h.take(["a": Usage(up: 1)], date: 0).count }
        let steady = [Double](repeating: 20e6, count: 10)
        #expect(sends(199, habits(steady)) == 0 && sends(201, habits(steady)) == 1, "Ten times an ordinary day, and only once")
        #expect(sends(90, habits([Double](repeating: 1e6, count: 10))) == 0, "Too little to matter")
        #expect(sends(500, habits(steady + [300e6])) == 0 && sends(700, habits(steady + [300e6])) == 1, "It has happened before")
        #expect(sends(90_000, habits([20e6, 20e6, 20e6, 20e6])) == 0, "Not known for long enough")
        #expect(sends(90_000, habits(steady, ip: "192.168.1.2")) == 0, "At home it can be any amount")
        #expect(sends(150, habits(steady, today: 100e6)) == 1 && sends(150, habits(steady, today: 250e6)) == 0, "Told about before")
        var h = habits(steady)
        let alert = h.take(["a": Usage(up: 5e9)], date: 7)[0]
        #expect(alert.text.contains("more than 5 GB") && alert.text.contains("around 20 MB") && Explanation.of(alert).level == .look && ConnectionFilter(alert.filter).issue == nil)
        // What happens on ordinary days, with an amount that differs a lot, is not told about.
        var state: UInt64 = 7
        func next() -> Double { state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407; return Double(state >> 33) / Double(1 << 31) }
        var false_ = 0
        for _ in 0..<500 {
            let past = (0..<28).map { _ in next() < 0.7 ? 300e6 * next() * next() : 0 }
            false_ += sends(300 * next() * next(), habits(past))
        }
        #expect(false_ < 10, "\(false_) of 500")
    }

    @Test func tellsWhoGetsToKnow() {
        var log = UseLog()
        func add(_ hour: Int, _ app: String, _ host: String, _ kind: Kind?, _ sent: Double) {
            log.add(at: hour, Flow(service: kind.map { Service(name: "", kind: $0) }, id: 1, app: app, process: app, pid: 1, transport: .tcp, proto: .https, host: host, ip: "9.9.9.9", port: 443, localPort: 0, country: "", owner: "", path: "", security: nil), Measure(Usage(up: sent), opened: 2))
        }
        add(5, "a", "x.sentry.io", .telemetry, 10); add(15, "a", "x.sentry.io", .telemetry, 30); add(16, "a", "y.sentry.io", .telemetry, 30); add(16, "a", "ads.test", .advertising, 1); add(17, "a", "example.com", nil, 39); add(18, "b", "example.com", .ai, 5)
        let all = log.measuring(10..<20, before: 0..<10), item = all.first
        #expect(all.count == 1 && item?.app == "a" && item?.opened == 6 && item?.used.up == 61 && item?.sent == 100 && item?.before == 2)
        #expect(item?.receivers.map(\.place) == ["sentry.io", "ads.test"] && item?.receivers.first?.opened == 4)
        #expect(log.measuring(10..<20, before: nil).first?.before == nil && log.measuring(30..<40, before: 20..<30).isEmpty && log.first == 5)
    }

    @Test func assistantsCanTryRules() throws {
        var t = ConnectionTracker(step: 1)
        t.date = Date().timeIntervalSince1970
        for (i, country) in ["CN", "US", "CN"].enumerated() { t.handle(.opened(Flow(id: UInt64(i + 1), app: "Evil\u{202e}", host: "x\(i).test", ip: "9.9.9.9", country: country))) }
        let w = Watch(tracker: t, listeners: [], interfaces: [], engine: .off, source: "test"), inquiry = Inquiry { [] }
        let text = try inquiry.answer("try_rule", ["filter": "country in (cn)", "action": "block"], w)
        let o = try #require(try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
        #expect(o["matched"] as? Int == 2 && o["connections_in_all"] as? Int == 3 && (o["in_short"] as? String)?.contains("stopped 2 connections of 3") == true && (o["rule"] as? String)?.contains("only counts") == true && !text.contains("\u{202e}"))
        let told = try inquiry.answer("try_rule", ["site": "x1.test"], w)
        #expect(told.contains("would_have_told") && told.contains("\"matched\":1"))
        for wrong: [String: Any] in [[:], ["filter": "host:/a/"], ["filter": "country:atlantis"]] { #expect(throws: Inquiry.Mistake.self) { try inquiry.answer("try_rule", wrong, w) } }
    }
}
