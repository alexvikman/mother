import CryptoKit
import Foundation
import os
import Testing
@testable import MotherCapture
@testable import MotherCore

@Suite struct PastTests {
    private func flow(_ id: UInt64, _ app: String = "App", _ host: String? = "www.example.com", ip: String = "9.9.9.9") -> Flow { Flow(id: id, app: app, host: host, ip: ip) }
    private func stats(_ down: Double, _ up: Double, resent: Double = 0, latency: Double? = nil) -> FlowStats { var s = FlowStats(); s.bytesIn = down; s.bytesOut = up; s.resentBytes = resent; s.roundTrip = latency; return s }

    // MARK: - Looking back

    @Test func addsUpWhatIsChosen() {
        var log = UseLog()
        log.add(at: 10, flow(1, "A", "x.one.example"), Measure(Usage(down: 100, up: 10), opened: 1))
        log.add(at: 10, flow(1, "B", "two.example"), Measure(Usage(down: 5, up: 1), opened: 2))
        log.add(at: 11, flow(1, "A", "y.one.example"), Measure(Usage(down: 50, up: 0), opened: 1))
        log.add(at: 11, flow(1, "A", "two.example"), Measure(Usage(down: 7, up: 0), opened: 0))
        log.add(at: 90, flow(1, "A"), Measure(Usage(down: 9999, up: 0), opened: 1))
        let hours = [10..<11, 11..<12, 12..<13], all = log.picture(hours)
        #expect(all.bars.map(\.used) == [Usage(down: 105, up: 11), Usage(down: 57), Usage()] && all.total.used == Usage(down: 162, up: 11) && all.total.opened == 4)
        #expect(all.shares[0].map(\.name) == ["A", "B"] && all.shares[2].map(\.name) == ["one.example", "two.example"] && all.shares[2][0].used.down == 150)
        let late = log.picture(hours, chosen: 1...2)
        #expect(late.bars == all.bars && late.total.used.down == 57 && late.shares[0].map(\.name) == ["A"])
        // The others of its sort are still there to choose.
        let two = log.picture(hours, focus: .init(.place, "two.example"))
        #expect(two.bars.map(\.used.down) == [5, 7, 0] && two.shares[0].map(\.name) == ["A", "B"] && two.shares[2].count == 2)
        #expect(log.picture(hours, focus: .init(.app, "Gone")).total.isEmpty && log.picture([]).bars.isEmpty && UseLog().picture(hours).bars.count == 3)
    }

    @Test func daysFollowTheClockOnTheWall() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "Europe/Stockholm")!
        // Summer time ended on 25 October 2026, which was 25 hours long.
        let now = calendar.date(from: DateComponents(year: 2026, month: 10, day: 26, hour: 9))!.timeIntervalSince1970, days = UseLog.days(30, until: now, calendar)
        #expect(days.count == 30 && days.map(\.count).filter { $0 != 24 } == [25] && days[28].count == 25 && days.last!.contains(Int(now / 3600)))
        #expect(zip(days, days.dropFirst()).allSatisfy { $0.upperBound == $1.lowerBound })
        #expect(UseLog.steps(24, until: 100) == (77...100).map { $0..<$0 + 1 })
    }

    @Test func isFastEnough() {
        var log = UseLog()
        for i in 0..<200_000 { log.add(at: i % 720, app: log.number(.app, "app \(i % 60)"), kind: log.number(.kind, "kind \(i % 24)"), place: log.number(.place, "place \(i % 900)"), Measure(Usage(down: 1, up: 1), opened: 1)) }
        let hours = (0..<720).map { $0..<$0 + 1 }, time = ContinuousClock().measure { _ = log.picture(hours) }
        print("A month of 200 000 lines: \(time)")
        #expect(time < .seconds(2))
    }

    // MARK: - The last hour

    @Test func followsTheLastHour() {
        var t = ConnectionTracker(step: 1)
        t.date = 60_000
        t.handle(.existing(flow(1, "Old"), stats(1_000_000, 0, resent: 900), age: 500))
        t.advance(1)
        func second(_ body: (inout ConnectionTracker) -> Void = { _ in }) { body(&t); t.date += 1; t.advance(1) }
        second { $0.handle(.opened(self.flow(2, "New", "a.example"))); $0.handle(.updated(2, self.stats(100, 10, resent: 5, latency: 20))); $0.handle(.updated(1, self.stats(1_000_007, 0, resent: 900))) }
        second { $0.handle(.updated(2, self.stats(150, 10, resent: 5, latency: 40))) }
        second { $0.handle(.closed(2, .finished)) }
        for _ in 0..<15 { second() }
        let bySecond = t.recent.logs[0].picture(UseLog.steps(60, until: t.recent.second)), start = 60 - 18
        #expect(Array(bySecond.bars[start..<start + 4]) == [
            Measure(Usage(down: 107, up: 10), opened: 1, resent: 5, latency: 20, measured: 1), Measure(Usage(down: 50), latency: 40, measured: 1), Measure(closed: 1), Measure()])
        // The same adds up to the same, whatever the length of the steps.
        for (log, step) in zip(t.recent.logs, Recent.steps) {
            let all = log.picture(UseLog.steps(60, until: t.recent.second / step))
            #expect(all.total == bySecond.total && all.shares == bySecond.shares)
        }
        for _ in 0..<60 { second() }
        #expect(t.recent.logs[0].picture(UseLog.steps(60, until: t.recent.second)).total.isEmpty)
        #expect(t.recent.logs[1].picture(UseLog.steps(60, until: t.recent.second / 10)).total == bySecond.total)
        t.clear()
        let isEmpty = t.recent.logs.allSatisfy { $0.isEmpty }
        #expect(isEmpty)
    }

    @Test func forgetsOldLinesAndNames() {
        var log = UseLog()
        for i in 0..<(3 * UseLog.mostNames) { log.follow(at: i, app: "App", kind: "Kind", place: "place \(i)", Measure(Usage(down: 1), opened: 1), keeping: 60) }
        let last = 3 * UseLog.mostNames - 1, picture = log.picture(UseLog.steps(60, until: last))
        #expect(log.count == 60 && picture.total.used.down == 60 && picture.shares[2].count == 60 && Set(picture.shares[2].map(\.name)).contains("place \(last)"))
    }

    // MARK: - Saving

    private func archive(_ path: String, _ key: SymmetricKey, session: Int64 = 1) -> Archive {
        Archive(path: path, keys: KeyStore { .init(key: key, isCertain: true) } make: { key }, session: session) { _ in .adHoc }
    }

    @Test func savesEachHourByItself() throws {
        let folder = NSTemporaryDirectory() + "mother-\(UUID().uuidString)", path = folder + "/history.sqlite", key = SymmetricKey(size: .bits256)
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let a = archive(path, key), start = (Date().timeIntervalSince1970 / 3600).rounded(.down) * 3600 - 2 * 3600, first = Int(start / 3600)
        var t = ConnectionTracker(step: 1)
        t.date = start + 60
        t.handle(.opened(flow(1)))
        // What was sent before Mother was there to see it does not belong to this hour.
        t.handle(.existing(flow(2, "Old"), stats(1_000_000, 0), age: 90_000))
        t.handle(.updated(1, stats(100, 10, resent: 20, latency: 30))); t.handle(.updated(2, stats(1_000_005, 0)))
        a.save(t, open: true); a.save(t, open: true)
        t.date += 3600
        t.handle(.updated(1, stats(250, 10, resent: 20, latency: 50)))
        a.save(t, open: true)
        // Counting from nothing must not count anything twice.
        a.saveAndRestart(t)
        t.clear()
        t.handle(.updated(1, stats(260, 10, resent: 50, latency: 50)))
        t.date += 3600
        t.handle(.closed(1, .finished))
        for _ in 0..<15 { t.advance(1) }
        a.save(t, open: true)
        #expect(a.finish(seconds: 10) && a.trouble == nil)
        let log = try #require(try ArchiveReader(path, Sealer(key))).useLog(), picture = log.picture((first..<first + 3).map { $0..<$0 + 1 })
        #expect(picture.bars.map(\.used) == [Usage(down: 105, up: 10), Usage(down: 150), Usage(down: 10)] && picture.bars.map(\.opened) == [1, 0, 0] && picture.bars.map(\.closed) == [0, 0, 1])
        #expect(picture.bars.map(\.resent) == [20, 0, 30] && picture.bars.map(\.meanLatency) == [30, 50, 50])
        #expect(picture.shares[0].map(\.name) == ["App", "Old"] && picture.shares[2].map(\.name) == ["example.com"])
    }

    @Test func spreadsOutWhatOlderVersionsSaved() throws {
        let folder = NSTemporaryDirectory() + "mother-\(UUID().uuidString)", path = folder + "/history.sqlite", key = SymmetricKey(size: .bits256)
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let start = (Date().timeIntervalSince1970 / 3600).rounded(.down) * 3600 - 5 * 3600, first = Int(start / 3600)
        var t = ConnectionTracker(step: 1)
        t.date = start + 1800
        t.handle(.opened(flow(1)))
        t.date = start + 2 * 3600
        t.handle(.updated(1, stats(300, 30)))
        t.handle(.closed(1, .finished))
        for _ in 0..<15 { t.advance(1) }
        do { let a = archive(path, key); a.save(t, open: true); #expect(a.finish(seconds: 10)) }
        do { let d = try Database(path); try d.execute("DROP TABLE hours") }
        // An old file that nobody has written to yet can be read too.
        #expect(try #require(try ArchiveReader(path, Sealer(key))).useLog().isEmpty)
        for session in 2...3 { let a = archive(path, key, session: Int64(session)); #expect(a.finish(seconds: 10) && a.trouble == nil) }
        let picture = try #require(try ArchiveReader(path, Sealer(key))).useLog().picture((first..<first + 3).map { $0..<$0 + 1 })
        #expect(picture.bars.map { $0.used.down.rounded() } == [100, 200, 0] && picture.bars.map { $0.used.up.rounded() } == [10, 20, 0] && picture.bars.map(\.opened) == [1, 0, 0] && picture.bars.map(\.closed) == [0, 1, 0])
    }

    // MARK: - Away

    @Test func tellsWhatHappenedMeanwhile() {
        var t = ConnectionTracker(step: 1)
        t.handle(.opened(flow(1, "Busy", "a.example"))); t.handle(.opened(flow(2, "Quiet", "b.example")))
        t.handle(.updated(1, stats(5_000_000, 0))); t.handle(.updated(2, stats(5_000_000, 0)))
        let absence = Absence(t, at: 1000)
        t.handle(.updated(1, stats(7_000_000, 1000)))
        t.handle(.opened(flow(3, "New", "c.example"))); t.handle(.updated(3, stats(10, 0)))
        let old = Alert(.app, title: "Before", text: "", subject: "", date: 900), new = Alert(.app, title: "After", text: "", subject: "", date: 1100)
        let report = absence.report(t, [old, new], at: 2000)
        #expect(report.used == Usage(down: 2_000_010, up: 1000) && report.apps.map(\.name) == ["Busy", "New"] && report.apps[0].places == ["a.example"])
        #expect(report.alerts == [new] && report.isWorthTelling)
        #expect(!absence.report(t, [], at: 1500).isWorthTelling, "A coffee is not worth telling about")
        #expect(!Absence(t, at: 1000).report(t, [], at: 9000).isWorthTelling, "Nothing happened")
    }

    // MARK: - Changed programs

    @Test func tellsWhenSomeoneElseHasSignedAProgram() {
        let path = "/Applications/App.app/Contents/MacOS/App", maker = Signature.developer("Example AB (ABCDE12345)", notarized: true)
        var known = KnownPrograms([.init(path: path, app: "App", signature: maker, first: 0), .init(path: "/opt/tool", app: "tool", signature: .adHoc, first: 0)], now: 10)
        #expect(known.otherMaker(path, .developer("New Name AB (ABCDE12345)", notarized: false)) == nil, "The same maker, with a new name")
        #expect(known.otherMaker(path, .appStore("ABCDE12345")) == nil && known.otherMaker(path, .unknown) == nil)
        #expect(known.otherMaker("/opt/tool", .none) == nil && known.otherMaker("/never/seen", .none) == nil)
        for other in [Signature.developer("Example AB (ZZZZZ99999)", notarized: true), .apple, .adHoc, .none, .broken, .other("Example AB (ABCDE12345)")] { #expect(known.otherMaker(path, other) == maker, "\(other)") }
        known.accept(path, "App", .adHoc)
        #expect(known.otherMaker(path, .adHoc) == nil, "Only told once")
        // What was seen last counts, whichever order they come in.
        let later = KnownPrograms([.init(path: path, app: "App", signature: .adHoc, first: 0, last: 5), .init(path: path, app: "Other", signature: maker, first: 1, last: 2)], now: 10)
        #expect(later.otherMaker(path, .none) == nil)
        let alert = Alert.changedApp("App", path: path, before: maker, signature: .adHoc, date: 1)
        #expect(Alert.finding([alert]) { _ in "now" }?.severity == .warning)
    }

    @Test func remembersWhoSignsItNow() throws {
        let folder = NSTemporaryDirectory() + "mother-\(UUID().uuidString)", path = folder + "/history.sqlite", key = SymmetricKey(size: .bits256)
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let now = OSAllocatedUnfairLock(initialState: Signature.developer("Example AB (ABCDE12345)", notarized: true))
        let a = Archive(path: path, keys: KeyStore { .init(key: key, isCertain: true) } make: { key }, session: 1) { _ in now.withLock { $0 } }
        var t = ConnectionTracker(step: 1)
        func open(_ id: UInt64) { t.handle(.opened(Flow(id: id, app: "App", pid: 5, host: "example.com", ip: "9.9.9.9", path: "/Applications/App.app/App"))); a.save(t, open: true) }
        func kept() throws -> Signature? { #expect(a.finish(seconds: 10)); return try ArchiveReader(path, Sealer(key))?.programs().first?.signature }
        open(1)
        let first = try kept()
        now.withLock { $0 = .adHoc }
        a.checkSignaturesAgain()
        open(2)
        let second = try kept()
        #expect(first?.isTrusted == true && second == .adHoc)
    }

    // MARK: - Alerts of one's own

    private func see(_ list: inout Watchlist, _ t: ConnectionTracker, _ id: UInt64, day: String = "1") -> [Alert] { list.see(t.connections[id]!, day: day, date: 1) }

    @Test func tellsOnceADayForEachApp() throws {
        var list = Watchlist(), t = ConnectionTracker(step: 1)
        t.handle(.opened(flow(1, "A", "x.example.com"))); t.handle(.opened(flow(2, "A", "y.example.com"))); t.handle(.opened(flow(3, "B", "x.example.com"))); t.handle(.opened(flow(4, "B", "other.example")))
        #expect(see(&list, t, 1).isEmpty)
        let added = list.add(Watched(filter: "host:example.com")), again = list.add(Watched(filter: "host:example.com"))
        #expect(added && !again)
        let first = (1...4).map { see(&list, t, $0).count }, second = (1...4).map { see(&list, t, $0).count }, tomorrow = see(&list, t, 1, day: "2")
        #expect(first == [1, 0, 1, 0] && second == [0, 0, 0, 0] && tomorrow.first?.title == "A has contacted x.example.com")
        #expect(list.isFavourite(t.connections[2]!) && !list.isFavourite(t.connections[4]!))
        // Remembered until the next time, with what the user had time to add before that.
        var next = Watchlist()
        _ = next.add(Watched(filter: "kind:ai"))
        let kept = list.takeText()
        next.restore(try #require(kept))
        let told = see(&next, t, 1, day: "2")
        #expect(next.all.map(\.filter) == ["host:example.com", "kind:ai"] && told.isEmpty && !list.isUnsaved)
        next.remove(next.all[0].id)
        let removed = see(&next, t, 3, day: "2")
        #expect(removed.isEmpty && next.all.count == 1 && !next.isFavourite(t.connections[3]!))
        next.restore("nonsense")
        #expect(next.all.count == 1)
    }

    @Test func tellsWhenALimitIsReached() {
        var list = Watchlist(), t = ConnectionTracker(step: 1)
        t.handle(.opened(flow(1, "A"))); t.handle(.opened(flow(2, "B")))
        let item = Watched(name: "A", filter: "process:a", event: .sent, limit: 1_000_000_000)
        _ = list.add(item)
        _ = see(&list, t, 1); _ = see(&list, t, 2)
        func count(_ id: UInt64, _ up: Double, _ day: String = "1") -> [Alert] { list.count(id, Usage(down: 5_000_000_000, up: up), day: day, date: 1) }
        let before = count(1, 600_000_000) + count(2, 5_000_000_000), at = count(1, 600_000_000), after = count(1, 600_000_000)
        #expect(before.isEmpty && at.first?.title == "A: more than 1 GB sent today" && after.isEmpty && list.used(item, day: "1", date: 0) == 1_800_000_000)
        let tomorrow = count(1, 1), used = list.used(item, day: "2", date: 0)
        #expect(tomorrow.isEmpty && used == 0)
        _ = count(1, 7, "2")
        list.end(1)
        _ = count(1, 7, "2")
        #expect(list.used(item, day: "2", date: 0) == 7)
        // Nothing that happened is left when the history is erased.
        list.forget()
        #expect(list.used(item, day: "2", date: 0) == 0 && list.all == [item] && list.isUnsaved)
    }

    @Test func hasRoomForSoMany() {
        var list = Watchlist()
        let added = (0..<60).count { list.add(Watched(filter: "host:\($0).example")) }
        #expect(added == Watchlist.most)
        _ = list.takeText()
        var broken = Watchlist()
        _ = broken.add(Watched(filter: "host:/(/"))
        #expect(broken.issue(broken.all[0]) != nil)
    }
}
