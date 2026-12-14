import Foundation
import Testing
@testable import MotherCore

@Suite struct CrowdingTests {
    /// Apps that now and then send a little, and one that sends much from the 60th second to the 120th. `delay` is what is added to
    /// the answers of an app at a certain time, in milliseconds.
    private func run(apps: [String] = ["Mail", "Slack", "Safari", "Claude"], up: Double = 2_000_000, down: Double = 40_000, seconds: Int = 180, delay: (String, Double) -> Double) -> ConnectionTracker {
        var t = ConnectionTracker(step: 1), random = SplitMix64(seed: 7)
        let late = ["Mail", "Slack", "Safari", "Claude", "Mail", "Slack"]
        let names = apps + late + ["Dropbox", "Dropbox", "Dropbox", "Dropbox"]
        var all = names.enumerated().map { i, app in
            (flow: Flow(id: UInt64(i + 1), app: app, pid: 1, transport: .tcp, proto: .https, host: nil, ip: "9.9.9.\(i + 1)", port: 443, localIP: "10.0.0.2", localPort: UInt16(5000 + i)), base: 15 + Double(i) * 12, stats: FlowStats())
        }
        // Some are opened while it is slow, and know of nothing else.
        for item in all.prefix(apps.count) + all.suffix(4) { t.handle(.opened(item.flow)) }
        for second in 0..<seconds {
            let now = Double(second), isBusy = (60..<120).contains(second)
            if second == 70 { for item in all.dropFirst(apps.count).prefix(late.count) { t.handle(.opened(item.flow)) } }
            for i in all.indices where second >= 70 || !(apps.count..<apps.count + late.count).contains(i) {
                let isLarge = all[i].flow.app == "Dropbox"
                all[i].stats.state = .established
                all[i].stats.rateOut = isLarge && isBusy ? up / 4 : 0
                all[i].stats.rateIn = isLarge && isBusy ? down / 4 : 0
                let packets = isLarge ? isBusy ? 300 : 0 : (second + i) % 4 == 0 ? 2 : 0
                for _ in 0..<packets {
                    let took = all[i].base + delay(all[i].flow.app, now) + Double.random(in: 0...20, using: &random)
                    all[i].stats.roundTrip = all[i].stats.roundTrip.map { $0 + (took - $0) / 8 } ?? took
                }
                all[i].stats.packetsOut += Double(packets)
                t.handle(.updated(all[i].flow.id, all[i].stats))
            }
            t.date = 1_000_000 + now
            t.advance(1)
        }
        return t
    }
    private func busy(_ now: Double) -> Double { (62..<121).contains(now) ? 300 : 0 }

    @Test func noticesWhenOneAppMakesOthersWait() throws {
        var t = run { _, now in busy(now) }
        let e = try #require(t.crowding.episodes.first)
        #expect(t.crowding.episodes.count == 1 && e.app == "Dropbox" && e.direction == .up && abs(e.rate - 2_000_000) < 1)
        #expect(e.before > 15 && e.before < 70 && e.during - e.before > 230 && e.during - e.before < 340, "\(e.change)")
        #expect(e.seconds > 40 && e.seconds < 62, "\(e.seconds)")
        let finding = try #require(t.findings().first { $0.title == "Under load" })
        #expect(finding.severity == .warning && finding.evidence.first?.app == "Dropbox" && finding.evidence.first?.subject == "Sends 2 MB/s")
        let alerts = t.takeCrowding()
        #expect(alerts.count == 1 && alerts.first?.kind == .crowded && t.takeCrowding().isEmpty)
    }

    @Test func tellsWhichWayIsFull() {
        #expect(run(up: 120_000, down: 6_000_000) { _, now in busy(now) }.crowding.episodes.map(\.direction) == [.down], "What says that it has come is not an upload")
        #expect(run(up: 1_200_000, down: 3_000_000) { _, now in busy(now) }.crowding.episodes.map(\.direction) == [.up])
    }

    @Test func blamesNobodyForOtherTroubles() {
        func count(_ t: ConnectionTracker) -> Int { t.crowding.episodes.count }
        #expect(count(run { _, _ in 0 }) == 0, "There is room for all")
        #expect(count(run { app, now in app == "Dropbox" ? busy(now) : 0 }) == 0, "Those that it sends to are slow")
        #expect(count(run { app, now in app == "Mail" ? busy(now) : 0 }) == 0, "One server is slow")
        #expect(count(run(up: 50_000) { _, now in busy(now) }) == 0, "Too little to fill anything")
        #expect(count(run { _, now in now < 10 ? 0 : 250 }) == 0, "Just as slow before, as with a weak Wi-Fi")
        #expect(count(run(apps: ["Mail", "Slack"]) { _, now in busy(now) }) == 0, "Too few to go by")
        #expect(count(run { _, now in (70..<76).contains(now) ? 300 : 0 }) == 0, "Over in a moment")
    }

    @Test func seesThroughTheMean() {
        // One answer that took 220 ms, where the others took 20.
        #expect(abs(Crowding.latest(20, 45, packets: 1) - 220) < 0.001)
        #expect(abs(Crowding.latest(20, 45, packets: 1000) - 45) < 0.001 && Crowding.latest(nil, 30, packets: 1) == 30)
    }
}
