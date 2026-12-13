import Testing
@testable import MotherCapture
@testable import MotherCore

@Suite struct FlowAssemblerTests {
    /// A socket made at second `made`, read at second `time`.
    func socket(_ id: UInt64 = 1, _ transport: Transport = .tcp, state: SocketReading.TCPState? = .established, to ip: String = "9.9.9.9",
                port: UInt16 = 443, made: Double = 100, time: Double, down: Double = 0, up: Double = 0) -> SocketReading {
        var r = SocketReading(id: id)
        r.app = "Safari"; r.transport = transport; r.state = transport == .tcp ? state : nil
        r.remoteIP = ip; r.remotePort = port; r.bytesIn = down; r.bytesOut = up
        r.age = time - made; r.time = time
        return r
    }

    func names(_ events: [FlowEvent]) -> [String] {
        events.map {
            switch $0 {
            case .opened: "opened"
            case .existing: "existing"
            case .updated(_, let s): "updated \(s.state.rawValue)"
            case .closed(_, let reason): "closed \(reason.rawValue)"
            default: "other"
            }
        }
    }

    @Test func followsAConnectionFromStartToEnd() {
        var a = FlowAssembler(start: 50)
        #expect(names(a.take([socket(state: .synSent, time: 100.1)], removed: [])) == ["opened"])
        #expect(names(a.take([socket(time: 100.6, down: 500)], removed: [])) == ["updated Established"])
        #expect(names(a.take([socket(time: 101.1, down: 500)], removed: [])).allSatisfy { $0 == "updated Established" })
        #expect(names(a.take([socket(state: .closed, time: 101.6, down: 900)], removed: [1])) == ["updated Closing", "closed Closed"])
        #expect(a.take([], removed: [1]).isEmpty)
    }

    @Test func seesConnectionsShorterThanAStep() {
        var a = FlowAssembler(start: 50), t = ConnectionTracker(step: 0.5, seesPackets: false)
        a.take([socket(state: .timeWait, time: 100.2, down: 4000)], removed: [1]).forEach { t.handle($0) }
        t.advance(0.5)
        #expect(t.processes["Safari"]?.total.down == 4000)
        #expect(t.rateIn.last == 8000)
        #expect(t.findings().first?.severity == .good)
    }

    @Test func earlierTrafficIsNotCountedAsNew() {
        var a = FlowAssembler(start: 200), t = ConnectionTracker(step: 0.5, seesPackets: false)
        let events = a.take([socket(time: 200.1, down: 1_000_000)], removed: [])
        #expect(names(events) == ["existing"])
        events.forEach { t.handle($0) }
        t.advance(0.5)
        #expect(t.processes["Safari"]?.total.down == 0)
        #expect(t.connections[1]?.stats.bytesIn == 1_000_000)
        #expect(t.connections[1].map { t.clock - $0.openedAt > 100 } == true)
        a.take([socket(time: 201.1, down: 1_002_000)], removed: []).forEach { t.handle($0) }
        #expect(t.processes["Safari"]?.total.down == 2000)
        #expect(abs(t.connections[1]!.stats.rateIn - 2000) < 1)
    }

    @Test func rateIsBytesDuringTheLastSecond() {
        var a = FlowAssembler(start: 50), rate = -1.0
        func step(_ time: Double, _ down: Double) {
            for case .updated(_, let s) in a.take([socket(time: time, down: down)], removed: []) { rate = s.rateIn }
        }
        step(100.01, 300)      // Not 30 kB/s just because it was read early
        #expect(rate == 300)
        step(100.5, 1000); step(101, 1000); step(101.5, 3000)
        #expect(rate == 2000)
        step(102, 3000); step(102.5, 3000); step(103, 3000)
        #expect(rate == 0)
    }

    @Test func worksOutWhoOpenedAConnection() {
        func listener(_ id: UInt64, port: UInt16, on ip: String = "", time: Double) -> SocketReading {
            var r = socket(id, state: .listen, to: "", port: 0, made: 60, time: time)
            r.localPort = port; r.localIP = ip
            return r
        }
        func opener(_ localPort: UInt16, from port: UInt16 = 50_000, state: SocketReading.TCPState = .established, _ others: [SocketReading] = [], later: Bool = false) -> Opener? {
            var a = FlowAssembler(start: 50), r = socket(1, state: state, port: port, time: 101)
            r.localPort = localPort; r.localIP = "10.0.0.2"
            if later { _ = a.take(others, removed: others.map(\.id)) }
            // The other ones last, as the kernel gives them in any order.
            for case .opened(let flow) in a.take([r] + (later ? [] : others), removed: []) { return flow.opener }
            return nil
        }
        #expect(opener(51_000, from: 443) == .here && opener(22, from: 51_000) == nil)
        #expect(opener(4444, from: 51_000, state: .synSent) == .here)
        #expect(opener(22, [listener(2, port: 22, time: 101)]) == .there)
        #expect(opener(65_106, from: 443, [listener(2, port: 65_106, on: "10.0.0.2", time: 101)]) == .there)
        // Only open to this Mac, or on another address
        #expect(opener(51_000, from: 443, [listener(2, port: 51_000, on: "127.0.0.1", time: 101)]) == .here)
        #expect(opener(51_000, from: 443, [listener(2, port: 51_000, on: "10.0.0.9", time: 101)]) == .here)
        // A back door that lets one in and then closes
        #expect(opener(4444, [listener(2, port: 4444, time: 100.5)], later: true) == .there)
        #expect(opener(4444, [listener(2, port: 4444, time: 90)], later: true) == nil)
    }

    @Test func tellsTimeoutsFromChangedMinds() {
        var a = FlowAssembler(start: 50)
        _ = a.take([socket(1, state: .synSent, time: 100.1), socket(2, state: .synSent, time: 100.1)], removed: [])
        #expect(names(a.take([socket(1, state: .closed, time: 100.2)], removed: [1])) == ["closed Not connected"])
        #expect(names(a.take([socket(2, state: .closed, time: 104)], removed: [2])) == ["closed Timed out"])
    }

    @Test func skipsWhatIsNotTraffic() {
        var a = FlowAssembler(start: 50)
        var local = socket(1, time: 100.1); local.isLocal = true
        let idle = socket(3, .udp, to: "", port: 0, time: 100.1)
        #expect(a.take([local, socket(2, state: .listen, to: "", port: 0, time: 100.1), idle], removed: []).isEmpty)
        // A socket that talks to several is shown once it does.
        let events = a.take([socket(3, .udp, to: "", port: 0, time: 100.6, down: 80)], removed: [])
        guard case .opened(let flow)? = events.first else { Issue.record("Not shown"); return }
        #expect(flow.endpoint == "Not known")
    }

    @Test func aSocketPointedElsewhereIsANewConnection() {
        var a = FlowAssembler(start: 50)
        _ = a.take([socket(1, .udp, time: 100.1)], removed: [])
        #expect(names(a.take([socket(1, .udp, to: "8.8.8.8", port: 53, time: 100.6)], removed: [])).prefix(2) == ["closed Closed", "opened"])
    }

    @Test func writesAddressesSoTheyCanBePasted() {
        #expect(Flow(id: 1, app: "a", host: nil, ip: "2a00::1", port: 443).endpoint == "[2a00::1]:443")
        #expect(Flow(id: 1, app: "a", host: "svt.se", ip: "2a00::1", port: 443).endpoint == "svt.se:443")
    }

    @Test func helpersBelongToTheirApp() {
        #expect(ProcessNames.app(in: "/Applications/Google Chrome.app/Contents/Frameworks/X.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper") == "Google Chrome")
        #expect(ProcessNames.app(in: "/usr/bin/curl") == nil)
        #expect(ProcessNames.program(in: "/usr/bin/curl") == "curl")
        #expect(ProcessNames.program(in: "/opt/homebrew/bin/python3.13") == "python3.13")
        #expect(ProcessNames.program(in: "/Users/x/.local/share/claude/versions/2.1.332") == "claude")
    }
}
