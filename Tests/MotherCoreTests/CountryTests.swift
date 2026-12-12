import Foundation
import Testing
@testable import MotherCapture
@testable import MotherCore

/// Makes small databases, so that no downloaded file is needed.
private struct Maker {
    var nodes: [[Int]] = [[-1, -1]]   // -1 is nothing, -2 and down are records
    var records: [Data] = []

    static func text(_ s: String) -> Data { Data([2 << 5 | UInt8(s.utf8.count)]) + Data(s.utf8) }
    static func number(_ n: Int) -> Data { Data([6 << 5 | 4]) + Data((0..<4).map { UInt8(n >> (24 - 8 * $0) & 255) }) }

    mutating func add(_ prefix: [UInt8], bits: Int, _ code: String) {
        records.append(Data([7 << 5 | 1]) + Self.text("country") + Data([7 << 5 | 1]) + Self.text("iso_code") + Self.text(code))
        var node = 0
        for i in 0..<bits {
            let bit = Int(prefix[i / 8] >> UInt8(7 - i % 8)) & 1
            if i == bits - 1 { nodes[node][bit] = -1 - records.count; return }
            if nodes[node][bit] < 0 { nodes.append([-1, -1]); nodes[node][bit] = nodes.count - 1 }
            node = nodes[node][bit]
        }
    }

    func file(_ size: Int) -> Data {
        var offsets: [Int] = [], data = Data()
        for r in records { offsets.append(data.count); data += r }
        var tree = Data()
        for node in nodes {
            let v = node.map { $0 >= 0 ? $0 : $0 == -1 ? nodes.count : nodes.count + 16 + offsets[-$0 - 2] }
            func low(_ n: Int) -> [UInt8] { [UInt8(n >> 16 & 255), UInt8(n >> 8 & 255), UInt8(n & 255)] }
            switch size {
            case 24: tree += low(v[0]) + low(v[1])
            case 28: tree += low(v[0]) + [UInt8((v[0] >> 24) << 4 | v[1] >> 24)] + low(v[1])
            default: tree += [UInt8(v[0] >> 24)] + low(v[0]) + [UInt8(v[1] >> 24)] + low(v[1])
            }
        }
        let about = [("binary_format_major_version", 2), ("node_count", nodes.count), ("record_size", size), ("ip_version", 6), ("build_epoch", 1000)]
        return tree + Data(count: 16) + data + Data([0xab, 0xcd, 0xef]) + Data("MaxMind.com".utf8)
            + Data([7 << 5 | UInt8(about.count)]) + about.reduce(Data()) { $0 + Maker.long($1.0) + Maker.number($1.1) }
    }
    /// Names of 29 letters and more have their length in a byte of its own.
    static func long(_ s: String) -> Data { s.utf8.count < 29 ? text(s) : Data([2 << 5 | 29, UInt8(s.utf8.count - 29)]) + Data(s.utf8) }
}

@Suite struct CountryTests {
    private func maker() -> Maker {
        var m = Maker()
        let zeros = [UInt8](repeating: 0, count: 12)
        m.add(zeros + [9, 9, 0, 0], bits: 96 + 16, "SE")
        m.add(zeros + [9, 10, 4, 0], bits: 96 + 22, "DE")
        m.add([0x2a, 0x00, 0x12], bits: 24, "NO")
        return m
    }

    @Test(arguments: [24, 28, 32]) func findsCountries(size: Int) throws {
        let book = try #require(CountryBook(maker().file(size)))
        #expect(book.country(of: "9.9.255.1") == "SE")
        #expect(book.country(of: "9.10.7.255") == "DE")
        #expect(book.country(of: "9.10.8.0") == nil)
        #expect(book.country(of: "2a00:1234::1") == "NO")
        #expect(book.country(of: "2a01::1") == nil)
        for odd in ["", "x", "9.9.9", "Not known", "fe80::1%en0"] { #expect(book.country(of: odd) == nil) }
        #expect(book.built == Date(timeIntervalSince1970: 1000))
    }

    @Test func damagedFilesAreHarmless() {
        let good = maker().file(24)
        var random = SystemRandomNumberGenerator()
        for i in 0..<20_000 {
            var bad = good
            for _ in 0..<(i % 8 + 1) { bad[Int.random(in: 0..<bad.count, using: &random)] = .random(in: 0...255, using: &random) }
            if i % 3 == 0 { bad = bad.prefix(Int.random(in: 0..<bad.count, using: &random)) }
            guard let book = CountryBook(bad) else { continue }
            for address in ["9.9.1.1", "9.10.5.5", "2a00:1200::1"] { _ = book.country(of: address) }
        }
    }

    @Test func connectionsGetCountries() {
        var a = Annotator { ["9.9.9.9": "SE"][$0] }
        func flow(_ ip: String) -> Flow { Flow(id: 1, app: "A", transport: .udp, host: nil, ip: ip, port: 443, localIP: "10.0.0.2", localPort: 5) }
        guard case .opened(let known)? = a.take([.opened(flow("9.9.9.9"))], [], time: 1).first else { Issue.record(); return }
        #expect(known.country == "SE")
        guard case .existing(let old, _, _)? = a.take([.existing(flow("9.9.9.9"), FlowStats(), age: 1)], [], time: 1).first else { Issue.record(); return }
        #expect(old.country == "SE")
        // Found out later, from packets
        let events = a.take([.opened(flow(""))], [PacketNews(line: "peer\tudp\t10.0.0.2\t5\t9.9.9.9\t1")!], time: 2)
        #expect(events.contains { if case .identified(_, let i) = $0 { i.peer?.country == "SE" } else { false } })
    }

    @Test func knowsTheLocalNetwork() {
        func nearby(_ ip: String) -> Bool { Flow(id: 1, app: "A", host: nil, ip: ip).isNearby }
        for ip in ["10.0.0.6", "172.16.12.1", "192.168.1.1", "169.254.1.1", "224.0.0.251", "fe80::1", "fd00::1", "ff02::fb"] { #expect(nearby(ip), "\(ip)") }
        for ip in ["9.9.9.9", "172.15.0.1", "172.32.0.1", "192.169.1.1", "2a00::1", "2606:4700::1", ""] { #expect(!nearby(ip), "\(ip)") }
    }

    @Test func answersCannotOutrunLight() throws {
        let least = Distances.leastLatency(from: "Europe/Stockholm")
        let us = try #require(least["US"]), au = try #require(least["AU"])
        #expect((40...65).contains(us) && au > us)
        for near in ["SE", "NO", "FI", "DE", "NL"] { #expect(least[near] == nil, "\(near)") }
        #expect(Distances.leastLatency(from: "America/New_York")["US"] == nil)
        #expect(Distances.leastLatency(from: "Nowhere").isEmpty)
        #expect(Distances.leastLatency(from: "X", table: "SE\t+x-\tX\nSE\t+59\nSE\t\tX").isEmpty)

        var t = ConnectionTracker(step: 1)
        t.leastLatency = least
        func answer(_ id: UInt64, _ ip: String, _ latency: Double?) {
            t.handle(.opened(Flow(id: id, app: "A", host: nil, ip: ip, country: "US")))
            var s = FlowStats()
            s.roundTrip = latency
            t.handle(.updated(id, s))
        }
        answer(1, "1.1.1.1", 14); answer(2, "2.2.2.2", 110); answer(3, "3.3.3.3", nil)
        // One slow answer does not make it farther away.
        answer(4, "1.1.1.1", 300)
        t.clear()
        #expect(t.isElsewhere("1.1.1.1", than: "US"))
        #expect(!t.isElsewhere("2.2.2.2", than: "US"))
        #expect(!t.isElsewhere("3.3.3.3", than: "US"))
        #expect(!t.isElsewhere("1.1.1.1", than: "SE"))
    }
}
