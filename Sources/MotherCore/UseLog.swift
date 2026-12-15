import Foundation

/// What has happened in a stretch of time.
public struct Measure: Sendable, Equatable {
    public var used: Usage, opened, closed: Double
    /// Bytes that had to be sent again.
    public var resent: Double
    /// All latencies that were measured added up, in milliseconds, and how many they are.
    public var latency, measured: Double
    public init(_ used: Usage = Usage(), opened: Double = 0, closed: Double = 0, resent: Double = 0, latency: Double = 0, measured: Double = 0) {
        self.used = used; self.opened = opened; self.closed = closed; self.resent = resent; self.latency = latency; self.measured = measured
    }
    public var meanLatency: Double? { measured > 0 ? latency / measured : nil }
    public var isEmpty: Bool { used.sum <= 0 && opened <= 0 && closed <= 0 }
    public static func += (a: inout Measure, b: Measure) {
        a.used += b.used; a.opened += b.opened; a.closed += b.closed; a.resent += b.resent; a.latency += b.latency; a.measured += b.measured
    }
}

/// What has happened step by step, with which app, for what and where to. A step can be a second as well as an hour, and steps are counted from 1970.
public struct UseLog: Sendable {
    public enum Part: Int, Sendable, CaseIterable { case app, kind, place }
    /// One thing to look at by itself, such as an app.
    public struct Focus: Sendable, Equatable {
        public let part: Part, name: String
        public init(_ part: Part, _ name: String) { self.part = part; self.name = name }
    }
    private struct Names: Sendable, Hashable { var app, kind, place: Int32
        subscript(part: Int) -> Int32 { part == 0 ? app : part == 1 ? kind : place }
    }
    /// Names are only kept once, and what does not have to be exact takes less room, as a month can be a few hundred thousand lines.
    private struct Line {
        let step: UInt32
        var names: Names, used: SIMD2<Double>, opened, closed, resent, latency, measured: Float
        init(_ step: Int, _ names: Names, _ m: Measure) {
            self.step = UInt32(clamping: step); self.names = names; used = SIMD2(m.used.down, m.used.up)
            opened = Float(m.opened); closed = Float(m.closed); resent = Float(m.resent); latency = Float(m.latency); measured = Float(m.measured)
        }
        var measure: Measure { Measure(Usage(down: used.x, up: used.y), opened: Double(opened), closed: Double(closed), resent: Double(resent), latency: Double(latency), measured: Double(measured)) }
    }
    private var lines: [Line] = []
    private var names: [[String]] = [[], [], []], numbers: [[String: Int32]] = [[:], [:], [:]]
    /// Where the lines of the latest step are, when they are added to.
    private var latest: (step: Int, lines: [Names: Int]) = (-1, [:])

    public init() {}
    public var isEmpty: Bool { lines.isEmpty }
    public var count: Int { lines.count }

    /// The number of an app, a kind or a place.
    public mutating func number(_ part: Part, _ name: String) -> Int32 {
        let i = part.rawValue
        if let known = numbers[i][name] { return known }
        let new = Int32(names[i].count)
        names[i].append(name)
        numbers[i][name] = new
        return new
    }

    public mutating func add(at step: Int, app: Int32, kind: Int32, place: Int32, _ measure: Measure) {
        lines.append(Line(step, Names(app: app, kind: kind, place: place), measure))
    }

    public mutating func add(at step: Int, _ flow: Flow, _ measure: Measure) {
        add(at: step, app: number(.app, flow.app), kind: number(.kind, flow.kindName), place: number(.place, flow.placeName), measure)
    }

    /// For what happens now: adds to what there is already in the same step, and forgets what is older than `keeping` steps.
    mutating func follow(at step: Int, app: String, kind: String, place: String, _ measure: Measure, keeping: Int) {
        if step != latest.step {
            latest = (step, [:])
            let old = lines.firstIndex { Int($0.step) > step - keeping } ?? lines.count
            if old > 0 { lines.removeFirst(old) }
            if names[Part.place.rawValue].count > Self.mostNames { tidyNames() }
        }
        let these = Names(app: number(.app, app), kind: number(.kind, kind), place: number(.place, place))
        if let i = latest.lines[these] {
            var sum = lines[i].measure
            sum += measure
            lines[i] = Line(step, these, sum)
        } else {
            latest.lines[these] = lines.count
            lines.append(Line(step, these, measure))
        }
    }

    static let mostNames = 5000
    /// Forgets names that no line has any more.
    private mutating func tidyNames() {
        let old = names
        (names, numbers) = ([[], [], []], [[:], [:], [:]])
        for i in lines.indices {
            let n = lines[i].names
            lines[i].names = Names(app: number(.app, old[0][Int(n.app)]), kind: number(.kind, old[1][Int(n.kind)]), place: number(.place, old[2][Int(n.place)]))
        }
    }

    public struct Share: Sendable, Equatable { public let name: String, used: Usage, opened: Int }
    public struct Picture: Sendable {
        /// What happened in each stretch of time.
        public var bars: [Measure] = []
        /// In what has been chosen, or in all of it.
        public var total = Measure()
        /// The apps, kinds and places that used the most, in what has been chosen.
        public var shares: [[Share]] = [[], [], []]
        public init() {}
    }

    /// `stretches` are in order and do not overlap. Those in `chosen` are added up.
    public func picture(_ stretches: [Range<Int>], chosen: ClosedRange<Int>? = nil, focus: Focus? = nil) -> Picture {
        var picture = Picture()
        picture.bars = [Measure](repeating: Measure(), count: stretches.count)
        guard let first = stretches.first?.lowerBound, let last = stretches.last?.upperBound, last > first else { return picture }
        var place = [Int](repeating: -1, count: last - first)
        for (i, stretch) in stretches.enumerated() { for step in stretch where step >= first && step < last { place[step - first] = i } }
        // Something that is not there at all has used nothing.
        let wanted = focus.map { numbers[$0.part.rawValue][$0.name] ?? -1 }, part = focus?.part.rawValue
        var sums = names.map { [(used: SIMD2<Double>, opened: Double)](repeating: (.zero, 0), count: $0.count) }
        for line in lines {
            let step = Int(line.step) - first
            guard step >= 0, step < place.count, place[step] >= 0 else { continue }
            let i = place[step], isChosen = chosen?.contains(i) ?? true
            let fits = part.map { line.names[$0] == wanted } ?? true
            if fits {
                picture.bars[i] += line.measure
                if isChosen { picture.total += line.measure }
            }
            guard isChosen else { continue }
            // Beside the one in focus, the others of its sort are still there to choose.
            for p in 0..<3 where fits || p == part {
                sums[p][Int(line.names[p])].used += line.used
                sums[p][Int(line.names[p])].opened += Double(line.opened)
            }
        }
        for p in 0..<3 {
            picture.shares[p] = sums[p].indices.filter { sums[p][$0].opened > 0 || sums[p][$0].used.sum() > 0 }
                .map { Share(name: names[p][$0], used: Usage(down: sums[p][$0].used.x, up: sums[p][$0].used.y), opened: Int(sums[p][$0].opened)) }
                .sorted { ($1.used.sum, $1.opened, $0.name) < ($0.used.sum, $0.opened, $1.name) }
        }
        return picture
    }

    /// Goes through what happened in stretches that are in order and do not overlap: which of them, the app, the kind, the place and how much.
    func visit(_ stretches: [Range<Int>], _ body: (Int, String, String, String, Measure) -> Void) {
        guard let first = stretches.first?.lowerBound, let last = stretches.last?.upperBound, last > first else { return }
        if last - first <= 100_000 {
            var place = [Int](repeating: -1, count: last - first)
            for (i, stretch) in stretches.enumerated() {
                for step in stretch where step >= first && step < last { place[step - first] = i }
            }
            for line in lines {
                let offset = Int(line.step) - first
                guard offset >= 0, offset < place.count else { continue }
                let i = place[offset]
                guard i >= 0 else { continue }
                body(i, names[0][Int(line.names.app)], names[1][Int(line.names.kind)], names[2][Int(line.names.place)], line.measure)
            }
            return
        }
        for line in lines {
            let step = Int(line.step)
            guard let i = stretches.firstIndex(where: { $0.contains(step) }) else { continue }
            body(i, names[0][Int(line.names.app)], names[1][Int(line.names.kind)], names[2][Int(line.names.place)], line.measure)
        }
    }

    /// The same with made-up names.
    public func covered(by veil: inout Veil) -> UseLog {
        var new = UseLog()
        // Two can have got the same name.
        let numbers = [names[0].map { new.number(.app, veil.app($0)) }, names[1].map { new.number(.kind, $0) }, names[2].map { new.number(.place, veil.place($0)) }]
        new.lines = lines
        for i in new.lines.indices {
            let n = new.lines[i].names
            new.lines[i].names = Names(app: numbers[0][Int(n.app)], kind: numbers[1][Int(n.kind)], place: numbers[2][Int(n.place)])
        }
        return new
    }

    /// The first step there is something about.
    public var first: Int? { lines.map { Int($0.step) }.min() }

    /// The last steps, each by itself.
    public static func steps(_ count: Int, until last: Int) -> [Range<Int>] { (last - count + 1...last).map { $0..<$0 + 1 } }

    /// The last days where the Mac is, which are 23 or 25 hours long when the clocks change.
    public static func days(_ count: Int, until now: Double, _ calendar: Calendar = .current) -> [Range<Int>] {
        let today = calendar.startOfDay(for: Date(timeIntervalSince1970: now))
        let starts = (0...count).map { Int(((calendar.date(byAdding: .day, value: $0 - count + 1, to: today) ?? today).timeIntervalSince1970 / 3600).rounded(.down)) }
        return (0..<count).map { starts[$0]..<max(starts[$0 + 1], starts[$0]) }
    }
}

/// What has happened since Mother was opened, at most an hour back: by the second, by ten seconds and by the minute.
public struct Recent: Sendable {
    /// Seconds.
    public static let steps = [1, 10, 60]
    /// How many steps of each there are.
    public static let length = 60
    public private(set) var logs = [UseLog](repeating: UseLog(), count: steps.count)
    /// The last second that is whole.
    public private(set) var second = 0

    func covered(by veil: inout Veil) -> Recent {
        var new = self
        new.logs = logs.map { $0.covered(by: &veil) }
        return new
    }

    /// Everything that happened in one second.
    mutating func add(_ items: [(flow: Flow, measure: Measure)], at second: Int) {
        self.second = second
        for (flow, measure) in items {
            let kind = flow.kindName, place = flow.placeName
            for (i, step) in Self.steps.enumerated() { logs[i].follow(at: second / step, app: flow.app, kind: kind, place: place, measure, keeping: Self.length) }
        }
    }
}

extension Flow {
    /// What it is for, or why that is not known.
    public var kindName: String { service?.kind.title ?? (isNearby ? "Local network" : "Not known") }

    /// Where it goes, without the part of a name that differs from one server to the next.
    public var placeName: String {
        if let host { return isNearby ? host : TargetResolver.baseDomain(host) }
        return isNearby ? "Local network" : !owner.isEmpty ? owner : ip.isEmpty ? "Not known" : ip
    }
}
