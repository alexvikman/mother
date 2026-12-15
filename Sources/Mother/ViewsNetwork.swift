import Foundation
import MotherCore
import simd

/// Ports, interfaces and DNS.
extension Monitor {
    struct Column {
        let title: String
        /// 0 takes what is left.
        var width: Float = 0
        var right = false
    }
    typealias Cell = (text: String, color: SIMD3<Float>)

    /// A plain table. `cells` gives the texts of a row.
    func drawList(_ r: Rect, _ columns: [Column], count: Int, selected: Int? = nil, isMain: Bool = true, hit: (Int) -> Hit?,
                  cells: (Int) -> [Cell]) {
        let gap: Float = 16, inset: Float = 8
        let rest = r.w - 2 * inset - columns.reduce(-gap) { $0 + $1.width + gap }
        var starts: [(x: Float, w: Float)] = []
        var x = r.x + inset
        for column in columns {
            let w = column.width == 0 ? max(rest, 40) : column.width
            starts.append((x, w))
            canvas.text(column.title, column.right ? x + w : x, r.y, Palette.tertiary, align: column.right ? .right : .left)
            x += w + gap
        }
        divider(r.x, r.y + 20, r.w)
        let top = r.y + 25, fits = max(Int((r.bottom - top) / Self.rowHeight), 0)
        let range = isMain ? visibleRange(fits, selected: selected) : 0..<min(fits, count)
        for index in range {
            let row = Rect(x: r.x, y: top + Float(index - range.lowerBound) * Self.rowHeight, w: r.w, h: Self.rowHeight)
            if let hit = hit(index) {
                drawRowBackground(row, selected: index == selected)
                hits.append((row, hit))
            }
            for (i, cell) in cells(index).enumerated() where i < columns.count {
                let (x, w) = starts[i]
                canvas.text(canvas.fit(cell.text, w), columns[i].right ? x + w : x, row.y + 2, cell.color, align: columns[i].right ? .right : .left)
            }
        }
        if isMain { drawScrollbar(r, top, count: count, range) }
    }

    private func drawOnlyLive(_ title: String, _ area: Rect) {
        heading(title, area.x, area.y)
        canvas.text("Only with real traffic. Start Mother without --demo.", area.x, area.y + 28, Palette.secondary)
    }

    // MARK: - Sockets

    func drawSockets(_ area: Rect) {
        guard !isSimulated else { return drawOnlyLive("Open ports", area) }
        // Ports that others can reach first.
        // The same port is often opened twice, for IPv4 and for IPv6.
        struct Same: Hashable { let pid: Int32, port: UInt16, transport: Transport, reach: Listener.Reach }
        var seen: Set<Same> = []
        let list = listeners.sorted { a, b in
            let x = a.reach == .thisMac ? 1 : 0, y = b.reach == .thisMac ? 1 : 0
            return (x, a.port, a.transport.rawValue, a.app, a.id) < (y, b.port, b.transport.rawValue, b.app, b.id)
        }.filter { seen.insert(Same(pid: $0.pid, port: $0.port, transport: $0.transport, reach: $0.reach)).inserted }
        rows = list.map { .listener($0.id) }
        let open = list.filter { $0.reach != .thisMac }.count
        heading("Open ports", area.x, area.y, note: "\(open) open to the network unless a firewall stops it, \(list.count - open) only to this Mac\(seesSystem ? "" : ". Those of macOS itself need the helper")")
        var users: [String: Int] = [:], localByPort: [String: [String]] = [:]
        for c in tracker.openConnections { users["\(c.flow.pid) \(c.flow.transport) \(c.flow.localPort)", default: 0] += 1 }
        for link in localLinks {
            let key = "\(link.serverPID) \(Transport.tcp) \(link.port)"
            users[key, default: 0] += 1
            if !(localByPort[key]?.contains(link.clientApp) ?? false) { localByPort[key, default: []].append(link.clientApp) }
        }
        let columns = [Column(title: "Port", width: 50, right: true), Column(title: "Protocol", width: 120), Column(title: "App", width: 150),
                       Column(title: "Process", width: 170), Column(title: "PID", width: 50, right: true), Column(title: "Open to"),
                       Column(title: "In use", width: 50, right: true), Column(title: "Open for", width: 90, right: true)]
        let below = heightOfReaders(in: area)
        drawReaders(Rect(x: area.x, y: area.bottom - below, w: area.w - 10, h: below))
        drawList(Rect(x: area.x, y: area.y + 26, w: area.w - 10, h: area.h - 26 - below), columns, count: list.count, selected: selectedRow,
                 hit: { .listener(list[$0].id) }) { i in
            let l = list[i], isLocal = l.reach == .thisMac, main = isLocal ? Palette.secondary : Palette.primary
            let guess = AppProtocol(guessedFrom: l.port, l.transport)
            let key = "\(l.pid) \(l.transport) \(l.port)"
            let callers = localByPort[key] ?? []
            let suffix = callers.isEmpty ? "" : " · " + callers.prefix(2).joined(separator: ", ") + (callers.count > 2 ? " +\(callers.count - 2)" : "")
            let reach: Cell = switch l.reach {
            case .everyone: ("The network" + suffix, Palette.primary)
            case .thisMac: ("This Mac only" + suffix, callers.isEmpty ? Palette.tertiary : Palette.secondary)
            case .address(let ip): ("The network, on \(ip)" + suffix, Palette.primary)
            }
            let count = users[key] ?? 0
            // launchd keeps ports open for services that are not running.
            let process = l.pid == 1 ? SecurityCheck.remoteAccess[l.port] ?? "" : l.process == l.app ? "" : l.process
            return [("\(l.port)", main), (guess == .unknown ? l.transport.rawValue : "\(l.transport.rawValue) · \(guess.rawValue)", Palette.secondary),
                    (l.app, main), (process, Palette.tertiary), ("\(l.pid)", Palette.secondary), reach,
                    (count == 0 ? "–" : "\(count)", count == 0 ? Palette.tertiary : Palette.green), (Format.duration(l.age), Palette.secondary)]
        }
    }

    /// The latest few, as only those that examine networks do this often.
    private static let mostReaders = 4

    private func heightOfReaders(in area: Rect) -> Float {
        guard let count = packetReaders?.count, area.h > 300 else { return 0 }
        return count == 0 ? 40 : 71 + Float(min(count, Self.mostReaders)) * Self.rowHeight
    }

    /// Programs that need no port, as they read all that passes.
    private func drawReaders(_ r: Rect) {
        guard r.h > 0, let all = packetReaders else { return }
        let others = all.filter { !$0.isMother && $0.isOpen }.count
        heading("Straight to the network card", r.x, r.y + 16, note: others == 0 ? "No other program than Mother reads all traffic now" : "\(others) other \(others == 1 ? "program" : "programs") can read all traffic now")
        guard !all.isEmpty else { return }
        let columns = [Column(title: "App", width: 206), Column(title: "Process", width: 150), Column(title: "PID", width: 50, right: true), Column(title: "Listens on"),
                       Column(title: "Packets sent", width: 90, right: true), Column(title: "First seen", width: 110, right: true)]
        drawList(Rect(x: r.x, y: r.y + 42, w: r.w, h: r.bottom - r.y - 42), columns, count: min(all.count, Self.mostReaders), isMain: false, hit: { _ in nil }) { i in
            let item = all[i], color = item.isMother || !item.isOpen ? Palette.secondary : Palette.amber
            return [(item.app, color), (item.process == item.app || item.isMother ? "" : item.process, Palette.tertiary), ("\(item.pid)", Palette.secondary),
                    (item.isOpen ? item.places : "Has stopped", Palette.secondary), (item.sent == 0 ? "–" : "\(item.sent)", item.sent == 0 ? Palette.tertiary : Palette.amber), (Self.clock(item.first), Palette.secondary)]
        }
    }

    // MARK: - Interfaces

    func drawInterfaces(_ area: Rect) {
        guard !isSimulated else { return drawOnlyLive("Interfaces", area) }
        let list = interfaces.all
        rows = list.map { .interface($0.id) }
        if interface == nil || !list.contains(where: { $0.id == interface }) {
            interface = list.max { $0.total.sum < $1.total.sum }?.id
        }
        heading("Interfaces", area.x, area.y, note: "\(list.filter(\.latest.isUp).count) up")
        let columns = [Column(title: "Interface", width: 170), Column(title: "Name", width: 64), Column(title: "State", width: 44), Column(title: "Address"),
                       Column(title: "Down", width: 76, right: true), Column(title: "Up", width: 76, right: true),
                       Column(title: "Received", width: 72, right: true), Column(title: "Sent", width: 72, right: true),
                       Column(title: "Errors", width: 46, right: true), Column(title: "Dropped", width: 54, right: true)]
        let height = min(Float(list.count) * Self.rowHeight + 30, area.h * 0.5)
        drawList(Rect(x: area.x, y: area.y + 26, w: area.w - 10, h: height), columns, count: list.count, selected: selectedRow,
                 hit: { .interface(list[$0].id) }) { i in
            let s = list[i], r = s.latest
            @MainActor func rate(_ value: Double, _ color: SIMD3<Float>) -> Cell { value < 1 ? ("–", Palette.tertiary) : (Format.rate(value), color) }
            @MainActor func problems(_ value: Double) -> Cell { value == 0 ? ("–", Palette.tertiary) : ("\(Int(value))", Palette.amber) }
            return [(r.title, r.isUp ? Palette.primary : Palette.tertiary), (r.name, Palette.secondary),
                    (r.isUp ? "Up" : "Down", r.isUp ? Palette.secondary : Palette.tertiary), (r.addresses.first ?? "–", Palette.secondary),
                    rate(s.rate.down, Palette.green), rate(s.rate.up, Palette.blue),
                    (Format.bytes(s.total.down), Palette.primary), (Format.bytes(s.total.up), Palette.primary),
                    problems(s.errors.sum), problems(s.dropped)]
        }

        guard let s = list.first(where: { $0.id == interface }) else { return }
        var y = area.y + 26 + height + 22
        let half = ((area.w - 40) / 2).rounded(), right = Rect(x: area.x + half + 40, y: y, w: half, h: 0)
        heading(s.latest.title, area.x, y, note: s.id)
        heading("Traffic", right.x, y, note: "last minute")
        y += 26
        let others = s.latest.addresses.dropFirst()
        let facts: [(String, String)] = [
            ("Address", s.latest.addresses.first ?? "None"), ("Also", others.isEmpty ? "–" : others.joined(separator: ", ")),
            ("Link speed", s.latest.speed > 0 ? Format.bits(s.latest.speed) : "Not known"), ("Largest packet", "\(s.latest.mtu) B"),
            ("Packets per second", "\(Int(s.packetRate.down)) in, \(Int(s.packetRate.up)) out"),
            ("Peak", "\(Format.rate(s.peak.down)) down, \(Format.rate(s.peak.up)) up"),
            ("Since the Mac started", "\(Format.bytes(s.latest.bytes.down)) received, \(Format.bytes(s.latest.bytes.up)) sent"),
        ]
        for (i, fact) in facts.enumerated() where y + Float(i) * 20 + 18 < area.bottom {
            let rowY = y + Float(i) * 20
            copyable(fact.1, Rect(x: area.x - 6, y: rowY - 2, w: half + 6, h: 20))
            canvas.text(fact.0, area.x, rowY, Palette.secondary)
            canvas.text(canvas.fit(fact.1, half - 160), area.x + 160, rowY, Palette.primary)
        }
        let h = min(max(area.bottom - y, 0), 150)
        guard h > 40 else { return }
        drawNetworks(Rect(x: area.x, y: y + 172, w: area.w, h: area.bottom - y - 172))
        let middle = (y + h * 0.62).rounded()
        canvas.graph(s.trendIn, Rect(x: right.x, y: y, w: half, h: middle - y), Palette.green)
        divider(right.x, middle, half)
        canvas.graph(s.trendOut, Rect(x: right.x, y: middle + 1, w: half, h: y + h - middle - 1), Palette.blue, hanging: true)
    }

    /// What each network has been used for this month, and who else is on it.
    private func drawNetworks(_ area: Rect) {
        guard area.h > 70 else { return }
        let half = ((area.w - 40) / 2).rounded(), month = month, networks = networks, devices = devices, current = currentNetworks
        heading("Networks", area.x, area.y, note: "this month, while Mother was open")
        let left = Rect(x: area.x, y: area.y + 26, w: half, h: area.h - 26)
        drawList(left, [Column(title: "Network"), Column(title: "Received", width: 72, right: true), Column(title: "Sent", width: 72, right: true), Column(title: "Limit", width: 110, right: true)],
                 count: networks.count, isMain: false, hit: { .copy(networks[$0].label) }) { i in
            let n = networks[i], used = n.used(in: month), share = n.limit > 0 ? used.sum / n.limit : 0
            return [(n.label, current.contains(n.id) ? Palette.primary : Palette.secondary), (Format.bytes(used.down), Palette.primary), (Format.bytes(used.up), Palette.primary),
                    n.limit > 0 ? ("\(Int(share * 100))% of \(Int(n.limit / 1_000_000_000)) GB", share >= 0.8 ? Palette.amber : Palette.secondary) : ("–", Palette.tertiary)]
        }
        if networks.isEmpty { canvas.text("Nothing yet", left.x + 8, left.y + 30, Palette.tertiary) }
        let x = area.x + half + 40
        heading("Devices nearby", x, area.y, note: devices.isEmpty ? "" : "\(devices.count) that Mother has heard")
        let right = Rect(x: x, y: area.y + 26, w: half, h: area.h - 26)
        drawList(right, [Column(title: "Name"), Column(title: "Made by", width: 190), Column(title: "Address", width: 250)], count: devices.count, isMain: false, hit: { .copy(devices[$0].address) }) { i in
            let d = devices[i]
            return [d.name.isEmpty ? (d.isRouter ? "Router" : "Has not said", d.isRouter ? Palette.primary : Palette.tertiary) : (d.name + (d.isRouter ? ", router" : ""), Palette.primary),
                    d.maker.isEmpty ? (d.isHiding ? "Hidden" : "Not known", Palette.tertiary) : (d.maker, Palette.secondary), (d.address, Palette.secondary)]
        }
        if devices.isEmpty { canvas.text(seesPackets ? "None has been heard yet" : "Needs the helper, which also gives names to connections", right.x + 8, right.y + 30, Palette.tertiary) }
    }

    // MARK: - DNS

    func drawDNS(_ area: Rect) {
        guard seesPackets else {
            heading("DNS", area.x, area.y)
            canvas.text("Shows which names your apps look up, who answers and how fast.", area.x, area.y + 28, Palette.secondary)
            drawOffer(area.x, area.y + 60, area.w)
            return
        }
        let t = tracker, resolvers = t.resolvers.values.sorted { ($1.count, $0.server) < ($0.count, $1.server) }
        let total = resolvers.reduce(0) { $0 + $1.count }
        heading("Name servers", area.x, area.y, note: "\(total) lookups since start")
        if !isSimulated {
            let left = hasHelper ? toggle("Remove helper…", false, right: area.right, area.y, .removeHelper) - 6 : area.right
            if case .failed = packets { _ = toggle("Reconnect", false, right: left, area.y, .readPackets) }
        }
        func problem(_ n: Int) -> Cell { n == 0 ? ("–", Palette.tertiary) : ("\(n)", Palette.amber) }
        let height = Float(min(max(resolvers.count, 1), 6)) * Self.rowHeight + 30
        drawList(Rect(x: area.x, y: area.y + 26, w: area.w, h: height),
                 [Column(title: "Server"), Column(title: "Lookups", width: 60, right: true), Column(title: "Median", width: 60, right: true),
                  Column(title: "95% within", width: 72, right: true), Column(title: "No such name", width: 90, right: true),
                  Column(title: "Failed", width: 50, right: true), Column(title: "Timed out", width: 64, right: true)],
                 count: resolvers.count, isMain: false, hit: { .copy(resolvers[$0].server) }) { i in
            let r = resolvers[i]
            return [(r.server, Palette.primary), ("\(r.count)", Palette.primary), (Format.milliseconds(r.latency(0.5)), Palette.secondary),
                    (Format.milliseconds(r.latency(0.95)), Palette.secondary),
                    (r.missing == 0 ? "–" : "\(r.missing)", r.missing == 0 ? Palette.tertiary : Palette.secondary), problem(r.failed), problem(r.timedOut)]
        }
        if resolvers.isEmpty {
            canvas.text("Nothing looked up yet. Apps that encrypt their lookups are not seen here, but their connections still get names.",
                        area.x + 8, area.y + 56, Palette.secondary)
        }

        let y = area.y + 26 + height + 22, gap: Float = 40, w = ((area.w - gap) * 0.64).rounded()
        let latest = Array(t.answers.suffix(200).reversed())
        heading("Latest", area.x, y)
        drawList(Rect(x: area.x, y: y + 26, w: w, h: area.bottom - y - 26),
                 [Column(title: "Name"), Column(title: "Type", width: 50), Column(title: "Answer", width: 190), Column(title: "Time", width: 56, right: true)],
                 count: latest.count, isMain: false, hit: { .copy(latest[$0].host) }) { i in
            let a = latest[i]
            let answer = a.outcome != .ok ? a.outcome.rawValue
                : a.addresses.isEmpty ? "OK" : a.addresses[0] + (a.addresses.count > 1 ? " +\(a.addresses.count - 1)" : "")
            let color = a.outcome == .ok ? Palette.secondary : a.outcome == .notFound ? Palette.tertiary : Palette.amber
            return [(a.host, Palette.primary), (a.kind, Palette.tertiary), (answer, color),
                    (a.outcome == .timeout ? "–" : Format.milliseconds(a.latency), Palette.secondary)]
        }
        var counts: [String: Int] = [:]
        for a in t.answers { counts[a.host, default: 0] += 1 }
        let names = counts.sorted { ($1.value, $0.key) < ($0.value, $1.key) }
        heading("Asked for most", area.x + w + gap, y)
        drawList(Rect(x: area.x + w + gap, y: y + 26, w: area.w - w - gap, h: area.bottom - y - 26),
                 [Column(title: "Name"), Column(title: "Lookups", width: 56, right: true)],
                 count: names.count, isMain: false, hit: { .copy(names[$0].key) }) { [(names[$0].key, Palette.primary), ("\(names[$0].value)", Palette.secondary)] }
    }

    /// Why names need a password, and the button that asks for it.
    func drawOffer(_ x: Float, _ y: Float, _ w: Float) {
        func explain(_ lines: String...) {
            for (i, line) in lines.enumerated() { canvas.text(line, x, y + 36 + Float(i) * 18, Palette.tertiary) }
        }
        switch packets {
        case .starting: canvas.text("Connecting to the helper…", x, y + 4, Palette.secondary)
        case .asking: canvas.text("Waiting for the password…", x, y + 4, Palette.secondary)
        case .outdated:
            _ = button("Update the helper…", x, y, .readPackets)
            explain("The helper installed is of another version than this Mother. macOS asks for an administrator's password.")
        case .stranger:
            _ = button("Let this Mother in…", x, y, .readPackets)
            explain("The helper was installed by another copy of Mother, and only talks to that one. macOS asks for an administrator's password.")
        case .failed(let reason):
            canvas.text(canvas.fit(reason, w), x, y, Palette.amber)
            let next = button(hasHelper ? "Try again" : "Try again…", x, y + 24, .readPackets)
            if hasHelper { _ = button("Remove helper…", button("Install again…", next, y + 24, .installHelper), y + 24, .removeHelper) }
        default:
            _ = button("Show names…", x, y, .readPackets)
            explain("Installs a small helper. macOS asks for an administrator's password, only this once.",
                    "The helper gives up its rights as soon as it has opened the network for reading, and ends when Mother does.",
                    "It can be removed again in this view.")
        }
    }
}
