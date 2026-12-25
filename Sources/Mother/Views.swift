import Foundation
import MotherCore
import simd

// Each tab is one function that fills the content rectangle.

extension Monitor {
    static let margin: Float = 20
    static let headerHeight: Float = 48
    static let footerHeight: Float = 32
    static let holdHeight: Float = 56
    static let rowHeight: Float = 20
    private static let countries = Locale(identifier: "en")

    func draw() {
        canvas.clear()
        hits.removeAll(keepingCapacity: true)
        rows.removeAll(keepingCapacity: true)
        pane = nil
        let away = tellsOfAbsence && held == nil ? awayReport : nil
        let top = Self.headerHeight + (held == nil && away == nil ? 0 : Self.holdHeight)
        let area = Rect(x: Self.margin, y: top + 8, w: size.x - 2 * Self.margin, h: size.y - Self.footerHeight - top - 16)
        switch tab {
        case .overview: drawOverview(area)
        case .details: drawDetails(area)
        case .activity: drawActivity(area)
        case .graphs: drawGraphs(area)
        case .health: drawHealth(area)
        case .sockets: drawSockets(area)
        case .interfaces: drawInterfaces(area)
        case .dns: drawDNS(area)
        case .rules: drawRules(area)
        case .privacy: drawPrivacy(area)
        case .settings: drawSettings(area)
        }
        drawHeader()
        if let held { drawHold(held) } else if let away { drawAway(away) }
        drawFooter()
        switch mode {
        case .choose(let app, let host, let choices): drawChoices(app, host, choices)
        case .help: drawHelp()
        case .route: if let route { drawRoute(route) }
        case .away: if let awayReport { drawAbsence(awayReport) }
        case .explain: if let explained { drawExplanation(explained.name, explained.explanation) }
        case .filter: drawSuggestions()
        default: break
        }
    }

    /// The sections. The form beside them is a SettingsPane, which would cover a panel and so is away while one is open.
    private func drawSettings(_ area: Rect) {
        let list = Rect(x: area.x - 10, y: area.y, w: 160, h: area.h)
        for (i, item) in sections.enumerated() {
            let r = Rect(x: list.x, y: list.y + Float(i) * 30, w: list.w, h: 28)
            if item == section { canvas.fill(r, Palette.primary, alpha: 0.10, radius: 6) }
            canvas.text(item.title, r.x + 10, r.y + 6, item == section || isPointed(r) ? Palette.primary : Palette.secondary)
            hits.append((r, .section(item)))
        }
        canvas.fill(Rect(x: list.right + 10, y: area.y, w: 1, h: area.h), Palette.line)
        // No wider than leaves room for the suggestions below the filter.
        switch mode {
        case .normal, .filter, .command: pane = Rect(x: list.right + 11, y: area.y - 8, w: min(600, area.right - list.right - 11), h: area.h + 16)
        default: break
        }
    }

    /// Below the filter, on top of everything else.
    private func drawSuggestions() {
        guard !suggestions.isEmpty else { return }
        let row: Float = 22, w: Float = 360
        let r = Rect(x: size.x - Self.margin - w, y: 40, w: w, h: Float(suggestions.count) * row + 10)
        canvas.fill(r, Palette.raised, radius: 6)
        canvas.stroke(r, Palette.line, radius: 6)
        for (i, item) in suggestions.enumerated() {
            let line = Rect(x: r.x + 5, y: r.y + 5 + Float(i) * row, w: w - 10, h: row)
            let isChosen = i == suggested
            if isChosen || isPointed(line) { canvas.fill(line, Palette.primary, alpha: isChosen ? 0.16 : 0.08, radius: 4) }
            let detail = canvas.fit(item.detail, 150), room = line.w - 24 - canvas.width(detail)
            canvas.text(canvas.fit(item.title, room), line.x + 8, line.y + 3, Palette.primary)
            canvas.text(detail, line.right - 8, line.y + 3, Palette.tertiary, align: .right)
            hits.append((line, .suggestion(i)))
        }
    }

    // MARK: - Small parts

    func isPointed(_ r: Rect) -> Bool { pointer.map(r.contains) ?? false }

    /// Returns the x position of the next button.
    func button(_ label: String, _ x: Float, _ y: Float, _ hit: Hit, _ color: SIMD3<Float> = Palette.primary) -> Float {
        let r = Rect(x: x, y: y, w: buttonWidth(label), h: 26)
        canvas.fill(r, Palette.primary, alpha: isPointed(r) ? 0.16 : 0.08, radius: 6)
        canvas.text(label, r.x + 12, r.y + 5, color)
        hits.append((r, hit))
        return r.right + 8
    }

    /// Small button that shows whether something is on. Returns its left edge.
    func toggle(_ label: String, _ on: Bool, right: Float, _ y: Float, _ hit: Hit) -> Float {
        let w = buttonWidth(label) - 4, r = Rect(x: right - w, y: y - 4, w: w, h: 22)
        canvas.fill(r, on ? Palette.green : Palette.primary, alpha: on ? 0.20 : isPointed(r) ? 0.12 : 0.06, radius: 5)
        canvas.text(label, r.x + 10, y - 1, on ? Palette.green : isPointed(r) ? Palette.primary : Palette.secondary)
        hits.append((r, hit))
        return r.x
    }

    /// Makes a row of a list copy its value when clicked.
    func copyable(_ value: String, _ r: Rect) {
        if isPointed(r) { canvas.fill(r, Palette.primary, alpha: 0.06, radius: 4) }
        hits.append((r, .copy(value)))
    }

    func buttonWidth(_ label: String) -> Float { (canvas.width(label) + 24).rounded(.up) }

    /// Section title, with an optional note beside it.
    func heading(_ title: String, _ x: Float, _ y: Float, note: String = "") {
        let end = canvas.text(title, x, y, Palette.primary, .strong)
        if !note.isEmpty { canvas.text(note, end + 8, y, Palette.tertiary) }
    }

    func divider(_ x: Float, _ y: Float, _ w: Float) { canvas.fill(Rect(x: x, y: y, w: w, h: 1), Palette.line) }

    /// Label to the left and value to the right.
    private func line(_ label: String, _ value: String, _ r: Rect, _ y: Float, _ color: SIMD3<Float> = Palette.primary) {
        canvas.text(label, r.x, y, Palette.secondary)
        canvas.text(value, r.right, y, color, align: .right)
    }

    func countryName(_ code: String) -> String {
        code.isEmpty ? "Unknown" : Self.countries.localizedString(forRegionCode: code) ?? code
    }

    /// Colour of the state. An ordinary connection has none.
    private func color(_ c: Connection) -> SIMD3<Float> {
        switch c.status {
        case .held: Palette.amber
        case .live: Palette.secondary
        case .closed(let reason): reason.isFailure ? Palette.amber : Palette.tertiary
        case .blocked: Palette.red
        }
    }

    private func color(_ severity: Finding.Severity) -> SIMD3<Float> {
        switch severity { case .good: Palette.green; case .warning: Palette.amber; case .bad: Palette.red }
    }

    // MARK: - Frame

    private func drawHeader() {
        var x = Self.margin - 10
        for item in Tab.allCases {
            let r = Rect(x: x, y: 8, w: buttonWidth(item.title) - 4, h: 28)
            if item == tab { canvas.fill(r, Palette.primary, alpha: 0.10, radius: 6) }
            canvas.text(item.title, r.x + 10, r.y + 6, item == tab || isPointed(r) ? Palette.primary : Palette.secondary)
            hits.append((r, .tab(item)))
            x = r.right + 2
        }
        divider(0, Self.headerHeight - 4, size.x)

        let label = isPaused ? "Resume" : "Pause"
        var status = isPaused ? "Paused" : isSimulated ? "Simulated traffic" : "Live"
        let recorded: String? = if case .recording(let since) = recorder.state { Format.duration(Date().timeIntervalSince(since)) } else { nil }
        var recording = recorded.map { "Stop recording, \($0)" }
        // When there is much to say in a narrow window the filter gives way first, and then words that can be spared.
        func space() -> Float {
            size.x - Self.margin - x - (12 + buttonWidth(label) + 28 + canvas.width(status) + (hidesNames ? buttonWidth("Privacy mode") + 12 : 0) + (recording.map { buttonWidth($0) + 12 } ?? 0))
        }
        if space() < 130 { status = isSimulated ? "Simulated" : "" }
        if space() < 130 { recording = recorded.map { "Stop, \($0)" } }
        let room = min(max(space(), 110), 260)
        let field = Rect(x: size.x - Self.margin - room, y: 8, w: room, h: 28)
        let editing = if case .filter = mode { true } else { false }
        canvas.fill(field, Palette.raised, radius: 6)
        if editing { canvas.stroke(field, filter.issue == nil ? Palette.green : Palette.amber, alpha: 0.7, radius: 6) }
        hits.append((field, .filterField))
        if filterText.isEmpty && !editing {
            canvas.text("Filter", field.x + 10, field.y + 6, Palette.tertiary)
            canvas.text("/", field.right - 10, field.y + 6, Palette.tertiary, align: .right)
        } else {
            let end = canvas.text(canvas.fit(filterText, field.w - 44, keepEnd: editing), field.x + 10, field.y + 6, Palette.primary)
            if editing { canvas.fill(Rect(x: end.rounded() + 1, y: field.y + 7, w: 1, h: 14), Palette.primary) }
            let clear = Rect(x: field.right - 28, y: field.y, w: 28, h: field.h)
            canvas.text("×", clear.x + 14, clear.y + 6, isPointed(clear) ? Palette.primary : Palette.secondary, align: .center)
            hits.append((clear, .clearFilter))
        }

        let pauseX = field.x - 12 - buttonWidth(label)
        _ = button(label, pauseX, 9, .pause)
        canvas.text(status, pauseX - 16, 14, isPaused || isSimulated ? Palette.amber : Palette.green, align: .right)
        var right = pauseX - 28 - canvas.width(status)
        if hidesNames {
            let label = "Privacy mode"
            _ = button(label, right - buttonWidth(label), 9, .hideNames, Palette.amber)
            right -= buttonWidth(label) + 12
        }
        if let recording {
            _ = button(recording, right - buttonWidth(recording), 9, .stopRecording, Palette.red)
        } else if recorder.state == .stopping {
            canvas.text("Still recording, stopping…", right, 14, Palette.red, align: .right)
        }
    }

    private func drawHold(_ flow: Flow) {
        let r = Rect(x: Self.margin, y: Self.headerHeight + 4, w: size.x - 2 * Self.margin, h: Self.holdHeight - 8)
        canvas.fill(r, Palette.amber, alpha: 0.08, radius: 8)
        canvas.stroke(r, Palette.amber, alpha: 0.45, radius: 8)
        let buttons: [(String, SIMD3<Float>, Hit)] = [
            ("Allow once", Palette.primary, .hold(.allow, remember: false)), ("Always allow", Palette.primary, .hold(.allow, remember: true)),
            ("Block once", Palette.red, .hold(.block, remember: false)), ("Always block", Palette.red, .hold(.block, remember: true)),
        ]
        let start = r.right - 12 - buttons.reduce(-8) { $0 + buttonWidth($1.0) + 8 }
        var x = start
        for item in buttons { x = button(item.0, x, r.y + 11, item.2, item.1) }

        let y = r.y + 16
        x = canvas.text(flow.app, r.x + 16, y, Palette.primary, .strong)
        x = canvas.text(" wants to connect to ", x, y, Palette.secondary)
        let origin = "  " + countryName(flow.country) + (flow.owner.isEmpty ? "" : ", \(flow.owner)") + (flow.host == nil ? ", no domain name" : "")
        let room = start - 20 - x - canvas.width(origin)
        x = canvas.text(canvas.fit(flow.endpoint, room, .strong, keepEnd: true), x, y, Palette.primary, .strong)
        canvas.text(origin, x, y, Palette.secondary)
    }

    private func drawFooter() {
        let y = size.y - Self.footerHeight + 8
        divider(0, size.y - Self.footerHeight, size.x)
        var x = Self.margin
        if case .command = mode {
            x = canvas.text("Command  ", x, y, Palette.secondary)
            x = canvas.text(input, x, y, Palette.primary)
            canvas.fill(Rect(x: x.rounded() + 1, y: y + 1, w: 1, h: 14), Palette.primary)
            canvas.text(isSimulated ? "block, allow, filter, theme or ask" : "filter or theme", size.x - Self.margin, y, Palette.tertiary, align: .right)
            return
        }
        if case .filter = mode {
            if !suggestions.isEmpty {
                for (key, label) in [("tab", "Complete"), ("↑ ↓", "Choose"), ("enter", suggested == nil ? "Done" : "Take it"), ("esc", "Show everything")] {
                    x = canvas.text(key, x, y, Palette.secondary) + 5
                    x = canvas.text(label, x, y, Palette.tertiary) + 18
                }
            } else if let issue = filter.issue { canvas.text(issue, x, y, Palette.amber) } else {
                canvas.text(canvas.fit("Search freely, or by process:  host:  port:  sport:  dport:  proto:  state:\(knowsCountries ? "  country:" : "")\(knowsOwners ? "  owner:" : "")  kind:  list:  to:  encrypted:  sent:>10MB     or  ( )  ! leaves out     in (a, b)", size.x - Self.margin - x), x, y, Palette.secondary)
            }
            return
        }
        var hints: [(String, String)] = switch tab {
        case .rules: rule != nil ? [("space", "Allow or block"), ("d", "Delete")] : own == nil ? [("n", "New rule")] : [("enter", "Change"), ("space", "Turn on or off"), ("d", "Delete"), ("n", "New rule")]
        case .privacy: [("enter", "Show connections"), ("e", "Explain"), ("w", "Longer or shorter time"), ("n", "Make a rule")]
        case .activity: [("enter", "Show connections"), ("e", "Explain"), ("b", "Block"), ("d", direction == .down ? "Show up" : "Show down"), ("s", "Sort")]
        case .graphs: [("← →", "Choose a time, or drag over several"), ("↑ ↓", "Choose an app"), ("enter", "Show connections"), ("w", "Longer or shorter time"), ("esc", "Show all")]
        case .health: [("enter", evidence == nil ? "Explain" : "Show connections"), ("e", "Explain"), ("space", "Show all or fewer"), ("w", "Longer or shorter time")]
        case .sockets: [("enter", "Explain"), ("c", "Copy")]
        case .interfaces: [("c", "Copy")]
        case .dns: []
        case .settings: [("↑ ↓", "Choose"), ("esc", "Back")]
        case .overview where group != nil: [("space", "Open or close"), ("b", "Block"), ("a", "Ungroup"), ("A", "Group by something else"), ("t", "History"), ("s", "Sort")]
        case .overview: [("enter", "Details"), ("b", "Block"), ("c", "Copy"), ("a", "Group"), ("t", "History"), ("e", "Explain"), ("f", "Tell me"), ("i", "Names or addresses"), ("s", "Sort")]
        case .details: [("b", "Block"), ("c", "Copy"), ("e", "Explain"), ("f", "Tell me"), ("v", "Trace the route"), ("esc", "Back")]
        }
        if !isSimulated {
            hints.removeAll { $0.0 == "b" }
        } else { hints.removeAll { $0.0 == "v" }
        }
        if held != nil { hints = [("y", "Allow once"), ("n", "Block once"), ("shift", "Always")] }
        for (key, label) in hints + [("?", "Shortcuts")] {
            x = canvas.text(key, x, y, Palette.secondary) + 5
            x = canvas.text(label, x, y, Palette.tertiary) + 18
        }
        if let message {
            let right = size.x - Self.margin
            canvas.text(canvas.fit(message.text, right - x), right, y, message.color, align: .right)
        }
    }

    // MARK: - 1 Overview

    private func drawOverview(_ area: Rect) {
        let side: Float = 250
        let list = listed(where: filter)
        let total = tracker.connections.count + (showsHistory ? tracker.history.count : 0)
        heading("Connections", area.x, area.y, note: filter.isEmpty ? "\(total)" : "\(list.count) of \(total)")
        let table = Rect(x: area.x, y: area.y + 26, w: area.w - side - 40, h: area.h - 26)
        let x = toggle("History", showsHistory, right: table.right, area.y, .toggleHistory)
        var left = x - 10
        for item in groupings.reversed() { left = toggle(item.title, isGrouped && item == grouping, right: left, area.y, .groupBy(item)) - 4 }
        canvas.text("Group by", left - 4, area.y - 1, Palette.tertiary, align: .right)
        left -= canvas.width("Group by") + 10
        let names = !isSimulated && !seesPackets ? toggle("Show names…", false, right: left - 6, area.y, .readPackets) : left
        if !isSimulated, showsHistory { _ = toggle(archiveTrouble == nil ? "Saved…" : "Not saved…", false, right: names - 6, area.y, .savedHistory) }
        drawTable(isGrouped ? grouped(list) : list.map { .connection($0, nested: false) }, table)
        canvas.fill(Rect(x: area.right - side - 20, y: area.y, w: 1, h: area.h), Palette.line)
        drawSystem(Rect(x: area.right - side, y: area.y, w: side, h: area.h))
    }

    private struct Field {
        enum Kind { case app, remote, kind, local, proto, country, state, latency, resent, trend, down, up }
        let kind: Kind
        let title: String
        var sort: SortKey?
        var width: Float
        var right = false
        /// Higher numbers are dropped first when the window is narrow.
        var priority = 0
    }

    private func drawTable(_ list: [TableLine], _ r: Rect) {
        rows = list.map {
            switch $0 {
            case .group(let group): .group(group.name)
            case .connection(let c, _): .connection(c.id)
            }
        }
        var selection = selectedRow
        if selection == nil, tab == .overview, connection != nil || group != nil, !list.isEmpty {
            // What was selected is gone, so its neighbour takes over.
            selection = min(selectedIndex, list.count - 1)
            switch rows[selection!] {
            case .group(let app): group = app; connection = nil
            case .connection(let id): connection = id; group = nil
            default: break
            }
        }
        if let selection {
            selectedIndex = selection
            if case .connection(let c, _) = list[selection] { subject = c }
        }
        let gap: Float = 14, inset: Float = 8
        var fields = [
            Field(kind: .app, title: isGrouped && tab == .overview ? grouping.title : "App", sort: .process, width: 104), Field(kind: .remote, title: "Destination", sort: .remote, width: 190),
            Field(kind: .kind, title: "Kind", width: 112, priority: 2), Field(kind: .local, title: "Local address", width: 150, priority: 7),
            Field(kind: .proto, title: "Protocol", sort: .proto, width: 100, priority: 1), Field(kind: .country, title: "Country", width: 46, priority: 5),
            Field(kind: .state, title: "State", sort: .state, width: 76), Field(kind: .latency, title: "Latency", sort: .roundTrip, width: 60, right: true, priority: 3),
            Field(kind: .resent, title: "Resent", width: 58, right: true, priority: 4), Field(kind: .trend, title: "Last minute", width: 90, priority: 6),
            Field(kind: .down, title: "Down", sort: .down, width: 76, right: true), Field(kind: .up, title: "Up", sort: .up, width: 76, right: true),
        ]
        if !knowsCountries { fields.removeAll { $0.kind == .country } }
        // The same on every line of a group.
        if isGrouped, grouping == .kind, tab == .overview { fields.removeAll { $0.kind == .kind } }
        func spare() -> Float { r.w - 2 * inset - fields.reduce(-gap) { $0 + $1.width + gap } }
        while spare() < 0, let drop = fields.indices.max(by: { fields[$0].priority < fields[$1].priority }),
              fields[drop].priority > 0 { fields.remove(at: drop) }
        // Without room for a column of its own, what a connection is for stands after where it goes.
        let hasKinds = fields.contains { $0.kind == .kind } || isGrouped && grouping == .kind && tab == .overview
        // Long names need only so much. The graph makes better use of the rest.
        let extra = max(spare(), 0), remote = fields.firstIndex { $0.kind == .remote }!
        if let trend = fields.firstIndex(where: { $0.kind == .trend }) {
            fields[remote].width += min(extra, 90)
            fields[trend].width += max(extra - 90, 0)
        } else {
            fields[remote].width += extra
        }

        var starts: [Float] = []
        var x = r.x + inset
        for field in fields {
            starts.append(x)
            let sorted = field.sort != nil && field.sort == sortKey
            let title = field.title + (sorted ? (sortDescending ? " ↓" : " ↑") : "")
            let cell = Rect(x: x, y: r.y - 4, w: field.width, h: 22)
            let color = sorted || (isPointed(cell) && field.sort != nil) ? Palette.primary : Palette.tertiary
            canvas.text(title, field.right ? cell.right : x, r.y, color, align: field.right ? .right : .left)
            if let key = field.sort { hits.append((cell, .sort(key))) }
            x += field.width + gap
        }
        divider(r.x, r.y + 20, r.w)

        let top = r.y + 25
        let range = visibleRange(Int((r.bottom - top) / Self.rowHeight), selected: selection)
        if list.isEmpty { canvas.text(failure ?? (filter.isEmpty ? "No connections" : "Nothing matches the filter"), r.x + inset, top + 4, Palette.secondary) }
        for index in range {
            let row = Rect(x: r.x, y: top + Float(index - range.lowerBound) * Self.rowHeight, w: r.w, h: Self.rowHeight)
            let y = row.y + 2
            let selected = index == selection
            drawRowBackground(row, selected: selected)
            guard case .connection(let c, let nested) = list[index] else {
                if case .group(let group) = list[index] { drawGroup(group, row, fields.map { ($0.kind, $0.width) }, starts) }
                continue
            }
            let ended = c.endedAt != nil
            hits.append((row, .connection(c.id)))
            let strong = ended && !selected ? Palette.tertiary : Palette.primary
            let soft = selected ? Palette.primary : ended ? Palette.tertiary : Palette.secondary

            for (field, x) in zip(fields, starts) {
                func put(_ text: String, _ color: SIMD3<Float>) {
                    canvas.text(text, field.right ? x + field.width : x, y, color, align: field.right ? .right : .left)
                }
                func rate(_ value: Double, _ color: SIMD3<Float>) {
                    if !ended { put(value < 1 ? "–" : Format.rate(value), value < 1 ? Palette.tertiary : color) }
                }
                switch field.kind {
                case .app where nested:
                    canvas.text(grouping == .app ? "\(c.flow.pid)" : canvas.fit(c.flow.app, field.width - 16), x + 16, y, selected ? soft : grouping == .app ? Palette.tertiary : strong)
                case .app: put(canvas.fit(c.flow.app, field.width), strong)
                case .remote:
                    let port = c.flow.port == 0 || c.flow.otherPeers > 0 ? "" : ":\(c.flow.port)"
                    // Most connections are opened by this Mac, so only the others are marked.
                    var start = c.flow.opener == .there ? canvas.text("← ", x, y, soft) : x
                    if !hidesNames, !watchlist.isEmpty, watchlist.isFavourite(c) { start = canvas.text("★ ", start, y, soft) }
                    let host = canvas.fit(showsAddresses ? c.flow.address : c.flow.destination, x + field.width - start - canvas.width(port), keepEnd: true)
                    let end = canvas.text(port, canvas.text(host, start, y, strong), y, selected ? soft : Palette.tertiary) + 8
                    if let listed = c.flow.listed {
                        if x + field.width - end > 50 { canvas.text(listed.title, end, y, listed.isHarmful ? Palette.red : selected ? soft : Palette.tertiary) }
                        continue
                    }
                    // An address says nothing by itself.
                    if c.flow.host == nil || showsAddresses, !c.flow.owner.isEmpty, x + field.width - end > 40 {
                        // Some addresses are known by themselves, such as those of GitHub in Microsoft's cloud.
                        let known = c.flow.host == nil ? c.flow.service?.name ?? "" : ""
                        canvas.text(canvas.fit(known.isEmpty || c.flow.owner.hasPrefix(known) ? c.flow.owner : known, x + field.width - end), end, y, selected ? soft : Palette.tertiary)
                    } else if c.flow.host == nil || showsAddresses, let about = device(of: c.flow)?.about, !about.isEmpty, x + field.width - end > 40 {
                        canvas.text(canvas.fit(about, x + field.width - end), end, y, selected ? soft : Palette.tertiary)
                    } else if let service = c.flow.service, !hasKinds, x + field.width - end > 60 {
                        canvas.text(canvas.fit(service.kind.title, x + field.width - end), end, y, selected ? soft : Palette.tertiary)
                    }
                case .kind:
                    let kind = c.flow.service?.kind
                    put(kind?.title ?? "–", kind == nil ? Palette.tertiary : soft)
                case .local: put(canvas.fit(c.flow.localAddress, field.width, keepEnd: true), selected ? soft : Palette.tertiary)
                case .proto: put(c.flow.protocolName, c.flow.isCleartext && !ended ? Palette.amber : soft)
                case .country:
                    let isDoubtful = c.flow.country.isEmpty || tracker.isElsewhere(c.flow.ip, than: c.flow.country)
                    put(c.flow.country.isEmpty ? "–" : isDoubtful ? c.flow.country + "?" : c.flow.country, isDoubtful && !selected ? Palette.tertiary : soft)
                case .state: put(c.stateName, c.status == .live || (selected && c.status == .closed(.finished)) ? soft : color(c))
                case .latency: put(Format.milliseconds(c.stats.roundTrip), c.stats.roundTrip == nil ? Palette.tertiary : soft)
                case .resent:
                    let bytes = c.stats.resentBytes
                    put(bytes == 0 ? "–" : Format.bytes(bytes), bytes == 0 ? Palette.tertiary : c.stats.isLossy && !ended ? Palette.amber : soft)
                case .trend:
                    canvas.graph(c.trend, Rect(x: x, y: row.y + 3, w: field.width, h: row.h - 6),
                                 ended ? Palette.tertiary : Palette.green, alpha: ended ? 0.5 : 0.85)
                case .down: rate(c.stats.rateIn, Palette.green)
                case .up:
                    let age = tracker.clock - (c.endedAt ?? tracker.clock)
                    if age > ConnectionTracker.linger { put(Format.ago(age), soft) } else { rate(c.stats.rateOut, Palette.blue) }
                }
            }
        }
        drawScrollbar(r, top, count: list.count, range)
    }

    private func drawGroup(_ g: ConnectionGroup, _ row: Rect, _ fields: [(kind: Field.Kind, width: Float)], _ starts: [Float]) {
        hits.append((row, .group(g.name)))
        let y = row.y + 2, isByApp = grouping == .app
        var end: Float = 0
        for (field, x) in zip(fields, starts) {
            let edge = x + field.width
            func rate(_ value: Double, _ color: SIMD3<Float>) {
                canvas.text(value < 1 ? "–" : Format.rate(value), edge, y, value < 1 ? Palette.tertiary : color, align: .right)
            }
            switch field.kind {
            case .app:
                canvas.text(expanded.contains(g.name) ? "▾" : "▸", x, y, Palette.secondary)
                // Domains and companies have longer names than apps.
                let room = isByApp ? field.width : field.width + 14 + (fields.first { $0.kind == .remote }?.width ?? 0) * 0.55
                end = canvas.text(canvas.fit(g.name, room - 16, .strong), x + 16, y, Palette.primary, .strong) + 10
            case .remote:
                let ended = g.members.count - g.open, start = isByApp ? x : max(x, end)
                let after = canvas.text("\(g.open) open" + (ended > 0 ? ", \(ended) ended" : ""), start, y, Palette.secondary) + 10
                if !isByApp, edge - after > 50 { canvas.text(canvas.fit(Set(g.members.map(\.flow.app)).sorted(by: Self.alphabetical).joined(separator: ", "), edge - after), after, y, Palette.tertiary) }
            case .proto:
                let udp = g.members.count - g.tcp
                canvas.text(udp == 0 ? "TCP" : g.tcp == 0 ? "UDP" : "TCP, UDP", x, y, Palette.secondary)
            case .state:
                if g.isHeld { canvas.text("Waiting", x, y, Palette.amber) }
                else if g.blocked > 0 { canvas.text("\(g.blocked) blocked", x, y, Palette.red) }
            case .resent:
                canvas.text(g.resent == 0 ? "–" : Format.bytes(g.resent), edge, y, g.resent == 0 ? Palette.tertiary : Palette.secondary, align: .right)
            case .trend: canvas.graph(g.trend, Rect(x: x, y: row.y + 3, w: field.width, h: row.h - 6), Palette.green, alpha: 0.85)
            case .down: rate(g.rate.down, Palette.green)
            case .up: rate(g.rate.up, Palette.blue)
            case .kind: if let kind = g.kinds.first { canvas.text(g.kinds.count == 1 ? kind.title : "\(g.kinds.count) kinds", x, y, Palette.secondary) }
            case .country, .latency, .local: break
            }
        }
    }

    /// Keeps the selection in view until the user scrolls away from it.
    func visibleRange(_ capacity: Int, selected: Int?, count: Int? = nil) -> Range<Int> {
        let count = count ?? rows.count
        guard capacity > 0 else { visibleRows = 0; lineCount = count; return 0..<0 }
        visibleRows = capacity
        lineCount = count
        if followSelection, let selected {
            scroll = min(max(scroll, selected - visibleRows + 1), selected)
        }
        scroll = min(max(scroll, 0), max(count - visibleRows, 0))
        return scroll..<min(scroll + visibleRows, count)
    }

    func drawRowBackground(_ row: Rect, selected: Bool) {
        if selected { canvas.fill(row, Palette.primary, alpha: 0.13, radius: 4) }
        else if isPointed(row) { canvas.fill(row, Palette.primary, alpha: 0.05, radius: 4) }
    }

    func drawScrollbar(_ r: Rect, _ top: Float, count: Int, _ range: Range<Int>) {
        guard range.count < count else { return }
        let height = r.bottom - top
        canvas.fill(Rect(x: r.right + 6, y: top + height * Float(range.lowerBound) / Float(count), w: 4,
                         h: height * Float(range.count) / Float(count)), Palette.primary, alpha: 0.18, radius: 2)
    }

    private func drawSystem(_ r: Rect) {
        let step: Float = 19
        var y = r.y
        func section(_ title: String) {
            heading(title, r.x, y)
            y += 24
        }
        func item(_ label: String, _ value: String, _ color: SIMD3<Float> = Palette.primary) {
            line(label, value, r, y, color)
            y += step
        }
        let t = tracker
        var openCount = 0, tcpCount = 0, udpCount = 0
        for c in t.connections.values where c.isOpen {
            openCount += 1
            if c.flow.transport == .tcp { tcpCount += 1 } else { udpCount += 1 }
        }

        section("Traffic")
        let half: Float = 40
        canvas.graph(t.rateIn, Rect(x: r.x, y: y, w: r.w, h: half), Palette.green)
        canvas.graph(t.rateOut, Rect(x: r.x, y: y + half + 1, w: r.w, h: half * 0.6), Palette.blue, hanging: true)
        y += half * 1.6 + 8
        canvas.text("↓ \(Format.rate(t.totalIn))", r.x, y, Palette.green)
        canvas.text("↑ \(Format.rate(t.totalOut))", r.right, y, Palette.blue, align: .right)
        y += step + 14

        section("System")
        item("Open connections", "\(openCount)")
        item("TCP / UDP", "\(tcpCount) / \(udpCount)")
        item("Packets per second", "\(Int(t.packetsPerSecond))")
        if isSimulated {
            item("Blocked", "\(t.blockedCount)", t.blockedCount > 0 ? Palette.red : Palette.primary)
            item("Rules", "\(rules.count)")
        }
        y += 14

        section("Health")
        for finding in trackerFindings() where !finding.isOccasional || finding.severity != .good {
            item(finding.title, finding.verdict, finding.severity == .good ? Palette.secondary : color(finding.severity))
        }
        y += 14

        section("Busiest apps")
        let top = t.processes.values.sorted { ($1.rate.sum, $0.name) < ($0.rate.sum, $1.name) }.prefix(5)
        let peak = max(top.first?.rate.sum ?? 1, 1)
        for p in top {
            let row = Rect(x: r.x, y: y - 2, w: r.w, h: step)
            canvas.text(canvas.fit(p.name, 70), r.x, y, isPointed(row) ? Palette.primary : Palette.secondary)
            canvas.bar(p.rate.sum / peak, Rect(x: r.x + 78, y: y + 6, w: r.w - 158, h: 5), Palette.green)
            canvas.text(Format.rate(p.rate.sum), r.right, y, Palette.primary, align: .right)
            hits.append((row, .filterProcess(p.name)))
            y += step
        }
        y += 14

        guard r.bottom - y > 24 + step else { return }
        section("Events")
        for entry in log.suffix(Int((r.bottom - y) / step)) {
            let end = canvas.text(entry.verb, r.x, y, entry.color)
            let start = max(r.x + 66, end + 8)
            canvas.text(canvas.fit("\(entry.flow.app) \(entry.flow.opener == .there ? "←" : "→") \(showsAddresses ? entry.flow.address : entry.flow.destination)", r.right - start), start, y, Palette.secondary)
            y += step
        }
    }

    // MARK: - 2 Details

    private func drawDetails(_ area: Rect) {
        guard let c = connection.flatMap({ tracker.connection($0) ?? (subject?.id == $0 ? subject : nil) }) else {
            canvas.text("Select a connection in the overview to see its details.", area.x, area.y, Palette.secondary)
            return
        }
        let f = c.flow
        let half = (area.w - 40) / 2
        let right = Rect(x: area.x + half + 40, y: area.y, w: half, h: 0)
        let end = canvas.text(f.app, area.x, area.y, Palette.primary, .title)
        canvas.text(canvas.fit(f.endpoint, area.right - end - 140, keepEnd: true), end + 12, area.y + 7, Palette.secondary)
        canvas.text(c.stateName, area.right, area.y + 7, c.status == .live ? Palette.green : color(c), align: .right)

        var y = area.y + 42
        heading("Connection", area.x, y)
        heading("Traffic", right.x, y, note: "last minute")
        y += 26
        let match = rules.match(app: f.app, destination: f.destination)
        let ruleText = match.map { "\($0.action == .block ? "Block" : "Allow") \(describe($0.target))" } ?? "None, allowed by default"
        let lasted = Format.duration((c.endedAt ?? tracker.clock) - c.openedAt)
        let place = f.isNearby ? "On the local network"
            : tracker.isElsewhere(f.ip, than: f.country) ? "Registered in \(countryName(f.country)), but answers from closer" : countryName(f.country)
        var facts: [(String, String, SIMD3<Float>)] = [
            ("Process", "\(f.process), pid \(f.pid)", Palette.primary),
            ("Domain", f.host ?? (isSimulated ? "None, connects straight to an address" : "Not known"), f.host == nil ? Palette.secondary : Palette.primary),
            ("Address", f.remoteAddress, Palette.primary),
            ("Local address", f.localAddress, Palette.primary),
            ("Protocol", f.protocolName, f.isCleartext ? Palette.amber : Palette.primary),
            ("Encryption", f.refusal?.description ?? f.encryptionNote ?? "Not known", f.weakness != nil || f.refusal != nil ? Palette.amber : f.encryption == nil ? Palette.secondary : Palette.primary),
            ("Interface", interfaces.title(of: c.stats.interface) ?? "Not known", Palette.primary),
            ("Owner", f.owner.isEmpty ? f.isNearby ? (["On the local network"] + [device(of: f)?.about ?? ""]).filter { !$0.isEmpty }.joined(separator: ". ") : "Not known" : f.owner, f.owner.isEmpty ? Palette.secondary : Palette.primary),
            ("Country", place, f.country.isEmpty ? Palette.secondary : Palette.primary),
            ("Open for", c.endedAt.map { "\(lasted), ended \(Format.ago(tracker.clock - $0))" } ?? lasted, Palette.primary),
            ("Rule", ruleText, match?.action == .block ? Palette.red : Palette.primary),
        ]
        if !isSimulated || hidesNames { facts.removeAll { $0.0 == "Rule" } }
        if !knowsCountries { facts.removeAll { $0.0 == "Country" } }
        if !knowsOwners { facts.removeAll { $0.0 == "Owner" } }
        if isSimulated { facts.removeAll { $0.0 == "Encryption" || $0.0 == "Interface" } }
        if f.refusal == nil, let keys = f.security?.keyExchange, let at = facts.firstIndex(where: { $0.0 == "Encryption" }) {
            facts.insert(("Keys", keys, f.security!.isReadableLater ? Palette.amber : Palette.primary), at: at + 1)
        }
        if let ja4 = f.ja4, let at = facts.firstIndex(where: { $0.0 == "Encryption" }) {
            facts.insert(("Fingerprint", ja4, Palette.secondary), at: at + 1)
        }
        if f.isHostMismatch, let at = facts.firstIndex(where: { $0.0 == "Domain" }) {
            facts.insert(("Name check", "SNI does not match DNS for this address", Palette.amber), at: at + 1)
        }
        if f.isNameHidden, let at = facts.firstIndex(where: { $0.0 == "Domain" }) {
            facts.insert(("Asked for", "Hidden by the app, so the domain is " + (f.host == nil ? "not known" : "a guess"), Palette.secondary), at: at + 1)
        }
        if !isSimulated, !localLinks.isEmpty {
            let callers = Set(localLinks.filter { $0.serverPID == f.pid }.map { "\($0.clientApp) (:\($0.port))" }).sorted()
            let proxies = Set(localLinks.filter { $0.clientPID == f.pid }.map { "\($0.serverApp) (:\($0.port))" }).sorted()
            if !callers.isEmpty, let at = facts.firstIndex(where: { $0.0 == "Local address" }) {
                facts.insert(("Local callers", callers.prefix(4).joined(separator: ", "), Palette.primary), at: at + 1)
            }
            if !proxies.isEmpty, let at = facts.firstIndex(where: { $0.0 == "Local address" }) {
                facts.insert(("Local proxy", proxies.prefix(4).joined(separator: ", "), Palette.primary), at: at + 1)
            }
        }
        if !isSimulated, f.transport == .tcp, let at = facts.firstIndex(where: { $0.0 == "Protocol" }) {
            facts.insert(("Opened by", f.opener.map { $0 == .here ? "This Mac" : "The other side" } ?? "Not known", f.opener == nil ? Palette.secondary : Palette.primary), at: at)
        }
        if let service = f.service, let at = facts.firstIndex(where: { $0.0 == "Domain" }) {
            facts.insert(("Service", service.description + (f.host == nil ? ", going by the address" : ""), Palette.primary), at: at + 1)
        }
        if let listed = f.listed, let at = facts.firstIndex(where: { $0.0 == "Domain" }) {
            facts.insert(("Known as", listed.isHarmful ? "\(listed.title), on a public list that may be wrong" : "Tracker or advertising", listed.isHarmful ? Palette.red : Palette.primary), at: at + 1)
        }
        if !isSimulated { facts.insert(contentsOf: programRows(f), at: 1) }
        for (i, fact) in facts.enumerated() {
            copyable(fact.1, Rect(x: area.x - 6, y: y + Float(i) * 20 - 2, w: half + 6, h: 20))
            canvas.text(fact.0, area.x, y + Float(i) * 20, Palette.secondary)
            canvas.text(canvas.fit(fact.1, half - 96), area.x + 96, y + Float(i) * 20, fact.2)
        }
        canvas.graph(c.trend, Rect(x: right.x, y: y, w: half, h: 64), c.endedAt == nil ? Palette.green : Palette.tertiary)
        divider(right.x, y + 64, half)
        var numbers: [(String, String, SIMD3<Float>)] = [
            ("Down", "\(Format.bytes(c.stats.bytesIn)) · \(Format.rate(c.stats.rateIn))", Palette.green),
            ("Up", "\(Format.bytes(c.stats.bytesOut)) · \(Format.rate(c.stats.rateOut))", Palette.blue),
            ("Packets in / out", "\(Int(c.stats.packetsIn)) / \(Int(c.stats.packetsOut))", Palette.primary),
            ("Latency", Format.milliseconds(c.stats.roundTrip), Palette.primary),
            ("Resent / out of order", "\(Format.bytes(c.stats.resentBytes)) / \(Format.bytes(c.stats.outOfOrderBytes))", c.stats.isLossy ? Palette.amber : Palette.primary),
        ]
        if !isSimulated, f.transport == .tcp { numbers.append(("Receiver has room for", c.isStalled(at: tracker.clock) ? "Nothing, it is full" : c.stats.window > 0 ? Format.bytes(c.stats.window) : "Not known", c.isStalled(at: tracker.clock) ? Palette.amber : Palette.primary)) }
        for (i, number) in numbers.enumerated() {
            let rowY = y + 76 + Float(i) * 20
            copyable(number.1, Rect(x: right.x - 6, y: rowY - 2, w: half + 12, h: 20))
            line(number.0, number.1, right, rowY, number.2)
        }
        y += Float(facts.count) * 20 + 10
        if isSimulated {
            let blocked = match?.action == .block
            _ = button(blocked ? "Change rule…" : "Block…", area.x, y, .chooseRule, blocked ? Palette.primary : Palette.red)
            y += 46
        } else {
            var end = right.y + 42 + 26 + 76 + Float(numbers.count) * 20
            let next = button("Explain…", right.x, end + 10, .explain)
            if traceable(f) != nil { _ = button("Trace the route…", next, end + 10, .traceRoute) }
            end += 36
            y = max(y, end) + 14
        }

        guard area.bottom - y > 72 else { return }
        let siblings = listed(where: ConnectionFilter()).filter { $0.flow.app == f.app }
        heading("All from \(f.app)", area.x, y, note: "\(siblings.count)")
        _ = toggle("History", showsHistory, right: area.right - 10, y, .toggleHistory)
        drawTable(siblings.map { .connection($0, nested: false) }, Rect(x: area.x, y: y + 26, w: area.w - 10, h: area.bottom - y - 26))
    }

    /// Where the program is, who vouches for it and what started it.
    private func programRows(_ f: Flow) -> [(String, String, SIMD3<Float>)] {
        guard !hidesNames else { return [("Program", "Hidden", Palette.secondary)] }
        guard !f.path.isEmpty else { return [("Program", "Ended before it could be looked up", Palette.secondary)] }
        let home = NSHomeDirectory() + "/"
        let place = ("Program", f.path.hasPrefix(home) ? "~/" + f.path.dropFirst(home.count) : f.path, Palette.primary)
        guard let facts = facts(of: f) else { return [place, ("Signed by", "…", Palette.secondary), ("Started by", "…", Palette.secondary)] }
        var rows: [(String, String, SIMD3<Float>)] = [
            place,
            ("Signed by", facts.signature.description, facts.signature == .broken ? Palette.red : facts.signature.isTrusted ? Palette.primary : Palette.secondary),
            ("Started by", !facts.isRunning ? "Not known, as it has ended" : facts.ancestors.isEmpty ? "Not known" : facts.ancestors.joined(separator: " < "),
             facts.ancestors.isEmpty ? Palette.secondary : Palette.primary),
        ]
        if !facts.injectedBy.isEmpty {
            rows.append(("Code settings", facts.injectedBy.joined(separator: ", "), Palette.red))
        }
        return rows
    }

    // MARK: - 3 Activity

    private func drawActivity(_ area: Rect) {
        let tone = direction == .down ? Palette.green : Palette.blue
        let minute = tracker.processes.mapValues { $0.lastMinute(direction) }
        func value(_ p: ProcessSummary) -> Double {
            switch activitySort {
            case .name: 0
            case .share: minute[p.name]!
            case .now: p.rate[direction]
            case .peak: p.peak[direction]
            case .total: p.total[direction]
            case .connections: Double(p.open)
            case .blocked: Double(p.blocked)
            case .destinations: Double(p.destinations.count)
            }
        }
        let list = tracker.processes.values.sorted { a, b in
            let x = value(a), y = value(b)
            if x != y { return (x > y) == activityDescending }
            return Self.alphabetical(a.name, b.name) != (activitySort == .name && activityDescending)
        }
        if process == nil { process = list.first?.name }
        rows = list.map { .process($0.name) }
        let sum = max(minute.values.reduce(0, +), 1)

        heading("Traffic by app", area.x, area.y, note: direction == .down ? "received" : "sent")
        let left = toggle("Up", direction == .up, right: area.right, area.y, .direction(.up))
        _ = toggle("Down", direction == .down, right: left - 6, area.y, .direction(.down))

        // Columns from the right, so the share bar takes what is left.
        let y0 = area.y + 26
        let showsTop = area.w > 1250
        var edge = area.right - 8
        func column(_ width: Float) -> Float { defer { edge -= width + 14 }; return edge }
        let topX = showsTop ? column(210) - 210 : 0
        let destinations = column(78), blocked = isSimulated ? column(58) : 0, connections = column(80)
        let total = column(72), lastMinute = column(80), peak = column(76), now = column(76)
        let trendX = area.x + 130, trendW: Float = 130, barX = trendX + trendW + 20
        let share = edge, barW = share - 42 - barX

        func title(_ text: String, _ x: Float, _ column: ActivityColumn?, right: Bool = true) {
            let sorted = column != nil && column == activitySort
            let text = text + (sorted ? (activityDescending ? " ↓" : " ↑") : "")
            let w = canvas.width(text), cell = Rect(x: right ? x - w : x, y: y0 - 4, w: w, h: 22)
            let color = sorted || (column != nil && isPointed(cell)) ? Palette.primary : Palette.tertiary
            canvas.text(text, cell.x, y0, color)
            if let column { hits.append((cell, .activitySort(column))) }
        }
        title("App", area.x + 8, .name, right: false)
        title("Last minute", trendX, nil, right: false)
        title("Share", barX, .share, right: false)
        title("Now", now, .now)
        title("Peak", peak, .peak)
        title("Last minute", lastMinute, nil)
        title("Total", total, .total)
        title("Connections", connections, .connections)
        if isSimulated { title("Blocked", blocked, .blocked) }
        title("Destinations", destinations, .destinations)
        if showsTop { title("Top destination", topX, nil, right: false) }
        divider(area.x, y0 + 20, area.w)

        let height: Float = 26
        let tableRows = min(list.count, max(Int((area.h * 0.55) / height), 3))
        let range = visibleRange(tableRows, selected: list.firstIndex { $0.name == process })
        for (i, p) in list[range].enumerated() {
            let row = Rect(x: area.x, y: y0 + 25 + Float(i) * height, w: area.w, h: height)
            let y = row.y + 5
            drawRowBackground(row, selected: p.name == process)
            hits.append((row, .process(p.name)))
            canvas.text(canvas.fit(p.name, 112), area.x + 8, y, Palette.primary)
            canvas.graph(p.trend(direction), Rect(x: trendX, y: row.y + 4, w: trendW, h: height - 8), tone, alpha: 0.85)
            let part = minute[p.name]! / sum
            canvas.bar(part, Rect(x: barX, y: y + 6, w: barW, h: 5), tone)
            canvas.text(part > 0 && part < 0.01 ? "<1%" : "\(Int((part * 100).rounded()))%", share, y, Palette.secondary, align: .right)
            let rate = p.rate[direction]
            canvas.text(rate < 1 ? "–" : Format.rate(rate), now, y, rate < 1 ? Palette.tertiary : tone, align: .right)
            canvas.text(Format.rate(p.peak[direction]), peak, y, Palette.secondary, align: .right)
            canvas.text(Format.bytes(minute[p.name]!), lastMinute, y, Palette.primary, align: .right)
            canvas.text(Format.bytes(p.total[direction]), total, y, Palette.primary, align: .right)
            canvas.text("\(p.open) of \(p.connections)", connections, y, Palette.primary, align: .right)
            if isSimulated {
                canvas.text(p.blocked == 0 ? "–" : "\(p.blocked)", blocked, y, p.blocked == 0 ? Palette.tertiary : Palette.red, align: .right)
            }
            canvas.text("\(p.destinations.count)" + (p.hasMoreDestinations ? "+" : ""), destinations, y, Palette.primary, align: .right)
            if showsTop, let top = p.destinations.max(by: { ($0.value.usage[direction], $1.key) < ($1.value.usage[direction], $0.key) }) {
                canvas.text(canvas.fit(top.key, 210, keepEnd: true), topX, y, Palette.secondary)
            }
        }

        guard let process, let p = tracker.processes[process] else { return }
        let open = tracker.openConnections.filter { $0.flow.app == process }
        let top = y0 + 25 + Float(tableRows) * height + 24
        let gap: Float = 40, w = ((area.w - gap) * 0.68).rounded()
        func table(_ title: String, _ note: String, _ r: Rect, _ columns: [(String, Float)]) {
            heading(title, r.x, r.y, note: note)
            for (title, x) in columns { canvas.text(title, x, r.y + 24, Palette.tertiary, align: .right) }
            divider(r.x, r.y + 44, r.w)
        }

        var y = top + 49
        let first = Rect(x: area.x, y: top, w: w, h: 0), ends = [8, 94, 180].map { first.right - Float($0) }
        table("Where \(process) connects", "since start", first, [("Total", ends[0]), ("Now", ends[1]), ("Connections", ends[2])])
        var rates: [String: Usage] = [:]
        for c in open { rates[c.flow.destination, default: Usage()] += Usage(down: c.stats.rateIn, up: c.stats.rateOut) }
        let places = p.destinations.sorted { ($1.value.usage[direction], $0.key) < ($0.value.usage[direction], $1.key) }
        let most = max(places.first?.value.usage[direction] ?? 1, 1)
        for (host, place) in places.prefix(max(Int((area.bottom - y) / Self.rowHeight), 0)) {
            let rate = rates[host]?[direction] ?? 0
            let end = canvas.text(canvas.fit(host, 230, keepEnd: true), first.x + 8, y, Palette.primary) + 8, room = first.x + 238 - end
            if host.hasPrefix(place.ip), !place.owner.isEmpty, room > 40 { canvas.text(canvas.fit(place.owner, room), end, y, Palette.tertiary) }
            if !place.country.isEmpty { 
                let isDoubtful = tracker.isElsewhere(place.ip, than: place.country)
                canvas.text(canvas.fit(countryName(place.country) + (isDoubtful ? "?" : ""), 100), first.x + 250, y, isDoubtful ? Palette.tertiary : Palette.secondary)
            }
            canvas.bar(place.usage[direction] / most, Rect(x: first.x + 364, y: y + 6, w: ends[2] - 90 - first.x - 364, h: 5), tone)
            // Blocked every time, so there is nothing to measure.
            if place.blocked == place.connections {
                canvas.text("\(place.blocked) blocked", ends[2], y, Palette.red, align: .right)
            } else {
                canvas.text("\(place.connections)", ends[2], y, Palette.secondary, align: .right)
                canvas.text(rate < 1 ? "–" : Format.rate(rate), ends[1], y, rate < 1 ? Palette.tertiary : tone, align: .right)
                canvas.text(Format.bytes(place.usage[direction]), ends[0], y, Palette.primary, align: .right)
            }
            y += Self.rowHeight
        }

        y = top + 49
        let second = Rect(x: first.right + gap, y: top, w: area.right - first.right - gap, h: 0)
        let stops = [8, 94, 180].map { second.right - Float($0) }
        table("Processes", "\(p.pids.count)", second, [("Total", stops[0]), ("Now", stops[1]), ("Open", stops[2])])
        var running: [Int32: (count: Int, rate: Usage)] = [:]
        for c in open {
            running[c.flow.pid, default: (0, Usage())].count += 1
            running[c.flow.pid]!.rate += Usage(down: c.stats.rateIn, up: c.stats.rateOut)
        }
        for (pid, usage) in p.pids.sorted(by: { ($1.value[direction], $0.key) < ($0.value[direction], $1.key) })
            .prefix(max(Int((area.bottom - y) / Self.rowHeight), 0)) {
            let rate = running[pid]?.rate[direction] ?? 0
            canvas.text("pid \(pid)", second.x + 8, y, Palette.primary)
            canvas.text("\(running[pid]?.count ?? 0)", stops[2], y, Palette.secondary, align: .right)
            canvas.text(rate < 1 ? "–" : Format.rate(rate), stops[1], y, rate < 1 ? Palette.tertiary : tone, align: .right)
            canvas.text(Format.bytes(usage[direction]), stops[0], y, Palette.primary, align: .right)
            y += Self.rowHeight
        }
    }

    // MARK: - 4 Graphs

    // MARK: - 5 Health

    private func drawHealth(_ area: Rect) {
        heading("Health", area.x, area.y)
        var x = area.right
        for (seconds, title) in zip(ConnectionTracker.windows, ["1 min", "5 min", "1 hour"]).reversed() {
            x = toggle(title, seconds == window, right: x, area.y, .window(seconds)) - 6
        }
        // Problems first; the sort is stable, so equals keep their order.
        let list = findings(window: window).enumerated().sorted {
            ($1.element.severity.rawValue, $0.offset) < ($0.element.severity.rawValue, $1.offset)
        }.map(\.element)
        // One line each, so that a long list can be scrolled.
        enum Line { case title(Finding), evidence(Finding, Finding.Evidence), more(Finding), space }
        var lines: [Line] = []
        for finding in list {
            lines.append(.title(finding))
            rows.append(.finding(finding.title))
            let all = unfolded.contains(finding.title)
            for item in all ? finding.evidence[...] : finding.evidence.prefix(5) {
                lines.append(.evidence(finding, item))
                rows.append(.evidence(item))
            }
            if finding.evidence.count > 5 { lines.append(.more(finding)) }
            lines.append(.space)
        }
        let height: Float = 22, top = area.y + 34
        let selected = lines.firstIndex {
            switch $0 {
            case .title(let found): evidence == nil && found.title == finding
            case .evidence(_, let item): item == evidence
            default: false
            }
        }
        let range = visibleRange(Int((area.bottom - top) / height), selected: selected, count: lines.count)
        for index in range {
            let row = Rect(x: area.x, y: top + Float(index - range.lowerBound) * height, w: area.w - 10, h: height), y = row.y + 3
            switch lines[index] {
            case .title(let finding):
                drawRowBackground(Rect(x: row.x - 6, y: row.y, w: row.w + 6, h: row.h), selected: index == selected)
                hits.append((row, .finding(finding.title)))
                canvas.text(finding.title, area.x, y, Palette.primary, .strong)
                canvas.text(finding.verdict, area.x + 150, y, color(finding.severity))
                canvas.text(finding.summary, area.x + 250, y, Palette.secondary)
                canvas.text(finding.window, row.right, y, Palette.tertiary, align: .right)
            case .evidence(let finding, let item):
                drawRowBackground(Rect(x: row.x - 6, y: row.y, w: row.w + 6, h: row.h), selected: index == selected)
                hits.append((row, .evidence(item)))
                canvas.text(canvas.fit(item.app, 130), area.x, y, Palette.secondary)
                canvas.text(canvas.fit(item.subject, 400, keepEnd: true), area.x + 150, y, Palette.primary)
                canvas.text(item.detail, area.x + 570, y, color(finding.severity))
            case .more(let finding):
                let text = unfolded.contains(finding.title) ? "Show fewer" : "Show \(finding.evidence.count - 5) more"
                let r = Rect(x: area.x + 144, y: row.y, w: canvas.width(text) + 12, h: height)
                canvas.text(text, area.x + 150, y, isPointed(r) ? Palette.primary : Palette.tertiary)
                hits.append((r, .unfold(finding.title)))
            case .space: divider(area.x, row.y + 10, row.w)
            }
        }
        drawScrollbar(Rect(x: area.x, y: top, w: area.w, h: area.bottom - top), top, count: lines.count, range)
        if !seesPackets, let last = range.last, range.count == lines.count {
            let y = top + Float(last - range.lowerBound + 1) * height + 16
            guard y + 80 < area.bottom else { return }
            canvas.text("Resets, DNS, passwords, old encryption and more can only be seen by reading packets.", area.x, y, Palette.secondary)
            drawOffer(area.x, y + 28, area.w)
        }
    }

    // MARK: - On top of everything

    func panel(_ w: Float, _ h: Float) -> Rect {
        hits.removeAll(keepingCapacity: true)   // Nothing behind the panel can be clicked
        hits.append((Rect(x: 0, y: 0, w: size.x, h: size.y), .dismiss))
        canvas.fill(Rect(x: 0, y: 0, w: size.x, h: size.y), .zero, alpha: 0.5)
        let r = Rect(x: ((size.x - w) / 2).rounded(), y: ((size.y - h) / 2).rounded(), w: w, h: h)
        canvas.fill(r, Palette.raised, radius: 10)
        canvas.stroke(r, Palette.primary, alpha: 0.14, radius: 10)
        return r
    }

    private func drawChoices(_ app: String, _ host: String?, _ choices: [RuleChoice]) {
        let r = panel(520, 108 + Float(choices.count) * 42)
        let end = canvas.text(app, r.x + 20, r.y + 18, Palette.primary, .title)
        canvas.text(canvas.fit(host ?? "all connections", r.right - end - 32, keepEnd: true), end + 12, r.y + 25, Palette.secondary)
        for (i, choice) in choices.enumerated() {
            let row = Rect(x: r.x + 12, y: r.y + 58 + Float(i) * 42, w: r.w - 24, h: 36)
            canvas.fill(row, Palette.primary, alpha: isPointed(row) ? 0.13 : 0.06, radius: 6)
            canvas.text("\(i + 1)", row.x + 12, row.y + 10, Palette.tertiary)
            canvas.text(choice.title, row.x + 32, row.y + 10, choice.blocks ? Palette.red : Palette.primary)
            canvas.text(canvas.fit(choice.detail, row.w - 180), row.x + 168, row.y + 10, Palette.secondary)
            hits.append((row, .choice(i)))
        }
        let cancel = Rect(x: r.right - 12 - buttonWidth("Cancel"), y: r.bottom - 38, w: 0, h: 0)
        _ = button("Cancel", cancel.x, cancel.y, .dismiss)
    }

    private func drawRoute(_ route: Route) {
        let most = Int((size.y - 190) / 20), hops = route.hops.prefix(most)
        let r = panel(820, 170 + Float(max(hops.count, 8)) * 20)
        let end = canvas.text("Route", r.x + 20, r.y + 18, Palette.primary, .title)
        canvas.text(canvas.fit(route.host.isEmpty ? route.ip : "\(route.host), \(route.ip)", r.right - end - 120, keepEnd: true), end + 12, r.y + 25, Palette.secondary)
        if !route.isDone { canvas.text("Asking…", r.right - 20, r.y + 25, Palette.tertiary, align: .right) }
        let top = r.y + 60, x: [Float] = [r.x + 44, r.x + 60, r.x + 320, r.x + 620], right = r.right - 20
        for (title, x) in zip(["Address", knowsOwners ? "Owner" : "", knowsCountries ? "Country" : ""], x.dropFirst()) { canvas.text(title, x, top, Palette.tertiary) }
        canvas.text("Latency", right, top, Palette.tertiary, align: .right)
        divider(r.x + 20, top + 20, r.w - 40)
        for (i, hop) in hops.enumerated() {
            let y = top + 27 + Float(i) * 20
            canvas.text("\(hop.number)", x[0], y, Palette.tertiary, align: .right)
            guard let address = hop.address else {
                canvas.text(route.isDone ? "No answer" : "…", x[1], y, Palette.tertiary)
                continue
            }
            let place = hop.place, isNear = place.owner.isEmpty && Flow.isNearby(address)
            canvas.text(canvas.fit(address, 250), x[1], y, hop.isTarget ? Palette.green : Palette.primary)
            canvas.text(canvas.fit(isNear ? "On the local network or inside the provider" : place.owner, 290), x[2], y, isNear ? Palette.tertiary : Palette.secondary)
            if !place.country.isEmpty { canvas.text(canvas.fit(countryName(place.country), 110), x[3], y, Palette.secondary) }
            canvas.text(Format.milliseconds(hop.milliseconds), right, y, Palette.secondary, align: .right)
        }
        let arrived = route.hops.last?.isTarget == true
        let note = route.problem ?? (!route.isDone ? "Mother sends a few small packets, and each router on the way says where it is."
            : arrived ? "The way back can be another. A router that answers late is usually only busy." : "It did not answer. Many servers and routers never do, so this does not have to be a problem.")
        canvas.text(canvas.fit(note, r.w - 220), r.x + 20, r.bottom - 32, route.problem == nil ? Palette.tertiary : Palette.amber)
        let close = r.right - 12 - buttonWidth("Close")
        if route.isDone, !hops.isEmpty { _ = button("Copy", close - 8 - buttonWidth("Copy"), r.bottom - 38, .copyRoute) }
        _ = button("Close", close, r.bottom - 38, .dismiss)
    }

    private func drawHelp() {
        let keys: [(String, String)] = [
            ("1–0, tab", "Switch view"), ("↑ ↓", "Select"), ("enter", "Open what is selected"), ("esc", "Go back, clear the filter"),
            ("b", "Block, or change the rule"), ("y, shift y", "Allow a waiting connection once / always"), ("n, shift n", "Block a waiting connection once / always"),
            ("e", "Explain what is selected in plain words"), ("f", "Tell me when an app or a site is used, or uses a lot"), ("c", "Copy what is selected"), ("a, shift a", "Group, or group by kind, domain, owner or country;  space or ← → opens"), ("t", "Show ended connections too"),
            ("d", "In Activity, switch between down and up"),
            ("/", "Filter, for example  process:safari port:443 !country:us  host:/^api/"), ("s, r", "Next sort column / reverse"), ("p", "Pause the display"), ("z", "Privacy mode, with made-up names"),
            ("i", "Names or addresses"), ("w", "In Graphs, Health and Privacy, how far back to look"), ("x", "Clear the statistics"),
            ("v", "Trace the route to the server"),
            (":", "Type a command, such as  block facebook.com  or  theme matrix"),
        ]
        let r = panel(max(keys.map { canvas.width($0.1) }.max() ?? 0, 380) + 130, 76 + Float(keys.count) * 22)
        canvas.text("Shortcuts", r.x + 20, r.y + 18, Palette.primary, .title)
        for (i, key) in keys.enumerated() {
            let y = r.y + 58 + Float(i) * 22
            canvas.text(key.0, r.x + 20, y, Palette.primary)
            canvas.text(key.1, r.x + 110, y, Palette.secondary)
        }
    }
}
