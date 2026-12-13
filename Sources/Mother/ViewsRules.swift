import MotherCore
import simd

/// The user's own rules, and what they would have done so far.
extension Monitor {
    private func today(_ item: Watched) -> String {
        guard item.isOn else { return "–" }
        let day = Self.day(tracker.date), used = watchlist.used(item, day: day, date: tracker.date)
        switch item.event {
        case .contact: return "\(watchlist.hits(item, day: day))"
        case .connections: return "\(Int(used)) of \(Int(item.limit))"
        default: return "\(Format.bytes(used)) of \(Watched.size(item.limit))"
        }
    }

    private func past(_ item: Watched) -> String {
        guard let trial = trials[item.id], trial.item.isSame(as: item) else { return "…" }
        return item.action == .block ? "\(trial.matched) of \(trial.total)" : trial.times.count == 1 ? "Once" : trial.times.isEmpty ? "Never" : "\(trial.times.count) times"
    }

    func drawRules(_ area: Rect) {
        guard !hidesNames else {
            heading("Rules", area.x, area.y)
            canvas.text("Not shown in privacy mode. They work as usual.", area.x, area.y + 34, Palette.secondary)
            return
        }
        let mine = watchlist.all, simulated = rules.all
        rows = ruleRows
        if selectedRow == nil { own = mine.first?.id; rule = own == nil ? simulated.first?.target : nil }
        heading("Rules", area.x, area.y, note: mine.isEmpty ? "" : "\(mine.count)")
        _ = button("New Rule…", area.right - buttonWidth("New Rule…"), area.y - 6, .newRule)
        guard !rows.isEmpty else {
            canvas.text("Have Mother tell you when something happens, such as when an app contacts a certain country or sends more than usual.", area.x, area.y + 34, Palette.secondary)
            canvas.text("Press n to make a rule, or f on a connection, an app or a site.", area.x, area.y + 54, Palette.tertiary)
            return
        }
        let listed = Float(rows.count) * Self.rowHeight + 34, list = Rect(x: area.x, y: area.y + 30, w: area.w, h: own == nil ? area.h - 30 : min(listed, area.h * 0.45))
        drawList(list, [.init(title: "", width: 14), .init(title: "Does", width: 60), .init(title: "Name", width: 220), .init(title: "When"), .init(title: "Today", width: 150, right: true), .init(title: "So far", width: 130, right: true)],
                 count: rows.count, selected: selectedRow, hit: { i in if case .own(let id) = rows[i] { .own(id) } else if case .rule(let target) = rows[i] { .rule(target) } else { nil } }) { i in
            guard case .own(let id) = rows[i], let item = mine.first(where: { $0.id == id }) else {
                let item = simulated[i - mine.count]
                let place = item.target.host.map { RuleStore.isAddress($0) ? $0 : "\($0) and everything under it" } ?? "everything"
                return [("●", item.action == .block ? Palette.red : Palette.green), (item.action == .block ? "Block" : "Allow", Palette.primary), (item.target.app == nil ? "All apps" : name(of: item.target), Palette.primary),
                        ("It connects to \(place), in the simulated traffic", Palette.secondary), ("", Palette.primary), ("", Palette.primary)]
            }
            let color = item.isOn ? Palette.primary : Palette.tertiary
            return [("●", !item.isOn ? Palette.line : item.action == .block ? Palette.red : Palette.green), (item.action == .block ? "Block" : "Tell me", color), (item.name, color),
                    (watchlist.issue(item) ?? item.condition, watchlist.issue(item) != nil ? Palette.amber : item.isOn ? Palette.secondary : Palette.tertiary), (today(item), color), (past(item), color)]
        }
        if let item = ownRule { drawRule(item, Rect(x: area.x, y: list.bottom + 16, w: area.w, h: area.bottom - list.bottom - 16)) }
    }

    private func drawRule(_ item: Watched, _ r: Rect) {
        divider(r.x, r.y - 8, r.w)
        var left = r.right
        for (label, hit) in [("Delete", Hit.deleteRule), (item.isOn ? "Turn Off" : "Turn On", .switchRule), ("Change…", .editRule)] {
            left -= buttonWidth(label)
            _ = button(label, left, r.y + 4, hit, label == "Delete" ? Palette.secondary : Palette.primary)
            left -= 8
        }
        heading(item.name, r.x, r.y + 8, note: item.isOn ? "" : "off")
        var y = r.y + 34
        for line in canvas.wrap("\(item.action == .block ? "Block" : "Tell me") when \(item.condition).", min(r.w, 900)).prefix(4) { canvas.text(line, r.x, y, Palette.primary); y += 19 }
        if item.action == .block { canvas.text("Mother cannot block real traffic yet. Until then it shows what the rule would have stopped.", r.x, y, Palette.amber); y += 19 }
        y += 8
        guard let trial = trials[item.id], trial.item.isSame(as: item) else { canvas.text("Going through what is saved…", r.x, y, Palette.tertiary); return }
        let since = trial.total > 0 ? "Since \(Self.clock(trial.since)): " : ""
        canvas.text(canvas.fit(since + trial.summary, r.w), r.x, y, Palette.secondary)
        y += 19
        if let note = trial.note { canvas.text(note, r.x, y, Palette.tertiary); y += 19 }
        y += 10
        let apps = trial.apps
        guard !apps.isEmpty, r.bottom - y > 60 else { return }
        drawList(Rect(x: r.x, y: y, w: r.w, h: r.bottom - y), [.init(title: "App", width: 220), .init(title: "Connections", width: 130, right: true), .init(title: "Mostly with"), .init(title: "Down", width: 90, right: true), .init(title: "Up", width: 90, right: true), .init(title: "Last", width: 110, right: true)],
                 count: apps.count, isMain: false, hit: { .filterProcess(apps[$0].name) }) { i in
            let app = apps[i], places = app.places.sorted { ($1.value, $0.key) < ($0.value, $1.key) }.prefix(3).map(\.key).joined(separator: ", ")
            return [(app.name, Palette.primary), ("\(app.matched) of \(app.total)", app.matched == app.total && item.action == .block ? Palette.amber : Palette.primary), (places, Palette.secondary), (Format.bytes(app.used.down), Palette.green),
                    (Format.bytes(app.used.up), Palette.blue), (Self.clock(app.last), Palette.tertiary)]
        }
    }
}

extension RuleTrial {
    /// Why it may have found less than there was.
    var note: String? {
        guard needsNames, total > 0, nameless * 10 > total else { return nil }
        return "The name is not known for \(nameless * 100 / total)% of the connections, so there may be more."
    }
}
