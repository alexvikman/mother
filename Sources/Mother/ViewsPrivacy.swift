import MotherCapture
import MotherCore
import simd

/// Which apps tell others how they are used, and who gets to know.
extension Monitor {
    private func company(_ place: String) -> String {
        guard let name = ServiceBook.standard.find(host: place)?.name, !name.isEmpty else { return place }
        return name
    }

    func drawPrivacy(_ area: Rect) {
        let all = measuredApps()
        rows = all.map { .measured($0.app) }
        if selectedRow == nil { measured = all.first?.app }
        heading("Privacy", area.x, area.y, note: "Telemetry, analytics and advertising, going by the names of where it goes")
        var left = area.right
        for days in Self.privacyPeriods.reversed() { left = toggle(days == 1 ? "1 day" : "\(days) days", days == privacyDays, right: left, area.y, .period(days)) - 4 }
        guard useLog?.isEmpty == false else { canvas.text(whyNoPast, area.x, area.y + 34, Palette.secondary); return }
        guard !all.isEmpty else {
            canvas.text("Mother has seen nothing of the kind.", area.x, area.y + 34, Palette.secondary)
            if !seesPackets { canvas.text("It can only tell when the names of sites are known. Turn on names in Settings.", area.x, area.y + 54, Palette.tertiary) }
            return
        }
        let companies = Set(all.flatMap { $0.receivers.map { company($0.place) } }).count, opened = all.reduce(0) { $0 + $1.opened }, sent = all.reduce(0) { $0 + $1.used.up }
        canvas.text("\(all.count) \(all.count == 1 ? "app" : "apps") told \(companies) \(companies == 1 ? "company" : "companies") how \(all.count == 1 ? "it is" : "they are") used, in \(Int(opened)) connections and with \(Format.bytes(sent)) sent.\(seesPackets ? "" : " Names are not shown now, so there may be more.")",
                    area.x, area.y + 26, Palette.secondary)
        let list = Rect(x: area.x, y: area.y + 56, w: area.w, h: min(Float(all.count) * Self.rowHeight + 34, (area.h - 56) * 0.55))
        drawList(list, [.init(title: "App", width: 190), .init(title: "Tells"), .init(title: "Connections", width: 90, right: true), .init(title: "Change", width: 80, right: true), .init(title: "Sent", width: 80, right: true), .init(title: "Of all it sends", width: 100, right: true)],
                 count: all.count, selected: selectedRow, hit: { .measured(all[$0].app) }) { i in
            let item = all[i]
            var names: [String] = []
            for receiver in item.receivers { let name = company(receiver.place); if !names.contains(name) { names.append(name) } }
            return [(item.app, Palette.primary), (names.prefix(6).joined(separator: ", "), Palette.secondary), ("\(Int(item.opened))", Palette.primary), change(item), (Format.bytes(item.used.up), Palette.blue),
                    (item.sent > 0 ? share(item.used.up / item.sent) : "–", Palette.secondary)]
        }
        guard let item = all.first(where: { $0.app == measured }) else { return }
        let r = Rect(x: area.x, y: list.bottom + 16, w: area.w, h: area.bottom - list.bottom - 16)
        divider(r.x, r.y - 8, r.w)
        heading(item.app, r.x, r.y + 8, note: "\(item.receivers.count) \(item.receivers.count == 1 ? "site" : "sites")")
        _ = button("Make a Rule…", r.right - buttonWidth("Make a Rule…"), r.y + 4, .newRule)
        drawList(Rect(x: r.x, y: r.y + 38, w: r.w, h: r.h - 38), [.init(title: "Site"), .init(title: "Who", width: 240), .init(title: "What for", width: 110), .init(title: "Connections", width: 90, right: true), .init(title: "Sent", width: 80, right: true), .init(title: "Received", width: 80, right: true)],
                 count: item.receivers.count, isMain: false, hit: { .copy(item.receivers[$0].place) }) { i in
            let to = item.receivers[i], name = company(to.place)
            return [(to.place, Palette.primary), (name == to.place ? "–" : name, Palette.secondary), (to.kind, Palette.secondary), ("\(Int(to.opened))", Palette.primary), (Format.bytes(to.used.up), Palette.blue), (Format.bytes(to.used.down), Palette.green)]
        }
    }

    private func share(_ part: Double) -> String { part < 0.01 ? "under 1%" : "\(Int((min(part, 1) * 100).rounded()))%" }

    /// Compared with as many days before that.
    private func change(_ item: Measuring) -> Cell {
        guard let before = item.before else { return ("–", Palette.tertiary) }
        guard before >= 1 else { return ("New", Palette.amber) }
        let part = item.opened / before - 1
        return abs(part) < 0.1 ? ("Same", Palette.tertiary) : ("\(part > 0 ? "+" : "−")\(Int((abs(part) * 100).rounded()))%", part > 0.5 ? Palette.amber : Palette.secondary)
    }
}
