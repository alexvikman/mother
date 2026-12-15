import MotherCore
import simd

/// What happened while the user was away.
extension Monitor {
    private static func period(_ r: Absence.Report) -> String { "\(clock(r.from)) – \(clock(r.to))" }

    func drawAway(_ report: Absence.Report) {
        let r = Rect(x: Self.margin, y: Self.headerHeight + 4, w: size.x - 2 * Self.margin, h: Self.holdHeight - 8)
        let isSerious = report.alerts.contains { [.changed, .settings, .harmful, .unusual, .crowded, .packets, .protection, .threat].contains($0.kind) }
        canvas.fill(r, Palette.raised, radius: 8)
        if isSerious { canvas.stroke(r, Palette.amber, alpha: 0.45, radius: 8) }
        let start = r.right - 12 - buttonWidth("Show") - 8 - buttonWidth("Dismiss")
        _ = button("Dismiss", button("Show", start, r.y + 11, .showAbsence), r.y + 11, .dismissAbsence, Palette.secondary)
        let y = r.y + 16
        var x = canvas.text("While you were away", r.x + 16, y, Palette.primary, .strong) + 10
        x = canvas.text(Self.period(report), x, y, Palette.tertiary) + 18
        x = canvas.text("↓ \(Format.bytes(report.used.down))", x, y, Palette.green) + 10
        x = canvas.text("↑ \(Format.bytes(report.used.up))", x, y, Palette.blue) + 18
        if !report.alerts.isEmpty { x = canvas.text("\(report.alerts.count) new", x, y, isSerious ? Palette.amber : Palette.primary) + 18 }
        let most = report.apps.prefix(3).map(\.name).joined(separator: ", ")
        if !most.isEmpty, start - 20 - x > 60 { canvas.text(canvas.fit("Most by \(most)", start - 20 - x), x, y, Palette.secondary) }
    }

    func drawAbsence(_ report: Absence.Report) {
        let room = Int((size.y - 240) / Self.rowHeight), alerts = report.alerts.suffix(min(8, room / 3)).reversed(), apps = report.apps.prefix(max(min(15, room - alerts.count), 1))
        let r = panel(820, 150 + Float(apps.count) * Self.rowHeight + (alerts.isEmpty ? 0 : 40 + Float(alerts.count) * Self.rowHeight))
        let end = canvas.text("While you were away", r.x + 20, r.y + 18, Palette.primary, .title)
        canvas.text(Self.period(report), end + 12, r.y + 25, Palette.secondary)
        var y = r.y + 60
        if !alerts.isEmpty {
            heading("New", r.x + 20, y)
            y += 24
            for alert in alerts {
                let row = Rect(x: r.x + 12, y: y - 2, w: r.w - 24, h: Self.rowHeight)
                drawRowBackground(row, selected: false)
                hits.append((row, .alert(alert)))
                canvas.text(Self.clock(alert.date), r.x + 20, y, Palette.tertiary)
                canvas.text(canvas.fit(alert.title, r.w - 130), r.x + 110, y, [.changed, .settings, .harmful, .unusual, .crowded, .packets, .protection, .threat].contains(alert.kind) ? Palette.amber : Palette.primary)
                y += Self.rowHeight
            }
            y += 16
        }
        drawList(Rect(x: r.x + 12, y: y, w: r.w - 24, h: r.bottom - 48 - y), [.init(title: "App", width: 180), .init(title: "Mostly with"), .init(title: "Down", width: 80, right: true), .init(title: "Up", width: 80, right: true)],
                 count: apps.count, isMain: false, hit: { .filterProcess(apps[$0].name) }) { i in
            [(apps[i].name, Palette.primary), (apps[i].places.joined(separator: ", "), Palette.secondary), (Format.bytes(apps[i].used.down), Palette.green), (Format.bytes(apps[i].used.up), Palette.blue)]
        }
        if report.apps.count > apps.count { canvas.text("and \(report.apps.count - apps.count) more apps", r.x + 20, r.bottom - 33, Palette.tertiary) }
        _ = button("Close", r.right - 12 - buttonWidth("Close"), r.bottom - 38, .dismiss)
    }
}
