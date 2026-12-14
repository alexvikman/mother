import Foundation
import MotherCore
import simd

/// How far back Graphs looks. They all look and work the same, and only differ in how long each bar is.
struct Span {
    let title: String
    /// Seconds in each step of the log it comes from, and how many steps there are. Nil when each bar is a day.
    let step: Int, count: Int?
    /// What a bar is, and all of it.
    let unit: String, whole: String
    /// Seconds between the times that are written below.
    let mark: Int

    static let all = [
        Span(title: "1 min", step: 1, count: 60, unit: "a second", whole: "Last minute", mark: 15),
        Span(title: "10 min", step: 10, count: 60, unit: "10 seconds", whole: "Last 10 minutes", mark: 120),
        Span(title: "1 hour", step: 60, count: 60, unit: "a minute", whole: "Last hour", mark: 600),
        Span(title: "1 day", step: 3600, count: 24, unit: "an hour", whole: "Last 24 hours", mark: 3 * 3600),
        Span(title: "7 days", step: 3600, count: 7 * 24, unit: "an hour", whole: "Last 7 days", mark: 24 * 3600),
        Span(title: "30 days", step: 3600, count: nil, unit: "a day", whole: "Last 30 days", mark: 5 * 24 * 3600),
    ]
    /// Which of the logs of what happened recently it comes from. The others come from the history.
    var recent: Int? { Recent.steps.firstIndex(of: step) }
}

/// What Graphs shows.
struct Graphed {
    /// The stretches of time that each have a bar, in steps since 1970.
    var stretches: [Range<Int>] = []
    var picture = UseLog.Picture()
    /// What it was made for, so that it is only made again when something has changed.
    var version = -1, span = 0, chosen: Range<Int>?, focus: UseLog.Focus?, last = 0
}

extension Monitor {
    private static let when = Date.FormatStyle(locale: Locale(identifier: "en_GB"))
    private static let hourAndMinute = when.hour(.twoDigits(amPM: .omitted)).minute(.twoDigits)
    private static func date(_ step: Int, _ span: Span) -> Date { Date(timeIntervalSince1970: Double(step * span.step)) }

    /// Such as 14:05:10–14:05:20, or Sat 13 Dec, 02:00–05:00.
    static func describe(_ steps: Range<Int>, _ span: Span) -> String {
        let from = date(steps.lowerBound, span), to = date(steps.upperBound, span), calendar = Calendar.current
        if span.recent != nil {
            let time = span.step < 60 ? hourAndMinute.second(.twoDigits) : hourAndMinute
            return span.step != 10 && steps.count == 1 ? from.formatted(time) : "\(from.formatted(time))–\(to.formatted(time))"
        }
        let day = when.weekday(.abbreviated).day().month(.abbreviated)
        // Time zones that are half an hour off get days that start at half past.
        if steps.count >= 23, calendar.startOfDay(for: to.addingTimeInterval(1800)).timeIntervalSince(to).magnitude <= 1800 {
            let last = to.addingTimeInterval(-3600)
            return calendar.isDate(from.addingTimeInterval(1800), inSameDayAs: last) ? last.formatted(day) : "\(from.addingTimeInterval(1800).formatted(day)) – \(last.formatted(day))"
        }
        let isSameDay = calendar.isDate(from, inSameDayAs: to.addingTimeInterval(-1))
        return "\(from.formatted(day)), \(from.formatted(hourAndMinute))–\(isSameDay ? "" : to.formatted(day) + ", ")\(to.formatted(hourAndMinute))"
    }

    func drawGraphs(_ area: Rect) {
        let graphed = lookBack(), picture = graphed.picture, pointedBar = pointer.flatMap { bar(at: $0) }
        var left = area.right
        for (i, span) in Span.all.enumerated().reversed() { left = toggle(span.title, i == timeline, right: left, area.y, .timeline(i)) - 6 }
        // What the numbers are about: what is pointed at, or what is chosen, or everything.
        let shown = pointedBar.map { picture.bars[$0] } ?? picture.total
        var note = span.whole
        if let steps = pointedBar.map({ graphed.stretches[$0] }) ?? chosenSteps { note = Self.describe(steps, span) }
        else if span.recent != nil, let first = graphed.stretches.first, tracker.since > Double(first.lowerBound * span.step) { note += ", since \(Self.clock(tracker.since))" }
        heading(focus?.name ?? "Traffic", area.x, area.y, note: canvas.fit(note, max(left - area.x - 200, 100)))

        let side = min(area.w * 0.32, 460), gap: Float = 40
        // The same whatever the numbers are, so that the bars stay where they are.
        let axis = (canvas.width("500 MB") + 12).rounded(.up)
        let chart = Rect(x: area.x + axis, y: area.y + 48, w: area.w - side - gap - axis, h: (area.h * 0.52 - 64).rounded()), middle = (chart.y + chart.h * 0.64).rounded()
        barAreas.removeAll(keepingCapacity: true)
        let upper = Rect(x: chart.x, y: chart.y, w: chart.w, h: middle - chart.y), lower = Rect(x: chart.x, y: middle, w: chart.w, h: chart.bottom - middle)
        barAreas.append(chart)
        drawBars(upper, axis, graphed, pointedBar, "Down \(Format.bytes(shown.used.down))", Palette.green, value: \.used.down, unit: " in \(span.unit)", most: Format.bytes)
        drawBars(lower, axis, graphed, pointedBar, "Up \(Format.bytes(shown.used.up))", Palette.blue, hanging: true, value: \.used.up, unit: " in \(span.unit)", most: Format.bytes)
        canvas.text("0", chart.x - 8, middle - 8, Palette.tertiary, align: .right)
        drawTimes(graphed.stretches, chart)

        let between: Float = 26, each = ((chart.h - 3 * between) / 4).rounded(.down)
        // There is no room for numbers beside the lowest ones.
        let edge = each < 45 ? 0 : axis
        func small(_ i: Int, _ label: String, _ color: SIMD3<Float>, _ value: KeyPath<Measure, Double>, _ format: @escaping (Double) -> String) {
            let r = Rect(x: chart.right + gap + edge, y: i == 3 ? chart.bottom - each : chart.y + Float(i) * (each + between), w: side - edge, h: each)
            barAreas.append(r)
            drawBars(r, edge, graphed, pointedBar, label, color, value: value, most: format)
        }
        func number(_ value: Double) -> String { "\(Int(value))" }
        small(0, "Opened \(number(shown.opened))", Palette.primary, \.opened, number)
        small(1, "Closed \(number(shown.closed))", Palette.secondary, \.closed, number)
        small(2, "Mean latency \(Format.milliseconds(shown.meanLatency))", Palette.primary, \.graphedLatency) { Format.milliseconds($0) }
        small(3, "Sent again \(Format.bytes(shown.resent))", shown.resent > 0 ? Palette.amber : Palette.secondary, \.resent, Format.bytes)

        let y = chart.bottom + 62
        if span.recent == nil, useLog?.isEmpty != false {
            canvas.text(whyNoPast, area.x, y, Palette.secondary)
            return
        }
        let w = (area.w - 2 * gap) / 3
        for (i, title) in ["Apps", "Kinds", "Destinations"].enumerated() {
            drawShares(title, picture.shares[i], UseLog.Part(rawValue: i)!, Rect(x: area.x + Float(i) * (w + gap), y: y, w: w, h: area.bottom - y))
        }
    }

    private func drawBars(_ r: Rect, _ axis: Float, _ graphed: Graphed, _ pointedBar: Int?, _ label: String, _ color: SIMD3<Float>, hanging: Bool = false, value: KeyPath<Measure, Double>, unit: String = "", most: (Double) -> String) {
        let bars = graphed.picture.bars, peak = bars.reduce(0) { max($0, $1[keyPath: value]) }, y = hanging ? r.bottom + 6 : r.y - 20
        let end = canvas.text(label, r.x - axis, y, color), text = "Most \(most(peak))\(unit)"
        if peak > 0, r.right - canvas.width(text) > end + 12 { canvas.text(text, r.right, y, Palette.tertiary, align: .right) }
        divider(r.x, r.y, r.w)
        divider(r.x, r.bottom, r.w)
        for mark in Scale.marks(to: peak, share: Double(max(28 / r.h, 0.2))) {
            let h = Float(mark / peak) * (r.h - 2), at = (hanging ? r.y + 1 + h : r.bottom - h).rounded()
            // The highest is told above, or below for what hangs.
            guard r.h - h >= 10 else { continue }
            canvas.fill(Rect(x: r.x, y: at, w: r.w, h: 1), Palette.line, alpha: 0.6)
            if axis > 0 { canvas.text(most(mark).replacingOccurrences(of: ".0 ", with: " "), r.x - 8, at - 8, Palette.tertiary, align: .right) }
        }
        let slot = r.w / Float(max(bars.count, 1)), gap: Float = slot > 8 ? 2 : slot > 3 ? 1 : 0
        for i in bars.indices {
            let x = (r.x + Float(i) * slot).rounded(), right = (r.x + Float(i + 1) * slot).rounded(), whole = Rect(x: x, y: r.y, w: right - x, h: r.h)
            let isChosen = chosenSteps.map { $0.overlaps(graphed.stretches[i]) } ?? true
            if isChosen && chosenSteps != nil { canvas.fill(whole, Palette.primary, alpha: 0.07) }
            if i == pointedBar { canvas.fill(whole, Palette.primary, alpha: 0.08) }
            let this = bars[i][keyPath: value]
            if this > 0 {
                let h = max(Float(this / peak) * (r.h - 2), 1)
                canvas.fill(Rect(x: x, y: hanging ? r.y + 1 : r.bottom - h, w: right - x - gap, h: h), color, alpha: isChosen ? 0.75 : 0.28)
            }
            hits.append((whole, .bar(i)))
        }
    }

    private func drawTimes(_ stretches: [Range<Int>], _ chart: Rect) {
        let y = chart.bottom + 28, calendar = Calendar.current, slot = chart.w / Float(max(stretches.count, 1)), hasDays = span.count == nil
        var last = -Float.infinity
        for (i, stretch) in stretches.enumerated() {
            let date = Self.date(stretch.lowerBound, span), text: String
            if hasDays {
                guard (stretches.count - 1 - i) % (span.mark / 86_400) == 0 else { continue }
                text = date.addingTimeInterval(1800).formatted(Self.when.day().month(.abbreviated))
            } else if span.recent == nil {
                let hour = calendar.component(.hour, from: date)
                guard hour % (span.mark / 3600) == 0 else { continue }
                text = hour == 0 ? date.formatted(span.mark < 86_400 ? Self.when.weekday(.abbreviated).day() : Self.when.weekday(.abbreviated).day().month(.abbreviated)) : date.formatted(Self.hourAndMinute)
            } else {
                guard stretch.lowerBound * span.step % span.mark == 0 else { continue }
                text = date.formatted(span.mark < 60 ? Self.hourAndMinute.second(.twoDigits) : Self.hourAndMinute)
            }
            let x = chart.x + Float(i) * slot, w = canvas.width(text)
            // A date belongs to the whole bar, a time to where it starts.
            let start = min(hasDays ? x + (slot - w) / 2 : x, chart.right - w)
            guard start > last + 10 else { continue }
            canvas.fill(Rect(x: x.rounded(), y: chart.bottom, w: 1, h: 4), Palette.line)
            last = canvas.text(text, max(start, chart.x), y, Palette.tertiary)
        }
    }

    private func drawShares(_ title: String, _ shares: [UseLog.Share], _ part: UseLog.Part, _ r: Rect) {
        heading(title, r.x, r.y, note: "\(shares.count)")
        canvas.text("Down", r.right - 80, r.y, Palette.tertiary, align: .right)
        canvas.text("Up", r.right - 4, r.y, Palette.tertiary, align: .right)
        divider(r.x, r.y + 20, r.w)
        let most = max(shares.first?.used.sum ?? 1, 1), fits = max(Int((r.h - 25) / Self.rowHeight), 0), hasBars = r.w > 320, name = r.w - 160 - (hasBars ? 70 : 12)
        // The one in focus is there even if others have used more.
        var list = Array(shares.prefix(fits))
        if let focus, focus.part == part, fits > 0, !list.contains(where: { $0.name == focus.name }), let item = shares.first(where: { $0.name == focus.name }) { list = list.dropLast(list.count == fits ? 1 : 0) + [item] }
        for (i, item) in list.enumerated() {
            let row = Rect(x: r.x, y: r.y + 25 + Float(i) * Self.rowHeight, w: r.w, h: Self.rowHeight), this = UseLog.Focus(part, item.name)
            drawRowBackground(row, selected: this == focus)
            canvas.text(canvas.fit(item.name, name), row.x + 6, row.y + 2, Palette.primary)
            if hasBars { canvas.bar(item.used.sum / most, Rect(x: r.x + name + 14, y: row.y + 8, w: 50, h: 4), Palette.secondary) }
            for (value, right, color) in [(item.used.down, r.right - 80, Palette.green), (item.used.up, r.right - 4, Palette.blue)] {
                canvas.text(value < 1 ? "–" : Format.bytes(value), right, row.y + 2, value < 1 ? Palette.tertiary : color, align: .right)
            }
            hits.append((row, .focus(this)))
            if part == .app { rows.append(.share(this)) }
        }
        if list.isEmpty { canvas.text("Nothing", r.x + 6, r.y + 27, Palette.tertiary) }
    }
}

private extension Measure { var graphedLatency: Double { meanLatency ?? 0 } }

extension UseLog {
    /// Made up, for trying things out.
    static func sample(until now: Double) -> UseLog {
        var log = UseLog(), state: UInt64 = 1999
        func next() -> Double { state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407; return Double(state >> 33) / Double(1 << 31) }
        // App, host, megabytes in an ordinary hour, part of it that is sent, and whether it goes on at night.
        let habits: [(String, String, Double, Double, Bool)] = [
            ("Safari", "www.youtube.com", 320, 0.03, false), ("Safari", "www.svt.se", 60, 0.02, false), ("Chrome", "api.github.com", 25, 0.2, false), ("Dropbox", "client.dropbox.com", 45, 0.7, true),
            ("Spotify", "audio-ak.spotify.com", 70, 0.01, false), ("Teams", "teams.microsoft.com", 90, 0.45, false), ("Docker", "production.cloudflare.docker.com", 40, 0.01, false),
            ("backupd", "p12-content.icloud.com", 30, 0.95, true), ("Claude", "api.anthropic.com", 12, 0.3, false), ("softwareupdated", "swcdn.apple.com", 8, 0.01, true), ("Chrome", "o1.ingest.sentry.io", 0.5, 0.9, false), ("Safari", "www.google-analytics.com", 0.3, 0.8, false), ("Safari", "ad.doubleclick.net", 0.6, 0.3, false), ("Teams", "browser.events.data.microsoft.com", 0.8, 0.95, true),
        ]
        for hour in UseLog.days(30, until: now).first!.lowerBound...Int(now / 3600) {
            let date = Date(timeIntervalSince1970: Double(hour) * 3600), time = Calendar.current.component(.hour, from: date), isWeekend = Calendar.current.isDateInWeekend(date)
            for (app, host, megabytes, sent, atNight) in habits {
                let isAwake = (isWeekend ? 10...22 : 8...22).contains(time), chance = next(), size = next()
                guard isAwake ? chance < 0.75 : atNight && chance < 0.5 else { continue }
                let flow = Flow(service: ServiceBook.standard.find(host: host), id: 0, app: app, process: app, pid: 0, transport: .tcp, proto: .https, host: host, ip: "", port: 443, localPort: 0, country: "", owner: "", path: "", security: nil)
                let bytes = megabytes * 1_000_000 * (0.2 + 1.6 * size * size)
                let opened = 1 + (size * 9).rounded(.down)
                log.add(at: hour, flow, Measure(Usage(down: bytes * (1 - sent), up: bytes * sent), opened: opened, closed: opened, resent: bytes * sent * 0.002 * chance, latency: 20 + 60 * size, measured: 1))
            }
        }
        return log
    }
}
