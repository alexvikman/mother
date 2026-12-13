import MotherCore
import simd

/// What something is, in plain words.
extension Monitor {
    func drawExplanation(_ name: String, _ explanation: Explanation?) {
        let w = min(size.x - 80, 680), room = w - 40 - 120, line: Float = 19
        let texts = explanation?.parts.map { canvas.wrap($0.text, room) } ?? []
        let r = panel(w, explanation == nil ? 150 : min(148 + texts.reduce(0) { $0 + Float($1.count) * line + 10 }, size.y - 40))
        let end = canvas.text(canvas.fit(explanation?.title ?? name, w - 60, .title), r.x + 20, r.y + 18, Palette.primary, .title)
        if let subject = explanation?.subject, r.right - 20 - end > 80 { canvas.text(canvas.fit(subject, r.right - 32 - end, keepEnd: true), end + 12, r.y + 25, Palette.secondary) }
        if let explanation {
            let color = explanation.level == .calm ? Palette.green : explanation.level == .look ? Palette.amber : Palette.red
            canvas.text(explanation.verdict, r.x + 20, r.y + 52, color, .strong)
            divider(r.x + 20, r.y + 78, r.w - 40)
            var y = r.y + 90
            for (part, lines) in zip(explanation.parts, texts) {
                canvas.text(part.title, r.x + 20, y, Palette.tertiary)
                for text in lines where y < r.bottom - 60 {
                    canvas.text(text, r.x + 140, y, Palette.primary)
                    y += line
                }
                y += 10
            }
        } else { canvas.text("Looking…", r.x + 20, r.y + 62, Palette.secondary) }
        let close = r.right - 12 - buttonWidth("Close")
        if explanation != nil {
            let copy = close - 8 - buttonWidth("Copy")
            _ = button("Copy", copy, r.bottom - 38, .copyExplanation)
            if explained?.filter.isEmpty == false { _ = button("Show Connections", copy - 8 - buttonWidth("Show Connections"), r.bottom - 38, .showExplained) }
        }
        _ = button("Close", close, r.bottom - 38, .dismiss)
    }
}
