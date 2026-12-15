import MotherCore
import simd

struct Rect: Equatable {
    var x, y, w, h: Float
    var right: Float { x + w }
    var bottom: Float { y + h }
    func contains(_ p: SIMD2<Float>) -> Bool { p.x >= x && p.y >= y && p.x < right && p.y < bottom }
}

enum Face: Int, CaseIterable { case body, strong, title }

struct FontMetrics {
    /// Size of one glyph quad in points, including `padding` on both sides.
    var cell = SIMD2<Float>(16, 16)
    var padding: Float = 1
    /// How much there is above the letters for their glow.
    var lift: Float = 0
    /// Pixels per point.
    var scale: Float = 2
    var advances: [Float] = []
}

/// Collects text, surfaces and graphs in points. The renderer draws them in order.
@MainActor
struct Canvas {
    enum Align { case left, right, center }

    var fonts: [FontMetrics]
    private let hasCorners: Bool
    private(set) var quads: [Quad] = []

    init(fonts: [FontMetrics]) { self.fonts = fonts; hasCorners = Palette.theme.hasCorners }

    mutating func clear() { quads.removeAll(keepingCapacity: true) }

    private mutating func quad(_ r: Rect, _ color: SIMD3<Float>, _ alpha: Float, _ kind: UInt32, _ variant: UInt32 = 0,
                               _ a: Float = 0, _ b: Float = 0) {
        quads.append(Quad(rect: SIMD4(r.x, r.y, r.w, r.h), color: SIMD4(color, alpha),
                          info: SIMD4(kind, variant, a.bitPattern, b.bitPattern)))
    }

    mutating func fill(_ r: Rect, _ color: SIMD3<Float>, alpha: Float = 1, radius: Float = 0) {
        guard r.w > 0, r.h > 0 else { return }
        quad(r, color, alpha, Glyphs.surface, 0, hasCorners ? 0 : min(radius, r.w / 2, r.h / 2))
    }

    mutating func stroke(_ r: Rect, _ color: SIMD3<Float>, alpha: Float = 1, radius: Float = 0, width: Float = 1) {
        quad(r, color, alpha, Glyphs.surface, 0, hasCorners ? 0 : radius, width)
    }

    // MARK: Text

    func width(_ text: String, _ face: Face = .body) -> Float {
        let advances = fonts[face.rawValue].advances
        if text.utf8.allSatisfy({ $0 < 128 }) {
            let missing = Glyphs.missing
            var total: Float = 0
            for b in text.utf8 {
                total += advances[(b >= 32 && b < 127) ? Int(b) - 32 : missing]
            }
            return total
        }
        var total: Float = 0
        for c in text { total += advances[Glyphs.number(c)] }
        return total
    }

    /// Returns the x position right after the text.
    @discardableResult
    mutating func text(_ string: String, _ x: Float, _ y: Float, _ color: SIMD3<Float>,
                       _ face: Face = .body, align: Align = .left) -> Float {
        let font = fonts[face.rawValue]
        var pen = switch align {
        case .left: x
        case .right: x - width(string, face)
        case .center: x - width(string, face) / 2
        }
        // The picture of a letter always starts on a whole pixel, or it gets blurred. The rest of the way is in which picture is chosen.
        let shifts = Float(GlyphAtlas.shifts), top = ((y - font.lift) * font.scale).rounded() / font.scale
        let glyphCount = Glyphs.all.count, variant = UInt32(face.rawValue)
        let scale = font.scale, invScale = 1 / scale, padding = font.padding, cell = font.cell, advances = font.advances
        if string.utf8.allSatisfy({ $0 < 128 }) {
            let missing = Glyphs.missing
            for b in string.utf8 {
                let glyph = (b >= 32 && b < 127) ? Int(b) - 32 : missing
                if b != 32 {
                    let parts = ((pen - padding) * scale * shifts).rounded(), left = (parts / shifts).rounded(.down)
                    let shift = Int(parts - left * shifts)
                    quad(Rect(x: left * invScale, y: top, w: cell.x, h: cell.y), color, 1,
                         UInt32(glyph + shift * glyphCount), variant)
                }
                pen += advances[glyph]
            }
            return pen
        }
        for character in string {
            let glyph = Glyphs.number(character)
            if character != " " {
                let parts = ((pen - padding) * scale * shifts).rounded(), left = (parts / shifts).rounded(.down)
                let shift = Int(parts - left * shifts)
                quad(Rect(x: left * invScale, y: top, w: cell.x, h: cell.y), color, 1,
                     UInt32(glyph + shift * glyphCount), variant)
            }
            pen += advances[glyph]
        }
        return pen
    }

    /// Shortens to fit. Domains are cut from the front, as the end says the most about who owns them.
    func fit(_ text: String, _ room: Float, _ face: Face = .body, keepEnd: Bool = false) -> String {
        let advances = fonts[face.rawValue].advances
        if text.utf8.allSatisfy({ $0 < 128 }) {
            let missing = Glyphs.missing
            let utf8 = text.utf8
            var total: Float = 0
            for b in utf8 { total += advances[(b >= 32 && b < 127) ? Int(b) - 32 : missing] }
            guard total > room else { return text }
            var used = advances[Glyphs.ellipsis]
            if keepEnd {
                var idx = utf8.endIndex
                while idx > utf8.startIndex {
                    let prev = utf8.index(before: idx)
                    let b = utf8[prev]
                    used += advances[(b >= 32 && b < 127) ? Int(b) - 32 : missing]
                    if used > room { break }
                    idx = prev
                }
                return "…" + String(decoding: utf8[idx...], as: UTF8.self)
            } else {
                var idx = utf8.startIndex
                while idx < utf8.endIndex {
                    let b = utf8[idx]
                    used += advances[(b >= 32 && b < 127) ? Int(b) - 32 : missing]
                    if used > room { break }
                    idx = utf8.index(after: idx)
                }
                return String(decoding: utf8[..<idx], as: UTF8.self) + "…"
            }
        }
        guard width(text, face) > room else { return text }
        var used = advances[Glyphs.ellipsis], count = 0
        if keepEnd {
            for character in text.reversed() {
                used += advances[Glyphs.number(character)]
                if used > room { break }
                count += 1
            }
            return "…" + text.suffix(count)
        }
        for character in text {
            used += advances[Glyphs.number(character)]
            if used > room { break }
            count += 1
        }
        return text.prefix(count) + "…"
    }

    /// Splits between words so that each line fits.
    func wrap(_ text: String, _ room: Float, _ face: Face = .body) -> [String] {
        let space = width(" ", face)
        var lines: [String] = [], line = "", used: Float = 0
        for word in text.split(separator: " ") {
            let w = width(String(word), face)
            if !line.isEmpty, used + space + w > room { lines.append(line); line = ""; used = 0 }
            if !line.isEmpty { line += " "; used += space }
            line += word
            used += w
        }
        // A long path has nowhere to break.
        return (lines + (line.isEmpty ? [] : [line])).map { fit($0, room, face) }
    }

    // MARK: Graphs

    /// Line with a soft area under it, the newest value at the right edge. One quad per sample.
    mutating func graph(_ trend: Trend, _ r: Rect, _ color: SIMD3<Float>, alpha: Float = 1, hanging: Bool = false) {
        let top = trend.peak
        guard trend.count > 1, top > 0, r.w > 0 else { return }
        let step = r.w / Float(trend.capacity - 1)
        func height(_ i: Int) -> Float { 0.75 + trend[i] / top * (r.h - 1.5) }
        var before = height(0)
        for i in 1..<trend.count {
            let now = height(i)
            let x = r.right - Float(trend.count - i) * step
            quad(Rect(x: x, y: r.y, w: step, h: r.h), color, alpha, Glyphs.graph, hanging ? 1 : 0, before, now)
            before = now
        }
    }

    mutating func bar(_ share: Double, _ r: Rect, _ color: SIMD3<Float>) {
        guard r.w > 0 else { return }
        fill(r, Palette.raised, radius: r.h / 2)
        let filled = r.w * Float(min(max(share, 0), 1))
        if filled > 0 { fill(Rect(x: r.x, y: r.y, w: max(filled, r.h), h: r.h), color, radius: r.h / 2) }
    }
}

enum Format {
    static func bytes(_ value: Double) -> String {
        var value = value
        for unit in ["B", "KB", "MB", "GB"] {
            if value < 999.5 { return number(value, unit == "B" ? 0 : 1) + " " + unit }
            value /= 1000
        }
        return number(value, 1) + " TB"
    }

    static func rate(_ value: Double) -> String { bytes(value) + "/s" }

    static func bits(_ value: Double) -> String {
        value >= 1e9 ? number(value / 1e9, 1) + " Gbit/s" : number(value / 1e6, 0) + " Mbit/s"
    }

    static func duration(_ seconds: Double) -> String {
        let s = Int(seconds)
        return s < 60 ? "\(s) s" : s < 3600 ? "\(s / 60) min \(s % 60) s" : "\(s / 3600) h \(s / 60 % 60) min"
    }

    static func minutes(_ seconds: Double) -> String {
        let tenths = Int((seconds / 6).rounded())
        return (tenths % 10 == 0 ? "\(tenths / 10)" : "\(tenths / 10).\(tenths % 10)") + " min"
    }

    static func ago(_ seconds: Double) -> String {
        let s = Int(seconds)
        return s < 60 ? "\(s) s ago" : s < 3600 ? "\(s / 60) min ago" : "\(s / 3600) h ago"
    }

    static func milliseconds(_ value: Double?) -> String { value.map { "\(Int($0.rounded())) ms" } ?? "–" }

    private static func number(_ value: Double, _ decimals: Int) -> String {
        guard decimals > 0 else { return String(Int(value.rounded())) }
        let tenths = Int((value * 10).rounded())
        return "\(tenths / 10).\(tenths % 10)"
    }
}
