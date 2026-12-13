import MotherCore
import simd

/// Neutral greys carry the information. Colour is only used where it means something.
enum Palette {
    static let background = SIMD3<Float>(0.078, 0.082, 0.090)
    static let raised = SIMD3<Float>(0.125, 0.130, 0.140)
    static let line = SIMD3<Float>(0.175, 0.182, 0.195)
    static let primary = SIMD3<Float>(0.90, 0.91, 0.92)
    static let secondary = SIMD3<Float>(0.62, 0.64, 0.67)
    static let tertiary = SIMD3<Float>(0.45, 0.47, 0.50)
    /// Download, allowed and healthy.
    static let green = SIMD3<Float>(0.36, 0.78, 0.53)
    /// Upload.
    static let blue = SIMD3<Float>(0.43, 0.66, 0.96)
    /// Needs a look.
    static let amber = SIMD3<Float>(0.93, 0.70, 0.33)
    /// Blocked.
    static let red = SIMD3<Float>(0.94, 0.43, 0.40)
}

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
    var advances: [Float] = []
}

/// Collects text, surfaces and graphs in points. The renderer draws them in order.
struct Canvas {
    enum Align { case left, right, center }

    let fonts: [FontMetrics]
    private(set) var quads: [Quad] = []

    init(fonts: [FontMetrics]) { self.fonts = fonts }

    mutating func clear() { quads.removeAll(keepingCapacity: true) }

    private mutating func quad(_ r: Rect, _ color: SIMD3<Float>, _ alpha: Float, _ kind: UInt32, _ variant: UInt32 = 0,
                               _ a: Float = 0, _ b: Float = 0) {
        quads.append(Quad(rect: SIMD4(r.x, r.y, r.w, r.h), color: SIMD4(color, alpha),
                          info: SIMD4(kind, variant, a.bitPattern, b.bitPattern)))
    }

    mutating func fill(_ r: Rect, _ color: SIMD3<Float>, alpha: Float = 1, radius: Float = 0) {
        guard r.w > 0, r.h > 0 else { return }
        quad(r, color, alpha, Glyphs.surface, 0, min(radius, r.w / 2, r.h / 2))
    }

    mutating func stroke(_ r: Rect, _ color: SIMD3<Float>, alpha: Float = 1, radius: Float = 0, width: Float = 1) {
        quad(r, color, alpha, Glyphs.surface, 0, radius, width)
    }

    // MARK: Text

    func width(_ text: String, _ face: Face = .body) -> Float {
        text.reduce(0) { $0 + fonts[face.rawValue].advances[Glyphs.number($1)] }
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
        for character in string {
            let glyph = Glyphs.number(character)
            if character != " " {
                // On whole pixels, so letters stay sharp on both Retina and ordinary displays.
                let left = ((pen - font.padding) * 2).rounded() / 2
                quad(Rect(x: left, y: y, w: font.cell.x, h: font.cell.y), color, 1, UInt32(glyph), UInt32(face.rawValue))
            }
            pen += font.advances[glyph]
        }
        return pen
    }

    /// Shortens to fit. Domains are cut from the front, as the end says the most about who owns them.
    func fit(_ text: String, _ room: Float, _ face: Face = .body, keepEnd: Bool = false) -> String {
        guard width(text, face) > room else { return text }
        let advances = fonts[face.rawValue].advances
        var used = advances[Glyphs.number("…")], count = 0
        for character in keepEnd ? AnySequence(text.reversed()) : AnySequence(text) {
            used += advances[Glyphs.number(character)]
            if used > room { break }
            count += 1
        }
        return keepEnd ? "…" + text.suffix(count) : text.prefix(count) + "…"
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
