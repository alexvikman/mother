import AppKit
import simd

/// How Mother looks. What colours mean is the same in all: there is always one for download, upload, what needs a look and what is blocked.
enum Theme: String, CaseIterable {
    case standard, muthur, matrix

    var title: String { switch self { case .standard: "Default"; case .muthur: "MU-TH-UR"; case .matrix: "Matrix" } }
    /// Said when it is chosen.
    var greeting: String { switch self { case .standard: "Back to normal"; case .muthur: "Interface 2037 ready for inquiry"; case .matrix: "There is no spoon" } }

    /// What someone may call it.
    init?(called name: String) {
        switch name.lowercased().filter({ $0.isLetter }) {
        case "default", "standard", "normal": self = .standard
        case "muthur", "mother", "alien", "nostromo": self = .muthur
        case "matrix", "neo": self = .matrix
        default: return nil
        }
    }

    struct Colors {
        var background, raised, line, primary, secondary, tertiary, green, blue, amber, red: SIMD3<Float>
        var all: [SIMD3<Float>] { [background, raised, line, primary, secondary, tertiary, green, blue, amber, red] }
    }

    var colors: Colors {
        func c(_ r: Float, _ g: Float, _ b: Float) -> SIMD3<Float> { SIMD3(r, g, b) }
        switch self {
        // Neutral greys carry the information. Colour is only used where it means something.
        case .standard:
            return Colors(background: c(0.078, 0.082, 0.090), raised: c(0.125, 0.130, 0.140), line: c(0.175, 0.182, 0.195),
                          primary: c(0.90, 0.91, 0.92), secondary: c(0.62, 0.64, 0.67), tertiary: c(0.45, 0.47, 0.50),
                          green: c(0.36, 0.78, 0.53), blue: c(0.43, 0.66, 0.96), amber: c(0.93, 0.70, 0.33), red: c(0.94, 0.43, 0.40))
        // Old phosphor, a little towards blue.
        case .muthur:
            return Colors(background: c(0.016, 0.040, 0.034), raised: c(0.040, 0.105, 0.085), line: c(0.070, 0.180, 0.142),
                          primary: c(0.70, 1.00, 0.85), secondary: c(0.38, 0.78, 0.60), tertiary: c(0.27, 0.58, 0.45),
                          green: c(0.34, 0.96, 0.62), blue: c(0.48, 0.84, 1.00), amber: c(1.00, 0.76, 0.28), red: c(1.00, 0.42, 0.34))
        case .matrix:
            return Colors(background: c(0.000, 0.016, 0.004), raised: c(0.012, 0.085, 0.030), line: c(0.020, 0.170, 0.060),
                          primary: c(0.76, 1.00, 0.78), secondary: c(0.20, 0.80, 0.34), tertiary: c(0.12, 0.56, 0.24),
                          green: c(0.00, 1.00, 0.36), blue: c(0.50, 0.94, 0.86), amber: c(0.96, 0.86, 0.26), red: c(1.00, 0.38, 0.32))
        }
    }

    /// Everything in capitals, as on the terminals of the time. Only how it is drawn: what is copied is as it was.
    var isCapitals: Bool { self == .muthur }
    var hasCorners: Bool { self != .standard }
    /// How far letters glow, in points. It is part of the pictures of the letters, so it costs nothing while drawing.
    var glow: CGFloat { self == .muthur ? 3 : self == .matrix ? 2.5 : 0 }
    var isMoving: Bool { self == .matrix }
    /// How much the glass bends, where 0 is flat.
    var bend: Float { self == .muthur ? 0.035 : 0 }

    /// What is shown at a place in the window, as the glass moves the picture a little. Must do the same as the shader.
    func bend(_ p: SIMD2<Float>, in size: SIMD2<Float>) -> SIMD2<Float> {
        guard bend > 0, size.x > 0, size.y > 0 else { return p }
        let d = p / size - 0.5
        return (d * (1 + bend * simd_dot(d, d)) + 0.5) * size
    }

    func font(_ face: Face, scale: CGFloat) -> NSFont {
        let size: CGFloat = face == .title ? 20 : 12
        let weight: NSFont.Weight = face == .body ? .regular : .semibold
        // Figures of equal width keep numbers still while they change.
        guard self != .standard else { return .monospacedDigitSystemFont(ofSize: size * scale, weight: weight) }
        // A little narrower than it is made, or it would need wider columns than the ordinary letters.
        let points = size * scale, font = NSFont.monospacedSystemFont(ofSize: points, weight: weight)
        let wanted: CGFloat = points * 6.5 / 12, width: CGFloat = font.maximumAdvancement.width
        let squeeze = AffineTransform(m11: wanted / width, m12: 0, m21: 0, m22: 1, tX: 0, tY: 0)
        return NSFont(descriptor: font.fontDescriptor, textTransform: squeeze) ?? font
    }
}

/// The colours of the theme that is used.
@MainActor
enum Palette {
    static var theme = Theme.standard { didSet { colors = theme.colors } }
    private(set) static var colors = Theme.standard.colors

    static var background: SIMD3<Float> { colors.background }
    static var raised: SIMD3<Float> { colors.raised }
    static var line: SIMD3<Float> { colors.line }
    static var primary: SIMD3<Float> { colors.primary }
    static var secondary: SIMD3<Float> { colors.secondary }
    static var tertiary: SIMD3<Float> { colors.tertiary }
    /// Download, allowed and healthy.
    static var green: SIMD3<Float> { colors.green }
    /// Upload.
    static var blue: SIMD3<Float> { colors.blue }
    /// Needs a look.
    static var amber: SIMD3<Float> { colors.amber }
    /// Blocked.
    static var red: SIMD3<Float> { colors.red }
}
