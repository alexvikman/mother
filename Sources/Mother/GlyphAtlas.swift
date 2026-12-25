import AppKit
import Metal

/// Maps characters to glyph numbers. The numbering is the same in every atlas.
enum Glyphs {
    static let all: [Character] = ((32...126).map { $0 } + (0xA1...0xFF).map { $0 }).map { Character(UnicodeScalar($0)!) }
        + Array("→←↑↓▸▾…–●−★“”’")
    // Not glyphs at all: shapes the shader draws by itself.
    static let surface: UInt32 = 0xFFFF
    static let graph: UInt32 = 0xFFFE

    private static let index: [Character: Int] = Dictionary(uniqueKeysWithValues: all.enumerated().map { ($1, $0) })
    static let missing = number("?")
    static let ellipsis = number("…")

    static func number(_ c: Character) -> Int {
        if let ascii = c.asciiValue, ascii >= 32, ascii < 127 { return Int(ascii) - 32 }
        return index[c] ?? missing
    }
}

/// One texture holding every glyph of a font, drawn at the size it is shown.
@MainActor
struct GlyphAtlas {
    static let columns = 16
    /// Every letter is drawn this many times, each a part of a pixel further to the right, as macOS does itself.
    /// With only whole pixels letters stand unevenly, and one that is moved between them afterwards gets blurred.
    static let shifts = 4
    static func rows(_ count: Int) -> Int { (count + columns - 1) / columns }

    let texture: MTLTexture
    let metrics: FontMetrics

    init(device: MTLDevice, font: NSFont, scale: CGFloat, characters: [Character] = Glyphs.all, shifts: Int = shifts, theme: Theme = .standard) throws {
        let lines = characters.map {
            let capital = String($0).uppercased()
            return CTLineCreateWithAttributedString(NSAttributedString(
                string: theme.isCapitals && capital.count == 1 ? capital : String($0), attributes: [.font: font, .foregroundColor: NSColor.white]))
        }
        let advances = lines.map { CTLineGetTypographicBounds($0, nil, nil, nil) }
        // The glow must not reach the next letter.
        let lift = (theme.glow * scale).rounded(.up), padding = scale.rounded(.up) + lift
        let width = Int((advances.max() ?? 0).rounded(.up) + 2 * padding) + (shifts > 1 ? 1 : 0)
        let height = Int((font.ascender - font.descender).rounded(.up) + 2 + 2 * lift)
        let w = width * Self.columns, h = height * Self.rows(characters.count * shifts)
        guard w > 0, h > 0, w <= 16384, h <= 16384,
              let context = CGContext(data: nil, width: w, height: h, bitsPerComponent: 8, bytesPerRow: w,
                                      space: CGColorSpaceCreateDeviceGray(), bitmapInfo: CGImageAlphaInfo.none.rawValue) else {
            throw RendererError.outOfMemory
        }
        context.setFillColor(gray: 0, alpha: 1)
        context.fill(CGRect(x: 0, y: 0, width: w, height: h))
        if theme.glow > 0 { context.setShadow(offset: .zero, blur: lift, color: CGColor(gray: 1, alpha: 0.55)) }
        // Otherwise macOS may round the places itself.
        context.setShouldSubpixelPositionFonts(true)
        context.setShouldSubpixelQuantizeFonts(false)
        for i in 0..<lines.count * shifts {
            let line = lines[i % lines.count], shift = CGFloat(i / lines.count) / CGFloat(shifts)
            context.textPosition = CGPoint(x: CGFloat(i % Self.columns * width) + padding + shift,
                                           y: CGFloat(h - (i / Self.columns + 1) * height) + 1 + lift + (-font.descender).rounded())
            CTLineDraw(line, context)
        }

        let descriptor = MTLTextureDescriptor.texture2DDescriptor(pixelFormat: .r8Unorm, width: w, height: h, mipmapped: false)
        descriptor.usage = .shaderRead
        guard let tex = device.makeTexture(descriptor: descriptor), let bytes = context.data else {
            throw RendererError.outOfMemory
        }
        texture = tex
        texture.replace(region: MTLRegionMake2D(0, 0, w, h), mipmapLevel: 0, withBytes: bytes, bytesPerRow: w)
        metrics = FontMetrics(cell: SIMD2(Float(width), Float(height)) / Float(scale), padding: Float(padding / scale), lift: Float(lift / scale), scale: Float(scale),
                              advances: advances.map { Float($0 / scale) })
    }
}
