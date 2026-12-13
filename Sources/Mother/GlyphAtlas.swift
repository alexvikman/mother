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
    private static let missing = number("?")

    static func number(_ c: Character) -> Int {
        if let ascii = c.asciiValue, ascii >= 32, ascii < 127 { return Int(ascii) - 32 }
        return index[c] ?? missing
    }
}

/// One texture holding every glyph of a font, drawn at the size it is shown.
struct GlyphAtlas {
    static let columns = 16
    static var rows: Int { (Glyphs.all.count + columns - 1) / columns }

    let texture: MTLTexture
    let metrics: FontMetrics

    init(device: MTLDevice, font: NSFont, scale: CGFloat) {
        let lines = Glyphs.all.map {
            CTLineCreateWithAttributedString(NSAttributedString(
                string: String($0), attributes: [.font: font, .foregroundColor: NSColor.white]))
        }
        let advances = lines.map { CTLineGetTypographicBounds($0, nil, nil, nil) }
        let padding = scale.rounded(.up)
        let width = Int((advances.max() ?? 0).rounded(.up) + 2 * padding)
        let height = Int((font.ascender - font.descender).rounded(.up) + 2)
        let w = width * Self.columns, h = height * Self.rows
        let context = CGContext(data: nil, width: w, height: h, bitsPerComponent: 8, bytesPerRow: w,
                                space: CGColorSpaceCreateDeviceGray(), bitmapInfo: CGImageAlphaInfo.none.rawValue)!
        context.setFillColor(gray: 0, alpha: 1)
        context.fill(CGRect(x: 0, y: 0, width: w, height: h))
        for (i, line) in lines.enumerated() {
            context.textPosition = CGPoint(x: CGFloat(i % Self.columns * width) + padding,
                                           y: CGFloat(h - (i / Self.columns + 1) * height) + 1 + (-font.descender).rounded())
            CTLineDraw(line, context)
        }

        let descriptor = MTLTextureDescriptor.texture2DDescriptor(pixelFormat: .r8Unorm, width: w, height: h, mipmapped: false)
        descriptor.usage = .shaderRead
        texture = device.makeTexture(descriptor: descriptor)!
        texture.replace(region: MTLRegionMake2D(0, 0, w, h), mipmapLevel: 0, withBytes: context.data!, bytesPerRow: w)
        metrics = FontMetrics(cell: SIMD2(Float(width), Float(height)) / Float(scale), padding: Float(padding / scale),
                              advances: advances.map { Float($0 / scale) })
    }
}
