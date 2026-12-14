// Draws the app's icon: a lens that keeps watch, with the green light of an old terminal behind the glass.
//
//     swift scripts/icon.swift Resources/AppIcon.icns
import AppKit
import SwiftUI

let space = CGColorSpace(name: CGColorSpace.sRGB)!
let middle = CGPoint(x: 512, y: 512)

func color(_ hex: UInt32, _ alpha: Double = 1) -> CGColor {
    CGColor(srgbRed: Double(hex >> 16 & 255) / 255, green: Double(hex >> 8 & 255) / 255, blue: Double(hex & 255) / 255, alpha: alpha)
}
func circle(_ radius: Double) -> CGPath { CGPath(ellipseIn: CGRect(x: 512 - radius, y: 512 - radius, width: radius * 2, height: radius * 2), transform: nil) }
/// The shape of app icons on the Mac: straight sides that turn gently into the corners.
let tile = RoundedRectangle(cornerRadius: 824 * 0.225, style: .continuous).path(in: CGRect(x: 100, y: 100, width: 824, height: 824)).cgPath

/// Sizes are for a picture that is 1024 wide, counted from the bottom.
func draw(_ pixels: Int) -> CGImage {
    let g = CGContext(data: nil, width: pixels, height: pixels, bitsPerComponent: 8, bytesPerRow: 0, space: space, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    let unit = Double(pixels) / 1024
    g.scaleBy(x: unit, y: unit)

    func inside(_ shape: CGPath, _ body: () -> Void) { g.saveGState(); g.addPath(shape); g.clip(); body(); g.restoreGState() }
    func gradient(_ colors: [CGColor], _ places: [CGFloat]? = nil) -> CGGradient { CGGradient(colorsSpace: space, colors: colors as CFArray, locations: places)! }
    /// From the top of the shape to the bottom.
    func fill(_ shape: CGPath, _ top: CGColor, _ bottom: CGColor) {
        let box = shape.boundingBox
        inside(shape) { g.drawLinearGradient(gradient([top, bottom]), start: CGPoint(x: 512, y: box.maxY), end: CGPoint(x: 512, y: box.minY), options: []) }
    }
    func glow(_ shape: CGPath, _ at: CGPoint, _ radius: Double, _ colors: [CGColor], _ places: [CGFloat]? = nil) {
        inside(shape) { g.drawRadialGradient(gradient(colors, places), startCenter: at, startRadius: 0, endCenter: at, endRadius: radius, options: .drawsAfterEndLocation) }
    }
    func shadow(_ shape: CGPath, _ down: Double, _ blur: Double, _ color: CGColor) {
        g.saveGState()
        g.setShadow(offset: CGSize(width: 0, height: -down * unit), blur: blur * unit, color: color)
        g.addPath(shape); g.setFillColor(CGColor(gray: 0, alpha: 1)); g.fillPath()
        g.restoreGState()
    }

    // Small ones have a larger light and fewer parts, as the rest would only be a blur.
    let isSmall = pixels <= 64, isTiny = pixels <= 32
    shadow(tile, 10, 24, color(0x000000, 0.35))
    fill(tile, color(0x41e291), color(0x087f74))
    glow(tile, CGPoint(x: 400, y: 854), 620, [color(0xe0ffc8, 0.5), color(0xe0ffc8, 0)])

    // The ring of metal, lit from above on the outside and from below on the inside.
    let ring = isTiny ? 346.0 : 348.0, glass = isTiny ? 272.0 : 286.0
    inside(tile) { shadow(circle(ring), 22, 50, color(0x00382c, 0.6)) }
    fill(circle(ring), color(0xffffff), color(isTiny ? 0xc9d8d3 : 0x9fb5ae))
    if !isTiny { fill(circle(glass + 16), color(0x6f857e), color(0xe9f2ef)) }

    glow(circle(glass), middle, glass, [color(0x0c5b4c), color(0x03231f), color(0x010e0d)])
    if !isSmall {
        for (radius, width, alpha) in [(244.0, 5.0, 0.30), (206, 14, 0.55)] {
            g.addPath(circle(radius)); g.setLineWidth(width); g.setStrokeColor(color(0x1d8f6f, alpha)); g.strokePath()
        }
    }
    let light = isTiny ? 250.0 : isSmall ? 235 : 196
    glow(circle(light), middle, light, [color(0xf7ffe6), color(0x7dffb4), color(0x14b97e, 0.85), color(0x14b97e, 0)], [0, 0.30, 0.60, 1])
    if !isTiny {
        // The sky in the glass.
        inside(circle(glass)) {
            let sky = CGPath(ellipseIn: CGRect(x: 232, y: 580, width: 560, height: 250), transform: nil)
            fill(sky, color(0xffffff, 0.34), color(0xffffff, 0.02))
        }
    }

    // Light on the edge from above.
    inside(tile) {
        g.addPath(tile); g.setLineWidth(8); g.replacePathWithStrokedPath(); g.clip()
        g.drawLinearGradient(gradient([color(0xffffff, 0.45), color(0xffffff, 0.06)]), start: CGPoint(x: 512, y: 924), end: CGPoint(x: 512, y: 100), options: [])
    }
    return g.makeImage()!
}

let output = URL(filePath: CommandLine.arguments[1]), set = FileManager.default.temporaryDirectory.appending(path: "mother-\(UUID().uuidString).iconset")
try FileManager.default.createDirectory(at: set, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(at: set) }
for points in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let image = NSBitmapImageRep(cgImage: draw(points * scale))
        try image.representation(using: .png, properties: [:])!.write(to: set.appending(path: "icon_\(points)x\(points)\(scale == 2 ? "@2x" : "").png"))
    }
}
try FileManager.default.createDirectory(at: output.deletingLastPathComponent(), withIntermediateDirectories: true)
let tool = Process()
tool.executableURL = URL(filePath: "/usr/bin/iconutil")
tool.arguments = ["-c", "icns", set.path, "-o", output.path]
try tool.run()
tool.waitUntilExit()
exit(tool.terminationStatus)
