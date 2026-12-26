// Draws Mother's app icon: a frosted-glass radar shield with green and blue signal nodes on dark slate.
//
//     swift scripts/icon.swift Resources/AppIcon.icns
import AppKit
import SwiftUI

let space = CGColorSpace(name: CGColorSpace.sRGB)!

func color(_ hex: UInt32, _ alpha: Double = 1) -> CGColor {
    CGColor(srgbRed: Double(hex >> 16 & 255) / 255, green: Double(hex >> 8 & 255) / 255, blue: Double(hex & 255) / 255, alpha: alpha)
}

/// Converts a top-left (SVG) coordinate on the 1024x1024 canvas to CoreGraphics's bottom-left coordinates.
func pt(_ x: Double, _ y: Double) -> CGPoint { CGPoint(x: x, y: 1024 - y) }

func circle(_ center: CGPoint, _ radius: Double) -> CGPath {
    CGPath(ellipseIn: CGRect(x: center.x - radius, y: center.y - radius, width: radius * 2, height: radius * 2), transform: nil)
}

/// Rounded heraldic shield, scaled around (512, 508) so outer rim and inner glass share the same silhouette.
func shieldPath(scale s: Double = 1, dy: Double = 0) -> CGPath {
    func p(_ x: Double, _ y: Double) -> CGPoint { pt(512 + (x - 512) * s, 508 + (y - 508) * s + dy) }
    let path = CGMutablePath()
    // Softly rounded top peak
    path.move(to: p(494, 210))
    path.addCurve(to: p(530, 210), control1: p(506, 200), control2: p(518, 200))
    // Right crown curve to rounded right shoulder
    path.addCurve(to: p(748, 290), control1: p(598, 260), control2: p(676, 282))
    path.addCurve(to: p(786, 344), control1: p(774, 294), control2: p(786, 314))
    // Right body tapering smoothly into a softly rounded tip
    path.addCurve(to: p(736, 616), control1: p(786, 456), control2: p(772, 544))
    path.addCurve(to: p(532, 814), control1: p(698, 694), control2: p(622, 768))
    path.addCurve(to: p(492, 814), control1: p(518, 822), control2: p(506, 822))
    // Left body mirrored
    path.addCurve(to: p(288, 616), control1: p(402, 768), control2: p(326, 694))
    path.addCurve(to: p(238, 344), control1: p(252, 544), control2: p(238, 456))
    // Left rounded shoulder back to crown
    path.addCurve(to: p(276, 290), control1: p(238, 314), control2: p(250, 294))
    path.addCurve(to: p(494, 210), control1: p(348, 282), control2: p(426, 260))
    path.closeSubpath()
    return path
}

/// The shape of app icons on the Mac: straight sides that turn gently into the corners.
let tile = RoundedRectangle(cornerRadius: 824 * 0.225, style: .continuous).path(in: CGRect(x: 100, y: 100, width: 824, height: 824)).cgPath
let outerShield = shieldPath(scale: 1.0)
let innerShield = shieldPath(scale: 0.875, dy: 2)

/// Sizes are for a picture that is 1024 wide.
func draw(_ pixels: Int) -> CGImage {
    let g = CGContext(data: nil, width: pixels, height: pixels, bitsPerComponent: 8, bytesPerRow: 0, space: space, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    let unit = Double(pixels) / 1024
    g.scaleBy(x: unit, y: unit)
    g.setAllowsAntialiasing(true)
    g.setShouldAntialias(true)

    func inside(_ shape: CGPath, _ body: () -> Void) { g.saveGState(); g.addPath(shape); g.clip(); body(); g.restoreGState() }
    func gradient(_ colors: [CGColor], _ places: [CGFloat]? = nil) -> CGGradient { CGGradient(colorsSpace: space, colors: colors as CFArray, locations: places)! }
    func linear(_ shape: CGPath, _ start: CGPoint, _ end: CGPoint, _ colors: [CGColor], _ places: [CGFloat]? = nil) {
        inside(shape) { g.drawLinearGradient(gradient(colors, places), start: start, end: end, options: [.drawsBeforeStartLocation, .drawsAfterEndLocation]) }
    }
    func radial(_ shape: CGPath, _ at: CGPoint, _ radius: Double, _ colors: [CGColor], _ places: [CGFloat]? = nil) {
        inside(shape) { g.drawRadialGradient(gradient(colors, places), startCenter: at, startRadius: 0, endCenter: at, endRadius: radius, options: .drawsAfterEndLocation) }
    }
    func shadow(_ shape: CGPath, _ down: Double, _ blur: Double, _ color: CGColor) {
        g.saveGState()
        g.setShadow(offset: CGSize(width: 0, height: -down * unit), blur: blur * unit, color: color)
        g.addPath(shape); g.setFillColor(CGColor(gray: 0, alpha: 1)); g.fillPath()
        g.restoreGState()
    }

    // Small sizes get bolder rings and dots so the radar stays clear in Finder and Spotlight.
    let isSmall = pixels <= 64, isTiny = pixels <= 32
    let radarCenter = pt(512, 500)

    // 1. Dark obsidian-graphite macOS squircle with soft ambient emerald glow behind the shield.
    shadow(tile, 10, 24, color(0x000000, 0.36))
    linear(tile, pt(512, 100), pt(512, 924), [color(0x252a30), color(0x161a1f), color(0x0d1014)], [0, 0.46, 1])
    radial(tile, pt(512, 488), 430, [color(0x34f59e, 0.38), color(0x1ca870, 0.16), color(0x0d1014, 0)], [0, 0.48, 1])

    // 2. Frosted liquid-glass shield frame.
    inside(tile) { shadow(outerShield, 18, 38, color(0x000000, 0.62)) }
    linear(outerShield, pt(512, 198), pt(512, 824),
           [color(0xdcece9, 0.62), color(0x95b0b0, 0.38), color(0x697f82, 0.34), color(0xb7ceca, 0.50)],
           [0, 0.34, 0.70, 1])
    // Soft emerald light caught in the upper-right of the frosted rim.
    radial(outerShield, pt(652, 336), 270, [color(0x52ffae, 0.38), color(0x28c780, 0.12), color(0x28c780, 0)], [0, 0.48, 1])

    // Crisp liquid-glass outer specular rim.
    inside(outerShield) {
        g.addPath(outerShield)
        g.setLineWidth(isTiny ? 20 : isSmall ? 14 : 10)
        g.replacePathWithStrokedPath()
        g.clip()
        g.drawLinearGradient(
            gradient([color(0xffffff, 0.80), color(0xc9efe4, 0.38), color(0xa5c8c0, 0.28), color(0xffffff, 0.54)], [0, 0.35, 0.70, 1]),
            start: pt(512, 198), end: pt(512, 824), options: []
        )
    }

    // 3. Recessed smoky-glass radar cavity.
    inside(outerShield) {
        g.saveGState()
        g.setShadow(offset: CGSize(width: 0, height: -4 * unit), blur: 12 * unit, color: color(0x000000, 0.58))
        g.addPath(innerShield); g.setFillColor(color(0x0e191a)); g.fillPath()
        g.restoreGState()
    }
    radial(innerShield, pt(522, 466), 340, [color(0x183830), color(0x102120), color(0x0a1215)], [0, 0.56, 1])

    // 4. Radar sweep, concentric rings, and glowing nodes inside the smoky glass.
    inside(innerShield) {
        // Soft curved glass reflection on the upper-left.
        if !isTiny {
            let sheen = CGPath(ellipseIn: CGRect(x: 240, y: 1024 - 500, width: 460, height: 300), transform: nil)
            linear(sheen, pt(340, 220), pt(540, 480), [color(0xffffff, 0.16), color(0xffffff, 0.04), color(0xffffff, 0)], [0, 0.55, 1])
        }

        // Smooth radar sweep sector (seamless linear fade from the leading edge, no radial banding).
        let beamAngle = 44.0 * .pi / 180.0
        let sweepWedge = CGMutablePath()
        sweepWedge.move(to: radarCenter)
        sweepWedge.addArc(center: radarCenter, radius: 370, startAngle: beamAngle, endAngle: beamAngle + 78.0 * .pi / 180.0, clockwise: false)
        sweepWedge.closeSubpath()
        linear(sweepWedge, pt(696, 322), pt(418, 256),
               [color(0x38f8a2, 0.56), color(0x2ae08e, 0.24), color(0x1ec07a, 0)],
               [0, 0.42, 1])
        radial(innerShield, pt(636, 376), 195, [color(0x56ffb0, 0.34), color(0x28d688, 0.08), color(0x28d688, 0)], [0, 0.52, 1])

        // Two crisp concentric rings (one bold ring at tiny sizes).
        let rings: [(Double, Double, Double)] = isTiny
            ? [(152, 22, 0.88)]
            : isSmall
                ? [(182, 14, 0.80), (112, 11, 0.70)]
                : [(182, 10.5, 0.76), (112, 8.5, 0.64)]
        for (radius, width, alpha) in rings {
            if !isTiny {
                g.addPath(circle(radarCenter, radius))
                g.setLineWidth(width + 10)
                g.setStrokeColor(color(0x2ee893, alpha * 0.24))
                g.strokePath()
            }
            g.addPath(circle(radarCenter, radius))
            g.setLineWidth(width)
            g.setStrokeColor(color(0x45eba0, alpha))
            g.strokePath()
        }

        // Crisp glowing leading radar beam from center to upper-right inner shield edge.
        let beamEnd = CGPoint(x: radarCenter.x + cos(beamAngle) * 320, y: radarCenter.y + sin(beamAngle) * 320)
        g.setLineCap(.round)
        g.move(to: radarCenter); g.addLine(to: beamEnd)
        g.setLineWidth(isTiny ? 32 : 22)
        g.setStrokeColor(color(0x34f59e, 0.38))
        g.strokePath()
        g.move(to: radarCenter); g.addLine(to: beamEnd)
        g.setLineWidth(isTiny ? 16 : isSmall ? 12 : 9)
        g.setStrokeColor(color(0xa6ffd4, 0.96))
        g.strokePath()

        // Bright center pivot.
        g.addPath(circle(radarCenter, isTiny ? 13 : 8))
        g.setFillColor(color(0xd2ffea, 0.96))
        g.fillPath()

        // Three generous glowing network nodes on the inner ring: two emerald (download/healthy) and one sky blue (upload).
        let dotR = isTiny ? 26.0 : isSmall ? 23.0 : 19.5
        let orbit = isTiny ? 152.0 : 112.0
        let nodes: [(Double, UInt32, UInt32)] = [
            (142, 0x3ef297, 0xb8ffda), // upper-left: green
            (226, 0x38ea90, 0xa8ffd2), // lower-left: green
            (314, 0x38a5ff, 0xbce3ff), // lower-right: blue
        ]
        for (deg, mainHex, coreHex) in nodes {
            let rad = deg * .pi / 180.0
            let pos = CGPoint(x: radarCenter.x + cos(rad) * orbit, y: radarCenter.y + sin(rad) * orbit)
            radial(innerShield, pos, dotR * 2.5, [color(mainHex, 0.56), color(mainHex, 0.14), color(mainHex, 0)], [0, 0.45, 1])
            g.addPath(circle(pos, dotR))
            g.setFillColor(color(mainHex, 1))
            g.fillPath()
            if !isTiny {
                let hi = CGPoint(x: pos.x - dotR * 0.22, y: pos.y + dotR * 0.22)
                radial(circle(pos, dotR), hi, dotR * 0.85, [color(coreHex, 0.80), color(mainHex, 0)], [0, 1])
            }
        }
    }

    // Crisp inner rim edge around the smoky glass cavity.
    if !isTiny {
        inside(innerShield) {
            g.addPath(innerShield)
            g.setLineWidth(5.5)
            g.replacePathWithStrokedPath()
            g.clip()
            g.drawLinearGradient(
                gradient([color(0xffffff, 0.42), color(0x6ae0ae, 0.20), color(0xffffff, 0.26)], [0, 0.5, 1]),
                start: pt(512, 236), end: pt(512, 784), options: []
            )
        }
    }

    // 5. Light on the outer tile edge from above.
    inside(tile) {
        g.addPath(tile); g.setLineWidth(7); g.replacePathWithStrokedPath(); g.clip()
        g.drawLinearGradient(gradient([color(0xffffff, 0.34), color(0xffffff, 0.05)]), start: pt(512, 100), end: pt(512, 924), options: [])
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
