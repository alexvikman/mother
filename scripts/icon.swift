// Draws the app's icon: an M made of traffic, green for what comes in and blue for what goes out.
//
//     swift scripts/icon.swift Resources/AppIcon.icns
import AppKit
import SwiftUI

let background = [CGColor(srgbRed: 0.185, green: 0.195, blue: 0.215, alpha: 1), CGColor(srgbRed: 0.070, green: 0.075, blue: 0.085, alpha: 1)]
let green = SIMD3<Double>(0.36, 0.82, 0.55), blue = SIMD3<Double>(0.43, 0.66, 0.98)
let space = CGColorSpace(name: CGColorSpace.sRGB)!

/// The shape of app icons on the Mac: straight sides that turn gently into the corners.
func tile(_ r: CGRect) -> CGPath { RoundedRectangle(cornerRadius: r.width * 0.225, style: .continuous).path(in: r).cgPath }

func draw(_ pixels: Int) -> CGImage {
    let g = CGContext(data: nil, width: pixels, height: pixels, bitsPerComponent: 8, bytesPerRow: 0, space: space, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    let unit = Double(pixels) / 1024
    g.scaleBy(x: unit, y: unit)
    let area = CGRect(x: 100, y: 100, width: 824, height: 824), shape = tile(area)
    g.saveGState()
    g.setShadow(offset: CGSize(width: 0, height: -10 * unit), blur: 24 * unit, color: CGColor(gray: 0, alpha: 0.35))
    g.addPath(shape); g.setFillColor(background[1]); g.fillPath()
    g.restoreGState()
    g.saveGState()
    g.addPath(shape); g.clip()
    g.drawLinearGradient(CGGradient(colorsSpace: space, colors: background as CFArray, locations: [0, 1])!, start: CGPoint(x: 512, y: 924), end: CGPoint(x: 512, y: 100), options: [])
    // Light on the edge from above.
    g.addPath(shape); g.setLineWidth(6); g.replacePathWithStrokedPath(); g.clip()
    g.drawLinearGradient(CGGradient(colorsSpace: space, colors: [CGColor(gray: 1, alpha: 0.22), CGColor(gray: 1, alpha: 0.03)] as CFArray, locations: [0, 1])!, start: CGPoint(x: 512, y: 924), end: CGPoint(x: 512, y: 100), options: [])
    g.restoreGState()

    // Fewer bars when there is no room for more. Each is where it begins and ends, from the bottom of the letter to the top.
    let bars: [(Double, Double)] = pixels <= 32
        ? [(0, 1), (0.50, 0.92), (0.22, 0.64), (0.50, 0.92), (0, 1)]
        : [(0, 1), (0.60, 0.96), (0.40, 0.76), (0.20, 0.56), (0.40, 0.76), (0.60, 0.96), (0, 1)]
    let letter = CGRect(x: 247, y: 292, width: 530, height: 440), step = letter.width / (Double(bars.count) - 0.36), width = step * 0.64
    for (i, bar) in bars.enumerated() {
        let part = Double(i) / Double(bars.count - 1), c = green + (blue - green) * part
        let r = CGRect(x: letter.minX + Double(i) * step, y: letter.minY + bar.0 * letter.height, width: width, height: (bar.1 - bar.0) * letter.height)
        g.addPath(CGPath(roundedRect: r, cornerWidth: width / 2, cornerHeight: width / 2, transform: nil))
        g.setFillColor(CGColor(srgbRed: c.x, green: c.y, blue: c.z, alpha: 1))
        g.fillPath()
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
