import AppKit
import Metal
import MotherCapture
import MotherCore

/// Renders without a window, for checking the picture and measuring GPU time. Uses simulated traffic, which can run
/// faster than time, unless --live is given. With --settings, Settings with made-up contents.
///
///     Mother --snapshot out.png --size 1512x945 --scale 1 --seconds 6 --keys "/safari enter" --pointer 300,400
@MainActor
enum Headless {
    /// Any program can start Mother.app, which the helper gives names to, and tell it what to do. So the app cannot be steered from outside
    /// while it shows real traffic, only the bare program that `swift build` makes.
    static var isAllowed: Bool { Updates.current == nil || CommandLine.arguments.contains("--demo") }

    static func run(_ arguments: [String]) throws {
        if Updates.current != nil, arguments.contains("--live") {
            throw Updates.Problem("Mother.app does not make pictures of real traffic, as any program could ask it to. Use .build/debug/Mother.")
        }
        func value(_ name: String) -> String? {
            arguments.firstIndex(of: name).flatMap { arguments.indices.contains($0 + 1) ? arguments[$0 + 1] : nil }
        }
        func pair(_ text: String?, _ separator: Character) -> SIMD2<Float>? {
            let parts = (text ?? "").split(separator: separator).compactMap { Float($0) }
            return parts.count == 2 ? SIMD2(parts[0], parts[1]) : nil
        }
        guard let path = value("--snapshot") else { return }
        let size = pair(value("--size"), "x") ?? SIMD2(1512, 945)
        let seconds = Double(value("--seconds") ?? "") ?? 6
        let scale = Float(value("--scale") ?? "") ?? 2

        if let name = value("--theme") {
            guard let theme = Theme(called: name) else { throw Updates.Problem("There is no theme called \(name).") }
            Palette.theme = theme
        }
        let renderer = try Renderer(scale: CGFloat(scale), outputFormat: .bgra8Unorm)
        let model = Monitor(size: size, fonts: renderer.fonts, simulated: !arguments.contains("--live"))
        if arguments.contains("--settings") { model.hasEverySetting = true; model.show(.settings) }
        model.onTheme = {
            let old = Palette.colors
            Palette.theme = $0
            try? renderer.use($0)
            model.themeChanged(from: old, fonts: renderer.fonts)
        }
        func play(_ duration: Double) {
            guard model.isSimulated else {
                for _ in 0..<Int((duration / model.step).rounded(.up)) {
                    // What is looked up in the background comes back through the run loop.
                    let next = Date(timeIntervalSinceNow: model.step)
                    RunLoop.main.run(until: next)
                    Thread.sleep(until: next)
                    model.simulate(model.step)
                    model.rebuild()
                }
                return
            }
            for _ in 0..<Int(duration * 60) { model.simulate(1 / 60); model.rebuild() }
            // For what is worked out in the background.
            RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.1))
            model.simulate(1 / 60)
            model.rebuild()
        }
        // Only the last minute is laid out, so a long history fills up quickly.
        if model.isSimulated { for _ in 0..<Int(max(seconds - 60, 0) * 60) { model.simulate(1 / 60) } }
        play(model.isSimulated ? min(seconds, 60) : seconds)
        // Commands and clicks run in the order given, with time for the picture to react.
        for (i, argument) in arguments.enumerated() where arguments.indices.contains(i + 1) {
            switch argument {
            case "--run": model.run(arguments[i + 1])
            case "--keys": arguments[i + 1].split(separator: " ").forEach { press(String($0), model) }
            case "--click": if let p = pair(arguments[i + 1], ",") { model.click(p) }
            case "--pointer": model.move(to: pair(arguments[i + 1], ","))
            // Lines as from the packet engine, for trying out names without a password.
            case "--news":
                let text = (try? String(contentsOfFile: arguments[i + 1], encoding: .utf8)) ?? ""
                model.rehearse(text.split(separator: "\n").compactMap { PacketNews(line: String($0)) })
            // As if nobody had looked since so many hours before the start.
            case "--away": model.leave(at: Date().timeIntervalSince1970 - (Double(arguments[i + 1]) ?? 0) * 3600); play(5); model.comeBack()
            case "--wait": play(Double(arguments[i + 1]) ?? 0); continue
            default: continue
            }
            play(1.2)
        }

        // The form for a rule, filled in with one of those to start from.
        if let start = value("--rule") {
            let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1200, height: 900), styleMask: [.titled], backing: .buffered, defer: true)
            let sheet = RuleSheet(Int(start).map { RuleEditorModel.starts[$0].item } ?? Watched(filter: start), model, over: window)
            return try write(sheet.picture(after: 2), to: URL(fileURLWithPath: path))
        }

        let d = MTLTextureDescriptor.texture2DDescriptor(
            pixelFormat: .bgra8Unorm, width: Int(size.x * scale), height: Int(size.y * scale), mipmapped: false)
        d.usage = .renderTarget
        d.storageMode = .shared
        guard let output = renderer.device.makeTexture(descriptor: d) else { throw RendererError.outOfMemory }

        var times: [Double] = []
        for _ in 0..<120 {
            guard let commands = renderer.queue.makeCommandBuffer() else { throw RendererError.noMetal }
            renderer.encode(model, into: output, commands: commands)
            commands.commit()
            commands.waitUntilCompleted()
            if let error = commands.error { throw error }
            times.append((commands.gpuEndTime - commands.gpuStartTime) * 1000)
        }
        times.sort()
        let layouts = (0..<120).map { _ in
            model.simulate(model.step)
            let start = ContinuousClock.now
            model.rebuild()
            return (ContinuousClock.now - start) / .milliseconds(1)
        }.sorted()
        print(String(format: "GPU median %.2f ms, p95 %.2f ms, %d quads. Layout median %.2f ms, p95 %.2f ms, %d in history",
                     times[60], times[114], model.canvas.quads.count, layouts[60], layouts[114], model.tracker.history.count))
        let picture = picture(of: output)
        if let pane = model.pane {
            let form = SettingsPane(.sample).picture(pane, model.section, scale: CGFloat(scale))
            NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: picture)
            form.draw(in: NSRect(x: CGFloat(pane.x * scale), y: CGFloat((size.y - pane.bottom) * scale), width: CGFloat(pane.w * scale), height: CGFloat(pane.h * scale)),
                      from: .zero, operation: .sourceOver, fraction: 1, respectFlipped: false, hints: nil)
        }
        try write(picture, to: URL(fileURLWithPath: path))
    }

    /// A word is either a named key or characters to type.
    static func press(_ word: String, _ model: Monitor) {
        let named: [String: Key] = ["up": .up, "down": .down, "left": .left, "right": .right, "enter": .enter, "esc": .escape, "tab": .tab,
                                    "delete": .backspace, "space": .character(" ")]
        for key in named[word].map({ [$0] }) ?? word.map(Key.character) {
            model.press(key)
            model.rebuild()
        }
    }

    private static func picture(of texture: MTLTexture) -> NSBitmapImageRep {
        let w = texture.width, h = texture.height
        let info = CGImageAlphaInfo.noneSkipFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue
        let context = CGContext(data: nil, width: w, height: h, bitsPerComponent: 8, bytesPerRow: w * 4,
                                space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: info)!
        texture.getBytes(context.data!, bytesPerRow: w * 4, from: MTLRegionMake2D(0, 0, w, h), mipmapLevel: 0)
        return NSBitmapImageRep(cgImage: context.makeImage()!)
    }

    private static func write(_ picture: NSBitmapImageRep, to url: URL) throws {
        try picture.representation(using: .png, properties: [:])!.write(to: url)
    }
}
