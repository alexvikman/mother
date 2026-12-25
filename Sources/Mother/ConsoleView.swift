import AppKit
import MetalKit

/// The window's view. Draws only when something changed, and not at all while the window cannot be seen.
final class ConsoleView: MTKView, MTKViewDelegate {
    private let renderer: Renderer
    let model: Monitor
    private var isShown = true
    private var scrolled = 0.0
    private var lastTick = ContinuousClock.now
    private var traffic: Timer?, rain: Timer?
    private var observers: [NSObjectProtocol] = []
    /// When the form in Settings comes, goes or has to move.
    var onPane: (() -> Void)?
    private var pane: (place: Rect?, section: SettingsSection) = (nil, .general)
    var onFrame: (@Sendable (_ gpuMilliseconds: Double) -> Void)?

    init(frame: NSRect, scale: CGFloat) throws {
        renderer = try Renderer(scale: scale, outputFormat: .bgra8Unorm)
        model = Monitor(size: SIMD2(Float(frame.width), Float(frame.height)), fonts: renderer.fonts, simulated: CommandLine.arguments.contains("--demo"),
                        seed: UInt64(Date().timeIntervalSince1970))
        super.init(frame: frame, device: renderer.device)
        colorPixelFormat = .bgra8Unorm
        colorspace = CGColorSpace(name: CGColorSpace.sRGB)
        framebufferOnly = true
        delegate = self
        isPaused = true
        enableSetNeedsDisplay = true
        model.onChange = { [weak self] in
            if let self, self.isShown { self.needsDisplay = true }
        }

        model.onCopy = {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString($0, forType: .string)
        }

        // Traffic goes on while the picture rests, just as the real filter will.
        let timer = Timer(timeInterval: model.step, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.tick() }
        }
        timer.tolerance = model.step * 0.1
        RunLoop.main.add(timer, forMode: .common)
        traffic = timer
    }

    @available(*, unavailable) required init(coder: NSCoder) { fatalError() }

    override var isFlipped: Bool { true }
    override var acceptsFirstResponder: Bool { true }

    override func viewWillMove(toWindow newWindow: NSWindow?) {
        super.viewWillMove(toWindow: newWindow)
        if newWindow == nil {
            traffic?.invalidate(); traffic = nil
            rain?.invalidate(); rain = nil
            for observer in observers { NotificationCenter.default.removeObserver(observer) }
            observers.removeAll()
        }
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        guard let window, observers.isEmpty else { return }
        let center = NotificationCenter.default
        observers.append(center.addObserver(forName: NSWindow.didChangeOcclusionStateNotification,
                                            object: window, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.visibilityChanged() }
        })
        // Hiding the app does not reliably arrive as an occlusion change, so listen for both.
        for name in [NSApplication.didHideNotification, NSApplication.didUnhideNotification] {
            observers.append(center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.visibilityChanged() }
            })
        }
        addTrackingArea(NSTrackingArea(rect: .zero, options: [.mouseMoved, .mouseEnteredAndExited, .activeInKeyWindow, .inVisibleRect],
                                       owner: self))
    }

    /// The window has come to a display with more or fewer pixels, where the letters have to be drawn anew to be sharp.
    override func viewDidChangeBackingProperties() {
        super.viewDidChangeBackingProperties()
        guard let scale = window?.backingScaleFactor, Float(scale) != renderer.fonts[0].scale, (try? renderer.use(Palette.theme, scale: scale)) != nil else { return }
        model.themeChanged(from: Palette.colors, fonts: renderer.fonts)
        needsDisplay = true
    }

    /// Changes how everything looks, at once.
    func wear(_ theme: Theme) {
        do { try renderer.use(theme) } catch { return model.say("The theme could not be used: \(error)", Palette.amber) }
        let old = Palette.colors
        Palette.theme = theme
        model.themeChanged(from: old, fonts: renderer.fonts)
        model.say(theme.greeting)
        moveRain()
    }

    /// The only thing that moves by itself, so it costs the most. Not while nobody can see it, and not for those who want things still or the battery to last.
    private func moveRain() {
        let moves = Palette.theme.isMoving && isShown && !NSWorkspace.shared.accessibilityDisplayShouldReduceMotion && !ProcessInfo.processInfo.isLowPowerModeEnabled
        guard moves != (rain != nil) else { return }
        rain?.invalidate()
        rain = nil
        guard moves else { return }
        let timer = Timer(timeInterval: 1 / 12, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.renderer.steps &+= 1
                self.needsDisplay = true
            }
        }
        timer.tolerance = 1 / 60
        RunLoop.main.add(timer, forMode: .common)
        rain = timer
    }

    private func tick() {
        moveRain()
        let now = ContinuousClock.now
        let elapsed = (now - lastTick) / .seconds(1)
        lastTick = now
        // Made-up traffic has no reason to catch up after a pause.
        model.simulate(model.isSimulated ? min(elapsed, 0.5) : elapsed)
    }

    private func visibilityChanged() {
        let visible = !NSApp.isHidden && (window?.occlusionState.contains(.visible) ?? false)
        guard isShown != visible else { return }
        isShown = visible
        moveRain()
        if visible { needsDisplay = true } else { releaseDrawables(); renderer.rest() }
    }

    // MARK: - Drawing

    func mtkView(_ view: MTKView, drawableSizeWillChange size: CGSize) {
        model.resize(SIMD2(Float(bounds.width), Float(bounds.height)))
        needsDisplay = true
    }

    func draw(in view: MTKView) {
        guard isShown else { return }
        model.rebuild()
        if model.pane != pane.place || model.section != pane.section {
            pane = (model.pane, model.section)
            // Views should not be moved in the middle of drawing.
            DispatchQueue.main.async { [weak self] in self?.onPane?() }
        }
        guard let drawable = currentDrawable, let commands = renderer.queue.makeCommandBuffer() else { return }
        renderer.encode(model, into: drawable.texture, commands: commands)
        if let onFrame {
            commands.addCompletedHandler { onFrame(($0.gpuEndTime - $0.gpuStartTime) * 1000) }
        }
        commands.present(drawable)
        commands.commit()
    }

    // MARK: - Input

    private func point(_ event: NSEvent) -> SIMD2<Float> {
        let p = convert(event.locationInWindow, from: nil)
        return Palette.theme.bend(SIMD2(Float(p.x), Float(p.y)), in: model.size)
    }

    override func mouseMoved(with event: NSEvent) { model.move(to: point(event)) }
    override func mouseExited(with event: NSEvent) { model.move(to: nil) }
    override func mouseDown(with event: NSEvent) { model.click(point(event)) }
    override func mouseDragged(with event: NSEvent) { model.drag(to: point(event)) }
    override func mouseUp(with event: NSEvent) { model.release() }

    override func scrollWheel(with event: NSEvent) {
        // Trackpads report points, mouse wheels report lines.
        scrolled -= event.scrollingDeltaY / (event.hasPreciseScrollingDeltas ? Double(Monitor.rowHeight) : 0.5)
        let lines = Int(scrolled)
        guard lines != 0 else { return }
        scrolled -= Double(lines)
        model.scroll(by: lines)
    }

    override func keyDown(with event: NSEvent) {
        guard event.modifierFlags.isDisjoint(with: [.command, .control]) else {
            return super.keyDown(with: event)
        }
        let key: Key
        switch event.keyCode {
        case 36, 76: key = .enter
        case 51, 117: key = .backspace
        case 53: key = .escape
        case 48: key = event.modifierFlags.contains(.shift) ? .backTab : .tab
        case 123: key = .left
        case 124: key = .right
        case 126: key = .up
        case 125: key = .down
        case 116: key = .pageUp
        case 121: key = .pageDown
        case 115: key = .home
        case 119: key = .end
        default:
            guard let text = event.characters else {
                return super.keyDown(with: event)
            }
            return text.forEach { model.press(.character($0)) }
        }
        model.press(key)
    }

    @objc func copy(_ sender: Any?) { model.copySelection() }

    /// Pastes into the filter or the command line. Elsewhere, letters are commands and must not come from a paste.
    @objc func paste(_ sender: Any?) {
        guard model.isTyping, let text = NSPasteboard.general.string(forType: .string) else { return }
        text.filter { !$0.isNewline }.forEach { model.press(.character($0)) }
    }
}
