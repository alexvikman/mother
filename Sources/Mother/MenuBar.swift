import AppKit

/// Mother's place in the menu bar: how much goes in and out, the busiest apps, and the way back to the window.
@MainActor
final class MenuBar: NSObject, NSMenuDelegate {
    private let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let monitor: Monitor
    private let show: () -> Void
    /// A newer version that waits to be installed.
    var update: String? {
        didSet { if update != oldValue { item.length = update == nil ? NSStatusItem.squareLength : NSStatusItem.variableLength; item.button?.image = update == nil ? Self.icon : Self.iconWithDot } }
    }
    private let traffic = NSMenuItem(title: "", action: #selector(AppDelegate.showMother), keyEquivalent: "")
    private var apps: [NSMenuItem] = []
    private var timer: Timer?

    init(_ monitor: Monitor, show: @escaping () -> Void) {
        self.monitor = monitor
        self.show = show
        super.init()
        item.button?.image = Self.icon
        item.button?.toolTip = "Mother"
        let menu = NSMenu()
        menu.delegate = self
        item.menu = menu
    }

    func remove() {
        timer?.invalidate()
        NSStatusBar.system.removeStatusItem(item)
    }

    /// A radar shield matching the app icon. As a template, macOS draws it light on a dark menu bar and dark on a light one.
    static let icon = draw(hasDot: false)
    static let iconWithDot = draw(hasDot: true)

    private static func draw(hasDot: Bool) -> NSImage {
        let image = NSImage(size: NSSize(width: hasDot ? 24 : 18, height: 16), flipped: false) { _ in
            let cx = 9.0, cy = 7.9, scale = 14.2
            let center = NSPoint(x: cx, y: 8.25)
            func p(_ x: Double, _ y: Double) -> NSPoint {
                NSPoint(x: cx + (x - 512.0) / 620.0 * scale, y: cy + (508.0 - y) / 620.0 * scale)
            }
            let shield = NSBezierPath()
            shield.move(to: p(494, 210))
            shield.curve(to: p(530, 210), controlPoint1: p(506, 200), controlPoint2: p(518, 200))
            shield.curve(to: p(748, 290), controlPoint1: p(598, 260), controlPoint2: p(676, 282))
            shield.curve(to: p(786, 344), controlPoint1: p(774, 294), controlPoint2: p(786, 314))
            shield.curve(to: p(736, 616), controlPoint1: p(786, 456), controlPoint2: p(772, 544))
            shield.curve(to: p(532, 814), controlPoint1: p(698, 694), controlPoint2: p(622, 768))
            shield.curve(to: p(492, 814), controlPoint1: p(518, 822), controlPoint2: p(506, 822))
            shield.curve(to: p(288, 616), controlPoint1: p(402, 768), controlPoint2: p(326, 694))
            shield.curve(to: p(238, 344), controlPoint1: p(252, 544), controlPoint2: p(238, 456))
            shield.curve(to: p(276, 290), controlPoint1: p(238, 314), controlPoint2: p(250, 294))
            shield.curve(to: p(494, 210), controlPoint1: p(348, 282), controlPoint2: p(426, 260))
            shield.close()

            // Soft sweep sector clipped to the shield interior.
            NSGraphicsContext.saveGraphicsState()
            shield.addClip()
            let wedge = NSBezierPath()
            wedge.move(to: center)
            wedge.appendArc(withCenter: center, radius: 6.2, startAngle: 44, endAngle: 120, clockwise: false)
            wedge.close()
            NSColor.black.withAlphaComponent(0.26).setFill()
            wedge.fill()
            NSGraphicsContext.restoreGraphicsState()

            // Shield outline.
            NSColor.black.setStroke()
            shield.lineWidth = 1.45
            shield.lineJoinStyle = .round
            shield.stroke()

            // Concentric radar ring.
            let ring = NSBezierPath(ovalIn: NSRect(x: center.x - 3.4, y: center.y - 3.4, width: 6.8, height: 6.8))
            ring.lineWidth = 0.95
            NSColor.black.withAlphaComponent(0.85).setStroke()
            ring.stroke()

            // Leading radar beam and center pivot.
            let beam = NSBezierPath()
            beam.move(to: center)
            beam.line(to: NSPoint(x: center.x + 3.45, y: center.y + 3.35))
            beam.lineWidth = 1.3
            beam.lineCapStyle = .round
            NSColor.black.setStroke()
            beam.stroke()

            NSColor.black.setFill()
            NSBezierPath(ovalIn: NSRect(x: center.x - 1.15, y: center.y - 1.15, width: 2.3, height: 2.3)).fill()

            if hasDot { NSBezierPath(ovalIn: NSRect(x: 19.2, y: 10.8, width: 4.5, height: 4.5)).fill() }
            return true
        }
        image.isTemplate = true
        image.accessibilityDescription = hasDot ? "Mother, update available" : "Mother"
        return image
    }

    // MARK: - The menu

    /// Made when it opens, so that it costs nothing the rest of the time.
    func menuNeedsUpdate(_ menu: NSMenu) {
        // Mother's windows are always dark, but this belongs with the other menus up there.
        menu.appearance = NSAppearance(named: UserDefaults.standard.string(forKey: "AppleInterfaceStyle") == "Dark" ? .darkAqua : .aqua)
        menu.removeAllItems()
        apps = monitor.busiest(5).map { name in
            let app = NSMenuItem(title: name, action: #selector(showApp), keyEquivalent: "")
            app.target = self
            app.representedObject = name
            return app
        }
        if let update {
            menu.addItem(NSMenuItem(title: "Update to Mother \(update)…", action: #selector(AppDelegate.lookForUpdates), keyEquivalent: ""))
            menu.addItem(.separator())
        }
        menu.addItem(traffic)
        if !apps.isEmpty { menu.addItem(.separator()) }
        apps.forEach(menu.addItem)
        menu.addItem(.separator())
        menu.addItem(NSMenuItem(title: "Show Mother", action: #selector(AppDelegate.showMother), keyEquivalent: ""))
        menu.addItem(NSMenuItem(title: "Settings", action: #selector(AppDelegate.showSettings), keyEquivalent: ""))
        menu.addItem(.separator())
        menu.addItem(NSMenuItem(title: "Quit Mother", action: #selector(NSApplication.terminate), keyEquivalent: ""))
        refresh()
    }

    func menuWillOpen(_ menu: NSMenu) {
        let timer = Timer(timeInterval: 0.5, repeats: true) { [weak self] _ in MainActor.assumeIsolated { self?.refresh() } }
        // Also while the menu is followed by the mouse.
        RunLoop.main.add(timer, forMode: .common)
        self.timer = timer
    }

    func menuDidClose(_ menu: NSMenu) { timer?.invalidate(); timer = nil }

    /// The apps keep their places while the menu is open, or one would click on the wrong one.
    private func refresh() {
        let total = monitor.totalRates
        let text = NSMutableAttributedString()
        for (arrow, color, rate) in [("↓", NSColor.systemGreen, total.down), ("\t↑", .systemBlue, total.up)] {
            text.append(NSAttributedString(string: arrow, attributes: Self.amount(color)))
            text.append(NSAttributedString(string: " " + Format.rate(rate), attributes: Self.amount(.labelColor)))
        }
        traffic.attributedTitle = text
        for app in apps {
            guard let name = app.representedObject as? String else { continue }
            let text = NSMutableAttributedString(string: Self.short(name), attributes: Self.amount(.labelColor))
            text.append(NSAttributedString(string: "\t\(Format.rate(monitor.rate(of: name)))", attributes: Self.amount(.secondaryLabelColor)))
            app.attributedTitle = text
        }
    }

    private static func short(_ name: String) -> String { name.count > 24 ? name.prefix(23) + "…" : name }

    private static func amount(_ color: NSColor) -> [NSAttributedString.Key: Any] {
        let columns = NSMutableParagraphStyle()
        columns.tabStops = [NSTextTab(textAlignment: .right, location: 250)]
        let size = NSFont.menuFont(ofSize: 0).pointSize
        return [.font: NSFont.monospacedDigitSystemFont(ofSize: size, weight: .regular), .foregroundColor: color, .paragraphStyle: columns]
    }

    @objc private func showApp(_ sender: NSMenuItem) {
        if let name = sender.representedObject as? String { monitor.show(app: name) }
        show()
    }
}
