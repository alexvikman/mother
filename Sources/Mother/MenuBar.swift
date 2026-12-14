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

    /// An M made of bars, as of traffic. As a template, macOS draws it light on a dark menu bar and dark on a light one.
    static let icon = draw(hasDot: false)
    static let iconWithDot = draw(hasDot: true)

    private static func draw(hasDot: Bool) -> NSImage {
        let image = NSImage(size: NSSize(width: hasDot ? 26 : 18, height: 16), flipped: false) { _ in
            NSColor.black.setFill()
            for (i, bar) in [(1.0, 14.0), (8, 6), (4, 6), (8, 6), (1, 14)].enumerated() {
                NSBezierPath(roundedRect: NSRect(x: Double(i) * 4, y: bar.0, width: 2, height: bar.1), xRadius: 1, yRadius: 1).fill()
            }
            if hasDot { NSBezierPath(ovalIn: NSRect(x: 21, y: 10, width: 5, height: 5)).fill() }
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
