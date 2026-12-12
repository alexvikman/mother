import AppKit
import MotherCapture

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    private var window: NSWindow?
    private let stats = Stats()
    private var activity: NSObjectProtocol?
    private var desk: InquiryDesk?
    private var archive: Archive?
    private var model: Monitor?
    private var settings: SettingsWindow?
    private var menuBar: MenuBar?
    private var hidesAfterFullScreen = false
    /// Programs the user is being asked about.
    private var waiting: [Asker] = []

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Otherwise macOS slows the app down when it is hidden, and the graphs get holes.
        activity = ProcessInfo.processInfo.beginActivity(options: .userInitiatedAllowingIdleSystemSleep, reason: "Watching network traffic")
        let screen = NSScreen.main
        let area = screen?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        let window = NSWindow(contentRect: area.insetBy(dx: area.width * 0.04, dy: area.height * 0.04),
                              styleMask: [.titled, .closable, .miniaturizable, .resizable],
                              backing: .buffered, defer: false)
        window.title = "Mother"
        window.titlebarAppearsTransparent = true
        // The title bar takes the background colour, so window and content read as one surface.
        let c = Palette.background
        window.backgroundColor = NSColor(srgbRed: CGFloat(c.x), green: CGFloat(c.y), blue: CGFloat(c.z), alpha: 1)
        window.minSize = NSSize(width: 1180, height: 720)
        window.collectionBehavior = .fullScreenPrimary
        window.isReleasedWhenClosed = false
        window.delegate = self
        do {
            let view = try ConsoleView(frame: NSRect(origin: .zero, size: window.contentLayoutRect.size),
                                    scale: screen?.backingScaleFactor ?? 2)
            if CommandLine.arguments.contains("--stats") {
                let stats = stats
                view.onFrame = { stats.frame($0) }
                stats.start()
            }
            if let i = CommandLine.arguments.firstIndex(of: "--keys"), i + 1 < CommandLine.arguments.count {
                CommandLine.arguments[i + 1].split(separator: " ").forEach { Headless.press(String($0), view.model) }
            }
            window.contentView = view
            window.makeFirstResponder(view)
        } catch {
            let alert = NSAlert()
            alert.messageText = "Mother could not start its graphics"
            alert.informativeText = "\(error)"
            alert.runModal()
            return NSApp.terminate(nil)
        }
        // For measuring while someone else is using the keyboard.
        if CommandLine.arguments.contains("--no-focus") {
            // On top, as a window that is covered draws nothing.
            window.level = .floating
            window.orderFrontRegardless()
        } else {
            window.makeKeyAndOrderFront(nil)
            NSApp.activate()
        }
        self.window = window
        if let model = (window.contentView as? ConsoleView)?.model, !model.isSimulated {
            model.offerHelper()
            let archive = Archive(days: Preferences.days)
            self.archive = archive
            self.model = model
            model.keep(in: archive)
            model.onSavedHistory = { [weak self] in self?.showSettings(nil) }
            updateMenuBar()
            desk = InquiryDesk(archive: archive) { [weak self] asker in Task { @MainActor in self?.ask(about: asker) } } watch: { await MainActor.run { model.watch } }
        }
    }

    func applicationWillTerminate(_ notification: Notification) { model?.saveEverything() }

    // MARK: - Who may read the history

    /// Whether a program, such as Claude, may read what is saved.
    private func ask(about asker: Asker) {
        guard let window, let archive, !waiting.contains(asker) else { return }
        waiting.append(asker)
        let alert = NSAlert()
        alert.messageText = "Let “\(asker.name)” read your network history?"
        alert.informativeText = "It wants to see which apps have used the network during the last \(archive.days == 0 ? Archive.mostDays : archive.days) days, and which sites and services they have contacted. "
            + "If it is an AI assistant, what it reads is sent to the company behind it.\n\nSigned by: \(asker.signature)\n\nMother remembers your answer. Change it in Settings."
        // Return should not say yes to something this private.
        alert.addButton(withTitle: "Don’t Allow")
        alert.addButton(withTitle: "Allow")
        if !window.isVisible { window.orderFront(nil) }
        NSApp.requestUserAttention(.informationalRequest)
        alert.beginSheetModal(for: window) { [weak self] answer in
            archive.remember(asker, mayRead: answer == .alertSecondButtonReturn)
            self?.waiting.removeAll { $0 == asker }
        }
    }

    // MARK: - Settings and About

    @objc func showSettings(_ sender: Any?) {
        if settings == nil {
            let contents = SettingsModel(model, archive)
            contents.onMenuBar = { [weak self] in self?.updateMenuBar() }
            settings = SettingsWindow(contents)
        }
        settings?.show()
    }

    @objc func showAbout(_ sender: Any?) {
        NSApp.orderFrontStandardAboutPanel(options: [.credits: About.credits(countries: model?.countriesFrom)])
        NSApp.activate()
    }

    @objc func showMother(_ sender: Any?) {
        NSApp.activate()
        window?.makeKeyAndOrderFront(nil)
    }

    private func updateMenuBar() {
        if !Preferences.showsInMenuBar { menuBar?.remove(); menuBar = nil }
        else if menuBar == nil, let model { menuBar = MenuBar(model) { [weak self] in self?.showMother(nil) } }
    }

    /// A click in the Dock brings the window back.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        if window?.isVisible == false, window?.isMiniaturized == false { showMother(nil) }
        return true
    }

    /// Hides the window instead when Mother goes on without it. A Metal view whose window has been closed never draws again.
    func windowShouldClose(_ sender: NSWindow) -> Bool {
        guard Preferences.staysOpen, model != nil else { return true }
        // Hiding it in full screen would leave an empty space behind.
        if sender.styleMask.contains(.fullScreen) { hidesAfterFullScreen = true; sender.toggleFullScreen(nil) } else { sender.orderOut(nil) }
        return false
    }

    func windowDidExitFullScreen(_ notification: Notification) {
        if hidesAfterFullScreen { hidesAfterFullScreen = false; window?.orderOut(nil) }
    }

    /// Settings left open should not keep Mother running.
    func windowWillClose(_ notification: Notification) { NSApp.terminate(nil) }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}

@MainActor
func makeMenu() -> NSMenu {
    func menu(_ title: String, _ items: [NSMenuItem]) -> NSMenuItem {
        let item = NSMenuItem()
        item.submenu = NSMenu(title: title)
        items.forEach { item.submenu?.addItem($0) }
        return item
    }
    let fullScreen = NSMenuItem(title: "Enter Full Screen", action: #selector(NSWindow.toggleFullScreen), keyEquivalent: "f")
    fullScreen.keyEquivalentModifierMask = [.command, .control]
    let main = NSMenu()
    let hideOthers = NSMenuItem(title: "Hide Others", action: #selector(NSApplication.hideOtherApplications), keyEquivalent: "h")
    hideOthers.keyEquivalentModifierMask = [.command, .option]
    main.addItem(menu("Mother", [
        NSMenuItem(title: "About Mother", action: #selector(AppDelegate.showAbout), keyEquivalent: ""),
        .separator(),
        NSMenuItem(title: "Settings…", action: #selector(AppDelegate.showSettings), keyEquivalent: ","),
        .separator(),
        NSMenuItem(title: "Hide Mother", action: #selector(NSApplication.hide), keyEquivalent: "h"),
        hideOthers,
        NSMenuItem(title: "Show All", action: #selector(NSApplication.unhideAllApplications), keyEquivalent: ""),
        .separator(),
        NSMenuItem(title: "Quit Mother", action: #selector(NSApplication.terminate), keyEquivalent: "q"),
    ]))
    main.addItem(menu("Edit", [
        NSMenuItem(title: "Copy", action: #selector(ConsoleView.copy(_:)), keyEquivalent: "c"),
        NSMenuItem(title: "Paste", action: #selector(ConsoleView.paste), keyEquivalent: "v"),
    ]))
    main.addItem(menu("Window", [
        NSMenuItem(title: "Close", action: #selector(NSWindow.performClose), keyEquivalent: "w"),
        NSMenuItem(title: "Minimise", action: #selector(NSWindow.performMiniaturize), keyEquivalent: "m"),
        fullScreen,
        .separator(),
        NSMenuItem(title: "Show Mother", action: #selector(AppDelegate.showMother), keyEquivalent: "0"),
    ]))
    return main
}

if CommandLine.arguments.contains("--mcp") {
    MCPServer().run()
} else if CommandLine.arguments.contains("--snapshot") {
    do {
        try Headless.run(CommandLine.arguments)
    } catch {
        FileHandle.standardError.write(Data("Snapshot failed: \(error)\n".utf8))
        exit(1)
    }
} else {
    let app = NSApplication.shared
    let delegate = AppDelegate()
    app.setActivationPolicy(.regular)
    app.appearance = NSAppearance(named: .darkAqua)
    app.mainMenu = makeMenu()
    app.delegate = delegate
    app.run()
}
