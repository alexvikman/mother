import AppKit
import MotherCapture

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private var window: NSWindow?
    private let stats = Stats()
    private var activity: NSObjectProtocol?
    private var desk: InquiryDesk?
    private var archive: Archive?
    private var model: Monitor?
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
        window.appearance = NSAppearance(named: .darkAqua)
        window.minSize = NSSize(width: 1180, height: 720)
        window.collectionBehavior = .fullScreenPrimary
        window.isReleasedWhenClosed = false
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
            let archive = Archive()
            self.archive = archive
            self.model = model
            model.keep(in: archive)
            model.onSavedHistory = { [weak self] in self?.showSavedHistory() }
            desk = InquiryDesk(archive: archive) { [weak self] asker in Task { @MainActor in self?.ask(about: asker) } } watch: { await MainActor.run { model.watch } }
        }
    }

    func applicationWillTerminate(_ notification: Notification) { model?.saveEverything() }

    // MARK: - Saved history

    /// Whether a program, such as Claude, may read what is saved.
    private func ask(about asker: Asker) {
        guard let window, let archive, !waiting.contains(asker) else { return }
        waiting.append(asker)
        let alert = NSAlert()
        alert.messageText = "Let “\(asker.name)” read your network history?"
        alert.informativeText = "It wants to see which apps have used the network during the last 30 days, and which sites and services they have contacted. "
            + "If it is an AI assistant, what it reads is sent to the company behind it.\n\nSigned by: \(asker.signature)\n\nMother remembers your answer. Change it under History, Saved…"
        // Return should not say yes to something this private.
        alert.addButton(withTitle: "Don’t Allow")
        alert.addButton(withTitle: "Allow")
        NSApp.requestUserAttention(.informationalRequest)
        alert.beginSheetModal(for: window) { [weak self] answer in
            archive.remember(asker, mayRead: answer == .alertSecondButtonReturn)
            self?.waiting.removeAll { $0 == asker }
        }
    }

    private func showSavedHistory() {
        guard let window, let archive, let model else { return }
        let alert = NSAlert(), trouble = archive.trouble
        alert.messageText = trouble == nil ? "Mother saves 30 days of history" : "Nothing is being saved"
        var lines = trouble.map { ["\($0).", "If macOS asks about a key named “Mother history”, choose Always Allow."] } ?? []
        if trouble == nil {
            let summary = archive.summary()
            if let since = summary.since {
                lines.append("Saved since \(Date(timeIntervalSince1970: since).formatted(date: .abbreviated, time: .shortened)), \(Int64(summary.bytes).formatted(.byteCount(style: .file))).")
            }
            lines.append("The file never leaves this Mac. Names of apps, sites and addresses in it are encrypted, with a key that macOS only gives to Mother.")
            lines.append(summary.readers.isEmpty ? "No other program may read it." : "May also read it: \(summary.readers.joined(separator: ", ")).")
        }
        alert.informativeText = lines.joined(separator: "\n\n")
        alert.addButton(withTitle: "Done")
        alert.addButton(withTitle: trouble == nil ? "Ask Again Who May Read" : "Try Again")
        alert.addButton(withTitle: "Erase All History…").hasDestructiveAction = true
        alert.beginSheetModal(for: window) { [weak self] answer in
            switch answer {
            case .alertSecondButtonReturn: if trouble == nil { archive.forgetAskers() } else { archive.tryAgain() }
            case .alertThirdButtonReturn: self?.confirmErasing(window, archive, model)
            default: break
            }
        }
    }

    private func confirmErasing(_ window: NSWindow, _ archive: Archive, _ model: Monitor) {
        let alert = NSAlert()
        alert.alertStyle = .critical
        alert.messageText = "Erase all history?"
        alert.informativeText = "This cannot be undone. Mother starts over, and saves what happens from now on."
        alert.addButton(withTitle: "Cancel")
        alert.addButton(withTitle: "Erase").hasDestructiveAction = true
        alert.beginSheetModal(for: window) { answer in
            guard answer == .alertSecondButtonReturn else { return }
            archive.erase()
            model.forgetHistory()
            model.say("All history has been erased.")
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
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
    main.addItem(menu("Mother", [
        NSMenuItem(title: "Hide Mother", action: #selector(NSApplication.hide), keyEquivalent: "h"),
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
    app.mainMenu = makeMenu()
    app.delegate = delegate
    app.run()
}
