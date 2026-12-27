import AppKit
import MotherCapture
import MotherCore
import UniformTypeIdentifiers

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, NSMenuItemValidation {
    private var window: NSWindow?
    private let stats = Stats()
    private var activity: NSObjectProtocol?
    private var desk: InquiryDesk?
    private var archive: Archive?
    private var model: Monitor?
    private var settings: SettingsPane?
    private var menuBar: MenuBar?
    private var updater: Updater?
    private var notifier: Notifier?
    private var lists: ListKeeper?
    private var presence: Presence?
    private var hidesAfterFullScreen = false
    /// Programs the user is being asked about.
    private var waiting: [Asker] = [], suggested: Set<Proposal> = []
    /// Suggested in privacy mode, which the question would have broken.
    private var postponed: [Proposal] = []
    private let proposals = Proposals()
    private var rule: RuleSheet?
    private let permits = Permits()
    /// What macOS saves the size and place of the window under.
    private static let place = "Mother"

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Otherwise macOS slows the app down when it is hidden, and the graphs get holes.
        activity = ProcessInfo.processInfo.beginActivity(options: .userInitiatedAllowingIdleSystemSleep, reason: "Watching network traffic")
        let screen = NSScreen.main
        let area = screen?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        // Enough for every column. On a wide display the rest would only make it harder to follow a line across.
        let size = NSSize(width: min(area.width * 0.92, 1720), height: min(area.height * 0.92, 1000))
        let window = NSWindow(contentRect: NSRect(x: area.midX - size.width / 2, y: area.midY - size.height / 2, width: size.width, height: size.height),
                              styleMask: [.titled, .closable, .miniaturizable, .resizable],
                              backing: .buffered, defer: false)
        window.title = "Mother"
        window.titlebarAppearsTransparent = true
        Palette.theme = Preferences.theme
        paintTitleBar(window)
        window.minSize = NSSize(width: 1180, height: 720)
        // As it was left last time, if it has been.
        window.setFrameUsingName(Self.place)
        window.collectionBehavior = .fullScreenPrimary
        window.isReleasedWhenClosed = false
        // macOS would save pictures of it.
        window.isRestorable = false
        window.delegate = self
        do {
            let view = try ConsoleView(frame: NSRect(origin: .zero, size: window.contentLayoutRect.size),
                                    scale: window.backingScaleFactor)
            if Headless.isAllowed, CommandLine.arguments.contains("--stats") {
                let stats = stats
                view.onFrame = { stats.frame($0) }
                stats.start()
            }
            if Headless.isAllowed, let i = CommandLine.arguments.firstIndex(of: "--keys"), i + 1 < CommandLine.arguments.count {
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
        if Headless.isAllowed, CommandLine.arguments.contains("--no-focus") {
            // On top, as a window that is covered draws nothing.
            window.level = .floating
            window.orderFrontRegardless()
        } else {
            window.makeKeyAndOrderFront(nil)
            NSApp.activate()
        }
        self.window = window
        (window.contentView as? ConsoleView)?.onPane = { [weak self] in self?.placeSettings() }
        let shown = (window.contentView as? ConsoleView)?.model
        shown?.onTheme = { [weak self] in self?.wear($0) }
        shown?.onEditRule = { [weak self, weak shown, weak window] item in
            guard let shown, let window, window.attachedSheet == nil else { return }
            let sheet = RuleSheet(item, shown, over: window)
            self?.rule = sheet
            sheet.show(over: window) { [weak self] in self?.rule = nil }
        }
        if let model = (window.contentView as? ConsoleView)?.model, !model.isSimulated {
            model.hideNames(Preferences.hidesNames)
            model.onHidesNames = { [weak self] hides in
                Preferences.hidesNames = hides
                guard !hides, let self else { return }
                let waiting = postponed
                postponed = []
                waiting.forEach { self.ask(about: $0) }
            }
            model.offerHelper()
            let archive = Archive(days: Preferences.days)
            self.archive = archive
            self.model = model
            model.keep(in: archive)
            model.onSavedHistory = { [weak model] in model?.show(.history) }
            updateMenuBar()
            desk = InquiryDesk(archive: archive, permits: permits, proposals: proposals) { [weak self] asker in Task { @MainActor in self?.ask(about: asker) } }
                suggests: { [weak self] proposal in Task { @MainActor in self?.ask(about: proposal) } } watch: { await MainActor.run { model.watch } }
            // Left by a Mother that did not end as it should, unless there is another one open.
            if desk != nil { model.recorder.discard() }
            let updater = Updater { [weak self] in
                self?.showMother(nil)
                return self?.window
            } isBusy: { [weak model] in model?.recorder.isActive == true ? "Stop the recording first." : nil }
            updater.onChange = { [weak self] in self?.menuBar?.update = self?.updater?.waiting }
            self.updater = updater
            if let version = Updater.justInstalled() { model.say("Mother has been updated to \(version).") }
            updater.start()
            let notifier = Notifier { [weak self, weak model] alert in
                self?.showMother(nil)
                model?.show(alert)
            }
            model.onAlerts = { [weak notifier] in notifier?.tell($0) }
            self.notifier = notifier
            let lists = ListKeeper(archive) { [weak model] in model?.listsChanged() }
            lists.start()
            self.lists = lists
            presence = Presence { [weak model] isAway in if isAway { if model?.isSimulated == false { model?.leave() } } else { model?.comeBack(tells: Preferences.tellsOfAbsence) } }
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        if let window, !window.styleMask.contains(.fullScreen) { window.saveFrame(usingName: Self.place) }
        model?.saveEverything()
        // Unconditionally clean up any pending recording (even if tcpdump already exited while a save sheet is open).
        model?.recorder.discard()
    }

    // MARK: - Files

    private var console: Monitor? { (window?.contentView as? ConsoleView)?.model }

    /// Saves what the list shows, with the filter and the history as they are.
    @objc func exportConnections(_ sender: Any?) {
        guard let window, let console else { return }
        showMother(nil)
        let list = console.shown, panel = NSSavePanel()
        panel.allowedContentTypes = [.commaSeparatedText, .json]
        panel.showsContentTypes = true
        panel.nameFieldStringValue = "Connections \(Self.stamp())"
        panel.message = list.count == 1 ? "Saves the connection shown in Overview." : "Saves the \(list.count) connections shown in Overview."
        if console.hidesNames { panel.message += " Privacy mode is on, so the names are made up." }
        panel.beginSheetModal(for: window) { [weak self] answer in
            guard answer == .OK, let url = panel.url else { return }
            do {
                try (url.pathExtension.lowercased() == "json" ? Export.json(list) : Export.csv(list)).write(to: url, options: .atomic)
                console.say("Saved \(url.lastPathComponent).")
            } catch { self?.complain("The connections could not be saved", error.localizedDescription) }
        }
    }

    @objc func toggleRecording(_ sender: Any?) {
        guard let window, let model else { return }
        if model.recorder.isActive { return model.recorder.stop() }
        showMother(nil)
        let alert = NSAlert()
        alert.messageText = "Record everything this Mac sends and receives?"
        alert.informativeText = "The file can be opened in Wireshark. It holds whole packets, also passwords and messages that are sent without encryption, so be careful with whom you share it.\n\n"
            + "macOS asks for an administrator’s password. Recording ends when you stop it, or after \(Recorder.mostSeconds / 60) minutes."
        alert.addButton(withTitle: "Record")
        alert.addButton(withTitle: "Cancel")
        alert.beginSheetModal(for: window) { [weak self] answer in
            guard answer == .alertFirstButtonReturn, let self else { return }
            model.recorder.onEnd = { [weak self] in self?.recordingEnded($0) }
            model.recorder.start()
        }
    }

    private func recordingEnded(_ outcome: Recorder.Outcome) {
        switch outcome {
        case .finished(let file): keep(file)
        case .declined: break
        case .failed(let reason): complain("The recording did not work", reason)
        }
    }

    /// Asks where the recording should go.
    private func keep(_ file: URL) {
        guard let window, let model else { return }
        showMother(nil)
        let panel = NSSavePanel()
        panel.allowedContentTypes = [UTType(filenameExtension: "pcapng") ?? .data]
        panel.nameFieldStringValue = "Recording \(Self.stamp())"
        panel.beginSheetModal(for: window) { [weak self] answer in
            guard let self else { return }
            guard answer == .OK, let url = panel.url else {
                let alert = NSAlert()
                alert.messageText = "Delete the recording?"
                alert.addButton(withTitle: "Save…")
                alert.addButton(withTitle: "Delete")
                return alert.beginSheetModal(for: window) { [weak self] answer in
                    if answer == .alertSecondButtonReturn { model.recorder.discard() } else { self?.keep(file) }
                }
            }
            do {
                let files = FileManager.default
                if files.fileExists(atPath: url.path) {
                    // Stage on the destination volume and atomically replace so an existing file is never deleted before the write succeeds.
                    let staging = try files.url(for: .itemReplacementDirectory, in: .userDomainMask, appropriateFor: url, create: true)
                    defer { try? files.removeItem(at: staging) }
                    let staged = staging.appending(path: url.lastPathComponent)
                    try files.copyItem(at: file, to: staged)
                    _ = try files.replaceItemAt(url, withItemAt: staged)
                    try? files.removeItem(at: file)
                } else {
                    try files.moveItem(at: file, to: url)
                }
                model.say("Saved \(url.lastPathComponent).")
            } catch {
                let alert = NSAlert()
                alert.messageText = "The recording could not be saved"
                alert.informativeText = error.localizedDescription
                alert.addButton(withTitle: "Try Another Location…")
                alert.addButton(withTitle: "Delete")
                alert.beginSheetModal(for: window) { [weak self] answer in
                    if answer == .alertFirstButtonReturn { self?.keep(file) } else { model.recorder.discard() }
                }
            }
        }
    }

    private func complain(_ title: String, _ reason: String) {
        guard let window else { return }
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = reason
        alert.beginSheetModal(for: window)
    }

    /// Without colons, which Finder shows as slashes.
    private static func stamp() -> String {
        let writer = DateFormatter()
        writer.locale = Locale(identifier: "en_US_POSIX")
        writer.dateFormat = "yyyy-MM-dd HH.mm"
        return writer.string(from: Date())
    }

    func validateMenuItem(_ item: NSMenuItem) -> Bool {
        let isFree = window?.attachedSheet == nil
        switch item.action {
        case #selector(exportConnections): return console != nil && isFree
        case #selector(toggleRecording):
            let isActive = model?.recorder.isActive == true
            item.title = isActive ? "Stop Recording" : "Record Packets for Wireshark…"
            // Made-up traffic has no packets. One that has ended has to be saved first.
            return model != nil && (isActive || isFree) && model?.recorder.state != .asking && model?.recorder.state != .stopping
        case #selector(lookForUpdates):
            item.title = updater?.waiting.map { "Update to Mother \($0)…" } ?? "Check for Updates…"
            switch updater?.state { case nil, .looking, .installing: return false; default: return Updater.canLook && isFree }
        case #selector(showAbsence): return model?.awayReport != nil
        case #selector(chooseTheme):
            item.state = item.representedObject as? String == Palette.theme.rawValue ? .on : .off
            return console != nil
        case #selector(toggleNames):
            item.state = console?.hidesNames == true ? .on : .off
            // What is open on top of the window would go on showing names.
            return console != nil && window?.attachedSheet == nil
        default: return true
        }
    }

    /// It takes the background colour, so window and content read as one surface. Bent glass has black around it.
    private func paintTitleBar(_ window: NSWindow) {
        let c = Palette.theme.bend > 0 ? .zero : Palette.background
        window.backgroundColor = NSColor(srgbRed: CGFloat(c.x), green: CGFloat(c.y), blue: CGFloat(c.z), alpha: 1)
    }

    private func wear(_ theme: Theme) {
        guard let window, let view = window.contentView as? ConsoleView else { return }
        view.wear(theme)
        // As it was, if it could not be used.
        Preferences.theme = Palette.theme
        paintTitleBar(window)
        settings?.model.refresh()
    }

    @objc func chooseTheme(_ sender: NSMenuItem) {
        if let theme = (sender.representedObject as? String).flatMap(Theme.init(rawValue:)) { wear(theme) }
    }

    @objc func toggleNames(_ sender: Any?) {
        guard let console else { return }
        console.hideNames(!console.hidesNames)
    }

    @objc func showAbsence(_ sender: Any?) {
        showMother(nil)
        model?.showAbsence()
    }

    @objc func lookForUpdates(_ sender: Any?) { updater?.lookByHand() }

    // MARK: - Who may ask

    /// Whether a program, such as Claude, may see the traffic and what is saved.
    private func ask(about asker: Asker) {
        guard let window, let archive, !waiting.contains(asker) else { return }
        waiting.append(asker)
        let alert = NSAlert()
        alert.messageText = "Let “\(asker.name)” see your network traffic?"
        alert.informativeText = "It wants to see which apps use the network and which sites and services they contact, now and during the last \(archive.days == 0 ? Archive.mostDays : archive.days) days. "
            + "If it is an AI assistant, what it reads is sent to the company behind it.\n\nSigned by: \(asker.signature)\n\nYour answer lasts until it ends, and Mother asks again the next time it runs. If you have not just asked it about your traffic, say no."
        // Return should not say yes to something this private.
        alert.addButton(withTitle: "Don’t Allow")
        alert.addButton(withTitle: "Allow This Session")
        if !window.isVisible { window.orderFront(nil) }
        NSApp.requestUserAttention(.informationalRequest)
        alert.beginSheetModal(for: window) { [weak self] answer in
            self?.permits.answer(asker, answer == .alertSecondButtonReturn)
            self?.waiting.removeAll { $0 == asker }
        }
    }

    /// Whether to add a rule that an assistant has suggested.
    private func ask(about proposal: Proposal) {
        guard let model, proposals.isWaiting(proposal) else { return }
        guard !model.hidesNames else {
            if !postponed.contains(proposal) { postponed.append(proposal) }
            return model.say("A rule has been suggested. Mother asks when privacy mode is off.", Palette.amber)
        }
        guard suggested.insert(proposal).inserted else { return }
        Task { [weak self] in
            // So that the user can see what they say yes to.
            let trial = await self?.model?.trial(of: proposal.item)
            self?.ask(about: proposal, trial)
        }
    }

    private func ask(about proposal: Proposal, _ trial: RuleTrial?) {
        guard let window, let model, proposals.isWaiting(proposal) else { return _ = suggested.remove(proposal) }
        // It can have been turned on while what is saved was gone through.
        guard !model.hidesNames else { suggested.remove(proposal); return ask(about: proposal) }
        let alert = NSAlert(), item = proposal.item, blocks = item.action == .block
        alert.messageText = "Add a rule that “\(proposal.asker.name)” suggests?"
        alert.informativeText = (blocks ? "Block when " : "Tell me when ") + item.condition + ".\n\n"
            + (blocks ? "Mother cannot block real traffic yet. Until then it only shows what the rule would have stopped." : "Mother tells you at most once a day\(item.event == .contact ? " for each app" : "").")
            + (trial.map { " Going by what is saved: \($0.summary)" } ?? "") + "\n\nYou can change it or take it away under Rules."
        alert.addButton(withTitle: "Don’t Add")
        alert.addButton(withTitle: "Add Rule")
        if !window.isVisible { window.orderFront(nil) }
        NSApp.requestUserAttention(.informationalRequest)
        alert.beginSheetModal(for: window) { [weak self] answer in
            self?.proposals.answer(proposal, answer != .alertSecondButtonReturn ? .declined : model.watch(item) || model.watchlist.all.contains(where: item.isSame) ? .added : .full)
            self?.suggested.remove(proposal)
        }
    }

    // MARK: - Settings and About

    @objc func showSettings(_ sender: Any?) {
        showMother(nil)
        console?.mode = .normal
        console?.show(.settings)
    }

    private func placeSettings() {
        guard let view = window?.contentView as? ConsoleView, view.model.pane != nil || settings != nil else { return }
        if settings == nil {
            let contents = SettingsModel(model, archive, updater, permits, notifier, lists)
            contents.onTheme = { [weak self] in self?.wear($0) }
            contents.onMenuBar = { [weak self] in self?.updateMenuBar() }
            contents.onRules = { [weak self] in self?.model?.show(.rules) }
            settings = SettingsPane(contents)
        }
        settings?.place(view.model.pane, view.model.section, in: view)
    }

    @objc func showAbout(_ sender: Any?) {
        NSApp.orderFrontStandardAboutPanel(options: [.credits: About.credits(countries: model?.countriesFrom, owners: model?.ownersFrom)])
        NSApp.activate()
    }

    @objc func showMother(_ sender: Any?) {
        hidesAfterFullScreen = false
        NSApp.activate()
        window?.makeKeyAndOrderFront(nil)
    }

    private func updateMenuBar() {
        if !Preferences.showsInMenuBar { menuBar?.remove(); menuBar = nil }
        else if menuBar == nil, let model { menuBar = MenuBar(model) { [weak self] in self?.showMother(nil) } }
        menuBar?.update = updater?.waiting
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

    /// The size to come back to. The whole screen is not a size that anyone has chosen.
    func windowWillEnterFullScreen(_ notification: Notification) { window?.saveFrame(usingName: Self.place) }

    func windowDidExitFullScreen(_ notification: Notification) {
        if hidesAfterFullScreen { hidesAfterFullScreen = false; window?.orderOut(nil) }
    }

    func windowDidFailToExitFullScreen(_ window: NSWindow) {
        hidesAfterFullScreen = false
    }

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
    let hideNames = NSMenuItem(title: "Privacy Mode", action: #selector(AppDelegate.toggleNames), keyEquivalent: "h")
    hideNames.keyEquivalentModifierMask = [.command, .shift]
    let themes = NSMenuItem(title: "Theme", action: nil, keyEquivalent: "")
    themes.submenu = NSMenu(title: "Theme")
    for theme in Theme.allCases {
        let item = NSMenuItem(title: theme.title, action: #selector(AppDelegate.chooseTheme), keyEquivalent: "")
        item.representedObject = theme.rawValue
        themes.submenu?.addItem(item)
    }
    let main = NSMenu()
    let hideOthers = NSMenuItem(title: "Hide Others", action: #selector(NSApplication.hideOtherApplications), keyEquivalent: "h")
    hideOthers.keyEquivalentModifierMask = [.command, .option]
    main.addItem(menu("Mother", [
        NSMenuItem(title: "About Mother", action: #selector(AppDelegate.showAbout), keyEquivalent: ""),
        NSMenuItem(title: "Check for Updates…", action: #selector(AppDelegate.lookForUpdates), keyEquivalent: ""),
        .separator(),
        NSMenuItem(title: "Settings", action: #selector(AppDelegate.showSettings), keyEquivalent: ","),
        .separator(),
        NSMenuItem(title: "Hide Mother", action: #selector(NSApplication.hide), keyEquivalent: "h"),
        hideOthers,
        NSMenuItem(title: "Show All", action: #selector(NSApplication.unhideAllApplications), keyEquivalent: ""),
        .separator(),
        NSMenuItem(title: "Quit Mother", action: #selector(NSApplication.terminate), keyEquivalent: "q"),
    ]))
    main.addItem(menu("File", [
        NSMenuItem(title: "Export Connections…", action: #selector(AppDelegate.exportConnections), keyEquivalent: "e"),
        .separator(),
        NSMenuItem(title: "Record Packets for Wireshark…", action: #selector(AppDelegate.toggleRecording), keyEquivalent: "r"),
    ]))
    let redo = NSMenuItem(title: "Redo", action: Selector(("redo:")), keyEquivalent: "z")
    redo.keyEquivalentModifierMask = [.command, .shift]
    main.addItem(menu("Edit", [
        NSMenuItem(title: "Undo", action: Selector(("undo:")), keyEquivalent: "z"),
        redo,
        .separator(),
        NSMenuItem(title: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x"),
        NSMenuItem(title: "Copy", action: #selector(ConsoleView.copy(_:)), keyEquivalent: "c"),
        NSMenuItem(title: "Paste", action: #selector(ConsoleView.paste), keyEquivalent: "v"),
        NSMenuItem(title: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a"),
    ]))
    main.addItem(menu("Window", [
        NSMenuItem(title: "Close", action: #selector(NSWindow.performClose), keyEquivalent: "w"),
        NSMenuItem(title: "Minimise", action: #selector(NSWindow.performMiniaturize), keyEquivalent: "m"),
        fullScreen,
        .separator(),
        themes,
        hideNames,
        NSMenuItem(title: "While You Were Away", action: #selector(AppDelegate.showAbsence), keyEquivalent: ""),
        NSMenuItem(title: "Show Mother", action: #selector(AppDelegate.showMother), keyEquivalent: "0"),
    ]))
    return main
}

if CommandLine.arguments.contains("--mcp") {
    MCPServer().run()
} else if CommandLine.arguments.contains("--probe") {
    exit(Probe.run(CommandLine.arguments))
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
