import AppKit
import MotherCapture

/// Looks for new versions of Mother, and installs them when the user says so.
@MainActor
final class Updater {
    enum State: Equatable { case idle, looking, latest, found(Updates.Release), installing(String) }

    private(set) var state = State.idle
    /// Why the last look did not work.
    private(set) var problem: String?
    /// Where questions are shown.
    private let window: () -> NSWindow?
    /// Why Mother cannot be quit right now, if so.
    private let isBusy: () -> String?
    var onChange: (() -> Void)?
    private var timer: Timer?
    private var work: Task<Void, Never>?

    init(window: @escaping () -> NSWindow?, isBusy: @escaping () -> String?) { self.window = window; self.isBusy = isBusy }

    static var canLook: Bool { Updates.canCheck(for: Preferences.updateChannel) && Updates.current != nil }

    /// A version that the user has not said no to.
    var waiting: String? { if case .found(let release) = state, release.version != Preferences.skippedVersion { release.version } else { nil } }

    /// What the settings say.
    var status: String {
        if !Updates.canCheck(for: Preferences.updateChannel) {
            return Preferences.updateChannel == .nightly
                ? "This copy was built without a nightly signing key."
                : "This copy was built without a key to check new versions with."
        }
        if Updates.current == nil { return "Only Mother.app can be updated." }
        if let problem { return problem }
        return switch state {
        case .idle: Preferences.lastLook.map(Self.when) ?? "Not checked yet."
        case .looking: "Checking for updates…"
        case .latest: "This is the latest \(Preferences.updateChannel.title.lowercased()) version. " + (Preferences.lastLook.map(Self.when) ?? "")
        case .found(let release): "Mother \(release.version) is available."
        case .installing(let version): "Installing Mother \(version)…"
        }
    }

    private static func when(_ date: Date) -> String { "Checked \(date.formatted(date: .abbreviated, time: .shortened))." }

    /// The version that has just been installed, the first time it starts.
    static func justInstalled() -> String? {
        defer { Preferences.installingVersion = nil }
        return Preferences.installingVersion.flatMap { $0 == Updates.currentLabel ? $0 : nil }
    }

    // MARK: - Looking

    /// Looks now and once a day from then on, while the user wants it to.
    func start() {
        guard Self.canLook, timer == nil else { return }
        if Preferences.looksForUpdates { look() }
        // Often enough to catch up soon after the Mac has slept.
        timer = Timer.scheduledTimer(withTimeInterval: 3600, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self, Preferences.looksForUpdates, Date().timeIntervalSince(Preferences.lastLook ?? .distantPast) > 86400 else { return }
                self.look()
            }
        }
        timer?.tolerance = 600
    }

    /// `then` is called when there is an answer.
    func look(then: (() -> Void)? = nil) {
        guard Self.canLook, let current = Updates.current else { return }
        switch state { case .looking, .installing: return; default: break }
        let before = state, channel = Preferences.updateChannel
        change(.looking)
        work = Task {
            do {
                let release = try await Updates.look(current: current, currentNightlyCommit: Updates.nightlyCommit, channel: channel)
                guard !Task.isCancelled, Preferences.updateChannel == channel else { return }
                Preferences.lastLook = Date()
                change(release.map(State.found) ?? .latest)
            } catch {
                guard !Task.isCancelled, Preferences.updateChannel == channel else { return }
                // What was found before is still there.
                change(before == .latest ? .idle : before, error.localizedDescription)
            }
            then?()
        }
    }

    /// Switches between Stable and Nightly channels and checks immediately.
    func switchChannel(to channel: Updates.Channel, then: (() -> Void)? = nil) {
        if case .installing = state { return }
        Preferences.updateChannel = channel
        Preferences.skippedVersion = nil
        work?.cancel()
        work = nil
        change(.idle)
        if Self.canLook { look(then: then) } else { then?() }
    }

    private func change(_ new: State, _ reason: String? = nil) {
        state = new
        problem = reason
        onChange?()
    }

    /// Looks, and answers with a question or a message.
    func lookByHand() {
        if case .found = state { return offer() }
        look { [weak self] in
            guard let self else { return }
            if let problem { tell("Mother could not check for updates", problem) }
            else if case .found = state { offer() }
            else { tell("Mother is up to date", "Mother \(Updates.currentLabel ?? "") is the latest \(Preferences.updateChannel.title.lowercased()) version.") }
        }
    }

    private func tell(_ title: String, _ text: String) {
        guard let window = window() else { return }
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = text
        alert.beginSheetModal(for: window)
    }

    // MARK: - Installing

    /// Asks whether to install what was found.
    func offer() {
        guard case .found(let release) = state, let window = window() else { return }
        let obstacle = Updates.obstacle(Bundle.main.bundleURL), alert = Self.question(release, current: Updates.currentLabel ?? "", obstacle: obstacle)
        alert.beginSheetModal(for: window) { [weak self] answer in
            switch answer {
            case .alertFirstButtonReturn: if obstacle == nil { self?.install(release) } else { NSWorkspace.shared.open(Updates.page(release)) }
            case .alertThirdButtonReturn: Preferences.skippedVersion = release.version; self?.onChange?()
            default: break
            }
        }
    }

    static func question(_ release: Updates.Release, current: String, obstacle: String?) -> NSAlert {
        let alert = NSAlert(), notes = plain(release.notes)
        alert.messageText = "Mother \(release.version) is available"
        let helperNote = release.isNightly
            ? "Mother opens again by itself. Nightly builds use a separate signing key, so macOS may ask for an administrator’s password to reconnect the helper."
            : "Mother opens again by itself. If the helper is new too, macOS asks for an administrator’s password. Without the helper, macOS asks if the new version may use the key “Mother history”: choose Always Allow."
        alert.informativeText = "You have Mother \(current)." + (notes.isEmpty ? "" : "\n\n\(notes)") + "\n\n" + (obstacle ?? helperNote)
        alert.addButton(withTitle: obstacle == nil ? "Install" : "Show Release")
        alert.addButton(withTitle: "Later").keyEquivalent = "\u{1b}"
        alert.addButton(withTitle: "Skip This Version")
        return alert
    }

    /// Release notes are Markdown, and a question shows plain text. What comes after a line is about the files, not the changes.
    static func plain(_ notes: String) -> String {
        var lines: [String] = []
        for line in notes.replacingOccurrences(of: "**", with: "").replacingOccurrences(of: "`", with: "").split(whereSeparator: \.isNewline) {
            if line.hasPrefix("---") { break }
            if line.hasPrefix("#") { continue }
            lines.append(line.hasPrefix("- ") ? "• " + line.dropFirst(2) : String(line))
        }
        let text = lines.joined(separator: "\n")
        return text.count > 900 ? text.prefix(900) + "…" : text
    }

    private func install(_ release: Updates.Release) {
        guard let window = window() else { return }
        if let reason = isBusy() { return tell("Mother cannot be updated right now", reason) }
        let app = Bundle.main.bundleURL, bar = NSProgressIndicator(frame: NSRect(x: 0, y: 0, width: 230, height: 20)), alert = NSAlert()
        bar.isIndeterminate = false
        bar.maxValue = 1
        alert.messageText = "Installing Mother \(release.version)…"
        alert.informativeText = "Mother opens again by itself when it is done."
        alert.accessoryView = bar
        alert.addButton(withTitle: "Cancel")
        alert.beginSheetModal(for: window) { [weak self] answer in if answer == .alertFirstButtonReturn { self?.work?.cancel() } }
        change(.installing(release.version))
        work = Task {
            do {
                try await Updates.install(release, over: app) { part in Task { @MainActor in bar.doubleValue = part } }
                Preferences.installingVersion = release.version
                try Updates.openAfterQuitting(app)
                if alert.window.sheetParent == window { window.endSheet(alert.window) }
                NSApp.terminate(nil)
            } catch {
                if alert.window.sheetParent == window { window.endSheet(alert.window) }
                let wasCancelled = Task.isCancelled
                change(.found(release), wasCancelled ? nil : error.localizedDescription)
                if !wasCancelled {
                    let message = error.localizedDescription
                    DispatchQueue.main.async { [weak self = self] in self?.tell("Mother could not be updated", message) }
                }
            }
        }
    }
}
