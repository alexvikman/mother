import Foundation
import MotherCapture

/// Keeps the lists that the user has chosen fresh, and the key that some of them need.
@MainActor
final class ListKeeper {
    private static let secret = "abuse.ch"
    private let archive: Archive
    private let onChange: () -> Void
    private var timer: Timer?, work: Task<Void, Never>?
    private var lastTries: [String: Date] = [:]
    private var key: String? { didSet { hasKey = key != nil } }
    private(set) var hasKey = false
    /// Whether what was saved has been read, or replaced by the user.
    private var knowsKey = false

    init(_ archive: Archive, onChange: @escaping () -> Void) { self.archive = archive; self.onChange = onChange }

    func start() {
        lookIfOld()
        timer = Timer.scheduledTimer(withTimeInterval: 900, repeats: true) { [weak self] _ in MainActor.assumeIsolated { self?.lookIfOld() } }
        timer?.tolerance = 120
    }

    /// The key to the history can come a while after Mother starts.
    func recallKey() {
        guard !knowsKey else { return }
        archive.secret(for: Self.secret) { [weak self] found in
            Task { @MainActor in
                guard let self, !self.knowsKey else { return }
                self.knowsKey = true
                self.key = found
                self.lookIfOld()
            }
        }
    }

    /// Some are several MB, so one that does not work is not fetched over and over.
    private func lookIfOld() {
        recallKey()
        for source in Lists.sources where Preferences.lists.contains(source.id) && Lists.standard.isOld(source) && (!source.needsKey || hasKey) {
            if Date().timeIntervalSince(lastTries[source.id] ?? .distantPast) > 3 * 3600 { fetch(source) }
        }
    }

    private func fetch(_ source: Lists.Source) {
        lastTries[source.id] = Date()
        let before = work
        work = Task { [weak self] in
            await before?.value
            guard let self, Preferences.lists.contains(source.id) else { return }
            await Lists.standard.fetch(source, key: source.needsKey ? key : nil)
            // Turned off while it was on its way.
            if !Preferences.lists.contains(source.id) { Lists.standard.remove(source) }
            onChange()
        }
    }

    func use(_ source: Lists.Source, _ on: Bool) {
        guard on != Preferences.lists.contains(source.id) else { return }
        if on {
            Preferences.lists.insert(source.id)
            fetch(source)
        } else {
            Preferences.lists.remove(source.id)
            Lists.standard.remove(source)
            onChange()
        }
    }

    /// False if it does not look like a key. Nil takes it away, and stops the lists that need it.
    func use(key new: String?) -> Bool {
        if let new {
            guard let new = Lists.key(new) else { return false }
            key = new
            for source in Lists.sources where source.needsKey && Preferences.lists.contains(source.id) { fetch(source) }
        } else {
            key = nil
            for source in Lists.sources where source.needsKey { use(source, false) }
        }
        knowsKey = true
        keepKey()
        return true
    }

    /// Also after the history has been erased, as the key is a setting and not something Mother has seen.
    func keepKey() { if knowsKey { archive.keep(secret: key, for: Self.secret) } }

    /// Nothing can be saved without the key to the history.
    var keyStatus: String {
        if !hasKey { return "For URLhaus and ThreatFox." }
        return archive.trouble == nil ? "Saved. Used for URLhaus and ThreatFox." : "Could not be saved, so it is forgotten when Mother quits."
    }

    func status(_ source: Lists.Source) -> String {
        let lists = Lists.standard
        guard Preferences.lists.contains(source.id) else { return source.needsKey && !hasKey ? "Needs a key from abuse.ch" : "Off" }
        if source.needsKey && !hasKey { return "Needs a key from abuse.ch" }
        if lists.isFetching(source) { return "Fetching…" }
        let have = lists.fetched(source).map { "\(lists.count(source).formatted()) names from \($0.formatted(date: .abbreviated, time: .shortened))" }
        let parts = [lists.problem(source), have].compactMap { $0 }
        return parts.isEmpty ? "Not fetched yet" : parts.joined(separator: " ")
    }
}
