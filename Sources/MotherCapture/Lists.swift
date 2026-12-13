import Foundation
import MotherCore
import os

/// Public lists of names, fetched only if the user wants them. What the Mac connects to is looked up here and never sent to anyone.
public final class Lists: Sendable {
    /// Where a list comes from. The user chooses which to use.
    public struct Source: Sendable, Identifiable {
        public let id: String
        public let listed: Listed
        public let name: String
        /// Where people can read about it.
        public let home: String
        /// `KEY` is replaced by the user's own key.
        let address: String
        /// Bytes at most, and how many names there are at least when it is what it should be.
        let most: Int, fewest: Int
        /// How old it may be, in seconds. Phishing and malware move on in days or hours.
        let patience: Double
        public var needsKey: Bool { address.contains("KEY") }
    }
    public static let sources = [
        // MIT licence, both of them.
        Source(id: "trackers", listed: .tracker, name: "StevenBlack/hosts", home: "https://github.com/StevenBlack/hosts",
               address: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", most: 20_000_000, fewest: 10_000, patience: 3 * 86400),
        Source(id: "phishing", listed: .phishing, name: "Phishing.Database", home: "https://github.com/Phishing-Database/Phishing.Database",
               address: "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt", most: 60_000_000, fewest: 10_000, patience: 3 * 86400),
        // Free with a key of one's own, for other than commercial use.
        Source(id: "urlhaus", listed: .malware, name: "URLhaus", home: "https://urlhaus.abuse.ch",
               address: "https://urlhaus-api.abuse.ch/v2/files/exports/KEY/hostfile.txt", most: 20_000_000, fewest: 10, patience: 6 * 3600),
        Source(id: "threatfox", listed: .malware, name: "ThreatFox", home: "https://threatfox.abuse.ch",
               address: "https://threatfox-api.abuse.ch/v2/files/exports/KEY/hostfile.txt", most: 20_000_000, fewest: 100, patience: 6 * 3600),
    ]
    /// Places where anyone can put a page. One bad page gets the whole name on a list.
    static let openToAll: Set<String> = [
        "sites.google.com", "docs.google.com", "drive.google.com", "forms.google.com", "storage.googleapis.com", "firebasestorage.googleapis.com", "script.google.com", "translate.google.com", "www.google.com", "google.com",
        "github.com", "www.github.com", "raw.githubusercontent.com", "gist.github.com", "gitlab.com", "bitbucket.org", "dropbox.com", "www.dropbox.com", "onedrive.live.com", "1drv.ms", "forms.office.com", "s3.amazonaws.com",
        "t.co", "bit.ly", "tinyurl.com", "t.me", "telegram.org", "discord.com", "cdn.discordapp.com", "medium.com", "notion.so", "www.notion.so", "wordpress.com", "weebly.com", "wixsite.com", "canva.com", "www.canva.com",
        "youtube.com", "www.youtube.com", "facebook.com", "www.facebook.com", "linkedin.com", "www.linkedin.com", "archive.org", "web.archive.org", "ipfs.io", "cloudflare-ipfs.com", "cdn.jsdelivr.net", "unpkg.com",
    ]
    public static let standard = Lists(folder: NSHomeDirectory() + "/Library/Application Support/Mother/Lists")

    private struct State { var lists: [String: HostList] = [:], fetching: Set<String> = [], problems: [String: String] = [:] }
    private let state = OSAllocatedUnfairLock(initialState: State())
    private let folder: String

    init(folder: String) {
        self.folder = folder
        for source in Self.sources {
            // Read whole. A file that is only mapped ends the program if someone makes it shorter.
            if let data = try? Data(contentsOf: file(source)), let list = HostList(file: data) { state.withLock { $0.lists[source.id] = list } }
        }
    }

    private func file(_ source: Source) -> URL { URL(filePath: folder).appending(path: "\(source.id).hosts") }

    /// The worst that any of them says.
    public func look(up host: String) -> Listed? {
        let lists = state.withLock { $0.lists }
        guard !lists.isEmpty else { return nil }
        let bare = host.hasPrefix("www.") ? String(host.dropFirst(4)) : nil
        func has(_ listed: Listed) -> Bool {
            Self.sources.contains { source in
                guard source.listed == listed, let list = lists[source.id] else { return false }
                if listed == .tracker { return list.contains(host, parents: true) }
                // These often borrow a corner of a site that is otherwise good, so only the name itself counts.
                return list.contains(host, parents: false) || bare.map { list.contains($0, parents: false) } ?? false
            }
        }
        return [.malware, .phishing, .tracker].first(where: has)
    }

    public func isFetching(_ source: Source) -> Bool { state.withLock { $0.fetching.contains(source.id) } }
    public func problem(_ source: Source) -> String? { state.withLock { $0.problems[source.id] } }
    public func count(_ source: Source) -> Int { state.withLock { $0.lists[source.id]?.count ?? 0 } }
    public func fetched(_ source: Source) -> Date? { try? FileManager.default.attributesOfItem(atPath: file(source).path)[.modificationDate] as? Date }
    public func isOld(_ source: Source) -> Bool { fetched(source).map { abs(Date().timeIntervalSince($0)) > source.patience } ?? true }

    /// What a key to abuse.ch looks like, roughly. It becomes part of an address, so nothing in it may change where that leads.
    public static func key(_ text: String) -> String? {
        let key = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return (16...128).contains(key.count) && key.utf8.allSatisfy { (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 45 || $0 == 95 } ? key : nil
    }

    /// Fetches it again. What was there stays if that does not work.
    public func fetch(_ source: Source, key: String?) async { await fetch(source, key: key, Download.fetchCheaply) }

    func fetch(_ source: Source, key: String?, _ fetch: Updates.Fetch) async {
        guard state.withLock({ $0.fetching.insert(source.id).inserted }) else { return }
        var problem: String?
        do {
            var address = source.address
            if source.needsKey {
                guard let key = key.flatMap(Self.key) else { throw Updates.Problem("Needs a key from abuse.ch.") }
                address = address.replacingOccurrences(of: "KEY", with: key)
            }
            let list = HostList(text: try await fetch(URL(string: address)!, source.most) { _ in }, except: Self.openToAll)
            guard list.count >= source.fewest else { throw Updates.Problem("The list did not look right, so it was not used.") }
            try Task.checkCancellation()
            try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try list.file.write(to: file(source), options: .atomic)
            state.withLock { $0.lists[source.id] = list }
        } catch let trouble as Updates.Problem where source.needsKey && (trouble.status == 401 || trouble.status == 403) {
            problem = "abuse.ch did not accept the key."
        } catch { problem = error.localizedDescription }
        state.withLock { [problem] in $0.fetching.remove(source.id); $0.problems[source.id] = problem }
    }

    /// When the user does not want it any more.
    public func remove(_ source: Source) {
        state.withLock { $0.lists[source.id] = nil; $0.problems[source.id] = nil }
        try? FileManager.default.removeItem(at: file(source))
    }
}
