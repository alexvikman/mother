import CryptoKit
import Foundation
import os
import Security

/// Newer versions of Mother, from its releases on GitHub.
///
/// GitHub is not trusted with what they contain. Every release lists the checksums of its files in `SHA256SUMS`, which is
/// signed with a key that only the release workflow can use, once the owner has approved it. Nothing is shown or
/// installed unless it is in a list with a signature from one of the keys below.
public enum Updates {
    /// Public keys, as in an OpenSSH `.pub` file. More than one allows changing keys. `scripts/release-key.sh` adds one.
    static let keys: [String] = [
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIvvKHsqsbCWaLe7zsG29PysIW8ftlMTr/s8ju3z7rRZ mother-release",
    ]
    /// Separate Ed25519 keys for rolling nightly builds from `main`. Kept distinct from `keys` so CI nightly credentials can never forge a stable release.
    static let nightlyKeys: [String] = [
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAuuIwPnVbvXaLbWjBzrYoS90nzJlomDS5KSHb6zDZyL mother-nightly",
    ]
    /// What the signature is for, so that one made for something else does not count (`ssh-keygen -n`).
    static let namespace = "mother-release"
    static let nightlyNamespace = "mother-nightly"
    static let repository = "alexvikman/mother"
    /// How large the files may be, as they are read before anything vouches for them.
    private static let mostText = 2_000_000, mostArchive = 200_000_000

    public enum Channel: String, Sendable, CaseIterable {
        case stable, nightly
        public var title: String { self == .nightly ? "Nightly" : "Stable" }
    }

    public struct Problem: LocalizedError, Equatable {
        public let text: String
        /// What the server answered, if that was the problem.
        let status: Int?
        public var errorDescription: String? { text }
        public init(_ text: String) { self.init(text, status: nil) }
        init(_ text: String, status: Int?) { self.text = text; self.status = status }
    }

    public struct Release: Sendable, Equatable {
        public let version: String
        /// Release tag on GitHub (`v0.2.0` or `nightly-20261220-125530-a1b2c3d`).
        public let tag: String
        /// Short 7-char commit SHA for nightly builds; nil for stable releases.
        public let nightlyCommit: String?
        /// What has changed, in Markdown.
        public let notes: String
        let checksum: String
        public var isNightly: Bool { nightlyCommit != nil }
        var archiveName: String {
            if let nightlyCommit {
                tag == "nightly" ? "Mother-nightly.zip" : Updates.nightlyArchive(nightlyCommit)
            } else {
                Updates.archive(version)
            }
        }

        public init(version: String, notes: String, checksum: String, tag: String? = nil, nightlyCommit: String? = nil) {
            self.version = version
            self.tag = tag ?? (nightlyCommit != nil ? "nightly" : "v\(version)")
            self.nightlyCommit = nightlyCommit
            self.notes = notes
            self.checksum = checksum
        }
    }

    /// Fetches at most so many bytes, and tells how far it has come, from 0 to 1.
    typealias Fetch = @Sendable (URL, Int, @escaping @Sendable (Double) -> Void) async throws -> Data

    /// Nil in Mother without an app around it, such as while it is being tested.
    public static var current: String? {
        Bundle.main.bundleURL.pathExtension == "app" ? Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String : nil
    }
    /// Short 7-char commit SHA baked into CI nightly bundles; nil for stable or local builds.
    public static var nightlyCommit: String? {
        guard Bundle.main.bundleURL.pathExtension == "app" else { return nil }
        return shortSHA(Bundle.main.object(forInfoDictionaryKey: "MotherNightlyCommit") as? String)
    }
    /// Display version of the running app (`0.1.12` or `nightly-a1b2c3d`).
    public static var currentLabel: String? {
        guard let current else { return nil }
        return nightlyCommit.map { "nightly-\($0)" } ?? current
    }
    /// Copies built before there was a key cannot tell a real release from a false one.
    public static var canCheck: Bool { !keys.isEmpty }
    public static func canCheck(for channel: Channel) -> Bool {
        channel == .nightly ? !nightlyKeys.isEmpty : !keys.isEmpty
    }

    static func archive(_ version: String) -> String { "Mother-\(version).zip" }
    static func nightlyArchive(_ commit: String) -> String { "Mother-nightly-\(commit).zip" }
    private static func file(_ name: String, tag: String) -> URL {
        URL(string: "https://github.com/\(repository)/releases/download/\(tag)/\(name)")!
    }
    private static func file(_ name: String, of version: String) -> URL { file(name, tag: "v\(version)") }
    public static func page(_ version: String) -> URL { URL(string: "https://github.com/\(repository)/releases/tag/v\(version)")! }
    public static func page(_ release: Release) -> URL { URL(string: "https://github.com/\(repository)/releases/tag/\(release.tag)")! }

    static func shortSHA(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard s.count >= 7, s.utf8.allSatisfy({ ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 70) || ($0 >= 97 && $0 <= 102) }) else { return nil }
        return String(s.prefix(7)).lowercased()
    }

    /// Parses an immutable nightly tag (`nightly-YYYYMMDD-HHMMSS-<sha>`) or legacy `nightly` tag into
    /// a deterministic lexicographical sort key and 7-char lowercase commit SHA.
    static func nightlyTag(_ tag: String, targetCommitish: String?) -> (order: String, commit: String)? {
        if tag == "nightly" {
            guard let commit = shortSHA(targetCommitish) else { return nil }
            return ("0", commit)
        }
        guard tag.hasPrefix("nightly-") else { return nil }
        let parts = tag.dropFirst("nightly-".count).split(separator: "-", omittingEmptySubsequences: false)
        guard parts.count == 3,
              parts[0].count == 8, parts[0].utf8.allSatisfy({ (48...57).contains($0) }),
              parts[1].count == 6, parts[1].utf8.allSatisfy({ (48...57).contains($0) }),
              let commit = shortSHA(String(parts[2])) else { return nil }
        return ("1-\(parts[0])-\(parts[1])", commit)
    }

    // MARK: - Looking

    /// The newest release for `channel`, if it should be offered to this Mother.
    public static func look(current: String, currentNightlyCommit: String? = nil, channel: Channel = .stable) async throws -> Release? {
        try await look(current: current, currentNightlyCommit: currentNightlyCommit, channel: channel, keys: keys, nightlyKeys: nightlyKeys, fetch: Download.fetch)
    }

    static func look(current: String, currentNightlyCommit: String? = nil, channel: Channel = .stable, keys: [String] = keys, nightlyKeys: [String] = nightlyKeys, fetch: Fetch) async throws -> Release? {
        let activeKeys = channel == .nightly ? nightlyKeys : keys
        guard !activeKeys.isEmpty else {
            throw Problem(channel == .nightly
                ? "This copy of Mother was built without a nightly signing key, so nightly updates cannot be verified."
                : "This copy of Mother was built without a key to check releases with, so it cannot be updated from here.")
        }
        struct Entry: Decodable { let tag_name: String, target_commitish: String?, draft: Bool?, prerelease: Bool? }
        let list = try await fetch(URL(string: "https://api.github.com/repos/\(repository)/releases?per_page=50")!, mostText) { _ in }
        guard let entries = try? JSONDecoder().decode([Entry].self, from: list) else { throw Problem("GitHub gave an answer that Mother does not understand.") }

        let runningNightly = shortSHA(currentNightlyCommit)
        let stableVersions = entries.filter { $0.draft != true && $0.prerelease != true }.compactMap { version(of: $0.tag_name) }
        let newestStable = stableVersions.max(by: { isNewer($1, than: $0) })

        let chosen: (version: String, tag: String, nightlyCommit: String?, archive: String, namespace: String, verifyKeys: [String])
        switch channel {
        case .stable:
            guard let newestStable, runningNightly != nil || isNewer(newestStable, than: current) else { return nil }
            chosen = (newestStable, "v\(newestStable)", nil, archive(newestStable), namespace, keys)
        case .nightly:
            // Always track the newest published nightly pre-release (ordered deterministically by tag
            // timestamp, never by `published_at`); only fall back to the latest stable release if no
            // published nightly release exists at all.
            let nightlyEntries = entries.filter { $0.draft != true && ($0.tag_name == "nightly" || $0.tag_name.hasPrefix("nightly-")) }
            if !nightlyEntries.isEmpty {
                let newestNightly = nightlyEntries
                    .compactMap { entry -> (tag: String, order: String, commit: String)? in
                        guard let parsed = nightlyTag(entry.tag_name, targetCommitish: entry.target_commitish) else { return nil }
                        return (entry.tag_name, parsed.order, parsed.commit)
                    }
                    .max(by: { $0.order < $1.order })
                guard let newestNightly, newestNightly.commit != runningNightly else { return nil }
                let zipName = newestNightly.tag == "nightly" ? "Mother-nightly.zip" : nightlyArchive(newestNightly.commit)
                chosen = ("nightly-\(newestNightly.commit)", newestNightly.tag, newestNightly.commit, zipName, nightlyNamespace, nightlyKeys)
            } else if let newestStable, isNewer(newestStable, than: current) {
                guard !keys.isEmpty else {
                    throw Problem("This copy of Mother was built without a key to check releases with, so it cannot be updated from here.")
                }
                chosen = (newestStable, "v\(newestStable)", nil, archive(newestStable), namespace, keys)
            } else {
                return nil
            }
        }

        let sums = try await fetch(file("SHA256SUMS", tag: chosen.tag), mostText) { _ in }
        let signature = try await fetch(file("SHA256SUMS.sig", tag: chosen.tag), mostText) { _ in }
        guard SSHSignature.isValid(String(decoding: signature, as: UTF8.self), for: sums, namespace: chosen.namespace, keys: chosen.verifyKeys) else {
            throw Problem("Mother \(chosen.version) is not signed with Mother’s key, so it will not be installed.")
        }
        // An old list has a signature too. This one has to be about this very version.
        let text = String(decoding: sums, as: UTF8.self)
        guard let checksum = checksum(of: chosen.archive, in: text) else { throw Problem("The release of Mother \(chosen.version) is not complete. Try again later.") }
        var notes = ""
        if let wanted = self.checksum(of: "RELEASE_NOTES.md", in: text), let data = try? await fetch(file("RELEASE_NOTES.md", tag: chosen.tag), mostText, { _ in }), hex(data) == wanted {
            notes = String(decoding: data, as: UTF8.self)
        }
        return Release(version: chosen.version, notes: notes, checksum: checksum, tag: chosen.tag, nightlyCommit: chosen.nightlyCommit)
    }

    /// `0.2.0` for the tag `v0.2.0`, and nil for anything else.
    static func version(of tag: String) -> String? {
        guard tag.hasPrefix("v"), parts(String(tag.dropFirst())) != nil else { return nil }
        return String(tag.dropFirst())
    }

    private static func parts(_ version: String) -> [Int]? {
        let parts = version.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, parts.allSatisfy({ (1...9).contains($0.count) && $0.utf8.allSatisfy { (48...57).contains($0) } }) else { return nil }
        return parts.compactMap { Int($0) }
    }

    static func isNewer(_ a: String, than b: String) -> Bool { (parts(b) ?? []).lexicographicallyPrecedes(parts(a) ?? []) }

    /// From lines such as `<checksum>  <name>`.
    static func checksum(of name: String, in sums: String) -> String? {
        for line in sums.split(whereSeparator: \.isNewline) {
            let parts = line.split(separator: " ", maxSplits: 1, omittingEmptySubsequences: true)
            if parts.count == 2, parts[0].count == 64, parts[1].drop(while: { $0 == " " || $0 == "*" }) == name { return parts[0].lowercased() }
        }
        return nil
    }

    static func hex(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }

    // MARK: - Installing

    /// Why this copy of the app cannot be replaced, if so.
    public static func obstacle(_ app: URL) -> String? {
        // macOS runs an app that was never moved from where it was downloaded from a place that cannot be changed.
        if app.path.contains("/AppTranslocation/") { return "Move Mother to the Applications folder first, and open it from there." }
        let folder = app.deletingLastPathComponent().path
        return FileManager.default.isWritableFile(atPath: folder) ? nil : "Mother may not change what is in \(folder). Download the new version by hand instead."
    }

    /// Fetches a release, and puts it in the place of `app`. Mother then has to start again.
    public static func install(_ release: Release, over app: URL, progress: @escaping @Sendable (Double) -> Void) async throws {
        try await install(release, over: app, fetch: Download.fetch, progress: progress)
    }

    static func install(_ release: Release, over app: URL, keys: [String] = keys, proofFile: String = Fingerprint.Proof.standard, fetch: Fetch, progress: @escaping @Sendable (Double) -> Void) async throws {
        if let obstacle = obstacle(app) { throw Problem(obstacle) }
        let data = try await fetch(file(release.archiveName, tag: release.tag), mostArchive, progress)
        guard hex(data) == release.checksum else { throw Problem("What was downloaded is not what was released. Nothing has been changed.") }
        try Task.checkCancellation()

        // On the same volume, so that the apps can trade places in one step.
        let files = FileManager.default, folder = try files.url(for: .itemReplacementDirectory, in: .userDomainMask, appropriateFor: app, create: true)
        defer { try? files.removeItem(at: folder) }
        let zip = folder.appending(path: "Mother.zip"), unpacked = folder.appending(path: "new"), new = unpacked.appending(path: "Mother.app")
        try data.write(to: zip)
        let ditto = Process()
        ditto.executableURL = URL(filePath: "/usr/bin/ditto")
        ditto.arguments = ["-x", "-k", zip.path, unpacked.path]
        ditto.standardError = FileHandle.nullDevice
        try ditto.run()
        ditto.waitUntilExit()
        guard ditto.terminationStatus == 0 else { throw Problem("The new version could not be unpacked. Nothing has been changed.") }
        try check(new, for: release, like: app)
        // Only stable releases carry a helper fingerprint signed with the release key; nightlies ask for the password if needed.
        let proof = release.isNightly ? nil : await proof(of: new, release.version, keys: keys, fetch: fetch)
        _ = try files.replaceItemAt(app, withItemAt: new, options: .usingNewMetadataOnly)
        try? proof?.save(proofFile)
    }

    /// The signature that tells the helper to let the new version in, if it is good.
    static func proof(of app: URL, _ version: String, keys: [String], fetch: Fetch) async -> Fingerprint.Proof? {
        guard let fingerprint = Fingerprint.of(app), let data = try? await fetch(file("FINGERPRINT.sig", of: version), mostText, { _ in }) else { return nil }
        let text = String(decoding: data, as: UTF8.self)
        guard SSHSignature.isValid(text, for: Data(Fingerprint.statement(version, fingerprint).utf8), namespace: Fingerprint.namespace, keys: keys),
              let signature = SSHSignature.bare(text) else { return nil }
        return Fingerprint.Proof(version: version, signature: signature)
    }

    /// That the app is whole, and is the one it should be.
    static func check(_ new: URL, for release: Release, like old: URL) throws {
        func describe(_ app: URL) -> [String: Any] {
            (try? PropertyListSerialization.propertyList(from: Data(contentsOf: app.appending(path: "Contents/Info.plist")), format: nil)) as? [String: Any] ?? [:]
        }
        let facts = describe(new), before = identifier(describe(old))
        var code: SecStaticCode?
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate)
        let matchesVersion: Bool
        if let expectedCommit = release.nightlyCommit {
            matchesVersion = shortSHA(facts["MotherNightlyCommit"] as? String) == expectedCommit
        } else {
            matchesVersion = facts["CFBundleShortVersionString"] as? String == release.version
        }
        guard SecStaticCodeCreateWithPath(new as CFURL, [], &code) == errSecSuccess, let code, SecStaticCodeCheckValidity(code, flags, nil) == errSecSuccess,
              matchesVersion, let identifier = identifier(facts), identifier == before
        else { throw Problem("The new version is damaged. Nothing has been changed.") }
        if let needs = facts["LSMinimumSystemVersion"] as? String, needs.compare(system, options: .numeric) == .orderedDescending {
            throw Problem("Mother \(release.version) needs macOS \(needs). This Mac has \(system).")
        }
    }

    private static func identifier(_ facts: [String: Any]) -> String? { facts["CFBundleIdentifier"] as? String }
    private static var system: String {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        return "\(v.majorVersion).\(v.minorVersion)"
    }

    /// Opens the app again once this Mother has ended.
    public static func openAfterQuitting(_ app: URL) throws {
        let shell = Process()
        shell.executableURL = URL(filePath: "/bin/sh")
        // Opening it while the old one is still there would only bring that one to the front.
        shell.arguments = ["-c", "i=0; while /bin/kill -0 \"$1\" 2>/dev/null && [ \"$i\" -lt 300 ]; do /bin/sleep 0.1; i=$((i + 1)); done; exec /usr/bin/open \"$2\"",
                           "mother", "\(ProcessInfo.processInfo.processIdentifier)", app.path]
        shell.standardInput = FileHandle.nullDevice
        shell.standardOutput = FileHandle.nullDevice
        shell.standardError = FileHandle.nullDevice
        try shell.run()
    }
}

/// Signatures as `ssh-keygen -Y sign` makes them with Ed25519 keys, described in OpenSSH's PROTOCOL.sshsig.
enum SSHSignature {
    private struct Reader {
        var rest: Data
        mutating func number() -> Int? {
            guard rest.count >= 4 else { return nil }
            defer { rest = rest.dropFirst(4) }
            return rest.prefix(4).reduce(0) { $0 << 8 | Int($1) }
        }
        mutating func piece() -> Data? {
            guard let length = number(), rest.count >= length else { return nil }
            defer { rest = rest.dropFirst(length) }
            return Data(rest.prefix(length))
        }
    }

    private static func piece(_ data: Data) -> Data { withUnsafeBytes(of: UInt32(data.count).bigEndian) { Data($0) } + data }

    /// The key itself, from how OpenSSH packs it.
    private static func key(_ packed: Data) -> Data? {
        var reader = Reader(rest: packed)
        guard reader.piece() == Data("ssh-ed25519".utf8), let key = reader.piece(), key.count == 32 else { return nil }
        return key
    }

    /// From a line such as `ssh-ed25519 AAAA… comment`.
    static func key(line: String) -> Data? {
        let parts = line.split(separator: " ")
        guard parts.count >= 2, parts[0] == "ssh-ed25519" else { return nil }
        return Data(base64Encoded: String(parts[1])).flatMap(key)
    }

    /// The 64-byte Ed25519 signature blob, parsed structurally rather than sliced from the end.
    static func bare(_ armored: String) -> Data? {
        let text = armored.split(whereSeparator: \.isNewline).filter { !$0.hasPrefix("-----") }.joined()
        guard let all = Data(base64Encoded: text), all.starts(with: Data("SSHSIG".utf8)) else { return nil }
        var reader = Reader(rest: all.dropFirst(6))
        guard reader.number() == 1, reader.piece() != nil, reader.piece() != nil, reader.piece() != nil, reader.piece() != nil,
              var inner = reader.piece().map(Reader.init), reader.rest.isEmpty,
              inner.piece() == Data("ssh-ed25519".utf8), let signature = inner.piece(), signature.count == 64, inner.rest.isEmpty else { return nil }
        return signature
    }

    static func isValid(_ armored: String, for message: Data, namespace: String, keys: [String]) -> Bool {
        let text = armored.split(whereSeparator: \.isNewline).filter { !$0.hasPrefix("-----") }.joined()
        guard let all = Data(base64Encoded: text), all.starts(with: Data("SSHSIG".utf8)) else { return false }
        var reader = Reader(rest: all.dropFirst(6))
        guard reader.number() == 1, let signer = reader.piece().flatMap(key), let purpose = reader.piece(), let reserved = reader.piece(),
              let method = reader.piece(), var inner = reader.piece().map(Reader.init), reader.rest.isEmpty, purpose == Data(namespace.utf8),
              keys.contains(where: { key(line: $0) == signer }),
              inner.piece() == Data("ssh-ed25519".utf8), let signature = inner.piece(), inner.rest.isEmpty else { return false }
        let digest: Data
        switch method {
        case Data("sha512".utf8): digest = Data(SHA512.hash(data: message))
        case Data("sha256".utf8): digest = Data(SHA256.hash(data: message))
        default: return false
        }
        let signed = Data("SSHSIG".utf8) + piece(purpose) + piece(reserved) + piece(method) + piece(digest)
        return (try? Curve25519.Signing.PublicKey(rawRepresentation: signer))?.isValidSignature(signature, for: signed) ?? false
    }

    /// Verifies a raw 64-byte Ed25519 signature extracted by `bare(_:)` against any of `keys` for `message` and `namespace`.
    static func isValidBare(_ signature: Data, for message: Data, namespace: String, keys: [String]) -> Bool {
        guard signature.count == 64 else { return false }
        let purpose = Data(namespace.utf8), reserved = Data()
        let digests: [(Data, Data)] = [
            (Data("sha512".utf8), Data(SHA512.hash(data: message))),
            (Data("sha256".utf8), Data(SHA256.hash(data: message))),
        ]
        for line in keys {
            guard let rawKey = key(line: line), let publicKey = try? Curve25519.Signing.PublicKey(rawRepresentation: rawKey) else { continue }
            for (method, digest) in digests {
                let signed = Data("SSHSIG".utf8) + piece(purpose) + piece(reserved) + piece(method) + piece(digest)
                if publicKey.isValidSignature(signature, for: signed) { return true }
            }
        }
        return false
    }
}

/// Fetches one file, without cookies, caches or anything else that stays behind.
final class Download: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private struct Gate {
        var result: CheckedContinuation<Data, Error>?
        var outcome: Result<Data, Error>?
        var cancelled = false
    }
    private let gate = OSAllocatedUnfairLock(uncheckedState: Gate())
    // All of these are only used on the session's serial delegate queue, one callback at a time.
    private var data = Data()
    private var problem: Updates.Problem?
    private var expected = 0.0
    private let most: Int, progress: @Sendable (Double) -> Void

    private init(_ most: Int, _ progress: @escaping @Sendable (Double) -> Void) { self.most = most; self.progress = progress }

    @Sendable static func fetch(_ url: URL, _ most: Int, _ progress: @escaping @Sendable (Double) -> Void) async throws -> Data { try await fetch(url, most, progress, isCheap: false) }

    /// Not over a connection that a phone shares, or when the Mac is set to save data.
    @Sendable static func fetchCheaply(_ url: URL, _ most: Int, _ progress: @escaping @Sendable (Double) -> Void) async throws -> Data { try await fetch(url, most, progress, isCheap: true) }

    private static func fetch(_ url: URL, _ most: Int, _ progress: @escaping @Sendable (Double) -> Void, isCheap: Bool) async throws -> Data {
        let settings = URLSessionConfiguration.ephemeral
        if isCheap { settings.allowsExpensiveNetworkAccess = false; settings.allowsConstrainedNetworkAccess = false }
        settings.timeoutIntervalForRequest = 30
        // GitHub wants a name. Which version this is, and which language the Mac speaks, is nobody's business.
        settings.httpAdditionalHeaders = ["User-Agent": "Mother", "Accept-Language": "en"]
        let download = Download(most, progress), session = URLSession(configuration: settings, delegate: download, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let task = session.dataTask(with: url)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let immediate: Result<Data, Error>? = download.gate.withLockUnchecked { state in
                    if let outcome = state.outcome {
                        state.outcome = nil
                        return outcome
                    }
                    if state.cancelled { return .failure(CancellationError()) }
                    state.result = continuation
                    return nil
                }
                if let immediate {
                    continuation.resume(with: immediate)
                } else {
                    task.resume()
                }
            }
        } onCancel: {
            let pending: CheckedContinuation<Data, Error>? = download.gate.withLockUnchecked { state in
                state.cancelled = true
                defer { state.result = nil }
                return state.result
            }
            task.cancel()
            pending?.resume(throwing: CancellationError())
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(Self.mayFollow(from: task.originalRequest?.url, to: request.url) ? request : nil)
    }

    static func isAbuse(_ url: URL?) -> Bool { url?.host()?.hasSuffix(".abuse.ch") == true }

    /// An address at abuse.ch holds the user's key, so it stays there.
    static func mayFollow(from: URL?, to: URL?) -> Bool { to?.scheme == "https" && (!isAbuse(from) || isAbuse(to)) }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse, completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        let answer = response as? HTTPURLResponse, who = Self.isAbuse(dataTask.originalRequest?.url) ? "abuse.ch" : "GitHub"
        expected = Double(max(response.expectedContentLength, 0))
        if let answer, let wait = Self.wait(answer.statusCode, answer.value(forHTTPHeaderField:), now: Date().timeIntervalSince1970) {
            problem = Updates.Problem("\(who) does not answer more questions from this network right now. Try again in \(wait).")
        } else if answer?.statusCode != 200 {
            problem = Updates.Problem("\(who) did not have what Mother asked for. Try again later.", status: answer?.statusCode)
        } else if expected > Double(most) {
            problem = Updates.Problem("The file is larger than it should be.")
        }
        completionHandler(problem == nil ? .allow : .cancel)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive new: Data) {
        guard data.count + new.count <= most else {
            problem = Updates.Problem("The file is larger than it should be.")
            return dataTask.cancel()
        }
        data.append(new)
        if expected > 0 { progress(min(Double(data.count) / expected, 1)) }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        let answer: Result<Data, Error> = if let problem { .failure(problem) } else if let error { .failure(error) } else { .success(data) }
        let pending: CheckedContinuation<Data, Error>? = gate.withLockUnchecked { state in
            if let result = state.result {
                state.result = nil
                return result
            }
            if !state.cancelled { state.outcome = answer }
            return nil
        }
        pending?.resume(with: answer)
    }

    /// How long to wait when GitHub has had enough: 60 questions an hour, shared by everyone behind the same address.
    static func wait(_ status: Int, _ header: (String) -> String?, now: Double) -> String? {
        guard status == 403 || status == 429 else { return nil }
        let seconds: Double
        if let after = header("retry-after").flatMap(Double.init) { seconds = after }
        else if header("x-ratelimit-remaining") == "0", let reset = header("x-ratelimit-reset").flatMap(Double.init) { seconds = reset - now }
        else { return nil }
        let minutes = Int((min(max(seconds, 1), 86400) / 60).rounded(.up))
        return minutes == 1 ? "a minute" : "\(minutes) minutes"
    }
}
