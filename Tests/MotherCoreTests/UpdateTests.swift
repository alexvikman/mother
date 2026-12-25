import Foundation
import Testing
@testable import MotherCapture

/// With real keys, signatures and apps, made for the occasion. Only GitHub is made up.
@Suite struct UpdateTests {
    private final class Workshop {
        let folder = FileManager.default.temporaryDirectory.appending(path: "updates \(UUID().uuidString)")
        init() throws { try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true) }
        deinit { try? FileManager.default.removeItem(at: folder) }

        @discardableResult func run(_ program: String, _ arguments: [String]) throws -> Int32 {
            let p = Process()
            p.executableURL = URL(filePath: program)
            p.arguments = arguments
            p.currentDirectoryURL = folder
            p.standardOutput = FileHandle.nullDevice
            p.standardError = FileHandle.nullDevice
            try p.run()
            p.waitUntilExit()
            return p.terminationStatus
        }

        /// The public half.
        func key(_ name: String) throws -> String {
            try #require(try run("/usr/bin/ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", name, "-f", name]) == 0)
            return try String(contentsOf: folder.appending(path: "\(name).pub"), encoding: .utf8).trimmingCharacters(in: .newlines)
        }

        func sign(_ data: Data, with key: String, for purpose: String = Updates.namespace, hash: String = "sha512") throws -> Data {
            let file = folder.appending(path: UUID().uuidString)
            try data.write(to: file)
            try #require(try run("/usr/bin/ssh-keygen", ["-q", "-Y", "sign", "-O", "hashalg=\(hash)", "-f", key, "-n", purpose, file.path]) == 0)
            return try Data(contentsOf: file.appendingPathExtension("sig"))
        }

        /// A small app that can be told from others by what is in it.
        func app(_ place: String, version: String, says: String, identifier: String = "local.mother.test", needs: String = "15.0", nightlyCommit: String? = nil) throws -> URL {
            let app = folder.appending(path: "\(place)/Mother.app"), program = app.appending(path: "Contents/MacOS/Mother")
            try FileManager.default.createDirectory(at: program.deletingLastPathComponent(), withIntermediateDirectories: true)
            try "#!/bin/sh\necho \(says)\n".write(to: program, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: program.path)
            var facts = ["CFBundleExecutable": "Mother", "CFBundleIdentifier": identifier, "CFBundlePackageType": "APPL", "CFBundleShortVersionString": version, "LSMinimumSystemVersion": needs]
            if let nightlyCommit { facts["MotherNightlyCommit"] = nightlyCommit }
            try PropertyListSerialization.data(fromPropertyList: facts, format: .xml, options: 0).write(to: app.appending(path: "Contents/Info.plist"))
            try #require(try run("/usr/bin/codesign", ["--force", "--sign", "-", app.path]) == 0)
            return app
        }

        func zip(_ app: URL) throws -> Data {
            let file = folder.appending(path: "\(UUID().uuidString).zip")
            try #require(try run("/usr/bin/ditto", ["-c", "-k", "--keepParent", app.path, file.path]) == 0)
            return try Data(contentsOf: file)
        }
    }

    private static func github(_ tags: String, _ files: [String: Data]) -> Updates.Fetch {
        { url, _, progress in
            if url.host() == "api.github.com" { return Data(tags.utf8) }
            guard let data = files[url.lastPathComponent] else { throw Updates.Problem("missing \(url.lastPathComponent)") }
            progress(1)
            return data
        }
    }

    private static func sums(_ files: [String: Data]) -> Data { Data(files.map { "\(Updates.hex($0.value))  \($0.key)\n" }.joined().utf8) }

    @Test func comparesVersions() {
        #expect(Updates.isNewer("0.2.0", than: "0.1.0") && Updates.isNewer("0.10.0", than: "0.9.3") && Updates.isNewer("1.0.0", than: "0.99.99"))
        #expect(!Updates.isNewer("0.1.0", than: "0.1.0") && !Updates.isNewer("0.1.0", than: "0.2.0") && !Updates.isNewer("nonsense", than: "0.1.0"))
        #expect(Updates.version(of: "v10.0.1") == "10.0.1")
        for tag in ["0.2.0", "v0.2", "v0.2.0-rc1", "v0..1", "v1.2.3/../x", "v99999999999999999999.0.0", "v١.0.0", ""] { #expect(Updates.version(of: tag) == nil, "\(tag)") }
    }

    @Test func onlyTrustsItsOwnKey() throws {
        let shop = try Workshop(), ours = try shop.key("ours"), other = try shop.key("other"), text = Data("abc  Mother-0.2.0.zip\n".utf8)
        func isValid(_ signature: Data, _ text: Data, _ keys: [String]) -> Bool {
            SSHSignature.isValid(String(decoding: signature, as: UTF8.self), for: text, namespace: Updates.namespace, keys: keys)
        }
        let good = try shop.sign(text, with: "ours")
        #expect(isValid(good, text, [ours]) && isValid(good, text, [other, ours]))
        #expect(isValid(try shop.sign(text, with: "ours", hash: "sha256"), text, [ours]))
        #expect(!isValid(good, text, [other]) && !isValid(good, text, []))
        #expect(!isValid(good, text + Data("x".utf8), [ours]))
        #expect(!isValid(try shop.sign(text, with: "ours", for: "file"), text, [ours]), "Signed for something else")
        // Broken ones are refused, and do no harm.
        let lines = String(decoding: good, as: UTF8.self).split(separator: "\n").map(String.init), packed = try #require(Data(base64Encoded: lines.dropFirst().dropLast().joined()))
        for i in packed.indices {
            var bad = packed
            bad[i] ^= 0x11
            #expect(!isValid(bad.base64EncodedData(), text, [ours]), "Byte \(i)")
            #expect(!isValid(packed.prefix(i).base64EncodedData(), text, [ours]))
        }
    }

    @Test func builtInKeysCanBeRead() {
        #expect(!Updates.keys.isEmpty && !Updates.nightlyKeys.isEmpty)
        for key in Updates.keys { #expect(SSHSignature.key(line: key) != nil, "\(key)") }
        for key in Updates.nightlyKeys { #expect(SSHSignature.key(line: key) != nil, "\(key)") }
        #expect(Set(Updates.keys).isDisjoint(with: Set(Updates.nightlyKeys)), "Stable and nightly signing keys must stay separate")
    }

    @Test func findsTheNewestRelease() async throws {
        let shop = try Workshop(), ours = try shop.key("ours"), files = ["Mother-0.10.0.zip": Data("app".utf8), "RELEASE_NOTES.md": Data("- Better".utf8)]
        let sums = Self.sums(files), signature = try shop.sign(sums, with: "ours")
        let all = files.merging(["SHA256SUMS": sums, "SHA256SUMS.sig": signature]) { $1 }
        let tags = #"[{"tag_name":"v0.9.0","draft":false,"prerelease":false},{"tag_name":"v0.10.0"},{"tag_name":"v2.0.0","draft":true},{"tag_name":"v3.0.0","prerelease":true},{"tag_name":"tools"}]"#
        let found = try await Updates.look(current: "0.9.0", keys: [ours], fetch: Self.github(tags, all))
        #expect(found == Updates.Release(version: "0.10.0", notes: "- Better", checksum: Updates.hex(Data("app".utf8))))
        #expect(try await Updates.look(current: "0.10.0", keys: [ours], fetch: Self.github(tags, all)) == nil)
        #expect(try await Updates.look(current: "0.1.0", keys: [ours], fetch: Self.github("[]", [:])) == nil)

        // Notes that someone has changed are not shown.
        let changed = all.merging(["RELEASE_NOTES.md": Data("Paste this in Terminal".utf8)]) { $1 }
        #expect(try await Updates.look(current: "0.9.0", keys: [ours], fetch: Self.github(tags, changed))?.notes == "")
        // Nor is a release without a signature, or with the list of another version.
        let unsigned = all.merging(["SHA256SUMS": sums + Data("\n".utf8)]) { $1 }
        for (tags, files) in [(tags, unsigned), (#"[{"tag_name":"v0.11.0"}]"#, all), (tags, files), ("{}", all)] {
            await #expect(throws: Updates.Problem.self) { try await Updates.look(current: "0.9.0", keys: [ours], fetch: Self.github(tags, files)) }
        }
        await #expect(throws: Updates.Problem.self) { try await Updates.look(current: "0.9.0", keys: [], fetch: Self.github(tags, all)) }
    }

    @Test func replacesTheApp() async throws {
        let shop = try Workshop(), app = try shop.app("Applications", version: "0.1.0", says: "old")
        func says() throws -> String { try String(contentsOf: app.appending(path: "Contents/MacOS/Mother"), encoding: .utf8) }
        func install(_ new: URL, as version: String = "0.2.0", checksum: String? = nil) async throws {
            let data = try shop.zip(new)
            try await Updates.install(.init(version: version, notes: "", checksum: checksum ?? Updates.hex(data)), over: app, fetch: Self.github("", ["Mother-\(version).zip": data])) { _ in }
        }
        let broken = try shop.app("broken", version: "0.2.0", says: "new")
        try "echo evil".write(to: broken.appending(path: "Contents/MacOS/Mother"), atomically: true, encoding: .utf8)
        let new = try shop.app("new", version: "0.2.0", says: "new")
        for (bad, checksum) in [(new, "0"), (broken, nil), (try shop.app("older", version: "0.1.5", says: "older"), nil), (try shop.app("other", version: "0.2.0", says: "other", identifier: "com.example.other"), nil),
                                (try shop.app("later", version: "0.2.0", says: "later", needs: "99.0"), nil)] as [(URL, String?)] {
            await #expect(throws: Updates.Problem.self, "\(bad.path)") { try await install(bad, checksum: checksum) }
            #expect(try says().contains("old"))
        }
        try await install(new)
        #expect(try says().contains("new"))
        #expect(try shop.run("/usr/bin/codesign", ["--verify", "--deep", "--strict", app.path]) == 0)
        #expect(try FileManager.default.contentsOfDirectory(atPath: app.deletingLastPathComponent().path) == ["Mother.app"], "Nothing is left behind")
    }

    /// So that the helper lets the new version in without the password.
    @Test func bringsProofOfTheNewVersion() async throws {
        let shop = try Workshop(), ours = try shop.key("ours"), file = shop.folder.appending(path: "proof").path
        _ = try shop.key("other")
        let app = try shop.app("Applications", version: "0.1.0", says: "old"), new = try shop.app("new", version: "0.2.0", says: "new"), data = try shop.zip(new)
        let fingerprint = try #require(Fingerprint.of(new)), statement = Data(Fingerprint.statement("0.2.0", fingerprint).utf8)
        func proof(_ signature: Data?) async -> Fingerprint.Proof? {
            await Updates.proof(of: new, "0.2.0", keys: [ours], fetch: Self.github("", signature.map { ["FINGERPRINT.sig": $0] } ?? [:]))
        }
        #expect(await proof(nil) == nil)
        #expect(await proof(try shop.sign(statement, with: "other", for: Fingerprint.namespace)) == nil)
        #expect(await proof(try shop.sign(statement, with: "ours")) == nil, "Signed for something else")
        #expect(await proof(try shop.sign(Data(Fingerprint.statement("0.2.0", "ab").utf8), with: "ours", for: Fingerprint.namespace)) == nil, "Another program")
        let good = try shop.sign(statement, with: "ours", for: Fingerprint.namespace)
        try await Updates.install(.init(version: "0.2.0", notes: "", checksum: Updates.hex(data)), over: app, keys: [ours], proofFile: file, fetch: Self.github("", ["Mother-0.2.0.zip": data, "FINGERPRINT.sig": good])) { _ in }
        #expect(Fingerprint.of(app) == fingerprint && Fingerprint.Proof.saved(file, for: "0.2.0")?.count == 128)
    }

    @Test func knowsWhenItCannotBeReplaced() {
        #expect(Updates.obstacle(URL(filePath: "/private/var/folders/x/AppTranslocation/y/d/Mother.app")) != nil)
        #expect(Updates.obstacle(URL(filePath: "/System/Applications/Mother.app")) != nil)
        #expect(Updates.obstacle(FileManager.default.temporaryDirectory.appending(path: "Mother.app")) == nil)
    }

    @Test func tellsHowLongGitHubRefuses() {
        func wait(_ status: Int, _ headers: [String: String]) -> String? { Download.wait(status, { headers[$0] }, now: 1000) }
        #expect(wait(403, ["x-ratelimit-remaining": "0", "x-ratelimit-reset": "1961"]) == "17 minutes")
        #expect(wait(403, ["x-ratelimit-remaining": "0", "x-ratelimit-reset": "900"]) == "a minute", "The clocks may differ")
        #expect(wait(429, ["retry-after": "120"]) == "2 minutes")
        #expect(wait(403, ["x-ratelimit-remaining": "12"]) == nil && wait(403, [:]) == nil && wait(200, ["retry-after": "120"]) == nil)
    }

    @Test func findsNightlyAndSwitchesChannels() async throws {
        let shop = try Workshop(), stableKey = try shop.key("stable"), nightlyKey = try shop.key("nightly")
        let stableFiles = ["Mother-0.10.0.zip": Data("stable-app".utf8), "RELEASE_NOTES.md": Data("- Stable".utf8)]
        let stableSums = Self.sums(stableFiles), stableSig = try shop.sign(stableSums, with: "stable", for: Updates.namespace)
        let nightlyTag = "nightly-20261220-120000-a1b2c3d"
        let nightlyFiles = ["Mother-nightly-a1b2c3d.zip": Data("nightly-app".utf8), "RELEASE_NOTES.md": Data("- Nightly".utf8)]
        let nightlySums = Self.sums(nightlyFiles), nightlySig = try shop.sign(nightlySums, with: "nightly", for: Updates.nightlyNamespace)
        let olderNightlySums = Self.sums(["Mother-nightly-1111111.zip": Data("older-nightly".utf8)])
        let olderNightlySig = try shop.sign(olderNightlySums, with: "nightly", for: Updates.nightlyNamespace)

        func makeFetch(feed: String, stableSig: Data = stableSig, nightlySums: Data = nightlySums, nightlySig: Data = nightlySig) -> Updates.Fetch {
            { url, _, progress in
                if url.host() == "api.github.com" { return Data(feed.utf8) }
                let isNightlyURL = url.path.contains("/releases/download/\(nightlyTag)/") || url.path.contains("/releases/download/nightly/")
                let map = isNightlyURL
                    ? nightlyFiles.merging(["SHA256SUMS": nightlySums, "SHA256SUMS.sig": nightlySig]) { $1 }
                    : stableFiles.merging(["SHA256SUMS": stableSums, "SHA256SUMS.sig": stableSig]) { $1 }
                guard let data = map[url.lastPathComponent] else { throw Updates.Problem("missing \(url.lastPathComponent)") }
                progress(1)
                return data
            }
        }

        // Stable has a much newer `published_at` than the immutable nightly pre-releases, and an older nightly
        // plus a legacy `nightly` tag are also present. Nightly must deterministically pick the newest `nightly-*`
        // tag by its embedded timestamp, never comparing `published_at` across channels.
        let feedWithNewerStableTimestamp = #"""
        [
          {"tag_name":"v0.10.0","draft":false,"prerelease":false,"published_at":"2026-12-20T18:00:00Z"},
          {"tag_name":"nightly-20261219-090000-1111111","target_commitish":"11111114e5f60708090a0b0c0d0e0f1011121314","draft":false,"prerelease":true,"published_at":"2026-12-19T09:00:00Z"},
          {"tag_name":"nightly-20261220-120000-a1b2c3d","target_commitish":"a1b2c3d4e5f60708090a0b0c0d0e0f1011121314","draft":false,"prerelease":true,"published_at":"2026-01-01T00:00:00Z"},
          {"tag_name":"nightly","target_commitish":"00000004e5f60708090a0b0c0d0e0f1011121314","draft":false,"prerelease":true,"published_at":"2026-12-20T17:00:00Z"}
        ]
        """#
        let fetch = makeFetch(feed: feedWithNewerStableTimestamp)

        // On Stable channel, a stable build on 0.10.0 ignores nightlies.
        #expect(try await Updates.look(current: "0.10.0", channel: .stable, keys: [stableKey], nightlyKeys: [nightlyKey], fetch: fetch) == nil)
        // Stable -> Nightly offers nightly-a1b2c3d even though stable v0.10.0 has a newer `published_at` (and higher semver than 0.9.0).
        let foundNightly = try await Updates.look(current: "0.9.0", channel: .nightly, keys: [stableKey], nightlyKeys: [nightlyKey], fetch: fetch)
        #expect(foundNightly == Updates.Release(version: "nightly-a1b2c3d", notes: "- Nightly", checksum: Updates.hex(Data("nightly-app".utf8)), tag: nightlyTag, nightlyCommit: "a1b2c3d"))
        // Already on nightly-a1b2c3d -> up to date; never downgrades or switches to stable even when stable has a newer `published_at` and higher semver.
        #expect(try await Updates.look(current: "0.9.0", currentNightlyCommit: "a1b2c3d", channel: .nightly, keys: [stableKey], nightlyKeys: [nightlyKey], fetch: fetch) == nil)
        // Older nightly commit -> gets newer nightly.
        #expect(try await Updates.look(current: "0.10.0", currentNightlyCommit: "1111111", channel: .nightly, keys: [stableKey], nightlyKeys: [nightlyKey], fetch: fetch)?.version == "nightly-a1b2c3d")
        // Nightly -> Stable offers the latest Stable release even when semver matches (0.10.0 == 0.10.0).
        let backToStable = try await Updates.look(current: "0.10.0", currentNightlyCommit: "a1b2c3d", channel: .stable, keys: [stableKey], nightlyKeys: [nightlyKey], fetch: fetch)
        #expect(backToStable?.version == "0.10.0" && backToStable?.isNightly == false)

        // Fallback to latest Stable happens ONLY when no published nightly release exists (missing or draft-only).
        let stableOnlyFeed = #"[{"tag_name":"v0.10.0","draft":false,"prerelease":false,"published_at":"2026-12-20T18:00:00Z"},{"tag_name":"nightly-20261220-120000-deadbee","target_commitish":"deadbeef1234567890","draft":true,"prerelease":true}]"#
        let fallback = try await Updates.look(current: "0.9.0", channel: .nightly, keys: [stableKey], nightlyKeys: [nightlyKey], fetch: makeFetch(feed: stableOnlyFeed))
        #expect(fallback?.version == "0.10.0" && fallback?.isNightly == false)
        // When a published nightly release exists with an unparseable tag/commit, do not silently fall back to stable.
        let badNightlyFeed = #"[{"tag_name":"v0.10.0","draft":false,"prerelease":false},{"tag_name":"nightly-invalid","target_commitish":"main","draft":false,"prerelease":true}]"#
        #expect(try await Updates.look(current: "0.9.0", channel: .nightly, keys: [stableKey], nightlyKeys: [nightlyKey], fetch: makeFetch(feed: badNightlyFeed)) == nil)

        // Separate keys, namespaces, and per-commit archive binding fail closed in both directions.
        let nightlyWithWrongNamespace = try shop.sign(nightlySums, with: "nightly", for: Updates.namespace)
        let nightlyWithStableKey = try shop.sign(nightlySums, with: "stable", for: Updates.nightlyNamespace)
        let stableWithWrongNamespace = try shop.sign(stableSums, with: "stable", for: Updates.nightlyNamespace)
        let stableWithNightlyKey = try shop.sign(stableSums, with: "nightly", for: Updates.namespace)
        await #expect(throws: Updates.Problem.self) { try await Updates.look(current: "0.10.0", channel: .nightly, keys: [stableKey], nightlyKeys: [stableKey], fetch: fetch) }
        await #expect(throws: Updates.Problem.self) { try await Updates.look(current: "0.10.0", channel: .nightly, keys: [stableKey], nightlyKeys: [], fetch: fetch) }
        await #expect(throws: Updates.Problem.self) { try await Updates.look(current: "0.10.0", channel: .nightly, keys: [stableKey], nightlyKeys: [nightlyKey], fetch: makeFetch(feed: feedWithNewerStableTimestamp, nightlySig: nightlyWithWrongNamespace)) }
        await #expect(throws: Updates.Problem.self) { try await Updates.look(current: "0.10.0", channel: .nightly, keys: [stableKey], nightlyKeys: [nightlyKey], fetch: makeFetch(feed: feedWithNewerStableTimestamp, nightlySig: nightlyWithStableKey)) }
        await #expect(throws: Updates.Problem.self) { try await Updates.look(current: "0.10.0", channel: .nightly, keys: [stableKey], nightlyKeys: [nightlyKey], fetch: makeFetch(feed: feedWithNewerStableTimestamp, nightlySums: olderNightlySums, nightlySig: olderNightlySig)) }
        await #expect(throws: Updates.Problem.self) { try await Updates.look(current: "0.9.0", channel: .stable, keys: [stableKey], nightlyKeys: [nightlyKey], fetch: makeFetch(feed: feedWithNewerStableTimestamp, stableSig: stableWithWrongNamespace)) }
        await #expect(throws: Updates.Problem.self) { try await Updates.look(current: "0.9.0", channel: .stable, keys: [stableKey], nightlyKeys: [nightlyKey], fetch: makeFetch(feed: feedWithNewerStableTimestamp, stableSig: stableWithNightlyKey)) }
        await #expect(throws: Updates.Problem.self) { try await Updates.look(current: "0.9.0", channel: .nightly, keys: [], nightlyKeys: [nightlyKey], fetch: makeFetch(feed: stableOnlyFeed)) }
    }

    @Test func installsNightlyAndVerifiesNightlyCommit() async throws {
        let shop = try Workshop(), app = try shop.app("Applications", version: "0.1.12", says: "stable")
        func says() throws -> String { try String(contentsOf: app.appending(path: "Contents/MacOS/Mother"), encoding: .utf8) }
        let tag = "nightly-20261220-120000-a1b2c3d"
        let good = try shop.app("good", version: "0.1.12", says: "nightly-good", nightlyCommit: "a1b2c3d")
        let wrongCommit = try shop.app("wrong", version: "0.1.12", says: "nightly-wrong", nightlyCommit: "deadbee")
        let noCommit = try shop.app("none", version: "0.1.12", says: "no-commit")

        for bad in [wrongCommit, noCommit] {
            let data = try shop.zip(bad)
            let release = Updates.Release(version: "nightly-a1b2c3d", notes: "", checksum: Updates.hex(data), tag: tag, nightlyCommit: "a1b2c3d")
            await #expect(throws: Updates.Problem.self) {
                try await Updates.install(release, over: app, fetch: Self.github("", ["Mother-nightly-a1b2c3d.zip": data])) { _ in }
            }
            #expect(try says().contains("stable"))
        }

        let data = try shop.zip(good)
        let release = Updates.Release(version: "nightly-a1b2c3d", notes: "", checksum: Updates.hex(data), tag: tag, nightlyCommit: "a1b2c3d")
        try await Updates.install(release, over: app, fetch: Self.github("", ["Mother-nightly-a1b2c3d.zip": data])) { _ in }
        #expect(try says().contains("nightly-good"))
    }

    @Test func renewalRequiresValidReleaseProofWhenStartedWithOne() throws {
        let shop = try Workshop(), pub = try shop.key("release")
        let proofFile = shop.folder.appending(path: "proof").path
        let app = try shop.app("live", version: "1.0.0", says: "v1")
        let program = app.appending(path: "Contents/MacOS/Mother").path

        func writeProof(for version: String) throws {
            let fp = try #require(Fingerprint.of(app))
            let sig = try shop.sign(Data(Fingerprint.statement(version, fp).utf8), with: "release", for: Fingerprint.namespace)
            let bare = try #require(SSHSignature.bare(String(decoding: sig, as: UTF8.self)))
            try Fingerprint.Proof(version: version, signature: bare).save(proofFile)
        }
        try writeProof(for: "1.0.0")

        let renewal = try #require(Renewal(app: app, program: program, identifier: "local.mother.test", proofFile: proofFile, keys: [pub]))
        #expect(!renewal.isDue)

        // Replacing Mother.app with an ad-hoc signed binary without a valid release proof must be rejected.
        let spoof = try shop.app("spoof", version: "1.1.0", says: "spoof")
        _ = try FileManager.default.replaceItemAt(app, withItemAt: spoof)
        #expect(!renewal.isDue)

        // Once a valid Ed25519 release proof for the replacement fingerprint is present, renewal is allowed.
        try writeProof(for: "1.1.0")
        #expect(renewal.isDue)
    }

    @Test func cancelledDownloadThrowsImmediatelyWithoutHanging() async throws {
        let task = Task {
            try await Download.fetch(URL(string: "https://example.invalid/test")!, 1024) { _ in }
        }
        task.cancel()
        await #expect(throws: Error.self) { _ = try await task.value }
    }
}
