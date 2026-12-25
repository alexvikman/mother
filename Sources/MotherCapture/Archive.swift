import CryptoKit
import Foundation
import MotherCore
import os

/// Keeps what has been seen for 30 days or less, on this Mac only.
///
/// Names of programs, hosts and addresses are encrypted, with a key that macOS only gives to Mother. What others can read in the file
/// are times, amounts, ports and process numbers. Only the Mother with a window writes, on a queue of its own and a batch at a time.
public final class Archive: @unchecked Sendable {
    /// The longest that anything is kept.
    public static let mostDays = 30
    static let standard = NSHomeDirectory() + "/Library/Application Support/Mother/history.sqlite"
    /// The oldest is thrown away early if the file grows beyond this, such as after someone has scanned a whole network.
    static let mostBytes = 1_000_000_000.0
    var mostBytes = Archive.mostBytes
    /// How many lookups are saved at a time, which is every half minute. Only someone who floods the network makes more.
    static let mostLookups = 2000

    static let layout = """
        CREATE TABLE IF NOT EXISTS proof(sealed BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS programs(id INTEGER PRIMARY KEY, mark BLOB NOT NULL UNIQUE, sealed BLOB NOT NULL, first REAL NOT NULL, last REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS places(id INTEGER PRIMARY KEY, mark BLOB NOT NULL UNIQUE, sealed BLOB NOT NULL, first REAL NOT NULL, last REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS origins(id INTEGER PRIMARY KEY, mark BLOB NOT NULL UNIQUE, sealed BLOB NOT NULL, first REAL NOT NULL, last REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS connections(session INTEGER NOT NULL, flow INTEGER NOT NULL, program INTEGER NOT NULL, place INTEGER NOT NULL, peer INTEGER NOT NULL,
            pid INTEGER NOT NULL, udp INTEGER NOT NULL, proto TEXT NOT NULL, port INTEGER NOT NULL, local_port INTEGER NOT NULL, version INTEGER, cipher INTEGER,
            named INTEGER NOT NULL, state TEXT NOT NULL, opened REAL NOT NULL, ended REAL, seen REAL NOT NULL, down REAL NOT NULL, up REAL NOT NULL,
            PRIMARY KEY(session, flow)) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS connections_seen ON connections(seen);
        CREATE INDEX IF NOT EXISTS connections_program ON connections(program);
        CREATE INDEX IF NOT EXISTS connections_open ON connections(pid, local_port) WHERE ended IS NULL;
        CREATE TABLE IF NOT EXISTS hours(hour INTEGER NOT NULL, program INTEGER NOT NULL, place INTEGER NOT NULL, opened INTEGER NOT NULL, closed INTEGER NOT NULL, down REAL NOT NULL, up REAL NOT NULL,
            resent REAL NOT NULL, latency REAL NOT NULL, measured INTEGER NOT NULL, PRIMARY KEY(hour, program, place)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS lookups(time REAL NOT NULL, sealed BLOB NOT NULL);
        CREATE INDEX IF NOT EXISTS lookups_time ON lookups(time);
        CREATE TABLE IF NOT EXISTS seen(mark BLOB PRIMARY KEY, sealed BLOB NOT NULL, first REAL NOT NULL, last REAL NOT NULL) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS networks(mark BLOB PRIMARY KEY, sealed BLOB NOT NULL, chosen INTEGER NOT NULL, last REAL NOT NULL) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS usage(network BLOB NOT NULL, day TEXT NOT NULL, down REAL NOT NULL, up REAL NOT NULL, PRIMARY KEY(network, day)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS secrets(name TEXT PRIMARY KEY, sealed BLOB NOT NULL) WITHOUT ROWID;
        DROP TABLE IF EXISTS askers;
        """

    /// Files from older versions of Mother only tell how much each connection used in all, and nothing of what was sent again. The best guess is that it was spread out evenly.
    static let spread = """
        WITH RECURSIVE parts(program, place, opened, ended, seen, down, up, start, hour) AS (
            SELECT program, place, opened, ended, max(seen, opened + 1), down, up, CAST(max(opened, seen - 2592000) / 3600 AS INTEGER), CAST(max(opened, seen - 2592000) / 3600 AS INTEGER) FROM connections
            UNION ALL SELECT program, place, opened, ended, seen, down, up, start, hour + 1 FROM parts WHERE (hour + 1) * 3600 < seen)
        INSERT INTO hours SELECT hour, program, place, sum(hour = start), sum(ended IS NOT NULL AND (hour + 1) * 3600 >= seen), sum(down * share), sum(up * share), 0, 0, 0
            FROM (SELECT *, (min(seen, (hour + 1) * 3600.0) - max(opened, hour * 3600.0)) / (seen - opened) AS share FROM parts) GROUP BY hour, program, place
        """

    /// Columns that files from older versions of Mother lack: who opened the connection, more about its encryption, its JA4 TLS fingerprint, and its process origin.
    static let newer = ["inward", "key_group", "flaws", "ja4", "origin"]

    private let path: String
    private let keys: KeyStore
    private let queue = DispatchQueue(label: "mother.archive", qos: .utility)
    private let sign: (String) -> Signature
    /// Tells the connections of one run of Mother from those of another, as they are numbered from 1 each time.
    let session: Int64
    // Only touched on the queue
    private var database: Database?
    private var sealer: Sealer?
    private var ids: [Data: Int64] = [:]
    private var cleaned = -Double.infinity
    /// How much each open connection had sent again the last time it was saved.
    private var resent: [UInt64: Double] = [:]
    /// The user has said no. Asking again every time there is something to save would be rude.
    private var isRefused = false
    /// A key that could not be moved to the helper yet.
    private var unsettled: SymmetricKey?
    private struct State { var trouble: String?, sealer: Sealer?, days: Int, isLost = false }
    private let state: OSAllocatedUnfairLock<State>
    // Only touched by the one who saves
    private var taken = 0
    private var lookups: [(Double, DNSAnswer)] = []

    /// Why nothing is being saved. Nil when all is well.
    public var trouble: String? { state.withLock { $0.trouble } }

    /// Whether what had been saved had to be thrown away when Mother started, as the key to it was gone or had been replaced.
    public var isLost: Bool { state.withLock { $0.isLost } }

    /// How long to keep what is seen. With 0, nothing new is saved, and what is there goes when it is 30 days old.
    public var days: Int { state.withLock { $0.days } }

    public convenience init(days: Int) {
        let inspector = ProgramInspector()
        self.init(path: Self.standard, keys: .standard(mayAsk: true), days: days, session: Int64(Date().timeIntervalSince1970 * 1000)) { inspector.facts($0, 0).signature }
    }

    init(path: String, keys: KeyStore, days: Int = Archive.mostDays, session: Int64, sign: @escaping (String) -> Signature) {
        self.path = path
        self.keys = keys
        self.session = session
        self.sign = sign
        state = OSAllocatedUnfairLock(initialState: State(trouble: nil, sealer: nil, days: days))
        queue.async { self.attempt { try self.open(); try self.clean(Date().timeIntervalSince1970) } }
    }

    private func attempt(_ body: () throws -> Void) {
        guard !isRefused else { return }
        do {
            try body()
            state.withLock { $0.trouble = nil }
        } catch {
            isRefused = error is KeyStore.Refused
            state.withLock { $0.trouble = "\(error)" }
        }
    }

    private func open() throws {
        let folder = (path as NSString).deletingLastPathComponent
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        // Any program can put a key of its own in the keychain, and then read all that is saved with it. So only the one that fits
        // the file is used again, and otherwise there is a new one. Someone who replaces the file as well is only noticed when the helper
        // keeps the key. Without its key, nobody can ever read what is there.
        let found = try keys.find(), known = found.map { Sealer($0.key) }, isThere = FileManager.default.fileExists(atPath: path)
        var new = isThere ? try make() : nil, proof: Data?
        try new?.run("SELECT sealed FROM proof") { proof = $0.data(0); return false }
        let sealer: Sealer
        if let known, let proof, known.open(proof, "proof") != nil {
            sealer = known
            unsettled = found!.isCertain || keys.settle(found!.key) ? nil : found!.key
        } else {
            new = nil
            try removeFiles()
            let key = try keys.make()
            sealer = Sealer(key)
            unsettled = key
            new = try make()
            try new!.run("INSERT INTO proof VALUES(?)", [.data(sealer.close(["mother"], "proof"))])
            // With a key that only Mother can have made, there was a file too.
            if proof != nil || found?.isCertain == true { state.withLock { $0.isLost = true } }
        }
        database = new
        self.sealer = sealer
        ids.removeAll()
        resent.removeAll()
        state.withLock { $0.sealer = sealer }
    }

    private func make() throws -> Database {
        // Made before SQLite does, so that no other user can ever read it. Its other files get the same rights.
        if !FileManager.default.fileExists(atPath: path) { FileManager.default.createFile(atPath: path, contents: nil, attributes: [.posixPermissions: 0o600]) }
        // The key is not in the backup, and what has been erased should be gone.
        var file = URL(filePath: path), values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? file.setResourceValues(values)
        let new = try Database(path)
        try new.execute("PRAGMA auto_vacuum = INCREMENTAL; PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA secure_delete = ON;")
        let hasNoHours = try new.number("SELECT count(*) FROM sqlite_master WHERE name IN ('connections', 'hours')") == 1
        try new.execute(Self.layout)
        if hasNoHours { try new.together { try new.execute(Self.spread) } }
        for column in Self.newer where try new.number("SELECT count(*) FROM pragma_table_info('connections') WHERE name = ?", [.text(column)]) == 0 {
            try new.execute("ALTER TABLE connections ADD COLUMN \(column) \(column == "ja4" ? "TEXT" : "INTEGER")")
        }
        return new
    }

    private let activeReaders = DispatchGroup()
    private let readerGate = OSAllocatedUnfairLock(initialState: false)

    private func removeFiles() throws {
        database = nil
        readerGate.withLock { $0 = true }
        defer { readerGate.withLock { $0 = false } }
        _ = activeReaders.wait(timeout: .now() + 5)
        for end in ["", "-wal", "-shm"] where FileManager.default.fileExists(atPath: path + end) { try FileManager.default.removeItem(atPath: path + end) }
    }

    // MARK: - Saving

    public func add(_ answer: DNSAnswer, at time: Double) { if lookups.count < Self.mostLookups { lookups.append((time, answer)) } }

    /// Saves what has ended since last time. With `open`, also how far the open ones have come.
    public func save(_ tracker: ConnectionTracker, open: Bool) {
        var items = Array(tracker.history.suffix(max(tracker.archived - taken, 0)))
        taken = tracker.archived
        if open { items += tracker.connections.values }
        let answers = lookups
        lookups.removeAll()
        let now = tracker.date
        guard days > 0 else { return queue.async { self.attempt { if now - self.cleaned > 3600 { try self.clean(now) } } } }
        guard !items.isEmpty || !answers.isEmpty else { return }
        let all = items.map { ($0, Contact($0, in: tracker).couldBeNamed) }
        queue.async { self.attempt { try self.write(all, answers, now) } }
    }

    /// What has been seen on the networks, and how much each has been used. The last part is whole each time, not what has been added.
    public func save(_ seen: [Seen], forgotten: [Seen] = [], _ networks: [NetworkUsage.Network], at now: Double) {
        guard days > 0, !seen.isEmpty || !networks.isEmpty || !forgotten.isEmpty else { return }
        queue.async { self.attempt {
            if self.database == nil { try self.open() }
            guard let database = self.database, let sealer = self.sealer else { return }
            try database.together {
                // First, as it may have come back since.
                for item in forgotten { try database.run("DELETE FROM seen WHERE mark = ?", [.data(sealer.mark([item.kind.rawValue, item.scope, item.value], "seen"))]) }
                for item in seen {
                    let fields = [item.kind.rawValue, item.scope, item.value]
                    try database.run("INSERT INTO seen VALUES(?, ?, ?, ?) ON CONFLICT(mark) DO UPDATE SET last = excluded.last",
                                     [.data(sealer.mark(fields, "seen")), .data(sealer.close(fields, "seen")), .number(now), .number(now)])
                }
                for item in networks {
                    let mark = Database.Value.data(sealer.mark([item.id], "networks"))
                    try database.run("INSERT OR REPLACE INTO networks VALUES(?, ?, ?, ?)",
                                     [mark, .data(sealer.close([item.id, item.title, item.name, "\(item.limit)", item.told], "networks")), .integer(item.isChosen ? 1 : 0), .number(item.last)])
                    for (day, used) in item.days { try database.run("INSERT OR REPLACE INTO usage VALUES(?, ?, ?, ?)", [mark, .text(day), .number(used.down), .number(used.up)]) }
                }
            }
        } }
    }

    /// Something of the user's that only Mother may read, such as a key to a service. Kept with the history, as the key to that is well guarded
    /// and one in the keychain would make macOS ask after every update. Nil takes it away.
    public func keep(secret: String?, for name: String) {
        queue.async { self.attempt {
            if self.database == nil { try self.open() }
            guard let database = self.database, let sealer = self.sealer else { return }
            if let secret { try database.run("INSERT OR REPLACE INTO secrets VALUES(?, ?)", [.text(name), .data(sealer.close([name, secret], "secrets"))]) }
            else { try database.run("DELETE FROM secrets WHERE name = ?", [.text(name)]) }
        } }
    }

    /// Nothing happens if the file could not be opened yet. Ask again later.
    public func secret(for name: String, then: @escaping @Sendable (String?) -> Void) {
        queue.async {
            guard let database = self.database, let sealer = self.sealer else { return }
            var found: String?
            do { try database.run("SELECT sealed FROM secrets WHERE name = ?", [.text(name)]) { r in
                if let f = sealer.open(r.data(0), "secrets"), f.count == 2, f[0] == name { found = f[1] }
                return false
            } } catch { return }
            then(found)
        }
    }

    /// What was known when Mother started, for telling what is new.
    public struct Memory: Sendable {
        public var programs: [KnownPrograms.Past] = [], seen: [(seen: Seen, first: Double)] = [], networks: [NetworkUsage.Network] = []
    }

    /// Nothing happens if the file could not be opened yet. Ask again later.
    public func recall(then: @escaping @Sendable (Memory) -> Void) {
        queue.async {
            guard let sealer = self.sealer, let reader = try? ArchiveReader(self.path, sealer), let memory = try? reader.memory(before: Double(self.session) / 1000) else { return }
            then(memory)
        }
    }

    /// The tracker is about to count from nothing again. What it has seen is still saved.
    public func saveAndRestart(_ tracker: ConnectionTracker) {
        save(tracker, open: true)
        taken = 0
    }

    /// Waits until everything is on disk, but not for ever: macOS may be waiting for an answer about the key.
    @discardableResult
    public func finish(seconds: Double = 2) -> Bool {
        let done = DispatchSemaphore(value: 0)
        queue.async { done.signal() }
        return done.wait(timeout: .now() + seconds) == .success
    }

    /// Non-blocking async version of `finish()`, for UI callers that must not stall the main thread.
    public func whenFinished() async {
        await withCheckedContinuation { continuation in
            queue.async { continuation.resume() }
        }
    }

    /// Reads the archive summary off the caller's actor/thread so UI refreshes never perform synchronous SQLite I/O.
    public func summaryAsync() async -> Summary {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .utility).async { [self] in
                continuation.resume(returning: self.summary())
            }
        }
    }

    /// Forgets everything for good, also the key and who may read. Starts over with an empty file, and expects the tracker to be cleared too.
    public func erase() {
        taken = 0
        lookups.removeAll()
        queue.async {
            self.isRefused = false
            self.state.withLock { $0.sealer = nil; $0.isLost = false }
            self.attempt {
                try self.removeFiles()
                try self.open()
                // It was meant to be gone.
                self.state.withLock { $0.isLost = false }
            }
        }
    }

    /// What is older than this is forgotten at once.
    public func keep(days: Int) {
        state.withLock { $0.days = days }
        queue.async { self.attempt { try self.clean(Date().timeIntervalSince1970) } }
    }

    /// Who signed a program is only looked up once each time Mother runs. This does it again, after one has changed.
    public func checkSignaturesAgain() { queue.async { self.ids.removeAll() } }

    /// After a no, or when something else went wrong.
    public func tryAgain() {
        queue.async {
            self.isRefused = false
            self.attempt { if self.database == nil { try self.open() } }
        }
    }

    /// The helper has let Mother in, and may have the key, or take care of it from now on.
    public func helperIsReady() {
        queue.async {
            if self.database == nil {
                self.isRefused = false
                self.attempt { try self.open() }
            } else if let key = self.unsettled, self.keys.settle(key) { self.unsettled = nil }
        }
    }

    private func write(_ items: [(Connection, Bool)], _ answers: [(Double, DNSAnswer)], _ now: Double) throws {
        if database == nil { try open() }
        guard let database, let sealer else { return }
        if ids.count > 50_000 { ids.removeAll() }
        // Outside of the transaction, as checking signatures takes a while the first time.
        let signed = items.map { c, _ in signature(c.flow, sealer) }
        var addedMarks: [Data] = []
        var resentUpdates: [UInt64: Double?] = [:]
        do {
            try database.together {
                var used: [String: Set<Int64>] = [:]
                for (i, (c, couldBeNamed)) in items.enumerated() {
                    let f = c.flow
                    let program = try id("programs", [f.path, f.process, f.app], signed[i].map { [$0.code] }, database, sealer, now, added: &addedMarks)
                    let place = try id("places", [f.host ?? "", f.ip, f.country], [], database, sealer, now, added: &addedMarks)
                    let origin: Int64?
                    if !f.ancestors.isEmpty || !f.script.isEmpty {
                        let oid = try id("origins", [f.ancestors.joined(separator: "\u{1f}"), f.script], [], database, sealer, now, added: &addedMarks)
                        used["origins", default: []].insert(oid)
                        origin = oid
                    } else {
                        origin = nil
                    }
                    used["programs", default: []].insert(program); used["places", default: []].insert(place)
                    try write(c, program, place, origin, couldBeNamed, database, sealer, now, resentUpdates: &resentUpdates)
                }
                for (table, all) in used { for id in all { try database.run("UPDATE \(table) SET last = ? WHERE id = ?", [.number(now), .integer(id)]) } }
                for (time, a) in answers {
                    let sealed = try sealer.close([a.host, a.kind, a.outcome.rawValue, a.server, "\(a.latency)", a.addresses.joined(separator: ",")], "lookups")
                    try database.run("INSERT INTO lookups VALUES(?, ?)", [.number(time), .data(sealed)])
                }
            }
        } catch {
            // The transaction rolled back, so drop any newly cached IDs that were never committed.
            for mark in addedMarks { ids.removeValue(forKey: mark) }
            throw error
        }
        for (flowID, value) in resentUpdates { resent[flowID] = value }
        if try now - cleaned > 3600 || now - cleaned > 60 && size(database) > mostBytes { try clean(now) }
    }

    private func size(_ database: Database) throws -> Double { try database.number("SELECT page_count * page_size FROM pragma_page_count, pragma_page_size") ?? 0 }

    /// Who signed a program, as it may be gone when someone asks. Nil when it is known already.
    private func signature(_ f: Flow, _ sealer: Sealer) -> Signature? {
        ids[sealer.mark([f.path, f.process, f.app], "programs")] == nil ? (f.path.isEmpty ? .unknown : sign(f.path)) : nil
    }

    /// The number of a program or a place. `more` is kept with it, but is not part of what it is. Nil when there is nothing new.
    private func id(_ table: String, _ fields: [String], _ more: [String]?, _ database: Database, _ sealer: Sealer, _ now: Double, added: inout [Data]) throws -> Int64 {
        let mark = sealer.mark(fields, table)
        if let id = ids[mark] { return id }
        var old: (Int64, [String])?
        try database.run("SELECT id, sealed FROM \(table) WHERE mark = ?", [.data(mark)]) { old = (Int64($0.integer(0)), sealer.open($0.data(1), table) ?? []); return false }
        let new = fields + (more ?? [])
        let id: Int64
        if let old {
            id = old.0
            // A program that could be checked before and cannot be now has probably been deleted.
            if old.1 != new, more?.first != Signature.unknown.code { try database.run("UPDATE \(table) SET sealed = ? WHERE id = ?", [.data(sealer.close(new, table)), .integer(id)]) }
        } else {
            try database.run("INSERT INTO \(table)(mark, sealed, first, last) VALUES(?, ?, ?, ?)", [.data(mark), .data(sealer.close(new, table)), .number(now), .number(now)])
            id = Int64(try database.number("SELECT last_insert_rowid()") ?? 0)
        }
        ids[mark] = id
        added.append(mark)
        return id
    }

    private func write(_ c: Connection, _ program: Int64, _ place: Int64, _ origin: Int64?, _ couldBeNamed: Bool, _ database: Database, _ sealer: Sealer, _ now: Double, resentUpdates: inout [UInt64: Double?]) throws {
        let f = c.flow, peer = ArchiveReader.peer(f, sealer), port = Database.Value.integer(Int64(f.localPort)), isUDP = Database.Value.integer(f.transport == .udp ? 1 : 0)
        // What it has used since last time, which is at most five minutes ago.
        var before: Usage?, hasEnded = false
        try database.run("SELECT down, up, ended IS NOT NULL FROM connections WHERE session = ? AND flow = ?", [.integer(session), .integer(Int64(f.id))]) { before = Usage(down: $0.number(0), up: $0.number(1)); hasEnded = $0.integer(2) == 1; return false }
        let used = before.map { Usage(down: max(c.stats.bytesIn - $0.down, 0), up: max(c.stats.bytesOut - $0.up, 0)) } ?? c.counted
        let isClosed = if case .closed = c.status { !hasEnded } else { false }
        let previousResent = resentUpdates[f.id] ?? resent[f.id]
        let again = max(c.stats.resentBytes - (previousResent ?? c.stats.resentBytes - c.resent), 0)
        resentUpdates[f.id] = c.endedOn == nil ? c.stats.resentBytes : nil
        if before == nil || used.sum > 0 || isClosed {
            let latency = used.sum > 0 ? c.stats.roundTrip : nil
            try database.run("""
                INSERT INTO hours VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(hour, program, place) DO UPDATE SET opened = opened + excluded.opened, closed = closed + excluded.closed,
                    down = down + excluded.down, up = up + excluded.up, resent = resent + excluded.resent, latency = latency + excluded.latency, measured = measured + excluded.measured
                """, [.integer(Int64((c.endedOn ?? now) / 3600)), .integer(program), .integer(place), .integer(before == nil && c.isNew ? 1 : 0), .integer(isClosed ? 1 : 0),
                     .number(used.down), .number(used.up), .number(again), .number(latency ?? 0), .integer(latency == nil ? 0 : 1)])
        }
        // Mother was started again while it was open: the row from last time is about the same connection.
        try database.run("DELETE FROM connections WHERE ended IS NULL AND session <> ? AND pid = ? AND local_port = ? AND udp = ? AND (udp = 1 OR peer = ?)",
                         [.integer(session), .integer(Int64(f.pid)), port, isUDP, .integer(peer)])
        try database.run("""
            INSERT OR REPLACE INTO connections(session, flow, program, place, peer, pid, udp, proto, port, local_port, version, cipher, named, state, opened, ended, seen, down, up, inward, key_group, flaws, ja4, origin)
            VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, [
            .integer(session), .integer(Int64(f.id)), .integer(program), .integer(place), .integer(peer), .integer(Int64(f.pid)), isUDP, .text(f.proto.rawValue),
            .integer(Int64(f.port)), port, f.security.map { .integer(Int64($0.version)) } ?? .none, f.security.map { .integer(Int64($0.cipher)) } ?? .none,
            .integer(couldBeNamed ? 1 : 0), .text(c.stateName), .number(c.openedOn), c.endedOn.map(Database.Value.number) ?? .none, .number(c.endedOn ?? now),
            .number(c.stats.bytesIn), .number(c.stats.bytesOut),
            f.opener.map { .integer($0 == .there ? 1 : 0) } ?? .none, f.security.map { .integer(Int64($0.group)) } ?? .none, f.security.map { .integer(Int64($0.flaws.rawValue)) } ?? .none,
            f.ja4.map(Database.Value.text) ?? .none, origin.map(Database.Value.integer) ?? .none,
        ])
    }

    private func clean(_ now: Double) throws {
        guard let database else { return }
        cleaned = now
        let days = days
        var oldest = now - Double(days > 0 ? min(days, Self.mostDays) : Self.mostDays) * 86400
        func forget() throws {
            let oldestHour = Int64(oldest / 3600)
            // Keep programs/places/origins referenced by the oldest surviving hour bucket.
            let entityCutoff = Double(oldestHour) * 3600
            try database.together {
                for (table, column) in [("connections", "seen"), ("lookups", "time")] {
                    try database.run("DELETE FROM \(table) WHERE \(column) < ?", [.number(oldest)])
                }
                for table in ["programs", "places", "origins"] {
                    try database.run("DELETE FROM \(table) WHERE last < ?", [.number(entityCutoff)])
                }
                try database.run("DELETE FROM hours WHERE hour < ?", [.integer(oldestHour)])
                try database.run("DELETE FROM seen WHERE last < ?", [.number(oldest)])
            }
            try database.execute("PRAGMA incremental_vacuum")
            ids.removeAll()
        }
        try forget()
        // A limit is for a whole month, which can be a day longer than the rest is kept. What the user has chosen for a network stays.
        try database.run("DELETE FROM usage WHERE day < date(?, 'unixepoch', 'localtime')", [.number(now - 31 * 86400)])
        try database.run("DELETE FROM networks WHERE chosen = 0 AND mark NOT IN (SELECT network FROM usage)")
        // The oldest goes first, a day at a time and then an hour. Lookups first, as others can cause them and they say the least.
        func shrink(_ forget: (Double) throws -> Void) throws {
            var before = oldest
            while before < now - 3600, try size(database) > mostBytes {
                before += before < now - 86400 ? 86400 : 3600
                try forget(before)
            }
        }
        try shrink {
            try database.run("DELETE FROM lookups WHERE time < ?", [.number($0)])
            try database.execute("PRAGMA incremental_vacuum")
        }
        try shrink { oldest = $0; try forget() }
    }

    // MARK: - Reading

    /// The latest connections from before, oldest first, for showing after a restart. Nothing happens if the file could not be opened yet.
    public func latest(_ count: Int, clock: Double, then: @escaping @Sendable ([Connection]) -> Void) {
        queue.async {
            guard let reader = self.reader() else { return }
            then(reader.latest(count, before: self.session, clock: clock))
        }
    }

    /// What was used hour by hour, for as long as it is kept. Reads beside the one who writes. Nil when nothing is saved.
    /// With everything that has been handed over to be saved before this.
    public func useLog() async -> UseLog? {
        await withCheckedContinuation { done in queue.async { done.resume() } }
        return await Task.detached(priority: .userInitiated) { try? self.reader()?.useLog() }.value
    }

    /// Tries rules on everything that is saved, with what has been handed over to be saved before this. Nil when nothing is saved, or when it was cancelled.
    public func trials(_ items: [Watched]) async -> [RuleTrial]? {
        await withCheckedContinuation { done in queue.async { done.resume() } }
        let work = Task.detached(priority: .userInitiated) { () -> [RuleTrial]? in
            guard !Task.isCancelled, let reader = self.reader() else { return nil }
            var trials = items.map { RuleTrial($0) }
            let now = Date().timeIntervalSince1970
            try? reader.connections(from: 0, to: now, now: now) { c in
                for i in trials.indices { trials[i].look(at: c) }
                return !Task.isCancelled
            }
            for i in trials.indices { trials[i].finish() }
            return Task.isCancelled ? nil : trials
        }
        return await withTaskCancellationHandler { await work.value } onCancel: { work.cancel() }
    }

    var key: Sealer? { state.withLock { $0.sealer } }

    /// Nil when nothing is saved, or not yet.
    func reader() -> ArchiveReader? {
        guard let sealer = state.withLock({ $0.sealer }) else { return nil }
        let entered = readerGate.withLock { erasing -> Bool in
            guard !erasing else { return false }
            activeReaders.enter()
            return true
        }
        guard entered else { return nil }
        guard let reader = try? ArchiveReader(path, sealer, onClose: { [activeReaders] in activeReaders.leave() }) else {
            activeReaders.leave()
            return nil
        }
        return reader
    }

    public struct Summary: Sendable { public let since: Double?, bytes: Int }
    public func summary() -> Summary {
        let reader = reader()
        let bytes = ["", "-wal"].reduce(0) { $0 + ((try? FileManager.default.attributesOfItem(atPath: path + $1)[.size] as? Int) ?? 0) }
        return Summary(since: reader?.since, bytes: bytes)
    }
}

/// Answers from what has been saved. Can be used while a Mother is writing, and when none is open.
final class ArchiveReader {
    private let database: Database
    private let sealer: Sealer
    private let onClose: (@Sendable () -> Void)?
    private var session: Int64 = 0
    private var opened: [String: [Int: [String]]] = [:]
    private var services: [Int: Service?] = [:]
    /// The file may not have been written by this version yet.
    private let present: Set<String>
    private var newer: [String] { ["inward", "key_group", "flaws"].map { present.contains($0) ? $0 : "NULL" } }
    private var ja4Column: String { present.contains("ja4") ? "ja4" : "NULL" }
    private var originColumn: String { present.contains("origin") ? "origin" : "NULL" }

    /// Nil when nothing has been saved.
    init?(_ path: String, _ sealer: Sealer, onClose: (@Sendable () -> Void)? = nil) throws {
        guard FileManager.default.fileExists(atPath: path) else { return nil }
        self.sealer = sealer
        self.onClose = onClose
        database = try Database(path, readOnly: true)
        var found: Set<String> = []
        try database.run("SELECT name FROM pragma_table_info('connections')") { found.insert($0.text(0)); return true }
        present = found
        try database.execute("CREATE TEMP TABLE live(flow INTEGER, pid INTEGER, udp INTEGER, local_port INTEGER, peer INTEGER)")
    }

    deinit { onClose?() }

    static func peer(_ f: Flow, _ sealer: Sealer) -> Int64 { sealer.number([f.ip, "\(f.port)"], "peer") }

    /// Leaves out what is known already from watching, in a run of Mother that is itself being saved or in one that is not.
    func leaveOut(_ live: [Connection], session: Int64) throws {
        self.session = session
        try database.together {
            try database.run("DELETE FROM live")
            for c in live {
                let f = c.flow
                try database.run("INSERT INTO live VALUES(?, ?, ?, ?, ?)", [.integer(Int64(f.id)), .integer(Int64(f.pid)), .integer(f.transport == .udp ? 1 : 0),
                                                                           .integer(Int64(f.localPort)), .integer(Self.peer(f, sealer))])
            }
        }
        try database.execute("CREATE INDEX IF NOT EXISTS temp.live_flow ON live(flow); CREATE INDEX IF NOT EXISTS temp.live_pid ON live(pid, local_port)")
    }

    private static let isNew = """
        NOT (c.session = ? AND c.flow IN (SELECT flow FROM live)) AND NOT (c.ended IS NULL AND EXISTS (SELECT 1 FROM live l
        WHERE l.pid = c.pid AND l.local_port = c.local_port AND l.udp = c.udp AND (l.udp = 1 OR l.peer = c.peer)))
        """

    /// What a program or a place is called. Each is only opened once.
    private func names(_ table: String, _ id: Int) throws -> [String] {
        if let known = opened[table]?[id] { return known }
        var fields: [String] = []
        try database.run("SELECT sealed FROM \(table) WHERE id = ?", [.integer(Int64(id))]) { fields = sealer.open($0.data(0), table) ?? []; return false }
        // So that a damaged row is empty, and not the end of the answer.
        fields += [String](repeating: "", count: max(5 - fields.count, 0))
        // Not saved, as it can be looked up.
        if table == "places" {
            fields[3] = AddressBook.owners?.owner(of: fields[1]) ?? ""
            fields[4] = fields[0].isEmpty ? "" : Lists.standard.look(up: fields[0])?.rawValue ?? ""
        }
        opened[table, default: [:]][id] = fields
        return fields
    }

    private func origin(_ id: Int) throws -> (ancestors: [String], script: String) {
        guard id > 0 else { return ([], "") }
        let fields = try names("origins", id)
        let ancestors = fields[0].isEmpty ? [] : fields[0].split(separator: "\u{1f}").map(String.init)
        return (ancestors, fields[1])
    }

    private func flow(_ id: UInt64, program: Int, place: Int, pid: Int, isUDP: Bool, proto: String, port: Int, localPort: Int, security: Security? = nil, opener: Opener?, ja4: String? = nil, origin originID: Int = 0) throws -> Flow {
        let number = place, program = try names("programs", program), place = try names("places", place)
        let origin = try self.origin(originID)
        let service: Service?
        if let known = services[number] { service = known } else {
            service = ServiceBook.standard.find(host: place[0].isEmpty ? nil : place[0], address: place[1], owner: place[3])
            services[number] = .some(service)
        }
        return Flow(listed: place[4].isEmpty ? nil : Listed(rawValue: place[4]), service: service, id: id, app: program[2], process: program[1], pid: Int32(truncatingIfNeeded: pid), transport: isUDP ? .udp : .tcp, proto: AppProtocol(rawValue: proto) ?? .unknown,
                    host: place[0].isEmpty ? nil : place[0], ip: place[1], port: UInt16(truncatingIfNeeded: port), localPort: UInt16(truncatingIfNeeded: localPort),
                    country: place[2], owner: place[3], path: program[0], security: security, opener: opener, ja4: ja4, ancestors: origin.ancestors, script: origin.script)
    }

    private static func opener(_ r: Database.Row, _ column: Int32) -> Opener? { r.isNull(column) ? nil : r.integer(column) == 1 ? .there : .here }

    /// When the oldest that is kept was seen.
    var since: Double? { (try? database.number("SELECT min(seen) FROM connections")) ?? nil }

    /// Newest first. `visit` says whether to go on.
    func connections(from: Double, to: Double, clock: Double = 0, now: Double, visit: (Connection) -> Bool) throws {
        var number = Connection.restoredIDs
        try database.run("""
            SELECT program, place, pid, udp, proto, port, local_port, version, cipher, state, opened, ended, seen, down, up, \(newer.joined(separator: ", ")), \(ja4Column), \(originColumn)
            FROM connections c WHERE seen >= ? AND opened <= ? AND \(Self.isNew) ORDER BY seen DESC
            """, [.number(from), .number(to), .integer(session)]) { r in
            number += 1
            let security = r.isNull(7) ? nil : Security(version: UInt16(truncatingIfNeeded: r.integer(7)), cipher: UInt16(truncatingIfNeeded: r.integer(8)),
                                                              group: UInt16(truncatingIfNeeded: r.integer(16)), flaws: Security.Flaws(rawValue: r.integer(17)))
            let ja4 = r.isNull(18) ? nil : r.text(18)
            let originID = r.isNull(19) ? 0 : r.integer(19)
            let flow = try flow(number, program: r.integer(0), place: r.integer(1), pid: r.integer(2), isUDP: r.integer(3) == 1, proto: r.text(4), port: r.integer(5), localPort: r.integer(6), security: security,
                                opener: Self.opener(r, 15), ja4: ja4, origin: originID)
            var stats = FlowStats()
            stats.bytesIn = r.number(13); stats.bytesOut = r.number(14)
            // If Mother was closed while it was open, how it ended is not known, only when it was last seen.
            let state = r.text(9), status: Connection.Status = state == "Blocked" ? .blocked : .closed(CloseReason(rawValue: state) ?? .finished)
            return visit(Connection(restored: flow, stats: stats, status: status, openedOn: r.number(10), endedOn: r.isNull(11) ? r.number(12) : r.number(11), now: now, clock: clock))
        }
    }

    func latest(_ count: Int, before session: Int64, clock: Double) -> [Connection] {
        var all: [Connection] = []
        let now = Date().timeIntervalSince1970
        try? connections(from: 0, to: Double(session) / 1000, clock: clock, now: now) { all.append($0); return all.count < count }
        return all.reversed()
    }

    /// Grouped by program and place.
    func contacts(from: Double = 0, to: Double = .greatestFiniteMagnitude, where fits: (Program) -> Bool = { _ in true }, pid: Int32? = nil) throws -> [Contact] {
        let chosen = Set(try programs().filter(fits).map(\.id))
        guard !chosen.isEmpty else { return [] }
        struct Key: Hashable { let program: Int, place: String, port: Int, isUDP: Bool, door: Int, opener: Opener? }
        var all: [Key: Contact] = [:]
        // Ports above 49151 are picked at random for each connection. Below that, or when the other side opened it, it is a door that others have come in through.
        try database.run("""
            SELECT program, place, max(pid), udp, max(proto), port, CASE WHEN local_port < 49152 OR \(newer[0]) = 1 THEN local_port ELSE 0 END AS door,
                count(*), sum(down), sum(up), min(opened), max(opened), min(named), group_concat(CAST(opened AS INTEGER)), \(newer[0]) AS way, max(coalesce(ended, seen) - opened), max(\(originColumn))
            FROM connections c WHERE seen >= ? AND opened <= ? AND (? < 0 OR pid = ?) AND \(Self.isNew)\(chosen.count < 200 ? " AND program IN (\(chosen.map(String.init).joined(separator: ",")))" : "")
            GROUP BY program, place, port, udp, door, way
            """, [.number(from), .number(to), .integer(Int64(pid ?? -1)), .integer(Int64(pid ?? -1)), .integer(session)]) { r in
            guard chosen.contains(r.integer(0)) else { return true }
            let originID = r.isNull(16) ? 0 : r.integer(16)
            let flow = try flow(0, program: r.integer(0), place: r.integer(1), pid: r.integer(2), isUDP: r.integer(3) == 1, proto: r.text(4), port: r.integer(5), localPort: r.integer(6), opener: Self.opener(r, 14), origin: originID)
            let times = r.integer(7) < 2 ? [r.number(10)] : r.text(13).split(separator: ",").compactMap { Double($0) }
            let key = Key(program: r.integer(0), place: flow.destination, port: r.integer(5), isUDP: r.integer(3) == 1, door: r.integer(6), opener: flow.opener)
            let new = Contact(flow: flow, count: r.integer(7), down: r.number(8), up: r.number(9), times: times, first: r.number(10), last: r.number(11), couldBeNamed: r.integer(12) == 1, longest: r.number(15))
            // The same name often has many addresses.
            if all[key] == nil { all[key] = new } else { all[key]!.add(new) }
            return true
        }
        return all.values.map { c in
            var c = c
            c.times = Array(c.times.sorted().suffix(5000))
            return c
        }
    }

    /// `before` is when this run of Mother began, so that what it has saved itself is not taken for old.
    func memory(before: Double) throws -> Archive.Memory {
        var memory = Archive.Memory()
        memory.programs = try programs().filter { $0.first < before && !$0.path.isEmpty }.map { .init(path: $0.path, app: $0.app, signature: $0.signature, first: $0.first, last: $0.last) }
        try database.run("SELECT sealed, first FROM seen WHERE first < ?", [.number(before)]) { r in
            if let f = sealer.open(r.data(0), "seen"), f.count == 3, let kind = Seen.Kind(rawValue: f[0]) { memory.seen.append((Seen(kind, f[1], f[2]), r.number(1))) }
            return true
        }
        var days: [Data: [String: Usage]] = [:]
        try database.run("SELECT network, day, down, up FROM usage") { r in
            days[r.data(0), default: [:]][r.text(1)] = Usage(down: r.number(2), up: r.number(3))
            return true
        }
        try database.run("SELECT mark, sealed, last FROM networks") { r in
            guard let f = sealer.open(r.data(1), "networks"), f.count == 5 else { return true }
            memory.networks.append(.init(id: f[0], title: f[1], name: f[2], limit: Double(f[3]) ?? 0, told: f[4], days: days[r.data(0)] ?? [:], last: r.number(2)))
            return true
        }
        return memory
    }

    /// Saved process origin (ancestors and script) for processes that have since ended.
    func savedOrigins() throws -> (byPID: [String: (ancestors: [String], script: String)], byPath: [String: (ancestors: [String], script: String)]) {
        guard present.contains("origin") else { return ([:], [:]) }
        var byPID: [String: (ancestors: [String], script: String)] = [:]
        var byPath: [String: (ancestors: [String], script: String)] = [:]
        try database.run("SELECT program, pid, origin FROM connections WHERE origin IS NOT NULL ORDER BY seen DESC LIMIT 5000") { r in
            let path = try names("programs", r.integer(0))[0]
            guard !path.isEmpty else { return true }
            let found = try origin(r.integer(2))
            guard !found.ancestors.isEmpty || !found.script.isEmpty else { return true }
            let key = "\(path)\t\(r.integer(1))"
            if byPID[key] == nil { byPID[key] = found }
            if byPath[path] == nil { byPath[path] = found }
            return true
        }
        return (byPID, byPath)
    }

    struct Program { let id: Int, app, process, path: String, signature: Signature, first: Double, last: Double }

    /// The newest first.
    func programs() throws -> [Program] {
        var all: [Program] = []
        try database.run("SELECT id, first, last FROM programs ORDER BY first DESC") { r in
            let names = try names("programs", r.integer(0))
            all.append(Program(id: r.integer(0), app: names[2], process: names[1], path: names[0], signature: Signature(code: names[3]), first: r.number(1), last: r.number(2)))
            return true
        }
        return all
    }

    func useLog(from: Double = 0, to: Double = .greatestFiniteMagnitude) throws -> UseLog {
        var log = UseLog(), apps: [Int: Int32] = [:], places: [Int: (kind: Int32, place: Int32)] = [:]
        guard try database.number("SELECT count(*) FROM sqlite_master WHERE name = 'hours'") == 1 else { return log }
        try database.run("SELECT hour, program, place, opened, closed, down, up, resent, latency, measured FROM hours WHERE hour >= ? AND hour <= ?", [.number((from / 3600).rounded(.down)), .number(to / 3600)]) { r in
            let program = r.integer(1), place = r.integer(2)
            if apps[program] == nil || places[place] == nil {
                let flow = try flow(0, program: program, place: place, pid: 0, isUDP: false, proto: "", port: 0, localPort: 0, opener: nil)
                apps[program] = log.number(.app, flow.app)
                places[place] = (log.number(.kind, flow.kindName), log.number(.place, flow.placeName))
            }
            log.add(at: r.integer(0), app: apps[program]!, kind: places[place]!.kind, place: places[place]!.place,
                    Measure(Usage(down: r.number(5), up: r.number(6)), opened: r.number(3), closed: r.number(4), resent: r.number(7), latency: r.number(8), measured: r.number(9)))
            return true
        }
        return log
    }

    struct Day { let name: String, connections: Int, down: Double, up: Double }
    func days(from: Double, to: Double) throws -> [Day] {
        var all: [Day] = []
        try database.run("SELECT date(seen, 'unixepoch', 'localtime') AS day, count(*), sum(down), sum(up) FROM connections WHERE seen >= ? AND opened <= ? GROUP BY day ORDER BY day", [.number(from), .number(to)]) { r in
            all.append(Day(name: r.text(0), connections: r.integer(1), down: r.number(2), up: r.number(3)))
            return true
        }
        return all
    }

    func usage(from: Double, to: Double) throws -> [(program: Int, connections: Int, down: Double, up: Double)] {
        var all: [(program: Int, connections: Int, down: Double, up: Double)] = []
        try database.run("SELECT program, count(*), sum(down), sum(up) FROM connections WHERE seen >= ? AND opened <= ? GROUP BY program ORDER BY sum(down) + sum(up) DESC", [.number(from), .number(to)]) { r in
            all.append((r.integer(0), r.integer(1), r.number(2), r.number(3)))
            return true
        }
        return all
    }

    /// Newest first.
    func lookups(from: Double, to: Double, visit: (Double, DNSAnswer) -> Bool) throws {
        try database.run("SELECT time, sealed FROM lookups WHERE time >= ? AND time <= ? ORDER BY time DESC", [.number(from), .number(to)]) { r in
            guard let f = sealer.open(r.data(1), "lookups"), f.count == 6 else { return true }
            return visit(r.number(0), DNSAnswer(host: f[0], kind: f[1], outcome: DNSAnswer.Outcome(rawValue: f[2]) ?? .ok, latency: Double(f[4]) ?? 0, server: f[3],
                                                addresses: f[5].split(separator: ",").map(String.init)))
        }
    }
}
