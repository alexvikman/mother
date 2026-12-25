import Foundation
import SQLite3

/// The little of SQLite that is needed. SQLite is part of macOS.
final class Database {
    struct Trouble: Error, CustomStringConvertible { let description: String }
    enum Value { case text(String), number(Double), integer(Int64), data(Data), none }

    private let handle: OpaquePointer
    private var prepared: [String: OpaquePointer] = [:]

    init(_ path: String, readOnly: Bool = false) throws {
        var handle: OpaquePointer?
        let flags = (readOnly ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE) | SQLITE_OPEN_FULLMUTEX
        guard sqlite3_open_v2(path, &handle, flags, nil) == SQLITE_OK, let handle else {
            let reason = handle.map { String(cString: sqlite3_errmsg($0)) } ?? "no memory"
            sqlite3_close_v2(handle)
            throw Trouble(description: reason)
        }
        self.handle = handle
        sqlite3_busy_timeout(handle, 3000)
    }

    deinit {
        for statement in prepared.values { sqlite3_finalize(statement) }
        sqlite3_close_v2(handle)
    }

    /// Several statements, without values.
    func execute(_ sql: String) throws {
        guard sqlite3_exec(handle, sql, nil, nil, nil) == SQLITE_OK else { throw trouble }
    }

    /// Runs one statement. `row` is called for each row and says whether to go on.
    func run(_ sql: String, _ values: [Value] = [], row: (Row) throws -> Bool = { _ in true }) throws {
        let statement: OpaquePointer
        if let old = prepared[sql] { statement = old } else {
            var new: OpaquePointer?
            guard sqlite3_prepare_v2(handle, sql, -1, &new, nil) == SQLITE_OK, let new else { throw trouble }
            prepared[sql] = new
            statement = new
        }
        defer { sqlite3_reset(statement); sqlite3_clear_bindings(statement) }
        for (i, value) in values.enumerated() {
            let place = Int32(i + 1)
            let code: Int32
            switch value {
            // SQLite makes its own copy.
            case .text(let text): code = sqlite3_bind_text(statement, place, text, -1, unsafeBitCast(-1, to: sqlite3_destructor_type.self))
            case .number(let number): code = sqlite3_bind_double(statement, place, number)
            case .integer(let number): code = sqlite3_bind_int64(statement, place, number)
            case .data(let data):
                if data.isEmpty {
                    var empty: UInt8 = 0
                    code = sqlite3_bind_blob(statement, place, &empty, 0, unsafeBitCast(-1, to: sqlite3_destructor_type.self))
                } else {
                    code = data.withUnsafeBytes { sqlite3_bind_blob(statement, place, $0.baseAddress, Int32($0.count), unsafeBitCast(-1, to: sqlite3_destructor_type.self)) }
                }
            case .none: code = sqlite3_bind_null(statement, place)
            }
            guard code == SQLITE_OK else { throw trouble }
        }
        while true {
            switch sqlite3_step(statement) {
            case SQLITE_ROW: if try !row(Row(statement: statement)) { return }
            case SQLITE_DONE: return
            default: throw trouble
            }
        }
    }

    func number(_ sql: String, _ values: [Value] = []) throws -> Double? {
        var result: Double?
        try run(sql, values) { result = $0.isNull(0) ? nil : $0.number(0); return false }
        return result
    }

    /// All or nothing.
    func together(_ body: () throws -> Void) throws {
        try execute("BEGIN IMMEDIATE")
        do { try body(); try execute("COMMIT") } catch { try? execute("ROLLBACK"); throw error }
    }

    private var trouble: Trouble { Trouble(description: String(cString: sqlite3_errmsg(handle))) }

    struct Row {
        fileprivate let statement: OpaquePointer
        func isNull(_ i: Int32) -> Bool { sqlite3_column_type(statement, i) == SQLITE_NULL }
        func text(_ i: Int32) -> String { sqlite3_column_text(statement, i).map { String(cString: $0) } ?? "" }
        func data(_ i: Int32) -> Data { sqlite3_column_blob(statement, i).map { Data(bytes: $0, count: Int(sqlite3_column_bytes(statement, i))) } ?? Data() }
        func number(_ i: Int32) -> Double { sqlite3_column_double(statement, i) }
        func integer(_ i: Int32) -> Int { Int(sqlite3_column_int64(statement, i)) }
    }
}
