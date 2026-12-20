import Darwin
import MotherCore

/// Finds out which app a process belongs to, so that helpers are counted as the app people know.
struct ProcessNames {
    /// `path` is empty when the process was gone before it could be looked up.
    struct Name {
        let app, process, path: String
        let ancestors: [String]
        let script: String
        init(app: String, process: String, path: String, ancestors: [String] = [], script: String = "") {
            self.app = app; self.process = process; self.path = path; self.ancestors = ancestors; self.script = script
        }
    }

    private var known: [UInt64: Name] = [:]
    private typealias Responsible = @convention(c) (pid_t) -> pid_t
    /// Which app a system service works for. Private, and optional: without it, Safari shows up as its network service.
    private let responsible: Responsible? = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "responsibility_get_pid_responsible_for_pid")
        .map { unsafeBitCast($0, to: Responsible.self) }

    /// `unique` is never reused, unlike `pid`.
    mutating func name(pid: Int32, unique: UInt64, fallback: String) -> Name {
        if let name = known[unique] { return name }
        // The process may already be gone, and then the next socket can do no better.
        let name = look(up: pid, fallback)
        if known.count > 4000 { known.removeAll() }
        known[unique] = name
        return name
    }

    func look(up pid: Int32, _ fallback: String) -> Name {
        guard let path = Self.path(of: pid) else {
            let name = fallback.isEmpty ? (pid == 0 ? "kernel" : "pid \(pid)") : fallback
            return Name(app: name, process: name, path: "")
        }
        let process = Self.program(in: path)
        let ownerPID = responsible?(pid) ?? 0
        let ownerPath = ownerPID > 0 && ownerPID != pid ? Self.path(of: ownerPID) : nil
        let app: String
        if let bundle = Self.app(in: path) {
            app = bundle
        } else if path.contains(".xpc/"), let ownerPath, let bundle = Self.app(in: ownerPath) {
            app = bundle
        } else {
            app = process
        }
        var ancestors = ProgramInspector.ancestors(of: pid)
        // Include the macOS-attributed responsible host app when a child or agent was reparented to launchd.
        if let ownerPath {
            let ownerName = Self.app(in: ownerPath) ?? Self.program(in: ownerPath)
            if !ownerName.isEmpty, ownerName != app, ownerName != process, !ancestors.contains(ownerName) {
                if let launchd = ancestors.firstIndex(of: "launchd") {
                    ancestors.insert(ownerName, at: launchd)
                } else {
                    ancestors.append(ownerName)
                }
            }
        }
        let script = SecurityCheck.kind(of: path) == .other ? "" : ProgramInspector.script(of: pid, path)
        return Name(app: app, process: process, path: path, ancestors: ancestors, script: script)
    }

    static func path(of pid: Int32) -> String? {
        var buffer = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        return length > 0 ? String(decoding: buffer[..<Int(length)], as: UTF8.self) : nil
    }

    /// The outermost app a file lies in: helpers are often apps inside the app.
    static func app(in path: String) -> String? {
        path.split(separator: "/").dropLast().first { $0.hasSuffix(".app") }.map { String($0.dropLast(4)) }
    }

    /// The file's name, or the folder's when the file is named after its version, such as claude/versions/2.1.0.
    static func program(in path: String) -> String {
        let parts = path.split(separator: "/")
        func isVersion(_ s: Substring) -> Bool { s.contains(".") && s.allSatisfy { $0.isNumber || $0 == "." } }
        guard let last = parts.last else { return path }
        guard isVersion(last) else { return String(last) }
        return String(parts.last { !isVersion($0) && !["versions", "bin"].contains($0) } ?? last)
    }
}
