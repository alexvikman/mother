import Darwin
import Foundation
import MotherCore
import Security

/// Finds out what programs are: who signed them, where they came from and what starts them.
/// Everything is read on this Mac. Nothing is looked up on the internet.
public final class ProgramInspector {
    private struct OnDisk { var signature = Signature.unknown, identifier = "", exists = false, changed: Double?, isProtected = true, stamp = "", package: ProgramFacts.Package? }
    private var known: [String: OnDisk] = [:]

    public init() {}

    /// `pid` is 0 for a program that is not running.
    public func facts(_ path: String, _ pid: Int32) -> ProgramFacts {
        var f = ProgramFacts(path: path)
        if !path.isEmpty {
            let file = onDisk(path)
            f.signature = file.signature; f.identifier = file.identifier; f.fileExists = file.exists; f.changed = file.changed
            f.isProtected = file.isProtected; f.package = file.package
        }
        // Numbers are used again, so it has to be the same program still.
        guard pid > 0, let process = Self.process(pid), path.isEmpty || ProcessNames.path(of: pid) == path else { return f }
        f.isRunning = true
        f.startedOn = process.startedOn
        f.user = process.user
        f.script = Self.script(of: pid, path)
        var next = process.parent
        while next > 0, f.ancestors.count < 8, let p = Self.process(next) {
            f.ancestors.append(next == 1 ? "launchd" : ProcessNames.path(of: next).map(ProcessNames.program) ?? p.name)
            next = p.parent
        }
        return f
    }

    // MARK: - On disk

    private func onDisk(_ path: String) -> OnDisk {
        var info = stat()
        guard stat(path, &info) == 0 else { return OnDisk() }
        let changed = Double(info.st_mtimespec.tv_sec), stamp = "\(info.st_ino) \(info.st_size) \(changed) \(info.st_ctimespec.tv_sec)"
        if let old = known[path], old.stamp == stamp { return old }
        var new = OnDisk(exists: true, changed: changed, stamp: stamp)
        (new.signature, new.identifier) = Self.signature(path)
        new.isProtected = Self.isProtected(path)
        new.package = Self.package(of: path)
        known[path] = new
        return new
    }

    /// Homebrew keeps a copy of its recipe beside what it has installed, as in Cellar/gh/2.0/.brew/gh.rb.
    static func package(of path: String, in cellars: [String] = ["/opt/homebrew/Cellar/", "/usr/local/Cellar/"]) -> ProgramFacts.Package? {
        guard let cellar = cellars.first(where: path.hasPrefix) else { return nil }
        let parts = path.dropFirst(cellar.count).split(separator: "/")
        guard parts.count > 2, !parts.contains(".."), let file = FileHandle(forReadingAtPath: "\(cellar)\(parts[0])/\(parts[1])/.brew/\(parts[0]).rb") else { return nil }
        defer { try? file.close() }
        // What it is comes first, and the rest can be long.
        let lines = String(decoding: (try? file.read(upToCount: 16_384)) ?? Data(), as: UTF8.self).split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
        func value(_ name: String) -> String {
            guard let line = lines.first(where: { $0.hasPrefix(name + " \"") && $0.hasSuffix("\"") && $0.count > name.count + 3 }) else { return "" }
            return line.dropFirst(name.count + 2).dropLast().replacingOccurrences(of: "\\\"", with: "\"")
        }
        return ProgramFacts.Package(about: value("desc"), site: URL(string: value("homepage"))?.host() ?? "")
    }

    /// The file has to belong to the administrator, and so does every folder on the way, or it could be swapped.
    static func isProtected(_ path: String) -> Bool {
        var place = URL(filePath: path).resolvingSymlinksInPath()
        while true {
            var info = stat()
            guard stat(place.path, &info) == 0 else { return true }
            let others = mode_t(S_IWOTH), isSticky = info.st_mode & mode_t(S_ISVTX) != 0
            if info.st_uid != 0 || info.st_mode & others != 0 && !isSticky || letsOthersIn(place.path) { return false }
            if place.path == "/" { return true }
            place.deleteLastPathComponent()
        }
    }

    /// Whether someone has been given the right to change a file or folder beside the ordinary rights, as `chmod +a` does.
    static func letsOthersIn(_ path: String) -> Bool {
        guard let list = acl_get_file(path, ACL_TYPE_EXTENDED) else { return false }
        defer { acl_free(UnsafeMutableRawPointer(list)) }
        var entry: acl_entry_t?, next = ACL_FIRST_ENTRY.rawValue
        while acl_get_entry(list, next, &entry) == 0, let item = entry {
            next = ACL_NEXT_ENTRY.rawValue
            var tag = ACL_UNDEFINED_TAG, rights: acl_permset_t?
            guard acl_get_tag_type(item, &tag) == 0, tag == ACL_EXTENDED_ALLOW, acl_get_permset(item, &rights) == 0, let rights else { continue }
            for right in [ACL_WRITE_DATA, ACL_APPEND_DATA, ACL_DELETE, ACL_DELETE_CHILD, ACL_WRITE_SECURITY, ACL_CHANGE_OWNER] where acl_get_perm_np(rights, right) == 1 { return true }
        }
        return false
    }

    static func signature(_ path: String) -> (Signature, String) {
        var found: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(filePath: path) as CFURL, [], &found) == errSecSuccess, let code = found else { return (.unknown, "") }
        // The program itself, without every picture in its app, which would take minutes.
        // Bit 29 is kSecCSNoNetworkAccess, which Swift does not see.
        let quick = SecCSFlags(rawValue: kSecCSDoNotValidateResources | 1 << 29)
        var details: CFDictionary?
        SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &details)
        let info = details as? [CFString: Any] ?? [:], identifier = info[kSecCodeInfoIdentifier] as? String ?? ""
        switch SecStaticCodeCheckValidity(code, quick, nil) {
        case errSecSuccess: break
        case errSecCSUnsigned: return (.none, identifier)
        case errSecCSSignatureFailed, errSecCSBadResource, errSecCSSignatureInvalid, errSecCSSignatureNotVerifiable: return (.broken, identifier)
        default: return (.unknown, identifier)
        }
        func fulfils(_ text: String) -> Bool {
            var requirement: SecRequirement?
            guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess else { return false }
            return SecStaticCodeCheckValidity(code, quick, requirement) == errSecSuccess
        }
        let flags = (info[kSecCodeInfoFlags] as? NSNumber)?.uint32Value ?? 0
        if flags & SecCodeSignatureFlags.adhoc.rawValue != 0 { return (.adHoc, identifier) }
        if fulfils("anchor apple") { return (.apple, identifier) }
        var name = ((info[kSecCodeInfoCertificates] as? [SecCertificate])?.first).flatMap { SecCertificateCopySubjectSummary($0) as String? } ?? "unknown"
        // "Developer ID Application: Example Inc (TEAM)" says more than is needed.
        if let colon = name.range(of: ": ") { name = String(name[colon.upperBound...]) }
        if fulfils("anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9]") {
            return (.appStore(info[kSecCodeInfoTeamIdentifier] as? String ?? name), identifier)
        }
        // Only a Developer ID is meant for programs that are given to others.
        if fulfils("anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13]") { return (.developer(name, notarized: fulfils("notarized")), identifier) }
        return (.other(name), identifier)
    }

    // MARK: - Running

    private struct Running { let name: String, parent: Int32, startedOn: Double, user: String }

    private static func process(_ pid: Int32) -> Running? {
        var query = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid], info = kinfo_proc(), size = MemoryLayout<kinfo_proc>.size
        guard sysctl(&query, 4, &info, &size, nil, 0) == 0, size > 0, info.kp_proc.p_pid == pid else { return nil }
        let name = withUnsafeBytes(of: info.kp_proc.p_comm) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
        let start = info.kp_proc.p_un.__p_starttime, uid = info.kp_eproc.e_ucred.cr_uid
        return Running(name: name, parent: info.kp_eproc.e_ppid, startedOn: Double(start.tv_sec), user: getpwuid(uid).map { String(cString: $0.pointee.pw_name) } ?? "\(uid)")
    }

    static func parent(of pid: Int32) -> Int32? { process(pid)?.parent }

    /// Which file an interpreter runs. Nothing else from the command line is ever passed on, as it can hold passwords.
    static func script(of pid: Int32, _ path: String) -> String {
        let kind = SecurityCheck.kind(of: path)
        guard kind != .other else { return "" }
        var query = [CTL_KERN, KERN_PROCARGS2, pid], size = 0
        guard sysctl(&query, 3, nil, &size, nil, 0) == 0, size > 4 else { return "" }
        var bytes = [UInt8](repeating: 0, count: size)
        guard sysctl(&query, 3, &bytes, &size, nil, 0) == 0, size > 4 else { return "" }
        return script(in: bytes.prefix(size))
    }

    /// The count of arguments, the program, zeroes, and then the arguments with a zero after each.
    static func script(in bytes: ArraySlice<UInt8>) -> String {
        let count = bytes.prefix(4).reversed().reduce(0) { $0 << 8 | Int($1) }
        let rest = bytes.dropFirst(4).drop { $0 != 0 }.drop { $0 == 0 }
        let arguments = rest.split(separator: 0, omittingEmptySubsequences: false).prefix(max(min(count, 64), 0)).dropFirst()
        for argument in arguments {
            let text = String(decoding: argument, as: UTF8.self)
            if ["-", "-c", "-e", "-m", "--eval", "-r"].contains(text) { return "code or a module given on the command line" }
            if !text.hasPrefix("-") { return text.count < 400 && (text.contains("/") || text.contains(".")) ? text : "" }
        }
        return ""
    }

    // MARK: - Starting by themselves

    /// What launchd has been told to start, apart from what is part of macOS. Login items and the jobs of `cron`
    /// cannot be read without administrator rights.
    public static func startupItems(in folders: [String] = ["/Library/LaunchDaemons", "/Library/LaunchAgents", NSHomeDirectory() + "/Library/LaunchAgents"]) -> [StartupItem] {
        folders.flatMap { folder in
            ((try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? []).filter { $0.hasSuffix(".plist") }.sorted().map { name in
                let file = folder + "/" + name
                let all = (try? Data(contentsOf: URL(filePath: file))).flatMap { try? PropertyListSerialization.propertyList(from: $0, format: nil) } as? [String: Any] ?? [:]
                let program = all["Program"] as? String ?? (all["ProgramArguments"] as? [String])?.first ?? ""
                var info = stat()
                let user = all["UserName"] as? String ?? "root"
                return StartupItem(label: all["Label"] as? String ?? String(name.dropLast(6)), file: file, program: program,
                                   changed: stat(file, &info) == 0 ? Double(info.st_mtimespec.tv_sec) : nil,
                                   isRoot: folder.hasSuffix("LaunchDaemons") && user == "root")
            }
        }
    }
}

/// Looks programs up without keeping anyone waiting.
public actor ProgramDesk {
    public static let shared = ProgramDesk()
    private let inspector = ProgramInspector()
    public func facts(_ path: String, _ pid: Int32) -> ProgramFacts { inspector.facts(path, pid) }

    /// What the security check says about one program, going by what has happened since Mother was opened.
    public func signs(_ tracker: ConnectionTracker, _ listeners: [Listener], _ readers: [PacketReader], path: String, process: String) -> [Sign] {
        guard !path.isEmpty else { return [] }
        return SecurityCheck(tracker: tracker, listeners: listeners, startup: ProgramInspector.startupItems(), readers: readers) { [inspector] in inspector.facts($0, $1) }.run(only: (path, process))
    }
}
