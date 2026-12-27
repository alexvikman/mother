import Darwin
import Foundation
import MotherCore
import os
import Security

/// Finds out what programs are: who signed them, where they came from and what starts them.
/// Everything is read on this Mac. Nothing is looked up on the internet.
public final class ProgramInspector: Sendable {
    private struct OnDisk: Sendable { var signature = Signature.unknown, identifier = "", exists = false, changed: Double?, isProtected = true, isHardened = true, looseEntitlements: [String] = [], stamp = "", package: ProgramFacts.Package? }
    private let known = OSAllocatedUnfairLock(initialState: [String: OnDisk]())

    /// Pre-parsed static code-signing requirements so repeated validations never recompile requirement strings.
    private struct CachedRequirements: @unchecked Sendable {
        let apple: SecRequirement?
        let appStore: SecRequirement?
        let developerID: SecRequirement?
        let notarized: SecRequirement?

        init() {
            func compile(_ text: String) -> SecRequirement? {
                var req: SecRequirement?
                return SecRequirementCreateWithString(text as CFString, [], &req) == errSecSuccess ? req : nil
            }
            apple = compile("anchor apple")
            appStore = compile("anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9]")
            developerID = compile("anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13]")
            notarized = compile("notarized")
        }
    }
    private static let requirements = CachedRequirements()

    public init() {}

    /// `pid` is 0 for a program that is not running.
    public func facts(_ path: String, _ pid: Int32) -> ProgramFacts {
        var f = ProgramFacts(path: path)
        if !path.isEmpty {
            let file = onDisk(path)
            f.signature = file.signature; f.identifier = file.identifier; f.fileExists = file.exists; f.changed = file.changed
            f.isProtected = file.isProtected; f.isHardened = file.isHardened; f.looseEntitlements = file.looseEntitlements; f.package = file.package
        }
        // Numbers are used again, so it has to be the same program still.
        guard pid > 0, let process = Self.process(pid), path.isEmpty || ProcessNames.path(of: pid) == path else { return f }
        f.isRunning = true
        f.startedOn = process.startedOn
        f.user = process.user
        let procBytes = Self.procArgs(of: pid)
        f.script = procBytes.map { Self.script(of: path, in: $0) } ?? ""
        let parentPath = process.parent > 0 ? ProcessNames.path(of: process.parent) : nil
        let rawInjected = procBytes.map { Self.injectedVariables(in: $0) } ?? []
        f.injectedBy = Self.isSelfElectronHelper(path: path, parentPath: parentPath, variables: rawInjected) ? [] : rawInjected
        f.ancestors = Self.ancestors(of: pid, startingAt: process.parent)
        return f
    }

    // MARK: - On disk

    private func onDisk(_ path: String) -> OnDisk {
        var info = stat()
        guard stat(path, &info) == 0 else { return OnDisk() }
        let changed = Double(info.st_mtimespec.tv_sec), stamp = "\(info.st_ino) \(info.st_size) \(changed) \(info.st_ctimespec.tv_sec)"
        if let old = known.withLock({ $0[path] }), old.stamp == stamp { return old }
        var new = OnDisk(exists: true, changed: changed, stamp: stamp)
        let signed = Self.codeInfo(path)
        new.signature = signed.signature; new.identifier = signed.identifier; new.isHardened = signed.isHardened; new.looseEntitlements = signed.looseEntitlements
        new.isProtected = Self.isProtected(path)
        new.package = Self.package(of: path)
        let entry = new
        known.withLock { cache in
            if cache.count >= 4_096 { cache.removeAll(keepingCapacity: true) }
            cache[path] = entry
        }
        return entry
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

    /// The file has to belong to the administrator, and so does every folder (and symlink) on the way, or it could be swapped.
    static func isProtected(_ path: String) -> Bool { isProtectedPath(path, depth: 0) }

    private static func isProtectedPath(_ path: String, depth: Int) -> Bool {
        guard depth < 16, path.hasPrefix("/") else { return false }
        func isEntryProtected(_ itemPath: String) -> (ok: Bool, isLink: Bool) {
            var info = stat()
            guard lstat(itemPath, &info) == 0 else { return (false, false) }
            let isLink = (info.st_mode & mode_t(S_IFMT)) == mode_t(S_IFLNK)
            let isSticky = info.st_mode & mode_t(S_ISVTX) != 0
            let worldWritable = info.st_mode & mode_t(S_IWOTH) != 0 && !isSticky
            let groupWritable = info.st_mode & mode_t(S_IWGRP) != 0 && info.st_gid != 0 && !isSticky
            if info.st_uid != 0 || (!isLink && (worldWritable || groupWritable || letsOthersIn(itemPath))) {
                return (false, isLink)
            }
            return (true, isLink)
        }
        guard isEntryProtected("/").ok else { return false }
        let components = path.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        var current = ""
        for (index, part) in components.enumerated() {
            if part == "." { continue }
            if part == ".." {
                if let slash = current.lastIndex(of: "/") { current = String(current[..<slash]) }
                continue
            }
            current += "/" + part
            let check = isEntryProtected(current)
            guard check.ok else { return false }
            if check.isLink {
                var buf = [CChar](repeating: 0, count: Int(PATH_MAX))
                let len = readlink(current, &buf, buf.count - 1)
                guard len > 0 else { return false }
                let target = String(decoding: buf.prefix(len).map { UInt8(bitPattern: $0) }, as: UTF8.self)
                let parent = current.lastIndex(of: "/").map { String(current[..<$0]) } ?? ""
                let base = target.hasPrefix("/") ? target : (parent.isEmpty ? "/\(target)" : "\(parent)/\(target)")
                let tail = components[(index + 1)...].joined(separator: "/")
                let resolved = tail.isEmpty ? base : "\(base)/\(tail)"
                return isProtectedPath(resolved, depth: depth + 1)
            }
        }
        return true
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
        let info = codeInfo(path)
        return (info.signature, info.identifier)
    }

    private static let riskyEntitlements = [
        ("com.apple.security.get-task-allow", "get-task-allow"),
        ("com.apple.security.cs.allow-dyld-environment-variables", "allow-dyld-environment-variables"),
    ]

    static func codeInfo(_ path: String) -> (signature: Signature, identifier: String, isHardened: Bool, looseEntitlements: [String]) {
        var found: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(filePath: path) as CFURL, [], &found) == errSecSuccess, let code = found else { return (.unknown, "", true, []) }
        // The program itself, without every picture in its app, which would take minutes.
        // Bit 29 is kSecCSNoNetworkAccess, which Swift does not see.
        let quick = SecCSFlags(rawValue: kSecCSDoNotValidateResources | 1 << 29)
        var details: CFDictionary?
        SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &details)
        let info = details as? [CFString: Any] ?? [:], identifier = info[kSecCodeInfoIdentifier] as? String ?? ""
        let flags = (info[kSecCodeInfoFlags] as? NSNumber)?.uint32Value ?? 0
        let isHardened = flags & SecCodeSignatureFlags.runtime.rawValue != 0
        let entitlements = info[kSecCodeInfoEntitlementsDict] as? [String: Any] ?? [:]
        let loose = riskyEntitlements.compactMap { key, label in (entitlements[key] as? Bool) == true ? label : nil }
        switch SecStaticCodeCheckValidity(code, quick, nil) {
        case errSecSuccess: break
        case errSecCSUnsigned: return (.none, identifier, false, loose)
        case errSecCSSignatureFailed, errSecCSBadResource, errSecCSSignatureInvalid, errSecCSSignatureNotVerifiable: return (.broken, identifier, isHardened, loose)
        default: return (.unknown, identifier, isHardened, loose)
        }
        func fulfils(_ requirement: SecRequirement?) -> Bool {
            guard let requirement else { return false }
            return SecStaticCodeCheckValidity(code, quick, requirement) == errSecSuccess
        }
        if flags & SecCodeSignatureFlags.adhoc.rawValue != 0 { return (.adHoc, identifier, isHardened, loose) }
        if fulfils(requirements.apple) { return (.apple, identifier, isHardened, loose) }
        var name = ((info[kSecCodeInfoCertificates] as? [SecCertificate])?.first).flatMap { SecCertificateCopySubjectSummary($0) as String? } ?? "unknown"
        // "Developer ID Application: Example Inc (TEAM)" says more than is needed.
        if let colon = name.range(of: ": ") { name = String(name[colon.upperBound...]) }
        if fulfils(requirements.appStore) {
            return (.appStore(info[kSecCodeInfoTeamIdentifier] as? String ?? name), identifier, isHardened, loose)
        }
        // Only a Developer ID is meant for programs that are given to others.
        if fulfils(requirements.developerID) { return (.developer(name, notarized: fulfils(requirements.notarized)), identifier, isHardened, loose) }
        return (.other(name), identifier, isHardened, loose)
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

    /// Walks up the parent process chain (up to 8 hops) for a running process.
    static func ancestors(of pid: Int32, startingAt firstParent: Int32? = nil) -> [String] {
        var result: [String] = []
        var next = firstParent ?? process(pid)?.parent ?? 0
        while next > 0, result.count < 8, let p = process(next) {
            result.append(next == 1 ? "launchd" : ProcessNames.path(of: next).map(ProcessNames.program) ?? p.name)
            next = p.parent
        }
        return result
    }

    private static func procArgs(of pid: Int32) -> [UInt8]? {
        var query = [CTL_KERN, KERN_PROCARGS2, pid], size = 0
        guard sysctl(&query, 3, nil, &size, nil, 0) == 0, size > 4 else { return nil }
        var bytes = [UInt8](repeating: 0, count: size)
        guard sysctl(&query, 3, &bytes, &size, nil, 0) == 0, size > 4 else { return nil }
        return Array(bytes.prefix(size))
    }

    /// Which file an interpreter runs. Nothing else from the command line is ever passed on, as it can hold passwords.
    static func script(of pid: Int32, _ path: String) -> String {
        guard let bytes = procArgs(of: pid) else { return "" }
        return script(of: path, in: bytes)
    }

    private static func script(of path: String, in bytes: [UInt8]) -> String {
        guard SecurityCheck.kind(of: path) != .other else { return "" }
        return script(in: bytes[...])
    }

    /// Environment variables that can load external code into an otherwise trusted program. Only variable names are returned, never values.
    static let injectionVariables: Set<String> = [
        "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH", "DYLD_FALLBACK_LIBRARY_PATH",
        "NODE_OPTIONS", "NODE_REPL_EXTERNAL_MODULE", "ELECTRON_RUN_AS_NODE",
        "BUN_OPTIONS", "BUN_INSPECT", "BUN_INSPECT_PRELOAD", "BUN_BE_BUN",
        "PYTHONSTARTUP", "PYTHONPATH", "RUBYOPT", "PERL5OPT",
    ]

    /// Extracts names of code-injection environment variables from a KERN_PROCARGS2 buffer.
    static func injectedVariables(in bytes: [UInt8]) -> [String] {
        guard bytes.count > 4 else { return [] }
        let argc = bytes.prefix(4).reversed().reduce(0) { $0 << 8 | Int($1) }
        // Skip argc, executable path, trailing NUL padding, and the argv entries so only envp remains.
        let rest = bytes.dropFirst(4).drop { $0 != 0 }.drop { $0 == 0 }
        let fields = rest.split(separator: 0, omittingEmptySubsequences: false)
        guard argc >= 0, fields.count > argc else { return [] }
        var found: Set<String> = []
        for entry in fields.dropFirst(argc) where !entry.isEmpty {
            guard let eq = entry.firstIndex(of: UInt8(ascii: "=")) else { continue }
            let name = String(decoding: entry[..<eq], as: UTF8.self)
            let value = entry[entry.index(after: eq)...]
            guard !value.isEmpty else { continue }
            if name.hasPrefix("DYLD_") || injectionVariables.contains(name) { found.insert(name) }
        }
        return found.sorted()
    }

    /// Electron apps routinely spawn their own bundled Helper with `ELECTRON_RUN_AS_NODE` for background workers.
    /// Only exempt that when the direct parent is inside the same outer `.app` bundle and no other injection variable is set.
    static func isSelfElectronHelper(path: String, parentPath: String?, variables: [String]) -> Bool {
        guard variables == ["ELECTRON_RUN_AS_NODE"], let parentPath,
              let bundle = outerAppBundle(of: path), bundle == outerAppBundle(of: parentPath),
              path.contains(".app/Contents/Frameworks/") else { return false }
        return true
    }

    private static func outerAppBundle(of path: String) -> String? {
        guard let range = path.range(of: ".app/") else { return nil }
        return String(path[..<range.upperBound])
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

    /// What macOS starts by itself: LaunchDaemons, LaunchAgents, the user's cron jobs, and unusual commands in shell startup files.
    public static func startupItems(in folders: [String] = ["/Library/LaunchDaemons", "/Library/LaunchAgents", NSHomeDirectory() + "/Library/LaunchAgents"], includeExtras: Bool = true) -> [StartupItem] {
        var items = folders.flatMap { folder in
            ((try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? []).filter { $0.hasSuffix(".plist") }.sorted().map { name in
                let file = folder + "/" + name
                let all = (try? Data(contentsOf: URL(filePath: file))).flatMap { try? PropertyListSerialization.propertyList(from: $0, format: nil) } as? [String: Any] ?? [:]
                let args = all["ProgramArguments"] as? [String] ?? []
                let program = all["Program"] as? String ?? args.first ?? ""
                let argSummary = summarizeArguments(program: program, args: Array(args.dropFirst()))
                let env = all["EnvironmentVariables"] as? [String: Any] ?? [:]
                let injected = env.keys.filter { $0.hasPrefix("DYLD_") || injectionVariables.contains($0) }.sorted()
                var info = stat()
                let user = all["UserName"] as? String ?? "root"
                return StartupItem(label: all["Label"] as? String ?? String(name.dropLast(6)), file: file, program: program,
                                   changed: stat(file, &info) == 0 ? Double(info.st_mtimespec.tv_sec) : nil,
                                   isRoot: folder.hasSuffix("LaunchDaemons") && user == "root",
                                   arguments: argSummary, injectedBy: injected, kind: .launch)
            }
        }
        if includeExtras {
            items += readCronItems()
            items += readShellStartupItems()
        }
        return items
    }

    /// Captures which script or inline code a shell/interpreter/starter launch item invokes, without exposing passwords.
    static func summarizeArguments(program: String, args: [String]) -> String {
        guard !args.isEmpty else { return "" }
        let base = program.split(separator: "/").last.map(String.init) ?? program
        let kind = SecurityCheck.kind(of: program)
        guard kind != .other || ["env", "nohup", "open", "arch", "sudo", "launchctl"].contains(base.lowercased()) else { return "" }
        for arg in args {
            if ["-c", "-e", "-m", "--eval", "-r"].contains(arg) { return "inline command (\(arg))" }
            if !arg.hasPrefix("-") { return Alert.tidy(arg, 200) }
        }
        return ""
    }

    static func readCronItems() -> [StartupItem] {
        let process = Process(), pipe = Pipe()
        process.executableURL = URL(filePath: "/usr/bin/crontab")
        process.arguments = ["-l"]
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        do { try process.run() } catch { return [] }
        let data = (try? pipe.fileHandleForReading.readToEnd()) ?? Data()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { return [] }
        let text = String(decoding: data, as: UTF8.self)
        return parseCron(text)
    }

    static func parseCron(_ text: String) -> [StartupItem] {
        var items: [StartupItem] = []
        for raw in text.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty, !line.hasPrefix("#") else { continue }
            // Skip environment assignments such as PATH=...
            let first = line.split(whereSeparator: \.isWhitespace).first.map(String.init) ?? ""
            if first.contains("="), !first.hasPrefix("@") { continue }
            let command: String
            if first.hasPrefix("@") {
                command = line.dropFirst(first.count).trimmingCharacters(in: .whitespaces)
            } else {
                let parts = line.split(maxSplits: 5, omittingEmptySubsequences: true, whereSeparator: \.isWhitespace)
                guard parts.count >= 6 else { continue }
                command = String(parts[5])
            }
            let program = command.split(whereSeparator: \.isWhitespace).first.map(String.init) ?? ""
            guard !program.isEmpty else { continue }
            items.append(StartupItem(label: "cron: \(Alert.tidy(program, 60))", file: "user crontab", program: Alert.tidy(program, 200),
                                     arguments: Alert.tidy(command, 200), kind: .cron))
        }
        return items
    }

    /// Scans user shell startup files only for lines that download and execute code, inject libraries, or launch hidden background jobs.
    static func readShellStartupItems(home: String = NSHomeDirectory()) -> [StartupItem] {
        let names = [".zshrc", ".zprofile", ".zshenv", ".bashrc", ".bash_profile"]
        var items: [StartupItem] = []
        for name in names {
            let path = home + "/" + name
            guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { continue }
            items += parseShellStartup(text, file: path)
        }
        return items
    }

    static func parseShellStartup(_ text: String, file: String) -> [StartupItem] {
        var items: [StartupItem] = []
        for (index, raw) in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).enumerated() {
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty, !line.hasPrefix("#") else { continue }
            let lower = line.lowercased()
            let pipedDownload = (lower.contains("curl ") || lower.contains("wget ")) && (lower.contains("| sh") || lower.contains("| bash") || lower.contains("| zsh") || lower.contains("|sh") || lower.contains("|bash") || lower.contains("|zsh"))
            let dyld = line.contains("DYLD_INSERT_LIBRARIES")
            let hiddenBg = (lower.contains("/tmp/") || lower.contains("/users/shared/") || lower.contains("nohup ")) && lower.hasSuffix("&")
            let decodedExec = lower.contains("base64") && (lower.contains("| sh") || lower.contains("| bash") || lower.contains("| zsh") || lower.contains("eval "))
            guard pipedDownload || dyld || hiddenBg || decodedExec else { continue }
            let label = file.split(separator: "/").last.map(String.init) ?? file
            items.append(StartupItem(label: "\(label):\(index + 1)", file: file, program: file,
                                     arguments: Alert.tidy(line, 200), kind: .shell))
        }
        return items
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
