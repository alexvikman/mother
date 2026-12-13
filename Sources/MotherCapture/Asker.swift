import Darwin
import Foundation
import MotherCore
import Security

/// A program that wants to know about the traffic, for as long as it runs.
public struct Asker: Sendable, Hashable {
    /// Who signed it and what it is called, which stays the same when it is updated.
    let identity: String
    public let name: String
    public let signature: String
    /// The process, and a number for it that is never used again.
    var pid: pid_t = 0, session: UInt64 = 0

    var isRunning: Bool { Life(pid)?.unique == session }

    /// What its developer calls it, and the developer's number at Apple. Tells apart those with the same name.
    public var origin: String { identity.split(separator: ":").dropFirst().reversed().joined(separator: ", ") }

    /// The program that started this one, for `Mother --mcp`. Nil when it is not possible to tell who it is, as for scripts.
    static func parent() -> Asker? { starter(of: getpid()) }

    static func starter(of pid: pid_t) -> Asker? {
        // Looked at before and after, as it can change in between.
        guard let parent = unchangedParent(of: pid), let asker = of(parent), unchangedParent(of: pid) == parent else { return nil }
        return asker
    }

    /// A program can start Mother and then turn into another, to be taken for that one. Its version changes when it does.
    static func unchangedParent(of pid: pid_t) -> pid_t? {
        guard let own = Life(pid), let parent = ProgramInspector.parent(of: pid), let now = Life(parent),
              now.unique == own.parentUnique, now.version == own.parentVersion else { return nil }
        return parent
    }

    /// Tells a process from others that have had the same number, and from what it was before it turned into another program.
    private struct Life {
        let unique: UInt64, parentUnique: UInt64, version: Int32, parentVersion: Int32

        init?(_ pid: pid_t) {
            // proc_uniqidentifierinfo, which is in the published source of macOS but not in its headers: a UUID, the numbers of the process
            // and its parent, which are never used again, the version now, and that of the parent when it started this one.
            var info = [UInt8](repeating: 0, count: 56)
            guard proc_pidinfo(pid, 17, 1, &info, 56) == 56 else { return nil }
            (unique, parentUnique, version, parentVersion) = info.withUnsafeBytes {
                ($0.load(fromByteOffset: 16, as: UInt64.self), $0.load(fromByteOffset: 24, as: UInt64.self),
                 $0.load(fromByteOffset: 32, as: Int32.self), $0.load(fromByteOffset: 36, as: Int32.self))
            }
        }
    }

    /// Only those that a known developer has signed, and that macOS keeps other programs out of, can be told from others. Many of them can
    /// still be started in a way that makes them run what someone else has written, and only the known ways are looked for.
    static func of(_ pid: pid_t) -> Asker? {
        // Once the one who asked has gone, launchd takes its place.
        guard pid > 1, let life = Life(pid), let path = ProcessNames.path(of: pid), let code = code(of: pid), let details = details(code),
              !details.team.isEmpty, details.isHardened, fulfils(code, "anchor apple generic"), !isLedAstray(pid),
              // Those that run what others have written could be running anything, also when the file has been given another name.
              SecurityCheck.kind(of: path) == .other, SecurityCheck.kind(of: details.identifier.split(separator: ".").last.map(String.init) ?? "") == .other else { return nil }
        return Asker(identity: "team:\(details.team):\(details.identifier)", name: ProcessNames.app(in: path) ?? ProcessNames.program(in: path), signature: ProgramInspector.signature(path).0.description, pid: pid, session: life.unique)
    }

    /// Settings that make programs built with Bun, Node or Electron run code from elsewhere, whoever has signed them.
    private static let leads = ["BUN_OPTIONS", "BUN_INSPECT", "BUN_INSPECT_PRELOAD", "BUN_INSPECT_CONNECT_TO", "BUN_BE_BUN", "NODE_OPTIONS", "NODE_REPL_EXTERNAL_MODULE", "ELECTRON_RUN_AS_NODE", "PYTHONSTARTUP", "PYTHONPATH"]

    /// Whether it was started with one of them. Also when it is not possible to tell.
    static func isLedAstray(_ pid: pid_t) -> Bool {
        var query = [CTL_KERN, KERN_PROCARGS2, pid], size = 0
        guard sysctl(&query, 3, nil, &size, nil, 0) == 0, size > 4 else { return true }
        var bytes = [UInt8](repeating: 0, count: size)
        guard sysctl(&query, 3, &bytes, &size, nil, 0) == 0, size > 4 else { return true }
        return isLedAstray(by: bytes.prefix(size))
    }

    /// The count of arguments, the program, zeroes, the arguments and then the settings, with a zero after each.
    static func isLedAstray(by bytes: ArraySlice<UInt8>) -> Bool {
        let count = bytes.prefix(4).reversed().reduce(0) { $0 << 8 | Int($1) }
        let rest = bytes.dropFirst(4).drop { $0 != 0 }.drop { $0 == 0 }
        return rest.split(separator: 0, omittingEmptySubsequences: false).dropFirst(max(count, 0)).contains { setting in
            let name = String(decoding: setting.prefix { $0 != UInt8(ascii: "=") }, as: UTF8.self)
            return name.hasPrefix("DYLD_") || leads.contains(name)
        }
    }

    /// The program as it runs. Nil unless its signature holds.
    private static func code(of pid: pid_t) -> SecCode? {
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributePid: pid] as CFDictionary, [], &code) == errSecSuccess, let code,
              SecCodeCheckValidity(code, [], nil) == errSecSuccess else { return nil }
        return code
    }

    private static func fulfils(_ code: SecCode, _ text: String) -> Bool {
        var requirement: SecRequirement?
        return SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess && SecCodeCheckValidity(code, [], requirement) == errSecSuccess
    }

    private static func details(_ code: SecCode) -> (identifier: String, team: String, isHardened: Bool)? {
        var still: SecStaticCode?, found: CFDictionary?
        guard SecCodeCopyStaticCode(code, [], &still) == errSecSuccess, let still,
              SecCodeCopySigningInformation(still, SecCSFlags(rawValue: kSecCSSigningInformation), &found) == errSecSuccess, let info = found as? [CFString: Any] else { return nil }
        let flags = (info[kSecCodeInfoFlags] as? NSNumber)?.uint32Value ?? 0
        return (info[kSecCodeInfoIdentifier] as? String ?? "", info[kSecCodeInfoTeamIdentifier] as? String ?? "", flags & SecCodeSignatureFlags.runtime.rawValue != 0)
    }
}
