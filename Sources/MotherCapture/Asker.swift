import Darwin
import Foundation
import MotherCore
import Security

/// A program that wants to read the history.
public struct Asker: Sendable, Equatable {
    /// Who signed it and what it is called, which stays the same when it is updated. The exact file, if nobody vouches for it.
    let identity: String
    public let name: String
    public let signature: String

    /// The one who is asking through a socket. `Mother --mcp` asks for the program that started it.
    /// Nil when it is not possible to tell who it is, as for scripts.
    static func at(_ client: FileHandle) -> Asker? {
        var pid: pid_t = 0, size = socklen_t(MemoryLayout<pid_t>.size)
        guard getsockopt(client.fileDescriptor, SOL_LOCAL, LOCAL_PEERPID, &pid, &size) == 0, pid > 0 else { return nil }
        guard let hash = code(of: pid).flatMap(details)?.hash else { return nil }
        if pid != getpid(), hash == ownHash { return ProgramInspector.parent(of: pid).flatMap(of) }
        return of(pid)
    }

    static func of(_ pid: pid_t) -> Asker? {
        // Once the one who asked has gone, launchd takes its place.
        // A program that runs what others have written could be running anything, whatever it says on its command line.
        guard pid > 1, let path = ProcessNames.path(of: pid), SecurityCheck.kind(of: path) == .other, let code = code(of: pid), let details = details(code) else { return nil }
        let identity: String
        if fulfils(code, "anchor apple") { identity = "apple:\(details.identifier)" }
        else if !details.team.isEmpty, fulfils(code, "anchor apple generic") { identity = "team:\(details.team):\(details.identifier)" }
        else { identity = "file:\(details.hash)" }
        return Asker(identity: identity, name: ProcessNames.app(in: path) ?? ProcessNames.program(in: path), signature: ProgramInspector.signature(path).0.description)
    }

    private static let ownHash: String? = {
        var own: SecCode?
        guard SecCodeCopySelf([], &own) == errSecSuccess, let own else { return nil }
        return details(own)?.hash
    }()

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

    private static func details(_ code: SecCode) -> (identifier: String, team: String, hash: String)? {
        var still: SecStaticCode?, found: CFDictionary?
        guard SecCodeCopyStaticCode(code, [], &still) == errSecSuccess, let still,
              SecCodeCopySigningInformation(still, SecCSFlags(rawValue: kSecCSSigningInformation), &found) == errSecSuccess, let info = found as? [CFString: Any],
              let hash = info[kSecCodeInfoUnique] as? Data else { return nil }
        return (info[kSecCodeInfoIdentifier] as? String ?? "", info[kSecCodeInfoTeamIdentifier] as? String ?? "", hash.map { String(format: "%02x", $0) }.joined())
    }
}
