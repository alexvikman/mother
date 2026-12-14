import Darwin
import Foundation
import Security

/// Lets `Mother --mcp` turn into the new version when Mother is updated. The assistant starts it once and then keeps it for days, and the helper
/// only gives the key to the version that is installed, so an old one would no longer be let in. It stays the same process with the same
/// connection, so the assistant does not notice and the user has nothing to reconnect.
public struct Renewal {
    /// Tells the new version that it has taken over from another.
    static let mark = "--renewed"

    /// Told by the file itself, as an update puts another one in its place.
    private struct File: Equatable {
        let device: dev_t, number: ino_t, seconds: Int, nanoseconds: Int

        init?(_ path: String) {
            var info = stat()
            guard stat(path, &info) == 0 else { return nil }
            (device, number, seconds, nanoseconds) = (info.st_dev, info.st_ino, info.st_mtimespec.tv_sec, info.st_mtimespec.tv_nsec)
        }
    }

    private let app: URL, program: String, identifier: String, begun: File

    /// Nil when it is not part of an app, as when it has just been built.
    public init?() {
        guard let identifier = Bundle.main.bundleIdentifier, let program = Bundle.main.executablePath else { return nil }
        self.init(app: Bundle.main.bundleURL, program: program, identifier: identifier)
    }

    init?(app: URL, program: String, identifier: String) {
        guard let begun = File(program) else { return nil }
        self.app = app; self.program = program; self.identifier = identifier; self.begun = begun
    }

    /// Whether another version is in place, and all of it. While it is being copied it would not start, and the connection would be lost.
    var isDue: Bool {
        guard let now = File(program), now != begun else { return false }
        var code: SecStaticCode?, requirement: SecRequirement?
        return SecStaticCodeCreateWithPath(app as CFURL, [], &code) == errSecSuccess && SecRequirementCreateWithString("identifier \"\(identifier)\"" as CFString, [], &requirement) == errSecSuccess
            && SecStaticCodeCheckValidity(code!, SecCSFlags(rawValue: kSecCSStrictValidate), requirement) == errSecSuccess
    }

    /// Does not return if it is due, unless macOS refuses. Then the old one goes on as well as it can.
    func turnIfDue() {
        guard isDue else { return }
        var attributes: posix_spawnattr_t?, files: posix_spawn_file_actions_t?
        posix_spawnattr_init(&attributes)
        posix_spawn_file_actions_init(&files)
        defer { posix_spawnattr_destroy(&attributes); posix_spawn_file_actions_destroy(&files) }
        // In place of this one rather than beside it, with nothing open but the connection.
        posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETEXEC | POSIX_SPAWN_CLOEXEC_DEFAULT))
        for file: Int32 in 0...2 { posix_spawn_file_actions_addinherit_np(&files, file) }
        var arguments: [UnsafeMutablePointer<CChar>?] = (CommandLine.arguments.filter { $0 != Self.mark } + [Self.mark]).map { strdup($0) } + [nil]
        defer { arguments.forEach { free($0) } }
        posix_spawn(nil, program, &files, &attributes, &arguments, environ)
    }
}
