import CryptoKit
import Foundation

/// `mother-engine`, installed once so that macOS does not ask for a password each time Mother starts.
///
/// It lies where only an administrator can change it. launchd listens on a socket that only the user who installed it can
/// open, and starts the helper when Mother connects.
enum Helper {
    /// What this Mother understands. `VERSION` in `Engine/src/main.rs` has to be the same.
    static let version = 10
    /// The first that only talks to Mother, and keeps the key to the history.
    static let firstWithKeys = 6
    static let label = "local.mother.engine"
    static let program = "/Library/PrivilegedHelperTools/\(label)"
    static let settings = "/Library/LaunchDaemons/\(label).plist"
    static let socket = "/var/run/\(label).sock"
    /// Where only root can look: which Mother to let in, and the keys to the history. `FOLDER` in `identity.rs` has to be the same.
    static let folder = "/Library/Application Support/\(label)"

    /// The version that someone said no to, or removed. Nil when nobody has.
    static var declined: Int? {
        get { UserDefaults.standard.object(forKey: "DeclinedHelper") as? Int }
        set { UserDefaults.standard.set(newValue, forKey: "DeclinedHelper") }
    }

    /// The build of Mother that someone did not want to give the password for, so that the helper would let it in.
    static var declinedBuild: String? {
        get { UserDefaults.standard.string(forKey: "DeclinedBuild") }
        set { UserDefaults.standard.set(newValue, forKey: "DeclinedBuild") }
    }

    /// Whether to ask without being told to. A no counts until the helper is installed by hand, and a no to a newer one
    /// until there is a newer one still.
    static func shouldAsk(_ state: PacketEngine.State, declined: Int?, declinedBuild: String? = nil, build: String? = Fingerprint.own) -> Bool {
        switch state {
        case .off: declined == nil
        case .outdated: declined != version
        case .stranger: build != nil && declinedBuild != build
        default: false
        }
    }

    static var isInstalled: Bool { FileManager.default.fileExists(atPath: settings) }

    /// The copy to install, beside Mother in the app.
    static var source: URL? {
        let here = Bundle.main.executableURL?.resolvingSymlinksInPath().deletingLastPathComponent()
        return here.map { $0.appending(path: "mother-engine") }.flatMap { FileManager.default.isExecutableFile(atPath: $0.path) ? $0 : nil }
    }

    /// What launchd needs to know.
    static func description(owner: uid_t) throws -> String {
        let listener: [String: Any] = ["SockPathName": socket, "SockPathOwner": Int(owner), "SockPathMode": 0o600]
        let all: [String: Any] = [
            "Label": label,
            "ProgramArguments": [program, "serve", "\(owner)"],
            "Sockets": ["Listener": listener],
            // One helper per connection, which ends when Mother hangs up. Nothing runs in between.
            "inetdCompatibility": ["Wait": false],
        ]
        return String(decoding: try PropertyListSerialization.data(fromPropertyList: all, format: .xml, options: 0), as: UTF8.self)
    }

    /// Tells the copy that is to be installed from any other file.
    static func checksum(of file: URL) -> String? {
        (try? Data(contentsOf: file)).map { SHA256.hash(data: $0).map { String(format: "%02x", $0) }.joined() }
    }

    /// Copies what is in a file, and nothing else. Rights that someone has put on the original must not come along, or they could
    /// change the copy afterwards, and `install` and `cp` bring them. Until it has been checked only root can read it, as the
    /// original may have been swapped for a link to something secret. More than any helper is never read.
    static func copy(_ original: String, to copy: String) -> String {
        """
        /bin/rm -f "\(copy)"
        (umask 077; /usr/bin/head -c 50000000 "\(original)" > "\(copy)")
        """
    }

    /// Ends the script if a copy is not the program that Mother asked to install. Any program of the user can change what
    /// lies in Mother.app while the password is typed, but only root can change the copy.
    static func check(_ copy: String, is checksum: String) -> String {
        """
        if [ "$(/usr/bin/env -i /usr/bin/shasum -a 256 < "\(copy)" | /usr/bin/cut -d' ' -f1)" != "\(checksum)" ]; then
          /bin/rm -f "\(copy)"
          echo "The helper in Mother.app was changed while the password was typed." >&2
          exit 1
        fi
        """
    }

    /// Run as root. `$1` is the program to install, `$2` the description, `$3` the checksum of the program, and `$4` the fingerprint and
    /// version of the Mother to let in.
    static let install = """
        set -e
        umask 022
        /bin/mkdir -p /Library/PrivilegedHelperTools
        \(copy("$1", to: "\(program).new"))
        \(check("\(program).new", is: "$3"))
        /usr/sbin/chown root:wheel "\(program).new"
        /bin/chmod 755 "\(program).new"
        /bin/mv -f "\(program).new" "\(program)"
        (umask 077; /bin/mkdir -p "\(folder)")
        /usr/sbin/chown root:wheel "\(folder)"
        /bin/chmod -N "\(folder)"
        /bin/chmod 700 "\(folder)"
        (umask 077; printf '%s\\n' "$4" > "\(folder)/allowed.new")
        /bin/mv -f "\(folder)/allowed.new" "\(folder)/allowed"
        printf %s "$2" > "\(settings).new"
        /usr/sbin/chown root:wheel "\(settings).new"
        /bin/chmod 644 "\(settings).new"
        /bin/mv -f "\(settings).new" "\(settings)"
        /bin/launchctl bootout system/\(label) 2>/dev/null || true
        /bin/launchctl enable system/\(label)
        # The old one may need a moment to end.
        for i in 1 2 3 4 5 6 7 8 9 10; do
          if /bin/launchctl bootstrap system "\(settings)" 2>/dev/null; then exit 0; fi
          /bin/sleep 0.3
        done
        /bin/launchctl bootstrap system "\(settings)"
        """

    static let remove = """
        /bin/launchctl bootout system/\(label) 2>/dev/null
        /bin/rm -f "\(program)" "\(settings)" "\(socket)" /var/run/\(label).[0-9] /var/run/\(label).sockets.[0-9]
        /bin/rm -rf "\(folder)"
        """

    enum Outcome { case done, declined, failed(String) }

    /// Runs a script as root, after macOS has asked for an administrator's password.
    static func runAsRoot(_ script: String, _ arguments: [String] = [], prompt: String, then: @escaping @Sendable (Outcome) -> Void) {
        // Everything is passed as arguments and quoted by AppleScript, never put into the script.
        let apple = """
            on run parts
              set theCommand to "/bin/sh -c"
              repeat with part in rest of parts
                set theCommand to theCommand & " " & quoted form of part
              end repeat
              do shell script theCommand with prompt (item 1 of parts) with administrator privileges
            end run
            """
        let process = Process(), errors = Pipe()
        process.executableURL = URL(filePath: "/usr/bin/osascript")
        process.arguments = ["-e", apple, prompt, script, "mother"] + arguments
        process.standardOutput = FileHandle.nullDevice
        process.standardError = errors
        do { try process.run() } catch { return then(.failed("macOS could not ask for the password.")) }
        DispatchQueue.global(qos: .userInitiated).async {
            let data = (try? errors.fileHandleForReading.readToEnd()) ?? Data()
            process.waitUntilExit()
            let reason = String(decoding: data, as: UTF8.self)
            if process.terminationStatus == 0 { return then(.done) }
            then(reason.contains("-128") ? .declined : .failed(reason.trimmingCharacters(in: .whitespacesAndNewlines)))
        }
    }
}
