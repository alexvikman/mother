import Foundation

/// Records whole packets to a file for Wireshark, with the system's own `tcpdump`.
///
/// Mother's helper never hands out what is in packets, as it cannot know that it is Mother who asks. Recording therefore
/// takes an administrator's password every time, and ends by itself.
@MainActor
public final class Recorder {
    public enum State: Equatable {
        case idle, asking, recording(since: Date), stopping
    }
    public enum Outcome { case finished(URL), declined, failed(String) }

    public private(set) var state = State.idle
    public var onEnd: ((Outcome) -> Void)?

    public nonisolated static let mostSeconds = 600
    private nonisolated static let mostBytes = 2_000_000_000
    private let folder: URL
    private var file: URL { folder.appending(path: "recording.pcapng") }
    /// Recording goes on for as long as this is there.
    private var marker: URL { folder.appending(path: "recording.on") }

    public init() { folder = URL(filePath: InquiryDesk.standard).deletingLastPathComponent() }

    public var isActive: Bool { state != .idle }

    /// Run as root. `$1` is the file, `$2` the user, `$3` the marker, `$4` how many half seconds at most, `$5` Mother and `$6` the most bytes.
    ///
    /// `-Z` makes tcpdump become the user before it opens the file, so that nothing is ever written as root.
    /// On macOS 27, tcpdump takes the signal to end but goes on recording, so it is forced to after a second. The file is
    /// whole all the same, as `-U` writes every packet when it comes. What is in it is for nobody else on this Mac to read.
    nonisolated static func script(_ program: String = "/usr/sbin/tcpdump") -> String {
        """
        umask 077
        "\(program)" -n -U -s 0 -i pktap,all -Z "$2" -w "$1" &
        dump=$!
        i=0
        while [ -e "$3" ] && [ "$i" -lt "$4" ] && /bin/kill -0 "$5" 2>/dev/null && /bin/kill -0 "$dump" 2>/dev/null; do
          [ "$(/usr/bin/stat -f %z "$1" 2>/dev/null || echo 0)" -lt "$6" ] || break
          /bin/sleep 0.5
          i=$((i + 1))
        done
        /bin/kill -0 "$dump" 2>/dev/null || { wait "$dump"; exit; }
        for signal in TERM KILL; do
          /bin/kill -"$signal" "$dump" 2>/dev/null || break
          for _ in 1 2 3 4 5 6 7 8 9 10; do
            /bin/kill -0 "$dump" 2>/dev/null || break
            /bin/sleep 0.1
          done
        done
        wait "$dump" 2>/dev/null
        exit 0
        """
    }

    nonisolated static func arguments(_ file: URL, _ marker: URL) -> [String] {
        [file.path, NSUserName(), marker.path, "\(mostSeconds * 2)", "\(ProcessInfo.processInfo.processIdentifier)", "\(mostBytes)"]
    }

    public func start() {
        guard state == .idle else { return }
        discard()
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        guard FileManager.default.createFile(atPath: marker.path, contents: nil) else { onEnd?(.failed("The recording could not be saved.")); return }
        state = .asking
        Helper.runAsRoot(Self.script(), Self.arguments(file, marker), prompt: "Mother wants to record everything this Mac sends and receives to a file.") { outcome in
            Task { @MainActor in self.end(outcome) }
        }
    }

    public func stop() {
        guard isActive else { return }
        try? FileManager.default.removeItem(at: marker)
        if case .recording = state { state = .stopping }
    }

    /// Called now and then, to notice when the password has been given.
    public func look() {
        if state == .asking, FileManager.default.fileExists(atPath: file.path) { state = .recording(since: Date()) }
        // Any program of the user could put it back to keep the recording going.
        if state == .stopping { try? FileManager.default.removeItem(at: marker) }
    }

    /// What was recorded may hold secrets, and is not left behind.
    public func discard() {
        for item in [marker, file] { try? FileManager.default.removeItem(at: item) }
    }

    private func end(_ outcome: Helper.Outcome) {
        try? FileManager.default.removeItem(at: marker)
        state = .idle
        switch outcome {
        case .done where FileManager.default.fileExists(atPath: file.path): onEnd?(.finished(file))
        case .done: onEnd?(.failed("Nothing was recorded."))
        case .declined: discard(); onEnd?(.declined)
        case .failed(let reason): discard(); onEnd?(.failed(reason))
        }
    }
}
