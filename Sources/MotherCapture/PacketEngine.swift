import Foundation
import MotherCore
import os

/// Runs `mother-engine`, which reads the few packets that tell names, encryption and faults.
///
/// Listening to packets takes administrator rights. macOS asks for the password, and the part that runs with those rights
/// only opens the way and ends. What strangers send is read without any rights at all.
public final class PacketEngine: Sendable {
    public enum State: Sendable, Equatable { case off, asking, reading([String]), failed(String) }

    private struct Inner {
        var state = State.off
        var news: [PacketNews] = []
        var rest = Data()
        var engine: Process?
        /// Open for as long as the engine should live.
        var lifeline: Pipe?
        var folder: URL?
        /// Tells an engine from the one before it.
        var run = 0
    }
    private let inner = OSAllocatedUnfairLock(uncheckedState: Inner())

    /// News that nobody collects is dropped beyond this.
    private static let mostNews = 50_000

    public init() {}
    deinit { stop() }

    public var state: State { inner.withLock { $0.state } }

    /// What has come since last time.
    public func drain() -> [PacketNews] {
        inner.withLock { state in
            defer { state.news.removeAll(keepingCapacity: true) }
            return state.news
        }
    }

    /// Asks for the password and starts reading.
    public func start() {
        let run: Int? = inner.withLock {
            switch $0.state { case .asking, .reading: return nil; default: break }
            $0.state = .asking
            $0.run += 1
            return $0.run
        }
        guard let run else { return }
        do { try launch(run) } catch { fail(run, "The engine could not be started: \(error.localizedDescription)") }
    }

    public func stop() {
        let (engine, folder) = inner.withLock { state in
            defer { state.engine = nil; state.lifeline = nil; state.folder = nil; state.state = .off; state.run += 1 }
            return (state.engine, state.folder)
        }
        if engine?.isRunning == true { engine?.terminate() }
        if let folder { try? FileManager.default.removeItem(at: folder) }
    }

    /// Beside Mother in the app, or where cargo puts it.
    private static var program: URL? {
        let here = Bundle.main.executableURL?.resolvingSymlinksInPath().deletingLastPathComponent()
        let built = URL(filePath: FileManager.default.currentDirectoryPath).appending(path: "Engine/target/release/mother-engine")
        return [here?.appending(path: "mother-engine"), built].compactMap { $0 }.first { FileManager.default.isExecutableFile(atPath: $0.path) }
    }

    private func launch(_ run: Int) throws {
        guard let program = Self.program else { return fail(run, "mother-engine is missing. Build it with scripts/bundle.sh.") }
        // Only this user can get at the folder, and so at the socket in it.
        let folder = FileManager.default.temporaryDirectory.appending(path: "mother-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let socket = folder.appending(path: "s").path

        let engine = Process(), output = Pipe(), lifeline = Pipe()
        engine.executableURL = program
        engine.arguments = ["listen", socket]
        engine.standardInput = lifeline
        engine.standardOutput = output
        engine.standardError = FileHandle.nullDevice
        output.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            guard !data.isEmpty else { return handle.readabilityHandler = nil }
            self?.take(data, run, program: program, socket: socket)
        }
        engine.terminationHandler = { [weak self] _ in self?.fail(run, "The engine stopped.", onlyIfRunning: true) }
        inner.withLockUnchecked { $0.engine = engine; $0.lifeline = lifeline; $0.folder = folder; $0.rest = Data() }
        try engine.run()
    }

    private func take(_ data: Data, _ run: Int, program: URL, socket: String) {
        let isWaiting = inner.withLock { state in
            var isWaiting = false
            guard state.run == run else { return false }
            state.rest.append(data)
            while let end = state.rest.firstIndex(of: 10) {
                let line = String(decoding: state.rest[state.rest.startIndex..<end], as: UTF8.self)
                state.rest.removeSubrange(state.rest.startIndex...end)
                switch PacketNews(line: line) {
                case .waiting: isWaiting = true
                case .reading(let interfaces): state.state = .reading(interfaces)
                case .failed(let reason): state.state = .failed("Packets cannot be read: \(reason)")
                case let news?: if state.news.count < Self.mostNews { state.news.append(news) }
                case nil: break
                }
            }
            return isWaiting
        }
        if isWaiting { askForRights(run, program, socket) }
    }

    private func askForRights(_ run: Int, _ program: URL, _ socket: String) {
        // The paths are passed as arguments and quoted by AppleScript, never put into the script.
        let script = """
            on run {program, socket}
              do shell script quoted form of program & " grant " & quoted form of socket ¬
                with prompt "Mother wants to read the names of the servers your apps connect to." with administrator privileges
            end run
            """
        let ask = Process(), errors = Pipe()
        ask.executableURL = URL(filePath: "/usr/bin/osascript")
        ask.arguments = ["-e", script, program.path, socket]
        ask.standardOutput = FileHandle.nullDevice
        ask.standardError = errors
        ask.terminationHandler = { [weak self] process in
            guard process.terminationStatus != 0, let self else { return }
            let reason = String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            guard self.inner.withLock({ $0.run == run }) else { return }
            self.stop()
            // Saying no is not an error.
            if !reason.contains("-128") { self.inner.withLock { $0.state = .failed("macOS did not allow it: \(reason.prefix(120))") } }
        }
        do { try ask.run() } catch { fail(run, "macOS could not ask for the password.") }
    }

    private func fail(_ run: Int, _ reason: String, onlyIfRunning: Bool = false) {
        inner.withLock {
            guard $0.run == run else { return }
            if onlyIfRunning, case .failed = $0.state { return }
            $0.state = .failed(reason)
        }
    }
}
