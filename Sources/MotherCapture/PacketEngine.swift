import Foundation
import MotherCore
import os

/// What the installed helper reads from the few packets that tell names, encryption and faults.
///
/// Listening to packets takes administrator rights, so a password is needed once, to install the helper. It only uses
/// those rights to open the network, and gives them up before it reads what strangers send.
public final class PacketEngine: Sendable {
    /// `off` is when there is no helper, `outdated` when the one installed is of another version than Mother needs, and `stranger` when it
    /// was installed by another build of Mother than this, and does not let this one in.
    public enum State: Sendable, Equatable { case off, asking, starting, reading([String]), outdated, stranger, failed(String) }

    private struct Inner {
        var state = State.off
        var news: [PacketNews] = []
        var rest = Data()
        var connection: LocalSocket.Stream?
        /// Tells a connection from the one before it.
        var run = 0
        /// Whether to ask for the password without being told to. Once at most each time Mother runs.
        var asksFirst = false
    }
    private let inner = OSAllocatedUnfairLock(uncheckedState: Inner())

    /// News that nobody collects is dropped beyond this.
    private static let mostNews = 50_000

    private let socket: String

    /// With `isIdle` it never connects, for those that get no names.
    public init(isIdle: Bool = false) {
        socket = Helper.socket
        if !isIdle, Helper.isInstalled { connect() }
    }

    /// Connects to something that stands in for the helper.
    init(socket: String) {
        self.socket = socket
        connect()
    }

    deinit { hangUp(.off) }

    public var state: State { inner.withLock { $0.state } }
    public var isInstalled: Bool { Helper.isInstalled }

    /// What has come since last time.
    public func drain() -> [PacketNews] {
        inner.withLock { state in
            defer { state.news.removeAll(keepingCapacity: true) }
            return state.news
        }
    }

    /// Asks for the password at once if the helper is missing or too old, unless the answer has been no before.
    public func offer() {
        inner.withLock { $0.asksFirst = true }
        guard Helper.source != nil, Helper.shouldAsk(state, declined: Helper.declined, declinedBuild: Helper.declinedBuild) else { return }
        inner.withLock { $0.asksFirst = false }
        install()
    }

    /// Connects to the helper, and installs it first if it is missing or of another version.
    public func start() {
        switch state {
        case .asking, .starting, .reading: return
        case .failed where Helper.isInstalled: connect()
        default: install()
        }
    }

    /// Asks for the password and installs the helper, over the one that may be there.
    public func install() {
        let (before, old): (State, LocalSocket.Stream?) = inner.withLockUnchecked { state in
            guard state.state != .asking else { return (.asking, nil) }
            let before = state.state, old = state.connection
            state.connection = nil; state.rest = Data(); state.run += 1; state.state = .asking
            return (before, old)
        }
        guard before != .asking else { return }
        old?.close()
        guard let source = Helper.source, let checksum = Helper.checksum(of: source), let description = try? Helper.description(owner: getuid()), let build = Fingerprint.own else {
            _ = hangUp(.failed("mother-engine is missing. Build the app with scripts/bundle.sh."))
            return
        }
        Helper.runAsRoot(Helper.install, [source.path, description, checksum, "\(build) \(Fingerprint.version)"],
                         prompt: before == .stranger ? "Mother wants to install its helper again, as it only talks to the copy of Mother that installed it." : "Mother wants to install a helper that reads the names of the servers your apps connect to, and sees what macOS itself does on the network. Without it, Mother shows addresses, and only your own programs.") { [weak self] outcome in
            switch outcome {
            case .done:
                Helper.declined = nil
                Helper.declinedBuild = nil
                self?.connect(isFirst: true)
            case .failed(let reason): _ = self?.hangUp(.failed("The helper could not be installed: \(reason.prefix(160))"))
            // Saying no is not an error.
            case .declined:
                if case .reading = before { self?.connect(); return }
                if before == .stranger { Helper.declinedBuild = build } else { Helper.declined = Helper.version }
                _ = self?.hangUp(before)
            }
        }
    }

    /// Asks for the password and takes the helper away.
    public func remove() {
        let (before, old): (State, LocalSocket.Stream?) = inner.withLockUnchecked { state in
            guard state.state != .asking else { return (.asking, nil) }
            let before = state.state, old = state.connection
            state.connection = nil; state.rest = Data(); state.run += 1; state.state = .asking
            return (before, old)
        }
        guard before != .asking else { return }
        old?.close()
        // The helper takes the key to the history with it.
        let isMoved = KeyStore.moveToKeychain()
        Helper.runAsRoot(Helper.remove, prompt: "Mother wants to remove its helper.") { [weak self] outcome in
            switch outcome {
            case .done:
                Helper.declined = Helper.version
                _ = self?.hangUp(.off)
            case .failed(let reason):
                if isMoved, Helper.isInstalled { KeyStore.moveBack() }
                _ = self?.hangUp(.failed("The helper could not be removed: \(reason.prefix(160))"))
            case .declined:
                if isMoved, Helper.isInstalled { KeyStore.moveBack() }
                if case .reading = before { self?.connect(); return }
                _ = self?.hangUp(before)
            }
        }
    }

    /// Ends the connection, and with it the helper.
    @discardableResult
    private func hangUp(_ state: State) -> Int {
        let (old, run): (LocalSocket.Stream?, Int) = inner.withLockUnchecked {
            let old = $0.connection
            $0.connection = nil; $0.rest = Data(); $0.run += 1; $0.state = state
            return (old, $0.run)
        }
        old?.close()
        return run
    }

    /// `isFirst` is right after the password, which Mother then still says it is waiting for.
    private func connect(isFirst: Bool = false) {
        let run = hangUp(isFirst ? .asking : .starting)
        guard let connection = LocalSocket.connectStream(socket) else {
            inner.withLockUnchecked { state in
                guard state.run == run else { return }
                state.state = .failed("The helper does not answer. It may be turned off in System Settings, under Login Items.")
            }
            return
        }
        let installed = inner.withLockUnchecked { state -> Bool in
            guard state.run == run else { return false }
            state.connection = connection
            return true
        }
        guard installed else { connection.close(); return }
        connection.start { [weak self] data in self?.take(data, run) }
    }

    private func take(_ data: Data, _ run: Int) {
        // How it ended, if it did, and the helper's question of who this is.
        let (end, question): (State?, String?) = inner.withLock { state in
            var question: String?
            guard state.run == run else { return (nil, nil) }
            if data.isEmpty { return (.failed("The helper stopped."), nil) }
            if state.rest.count + data.count > 1_048_576 { state.rest = Data(); return (.failed("The helper sent an unexpectedly long line."), nil) }
            state.rest.append(data)
            var start = state.rest.startIndex
            while let end = state.rest[start...].firstIndex(of: 10) {
                let line = String(decoding: state.rest[start..<end], as: UTF8.self)
                start = end + 1
                if line.hasPrefix("status\tquestion\t") { question = String(line.dropFirst(16)); continue }
                if line == "status\tstranger" { state.rest = Data(); return (.stranger, nil) }
                switch PacketNews(line: line) {
                case .version(let version): if version != Helper.version { state.rest = Data(); return (.outdated, nil) }
                case .reading(let interfaces): state.state = .reading(interfaces)
                case .failed(let reason): state.rest = Data(); return (.failed("Packets cannot be read: \(reason)"), nil)
                case let news?: if state.news.count < Self.mostNews { state.news.append(news) }
                case nil: break
                }
            }
            if start > state.rest.startIndex {
                state.rest = start == state.rest.endIndex ? Data() : Data(state.rest[start...])
            }
            return (nil, question)
        }
        if let question, let answer = HelperDoor.answer(question, .packets) {
            inner.withLockUnchecked { $0.run == run ? $0.connection : nil }?.write(Data(answer.utf8))
        }
        guard let end else { return }
        hangUp(end)
        if end == .outdated || end == .stranger, inner.withLock({ $0.asksFirst }) { offer() }
    }
}
