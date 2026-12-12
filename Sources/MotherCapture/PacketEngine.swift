import Foundation
import MotherCore
import os

/// What the installed helper reads from the few packets that tell names, encryption and faults.
///
/// Listening to packets takes administrator rights, so a password is needed once, to install the helper. It only uses
/// those rights to open the network, and gives them up before it reads what strangers send.
public final class PacketEngine: Sendable {
    /// `off` is when there is no helper, and `outdated` when the one installed is of another version than Mother needs.
    public enum State: Sendable, Equatable { case off, asking, starting, reading([String]), outdated, failed(String) }

    private struct Inner {
        var state = State.off
        var news: [PacketNews] = []
        var rest = Data()
        var connection: FileHandle?
        /// Tells a connection from the one before it.
        var run = 0
        /// Whether to ask for the password without being told to. Once at most each time Mother runs.
        var asksFirst = false
    }
    private let inner = OSAllocatedUnfairLock(uncheckedState: Inner())

    /// News that nobody collects is dropped beyond this.
    private static let mostNews = 50_000

    private let socket: String

    public init() {
        socket = Helper.socket
        if Helper.isInstalled { connect() }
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
        guard Helper.source != nil, Helper.shouldAsk(state, declined: Helper.declined) else { return }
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
        let before = state
        guard before != .asking else { return }
        guard let source = Helper.source, let description = try? Helper.description(owner: getuid()) else {
            return hangUp(.failed("mother-engine is missing. Build the app with scripts/bundle.sh."))
        }
        hangUp(.asking)
        Helper.runAsRoot(Helper.install, [source.path, description],
                         prompt: "Mother wants to install a helper that reads the names of the servers your apps connect to. Without it, Mother shows addresses instead.") { [weak self] outcome in
            switch outcome {
            case .done:
                Helper.declined = nil
                self?.connect(isFirst: true)
            case .failed(let reason): self?.hangUp(.failed("The helper could not be installed: \(reason.prefix(160))"))
            // Saying no is not an error.
            case .declined:
                if case .reading = before { self?.connect(); return }
                Helper.declined = Helper.version
                self?.hangUp(before)
            }
        }
    }

    /// Asks for the password and takes the helper away.
    public func remove() {
        guard state != .asking else { return }
        Helper.runAsRoot(Helper.remove, prompt: "Mother wants to remove its helper.") { [weak self] outcome in
            switch outcome {
            case .done:
                Helper.declined = Helper.version
                self?.hangUp(.off)
            case .failed(let reason): self?.hangUp(.failed("The helper could not be removed: \(reason.prefix(160))"))
            case .declined: break
            }
        }
    }

    /// Ends the connection, and with it the helper.
    private func hangUp(_ state: State) {
        let old = inner.withLockUnchecked {
            defer { $0.connection = nil; $0.rest = Data(); $0.run += 1; $0.state = state }
            return $0.connection
        }
        old?.readabilityHandler = nil
        try? old?.close()
    }

    /// `isFirst` is right after the password, which Mother then still says it is waiting for.
    private func connect(isFirst: Bool = false) {
        hangUp(isFirst ? .asking : .starting)
        guard let connection = Self.open(socket) else {
            return hangUp(.failed("The helper does not answer. It may be turned off in System Settings, under Login Items."))
        }
        let run = inner.withLockUnchecked { $0.connection = connection; return $0.run }
        connection.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            if data.isEmpty { handle.readabilityHandler = nil }
            self?.take(data, run)
        }
    }

    static func open(_ path: String) -> FileHandle? {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let fits = withUnsafeMutableBytes(of: &address.sun_path) { room in
            guard path.utf8.count < room.count else { return false }
            room.copyBytes(from: path.utf8)
            return true
        }
        let file = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard file >= 0 else { return nil }
        let handle = FileHandle(fileDescriptor: file, closeOnDealloc: true)
        _ = fcntl(file, F_SETFD, FD_CLOEXEC)
        let isOpen = fits && withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(file, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) == 0 }
        }
        return isOpen ? handle : nil
    }

    private func take(_ data: Data, _ run: Int) {
        let end: State? = inner.withLock { state in
            guard state.run == run else { return nil }
            if data.isEmpty { return .failed("The helper stopped.") }
            state.rest.append(data)
            while let end = state.rest.firstIndex(of: 10) {
                let line = String(decoding: state.rest[state.rest.startIndex..<end], as: UTF8.self)
                state.rest.removeSubrange(state.rest.startIndex...end)
                switch PacketNews(line: line) {
                case .version(let version): if version != Helper.version { return .outdated }
                case .reading(let interfaces): state.state = .reading(interfaces)
                case .failed(let reason): return .failed("Packets cannot be read: \(reason)")
                case let news?: if state.news.count < Self.mostNews { state.news.append(news) }
                case nil: break
                }
            }
            return nil
        }
        guard let end else { return }
        hangUp(end)
        if end == .outdated, inner.withLock({ $0.asksFirst }) { offer() }
    }
}
