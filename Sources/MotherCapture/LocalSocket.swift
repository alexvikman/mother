import Darwin
import Foundation
import MotherCore
import os

/// A socket in a folder that only this user can open.
enum LocalSocket {
    static func address(_ path: String) -> sockaddr_un? {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let fits = withUnsafeMutableBytes(of: &address.sun_path) { room in
            guard path.utf8.count < room.count else { return false }
            room.copyBytes(from: path.utf8)
            return true
        }
        return fits ? address : nil
    }

    private static func with(_ address: sockaddr_un, _ body: (UnsafePointer<sockaddr>, socklen_t) -> Int32) -> Bool {
        withUnsafePointer(to: address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(MemoryLayout<sockaddr_un>.size)) == 0 }
        }
    }

    private static func make() -> FileHandle? {
        let file = socket(AF_UNIX, SOCK_STREAM, 0)
        guard file >= 0 else { return nil }
        _ = fcntl(file, F_SETFD, FD_CLOEXEC)
        // Otherwise writing to someone who has hung up ends the whole program.
        var yes: Int32 = 1
        setsockopt(file, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
        return FileHandle(fileDescriptor: file, closeOnDealloc: true)
    }

    static func connect(_ path: String) -> FileHandle? {
        guard let address = address(path), let handle = make() else { return nil }
        return with(address) { Darwin.connect(handle.fileDescriptor, $0, $1) } ? handle : nil
    }

    static func connectStream(_ path: String) -> Stream? {
        guard let address = address(path) else { return nil }
        let file = socket(AF_UNIX, SOCK_STREAM, 0)
        guard file >= 0 else { return nil }
        _ = fcntl(file, F_SETFD, FD_CLOEXEC)
        var yes: Int32 = 1
        setsockopt(file, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
        guard with(address, { Darwin.connect(file, $0, $1) }) else {
            Darwin.close(file)
            return nil
        }
        let flags = fcntl(file, F_GETFL)
        if flags >= 0 { _ = fcntl(file, F_SETFL, flags | O_NONBLOCK) }
        return Stream(fileDescriptor: file)
    }

    /// Reads and writes a non-blocking Unix domain socket on a single serial queue, closing the descriptor only in the
    /// dispatch source's cancel handler so reads/writes can never race with `close()` or raise `NSFileHandleOperationException`.
    final class Stream: Sendable {
        private struct State {
            var closed = false
            var started = false
        }
        private let fd: Int32
        private let queue = DispatchQueue(label: "mother.socket.stream")
        private let source: DispatchSourceRead
        private let state = OSAllocatedUnfairLock(initialState: State())

        init(fileDescriptor: Int32) {
            self.fd = fileDescriptor
            let source = DispatchSource.makeReadSource(fileDescriptor: fileDescriptor, queue: queue)
            source.setCancelHandler { Darwin.close(fileDescriptor) }
            self.source = source
        }

        deinit { tearDown() }

        func start(_ onData: @escaping @Sendable (Data) -> Void) {
            let canStart = state.withLock { s -> Bool in
                guard !s.closed, !s.started else { return false }
                s.started = true
                return true
            }
            guard canStart else { return }
            let fd = self.fd, source = self.source, state = self.state
            source.setEventHandler {
                var buf = [UInt8](repeating: 0, count: 16_384)
                while state.withLock({ !$0.closed }) {
                    let n = Darwin.read(fd, &buf, buf.count)
                    if n > 0 {
                        onData(Data(buf[..<n]))
                    } else if n == 0 {
                        state.withLock { $0.closed = true }
                        source.cancel()
                        onData(Data())
                        return
                    } else {
                        let err = errno
                        if err == EINTR { continue }
                        if err == EAGAIN || err == EWOULDBLOCK { return }
                        state.withLock { $0.closed = true }
                        source.cancel()
                        onData(Data())
                        return
                    }
                }
            }
            source.resume()
        }

        func write(_ data: Data) {
            guard !data.isEmpty else { return }
            let fd = self.fd, state = self.state
            queue.async {
                guard state.withLock({ !$0.closed }) else { return }
                data.withUnsafeBytes { raw in
                    guard let base = raw.baseAddress else { return }
                    var sent = 0
                    while sent < data.count {
                        let n = Darwin.write(fd, base + sent, data.count - sent)
                        if n > 0 {
                            sent += n
                        } else if n < 0, errno == EINTR {
                            continue
                        } else {
                            return
                        }
                    }
                }
            }
        }

        func close() { tearDown() }

        /// Safe to call from `deinit` or any thread without retaining `self`.
        private func tearDown() {
            let (shouldCancel, needsResume) = state.withLock { s -> (Bool, Bool) in
                guard !s.closed else { return (false, false) }
                s.closed = true
                if !s.started {
                    s.started = true
                    return (true, true)
                }
                return (true, false)
            }
            guard shouldCancel else { return }
            if needsResume {
                source.setEventHandler {}
                source.resume()
            }
            source.cancel()
        }
    }

    /// Nil when someone else is listening there already, such as another Mother that is open.
    static func listen(_ path: String) -> FileHandle? {
        guard let address = address(path), let handle = make(), connect(path) == nil else { return nil }
        unlink(path) // Left by one that has ended
        guard with(address, { Darwin.bind(handle.fileDescriptor, $0, $1) }) else { return nil }
        guard chmod(path, 0o600) == 0, Darwin.listen(handle.fileDescriptor, SOMAXCONN) == 0 else {
            unlink(path)
            return nil
        }
        return handle
    }

    enum Accept {
        case client(FileHandle)
        case rejected
        case failed(Int32)
    }

    static func acceptResult(_ listenerFD: Int32) -> Accept {
        let file = Darwin.accept(listenerFD, nil, nil)
        guard file >= 0 else { return .failed(errno) }
        let handle = FileHandle(fileDescriptor: file, closeOnDealloc: true)
        _ = fcntl(file, F_SETFD, FD_CLOEXEC)
        var yes: Int32 = 1, user: uid_t = 0, group: gid_t = 0
        setsockopt(file, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
        return getpeereid(file, &user, &group) == 0 && user == getuid() ? .client(handle) : .rejected
    }

    static func accept(_ listener: FileHandle) -> FileHandle? {
        if case .client(let handle) = acceptResult(listener.fileDescriptor) { return handle }
        return nil
    }

    static func patience(_ handle: FileHandle, seconds: Int) {
        var time = timeval(tv_sec: seconds, tv_usec: 0)
        for option in [SO_RCVTIMEO, SO_SNDTIMEO] { setsockopt(handle.fileDescriptor, SOL_SOCKET, option, &time, socklen_t(MemoryLayout<timeval>.size)) }
    }
}

/// Lets `Mother --mcp` ask the Mother that is open, which has watched for longer than it has itself.
public final class InquiryDesk: @unchecked Sendable {
    static let standard = NSHomeDirectory() + "/Library/Application Support/Mother/ask.sock"
    static let longestQuestion = 64 * 1024

    private final class ConcurrencyGate: @unchecked Sendable {
        private let condition = NSCondition()
        private var active = 0
        private let limit: Int

        init(limit: Int) { self.limit = limit }

        func acquire() {
            condition.lock()
            while active >= limit { condition.wait() }
            active += 1
            condition.unlock()
        }

        func release() {
            condition.lock()
            active -= 1
            condition.signal()
            condition.unlock()
        }
    }

    private let listener: FileHandle
    private let inquiry: Inquiry
    private let archive: Archive?, permits: Permits, proposals: Proposals
    private let key: @Sendable () -> Sealer?
    private let wantsIn: @Sendable (Asker) -> Void
    private let suggests: @Sendable (Proposal) -> Void
    private let serveGate = ConcurrencyGate(limit: 8)

    /// `watch` is asked for on any thread. `wantsIn` is called when a program asks and the user has not said whether it may.
    /// `suggests` is called when one that may suggests a rule, until the user has answered. Nil when it is not possible to listen.
    public convenience init?(archive: Archive, permits: Permits, proposals: Proposals, wantsIn: @escaping @Sendable (Asker) -> Void, suggests: @escaping @Sendable (Proposal) -> Void, watch: @escaping @Sendable () async -> Watch) {
        self.init(path: Self.standard, inquiry: Inquiry(), archive: archive, permits: permits, proposals: proposals, key: { archive.key }, wantsIn: wantsIn, suggests: suggests, watch: watch)
    }

    init?(path: String, inquiry: Inquiry, archive: Archive? = nil, permits: Permits, proposals: Proposals = Proposals(), key: @escaping @Sendable () -> Sealer?, wantsIn: @escaping @Sendable (Asker) -> Void = { _ in },
          suggests: @escaping @Sendable (Proposal) -> Void = { _ in }, watch: @escaping @Sendable () async -> Watch) {
        try? FileManager.default.createDirectory(atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        guard let listener = LocalSocket.listen(path) else { return nil }
        self.listener = listener
        self.inquiry = inquiry
        self.archive = archive
        self.permits = permits
        self.proposals = proposals
        self.suggests = suggests
        self.key = key
        self.wantsIn = wantsIn
        let listenerFD = listener.fileDescriptor
        let worker = Worker()
        let fetchWatch: @Sendable () -> Watch = {
            let box = Box(), done = DispatchSemaphore(value: 0)
            Task(executorPreference: worker) { box.watch = await watch(); done.signal() }
            done.wait()
            return box.watch!
        }
        let thread = Thread { [weak self] in
            while true {
                switch LocalSocket.acceptResult(listenerFD) {
                case .client(let client):
                    guard let self else { return }
                    // Use a dedicated bounded worker thread rather than GCD's shared thread pool so blocking
                    // socket reads cannot starve other queues or head-of-line block fast concurrent MCP queries.
                    let gate = self.serveGate
                    gate.acquire()
                    let workerThread = Thread { [weak self] in
                        defer { gate.release() }
                        self?.serve(client, fetchWatch)
                    }
                    workerThread.name = "mother.inquiry.client"
                    workerThread.start()
                case .rejected:
                    if self == nil { return }
                    continue
                case .failed(let code):
                    if code == EINTR { continue }
                    if code == EBADF || code == EINVAL || self == nil { return }
                    usleep(100_000) // Such as when too many files are open
                }
            }
        }
        thread.name = "mother.inquiry"
        thread.start()
    }

    deinit {
        Darwin.shutdown(listener.fileDescriptor, SHUT_RDWR)
        try? listener.close()
    }
    private final class Box: @unchecked Sendable { var watch: Watch? }
    /// A thread of its own. The shared ones are few, and can all be taken by something that waits for an answer from here.
    private final class Worker: TaskExecutor {
        private let queue = DispatchQueue(label: "mother.inquiry.watch")
        func enqueue(_ job: consuming ExecutorJob) {
            let job = UnownedJob(job)
            queue.async { job.runSynchronously(on: self.asUnownedTaskExecutor()) }
        }
    }

    private func serve(_ client: FileHandle, _ fetchWatch: () -> Watch) {
        // For all of it, as someone who sends a letter now and then would otherwise keep everyone else waiting.
        LocalSocket.patience(client, seconds: 2)
        let end = ContinuousClock.now + .seconds(5)
        var question = Data()
        var part = [UInt8](repeating: 0, count: 4096)
        while !question.contains(10), question.count < Self.longestQuestion, ContinuousClock.now < end {
            // Takes what there is. FileHandle would wait until all 4096 bytes had come.
            let length = read(client.fileDescriptor, &part, part.count)
            if length < 0, errno == EINTR { continue }
            guard length > 0 else { return }
            question += part[..<length]
        }
        guard let length = question.firstIndex(of: 10), let asked = try? JSONSerialization.jsonObject(with: question[..<length]) as? [String: Any],
              let reply = reply(to: asked, fetchWatch, from: client) else { return }
        guard let data = try? JSONSerialization.data(withJSONObject: reply) else { return }
        let last = ContinuousClock.now + .seconds(10)
        var sent = 0
        while sent < data.count, ContinuousClock.now < last {
            let length = data.withUnsafeBytes { write(client.fileDescriptor, $0.baseAddress! + sent, min(data.count - sent, 65_536)) }
            if length < 0, errno == EINTR { continue }
            guard length > 0 else { return }
            sent += length
        }
    }

    /// Only questions sealed with Mother's key are answered, and the answer is sealed too. Who is at the other end of the socket is then of
    /// no importance: those without the key cannot ask, and learn nothing from listening in or passing it on. Only the last versions before
    /// `Renewal` are told by who they are instead, as they had the key until Mother was updated.
    private func reply(to asked: [String: Any], _ fetchWatch: () -> Watch, from client: FileHandle) -> [String: Any]? {
        guard let sealed = asked["sealed"] as? String else {
            guard let tool = asked["tool"] as? String, let arguments = asked["arguments"] as? [String: Any], let asker = Earlier.asker(at: client) else { return ["mistake": Self.noKey] }
            let (kind, text) = answer(tool, arguments, fetchWatch, asker)
            return [kind == "answer" ? kind : "mistake": text]
        }
        guard let sealer = key(), let data = Data(base64Encoded: sealed), let f = sealer.open(data, "question"), f.count == 8, let pid = pid_t(f[6]), let session = UInt64(f[7]),
              let arguments = try? JSONSerialization.jsonObject(with: Data(f[2].utf8)) as? [String: Any] else { return ["unsealed": true] }
        let (kind, text) = answer(f[1], arguments, fetchWatch, f[3].isEmpty ? nil : Asker(identity: f[3], name: f[4], signature: f[5], pid: pid, session: session))
        // With the number of the question, so that an old answer cannot be given to a new one.
        guard let closed = try? sealer.close([f[0], kind, text], "answer") else { return nil }
        return ["sealed": closed.base64EncodedString()]
    }

    static let noKey = "This connection to Mother has no key, so the Mother that is open cannot tell who is asking. It may be from before Mother was updated. Ask the user to reconnect mother, in Claude Code with /mcp, or to start a new session with the assistant. If that does not help, ask them to open Mother and look under History in its settings"

    private func answer(_ tool: String, _ arguments: [String: Any], _ fetchWatch: () -> Watch, _ asker: Asker?) -> (String, String) {
        guard let asker else {
            return ("mistake", "Mother gives nothing out, as it cannot be sure which program is asking. Only programs signed by a known developer can be let in, and no scripts, such as those run by Python or Node")
        }
        switch permits.look(asker) {
        case .yes?: break
        case .no?: return ("mistake", "The user has told Mother not to let \(asker.name) see the traffic in this session. They can change this in Mother's settings")
        case .waiting?:
            wantsIn(asker)
            return ("waiting", "Mother is asking the user right now, in its window, whether \(asker.name) may see the traffic. Tell the user, and ask again once they have answered")
        case nil: return ("mistake", "Other programs are waiting for the user to let them in. Tell the user to answer in Mother's window, and then ask again")
        }
        let watch = fetchWatch()
        if tool == Inquiry.proposal { return suggest(arguments, watch, asker) }
        do { return ("answer", try inquiry.answer(tool, arguments, watch, past: Inquiry.usesHistory(tool) ? past(watch) : .none)) } catch { return ("mistake", "\(error)") }
    }

    private func suggest(_ arguments: [String: Any], _ watch: Watch, _ asker: Asker) -> (String, String) {
        let proposal: Proposal
        do { proposal = try Proposal(arguments, from: asker) } catch { return ("mistake", "\(error)") }
        let what = Inquiry.does(proposal.item)
        switch proposals.look(proposal, among: watch.own?.map(\.item) ?? []) {
        case .waiting:
            suggests(proposal)
            return ("waiting", "Mother is asking the user right now, in its window, whether to add the rule. Nothing has been added yet. Tell the user, and try again with the same arguments once they have answered")
        case .answered(.added): return ("answer", "The user said yes. \(what)")
        case .answered(.declined): return ("mistake", "The user said no to this rule. Do not suggest it again in this session")
        case .answered(.full): return ("mistake", "The user said yes, but there is no room for more than \(Watchlist.most) rules. They can take some away in Mother, under Rules")
        case .isThere: return ("answer", "It is there already. \(what)")
        case .later: return ("mistake", "The user has not answered the suggestion before this one. Tell them to answer it in Mother's window, and then try again")
        case .stop: return ("mistake", "The user has said no to several rules, so Mother takes no more suggestions from \(asker.name) in this session")
        }
    }

    private func past(_ watch: Watch) -> Past {
        guard let archive, let reader = archive.reader() else { return .closed(archive?.trouble ?? "Nothing has been saved yet") }
        do { try reader.leaveOut(watch.tracker.watched, session: archive.session) } catch { return .closed("Could not be read: \(error)") }
        return .open(reader)
    }

    /// Asks again for a while when the user has to answer first, so that the assistant gets what it asked for.
    static func patiently(seconds: Double = 45, isCancelled: @Sendable () -> Bool = { false }, _ ask: () -> Result<String, Inquiry.Mistake>?) -> Result<String, Inquiry.Mistake>? {
        let end = ContinuousClock.now + .seconds(seconds)
        while true {
            if isCancelled() { return nil }
            let reply = ask()
            guard case .failure(let mistake)? = reply, mistake.isWaiting, ContinuousClock.now < end, !isCancelled() else { return reply }
            let wake = min(ContinuousClock.now + .seconds(min(1, seconds / 10)), end)
            while ContinuousClock.now < wake && !isCancelled() {
                Thread.sleep(forTimeInterval: 0.05)
            }
        }
    }

    /// Nil when no Mother is open. With `sealer`, only Mother can answer, and does if `asker` may know.
    /// `renew` reads the key again.
    static func ask(_ path: String, _ tool: String, _ arguments: [String: Any], sealer: Sealer? = nil, asker: Asker? = nil, renew: () -> Sealer? = { nil }) -> Result<String, Inquiry.Mistake>? {
        let number = UUID().uuidString, plain: [String: Any] = ["tool": tool, "arguments": arguments]
        var question = plain
        if let sealer {
            guard let text = try? JSONSerialization.data(withJSONObject: arguments),
                  let closed = try? sealer.close([number, tool, String(decoding: text, as: UTF8.self), asker?.identity ?? "", asker?.name ?? "", asker?.signature ?? "", "\(asker?.pid ?? 0)", "\(asker?.session ?? 0)"], "question") else { return nil }
            question = ["sealed": closed.base64EncodedString()]
        }
        guard let reply = send(path, question) else { return nil }
        if let sealer {
            if reply["unsealed"] != nil {
                // The history was erased a moment ago, and has a new key. Asking without one instead would let any program answer.
                if let new = renew() { return ask(path, tool, arguments, sealer: new, asker: asker) }
                return .failure(Inquiry.Mistake(description: "The Mother that is open has another key than this one, or someone else is answering in its place. Restart Mother, and start a new session with the assistant"))
            }
            guard let sealed = (reply["sealed"] as? String).flatMap({ Data(base64Encoded: $0) }), let f = sealer.open(sealed, "answer"), f.count == 3, f[0] == number else {
                return .failure(Inquiry.Mistake(description: "The answer did not come from Mother"))
            }
            return f[1] == "answer" ? .success(f[2]) : .failure(Inquiry.Mistake(description: f[2], isWaiting: f[1] == "waiting"))
        }
        if let answer = reply["answer"] as? String { return .success(answer) }
        return .failure(Inquiry.Mistake(description: reply["mistake"] as? String ?? "No answer"))
    }

    private static func send(_ path: String, _ question: [String: Any]) -> [String: Any]? {
        guard let desk = LocalSocket.connect(path) else { return nil }
        // Checking signatures the first time takes a few seconds.
        LocalSocket.patience(desk, seconds: 60)
        guard var line = try? JSONSerialization.data(withJSONObject: question) else { return nil }
        line.append(10)
        guard (try? desk.write(contentsOf: line)) != nil, let data = try? desk.readToEnd() else { return nil }
        return try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    }
}
