import Darwin
import Foundation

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

    /// Nil when someone else is listening there already, such as another Mother that is open.
    static func listen(_ path: String) -> FileHandle? {
        guard let address = address(path), let handle = make(), connect(path) == nil else { return nil }
        unlink(path) // Left by one that has ended
        guard with(address, { Darwin.bind(handle.fileDescriptor, $0, $1) }), chmod(path, 0o600) == 0, Darwin.listen(handle.fileDescriptor, 8) == 0 else { return nil }
        return handle
    }

    static func accept(_ listener: FileHandle) -> FileHandle? {
        let file = Darwin.accept(listener.fileDescriptor, nil, nil)
        guard file >= 0 else { return nil }
        let handle = FileHandle(fileDescriptor: file, closeOnDealloc: true)
        _ = fcntl(file, F_SETFD, FD_CLOEXEC)
        var yes: Int32 = 1, user: uid_t = 0, group: gid_t = 0
        setsockopt(file, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
        return getpeereid(file, &user, &group) == 0 && user == getuid() ? handle : nil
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

    private let listener: FileHandle
    private let inquiry: Inquiry
    private let archive: Archive?
    private let wantsToRead: @Sendable (Asker) -> Void

    /// `watch` is asked for on any thread. `wantsToRead` is called when a program asks for the history and the user has not said whether it may have it.
    /// Nil when it is not possible to listen.
    public convenience init?(archive: Archive?, wantsToRead: @escaping @Sendable (Asker) -> Void, watch: @escaping @Sendable () async -> Watch) {
        self.init(path: Self.standard, inquiry: Inquiry(), archive: archive, wantsToRead: wantsToRead, watch: watch)
    }

    init?(path: String, inquiry: Inquiry, archive: Archive? = nil, wantsToRead: @escaping @Sendable (Asker) -> Void = { _ in }, watch: @escaping @Sendable () async -> Watch) {
        try? FileManager.default.createDirectory(atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        guard let listener = LocalSocket.listen(path) else { return nil }
        self.listener = listener
        self.inquiry = inquiry
        self.archive = archive
        self.wantsToRead = wantsToRead
        let thread = Thread { [weak self] in
            while true {
                guard let client = LocalSocket.accept(listener) else {
                    if errno == EBADF || self == nil { return }
                    usleep(100_000) // Such as when too many files are open
                    continue
                }
                guard let self else { return }
                // One at a time, as each is over in a moment.
                let box = Box(), done = DispatchSemaphore(value: 0)
                Task { box.watch = await watch(); done.signal() }
                done.wait()
                self.serve(client, box.watch!)
            }
        }
        thread.name = "mother.inquiry"
        thread.start()
    }
    private final class Box: @unchecked Sendable { var watch: Watch? }

    private func serve(_ client: FileHandle, _ watch: Watch) {
        LocalSocket.patience(client, seconds: 5)
        var question = Data()
        var part = [UInt8](repeating: 0, count: 4096)
        while !question.contains(10), question.count < Self.longestQuestion {
            // Takes what there is. FileHandle would wait until all 4096 bytes had come.
            let length = read(client.fileDescriptor, &part, part.count)
            guard length > 0 else { return }
            question += part[..<length]
        }
        guard let end = question.firstIndex(of: 10), let asked = try? JSONSerialization.jsonObject(with: question[..<end]) as? [String: Any],
              let reply = reply(to: asked, watch) else { return }
        if let data = try? JSONSerialization.data(withJSONObject: reply) { try? client.write(contentsOf: data) }
    }

    /// What is saved is only given in answer to questions sealed with Mother's key, and the answer is sealed too. Who is at the other end of
    /// the socket is then of no importance: those without the key cannot ask, and learn nothing from listening in or passing it on.
    private func reply(to asked: [String: Any], _ watch: Watch) -> [String: Any]? {
        guard let sealed = asked["sealed"] as? String else {
            guard let tool = asked["tool"] as? String else { return nil }
            let past = Past.closed("Not included, as the one asking has no key to it. If Mother has been updated, start a new session with the assistant")
            return answer(tool, asked["arguments"] as? [String: Any] ?? [:], watch, past)
        }
        guard let sealer = archive?.key, let data = Data(base64Encoded: sealed), let f = sealer.open(data, "question"), f.count == 6,
              let arguments = try? JSONSerialization.jsonObject(with: Data(f[2].utf8)) as? [String: Any] else { return ["unsealed": true] }
        let reply = answer(f[1], arguments, watch, past(f[3].isEmpty ? nil : Asker(identity: f[3], name: f[4], signature: f[5]), watch))
        let isAnswer = reply["answer"] != nil
        // With the number of the question, so that an old answer cannot be given to a new one.
        guard let closed = try? sealer.close([f[0], isAnswer ? "answer" : "mistake", reply[isAnswer ? "answer" : "mistake"] as? String ?? ""], "answer") else { return nil }
        return ["sealed": closed.base64EncodedString()]
    }

    private func answer(_ tool: String, _ arguments: [String: Any], _ watch: Watch, _ past: @autoclosure () -> Past) -> [String: Any] {
        do { return ["answer": try inquiry.answer(tool, arguments, watch, past: Inquiry.usesHistory(tool) ? past() : .none)] } catch { return ["mistake": "\(error)"] }
    }

    private func past(_ asker: Asker?, _ watch: Watch) -> Past {
        guard let archive, let reader = archive.reader() else { return .closed(archive?.trouble ?? "Nothing has been saved yet") }
        guard let asker else { return .closed("Not included, as Mother cannot be sure which program is asking. Only programs signed by a known developer can be let in, and no scripts, such as those run by Python or Node") }
        switch reader.mayRead(asker) {
        case true?: break
        case false?: return .closed("Not included, as the user has told Mother not to let \(asker.name) read it. They can change this under Saved… in Mother")
        case nil:
            wantsToRead(asker)
            return .closed("Not included yet. Mother is asking the user right now, in its window, whether \(asker.name) may read it. Tell the user, and ask again once they have answered")
        }
        do { try reader.leaveOut(watch.tracker.watched, session: archive.session) } catch { return .closed("Could not be read: \(error)") }
        return .open(reader)
    }

    /// Nil when no Mother is open. With `sealer`, what is saved can be part of the answer, if `asker` may have it.
    static func ask(_ path: String, _ tool: String, _ arguments: [String: Any], sealer: Sealer? = nil, asker: Asker? = nil) -> Result<String, Inquiry.Mistake>? {
        let number = UUID().uuidString, plain: [String: Any] = ["tool": tool, "arguments": arguments]
        var question = plain
        if let sealer {
            guard let text = try? JSONSerialization.data(withJSONObject: arguments),
                  let closed = try? sealer.close([number, tool, String(decoding: text, as: UTF8.self), asker?.identity ?? "", asker?.name ?? "", asker?.signature ?? ""], "question") else { return nil }
            question = ["sealed": closed.base64EncodedString()]
        }
        guard let reply = send(path, question) else { return nil }
        if let sealer {
            // The history was erased a moment ago, and has a new key.
            if reply["unsealed"] != nil { return ask(path, tool, arguments) }
            guard let sealed = (reply["sealed"] as? String).flatMap({ Data(base64Encoded: $0) }), let f = sealer.open(sealed, "answer"), f.count == 3, f[0] == number else {
                return .failure(Inquiry.Mistake(description: "The answer did not come from Mother"))
            }
            return f[1] == "answer" ? .success(f[2]) : .failure(Inquiry.Mistake(description: f[2]))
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
