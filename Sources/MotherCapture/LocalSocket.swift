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

    static func listen(_ path: String) -> FileHandle? {
        guard let address = address(path), let handle = make() else { return nil }
        unlink(path)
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
              let tool = asked["tool"] as? String else { return }
        let reply: [String: Any]
        do { reply = ["answer": try inquiry.answer(tool, asked["arguments"] as? [String: Any] ?? [:], watch, past: Inquiry.usesHistory(tool) ? past(client, watch) : .none)] } catch { reply = ["mistake": "\(error)"] }
        if let data = try? JSONSerialization.data(withJSONObject: reply) { try? client.write(contentsOf: data) }
    }

    private func past(_ client: FileHandle, _ watch: Watch) -> Past {
        guard let archive, let reader = archive.reader() else { return .closed(archive?.trouble ?? "Nothing has been saved yet") }
        guard let asker = Asker.at(client) else { return .closed("Not included, as Mother cannot be sure which program is asking. Scripts, such as those run by Python or Node, cannot be let in") }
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

    /// Nil when no Mother is open.
    static func ask(_ path: String, _ tool: String, _ arguments: [String: Any]) -> Result<String, Inquiry.Mistake>? {
        guard let desk = LocalSocket.connect(path) else { return nil }
        // Checking signatures the first time takes a few seconds.
        LocalSocket.patience(desk, seconds: 60)
        guard var question = try? JSONSerialization.data(withJSONObject: ["tool": tool, "arguments": arguments]) else { return nil }
        question.append(10)
        guard (try? desk.write(contentsOf: question)) != nil, let data = try? desk.readToEnd(),
              let reply = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
        if let answer = reply["answer"] as? String { return .success(answer) }
        return .failure(Inquiry.Mistake(description: reply["mistake"] as? String ?? "No answer"))
    }
}
