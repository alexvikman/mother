import Foundation
import MotherCore

/// Lets an AI assistant ask about the traffic, through the Model Context Protocol: one JSON message per line on stdin and stdout.
public final class MCPServer {
    static let versions = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]

    private let ask: (String, [String: Any]) throws -> String

    /// Asks the Mother that is open, or watches by itself when none is.
    public convenience init() {
        var own: Watcher?, known: Sealer?
        self.init { tool, arguments in
            func key() -> Sealer? {
                known = (try? KeyStore.standard(mayAsk: false).find()).map { Sealer($0.key) }
                return known
            }
            let reply = InquiryDesk.patiently { InquiryDesk.ask(InquiryDesk.standard, tool, arguments, sealer: known ?? key(), asker: Asker.parent(), renew: key) }
            if let reply { own = nil; return try reply.get() }
            if own == nil { own = try Watcher() }
            return try own!.answer(tool, arguments)
        }
    }

    init(ask: @escaping (String, [String: Any]) throws -> String) { self.ask = ask }

    /// Until the assistant hangs up.
    public func run(renewal: Renewal? = Renewal()) {
        signal(SIGPIPE, SIG_IGN)
        if CommandLine.arguments.contains(Renewal.mark) {
            // The new version may be able to do more than the one before.
            for list in ["tools", "prompts"] { say(write(["method": "notifications/\(list)/list_changed"])) }
        }
        read(from: STDIN_FILENO, beforeNext: { renewal?.turnIfDue() }) { line in
            if let reply = reply(to: line) { say(reply) }
        }
    }

    private func say(_ message: String) {
        let data = Data((message + "\n").utf8)
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var sent = 0
            while sent < data.count {
                let n = Darwin.write(STDOUT_FILENO, base + sent, data.count - sent)
                if n > 0 { sent += n }
                else if n < 0, errno == EINTR { continue }
                else { return }
            }
        }
    }

    private static let maxLineBytes = 16 * 1024 * 1024

    /// Calls `beforeNext` when a new message has come but nothing of it has been read, so that a new version can read it instead.
    func read(from file: Int32, beforeNext: () -> Void, take: (String) -> Void) {
        var waiting = Data(), part = [UInt8](repeating: 0, count: 65_536)
        while true {
            var ready = pollfd(fd: file, events: Int16(POLLIN), revents: 0)
            guard poll(&ready, 1, -1) > 0 else {
                if errno == EINTR { continue }
                return
            }
            if waiting.isEmpty { beforeNext() }
            let length = Darwin.read(file, &part, part.count)
            if length < 0, errno == EINTR || errno == EAGAIN { continue }
            guard length > 0 else { break }
            if waiting.count + length > Self.maxLineBytes { return }
            waiting += part[..<length]
            var start = waiting.startIndex
            while let end = waiting[start...].firstIndex(of: 10) {
                take(String(decoding: waiting[start..<end], as: UTF8.self))
                start = end + 1
            }
            if start > waiting.startIndex {
                waiting = start == waiting.endIndex ? Data() : Data(waiting[start...])
            }
        }
        if !waiting.isEmpty { take(String(decoding: waiting, as: UTF8.self)) }
    }

    /// Nil when no reply is expected.
    func reply(to line: String) -> String? {
        guard !line.allSatisfy(\.isWhitespace) else { return nil }
        guard let message = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any] else {
            return write(["id": NSNull(), "error": ["code": -32700, "message": "That is not JSON"]])
        }
        // Without an id it is news, which needs no answer.
        guard let id = message["id"], !(id is NSNull) else { return nil }
        guard let method = message["method"] as? String else {
            // An answer to something never asked, unless it is simply wrong.
            return message["result"] != nil || message["error"] != nil ? nil : write(["id": id, "error": ["code": -32600, "message": "No method"]])
        }
        let parameters = message["params"] as? [String: Any] ?? [:]
        switch method {
        case "initialize":
            let asked = parameters["protocolVersion"] as? String ?? ""
            return write(["id": id, "result": [
                "protocolVersion": Self.versions.contains(asked) ? asked : Self.versions[0],
                "capabilities": ["tools": ["listChanged": true], "prompts": ["listChanged": true]],
                "serverInfo": ["name": "mother", "title": "Mother", "version": Updates.current ?? "0"],
                "instructions": Inquiry.instructions,
            ]])
        case "ping": return write(["id": id, "result": [String: Any]()])
        case "tools/list": return write(["id": id, "result": ["tools": Inquiry.tools.map(Self.describe)]])
        case "tools/call":
            guard let tool = parameters["name"] as? String, Inquiry.tools.contains(where: { $0.name == tool }) else {
                return write(["id": id, "error": ["code": -32602, "message": "There is no such tool"]])
            }
            do {
                let text = try ask(tool, parameters["arguments"] as? [String: Any] ?? [:])
                return write(["id": id, "result": ["content": [["type": "text", "text": text]]]])
            } catch {
                // Told to the assistant, which can then try something else.
                return write(["id": id, "result": ["content": [["type": "text", "text": "\(error)"]], "isError": true]])
            }
        case "prompts/list": return write(["id": id, "result": ["prompts": Inquiry.prompts.map(Self.describe)]])
        case "prompts/get":
            guard let prompt = Inquiry.prompts.first(where: { $0.name == parameters["name"] as? String }) else {
                return write(["id": id, "error": ["code": -32602, "message": "There is no such prompt"]])
            }
            var text = prompt.text
            if let wanted = prompt.parameter {
                let given = Alert.tidy((parameters["arguments"] as? [String: Any])?[wanted.name] as? String ?? "", 100).trimmingCharacters(in: .whitespaces)
                guard !given.isEmpty else { return write(["id": id, "error": ["code": -32602, "message": "Give \(wanted.name): \(wanted.description)"]]) }
                text = text.replacingOccurrences(of: "%@", with: given)
            }
            return write(["id": id, "result": ["description": prompt.description, "messages": [["role": "user", "content": ["type": "text", "text": text]]]]])
        default: return write(["id": id, "error": ["code": -32601, "message": "\(method) is not supported"]])
        }
    }

    private static func describe(_ prompt: Inquiry.Prompt) -> [String: Any] {
        ["name": prompt.name, "title": prompt.title, "description": prompt.description,
         "arguments": prompt.parameter.map { [["name": $0.name, "description": $0.description, "required": true]] } ?? []]
    }

    private static func describe(_ tool: Inquiry.Tool) -> [String: Any] {
        let properties = Dictionary(uniqueKeysWithValues: tool.parameters.map { ($0.0, ["type": $0.1, "description": $0.2]) })
        return ["name": tool.name, "title": tool.title, "description": tool.description,
                "inputSchema": ["type": "object", "properties": properties, "additionalProperties": false],
                "annotations": ["title": tool.title, "readOnlyHint": !tool.asksUser, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]]
    }

    private func write(_ message: [String: Any]) -> String {
        let all = message.merging(["jsonrpc": "2.0"]) { $1 }
        return String(decoding: (try? JSONSerialization.data(withJSONObject: all, options: [.sortedKeys, .withoutEscapingSlashes])) ?? Data(), as: UTF8.self)
    }
}

/// Watches the traffic while no Mother is open. Starts with the first question, so that it costs nothing before. There is no window to ask the
/// user in, so it only tells what any program can ask the kernel about: no names and nothing that has been saved.
private final class Watcher: @unchecked Sendable {
    private let lock = NSLock()
    private var capture: KernelCapture
    private var tracker: ConnectionTracker
    private var interfaces = InterfaceTracker(step: 1)
    private let inquiry = Inquiry()
    private var timer: DispatchSourceTimer?

    init() throws {
        capture = try KernelCapture(hasNames: false)
        tracker = ConnectionTracker(step: KernelCapture.step, seesPackets: false)
        tracker.leastLatency = capture.leastLatency
        tracker.lists = { Lists.standard.look(up: $0) }
        tracker.services = .standard
        tracker.date = Date().timeIntervalSince1970
        let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        timer.schedule(deadline: .now() + KernelCapture.step, repeating: KernelCapture.step)
        var ticks = 0
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            lock.withLock {
                self.tracker.date = Date().timeIntervalSince1970
                for event in self.capture.poll() { self.tracker.handle(event) }
                self.tracker.advance(KernelCapture.step)
                if ticks % 2 == 0 { self.interfaces.take(self.capture.readInterfaces(), 1) }
            }
            ticks += 1
        }
        timer.resume()
        self.timer = timer
        // The first readings come after a moment.
        Thread.sleep(forTimeInterval: 2.2)
    }

    deinit { timer?.cancel() }

    func answer(_ tool: String, _ arguments: [String: Any]) throws -> String {
        var watch = lock.withLock {
            var watch = Watch(tracker: tracker, listeners: capture.listeners, interfaces: interfaces.all, engine: capture.packets,
                  source: "this MCP server, as Mother is not open. It only goes back to the first question, and has no names")
            watch.readers = capture.packetReaders
            return watch
        }
        if tool == "security_check" { watch.protection = ProtectionReader.read() }
        return try inquiry.answer(tool, arguments, watch, past: Inquiry.usesHistory(tool) ? .closed("Not included, as Mother is not open and cannot ask the user. Open Mother, and ask again") : .none)
    }
}
