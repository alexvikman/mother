import Foundation
import MotherCore
import os

/// Lets an AI assistant ask about the traffic, through the Model Context Protocol: one JSON message per line on stdin and stdout.
public final class MCPServer: @unchecked Sendable {
    static let versions = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]

    private enum RequestKey: Hashable, Sendable {
        case int(Int64)
        case string(String)

        init?(_ raw: Any) {
            if let s = raw as? String { self = .string(s); return }
            if let n = raw as? NSNumber, !Inquiry.isBool(n) {
                let d = n.doubleValue
                if d.isFinite, d.rounded() == d, let i = Int64(exactly: d) {
                    self = .int(i)
                    return
                }
            }
            return nil
        }
    }

    private final class CancelFlag: Sendable {
        private let flag = OSAllocatedUnfairLock(initialState: false)
        var isCancelled: Bool { flag.withLock { $0 } }
        func cancel() { flag.withLock { $0 = true } }
    }

    /// Runs blocking tool calls on dedicated bounded threads rather than GCD's shared pool so
    /// concurrent work cannot starve other queues or delay cancellation under heavy load.
    private final class ToolPool: @unchecked Sendable {
        private let condition = NSCondition()
        private var queue: [@Sendable () -> Void] = []
        private var active = 0
        private let limit: Int

        init(limit: Int) { self.limit = limit }

        func submit(_ work: @escaping @Sendable () -> Void) {
            condition.lock()
            queue.append(work)
            let shouldSpawn = active < limit
            if shouldSpawn { active += 1 }
            condition.unlock()
            guard shouldSpawn else { return }
            let thread = Thread { [self] in
                while true {
                    condition.lock()
                    if queue.isEmpty {
                        active -= 1
                        condition.broadcast()
                        condition.unlock()
                        return
                    }
                    let next = queue.removeFirst()
                    condition.unlock()
                    next()
                }
            }
            thread.name = "mother.mcp.tool"
            thread.start()
        }

        func waitUntilIdle() {
            condition.lock()
            while active > 0 || !queue.isEmpty { condition.wait() }
            condition.unlock()
        }
    }

    private let ask: @Sendable (String, [String: Any], @escaping @Sendable () -> Bool) throws -> String
    private let outputLock = NSLock()
    private let workPool = ToolPool(limit: 8)
    private let state = OSAllocatedUnfairLock(initialState: (initialized: false, inFlight: [RequestKey: CancelFlag]()))

    /// Asks the Mother that is open, or watches by itself when none is.
    public convenience init() {
        let boxLock = NSLock()
        nonisolated(unsafe) var own: Watcher?
        nonisolated(unsafe) var known: Sealer?
        self.init(askWithCancel: { tool, arguments, isCancelled in
            @Sendable func key() -> Sealer? {
                let found = (try? KeyStore.standard(mayAsk: false).find()).map { Sealer($0.key) }
                boxLock.withLock { known = found }
                return found
            }
            let reply = InquiryDesk.patiently(isCancelled: isCancelled) {
                let sealer = boxLock.withLock { known } ?? key()
                return InquiryDesk.ask(InquiryDesk.standard, tool, arguments, sealer: sealer, asker: Asker.parent(), renew: key)
            }
            if isCancelled() { throw CancellationError() }
            if let reply {
                boxLock.withLock { own = nil }
                return try reply.get()
            }
            let watcher: Watcher = try boxLock.withLock {
                if let existing = own { return existing }
                let created = try Watcher()
                own = created
                return created
            }
            return try watcher.answer(tool, arguments)
        })
    }

    init(ask: @escaping @Sendable (String, [String: Any]) throws -> String) {
        self.ask = { tool, arguments, _ in try ask(tool, arguments) }
    }

    init(askWithCancel: @escaping @Sendable (String, [String: Any], @escaping @Sendable () -> Bool) throws -> String) {
        self.ask = askWithCancel
    }

    /// Until the assistant hangs up.
    public func run(renewal: Renewal? = Renewal()) {
        signal(SIGPIPE, SIG_IGN)
        if CommandLine.arguments.contains(Renewal.mark) {
            state.withLock { $0.initialized = true }
            // The new version may be able to do more than the one before.
            for list in ["tools", "prompts"] {
                if let text = write(["method": "notifications/\(list)/list_changed"]) { say(text) }
            }
        }
        read(from: STDIN_FILENO, beforeNext: { [self] in
            let canRenew = state.withLock { $0.initialized && $0.inFlight.isEmpty }
            if canRenew { renewal?.turnIfDue() }
        }) { [self] line in
            dispatch(line: line) { [self] reply in say(reply) }
        }
        workPool.waitUntilIdle()
    }

    private func say(_ message: String) {
        guard !message.isEmpty else { return }
        let data = Data((message + "\n").utf8)
        outputLock.withLock {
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

    /// Handles a JSON-RPC line asynchronously for `tools/call` (so `ping` and `notifications/cancelled` never block),
    /// and synchronously for fast protocol methods.
    func dispatch(line: String, respond: @escaping @Sendable (String) -> Void) {
        switch parse(line: line) {
        case .ignore:
            return
        case .immediate(let text):
            if let text { respond(text) }
        case .cancel(let key):
            let flag = state.withLock { $0.inFlight[key] }
            flag?.cancel()
        case .toolCall(let id, let key, let tool, let arguments):
            let flag = CancelFlag()
            state.withLock { $0.inFlight[key] = flag }
            nonisolated(unsafe) let idBox = id
            nonisolated(unsafe) let argsBox = arguments
            workPool.submit { [self] in
                defer { state.withLock { _ = $0.inFlight.removeValue(forKey: key) } }
                let reply = runTool(id: idBox, tool: tool, arguments: argsBox, isCancelled: { flag.isCancelled })
                if !flag.isCancelled, let reply { respond(reply) }
            }
        }
    }

    /// Synchronous entry point used by tests. Nil when no reply is expected.
    func reply(to line: String) -> String? {
        switch parse(line: line) {
        case .ignore: return nil
        case .immediate(let text): return text
        case .cancel(let key):
            state.withLock { $0.inFlight[key] }?.cancel()
            return nil
        case .toolCall(let id, _, let tool, let arguments):
            return runTool(id: id, tool: tool, arguments: arguments, isCancelled: { false })
        }
    }

    private enum Parsed {
        case ignore
        case immediate(String?)
        case cancel(RequestKey)
        case toolCall(id: Any, key: RequestKey, tool: String, arguments: [String: Any])
    }

    private func parse(line: String) -> Parsed {
        guard !line.allSatisfy(\.isWhitespace) else { return .ignore }
        let json: Any
        do { json = try JSONSerialization.jsonObject(with: Data(line.utf8)) } catch {
            return .immediate(write(["id": NSNull(), "error": ["code": -32700, "message": "That is not JSON"]]))
        }
        guard let message = json as? [String: Any] else {
            return .immediate(write(["id": NSNull(), "error": ["code": -32600, "message": "Request must be a JSON object"]]))
        }
        // Notifications (no id or null id) expect no reply, except cancellation notices which cancel in-flight requests.
        guard let id = message["id"], !(id is NSNull) else {
            if message["method"] as? String == "notifications/cancelled",
               let params = message["params"] as? [String: Any],
               let rawID = params["requestId"],
               let key = RequestKey(rawID) {
                return .cancel(key)
            }
            return .ignore
        }
        guard let reqKey = RequestKey(id) else {
            return .immediate(write(["id": NSNull(), "error": ["code": -32600, "message": "Request id must be a string or integer"]]))
        }
        guard let method = message["method"] as? String else {
            // An answer to something never asked, unless it is simply wrong.
            return message["result"] != nil || message["error"] != nil
                ? .ignore
                : .immediate(write(["id": id, "error": ["code": -32600, "message": "No method"]]))
        }
        let parameters: [String: Any]
        if let rawParams = message["params"], !(rawParams is NSNull) {
            guard let dict = rawParams as? [String: Any] else {
                return .immediate(write(["id": id, "error": ["code": -32602, "message": "params must be an object"]]))
            }
            parameters = dict
        } else {
            parameters = [:]
        }
        switch method {
        case "initialize":
            state.withLock { $0.initialized = true }
            let asked = parameters["protocolVersion"] as? String ?? ""
            return .immediate(write(["id": id, "result": [
                "protocolVersion": Self.versions.contains(asked) ? asked : Self.versions[0],
                "capabilities": ["tools": ["listChanged": true], "prompts": ["listChanged": true]],
                "serverInfo": ["name": "mother", "title": "Mother", "version": Updates.current ?? "0"],
                "instructions": Inquiry.instructions,
            ]]))
        case "ping": return .immediate(write(["id": id, "result": [String: Any]()]))
        case "tools/list": return .immediate(write(["id": id, "result": ["tools": Inquiry.tools.map(Self.describe)]]))
        case "tools/call":
            guard let tool = parameters["name"] as? String, Inquiry.tools.contains(where: { $0.name == tool }) else {
                return .immediate(write(["id": id, "error": ["code": -32602, "message": "There is no such tool"]]))
            }
            let arguments: [String: Any]
            if let rawArgs = parameters["arguments"], !(rawArgs is NSNull) {
                guard let dict = rawArgs as? [String: Any] else {
                    return .immediate(write(["id": id, "error": ["code": -32602, "message": "arguments must be an object"]]))
                }
                arguments = dict
            } else {
                arguments = [:]
            }
            return .toolCall(id: id, key: reqKey, tool: tool, arguments: arguments)
        case "prompts/list": return .immediate(write(["id": id, "result": ["prompts": Inquiry.prompts.map(Self.describe)]]))
        case "prompts/get":
            guard let prompt = Inquiry.prompts.first(where: { $0.name == parameters["name"] as? String }) else {
                return .immediate(write(["id": id, "error": ["code": -32602, "message": "There is no such prompt"]]))
            }
            let arguments: [String: Any]
            if let rawArgs = parameters["arguments"], !(rawArgs is NSNull) {
                guard let dict = rawArgs as? [String: Any] else {
                    return .immediate(write(["id": id, "error": ["code": -32602, "message": "arguments must be an object"]]))
                }
                arguments = dict
            } else {
                arguments = [:]
            }
            var text = prompt.text
            if let wanted = prompt.parameter {
                let given = Alert.tidy(arguments[wanted.name] as? String ?? "", 100).trimmingCharacters(in: .whitespaces)
                guard !given.isEmpty else { return .immediate(write(["id": id, "error": ["code": -32602, "message": "Give \(wanted.name): \(wanted.description)"]])) }
                text = text.replacingOccurrences(of: "%@", with: given)
            }
            return .immediate(write(["id": id, "result": ["description": prompt.description, "messages": [["role": "user", "content": ["type": "text", "text": text]]]]]))
        default: return .immediate(write(["id": id, "error": ["code": -32601, "message": "\(method) is not supported"]]))
        }
    }

    private func runTool(id: Any, tool: String, arguments: [String: Any], isCancelled: @escaping @Sendable () -> Bool) -> String? {
        do {
            let text = try ask(tool, arguments, isCancelled)
            return write(["id": id, "result": ["content": [["type": "text", "text": text]]]])
        } catch is CancellationError {
            return nil
        } catch {
            // Told to the assistant, which can then try something else.
            return write(["id": id, "result": ["content": [["type": "text", "text": "\(error)"]], "isError": true]])
        }
    }

    private static func describe(_ prompt: Inquiry.Prompt) -> [String: Any] {
        ["name": prompt.name, "title": prompt.title, "description": prompt.description,
         "arguments": prompt.parameter.map { [["name": $0.name, "description": $0.description, "required": true]] } ?? []]
    }

    private static func describe(_ tool: Inquiry.Tool) -> [String: Any] {
        var properties: [String: [String: Any]] = [:]
        for p in tool.parameters {
            var schema: [String: Any] = ["type": p.type, "description": p.description]
            if let choices = p.choices { schema["enum"] = choices }
            if let min = p.minimum { schema["minimum"] = min }
            if let max = p.maximum { schema["maximum"] = max }
            properties[p.name] = schema
        }
        return ["name": tool.name, "title": tool.title, "description": tool.description,
                "inputSchema": ["type": "object", "properties": properties, "additionalProperties": false],
                "annotations": ["title": tool.title, "readOnlyHint": !tool.asksUser, "destructiveHint": false, "idempotentHint": !tool.asksUser, "openWorldHint": false]]
    }

    private func write(_ message: [String: Any]) -> String? {
        let all = message.merging(["jsonrpc": "2.0"]) { $1 }
        guard JSONSerialization.isValidJSONObject(all),
              let data = try? JSONSerialization.data(withJSONObject: all, options: [.sortedKeys, .withoutEscapingSlashes]) else { return nil }
        return String(decoding: data, as: UTF8.self)
    }
}

/// Watches the traffic while no Mother is open. Starts with the first question, so that it costs nothing before. There is no window to ask the
/// user in, so it only tells what any program can ask the kernel about: no names and nothing that has been saved.
private final class Watcher: @unchecked Sendable {
    private let lock = NSLock()
    private let queue = DispatchQueue(label: "mother.mcp.watcher", qos: .utility)
    private var capture: KernelCapture
    private var tracker: ConnectionTracker
    private var interfaces = InterfaceTracker(step: 1)
    private let inquiry = Inquiry()
    private var timer: DispatchSourceTimer?
    private var ticks = 0

    init() throws {
        capture = try KernelCapture(hasNames: false)
        tracker = ConnectionTracker(step: KernelCapture.step, seesPackets: false)
        tracker.leastLatency = capture.leastLatency
        tracker.lists = { Lists.standard.look(up: $0) }
        tracker.services = .standard
        tracker.date = Date().timeIntervalSince1970
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + KernelCapture.step, repeating: KernelCapture.step)
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            self.lock.withLock {
                self.tracker.date = Date().timeIntervalSince1970
                for event in self.capture.poll() { self.tracker.handle(event) }
                self.tracker.advance(KernelCapture.step)
                if self.ticks % 2 == 0 { self.interfaces.take(self.capture.readInterfaces(), 1) }
                self.ticks += 1
            }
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
