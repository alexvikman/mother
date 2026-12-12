import Foundation
import MotherCore

/// Lets an AI assistant ask about the traffic, through the Model Context Protocol: one JSON message per line on stdin and stdout.
public final class MCPServer {
    static let versions = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]

    private let ask: (String, [String: Any]) throws -> String

    /// Asks the Mother that is open, or watches by itself when none is.
    public convenience init() {
        var own: Watcher?
        self.init { tool, arguments in
            // Read every time, as it is new when the history has been erased.
            let sealer = Inquiry.usesHistory(tool) ? (try? KeyStore.keychain(mayAsk: false).find()).map(Sealer.init) : nil
            if let reply = InquiryDesk.ask(InquiryDesk.standard, tool, arguments, sealer: sealer, asker: sealer == nil ? nil : Asker.parent()) { own = nil; return try reply.get() }
            if own == nil { own = try Watcher() }
            return try own!.answer(tool, arguments)
        }
    }

    init(ask: @escaping (String, [String: Any]) throws -> String) { self.ask = ask }

    /// Until the assistant hangs up.
    public func run() {
        while let line = readLine() {
            guard let reply = reply(to: line) else { continue }
            FileHandle.standardOutput.write(Data((reply + "\n").utf8))
        }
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
                "capabilities": ["tools": [String: Any]()],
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
        default: return write(["id": id, "error": ["code": -32601, "message": "\(method) is not supported"]])
        }
    }

    private static func describe(_ tool: Inquiry.Tool) -> [String: Any] {
        let properties = Dictionary(uniqueKeysWithValues: tool.parameters.map { ($0.0, ["type": $0.1, "description": $0.2]) })
        return ["name": tool.name, "title": tool.title, "description": tool.description,
                "inputSchema": ["type": "object", "properties": properties, "additionalProperties": false],
                "annotations": ["title": tool.title, "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]]
    }

    private func write(_ message: [String: Any]) -> String {
        let all = message.merging(["jsonrpc": "2.0"]) { $1 }
        return String(decoding: (try? JSONSerialization.data(withJSONObject: all, options: [.sortedKeys, .withoutEscapingSlashes])) ?? Data(), as: UTF8.self)
    }
}

/// Watches the traffic while no Mother is open. Starts with the first question, so that it costs nothing before.
private final class Watcher: @unchecked Sendable {
    private let lock = NSLock()
    private var capture: KernelCapture
    private var tracker: ConnectionTracker
    private var interfaces = InterfaceTracker(step: 1)
    private let inquiry = Inquiry()
    /// Read once, as nobody can change it while no Mother is open.
    private let sealer = (try? KeyStore.keychain(mayAsk: false).find()).map(Sealer.init)
    private var timer: DispatchSourceTimer?

    init() throws {
        capture = try KernelCapture()
        tracker = ConnectionTracker(step: KernelCapture.step, seesPackets: false)
        tracker.leastLatency = capture.leastLatency
        tracker.date = Date().timeIntervalSince1970
        let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        timer.schedule(deadline: .now() + KernelCapture.step, repeating: KernelCapture.step)
        var ticks = 0
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            lock.withLock {
                self.tracker.date = Date().timeIntervalSince1970
                for event in self.capture.poll() { self.tracker.handle(event) }
                if case .reading = self.capture.packets { self.tracker.seesPackets = true }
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
        let watch = lock.withLock {
            Watch(tracker: tracker, listeners: capture.listeners, interfaces: interfaces.all, engine: capture.packets,
                  source: "this MCP server, as Mother is not open. It only goes back to the first question")
        }
        return try inquiry.answer(tool, arguments, watch, past: Inquiry.usesHistory(tool) ? past(watch) : .none)
    }

    /// Only the Mother with a window can ask the user, and only it can write down the answer.
    private func past(_ watch: Watch) -> Past {
        guard let sealer, let reader = try? ArchiveReader(Archive.standard, sealer) else { return .closed("Not included, as nothing is saved or this build of Mother has no key to it yet. Open Mother") }
        guard let asker = Asker.parent(), reader.mayRead(asker) == true else { return .closed("Not included, as the user has not let this program read it. Open Mother and ask again") }
        do { try reader.leaveOut(watch.tracker.watched, session: 0) } catch { return .closed("Could not be read: \(error)") }
        return .open(reader)
    }
}
