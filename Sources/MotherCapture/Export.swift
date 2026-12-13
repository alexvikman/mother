import Foundation
import MotherCore

/// Connections as a file that other programs can read.
public enum Export {
    private static let columns = ["app", "process", "pid", "transport", "protocol", "host", "address", "port", "local_address", "local_port", "country", "owner", "service", "kind", "list",
                                  "encryption", "weak_encryption", "key_exchange", "encryption_failed", "opened_by", "state", "opened", "ended", "bytes_down", "bytes_up", "packets_in", "packets_out", "bytes_resent", "latency_ms"]

    /// Nil where something is not known.
    private static func values(_ c: Connection) -> [Any?] {
        func text(_ value: String?) -> String? { value.flatMap { $0.isEmpty ? nil : Inquiry.clean($0) } }
        func whole(_ value: Double) -> Int { Int(min(max(value, 0), 1e18)) }
        let f = c.flow, s = c.stats
        return [text(f.app), text(f.process), Int(f.pid), f.transport.rawValue, f.proto == .unknown ? nil : f.proto.rawValue, text(f.host), text(f.ip), f.port == 0 ? nil : Int(f.port),
                text(f.localIP), Int(f.localPort), text(f.country), text(f.owner), text(f.service?.name), f.service?.kind.rawValue, f.listed?.rawValue, f.encryption, f.weakness, f.security?.keyExchange, f.refusal?.description, f.opener.map { $0 == .here ? "this Mac" : "the other side" }, c.stateName, Inquiry.time(c.openedOn), c.endedOn.map(Inquiry.time),
                whole(s.bytesIn), whole(s.bytesOut), whole(s.packetsIn), whole(s.packetsOut), whole(s.resentBytes), s.roundTrip.map { ($0 * 100).rounded() / 100 }]
    }

    public static func json(_ connections: [Connection]) throws -> Data {
        let list = connections.map { c in
            Dictionary(uniqueKeysWithValues: zip(columns, values(c)).compactMap { name, value in value.map { (name, $0) } })
        }
        return try JSONSerialization.data(withJSONObject: list, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
    }

    public static func csv(_ connections: [Connection]) -> Data {
        func field(_ value: Any?) -> String {
            guard let value else { return "" }
            guard var text = value as? String else { return "\(value)" }
            // Spreadsheets run what looks like a formula, and names are chosen by others.
            // Where the decimal sign is a comma, they also begin a new column at each semicolon.
            func isFormula(_ rest: Substring.UnicodeScalarView) -> Bool { rest.first.map { "=+-@\t\r".unicodeScalars.contains($0) } ?? false }
            let parts = text.split(separator: ";", omittingEmptySubsequences: false).map { isFormula($0.unicodeScalars) ? "'" + $0 : String($0) }
            text = parts.joined(separator: ";")
            return text.contains { "\",;\r\n".contains($0) } ? "\"\(text.replacingOccurrences(of: "\"", with: "\"\""))\"" : text
        }
        let lines = [columns.joined(separator: ",")] + connections.map { values($0).map(field).joined(separator: ",") }
        return Data((lines.joined(separator: "\r\n") + "\r\n").utf8)
    }
}
