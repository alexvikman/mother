import Darwin
import Foundation

/// Tells which country an address is in or who owns it, from a file in the MaxMind DB format.
///
/// The file is a tree that is walked one bit of the address at a time. It stays on disk, so only the few pages that
/// are used take up memory. Nothing in it is trusted to be right: a damaged file gives no answers, not a crash.
public final class AddressBook: Sendable {
    private let file: Data
    private let nodes: Int
    /// Bytes per node: two numbers of 24, 28 or 32 bits.
    private let nodeSize: Int
    private let isForIPv6: Bool
    /// Where IPv4 addresses begin in a tree for IPv6.
    private let start: Int
    public let built: Date

    public static let countries = standard("server-country"), owners = standard("origin-asn")

    /// Beside the app's other resources, or where `scripts/update-addresses.sh` puts it.
    private static func standard(_ name: String) -> AddressBook? {
        let built = URL(filePath: FileManager.default.currentDirectoryPath).appending(path: "Data/\(name).mmdb")
        let places = [Bundle.main.resourceURL?.appending(path: "\(name).mmdb"), built].compactMap { $0 }
        return places.lazy.compactMap { try? Data(contentsOf: $0, options: .alwaysMapped) }.compactMap(AddressBook.init).first
    }

    public init?(_ data: Data) {
        // Indices start at 0, whatever the data was cut from.
        let file = data.startIndex == 0 ? data : Data(data)
        let marker = Data([0xab, 0xcd, 0xef]) + Data("MaxMind.com".utf8)
        guard let found = file.range(of: marker, options: .backwards, in: max(0, file.count - 128 * 1024)..<file.count) else { return nil }
        let metadata: [String: Reader.Value]? = file.withUnsafeBytes { raw in
            var reader = Reader(file: raw, base: found.upperBound)
            if case .map(let about)? = reader.value(at: found.upperBound) { return about }
            return nil
        }
        guard let about = metadata,
              case .number(2)? = about["binary_format_major_version"], case .number(let nodes)? = about["node_count"],
              case .number(let bits)? = about["record_size"], [24, 28, 32].contains(bits),
              case .number(let version)? = about["ip_version"],
              nodes > 0, nodes <= file.count / (bits / 4) else { return nil }
        let size = bits / 4
        self.file = file
        self.nodes = nodes
        nodeSize = size
        isForIPv6 = version == 6
        if case .number(let seconds)? = about["build_epoch"] { built = Date(timeIntervalSince1970: Double(seconds)) } else { built = .distantPast }

        let startNode: Int = file.withUnsafeBytes { raw in
            var node = 0
            if version == 6 {
                for _ in 0..<96 where node < nodes { node = Self.next(raw, node, 0, size) }
            }
            return node
        }
        start = startNode
    }

    /// Two letters, such as SE. Nil when it is not known, as for addresses on a local network.
    public func country(of address: String) -> String? {
        guard case .map(let country)? = record(of: address)?["country"], case .text(let code)? = country["iso_code"],
              code.count == 2, code.allSatisfy({ $0.isASCII && $0.isUppercase }) else { return nil }
        return code
    }

    /// Who runs the network that an address belongs to, such as Cloudflare, Inc. Nil when it is not known.
    public func owner(of address: String) -> String? {
        guard let record = record(of: address) else { return nil }
        if case .text(let name)? = record["autonomous_system_organization"], let name = Self.tidy(name) { return name }
        if case .number(let number)? = record["autonomous_system_number"], number > 0 { return "AS\(number)" }
        return nil
    }

    /// The name is chosen by its owner, so it is kept short and on one line. Some are written twice, as "Name - Name".
    static func tidy(_ name: String) -> String? {
        let safe = name.unicodeScalars.filter { ![.control, .format, .lineSeparator, .paragraphSeparator].contains($0.properties.generalCategory) }
        let parts = String(String.UnicodeScalarView(safe)).components(separatedBy: " - ").map { $0.trimmingCharacters(in: .whitespaces) }
        let text = parts.count == 2 && parts[0].lowercased() == parts[1].lowercased() ? parts[1] : parts.joined(separator: " - ")
        return text.isEmpty ? nil : String(text.prefix(80))
    }

    private func record(of address: String) -> [String: Reader.Value]? {
        guard !address.isEmpty else { return nil }
        var four = in_addr(), six = in6_addr()
        let isV6: Bool
        if !address.utf8.contains(58) {
            guard inet_pton(AF_INET, address, &four) == 1 else { return nil }
            isV6 = false
        } else if isForIPv6, inet_pton(AF_INET6, address, &six) == 1 {
            isV6 = true
        } else {
            return nil
        }
        return file.withUnsafeBytes { raw in
            var node = isV6 ? 0 : start
            if isV6 {
                withUnsafeBytes(of: &six) { addr in
                    for byte in addr {
                        var shift: UInt8 = 8
                        while shift > 0 && node < nodes {
                            shift -= 1
                            node = Self.next(raw, node, Int(byte >> shift) & 1, nodeSize)
                        }
                        if node >= nodes { break }
                    }
                }
            } else {
                withUnsafeBytes(of: &four) { addr in
                    for byte in addr {
                        var shift: UInt8 = 8
                        while shift > 0 && node < nodes {
                            shift -= 1
                            node = Self.next(raw, node, Int(byte >> shift) & 1, nodeSize)
                        }
                        if node >= nodes { break }
                    }
                }
            }
            guard node > nodes else { return nil }
            let data = nodes * nodeSize + 16
            var reader = Reader(file: raw, base: data)
            guard case .map(let record)? = reader.value(at: data + node - nodes - 16) else { return nil }
            return record
        }
    }

    private static func next(_ file: UnsafeRawBufferPointer, _ node: Int, _ bit: Int, _ size: Int) -> Int {
        let at = node * size
        guard at + size <= file.count else { return .max / 2 }
        switch size {
        case 6:
            let base = at + bit * 3
            return Int(file[base]) << 16 | Int(file[base + 1]) << 8 | Int(file[base + 2])
        case 7:
            let base = at + bit * 4
            // The middle byte has the highest four bits of both.
            let high = bit == 0 ? Int(file[at + 3]) >> 4 : Int(file[at + 3]) & 15
            return high << 24 | Int(file[base]) << 16 | Int(file[base + 1]) << 8 | Int(file[base + 2])
        default:
            let base = at + bit * 4
            return Int(file[base]) << 24 | Int(file[base + 1]) << 16 | Int(file[base + 2]) << 8 | Int(file[base + 3])
        }
    }

    /// Reads values that say themselves what they are and how long.
    private struct Reader {
        indirect enum Value { case text(String), number(Int), map([String: Value]), other }

        let file: UnsafeRawBufferPointer
        /// What pointers count from.
        let base: Int
        private(set) var at = 0
        /// Pointers could go in circles, and maps could claim to be endless.
        private var left = 2000

        init(file: UnsafeRawBufferPointer, base: Int) { self.file = file; self.base = base }

        mutating func value(at place: Int) -> Value? {
            at = place
            return read(depth: 0)
        }

        private mutating func take(_ count: Int) -> UnsafeRawBufferPointer? {
            guard count >= 0, at >= 0, at <= file.count, count <= file.count - at else { return nil }
            defer { at += count }
            return UnsafeRawBufferPointer(rebasing: file[at..<at + count])
        }

        private mutating func number(_ count: Int) -> Int? {
            guard count <= 7, count >= 0, at >= 0, count <= file.count - at else { return nil }
            var result = 0
            for i in at..<(at + count) { result = (result << 8) | Int(file[i]) }
            at += count
            return result
        }

        private mutating func read(depth: Int) -> Value? {
            left -= 1
            guard left > 0, depth < 16, let first = number(1) else { return nil }
            var kind = first >> 5
            if kind == 1 {
                let size = first >> 3 & 3
                guard let rest = number(size + 1) else { return nil }
                let offset = size == 3 ? rest : (first & 7) << (8 * (size + 1)) | rest
                let target = base + offset + [0, 2048, 526_336, 0][size]
                let back = at
                at = target
                defer { at = back }
                return read(depth: depth + 1)
            }
            if kind == 0 {
                guard let more = number(1) else { return nil }
                kind = more + 7
            }
            var size = first & 31
            if size >= 29 {
                let extra = size - 28
                guard let more = number(extra) else { return nil }
                size = more + [0, 29, 285, 65_821][extra]
            }
            switch kind {
            case 2: return take(size).map { .text(String(decoding: $0, as: UTF8.self)) }
            case 5, 6, 9: // Whole numbers
                if size > 7 { return take(size).map { _ in .other } }
                return number(size).map(Value.number)
            case 7:
                var map: [String: Value] = [:]
                for _ in 0..<size {
                    guard case .text(let key)? = read(depth: depth + 1), let value = read(depth: depth + 1) else { return nil }
                    map[key] = value
                }
                return .map(map)
            case 11:
                for _ in 0..<size where read(depth: depth + 1) == nil { return nil }
                return .other
            case 14: return .other // True or false, in the size
            default: return take(size).map { _ in .other }
            }
        }
    }
}
