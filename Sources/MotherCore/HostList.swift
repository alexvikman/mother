import Foundation

/// What a public list says about a name.
public enum Listed: String, Sendable {
    case tracker, phishing, malware
    public var isHarmful: Bool { self != .tracker }
    public var title: String { rawValue.capitalized }
    /// Goes on from "known for".
    public var what: String { self == .tracker ? "tracking" : rawValue }
}

/// A long list of names, kept as numbers made from them. 100,000 names take less than 1 MB and are never compared one by one.
public struct HostList: Sendable {
    private static let mark = Data("Mother hosts 1\0\0".utf8)
    public static let most = 3_000_000
    /// In order.
    private let data: Data
    public let count: Int
    /// What has been read so that it can be read again, without the names.
    public var file: Data { Self.mark + data }

    /// From a file made before. Nothing in it is trusted: a damaged one gives wrong answers at worst.
    public init?(file: Data) {
        guard file.count >= Self.mark.count, file.prefix(Self.mark.count) == Self.mark, (file.count - Self.mark.count) % 8 == 0, file.count / 8 <= Self.most + 2 else { return nil }
        data = file.dropFirst(Self.mark.count)
        count = data.count / 8
    }

    /// One name to a line, alone or after an address as in a hosts file. Lines that hold anything else are left out, and so are names in `except`.
    public init(text: Data, except: Set<String> = []) {
        var found: [UInt64] = []
        let skipped = Set(except.map { Self.number(Array($0.utf8)[...]) })
        text.withUnsafeBytes { (bytes: UnsafeRawBufferPointer) in
            var start = 0
            while start < bytes.count, found.count < Self.most {
                var end = start
                while end < bytes.count, bytes[end] != 10 { end += 1 }
                if let name = Self.name(bytes[start..<end]) {
                    let number = Self.number(name[...])
                    if !skipped.contains(number) { found.append(number) }
                }
                start = end + 1
            }
        }
        found.sort()
        var last: UInt64?
        found.removeAll { number in defer { last = number }; return number == last }
        count = found.count
        data = found.withUnsafeBytes { Data($0) }
    }

    /// The name on a line, in lower case.
    private static func name(_ line: Slice<UnsafeRawBufferPointer>) -> [UInt8]? {
        let words = line.prefix { $0 != 35 }.split { $0 == 32 || $0 == 9 || $0 == 13 }
        guard let word = words.count == 1 ? words[0] : words.count == 2 ? words[1] : nil, (4...253).contains(word.count) else { return nil }
        var hasDot = false, hasLetter = false
        let name = word.map { (65...90).contains($0) ? $0 + 32 : $0 }
        for c in name {
            switch c {
            case 97...122: hasLetter = true
            case 46: hasDot = true
            case 48...57, 45, 95: break
            default: return nil
            }
        }
        return hasDot && hasLetter && name.first != 46 && name.last != 46 ? name : nil
    }

    /// FNV-1a, mixed once more as names are alike at the end.
    static func number(_ name: some Sequence<UInt8>, seed: UInt64 = 0xcbf2_9ce4_8422_2325) -> UInt64 {
        var h = seed
        for c in name { h = (h ^ UInt64(c)) &* 0x100_0000_01b3 }
        h = (h ^ h >> 33) &* 0xff51_afd7_ed55_8ccd
        return h ^ h >> 33
    }

    /// FNV-1a over ASCII-lowercased bytes, avoiding allocations on lookup.
    private static func numberLowercased(_ name: some Sequence<UInt8>, seed: UInt64 = 0xcbf2_9ce4_8422_2325) -> UInt64 {
        var h = seed
        for c in name {
            let lower = (c >= 65 && c <= 90) ? c &+ 32 : c
            h = (h ^ UInt64(lower)) &* 0x100_0000_01b3
        }
        h = (h ^ h >> 33) &* 0xff51_afd7_ed55_8ccd
        return h ^ h >> 33
    }

    private func contains(_ number: UInt64) -> Bool {
        data.withUnsafeBytes { bytes in
            var low = 0, high = count
            while low < high {
                let middle = (low + high) / 2, value = bytes.loadUnaligned(fromByteOffset: middle * 8, as: UInt64.self)
                if value == number { return true }
                if value < number { low = middle + 1 } else { high = middle }
            }
            return false
        }
    }

    /// With `parents`, also when the name belongs to one that is listed.
    public func contains(_ host: String, parents: Bool) -> Bool {
        guard count > 0 else { return false }
        let utf8 = host.utf8
        if utf8.allSatisfy({ $0 < 128 }) {
            var rest = utf8[utf8.startIndex..<utf8.endIndex]
            while true {
                if contains(Self.numberLowercased(rest)) { return true }
                guard parents, let dot = rest.firstIndex(of: 46) else { return false }
                rest = utf8[utf8.index(after: dot)..<utf8.endIndex]
                // A list of names says nothing about all of .com.
                guard rest.contains(46) else { return false }
            }
        }
        let lower = host.lowercased()
        let lowerUTF8 = lower.utf8
        var rest = lowerUTF8[lowerUTF8.startIndex..<lowerUTF8.endIndex]
        while true {
            if contains(Self.number(rest)) { return true }
            guard parents, let dot = rest.firstIndex(of: 46) else { return false }
            rest = lowerUTF8[lowerUTF8.index(after: dot)..<lowerUTF8.endIndex]
            guard rest.contains(46) else { return false }
        }
    }
}
