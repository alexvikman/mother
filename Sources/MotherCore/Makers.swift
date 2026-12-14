import Foundation

/// Tells who made a network card by the beginning of its address, from `Resources/makers.txt`. The file stays on disk, so only the few
/// pages that are looked in take up memory.
public struct Makers: Sendable {
    private let file: Data

    /// The lines begin with a number in hexadecimal and a tab, and are in order.
    public init(_ file: Data) { self.file = file.startIndex == 0 ? file : Data(file) }

    /// `card` is such as 5c:e9:1e:00:11:22. Nil when nobody knows.
    public func name(of card: String) -> String? {
        let digits = Array(card.uppercased().utf8.filter { $0 != 0x3a })
        guard digits.count == 12, !Self.isMadeUp(card) else { return nil }
        // Some makers have only been given a part of what others share.
        return [9, 7, 6].lazy.compactMap { find(digits[0..<$0]) }.first
    }

    /// Phones and computers make up an address for each network, so that nobody can follow them. Routers do it too, for a second Wi-Fi.
    public static func isMadeUp(_ card: String) -> Bool { UInt8(card.prefix(2), radix: 16).map { $0 & 2 != 0 } ?? true }

    private func find(_ number: ArraySlice<UInt8>) -> String? {
        var low = 0, high = file.count
        while low < high {
            let middle = (low + high) / 2
            // The line that the middle is in.
            let start = file[low..<middle].lastIndex(of: 0x0a).map { $0 + 1 } ?? low
            let end = file[middle..<high].firstIndex(of: 0x0a) ?? high
            let line = file[start..<end]
            guard let tab = line.firstIndex(of: 0x09) else { return nil }
            let found = line[..<tab]
            if found.elementsEqual(number) { return Alert.tidy(String(decoding: line[(tab + 1)...], as: UTF8.self), 40) }
            if found.lexicographicallyPrecedes(number) { low = end + 1 } else { high = start }
        }
        return nil
    }
}
