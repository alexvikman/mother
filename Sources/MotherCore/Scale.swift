import Foundation

/// The marks on the side of a graph.
public enum Scale {
    /// Round numbers from just above 0 up to `peak`, so far apart that each has its share of the height, at least. Whole numbers only, as half a
    /// connection or half a byte means nothing.
    public static func marks(to peak: Double, share: Double) -> [Double] {
        guard peak >= 1, peak.isFinite, share > 0 else { return [] }
        let least = max(peak * share, 1), power = pow(10, floor(log10(least)))
        let step = [1, 2, 5, 10].map { $0 * power }.first { $0 >= least * 0.999_999 } ?? least
        return step > peak ? [] : (1...Int(peak / step)).map { Double($0) * step }
    }
}
