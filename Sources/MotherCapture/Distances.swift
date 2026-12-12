import Foundation

/// How fast an answer from each country could possibly be, seen from here.
///
/// Databases tell where an address is registered. Large services use such addresses all over the world, and an answer
/// that comes sooner than light could make the trip gives them away. Where here is comes from the time zone, and
/// the distances from the cities in the system's list of time zones, so nothing is asked of anyone.
public enum Distances {
    /// Room for not knowing exactly where either end is, in km.
    private static let slack = 1500.0
    /// What light in a fibre covers there and back in a millisecond, in km.
    private static let perMillisecond = 100.0

    /// Milliseconds, by country. Countries nearby are left out, as nothing can be said about them.
    public static func leastLatency(from zone: String = TimeZone.current.identifier,
                                    table: String? = try? String(contentsOfFile: "/usr/share/zoneinfo/zone.tab", encoding: .utf8)) -> [String: Double] {
        var cities: [(country: String, latitude: Double, longitude: Double)] = []
        var here: (latitude: Double, longitude: Double)?
        for line in (table ?? "").split(separator: "\n") where !line.hasPrefix("#") {
            let parts = line.split(separator: "\t")
            guard parts.count >= 3, let place = coordinates(parts[1]) else { continue }
            cities.append((String(parts[0]), place.latitude, place.longitude))
            if parts[2] == zone { here = place }
        }
        guard let here else { return [:] }
        var nearest: [String: Double] = [:]
        for city in cities {
            nearest[city.country] = min(nearest[city.country] ?? .infinity, distance(here, (city.latitude, city.longitude)))
        }
        return nearest.compactMapValues { $0 > slack ? ($0 - slack) / perMillisecond : nil }
    }

    /// Such as +5920+01803 or +404251-0740023: degrees, minutes and sometimes seconds.
    private static func coordinates(_ text: Substring) -> (latitude: Double, longitude: Double)? {
        guard let split = text.dropFirst().firstIndex(where: { $0 == "+" || $0 == "-" }) else { return nil }
        func degrees(_ part: Substring, _ digits: Int) -> Double? {
            let number = part.dropFirst()
            guard number.count == digits + 2 || number.count == digits + 4, let whole = Double(number.prefix(digits)),
                  let minutes = Double(number.dropFirst(digits).prefix(2)) else { return nil }
            return (part.first == "-" ? -1 : 1) * (whole + minutes / 60)
        }
        guard let latitude = degrees(text[..<split], 2), let longitude = degrees(text[split...], 3) else { return nil }
        return (latitude, longitude)
    }

    private static func distance(_ a: (latitude: Double, longitude: Double), _ b: (latitude: Double, longitude: Double)) -> Double {
        let r = Double.pi / 180
        let h = pow(sin((b.latitude - a.latitude) * r / 2), 2)
            + cos(a.latitude * r) * cos(b.latitude * r) * pow(sin((b.longitude - a.longitude) * r / 2), 2)
        return 2 * 6371 * asin(min(sqrt(h), 1))
    }
}
