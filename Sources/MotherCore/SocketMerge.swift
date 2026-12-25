/// Puts together what Mother can see by itself with what the helper sees, which is every socket on the Mac.
///
/// The same socket often comes from both. The kernel remembers exactly when each was made, which tells that it is the same one. What Mother
/// sees by itself is used when there is a choice, as it has come a shorter way.
public struct SocketMerge: Sendable {
    public typealias News = (readings: [SocketReading], removed: [UInt64])
    private struct Key: Hashable { let started: UInt64, transport: Transport }

    /// Active sockets Mother sees by itself (by creation tick and transport), and the other way around.
    private var own: [Key: Set<UInt64>] = [:], made: [UInt64: Key] = [:]
    /// Recently ended sockets still holding their key during `patience`.
    private var cooling: [Key: Int] = [:]
    /// Those that the helper was first with keep the number they got then.
    private var numbers: [UInt64: UInt64] = [:]
    /// From the helper and nobody else.
    private var system: [Key: UInt64] = [:], others: [UInt64: Key] = [:], unkeyed: Set<UInt64> = []
    /// Those that have ended lately, as the helper may not have said so yet.
    private var ended: [(key: Key, time: Double)] = []
    static let patience = 10.0

    public init() {}

    public mutating func take(_ mine: News, _ theirs: News, time: Double) -> News {
        var readings: [SocketReading] = [], removed: [UInt64] = []
        readings.reserveCapacity(mine.readings.count + theirs.readings.count)
        for var r in mine.readings {
            if made[r.id] == nil, r.started > 0 {
                let key = Key(started: r.started, transport: r.transport)
                made[r.id] = key
                own[key, default: []].insert(r.id)
                if let number = system.removeValue(forKey: key) { others[number] = nil; numbers[r.id] = number }
            }
            r.id = numbers[r.id] ?? r.id
            readings.append(r)
        }
        for id in mine.removed {
            removed.append(numbers.removeValue(forKey: id) ?? id)
            if let key = made.removeValue(forKey: id) {
                own[key]?.remove(id)
                if own[key]?.isEmpty == true { own[key] = nil }
                cooling[key, default: 0] += 1
                ended.append((key, time))
            }
        }
        for var r in theirs.readings {
            if r.started > 0 {
                let key = Key(started: r.started, transport: r.transport)
                guard own[key] == nil, cooling[key] == nil else { continue }
                if others[r.id] == nil { others[r.id] = key; system[key] = r.id }
            } else {
                unkeyed.insert(r.id)
            }
            r.isSystem = true
            readings.append(r)
        }
        for id in theirs.removed {
            if let key = others.removeValue(forKey: id) {
                if system[key] == id { system[key] = nil }
                removed.append(id)
            } else if unkeyed.remove(id) != nil {
                removed.append(id)
            }
        }
        while let first = ended.first, time - first.time > Self.patience {
            if let remaining = cooling[first.key], remaining > 1 {
                cooling[first.key] = remaining - 1
            } else {
                cooling[first.key] = nil
            }
            ended.removeFirst()
        }
        return (readings, removed)
    }
}
