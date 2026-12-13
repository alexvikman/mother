import Foundation
import os

/// Which programs may ask Mother about the traffic. A yes lasts until the program that asked has ended, and is never saved,
/// so that nobody can make use of a program that was let in long ago without the user being asked.
public final class Permits: Sendable {
    public enum Answer: Sendable { case waiting, yes, no }
    public struct Session: Sendable, Identifiable {
        public let asker: Asker, since: Double
        public internal(set) var answer: Answer, lastAsked: Double
        public var id: UInt64 { asker.session }
    }
    /// Others are told to come back later, so that nobody can fill the window with questions.
    static let mostWaiting = 3

    private let sessions = OSAllocatedUnfairLock(initialState: [Asker: Session]())
    private let isRunning: @Sendable (Asker) -> Bool

    public convenience init() { self.init { $0.isRunning } }
    init(isRunning: @escaping @Sendable (Asker) -> Bool) { self.isRunning = isRunning }

    private var now: Double { Date().timeIntervalSince1970 }

    /// Nil when too many are waiting already.
    func look(_ asker: Asker) -> Answer? {
        sessions.withLock { all in
            all = all.filter { isRunning($0.key) }
            if all[asker] != nil { all[asker]!.lastAsked = now; return all[asker]!.answer }
            guard all.values.count(where: { $0.answer == .waiting }) < Self.mostWaiting else { return nil }
            all[asker] = Session(asker: asker, since: now, answer: .waiting, lastAsked: now)
            return .waiting
        }
    }

    public func answer(_ asker: Asker, _ isAllowed: Bool) {
        sessions.withLock { if $0[asker] != nil { $0[asker]!.answer = isAllowed ? .yes : .no } }
    }

    /// Those that are still running and have had an answer, oldest first.
    public var answered: [Session] {
        sessions.withLock { all in
            all = all.filter { isRunning($0.key) }
            return all.values.filter { $0.answer != .waiting }.sorted { ($0.since, $0.id) < ($1.since, $1.id) }
        }
    }

    public func forgetAll() { sessions.withLock { $0.removeAll() } }
}
