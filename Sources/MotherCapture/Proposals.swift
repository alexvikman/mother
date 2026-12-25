import Foundation
import MotherCore
import os

/// A rule that an assistant has suggested. It does nothing until the user has said yes to it in Mother's window.
public struct Proposal: Sendable, Hashable {
    public let asker: Asker
    private let filter: String, event: Watched.Event, limit: Double, period: Watched.Period, action: Watched.Action
    /// For the list of rules.
    private let name: String

    /// What the user is asked about is made from what this does and never from words of the assistant, who may have been talked into something.
    public var item: Watched { Watched(name: name, filter: filter, event: event, limit: limit, period: period, action: action) }

    init(_ arguments: [String: Any], from asker: Asker) throws {
        let item = try Self.read(arguments)
        self.asker = asker
        (filter, event, limit, period, action, name) = (item.filter, item.event, item.limit, item.period, item.action, item.name)
    }

    static let longestFilter = 300

    /// The rule that is described, or why it cannot be one.
    static func read(_ arguments: [String: Any]) throws -> Watched {
        try Inquiry.validateArguments(arguments, for: Inquiry.proposal)
        func text(_ name: String, most: Int) throws -> String? {
            guard let text = (arguments[name] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !text.isEmpty else { return nil }
            guard Alert.tidy(text, most) == text else { throw Inquiry.Mistake(description: "\(name) can be at most \(most) characters, all of them visible") }
            // They would end the quotation in the question to the user, and the rest would look like Mother's own words.
            guard !text.contains(where: { "“”„‟«»".contains($0) }) else { throw Inquiry.Mistake(description: "\(name) can only have straight quotes") }
            return text
        }
        func choice<Choice: RawRepresentable & CaseIterable>(_ name: String, _ usual: Choice) throws -> Choice where Choice.RawValue == String {
            guard let word = arguments[name] as? String, !word.isEmpty else { return usual }
            guard let choice = Choice(rawValue: word) else { throw Inquiry.Mistake(description: "\(name) has to be one of \(Choice.allCases.map(\.rawValue).joined(separator: ", "))") }
            return choice
        }
        let app = try text("app", most: 80), site = try text("site", most: 120), own = try text("filter", most: longestFilter)
        guard (app ?? site ?? own) != nil else { throw Inquiry.Mistake(description: "Give an app, a site, both or a filter") }
        guard own == nil || app == nil && site == nil else { throw Inquiry.Mistake(description: "Give either a filter or an app and a site, not both") }
        for name in [app, site].compactMap({ $0 }) where name.contains(where: { "\"\\".contains($0) }) { throw Inquiry.Mistake(description: "A name cannot have quotes or backslashes in it") }
        let filter = own ?? [app.map { "process:\(Alert.quoted($0))" }, site.map { "host:\(Alert.quoted($0))" }].compactMap { $0 }.joined(separator: " ")
        let parsed = ConnectionFilter(filter)
        if let issue = parsed.issue { throw Inquiry.Mistake(description: issue) }
        if let field = parsed.unknownField { throw Inquiry.Mistake(description: "There is no field called \(field)") }
        // Nobody can see at a glance what one of them does.
        guard !parsed.isEmpty, !parsed.hasExpressions else { throw Inquiry.Mistake(description: parsed.isEmpty ? "The filter is empty" : "Regular expressions cannot be used in a rule that is suggested") }

        let event = try choice("event", Watched.Event.contact), action = try choice("action", Watched.Action.tell), period = try choice("per", Watched.Period.day)
        let megabytes = try Inquiry.doubleArgument(arguments, "megabytes"), times = try Inquiry.doubleArgument(arguments, "times")
        guard action == .tell || event == .contact else { throw Inquiry.Mistake(description: "A rule that blocks goes with event contact only") }
        guard megabytes == nil || event.isAmount else { throw Inquiry.Mistake(description: "megabytes goes with sent, received or used") }
        guard times == nil || event == .connections else { throw Inquiry.Mistake(description: "times goes with connections") }
        if event.isAmount { guard let megabytes, (1...100_000_000).contains(megabytes) else { throw Inquiry.Mistake(description: "Give megabytes, from 1 and up: how much in a day or an hour") } }
        if event == .connections { guard let times, (1...10_000_000).contains(times) else { throw Inquiry.Mistake(description: "Give times, from 1 and up: how many connections in a day or an hour") } }
        return Watched(name: own ?? [app, site].compactMap { $0 }.joined(separator: " to "), filter: filter, event: event,
                       limit: event.isAmount ? megabytes!.rounded() * 1_000_000 : times?.rounded() ?? 0, period: period, action: action)
    }
}

/// What assistants have suggested, and what the user has said about it. Nothing is kept after the one who asked has ended.
public final class Proposals: Sendable {
    public enum Answer: Sendable { case added, declined, full }
    enum Reply { case waiting, answered(Answer), isThere, later, stop }
    /// The user is asked about one at a time, and is left alone by someone who has been turned down this many times.
    static let mostDeclined = 3

    private struct State { var answers: [Proposal: Answer?] = [:], declined: [Asker: Int] = [:] }
    private let state = OSAllocatedUnfairLock(initialState: State())
    private let isRunning: @Sendable (Asker) -> Bool

    public convenience init() { self.init { $0.isRunning } }
    init(isRunning: @escaping @Sendable (Asker) -> Bool) { self.isRunning = isRunning }

    func look(_ proposal: Proposal, among items: [Watched]) -> Reply {
        state.withLock { state in
            state.answers = state.answers.filter { isRunning($0.key.asker) }
            state.declined = state.declined.filter { isRunning($0.key) }
            if let known = state.answers[proposal] {
                guard let answer = known else { return .waiting }
                // Told once. It can be suggested again if the user takes it away, but not if they said no.
                if answer != .declined { state.answers[proposal] = nil }
                return .answered(answer)
            }
            if items.contains(where: proposal.item.isSame) { return .isThere }
            if state.declined[proposal.asker, default: 0] >= Self.mostDeclined { return .stop }
            guard !state.answers.values.contains(where: { $0 == nil }) else { return .later }
            state.answers[proposal] = .some(nil)
            return .waiting
        }
    }

    /// Whether the user still has to answer. The question may have been answered while it was on its way to the window.
    public func isWaiting(_ proposal: Proposal) -> Bool { state.withLock { $0.answers[proposal].map { $0 == nil } ?? false } }

    public func answer(_ proposal: Proposal, _ answer: Answer) {
        state.withLock { state in
            guard let known = state.answers[proposal], known == nil else { return }
            state.answers[proposal] = answer
            if answer == .declined { state.declined[proposal.asker, default: 0] += 1 }
        }
    }
}
