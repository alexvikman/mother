import AppKit
import MotherCore
import SwiftUI

/// What is being filled in for a rule, and what it would have done so far.
@MainActor
final class RuleEditorModel: ObservableObject {
    struct Line: Identifiable, Equatable {
        let id = UUID()
        var field: ConnectionFilter.Field, sign: Sign, value: String
    }
    struct Group: Identifiable, Equatable { let id = UUID(); var lines: [Line] }
    enum Sign: String, CaseIterable { case equals = "is", differs = "is not", among = "is in", notAmong = "is not in", over = "is more than", under = "is less than" }

    @Published var name = ""
    @Published var groups: [Group] = [Group(lines: [Line(field: .process, sign: .equals, value: "")])] { didSet { if groups != oldValue { changed() } } }
    /// Written by hand, which can do more than the form.
    @Published var isWritten = false
    @Published var text = "" { didSet { if text != oldValue, isWritten { changed() } } }
    @Published var action = Watched.Action.tell { didSet { if action != oldValue { changed() } } }
    @Published var event = Watched.Event.contact { didSet { if event != oldValue { changed() } } }
    @Published var period = Watched.Period.day { didSet { if period != oldValue { changed() } } }
    @Published var amount = "1" { didSet { if amount != oldValue { changed() } } }
    @Published var unit = 1_000_000_000.0 { didSet { if unit != oldValue { changed() } } }
    @Published private(set) var trial: RuleTrial?
    @Published private(set) var isTrying = false
    @Published var problem: String?

    private let old: Watched?
    private let attempt: (Watched) async -> RuleTrial?
    /// What has been seen in a field, for suggestions. Read once for each.
    private let known: (ConnectionFilter.Field) -> [String]
    private var seen: [ConnectionFilter.Field: [String]] = [:]
    /// The line that is being written.
    @Published var edited: Line.ID?
    private var trying: Task<Void, Never>?

    var isNew: Bool { old == nil }

    init(_ item: Watched?, known: @escaping (ConnectionFilter.Field) -> [String] = { _ in [] }, attempt: @escaping (Watched) async -> RuleTrial?) {
        old = item
        self.known = known
        self.attempt = attempt
        if let item { fill(in: item) }
    }

    static let starts: [(title: String, item: Watched)] = [
        ("Something goes to a certain country", Watched(name: "China and Russia", filter: "country in (cn, ru)")),
        ("Something goes outside Europe and the US", Watched(name: "Outside Europe and the US", filter: "to:internet country not in (eu, gb, no, ch, is, us, unknown)")),
        ("An app sends a lot", Watched(name: "Large uploads", filter: "to:internet app:dropbox", event: .sent, limit: 5_000_000_000)),
        ("Something is sent at night", Watched(name: "Uploads at night", filter: "to:internet hour:0-6", event: .sent, limit: 500_000_000)),
        ("Something is not encrypted", Watched(name: "Not encrypted", filter: "to:internet encrypted:no")),
        ("Someone connects to this Mac", Watched(name: "Visitors", filter: "to:internet direction:in")),
        ("Trackers and advertising", Watched(name: "Trackers and advertising", filter: "list:tracker or kind in (advertising, analytics)", action: .block)),
    ]

    func fill(in item: Watched) {
        name = item.name == item.filter ? "" : item.name
        action = item.action; event = item.event; period = item.period
        if item.event == .connections { amount = "\(Int(item.limit))" } else if item.event.isAmount {
            unit = item.limit >= 1e9 ? 1e9 : 1e6
            amount = (item.limit / unit).formatted(.number.grouping(.never).precision(.fractionLength(0...3)).locale(Locale(identifier: "en")))
        }
        text = item.filter
        isWritten = !read()
        changed()
    }

    /// Takes what is written into the form. False when it is put together in a way that the form cannot show.
    private func read() -> Bool {
        guard let all = ConnectionFilter(text).groups else { return false }
        let new = all.map { group in
            Group(lines: group.map { clause in
                let value = clause.values.first ?? ""
                if clause.field.isNumber, clause.values.count == 1, !clause.isNot, let sign = value.first, sign == ">" || sign == "<", !value.dropFirst().hasPrefix("=") {
                    return Line(field: clause.field, sign: sign == ">" ? .over : .under, value: String(value.dropFirst()))
                }
                // The form has commas between the values of a list.
                return clause.values.count > 1 ? Line(field: clause.field, sign: clause.isNot ? .notAmong : .among, value: clause.values.joined(separator: ", "))
                    : Line(field: clause.field, sign: clause.isNot ? .differs : .equals, value: value)
            })
        }
        guard !all.contains(where: { $0.contains { $0.values.count > 1 && $0.values.contains { $0.contains(",") } } }) else { return false }
        groups = new.isEmpty ? [Group(lines: [Line(field: .process, sign: .equals, value: "")])] : new
        return true
    }

    private var written: String {
        ConnectionFilter.text(groups.map { group in
            group.lines.map { line in
                let value = line.value.trimmingCharacters(in: .whitespaces)
                var clause = ConnectionFilter.Clause(line.field, isNot: line.sign == .differs || line.sign == .notAmong)
                guard !value.isEmpty else { return clause }
                switch line.sign {
                case .equals, .differs: clause.values = [value]
                case .among, .notAmong: clause.values = value.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
                case .over: clause.values = [">" + value]
                case .under: clause.values = ["<" + value]
                }
                if line.field.isNumber { clause.values = clause.values.map { $0.replacingOccurrences(of: " ", with: "") } }
                return clause
            }
        })
    }
    var filter: String { (isWritten ? text : written).trimmingCharacters(in: .whitespacesAndNewlines) }

    /// What has been filled in, or why it is not enough yet.
    var item: Result<Watched, Mistake> {
        let filter = filter, parsed = ConnectionFilter(filter)
        if let issue = parsed.issue { return .failure(Mistake(text: "\(issue).")) }
        if parsed.isEmpty { return .failure(Mistake(text: "Fill in at least one condition.")) }
        if let field = parsed.unknownField { return .failure(Mistake(text: "There is no field called \(field).")) }
        var limit = 0.0
        if action == .tell, event != .contact {
            guard let number = Double(amount.replacingOccurrences(of: ",", with: ".").trimmingCharacters(in: .whitespaces)), number > 0, number < 1e9 else { return .failure(Mistake(text: "Fill in how much.")) }
            limit = event == .connections ? number.rounded(.up) : number * unit
        }
        return .success(Watched(id: old?.id ?? id, name: name.trimmingCharacters(in: .whitespaces), filter: filter, event: event, limit: limit, period: period, action: action, isOn: old?.isOn ?? true))
    }
    struct Mistake: Error { let text: String }
    private let id = UUID()

    func write(_ byHand: Bool) {
        guard byHand != isWritten else { return }
        problem = nil
        if byHand { text = written; isWritten = true } else if read() { isWritten = false } else { problem = "This is put together in a way that the form cannot show." }
    }

    private func values(_ field: ConnectionFilter.Field) -> [String] {
        if let values = seen[field] { return values }
        let values = known(field)
        seen[field] = values
        return values
    }

    private static func title(_ value: String, _ detail: String) -> String { detail.isEmpty ? value : "\(value), \(detail)" }

    /// Ways to go on with what is written by hand.
    var suggestions: [(title: String, whole: String)] {
        text.count > 1000 ? [] : ConnectionFilter.suggestions(for: text, most: 5, known: values).map { (Self.title($0.title, $0.detail), $0.text) }
    }

    /// The same for one line of the form, where only the last of several values is being written.
    func suggestions(for line: Line) -> [(title: String, whole: String)] {
        guard !line.field.isMeasure, line.field != .any else { return [] }
        let isList = line.sign == .among || line.sign == .notAmong
        let start = isList ? line.value.lastIndex(of: ",").map { line.value.index(after: $0) } ?? line.value.startIndex : line.value.startIndex
        let word = line.value[start...].trimmingCharacters(in: .whitespaces)
        guard !word.isEmpty else { return [] }
        let before = start == line.value.startIndex ? "" : line.value[..<start] + " "
        // The form has commas between the values of a list.
        return ConnectionFilter.values(of: line.field, like: word, most: 4, known: values).filter { !isList || !$0.value.contains(",") }.map { (Self.title($0.value, $0.detail), before + $0.value) }
    }

    /// Waits until nothing has been typed for a moment.
    private func changed() {
        problem = nil
        trying?.cancel()
        guard case .success(let item) = item else { trial = nil; isTrying = false; return }
        isTrying = true
        trying = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(350))
            guard !Task.isCancelled, let self else { return }
            let trial = await self.attempt(item)
            guard !Task.isCancelled else { return }
            self.trial = trial
            self.isTrying = false
        }
    }
    func stop() { trying?.cancel() }
}

private extension ConnectionFilter.Field {
    var isNumber: Bool { [.port, .localPort, .remotePort, .pid, .sent, .received, .used, .lasted].contains(self) }
    /// Always compared with something.
    var isMeasure: Bool { [.sent, .received, .used, .lasted].contains(self) }
    static let offered: [Self] = [.process, .host, .country, .kind, .service, .owner, .list, .to, .encrypted, .doh, .mismatch, .ja4, .opener, .proto, .port, .day, .hour, .sent, .received, .lasted, .path, .any]

    var signs: [RuleEditorModel.Sign] {
        isMeasure ? [.over, .under] : isNumber ? [.equals, .differs, .among, .notAmong, .over, .under] : [.to, .encrypted, .doh, .mismatch, .opener].contains(self) ? [.equals] : self == .hour || self == .any ? [.equals, .differs] : [.equals, .differs, .among, .notAmong]
    }
    /// What there is to choose from, with what it is called.
    var choices: [(value: String, title: String)]? {
        switch self {
        case .kind: Kind.allCases.map { ($0.rawValue, $0.title) }.sorted { $0.title < $1.title }
        case .list: [("tracker", "Trackers"), ("harmful", "Harmful sites"), ("phishing", "Phishing"), ("malware", "Malware")]
        case .to: [("internet", "The internet"), ("local", "The local network")]
        case .encrypted, .doh, .mismatch: [("yes", "Yes"), ("no", "No")]
        case .opener: [("in", "The other side"), ("out", "This Mac")]
        default: nil
        }
    }
    var example: String {
        switch self {
        case .process: "Dropbox"
        case .host: "example.com or 10.0.0.0/8"
        case .country: "Sweden, se or eu"
        case .service: "Datadog"
        case .owner: "Amazon"
        case .proto: "HTTPS"
        case .port: "443"
        case .day: "sat, or mon-fri"
        case .hour: "22-6"
        case .sent, .received, .used: "10 MB"
        case .lasted: "8h"
        case .path: "/tmp"
        case .ja4: "t13d1516h2_..."
        default: ""
        }
    }
}

struct RuleEditor: View {
    @ObservedObject var model: RuleEditorModel
    let close: () -> Void
    /// Why it could not be saved, or nil.
    let save: (Watched) -> String?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    HStack {
                        Text(model.isNew ? "New Rule" : "Change Rule").font(.title2.bold())
                        Spacer()
                        if model.isNew {
                            Menu("Start From") { ForEach(RuleEditorModel.starts, id: \.title) { start in Button(start.title) { model.fill(in: start.item) } } }.fixedSize()
                        }
                    }
                    TextField("Name", text: $model.name, prompt: Text("Name, if you like"))
                    conditions
                    then
                    outcome
                }.padding(20)
            }
            Divider()
            HStack {
                if let problem = model.problem { Text(problem).foregroundStyle(.orange).lineLimit(2) }
                Spacer()
                Button("Cancel", action: close).keyboardShortcut(.cancelAction)
                Button("Save") {
                    switch model.item {
                    case .success(let item): if let problem = save(item) { model.problem = problem } else { close() }
                    case .failure(let mistake): model.problem = mistake.text
                    }
                }.keyboardShortcut(.defaultAction)
            }.padding(.horizontal, 20).padding(.vertical, 12)
        }
        .textFieldStyle(.roundedBorder)
        .frame(minWidth: 680, minHeight: 560)
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private var conditions: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("When a connection").font(.headline)
                Spacer()
                Picker("", selection: Binding { model.isWritten } set: { model.write($0) }) { Text("Form").tag(false); Text("Text").tag(true) }.pickerStyle(.segmented).labelsHidden().fixedSize()
            }
            if model.isWritten {
                TextField("Filter", text: $model.text, prompt: Text("app:dropbox (country not in (eu, us) or encrypted:no)"), axis: .vertical).font(.body.monospaced()).lineLimit(2...6)
                suggested(model.suggestions) { model.text = $0 }
                Text("Conditions beside each other all have to be met. Use or, not and parentheses, and in (a, b) for lists.").font(.callout).foregroundStyle(.secondary)
            } else {
                ForEach(Array(model.groups.enumerated()), id: \.element.id) { g, group in
                    if g > 0 { Text("or").font(.callout.bold()).foregroundStyle(.secondary).padding(.leading, 12) }
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(Array(group.lines.enumerated()), id: \.element.id) { l, line in row(g, l, line) }
                        Button("And…") { model.groups[g].lines.append(.init(field: .country, sign: .equals, value: "")) }.controlSize(.small).padding(.leading, 40)
                    }.padding(12).background(RoundedRectangle(cornerRadius: 8).fill(.quaternary.opacity(0.4)))
                }
                Button("Or…") { model.groups.append(.init(lines: [.init(field: .process, sign: .equals, value: "")])) }.controlSize(.small)
            }
            if case .success(let item) = model.item { Text("Means: \(ConnectionFilter(item.filter).words).").font(.callout).foregroundStyle(.secondary).textSelection(.enabled).fixedSize(horizontal: false, vertical: true) }
        }
    }

    private func row(_ g: Int, _ l: Int, _ line: RuleEditorModel.Line) -> some View {
        // The line may have been taken away while its field was still being left.
        func set(_ change: (inout RuleEditorModel.Line) -> Void) {
            guard model.groups.indices.contains(g), model.groups[g].lines.indices.contains(l), model.groups[g].lines[l].id == line.id else { return }
            change(&model.groups[g].lines[l])
        }
        let value = Binding { line.value } set: { new in set { $0.value = new }; model.edited = line.id }
        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) { parts(g, l, line, value, set) }
            if model.edited == line.id { suggested(model.suggestions(for: line)) { new in set { $0.value = new } }.padding(.leading, 366) }
        }
    }

    /// Ways to go on with what is being written. Nothing when there are none.
    @ViewBuilder private func suggested(_ all: [(title: String, whole: String)], _ choose: @escaping (String) -> Void) -> some View {
        if !all.isEmpty {
            HStack(spacing: 6) {
                ForEach(all, id: \.whole) { item in Button(item.title) { choose(item.whole) }.controlSize(.small).lineLimit(1) }
            }
        }
    }

    @ViewBuilder private func parts(_ g: Int, _ l: Int, _ line: RuleEditorModel.Line, _ value: Binding<String>, _ set: @escaping ((inout RuleEditorModel.Line) -> Void) -> Void) -> some View {

            Text(l == 0 ? "" : "and").foregroundStyle(.secondary).frame(width: 32, alignment: .trailing)
            Picker("", selection: Binding { line.field } set: { new in
                set { $0.field = new; $0.value = new.choices?.first?.value ?? ""; if !new.signs.contains($0.sign) { $0.sign = new.signs[0] } }
            }) { ForEach(ConnectionFilter.Field.offered.contains(line.field) ? ConnectionFilter.Field.offered : [line.field] + ConnectionFilter.Field.offered, id: \.self) { Text($0.title).tag($0) } }.labelsHidden().frame(width: 190)
            Picker("", selection: Binding { line.sign } set: { new in set { $0.sign = new } }) {
                ForEach(line.field.signs.contains(line.sign) ? line.field.signs : [line.sign] + line.field.signs, id: \.self) { Text($0.rawValue).tag($0) }
            }.labelsHidden().frame(width: 120)
            if let choices = line.field.choices, line.sign == .equals || line.sign == .differs {
                Picker("", selection: value) {
                    if !choices.contains(where: { $0.value == line.value }) { Text(line.value.isEmpty ? "Choose" : line.value).tag(line.value) }
                    ForEach(choices, id: \.value) { Text($0.title).tag($0.value) }
                }.labelsHidden()
            } else {
                let isList = line.sign == .among || line.sign == .notAmong
                TextField("", text: value, prompt: Text(isList ? line.field == .country ? "cn, ru, kp" : "One, another, a third" : line.field.example)).labelsHidden()
            }
            Button { remove(g, l, line) } label: { Image(systemName: "minus.circle") }.buttonStyle(.borderless).disabled(model.groups.count == 1 && model.groups[0].lines.count == 1).accessibilityLabel("Remove the condition")
    }

    private func remove(_ g: Int, _ l: Int, _ line: RuleEditorModel.Line) {
        guard model.groups.indices.contains(g) else { return }
        model.groups[g].lines.removeAll { $0.id == line.id }
        if model.groups[g].lines.isEmpty { model.groups.remove(at: g) }
    }

    private var then: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Then").font(.headline)
            HStack(spacing: 8) {
                Picker("", selection: $model.action) { Text("Tell me").tag(Watched.Action.tell); Text("Block it").tag(Watched.Action.block) }.labelsHidden().fixedSize()
                if model.action == .tell {
                    Picker("", selection: $model.event) {
                        Text("as soon as it happens").tag(Watched.Event.contact)
                        Text("when more is sent than").tag(Watched.Event.sent)
                        Text("when more is received than").tag(Watched.Event.received)
                        Text("when more is used than").tag(Watched.Event.used)
                        Text("when there are more connections than").tag(Watched.Event.connections)
                    }.labelsHidden().fixedSize()
                    if model.event != .contact {
                        TextField("", text: $model.amount).labelsHidden().frame(width: 70)
                        if model.event.isAmount { Picker("", selection: $model.unit) { Text("MB").tag(1e6); Text("GB").tag(1e9) }.labelsHidden().fixedSize() }
                        Picker("", selection: $model.period) { Text("in a day").tag(Watched.Period.day); Text("within an hour").tag(Watched.Period.hour) }.labelsHidden().fixedSize()
                    }
                }
            }
            Text(model.action == .block ? "Mother cannot block real traffic yet. Until then it only shows what the rule would have stopped."
                : model.event == .contact ? "Mother tells you once a day for each app." : "Everything that meets the conditions is counted together. Mother tells you once a day.").font(.callout).foregroundStyle(model.action == .block ? .orange : .secondary)
        }
    }

    private var outcome: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack { Text("So far").font(.headline); if model.isTrying { ProgressView().controlSize(.small) } }
            if let trial = model.trial {
                Text((trial.total > 0 ? "Since \(Monitor.clock(trial.since)): " : "") + trial.summary).fixedSize(horizontal: false, vertical: true)
                if let note = trial.note { Text(note).font(.callout).foregroundStyle(.secondary) }
                if !trial.apps.isEmpty {
                    Grid(alignment: .leading, horizontalSpacing: 18, verticalSpacing: 4) {
                        GridRow { Text("App"); Text("Connections"); Text("Sent"); Text("Mostly with") }.font(.callout).foregroundStyle(.secondary)
                        ForEach(trial.apps.prefix(8), id: \.name) { app in
                            GridRow {
                                Text(app.name).lineLimit(1)
                                Text("\(app.matched) of \(app.total)").monospacedDigit()
                                Text(Format.bytes(app.used.up)).monospacedDigit()
                                Text(app.places.sorted { ($1.value, $0.key) < ($0.value, $1.key) }.prefix(2).map(\.key).joined(separator: ", ")).lineLimit(1).foregroundStyle(.secondary)
                            }
                        }
                    }
                    if trial.apps.count > 8 { Text("and \(trial.apps.count - 8) more apps").font(.callout).foregroundStyle(.secondary) }
                }
            } else if !model.isTrying, case .failure(let mistake) = model.item { Text(mistake.text).foregroundStyle(.secondary) } else { Text("Trying it on what is saved…").foregroundStyle(.secondary) }
        }
    }
}

/// Shows the form on top of Mother's window.
@MainActor
final class RuleSheet {
    private let model: RuleEditorModel, sheet: NSWindow

    init(_ item: Watched?, _ monitor: Monitor, over window: NSWindow) {
        model = RuleEditorModel(item, known: { [weak monitor] in monitor?.tracker.known($0) ?? [] }) { [weak monitor] in await monitor?.trial(of: $0) }
        sheet = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 760, height: min(680, window.frame.height - 60)), styleMask: [.titled, .resizable], backing: .buffered, defer: true)
        sheet.appearance = NSAppearance(named: .darkAqua)
        sheet.isReleasedWhenClosed = false
        let view = NSHostingView(rootView: RuleEditor(model: model) { [weak window, weak sheet, model] in
            model.stop()
            if let sheet { window?.endSheet(sheet) }
        } save: { [weak monitor] item in monitor?.save(item) })
        view.sizingOptions = []
        sheet.contentView = view
    }

    func show(over window: NSWindow, onClose: @escaping () -> Void = {}) {
        window.beginSheet(sheet) { _ in onClose() }
    }

    /// Without showing it.
    func picture(after seconds: Double) -> NSBitmapImageRep {
        let view = sheet.contentView!
        view.layoutSubtreeIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(seconds))
        let picture = view.bitmapImageRepForCachingDisplay(in: view.bounds)!
        view.cacheDisplay(in: view.bounds, to: picture)
        return picture
    }
    var contents: RuleEditorModel { model }
}
