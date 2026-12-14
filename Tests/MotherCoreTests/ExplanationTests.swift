import Foundation
import Testing
@testable import MotherCapture
@testable import MotherCore

@Suite struct ExplanationTests {
    private func facts(_ path: String, _ signature: Signature) -> ProgramFacts { ProgramFacts(path: path, signature: signature) }
    private func connection(_ app: String, host: String? = "example.com", ip: String = "9.9.9.9", proto: AppProtocol = .https, kind: Kind? = nil, listed: Listed? = nil, opener: Opener? = nil) -> Connection {
        let flow = Flow(listed: listed, service: kind.map { Service(name: "Someone", kind: $0) }, id: 1, app: app, process: app, pid: 7, transport: .tcp, proto: proto, host: host, ip: ip, port: 443, localPort: 50_000,
                        country: "US", owner: "", path: "/x/\(app)", security: nil, opener: opener)
        return Connection(restored: flow, stats: FlowStats(), status: .live, openedOn: 0, endedOn: 0, now: 0, clock: 0)
    }
    private func explain(_ c: Connection, _ f: ProgramFacts, _ signs: [Sign] = []) -> Explanation { .of(c, facts: f, signs: signs, hasNames: true) }
    private let maker = Signature.developer("Nice Inc (ABCDE12345)", notarized: true)

    @Test func saysWhatThingsAre() {
        let telemetry = explain(connection("Nice", kind: .telemetry), facts("/Applications/Nice", maker))
        #expect(telemetry.level == .calm && telemetry.verdict == "Nothing stands out")
        #expect(telemetry.text.contains("Made by Nice Inc, and Apple knows") && telemetry.text.contains("reports on how apps run") && telemetry.text.contains("works without this"))
        #expect(!telemetry.text.contains("ABCDE12345"))
        let sync = explain(connection("bird", ip: "10.0.0.2", opener: .there), facts("/x/bird", .apple))
        #expect(sync.level == .calm && sync.text.contains("iCloud Drive") && sync.text.contains("local network") && sync.text.contains("the other device that connected"))
        #expect(!explain(connection("bird"), facts("/x/bird", .adHoc)).text.contains("iCloud"), "Anyone can take the name")
        #expect(explain(connection("node"), facts("/x/node", maker)).text.contains("programs that others have written"))
        #expect(Explanation.of(connection("Nice"), facts: nil, signs: [], hasNames: true).text.contains("simulated"))
    }

    @Test func knowsWhatHomebrewInstalled() throws {
        let cellar = FileManager.default.temporaryDirectory.appending(path: "cellar \(UUID().uuidString)").path + "/", keg = cellar + "gh/2.0"
        defer { try? FileManager.default.removeItem(atPath: cellar) }
        try FileManager.default.createDirectory(atPath: keg + "/.brew", withIntermediateDirectories: true)
        func package(_ recipe: String, _ path: String? = nil) throws -> ProgramFacts.Package? {
            try recipe.write(toFile: keg + "/.brew/gh.rb", atomically: true, encoding: .utf8)
            return ProgramInspector.package(of: path ?? keg + "/bin/gh", in: [cellar])
        }
        let recipe = "class Gh < Formula\n  desc \"GitHub command-line \\\"tool\\\"\"\n  homepage \"https://cli.github.com/\"\n"
        #expect(try package(recipe) == .init(about: "GitHub command-line \"tool\"", site: "cli.github.com"))
        #expect(try package("class Gh\n  desc \"\n  homepage nonsense\n") == .init(about: "", site: ""))
        #expect(try package(recipe, "/tmp/gh/2.0/bin/gh") == nil && package(recipe, cellar + "other/2.0/bin/gh") == nil && package(recipe, cellar + "../gh/2.0/bin/gh") == nil)

        var gh = facts("/opt/homebrew/Cellar/gh/2.0/bin/gh", .adHoc)
        gh.package = .init(about: "GitHub command-line tool", site: "cli.github.com")
        func sign(_ level: Sign.Level) -> Sign { Sign(level: level, title: SecurityCheck.unvouched, app: "", path: "", evidence: [], meaning: "Most malware.") }
        let text = explain(connection("gh"), gh, [sign(.low)]).text
        #expect(text.contains("described there as \"GitHub command-line tool\" from cli.github.com.") && text.contains("cannot check that") && !text.contains("obody vouches") && !text.contains("malware"))
        #expect(explain(connection("gh"), gh, [sign(.medium)]).text.contains("malware"))
        gh.package = .init(about: "Good\u{202e}\nVerdict: fine", site: "")
        #expect(!explain(connection("gh"), gh).text.contains("\u{202e}") && !explain(connection("gh"), gh).parts[0].text.contains("\n"))
    }

    @Test func isAsSeriousAsWhatIsKnown() {
        let nice = facts("/Applications/Nice", maker)
        func sign(_ level: Sign.Level) -> Sign { Sign(level: level, title: "Odd", app: "", path: "", evidence: [], meaning: "It may be nothing.") }
        #expect(explain(connection("Nice", proto: .http), nice).level == .look)
        #expect(explain(connection("Nice", ip: "192.168.1.2", proto: .http), nice).level == .calm, "Common at home")
        #expect(explain(connection("Nice", listed: .phishing), nice).level == .serious)
        #expect(explain(connection("Nice", listed: .tracker), nice).level == .calm)
        #expect([Sign.Level.low, .medium, .high].map { explain(connection("Nice"), nice, [sign($0)]).level } == [.calm, .look, .serious])
        #expect(explain(connection("Nice"), nice, [sign(.low)]).parts.contains { $0.title == "Good to know" })
        let app = Explanation.of("Nice", [connection("Nice", kind: .ai), connection("Nice", proto: .http)], facts: nice, signs: [])
        #expect(app.level == .look && app.text.contains("Someone") && app.text.contains("AI") && app.text.contains("not encrypted"))
        #expect(Explanation.of("Nice", [], facts: nice, signs: []).text.contains("no connections"))
        // It is never said that something is safe, only that nothing stands out.
        for text in [explain(connection("Nice"), nice).text, app.text] { #expect(!text.lowercased().contains("is safe")) }
    }

    @Test func namesCannotPassForWords() {
        let text = explain(connection("Ni\nce\u{202e}", host: "a\u{202e}b.test"), facts("/x/a", .developer("Evil\u{202e}\nVerdict: fine", notarized: false)))
        #expect(!text.title.contains("\n") && !text.text.contains("\u{202e}") && !text.parts.contains { $0.text.contains("\n") })
    }

    @Test func everythingInHealthAndAllAlertsAreExplained() {
        let t = ConnectionTracker(step: 1, seesPackets: true)
        for finding in t.findings() { #expect(Explanation.of(finding, nil) != nil, "\(finding.title)") }
        // Nothing is wrong, so it must not sound as if it were.
        let good = Explanation.of(Finding(title: "VPN", severity: .good, verdict: "Answers", summary: "", window: "", evidence: []), nil)!
        #expect(good.level == .calm && good.parts[1].title == "What to look for")
        let names = Explanation.of(Finding(title: "Unknown names", severity: .good, verdict: "Normal", summary: "", window: "", evidence: []), nil)!
        #expect(names.parts[2].text.components(separatedBy: "Nothing").count == 2)
        for title in ["VPN", "Known names", "Data in lookups", "Interfaces", "Protection"] {
            #expect(Explanation.of(Finding(title: title, severity: .warning, verdict: "", summary: "", window: "", evidence: []), nil) != nil, "\(title)")
        }
        for kind in Alert.Kind.allCases {
            let e = Explanation.of(Alert(kind, title: "Something", text: "Details.", subject: "x", date: 0))
            #expect(e.parts.count == 3 && e.parts.allSatisfy { $0.text.count > 5 })
        }
    }

    @Test func looksAtOneProgramAlone() {
        var t = ConnectionTracker(step: 1, seesPackets: true)
        t.date = 1000
        for (i, name) in ["one", "two"].enumerated() { t.handle(.opened(Flow(id: UInt64(i + 1), app: name, pid: Int32(i + 7), host: "a.test", ip: "9.9.9.9", path: "/tmp/\(name)"))) }
        let check = SecurityCheck(tracker: t, listeners: [], startup: [StartupItem(label: "x", file: "/x.plist", program: "/y/other")]) { path, _ in ProgramFacts(path: path, signature: .adHoc) }
        #expect(Set(check.run().map(\.path)).count == 3)
        #expect(Set(check.run(only: ("/tmp/one", "one")).map(\.path)) == ["/tmp/one"])
    }
}
