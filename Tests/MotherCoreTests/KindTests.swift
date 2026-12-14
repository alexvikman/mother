import Foundation
import Testing
@testable import MotherCapture
@testable import MotherCore

@Suite struct KindTests {
    private static func read(_ name: String) throws -> String { try String(contentsOf: URL(filePath: #filePath).deletingLastPathComponent().appending(path: "../../Resources/\(name).txt"), encoding: .utf8) }
    private static let book: ServiceBook = {
        var book = ServiceBook()
        for name in ["services", "kinds"] { if let text = try? read(name) { book.add(text) } }
        return book
    }()

    @Test func filesHaveNoMistakes() throws {
        #expect(Self.book.mistakes == [] && Self.book.count > 5000)
        // Nothing that says that all of .com, or all of a country's, is for something.
        for name in ["services", "kinds"] {
            for line in try Self.read(name).split(separator: "\n") where !line.hasPrefix("#") && !line.hasPrefix("[") && !line.contains(" = ") {
                let domains = line.contains(": ") ? line.components(separatedBy: ": ")[1] : String(line)
                for domain in domains.split(separator: " ") { #expect(domain.contains(".") || domain.contains("::"), "\(line)") }
            }
        }
    }

    @Test(arguments: [
        ("http-intake.logs.datadoghq.com", "Datadog", Kind.telemetry), ("o1.ingest.sentry.io", "Sentry", .telemetry), ("api.mixpanel.com", "Mixpanel", .analytics),
        ("ad.doubleclick.net", "Google Ads", .advertising), ("api.anthropic.com", "Anthropic", .ai), ("api.github.com", "GitHub", .development), ("wss-primary.slack.com", "Slack", .communication),
        ("www.instagram.com", "Instagram", .social), ("audio-ak.spotify.com", "Spotify", .media), ("cm0.steampowered.com", "Steam", .games), ("p12-content.icloud.com", "iCloud", .storage),
        ("www.notion.so", "Notion", .work), ("login.microsoftonline.com", "Microsoft", .identity), ("ocsp.apple.com", "Certificates", .security), ("router1.teamviewer.com", "TeamViewer", .remote),
        ("swcdn.apple.com", "macOS updates", .updates), ("1-courier.push.apple.com", "Apple push notifications", .system), ("time.apple.com", "Apple time", .network),
        ("d1.cloudfront.net", "CloudFront", .delivery), ("x.s3.eu-north-1.amazonaws.com", "Amazon Web Services", .cloud), ("api.stripe.com", "Stripe", .finance),
        ("www.ikea.com", "IKEA", .shopping), ("www.svd.se", "Svenska Dagbladet", .news), ("www.google.com", "Google Search", .search), ("ws.meethue.com", "Philips Hue", .home),
    ])
    func knowsWhatHostsAreFor(_ host: String, _ name: String, _ kind: Kind) { #expect(Self.book.find(host: host) == Service(name: name, kind: kind)) }

    @Test func theMostExactNameWins() {
        var b = ServiceBook()
        b.add("# Comment\n[system]\nBig: big.example\n[telemetry]\nBig: data.big.example\nMeter: meter.example\n[search]\nBig search: =www.big.example\n[cloud]\nHost: host.example\n")
        b.add("[ai]\nsmart.big.example\nbig.example\nclient.meter.example\n=tenant.host.example\n[games]\n=play.example\n")
        #expect(b.mistakes.isEmpty)
        #expect(b.find(host: "BIG.example")?.description == "Big, system services" && b.find(host: "a.data.big.example")?.description == "Big, telemetry")
        #expect(b.find(host: "www.big.example")?.description == "Big search, search" && b.find(host: "a.www.big.example")?.kind == .system)
        // The kind comes from one list and the name from the other.
        #expect(b.find(host: "x.smart.big.example")?.description == "Big, AI")
        // Those who measure do so whoever asked them to. What is on a rented server is not its owner's.
        #expect(b.find(host: "client.meter.example")?.description == "Meter, telemetry" && b.find(host: "tenant.host.example")?.description == "AI")
        #expect(b.find(host: "play.example")?.kind == .games && b.find(host: "a.play.example") == nil)
        #expect(b.find(host: "notbig.example") == nil && b.find(host: "example") == nil && b.find(host: "") == nil && b.find(host: "big.example.evil.test") == nil)
        #expect(b.find(host: String(repeating: "a.", count: 5000) + "big.example") == nil && b.find(host: "...") == nil)
    }

    @Test func namesCanTellByThemselves() {
        #expect(Self.book.find(host: "telemetry.unheard-of.example")?.kind == .telemetry && Self.book.find(host: "eu-metrics.unheard-of.example")?.kind == .telemetry)
        #expect(Self.book.find(host: "statsig.anthropic.com") == Service(name: "Anthropic", kind: .analytics))
        // The name of a company is not what it does.
        #expect(Self.book.find(host: "telemetry.example") == nil && Self.book.find(host: "www.metrics.example") == nil)
    }

    @Test func goesByTheAddressWithoutAName() {
        #expect(Self.book.find(host: nil, address: "1.1.1.1", owner: "Cloudflare, Inc.")?.description == "Cloudflare DNS, network services")
        #expect(Self.book.find(host: nil, address: "104.16.1.1", owner: "Cloudflare, Inc.")?.kind == .delivery)
        // Much of GitHub is in Microsoft's cloud.
        #expect(Self.book.find(host: nil, address: "4.225.11.201", owner: "Microsoft Corporation") == Service(name: "GitHub", kind: .development))
        #expect(Self.book.find(host: nil, address: "4.225.11.1", owner: "Microsoft Corporation")?.name == "Microsoft")
        // Anyone can choose what their network is called, so it has to be the very same.
        #expect(Self.book.find(host: nil, address: "5.5.5.5", owner: "Cloudflare, Inc. Fans") == nil && Self.book.find(host: nil, address: "5.5.5.5") == nil)
        // With a name, it is the name that counts.
        #expect(Self.book.find(host: "unheard-of.example", address: "1.1.1.1", owner: "Cloudflare, Inc.") == nil)
    }

    @Test func saysWhatIsWrong() {
        var b = ServiceBook()
        b.add("early.example\n[nonsense]\nlost.example\n[ai]\na.example\na.example\n[owners]\nNo kind\nX = Y, nonsense\n")
        #expect(b.mistakes == ["early.example", "[nonsense]", "lost.example", "a.example", "No kind", "X = Y, nonsense"])
    }

    @Test func followsConnections() {
        var t = ConnectionTracker(step: 1)
        t.handle(.opened(Flow(id: 1, app: "App", host: "api.mixpanel.com", ip: "9.9.9.1")))
        t.handle(.opened(Flow(id: 2, app: "App", host: nil, ip: "104.16.1.1", owner: "Cloudflare, Inc.")))
        #expect(t.connections[1]!.flow.service == nil)
        t.services = Self.book
        #expect(t.connections[1]!.flow.service?.kind == .analytics && t.connections[2]!.flow.service?.kind == .delivery)
        // A name is learned later, and says more than the owner.
        t.handle(.identified(2, Identity(host: "chatgpt.com")))
        #expect(t.connections[2]!.flow.service?.name == "OpenAI")
        func finds(_ filter: String, _ id: UInt64) -> Bool { ConnectionFilter(filter).matches(t.connections[id]!) }
        #expect(finds("kind:ai", 2) && finds("service:openai", 2) && finds("kind:analytics", 1) && !finds("kind:ai", 1) && finds("!kind:analytics", 2))
        t.clear()
        #expect(t.connections[2]!.flow.service?.name == "OpenAI")
        let csv = String(decoding: Export.csv(Array(t.connections.values)), as: UTF8.self)
        #expect(csv.contains("service,kind") && csv.contains("OpenAI,ai"))
    }

    @Test func tellsAssistants() throws {
        var t = ConnectionTracker(step: 1)
        t.services = Self.book
        t.handle(.opened(Flow(id: 1, app: "App", host: "api.mixpanel.com", ip: "9.9.9.1")))
        t.handle(.opened(Flow(id: 2, app: "App", host: "api.anthropic.com", ip: "9.9.9.2")))
        t.handle(.opened(Flow(id: 3, app: "App", host: "unheard-of.example", ip: "9.9.9.3")))
        let w = Watch(tracker: t, listeners: [], interfaces: [], engine: .reading(["en0"]), source: "a test")
        func ask(_ tool: String, _ arguments: [String: Any] = [:]) throws -> [String: Any] {
            try #require(try JSONSerialization.jsonObject(with: Data(try Inquiry { [] }.answer(tool, arguments, w).utf8)) as? [String: Any])
        }
        let kinds = try #require(try ask("network_overview")["open_connections_by_kind"] as? [String: Int])
        #expect(kinds == ["analytics": 1, "ai": 1, "not known": 1])
        let found = try #require(try ask("list_connections", ["filter": "kind:ai"])["connections"] as? [[String: Any]])
        #expect(found.count == 1 && found[0]["service"] as? String == "Anthropic" && found[0]["kind"] as? String == "ai")
    }
}
