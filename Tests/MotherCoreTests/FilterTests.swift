import Foundation
import Testing
@testable import MotherCore

@Suite struct FilterTests {
    private func connection(_ app: String = "Dropbox", host: String? = "www.example.com", ip: String = "9.9.9.9", port: UInt16 = 443, country: String = "US", kind: Kind? = nil, proto: AppProtocol = .https,
                            sent: Double = 0, opened: Double = 0, seconds: Double = 10) -> Connection {
        let flow = Flow(service: kind.map { Service(name: "Someone", kind: $0) }, id: 1, app: app, process: app, pid: 70, transport: .tcp, proto: proto, host: host, ip: ip, port: port, localPort: 50_000,
                        country: country, owner: "Amazon.com, Inc.", path: "/Applications/\(app).app", security: nil)
        var stats = FlowStats()
        stats.bytesOut = sent
        return Connection(restored: flow, stats: stats, status: .closed(.finished), openedOn: opened, endedOn: opened + seconds, now: opened + seconds, clock: 0)
    }
    private func fits(_ text: String, _ c: Connection) -> Bool { ConnectionFilter(text).matches(c) }

    @Test func putsConditionsTogether() {
        let c = connection()
        for text in ["app:dropbox country:us", "app:dropbox and country:us", "app:zz or country:us", "app:zz || app:dropbox && port:443", "(app:zz or app:dropbox) (port:80 or port:443)", "!(app:zz or app:qq)", "not app:zz",
                     "!!app:dropbox", "app:zz app:qq or port:443", "app:zz,dropbox", "app:\"a b\",dropbox", "!app:zz,qq", "", "()", "or", "app:dropbox or", "((app:dropbox))", "AND app:dropbox"] {
            #expect(fits(text, c), "\(text)")
        }
        for text in ["app:dropbox app:zz", "app:zz or app:qq", "app:zz or app:dropbox port:80", "(app:zz or app:dropbox) port:80", "!(app:zz or app:dropbox)", "not (app:dropbox)", "!app:zz,dropbox", "app:dropbox !(port:80 or port:443)"] {
            #expect(!fits(text, c), "\(text)")
        }
        // Words that mean something can still be looked for.
        #expect(fits("\"or\"", connection("Words or so")) && !fits("\"or\"", c))
        #expect(ConnectionFilter("(app:x").issue != nil && ConnectionFilter("app:x)").issue != nil && ConnectionFilter("(a (b) c)").issue == nil)
        #expect(ConnectionFilter(String(repeating: "(", count: 100_000)).issue != nil)
        #expect(ConnectionFilter(String(repeating: "a ", count: 1000)).issue != nil)
        #expect(ConnectionFilter("sesame:x").unknownField == "sesame" && ConnectionFilter("2606:4700::1 app:x").unknownField == nil)
    }

    @Test func readsLists() {
        let c = connection()
        for text in ["country in (se, us)", "country in (se us)", "country in {se us}", "country not in (cn, ru)", "not country in (cn)", "COUNTRY NOT IN (cn)", "app in (\"a, b\", dropbox) port in (80, 400-500)", "(country in (se, us))", "country in (cn) or port:443"] {
            #expect(fits(text, c) && ConnectionFilter(text).issue == nil, "\(text)")
        }
        for text in ["country in (se, no)", "country not in (us, no)", "not country not in (cn)"] { #expect(!fits(text, c), "\(text)") }
        for text in ["country in (", "country in ()", "country in (se", "port in (x)"] { #expect(ConnectionFilter(text).issue != nil, "\(text)") }
        #expect(ConnectionFilter("country not in (cn, ru)").words == "the country is not China or Russia" && ConnectionFilter("country not in (cn, ru)").groups == [[.init(.country, isNot: true, "cn", "ru")]])
        // Not a list, so the words are looked for.
        #expect(ConnectionFilter("port in").terms.count == 2 && ConnectionFilter("country").terms.count == 1)
    }

    @Test func knowsCountries() {
        let china = connection(country: "CN"), home = connection(ip: "192.168.1.2", country: ""), sweden = connection(country: "SE"), greece = connection(country: "GR")
        for text in ["country:cn", "country:CN", "country:china", "country:China,Russia", "!country:eu", "!country:eu,unknown to:internet"] { #expect(fits(text, china), "\(text)") }
        #expect(fits("country:eu", sweden) && fits("country:eu", greece) && !fits("country:eu", china) && fits("country:uk", connection(country: "GB")))
        #expect(fits("country:unknown", home) && !fits("!country:eu,unknown to:internet", home) && fits("country:\"united states\"", connection()))
        // The whole name goes before part of another.
        #expect(!fits("country:niger", connection(country: "NG")) && fits("country:niger", connection(country: "NE")))
        #expect(ConnectionFilter("country:atlantis").issue != nil)
    }

    @Test func comparesNumbersAndTimes() {
        let c = connection(port: 8080, sent: 5_000_000)
        for text in ["port:8080", "port:50000", "port:>1024", "port:8000-9000", "port:80,8080", "port:>=8080", "!port:<8080", "sent:>4mb", "sent:1MB-10MB", "used:>1k", "lasted:<1m", "pid:70", "ip:9.9.0.0/16", "ip:8.0.0.0/7"] { #expect(fits(text, c), "\(text)") }
        for text in ["port:>8080", "port:<8080", "port:808", "sent:>5mb", "received:>1", "lasted:>1m", "ip:9.8.0.0/16", "ip:2606:4700::/32", "encrypted:no", "to:local"] { #expect(!fits(text, c), "\(text)") }
        #expect(fits("ip:2606:4700::/32", connection(ip: "2606:4700:1::9")) && fits("encrypted:no", connection(proto: .http)) && fits("encrypted:yes to:internet", c) && fits("to:local", connection(ip: "10.1.2.3")))
        for text in ["port:x", "port:<0.5", "port:<0", "pid:<=0.1", "port:1-1.5", "sent:<0", "port:>", "port:9-1", "sent:5", "sent:>5zb", "sent:>nan", "lasted:>x", "day:x", "hour:25", "hour:1-2-3", "to:mars", "encrypted:maybe", "direction:up", "kind:zzz", "port:-", "day:-", "hour:"] where text != "hour:" {
            #expect(ConnectionFilter(text).issue != nil, "\(text)")
        }
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = .current
        // A Saturday in winter and a Wednesday in summer, late in the evening.
        for (month, day, name) in [(1, 10, "sat"), (7, 15, "wed")] {
            let late = connection(opened: calendar.date(from: DateComponents(year: 2026, month: month, day: day, hour: 23, minute: 30))!.timeIntervalSince1970)
            #expect(fits("hour:22-6 day:\(name)", late) && fits("hour:23", late) && !fits("hour:6-22", late) && fits("day:\(name == "sat" ? "weekend" : "mon-fri")", late) && fits("day:fri-wed", late) && !fits("day:thu,fri", late))
        }
    }

    @Test func saysWhatItMeans() {
        func words(_ text: String) -> String { ConnectionFilter(text).words }
        #expect(words("app:dropbox !country:eu to:internet") == "the app is “dropbox” and the country is not an EU country and it goes to the internet")
        #expect(words("(country:cn,ru or kind:telemetry) !port:>1024") == "(the country is China or Russia or it is for telemetry) and the port is not more than 1024")
        #expect(words("app:a port:1 or app:b") == "(the app is “a” and the port is 1) or the app is “b”")
        #expect(words("sent:>10mb hour:22-6 day:weekend encrypted:no") == "it has sent more than 10 MB and it starts between 22:00 and 6:00 and it starts on weekends and it is not encrypted")
        #expect(words("owner:x !owner:y") == "the network belongs to “x” and the network does not belong to “y”")
        #expect(words("lasted:>1h direction:in list:tracker") == "it has lasted more than 1 hour and it was opened by the other side and the site is on the list of trackers")
        #expect(words("!(a b)") == "it is not so that (“a” is in its name or address and “b” is in its name or address)")
        for field in ConnectionFilter.Field.allCases { #expect(!field.title.isEmpty) }
    }

    @Test func canBeShownAsAForm() throws {
        for text in ["app:dropbox !country:cn,ru or site:example.com port:>1024", "app:\"google drive\",dropbox", "site:2606:4700::/32", "kind:ai", "hello", "owner:\"a, b\"", "owner:\"a, b\",c", "\"or\"", "site:\"a:b\""] {
            let groups = try #require(ConnectionFilter(text).groups), again = ConnectionFilter.text(groups)
            #expect(ConnectionFilter(again).groups == groups && ConnectionFilter(again).words == ConnectionFilter(text).words && ConnectionFilter(again).issue == nil, "\(text) became \(again)")
        }
        for text in ["!(app:a or app:b)", "(app:a or app:b) port:1", "app:/x/", "port:x"] { #expect(ConnectionFilter(text).groups == nil, "\(text)") }
        // What is typed into a form stays in its place.
        let evil = ConnectionFilter.text([[.init(.process, "a\" or app:b \\"), .init(.host, isNot: true, "x) or (y")], [.init(.any, " ")]])
        #expect(ConnectionFilter(evil).terms.count == 2 && ConnectionFilter(evil).groups?.count == 1, "\(evil)")
    }
}
