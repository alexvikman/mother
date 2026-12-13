import Foundation
import Testing
@testable import MotherCore

@Suite struct SuggestionTests {
    private func texts(_ text: String, most: Int = 8) -> [String] {
        ConnectionFilter.suggestions(for: text, most: most) { field in
            switch field {
            case .process: ["Safari", "Visual Studio Code", "Dropbox", "a \"b\" \\c"]
            case .host: ["www.dropbox.com", "fe80::1", "dropbox.com"]
            case .country: ["US", "SE"]
            default: []
            }
        }.map(\.text)
    }

    @Test func finishesFieldsAndValues() {
        #expect(texts("pro") == ["process:", "proto:"])
        #expect(texts("app:zz or cou") == ["app:zz or country:"])
        #expect(texts("drop") == ["process:Dropbox", "host:dropbox.com", "host:www.dropbox.com"])
        #expect(texts("app:") == ["app:Safari", "app:\"Visual Studio Code\"", "app:Dropbox", "app:\"a \\\"b\\\" c\""])
        #expect(texts("!app:safari,vis") == ["!app:safari,\"Visual Studio Code\""] && texts("app:\"visual st") == ["app:\"Visual Studio Code\""])
        #expect(texts("(port:443 app:saf") == ["(port:443 app:Safari"])
        #expect(texts("country:swe") == ["country:se"] && texts("country:").prefix(2) == ["country:us", "country:se"])
        #expect(texts("country not in (us, swed") == ["country not in (us, se"] && texts("country in (").first == "country in (us")
        #expect(texts("country in (us) app in {saf") == ["country in (us) app in {Safari"])
        #expect(texts("encrypted:") == ["encrypted:yes", "encrypted:no"])
    }

    @Test func staysQuietWhenThereIsNothingToAdd() {
        for text in ["", " ", "app:safari", "app:safari ", "country in (us)", "/drop", "app:/saf", "app:\"Safari\"", "zzz", "sport:", "sesame:x", "(", "port in (80) "] { #expect(texts(text).isEmpty, "\(text): \(texts(text))") }
        #expect(texts("app:", most: 0).isEmpty && texts("s", most: 3).count == 3)
    }

    /// Whatever is chosen has to be read as what it was.
    @Test func whatIsChosenCanBeRead() {
        for start in ["app:", "site:", "country:", "kind:", "list:", "to:", "encrypted:", "direction:", "day:", "hour:", "sent:", "lasted:", "app in (", "pro", "dro"] {
            for text in texts(start, most: 50) where !text.hasSuffix(":") {
                let filter = ConnectionFilter(text + (start.hasSuffix("(") ? ")" : ""))
                #expect(filter.issue == nil && filter.terms.count == 1, "\(text)")
            }
        }
        #expect(ConnectionFilter(texts("app:v")[0]).terms[0].values == ["Visual Studio Code"])
    }

    @Test func oddTextIsHarmless() {
        var x = 7 as UInt64
        let parts = ["app", ":", "(", ")", "{", "}", " in ", " not ", "\"", "\\", "/", ",", " ", "!", "é", "country", "or", "👩‍👩‍👧"]
        for _ in 0..<20_000 {
            var text = ""
            for _ in 0..<(x % 9) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; text += parts[Int(x % UInt64(parts.count))] }
            x ^= x << 13; x ^= x >> 7; x ^= x << 17
            _ = texts(text)
        }
    }
}
