import Foundation
import Testing
@testable import MotherCapture
@testable import MotherCore

@Suite struct PacketReaderTests {
    /// As the kernel gives it, with the fields that are read in their places.
    private func record(_ pid: Int32, _ interface: String, sent: UInt64 = 0, length: Int = 144) -> [UInt8] {
        var b = [UInt8](repeating: 0, count: length)
        func put<T>(_ value: T, _ at: Int) { withUnsafeBytes(of: value) { for (i, byte) in $0.enumerated() { b[at + i] = byte } } }
        put(UInt32(length), 0); put(pid, 24); put(UInt64(99), 40); put(sent, 64)
        for (i, letter) in interface.utf8.enumerated() { b[80 + i] = letter }
        return b
    }
    private func reader(_ path: String, sent: UInt64 = 0, isOpen: Bool = true) -> PacketReader {
        var r = PacketReader(app: ProcessNames.program(in: path), process: ProcessNames.program(in: path), path: path, pid: 5, date: 1)
        r.interfaces = ["en0"]; r.sent = sent; r.isOpen = isOpen
        return r
    }

    @Test func readsTheKernelsList() throws {
        let list = record(7, "en0", sent: 3) + record(8, "")
        #expect(PacketAccess.devices(in: list[...]) == [.init(pid: 7, interface: "en0", sent: 3), .init(pid: 8, interface: "", sent: 0)])
        #expect(PacketAccess.devices(in: record(7, "abcdefghijklmnop", length: 160)[...])?.first?.interface == "abcdefghijklmnop", "A newer macOS may have more fields")
        #expect(PacketAccess.devices(in: [])?.isEmpty == true)
        for odd in [Array(list.dropLast(5)), [1, 2], [UInt8](repeating: 0, count: 144), record(7, "en0").enumerated().map { $0 == 0 ? 8 : $1 }] { #expect(PacketAccess.devices(in: odd[...]) == nil) }
        #expect(PacketAccess.read() != nil, "Any program may ask, and the answer has the form that is expected")
    }

    @Test func followsThoseThatComeAndGo() throws {
        var a = PacketAccess()
        #expect(a.all == nil)
        let me = getpid()
        a.take([.init(pid: me, interface: "en0", sent: 2), .init(pid: me, interface: "utun1", sent: 3), .init(pid: me, interface: "", sent: 0)], 10)
        let first = try #require(a.all?.first)
        #expect(a.all?.count == 1 && first.pid == me && first.interfaces == ["en0", "utun1"] && first.sent == 5 && !first.path.isEmpty && !first.isMother)
        #expect(first.sends["en0"]?.count == 2 && first.sends["en0"]?.times == [10])
        #expect(first.sends["utun1"]?.count == 3 && first.sends["utun1"]?.times == [10])
        // Flat sent count later must NOT record a fresh send timestamp.
        a.take([.init(pid: me, interface: "en0", sent: 2)], 100)
        #expect(a.all?.first?.sentNear(100, on: "en0", within: 30) == false)
        #expect(a.all?.first?.sentNear(20, on: "en0", within: 30) == true)
        // Increasing sent count records a fresh send timestamp on that interface only.
        a.take([.init(pid: me, interface: "en0", sent: 7)], 200)
        #expect(a.all?.first?.sent == 7 && a.all?.first?.sends["en0"]?.times == [10, 200])
        #expect(a.all?.first?.sentNear(210, on: "en0", within: 30) == true)
        #expect(a.all?.first?.sentNear(210, on: "utun1", within: 30) == false)
        a.take([.init(pid: me, interface: "en0", sent: 1)], 201)
        #expect(a.all?.first?.sent == 7 && a.all?.first?.first == 10)
        a.take([], 202)
        #expect(a.all?.map(\.isOpen) == [false] && a.all?.first?.last == 201)
        a.take(nil, 203)
        #expect(a.all == nil)
        for i in 0..<300 { a.take([.init(pid: me, interface: "en0", sent: 0)], Double(i)); a.take([], Double(i)) }
        #expect(a.all?.count == 200)
    }

    @Test func theCheckWeighsThem() {
        func sign(_ r: PacketReader, _ signature: Signature) -> Sign? {
            SecurityCheck(tracker: ConnectionTracker(), listeners: [], startup: [], readers: [r]) { path, _ in ProgramFacts(path: path, signature: signature) }.run().first
        }
        #expect(sign(reader(Helper.program), .adHoc) == nil, "Mother's own")
        #expect(sign(reader("/usr/sbin/tcpdump"), .apple)?.level == .low)
        #expect(sign(reader("/Applications/Shark.app/Contents/MacOS/dumpcap"), .developer("Shark", notarized: true))?.level == .low)
        #expect(sign(reader("/Users/x/tool"), .adHoc)?.level == .medium)
        #expect(sign(reader("/Users/x/tool", sent: 4), .adHoc)?.level == .high)
        #expect(sign(reader("/opt/homebrew/bin/nmap", sent: 4), .adHoc)?.level == .medium)
        #expect(sign(reader("/usr/bin/python3"), .apple)?.level == .medium, "The signature says nothing about the script")
        let gone = sign(reader("", isOpen: false), .unknown)
        #expect(gone?.level == .medium && gone?.evidence.contains { $0.contains("is gone") } == true)
        let check = SecurityCheck(tracker: ConnectionTracker(), listeners: [], startup: [], readers: [reader("/a/one"), reader("/a/one", sent: 2, isOpen: false), reader("/a/two")]) { path, _ in ProgramFacts(path: path, signature: .adHoc) }
        #expect(check.run().count == 2 && check.run(only: ("/a/one", "one")).map(\.level) == [.high])
    }

    @Test func tellsAboutNewOnes() throws {
        #expect(reader(Helper.program).mark == nil)
        let mark = try #require(reader("/a/one").mark)
        var n = Novelty()
        n.begin(mark.kind, mark.scope, at: 0)
        let first = n.isNew(mark, at: 90_000), again = n.isNew(mark, at: 90_001)
        #expect(first && !again)
        #expect(reader("/usr/sbin/tcpdump").isWorthTelling(.apple) && reader("/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3.9").isWorthTelling(.apple) && !reader("/usr/libexec/configd").isWorthTelling(.apple) && reader("/a/one").isWorthTelling(.adHoc))
        var veil = Veil()
        let hidden = veil.cover(reader("/Users/alexander/one"))
        #expect(hidden.path.isEmpty && hidden.app != "one" && hidden.process != "one")
    }
}

@Suite struct NoveltyMemoryTests {
    /// What is saved is read a moment after Mother has started, and by then it has already looked around.
    @Test func whatChangedWhileMotherWasClosedIsNew() {
        let off = Seen(.protection, "", "system"), old = Seen(.protection, "", "allowed")
        var n = Novelty()
        n.begin(.protection, "", at: 100_000)
        let early = [off, old].filter { n.isNew($0, at: 100_000) }
        n.restore([(Seen(.protection, "", ""), 0), (old, 0)])
        let late = [off, old].filter { n.isNew($0, at: 100_001) }
        #expect(early.isEmpty && late == [off])
        // Nothing from before, so it is still the first day.
        var first = Novelty()
        _ = first.isNew(off, at: 100_000)
        first.restore([])
        let new = first.isNew(off, at: 100_001)
        #expect(!new)
    }
}

@Suite struct ProtectionTests {
    @Test func readsTheFlags() {
        func after(_ flags: UInt32) -> Protection { var p = Protection(); ProtectionReader.apply(flags, to: &p); return p }
        #expect(after(0) == Protection())
        #expect(!after(0x7f).isSystemProtected && after(0x7f).isDiskSealed)
        #expect(after(1 << 11).isSystemProtected && !after(1 << 11).isDiskSealed)
        #expect(after(1 << 7 | 1 << 8) == Protection(), "Only for recovery")
        #expect(!after(1 << 1).isSystemProtected, "Partly off")
    }

    @Test func readsWhatWasChosenInRecovery() {
        func after(_ names: String...) -> Protection { var p = Protection(); ProtectionReader.apply(isSet: { names.contains($0) }, to: &p); return p }
        #expect(after().startup == .full && !after().allowsExtensions)
        #expect(after("smb0", "smb2").startup == .reduced && after("smb0", "smb2").allowsExtensions)
        #expect(after("smb0", "smb1").startup == .permissive)
        #expect(!after("sip1").isDiskSealed && !after("sip2").isKernelLocked)
    }

    @Test func knowsWhoseExtensionsTheyAre() {
        #expect(!ProtectionReader.isFromOthers("com.apple.driver.X", "/System/Library/Extensions/X.kext") && !ProtectionReader.isFromOthers("__kernel__", "") && !ProtectionReader.isFromOthers("com.apple.txm", "/usr/appleinternal/standalone/platform"))
        #expect(ProtectionReader.isFromOthers("com.example.driver", "/Library/Extensions/E.kext"))
        #expect(ProtectionReader.isFromOthers("com.apple.driver.X", "/Library/Extensions/X.kext"), "Anyone can take the name")
    }

    @Test func saysWhatIsLower() {
        var p = Protection()
        p.startup = .full
        #expect(p.signs.isEmpty && p.finding.severity == .good && p.finding.verdict == "On")
        // Common, and nothing to worry about by itself.
        p.startup = .reduced; p.allowsExtensions = true
        #expect(p.signs.map(\.level) == [.low] && p.finding.severity == .good)
        p.extensions = [.init(name: "com.example.driver", path: "/Library/Extensions/E.kext")]
        #expect(p.signs.map(\.level) == [.medium] && p.finding.severity == .warning)
        p.isSystemProtected = false; p.arguments = "-v"
        #expect(p.signs.count == 3 && p.signs.allSatisfy { $0.level == .medium } && Set(p.marks.map(\.seen)).count == 3)
        #expect(Explanation.of(p.finding, p.finding.evidence.first) != nil)
        #expect(SecurityCheck(tracker: ConnectionTracker(), listeners: [], startup: [], protection: p) { _, _ in ProgramFacts() }.run().count == 3)
        // Other settings than before are new.
        var other = p
        other.arguments = "-v amfi=1"
        #expect(Set(other.marks.map(\.seen)).subtracting(p.marks.map(\.seen)).count == 1)
        // Turned off one day, after a long time with everything on.
        var n = Novelty()
        n.begin(.protection, "", at: 0)
        let new = p.marks.filter { n.isNew($0.seen, at: 86_400) }.map { $0.alert(86_400) }
        #expect(new.count == 3 && new.allSatisfy { $0.kind == .protection })
        // Turned on, and off again.
        n.keep(only: [], .protection, "")
        #expect(n.unsaved.allSatisfy { $0.value.isEmpty } && n.takeForgotten().count == 3 && n.takeForgotten().isEmpty)
        let again = p.marks.filter { n.isNew($0.seen, at: 90_000) }
        #expect(again.count == 3)
    }
}
