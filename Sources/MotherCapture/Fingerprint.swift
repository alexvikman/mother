import Darwin
import Foundation
import Security

@_silgen_name("csops") private func csops(_ pid: pid_t, _ operation: UInt32, _ to: UnsafeMutableRawPointer?, _ size: Int) -> Int32

/// What the helper knows Mother by: the kernel's fingerprint (cdhash) of the program that runs, which is another for each build.
enum Fingerprint {
    /// Of this Mother. Nil when it is not signed at all.
    static let own: String? = {
        var bytes = [UInt8](repeating: 0, count: 20)
        return csops(getpid(), 5, &bytes, 20) == 0 ? hex(bytes) : nil
    }()
    static var version: String { Updates.current ?? "0.0.0" }

    /// Of an app that is not running.
    static func of(_ app: URL) -> String? {
        var code: SecStaticCode?, found: CFDictionary?
        guard SecStaticCodeCreateWithPath(app as CFURL, [], &code) == errSecSuccess, let code,
              SecCodeCopySigningInformation(code, [], &found) == errSecSuccess, let hash = (found as? [CFString: Any])?[kSecCodeInfoUnique] as? Data, hash.count == 20 else { return nil }
        return hex(Array(hash))
    }

    static func hex(_ bytes: [UInt8]) -> String { bytes.map { String(format: "%02x", $0) }.joined() }

    /// What the release key signs, so that the helper lets a new version in without the password.
    static func statement(_ version: String, _ fingerprint: String) -> String { "Mother \(version) \(fingerprint)\n" }
    static let namespace = "mother-fingerprint"

    /// The signature for this version, left by the Mother that installed it. Nothing secret, and the helper checks it.
    struct Proof: Equatable {
        let version: String, signature: Data

        static let standard = NSHomeDirectory() + "/Library/Application Support/Mother/proof"

        func save(_ path: String = standard) throws {
            try Data("\(version) \(Fingerprint.hex(Array(signature)))\n".utf8).write(to: URL(filePath: path), options: .atomic)
        }

        static func saved(_ path: String = standard, for version: String) -> String? {
            let parts = ((try? String(contentsOfFile: path, encoding: .utf8)) ?? "").split(whereSeparator: \.isWhitespace)
            guard parts.count == 2, parts[0] == version, parts[1].count == 128, parts[1].allSatisfy(\.isHexDigit) else { return nil }
            return String(parts[1])
        }
    }
}

/// What Mother says to the helper, and keeps there.
enum HelperDoor {
    enum Want: Equatable { case packets, sockets, key, keep(Data), renew }

    /// The answer to the helper's question. Nobody else can give it, as the kernel tells the helper which program did.
    static func answer(_ number: String, _ want: Want, version: String = Fingerprint.version, proof: String? = Fingerprint.Proof.saved(for: Fingerprint.version)) -> String? {
        guard number.count == 32, number.allSatisfy(\.isHexDigit) else { return nil }
        let (verb, key) = switch want {
        case .packets: ("packets", "-")
        case .sockets: ("sockets", "-")
        case .key: ("key", "-")
        case .keep(let key): ("keep", Fingerprint.hex(Array(key)))
        case .renew: ("renew", "-")
        }
        return ["mother", number, verb, key, version, proof ?? "-"].joined(separator: "\t") + "\n"
    }

    enum Reply: Equatable {
        case key(Data)
        /// It has none.
        case none
        /// There is no helper, or one from before it kept keys.
        case noHelper
        /// Not the Mother that the helper was installed by.
        case stranger
        case trouble(String)
    }

    /// Takes a moment, as the helper has to start.
    static func ask(_ want: Want, _ path: String = Helper.socket, isInstalled: Bool = Helper.isInstalled) -> Reply {
        guard isInstalled else { return .noHelper }
        guard let connection = LocalSocket.connect(path) else { return .trouble("The helper that keeps the key to the history does not answer") }
        LocalSocket.patience(connection, seconds: 6)
        let end = ContinuousClock.now + .seconds(12)
        var rest = Data(), part = [UInt8](repeating: 0, count: 1024)
        while ContinuousClock.now < end {
            let length = read(connection.fileDescriptor, &part, part.count)
            if length < 0, errno == EINTR { continue }
            guard length > 0 else { break }
            if rest.count + length > 1_048_576 { return .trouble("The helper sent an unexpectedly long response") }
            rest.append(contentsOf: part[..<length])
            while let stop = rest.firstIndex(of: 10) {
                let words = String(decoding: rest[rest.startIndex..<stop], as: UTF8.self).split(separator: "\t", omittingEmptySubsequences: false)
                rest.removeSubrange(rest.startIndex...stop)
                guard words.first == "status", words.count >= 2 else { continue }
                switch (words[1], words.count > 2 ? String(words[2]) : "") {
                case ("version", let version):
                    guard let version = Int(version), version >= Helper.firstWithKeys else { return .noHelper }
                    if version != Helper.version { return .trouble("The helper that keeps the key to the history is of another version than this Mother") }
                case ("question", let number):
                    guard let answer = answer(number, want), (try? connection.write(contentsOf: Data(answer.utf8))) != nil else { return .trouble("The helper asked something that Mother does not understand") }
                case ("stranger", _): return .stranger
                case ("key", "none"): return .none
                case ("key", let text):
                    guard let key = Data(hex: text), key.count == 32 else { return .trouble("The helper gave something that is not a key") }
                    return .key(key)
                case ("failed", let reason): return .trouble("The helper could not give the key to the history: \(reason)")
                default: break
                }
            }
        }
        return .trouble("The helper that keeps the key to the history does not answer")
    }
}

extension Data {
    init?(hex: String) {
        let letters = Array(hex.utf8)
        guard letters.count % 2 == 0 else { return nil }
        var bytes: [UInt8] = []
        for i in stride(from: 0, to: letters.count, by: 2) {
            guard letters[i] != UInt8(ascii: "+"), let byte = UInt8(String(decoding: letters[i...i + 1], as: UTF8.self), radix: 16) else { return nil }
            bytes.append(byte)
        }
        self.init(bytes)
    }
}
