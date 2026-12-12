import CryptoKit
import Foundation
import Security

/// Closes what is saved, so that a program that reads the file learns no names.
struct Sealer: Sendable {
    private let sealing: SymmetricKey, marking: SymmetricKey

    init(_ key: SymmetricKey) {
        func derive(_ use: String) -> SymmetricKey { HKDF<SHA256>.deriveKey(inputKeyMaterial: key, info: Data("mother \(use)".utf8), outputByteCount: 32) }
        sealing = derive("sealing"); marking = derive("marking")
    }

    private static func join(_ fields: [String]) -> Data { Data(fields.map { $0.replacingOccurrences(of: "\0", with: "?") }.joined(separator: "\0").utf8) }

    /// `kind` says what it is, so that one thing cannot be put in the place of another.
    func close(_ fields: [String], _ kind: String) throws -> Data {
        try AES.GCM.seal(Self.join(fields), using: sealing, authenticating: Data(kind.utf8)).combined!
    }

    /// Nil when it was closed with another key, or has been changed.
    func open(_ data: Data, _ kind: String) -> [String]? {
        guard let box = try? AES.GCM.SealedBox(combined: data), let text = try? AES.GCM.open(box, using: sealing, authenticating: Data(kind.utf8)) else { return nil }
        return String(decoding: text, as: UTF8.self).split(separator: "\0", omittingEmptySubsequences: false).map(String.init)
    }

    /// The same for the same fields, for finding them again without opening everything. Says nothing to those without the key.
    func mark(_ fields: [String], _ kind: String) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: Data(kind.utf8) + [0] + Self.join(fields), using: marking).prefix(16))
    }

    func number(_ fields: [String], _ kind: String) -> Int64 {
        mark(fields, kind).prefix(8).reduce(0) { $0 << 8 | Int64($1) }
    }
}

/// Where the key to the history is kept.
struct KeyStore: Sendable {
    struct Refused: Error, CustomStringConvertible {
        let description = "macOS did not let Mother use its key in the keychain, so no history is saved"
    }
    /// Nil when there is none.
    var find: @Sendable () throws -> SymmetricKey?
    /// Replaces any that was there.
    var make: @Sendable () throws -> SymmetricKey

    /// The user's keychain. macOS only hands the key to the program that made it, told by its signature, and asks the user about all others.
    /// Without a Developer ID the signature is new in every build, so macOS asks once about each.
    static func keychain(mayAsk: Bool) -> KeyStore {
        let item: @Sendable () -> [CFString: Any] = { [kSecClass: kSecClassGenericPassword, kSecAttrService: "Mother history", kSecAttrAccount: "key"] }
        return KeyStore {
            if !mayAsk { neverAsk() }
            var query = item(), found: CFTypeRef?
            query[kSecReturnData] = true
            switch SecItemCopyMatching(query as CFDictionary, &found) {
            case errSecSuccess:
                guard let data = found as? Data, data.count == 32 else { return nil }
                return SymmetricKey(data: data)
            case errSecItemNotFound: return nil
            case errSecAuthFailed, errSecUserCanceled, errSecInteractionNotAllowed: throw Refused()
            case let other: throw Database.Trouble(description: "The keychain answered: \(SecCopyErrorMessageString(other, nil) as String? ?? "\(other)")")
            }
        } make: {
            SecItemDelete(item() as CFDictionary)
            let key = SymmetricKey(size: .bits256)
            var new = item()
            new[kSecValueData] = key.withUnsafeBytes { Data($0) }
            new[kSecAttrDescription] = "Key to Mother's network history"
            let status = SecItemAdd(new as CFDictionary, nil)
            guard status == errSecSuccess else { throw Database.Trouble(description: "The keychain answered: \(SecCopyErrorMessageString(status, nil) as String? ?? "\(status)")") }
            return key
        }
    }

    /// From now on, what would have shown a dialog fails instead. Deprecated since long, but there is nothing else for this kind of keychain.
    private static func neverAsk() {
        typealias Allow = @convention(c) (DarwinBoolean) -> OSStatus
        guard let function = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "SecKeychainSetUserInteractionAllowed") else { return }
        _ = unsafeBitCast(function, to: Allow.self)(false)
    }
}
