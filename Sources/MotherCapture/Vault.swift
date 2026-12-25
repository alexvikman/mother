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
    struct Found: Sendable {
        let key: SymmetricKey
        /// Only Mother can have put it there.
        let isCertain: Bool
    }
    /// Nil when there is none.
    var find: @Sendable () throws -> Found?
    /// Replaces any that was there.
    var make: @Sendable () throws -> SymmetricKey
    /// Moves a key that fits what is saved to a better place, if there is one now. Whether it is in the best place.
    var settle: @Sendable (SymmetricKey) -> Bool = { _ in true }

    /// With the helper, when there is one: it only gives the key to Mother, and nobody else can replace it. Otherwise in the keychain.
    static func standard(mayAsk: Bool) -> KeyStore { KeyStore(keychain: keychain(mayAsk: mayAsk), isWithHelper: { isWithHelper }, remember: { isWithHelper = $0 }) { HelperDoor.ask($0) } }

    /// Remembers that the key was moved, so that nothing is thrown away when the helper is gone for a while.
    private static var isWithHelper: Bool {
        get { UserDefaults.standard.bool(forKey: "KeyIsWithHelper") }
        set { UserDefaults.standard.set(newValue, forKey: "KeyIsWithHelper") }
    }

    struct Keychain: Sendable {
        var find: @Sendable () throws -> SymmetricKey?
        var put: @Sendable (SymmetricKey) throws -> Void
        var remove: @Sendable () -> Void
    }

    init(find: @escaping @Sendable () throws -> Found?, make: @escaping @Sendable () throws -> SymmetricKey) { self.find = find; self.make = make }

    init(keychain: Keychain, isWithHelper: @escaping @Sendable () -> Bool, remember: @escaping @Sendable (Bool) -> Void, ask: @escaping @Sendable (HelperDoor.Want) -> HelperDoor.Reply) {
        let stranger = Database.Trouble(description: "The helper keeps the key to the history, and does not know this copy of Mother. Choose Show names… to let it in")
        find = {
            switch ask(.key) {
            case .key(let key): return Found(key: SymmetricKey(data: key), isCertain: true)
            case .none: return try keychain.find().map { Found(key: $0, isCertain: false) }
            case .noHelper:
                let key = try keychain.find()
                if key == nil, isWithHelper() { throw Database.Trouble(description: "The helper kept the key to the history, and is gone. Install it again, or erase the history to start over") }
                return key.map { Found(key: $0, isCertain: false) }
            case .stranger: throw stranger
            case .trouble(let reason): throw Database.Trouble(description: reason)
            }
        }
        make = {
            switch ask(.renew) {
            case .key(let key):
                remember(true)
                keychain.remove()
                return SymmetricKey(data: key)
            case .none: throw Database.Trouble(description: "The helper did not make a key to the history")
            case .noHelper:
                let key = SymmetricKey(size: .bits256)
                try keychain.put(key)
                remember(false)
                return key
            case .stranger: throw stranger
            case .trouble(let reason): throw Database.Trouble(description: reason)
            }
        }
        settle = { key in
            let data = key.withUnsafeBytes { Data($0) }
            // It gives the one it has already, if so.
            guard case .key(let kept) = ask(.keep(data)), kept == data else { return false }
            remember(true)
            keychain.remove()
            return true
        }
    }

    /// Before the helper is removed. Whether there was anything to move.
    static func moveToKeychain() -> Bool {
        guard case .key(let key) = HelperDoor.ask(.key), (try? keychain(mayAsk: true).put(SymmetricKey(data: key))) != nil else { return false }
        isWithHelper = false
        return true
    }

    /// The helper stayed, and still has the key. Only deletes the Keychain copy once the helper confirms it still holds one.
    static func moveBack() {
        guard case .key = HelperDoor.ask(.key) else { return }
        keychain(mayAsk: true).remove()
        isWithHelper = true
    }

    /// The user's keychain. macOS only hands the key to the program that made it, told by its signature, and asks the user about all others.
    /// Without a Developer ID the signature is new in every build, so macOS asks once about each.
    static func keychain(mayAsk: Bool) -> Keychain {
        let item: @Sendable () -> [CFString: Any] = { [kSecClass: kSecClassGenericPassword, kSecAttrService: "Mother history", kSecAttrAccount: "key"] }
        return Keychain {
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
        } put: { key in
            remove(item())
            var new = item()
            new[kSecValueData] = key.withUnsafeBytes { Data($0) }
            new[kSecAttrDescription] = "Key to Mother's network history"
            let status = SecItemAdd(new as CFDictionary, nil)
            guard status == errSecSuccess else { throw Database.Trouble(description: "The keychain answered: \(SecCopyErrorMessageString(status, nil) as String? ?? "\(status)")") }
        } remove: { remove(item()) }
    }

    /// macOS does not let `SecItemDelete` take away what another program has made, such as an older Mother or someone who wants to
    /// choose the key, but does let the function that it replaced.
    private static func remove(_ item: [CFString: Any]) {
        guard SecItemDelete(item as CFDictionary) != errSecSuccess else { return }
        var query = item, found: CFTypeRef?
        query[kSecReturnRef] = true
        typealias Delete = @convention(c) (CFTypeRef) -> OSStatus
        guard SecItemCopyMatching(query as CFDictionary, &found) == errSecSuccess, let found,
              let function = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "SecKeychainItemDelete") else { return }
        _ = unsafeBitCast(function, to: Delete.self)(found)
    }

    /// From now on, what would have shown a dialog fails instead. Deprecated since long, but there is nothing else for this kind of keychain.
    private static func neverAsk() {
        typealias Allow = @convention(c) (DarwinBoolean) -> OSStatus
        guard let function = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "SecKeychainSetUserInteractionAllowed") else { return }
        _ = unsafeBitCast(function, to: Allow.self)(false)
    }
}
