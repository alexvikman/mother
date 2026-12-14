import Darwin
import Foundation

/// Knows `Mother --mcp` of the last versions that could not turn into a new one by themselves, see `Renewal`. They get no key once Mother has been
/// updated, but the sessions that started them go on for days, and should not have to be connected again. Can go when nobody updates from them.
enum Earlier {
    /// What the kernel knows 0.1.5 and 0.1.6 by: the same as in FINGERPRINT of each release.
    static let versions: Set = ["e61ddc36e1a5c8e325afe09daeb9cff68cf83fc0", "f44b472cd7b782e26b276b7c8c90ac5ed9f79d12"]

    /// The program that started the one at the other end. Nil unless that is one of them, unchanged and closed to other programs.
    /// It tells no more than one with the key would, as the user is asked about the one who started it all the same.
    static func asker(at connection: FileHandle, versions: Set<String> = versions) -> Asker? {
        guard let peer = Peer(connection), versions.contains(peer.fingerprint), peer.isClosed, let asker = Asker.starter(of: peer.pid), Peer(connection) == peer else { return nil }
        return asker
    }

    /// The process that last used the other end. Its token is never used again, and changes if it turns into another program.
    struct Peer: Equatable {
        private let token: [UInt32], flags: UInt32
        let fingerprint: String
        var pid: pid_t { pid_t(bitPattern: token[5]) }

        /// Its signature holds, it has the hardened runtime and nobody is debugging it, as the helper also demands.
        var isClosed: Bool { flags & 0x1_0001 == 0x1_0001 && flags & 0x1000_0004 == 0 }

        init?(_ connection: FileHandle) {
            // It is in the published source of macOS, but not in its headers.
            typealias Ask = @convention(c) (pid_t, UInt32, UnsafeMutableRawPointer, Int, UnsafeRawPointer) -> Int32
            guard let function = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "csops_audittoken") else { return nil }
            let ask = unsafeBitCast(function, to: Ask.self)
            var token = [UInt32](repeating: 0, count: 8), size = socklen_t(32), flags: UInt32 = 0, hash = [UInt8](repeating: 0, count: 20)
            guard getsockopt(connection.fileDescriptor, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &size) == 0, size == 32,
                  ask(pid_t(bitPattern: token[5]), 0, &flags, 4, token) == 0, ask(pid_t(bitPattern: token[5]), 5, &hash, 20, token) == 0 else { return nil }
            self.token = token; self.flags = flags
            fingerprint = hash.map { String(format: "%02x", $0) }.joined()
        }
    }
}
