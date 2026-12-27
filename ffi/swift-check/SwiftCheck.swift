// The Swift bindings, checked on Linux the way cs-check checks the C# ones: compiled with the generated code and run
// against the Linux library. The Apple CI runs the same file against the XCFramework (swift run swift-check).
import Foundation
#if !SAME_MODULE
import VaultSpecPassCore
#endif

nonisolated(unsafe) var failures = 0
func check(_ what: String, _ ok: Bool) {
    print("  \(ok ? "✓" : "✗") \(what)")
    if !ok { failures += 1 }
}
func throwsError(_ what: String, _ expected: (PassError) -> Bool, _ run: () throws -> Void) {
    do { try run(); check("\(what) (no error)", false) }
    catch let e as PassError { check(expected(e) ? what : "\(what) (got \(e))", expected(e)) }
    catch { check("\(what) (got \(error))", false) }
}

final class MemoryKeyring: Keyring, @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [String: String] = [:]
    private(set) var deletes = 0
    func get(name: String) -> String? { lock.withLock { entries[name] } }
    func set(name: String, value: String) throws { lock.withLock { entries[name] = value } }
    func delete(name: String) throws { lock.withLock { entries[name] = nil; deletes += 1 } }
}

final class NoProgress: BreachProgress {
    func progress(done: Double) -> Bool { false }
}

@main struct SwiftCheck {
    static func main() throws {
        print("pass-ffi from Swift")

        let types = itemTypes()
        check("21 item types", types.count == 21)
        let login = types.first { $0.wire == "login" }!
        check("login has username, concealed password and a one-time code",
              login.fields.map(\.key) == ["username", "password", "totp"] && login.fields[1].secret && login.fields[2].kind == "totp")

        let code = totpCode(secret: "JBSWY3DPEHPK3PXP")
        check("one-time code from a setup key", code.map { $0.code.count == 6 && $0.period == 30 && (1...30).contains($0.secondsLeft) } == true)
        check("not a setup key gives nil", totpCode(secret: "not base32 !") == nil)

        // The protocol itself, as PassCore will call it
        let key = Data(repeating: 7, count: 32)
        let sealed = try vspSeal(key: key, plaintext: Data("hello".utf8), aad: "vsp:v1:vault:v", nonce: nil)
        check("sealing opens with the same key and label", try vspOpen(key: key, envelope: sealed, aad: "vsp:v1:vault:v") == Data("hello".utf8))
        do { _ = try vspOpen(key: key, envelope: sealed, aad: "vsp:v1:vault:w"); check("another label doesn't open", false) }
        catch { check("another label doesn't open", true) }
        let master = try vspMasterKey(password: "correct horse", salt: Data(count: 16), m: 1024, t: 1, p: 1)
        check("Argon2id master key", master.count == 32)

        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("pass-ffi-\(UUID().uuidString)").path
        let keyring = MemoryKeyring()
        let config = AppConfig(cloudApi: "http://127.0.0.1:9", passApi: "http://127.0.0.1:9", deviceName: "Mac", dataDir: dir, breachApi: "")
        do {
            let app = try PassApp(config: config, keyring: keyring)
            check("a new app is signed out", app.state() == .signedOut)
            throwsError("unlocking while signed out", { if case .SignedOut = $0 { true } else { false } }) { try app.unlock(password: "x") }
            throwsError("listing vaults while locked", { if case .Locked = $0 { true } else { false } }) { _ = try app.vaults() }
            throwsError("signing in with no connection", { if case .Offline = $0 { true } else { false } }) { _ = try app.signIn(name: "alex", password: "password") }
            throwsError("the breach check while locked", { if case .Locked = $0 { true } else { false } }) { _ = try app.checkBreaches(progress: NoProgress()) }
            throwsError("opened items while locked", { if case .Locked = $0 { true } else { false } }) { _ = try app.openedItems() }
            try keyring.set(name: "pass-refresh", value: "old")
            try app.signOut()
            check("signing out clears the keyring through the callback", keyring.get(name: "pass-refresh") == nil && keyring.deletes > 0)
        }
        check("signing out erased the local data folder", !FileManager.default.fileExists(atPath: dir))

        let newKey = generateSshKey(comment: "alex@mac")
        check("a new SSH key is an OpenSSH Ed25519 key",
              newKey.privateKey.hasPrefix("-----BEGIN OPENSSH PRIVATE KEY-----") && newKey.publicKey.hasPrefix("ssh-ed25519 ") && newKey.publicKey.hasSuffix(" alex@mac"))
        check("sharing roles, least first", sharingRoles() == [.viewer, .editor, .admin])

        print(failures == 0 ? "All passed." : "\(failures) failed.")
        exit(failures == 0 ? 0 : 1)
    }
}
