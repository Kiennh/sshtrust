import SSHTrustKit
import SSHTrustTerminal
import XCTest
@testable import SSHTrustiOSCore

@MainActor
final class ExternalStoreTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        IOSCoreLocalization.pinnedLanguage = "vi"
        TerminalLocalization.pinnedLanguage = "vi"
    }

    var defaults: UserDefaults!
    var secrets: InMemoryStorage!
    let suite = "ext-store-tests"

    override func setUp() {
        defaults = UserDefaults(suiteName: suite)
        defaults.removePersistentDomain(forName: suite)
        secrets = InMemoryStorage()
    }

    override func tearDown() { defaults.removePersistentDomain(forName: suite) }

    func store() -> ExternalStore { ExternalStore(defaults: defaults, secrets: secrets) }

    func testValidation() {
        XCTAssertTrue(ExternalValidation.isValidHost("example.com"))
        XCTAssertTrue(ExternalValidation.isValidHost("10.0.0.5"))
        XCTAssertTrue(ExternalValidation.isValidHost("fe80::1"))
        for bad in ["", " ", "a b", "-x", "a/b", "host\n", "a;rm", "http://x", "x\u{0}", "é.com"] { XCTAssertFalse(ExternalValidation.isValidHost(bad), bad.debugDescription) }
        XCTAssertFalse(ExternalValidation.isValidUsername("a b")); XCTAssertFalse(ExternalValidation.isValidUsername(""))
        XCTAssertTrue(ExternalValidation.isValidUsername("kien.nguyen")); XCTAssertTrue(ExternalValidation.isValidUsername("DOM\\kien"))
        XCTAssertThrowsError(try ExternalValidation.normalized(name: "x", host: "h", port: 0, username: "u"))
        XCTAssertThrowsError(try ExternalValidation.normalized(name: "x", host: "h", port: 70000, username: "u"))
        XCTAssertThrowsError(try ExternalValidation.normalized(name: " ", host: "h", port: 22, username: "u"))
        let v = try! ExternalValidation.normalized(name: "  Web  ", host: " h.example ", port: 22, username: " root ")
        XCTAssertEqual(v.name, "Web"); XCTAssertEqual(v.host, "h.example"); XCTAssertEqual(v.username, "root")
    }

    func testAddPasswordServerStoresSecretOnlyInKeychainNotDefaults() throws {
        let s = store()
        let srv = try s.addServer(name: "NAS", host: "nas.local", port: 2222, username: "admin", auth: .password(askEveryTime: false), password: "hunter2-secret")
        XCTAssertEqual(s.servers.count, 1)
        // Mật khẩu không được lọt vào UserDefaults.
        let raw = defaults.data(forKey: ExternalStore.serversKey).map { String(decoding: $0, as: UTF8.self) } ?? ""
        XCTAssertFalse(raw.contains("hunter2-secret"))
        let t = try s.target(for: srv.id)
        guard case .password(let p) = t.credential else { return XCTFail() }
        XCTAssertEqual(p, "hunter2-secret")
        XCTAssertEqual(t.port, 2222); XCTAssertNil(t.pinnedHostKey)
        // Khởi động lại: dữ liệu còn.
        XCTAssertEqual(store().servers.map(\.id), [srv.id])
    }

    func testPasswordRequiredUnlessAskEveryTime() throws {
        let s = store()
        XCTAssertThrowsError(try s.addServer(name: "a", host: "h", port: 22, username: "u", auth: .password(askEveryTime: false), password: ""))
        let a = try s.addServer(name: "a", host: "h", port: 22, username: "u", auth: .password(askEveryTime: true))
        XCTAssertTrue(s.needsPasswordPrompt(a.id))
        XCTAssertThrowsError(try s.target(for: a.id))
        guard case .password(let p) = try s.target(for: a.id, passwordOverride: "typed").credential else { return XCTFail() }
        XCTAssertEqual(p, "typed")
        // Không có gì lưu.
        XCTAssertNil(try secrets.read(service: ExternalStore.service, account: "pw." + a.id))
    }

    func testSwitchingAwayFromStoredPasswordDeletesIt() throws {
        let s = store()
        let a = try s.addServer(name: "a", host: "h", port: 22, username: "u", auth: .password(askEveryTime: false), password: "pw1")
        XCTAssertNotNil(try secrets.read(service: ExternalStore.service, account: "pw." + a.id))
        try s.updateServer(a.id, name: "a", host: "h", port: 22, username: "u", auth: .password(askEveryTime: true))
        XCTAssertNil(try secrets.read(service: ExternalStore.service, account: "pw." + a.id))
    }

    func testEditKeepsStoredPasswordWhenNotRetyped() throws {
        let s = store()
        let a = try s.addServer(name: "a", host: "h", port: 22, username: "u", auth: .password(askEveryTime: false), password: "pw1")
        try s.updateServer(a.id, name: "b", host: "h2", port: 23, username: "u2", auth: .password(askEveryTime: false), password: nil)
        guard case .password(let p) = try s.target(for: a.id).credential else { return XCTFail() }
        XCTAssertEqual(p, "pw1"); XCTAssertEqual(s.server(a.id)?.name, "b")
    }

    func testDeleteServerRemovesPasswordButKeepsPin() throws {
        let s = store()
        let a = try s.addServer(name: "a", host: "h.example", port: 22, username: "u", auth: .password(askEveryTime: false), password: "pw1")
        s.setHostPin("SHA256:abc", host: "H.Example", port: 22)
        s.deleteServer(a.id)
        XCTAssertTrue(s.servers.isEmpty)
        XCTAssertNil(try secrets.read(service: ExternalStore.service, account: "pw." + a.id))
        XCTAssertEqual(s.hostPin(host: "h.example", port: 22), "SHA256:abc") // theo máy:cổng, không phân biệt hoa thường
        s.clearHostPin(host: "h.example", port: 22)
        XCTAssertNil(s.hostPin(host: "h.example", port: 22))
    }

    func testGenerateAndImportKeysAndUseInServer() throws {
        let s = store()
        let k = try s.generateKey(name: "iPhone key")
        XCTAssertEqual(k.type, .ed25519); XCTAssertTrue(k.publicKey.hasPrefix("ssh-ed25519 ")); XCTAssertFalse(k.imported)
        XCTAssertThrowsError(try s.addServer(name: "a", host: "h", port: 22, username: "u", auth: .key(keyID: "nope")))
        let srv = try s.addServer(name: "a", host: "h", port: 22, username: "u", auth: .key(keyID: k.id))
        let t = try s.target(for: srv.id)
        guard case .privateKey(let pk) = t.credential else { return XCTFail() }
        XCTAssertEqual(pk.publicKeyLine, k.publicKey)
        // Khóa riêng không nằm trong UserDefaults.
        let rawKeys = defaults.data(forKey: ExternalStore.keysKey).map { String(decoding: $0, as: UTF8.self) } ?? ""
        XCTAssertFalse(rawKeys.contains("PRIVATE"))
        // Không xóa được khi còn máy dùng.
        XCTAssertThrowsError(try s.deleteKey(k.id))
        s.deleteServer(srv.id)
        try s.deleteKey(k.id)
        XCTAssertTrue(s.keys.isEmpty)
        XCTAssertNil(try secrets.read(service: ExternalStore.service, account: "key." + k.id))
    }

    func testImportRejectsDuplicatesAndBadKeys() throws {
        let s = store()
        XCTAssertThrowsError(try s.importKey(name: "x", openSSHPrivateKey: "not a key"))
        XCTAssertThrowsError(try s.generateKey(name: " "))
        // Nhập khóa hợp lệ sinh bằng ssh-keygen.
        let dir = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("k-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let p = Process(); p.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
        p.arguments = ["-q", "-t", "ed25519", "-N", "", "-f", dir.appendingPathComponent("id").path]
        let done = DispatchSemaphore(value: 0); p.terminationHandler = { _ in done.signal() }
        try p.run(); XCTAssertEqual(done.wait(timeout: .now() + 20), .success)
        let pem = try String(contentsOf: dir.appendingPathComponent("id"))
        let info = try s.importKey(name: "from-file", openSSHPrivateKey: pem)
        XCTAssertTrue(info.imported)
        XCTAssertThrowsError(try s.importKey(name: "again", openSSHPrivateKey: pem)) // trùng dấu vân tay
        XCTAssertEqual(s.keys.count, 1)
    }

    func testWipeAllRemovesEverything() throws {
        let s = store()
        let k = try s.generateKey(name: "k")
        _ = try s.addServer(name: "a", host: "h", port: 22, username: "u", auth: .key(keyID: k.id))
        s.setHostPin("SHA256:x", host: "h", port: 22)
        s.wipeAll()
        XCTAssertTrue(s.servers.isEmpty); XCTAssertTrue(s.keys.isEmpty); XCTAssertNil(s.hostPin(host: "h", port: 22))
        XCTAssertNil(try secrets.read(service: ExternalStore.service, account: "key." + k.id))
    }
}
