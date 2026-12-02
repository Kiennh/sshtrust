import CryptoKit
import XCTest
import SSHTrustKit
@testable import SSHTrustMacCore

final class KeyStoreSelectionTests: XCTestCase {
    func C(_ p: Bool, _ a: Bool, _ d: String, _ e: String) -> KeyStoreSelection.Choice {
        KeyStoreSelection.choose(prefer: p, secureEnclaveAvailable: a, deviceID: d, enrolledProtection: e)
    }

    func testFreshDeviceFollowsPreferenceAndAvailability() {
        XCTAssertEqual(C(true, true, "", "").protection, .secureEnclave)
        XCTAssertEqual(C(true, false, "", "").protection, .software)
        XCTAssertEqual(C(false, true, "", "").protection, .software)
        XCTAssertEqual(C(false, false, "", "").protection, .software)
        XCTAssertTrue(C(true, true, "", "").reason.contains("Secure Enclave"))
    }

    func testEnrolledDeviceNeverSwitches() {
        MacLocalization.$localeOverride.withValue(Locale(identifier: "vi")) {
        XCTAssertEqual(C(true, true, "dev-1", "software").protection, .software)
        XCTAssertEqual(C(true, true, "dev-1", "").protection, .software, "bản cũ chưa ghi loại khóa = phần mềm")
        XCTAssertTrue(C(true, true, "dev-1", "software").reason.contains("Quên thiết bị"))
        XCTAssertEqual(C(false, false, "dev-1", "secure_enclave").protection, .secureEnclave)
        XCTAssertEqual(C(true, true, "dev-1", "garbage").protection, .software)
    }
    }

    func testSettingsRoundTripAndDefaults() {
        let d = UserDefaults(suiteName: "t-" + UUID().uuidString)!
        XCTAssertTrue(AppSettings.load(d).preferSecureEnclave, "mặc định ưu tiên SE")
        XCTAssertEqual(AppSettings.load(d).keyProtection, "")
        var s = AppSettings(); s.preferSecureEnclave = false; s.keyProtection = "secure_enclave"; s.save(d)
        XCTAssertFalse(AppSettings.load(d).preferSecureEnclave)
        XCTAssertEqual(AppSettings.load(d).keyProtection, "secure_enclave")
    }

    func testMakeStoreTypesAndSEBlobsLiveInSEKeysDir() {
        let dir = tempDir()
        var s = AppSettings()
        XCTAssertEqual(KeyStoreSelection.makeStore(settings: s, dir: dir, secureEnclaveAvailable: true).protection, .secureEnclave)
        XCTAssertEqual(KeyStoreSelection.makeStore(settings: s, dir: dir, secureEnclaveAvailable: false).protection, .software)
        s.deviceID = "d"; s.keyProtection = "software"
        XCTAssertEqual(KeyStoreSelection.makeStore(settings: s, dir: dir, secureEnclaveAvailable: true).protection, .software)
        XCTAssertEqual(dir.seKeysDir.lastPathComponent, "se-keys")
    }

    func testKeyStatusLabels() {
        var s = AppSettings()
        XCTAssertEqual(KeyStatus(settings: s, secureEnclaveAvailable: true).protection, .secureEnclave)
        XCTAssertFalse(KeyStatus(settings: s, secureEnclaveAvailable: true).enrolled)
        s.deviceID = "d"; s.keyProtection = "secure_enclave"
        let st = KeyStatus(settings: s, secureEnclaveAvailable: false)
        XCTAssertTrue(st.enrolled); XCTAssertTrue(st.label.hasPrefix("Secure Enclave"))
        XCTAssertTrue(KeyStatus.attestationNote.contains("attestation") && KeyStatus.attestationNote.contains("prod"))
    }

    func testAttestationLineNeverPromisesProdUntilCAConfirms() {
        MacLocalization.$localeOverride.withValue(Locale(identifier: "vi")) {
        let se = KeyStatus(protection: .secureEnclave, enrolled: true, reason: "")
        let sw = KeyStatus(protection: .software, enrolled: true, reason: "")
        for a: Bool? in [nil, false] {
            let t = se.attestationLine(attested: a)
            XCTAssertTrue(t.contains("quản trị viên xác nhận thủ công"), t)
            XCTAssertTrue(t.contains("không vào prod"), t)
        }
        let ok = se.attestationLine(attested: true)
        XCTAssertTrue(ok.contains("đã ghi nhận") && ok.contains("grant và MFA"), ok)
        XCTAssertFalse(ok.contains("không vào prod"))
        for a: Bool? in [nil, false, true] { XCTAssertTrue(sw.attestationLine(attested: a).contains("không cấp server prod")) }
    }
    }
}

final class SSHCommandAgentTests: XCTestCase {
    func testAgentBranchArgs() throws {
        let a = try SSHCommand.args(.init(server: srv(), account: "deploy", keyPath: "/s/id_ecdsa", certPath: "/s/c-cert.pub",
                                          agentSocket: "/s/run/agent.sock"))
        // IdentityFile = file chứng chỉ (xem chú thích của SSHCommand.args); không dùng khóa riêng, không CertificateFile.
        XCTAssertEqual(a, ["-p", "22", "-l", "deploy", "-o", "IdentityAgent=/s/run/agent.sock", "-o", "ForwardAgent=no", "-o", "IdentitiesOnly=yes",
                           "-o", "IdentityFile=/s/c-cert.pub", "--", "10.0.0.5"])
        XCTAssertFalse(a.joined().contains("id_ecdsa"))
    }

    func testAgentBranchNeverForwardsAgent() throws {
        let a = try SSHCommand.args(.init(server: srv(), account: "deploy", keyPath: "/k", certPath: "/c", agentSocket: "/s/run/agent.sock"))
        let i = try XCTUnwrap(a.firstIndex(of: "ForwardAgent=no"))
        XCTAssertEqual(a[i - 1], "-o")
        XCTAssertEqual(a.filter { $0.lowercased().hasPrefix("forwardagent") }, ["ForwardAgent=no"])
        XCTAssertLessThan(i, try XCTUnwrap(a.firstIndex(of: "--")))
        // Cũng nằm trong lệnh hiển thị và script Terminal.
        XCTAssertTrue(SSHCommand.displayCommand(args: a).contains("'ForwardAgent=no'"))
        XCTAssertTrue(SSHCommand.terminalScript(args: a, title: "t").contains("'ForwardAgent=no'"))
    }

    func testSoftwareBranchUnchanged() throws {
        let a = try SSHCommand.args(.init(server: srv(), account: "deploy", keyPath: "/k", certPath: "/c"))
        XCTAssertFalse(a.contains(where: { $0.hasPrefix("IdentityAgent") }))
    }

    func testAgentSocketIsValidatedLikeOtherPaths() throws {
        func args(_ sock: String) throws -> [String] {
            try SSHCommand.args(.init(server: srv(), account: "deploy", keyPath: "/k", certPath: "/c", agentSocket: sock))
        }
        let a = try args("/App Support/run/a%b.sock")
        XCTAssertTrue(a.contains("IdentityAgent=\"/App Support/run/a%%b.sock\""))     // cùng quy tắc nháy/escape
        for bad in ["none", "SSH_AUTH_SOCK", "run/agent.sock", "/a\"b", "/a\nb", "/a$HOME/b", "/a${X}", "", "$SSH_AUTH_SOCK"] {
            XCTAssertThrowsError(try args(bad), bad)
        }
    }

    func testTerminalScriptQuotesAgentPath() throws {
        let a = try SSHCommand.args(.init(server: srv(), account: "deploy", keyPath: "/k", certPath: "/c", agentSocket: "/it's/run/agent.sock"))
        let s = SSHCommand.terminalScript(args: a, title: "t")
        XCTAssertTrue(s.contains("'IdentityAgent=/it'\\''s/run/agent.sock'"), s)
    }
}

final class SecureEnclaveConnectorTests: XCTestCase {
    var dir: StateDir!
    var be: FakeBackend!
    var agent: FakeAgent!
    override func setUp() { dir = tempDir(); be = FakeBackend(); be.keyProtection = .secureEnclave; agent = FakeAgent() }
    override func tearDown() { dir.wipe(); try? FileManager.default.removeItem(at: dir.url) }

    func connector() -> Connector {
        Connector(backend: be, dir: dir, hostPattern: fixtureHostPattern, agent: agent, revocation: fixtureRevocation, now: { fixtureNow })
    }
    let server2 = srv(accounts: [acct("root"), acct("deploy")])

    func testSecureEnclavePathUsesAgentAndWritesNoPrivateKey() async throws {
        let p = try await connector().prepare(server: server2, account: "deploy", deviceID: "dev-1")
        XCTAssertEqual(be.pemCalls, 0, "không xuất PEM")
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.keyPath), "không ghi id_ecdsa")
        XCTAssertTrue(agent.running)
        XCTAssertEqual(agent.registered.count, 1)
        XCTAssertEqual(agent.registered[0].keyID, "kien@d-7f3a")
        // Đối số ssh.
        let sock = try XCTUnwrap(p.args.firstIndex(of: "IdentityAgent=" + agent.socketPath))
        XCTAssertEqual(p.args[sock - 1], "-o")
        XCTAssertTrue(p.args.contains("IdentitiesOnly=yes"))
        XCTAssertTrue(p.args.contains("IdentityFile=" + (try dir.certPath(server: "web1", account: "deploy"))))
        XCTAssertFalse(p.args.contains("IdentityFile=" + dir.keyPath))
        XCTAssertFalse(p.args.contains(where: { $0.hasPrefix("CertificateFile=") }))
        XCTAssertTrue(FileManager.default.fileExists(atPath: try dir.certPath(server: "web1", account: "deploy")))
        XCTAssertEqual(be.signCalls, ["web1:deploy"])
    }

    /// Thiết bị enroll bằng bản cũ có chứng chỉ trên khóa `id_se`; nay khóa SSH là khóa thiết bị nên chứng chỉ cũ không còn
    /// khớp khóa và phải được xin lại (chứng chỉ mới được nạp vào agent).
    func testCertOnLegacyUserKeyIsReissuedForDeviceKey() async throws {
        let legacyKey = try SSHPublicKey(x963: try XCTUnwrap(SSHCertificate(authorizedKey: fixtureCert).ecdsaPoint))
        let deviceKey = SSHPublicKey(P256.Signing.PrivateKey().publicKey)
        XCTAssertNotEqual(legacyKey, deviceKey)
        // Bước 1: bản cũ đã xin chứng chỉ cho id_se.
        be.pub = legacyKey
        let first = try await connector().prepare(server: server2, account: "deploy", deviceID: "dev-1")
        XCTAssertTrue(first.issuedNewCert); XCTAssertEqual(be.signCalls.count, 1)
        // Bước 2: bản mới, khóa SSH = khóa thiết bị (publicKey khác): chứng chỉ trên đĩa không khớp, xin lại.
        be.pub = deviceKey
        agent.stop()
        let second = try await connector().prepare(server: server2, account: "deploy", deviceID: "dev-1")
        XCTAssertTrue(second.issuedNewCert, "chứng chỉ trên khóa cũ không được dùng lại")
        XCTAssertEqual(be.signCalls, ["web1:deploy", "web1:deploy"])
        XCTAssertEqual(agent.registered.count, 1)
        // Bước 3: cùng khóa thì dùng lại, không xin thêm (chứng chỉ giả của FakeBackend vẫn mang khóa cũ nên khớp lại khi be.pub = legacyKey).
        be.pub = legacyKey
        let third = try await connector().prepare(server: server2, account: "deploy", deviceID: "dev-1")
        XCTAssertFalse(third.issuedNewCert)
    }

    func testReusedCertIsStillRegisteredWithAgent() async throws {
        _ = try await connector().prepare(server: server2, account: "deploy", deviceID: "dev-1")
        agent.stop()                                            // app khởi động lại: agent trống
        let p2 = try await connector().prepare(server: server2, account: "deploy", deviceID: "dev-1")
        XCTAssertFalse(p2.issuedNewCert)
        XCTAssertEqual(be.signCalls.count, 1)
        XCTAssertEqual(agent.registered.count, 1)
        XCTAssertTrue(agent.running)
    }

    func testSoftwareKeysKeepOldBehaviourEvenIfAgentPresent() async throws {
        be.keyProtection = .software
        let p = try await connector().prepare(server: server2, account: "deploy", deviceID: "dev-1")
        XCTAssertEqual(be.pemCalls, 1)
        XCTAssertTrue(FileManager.default.fileExists(atPath: dir.keyPath))
        XCTAssertTrue(agent.registered.isEmpty); XCTAssertFalse(agent.running)
        XCTAssertFalse(p.args.contains(where: { $0.hasPrefix("IdentityAgent") }))
        XCTAssertTrue(p.args.contains("CertificateFile=" + (try dir.certPath(server: "web1", account: "deploy"))))
    }

    func testMissingOrFailingAgentGivesVietnameseError() async {
        let noAgent = Connector(backend: be, dir: dir, hostPattern: fixtureHostPattern, agent: nil, revocation: fixtureRevocation, now: { fixtureNow })
        do { _ = try await noAgent.prepare(server: server2, account: "deploy", deviceID: "d"); XCTFail() }
        catch let e as ConnectError { XCTAssertTrue(e.message.contains("agent")) } catch { XCTFail("\(error)") }
        agent.registerError = AgentError(message: "khóa khác")
        do { _ = try await connector().prepare(server: server2, account: "deploy", deviceID: "d"); XCTFail() }
        catch let e as ConnectError { XCTAssertTrue(e.message.contains("khóa khác")) } catch { XCTFail("\(error)") }
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.keyPath))
    }
}

@MainActor
final class SecureEnclaveAppModelTests: XCTestCase {
    var home: URL!
    var dir: StateDir!
    var be: FakeBackend!
    var agent: FakeAgent!
    var launcher: FakeLauncher!
    var defaults: UserDefaults!

    override func setUp() async throws {
        home = tempHome()
        try writeProfiles(home, [(name: "trust", url: "https://ca.example")], default: "trust")
        dir = ProfileLayout.stateDir(home: home, profile: "trust")
        be = FakeBackend(); agent = FakeAgent(); launcher = FakeLauncher()
        defaults = UserDefaults(suiteName: "t-" + UUID().uuidString)
    }
    override func tearDown() async throws { try? FileManager.default.removeItem(at: home) }

    func model(_ makes: (() -> Void)? = nil) -> AppModel {
        let b = be!, ag = agent!
        return AppModel(makeBackend: { _, _ in makes?(); return b }, home: home, launcher: launcher,
                        makeAgent: { _ in ag }, defaults: defaults,
                        hostPattern: { _ in fixtureHostPattern }, revocation: fixtureRevocation, now: { fixtureNow })
    }

    func testEnrollRecordsKeyProtectionAndAgentStartsOnlyForSE() async throws {
        be.session = true; be.keyProtection = .secureEnclave
        be.deviceList = [device("dev-1", "pending")]
        let m = model()
        await m.start(runLoop: false)
        XCTAssertTrue(agent.running, "agent khởi động cùng app khi khóa là SE")
        XCTAssertEqual(agent.providerSet, 1)
        await m.enroll(name: "Mac")
        XCTAssertEqual(m.settings.keyProtection, "secure_enclave")
        XCTAssertEqual(ConfigFile(dir: dir.url).overlay(AppSettings()).keyProtection, "secure_enclave", "ghi vào config.json của CA")

        let sw = FakeBackend(); sw.keyProtection = .software
        let a2 = FakeAgent(); a2.running = true
        let m2 = AppModel(makeBackend: { _, _ in sw }, home: home, launcher: launcher, makeAgent: { _ in a2 },
                          defaults: UserDefaults(suiteName: "t-" + UUID().uuidString)!, now: { fixtureNow })
        await m2.start(runLoop: false)
        XCTAssertFalse(a2.running, "khóa phần mềm không cần agent")
    }

    func testAgentFailureDoesNotBreakStartup() async {
        be.keyProtection = .secureEnclave
        agent.ensureError = AgentError(message: "x")
        let m = model()
        await m.start(runLoop: false)
        XCTAssertEqual(m.stage, .needsEnroll)
        XCTAssertNil(m.banner)
    }

    func testSignOutStopsAgentAndNeverWritesPrivateKey() async throws {
        be.keyProtection = .secureEnclave
        be.deviceList = [device("dev-1", "active")]; be.serverList = [srv()]
        try writeConfig(home, "trust", url: "https://ca.example", deviceID: "dev-1", keyProtection: "secure_enclave")
        let m = model()
        await m.start(runLoop: false)
        let e = ServerEntry(profile: "trust", server: srv())
        await m.connect(server: e, account: "deploy")
        XCTAssertEqual(agent.registered.count, 1)
        let stopsBefore = agent.stops
        await m.signOut()
        XCTAssertGreaterThan(agent.stops, stopsBefore)
        XCTAssertFalse(agent.running)
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.keyPath))
    }

    func testForgetDeviceClearsProtectionAndRebuildsBackend() async throws {
        be.keyProtection = .secureEnclave
        be.deviceList = [device("dev-1", "active")]
        try writeConfig(home, "trust", url: "https://ca.example", deviceID: "dev-1", keyProtection: "secure_enclave")
        var makes = 0
        let m = model { makes += 1 }
        await m.start(runLoop: false)
        XCTAssertEqual(makes, 1)
        await m.forgetDevice()
        XCTAssertTrue(be.keysDeleted)
        XCTAssertEqual(m.settings.keyProtection, "")
        XCTAssertEqual(ConfigFile(dir: dir.url).overlay(AppSettings()).keyProtection, "")
        XCTAssertEqual(makes, 2, "dựng lại backend để chọn lại loại khóa theo cài đặt")
    }

    /// Đổi tùy chọn Secure Enclave không đổi loại khóa đã ghi của thiết bị đã đăng ký.
    func testPreferenceChangeDoesNotChangeEnrolledKeyProtection() async throws {
        be.keyProtection = .secureEnclave
        be.deviceList = [device("dev-1", "active")]
        try writeConfig(home, "trust", url: "https://ca.example", deviceID: "dev-1", keyProtection: "secure_enclave")
        let m = model()
        await m.start(runLoop: false)
        XCTAssertTrue(m.settings.preferSecureEnclave)
        await m.setPreferSecureEnclave(false)
        XCTAssertEqual(m.settings.keyProtection, "secure_enclave")
        XCTAssertFalse(m.settings.preferSecureEnclave)
        XCTAssertFalse(AppSettings.load(defaults).preferSecureEnclave, "tùy chọn chung được nhớ")
        XCTAssertEqual(m.settings.deviceID, "dev-1")
    }
}

final class StateDirAgentTests: XCTestCase {
    func testPurgeOldScriptsNeverRemovesAgentSocketOrOtherRunFiles() throws {
        let dir = tempDir(); defer { try? FileManager.default.removeItem(at: dir.url) }
        let run = dir.url.appendingPathComponent("run")
        try FileManager.default.createDirectory(at: run, withIntermediateDirectories: true)
        for n in ["agent.sock", "other.txt", "connect-1.command"] { try Data("x".utf8).write(to: run.appendingPathComponent(n)) }
        dir.purgeOldScripts(olderThan: -1)       // mọi thứ đều "cũ"
        XCTAssertTrue(FileManager.default.fileExists(atPath: run.appendingPathComponent("agent.sock").path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: run.appendingPathComponent("other.txt").path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: run.appendingPathComponent("connect-1.command").path))
    }

    func testWipeRemovesRunButKeepsSEKeyBlobs() throws {
        let dir = tempDir(); defer { try? FileManager.default.removeItem(at: dir.url) }
        try FileIO.writeAtomic(Data("blob".utf8), to: dir.seKeysDir.appendingPathComponent("id_se"), mode: 0o600)
        try FileIO.writeAtomic(Data("x".utf8), to: URL(fileURLWithPath: dir.agentSocketPath), mode: 0o600)
        dir.wipe()
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.agentSocketPath))
        XCTAssertTrue(FileManager.default.fileExists(atPath: dir.seKeysDir.appendingPathComponent("id_se").path),
                      "đăng xuất giữ khóa thiết bị (chỉ 'Quên thiết bị' mới xóa)")
    }
}
