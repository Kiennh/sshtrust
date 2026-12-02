import XCTest
import SSHTrustTerminal
import SSHTrustKit
@testable import SSHTrustiOSCore

@MainActor
final class CoreTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        IOSCoreLocalization.pinnedLanguage = "vi"
        TerminalLocalization.pinnedLanguage = "vi"
    }

    let profile = DeviceProfile(defaultName: "iPhone của Kien", osVersion: "iOS 17.4")

    func makeModel(_ b: FakeBackend, compat: Bool = false, pattern: String = "*.corp.example") -> AppModel {
        let d = UserDefaults(suiteName: "t-" + UUID().uuidString)!
        var s = AppSettings(); s.caURL = "https://ca.example.com"; s.deviceID = "dev-1"; s.compatMode = compat; s.save(d)
        return AppModel(profile: profile, makeBackend: { _, _ in b }, resolveClient: fakeResolver(pattern: pattern), defaults: d, now: { fixtureNow })
    }

    func testStageResolve() {
        let r = Stage.resolve
        XCTAssertEqual(r(false, "d", [device("d", "active")], nil), .signedOut)
        XCTAssertEqual(r(true, "", [], nil), .needsEnroll)
        XCTAssertEqual(r(true, "d", [device("d", "pending")], nil), .pending(deviceID: "d"))
        XCTAssertEqual(r(true, "d", [device("d", "active")], nil), .ready(deviceID: "d"))
        XCTAssertEqual(r(true, "d", [device("d", "revoked")], nil), .revoked(deviceID: "d"))
        XCTAssertEqual(r(true, "d", [device("x", "active")], nil), .needsEnroll)
        XCTAssertEqual(r(true, "d", nil, .ready(deviceID: "d")), .ready(deviceID: "d"))
    }

    func testSettingsDefaultsAndCompatOff() {
        let d = UserDefaults(suiteName: "t-" + UUID().uuidString)!
        var s = AppSettings.load(d)
        XCTAssertFalse(s.compatMode, "chế độ tương thích phải mặc định TẮT")
        s.caURL = "https://ca.example.com"
        XCTAssertNoThrow(try s.validate())
        s.compatMode = true; s.save(d)
        XCTAssertTrue(AppSettings.load(d).compatMode)
        s.caURL = "ftp://x"; XCTAssertThrowsError(try s.validate())
    }

    func testValidation() {
        XCTAssertNoThrow(try Validation.validate(srv()))
        XCTAssertThrowsError(try Validation.validate(srv("../etc")))
        XCTAssertThrowsError(try Validation.validate(srv(host: "-oProxyCommand=x")))
        XCTAssertThrowsError(try Validation.validate(srv(accounts: [MyAccount(account: "Root;", principal: "x", via: "user")])))
        XCTAssertEqual(Validation.clean("a\u{1B}[31mb"), "a [31mb")
    }

    func testEnrollSendsNameAndBecomesPending() async {
        let b = FakeBackend(); b.deviceList = [device("dev-1", "pending")]
        let m = makeModel(b)
        await m.start(runLoop: false)
        XCTAssertEqual(m.stage, .pending(deviceID: "dev-1"))
        XCTAssertEqual(m.defaultDeviceName, "iPhone của Kien")
        await m.enroll(name: "  máy  ")
        XCTAssertEqual(b.enrolledNames, ["máy"])
        await m.enroll(name: "   ")
        XCTAssertEqual(b.enrolledNames.count, 1)
        XCTAssertEqual(m.banner?.kind, .error)
    }

    func testPendingBecomesReadyOnTick() async {
        let b = FakeBackend(); b.deviceList = [device("dev-1", "pending")]
        let m = makeModel(b)
        await m.start(runLoop: false)
        XCTAssertTrue(m.stage.isPending)
        b.deviceList = [device("dev-1", "active")]; b.serverList = [srv()]
        await m.tick()
        XCTAssertTrue(m.stage.isReady)
        await m.refreshServers()
        XCTAssertEqual(m.rows.map { $0.account.account }, ["deploy"])
        m.query = "nope"; XCTAssertTrue(m.rows.isEmpty)
        m.query = "web"; XCTAssertEqual(m.rows.count, 1)
    }

    func testRefreshServersSendsDeviceIDAndWarnsWhenUnrecognized() async {
        let b = FakeBackend(); b.deviceList = [device("dev-1", "active")]; b.serverList = [srv()]
        let m = makeModel(b)
        await m.start(runLoop: false)
        await m.refreshServers()
        XCTAssertEqual(Set(b.serversDeviceIDs), ["dev-1"])
        XCTAssertNil(m.banner)

        b.serversUnrecognized = true
        await m.refreshServers(quiet: true)
        XCTAssertNil(m.banner) // quiet: không cảnh báo
        await m.refreshServers()
        XCTAssertEqual(m.servers.count, 1)
        XCTAssertEqual(m.banner?.kind, .info)
        XCTAssertTrue(m.banner?.text.contains("dev-1") == true)
        XCTAssertFalse(m.banner?.text.isEmpty ?? true)
    }

    func testRequestCertUsesServerColonAccountAndReuses() async {
        let b = FakeBackend(); b.deviceList = [device("dev-1", "active")]
        b.serverList = [srv(accounts: [MyAccount(account: "deploy", principal: "web1:deploy", via: "user")])]
        let m = makeModel(b)
        await m.start(runLoop: false)
        let h = await m.requestCert(server: b.serverList[0], account: "deploy")
        XCTAssertEqual(h?.principal, "web1:deploy")
        XCTAssertEqual(b.signCalls, ["web1:deploy"])
        XCTAssertEqual(h?.cert.keyID, "kien@d-7f3a")
        _ = await m.requestCert(server: b.serverList[0], account: "deploy")
        XCTAssertEqual(b.signCalls.count, 1, "cert còn hạn thì dùng lại")
    }

    func testRequestCertRejectsWrongPrincipal() async {
        let b = FakeBackend(); b.deviceList = [device("dev-1", "active")]
        let s = srv("db1", accounts: [MyAccount(account: "app", principal: "db1:app", via: "user")])
        b.serverList = [s]
        let m = makeModel(b)
        await m.start(runLoop: false)
        let h = await m.requestCert(server: s, account: "app") // fixture cert chỉ có web1:*
        XCTAssertNil(h)
        XCTAssertEqual(m.banner?.kind, .error)
    }

    func testCompatExportOffByDefaultAndOn() async throws {
        let b = FakeBackend(); b.deviceList = [device("dev-1", "active")]; b.serverList = [srv()]
        let off = makeModel(b)
        await off.start(runLoop: false)
        let offBundle = await off.exportBundle(server: b.serverList[0], account: "deploy")
        XCTAssertNil(offBundle)
        XCTAssertTrue(b.exportCalls.isEmpty, "tắt thì không được sinh khóa")

        let on = makeModel(b, compat: true)
        await on.start(runLoop: false)
        let got = await on.exportBundle(server: b.serverList[0], account: "deploy")
        let bundle = try XCTUnwrap(got)
        XCTAssertTrue(bundle.privateKeyPEM.hasPrefix("-----BEGIN OPENSSH PRIVATE KEY-----"))
        XCTAssertTrue(bundle.certificate.hasPrefix("ecdsa-sha2-nistp256-cert-v01@openssh.com "))
        XCTAssertEqual(bundle.knownHosts, "@cert-authority *.corp.example " + fixtureHostCA)
        XCTAssertNil(bundle.knownHostsIssue)
        XCTAssertEqual(bundle.stem, "sshtrust_web1_deploy")
    }

    func testKnownHostsLineRejectsInjection() {
        XCTAssertNil(CompatBundle.knownHostsLine(hostCA: fixtureHostCA + "\n@cert-authority * x", pattern: "*.corp"))
        XCTAssertNil(CompatBundle.knownHostsLine(hostCA: fixtureHostCA, pattern: "a b"))
        XCTAssertNil(CompatBundle.knownHostsLine(hostCA: nil, pattern: "*.corp"))
        XCTAssertNil(CompatBundle.knownHostsLine(hostCA: fixtureHostCA, pattern: "*"))
    }

    func testSignOutClearsMemory() async {
        let b = FakeBackend(); b.deviceList = [device("dev-1", "active")]; b.serverList = [srv()]
        let m = makeModel(b, compat: true)
        await m.start(runLoop: false)
        _ = await m.requestCert(server: b.serverList[0], account: "deploy")
        await m.signOut()
        XCTAssertEqual(m.stage, .signedOut)
        XCTAssertTrue(m.held.isEmpty); XCTAssertTrue(m.servers.isEmpty); XCTAssertTrue(b.loggedOut)
    }

    func testSignOutWipesMemoryEvenWhenServerLogoutFails() async {
        let b = FakeBackend(); b.deviceList = [device("dev-1", "active")]; b.serverList = [srv()]
        b.logoutError = OIDCError.cancelled
        let m = makeModel(b, compat: true)
        await m.start(runLoop: false)
        _ = await m.requestCert(server: b.serverList[0], account: "deploy")
        await m.signOut()
        XCTAssertEqual(m.stage, .signedOut)
        XCTAssertTrue(m.held.isEmpty); XCTAssertTrue(m.servers.isEmpty); XCTAssertTrue(b.loggedOut)
    }

    func testSessionExpiredReturnsToSignedOut() async {
        let b = FakeBackend(); b.deviceList = [device("dev-1", "active")]; b.serverList = [srv()]
        b.signError = CAError.loginRequired("hết phiên")
        let m = makeModel(b)
        await m.start(runLoop: false)
        _ = await m.requestCert(server: b.serverList[0], account: "deploy")
        XCTAssertEqual(m.stage, .signedOut)
    }
}

// CA sập (5xx hoặc mất mạng): giữ/dùng danh sách đã lưu, kể cả khởi động nguội; 4xx không bị che.
@MainActor
final class OfflineServersTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        IOSCoreLocalization.pinnedLanguage = "vi"
        TerminalLocalization.pinnedLanguage = "vi"
    }

    let profile = DeviceProfile(defaultName: "iPhone", osVersion: "iOS 17.4")

    func model(_ b: FakeBackend, _ d: UserDefaults) -> AppModel {
        var s = AppSettings(); s.caURL = "https://ca.example.com"; s.deviceID = "dev-1"; s.save(d)
        return AppModel(profile: profile, makeBackend: { _, _ in b }, resolveClient: fakeResolver(pattern: "*.corp.example"),
                        defaults: d, now: { fixtureNow })
    }

    func testColdStartWithCA502UsesSavedList() async {
        let d = UserDefaults(suiteName: "t-" + UUID().uuidString)!
        let b = FakeBackend(); b.deviceList = [device("dev-1", "active")]; b.serverList = [srv()]
        let m1 = model(b, d)
        await m1.start(runLoop: false)
        XCTAssertEqual(m1.servers.count, 1)

        // Khởi động lại khi CA trả 502 ở mọi endpoint.
        b.failure = CAError.http(method: "GET", path: "/v1/devices", status: 502, message: "")
        let m2 = model(b, d)
        await m2.start(runLoop: false)
        XCTAssertTrue(m2.stage.isReady, "không tụt về chờ duyệt khi CA sập")
        XCTAssertEqual(m2.servers.count, 1)
        await m2.refreshServers()
        XCTAssertEqual(m2.banner?.kind, .info)
        XCTAssertFalse(m2.banner?.text.isEmpty ?? true, m2.banner?.text ?? "")
        XCTAssertEqual(m2.servers.count, 1)
    }

    func testClientErrorIsNotMasked() async {
        let d = UserDefaults(suiteName: "t-" + UUID().uuidString)!
        let b = FakeBackend(); b.deviceList = [device("dev-1", "active")]; b.serverList = [srv()]
        let m = model(b, d)
        await m.start(runLoop: false)
        b.serversFailure = CAError.http(method: "GET", path: "/v1/servers", status: 403, message: "forbidden")
        await m.refreshServers()
        XCTAssertEqual(m.banner?.kind, .error)
    }

    func testSignOutClearsSavedList() async {
        let d = UserDefaults(suiteName: "t-" + UUID().uuidString)!
        let b = FakeBackend(); b.deviceList = [device("dev-1", "active")]; b.serverList = [srv()]
        let m = model(b, d)
        await m.start(runLoop: false)
        await m.signOut()
        XCTAssertNil(ServerCache.load(d, caURL: "https://ca.example.com", deviceID: "dev-1"))
    }
}
