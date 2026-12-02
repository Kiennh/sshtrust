import XCTest
import SSHTrustTerminal
import SSHTrustKit
@testable import SSHTrustiOSCore

@MainActor
final class TerminalPrepTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        IOSCoreLocalization.pinnedLanguage = "vi"
        TerminalLocalization.pinnedLanguage = "vi"
    }

    let profile = DeviceProfile(defaultName: "iPhone", osVersion: "iOS 17.4")

    func makeModel(_ b: FakeBackend, pattern: String = "*.corp.example", defaults: UserDefaults? = nil, managed: ManagedConfig? = nil) -> AppModel {
        let d = defaults ?? UserDefaults(suiteName: "t-" + UUID().uuidString)!
        var s = AppSettings(); s.caURL = "https://ca.example.com"; s.deviceID = "dev-1"; s.save(d)
        return AppModel(profile: profile, makeBackend: { _, _ in b }, resolveClient: fakeResolver(pattern: pattern), defaults: d, managed: managed, now: { fixtureNow })
    }

    func ready(_ b: FakeBackend) {
        b.deviceList = [device("dev-1", "active")]
        b.serverList = [srv(accounts: [MyAccount(account: "deploy", principal: "web1:deploy", via: "user")])]
    }

    func testPrepareProducesTargetWithPrincipalAccountAndPinnedCA() async {
        let b = FakeBackend(); ready(b)
        let m = makeModel(b)
        await m.start(runLoop: false)
        let t = await m.prepareTerminal(server: b.serverList[0], account: "deploy")
        XCTAssertEqual(t?.principal, "web1:deploy")
        XCTAssertEqual(t?.account, "deploy", "user SSH = account")
        XCTAssertEqual(t?.host, "10.0.0.5")
        XCTAssertEqual(t?.port, 22)
        XCTAssertEqual(t?.hostCA, fixtureHostCAKey)
        XCTAssertEqual(t?.hostPattern, "*.corp.example")
        XCTAssertEqual(t?.certificateLine, fixtureCert)
        XCTAssertEqual(b.signCalls, ["web1:deploy"], "chỉ xin đúng một principal <server>:<account>")
        XCTAssertEqual(m.banner?.kind, .info, "ghim lần đầu phải báo")
        XCTAssertNotNil(m.hostCAPin)
    }

    func testPrepareRefusesWhenHostPatternUnset() async {
        let b = FakeBackend(); ready(b)
        let m = makeModel(b, pattern: "")
        await m.start(runLoop: false)
        let t = await m.prepareTerminal(server: b.serverList[0], account: "deploy")
        XCTAssertNil(t)
        XCTAssertEqual(m.banner?.kind, .error)
        XCTAssertTrue(m.banner?.text.contains("mẫu host") == true)
        XCTAssertNil(m.hostCAPin, "không ghim khi bị từ chối")
    }

    func testPrepareRefusesBarePattern() async {
        let b = FakeBackend(); ready(b)
        let m = makeModel(b, pattern: "*")
        await m.start(runLoop: false)
        let t = await m.prepareTerminal(server: b.serverList[0], account: "deploy")
        XCTAssertNil(t)
    }

    func testPrepareRefusesWhenCAReturnsNoOrInvalidHostCA() async {
        for bad in [nil, "", "ssh-ed25519 AAAA", "ecdsa-sha2-nistp256 !!!"] as [String?] {
            let b = FakeBackend(); ready(b); b.hostCA = bad
            let m = makeModel(b)
            await m.start(runLoop: false)
            let t = await m.prepareTerminal(server: b.serverList[0], account: "deploy")
            XCTAssertNil(t, "hostCA=\(String(describing: bad))")
            XCTAssertEqual(m.banner?.kind, .error)
        }
    }

    func testPrepareRefusesWhenHostCAChangedAfterPin() async {
        let d = UserDefaults(suiteName: "t-" + UUID().uuidString)!
        let b = FakeBackend(); ready(b)
        let m = makeModel(b, defaults: d)
        await m.start(runLoop: false)
        let first = await m.prepareTerminal(server: b.serverList[0], account: "deploy")
        XCTAssertNotNil(first)
        // CA đổi host CA (hoặc bị giả mạo): cùng kho ghim, khóa khác.
        let b2 = FakeBackend(); ready(b2)
        b2.hostCA = String(SoftwareSigningKey.ephemeral().publicKey.authorizedKey.dropLast())
        let m2 = makeModel(b2, defaults: d)
        await m2.start(runLoop: false)
        let second = await m2.prepareTerminal(server: b2.serverList[0], account: "deploy")
        XCTAssertNil(second)
        XCTAssertTrue(m2.banner?.text.contains("ĐỔI") == true)
    }

    func testManagedFingerprintMismatchRefused() async {
        let b = FakeBackend(); ready(b)
        let m = makeModel(b, managed: ManagedConfig(hostCAFingerprint: "SHA256:" + String(repeating: "A", count: 43)))
        await m.start(runLoop: false)
        let t = await m.prepareTerminal(server: b.serverList[0], account: "deploy")
        XCTAssertNil(t)
        XCTAssertTrue(m.banner?.text.contains("cấp sẵn") == true)
    }

    func testManagedFingerprintMatchAccepted() async {
        let b = FakeBackend(); ready(b)
        let m = makeModel(b, managed: ManagedConfig(hostCAFingerprint: fixtureHostCAKey.fingerprint))
        await m.start(runLoop: false)
        let t = await m.prepareTerminal(server: b.serverList[0], account: "deploy")
        XCTAssertNotNil(t)
        XCTAssertNil(m.hostCAPin, "có fingerprint cấp sẵn thì không TOFU")
    }

    func testPrepareFailsWhenNoAccessToAccount() async {
        let b = FakeBackend(); ready(b)
        let m = makeModel(b)
        await m.start(runLoop: false)
        let t = await m.prepareTerminal(server: b.serverList[0], account: "root")
        XCTAssertNil(t)
        XCTAssertTrue(b.signCalls.isEmpty, "không xin cert khi không có quyền account")
    }

    func testBackendWithoutSigningKeySupportFails() async {
        let b = FakeBackend(); ready(b); b.signingKey = nil
        let m = makeModel(b)
        await m.start(runLoop: false)
        let t = await m.prepareTerminal(server: b.serverList[0], account: "deploy")
        XCTAssertNil(t)
        XCTAssertEqual(m.banner?.kind, .error)
    }
}
