import XCTest
import SSHTrustKit
@testable import SSHTrustMacCore

@MainActor
final class AppModelTests: XCTestCase {
    var dir: StateDir!
    var be: FakeBackend!
    var launcher: FakeLauncher!
    var defaults: UserDefaults!

    override func setUp() async throws {
        dir = tempDir(); be = FakeBackend(); launcher = FakeLauncher()
        defaults = UserDefaults(suiteName: "t-" + UUID().uuidString)
    }
    override func tearDown() async throws { dir.wipe(); try? FileManager.default.removeItem(at: dir.url) }

    func model() -> AppModel {
        let b = be!
        return AppModel(makeBackend: { _ in b }, dir: dir, launcher: launcher, defaults: defaults,
                        hostPattern: { _ in fixtureHostPattern }, revocation: fixtureRevocation, now: { fixtureNow })
    }

    /// Kết nối trực tiếp không có KRL của Host CA: báo lỗi tiếng Việt, không mở Terminal, không xin chứng chỉ.
    func testDirectConnectRefusedWithoutHostKRL() async {
        be.deviceList = [device("dev-1", "active")]
        be.serverList = [srv()]
        defaults.set("dev-1", forKey: "sshtrust.deviceID")
        let m = AppModel(makeBackend: { _ in self.be }, dir: dir, launcher: launcher, defaults: defaults,
                         hostPattern: { _ in fixtureHostPattern }, now: { fixtureNow })
        await m.start(runLoop: false)
        await m.connect(server: srv(), account: "deploy")
        XCTAssertEqual(m.banner?.kind, .error)
        XCTAssertEqual(m.banner?.text, Connector.noRevocationMessage)
        XCTAssertTrue(launcher.opened.isEmpty)
        XCTAssertTrue(be.signCalls.isEmpty)
        let line = await m.sshCommandLine(server: srv(), account: "deploy")
        XCTAssertNil(line)
        XCTAssertTrue(be.signCalls.isEmpty)
    }

    func testOnboardingFlow() async {
        be.session = false
        let m = model()
        await m.start(runLoop: false)
        XCTAssertEqual(m.stage, .signedOut)
        XCTAssertEqual(m.tray, .signedOut)

        await m.signIn()                               // đăng nhập xong, chưa có thiết bị
        XCTAssertEqual(m.stage, .needsEnroll)

        await m.enroll(name: "  ")                     // tên rỗng bị từ chối
        XCTAssertEqual(be.enrolled, 0)
        XCTAssertEqual(m.banner?.kind, .error)

        be.deviceList = [device("dev-1", "pending")]
        await m.enroll(name: "Mac của Kiên")
        XCTAssertEqual(m.stage, .pending(deviceID: "dev-1"))
        XCTAssertEqual(m.tray, .pending)
        XCTAssertEqual(m.settings.deviceID, "dev-1")
        XCTAssertEqual(AppSettings.load(defaults).deviceID, "dev-1")   // lưu UserDefaults

        await m.tick()                                  // vẫn chờ
        XCTAssertEqual(m.stage, .pending(deviceID: "dev-1"))

        be.deviceList = [device("dev-1", "active")]     // admin duyệt
        be.serverList = [srv()]
        await m.tick()
        XCTAssertEqual(m.stage, .ready(deviceID: "dev-1"))
        await m.refreshServers(force: true)
        XCTAssertEqual(m.servers.count, 1)
        XCTAssertEqual(m.tray, .ready)
    }

    func testRevokedAndNetworkError() async {
        be.deviceList = [device("dev-1", "active")]
        defaults.set("dev-1", forKey: "sshtrust.deviceID")
        let m = model()
        await m.start(runLoop: false)
        XCTAssertTrue(m.stage.isReady)

        be.devicesError = CAError.network("offline")
        await m.refreshStatus()
        XCTAssertTrue(m.stage.isReady)                  // giữ trạng thái khi mất mạng
        XCTAssertEqual(m.banner?.kind, .error)

        be.devicesError = nil
        be.deviceList = [device("dev-1", "revoked")]
        await m.refreshStatus()
        XCTAssertEqual(m.stage, .revoked(deviceID: "dev-1"))
        await m.connect(server: srv(), account: "deploy")    // không kết nối khi chưa ready
        XCTAssertTrue(launcher.opened.isEmpty)
    }

    func testSessionExpiryReturnsToSignedOut() async {
        be.deviceList = [device("dev-1", "active")]
        defaults.set("dev-1", forKey: "sshtrust.deviceID")
        let m = model()
        await m.start(runLoop: false)
        be.devicesError = OIDCError.loginRequired("phiên hết hạn")
        await m.refreshStatus()
        XCTAssertEqual(m.stage, .signedOut)
    }

    func testCommandLineIssuesCertWithoutOpeningTerminal() async throws {
        be.deviceList = [device("dev-1", "active")]
        be.serverList = [srv()]
        defaults.set("dev-1", forKey: "sshtrust.deviceID")
        let m = model()
        await m.start(runLoop: false)
        let cmd = await m.sshCommandLine(server: srv(), account: "deploy")
        let line = try XCTUnwrap(cmd)
        XCTAssertTrue(line.hasPrefix("'\(SSHCommand.sshProgram)' "), line)
        XCTAssertTrue(line.contains("'-l' 'deploy'"), line)
        XCTAssertTrue(line.contains("'IdentitiesOnly=yes'"), line)
        XCTAssertTrue(launcher.opened.isEmpty)
        XCTAssertEqual(be.signCalls, ["web1:deploy"])
        XCTAssertNil(m.banner)
    }

    func testConnectOpensTerminalAndSearch() async {
        be.deviceList = [device("dev-1", "active")]
        be.serverList = [srv(), srv("db1", host: "10.0.0.9", env: "prod", accounts: [acct("ops", sensitive: true)])]
        defaults.set("dev-1", forKey: "sshtrust.deviceID")
        let m = model()
        await m.start(runLoop: false)
        XCTAssertEqual(m.visibleServers.map(\.name), ["web1", "db1"])
        m.query = "prod ops"
        XCTAssertEqual(m.visibleServers.map(\.name), ["db1"])
        XCTAssertTrue(m.needsMFA(m.visibleServers[0]))
        m.query = ""
        await m.connect(server: srv(), account: "deploy")
        XCTAssertEqual(launcher.opened.count, 1)
        XCTAssertEqual(be.signCalls, ["web1:deploy"])
        XCTAssertEqual(m.tray, .hasCert)
        XCTAssertNil(m.banner)
    }

    func testUnsafeServersAreHiddenAndCounted() async {
        be.deviceList = [device("dev-1", "active")]
        be.serverList = [srv(), srv("evil", host: "-oProxyCommand=x")]
        defaults.set("dev-1", forKey: "sshtrust.deviceID")
        let m = model()
        await m.start(runLoop: false)
        XCTAssertEqual(m.visibleServers.map(\.name), ["web1"])
        XCTAssertEqual(m.rejectedServerCount, 1)
    }

    func testRefreshServersSendsDeviceIDAndWarnsWhenUnrecognized() async throws {
        be.deviceList = [device("dev-1", "active")]
        be.serverList = [srv()]
        defaults.set("dev-1", forKey: "sshtrust.deviceID")
        let m = model()
        await m.start(runLoop: false)
        await m.refreshServers(force: true)
        XCTAssertEqual(Set(be.serversDeviceIDs), ["dev-1"])
        XCTAssertNotEqual(m.banner?.text.contains("không nhận thiết bị"), true)

        be.serversUnrecognized = true
        await m.refreshServers(force: true, quiet: true)
        XCTAssertNotEqual(m.banner?.text.contains("không nhận thiết bị"), true)   // quiet: không cảnh báo
        await m.refreshServers(force: true)
        XCTAssertEqual(m.servers.count, 1)
        XCTAssertEqual(m.banner?.kind, .info)
        XCTAssertTrue(m.banner?.text.contains("dev-1") == true && m.banner?.text.contains("đăng ký lại") == true)
    }

    func testSignOutWipesLocalEvenWhenServerLogoutFails() async throws {
        be.deviceList = [device("dev-1", "active")]
        be.serverList = [srv()]
        defaults.set("dev-1", forKey: "sshtrust.deviceID")
        be.logoutError = OIDCError.cancelled
        let m = model()
        await m.start(runLoop: false)
        await m.connect(server: srv(), account: "deploy")
        await m.signOut()
        XCTAssertTrue(be.loggedOut)
        XCTAssertEqual(m.stage, .signedOut)
        XCTAssertTrue(m.servers.isEmpty)
        XCTAssertTrue(dir.allCerts().isEmpty)
    }

    func testSignOutClearsEverythingLocal() async throws {
        be.deviceList = [device("dev-1", "active")]
        be.serverList = [srv()]
        defaults.set("dev-1", forKey: "sshtrust.deviceID")
        let m = model()
        await m.start(runLoop: false)
        await m.connect(server: srv(), account: "deploy")
        XCTAssertNotNil(dir.loadServerCache(caURL: ""))
        XCTAssertFalse(dir.allCerts().isEmpty)
        await m.signOut()
        XCTAssertTrue(be.loggedOut)
        XCTAssertEqual(m.stage, .signedOut)
        XCTAssertTrue(m.servers.isEmpty)
        XCTAssertNil(dir.loadServerCache(caURL: ""))
        XCTAssertTrue(dir.allCerts().isEmpty)
        XCTAssertFalse(FileManager.default.fileExists(atPath: dir.keyPath))
        XCTAssertFalse(be.keysDeleted)                     // khóa Keychain giữ lại
        XCTAssertEqual(m.settings.deviceID, "dev-1")
        await m.forgetDevice()
        XCTAssertTrue(be.keysDeleted)
        XCTAssertEqual(m.settings.deviceID, "")
    }

    func testUnenrollRevokesAtCAThenForgets() async throws {
        be.deviceList = [device("dev-1", "active")]
        defaults.set("dev-1", forKey: "sshtrust.deviceID")
        let m = model()
        await m.start(runLoop: false)
        await m.unenroll()
        XCTAssertEqual(be.revoked, ["dev-1"])
        XCTAssertTrue(be.keysDeleted)
        XCTAssertEqual(m.settings.deviceID, "")
    }

    func testUnenrollKeepsKeyWhenCAFails() async throws {
        be.deviceList = [device("dev-1", "active")]
        defaults.set("dev-1", forKey: "sshtrust.deviceID")
        be.revokeError = CAError.network("down")
        let m = model()
        await m.start(runLoop: false)
        await m.unenroll()
        XCTAssertFalse(be.keysDeleted)
        XCTAssertEqual(m.settings.deviceID, "dev-1")
        XCTAssertEqual(m.banner?.kind, .error)
        be.revokeError = CAError.http(method: "POST", path: "/v1/devices/dev-1/revoke", status: 404, message: "not found")
        await m.unenroll()                                  // 404 = đã thu hồi
        XCTAssertTrue(be.keysDeleted)
    }

    func testUnenrollLocalOnlySkipsCA() async throws {
        defaults.set("dev-1", forKey: "sshtrust.deviceID")
        let m = model()
        await m.start(runLoop: false)
        await m.unenroll(localOnly: true)
        XCTAssertTrue(be.revoked.isEmpty)
        XCTAssertTrue(be.keysDeleted)
    }

    func testResolvedIssuerAndClientIDArePublishedFromBackend() async {
        be.issuerFromCA = "https://kc.example/realms/r"
        be.clientIDFromCA = "sshtrust-client"
        be.deviceList = [device("dev-1", "active")]
        defaults.set("dev-1", forKey: "sshtrust.deviceID")
        let m = model()
        await m.start(runLoop: false)
        XCTAssertEqual(m.resolvedIssuer, "https://kc.example/realms/r")
        XCTAssertEqual(m.resolvedClientID, "sshtrust-client")
    }

    func testSameCAKeepsDeviceAndSession() async throws {
        be.deviceList = [device("dev-1", "active")]
        defaults.set("dev-1", forKey: "sshtrust.deviceID")
        let m = model()
        await m.start(runLoop: false)
        var s = m.settings
        s.deviceName = "Mac mới"
        try await m.apply(settings: s)
        XCTAssertFalse(be.loggedOut, "không đổi CA thì không đăng xuất")
        XCTAssertEqual(m.settings.deviceID, "dev-1")
        XCTAssertEqual(AppSettings.load(defaults).deviceID, "dev-1")
    }

    func testChangingEnvironmentSignsOut() async throws {
        be.deviceList = [device("dev-1", "active")]
        defaults.set("dev-1", forKey: "sshtrust.deviceID")
        let m = model()
        await m.start(runLoop: false)
        var s = m.settings
        s.caURL = "not a url"
        do { try await m.apply(settings: s); XCTFail() } catch {}
        XCTAssertTrue(m.stage.isReady)                      // cấu hình sai không làm mất phiên
        s.caURL = "https://ca.example"
        try await m.apply(settings: s)
        XCTAssertTrue(be.loggedOut)
        XCTAssertEqual(m.settings.deviceID, "")
        XCTAssertEqual(AppSettings.load(defaults).caURL, "https://ca.example")
    }

    /// L2: CA http tới máy ngoài (đã có trong UserDefaults/config.json cũ) không dựng được backend, báo lỗi rõ.
    func testStartRefusesPlainHTTPRemoteCA() async {
        defaults.set("http://ca.evg.example", forKey: "sshtrust.caURL")
        let m = model()
        await m.start(runLoop: false)
        XCTAssertEqual(m.banner?.kind, .error)
        XCTAssertTrue(m.banner?.text.contains("https") ?? false, m.banner?.text ?? "nil")
        XCTAssertNil(m.servers.first)
    }
}
