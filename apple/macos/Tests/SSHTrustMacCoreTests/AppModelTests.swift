import XCTest
import SSHTrustKit
@testable import SSHTrustMacCore

/// Một CA ("trust") với backend giả. Thiết bị đã đăng ký được ghi vào config.json của CA đó (`enrolled()`).
@MainActor
final class AppModelTests: XCTestCase {
    var home: URL!
    var dir: StateDir!
    var be: FakeBackend!
    var launcher: FakeLauncher!
    var defaults: UserDefaults!

    override func setUp() async throws {
        home = tempHome()
        try writeProfiles(home, [(name: "trust", url: "https://ca.example")], default: "trust")
        dir = ProfileLayout.stateDir(home: home, profile: "trust")
        be = FakeBackend(); launcher = FakeLauncher()
        defaults = UserDefaults(suiteName: "t-" + UUID().uuidString)
    }
    override func tearDown() async throws { try? FileManager.default.removeItem(at: home) }

    func model() -> AppModel {
        let b = be!
        return AppModel(makeBackend: { _, _ in b }, home: home, launcher: launcher, defaults: defaults,
                        hostPattern: { _ in fixtureHostPattern }, revocation: fixtureRevocation, now: { fixtureNow })
    }

    /// Thiết bị "dev-1" đã đăng ký ở CA "trust" (config.json của CA).
    func enrolled(_ id: String = "dev-1") throws {
        try writeConfig(home, "trust", url: "https://ca.example", deviceID: id)
    }

    func entry(_ s: MyServer? = nil, profile: String = "trust") -> ServerEntry {
        ServerEntry(profile: profile, server: s ?? srv())
    }

    /// Kết nối trực tiếp không có KRL của Host CA: báo lỗi tiếng Việt, không mở Terminal, không xin chứng chỉ.
    func testDirectConnectRefusedWithoutHostKRL() async throws {
        be.deviceList = [device("dev-1", "active")]
        be.serverList = [srv()]
        try enrolled()
        let m = AppModel(makeBackend: { _, _ in self.be }, home: home, launcher: launcher, defaults: defaults,
                         hostPattern: { _ in fixtureHostPattern }, now: { fixtureNow })
        await m.start(runLoop: false)
        await m.connect(server: entry(), account: "deploy")
        XCTAssertEqual(m.banner?.kind, .error)
        XCTAssertEqual(m.banner?.text, Connector.noRevocationMessage)
        XCTAssertTrue(launcher.opened.isEmpty)
        XCTAssertTrue(be.signCalls.isEmpty)
        let line = await m.sshCommandLine(server: entry(), account: "deploy")
        XCTAssertNil(line)
        XCTAssertTrue(be.signCalls.isEmpty)
    }

    func testOnboardingFlow() async throws {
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
        XCTAssertEqual(persistedDeviceID(home, "trust"), "dev-1")   // ghi vào config.json của CA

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

    func testRevokedAndNetworkError() async throws {
        be.deviceList = [device("dev-1", "active")]
        try enrolled()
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
        await m.connect(server: entry(), account: "deploy")    // không kết nối khi chưa ready
        XCTAssertTrue(launcher.opened.isEmpty)
    }

    func testSessionExpiryReturnsToSignedOut() async throws {
        be.deviceList = [device("dev-1", "active")]
        try enrolled()
        let m = model()
        await m.start(runLoop: false)
        be.devicesError = OIDCError.loginRequired("phiên hết hạn")
        await m.refreshStatus()
        XCTAssertEqual(m.stage, .signedOut)
    }

    func testCommandLineIssuesCertWithoutOpeningTerminal() async throws {
        be.deviceList = [device("dev-1", "active")]
        be.serverList = [srv()]
        try enrolled()
        let m = model()
        await m.start(runLoop: false)
        let cmd = await m.sshCommandLine(server: entry(), account: "deploy")
        let line = try XCTUnwrap(cmd)
        XCTAssertTrue(line.hasPrefix("'\(SSHCommand.sshProgram)' "), line)
        XCTAssertTrue(line.contains("'-l' 'deploy'"), line)
        XCTAssertTrue(line.contains("'IdentitiesOnly=yes'"), line)
        XCTAssertTrue(launcher.opened.isEmpty)
        XCTAssertEqual(be.signCalls, ["web1:deploy"])
        XCTAssertNil(m.banner)
    }

    func testConnectOpensTerminalAndSearch() async throws {
        be.deviceList = [device("dev-1", "active")]
        be.serverList = [srv(), srv("db1", host: "10.0.0.9", env: "prod", accounts: [acct("ops", sensitive: true)])]
        try enrolled()
        let m = model()
        await m.start(runLoop: false)
        XCTAssertEqual(m.visibleServers.map(\.server.name), ["web1", "db1"])
        m.query = "prod ops"
        XCTAssertEqual(m.visibleServers.map(\.server.name), ["db1"])
        XCTAssertTrue(m.needsMFA(m.visibleServers[0].server))
        m.query = ""
        await m.connect(server: entry(), account: "deploy")
        XCTAssertEqual(launcher.opened.count, 1)
        XCTAssertEqual(be.signCalls, ["web1:deploy"])
        XCTAssertEqual(m.tray, .hasCert)
        XCTAssertNil(m.banner)
    }

    func testUnsafeServersAreHiddenAndCounted() async throws {
        be.deviceList = [device("dev-1", "active")]
        be.serverList = [srv(), srv("evil", host: "-oProxyCommand=x")]
        try enrolled()
        let m = model()
        await m.start(runLoop: false)
        XCTAssertEqual(m.visibleServers.map(\.server.name), ["web1"])
        XCTAssertEqual(m.rejectedServerCount, 1)
    }

    func testRefreshServersSendsDeviceIDAndWarnsWhenUnrecognized() async throws {
        be.deviceList = [device("dev-1", "active")]
        be.serverList = [srv()]
        try enrolled()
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
        try enrolled()
        be.logoutError = OIDCError.cancelled
        let m = model()
        await m.start(runLoop: false)
        await m.connect(server: entry(), account: "deploy")
        await m.signOut()
        XCTAssertTrue(be.loggedOut)
        XCTAssertEqual(m.stage, .signedOut)
        XCTAssertTrue(m.servers.isEmpty)
        XCTAssertTrue(dir.allCerts().isEmpty)
    }

    func testSignOutClearsEverythingLocal() async throws {
        be.deviceList = [device("dev-1", "active")]
        be.serverList = [srv()]
        try enrolled()
        let m = model()
        await m.start(runLoop: false)
        await m.connect(server: entry(), account: "deploy")
        XCTAssertNotNil(dir.loadServerCache(caURL: ""))
        XCTAssertFalse(dir.allCerts().isEmpty)
        await m.signOut()
        XCTAssertTrue(be.loggedOut)
        XCTAssertEqual(m.stage, .signedOut)
        XCTAssertTrue(m.servers.isEmpty)
        XCTAssertNil(dir.loadServerCache(caURL: ""))
        XCTAssertTrue(dir.allCerts().isEmpty)
        // Thư mục CA dùng chung với CLI: đăng xuất không xóa id_ecdsa (wipe không đụng khóa của CLI).
        XCTAssertTrue(FileManager.default.fileExists(atPath: dir.keyPath))
        XCTAssertFalse(be.keysDeleted)                     // khóa Keychain giữ lại
        XCTAssertEqual(m.settings.deviceID, "dev-1")
        await m.forgetDevice()
        XCTAssertTrue(be.keysDeleted)
        XCTAssertEqual(m.settings.deviceID, "")
    }

    func testUnenrollRevokesAtCAThenForgets() async throws {
        be.deviceList = [device("dev-1", "active")]
        try enrolled()
        let m = model()
        await m.start(runLoop: false)
        await m.unenroll()
        XCTAssertEqual(be.revoked, ["dev-1"])
        XCTAssertTrue(be.keysDeleted)
        XCTAssertEqual(m.settings.deviceID, "")
        XCTAssertEqual(persistedDeviceID(home, "trust"), "")
    }

    func testUnenrollKeepsKeyWhenCAFails() async throws {
        be.deviceList = [device("dev-1", "active")]
        try enrolled()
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
        try enrolled()
        let m = model()
        await m.start(runLoop: false)
        await m.unenroll(localOnly: true)
        XCTAssertTrue(be.revoked.isEmpty)
        XCTAssertTrue(be.keysDeleted)
    }

    func testResolvedIssuerAndClientIDArePublishedFromBackend() async throws {
        be.issuerFromCA = "https://kc.example/realms/r"
        be.clientIDFromCA = "sshtrust-client"
        be.deviceList = [device("dev-1", "active")]
        try enrolled()
        let m = model()
        await m.start(runLoop: false)
        XCTAssertEqual(m.resolvedIssuer, "https://kc.example/realms/r")
        XCTAssertEqual(m.resolvedClientID, "sshtrust-client")
    }

    /// L2: CA http tới máy ngoài (profiles.json hỏng hoặc sửa tay) không dựng được danh sách, báo lỗi rõ.
    func testStartRefusesPlainHTTPRemoteCA() async throws {
        try writeProfiles(home, [(name: "trust", url: "http://ca.evg.example")], default: "trust")
        let m = model()
        await m.start(runLoop: false)
        XCTAssertEqual(m.banner?.kind, .error)
        XCTAssertTrue(m.banner?.text.contains("https") ?? false, m.banner?.text ?? "nil")
        XCTAssertNil(m.servers.first)
    }
}
