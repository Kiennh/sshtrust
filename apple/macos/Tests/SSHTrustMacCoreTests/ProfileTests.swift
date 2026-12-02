import SSHTrustKit
import XCTest
@testable import SSHTrustMacCore

// Nhiều CA trên app macOS (docs/vi/dev/plans/multi-ca.md, "App macOS"): đọc profiles.json, lệnh ca, và cách AppModel tách
// từng CA (backend, thư mục, cấu hình, cache) nhưng gộp server ở tầng hiển thị.

final class ProfileLayoutTests: XCTestCase {
    var home: URL!
    override func setUp() { home = tempHome() }
    override func tearDown() { try? FileManager.default.removeItem(at: home) }

    private func writeRaw(_ json: String) throws {
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        try Data(json.utf8).write(to: ProfileLayout.profilesFile(home: home))
    }

    func testNoFileMeansNoProfiles() throws {
        XCTAssertNil(try ProfileLayout.load(home: home))
        XCTAssertNil(ProfileLayout.resolveDefault(nil))
    }

    /// Đúng dạng CLI Go ghi: khóa "default", "ca_url".
    func testReadsTheFileTheCLIWrites() throws {
        try writeRaw(#"{"version":1,"default":"trust","profiles":[{"name":"trust","ca_url":"https://trust.wpublishing.io"},{"name":"trust-dev","ca_url":"https://trust-dev.wpublishing.io"}]}"#)
        let f = try XCTUnwrap(ProfileLayout.load(home: home))
        XCTAssertEqual(f.profiles.map(\.name), ["trust", "trust-dev"])
        XCTAssertEqual(f.profiles[1].caURL, "https://trust-dev.wpublishing.io")
        XCTAssertEqual(ProfileLayout.resolveDefault(f), "trust")
    }

    func testDefaultFallsBackToTheOnlyCA() throws {
        try writeRaw(#"{"version":1,"profiles":[{"name":"trust","ca_url":"https://trust.example"}]}"#)
        XCTAssertEqual(ProfileLayout.resolveDefault(try ProfileLayout.load(home: home)), "trust")
        try writeRaw(#"{"version":1,"profiles":[{"name":"a","ca_url":"https://a.example"},{"name":"b","ca_url":"https://b.example"}]}"#)
        XCTAssertNil(ProfileLayout.resolveDefault(try ProfileLayout.load(home: home)), "nhiều CA không mặc định: phải chọn")
    }

    /// Cùng luật với profileFile.validate của Go: file sai bị từ chối, không đoán.
    func testRejectsFilesTheCLIWouldReject() throws {
        let bad = [
            #"{"version":2,"profiles":[]}"#,
            #"{"version":1,"profiles":[{"name":"Trust","ca_url":"https://t.example"}]}"#,
            #"{"version":1,"profiles":[{"name":"a","ca_url":"https://a.example"},{"name":"a","ca_url":"https://b.example"}]}"#,
            #"{"version":1,"default":"nope","profiles":[{"name":"trust","ca_url":"https://t.example"}]}"#,
            #"{"version":1,"profiles":[{"name":"trust","ca_url":"http://t.example"}]}"#,
            #"{"version":1,"profiles":[{"name":"trust","ca_url":"https://user:pw@t.example"}]}"#,
            #"{"version":1,"profiles":["#,
        ]
        for json in bad {
            try writeRaw(json)
            XCTAssertThrowsError(try ProfileLayout.load(home: home), json)
        }
    }

    func testLoopbackHTTPIsAllowed() throws {
        try writeRaw(#"{"version":1,"profiles":[{"name":"dev","ca_url":"http://localhost:8443"}]}"#)
        XCTAssertEqual(try ProfileLayout.load(home: home)?.profiles.first?.name, "dev")
    }

    func testEachCAGetsItsOwnDirectoryAndScope() {
        let a = ProfileLayout.stateDir(home: home, profile: "trust")
        let b = ProfileLayout.stateDir(home: home, profile: "trust-dev")
        XCTAssertEqual(a.url.path, home.path + "/profiles/trust")
        XCTAssertNotEqual(a.url, b.url)
        XCTAssertNotEqual(a.scopeID, b.scopeID, "mục Keychain và khóa phần mềm tách theo CA")
        XCTAssertEqual(a.scopeID, ProfileLayout.stateDir(home: home, profile: "trust").scopeID, "ổn định qua các lần chạy")
        XCTAssertEqual(a.scopeID.count, 16)
    }

    func testCAListRowDecodesTheCLIJSON() throws {
        let rows = try JSONDecoder().decode([CAListRow].self,
                                            from: Data(#"[{"name":"trust","ca_url":"https://trust.example","default":true,"enrolled":false}]"#.utf8))
        XCTAssertEqual(rows, [CAListRow(name: "trust", caURL: "https://trust.example", isDefault: true, enrolled: false)])
    }

    func testProfileNames() {
        XCTAssertTrue(ProfileLayout.isValidName("trust-dev"))
        XCTAssertTrue(ProfileLayout.isValidName("a" + String(repeating: "b", count: 31)))
        XCTAssertFalse(ProfileLayout.isValidName("a" + String(repeating: "b", count: 32)))
        XCTAssertFalse(ProfileLayout.isValidName("-trust"))
        XCTAssertFalse(ProfileLayout.isValidName("Trust"))
        XCTAssertFalse(ProfileLayout.isValidName("a/b"))
    }
}

final class ProfileCommandsTests: XCTestCase {
    func testArgvOfEachCACommand() async throws {
        let cli = FakeCLI()
        cli.results["ca"] = ok("[]")
        let c = ProfileCommands(runner: cli)
        _ = try await c.list()
        try await c.add(url: "https://x.example", name: nil)
        try await c.add(url: "https://x.example", name: "x")
        try await c.remove(name: "x", local: false)
        try await c.remove(name: "x", local: true)
        try await c.setDefault(name: "x")
        XCTAssertEqual(cli.calls, [
            ["ca", "list", "--json"],
            ["ca", "add", "https://x.example"],
            ["ca", "add", "https://x.example", "--name", "x"],
            ["ca", "remove", "x", "--yes"],
            ["ca", "remove", "x", "--yes", "--local"],
            ["ca", "default", "x"],
        ])
    }

    func testCLIErrorsReachTheUserInVietnamese() async {
        let cli = FakeCLI()
        cli.results["ca"] = CLIResult(code: 2, out: Data(), err: "lỗi: không có CA \"x\" (xem `sshtrust ca list`)\n")
        do { _ = try await ProfileCommands(runner: cli).list(); XCTFail() } catch let e as ConnectError {
            XCTAssertEqual(e.message, "không có CA \"x\" (xem `sshtrust ca list`)")
        } catch { XCTFail("\(error)") }
    }
}

/// Hai CA ("trust-dev" có web1, "trust" có web1 và db1) với backend giả riêng: mọi thao tác phải đi đúng CA.
@MainActor
final class MultiCAAppModelTests: XCTestCase {
    var home: URL!
    var dev: FakeBackend!
    var prod: FakeBackend!
    var launcher: FakeLauncher!
    var defaults: UserDefaults!

    override func setUp() async throws {
        home = tempHome()
        try writeProfiles(home, [(name: "trust-dev", url: "https://trust-dev.example"), (name: "trust", url: "https://trust.example")],
                          default: "trust")
        try writeConfig(home, "trust-dev", url: "https://trust-dev.example", deviceID: "dev-1")
        try writeConfig(home, "trust", url: "https://trust.example", deviceID: "dev-2")
        dev = FakeBackend(); prod = FakeBackend(); launcher = FakeLauncher()
        dev.deviceList = [device("dev-1", "active")]
        prod.deviceList = [device("dev-2", "active")]
        dev.serverList = [srv("web1")]
        prod.serverList = [srv("web1", host: "10.0.0.9"), srv("db1", host: "10.0.0.8", env: "prod")]
        defaults = UserDefaults(suiteName: "multi-" + UUID().uuidString)
    }
    override func tearDown() async throws { try? FileManager.default.removeItem(at: home) }

    func model(cli: FakeCLI? = nil, makes: (() -> Void)? = nil) -> AppModel {
        let d = dev!, p = prod!
        return AppModel(makeBackend: { profile, _ in makes?(); return profile.name == "trust-dev" ? d : p },
                        home: home, cli: cli, launcher: launcher, defaults: defaults,
                        hostPattern: { _ in fixtureHostPattern }, revocation: fixtureRevocation, now: { fixtureNow })
    }

    func testServersAreMergedAndEachKeepsItsCA() async {
        let m = model()
        await m.start(runLoop: false)
        XCTAssertEqual(m.profiles.map(\.name), ["trust-dev", "trust"])
        XCTAssertEqual(m.servers.map { "\($0.profile)/\($0.server.name)" }, ["trust-dev/web1", "trust/web1", "trust/db1"])
        XCTAssertEqual(Set(m.servers.map(\.id)).count, 3, "hai server cùng tên ở hai CA vẫn phân biệt được")
    }

    func testConnectUsesTheBackendOfTheServersCA() async {
        let m = model()
        await m.start(runLoop: false)
        let e = ServerEntry(profile: "trust", server: prod.serverList[0])
        await m.connect(server: e, account: "deploy")
        XCTAssertEqual(prod.signCalls, ["web1:deploy"])
        XCTAssertTrue(dev.signCalls.isEmpty, "chứng chỉ không xin từ CA khác")
        XCTAssertEqual(m.tray, .hasCert)
    }

    /// CLI thật (CLIBackend) với `--ca`: lệnh ssh mở trong Terminal chỉ rõ CA của server.
    func testSSHLaunchNamesTheServersCAWithCLIBackend() async throws {
        let cli = FakeCLI()
        cli.resultsByCA["trust-dev"] = ["status": ok(#"{"ca_url":"https://trust-dev.example","issuer":"","device_id":"","key_protection":"","logged_in":false,"devices":[]}"#)]
        cli.resultsByCA["trust"] = [
            "status": ok(#"{"ca_url":"https://trust.example","issuer":"","device_id":"dev-2","key_protection":"software","logged_in":true,"devices":[{"id":"dev-2","name":"mac","platform":"macos","key_protection":"software","attested":false,"status":"active","created_at":"2026-01-01T00:00:00Z","last_seen_at":"2026-01-01T00:00:00Z"}]}"#),
            "servers": ok("[]"),
        ]
        let m = AppModel(makeBackend: { profile, settings in
            CLIBackend(profile: profile.name, settings: settings, runner: cli)
        }, home: home, cli: cli, launcher: launcher, defaults: defaults, hostPattern: { _ in fixtureHostPattern },
           revocation: fixtureRevocation, now: { fixtureNow })
        await m.start(runLoop: false)
        XCTAssertEqual(m.stages["trust"]?.isReady, true)
        XCTAssertEqual(m.stages["trust-dev"], .signedOut)
        await m.connect(server: ServerEntry(profile: "trust", server: srv()), account: "deploy")
        XCTAssertEqual(launcher.scripts.count, 1)
        XCTAssertTrue(launcher.scripts[0].contains("'/opt/sshtrust' 'ssh' 'deploy@web1' '--ca' 'trust'"), launcher.scripts[0])
    }

    /// Một CA lỗi không chặn CA khác; server của CA lỗi giữ nguyên từ cache của chính nó.
    func testOneCAFailingKeepsTheOtherAndItsOwnCache() async throws {
        try ProfileLayout.stateDir(home: home, profile: "trust-dev")
            .saveServerCache(ServerCache(caURL: "https://trust-dev.example", fetchedAt: fixtureNow, servers: [srv("cached")]))
        let m = model()
        await m.start(runLoop: false)
        XCTAssertEqual(m.servers.map(\.server.name), ["cached", "web1", "db1"], "dùng cache khi CA chưa cần tải")

        dev.serversError = ConnectError(message: "CA không phản hồi")
        await m.refreshServers(force: true)
        XCTAssertEqual(m.servers.map { "\($0.profile)/\($0.server.name)" }, ["trust-dev/cached", "trust/web1", "trust/db1"])
        XCTAssertEqual(m.banner?.kind, .error)
        XCTAssertEqual(m.banner?.text, "CA trust-dev: CA không phản hồi")
    }

    func testCAThatIsSignedOutIsHiddenFromTheList() async throws {
        try ProfileLayout.stateDir(home: home, profile: "trust-dev")
            .saveServerCache(ServerCache(caURL: "https://trust-dev.example", fetchedAt: fixtureNow, servers: [srv("cached")]))
        dev.session = false
        let m = model()
        await m.start(runLoop: false)
        XCTAssertEqual(m.stages["trust-dev"], .signedOut)
        XCTAssertEqual(m.stages["trust"]?.isReady, true)
        XCTAssertTrue(m.servers.allSatisfy { $0.profile == "trust" })
        XCTAssertTrue(m.hasReadyProfile)
    }

    /// Đăng ký và trạng thái đi theo CA đang chọn; CA kia không bị đụng tới.
    func testEnrollActsOnTheSelectedCAOnly() async throws {
        try writeConfig(home, "trust-dev", url: "https://trust-dev.example")   // chưa đăng ký ở CA này
        dev.deviceList = []
        let m = model()
        await m.start(runLoop: false)
        XCTAssertEqual(m.selectedProfile, "trust")
        m.selectProfile("trust-dev")
        XCTAssertEqual(m.stage, .needsEnroll)
        await m.enroll(name: "Mac")
        XCTAssertEqual(dev.enrolled, 1)
        XCTAssertEqual(prod.enrolled, 0)
        XCTAssertEqual(persistedDeviceID(home, "trust-dev"), "dev-1")
        XCTAssertEqual(persistedDeviceID(home, "trust"), "dev-2", "CA kia giữ thiết bị của nó")
    }

    func testEachCAHasItsOwnSettings() async {
        let m = model()
        await m.start(runLoop: false)
        m.selectProfile("trust")
        XCTAssertEqual(m.settings.caURL, "https://trust.example")
        XCTAssertEqual(m.settings.deviceID, "dev-2")
        m.selectProfile("trust-dev")
        XCTAssertEqual(m.settings.caURL, "https://trust-dev.example")
        XCTAssertEqual(m.settings.deviceID, "dev-1")
    }

    func testSignOutOfOneCAKeepsTheOther() async {
        let m = model()
        await m.start(runLoop: false)
        m.selectProfile("trust-dev")
        await m.signOut()
        XCTAssertTrue(dev.loggedOut)
        XCTAssertFalse(prod.loggedOut)
        XCTAssertEqual(m.stages["trust-dev"], .signedOut)
        XCTAssertEqual(m.stages["trust"]?.isReady, true)
    }

    /// Chưa có profiles.json (CLI chưa chạy lần nào hoặc chưa di trú): app nhờ `sshtrust ca list --json` làm việc đó.
    func testMissingProfilesFileIsCreatedByTheCLI() async throws {
        let fresh = tempHome()
        defer { try? FileManager.default.removeItem(at: fresh) }
        let cli = FakeCLI()
        cli.results["ca"] = ok("[]")
        cli.onRun = { args in
            if args == ["ca", "list", "--json"] {
                try? writeProfiles(fresh, [(name: "trust", url: "https://trust.example")], default: "trust")
            }
        }
        let m = AppModel(makeBackend: { _, _ in self.prod }, home: fresh, cli: cli, launcher: launcher, defaults: defaults,
                         hostPattern: { _ in fixtureHostPattern }, now: { fixtureNow })
        await m.start(runLoop: false)
        XCTAssertEqual(cli.calls.first, ["ca", "list", "--json"])
        XCTAssertEqual(m.profiles.map(\.name), ["trust"])
        XCTAssertEqual(m.selectedProfile, "trust")
    }

    func testAddingACASelectsIt() async throws {
        let cli = FakeCLI()
        cli.onRun = { args in
            if args.first == "ca", args.count >= 3, args[1] == "add" {
                try? writeProfiles(self.home, [(name: "trust-dev", url: "https://trust-dev.example"),
                                               (name: "trust", url: "https://trust.example"),
                                               (name: "new", url: "https://new.example")], default: "trust")
            }
        }
        let m = model(cli: cli)
        await m.start(runLoop: false)
        let before = cli.calls.count
        await XCTAssertThrowsErrorAsync(try await m.addProfile(url: "http://evil.example", name: nil), "http tới máy ngoài bị chặn trước CLI")
        XCTAssertEqual(cli.calls.count, before)
        try await m.addProfile(url: "https://new.example", name: "new")
        XCTAssertEqual(cli.calls.last, ["ca", "add", "https://new.example", "--name", "new"])
        XCTAssertEqual(m.selectedProfile, "new")
        XCTAssertEqual(m.profiles.count, 3)
    }

    func testRemovingTheSelectedCAFallsBackToTheDefault() async throws {
        let cli = FakeCLI()
        cli.onRun = { args in
            if args.first == "ca", args.count >= 3, args[1] == "remove" {
                try? writeProfiles(self.home, [(name: "trust", url: "https://trust.example")], default: "trust")
            }
        }
        let m = model(cli: cli)
        await m.start(runLoop: false)
        m.selectProfile("trust-dev")
        try await m.removeProfile("trust-dev", local: true)
        XCTAssertEqual(cli.calls.last, ["ca", "remove", "trust-dev", "--yes", "--local"])
        XCTAssertEqual(m.profiles.map(\.name), ["trust"])
        XCTAssertEqual(m.selectedProfile, "trust")
        XCTAssertEqual(m.stages["trust"]?.isReady, true, "xóa một CA không đăng xuất CA kia")
    }

    func testSettingTheDefaultCA() async throws {
        let cli = FakeCLI()
        cli.onRun = { args in
            if args.first == "ca", args.count >= 2, args[1] == "default" {
                try? writeProfiles(self.home, [(name: "trust-dev", url: "https://trust-dev.example"),
                                               (name: "trust", url: "https://trust.example")], default: args[2])
            }
        }
        let m = model(cli: cli)
        await m.start(runLoop: false)
        try await m.setDefaultProfile("trust-dev")
        XCTAssertEqual(cli.calls.last, ["ca", "default", "trust-dev"])
        XCTAssertEqual(m.defaultProfile, "trust-dev")
    }

    /// Mỗi CA dựng backend riêng khi tải lại và khi đổi tùy chọn Secure Enclave (không dùng chung một backend).
    func testBackendsAreBuiltPerCA() async {
        var made = 0
        let m = model(makes: { made += 1 })
        await m.start(runLoop: false)
        XCTAssertEqual(made, 2)
        await m.setPreferSecureEnclave(false)
        XCTAssertEqual(made, 4)
        XCTAssertFalse(AppSettings.load(defaults).preferSecureEnclave)
    }
}

/// `XCTAssertThrowsError` cho biểu thức async.
@MainActor
func XCTAssertThrowsErrorAsync<T>(_ expr: @autoclosure () async throws -> T, _ message: String = "",
                                  file: StaticString = #filePath, line: UInt = #line) async {
    do { _ = try await expr(); XCTFail("không ném lỗi: \(message)", file: file, line: line) } catch {}
}
