import XCTest
import SSHTrustTerminal
import SSHTrustKit
@testable import SSHTrustiOSCore

// Nhiều CA trên một máy (docs/vi/dev/plans/multi-ca.md, mục "App iOS" và "Kiểm thử bắt buộc"): cô lập theo profile,
// di trú từ cấu hình một CA, cấp sẵn qua MDM, một CA lỗi không ẩn CA khác, xóa và đổi URL không rò sang CA khác.

private let urlA = "https://trust-dev.wpublishing.io"
private let urlB = "https://trust.wpublishing.io"
private let urlC = "https://ca-third.example.com"

private func mcDefaults() -> UserDefaults { UserDefaults(suiteName: "mc-" + UUID().uuidString)! }

/// Ghi lại (scope, caURL) của mỗi backend được dựng: chứng minh mỗi profile chỉ nhận cấu hình của chính nó.
final class BuildRecorder: @unchecked Sendable {
    var built: [(scope: String, caURL: String)] = []
}

/// Dựng hub với `AppModel` thật, backend giả theo CA, discovery giả (không mạng), kho bí mật trong bộ nhớ.
@MainActor
private func makeHub(defaults d: UserDefaults, managed: ManagedConfig = ManagedConfig(), secrets: SecretStorage = InMemoryStorage(),
                     history: CommandHistoryStore? = nil, backends: [String: FakeBackend] = [:],
                     recorder: BuildRecorder? = nil) -> CAHub {
    CAHub(defaults: d, managed: managed, history: history) { p, m in
        AppModel(profile: DeviceProfile(defaultName: "iPhone", osVersion: "iOS 17.4"),
                 makeBackend: { settings, _ in
                     recorder?.built.append((settings.scopeID, settings.caURL))
                     return backends[p.caURL] ?? FakeBackend()
                 },
                 resolveClient: fakeResolver(),
                 defaults: d, managed: m, now: { fixtureNow },
                 scopeID: p.id, caURL: p.caURL, secrets: secrets)
    }
}

/// Backend của một CA: thiết bị active và danh sách server.
private func activeBackend(_ servers: [MyServer]) -> FakeBackend {
    let b = FakeBackend()
    b.deviceList = [device("dev-1", "active")]
    b.serverList = servers
    return b
}

/// Ghi cài đặt đã enroll (device `dev-1`) của một profile vào đúng khóa của profile đó.
private func seedEnrolled(_ d: UserDefaults, scope id: String, url: String) {
    var s = AppSettings.load(d, managed: ManagedConfig(), scope: id)
    s.caURL = url; s.deviceID = "dev-1"; s.keyProtection = "software"
    s.save(d)
}

private func seedProfiles(_ d: UserDefaults, _ list: [CAProfile]) { CAProfileStore.save(list, d) }

private func softwareService(_ scope: String) -> String {
    CAScope.service(SoftwareKeychainKeyStore.defaultService, scope: scope)
}

private func tokenStore(_ url: String, scope: String, _ mem: InMemoryStorage) -> BoundTokenStore {
    BoundTokenStore(binding: TokenBinding(issuer: "https://sso.example.com/realms/x", clientID: "sshtrust-ios", caURL: url),
                    storage: mem, service: CAScope.service(CAScope.tokenService, scope: scope))
}

@MainActor
final class MultiCATests: XCTestCase {
    override class func setUp() {
        super.setUp()
        IOSCoreLocalization.pinnedLanguage = "vi"
        TerminalLocalization.pinnedLanguage = "vi"
    }

    // MARK: Tương thích khóa cũ và di trú

    func testLegacyScopeKeepsOldNames() {
        let legacy = CAScope.legacyID
        XCTAssertEqual(CAScope.defaultsKey("deviceID", scope: legacy), "sshtrust.deviceID")
        XCTAssertEqual(ServerCache.key(), "sshtrust.serverCache")
        XCTAssertEqual(CAScope.defaultsKey("clientDiscovery", scope: legacy), ClientDiscoverer.defaultsKey)
        XCTAssertEqual(CAScope.service(CAScope.tokenService, scope: legacy), "vn.evgcorp.sshtrust.token")
        XCTAssertEqual(softwareService(legacy), SoftwareKeychainKeyStore.defaultService)
        XCTAssertEqual(CAScope.historyKey(serverName: "web1", account: "deploy", scope: legacy), "ca:web1:deploy")
    }

    func testOtherScopesNeverShareLegacyNames() {
        XCTAssertNotEqual(CAScope.defaultsKey("deviceID", scope: "pa1"), CAScope.defaultsKey("deviceID", scope: CAScope.legacyID))
        XCTAssertEqual(CAScope.service(CAScope.tokenService, scope: "pa1"), "vn.evgcorp.sshtrust.token.pa1")
        XCTAssertNotEqual(CAScope.historyKey(serverName: "web1", account: "deploy", scope: "pa1"), "ca:web1:deploy")
        XCTAssertEqual(CAScope.historyPrefix(scope: "pa1"), "ca@pa1:")
    }

    /// Cấu hình một CA cũ thành profile đầu tiên: giữ nguyên device ID, loại khóa và cache, không cần sao chép.
    func testMigrationKeepsSingleCAIdentityAndState() {
        let d = mcDefaults()
        var s = AppSettings(); s.caURL = urlB + "/"; s.deviceID = "dev-1"; s.deviceName = "iPhone"; s.keyProtection = "software"
        s.save(d)
        ServerCache(caURL: urlB, deviceID: "dev-1", fetchedAt: fixtureNow, servers: [srv()]).save(d)

        let hub = makeHub(defaults: d)
        XCTAssertEqual(hub.profiles.map(\.id), [CAScope.legacyID])
        XCTAssertEqual(hub.profiles.first?.caURL, urlB, "URL được chuẩn hóa")
        XCTAssertEqual(hub.profiles.first?.managed, false)
        XCTAssertEqual(hub.model(CAScope.legacyID)?.settings.deviceID, "dev-1")
        XCTAssertEqual(hub.model(CAScope.legacyID)?.settings.keyProtection, "software")
        XCTAssertNotNil(ServerCache.load(d, caURL: urlB, deviceID: "dev-1"), "cache cũ vẫn đọc được")
    }

    /// CA do MDM khóa không ghi `caURL`; trạng thái cũ phải được gán cho đúng URL cấp sẵn, không tạo profile thứ hai.
    func testLockedLegacyStateAttachesToManagedURL() {
        let d = mcDefaults()
        d.set("dev-1", forKey: "sshtrust.deviceID")
        let hub = makeHub(defaults: d, managed: ManagedConfig(caURL: urlB))
        XCTAssertEqual(hub.profiles.count, 1)
        XCTAssertEqual(hub.profiles.first?.id, CAScope.legacyID)
        XCTAssertEqual(hub.profiles.first?.managed, true)
        XCTAssertEqual(hub.model(CAScope.legacyID)?.settings.deviceID, "dev-1")
    }

    func testManagedURLSameAsLegacyDoesNotDuplicate() {
        let d = mcDefaults()
        var s = AppSettings(); s.caURL = urlB + "/"; s.deviceID = "dev-1"; s.save(d)
        let hub = makeHub(defaults: d, managed: ManagedConfig(caURL: "https://Trust.wpublishing.io"))
        XCTAssertEqual(hub.profiles.map(\.id), [CAScope.legacyID], "cùng URL sau chuẩn hóa thì cùng một profile")
        XCTAssertEqual(hub.profiles.first?.managed, true)
    }

    func testManagedURLDifferentFromLegacyAddsProfile() {
        let d = mcDefaults()
        var s = AppSettings(); s.caURL = urlA; s.deviceID = "dev-1"; s.save(d)
        let hub = makeHub(defaults: d, managed: ManagedConfig(caURL: urlB))
        XCTAssertEqual(hub.profiles.count, 2)
        XCTAssertEqual(hub.profiles[0].id, CAScope.legacyID)
        XCTAssertEqual(hub.profiles[0].managed, false, "CA cũ của người dùng vẫn sửa/xóa được")
        XCTAssertEqual(hub.profiles[1].caURL, urlB)
        XCTAssertEqual(hub.profiles[1].managed, true)
        XCTAssertNotEqual(hub.profiles[1].id, CAScope.legacyID)
        XCTAssertEqual(hub.model(hub.profiles[0].id)?.settings.deviceID, "dev-1", "CA cũ vẫn có thiết bị của nó")
        XCTAssertEqual(hub.model(hub.profiles[1].id)?.settings.deviceID, "", "CA mới chưa enroll")
    }

    /// Lần đầu chạy: bản Debug có CA dev mặc định, bản Release không có profile nào.
    func testFirstRunProfileMatchesBuildDefault() {
        let hub = makeHub(defaults: mcDefaults())
        XCTAssertEqual(hub.profiles.count, AppSettings.defaultCAURL.isEmpty ? 0 : 1)
    }

    func testManagedCAURLsAreLockedAndFingerprintOnlyForPrimary() {
        let fp = "SHA256:" + String(repeating: "A", count: 43)
        let hub = makeHub(defaults: mcDefaults(), managed: ManagedConfig(caURL: urlA, hostCAFingerprint: fp, caURLs: [urlB, urlA]))
        XCTAssertEqual(hub.profiles.map(\.caURL), [urlA, urlB], "ca_urls trùng ca_url không thành profile thứ hai")
        XCTAssertTrue(hub.profiles.allSatisfy(\.managed))
        let primary = hub.managedConfig(for: hub.profiles[0])
        XCTAssertEqual(primary.caURL, urlA)
        XCTAssertEqual(primary.hostCAFingerprint, fp)
        let secondary = hub.managedConfig(for: hub.profiles[1])
        XCTAssertEqual(secondary.caURL, urlB)
        XCTAssertNil(secondary.hostCAFingerprint, "fingerprint của CA chính không được ghim nhầm cho CA khác")
        XCTAssertEqual(hub.model(hub.profiles[1].id)?.settings.caLocked, true)
    }

    func testManagedConfigParsesCAURLs() {
        let d = mcDefaults()
        d.set(["ca_url": urlA, "ca_urls": [urlB, "  ", urlC]], forKey: ManagedConfig.managedKey)
        let m = ManagedConfig.load(defaults: d, info: [:])
        XCTAssertEqual(m.caURL, urlA)
        XCTAssertEqual(m.caURLs, [urlB, urlC])
        XCTAssertEqual(m.allCAURLs, [urlA, urlB, urlC])
    }

    // MARK: Cô lập giữa hai CA

    func testTwoCAsKeepSettingsCachesAndBuildsSeparate() async {
        let d = mcDefaults()
        let rec = BuildRecorder()
        let hub = makeHub(defaults: d, managed: ManagedConfig(caURLs: [urlA, urlB]), backends: [
            urlA: activeBackend([srv("web1")]),
            urlB: activeBackend([srv("web1"), srv("db")]),
        ], recorder: rec)
        let a = hub.profiles[0].id, b = hub.profiles[1].id
        seedEnrolled(d, scope: a, url: urlA)
        seedEnrolled(d, scope: b, url: urlB)
        // Lấy lại hub sau khi seed để model đọc đúng trạng thái đã enroll.
        let hub2 = makeHub(defaults: d, managed: ManagedConfig(caURLs: [urlA, urlB]), backends: [
            urlA: activeBackend([srv("web1")]),
            urlB: activeBackend([srv("web1"), srv("db")]),
        ], recorder: rec)
        XCTAssertEqual(hub2.profiles.map(\.id), [a, b], "cùng danh sách profile đã lưu")
        await hub2.start()

        // Mỗi backend chỉ được dựng với scope và URL của đúng profile đó.
        XCTAssertFalse(rec.built.isEmpty)
        for entry in rec.built {
            XCTAssertEqual(entry.scope, entry.caURL == urlA ? a : b, "backend của \(entry.caURL) lấy nhầm scope \(entry.scope)")
        }
        XCTAssertEqual(hub2.sections.map { $0.rows.count }, [1, 2])
        // Cache danh sách server theo profile: mỗi CA có cache riêng.
        XCTAssertNotNil(ServerCache.load(d, caURL: urlA, deviceID: "dev-1", scope: a))
        XCTAssertNil(ServerCache.load(d, caURL: urlA, deviceID: "dev-1", scope: b))
        XCTAssertNotNil(ServerCache.load(d, caURL: urlB, deviceID: "dev-1", scope: b))
        XCTAssertNotEqual(hub2.model(a)?.historyKey(serverName: "web1", account: "deploy"),
                          hub2.model(b)?.historyKey(serverName: "web1", account: "deploy"),
                          "cùng tên server web1 ở hai CA không được chung lịch sử lệnh")
    }

    /// Danh sách gộp: nhóm theo CA, tìm kiếm áp cho mọi CA.
    func testSectionsGroupByCAAndSearchAppliesToAll() async {
        let d = mcDefaults()
        let hub = makeHub(defaults: d, managed: ManagedConfig(caURLs: [urlA, urlB]), backends: [
            urlA: activeBackend([srv("web1")]),
            urlB: activeBackend([srv("web1"), srv("db")]),
        ])
        seedEnrolled(d, scope: hub.profiles[0].id, url: urlA)
        seedEnrolled(d, scope: hub.profiles[1].id, url: urlB)
        let hub2 = makeHub(defaults: d, managed: ManagedConfig(caURLs: [urlA, urlB]), backends: [
            urlA: activeBackend([srv("web1")]),
            urlB: activeBackend([srv("web1"), srv("db")]),
        ])
        await hub2.start()
        XCTAssertEqual(hub2.sections.map { $0.rows.count }, [1, 2])
        hub2.query = "db"
        XCTAssertEqual(hub2.sections.map { $0.rows.count }, [0, 1])
        XCTAssertEqual(hub2.sections[1].rows.first?.server.name, "db")
    }

    /// Một CA lỗi mạng không ẩn server của CA còn sống.
    func testOneCAFailingKeepsOtherCAServers() async {
        let d = mcDefaults()
        let down = FakeBackend()
        down.failure = CAError.network("không kết nối được")
        let managed = ManagedConfig(caURLs: [urlA, urlB])
        let probe = makeHub(defaults: d, managed: managed)
        seedEnrolled(d, scope: probe.profiles[0].id, url: urlA)
        seedEnrolled(d, scope: probe.profiles[1].id, url: urlB)
        let hub = makeHub(defaults: d, managed: managed, backends: [urlA: down, urlB: activeBackend([srv("db")])])
        await hub.start()
        XCTAssertEqual(hub.sections.map { $0.rows.count }, [0, 1], "CA chết không làm mất server của CA còn sống")
    }

    /// Token và khóa của CA này không đọc/dùng được ở CA kia, kể cả khi issuer và client_id trùng nhau.
    func testTokensAndKeysAreIsolatedPerScope() throws {
        let mem = InMemoryStorage()
        try tokenStore(urlA, scope: "pa1", mem).save(TokenSet(accessToken: "token-of-a"))
        XCTAssertNil(try tokenStore(urlA, scope: "pb2", mem).load(), "token của profile A không được đọc từ profile B")
        XCTAssertEqual(try tokenStore(urlA, scope: "pa1", mem).load()?.accessToken, "token-of-a")

        let keyA = try SoftwareKeychainKeyStore(storage: mem, service: softwareService("pa1")).deviceKey()
        let keyB = try SoftwareKeychainKeyStore(storage: mem, service: softwareService("pb2")).deviceKey()
        XCTAssertNotEqual(keyA.publicKey.fingerprint, keyB.publicKey.fingerprint, "mỗi CA có khóa thiết bị riêng")
    }

    func testServerAndDiscoveryCachesArePerScope() {
        let d = mcDefaults()
        ServerCache(caURL: urlA, deviceID: "dev-1", fetchedAt: fixtureNow, servers: [srv("web1")]).save(d, scope: "pa1")
        XCTAssertNil(ServerCache.load(d, caURL: urlA, deviceID: "dev-1", scope: "pb2"))
        XCTAssertNotEqual(ServerCache.readyKey(scope: "pa1"), ServerCache.readyKey(scope: "pb2"))

        let discA = CAScope.defaultsKey("clientDiscovery", scope: "pa1"), discB = CAScope.defaultsKey("clientDiscovery", scope: "pb2")
        d.set(Data("a".utf8), forKey: discA); d.set(Data("b".utf8), forKey: discB)
        ClientDiscoverer.forgetCache(defaults: d, scopeID: "pa1")
        XCTAssertNil(d.data(forKey: discA))
        XCTAssertEqual(d.data(forKey: discB), Data("b".utf8), "xóa cache CA A không đụng cache CA B")
    }

    // MARK: Thêm, đổi tên, xóa, đổi URL

    func testAddProfileRejectsDuplicateAndBadURLWithoutNetwork() async throws {
        let hub = makeHub(defaults: mcDefaults(), managed: ManagedConfig(caURL: urlA))
        do { _ = try await hub.addProfile(name: "x", caURL: "https://TRUST-DEV.wpublishing.io/"); XCTFail("trùng URL phải bị từ chối") }
        catch { XCTAssertTrue(AppModel.message(for: error).contains("đã có"), AppModel.message(for: error)) }
        do { _ = try await hub.addProfile(name: "", caURL: "http://ca.example.com"); XCTFail("http không mã hóa phải bị từ chối") }
        catch { XCTAssertFalse(AppModel.message(for: error).isEmpty) }
        XCTAssertEqual(hub.profiles.count, 1)
    }

    func testAddProfileDefaultsNameAndStartsOwnModel() async throws {
        let d = mcDefaults()
        let hub = makeHub(defaults: d, managed: ManagedConfig(caURL: urlA))
        let p = try await hub.addProfile(name: "", caURL: urlC)
        XCTAssertEqual(p.name, "ca-third")
        XCTAssertNotEqual(p.id, CAScope.legacyID)
        XCTAssertEqual(hub.model(p.id)?.scopeID, p.id)
        XCTAssertEqual(hub.model(p.id)?.settings.caURL, urlC)
        XCTAssertEqual(CAProfileStore.stored(d)?.map(\.caURL), [urlA, urlC], "danh sách được lưu")
    }

    func testRenameRejectsDuplicateEmptyAndManaged() throws {
        let d = mcDefaults()
        seedProfiles(d, [CAProfile(id: "pa1", name: "dev", caURL: urlA), CAProfile(id: "pb2", name: "prod", caURL: urlB)])
        let hub = makeHub(defaults: d)
        XCTAssertThrowsError(try hub.renameProfile("pa1", to: "PROD"), "trùng tên (không phân biệt hoa thường)")
        XCTAssertThrowsError(try hub.renameProfile("pa1", to: "   "), "tên rỗng")
        try hub.renameProfile("pa1", to: "  dev-eu ")
        XCTAssertEqual(hub.profile("pa1")?.name, "dev-eu")

        let managedHub = makeHub(defaults: mcDefaults(), managed: ManagedConfig(caURL: urlA))
        XCTAssertThrowsError(try managedHub.renameProfile(managedHub.profiles[0].id, to: "khác"), "CA cấp sẵn không đổi tên")
    }

    func testManagedProfileCannotBeRemoved() async {
        let hub = makeHub(defaults: mcDefaults(), managed: ManagedConfig(caURL: urlA))
        let id = hub.profiles[0].id
        do { try await hub.removeProfile(id); XCTFail("CA cấp sẵn không được xóa") }
        catch { XCTAssertTrue(AppModel.message(for: error).contains("cấp sẵn")) }
        XCTAssertEqual(hub.profiles.count, 1)
    }

    /// Xóa một CA: token, khóa, cache, cài đặt và lịch sử của CA đó biến mất; CA khác còn nguyên.
    func testRemoveProfileWipesOnlyThatCA() async throws {
        let d = mcDefaults()
        let mem = InMemoryStorage()
        let history = CommandHistoryStore(url: nil, defaults: d)
        seedProfiles(d, [CAProfile(id: "pa1", name: "dev", caURL: urlA), CAProfile(id: "pb2", name: "prod", caURL: urlB)])
        seedEnrolled(d, scope: "pa1", url: urlA)
        seedEnrolled(d, scope: "pb2", url: urlB)
        let hub = makeHub(defaults: d, secrets: mem, history: history, backends: [urlA: activeBackend([srv("web1")])])

        try tokenStore(urlA, scope: "pa1", mem).save(TokenSet(accessToken: "a"))
        try tokenStore(urlB, scope: "pb2", mem).save(TokenSet(accessToken: "b"))
        _ = try SoftwareKeychainKeyStore(storage: mem, service: softwareService("pa1")).deviceKey()
        _ = try SoftwareKeychainKeyStore(storage: mem, service: softwareService("pb2")).deviceKey()
        history.record("ls -la", for: CAScope.historyKey(serverName: "web1", account: "deploy", scope: "pa1"))
        history.record("uptime", for: CAScope.historyKey(serverName: "web1", account: "deploy", scope: "pb2"))

        try await hub.removeProfile("pa1")

        XCTAssertEqual(hub.profiles.map(\.id), ["pb2"])
        XCTAssertNil(try tokenStore(urlA, scope: "pa1", mem).load())
        XCTAssertEqual(try tokenStore(urlB, scope: "pb2", mem).load()?.accessToken, "b")
        XCTAssertNil(try mem.read(service: softwareService("pa1"), account: "device_ecdsa"))
        XCTAssertNotNil(try mem.read(service: softwareService("pb2"), account: "device_ecdsa"))
        XCTAssertNil(d.string(forKey: "sshtrust.pa1.deviceID"))
        XCTAssertEqual(d.string(forKey: "sshtrust.pb2.deviceID"), "dev-1")
        XCTAssertEqual(history.count(for: CAScope.historyKey(serverName: "web1", account: "deploy", scope: "pa1")), 0)
        XCTAssertEqual(history.count(for: CAScope.historyKey(serverName: "web1", account: "deploy", scope: "pb2")), 1)
        XCTAssertNil(hub.model("pa1"))
        XCTAssertEqual(CAProfileStore.stored(d)?.map(\.id), ["pb2"], "danh sách đã lưu cũng không còn CA đã xóa")
    }

    /// Đổi URL của một CA: URL trùng CA khác bị từ chối trước khi đụng trạng thái; URL mới thì khóa cũ bị xóa
    /// (khóa của CA cũ không được dùng lại cho CA mới), CA kia không đổi.
    func testChangingCAURLRefusesDuplicateAndWipesOldKeys() async throws {
        let d = mcDefaults()
        let mem = InMemoryStorage()
        seedProfiles(d, [CAProfile(id: "pa1", name: "dev", caURL: urlA), CAProfile(id: "pb2", name: "prod", caURL: urlB)])
        seedEnrolled(d, scope: "pa1", url: urlA)
        seedEnrolled(d, scope: "pb2", url: urlB)
        let hub = makeHub(defaults: d, secrets: mem, backends: [urlA: activeBackend([srv("web1")]), urlB: activeBackend([srv("db")])])
        _ = try SoftwareKeychainKeyStore(storage: mem, service: softwareService("pa1")).deviceKey()
        _ = try SoftwareKeychainKeyStore(storage: mem, service: softwareService("pb2")).deviceKey()
        await hub.start()
        let ma = try XCTUnwrap(hub.model("pa1"))

        var toB = ma.settings; toB.caURL = urlB
        do { try await ma.apply(settings: toB, confirmedEndpoints: true); XCTFail("URL của CA khác phải bị từ chối") }
        catch { XCTAssertTrue(AppModel.message(for: error).contains("đã dùng"), AppModel.message(for: error)) }
        XCTAssertEqual(ma.settings.caURL, urlA)
        XCTAssertEqual(hub.profile("pa1")?.caURL, urlA)
        XCTAssertEqual(ma.settings.deviceID, "dev-1", "chưa đổi thì thiết bị còn nguyên")
        XCTAssertNotNil(try mem.read(service: softwareService("pa1"), account: "device_ecdsa"))

        var toC = ma.settings; toC.caURL = urlC
        try await ma.apply(settings: toC, confirmedEndpoints: true)
        XCTAssertEqual(hub.profile("pa1")?.caURL, urlC, "danh sách profile theo URL mới")
        XCTAssertEqual(ma.settings.deviceID, "")
        XCTAssertNil(try mem.read(service: softwareService("pa1"), account: "device_ecdsa"), "khóa CA cũ bị xóa, không dùng lại cho CA mới")
        XCTAssertEqual(hub.profile("pb2")?.caURL, urlB, "CA kia không đổi")
        XCTAssertNotNil(try mem.read(service: softwareService("pb2"), account: "device_ecdsa"))
    }

    /// Hai CA với issuer, client_id và host_pattern khác nhau: discovery (HTTP giả, đúng đường mã thật) trả đúng cấu hình
    /// của từng CA, cache của mỗi profile độc lập: CA này không đọc hay xóa cache của CA kia.
    func testTwoCADiscoveryIsIndependentPerScope() async throws {
        let clock = DiscoveryClock(fixtureNow)
        DiscoveryStub.setHandler { req in
            switch req.url?.host {
            case "trust-dev.wpublishing.io":
                return .init(body: Data(#"{"issuer":"https://sso-dev.example.com/realms/dev","client_id":"ios-dev","host_pattern":"*.dev.example.com"}"#.utf8))
            case "trust.wpublishing.io":
                return .init(body: Data(#"{"issuer":"https://sso.example.com/realms/prod","client_id":"ios-prod","host_pattern":"*.prod.example.com"}"#.utf8))
            default:
                return .init(status: 404)
            }
        }
        defer { DiscoveryStub.setHandler(nil) }
        let d = mcDefaults()
        let a = ClientDiscoverer(defaults: d, session: DiscoveryStub.session(), policy: .current, now: clock.now, scopeID: "pa1")
        let b = ClientDiscoverer(defaults: d, session: DiscoveryStub.session(), policy: .current, now: clock.now, scopeID: "pb2")

        let ra = try await a.resolve(caURL: urlA, force: false)
        let rb = try await b.resolve(caURL: urlB, force: false)
        XCTAssertEqual(ra.config, ClientDiscovery(issuer: "https://sso-dev.example.com/realms/dev", clientID: "ios-dev", hostPattern: "*.dev.example.com"))
        XCTAssertEqual(rb.config, ClientDiscovery(issuer: "https://sso.example.com/realms/prod", clientID: "ios-prod", hostPattern: "*.prod.example.com"))
        XCTAssertEqual(DiscoveryStub.requests.compactMap { $0.url?.host }, ["trust-dev.wpublishing.io", "trust.wpublishing.io"],
                       "mỗi CA chỉ được hỏi đúng máy của mình")

        // Cache còn hạn của từng profile: lần sau không hỏi CA nào.
        let before = DiscoveryStub.requests.count
        let againA = try await a.resolve(caURL: urlA, force: false).config
        let againB = try await b.resolve(caURL: urlB, force: false).config
        XCTAssertEqual(againA, ra.config)
        XCTAssertEqual(againB, rb.config)
        XCTAssertEqual(DiscoveryStub.requests.count, before, "cache còn hạn của mỗi CA được dùng, không gọi mạng")

        // Profile khác (chưa có cache) với cùng URL phải tự hỏi CA: cache không chia sẻ giữa các profile.
        let c = ClientDiscoverer(defaults: d, session: DiscoveryStub.session(), policy: .current, now: clock.now, scopeID: "pc3")
        _ = try await c.resolve(caURL: urlA, force: false)
        XCTAssertEqual(DiscoveryStub.requests.count, before + 1)

        // Xóa cache của A không ảnh hưởng B.
        ClientDiscoverer.forgetCache(defaults: d, scopeID: "pa1")
        _ = try await b.resolve(caURL: urlB, force: false)
        XCTAssertEqual(DiscoveryStub.requests.count, before + 1, "cache của B còn nguyên sau khi xóa cache của A")
    }
}
