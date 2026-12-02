import XCTest
import SSHTrustTerminal
import SSHTrustKit
@testable import SSHTrustiOSCore

// Địa chỉ kết nối của server (API 0.14.0, `MyServer.address`): nối TCP tới address, nhưng định danh host (hostname)
// vẫn là thứ được kiểm host certificate / host_pattern; address không hợp lệ thì không nối tới đâu cả.
@MainActor
final class AddressTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        IOSCoreLocalization.pinnedLanguage = "vi"
        TerminalLocalization.pinnedLanguage = "vi"
    }

    let profile = DeviceProfile(defaultName: "iPhone", osVersion: "iOS 17.4")

    func makeModel(_ b: FakeBackend, defaults: UserDefaults? = nil) -> AppModel {
        let d = defaults ?? UserDefaults(suiteName: "t-" + UUID().uuidString)!
        var s = AppSettings(); s.caURL = "https://ca.example.com"; s.deviceID = "dev-1"; s.save(d)
        return AppModel(profile: profile, makeBackend: { _, _ in b }, resolveClient: fakeResolver(pattern: "*.corp.example"),
                        defaults: d, managed: nil, now: { fixtureNow })
    }

    func ready(_ b: FakeBackend, server: MyServer) {
        b.deviceList = [device("dev-1", "active")]
        b.serverList = [server]
    }

    // MARK: Hợp lệ hóa

    func testValidationAcceptsEmptyAndSafeAddresses() {
        for a in ["", "10.0.0.7", "2001:db8::1", "gw.corp.example"] {
            XCTAssertNoThrow(try Validation.validate(srv(address: a)), "address=\(a)")
        }
    }

    func testValidationRejectsUnsafeAddresses() {
        let bad = [
            "evil.example:22",          // có port
            "root@10.0.0.7",            // có user
            "-oProxyCommand=x",         // bắt đầu bằng '-'
            "10.0.0.7%en0",             // zone
            "[::1]",                    // ngoặc
            "bad host",                 // khoảng trắng
            "a;rm -rf",                 // ký tự shell
            "10.0.0.7\n",               // ký tự điều khiển cuối
            "evil\u{202E}.example",     // ký tự bidi
        ]
        for a in bad {
            XCTAssertThrowsError(try Validation.validate(srv(address: a)), "address=\(a.debugDescription)")
        }
    }

    func testServerWithUnsafeAddressIsHiddenFromList() async {
        let b = FakeBackend(); ready(b, server: srv(address: "evil.example:22"))
        let m = makeModel(b)
        await m.start(runLoop: false)
        XCTAssertTrue(m.visibleServers.isEmpty)
        XCTAssertEqual(m.rejectedServerCount, 1)
        XCTAssertTrue(m.rows.isEmpty)
    }

    // MARK: Hiển thị và tìm kiếm

    func testEndpointShowsAddressAndHostname() {
        XCTAssertEqual(ServerLogic.endpoint(srv("web1", host: "web1.corp.example", address: "10.0.0.7")),
                       "10.0.0.7:22, host web1.corp.example")
        XCTAssertEqual(ServerLogic.endpoint(srv("web1", host: "web1.corp.example")), "web1.corp.example:22")
    }

    func testSearchFindsServerByAddressAndHostname() async {
        let b = FakeBackend(); ready(b, server: srv("web1", host: "web1.corp.example", address: "10.0.0.7"))
        let m = makeModel(b)
        await m.start(runLoop: false)
        m.query = "10.0.0.7"
        XCTAssertEqual(m.visibleServers.map(\.name), ["web1"])
        m.query = "web1.corp"
        XCTAssertEqual(m.visibleServers.map(\.name), ["web1"])
        m.query = "10.0.0.9"
        XCTAssertTrue(m.visibleServers.isEmpty)
    }

    // MARK: Cache cũ

    func testCacheWrittenBeforeAddressExistedStillLoads() throws {
        let d = UserDefaults(suiteName: "t-" + UUID().uuidString)!
        let cache = ServerCache(caURL: "https://ca.example.com", deviceID: "dev-1", fetchedAt: fixtureNow,
                                servers: [srv("web1", host: "web1.corp.example", address: "10.0.0.7")])
        var obj = try JSONSerialization.jsonObject(with: APICoding.makeEncoder().encode(cache)) as! [String: Any]
        var servers = obj["servers"] as! [[String: Any]]
        for i in servers.indices { servers[i].removeValue(forKey: "address") } // đúng hình dạng cache của bản cũ
        obj["servers"] = servers
        d.set(try JSONSerialization.data(withJSONObject: obj), forKey: ServerCache.key())

        let loaded = ServerCache.load(d, caURL: "https://ca.example.com", deviceID: "dev-1")
        XCTAssertEqual(loaded?.servers.count, 1)
        XCTAssertEqual(loaded?.servers.first?.address, "", "thiếu address = nối tới hostname")
        XCTAssertEqual(loaded?.servers.first?.hostname, "web1.corp.example")
        XCTAssertEqual(ServerLogic.connectHost(loaded!.servers[0]), "web1.corp.example")
    }

    // MARK: Chuẩn bị terminal

    func testPrepareConnectsToAddressButKeepsHostnameAsIdentity() async {
        let b = FakeBackend(); ready(b, server: srv("web1", host: "web1.corp.example", address: "10.0.0.7"))
        let m = makeModel(b)
        await m.start(runLoop: false)
        let t = await m.prepareTerminal(server: b.serverList[0], account: "deploy")
        XCTAssertEqual(t?.address, "10.0.0.7", "nối TCP tới address")
        XCTAssertEqual(t?.host, "web1.corp.example", "định danh kiểm host certificate là hostname")
        XCTAssertEqual(t?.hostPattern, "*.corp.example")
        XCTAssertEqual(t?.principal, "web1:deploy")
    }

    func testPrepareWithoutAddressConnectsToHostname() async {
        let b = FakeBackend(); ready(b, server: srv("web1", host: "web1.corp.example"))
        let m = makeModel(b)
        await m.start(runLoop: false)
        let t = await m.prepareTerminal(server: b.serverList[0], account: "deploy")
        XCTAssertEqual(t?.address, "")
        XCTAssertEqual(t?.host, "web1.corp.example")
    }

    func testPrepareRefusesUnsafeAddressEvenIfPassedDirectly() async {
        let b = FakeBackend(); ready(b, server: srv(address: "evil.example:22"))
        let m = makeModel(b)
        await m.start(runLoop: false)
        let t = await m.prepareTerminal(server: b.serverList[0], account: "deploy")
        XCTAssertNil(t)
        XCTAssertEqual(m.banner?.kind, .error)
        XCTAssertTrue(b.signCalls.isEmpty, "không xin chứng chỉ khi address không hợp lệ")
    }
}
