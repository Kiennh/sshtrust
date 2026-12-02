import XCTest
import SSHTrustTerminal
import SSHTrustKit
@testable import SSHTrustiOSCore

@MainActor
final class SecureEnclaveSelectionTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        IOSCoreLocalization.pinnedLanguage = "vi"
        TerminalLocalization.pinnedLanguage = "vi"
    }

    func C(_ p: Bool, _ a: Bool, _ d: String, _ e: String) -> KeyStoreSelection.Choice {
        KeyStoreSelection.choose(prefer: p, secureEnclaveAvailable: a, deviceID: d, enrolledProtection: e)
    }

    func testFreshDeviceFollowsPreferenceAndAvailability() {
        XCTAssertEqual(C(true, true, "", "").protection, .secureEnclave)
        XCTAssertEqual(C(true, false, "", "").protection, .software, "Simulator: rơi về khóa phần mềm")
        XCTAssertEqual(C(false, true, "", "").protection, .software)
        XCTAssertEqual(C(false, false, "", "").protection, .software)
    }

    func testEnrolledDeviceNeverSwitches() {
        // Đã enroll bằng khóa phần mềm: dù bật ưu tiên và máy có SE vẫn giữ phần mềm.
        XCTAssertEqual(C(true, true, "dev-1", "software").protection, .software)
        // Bản cũ chưa ghi keyProtection: coi là phần mềm.
        XCTAssertEqual(C(true, true, "dev-1", "").protection, .software)
        XCTAssertTrue(C(true, true, "dev-1", "software").reason.contains("Quên thiết bị"))
        // Đã enroll bằng SE: giữ SE kể cả khi tắt ưu tiên hoặc SE không khả dụng (sẽ báo lỗi rõ ràng khi ký).
        XCTAssertEqual(C(false, false, "dev-1", "secure_enclave").protection, .secureEnclave)
    }

    func testSettingsRoundTripAndDefaults() {
        let d = UserDefaults(suiteName: "t-" + UUID().uuidString)!
        XCTAssertTrue(AppSettings.load(d).preferSecureEnclave, "mặc định ưu tiên SE")
        XCTAssertEqual(AppSettings.load(d).keyProtection, "")
        var s = AppSettings(); s.preferSecureEnclave = false; s.keyProtection = "software"; s.save(d)
        XCTAssertFalse(AppSettings.load(d).preferSecureEnclave)
        XCTAssertEqual(AppSettings.load(d).keyProtection, "software")
    }

    func testMakeStoreTypes() {
        var s = AppSettings()
        XCTAssertEqual(KeyStoreSelection.makeStore(settings: s, secureEnclaveAvailable: true).protection, .secureEnclave)
        XCTAssertEqual(KeyStoreSelection.makeStore(settings: s, secureEnclaveAvailable: false).protection, .software)
        s.deviceID = "d"; s.keyProtection = "software"
        XCTAssertEqual(KeyStoreSelection.makeStore(settings: s, secureEnclaveAvailable: true).protection, .software)
    }

    // MARK: AppModel

    func makeModel(_ b: FakeBackend, compat: Bool = false, enrolled: Bool = true) -> AppModel {
        let d = UserDefaults(suiteName: "t-" + UUID().uuidString)!
        var s = AppSettings(); s.caURL = "https://ca.example.com"; s.deviceID = enrolled ? "dev-1" : ""; s.compatMode = compat; s.save(d)
        return AppModel(profile: DeviceProfile(defaultName: "iPhone", osVersion: "iOS 17"), makeBackend: { _, _ in b }, resolveClient: fakeResolver(),
                        defaults: d, now: { fixtureNow })
    }

    func testCompatBlockedWithSecureEnclave() async throws {
        let b = FakeBackend(); b.keyProtection = .secureEnclave
        b.deviceList = [device("dev-1", "active")]; b.serverList = [srv()]
        let m = makeModel(b, compat: true)
        await m.start(runLoop: false)
        XCTAssertFalse(m.compatAvailable)
        let got = await m.requestCert(server: b.serverList[0], account: "deploy")
        _ = try XCTUnwrap(got)
        let x = await m.exportBundle(server: b.serverList[0], account: "deploy")
        XCTAssertNil(x)
        XCTAssertTrue(b.exportCalls.isEmpty, "không được sinh/xuất khóa khi dùng Secure Enclave")
        XCTAssertTrue(m.banner?.text.contains("Secure Enclave") ?? false)
        XCTAssertTrue(m.banner?.text.contains("terminal nhúng") ?? false)
    }

    func testApplyRejectsCompatWhenSecureEnclave() async {
        let b = FakeBackend(); b.keyProtection = .secureEnclave
        let m = makeModel(b)
        await m.start(runLoop: false)
        var s = m.settings; s.compatMode = true
        do { try await m.apply(settings: s); XCTFail("phải từ chối") }
        catch { XCTAssertTrue(AppModel.message(for: error).contains("Secure Enclave")) }
        XCTAssertFalse(m.settings.compatMode)
    }

    func testEnrollRecordsKeyProtectionAndForgetClearsIt() async {
        let b = FakeBackend(); b.keyProtection = .secureEnclave
        let m = makeModel(b, enrolled: false)
        await m.start(runLoop: false)
        await m.enroll(name: "iPhone")
        XCTAssertEqual(m.settings.keyProtection, "secure_enclave")
        await m.forgetDevice()
        XCTAssertEqual(m.settings.keyProtection, "")
        XCTAssertTrue(b.keysDeleted)
    }
}
