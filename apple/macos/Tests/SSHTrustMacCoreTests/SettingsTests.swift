import Foundation
import XCTest
@testable import SSHTrustMacCore

/// Cài đặt của app chỉ còn Địa chỉ CA. Khóa UserDefaults cũ (issuer/clientID/hostPattern) bị bỏ qua và xóa khi lưu.
final class SettingsTests: XCTestCase {
    private func suite() -> UserDefaults { UserDefaults(suiteName: "settings-" + UUID().uuidString)! }

    func testRetiredDefaultsKeysAreIgnoredOnLoad() {
        let d = suite()
        d.set("http://keycloak:8080/realms/evg-dev", forKey: "sshtrust.issuer")
        d.set("sshtrust-client", forKey: "sshtrust.clientID")
        d.set("*", forKey: "sshtrust.hostPattern")
        d.set("https://ca.evg.example", forKey: "sshtrust.caURL")
        let s = AppSettings.load(d)
        XCTAssertEqual(s.caURL, "https://ca.evg.example", "caURL vẫn đọc bình thường")
        var expected = AppSettings(); expected.caURL = "https://ca.evg.example"
        XCTAssertEqual(s, expected, "không còn trường nào lấy từ khóa cũ")
    }

    func testSaveRemovesRetiredDefaultsKeys() {
        let d = suite()
        d.set("http://keycloak:8080/realms/evg-dev", forKey: "sshtrust.issuer")
        d.set("sshtrust-client", forKey: "sshtrust.clientID")
        d.set("*.evg", forKey: "sshtrust.hostPattern")
        var s = AppSettings.load(d)
        s.deviceID = "d9"
        s.save(d)
        XCTAssertNil(d.object(forKey: "sshtrust.issuer"))
        XCTAssertNil(d.object(forKey: "sshtrust.clientID"))
        XCTAssertNil(d.object(forKey: "sshtrust.hostPattern"))
        XCTAssertEqual(AppSettings.load(d).deviceID, "d9")
    }

    func testDefaults() {
        let s = AppSettings.load(suite())
        XCTAssertEqual(s.caURL, "http://localhost:8443")
        XCTAssertNoThrow(try s.validate(), "http tới localhost là mặc định dev")
    }

    func testCAURLRules() {
        var s = AppSettings(); s.caURL = "https://ca.example"; XCTAssertNoThrow(try s.validate())
        s.caURL = "  https://ca.example  "; XCTAssertNoThrow(try s.validate(), "khoảng trắng được cắt")
        s.caURL = ""; XCTAssertThrowsError(try s.validate())
        s.caURL = "ca.example"; XCTAssertThrowsError(try s.validate())
        s.caURL = "ftp://x"; XCTAssertThrowsError(try s.validate())
        s.caURL = "https://"; XCTAssertThrowsError(try s.validate())
        s.caURL = "https://ca example"; XCTAssertThrowsError(try s.validate())
    }

    /// Như `TransportPolicy.release` của iOS: http chỉ tới loopback, mọi máy khác phải https. Chặn khi lưu VÀ khi dùng.
    func testHTTPOnlyForLoopback() throws {
        var s = AppSettings()
        for ok in ["http://localhost:8443", "http://LOCALHOST", "http://127.0.0.1:8443", "http://[::1]:8443", "https://ca.evg.example"] {
            s.caURL = ok; XCTAssertNoThrow(try s.validate(), ok)
            XCTAssertNoThrow(try s.caBaseURL(), ok)
        }
        for bad in ["http://ca.evg.example", "http://keycloak:8080", "http://10.0.0.5:8443", "http://127.0.0.1.evil.example",
                    "http://localhost.evil.example", "http://[2001:db8::1]:8443", "http://a.local"] {
            s.caURL = bad
            XCTAssertThrowsError(try s.validate(), bad)
            XCTAssertThrowsError(try s.caBaseURL(), bad)
        }
    }

    func testCAURLRejectsUserinfo() {
        var s = AppSettings(); s.caURL = "https://user:pass@ca.example"
        XCTAssertThrowsError(try s.validate())
    }

    func testNormalizedTrimsCAURL() {
        var s = AppSettings(); s.caURL = " \nhttps://ca.x \t"
        XCTAssertEqual(s.normalized().caURL, "https://ca.x")
    }
}
