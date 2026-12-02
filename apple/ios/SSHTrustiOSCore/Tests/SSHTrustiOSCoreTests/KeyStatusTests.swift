import XCTest
import SSHTrustTerminal
import SSHTrustKit
@testable import SSHTrustiOSCore

final class KeyStatusTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        IOSCoreLocalization.pinnedLanguage = "vi"
        TerminalLocalization.pinnedLanguage = "vi"
    }

    func S(prefer: Bool, avail: Bool, device: String, prot: String) -> KeyStatus {
        var s = AppSettings()
        s.preferSecureEnclave = prefer; s.deviceID = device; s.keyProtection = prot
        return KeyStatus.make(settings: s, secureEnclaveAvailable: avail)
    }

    func testNotEnrolledMatrix() {
        let a = S(prefer: true, avail: true, device: "", prot: "")
        XCTAssertEqual(a.protection, .secureEnclave); XCTAssertEqual(a.why, .preferredAndAvailable)
        XCTAssertEqual(a.label, "Sẽ dùng Secure Enclave"); XCTAssertTrue(a.compatBlocked)

        let b = S(prefer: true, avail: false, device: "", prot: "")
        XCTAssertEqual(b.protection, .software); XCTAssertEqual(b.why, .unavailable)
        XCTAssertEqual(b.label, "Sẽ dùng khóa phần mềm — máy này không có Secure Enclave"); XCTAssertFalse(b.compatBlocked)

        let c = S(prefer: false, avail: true, device: "", prot: "")
        XCTAssertEqual(c.protection, .software); XCTAssertEqual(c.why, .preferenceOff)
        XCTAssertEqual(c.label, "Sẽ dùng khóa phần mềm — bạn tắt ưu tiên Secure Enclave"); XCTAssertFalse(c.compatBlocked)

        let d = S(prefer: false, avail: false, device: "", prot: "")
        XCTAssertEqual(d.protection, .software); XCTAssertEqual(d.why, .preferenceOff)
    }

    func testNeverClaimsEnclaveKeyWhenNotEnrolled() {
        for prefer in [true, false] { for avail in [true, false] {
            let st = S(prefer: prefer, avail: avail, device: "", prot: "")
            XCTAssertNotEqual(st.label, "Secure Enclave")
            XCTAssertFalse(st.compatExplanation(compatOn: false).contains("nằm trong Secure Enclave"))
        } }
    }

    func testEnrolledReflectsRecordedKeyRegardlessOfPreferenceAndAvailability() {
        for prefer in [true, false] { for avail in [true, false] {
            let se = S(prefer: prefer, avail: avail, device: "d", prot: "secure_enclave")
            XCTAssertEqual(se.label, "Secure Enclave"); XCTAssertTrue(se.compatBlocked); XCTAssertEqual(se.why, .enrolled)
            XCTAssertTrue(se.compatExplanation(compatOn: false).contains("nằm trong Secure Enclave"))
            for p in ["software", ""] {
                let sw = S(prefer: prefer, avail: avail, device: "d", prot: p)
                XCTAssertEqual(sw.label, "Khóa phần mềm"); XCTAssertFalse(sw.compatBlocked); XCTAssertEqual(sw.why, .enrolled)
            }
        } }
    }

    func testCompatExplanationFollowsTruth() {
        let sw = S(prefer: false, avail: true, device: "", prot: "")
        XCTAssertEqual(sw.compatExplanation(compatOn: true), CompatWarning.body)
        XCTAssertEqual(sw.compatExplanation(compatOn: false), "Tắt: khóa riêng không bao giờ rời Keychain của app.")
        XCTAssertFalse(sw.compatExplanation(compatOn: true).contains("Ưu tiên Secure Enclave"))
        let will = S(prefer: true, avail: true, device: "", prot: "")
        XCTAssertTrue(will.compatExplanation(compatOn: false).contains("sẽ dùng khóa Secure Enclave"))
    }

    func testSimulatorIsNotUsable() {
        #if targetEnvironment(simulator)
        XCTAssertFalse(KeyStoreSelection.secureEnclaveUsable)
        #endif
    }
}
