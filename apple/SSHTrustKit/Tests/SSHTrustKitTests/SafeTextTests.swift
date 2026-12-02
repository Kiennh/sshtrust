import XCTest
@testable import SSHTrustKit

/// `SafeText.clean` is the one cleaner for untrusted text; it must match `Clean` in internal/agent/servers.go
/// (Cc, Cf, U+2028/2029 become spaces, nothing else changes) and cut the length.
final class SafeTextTests: XCTestCase {
    func testControlCharactersBecomeSpaces() {
        XCTAssertEqual(SafeText.clean("a\u{1B}[2Jb\nc\td\u{7F}e"), "a [2Jb c d e")
        XCTAssertEqual(SafeText.clean("x\r\ny\u{0}z"), "x  y z")
    }

    func testC1ControlCharactersBecomeSpaces() {
        // U+0080...U+009F are Cc too; U+009B is the 8-bit CSI that starts a terminal sequence.
        XCTAssertEqual(SafeText.clean("x\u{9B}31my\u{85}z\u{80}w"), "x 31my z w")
    }

    func testFormatCharactersBecomeSpaces() {
        // Bidi overrides and isolates, zero-width marks, BOM, soft hyphen (Cf).
        XCTAssertEqual(SafeText.clean("a\u{202E}b\u{202A}c\u{2066}d\u{2069}e\u{200B}f\u{200F}g\u{FEFF}h\u{00AD}i"),
                       "a b c d e f g h i")
    }

    func testLineAndParagraphSeparatorsBecomeSpaces() {
        XCTAssertEqual(SafeText.clean("a\u{2028}b\u{2029}c"), "a b c")
    }

    func testEveryListedCodePointIsReplaced() {
        var listed: [UInt32] = Array(0x00...0x1F) + Array(0x7F...0x9F)
        listed += Array(0x200B...0x200F) + Array(0x202A...0x202E) + Array(0x2066...0x2069)
        listed += [0x2028, 0x2029, 0xFEFF, 0x00AD, 0x061C]
        for code in listed {
            let scalar = Unicode.Scalar(code)!
            XCTAssertEqual(SafeText.clean("a\(Character(scalar))b"), "a b", String(format: "U+%04X", code))
        }
    }

    func testPrintableTextIsKept() {
        // Vietnamese, emoji, combining marks and no-break space are not replaced (as in Go's Clean).
        let text = "Thiết bị \u{1F510} e\u{0301} a\u{00A0}b"
        XCTAssertEqual(SafeText.clean(text), text)
        XCTAssertEqual(SafeText.clean("%@%d%n"), "%@%d%n", "format specifiers stay literal text")
    }

    func testLengthIsCutInScalars() {
        let long = String(repeating: "x", count: 600)
        XCTAssertEqual(SafeText.clean(long).unicodeScalars.count, SafeText.maxLength)
        XCTAssertEqual(SafeText.maxLength, 512)
        let exact = String(repeating: "y", count: 512)
        XCTAssertEqual(SafeText.clean(exact), exact)
        XCTAssertEqual(SafeText.clean("abcdef", maxLength: 3), "abc")
        XCTAssertEqual(SafeText.clean("", maxLength: 3), "")
    }

    func testCAParameterIsCleanedBeforeInterpolation() {
        let e = CAError.httpCode(method: "POST", path: "/v1/ssh/sign", status: 409, message: "", code: "device_not_active",
                                 params: ["status": "pen\u{7}ding\u{202E}%@"])
        XCTAssertEqual(withLocale("en") { e.userMessage }, "The device has not been approved or was revoked (status: pen ding %@)")
    }

    func testSanitizersInTheKitUseTheSameRule() {
        let hostile = "a\u{202E}b\u{1B}c\u{2028}d\u{00A0}e"
        let expected = SafeText.clean(hostile)
        XCTAssertEqual(expected, "a b c d\u{00A0}e")
        XCTAssertEqual(SSHTrustLocalization.value(hostile), expected)
        XCTAssertEqual(ServerLogic.clean(hostile), expected)
        XCTAssertEqual(SSHTrustLocalization.value(String(repeating: "z", count: 2000)).unicodeScalars.count, SafeText.maxLength)
    }
}
