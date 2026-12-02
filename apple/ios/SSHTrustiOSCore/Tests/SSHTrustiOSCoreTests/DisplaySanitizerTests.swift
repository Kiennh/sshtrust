import SSHTrustKit
import XCTest
@testable import SSHTrustiOSCore

/// Values that come from the network or the CA must not carry bidi overrides, zero-width or
/// line-separator characters into a localized message, and must be length-capped. The rule is
/// SSHTrustKit's `SafeText` (same as Go `agent.Clean`): control and format characters become one space each.
final class DisplaySanitizerTests: XCTestCase {
    /// C0, DEL, C1 (Cc), bidi (Cf U+202E, U+2066-2069), zero-width (U+200B-200F), BOM (U+FEFF),
    /// U+2028/U+2029. Letters a-n are kept so the expected result is easy to read.
    private let hostile = "a\u{202E}b\u{2066}c\u{200B}d\u{FEFF}e\u{2028}f\u{2029}g\u{0085}h\u{009B}i\u{1B}j\u{7F}k\u{0}l\u{200F}m\u{2069}n"

    override class func setUp() {
        super.setUp()
        IOSCoreLocalization.pinnedLanguage = "vi"
    }

    func testCleanReplacesControlAndFormatCharactersWithSpace() {
        XCTAssertEqual(IOSCoreLocalization.clean(hostile), "a b c d e f g h i j k l m n")
        XCTAssertEqual(IOSCoreLocalization.clean(hostile), SafeText.clean(hostile))
    }

    func testCleanCapsLength() {
        let long = String(repeating: "a", count: 2000)
        XCTAssertEqual(IOSCoreLocalization.clean(long).count, SafeText.maxLength)
    }

    func testCleanKeepsNoBreakSpace() {
        XCTAssertEqual(IOSCoreLocalization.clean("a\u{00A0}b"), "a\u{00A0}b")
    }

    func testTextArgumentsReplaceFormatCharactersWithSpace() {
        IOSCoreLocalization.pinnedLanguage = "en"
        defer { IOSCoreLocalization.pinnedLanguage = "vi" }
        let msg = IOSCoreLocalization.text("ios.ca.already_listed", hostile)
        XCTAssertEqual(msg, "CA a b c d e f g h i j k l m n is already in the list.")
        for bad in ["\u{202E}", "\u{2066}", "\u{200B}", "\u{FEFF}", "\u{2028}", "\u{2029}", "\u{009B}", "\u{1B}"] {
            XCTAssertFalse(msg.contains(bad))
        }
    }

    func testValidationCleanReplacesFormatCharactersWithSpace() {
        XCTAssertEqual(Validation.clean("a\u{202E}b\u{2028}c\u{00A0}d\u{200B}e"), "a b c\u{00A0}d e")
        XCTAssertEqual(Validation.clean(String(repeating: "x", count: 2000)).count, SafeText.maxLength)
    }
}
