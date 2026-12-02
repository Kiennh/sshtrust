import SSHTrustKit
import XCTest
@testable import SSHTrustTerminal

/// Same rule as the core package and SSHTrustKit's `SafeText`: control, format and line/paragraph separator
/// characters become one space each, and the length is capped.
final class TerminalDisplaySanitizerTests: XCTestCase {
    private let hostile = "a\u{202E}b\u{2066}c\u{200B}d\u{FEFF}e\u{2028}f\u{2029}g\u{0085}h\u{009B}i\u{1B}j\u{7F}k\u{0}l\u{200F}m\u{2069}n"

    override class func setUp() {
        super.setUp()
        TerminalLocalization.pinnedLanguage = "vi"
    }

    func testCleanReplacesControlAndFormatCharactersWithSpace() {
        XCTAssertEqual(TerminalLocalization.clean(hostile), "a b c d e f g h i j k l m n")
        XCTAssertEqual(TerminalLocalization.clean(hostile), SafeText.clean(hostile))
    }

    func testCleanCapsLength() {
        let long = String(repeating: "a", count: 2000)
        XCTAssertEqual(TerminalLocalization.clean(long).count, SafeText.maxLength)
    }

    func testTextArgumentsReplaceFormatCharactersWithSpace() {
        let msg = TerminalLocalization.text("ios.session.connection_error", hostile)
        for bad in ["\u{202E}", "\u{2066}", "\u{200B}", "\u{FEFF}", "\u{2028}", "\u{2029}", "\u{009B}", "\u{1B}"] {
            XCTAssertFalse(msg.contains(bad))
        }
        XCTAssertTrue(msg.contains("a b c d e f g h i j k l m n"))
    }
}
