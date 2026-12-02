import Foundation

/// Sanitizes text from the network, the CA or the user before it is shown (docs/i18n.md: "mọi tham số
/// ... phải được sanitize sau khi dịch và trước khi hiển thị").
///
/// Same rule as `SSHTrustiOSCore/DisplaySanitizer.swift` and the Go `agent.Clean`: drop control (Cc),
/// format (Cf) characters and the line/paragraph separators U+2028/U+2029, and cap the length.
/// The two packages keep separate copies on purpose for now; replace both with one shared helper
/// (SSHTrustKit) when it exists.
enum DisplaySanitizer {
    /// Maximum number of input scalars that are kept (matches the 512-character parameter limit).
    static let maxScalars = 512

    /// True for scalars that must never reach the screen.
    static func isUnsafe(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar.properties.generalCategory {
        case .control, .format, .lineSeparator, .paragraphSeparator:
            return true
        default:
            return false
        }
    }

    /// Keeps at most `maxScalars` leading scalars and replaces each unsafe one with `replacement`.
    /// The empty replacement removes them; " " turns them into spaces.
    static func sanitize(_ text: String, replacement: String = "") -> String {
        var out = ""
        for scalar in text.unicodeScalars.prefix(maxScalars) {
            if isUnsafe(scalar) {
                out += replacement
            } else {
                out.unicodeScalars.append(scalar)
            }
        }
        return out
    }
}
