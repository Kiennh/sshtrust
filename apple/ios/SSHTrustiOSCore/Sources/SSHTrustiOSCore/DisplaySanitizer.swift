import Foundation

/// Sanitizes text from the network, the CA or the user before it is shown (docs/i18n.md: "mọi tham số
/// ... phải được sanitize sau khi dịch và trước khi hiển thị").
///
/// The rule is the same as the Go `agent.Clean` and the portal `sanitizeText`: drop control characters
/// (Cc: C0, DEL, C1) and format characters (Cf: bidi overrides/isolates, zero-width marks, BOM), plus
/// the line and paragraph separators U+2028/U+2029. Length is capped so a hostile value cannot flood
/// the screen. This is the only place that defines the rule for the iOS core package; the terminal
/// package has its own copy (`SSHTrustTerminal/DisplaySanitizer.swift`) because the two packages do not
/// share internal code. Replace both with a shared SSHTrustKit helper when one exists.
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
