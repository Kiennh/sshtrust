import Foundation

/// The one cleaner for text that comes from outside the app (CA responses, CLI output, OS errors, server or
/// profile names) before it is shown or interpolated into a localized message.
///
/// Same rule as `Clean` in internal/agent/servers.go: control characters (Cc, including ESC and line breaks),
/// format characters (Cf: bidi overrides and isolates, zero-width marks, BOM, soft hyphen) and the Unicode line
/// and paragraph separators (U+2028/U+2029) become one space each. Letters, combining marks, emoji and
/// no-break spaces are kept. The result is cut to `maxLength` unicode scalars (no ellipsis, like `truncateRunes`
/// in Go), so a hostile value cannot fill the screen.
public enum SafeText {
    /// Longest text kept for one value (parameters and diagnostics).
    public static let maxLength = 512

    public static func clean(_ text: String, maxLength limit: Int = SafeText.maxLength) -> String {
        var out = String.UnicodeScalarView()
        var kept = 0
        for scalar in text.unicodeScalars {
            if kept == limit { break }
            let category = scalar.properties.generalCategory
            let blank = category == .control || category == .format || scalar == "\u{2028}" || scalar == "\u{2029}"
            out.append(blank ? " " : scalar)
            kept += 1
        }
        return String(out)
    }
}
