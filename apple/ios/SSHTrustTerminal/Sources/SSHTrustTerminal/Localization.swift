import Foundation
import SSHTrustKit

/// Localized strings owned by the terminal package. Catalog is embedded at build time; keys are
/// semantic (`ios.<area>.<name>`) and placeholders are `%@`. Arguments come from the network or the
/// CA and must be sanitized by the caller before they are passed in; they are never a format string.
public enum TerminalLocalization {
    /// Tests only: pins the bundle to one lproj (`vi` or `en`). The app never sets it.
    public static var pinnedLanguage: String?

    static var bundle: Bundle {
        if let lang = pinnedLanguage,
           let path = Bundle.module.path(forResource: lang, ofType: "lproj"),
           let pinned = Bundle(path: path) {
            return pinned
        }
        return .module
    }

    public static func text(_ key: String, _ arguments: CVarArg...) -> String {
        let format = String(localized: String.LocalizationValue(key), bundle: bundle)
        guard !arguments.isEmpty else { return format }
        // Every String argument is sanitized here (control and format characters become spaces), so callers cannot forget.
        let safe: [CVarArg] = arguments.map { ($0 as? String).map(clean) ?? $0 }
        return String(format: format, locale: Locale.current, arguments: safe)
    }

    /// Control and format characters become spaces and the length is capped: the shared rule of SSHTrustKit (`SafeText`).
    static func clean(_ value: String) -> String {
        SafeText.clean(value)
    }
}
