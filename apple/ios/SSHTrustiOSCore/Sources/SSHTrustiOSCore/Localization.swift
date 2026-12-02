import Foundation
import SSHTrustKit

/// Localized strings owned by the iOS core package. Values from the network must be
/// sanitized before interpolation; catalog resources are embedded in the package.
///
/// Keys are semantic (`ios.<area>.<name>`). Placeholders are positional `%@` / `%lld`;
/// arguments are inserted with `String(format:)`, never used as the format string.
public enum IOSCoreLocalization {
    /// Tests only: pins the bundle to one lproj (`vi` or `en`) so assertions do not depend on
    /// the machine locale. The app never sets it; nil means the system's app language.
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
        // Every String argument is sanitized here, so callers cannot forget (CA/network values).
        let safe: [CVarArg] = arguments.map { ($0 as? String).map(clean) ?? $0 }
        return String(format: format, locale: Locale.current, arguments: safe)
    }

    /// Control and format characters become spaces and the length is capped: the shared rule of SSHTrustKit (`SafeText`).
    public static func clean(_ value: String) -> String {
        SafeText.clean(value)
    }
}
