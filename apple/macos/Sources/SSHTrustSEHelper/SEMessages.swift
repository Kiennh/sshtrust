import Foundation

/// Text the helper prints for the CLI to show (stderr, and the reason in the authentication box).
///
/// The protocol carries only codes and exit statuses; stderr is free text, so the wording can follow the user's
/// language. Language rule, the same as the CLI's (docs/i18n.md): SSHTRUST_LANG, LC_ALL, LC_MESSAGES, LANG, then
/// the system language; `vi*` gives Vietnamese, anything else English.
///
/// The table is compiled in (not a resource bundle) because build-helper.sh ships `sshtrust-se` as a single file.
enum SEMessages {
    /// Environment used to pick the language; tests pass their own.
    /// Language to use instead of the environment's. Only tests set it (through `withValue`).
    @TaskLocal static var languageOverride: String?

    static func language(environment: [String: String] = ProcessInfo.processInfo.environment) -> String {
        if let languageOverride { return languageOverride }
        for name in ["SSHTRUST_LANG", "LC_ALL", "LC_MESSAGES", "LANG"] {
            guard let raw = environment[name]?.trimmingCharacters(in: .whitespaces), !raw.isEmpty else { continue }
            let code = raw.lowercased().prefix(while: { $0 != "_" && $0 != "-" && $0 != "." && $0 != "@" })
            if code == "vi" { return "vi" }
            if !code.isEmpty && code != "c" && code != "posix" { return "en" }
        }
        if let first = Locale.preferredLanguages.first, first.lowercased().hasPrefix("vi") { return "vi" }
        return "en"
    }

    static func text(_ key: String, _ arguments: CVarArg..., environment: [String: String] = ProcessInfo.processInfo.environment) -> String {
        let pair = table[key] ?? (key, key)
        let lang = language(environment: environment)
        let format = lang == "vi" ? pair.0 : pair.1
        guard !arguments.isEmpty else { return format }
        return String(format: format, locale: Locale(identifier: lang), arguments: arguments)
    }

    /// (vi, en). Placeholders are %@ only.
    static let table: [String: (String, String)] = [
        "se.reason.enroll": ("SSHTrust: đăng ký thiết bị", "SSHTrust: enroll device"),
        "se.reason.certificate": ("SSHTrust: xin chứng chỉ", "SSHTrust: request certificate"),
        "se.reason.user_auth": ("SSHTrust: đăng nhập SSH", "SSHTrust: sign in to SSH"),
        "se.usage": ("Cách dùng: sshtrust-se available | pubkey --dir D --role device|user | sign --dir D --role device|user | delete --dir D",
                     "Usage: sshtrust-se available | pubkey --dir D --role device|user | sign --dir D --role device|user | delete --dir D"),
        "se.bad_command": ("Lệnh không hợp lệ: %@. %@", "Invalid command: %@. %@"),
        "se.bad_flag": ("Tham số không hợp lệ hoặc thiếu giá trị: %@. %@", "Invalid argument or missing value: %@. %@"),
        "se.dir_absolute": ("--dir phải là đường dẫn tuyệt đối.", "--dir must be an absolute path."),
        "se.role": ("--role phải là device hoặc user.", "--role must be device or user."),
        "se.missing_arg": ("Thiếu tham số bắt buộc. %@", "Missing required argument. %@"),
        "se.stdin_unreadable": ("Không đọc được thông điệp cần ký từ stdin.", "Could not read the message to sign from stdin."),
        "se.stdin_empty": ("Thông điệp cần ký (stdin) đang rỗng.", "The message to sign (stdin) is empty."),
        "se.stdin_too_large": ("Thông điệp cần ký quá lớn (tối đa 1 MiB).", "The message to sign is too large (maximum 1 MiB)."),
        "se.refuse_device": ("Thông điệp không phải EnrollMessage/SignMessage của SSHTrust nên khóa thiết bị từ chối ký.",
                             "The message is not an SSHTrust EnrollMessage/SignMessage, so the device key refuses to sign it."),
        "se.refuse_user": ("Thông điệp không phải yêu cầu xác thực SSH cho chứng chỉ ecdsa-sha2-nistp256 nên khóa từ chối ký (role user).",
                           "The message is not an SSH authentication request for an ecdsa-sha2-nistp256 certificate, so the key refuses to sign it (role user)."),
        "se.cert_not_device_key": ("Chứng chỉ trong yêu cầu không thuộc khóa của thiết bị này nên không ký.",
                                   "The certificate in the request does not belong to this device's key, so nothing is signed."),
        "se.signature_length": ("Chữ ký có độ dài bất thường.", "The signature has an unexpected length."),
        "se.error_secure_enclave": ("Lỗi Secure Enclave.", "Secure Enclave error."),
        "se.error_storage": ("Lỗi lưu khóa.", "Key storage error."),
        "se.error_unknown": ("Lỗi không xác định khi thao tác với khóa.", "Unknown error while using the key."),
    ]
}
