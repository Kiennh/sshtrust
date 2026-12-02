import Foundation

/// Text the helper prints for the CLI to show (stderr, and the reason in the authentication box).
///
/// The protocol carries only codes and exit statuses; stderr is free text, so the wording can follow the user's
/// language. Language rule, the same as the CLI's (docs/i18n.md): SSHTRUST_LANG, LC_ALL, LC_MESSAGES, LANG, then
/// the system language; `vi*` gives Vietnamese, anything else English.
///
/// Every string the helper prints is compiled in. The helper ships without the Kit's resource bundle
/// (`SSHTrustKit_SSHTrustKit.bundle`), so it must not call `SSHTrustLocalization`/`errorDescription` of Kit types:
/// Secure Enclave and storage errors are rendered from this table (`SEHelper.message(for:)`). The entries copied
/// from the Kit catalog (`copiedFromKit`) are checked against it by SEMessagesTests.
enum SEMessages {
    /// Keys whose vi/en text is copied from the Kit catalog `Localizable.xcstrings`; the same key names are used.
    static let copiedFromKit: [String] = [
        "error.secure_enclave.unavailable", "error.secure_enclave.user_cancelled",
        "error.secure_enclave.authentication_failed", "error.secure_enclave.biometry_unavailable",
        "error.secure_enclave.missing_entitlement", "error.secure_enclave.key_invalidated",
        "error.secure_enclave.creation_failed", "error.secure_enclave.keychain",
        "error.secure_enclave.storage", "error.secure_enclave.other", "se.foreign_key",
    ]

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
        "se.error_storage_io": ("Lỗi ghi/đọc file (errno %d).", "File read/write error (errno %d)."),
        "error.secure_enclave.unavailable": ("Thiết bị này không có Secure Enclave (ví dụ iOS Simulator). Tắt \"Ưu tiên Secure Enclave\" trong Cài đặt để dùng khóa phần mềm.",
                 "This device has no Secure Enclave (for example, an iOS Simulator). Disable “Prefer Secure Enclave” in Settings to use a software key."),
        "error.secure_enclave.user_cancelled": ("Bạn đã hủy xác thực sinh trắc học nên chưa ký được. Hãy thử lại và xác thực bằng Face ID/Touch ID.",
                 "Biometric authentication was cancelled, so signing did not complete. Try again with Face ID/Touch ID."),
        "error.secure_enclave.authentication_failed": ("Xác thực sinh trắc học không thành công. Hãy thử lại.",
                 "Biometric authentication failed. Try again."),
        "error.secure_enclave.biometry_unavailable": ("Face ID/Touch ID chưa sẵn sàng (chưa đăng ký, bị khóa do thử sai nhiều lần, hoặc chưa đặt passcode). Kiểm tra trong Cài đặt iPhone rồi thử lại.",
                 "Face ID/Touch ID is not ready. Check device settings and try again."),
        "error.secure_enclave.missing_entitlement": ("App chưa được ký đúng nên không dùng được Secure Enclave/Keychain. Chạy app đã ký (Xcode, Personal Team) trên máy thật.",
                 "The app is not signed to use Secure Enclave/Keychain. Run a signed app on a real device."),
        "error.secure_enclave.key_invalidated": ("Khóa Secure Enclave không còn dùng được (đã đổi sinh trắc học/passcode hoặc dữ liệu hỏng). Vào Cài đặt, chọn \"Quên thiết bị\" rồi đăng ký lại.",
                 "The Secure Enclave key is no longer usable. Forget the device in Settings and enroll it again."),
        "error.secure_enclave.creation_failed": ("Không tạo được khóa trong Secure Enclave (%@). Máy cần đặt passcode và đăng ký Face ID/Touch ID.",
                 "Could not create a Secure Enclave key (%@). The device needs a passcode and Face ID/Touch ID."),
        "error.secure_enclave.keychain": ("Keychain lỗi %d khi lưu khóa Secure Enclave.",
                 "Keychain error %d while storing the Secure Enclave key."),
        "error.secure_enclave.storage": ("Không lưu/đọc được khóa Secure Enclave: %@",
                 "Could not save/read the Secure Enclave key: %@"),
        "error.secure_enclave.other": ("Lỗi Secure Enclave: %@",
                 "Secure Enclave error: %@"),
        "se.foreign_key": ("khóa không phải khóa của Kit",
                 "the key does not belong to SSHTrustKit"),
    ]
}
