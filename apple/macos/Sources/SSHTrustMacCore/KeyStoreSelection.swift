import CryptoKit
import Foundation
import SSHTrustKit

/// Chọn loại khóa lúc chạy. Hàm thuần để test được. Cùng luật với app iOS
/// (`apple/ios/SSHTrustiOSCore/.../KeyStoreSelection.swift`), sao chép chứ không import chéo giữa hai package.
public enum KeyStoreSelection {
    public struct Choice: Equatable, Sendable {
        public let protection: KeyProtection
        /// Giải thích ngắn bằng tiếng Việt để hiển thị trong Cài đặt.
        public let reason: String
    }

    /// Quy tắc:
    /// 1. Đã enroll: giữ đúng loại khóa đã ghi (rỗng = khóa phần mềm của bản cũ). KHÔNG tự đổi, vì khóa thiết bị
    ///    là định danh ở CA; đổi loại khóa = phải "Quên thiết bị" rồi enroll lại.
    /// 2. Chưa enroll: Secure Enclave nếu bật ưu tiên và máy có SE, ngược lại khóa phần mềm.
    public static func choose(prefer: Bool, secureEnclaveAvailable: Bool, deviceID: String, enrolledProtection: String) -> Choice {
        if !deviceID.isEmpty {
            if enrolledProtection == KeyProtection.secureEnclave.rawValue {
                return Choice(protection: .secureEnclave, reason: "Thiết bị đã đăng ký bằng khóa Secure Enclave.")
            }
            return Choice(protection: .software,
                          reason: "Thiết bị đã đăng ký bằng khóa phần mềm; muốn đổi sang Secure Enclave phải \"Quên thiết bị\" rồi đăng ký lại.")
        }
        if prefer && secureEnclaveAvailable { return Choice(protection: .secureEnclave, reason: "Sẽ dùng Secure Enclave khi đăng ký.") }
        if prefer { return Choice(protection: .software, reason: "Máy này không có Secure Enclave (Mac Intel không có chip T2, máy ảo...) nên dùng khóa phần mềm.") }
        return Choice(protection: .software, reason: "Đang tắt ưu tiên Secure Enclave nên dùng khóa phần mềm.")
    }

    /// Mac có Secure Enclave (Apple Silicon hoặc Intel có chip T2). Ngoài ra là máy ảo/Intel cũ.
    public static var secureEnclaveUsable: Bool { SecureEnclave.isAvailable }

    public static func choose(settings s: AppSettings, secureEnclaveAvailable: Bool = KeyStoreSelection.secureEnclaveUsable) -> Choice {
        choose(prefer: s.preferSecureEnclave, secureEnclaveAvailable: secureEnclaveAvailable,
               deviceID: s.deviceID, enrolledProtection: s.keyProtection)
    }

    /// Blob Secure Enclave nằm trong file 0600 ở `dir.seKeysDir` (không dùng Keychain: chữ ký ad-hoc đổi mỗi
    /// lần build nên Keychain hỏi lại quyền; xem docs/vi/dev/keys.md mục 2.1). Điều kiện ký theo Touch ID có hay không.
    public static func makeStore(settings s: AppSettings, dir: StateDir,
                                 secureEnclaveAvailable: Bool = KeyStoreSelection.secureEnclaveUsable) -> any KeyStore {
        switch choose(settings: s, secureEnclaveAvailable: secureEnclaveAvailable).protection {
        case .secureEnclave:
            return SecureEnclaveKeyStore(storage: FileSecretStorage(directory: dir.seKeysDir),
                                         accessPolicy: SecureEnclaveAccessPolicy.macOSDefault(),
                                         authenticationReasons: .init(device: "SSHTrust: đăng ký thiết bị hoặc xin chứng chỉ",
                                                                      user: "SSHTrust: đăng nhập SSH"))
        case .software:
            // Mục Keychain theo CA: hai profile không dùng chung khóa phần mềm.
            return SoftwareKeychainKeyStore(service: SoftwareKeychainKeyStore.defaultService + "." + dir.scopeID)
        }
    }
}

/// Sự thật về loại khóa của thiết bị này cho UI (một nguồn duy nhất, dựa trên `KeyStoreSelection`).
public struct KeyStatus: Equatable, Sendable {
    public let protection: KeyProtection
    public let enrolled: Bool
    public let reason: String

    public init(settings s: AppSettings, secureEnclaveAvailable: Bool = KeyStoreSelection.secureEnclaveUsable) {
        let c = KeyStoreSelection.choose(settings: s, secureEnclaveAvailable: secureEnclaveAvailable)
        self.init(protection: c.protection, enrolled: !s.deviceID.isEmpty, reason: c.reason)
    }

    public init(protection: KeyProtection, enrolled: Bool, reason: String) {
        self.protection = protection; self.enrolled = enrolled; self.reason = reason
    }

    /// Giá trị cho dòng "Khóa".
    public var label: String {
        switch (enrolled, protection) {
        case (true, .secureEnclave): return "Secure Enclave (không xuất được, cần Touch ID/mật khẩu mỗi lần ssh)"
        case (true, .software): return "Khóa phần mềm (Keychain)"
        case (false, .secureEnclave): return "Sẽ dùng Secure Enclave khi đăng ký"
        case (false, .software): return "Sẽ dùng khóa phần mềm (Keychain)"
        }
    }

    /// Khóa Secure Enclave vẫn chỉ được CA coi là khóa phần cứng khi thiết bị được xác nhận: quản trị viên xác nhận thủ công
    /// (docs/vi/dev/keys.md mục 3.1) hoặc, về sau, có attestation thật. Chưa có thì CA đối xử như khóa phần mềm.
    public static let attestationNote = "CA chưa tự xác minh được khóa nằm trong chip (chưa có attestation). Khóa Secure Enclave chỉ được coi là khóa phần cứng, và chỉ khi đó mới có thể vào server prod, sau khi quản trị viên xác nhận thủ công thiết bị này; trước đó CA đối xử như khóa phần mềm (chứng chỉ ngắn hạn, không vào prod)."

    /// Dòng trạng thái xác nhận cho UI. `attested` là cờ CA trả trong danh sách thiết bị (nil = chưa biết).
    public func attestationLine(attested: Bool?) -> String {
        switch (protection, attested) {
        case (.software, _):
            return "Khóa phần mềm: CA giới hạn TTL và không cấp server prod cho thiết bị này."
        case (.secureEnclave, true?):
            return "CA đã ghi nhận thiết bị này là khóa phần cứng (quản trị viên xác nhận hoặc attestation). Quyền vào prod vẫn theo grant và MFA."
        case (.secureEnclave, _):
            return Self.attestationNote
        }
    }
}
