import CryptoKit
import Foundation
import SSHTrustKit

/// Chọn loại khóa lúc chạy. Hàm thuần để test được trên macOS/CI.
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
        if prefer { return Choice(protection: .software, reason: "Máy này không có Secure Enclave (ví dụ Simulator) nên dùng khóa phần mềm.") }
        return Choice(protection: .software, reason: "Đang tắt ưu tiên Secure Enclave nên dùng khóa phần mềm.")
    }

    /// `SecureEnclave.isAvailable` trả true trên iOS Simulator (Apple Silicon) nhưng ở đó không tạo được khóa
    /// có `biometryCurrentSet` (LAError -1020), nên Simulator luôn coi là KHÔNG có Secure Enclave.
    public static var secureEnclaveUsable: Bool {
        #if targetEnvironment(simulator)
        return false
        #else
        return SecureEnclave.isAvailable
        #endif
    }

    public static func choose(settings s: AppSettings, secureEnclaveAvailable: Bool = KeyStoreSelection.secureEnclaveUsable) -> Choice {
        choose(prefer: s.preferSecureEnclave, secureEnclaveAvailable: secureEnclaveAvailable,
               deviceID: s.deviceID, enrolledProtection: s.keyProtection)
    }

    /// Kho khóa của đúng một profile: service Keychain có hậu tố theo `s.scopeID`, nên khóa của CA này không lẫn CA khác.
    public static func makeStore(settings s: AppSettings, secureEnclaveAvailable: Bool = KeyStoreSelection.secureEnclaveUsable) -> any KeyStore {
        switch choose(settings: s, secureEnclaveAvailable: secureEnclaveAvailable).protection {
        case .secureEnclave:
            // Lời giải thích trong hộp Face ID/Touch ID: ký proof của thiết bị hoặc đăng nhập SSH ở terminal nhúng.
            return SecureEnclaveKeyStore(
                service: CAScope.service(SecureEnclaveKeyStore.defaultService, scope: s.scopeID),
                authenticationReasons: .init(
                    device: "Xác nhận khóa thiết bị SSHTrust để xin chứng chỉ SSH",
                    user: "Xác nhận đăng nhập SSH bằng khóa trong Secure Enclave"))
        case .software:
            return SoftwareKeychainKeyStore(service: CAScope.service(SoftwareKeychainKeyStore.defaultService, scope: s.scopeID))
        }
    }
}
