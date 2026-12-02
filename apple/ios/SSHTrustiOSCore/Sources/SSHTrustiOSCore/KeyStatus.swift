import CryptoKit
import Foundation
import SSHTrustKit

/// Sự thật về loại khóa của thiết bị này, tách khỏi View để test được. Mọi nhãn/giải thích về loại khóa và
/// việc khóa công tắc "Chế độ tương thích" đều lấy từ đây (một nguồn duy nhất, dựa trên `KeyStoreSelection`).
public struct KeyStatus: Equatable, Sendable {
    public enum Why: Equatable, Sendable {
        /// Đã enroll: loại khóa đã ghi.
        case enrolled
        /// Chưa enroll, dùng Secure Enclave (bật ưu tiên và máy có SE thật).
        case preferredAndAvailable
        /// Chưa enroll, dùng khóa phần mềm vì máy không có SE (hoặc là Simulator).
        case unavailable
        /// Chưa enroll, dùng khóa phần mềm vì người dùng tắt ưu tiên Secure Enclave.
        case preferenceOff
    }

    public let protection: KeyProtection
    public let enrolled: Bool
    public let why: Why

    /// SE thật: khóa không xuất được nên chế độ tương thích không dùng được.
    public var compatBlocked: Bool { protection == .secureEnclave }

    /// Giá trị cho dòng "Khóa" trong Cài đặt.
    public var label: String {
        switch (enrolled, protection) {
        case (true, .secureEnclave): return "Secure Enclave"
        case (true, .software): return IOSCoreLocalization.text("ios.key.software")
        case (false, .secureEnclave): return IOSCoreLocalization.text("ios.key.will_use_se")
        case (false, .software):
            return why == .preferenceOff
                ? IOSCoreLocalization.text("ios.key.software_pref_off")
                : IOSCoreLocalization.text("ios.key.software_no_se")
        }
    }

    /// Chú thích dưới công tắc "Chế độ tương thích".
    public func compatExplanation(compatOn: Bool) -> String {
        switch (enrolled, protection) {
        case (true, .secureEnclave):
            return IOSCoreLocalization.text("ios.key.device_key_se_no_export")
        case (false, .secureEnclave):
            return IOSCoreLocalization.text("ios.key.will_se_no_export")
        case (_, .software):
            return compatOn ? CompatWarning.body : IOSCoreLocalization.text("ios.key.off_never_leaves")
        }
    }

    /// Mô tả cho màn đăng ký (onboarding) và màn xin chứng chỉ.
    public var enrollDescription: String {
        protection == .secureEnclave
            ? IOSCoreLocalization.text("ios.key.create_se")
            : IOSCoreLocalization.text("ios.key.create_keychain")
    }


    public static func make(settings s: AppSettings, secureEnclaveAvailable: Bool = KeyStoreSelection.secureEnclaveUsable) -> KeyStatus {
        make(settings: s, protection: KeyStoreSelection.choose(settings: s, secureEnclaveAvailable: secureEnclaveAvailable).protection)
    }

    /// Dùng khi đã biết loại khóa thật của backend (ví dụ vừa dựng backend mới).
    public static func make(settings s: AppSettings, protection: KeyProtection) -> KeyStatus {
        let enrolled = !s.deviceID.isEmpty
        let why: Why
        if enrolled { why = .enrolled }
        else if protection == .secureEnclave { why = .preferredAndAvailable }
        else if s.preferSecureEnclave { why = .unavailable }
        else { why = .preferenceOff }
        return KeyStatus(protection: protection, enrolled: enrolled, why: why)
    }
}
