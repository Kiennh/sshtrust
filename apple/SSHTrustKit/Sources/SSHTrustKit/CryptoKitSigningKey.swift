import CryptoKit
import Foundation
import LocalAuthentication

/// Khóa CryptoKit nằm sau một `SigningKey`, để lộ cho thư viện SSH (SwiftNIO SSH) ký trực tiếp trong tiến trình.
///
/// Vì sao cần: terminal nhúng không đi qua `SigningKey.sign` (async, ký SHA-256 của thông điệp tùy ý) mà phải
/// đưa chính đối tượng khóa cho `NIOSSHPrivateKey`, vì thư viện tự dựng và ký payload userauth. Với Secure
/// Enclave, `SecureEnclave.P256.Signing.PrivateKey` chỉ là tham chiếu mờ tới khóa trong chip: không có
/// đường nào lấy khóa riêng ra từ nó (hộp Face ID/Touch ID vẫn hiện ở mỗi lần ký theo access control của khóa).
public enum CryptoKitSigningKey: @unchecked Sendable {
    /// Khóa phần mềm (Keychain / Simulator). Đã xuất được sẵn (`exportOpenSSHPrivateKey`), không thêm rủi ro mới.
    case software(P256.Signing.PrivateKey)
    /// Khóa trong Secure Enclave, không xuất được.
    case secureEnclave(SecureEnclave.P256.Signing.PrivateKey)

    public var publicKey: SSHPublicKey {
        switch self {
        case .software(let k): return SSHPublicKey(k.publicKey)
        case .secureEnclave(let k): return SSHPublicKey(k.publicKey)
        }
    }
}

public extension SigningKey {
    /// Khóa CryptoKit tương ứng; nil nếu cài đặt `SigningKey` này không phải khóa của Kit.
    var cryptoKitSigningKey: CryptoKitSigningKey? {
        if let k = self as? SoftwareSigningKey { return .software(k.privateKey) }
        if let k = self as? SecureEnclaveSigningKey { return .secureEnclave(k.privateKey) }
        return nil
    }
}

public extension SecureEnclaveError {
    /// Phân loại lỗi CryptoKit/LocalAuthentication/Security phát sinh khi ký (ví dụ hủy Face ID thành
    /// `.userCancelled`), cùng quy tắc với `SecureEnclaveSigningKey.sign`. Dùng khi ký xảy ra bên ngoài Kit.
    static func fromSigningError(_ error: Error) -> SecureEnclaveError { map(error) }
}

/// Khóa CryptoKit gắn với MỘT `LAContext` do ta giữ, để hủy được hộp Face ID/Touch ID đang chờ.
///
/// Khóa Secure Enclave của Kit được nạp với `LAContext` cục bộ không ai giữ nên không hủy được hộp xác thực đang hiện
/// (ví dụ người dùng bấm "Ngắt kết nối" khi Face ID còn chờ). Ở đây khóa được dựng lại từ chính blob của nó
/// (`dataRepresentation`, access control như cũ: `.biometryCurrentSet`...) kèm context riêng; `invalidate()` hủy lần xác thực
/// đang chờ (lần ký đang chặn sẽ lỗi `LAError.appCancel` -> `SecureEnclaveError.userCancelled`) và vô hiệu context.
/// Khóa phần mềm: không có context, `invalidate()` không làm gì.
public final class SigningKeyBinding: @unchecked Sendable {
    public let key: CryptoKitSigningKey
    private let context: LAContext?

    /// `reason`: lời giải thích hiện trong hộp Face ID/Touch ID (nil = mặc định hệ thống).
    public init(_ signing: any SigningKey, reason: String? = nil) throws {
        switch signing.cryptoKitSigningKey {
        case .software(let k)?:
            key = .software(k); context = nil
        case .secureEnclave(let k)?:
            let ctx = LAContext()
            if let reason { ctx.localizedReason = reason }
            do {
                key = .secureEnclave(try SecureEnclave.P256.Signing.PrivateKey(
                    dataRepresentation: k.dataRepresentation, authenticationContext: ctx))
            } catch { throw SecureEnclaveError.keyInvalidated }
            context = ctx
        case nil:
            throw SecureEnclaveError.other(SSHTrustLocalization.text("se.foreign_key"))
        }
    }

    public var publicKey: SSHPublicKey { key.publicKey }

    /// Hủy hộp xác thực đang chờ và không cho context dùng lại. An toàn khi gọi nhiều lần, từ luồng bất kỳ.
    public func invalidate() { context?.invalidate() }
}
