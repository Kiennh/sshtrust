import Foundation
import NIOSSH
import SSHTrustKit

/// Cầu nối `SigningKey` của Kit -> `NIOSSHPrivateKey`, và nạp chứng chỉ người dùng.
///
/// Khóa Secure Enclave đi vào NIOSSH dưới dạng `SecureEnclave.P256.Signing.PrivateKey` (tham chiếu mờ tới khóa
/// trong chip): NIOSSH ký payload userauth qua CryptoKit, Face ID/Touch ID hiện ở mỗi lần ký. Không có đường nào
/// lấy khóa riêng ra.
public enum KeyBridge {
    public static func privateKey(for key: any SigningKey) throws -> NIOSSHPrivateKey {
        switch key.cryptoKitSigningKey {
        case .software(let k): return NIOSSHPrivateKey(p256Key: k)
        case .secureEnclave(let k): return NIOSSHPrivateKey(secureEnclaveP256Key: k)
        case nil: throw SessionFailure.config(TerminalLocalization.text("ios.bridge.device_key_unusable"))
        }
    }

    /// Như `privateKey(for:)` nhưng khóa Secure Enclave được gắn với một `LAContext` do ta giữ: gọi `invalidate()` trên binding trả về
    /// sẽ hủy hộp Face ID/Touch ID đang chờ. Dùng cho phiên SSH (`reason` hiện trong hộp xác thực).
    public static func bind(_ key: any SigningKey, reason: String?) throws -> (NIOSSHPrivateKey, SigningKeyBinding) {
        let binding: SigningKeyBinding
        do { binding = try SigningKeyBinding(key, reason: reason) }
        catch let e as SecureEnclaveError {
            // Khóa không phải của Kit (.foreignKey) hoặc lỗi không phân loại được (.other): cùng thông điệp "khóa thiết bị
            // không dùng được", không phải lỗi sinh trắc học.
            switch e {
            case .foreignKey, .other:
                throw SessionFailure.config(TerminalLocalization.text("ios.bridge.device_key_unusable"))
            default:
                throw SessionFailure.biometry(e.errorDescription ?? TerminalLocalization.text("ios.bridge.se_key_unusable"))
            }
        }
        switch binding.key {
        case .software(let k): return (NIOSSHPrivateKey(p256Key: k), binding)
        case .secureEnclave(let k): return (NIOSSHPrivateKey(secureEnclaveP256Key: k), binding)
        }
    }

    /// Phân tích dòng chứng chỉ người dùng (`ecdsa-sha2-nistp256-cert-v01@openssh.com <base64> ...`) và kiểm tra nó
    /// thực sự dành cho khóa `key`, loại user, có `principal`, còn hạn ít nhất `minLeft` giây (CA là bên ký thật; ở đây
    /// chỉ chặn sớm những chứng chỉ chắc chắn bị máy chủ từ chối, tránh bật Face ID vô ích).
    public static func certifiedKey(line: String, for key: SSHPublicKey, principal: String,
                                    now: Date = Date(), minLeft: TimeInterval = 5) throws -> NIOSSHCertifiedPublicKey {
        let fields = line.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\n" || $0 == "\r" })
        guard fields.count >= 2, fields[0] == "ecdsa-sha2-nistp256-cert-v01@openssh.com" else {
            throw SessionFailure.config(TerminalLocalization.text("ios.cert.not_p256"))
        }
        let clean = fields[0] + " " + fields[1] // bỏ comment; không để dữ liệu thừa đi vào parser
        guard let pub = try? NIOSSHPublicKey(openSSHPublicKey: String(clean)),
              let cert = NIOSSHCertifiedPublicKey(pub) else {
            throw SessionFailure.config(TerminalLocalization.text("ios.cert.unreadable"))
        }
        guard cert.type == .user else { throw SessionFailure.config(TerminalLocalization.text("ios.cert.not_user")) }
        let mine = try? NIOSSHPublicKey(openSSHPublicKey: key.authorizedKey.trimmingCharacters(in: .whitespacesAndNewlines))
        guard let mine, cert.key == mine else {
            throw SessionFailure.config(TerminalLocalization.text("ios.cert.other_key"))
        }
        guard cert.validPrincipals.contains(principal) else {
            throw SessionFailure.config(TerminalLocalization.text("ios.cert.principal_missing", String(describing: principal)))
        }
        // Chặn trước khi người dùng bị hỏi Face ID: chứng chỉ chắc chắn không dùng được.
        guard cert.validBefore != UInt64.max, cert.validAfter <= UInt64(Int64.max), cert.validBefore <= UInt64(Int64.max) else {
            throw SessionFailure.config(TerminalLocalization.text("ios.cert.validity_invalid"))
        }
        let t = now.timeIntervalSince1970
        guard t >= Double(cert.validAfter) else { throw SessionFailure.config(TerminalLocalization.text("ios.cert.not_yet_valid")) }
        guard Double(cert.validBefore) - t >= minLeft else {
            throw SessionFailure.config(TerminalLocalization.text("ios.cert.expired"))
        }
        return cert
    }
}
