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
        case nil: throw SessionFailure.config("Khóa của thiết bị không dùng được cho terminal nhúng.")
        }
    }

    /// Như `privateKey(for:)` nhưng khóa Secure Enclave được gắn với một `LAContext` do ta giữ: gọi `invalidate()` trên binding trả về
    /// sẽ hủy hộp Face ID/Touch ID đang chờ. Dùng cho phiên SSH (`reason` hiện trong hộp xác thực).
    public static func bind(_ key: any SigningKey, reason: String?) throws -> (NIOSSHPrivateKey, SigningKeyBinding) {
        let binding: SigningKeyBinding
        do { binding = try SigningKeyBinding(key, reason: reason) }
        catch let e as SecureEnclaveError {
            if case .other = e { throw SessionFailure.config("Khóa của thiết bị không dùng được cho terminal nhúng.") }
            throw SessionFailure.biometry(e.errorDescription ?? "Không dùng được khóa Secure Enclave.")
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
            throw SessionFailure.config("Chứng chỉ không phải ecdsa-sha2-nistp256-cert-v01@openssh.com.")
        }
        let clean = fields[0] + " " + fields[1] // bỏ comment; không để dữ liệu thừa đi vào parser
        guard let pub = try? NIOSSHPublicKey(openSSHPublicKey: String(clean)),
              let cert = NIOSSHCertifiedPublicKey(pub) else {
            throw SessionFailure.config("Không đọc được chứng chỉ người dùng.")
        }
        guard cert.type == .user else { throw SessionFailure.config("Chứng chỉ không phải loại user.") }
        let mine = try? NIOSSHPublicKey(openSSHPublicKey: key.authorizedKey.trimmingCharacters(in: .whitespacesAndNewlines))
        guard let mine, cert.key == mine else {
            throw SessionFailure.config("Chứng chỉ được cấp cho khóa khác, không phải khóa của thiết bị này. Hãy xin chứng chỉ mới.")
        }
        guard cert.validPrincipals.contains(principal) else {
            throw SessionFailure.config("Chứng chỉ không có principal \(principal). Hãy xin chứng chỉ mới.")
        }
        // Chặn trước khi người dùng bị hỏi Face ID: chứng chỉ chắc chắn không dùng được.
        guard cert.validBefore != UInt64.max, cert.validAfter <= UInt64(Int64.max), cert.validBefore <= UInt64(Int64.max) else {
            throw SessionFailure.config("Chứng chỉ có thời hạn không hợp lệ.")
        }
        let t = now.timeIntervalSince1970
        guard t >= Double(cert.validAfter) else { throw SessionFailure.config("Chứng chỉ chưa có hiệu lực (kiểm tra đồng hồ của iPhone).") }
        guard Double(cert.validBefore) - t >= minLeft else {
            throw SessionFailure.config("Chứng chỉ đã hết hạn hoặc sắp hết hạn. Hãy xin chứng chỉ mới rồi kết nối lại.")
        }
        return cert
    }
}
