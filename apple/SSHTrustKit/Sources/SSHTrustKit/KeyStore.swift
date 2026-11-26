import CryptoKit
import Foundation

/// Nơi khóa tồn tại. Giá trị khớp `registry.KeyProtection` phía CA.
public enum KeyProtection: String, Codable, Sendable {
    case software
    case secureEnclave = "secure_enclave"
}

/// Khóa ký ECDSA P-256. Cài đặt phần cứng (Secure Enclave) có thể không xuất được khóa
/// riêng và có thể yêu cầu sinh trắc học trong `sign`, nên `sign` là async/throws.
public protocol SigningKey: Sendable {
    var publicKey: SSHPublicKey { get }
    /// Ký SHA-256 của `message`, trả về r||s (64 byte).
    func sign(_ message: Data) async throws -> Data
}

public extension SigningKey {
    /// Ký `message` và trả về proof (base64 chữ ký SSH wire).
    func proof(for message: Data) async throws -> String {
        try PoP.proof(rawRS: try await sign(message))
    }
}

/// Khóa người dùng: khóa được CA chứng nhận. Khóa mềm cho phép xuất để nạp vào ssh-agent / `ssh -i`.
public protocol UserSigningKey: SigningKey {
    /// OpenSSH PEM của khóa riêng; nil nếu khóa nằm trong phần cứng.
    func exportOpenSSHPrivateKey(comment: String) throws -> String?
}

/// Kho khóa. Giai đoạn 1: `SoftwareKeychainKeyStore`. Giai đoạn sau thêm Secure Enclave mà
/// không đổi API: chỉ cần cài đặt protocol này với `protection == .secureEnclave`.
public protocol KeyStore: Sendable {
    var protection: KeyProtection { get }
    /// Khóa định danh thiết bị (tạo nếu chưa có).
    func deviceKey() throws -> any SigningKey
    /// Khóa SSH sẽ được chứng nhận (tạo nếu chưa có).
    func userKey() throws -> any UserSigningKey
    /// Chứng thực phần cứng gửi trong trường `attestation` (nil với khóa mềm).
    func attestation(for deviceKey: any SigningKey) async throws -> Data?
    /// Xóa mọi khóa (đăng xuất hoàn toàn / enroll lại).
    func deleteAll() throws
}

public extension KeyStore {
    func attestation(for deviceKey: any SigningKey) async throws -> Data? { nil }
}

/// Khóa P-256 phần mềm (CryptoKit).
public struct SoftwareSigningKey: UserSigningKey {
    let privateKey: P256.Signing.PrivateKey
    public var publicKey: SSHPublicKey { SSHPublicKey(privateKey.publicKey) }

    public init(privateKey: P256.Signing.PrivateKey) { self.privateKey = privateKey }

    public func sign(_ message: Data) async throws -> Data {
        try privateKey.signature(for: message).rawRepresentation
    }

    /// OpenSSH `-----BEGIN OPENSSH PRIVATE KEY-----` (không mã hóa), dùng cho `ssh -i` / ssh-agent.
    public func exportOpenSSHPrivateKey(comment: String) throws -> String? {
        let pub = publicKey
        var pubBlob = SSHWriter()
        pubBlob.string(SSHPublicKey.keyType)
        pubBlob.string(SSHPublicKey.curveName)
        pubBlob.string(pub.x963)

        var priv = SSHWriter()
        var check = UInt32(0)
        _ = withUnsafeMutableBytes(of: &check) { SecRandomCopyBytes(kSecRandomDefault, 4, $0.baseAddress!) }
        priv.uint32(check)
        priv.uint32(check)
        priv.string(SSHPublicKey.keyType)
        priv.string(SSHPublicKey.curveName)
        priv.string(pub.x963)
        priv.mpint(privateKey.rawRepresentation)
        priv.string(comment)
        var padded = priv.data
        var pad: UInt8 = 1
        while padded.count % 8 != 0 { padded.append(pad); pad += 1 }

        var w = SSHWriter()
        w.raw(Data("openssh-key-v1\0".utf8))
        w.string("none")
        w.string("none")
        w.string(Data())
        w.uint32(1)
        w.string(pubBlob.data)
        w.string(padded)

        let b64 = w.data.base64EncodedString()
        var lines: [String] = []
        var i = b64.startIndex
        while i < b64.endIndex {
            let j = b64.index(i, offsetBy: 70, limitedBy: b64.endIndex) ?? b64.endIndex
            lines.append(String(b64[i..<j]))
            i = j
        }
        return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + lines.joined(separator: "\n") + "\n-----END OPENSSH PRIVATE KEY-----\n"
    }
}
