import CryptoKit
import Foundation

public extension SoftwareSigningKey {
    /// Khóa P-256 mới, chỉ tồn tại trong bộ nhớ: không ghi Keychain/đĩa. Dùng cho khóa user tạm khi xuất
    /// sang app SSH khác; mỗi lần gọi trả một khóa khác và khác mọi khóa trong `KeyStore`.
    static func ephemeral() -> SoftwareSigningKey {
        SoftwareSigningKey(privateKey: P256.Signing.PrivateKey())
    }
}
