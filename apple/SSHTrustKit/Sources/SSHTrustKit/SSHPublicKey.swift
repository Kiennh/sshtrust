import CryptoKit
import Foundation

/// Khóa công khai ECDSA P-256 ở dạng OpenSSH (`ecdsa-sha2-nistp256`).
public struct SSHPublicKey: Equatable, Sendable {
    public static let keyType = "ecdsa-sha2-nistp256"
    public static let curveName = "nistp256"

    /// Điểm chưa nén 0x04 || X || Y (65 byte).
    public let x963: Data

    public init(x963: Data) throws {
        guard x963.count == 65, x963.first == 0x04 else {
            throw SSHWireError.invalidFormat("điểm P-256 không hợp lệ")
        }
        // Kiểm tra điểm nằm trên đường cong.
        _ = try P256.Signing.PublicKey(x963Representation: x963)
        self.x963 = x963
    }

    public init(_ key: P256.Signing.PublicKey) {
        // x963Representation của CryptoKit luôn hợp lệ.
        self.x963 = key.x963Representation
    }

    /// Blob SSH wire: string type, string curve, string Q.
    public var blob: Data {
        var w = SSHWriter()
        w.string(Self.keyType)
        w.string(Self.curveName)
        w.string(x963)
        return w.data
    }

    /// Dòng authorized_keys, giống `ssh.MarshalAuthorizedKey` của Go: kết thúc bằng "\n", không comment.
    public var authorizedKey: String {
        "\(Self.keyType) \(blob.base64EncodedString())\n"
    }

    public var cryptoKitKey: P256.Signing.PublicKey {
        // x963 đã được kiểm tra khi khởi tạo.
        try! P256.Signing.PublicKey(x963Representation: x963)
    }

    /// Dấu vân tay `SHA256:<base64 không đệm>` như `ssh-keygen -l`.
    public var fingerprint: String {
        let d = Data(SHA256.hash(data: blob))
        return "SHA256:" + d.base64EncodedString().replacingOccurrences(of: "=", with: "")
    }

    /// Phân tích blob SSH wire.
    public init(blob: Data) throws {
        var r = SSHReader(blob)
        let type = try r.utf8String()
        guard type == Self.keyType else { throw SSHWireError.unsupportedKeyType(type) }
        let curve = try r.utf8String()
        guard curve == Self.curveName else { throw SSHWireError.invalidFormat("đường cong \(curve) không được hỗ trợ") }
        let q = try r.string()
        guard r.isAtEnd else { throw SSHWireError.invalidFormat("dữ liệu thừa sau khóa công khai") }
        try self.init(x963: q)
    }

    /// Phân tích dòng authorized_keys (`<type> <base64> [comment]`).
    public init(authorizedKey line: String) throws {
        let fields = line.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\n" || $0 == "\r" })
        guard fields.count >= 2, fields[0] == Self.keyType[...] else {
            throw SSHWireError.unsupportedKeyType(fields.first.map(String.init) ?? "")
        }
        guard let blob = Data(base64Encoded: String(fields[1])) else {
            throw SSHWireError.invalidFormat("base64 không hợp lệ")
        }
        try self.init(blob: blob)
    }
}
