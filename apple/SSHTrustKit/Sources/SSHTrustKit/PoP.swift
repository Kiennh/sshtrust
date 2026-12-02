import CryptoKit
import Foundation

/// Proof-of-possession. Phải khớp từng byte với `internal/api/types.go`
/// (`EnrollMessage`, `SignMessage`). Đổi định dạng = tăng hậu tố `-v1` ở cả hai phía.
public enum PoP {
    public static let enrollPrefix = "sshtrust-enroll-v1"
    public static let signPrefix = "sshtrust-sign-v1"
    /// Độ lệch đồng hồ tối đa mà CA chấp nhận (api.MaxClockSkew).
    public static let maxClockSkew: TimeInterval = 120

    /// "sshtrust-enroll-v1\n<ts>\n<base64(blob thiết bị)>" (không có "\n" cuối).
    public static func enrollMessage(timestamp: Int64, devicePublicKey: SSHPublicKey) -> Data {
        Data("\(enrollPrefix)\n\(timestamp)\n\(devicePublicKey.blob.base64EncodedString())".utf8)
    }

    /// "sshtrust-sign-v1\n<ts>\n<device-id>\n<base64(blob khóa user)>".
    public static func signMessage(timestamp: Int64, deviceID: String, sshPublicKey: SSHPublicKey) -> Data {
        Data("\(signPrefix)\n\(timestamp)\n\(deviceID)\n\(sshPublicKey.blob.base64EncodedString())".utf8)
    }

    /// Chữ ký SSH wire: string "ecdsa-sha2-nistp256" || string(mpint r || mpint s).
    /// `raw` là r||s (64 byte) như CryptoKit `rawRepresentation`.
    public static func sshSignature(rawRS raw: Data) throws -> Data {
        guard raw.count == 64 else { throw SSHWireError.invalidFormat("ECDSA P-256 signature must be 64 bytes") }
        var inner = SSHWriter()
        inner.mpint(raw.prefix(32))
        inner.mpint(raw.suffix(32))
        var w = SSHWriter()
        w.string(SSHPublicKey.keyType)
        w.string(inner.data)
        return w.data
    }

    /// Giải chữ ký SSH wire ra r||s (64 byte). Từ chối dữ liệu thừa (giống `VerifyProof`).
    public static func rawRS(fromSSHSignature sig: Data) throws -> Data {
        var r = SSHReader(sig)
        let format = try r.utf8String()
        guard format == SSHPublicKey.keyType else { throw SSHWireError.unsupportedKeyType(format) }
        let blob = try r.string()
        guard r.isAtEnd else { throw SSHWireError.invalidFormat("signature has trailing bytes") }
        var br = SSHReader(blob)
        let rr = try br.string(), ss = try br.string()
        guard br.isAtEnd else { throw SSHWireError.invalidFormat("signature blob has trailing bytes") }
        func pad(_ d: Data) throws -> Data {
            let t = Data(d.drop(while: { $0 == 0 }))
            guard t.count <= 32 else { throw SSHWireError.invalidFormat("r/s value is too long") }
            return Data(repeating: 0, count: 32 - t.count) + t
        }
        return try pad(rr) + pad(ss)
    }

    /// base64(chữ ký SSH wire) — giá trị trường `proof`.
    public static func proof(rawRS raw: Data) throws -> String {
        try sshSignature(rawRS: raw).base64EncodedString()
    }

    /// Kiểm tra proof bằng CryptoKit (dùng trong test; CA mới là bên xác thực thật).
    public static func verify(publicKey: SSHPublicKey, message: Data, proof: String) -> Bool {
        guard let sig = Data(base64Encoded: proof),
              let raw = try? rawRS(fromSSHSignature: sig),
              let ecdsa = try? P256.Signing.ECDSASignature(rawRepresentation: raw) else { return false }
        return publicKey.cryptoKitKey.isValidSignature(ecdsa, for: message)
    }
}
