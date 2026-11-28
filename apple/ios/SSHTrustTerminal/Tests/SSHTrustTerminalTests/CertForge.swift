import CryptoKit
import Foundation
import NIOSSH
import SSHTrustKit

/// Dựng chứng chỉ OpenSSH ecdsa-sha2-nistp256 trong test (độc lập với NIOSSH và với ssh-keygen) để thử mọi nhánh
/// của `HostKeyVerifier`. `IntegrationTests` kiểm chéo bằng chứng chỉ do `ssh-keygen -s` thật tạo ra.
enum CertForge {
    static let certType = "ecdsa-sha2-nistp256-cert-v01@openssh.com"

    struct Spec {
        var kind: UInt32 = 2 // 1 = user, 2 = host
        var keyID = "test-id"
        var principals: [String] = []
        var validAfter: UInt64 = 0
        var validBefore: UInt64 = 0
        var criticalOptions: [String: String] = [:]
        /// Nếu có, ghi khóa này làm "signature key" nhưng ký bằng `signer` (giả mạo chữ ký CA).
        var claimedSignatureKey: P256.Signing.PublicKey?
    }

    static func uint64(_ w: inout SSHWriter, _ v: UInt64) { w.uint32(UInt32(v >> 32)); w.uint32(UInt32(v & 0xffff_ffff)) }

    static func blob(subject: P256.Signing.PublicKey, signer: P256.Signing.PrivateKey, _ spec: Spec) -> Data {
        var w = SSHWriter()
        w.string(certType)
        w.string(Data((0..<32).map { _ in UInt8.random(in: 0...255) })) // nonce
        w.string("nistp256")
        w.string(subject.x963Representation)
        uint64(&w, 1) // serial
        w.uint32(spec.kind)
        w.string(spec.keyID)
        var pr = SSHWriter()
        for p in spec.principals { pr.string(p) }
        w.string(pr.data)
        uint64(&w, spec.validAfter)
        uint64(&w, spec.validBefore)
        var co = SSHWriter()
        for (k, v) in spec.criticalOptions.sorted(by: { $0.key < $1.key }) {
            co.string(k)
            var inner = SSHWriter(); inner.string(v); co.string(inner.data)
        }
        w.string(co.data)
        w.string(Data()) // extensions
        w.string(Data()) // reserved
        w.string(SSHPublicKey(spec.claimedSignatureKey ?? signer.publicKey).blob)
        let sig = try! signer.signature(for: w.data).rawRepresentation
        w.string(try! PoP.sshSignature(rawRS: sig))
        return w.data
    }

    static func line(_ blob: Data) -> String { "\(certType) \(blob.base64EncodedString())" }

    static func nioKey(_ blob: Data) -> NIOSSHPublicKey { try! NIOSSHPublicKey(openSSHPublicKey: line(blob)) }

    /// Đổi byte cuối của key id (nằm trong vùng được ký) mà vẫn parse được.
    static func tamperKeyID(_ blob: Data, keyID: String) -> Data {
        var d = blob
        let needle = Data(keyID.utf8)
        let r = d.range(of: needle)!
        d[r.upperBound - 1] ^= 0x01
        return d
    }
}

func nowSeconds(_ offset: Int = 0) -> UInt64 { UInt64(Int(Date().timeIntervalSince1970) + offset) }
