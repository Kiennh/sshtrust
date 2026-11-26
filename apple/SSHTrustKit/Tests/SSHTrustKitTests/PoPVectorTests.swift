import CryptoKit
import Foundation
import XCTest
@testable import SSHTrustKit

/// Test vector do Go sinh (`internal/api/testdata/pop_vectors.json`, bản sao trong Resources).
/// Sinh lại ở Go: `go test ./internal/api -run TestPoPVectors -update`, rồi chép file sang Resources.
struct PoPVector: Decodable {
    var name: String
    var kind: String
    var expect: String
    var derivedFrom: String?
    var now: Int64
    var ts: Int64
    var deviceID: String?
    var hostnames: [String]?
    var verifyPublicKey: String
    var subjectPublicKey: String?
    var proofPrivateKeyPem: String
    var messageHex: String
    var proof: String

    enum CodingKeys: String, CodingKey {
        case name, kind, expect, now, ts, hostnames, proof
        case derivedFrom = "derived_from"
        case deviceID = "device_id"
        case verifyPublicKey = "verify_public_key"
        case subjectPublicKey = "subject_public_key"
        case proofPrivateKeyPem = "proof_private_key_pem"
        case messageHex = "message_hex"
    }
}

struct PoPVectorFile: Decodable { var format: String; var vectors: [PoPVector] }

extension Data {
    init?(hex: String) {
        guard hex.count % 2 == 0 else { return nil }
        var d = Data(); var i = hex.startIndex
        while i < hex.endIndex {
            let j = hex.index(i, offsetBy: 2)
            guard let b = UInt8(hex[i..<j], radix: 16) else { return nil }
            d.append(b); i = j
        }
        self = d
    }
    var hex: String { map { String(format: "%02x", $0) }.joined() }
}

/// Mô phỏng `api.VerifyProof` của Go: độ lệch, base64, chữ ký SSH wire (không byte thừa), xác minh ECDSA.
func verifyProof(pub: SSHPublicKey, message: Data, ts: Int64, proof: String, now: Int64) -> Bool {
    let d = Double(now - ts)
    if d > PoP.maxClockSkew || d < -PoP.maxClockSkew { return false }
    return PoP.verify(publicKey: pub, message: message, proof: proof)
}

final class PoPVectorTests: XCTestCase {
    func loadVectors() throws -> [PoPVector] {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "pop_vectors", withExtension: "json", subdirectory: "Resources")
                                ?? Bundle.module.url(forResource: "pop_vectors", withExtension: "json"))
        let f = try JSONDecoder().decode(PoPVectorFile.self, from: Data(contentsOf: url))
        XCTAssertEqual(f.format, "sshtrust-pop-vectors-v1")
        return f.vectors
    }

    /// Bản trong Resources phải trùng bản gốc của Go (khi chạy trong repo).
    func testResourceMatchesGoFile() throws {
        let here = URL(fileURLWithPath: #filePath)
        let repoFile = here.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("internal/api/testdata/pop_vectors.json")
        guard let goData = try? Data(contentsOf: repoFile) else { throw XCTSkip("không thấy file gốc của Go") }
        let url = try XCTUnwrap(Bundle.module.url(forResource: "pop_vectors", withExtension: "json", subdirectory: "Resources")
                                ?? Bundle.module.url(forResource: "pop_vectors", withExtension: "json"))
        XCTAssertEqual(try Data(contentsOf: url), goData, "Resources/pop_vectors.json lệch bản Go: chép lại từ internal/api/testdata")
    }

    func testMessagesMatchGoByteForByte() throws {
        var checked = 0
        for v in try loadVectors() where v.derivedFrom == nil {
            let want = try XCTUnwrap(Data(hex: v.messageHex), v.name)
            let pub = try SSHPublicKey(authorizedKey: v.verifyPublicKey)
            let got: Data
            switch v.kind {
            case "enroll":
                got = PoP.enrollMessage(timestamp: v.ts, devicePublicKey: pub)
            case "sign":
                let subject = try SSHPublicKey(authorizedKey: try XCTUnwrap(v.subjectPublicKey))
                got = PoP.signMessage(timestamp: v.ts, deviceID: try XCTUnwrap(v.deviceID), sshPublicKey: subject)
            case "host_sign":
                // Chỉ để kiểm tra verify; mobile không gọi /v1/hosts/sign. Dựng theo types.go.
                let joined = try XCTUnwrap(v.hostnames).joined(separator: ",")
                got = Data("sshtrust-host-sign-v1\n\(v.ts)\n\(joined)\n\(pub.blob.base64EncodedString())".utf8)
            default:
                XCTFail("kind lạ \(v.kind)"); continue
            }
            XCTAssertEqual(got.hex, want.hex, "message của vector \(v.name) lệch Go")
            checked += 1
        }
        XCTAssertGreaterThanOrEqual(checked, 3)
    }

    /// Mọi proof do Go sinh phải được xác minh (hoặc từ chối) đúng như `expect`.
    func testGoProofsVerifyAsExpected() throws {
        for v in try loadVectors() {
            let msg = try XCTUnwrap(Data(hex: v.messageHex))
            let pub = try SSHPublicKey(authorizedKey: v.verifyPublicKey)
            let ok = verifyProof(pub: pub, message: msg, ts: v.ts, proof: v.proof, now: v.now)
            XCTAssertEqual(ok, v.expect == "accept", "vector \(v.name)")
        }
    }

    /// Mã hóa lại chữ ký Go-sinh (r,s) bằng code Swift phải ra đúng byte như Go (mpint chuẩn).
    func testSignatureWireRoundTripIsCanonical() throws {
        for v in try loadVectors() where v.expect == "accept" {
            let sig = try XCTUnwrap(Data(base64Encoded: v.proof))
            let rs = try PoP.rawRS(fromSSHSignature: sig)
            XCTAssertEqual(try PoP.sshSignature(rawRS: rs), sig, v.name)
        }
    }

    /// Dùng khóa test trong vector để Swift tự ký; kết quả phải qua kiểm tra như proof của Go,
    /// và message ký xong có cấu trúc wire đúng.
    func testSwiftSignedProofVerifies() async throws {
        for v in try loadVectors() where v.derivedFrom == nil {
            let key = try P256.Signing.PrivateKey(pemRepresentation: v.proofPrivateKeyPem)
            let signer = SoftwareSigningKey(privateKey: key)
            XCTAssertEqual(signer.publicKey.authorizedKey.trimmingCharacters(in: .whitespacesAndNewlines), v.verifyPublicKey)
            let msg = try XCTUnwrap(Data(hex: v.messageHex))
            let proof = try await signer.proof(for: msg)
            XCTAssertTrue(verifyProof(pub: signer.publicKey, message: msg, ts: v.ts, proof: proof, now: v.now), v.name)
            // Sai một byte message => từ chối.
            var bad = msg; bad[bad.count - 1] ^= 1
            XCTAssertFalse(verifyProof(pub: signer.publicKey, message: bad, ts: v.ts, proof: proof, now: v.now))
            // Xuất để đối chiếu chéo với Go (xem README): chỉ khi có biến môi trường.
            if let dir = ProcessInfo.processInfo.environment["SSHTRUST_EXPORT_SWIFT_PROOFS"] {
                let out: [String: Any] = ["name": v.name, "kind": v.kind, "ts": v.ts, "now": v.now,
                                          "public_key": v.verifyPublicKey, "message_hex": v.messageHex, "proof": proof]
                let data = try JSONSerialization.data(withJSONObject: out)
                try data.write(to: URL(fileURLWithPath: dir).appendingPathComponent("\(v.name).json"))
            }
        }
    }

    func testMpintEncoding() throws {
        // r có bit cao bật => thêm 0x00; s có số 0 đứng đầu => bỏ bớt.
        var raw = Data(repeating: 0xff, count: 32)
        raw += Data([0x00, 0x00]) + Data(repeating: 0x01, count: 30)
        let sig = try PoP.sshSignature(rawRS: raw)
        XCTAssertEqual(try PoP.rawRS(fromSSHSignature: sig), raw)
        var r = SSHReader(sig)
        XCTAssertEqual(try r.utf8String(), "ecdsa-sha2-nistp256")
        var b = SSHReader(try r.string())
        XCTAssertEqual(try b.string().count, 33)
        XCTAssertEqual(try b.string().count, 30)
        XCTAssertThrowsError(try PoP.sshSignature(rawRS: Data(count: 63)))
    }

    func testTrailingBytesRejected() throws {
        let v = try XCTUnwrap(loadVectors().first { $0.name == "sign-accept" })
        var sig = try XCTUnwrap(Data(base64Encoded: v.proof)); sig.append(0)
        XCTAssertThrowsError(try PoP.rawRS(fromSSHSignature: sig))
    }
}
