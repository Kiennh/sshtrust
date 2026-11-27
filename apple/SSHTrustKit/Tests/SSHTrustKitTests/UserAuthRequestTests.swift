import Foundation
import XCTest
@testable import SSHTrustKit

/// Dựng dữ liệu userauth; mỗi tham số có thể bị làm sai để thử ca âm.
func makeUserAuth(session: Data = Data(repeating: 9, count: 32), type: UInt8 = 50, user: String = "kien",
                  service: String = "ssh-connection", method: String = "publickey", hasSig: UInt8 = 1,
                  algo: String = UserAuthRequest.certAlgorithm, blob: Data = Data([1, 2, 3]),
                  hostKey: Data? = nil, trailing: Data = Data()) -> Data {
    var w = SSHWriter()
    w.string(session); w.byte(type); w.string(user); w.string(service); w.string(method)
    w.byte(hasSig); w.string(algo); w.string(blob)
    if let h = hostKey { w.string(h) }
    w.raw(trailing)
    return w.data
}

final class UserAuthRequestTests: XCTestCase {
    let blob = Data([1, 2, 3])
    func ok(_ d: Data, algo: String = UserAuthRequest.certAlgorithm, blob: Data? = nil) -> Bool {
        UserAuthRequest.isFor(d, algorithm: algo, blob: blob ?? self.blob)
    }

    func testAcceptsPlainAndHostBound() {
        XCTAssertTrue(ok(makeUserAuth()))
        XCTAssertTrue(ok(makeUserAuth(method: "publickey-hostbound-v00@openssh.com", hostKey: Data([7, 7]))))
        XCTAssertEqual(UserAuthRequest.parse(makeUserAuth())?.method, "publickey")
    }

    func testRejectsArbitraryAndSSHSIG() {
        XCTAssertFalse(ok(Data()))
        XCTAssertFalse(ok(Data("hello world, sign me".utf8)))
        // Dữ liệu SSHSIG (ssh-keygen -Y sign): magic "SSHSIG" + namespace + ... không phải userauth.
        var w = SSHWriter()
        w.raw(Data("SSHSIG".utf8)); w.uint32(1); w.string("file"); w.string(""); w.string("sha512"); w.string(Data(repeating: 1, count: 64))
        XCTAssertFalse(ok(w.data))
    }

    func testRejectsWrongFieldsAndTrailingBytes() {
        XCTAssertFalse(ok(makeUserAuth(type: 51)))
        XCTAssertFalse(ok(makeUserAuth(service: "ssh-userauth")))
        XCTAssertFalse(ok(makeUserAuth(method: "password")))
        XCTAssertFalse(ok(makeUserAuth(method: "none")))
        XCTAssertFalse(ok(makeUserAuth(hasSig: 0)))
        XCTAssertFalse(ok(makeUserAuth(hasSig: 2)))
        XCTAssertFalse(ok(makeUserAuth(algo: "ecdsa-sha2-nistp256")))
        XCTAssertFalse(ok(makeUserAuth(algo: "ssh-ed25519-cert-v01@openssh.com")))
        XCTAssertFalse(ok(makeUserAuth(blob: Data([9]))))
        XCTAssertFalse(ok(makeUserAuth(trailing: Data([0]))), "publickey không được còn byte thừa")
        XCTAssertFalse(ok(makeUserAuth(method: "publickey", hostKey: Data([1]))), "publickey không có host key")
        XCTAssertFalse(ok(makeUserAuth(method: "publickey-hostbound-v00@openssh.com")), "hostbound thiếu host key")
        XCTAssertFalse(ok(makeUserAuth(method: "publickey-hostbound-v00@openssh.com", hostKey: Data([1]), trailing: Data([0]))))
        XCTAssertFalse(ok(makeUserAuth(), algo: "ecdsa-sha2-nistp256-cert-v01@openssh.com ", blob: blob))
    }

    func testHugeAndTruncatedLengthsDoNotCrashOrPass() {
        let good = makeUserAuth()
        for n in 0..<good.count { XCTAssertFalse(ok(good.prefix(n)), "cắt ở \(n)") }
        // Độ dài lớn bất thường ở từng string đầu tiên: 0xffffffff, 0x80000000, 0x7fffffff.
        for len: UInt32 in [0xffff_ffff, 0x8000_0000, 0x7fff_ffff, UInt32(good.count) + 1] {
            var d = good
            d.replaceSubrange(0..<4, with: [UInt8(len >> 24), UInt8((len >> 16) & 0xff), UInt8((len >> 8) & 0xff), UInt8(len & 0xff)])
            XCTAssertFalse(ok(d))
        }
        var w = SSHWriter()                                   // blob khai báo dài vô lý
        w.string(Data(repeating: 9, count: 32)); w.byte(50); w.string("kien"); w.string("ssh-connection"); w.string("publickey")
        w.byte(1); w.string(UserAuthRequest.certAlgorithm); w.uint32(0xffff_fff0); w.raw(Data([1, 2, 3]))
        XCTAssertFalse(ok(w.data))
    }
}
