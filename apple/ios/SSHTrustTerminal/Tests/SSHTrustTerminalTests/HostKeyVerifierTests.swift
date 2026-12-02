import CryptoKit
import Foundation
import NIOSSH
import SSHTrustKit
import XCTest
@testable import SSHTrustTerminal

final class HostKeyVerifierTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        TerminalLocalization.pinnedLanguage = "vi"
    }

    let ca = P256.Signing.PrivateKey()
    let hostKey = P256.Signing.PrivateKey()
    let host = "web1.corp.example"
    let pattern = "*.corp.example"

    func verifier(host: String? = nil, pattern: String? = nil, ca caKey: P256.Signing.PrivateKey? = nil) -> HostKeyVerifier {
        try! HostKeyVerifier(hostname: host ?? self.host, hostPattern: pattern ?? self.pattern,
                             hostCA: SSHPublicKey((caKey ?? ca).publicKey))
    }

    func spec(_ edit: (inout CertForge.Spec) -> Void = { _ in }) -> CertForge.Spec {
        var s = CertForge.Spec(kind: 2, keyID: "web1-host", principals: [host], validAfter: nowSeconds(-60), validBefore: nowSeconds(3600))
        edit(&s)
        return s
    }

    func check(_ s: CertForge.Spec, signer: P256.Signing.PrivateKey? = nil, v: HostKeyVerifier? = nil,
               now: Date = Date()) -> Result<Void, HostKeyError> {
        let blob = CertForge.blob(subject: hostKey.publicKey, signer: signer ?? ca, s)
        return (v ?? verifier()).verify(CertForge.nioKey(blob), now: now)
    }

    func assertRejected(_ r: Result<Void, HostKeyError>, _ e: HostKeyError, file: StaticString = #filePath, line: UInt = #line) {
        switch r {
        case .success: XCTFail("phải từ chối \(e)", file: file, line: line)
        case .failure(let got): XCTAssertEqual(got, e, file: file, line: line)
        }
    }

    // MARK: Chấp nhận

    func testValidHostCertificateAccepted() {
        guard case .success = check(spec()) else { return XCTFail("chứng chỉ đúng phải được chấp nhận") }
    }

    func testMultiplePrincipalsContainingHostAccepted() {
        let s = spec { $0.principals = ["other.corp.example", "WEB1.corp.example", "10.0.0.5"] }
        guard case .success = check(s) else { return XCTFail("principals có tên máy (không phân biệt hoa thường) phải được chấp nhận") }
    }

    // MARK: Từ chối

    func testBareKeyRejected() {
        let bare = try! NIOSSHPublicKey(openSSHPublicKey: SSHPublicKey(hostKey.publicKey).authorizedKey.trimmingCharacters(in: .whitespacesAndNewlines))
        assertRejected(verifier().verify(bare), .notCertified)
    }

    func testExpiredRejected() {
        assertRejected(check(spec { $0.validAfter = nowSeconds(-7200); $0.validBefore = nowSeconds(-10) }), .expired)
    }

    func testNotYetValidRejected() {
        assertRejected(check(spec { $0.validAfter = nowSeconds(600); $0.validBefore = nowSeconds(3600) }), .notYetValid)
    }

    func testInjectedClockPastExpiry() {
        guard case .success = check(spec()) else { return XCTFail() }
        assertRejected(check(spec(), now: Date().addingTimeInterval(7200)), .expired)
    }

    func testWrongPrincipalRejected() {
        assertRejected(check(spec { $0.principals = ["web2.corp.example"] }), .principalMismatch(host: host))
    }

    func testEmptyPrincipalsIsNotWildcard() {
        // OpenSSH/thư viện coi principals rỗng là "mọi host"; SSHTrust thì không.
        assertRejected(check(spec { $0.principals = [] }), .principalMismatch(host: host))
    }

    func testPrincipalWildcardNotAccepted() {
        assertRejected(check(spec { $0.principals = ["*.corp.example"] }), .principalMismatch(host: host))
    }

    func testSubstringPrincipalNotAccepted() {
        assertRejected(check(spec { $0.principals = ["web1.corp.example.evil.test"] }), .principalMismatch(host: host))
    }

    func testWrongCARejected() {
        assertRejected(check(spec(), signer: P256.Signing.PrivateKey()), .untrustedCA)
    }

    func testForgedSignatureUnderTrustedCANameRejected() {
        // Kẻ giả ghi khóa CA thật vào chứng chỉ nhưng ký bằng khóa của mình.
        let attacker = P256.Signing.PrivateKey()
        let s = spec { $0.claimedSignatureKey = ca.publicKey }
        assertRejected(check(s, signer: attacker), .badSignature)
    }

    func testTamperedCertificateRejected() {
        let s = spec()
        let blob = CertForge.tamperKeyID(CertForge.blob(subject: hostKey.publicKey, signer: ca, s), keyID: s.keyID)
        assertRejected(verifier().verify(CertForge.nioKey(blob)), .badSignature)
    }

    func testUserCertificateRejectedAsHost() {
        assertRejected(check(spec { $0.kind = 1 }), .wrongKind)
    }

    func testNoExpiryRejected() {
        assertRejected(check(spec { $0.validBefore = UInt64.max }), .noExpiry)
        assertRejected(check(spec { $0.validBefore = UInt64(Int64.max) + 5 }), .noExpiry)
    }

    func testCriticalOptionsRejected() {
        assertRejected(check(spec { $0.criticalOptions = ["force-command": "/bin/false"] }), .criticalOptions)
    }

    func testPatternNotSetRejected() {
        assertRejected(check(spec(), v: verifier(pattern: "")), .patternNotSet)
        assertRejected(check(spec(), v: verifier(pattern: "*")), .patternNotSet)
        assertRejected(check(spec(), v: verifier(pattern: "!a,*")), .patternNotSet)
    }

    func testHostOutsidePatternRejected() {
        let v = verifier(host: "web1.other.test", pattern: "*.corp.example")
        assertRejected(check(spec { $0.principals = ["web1.other.test"] }, v: v),
                       .hostNotCovered(host: "web1.other.test", pattern: "*.corp.example"))
    }

    func testNegatedPatternExcludesHost() {
        let v = verifier(pattern: "*.corp.example,!web1.corp.example")
        assertRejected(check(spec(), v: v), .hostNotCovered(host: host, pattern: "*.corp.example,!web1.corp.example"))
    }

    // MARK: L3 — so khớp ASCII, không dùng Unicode lowercased

    func testKelvinSignPrincipalDoesNotMatchAsciiK() {
        // U+212A KELVIN SIGN: "\u{212A}".lowercased() == "k" trong Unicode.
        XCTAssertEqual("\u{212A}".lowercased(), "k", "tiền đề của test")
        let v = verifier(host: "key.corp.example")
        assertRejected(check(spec { $0.principals = ["\u{212A}ey.corp.example"] }, v: v), .principalMismatch(host: "key.corp.example"))
    }

    func testKelvinSignHostnameNeverMatchesPattern() {
        XCTAssertFalse(HostPatternMatcher.matches(hostname: "\u{212A}ey.corp.example", pattern: "key.*"))
        let v = verifier(host: "\u{212A}ey.corp.example", pattern: "key.corp.example")
        assertRejected(check(spec { $0.principals = ["key.corp.example"] }, v: v),
                       .hostNotCovered(host: "\u{212A}ey.corp.example", pattern: "key.corp.example"))
    }

    func testAsciiCaseFoldingStillWorks() {
        XCTAssertTrue(HostPatternMatcher.matches(hostname: "WEB1.CORP.EXAMPLE", pattern: "web1.corp.example"))
        guard case .success = check(spec { $0.principals = ["WEB1.CORP.EXAMPLE"] }) else { return XCTFail() }
    }

    // MARK: L5 — chữ ký được kiểm trước các trường

    func testBadSignaturePlusExpiredReportsSignatureError() {
        let attacker = P256.Signing.PrivateKey()
        let s = spec { $0.claimedSignatureKey = ca.publicKey; $0.validBefore = nowSeconds(-10); $0.validAfter = nowSeconds(-7200) }
        assertRejected(check(s, signer: attacker), .badSignature)
    }

    func testBadSignaturePlusWrongPrincipalAndKindReportsSignatureError() {
        let attacker = P256.Signing.PrivateKey()
        let s = spec { $0.claimedSignatureKey = ca.publicKey; $0.principals = ["x"]; $0.kind = 1 }
        assertRejected(check(s, signer: attacker), .badSignature)
    }

    func testTamperedAndExpiredReportsSignatureError() {
        let s = spec { $0.validBefore = nowSeconds(-10); $0.validAfter = nowSeconds(-7200) }
        let blob = CertForge.tamperKeyID(CertForge.blob(subject: hostKey.publicKey, signer: ca, s), keyID: s.keyID)
        assertRejected(verifier().verify(CertForge.nioKey(blob)), .badSignature)
    }

    func testValidSignatureButExpiredStillReportsExpired() {
        assertRejected(check(spec { $0.validAfter = nowSeconds(-7200); $0.validBefore = nowSeconds(-10) }), .expired)
    }

    func testMessagesAreVietnameseAndNonEmpty() {
        let all: [HostKeyError] = [.notCertified, .patternNotSet, .hostNotCovered(host: "h", pattern: "p"), .untrustedCA, .wrongKind,
                                   .principalMismatch(host: "h"), .expired, .notYetValid, .noExpiry, .criticalOptions, .badSignature]
        for e in all {
            let m = e.errorDescription ?? ""
            XCTAssertTrue(m.contains("từ chối"), "thiếu 'từ chối' trong \(e)")
        }
    }
}

final class HostPatternMatcherTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        TerminalLocalization.pinnedLanguage = "vi"
    }

    func testMatching() {
        XCTAssertTrue(HostPatternMatcher.matches(hostname: "web1.corp.example", pattern: "*.corp.example"))
        XCTAssertTrue(HostPatternMatcher.matches(hostname: "WEB1.Corp.Example", pattern: "*.corp.example"))
        XCTAssertTrue(HostPatternMatcher.matches(hostname: "web1", pattern: "web?"))
        XCTAssertTrue(HostPatternMatcher.matches(hostname: "a.b", pattern: "x.y,a.b"))
        XCTAssertFalse(HostPatternMatcher.matches(hostname: "web1.corp.example.evil", pattern: "*.corp.example"))
        XCTAssertFalse(HostPatternMatcher.matches(hostname: "corp.example", pattern: "*.corp.example"))
        XCTAssertFalse(HostPatternMatcher.matches(hostname: "web1", pattern: "web"))
        XCTAssertFalse(HostPatternMatcher.matches(hostname: "web1.corp.example", pattern: "*.corp.example,!web1.*"))
        XCTAssertTrue(HostPatternMatcher.matches(hostname: "web2.corp.example", pattern: "*.corp.example,!web1.*"))
    }

    func testUnacceptablePatternsNeverMatch() {
        for p in ["", "*", "**", "?", "*,*", "!x", "a b", "a,,b", "a\nb"] {
            XCTAssertFalse(HostPatternMatcher.isAcceptable(p), p)
            XCTAssertFalse(HostPatternMatcher.matches(hostname: "anything", pattern: p), p)
        }
    }

    /// 253 là giới hạn của MỘT hostname (từng mục), không của cả chuỗi: danh sách 305 byte gồm nhiều host cụ thể vẫn hợp lệ.
    func testLengthLimitIsPerHostnameNotWholePattern() {
        let long = (0..<17).map { "h\(100 + $0).corp.example" }.joined(separator: ",")
        XCTAssertEqual(long.utf8.count, 305)
        XCTAssertTrue(HostPatternMatcher.isAcceptable(long))
        XCTAssertTrue(HostPatternMatcher.matches(hostname: "h103.corp.example", pattern: long))
        XCTAssertFalse(HostPatternMatcher.matches(hostname: "h999.corp.example", pattern: long))

        let oneItemTooLong = "*.corp," + String(repeating: "a", count: 254) + ".example"
        XCTAssertFalse(HostPatternMatcher.isAcceptable(oneItemTooLong), "một mục > 253 byte không phải hostname hợp lệ")

        let total1025 = (0..<57).map { "h\(100 + $0).corp.example" }.joined(separator: ",")
        XCTAssertEqual(total1025.utf8.count, 1025)
        XCTAssertFalse(HostPatternMatcher.isAcceptable(total1025), "quá 1024 byte không chấp nhận")
    }
}
