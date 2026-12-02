import Foundation
import XCTest
import SSHTrustKit
@testable import SSHTrustMacCore

/// Quy tắc mẫu host: danh sách ca lấy từ `HostPatternTests` của iOS (SecurityFixTests.swift, DiscoveryTests.swift)
/// để hai bản không lệch nhau.
final class HostPatternRulesTests: XCTestCase {
    func testRejectsBroadOrMalformedPatterns() {
        for bad in ["", "*", "*.*", "?", "a b", "a\tb", "!a", ",a", "*,", "a\nb", "é.example", String(repeating: "a", count: 1025)] {
            XCTAssertFalse(HostPatternRules.isAcceptable(bad), bad)
        }
    }

    func testAcceptsSpecificPatterns() {
        for ok in ["*.corp.example", "web1", "10.0.*", "*.a.example,!bad.a.example", "web1.corp.example,10.0.0.5"] {
            XCTAssertTrue(HostPatternRules.isAcceptable(ok), ok)
        }
    }

    func testItemLimitAppliesPerItemNotWholeString() {
        // Tổng > 253 byte nhưng mỗi mục ~100 byte và tổng <= 1024: vẫn hợp lệ (giới hạn 253 áp cho từng mục).
        let long = (0..<10).map { "h\($0)." + String(repeating: "a", count: 90) + ".example" }.joined(separator: ",")
        XCTAssertGreaterThan(long.utf8.count, 253)
        XCTAssertLessThanOrEqual(long.utf8.count, HostPatternRules.maxPatternBytes)
        XCTAssertTrue(HostPatternRules.isAcceptable(long))
        XCTAssertFalse(HostPatternRules.isAcceptable(long + "," + String(repeating: "b", count: 20)), "vượt 1024 byte")
        let oneItemTooLong = String(repeating: "a", count: 254)
        XCTAssertFalse(HostPatternRules.isAcceptable(oneItemTooLong), "một mục > 253 byte không phải hostname")
    }

    func testRefusalMessageForEmptyPatternMentionsHostAllow() {
        XCTAssertTrue(HostPatternRules.refusal(for: "").contains("host_allow"))
        XCTAssertEqual(HostPatternRules.refusal(for: "*"), HostPatternRules.rejectionMessage)
    }
}

final class KnownHostsLineTests: XCTestCase {
    func testBuildsCanonicalLineFromValidKey() throws {
        let line = try KnownHostsLine.make(pattern: fixtureHostPattern, hostCA: fixtureHostCA)
        let key = try SSHPublicKey(authorizedKey: fixtureHostCA)
        XCTAssertEqual(line, "@cert-authority \(fixtureHostPattern) ecdsa-sha2-nistp256 \(key.blob.base64EncodedString())")
    }

    func testDropsCommentAndNormalizesWhitespace() throws {
        let key = try SSHPublicKey(authorizedKey: fixtureHostCA)
        let raw = "  ecdsa-sha2-nistp256\t\(key.blob.base64EncodedString())   host-ca-comment \n"
        XCTAssertEqual(try KnownHostsLine.make(pattern: fixtureHostPattern, hostCA: raw),
                       "@cert-authority \(fixtureHostPattern) ecdsa-sha2-nistp256 \(key.blob.base64EncodedString())")
    }

    func testRefusesBadHostCA() {
        let key = try! SSHPublicKey(authorizedKey: fixtureHostCA).blob.base64EncodedString()
        let bad: [String?] = [nil, "", "ecdsa-sha2-nistp256", "ssh-ed25519 \(key)", "ecdsa-sha2-nistp256 AAAA",
                              "ecdsa-sha2-nistp256 \(key)\u{7}", "ecdsa-sha2-nistp256 \(key)\nssh-ed25519 AAAA",
                              "ecdsa-sha2-nistp256 \(key.dropLast())"]
        for h in bad {
            XCTAssertThrowsError(try KnownHostsLine.make(pattern: fixtureHostPattern, hostCA: h), h ?? "nil")
        }
    }

    func testRefusesBroadPatternEvenWithValidCA() {
        XCTAssertThrowsError(try KnownHostsLine.make(pattern: "*", hostCA: fixtureHostCA))
        XCTAssertThrowsError(try KnownHostsLine.make(pattern: "", hostCA: fixtureHostCA))
    }
}

/// Stub mạng cho `CADiscovery`: trả lời theo `handler`, ghi lại URL đã gọi.
final class ClientConfigStub: URLProtocol {
    nonisolated(unsafe) static var handler: ((URLRequest) -> (Int, Data))?
    nonisolated(unsafe) static var requested: [URL] = []
    /// Đặt khi test chuyển hướng: trả 3xx kèm Location.
    nonisolated(unsafe) static var location: String?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        if let u = request.url { Self.requested.append(u) }
        let (code, body) = Self.handler?(request) ?? (500, Data())
        let headers = Self.location.map { ["Location": $0] }
        let resp = HTTPURLResponse(url: request.url!, statusCode: code, httpVersion: "HTTP/1.1", headerFields: headers)!
        if (300..<400).contains(code), let loc = Self.location, let next = URL(string: loc, relativeTo: request.url) {
            client?.urlProtocol(self, wasRedirectedTo: URLRequest(url: next), redirectResponse: resp)
        }
        client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: body)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

final class CADiscoveryTests: XCTestCase {
    private func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [ClientConfigStub.self]
        return URLSession(configuration: cfg)
    }

    override func setUp() {
        ClientConfigStub.handler = nil
        ClientConfigStub.requested = []
        ClientConfigStub.location = nil
    }

    private func fetch() async throws -> String {
        try await CADiscovery.hostPattern(caBaseURL: URL(string: "https://ca.example")!, session: session())
    }

    func testReadsHostPatternFromDesktopPlatform() async throws {
        ClientConfigStub.handler = { _ in (200, Data(#"{"issuer":"https://kc/x","client_id":"c","host_pattern":"*.corp.example"}"#.utf8)) }
        let p = try await fetch()
        XCTAssertEqual(p, "*.corp.example")
        XCTAssertEqual(ClientConfigStub.requested.first?.absoluteString, "https://ca.example/v1/client-config?platform=desktop")
    }

    func testMissingHostPatternIsEmptyNotStar() async throws {
        ClientConfigStub.handler = { _ in (200, Data(#"{"issuer":"https://kc/x","client_id":"c"}"#.utf8)) }
        let p = try await fetch()
        XCTAssertEqual(p, "")
    }

    func testOldCAGivesRefusal() async {
        await MacLocalization.$localeOverride.withValue(Locale(identifier: "vi")) {
        ClientConfigStub.handler = { _ in (404, Data()) }
        do { _ = try await fetch(); XCTFail() } catch let e as ConnectError { XCTAssertTrue(e.message.contains("CA cũ")) } catch { XCTFail("\(error)") }
    }
    }

    func testServerErrorAndGarbageAreRefused() async {
        ClientConfigStub.handler = { _ in (503, Data()) }
        do { _ = try await fetch(); XCTFail() } catch let e as ConnectError { XCTAssertTrue(e.message.contains("503")) } catch { XCTFail("\(error)") }
        ClientConfigStub.handler = { _ in (200, Data("<html>".utf8)) }
        do { _ = try await fetch(); XCTFail() } catch is ConnectError {} catch { XCTFail("\(error)") }
    }

    func testOversizedBodyIsRefused() async {
        ClientConfigStub.handler = { _ in (200, Data(repeating: 0x20, count: CADiscovery.maxBodyBytes + 1)) }
        do { _ = try await fetch(); XCTFail() } catch is ConnectError {} catch { XCTFail("\(error)") }
    }

    /// R5-01: chuyển hướng từ CA không được theo (kể cả sang host khác để lấy host_pattern giả).
    func testRedirectIsRefusedAndNotFollowed() async {
        ClientConfigStub.location = "https://evil.example/v1/client-config?platform=desktop"
        ClientConfigStub.handler = { _ in (302, Data(#"{"host_pattern":"*"}"#.utf8)) }
        do {
            _ = try await fetch()
            XCTFail("phải từ chối chuyển hướng")
        } catch let e as ConnectError {
            XCTAssertTrue(e.message.contains("302"), e.message)
            XCTAssertFalse(e.message.contains("evil.example"))
        } catch { XCTFail("\(error)") }
        XCTAssertEqual(ClientConfigStub.requested.map(\.host), ["ca.example"], "không được gọi tới địa chỉ đích")
    }
}

/// Bản port của `HostCertified` (internal/agent/sshexec.go): cùng ngữ nghĩa glob, `!` và không phân biệt hoa/thường.
final class HostCertifiesTests: XCTestCase {
    func testMatchesCertifiedHostsOnly() {
        let cases: [(host: String, pattern: String, want: Bool)] = [
            ("web1.corp.example", "*.corp.example", true),
            ("WEB1.Corp.Example", "*.corp.example", true),
            ("corp.example", "*.corp.example", false),        // '*' không thay thế dấu chấm đứng trước
            ("10.0.0.5", "*.corp.example", false),
            ("web1", "web?", true),
            ("web10", "web?", false),
            ("abxbc", "a*b*c", true),
            ("a.corp.example", "a.corp.example,!b.corp.example", true),
            ("b.corp.example", "*.corp.example,!b.corp.example", false),
            ("x.corp.example", "*.corp.example,", true),       // mục rỗng bị bỏ qua
            ("web1", "!web1", false),                          // chỉ có mục phủ định: không có host nào được cấp
            ("web1", "", false),
            ("", "*", false),
        ]
        for c in cases {
            XCTAssertEqual(HostPatternRules.certifies(host: c.host, pattern: c.pattern), c.want, "\(c.host) ~ \(c.pattern)")
        }
    }
}
