import Foundation
import XCTest
@testable import SSHTrustKit

/// Tương đương `internal/agent/client_redirect_test.go` (R4-03 bên Go) và giới hạn thân phản hồi (R5-01).
/// Chuyển hướng tới host/cổng khác: không theo, không gửi lại Bearer token hay thân POST; thân lớn: bị từ chối.
final class HTTPGuardTests: XCTestCase {
    let caBase = URL(string: "https://ca.test/")!
    let fixedNow = Date(timeIntervalSince1970: 1767225600)

    func testRedirectToOtherHostIsNotFollowedAndBodyNotResent() async throws {
        let ks = SoftwareKeychainKeyStore(storage: InMemoryStorage(), service: "t")
        let urls = Locked<[String]>([]), bodies = Locked<[String]>([])
        let c = CAClient(baseURL: caBase, session: StubURLProtocol.session { req, body in
            urls.append(req.url!.absoluteString)
            if body != nil { bodies.append(req.url!.host ?? "") }
            if req.url?.host == "ca.test" {
                return (307, ["Location": "https://evil.test/v1/devices"], Data())
            }
            return (201, [:], Data(#"{"id":"d-1"}"#.utf8))
        }, now: { [fixedNow] in fixedNow })
        do {
            _ = try await c.enroll(token: "SECRET", keyStore: ks, info: DeviceInfo(name: "mac", platform: "macos", osVersion: "26"))
            XCTFail("phải lỗi khi gặp chuyển hướng")
        } catch let e as CAError {
            guard case .invalidResponse(let m) = e else { return XCTFail("\(e)") }
            XCTAssertTrue(m.contains("chuyển hướng HTTP 307"), m)
            XCTAssertFalse(m.contains("evil.test"), "thông điệp không được lặp lại URL đích")
            XCTAssertFalse(m.contains("SECRET"))
        }
        XCTAssertEqual(urls.value, ["https://ca.test/v1/devices"], "không được theo chuyển hướng")
        XCTAssertEqual(bodies.value, ["ca.test"], "thân POST (PoP, khóa) không được gửi tới host khác")
    }

    func testRedirectToSameHostOtherPortIsRefused() async throws {
        let urls = Locked<[String]>([])
        let c = CAClient(baseURL: caBase, session: StubURLProtocol.session { req, _ in
            urls.append(req.url!.absoluteString)
            if req.url?.port == nil {
                return (308, ["Location": "https://ca.test:8443/v1/devices"], Data())
            }
            return (200, [:], Data("[]".utf8))
        })
        do {
            _ = try await c.devices(token: "T")
            XCTFail("phải lỗi")
        } catch let e as CAError {
            guard case .invalidResponse(let m) = e else { return XCTFail("\(e)") }
            XCTAssertTrue(m.contains("308"), m)
        }
        XCTAssertEqual(urls.value, ["https://ca.test/v1/devices"])
    }

    func testRedirectToSameOriginIsAlsoRefused() async throws {
        // Chuyển hướng cùng origin cũng bị từ chối: không có endpoint nào của CA cần nó.
        let urls = Locked<[String]>([])
        let c = CAClient(baseURL: caBase, session: StubURLProtocol.session { req, _ in
            urls.append(req.url!.absoluteString)
            if req.url?.path == "/v1/devices" { return (301, ["Location": "/v1/devices/"], Data()) }
            return (200, [:], Data("[]".utf8))
        })
        do { _ = try await c.devices(token: "T"); XCTFail("phải lỗi") } catch let e as CAError {
            XCTAssertEqual(e.code, "invalid_response")
        }
        XCTAssertEqual(urls.value.count, 1)
    }

    func testOversizedSuccessBodyIsRefused() async throws {
        let c = CAClient(baseURL: caBase, session: StubURLProtocol.session { _, _ in
            // Content-Length vượt giới hạn: bị từ chối ngay, không đọc thân.
            (200, ["Content-Length": String(HTTPGuard.maxResponseBytes + 1)], Data(repeating: 0x20, count: HTTPGuard.maxResponseBytes + 1))
        })
        do {
            _ = try await c.devices(token: "T")
            XCTFail("phải lỗi")
        } catch let e as CAError {
            guard case .invalidResponse(let m) = e else { return XCTFail("\(e)") }
            XCTAssertTrue(m.contains("lớn hơn"), m)
        }
    }

    func testOversizedBodyWithoutContentLengthIsRefused() async throws {
        // Dù không có Content-Length, thân vẫn bị cắt khi vượt giới hạn.
        let session = StubURLProtocol.session { _, _ in (200, [:], Data(repeating: 0x20, count: 100)) }
        do {
            _ = try await HTTPGuard.data(for: URLRequest(url: caBase), session: session, maxBytes: 10)
            XCTFail("phải lỗi")
        } catch let e as HTTPGuardError {
            XCTAssertEqual(e, .bodyTooLarge(limit: 10))
        }
    }

    func testErrorBodyIsTruncatedNotRefused() async throws {
        // Phản hồi lỗi lớn vẫn cho ra HTTP status (không phải lỗi "quá lớn").
        let c = CAClient(baseURL: caBase, session: StubURLProtocol.session { _, _ in
            (500, [:], Data(repeating: 0x41, count: 2 * HTTPGuard.maxErrorBodyBytes))
        })
        do { _ = try await c.devices(token: "T"); XCTFail("phải lỗi") } catch let e as CAError {
            XCTAssertEqual(e.code, "server_error")
        }
    }

    func testSuccessBodyAtLimitIsAccepted() async throws {
        let json = #"{"events":[]"# + String(repeating: " ", count: 100) + "}"
        let session = StubURLProtocol.session { _, _ in (200, [:], Data(json.utf8)) }
        let (data, http) = try await HTTPGuard.data(for: URLRequest(url: caBase), session: session, maxBytes: json.utf8.count)
        XCTAssertEqual(data.count, json.utf8.count)
        XCTAssertEqual(http.statusCode, 200)
    }

    func testOIDCDiscoveryRedirectIsRefused() async throws {
        let urls = Locked<[String]>([])
        let session = StubURLProtocol.session { req, _ in
            urls.append(req.url!.absoluteString)
            return (302, ["Location": "https://evil.test/.well-known/openid-configuration"], Data())
        }
        let flow = OIDCFlow(config: OIDCConfig(issuer: URL(string: "https://kc.test/realms/x")!), session: session)
        do { _ = try await flow.discover(); XCTFail("phải lỗi") } catch let e as OIDCError {
            guard case .discovery(let m) = e else { return XCTFail("\(e)") }
            XCTAssertTrue(m.contains("302"), m)
        }
        XCTAssertEqual(urls.value, ["https://kc.test/realms/x/.well-known/openid-configuration"])
    }

    func testOIDCTokenRedirectIsRefusedAndCodeNotResent() async throws {
        let urls = Locked<[String]>([]), bodies = Locked<[String]>([])
        let session = StubURLProtocol.session { req, body in
            urls.append(req.url!.absoluteString)
            if body != nil { bodies.append(req.url!.host ?? "") }
            return (307, ["Location": "https://evil.test/token"], Data())
        }
        let flow = OIDCFlow(config: OIDCConfig(issuer: URL(string: "https://kc.test/realms/x")!), session: session)
        let disc = OIDCDiscovery(issuer: "https://kc.test/realms/x",
                                 authorizationEndpoint: URL(string: "https://kc.test/auth")!,
                                 tokenEndpoint: URL(string: "https://kc.test/token")!)
        do {
            _ = try await flow.exchange(code: "CODE", codeVerifier: "v", discovery: disc)
            XCTFail("phải lỗi")
        } catch let e as OIDCError {
            guard case .invalidResponse(let m) = e else { return XCTFail("\(e)") }
            XCTAssertTrue(m.contains("307"), m)
        }
        XCTAssertEqual(urls.value, ["https://kc.test/token"])
        XCTAssertEqual(bodies.value, ["kc.test"], "mã xác thực và verifier không được gửi tới host khác")
    }
}
