import Foundation
import XCTest
@testable import SSHTrustKit

final class ModelTests: XCTestCase {
    func testDecodeGoShapedJSON() throws {
        let json = """
        {"certificate":"x","serial":"18446744073709551615","principals":null,
         "valid_until":"2026-01-01T01:00:00.123456789Z","user_ca":"ecdsa-sha2-nistp256 AAAA"}
        """
        let r = try APIDate.makeDecoder().decode(SignResponse.self, from: Data(json.utf8))
        XCTAssertEqual(r.serial, UInt64.max)
        XCTAssertEqual(r.principals, [])
        XCTAssertEqual(r.validUntil.timeIntervalSince1970, 1767229200.123, accuracy: 0.01)
        XCTAssertNil(r.hostCA)
    }

    func testDecodeServersAndAudit() throws {
        let s = """
        [{"id":"1","name":"web","hostname":"w","port":22,"env":"prod","description":"","accounts":null},
         {"id":"2","name":"db","hostname":"d","port":2222,"env":"dev","description":"x","accounts":[
           {"account":"root","principal":"db:root","via":"group:ops","expires_at":"2026-03-01T00:00:00Z","sensitive":true,"hardware_key_required":true}]}]
        """
        let l = try APIDate.makeDecoder().decode([MyServer].self, from: Data(s.utf8))
        XCTAssertEqual(l[0].accounts, [])
        XCTAssertEqual(l[1].accounts[0].via, "group:ops")
        XCTAssertTrue(l[1].accounts[0].hardwareKeyRequired)
        XCTAssertNotNil(l[1].accounts[0].expiresAt)

        let a = """
        {"events":[{"id":7,"at":"2026-01-01T00:00:00Z","source":"ca","action":"cert.issue","result":"ok","actor_sub":"s","actor_username":"kien",
          "target_type":"cert","target_id":"9","user":"kien","user_sub":"s","server":"","account":"","device_id":"d-1","serial":"42",
          "remote_addr":"1.2.3.4","detail":{"ttl":3600,"principals":["a:b"],"x":null}}],"next_cursor":"abc"}
        """
        let p = try APIDate.makeDecoder().decode(AuditPage.self, from: Data(a.utf8))
        XCTAssertEqual(p.events[0].serial, 42)
        XCTAssertEqual(p.events[0].detail["ttl"], .number(3600))
        XCTAssertEqual(p.nextCursor, "abc")
        let empty = try APIDate.makeDecoder().decode(AuditPage.self, from: Data(#"{"events":null}"#.utf8))
        XCTAssertEqual(empty.events, [])
    }

    func testEncodeOmitsEmptyOptionals() throws {
        let e = EnrollRequest(name: "n", platform: "macos", osVersion: "26", devicePublicKey: "k", keyProtection: "software", timestamp: 1, proof: "p")
        let d = try JSONSerialization.jsonObject(with: JSONEncoder().encode(e)) as! [String: Any]
        XCTAssertNil(d["serial"]); XCTAssertNil(d["attestation"])
        XCTAssertEqual(d["key_protection"] as? String, "software")
        XCTAssertEqual(d["os_version"] as? String, "26")
    }

    func testAuditQueryItems() {
        var q = AuditQuery(); q.actions = ["cert.issue", "cert.deny"]; q.limit = 20; q.from = Date(timeIntervalSince1970: 1767225600)
        let items = q.queryItems().map { "\($0.name)=\($0.value ?? "")" }
        XCTAssertEqual(items, ["action=cert.issue", "action=cert.deny", "from=2026-01-01T00:00:00Z", "limit=20"])
    }
}

/// Hộp có khóa để handler của StubURLProtocol (chạy trên luồng khác) ghi lại lời gọi.
final class Locked<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var v: T
    init(_ v: T) { self.v = v }
    var value: T { lock.lock(); defer { lock.unlock() }; return v }
    func mutate(_ f: (inout T) -> Void) { lock.lock(); defer { lock.unlock() }; f(&v) }
}
extension Locked where T == [String] {
    func append(_ s: String) { mutate { $0.append(s) } }
}

final class CAClientTests: XCTestCase {
    let base = URL(string: "https://ca.test/")!
    let fixedNow = Date(timeIntervalSince1970: 1767225600)

    func client(_ h: @escaping StubURLProtocol.Handler) -> CAClient {
        CAClient(baseURL: base, session: StubURLProtocol.session(h), now: { [fixedNow] in fixedNow })
    }

    func testEnrollSendsValidProof() async throws {
        let ks = SoftwareKeychainKeyStore(storage: InMemoryStorage(), service: "t")
        let c = client { req, body in
            XCTAssertEqual(req.url?.absoluteString, "https://ca.test/v1/devices")
            XCTAssertEqual(req.httpMethod, "POST")
            XCTAssertEqual(req.value(forHTTPHeaderField: "Authorization"), "Bearer TOK")
            let r = try! JSONDecoder().decode(EnrollRequest.self, from: body!)
            XCTAssertEqual(r.keyProtection, "software")
            XCTAssertEqual(r.timestamp, 1767225600)
            XCTAssertNil(r.attestation)
            let pub = try! SSHPublicKey(authorizedKey: r.devicePublicKey)
            let msg = PoP.enrollMessage(timestamp: r.timestamp, devicePublicKey: pub)
            XCTAssertTrue(PoP.verify(publicKey: pub, message: msg, proof: r.proof))
            let out = #"{"id":"d-1","name":"mac","platform":"macos","key_protection":"software","attested":false,"status":"pending","created_at":"2026-01-01T00:00:00Z","last_seen_at":"2026-01-01T00:00:00Z"}"#
            return (201, [:], Data(out.utf8))
        }
        let d = try await c.enroll(token: "TOK", keyStore: ks, info: DeviceInfo(name: "mac", platform: "macos", osVersion: "26.0"))
        XCTAssertEqual(d.id, "d-1"); XCTAssertEqual(d.status, "pending")
    }

    func testSignSendsValidProofAndParsesCert() async throws {
        let ks = SoftwareKeychainKeyStore(storage: InMemoryStorage(), service: "t")
        let c = client { req, body in
            XCTAssertEqual(req.url?.path, "/v1/ssh/sign")
            let r = try! JSONDecoder().decode(SignRequest.self, from: body!)
            XCTAssertEqual(r.deviceID, "d-1")
            XCTAssertEqual(r.principals, ["web1:deploy"])
            let user = try! SSHPublicKey(authorizedKey: r.sshPublicKey)
            XCTAssertEqual(user, try! ks.userKey().publicKey)
            let dev = try! ks.deviceKey().publicKey
            let msg = PoP.signMessage(timestamp: r.timestamp, deviceID: "d-1", sshPublicKey: user)
            XCTAssertTrue(PoP.verify(publicKey: dev, message: msg, proof: r.proof))
            let out: [String: Any] = ["certificate": fixtureCert, "serial": "4242", "principals": ["web1:deploy"],
                                      "valid_until": "2026-01-01T01:00:00Z", "user_ca": "ecdsa-sha2-nistp256 AAAA"]
            return (200, [:], try! JSONSerialization.data(withJSONObject: out))
        }
        let s = try await c.sign(token: "TOK", keyStore: ks, deviceID: "d-1", principals: ["web1:deploy"])
        XCTAssertEqual(s.response.serial, 4242)
        XCTAssertEqual(s.certificate.keyID, "kien@d-7f3a")
    }

    func testSignWithEphemeralKeyCertifiesThatKeyNotStoredOne() async throws {
        let ks = SoftwareKeychainKeyStore(storage: InMemoryStorage(), service: "t")
        let eph = SoftwareSigningKey.ephemeral()
        XCTAssertNotEqual(eph.publicKey, try ks.userKey().publicKey)
        XCTAssertNotEqual(eph.publicKey, SoftwareSigningKey.ephemeral().publicKey)
        let c = client { _, body in
            let r = try! JSONDecoder().decode(SignRequest.self, from: body!)
            let user = try! SSHPublicKey(authorizedKey: r.sshPublicKey)
            XCTAssertEqual(user, eph.publicKey)
            let dev = try! ks.deviceKey().publicKey
            let msg = PoP.signMessage(timestamp: r.timestamp, deviceID: "d-1", sshPublicKey: user)
            XCTAssertTrue(PoP.verify(publicKey: dev, message: msg, proof: r.proof), "khóa thiết bị phải ký đúng khóa tạm")
            let out: [String: Any] = ["certificate": fixtureCert, "serial": "1", "principals": ["web1:deploy"],
                                      "valid_until": "2026-01-01T01:00:00Z", "user_ca": "ecdsa-sha2-nistp256 AAAA"]
            return (200, [:], try! JSONSerialization.data(withJSONObject: out))
        }
        _ = try await c.sign(token: "TOK", keyStore: ks, deviceID: "d-1", userKey: eph, principals: ["web1:deploy"])
    }

    func testListsAndNull() async throws {
        let c = client { req, _ in
            if req.url?.path == "/v1/servers" {
                XCTAssertEqual(req.url?.query, "q=we%20b")
                return (200, [:], Data("null".utf8))
            }
            if req.url?.path == "/v1/audit/me" { XCTAssertEqual(req.url?.query, "limit=5"); return (200, [:], Data(#"{"events":[]}"#.utf8)) }
            if req.url?.path == "/v1/ca/user.pub" {
                XCTAssertNil(req.value(forHTTPHeaderField: "Authorization"))
                return (200, [:], Data("ecdsa-sha2-nistp256 AAAA\n".utf8))
            }
            return (200, [:], Data("null".utf8))
        }
        let servers = try await c.servers(token: "T", query: "we b")
        XCTAssertEqual(servers, [])
        var q = AuditQuery(); q.limit = 5
        let page = try await c.auditMe(token: "T", query: q)
        XCTAssertEqual(page.events, [])
        let ds = try await c.devices(token: "T")
        XCTAssertEqual(ds.count, 0)
        let pub = try await c.userCAPublicKey()
        XCTAssertTrue(pub.hasPrefix("ecdsa-sha2-nistp256"))
    }

    func testServersSendsDeviceID() async throws {
        let hits = Locked<[String]>([])
        let c = client { req, _ in
            hits.append(req.url?.query ?? "")
            return (200, [:], Data("[]".utf8))
        }
        _ = try await c.servers(token: "T", deviceId: "d 1&x")
        _ = try await c.servers(token: "T", query: "web", deviceId: "d-1")
        _ = try await c.servers(token: "T", deviceId: "")
        _ = try await c.servers(token: "T", deviceId: nil)
        XCTAssertEqual(hits.value, ["device_id=d%201%26x", "q=web&device_id=d-1", "", ""])
    }

    func testServerListingRetriesWithoutDeviceOn404() async throws {
        let hits = Locked<[String]>([])
        let c = client { req, _ in
            hits.append(req.url?.query ?? "")
            if req.url?.query?.contains("device_id") == true { return (404, [:], Data(#"{"error":"not found","code":"not_found"}"#.utf8)) }
            return (200, [:], Data("[]".utf8))
        }
        let r = try await c.serverListing(token: "T", deviceId: "d-gone")
        XCTAssertTrue(r.deviceUnrecognized)
        XCTAssertEqual(hits.value, ["device_id=d-gone", ""])
        XCTAssertTrue(ServerListing.unrecognizedWarning(deviceID: "d-gone").contains("d-gone"))
    }

    func testServerListingDoesNotRetryOtherErrors() async throws {
        let hits = Locked<Int>(0)
        let c = client { _, _ in hits.mutate { $0 += 1 }; return (500, [:], Data(#"{"error":"boom"}"#.utf8)) }
        do { _ = try await c.serverListing(token: "T", deviceId: "d-1"); XCTFail("phải lỗi") } catch {}
        XCTAssertEqual(hits.value, 1)
        // 404 khi không gửi device_id không được thử lại.
        let hits2 = Locked<Int>(0)
        let c2 = client { _, _ in hits2.mutate { $0 += 1 }; return (404, [:], Data(#"{"error":"nf"}"#.utf8)) }
        do { _ = try await c2.serverListing(token: "T", deviceId: ""); XCTFail("phải lỗi") } catch {}
        XCTAssertEqual(hits2.value, 1)
    }

    func testServerListingOK() async throws {
        let c = client { _, _ in (200, [:], Data("[]".utf8)) }
        let r = try await c.serverListing(token: "T", deviceId: "d-1")
        XCTAssertFalse(r.deviceUnrecognized)
    }

    func testErrorMapping() async throws {
        let c = client { _, _ in (403, [:], Data(#"{"error":"device is not active","code":"device_not_active"}"#.utf8)) }
        do {
            _ = try await c.servers(token: "T")
            XCTFail("phải lỗi")
        } catch let e as CAError {
            XCTAssertEqual(e.code, "device_not_active")
            XCTAssertFalse(e.requiresLogin)
            // The code selects the translation; the CA's English diagnostic is not repeated beside it.
            XCTAssertTrue(withLocale("en") { e.userMessage }.hasPrefix("The device has not been approved or was revoked"))
            XCTAssertFalse(withLocale("en") { e.userMessage }.contains("device is not active"))
        }
        let c401 = client { _, _ in (401, [:], Data()) }
        do { _ = try await c401.devices(token: "T"); XCTFail() } catch let e as CAError {
            XCTAssertTrue(e.requiresLogin)
        }
        let c500 = client { _, _ in (502, [:], Data("<html>".utf8)) }
        do { _ = try await c500.devices(token: "T"); XCTFail() } catch let e as CAError {
            XCTAssertEqual(e.code, "server_error")
        }
    }

    func testNetworkError() async {
        let cfg = URLSessionConfiguration.ephemeral
        let c = CAClient(baseURL: URL(string: "http://127.0.0.1:1")!, session: URLSession(configuration: cfg))
        do { _ = try await c.devices(token: "T"); XCTFail() } catch let e as CAError {
            XCTAssertEqual(e.code, "network")
        } catch { XCTFail("\(error)") }
    }
}
