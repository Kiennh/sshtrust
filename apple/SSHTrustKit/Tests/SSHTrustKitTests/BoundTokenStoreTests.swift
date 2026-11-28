import XCTest
@testable import SSHTrustKit

/// M1: token chỉ dùng được với đúng (issuer, client_id) đã lưu cùng nó. L7: và đúng `ca_url` (đã chuẩn hóa).
final class BoundTokenStoreTests: XCTestCase {
    let a = TokenBinding(issuer: "https://sso.a.example/realms/x", clientID: "ios-a", caURL: "https://ca.a.example")
    let token = TokenSet(accessToken: "at-secret", refreshToken: "rt-secret", idToken: "id-secret", expiry: nil)

    /// L7: cùng issuer/client_id nhưng CA khác (MDM đổi ca_url): không được gửi token cũ tới CA mới.
    func testOtherCAURLDropsTokenLocally() throws {
        let st = InMemoryStorage()
        try BoundTokenStore(binding: a, storage: st).save(token)
        let b = TokenBinding(issuer: a.issuer, clientID: a.clientID, caURL: "https://ca.b.example")
        XCTAssertNil(try BoundTokenStore(binding: b, storage: st).load(), "ca_url khác: không được trả token")
        XCTAssertNil(try BoundTokenStore(binding: a, storage: st).load(), "đã xóa cục bộ, quay lại CA cũ cũng không còn")
    }

    /// Chuẩn hóa: khác cách viết cùng một CA thì vẫn khớp, không bắt đăng nhập lại vô cớ.
    func testEquivalentCAURLSpellingsStillMatch() throws {
        let st = InMemoryStorage()
        try BoundTokenStore(binding: a, storage: st).save(token)
        let variants = ["https://CA.A.example", "https://ca.a.example/", "  https://ca.a.example:443  ", "https://ca.a.example:443/"]
        for v in variants {
            let b = TokenBinding(issuer: a.issuer, clientID: a.clientID, caURL: v)
            XCTAssertEqual(b.caURL, "https://ca.a.example", v)
            XCTAssertEqual(try BoundTokenStore(binding: b, storage: st).load(), token, v)
        }
    }

    func testNormalizeKeepsPathPrefixAndNonDefaultPort() {
        XCTAssertEqual(TokenBinding.normalizeCAURL("https://ca.example/prefix/"), "https://ca.example/prefix")
        XCTAssertEqual(TokenBinding.normalizeCAURL("http://localhost:8443/"), "http://localhost:8443")
        XCTAssertNotEqual(TokenBinding.normalizeCAURL("https://ca.example:8443"), TokenBinding.normalizeCAURL("https://ca.example"))
        XCTAssertNotEqual(TokenBinding.normalizeCAURL("https://ca.example/a"), TokenBinding.normalizeCAURL("https://ca.example/b"))
    }

    /// Bản ghi cũ (trước L7, không có caURL) bị coi là không chứng minh được nguồn: xóa.
    func testRecordWithoutCAURLIsDiscarded() throws {
        let st = InMemoryStorage()
        let oldEnvelope = #"{"issuer":"https://sso.a.example/realms/x","clientID":"ios-a","token":{"accessToken":"at-secret","refreshToken":"rt-secret","idToken":"id-secret"}}"#
        try st.write(Data(oldEnvelope.utf8), service: "vn.evgcorp.sshtrust.token", account: "oidc_token")
        XCTAssertNil(try BoundTokenStore(binding: a, storage: st).load())
        XCTAssertNil(try st.read(service: "vn.evgcorp.sshtrust.token", account: "oidc_token"))
    }

    func testSameBindingReadsBack() throws {
        let st = InMemoryStorage()
        try BoundTokenStore(binding: a, storage: st).save(token)
        XCTAssertEqual(try BoundTokenStore(binding: a, storage: st).load(), token)
    }

    func testOtherIssuerDropsTokenLocally() throws {
        let st = InMemoryStorage()
        try BoundTokenStore(binding: a, storage: st).save(token)
        let b = TokenBinding(issuer: "https://sso.b.example/realms/x", clientID: "ios-a", caURL: a.caURL)
        XCTAssertNil(try BoundTokenStore(binding: b, storage: st).load(), "issuer khác: không được trả token")
        // Đã xóa cục bộ: ngay cả khi quay lại binding cũ cũng không còn token.
        XCTAssertNil(try BoundTokenStore(binding: a, storage: st).load())
    }

    func testOtherClientIDDropsToken() throws {
        let st = InMemoryStorage()
        try BoundTokenStore(binding: a, storage: st).save(token)
        let b = TokenBinding(issuer: a.issuer, clientID: "ios-b", caURL: a.caURL)
        XCTAssertNil(try BoundTokenStore(binding: b, storage: st).load())
        XCTAssertNil(try BoundTokenStore(binding: a, storage: st).load())
    }

    func testLegacyUnboundTokenIsDiscarded() throws {
        let st = InMemoryStorage()
        // Định dạng cũ: TokenSet trần, không có issuer/client_id: không chứng minh được nguồn.
        try st.write(try JSONEncoder().encode(token), service: "vn.evgcorp.sshtrust.token", account: "oidc_token")
        XCTAssertNil(try BoundTokenStore(binding: a, storage: st).load())
        XCTAssertNil(try st.read(service: "vn.evgcorp.sshtrust.token", account: "oidc_token"))
    }

    func testDeleteRemovesToken() throws {
        let st = InMemoryStorage()
        let s = BoundTokenStore(binding: a, storage: st)
        try s.save(token)
        try s.delete()
        XCTAssertNil(try s.load())
    }

    /// Refresh song song không được làm mất binding: save sau refresh vẫn gắn đúng issuer/client.
    func testSaveAfterRefreshKeepsBinding() throws {
        let st = InMemoryStorage()
        let s = BoundTokenStore(binding: a, storage: st)
        try s.save(token)
        var refreshed = token
        refreshed.accessToken = "at-2"
        try s.save(refreshed)
        XCTAssertEqual(try s.load()?.accessToken, "at-2")
    }
}
