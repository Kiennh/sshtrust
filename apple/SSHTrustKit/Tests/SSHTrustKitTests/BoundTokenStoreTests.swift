import XCTest
@testable import SSHTrustKit

/// M1: token chỉ dùng được với đúng (issuer, client_id) đã lưu cùng nó.
final class BoundTokenStoreTests: XCTestCase {
    let a = TokenBinding(issuer: "https://sso.a.example/realms/x", clientID: "ios-a")
    let token = TokenSet(accessToken: "at-secret", refreshToken: "rt-secret", idToken: "id-secret", expiry: nil)

    func testSameBindingReadsBack() throws {
        let st = InMemoryStorage()
        try BoundTokenStore(binding: a, storage: st).save(token)
        XCTAssertEqual(try BoundTokenStore(binding: a, storage: st).load(), token)
    }

    func testOtherIssuerDropsTokenLocally() throws {
        let st = InMemoryStorage()
        try BoundTokenStore(binding: a, storage: st).save(token)
        let b = TokenBinding(issuer: "https://sso.b.example/realms/x", clientID: "ios-a")
        XCTAssertNil(try BoundTokenStore(binding: b, storage: st).load(), "issuer khác: không được trả token")
        // Đã xóa cục bộ: ngay cả khi quay lại binding cũ cũng không còn token.
        XCTAssertNil(try BoundTokenStore(binding: a, storage: st).load())
    }

    func testOtherClientIDDropsToken() throws {
        let st = InMemoryStorage()
        try BoundTokenStore(binding: a, storage: st).save(token)
        let b = TokenBinding(issuer: a.issuer, clientID: "ios-b")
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
