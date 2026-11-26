import Foundation
import XCTest
@testable import SSHTrustKit

final class OIDCTests: XCTestCase {
    let issuer = URL(string: "https://kc.test/realms/evg")!
    let disc = OIDCDiscovery(issuer: "https://kc.test/realms/evg",
                             authorizationEndpoint: URL(string: "https://kc.test/realms/evg/protocol/openid-connect/auth")!,
                             tokenEndpoint: URL(string: "https://kc.test/realms/evg/protocol/openid-connect/token")!,
                             endSessionEndpoint: nil)

    func testPKCEChallengeRFC7636Vector() {
        XCTAssertEqual(OIDCFlow.codeChallenge(verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
                       "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
    }

    func testAuthorizationURL() throws {
        let flow = OIDCFlow(config: OIDCConfig(issuer: issuer))
        let r = try flow.authorizationRequest(discovery: disc, acrValues: "mfa")
        let items = Dictionary(uniqueKeysWithValues: URLComponents(url: r.url, resolvingAgainstBaseURL: false)!.queryItems!.map { ($0.name, $0.value ?? "") })
        XCTAssertEqual(items["response_type"], "code")
        XCTAssertEqual(items["client_id"], "sshtrust-client")
        XCTAssertEqual(items["redirect_uri"], "sshtrust://callback")
        XCTAssertEqual(items["scope"], "openid offline_access")
        XCTAssertEqual(items["code_challenge_method"], "S256")
        XCTAssertEqual(items["code_challenge"], OIDCFlow.codeChallenge(verifier: r.codeVerifier))
        XCTAssertEqual(items["state"], r.state)
        XCTAssertEqual(items["acr_values"], "mfa")
        XCTAssertGreaterThanOrEqual(r.codeVerifier.count, 43)
        XCTAssertNotEqual(r.state, try flow.authorizationRequest(discovery: disc).state)
        XCTAssertEqual(flow.config.callbackScheme, "sshtrust")
    }

    func testCallbackParsing() throws {
        let flow = OIDCFlow(config: OIDCConfig(issuer: issuer))
        XCTAssertEqual(try flow.code(fromCallback: URL(string: "sshtrust://callback?code=abc&state=S")!, expectedState: "S"), "abc")
        XCTAssertThrowsError(try flow.code(fromCallback: URL(string: "sshtrust://callback?code=abc&state=X")!, expectedState: "S")) {
            XCTAssertEqual($0 as? OIDCError, .stateMismatch)
        }
        XCTAssertThrowsError(try flow.code(fromCallback: URL(string: "sshtrust://callback?state=S")!, expectedState: "S")) {
            XCTAssertEqual($0 as? OIDCError, .missingCode)
        }
        XCTAssertThrowsError(try flow.code(fromCallback: URL(string: "sshtrust://callback?state=S&error=access_denied&error_description=no")!, expectedState: "S")) {
            XCTAssertEqual($0 as? OIDCError, .provider("access_denied: no"))
        }
    }

    func testExchangeAndRefresh() async throws {
        let now = Date(timeIntervalSince1970: 1000)
        let session = StubURLProtocol.session { req, body in
            let form = String(data: body ?? Data(), encoding: .utf8) ?? ""
            XCTAssertEqual(req.value(forHTTPHeaderField: "Content-Type"), "application/x-www-form-urlencoded")
            if form.contains("grant_type=authorization_code") {
                XCTAssertTrue(form.contains("code_verifier=VER"))
                XCTAssertTrue(form.contains("redirect_uri=sshtrust%3A%2F%2Fcallback"))
                XCTAssertTrue(form.contains("client_id=sshtrust-client"))
                return (200, [:], Data(#"{"access_token":"A1","refresh_token":"R1","expires_in":300}"#.utf8))
            }
            XCTAssertTrue(form.contains("grant_type=refresh_token"))
            if form.contains("refresh_token=BAD") {
                return (400, [:], Data(#"{"error":"invalid_grant","error_description":"Token is not active"}"#.utf8))
            }
            return (200, [:], Data(#"{"access_token":"A2","expires_in":300}"#.utf8))
        }
        let flow = OIDCFlow(config: OIDCConfig(issuer: issuer), session: session, now: { now })
        let t = try await flow.exchange(code: "C", codeVerifier: "VER", discovery: disc)
        XCTAssertEqual(t.accessToken, "A1"); XCTAssertEqual(t.refreshToken, "R1")
        XCTAssertEqual(t.expiry, now.addingTimeInterval(300))
        let r = try await flow.refresh(t, discovery: disc)
        XCTAssertEqual(r.accessToken, "A2")
        XCTAssertEqual(r.refreshToken, "R1", "giữ refresh token cũ khi server không xoay vòng")
        do { _ = try await flow.refresh(TokenSet(accessToken: "x", refreshToken: "BAD"), discovery: disc); XCTFail() }
        catch let e as OIDCError { XCTAssertEqual(e.code, "token_endpoint") }
    }

    struct FakeBrowser: BrowserAuthenticating {
        var respond: @Sendable (URL) -> URL
        func authenticate(url: URL, callbackScheme: String) async throws -> URL {
            XCTAssertEqual(callbackScheme, "sshtrust")
            return respond(url)
        }
    }

    func testClientLoginAndRefresh() async throws {
        let clock = Box(Date(timeIntervalSince1970: 1000))
        let session = StubURLProtocol.session { req, body in
            let path = req.url!.path
            if path.hasSuffix("openid-configuration") {
                let j = #"{"issuer":"https://kc.test/realms/evg","authorization_endpoint":"https://kc.test/auth","token_endpoint":"https://kc.test/token"}"#
                return (200, [:], Data(j.utf8))
            }
            let form = String(data: body ?? Data(), encoding: .utf8) ?? ""
            if form.contains("authorization_code") {
                return (200, [:], Data(#"{"access_token":"A1","refresh_token":"R1","expires_in":60}"#.utf8))
            }
            return (200, [:], Data(#"{"access_token":"A2","refresh_token":"R2","expires_in":60}"#.utf8))
        }
        let store = KeychainTokenStore(storage: InMemoryStorage(), service: "t")
        let flow = OIDCFlow(config: OIDCConfig(issuer: issuer), session: session, now: { clock.value })
        let client = OIDCClient(flow: flow, store: store)

        do { _ = try await client.validAccessToken(); XCTFail() } catch let e as OIDCError { XCTAssertEqual(e.code, "login_required") }

        let browser = FakeBrowser { url in
            let st = URLComponents(url: url, resolvingAgainstBaseURL: false)!.queryItems!.first { $0.name == "state" }!.value!
            return URL(string: "sshtrust://callback?code=CODE&state=\(st)")!
        }
        try await client.login(browser: browser)
        let at1 = try await client.validAccessToken()
        XCTAssertEqual(at1, "A1")
        clock.value = Date(timeIntervalSince1970: 1100) // quá hạn
        let at2 = try await client.validAccessToken()
        XCTAssertEqual(at2, "A2")
        XCTAssertEqual(try store.load()?.refreshToken, "R2")
        try await client.logout()
        XCTAssertNil(try store.load())
    }

    func testStateMismatchFromBrowser() async throws {
        let session = StubURLProtocol.session { _, _ in
            (200, [:], Data(#"{"issuer":"https://kc.test/realms/evg","authorization_endpoint":"https://kc.test/auth","token_endpoint":"https://kc.test/token"}"#.utf8))
        }
        let client = OIDCClient(flow: OIDCFlow(config: OIDCConfig(issuer: issuer), session: session),
                                store: KeychainTokenStore(storage: InMemoryStorage(), service: "t"))
        do {
            try await client.login(browser: FakeBrowser { _ in URL(string: "sshtrust://callback?code=c&state=evil")! })
            XCTFail()
        } catch let e as OIDCError { XCTAssertEqual(e, .stateMismatch) }
    }

    func testOfflineHint() {
        let e = OIDCError.tokenEndpoint(status: 400, error: "invalid_scope", description: "offline_access not_allowed")
        XCTAssertTrue(e.userMessage.contains("offline_access"))
        XCTAssertTrue(e.userMessage.contains("gợi ý"))
    }
}

final class Box<T>: @unchecked Sendable {
    var value: T
    init(_ v: T) { value = v }
}
