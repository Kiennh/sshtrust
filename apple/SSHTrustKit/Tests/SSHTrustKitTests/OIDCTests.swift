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

    // MARK: Logout

    struct LogoutRig {
        let client: OIDCClient
        let store: KeychainTokenStore
        let revoked: Box<[String]>
        let discoveryHits: Box<Int>
    }

    static let discJSON = #"{"issuer":"https://kc.test/realms/evg","authorization_endpoint":"https://kc.test/auth","token_endpoint":"https://kc.test/token","end_session_endpoint":"https://kc.test/logout?x=1","revocation_endpoint":"https://kc.test/revoke"}"#

    func logoutRig(token: TokenSet?, revokeStatus: Int = 200, discoveryStatus: Int = 200,
                   timeout: TimeInterval = 5) throws -> LogoutRig {
        let revoked = Box<[String]>([]), hits = Box(0)
        let session = StubURLProtocol.session { req, body in
            if req.url!.path.hasSuffix("openid-configuration") {
                hits.value += 1
                return (discoveryStatus, [:], Data(Self.discJSON.utf8))
            }
            XCTAssertEqual(req.url!.path, "/revoke")
            revoked.value.append(String(data: body ?? Data(), encoding: .utf8) ?? "")
            return (revokeStatus, [:], Data())
        }
        let store = KeychainTokenStore(storage: InMemoryStorage(), service: "t")
        if let token { try store.save(token) }
        let client = OIDCClient(flow: OIDCFlow(config: OIDCConfig(issuer: issuer), session: session), store: store,
                                logoutTimeout: timeout)
        return LogoutRig(client: client, store: store, revoked: revoked, discoveryHits: hits)
    }

    final class RecordingBrowser: BrowserAuthenticating, @unchecked Sendable {
        var urls: [URL] = []
        var result: Result<URL, Error>
        var hang = false
        init(_ r: Result<URL, Error> = .success(URL(string: "sshtrust://callback")!)) { result = r }
        func authenticate(url: URL, callbackScheme: String) async throws -> URL {
            urls.append(url)
            XCTAssertEqual(callbackScheme, "sshtrust")
            if hang { try? await Task.sleep(nanoseconds: 30_000_000_000) }
            return try result.get()
        }
    }

    func query(_ u: URL) -> [String: String] {
        Dictionary(uniqueKeysWithValues: URLComponents(url: u, resolvingAgainstBaseURL: false)!.queryItems!.map { ($0.name, $0.value ?? "") })
    }

    func testLogoutRevokesEndsBrowserSessionAndWipes() async throws {
        let r = try logoutRig(token: TokenSet(accessToken: "A", refreshToken: "R/1", idToken: "ID.TOKEN"))
        let b = RecordingBrowser()
        let out = try await r.client.logout(browser: b)
        XCTAssertTrue(out.revoked); XCTAssertTrue(out.browserSessionEnded); XCTAssertTrue(out.warnings.isEmpty)
        XCTAssertEqual(r.revoked.value.count, 1)
        let form = r.revoked.value[0]
        XCTAssertTrue(form.contains("client_id=sshtrust-client"))
        XCTAssertTrue(form.contains("token=R%2F1"))
        XCTAssertTrue(form.contains("token_type_hint=refresh_token"))
        XCTAssertEqual(b.urls.count, 1)
        let u = b.urls[0]
        XCTAssertEqual(u.host, "kc.test"); XCTAssertEqual(u.path, "/logout")
        let q = query(u)
        XCTAssertEqual(q["x"], "1", "giữ query sẵn có của end_session_endpoint")
        XCTAssertEqual(q["client_id"], "sshtrust-client")
        XCTAssertEqual(q["id_token_hint"], "ID.TOKEN")
        XCTAssertEqual(q["post_logout_redirect_uri"], "sshtrust://callback")
        XCTAssertNil(try r.store.load())
    }

    func testLogoutWithoutIDTokenOmitsHint() async throws {
        let r = try logoutRig(token: TokenSet(accessToken: "A", refreshToken: "R"))
        let b = RecordingBrowser()
        try await r.client.logout(browser: b)
        XCTAssertEqual(b.urls.count, 1)
        let q = query(b.urls[0])
        XCTAssertNil(q["id_token_hint"])
        XCTAssertEqual(q["client_id"], "sshtrust-client")
        XCTAssertNil(try r.store.load())
    }

    func testLogoutWipesWhenBrowserCancelsOrFails() async throws {
        for err: Error in [OIDCError.cancelled, OIDCError.invalidResponse("boom"), URLError(.notConnectedToInternet)] {
            let r = try logoutRig(token: TokenSet(accessToken: "A", refreshToken: "R", idToken: "SECRET-ID-TOKEN"))
            let out = try await r.client.logout(browser: RecordingBrowser(.failure(err)))
            XCTAssertNil(try r.store.load(), "token phải bị xóa với lỗi \(err)")
            XCTAssertTrue(out.revoked)
            if let e = err as? OIDCError, e == .cancelled {
                XCTAssertTrue(out.warnings.isEmpty)
            } else {
                XCTAssertFalse(out.browserSessionEnded); XCTAssertEqual(out.warnings.count, 1)
                XCTAssertFalse(out.warnings[0].contains("SECRET"), "cảnh báo không được chứa token/URL")
            }
        }
    }

    func testLogoutWipesWhenRevokeAndDiscoveryFail() async throws {
        let rv = try logoutRig(token: TokenSet(accessToken: "A", refreshToken: "R", idToken: "I"), revokeStatus: 500)
        let b = RecordingBrowser()
        let out = try await rv.client.logout(browser: b)
        XCTAssertFalse(out.revoked); XCTAssertEqual(out.warnings.count, 1)
        XCTAssertEqual(b.urls.count, 1, "revoke lỗi vẫn phải đóng phiên trình duyệt")
        XCTAssertNil(try rv.store.load())

        let rd = try logoutRig(token: TokenSet(accessToken: "A", refreshToken: "R", idToken: "I"), discoveryStatus: 503)
        let b2 = RecordingBrowser()
        let out2 = try await rd.client.logout(browser: b2)
        XCTAssertTrue(b2.urls.isEmpty); XCTAssertEqual(out2.warnings.count, 1)
        XCTAssertNil(try rd.store.load())
    }

    func testLogoutDoesNotHangWhenBrowserNeverReturns() async throws {
        let r = try logoutRig(token: TokenSet(accessToken: "A", refreshToken: "R", idToken: "I"), timeout: 0.2)
        let b = RecordingBrowser(); b.hang = true
        let t0 = Date()
        let out = try await r.client.logout(browser: b)
        XCTAssertLessThan(Date().timeIntervalSince(t0), 5)
        XCTAssertFalse(out.browserSessionEnded); XCTAssertEqual(out.warnings.count, 1)
        XCTAssertNil(try r.store.load())
    }

    func testLogoutIdempotentWhenSignedOut() async throws {
        let r = try logoutRig(token: nil)
        let b = RecordingBrowser()
        let out = try await r.client.logout(browser: b)
        XCTAssertEqual(out, OIDCClient.LogoutOutcome())
        XCTAssertTrue(b.urls.isEmpty); XCTAssertTrue(r.revoked.value.isEmpty); XCTAssertEqual(r.discoveryHits.value, 0)
        try await r.client.logout(browser: b)
        XCTAssertNil(try r.store.load())
    }

    func testLogoutWithoutBrowserOnlyRevokesAndWipes() async throws {
        let r = try logoutRig(token: TokenSet(accessToken: "A", refreshToken: "R", idToken: "I"))
        let out = try await r.client.logout()
        XCTAssertTrue(out.revoked); XCTAssertFalse(out.browserSessionEnded)
        XCTAssertNil(try r.store.load())
    }

    func testEndSessionURLNilWithoutEndpoint() {
        let flow = OIDCFlow(config: OIDCConfig(issuer: issuer))
        XCTAssertNil(flow.endSessionURL(discovery: disc, idToken: "I"))
    }

    func testDiscoveryDecodesRevocationEndpoint() throws {
        let d = try JSONDecoder().decode(OIDCDiscovery.self, from: Data(Self.discJSON.utf8))
        XCTAssertEqual(d.revocationEndpoint?.absoluteString, "https://kc.test/revoke")
        XCTAssertEqual(d.endSessionEndpoint?.host, "kc.test")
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
        XCTAssertTrue(e.userMessage.contains("offline_access"))
    }
}

final class Box<T>: @unchecked Sendable {
    var value: T
    init(_ v: T) { value = v }
}
