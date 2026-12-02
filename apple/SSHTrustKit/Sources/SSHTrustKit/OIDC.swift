import CryptoKit
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

public struct OIDCConfig: Sendable {
    public var issuer: URL
    public var clientID: String
    public var redirectURI: String
    public var scopes: [String]

    /// Client công khai `sshtrust-client`; redirect `sshtrust://callback`. Luôn xin `offline_access` (thiết kế cần refresh token).
    public init(issuer: URL, clientID: String = "sshtrust-client", redirectURI: String = "sshtrust://callback",
                extraScopes: [String] = []) {
        self.issuer = issuer
        self.clientID = clientID
        self.redirectURI = redirectURI
        self.scopes = ["openid", "offline_access"] + extraScopes
    }

    public var callbackScheme: String { URL(string: redirectURI)?.scheme ?? "sshtrust" }
}

public enum OIDCError: Error, Equatable {
    case discovery(String)
    case stateMismatch
    case missingCode
    case provider(String)          // lỗi từ Keycloak (error: description)
    case tokenEndpoint(status: Int, error: String, description: String)
    case invalidResponse(String)
    case loginRequired(String)
    case cancelled

    public var code: String {
        switch self {
        case .discovery: return "discovery"
        case .stateMismatch: return "state_mismatch"
        case .missingCode: return "missing_code"
        case .provider: return "provider_error"
        case .tokenEndpoint: return "token_endpoint"
        case .invalidResponse: return "invalid_response"
        case .loginRequired: return "login_required"
        case .cancelled: return "cancelled"
        }
    }

    public var userMessage: String {
        switch self {
        case .discovery(let message):
            return SSHTrustLocalization.text("error.oidc.discovery", SSHTrustLocalization.value(message))
        case .stateMismatch:
            return SSHTrustLocalization.text("error.oidc.state_mismatch")
        case .missingCode:
            return SSHTrustLocalization.text("error.oidc.missing_code")
        case .provider(let message):
            let clean = SSHTrustLocalization.value(message)
            return SSHTrustLocalization.text("error.oidc.provider", clean, "")
        case .tokenEndpoint(_, let error, let description):
            let message = description.isEmpty ? error : "\(error): \(description)"
            let clean = SSHTrustLocalization.value(message)
            return SSHTrustLocalization.text("error.oidc.token_endpoint", clean, Self.hint(errorCode: error))
        case .invalidResponse(let message):
            return SSHTrustLocalization.text("error.oidc.invalid_response", SSHTrustLocalization.value(message))
        case .loginRequired(let message):
            return SSHTrustLocalization.text("error.oidc.login_required", SSHTrustLocalization.value(message))
        case .cancelled:
            return SSHTrustLocalization.text("error.oidc.cancelled")
        }
    }

    /// Hint for the structured OAuth `error` value only (never a substring of the free-text description).
    /// `invalid_scope` is what the token endpoint returns when offline_access is refused; not yet checked against a live Keycloak.
    private static func hint(errorCode: String) -> String {
        errorCode == "invalid_scope" ? SSHTrustLocalization.text("error.oidc.offline_hint") : ""
    }
}

extension OIDCError: LocalizedError { public var errorDescription: String? { userMessage } }

public struct OIDCDiscovery: Codable, Equatable, Sendable {
    public var issuer: String
    public var authorizationEndpoint: URL
    public var tokenEndpoint: URL
    public var endSessionEndpoint: URL?
    public var revocationEndpoint: URL?

    public init(issuer: String, authorizationEndpoint: URL, tokenEndpoint: URL,
                endSessionEndpoint: URL? = nil, revocationEndpoint: URL? = nil) {
        self.issuer = issuer
        self.authorizationEndpoint = authorizationEndpoint
        self.tokenEndpoint = tokenEndpoint
        self.endSessionEndpoint = endSessionEndpoint
        self.revocationEndpoint = revocationEndpoint
    }

    enum CodingKeys: String, CodingKey {
        case issuer
        case authorizationEndpoint = "authorization_endpoint"
        case tokenEndpoint = "token_endpoint"
        case endSessionEndpoint = "end_session_endpoint"
        case revocationEndpoint = "revocation_endpoint"
    }
}

/// Yêu cầu xác thực đã dựng: giữ `state` và `codeVerifier` cho tới khi nhận callback.
public struct AuthorizationRequest: Sendable {
    public let url: URL
    public let state: String
    public let codeVerifier: String
}

/// Mở trình duyệt hệ thống và trả về URL callback. App cài bằng `ASWebAuthenticationSession`
/// (xem `ASWebAuthenticationBrowser`); không dùng WebView nhúng.
public protocol BrowserAuthenticating: Sendable {
    func authenticate(url: URL, callbackScheme: String) async throws -> URL
}

/// Lớp lõi OIDC Authorization Code + PKCE, không phụ thuộc UI.
public struct OIDCFlow: Sendable {
    public let config: OIDCConfig
    private let session: URLSession
    let now: @Sendable () -> Date

    public init(config: OIDCConfig, session: URLSession = CAClient.defaultSession(), now: @escaping @Sendable () -> Date = { Date() }) {
        self.config = config
        self.session = session
        self.now = now
    }

    // MARK: PKCE

    static func randomURLSafe(bytes: Int) -> String {
        var b = [UInt8](repeating: 0, count: bytes)
        let st = SecRandomCopyBytes(kSecRandomDefault, bytes, &b)
        precondition(st == errSecSuccess, "SecRandomCopyBytes failed")
        return base64URL(Data(b))
    }

    static func base64URL(_ d: Data) -> String {
        d.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    /// code_challenge = BASE64URL(SHA256(verifier)) (RFC 7636 S256).
    public static func codeChallenge(verifier: String) -> String {
        base64URL(Data(SHA256.hash(data: Data(verifier.utf8))))
    }

    // MARK: Discovery

    public func discover() async throws -> OIDCDiscovery {
        let url = config.issuer.appendingPathComponent(".well-known/openid-configuration")
        let (data, resp) = try await fetch(URLRequest(url: url), wrap: { OIDCError.discovery($0) })
        guard resp.statusCode == 200 else { throw OIDCError.discovery(SSHTrustLocalization.text("error.oidc.http", resp.statusCode)) }
        guard let d = try? JSONDecoder().decode(OIDCDiscovery.self, from: data) else {
            throw OIDCError.discovery(SSHTrustLocalization.text("error.oidc.invalid_json"))
        }
        // Issuer trong tài liệu phải trùng cấu hình (chống nhầm provider).
        func norm(_ s: String) -> String { s.hasSuffix("/") ? String(s.dropLast()) : s }
        guard norm(d.issuer) == norm(config.issuer.absoluteString) else {
            throw OIDCError.discovery(SSHTrustLocalization.text("error.oidc.issuer_mismatch", SSHTrustLocalization.value(d.issuer)))
        }
        return d
    }

    // MARK: Authorization

    public func authorizationRequest(discovery: OIDCDiscovery, prompt: String? = nil, acrValues: String? = nil,
                                     state: String? = nil, codeVerifier: String? = nil) throws -> AuthorizationRequest {
        let verifier = codeVerifier ?? Self.randomURLSafe(bytes: 32)
        let state = state ?? Self.randomURLSafe(bytes: 16)
        guard var c = URLComponents(url: discovery.authorizationEndpoint, resolvingAgainstBaseURL: false) else {
            throw OIDCError.invalidResponse("authorization_endpoint")
        }
        var q = c.queryItems ?? []
        q += [
            .init(name: "response_type", value: "code"),
            .init(name: "client_id", value: config.clientID),
            .init(name: "redirect_uri", value: config.redirectURI),
            .init(name: "scope", value: config.scopes.joined(separator: " ")),
            .init(name: "state", value: state),
            .init(name: "code_challenge", value: Self.codeChallenge(verifier: verifier)),
            .init(name: "code_challenge_method", value: "S256"),
        ]
        if let prompt { q.append(.init(name: "prompt", value: prompt)) }
        if let acrValues { q.append(.init(name: "acr_values", value: acrValues)) }
        c.queryItems = q
        guard let url = c.url else { throw OIDCError.invalidResponse(SSHTrustLocalization.text("error.oidc.invalid_login_url")) }
        return AuthorizationRequest(url: url, state: state, codeVerifier: verifier)
    }

    /// Trích `code` từ URL callback; kiểm tra `state` và lỗi từ provider.
    public func code(fromCallback url: URL, expectedState: String) throws -> String {
        guard let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems else {
            throw OIDCError.missingCode
        }
        func v(_ k: String) -> String? { items.first(where: { $0.name == k })?.value }
        guard v("state") == expectedState else { throw OIDCError.stateMismatch }
        if let e = v("error") {
            let d = v("error_description")
            throw OIDCError.provider(d.map { "\(e): \($0)" } ?? e)
        }
        guard let code = v("code"), !code.isEmpty else { throw OIDCError.missingCode }
        return code
    }

    // MARK: Token

    public func exchange(code: String, codeVerifier: String, discovery: OIDCDiscovery) async throws -> TokenSet {
        try await tokenRequest(discovery.tokenEndpoint, [
            "grant_type": "authorization_code", "code": code, "redirect_uri": config.redirectURI,
            "client_id": config.clientID, "code_verifier": codeVerifier,
        ], previousRefresh: nil)
    }

    public func refresh(_ token: TokenSet, discovery: OIDCDiscovery) async throws -> TokenSet {
        guard let rt = token.refreshToken, !rt.isEmpty else {
            throw OIDCError.loginRequired(SSHTrustLocalization.text("error.oidc.refresh_missing"))
        }
        return try await tokenRequest(discovery.tokenEndpoint, [
            "grant_type": "refresh_token", "refresh_token": rt, "client_id": config.clientID,
        ], previousRefresh: rt)
    }

    private struct TokenResponse: Decodable {
        var access_token: String?
        var refresh_token: String?
        var id_token: String?
        var expires_in: Double?
        var error: String?
        var error_description: String?
    }

    private static func formRequest(_ endpoint: URL, _ form: [String: String]) -> URLRequest {
        var req = URLRequest(url: endpoint)
        req.httpMethod = "POST"
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        req.httpBody = Data(form.sorted { $0.key < $1.key }.map { k, v in
            k + "=" + (v.addingPercentEncoding(withAllowedCharacters: allowed) ?? v)
        }.joined(separator: "&").utf8)
        return req
    }

    // MARK: Logout

    /// RFC 7009: thu hồi refresh token. Keycloak trả 200 kể cả khi token đã hết hạn; mọi trạng thái khác là lỗi.
    public func revoke(refreshToken: String, discovery: OIDCDiscovery) async throws {
        guard let endpoint = discovery.revocationEndpoint else {
            throw OIDCError.invalidResponse(SSHTrustLocalization.text("error.oidc.no_revocation_endpoint"))
        }
        let req = Self.formRequest(endpoint, [
            "client_id": config.clientID, "token": refreshToken, "token_type_hint": "refresh_token",
        ])
        let (_, resp) = try await fetch(req, wrap: { OIDCError.invalidResponse($0) })
        guard resp.statusCode == 200 else {
            throw OIDCError.tokenEndpoint(status: resp.statusCode, error: "http_\(resp.statusCode)", description: "revoke")
        }
    }

    /// URL RP-initiated logout (OIDC RP-Initiated Logout 1.0). Thiếu `idToken` (token lưu từ bản cũ) thì bỏ `id_token_hint`;
    /// Keycloak sẽ hiện trang xác nhận đăng xuất (`client_id` vẫn gửi để `post_logout_redirect_uri` được xét).
    public func endSessionURL(discovery: OIDCDiscovery, idToken: String?) -> URL? {
        guard let endpoint = discovery.endSessionEndpoint,
              var c = URLComponents(url: endpoint, resolvingAgainstBaseURL: false) else { return nil }
        var q = c.queryItems ?? []
        q.append(.init(name: "client_id", value: config.clientID))
        if let idToken, !idToken.isEmpty { q.append(.init(name: "id_token_hint", value: idToken)) }
        q.append(.init(name: "post_logout_redirect_uri", value: config.redirectURI))
        c.queryItems = q
        return c.url
    }

    private func tokenRequest(_ endpoint: URL, _ form: [String: String], previousRefresh: String?) async throws -> TokenSet {
        let req = Self.formRequest(endpoint, form)
        let (data, resp) = try await fetch(req, wrap: { OIDCError.invalidResponse($0) })
        let tr = try? JSONDecoder().decode(TokenResponse.self, from: data)
        guard resp.statusCode == 200 else {
            throw OIDCError.tokenEndpoint(status: resp.statusCode, error: tr?.error ?? "http_\(resp.statusCode)",
                                          description: tr?.error_description ?? "")
        }
        guard let tr, let at = tr.access_token, !at.isEmpty else { throw OIDCError.invalidResponse(SSHTrustLocalization.text("oidc.missing_access_token")) }
        return TokenSet(accessToken: at, refreshToken: tr.refresh_token ?? previousRefresh, idToken: tr.id_token,
                        expiry: tr.expires_in.map { now().addingTimeInterval($0) })
    }

    /// Discovery, token, revoke đều không cần chuyển hướng: Keycloak trả thẳng ở các endpoint này.
    /// Chuyển hướng bị từ chối (xem `HTTPGuard`), thân có giới hạn.
    private func fetch(_ req: URLRequest, wrap: (String) -> OIDCError) async throws -> (Data, HTTPURLResponse) {
        do {
            return try await HTTPGuard.data(for: req, session: session)
        } catch let e as OIDCError {
            throw e
        } catch let e as HTTPGuardError {
            throw wrap(e.message)
        } catch {
            throw wrap(error.localizedDescription)
        }
    }
}

/// Điều phối đăng nhập + lưu token + tự refresh. Dùng actor để các lời gọi refresh song song không đè nhau.
public actor OIDCClient {
    private let flow: OIDCFlow
    private let store: TokenStore
    private var discoveryCache: OIDCDiscovery?
    private let logoutTimeout: TimeInterval

    /// `logoutTimeout`: thời gian tối đa chờ cửa sổ đăng xuất trình duyệt (kể cả bấm đồng ý hộp thoại hệ thống).
    public init(flow: OIDCFlow, store: TokenStore, logoutTimeout: TimeInterval = 45) {
        self.flow = flow
        self.store = store
        self.logoutTimeout = logoutTimeout
    }

    private func discovery() async throws -> OIDCDiscovery {
        if let d = discoveryCache { return d }
        let d = try await flow.discover()
        discoveryCache = d
        return d
    }

    /// Đăng nhập qua trình duyệt hệ thống rồi lưu token. `acrValues` dùng khi cần MFA bước cao.
    @discardableResult
    public func login(browser: BrowserAuthenticating, acrValues: String? = nil) async throws -> TokenSet {
        let disc = try await discovery()
        let req = try flow.authorizationRequest(discovery: disc, acrValues: acrValues)
        let callback = try await browser.authenticate(url: req.url, callbackScheme: flow.config.callbackScheme)
        let code = try flow.code(fromCallback: callback, expectedState: req.state)
        let tok = try await flow.exchange(code: code, codeVerifier: req.codeVerifier, discovery: disc)
        try store.save(tok)
        return tok
    }

    /// access token còn hạn; tự refresh và lưu lại token mới khi cần.
    public func validAccessToken() async throws -> String {
        guard let tok = try store.load() else {
            throw OIDCError.loginRequired(SSHTrustLocalization.text("oidc.not_signed_in"))
        }
        if tok.isValid(now: flow.now()) { return tok.accessToken }
        let disc = try await discovery()
        do {
            let fresh = try await flow.refresh(tok, discovery: disc)
            try store.save(fresh)
            return fresh.accessToken
        } catch OIDCError.tokenEndpoint(let status, let e, _) where (400..<500).contains(status) {
            throw OIDCError.loginRequired(SSHTrustLocalization.text("oidc.session_expired_detail", SSHTrustLocalization.value(e)))
        }
    }

    /// Kết quả đăng xuất. Token cục bộ luôn đã bị xóa khi `logout` không ném lỗi; `warnings` là các bước phía server
    /// không hoàn tất (mạng lỗi, quá thời gian chờ, thiếu endpoint…).
    public struct LogoutOutcome: Equatable, Sendable {
        public var revoked = false
        public var browserSessionEnded = false
        public var warnings: [String] = []
    }

    /// Đăng xuất: (a) thu hồi refresh token, (b) kết thúc phiên SSO Keycloak trong trình duyệt hệ thống
    /// (RP-initiated logout, dùng chung cookie với lúc đăng nhập), (c) xóa token cục bộ.
    /// (a), (b) là best-effort: lỗi, hủy cửa sổ hoặc quá thời gian chờ không làm hỏng đăng xuất. (c) luôn chạy.
    /// Chưa đăng nhập: không mở trình duyệt, không gọi mạng. `browser == nil` chỉ xóa cục bộ.
    @discardableResult
    public func logout(browser: BrowserAuthenticating? = nil) async throws -> LogoutOutcome {
        var out = LogoutOutcome()
        let tok = (try? store.load()) ?? nil
        if let tok {
            do {
                let disc = try await discovery()
                if let rt = tok.refreshToken, !rt.isEmpty {
                    do { try await flow.revoke(refreshToken: rt, discovery: disc); out.revoked = true }
                    catch {
                        out.warnings.append(SSHTrustLocalization.text("logout.warning.revoke", Self.brief(error)))
                    }
                }
                if let browser {
                    if let url = flow.endSessionURL(discovery: disc, idToken: tok.idToken) {
                        switch await Self.runBrowser(browser, url: url, scheme: flow.config.callbackScheme,
                                                     timeout: logoutTimeout) {
                        case .success: out.browserSessionEnded = true
                        case .failure(let e as OIDCError) where e == .cancelled:
                            // Người dùng đóng cửa sổ: Keycloak thường đã kết thúc phiên trước khi redirect, coi là thành công.
                            out.browserSessionEnded = true
                        case .failure(let e):
                            out.warnings.append(SSHTrustLocalization.text("logout.warning.browser", Self.brief(e)))
                        case nil:
                            out.warnings.append(SSHTrustLocalization.text("logout.warning.timeout"))
                        }
                    } else {
                        out.warnings.append(SSHTrustLocalization.text("logout.warning.no_endpoint"))
                    }
                }
            } catch {
                out.warnings.append(SSHTrustLocalization.text("logout.warning.keycloak", Self.brief(error)))
            }
        }
        try store.delete()
        return out
    }

    /// Mô tả lỗi ngắn, không kèm dữ liệu nhạy cảm (URL có id_token_hint không được đưa vào thông điệp).
    private static func brief(_ e: Error) -> String { (e as? OIDCError)?.userMessage ?? SSHTrustLocalization.text("oidc.unknown_error") }

    /// Chạy trình duyệt nhưng không chờ quá `timeout`; nil khi quá hạn. Tác vụ trình duyệt bị bỏ lại (cửa sổ do người dùng đóng).
    private static func runBrowser(_ browser: BrowserAuthenticating, url: URL, scheme: String,
                                   timeout: TimeInterval) async -> Result<URL, Error>? {
        await withCheckedContinuation { (cont: CheckedContinuation<Result<URL, Error>?, Never>) in
            let once = OneShot(cont)
            Task {
                do { once.resume(.success(try await browser.authenticate(url: url, callbackScheme: scheme))) }
                catch { once.resume(.failure(error)) }
            }
            Task {
                try? await Task.sleep(nanoseconds: UInt64(max(timeout, 0) * 1_000_000_000))
                once.resume(nil)
            }
        }
    }
}

/// Đảm bảo continuation chỉ được resume một lần khi hai tác vụ chạy đua.
private final class OneShot: @unchecked Sendable {
    private let lock = NSLock()
    private var cont: CheckedContinuation<Result<URL, Error>?, Never>?
    init(_ c: CheckedContinuation<Result<URL, Error>?, Never>) { cont = c }
    func resume(_ r: Result<URL, Error>?) {
        lock.lock(); let c = cont; cont = nil; lock.unlock()
        c?.resume(returning: r)
    }
}
