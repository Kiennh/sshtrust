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

    static let offlineHint = "\ngợi ý: Keycloak không cấp quyền offline_access cho người dùng/client này — nhờ quản trị viên gán role `offline_access` rồi đăng nhập lại."

    public var userMessage: String {
        switch self {
        case .discovery(let m): return "không đọc được cấu hình OIDC: \(m)"
        case .stateMismatch: return "phản hồi đăng nhập không khớp phiên (state), hãy đăng nhập lại"
        case .missingCode: return "phản hồi đăng nhập thiếu mã xác thực"
        case .provider(let m): return "Keycloak báo lỗi: \(m)" + Self.hint(m)
        case .tokenEndpoint(_, let e, let d):
            let m = d.isEmpty ? e : "\(e): \(d)"
            return "đổi mã lấy token thất bại: \(m)" + Self.hint(m)
        case .invalidResponse(let m): return "phản hồi OIDC không hợp lệ: \(m)"
        case .loginRequired(let m): return m
        case .cancelled: return "đã hủy đăng nhập"
        }
    }

    private static func hint(_ m: String) -> String {
        let l = m.lowercased()
        return (l.contains("offline") || l.contains("not_allowed")) ? offlineHint : ""
    }
}

extension OIDCError: LocalizedError { public var errorDescription: String? { userMessage } }

public struct OIDCDiscovery: Codable, Equatable, Sendable {
    public var issuer: String
    public var authorizationEndpoint: URL
    public var tokenEndpoint: URL
    public var endSessionEndpoint: URL?

    enum CodingKeys: String, CodingKey {
        case issuer
        case authorizationEndpoint = "authorization_endpoint"
        case tokenEndpoint = "token_endpoint"
        case endSessionEndpoint = "end_session_endpoint"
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
        precondition(st == errSecSuccess, "SecRandomCopyBytes thất bại")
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
        guard resp.statusCode == 200 else { throw OIDCError.discovery("HTTP \(resp.statusCode)") }
        guard let d = try? JSONDecoder().decode(OIDCDiscovery.self, from: data) else {
            throw OIDCError.discovery("JSON không hợp lệ")
        }
        // Issuer trong tài liệu phải trùng cấu hình (chống nhầm provider).
        func norm(_ s: String) -> String { s.hasSuffix("/") ? String(s.dropLast()) : s }
        guard norm(d.issuer) == norm(config.issuer.absoluteString) else {
            throw OIDCError.discovery("issuer không khớp (\(d.issuer))")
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
        guard let url = c.url else { throw OIDCError.invalidResponse("không dựng được URL đăng nhập") }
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
            throw OIDCError.loginRequired("phiên hết hạn và không có refresh token — hãy đăng nhập lại")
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

    private func tokenRequest(_ endpoint: URL, _ form: [String: String], previousRefresh: String?) async throws -> TokenSet {
        var req = URLRequest(url: endpoint)
        req.httpMethod = "POST"
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        req.httpBody = Data(form.sorted { $0.key < $1.key }.map { k, v in
            k + "=" + (v.addingPercentEncoding(withAllowedCharacters: allowed) ?? v)
        }.joined(separator: "&").utf8)
        let (data, resp) = try await fetch(req, wrap: { OIDCError.invalidResponse($0) })
        let tr = try? JSONDecoder().decode(TokenResponse.self, from: data)
        guard resp.statusCode == 200 else {
            throw OIDCError.tokenEndpoint(status: resp.statusCode, error: tr?.error ?? "http_\(resp.statusCode)",
                                          description: tr?.error_description ?? "")
        }
        guard let tr, let at = tr.access_token, !at.isEmpty else { throw OIDCError.invalidResponse("thiếu access_token") }
        return TokenSet(accessToken: at, refreshToken: tr.refresh_token ?? previousRefresh, idToken: tr.id_token,
                        expiry: tr.expires_in.map { now().addingTimeInterval($0) })
    }

    private func fetch(_ req: URLRequest, wrap: (String) -> OIDCError) async throws -> (Data, HTTPURLResponse) {
        do {
            let (d, r) = try await session.data(for: req)
            guard let h = r as? HTTPURLResponse else { throw wrap("không phải HTTP") }
            return (d, h)
        } catch let e as OIDCError {
            throw e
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

    public init(flow: OIDCFlow, store: TokenStore) {
        self.flow = flow
        self.store = store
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
            throw OIDCError.loginRequired("chưa đăng nhập")
        }
        if tok.isValid(now: flow.now()) { return tok.accessToken }
        let disc = try await discovery()
        do {
            let fresh = try await flow.refresh(tok, discovery: disc)
            try store.save(fresh)
            return fresh.accessToken
        } catch OIDCError.tokenEndpoint(let status, let e, _) where (400..<500).contains(status) {
            throw OIDCError.loginRequired("phiên hết hạn, hãy đăng nhập lại (\(e))")
        }
    }

    public func logout() throws { try store.delete() }
}
