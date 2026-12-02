import Foundation
import SSHTrustTerminal

/// Cấu hình công khai do CA trả về tại `GET {ca_url}/v1/client-config?platform=ios` (hợp đồng CA 0.12.0, không xác thực).
/// Đây là NGUỒN DUY NHẤT của issuer, client_id và mẫu host: mọi client chỉ nhập `ca_url`.
///
/// Tin cậy: ai trả lời được endpoint này sẽ chọn issuer mà người dùng gõ mật khẩu vào, nên mọi trường được kiểm tra
/// (`validated`) trước khi dùng VÀ khi đọc lại từ cache. Tham chiếu hành vi: `internal/agent/discovery.go` (CLI).
public struct ClientDiscovery: Codable, Equatable, Sendable {
    public let issuer: String
    public let clientID: String
    /// Mẫu host kiểu known_hosts (`*.prod.evg.internal,localhost`). "" = CA không cung cấp (host_allow chưa có):
    /// khi đó không xác minh được host key bằng host cert nên app TỪ CHỐI kết nối terminal (không rơi về `*`).
    /// Discovery chỉ kiểm cú pháp; mẫu quá rộng (`*`) được từ chối ở nơi kết nối (`prepareTerminal`), không ở đây.
    public let hostPattern: String
    /// `acr` CA đòi cho principal nhạy cảm (API 0.15.0): gửi làm `acr_values` lúc đăng nhập để Keycloak step-up MFA. "" = không đòi.
    public let requiredACR: String

    public init(issuer: String, clientID: String, hostPattern: String = "", requiredACR: String = "") {
        self.issuer = issuer
        self.clientID = clientID
        self.hostPattern = hostPattern
        self.requiredACR = requiredACR
    }

    enum CodingKeys: String, CodingKey {
        case issuer
        case clientID = "client_id"
        case hostPattern = "host_pattern"
        case requiredACR = "required_acr"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        issuer = try c.decode(String.self, forKey: .issuer)
        clientID = try c.decode(String.self, forKey: .clientID)
        hostPattern = try c.decodeIfPresent(String.self, forKey: .hostPattern) ?? ""
        // Giá trị đi vào URL đăng nhập: chỉ nhận token ngắn chữ/số/._- (giống client Go); sai dạng thì bỏ, không chặn đăng nhập.
        let acr = try c.decodeIfPresent(String.self, forKey: .requiredACR) ?? ""
        requiredACR = acr.range(of: "^[A-Za-z0-9._-]{1,64}$", options: .regularExpression) != nil ? acr : ""
    }

    /// Kiểm tra từng trường. Ném `ClientDiscoveryError.badPayload` với lý do tiếng Việt.
    public func validated(policy: TransportPolicy = .current) throws -> ClientDiscovery {
        try Self.checkIssuer(issuer, policy: policy)
        guard Self.isClientID(clientID) else {
            throw ClientDiscoveryError.badPayload(IOSCoreLocalization.text("ios.discovery.client_id_invalid"))
        }
        if !hostPattern.isEmpty { try Self.checkHostPattern(hostPattern) }
        return self
    }

    /// URL issuer đã kiểm tra, dùng cho OIDC.
    public func issuerURL(policy: TransportPolicy = .current) throws -> URL {
        _ = try validated(policy: policy)
        guard let u = URL(string: issuer) else { throw ClientDiscoveryError.badPayload(IOSCoreLocalization.text("ios.discovery.issuer_not_url")) }
        return u
    }

    static func checkIssuer(_ s: String, policy: TransportPolicy) throws {
        guard !s.isEmpty, s.utf8.count <= 2048 else { throw ClientDiscoveryError.badPayload(IOSCoreLocalization.text("ios.discovery.issuer_empty_or_long")) }
        for u in s.unicodeScalars where u.value <= 0x20 || u.value == 0x7f {
            throw ClientDiscoveryError.badPayload(IOSCoreLocalization.text("ios.discovery.issuer_whitespace"))
        }
        guard !s.contains("?"), !s.contains("#") else {
            throw ClientDiscoveryError.badPayload(IOSCoreLocalization.text("ios.discovery.issuer_query"))
        }
        guard let c = URLComponents(string: s), let scheme = c.scheme?.lowercased(), let host = c.host, !host.isEmpty else {
            throw ClientDiscoveryError.badPayload(IOSCoreLocalization.text("ios.discovery.issuer_invalid_url"))
        }
        guard c.user == nil, c.password == nil else { throw ClientDiscoveryError.badPayload(IOSCoreLocalization.text("ios.discovery.issuer_userinfo")) }
        switch scheme {
        case "https": break
        case "http":
            guard policy.permitsHTTP(host: host) else {
                throw ClientDiscoveryError.badPayload(IOSCoreLocalization.text("ios.discovery.issuer_http_dev"))
            }
        default: throw ClientDiscoveryError.badPayload(IOSCoreLocalization.text("ios.discovery.issuer_https_required"))
        }
    }

    static func isClientID(_ s: String) -> Bool {
        let b = Array(s.utf8)
        guard (1...128).contains(b.count) else { return false }
        func alnum(_ c: UInt8) -> Bool { (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) }
        guard alnum(b[0]) else { return false }
        return b.dropFirst().allSatisfy { alnum($0) || $0 == 46 || $0 == 95 || $0 == 45 }   // . _ -
    }

    /// Chỉ kiểm CÚ PHÁP, đúng parity với Go `ValidateHostPattern` (`internal/agent/discovery.go`): ASCII in được,
    /// không khoảng trắng/ký tự điều khiển, tối đa 1024 byte. KHÔNG kiểm "đủ cụ thể" ở đây: một CA cấu hình nhiều
    /// host_allow có thể cho chuỗi gộp dài hoặc chỉ-ký-tự-đại-diện; discovery vẫn phải thành công để đăng nhập/dùng cache.
    /// Phần "đủ cụ thể" (`HostPatternMatcher.isAcceptable`) áp ở nơi kết nối và ghi known_hosts, từ chối có thông điệp.
    static func checkHostPattern(_ s: String) throws {
        guard s.utf8.count <= HostPatternMatcher.maxPatternBytes else {
            throw ClientDiscoveryError.badPayload(IOSCoreLocalization.text("ios.discovery.host_pattern_long", String(describing: HostPatternMatcher.maxPatternBytes)))
        }
        for u in s.unicodeScalars where u.value < 0x21 || u.value > 0x7e {
            throw ClientDiscoveryError.badPayload(IOSCoreLocalization.text("ios.discovery.host_pattern_chars"))
        }
    }
}

/// Lỗi lấy cấu hình từ CA. Thông điệp tiếng Việt, không chứa token hay dữ liệu nhạy cảm.
public enum ClientDiscoveryError: Error, LocalizedError, Equatable {
    /// CA không có `/v1/client-config` (404): CA cũ.
    case unsupported
    case httpStatus(Int)
    /// CA chuyển hướng sang máy khác hoặc hạ https: bị từ chối, không dùng cache.
    case redirectRefused(String)
    /// Không kết nối được CA (DNS, TCP, timeout, mất kết nối giữa chừng).
    case network(String)
    case badPayload(String)
    case tooLarge
    /// Không có cache dùng được thay thế; `String` là lý do đầy đủ.
    case noFallback(String)

    public var errorDescription: String? {
        switch self {
        case .unsupported:
            return IOSCoreLocalization.text("ios.discovery.no_client_config")
        case .httpStatus(let c):
            return IOSCoreLocalization.text("ios.discovery.http_status", String(describing: c))
        case .redirectRefused(let h):
            return IOSCoreLocalization.text("ios.discovery.redirect_refused", String(describing: h))
        case .network(let m):
            return IOSCoreLocalization.text("ios.discovery.unreachable", String(describing: m))
        case .badPayload(let m):
            return IOSCoreLocalization.text("ios.discovery.invalid_config", String(describing: m))
        case .tooLarge:
            return IOSCoreLocalization.text("ios.discovery.config_too_large")
        case .noFallback(let m):
            return m
        }
    }
}

/// Kết quả lấy cấu hình. `notice` là thông báo ngắn cho người dùng (dùng bản đã lưu, issuer đổi); nil nếu không có.
public struct DiscoveryResult: Equatable, Sendable {
    public let config: ClientDiscovery
    public let notice: String?
    public let fromCache: Bool
}

/// Lấy cấu hình từ CA qua cache. Luật (giống CLI): cache còn hạn 12 giờ thì dùng luôn (trừ khi `force`, tức đăng nhập/đổi CA);
/// cache cũ chỉ được dùng khi CA KHÔNG trả lời được (lỗi mạng, HTTP 5xx, hoặc 429/503 do giới hạn tần suất/quá tải), tối đa 7 ngày.
/// Với `force` (đăng nhập): chỉ dùng cache còn trong TTL 12 giờ, và chỉ khi lỗi mạng hoặc 429/503; 500/502/504 thì không dùng cache.
/// Lý do: rate limit dùng chung (NAT) có thể làm CA trả 429 cho mọi người; bản cũ hơn 12 giờ không được phép quyết định
/// issuer mà người dùng sẽ gõ mật khẩu vào. Quá 12 giờ mà CA đang 429/503 thì báo lỗi "CA đang giới hạn/quá tải, thử lại sau".
/// 404, payload bị từ chối, redirect bị từ chối: không bao giờ dùng cache.
public final class ClientDiscoverer: @unchecked Sendable {
    public static let ttl: TimeInterval = 12 * 3600
    public static let maxStale: TimeInterval = 7 * 24 * 3600
    static let maxBody = 64 << 10
    static let timeout: TimeInterval = 10
    static let defaultsKey = "sshtrust.clientDiscovery"

    private let defaults: UserDefaults
    private let session: URLSession
    private let policy: TransportPolicy
    private let now: @Sendable () -> Date
    /// Khóa cache của profile (`CAScope`): mỗi CA một cache riêng, CA này không ghi đè cache CA kia.
    private let storeKey: String

    public init(defaults: UserDefaults = .standard, session: URLSession = ClientDiscoverer.defaultSession(),
                policy: TransportPolicy = .current, now: @escaping @Sendable () -> Date = { Date() },
                scopeID: String = CAScope.legacyID) {
        self.defaults = defaults
        self.session = session
        self.policy = policy
        self.now = now
        self.storeKey = CAScope.defaultsKey("clientDiscovery", scope: scopeID)
    }

    /// Phiên không cache, không cookie, timeout ~10 giây. Không gửi token.
    public static func defaultSession() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = timeout
        cfg.timeoutIntervalForResource = timeout + 5
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        cfg.urlCache = nil
        return URLSession(configuration: cfg)
    }

    /// Xóa cache của một profile (khi đổi CA hoặc xóa CA).
    public static func forgetCache(defaults: UserDefaults, scopeID: String = CAScope.legacyID) {
        defaults.removeObject(forKey: CAScope.defaultsKey("clientDiscovery", scope: scopeID))
    }

    public func resolve(caURL: String, force: Bool) async throws -> DiscoveryResult {
        let ca = caURL.trimmingCharacters(in: .whitespacesAndNewlines)
        // ca_url không an toàn (http ngoài Debug, sai định dạng): không tự lấy cấu hình, và không dùng cache cho nó.
        let base = try AppSettings.parseURL(ca, what: IOSCoreLocalization.text("ios.ca.address_label"), policy: policy)
        let endpoint = try Self.endpoint(base: base)
        let t = now()
        let cache = loadCache(caURL: ca)
        if !force, let c = cache, Self.isFresh(c.fetchedAt, now: t) {
            return DiscoveryResult(config: c.config, notice: nil, fromCache: true)
        }
        do {
            let got = try await Self.fetch(endpoint: endpoint, session: session, policy: policy)
            var notice: String?
            if let c = cache, c.config.issuer != got.issuer {
                notice = IOSCoreLocalization.text("ios.discovery.issuer_changed", String(describing: c.config.issuer), String(describing: got.issuer))
            }
            saveCache(DiscoveryCacheEntry(caURL: ca, fetchedAt: t, config: got))
            return DiscoveryResult(config: got, notice: notice, fromCache: false)
        } catch {
            guard let c = cache, !Task.isCancelled else { throw error }
            let kind = Self.transience(error)
            if kind == .notTransient { throw error }
            let age = t.timeIntervalSince(c.fetchedAt)
            let ttlHours = Int(Self.ttl / 3600)
            if force {
                // Đăng nhập (đổi issuer/client_id có thể xảy ra): chỉ dùng bản còn trong TTL, không dùng bản quá 12 giờ.
                if kind == .server {
                    throw ClientDiscoveryError.noFallback(IOSCoreLocalization.text("ios.discovery.error_no_cache_login", String(describing: error.localizedDescription)))
                }
                guard Self.isFresh(c.fetchedAt, now: t) else {
                    if kind == .throttled {
                        throw ClientDiscoveryError.noFallback(IOSCoreLocalization.text("ios.discovery.rate_limited", String(describing: ttlHours)))
                    }
                    throw ClientDiscoveryError.noFallback(IOSCoreLocalization.text("ios.discovery.saved_expired_ttl", String(describing: error.localizedDescription), String(describing: ttlHours)))
                }
                return Self.fallback(c, error: error, age: age, force: true)
            }
            // Làm mới nền / không đăng nhập: bản đã lưu được dùng tới 7 ngày khi CA không trả lời được.
            guard age >= -60, age <= Self.maxStale else {
                let maxDays = Int(Self.maxStale / 86_400)
                throw ClientDiscoveryError.noFallback(IOSCoreLocalization.text("ios.discovery.saved_too_old", String(describing: error.localizedDescription), String(describing: maxDays)))
            }
            return Self.fallback(c, error: error, age: age, force: false)
        }
    }

    static func fallback(_ c: DiscoveryCacheEntry, error: Error, age: TimeInterval, force: Bool) -> DiscoveryResult {
        let mins = max(0, Int(age / 60))
        let limit = force ? IOSCoreLocalization.text("ios.discovery.hours", String(describing: Int(ttl / 3600))) : IOSCoreLocalization.text("ios.discovery.days", String(describing: Int(maxStale / 86_400)))
        return DiscoveryResult(config: c.config,
                               notice: IOSCoreLocalization.text("ios.discovery.refresh_failed_using_saved", String(describing: error.localizedDescription), String(describing: mins), String(describing: limit)),
                               fromCache: true)
    }

    // MARK: Mạng

    /// `throttled`: 429 (giới hạn tần suất) và 503 (quá tải/bảo trì) là CA TẠM THỜI không phục vụ được.
    /// Khác `server` (500/502/504), loại này vẫn được dùng cache còn trong TTL (12 giờ) khi đăng nhập (`force`).
    enum Transience { case notTransient, server, throttled, network }

    static func transience(_ e: Error) -> Transience {
        switch e as? ClientDiscoveryError {
        case .network?: return .network
        case .httpStatus(let c)? where c == 429 || c == 503: return .throttled
        case .httpStatus(let c)? where c >= 500: return .server
        default: return .notTransient
        }
    }

    static func endpoint(base: URL) throws -> URL {
        guard var c = URLComponents(url: base, resolvingAgainstBaseURL: false) else {
            throw ClientDiscoveryError.noFallback(IOSCoreLocalization.text("ios.discovery.ca_url_invalid"))
        }
        c.query = nil
        c.fragment = nil
        var p = c.path
        while p.hasSuffix("/") { p.removeLast() }
        c.path = p + "/v1/client-config"
        c.queryItems = [URLQueryItem(name: "platform", value: "ios")]
        guard let u = c.url else { throw ClientDiscoveryError.noFallback(IOSCoreLocalization.text("ios.discovery.ca_url_invalid")) }
        return u
    }

    static func fetch(endpoint: URL, session: URLSession, policy: TransportPolicy) async throws -> ClientDiscovery {
        var req = URLRequest(url: endpoint, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeout)
        req.httpMethod = "GET"
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.httpShouldHandleCookies = false
        let guardian = RedirectGuard(origin: endpoint)
        let bytes: URLSession.AsyncBytes
        let resp: URLResponse
        do {
            (bytes, resp) = try await session.bytes(for: req, delegate: guardian)
        } catch {
            if error is CancellationError { throw error }
            throw ClientDiscoveryError.network(error.localizedDescription)
        }
        guard let http = resp as? HTTPURLResponse else { throw ClientDiscoveryError.network(IOSCoreLocalization.text("ios.discovery.not_http")) }
        if (300..<400).contains(http.statusCode) {
            throw ClientDiscoveryError.redirectRefused(guardian.refusedHost ?? IOSCoreLocalization.text("ios.common.unknown"))
        }
        if http.statusCode == 404 { throw ClientDiscoveryError.unsupported }
        guard http.statusCode == 200 else { throw ClientDiscoveryError.httpStatus(http.statusCode) }
        var body = Data()
        do {
            for try await b in bytes {
                body.append(b)
                if body.count > maxBody { throw ClientDiscoveryError.tooLarge }
            }
        } catch let e as ClientDiscoveryError {
            throw e
        } catch {
            throw ClientDiscoveryError.network(error.localizedDescription)
        }
        let cfg: ClientDiscovery
        do {
            cfg = try JSONDecoder().decode(ClientDiscovery.self, from: body)
        } catch {
            throw ClientDiscoveryError.badPayload(IOSCoreLocalization.text("ios.discovery.not_json"))
        }
        return try cfg.validated(policy: policy)
    }

    // MARK: Cache (UserDefaults; không phải bí mật, nhưng vẫn kiểm tra lại khi đọc)

    struct DiscoveryCacheEntry: Codable {
        var caURL: String
        var fetchedAt: Date
        var config: ClientDiscovery
    }

    func loadCache(caURL: String) -> DiscoveryCacheEntry? {
        guard let d = defaults.data(forKey: storeKey),
              let e = try? JSONDecoder().decode(DiscoveryCacheEntry.self, from: d),
              e.caURL == caURL,
              (try? e.config.validated(policy: policy)) != nil else { return nil }
        return e
    }

    func saveCache(_ e: DiscoveryCacheEntry) {
        // Best effort: UserDefaults không ghi được thì app vẫn chạy với kết quả vừa lấy.
        if let d = try? JSONEncoder().encode(e) { defaults.set(d, forKey: storeKey) }
    }

    /// Còn hạn: không ở tương lai quá 1 phút và chưa quá `ttl`.
    static func isFresh(_ fetchedAt: Date, now: Date) -> Bool {
        fetchedAt <= now.addingTimeInterval(60) && now.timeIntervalSince(fetchedAt) < ttl
    }
}

/// Không theo redirect sang máy khác, không hạ https->http, tối đa 3 lần. Ghi máy bị từ chối để báo lỗi.
final class RedirectGuard: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private let origin: URL
    private var hops = 0
    private var refused: String?

    init(origin: URL) { self.origin = origin }

    var refusedHost: String? {
        lock.lock(); defer { lock.unlock() }
        return refused
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        lock.lock()
        hops += 1
        let target = request.url
        let sameHost = target?.host?.lowercased() == origin.host?.lowercased()
            && Self.port(target) == Self.port(origin)
        let downgrade = origin.scheme?.lowercased() == "https" && target?.scheme?.lowercased() != "https"
        let allowed = target != nil && hops <= 3 && sameHost && !downgrade
        if !allowed { refused = target?.host ?? IOSCoreLocalization.text("ios.common.unknown") }
        lock.unlock()
        completionHandler(allowed ? request : nil)
    }

    private static func port(_ u: URL?) -> Int? {
        guard let u else { return nil }
        if let p = u.port { return p }
        return u.scheme?.lowercased() == "https" ? 443 : 80
    }
}
