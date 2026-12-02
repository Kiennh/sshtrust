import XCTest
import SSHTrustTerminal
import SSHTrustKit
@testable import SSHTrustiOSCore

/// URLProtocol giả cho discovery: trả lời theo `handler`, ghi lại mọi request (không có mạng thật).
final class DiscoveryStub: URLProtocol, @unchecked Sendable {
    struct Reply {
        var status = 200
        var body = Data()
        var location: String?
        var error: URLError.Code?
    }

    private static let lock = NSLock()
    nonisolated(unsafe) private static var _handler: (@Sendable (URLRequest) -> Reply)?
    nonisolated(unsafe) private static var _requests: [URLRequest] = []

    static var requests: [URLRequest] { lock.lock(); defer { lock.unlock() }; return _requests }
    static func setHandler(_ h: (@Sendable (URLRequest) -> Reply)?) {
        lock.lock(); _handler = h; _requests = []; lock.unlock()
    }

    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [DiscoveryStub.self]
        return URLSession(configuration: cfg)
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        Self.lock.lock()
        Self._requests.append(request)
        let h = Self._handler
        Self.lock.unlock()
        let r = h?(request) ?? Reply(status: 500)
        if let code = r.error {
            client?.urlProtocol(self, didFailWithError: URLError(code))
            return
        }
        if let loc = r.location, (300..<400).contains(r.status), let to = URL(string: loc) {
            let resp = HTTPURLResponse(url: request.url!, statusCode: r.status, httpVersion: "HTTP/1.1", headerFields: ["Location": loc])!
            client?.urlProtocol(self, wasRedirectedTo: URLRequest(url: to), redirectResponse: resp)
            // Redirect bị delegate từ chối: URLSession trả chính response 3xx này cho người gọi.
            client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
            client?.urlProtocolDidFinishLoading(self)
            return
        }
        let resp = HTTPURLResponse(url: request.url!, statusCode: r.status, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: r.body)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

/// Đồng hồ giả, chỉnh được để test TTL và stale.
final class DiscoveryClock: @unchecked Sendable {
    private let lock = NSLock()
    private var t: Date
    init(_ d: Date) { t = d }
    var now: @Sendable () -> Date { { [self] in lock.lock(); defer { lock.unlock() }; return t } }
    func advance(_ seconds: TimeInterval) { lock.lock(); t = t.addingTimeInterval(seconds); lock.unlock() }
}

private func freshDefaults() -> UserDefaults { UserDefaults(suiteName: "disc-" + UUID().uuidString)! }

private let goodJSON = #"{"issuer":"https://sso.example.com/realms/evg","client_id":"sshtrust-ios","host_pattern":"*.prod.evg.internal,localhost"}"#
private func reply(_ json: String, status: Int = 200) -> DiscoveryStub.Reply {
    DiscoveryStub.Reply(status: status, body: Data(json.utf8))
}

final class DiscoveryTests: XCTestCase {
    override class func setUp() {
        super.setUp()
        IOSCoreLocalization.pinnedLanguage = "vi"
        TerminalLocalization.pinnedLanguage = "vi"
    }

    let caURL = "https://ca.example.com"
    let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    private func discoverer(_ d: UserDefaults, _ clock: DiscoveryClock, policy: TransportPolicy = .release) -> ClientDiscoverer {
        ClientDiscoverer(defaults: d, session: DiscoveryStub.session(), policy: policy, now: clock.now)
    }

    // MARK: Thành công và hợp đồng request

    func testFetchesValidPayloadFromClientConfigEndpoint() async throws {
        DiscoveryStub.setHandler { _ in reply(goodJSON) }
        let r = try await discoverer(freshDefaults(), DiscoveryClock(t0)).resolve(caURL: caURL, force: false)
        XCTAssertEqual(r.config, ClientDiscovery(issuer: "https://sso.example.com/realms/evg", clientID: "sshtrust-ios",
                                                 hostPattern: "*.prod.evg.internal,localhost"))
        XCTAssertFalse(r.fromCache); XCTAssertNil(r.notice)
        let req = try XCTUnwrap(DiscoveryStub.requests.first)
        XCTAssertEqual(req.url?.absoluteString, "https://ca.example.com/v1/client-config?platform=ios")
        XCTAssertEqual(req.httpMethod, "GET")
        XCTAssertNil(req.value(forHTTPHeaderField: "Authorization"), "discovery không gửi token")
    }

    func testHostPatternAbsentMeansEmpty() async throws {
        DiscoveryStub.setHandler { _ in reply(#"{"issuer":"https://sso.example.com/realms/evg","client_id":"c"}"#) }
        let r = try await discoverer(freshDefaults(), DiscoveryClock(t0)).resolve(caURL: caURL, force: false)
        XCTAssertEqual(r.config.hostPattern, "", "CA tắt host_allow: không có mẫu, app sẽ từ chối kết nối")
    }

    func testCAPathPrefixKept() async throws {
        DiscoveryStub.setHandler { _ in reply(goodJSON) }
        _ = try await discoverer(freshDefaults(), DiscoveryClock(t0)).resolve(caURL: "https://ca.example.com/prefix/", force: false)
        XCTAssertEqual(DiscoveryStub.requests.first?.url?.absoluteString, "https://ca.example.com/prefix/v1/client-config?platform=ios")
    }

    // MARK: Cache: TTL, stale, 404, force

    func testFreshCacheAvoidsNetworkForceBypassesIt() async throws {
        DiscoveryStub.setHandler { _ in reply(goodJSON) }
        let clock = DiscoveryClock(t0); let d = freshDefaults(); let disc = discoverer(d, clock)
        _ = try await disc.resolve(caURL: caURL, force: false)
        clock.advance(3600)
        let cached = try await disc.resolve(caURL: caURL, force: false)
        XCTAssertTrue(cached.fromCache)
        XCTAssertEqual(DiscoveryStub.requests.count, 1, "cache còn hạn 12 giờ thì không hỏi CA")
        _ = try await disc.resolve(caURL: caURL, force: true)
        XCTAssertEqual(DiscoveryStub.requests.count, 2, "đăng nhập (force) luôn lấy mới")
    }

    func testStaleCacheStandsInOnlyWhenCAFailsTransiently() async throws {
        DiscoveryStub.setHandler { _ in reply(goodJSON) }
        let clock = DiscoveryClock(t0); let d = freshDefaults(); let disc = discoverer(d, clock)
        _ = try await disc.resolve(caURL: caURL, force: false)
        clock.advance(13 * 3600)   // quá TTL
        DiscoveryStub.setHandler { _ in reply("", status: 503) }
        let r = try await disc.resolve(caURL: caURL, force: false)
        XCTAssertTrue(r.fromCache)
        XCTAssertTrue(r.notice?.contains("dùng bản đã lưu") ?? false)
        XCTAssertEqual(r.config.issuer, "https://sso.example.com/realms/evg")
    }

    func testCacheOlderThanSevenDaysIsNotUsed() async throws {
        DiscoveryStub.setHandler { _ in reply(goodJSON) }
        let clock = DiscoveryClock(t0); let d = freshDefaults(); let disc = discoverer(d, clock)
        _ = try await disc.resolve(caURL: caURL, force: false)
        clock.advance(8 * 86_400)
        DiscoveryStub.setHandler { _ in DiscoveryStub.Reply(status: 500) }
        do {
            _ = try await disc.resolve(caURL: caURL, force: false)
            XCTFail("cache quá 7 ngày không được dùng")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("quá cũ"), error.localizedDescription)
        }
    }

    func testNotFoundNeverUsesCache() async throws {
        DiscoveryStub.setHandler { _ in reply(goodJSON) }
        let clock = DiscoveryClock(t0); let disc = discoverer(freshDefaults(), clock)
        _ = try await disc.resolve(caURL: caURL, force: false)
        clock.advance(13 * 3600)
        DiscoveryStub.setHandler { _ in reply("", status: 404) }
        do {
            _ = try await disc.resolve(caURL: caURL, force: false)
            XCTFail("CA cũ (404) không được dùng cache")
        } catch {
            XCTAssertEqual(error as? ClientDiscoveryError, .unsupported)
            XCTAssertTrue(error.localizedDescription.contains("API ≥ 0.12.0"))
        }
    }

    func testForceLoginDoesNotUseCacheWhenCAAnswersWithError() async throws {
        DiscoveryStub.setHandler { _ in reply(goodJSON) }
        let clock = DiscoveryClock(t0); let disc = discoverer(freshDefaults(), clock)
        _ = try await disc.resolve(caURL: caURL, force: false)
        clock.advance(60)
        DiscoveryStub.setHandler { _ in reply("", status: 500) }
        do {
            _ = try await disc.resolve(caURL: caURL, force: true)
            XCTFail("đăng nhập không dùng cache khi CA trả lỗi")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("không dùng bản đã lưu"), error.localizedDescription)
        }
    }

    func testForceLoginUsesCacheOnlyWhenCAUnreachable() async throws {
        DiscoveryStub.setHandler { _ in reply(goodJSON) }
        let clock = DiscoveryClock(t0); let disc = discoverer(freshDefaults(), clock)
        _ = try await disc.resolve(caURL: caURL, force: false)
        clock.advance(60)
        DiscoveryStub.setHandler { _ in DiscoveryStub.Reply(error: .notConnectedToInternet) }
        let r = try await disc.resolve(caURL: caURL, force: true)
        XCTAssertTrue(r.fromCache)
    }

    /// M2 (R2-02): CA đang giới hạn tần suất (429) hoặc quá tải (503) là lỗi TẠM THỜI: đăng nhập dùng cache CÒN TRONG TTL (12 giờ).
    func testForceLoginUsesCacheWhenCAIsRateLimitedOrUnavailable() async throws {
        for status in [429, 503] {
            let clock = DiscoveryClock(t0); let disc = discoverer(freshDefaults(), clock)
            DiscoveryStub.setHandler { _ in reply(goodJSON) }
            _ = try await disc.resolve(caURL: caURL, force: false)
            clock.advance(60)
            DiscoveryStub.setHandler { _ in reply("", status: status) }
            let r = try await disc.resolve(caURL: caURL, force: true)
            XCTAssertTrue(r.fromCache, "HTTP \(status) với force, trong TTL: phải dùng cache")
            XCTAssertEqual(r.config.issuer, "https://sso.example.com/realms/evg")
            XCTAssertTrue(r.notice?.contains("dùng bản đã lưu") ?? false, "HTTP \(status)")
            XCTAssertTrue(r.notice?.contains("tối đa 12 giờ") ?? false, "đăng nhập: thông báo phải nêu TTL 12 giờ")
        }
    }

    /// Ranh giới M2 (R2-02): 429/503 chỉ được coi là tạm thời khi còn trong TTL; 500/502/504 và 404 thì không dùng cache dù trong TTL.
    func testForceLoginStillRefusesCacheForOtherServerErrorsAnd404() async throws {
        for status in [500, 502, 504, 404] {
            let clock = DiscoveryClock(t0); let disc = discoverer(freshDefaults(), clock)
            DiscoveryStub.setHandler { _ in reply(goodJSON) }
            _ = try await disc.resolve(caURL: caURL, force: false)
            clock.advance(60)
            DiscoveryStub.setHandler { _ in reply("", status: status) }
            do {
                _ = try await disc.resolve(caURL: caURL, force: true)
                XCTFail("HTTP \(status) với force: không được dùng cache")
            } catch {}
        }
    }

    /// R2-02: quá 12 giờ, đăng nhập, CA trả 429/503 → báo lỗi rõ ràng, KHÔNG dùng bản cũ (issuer cũ có thể đã bị chiếm).
    func testForceLoginRefusesCacheOlderThanTTLWhenCAIsRateLimitedOrUnavailable() async throws {
        for status in [429, 503] {
            let clock = DiscoveryClock(t0); let disc = discoverer(freshDefaults(), clock)
            DiscoveryStub.setHandler { _ in reply(goodJSON) }
            _ = try await disc.resolve(caURL: caURL, force: false)
            clock.advance(12 * 3600 + 60)
            DiscoveryStub.setHandler { _ in reply("", status: status) }
            do {
                let r = try await disc.resolve(caURL: caURL, force: true)
                XCTFail("HTTP \(status), cache quá 12 giờ, đăng nhập: không được dùng cache (\(r))")
            } catch {
                XCTAssertTrue(error.localizedDescription.contains("CA đang giới hạn/quá tải, thử lại sau"),
                              "HTTP \(status): \(error.localizedDescription)")
            }
        }
    }

    /// R2-02: ranh giới TTL khi đăng nhập. Cách 12 giờ trừ 1 giây vẫn dùng được; đúng 12 giờ thì không.
    func testForceLoginTTLBoundary() async throws {
        let clock = DiscoveryClock(t0); let d = freshDefaults(); let disc = discoverer(d, clock)
        DiscoveryStub.setHandler { _ in reply(goodJSON) }
        _ = try await disc.resolve(caURL: caURL, force: false)

        clock.advance(12 * 3600 - 2)   // còn 1 giây trong TTL
        DiscoveryStub.setHandler { _ in reply("", status: 429) }
        let inside = try await disc.resolve(caURL: caURL, force: true)
        XCTAssertTrue(inside.fromCache, "cách 12 giờ trừ 1 giây: còn trong TTL, phải dùng cache")

        clock.advance(2)   // đúng 12 giờ: hết TTL
        do {
            _ = try await disc.resolve(caURL: caURL, force: true)
            XCTFail("đúng 12 giờ là hết TTL: đăng nhập không được dùng cache khi CA 429")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("CA đang giới hạn/quá tải, thử lại sau"), error.localizedDescription)
        }
    }

    /// R2-02: đăng nhập, quá 12 giờ, không kết nối được CA → không dùng cache (cùng luật TTL với 429/503).
    func testForceLoginRefusesCacheOlderThanTTLWhenUnreachable() async throws {
        let clock = DiscoveryClock(t0); let disc = discoverer(freshDefaults(), clock)
        DiscoveryStub.setHandler { _ in reply(goodJSON) }
        _ = try await disc.resolve(caURL: caURL, force: false)
        clock.advance(13 * 3600)
        DiscoveryStub.setHandler { _ in DiscoveryStub.Reply(error: .notConnectedToInternet) }
        do {
            _ = try await disc.resolve(caURL: caURL, force: true)
            XCTFail("đăng nhập không dùng cache quá 12 giờ")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("12 giờ"), error.localizedDescription)
        }
    }

    /// R2-02 không đổi làm mới nền: không đăng nhập, CA 429 vẫn dùng cache tới 7 ngày (TTL 12 giờ chỉ áp cho đăng nhập).
    func testBackgroundRefreshStillUsesCacheUpToSevenDaysWhenRateLimited() async throws {
        let clock = DiscoveryClock(t0); let disc = discoverer(freshDefaults(), clock)
        DiscoveryStub.setHandler { _ in reply(goodJSON) }
        _ = try await disc.resolve(caURL: caURL, force: false)
        clock.advance(3 * 86_400)
        DiscoveryStub.setHandler { _ in reply("", status: 429) }
        let r = try await disc.resolve(caURL: caURL, force: false)
        XCTAssertTrue(r.fromCache)
        XCTAssertTrue(r.notice?.contains("tối đa 7 ngày") ?? false, r.notice ?? "")
    }

    /// 429 không có cache (lần đầu) thì báo lỗi, không bịa cấu hình.
    func testRateLimitedWithoutCacheFails() async {
        DiscoveryStub.setHandler { _ in reply("", status: 429) }
        do { _ = try await discoverer(freshDefaults(), DiscoveryClock(t0)).resolve(caURL: caURL, force: true); XCTFail() }
        catch { XCTAssertEqual(error as? ClientDiscoveryError, .httpStatus(429)) }
    }

    func testCacheIsBoundToCAURL() async throws {
        DiscoveryStub.setHandler { _ in reply(goodJSON) }
        let clock = DiscoveryClock(t0); let d = freshDefaults(); let disc = discoverer(d, clock)
        _ = try await disc.resolve(caURL: caURL, force: false)
        clock.advance(13 * 3600)
        DiscoveryStub.setHandler { _ in reply("", status: 503) }
        do {
            _ = try await ClientDiscoverer(defaults: d, session: DiscoveryStub.session(), policy: .release, now: clock.now)
                .resolve(caURL: "https://ca2.example.com", force: false)
            XCTFail("cache của CA khác không được dùng")
        } catch {}
    }

    func testIssuerChangeIsNoticedOnRefresh() async throws {
        DiscoveryStub.setHandler { _ in reply(goodJSON) }
        let clock = DiscoveryClock(t0); let disc = discoverer(freshDefaults(), clock)
        _ = try await disc.resolve(caURL: caURL, force: false)
        clock.advance(13 * 3600)
        DiscoveryStub.setHandler { _ in reply(#"{"issuer":"https://sso.other.example/realms/x","client_id":"c"}"#) }
        let r = try await disc.resolve(caURL: caURL, force: false)
        XCTAssertEqual(r.config.issuer, "https://sso.other.example/realms/x")
        XCTAssertTrue(r.notice?.contains("đổi issuer") ?? false)
    }

    /// Cache bị sửa tay (hoặc hỏng) thì coi như không có: validate lại khi đọc.
    func testTamperedCacheIsIgnored() async throws {
        let d = freshDefaults()
        let bad = ClientDiscoverer.DiscoveryCacheEntry(caURL: caURL, fetchedAt: t0,
                                                       config: ClientDiscovery(issuer: "http://evil.example/realms/x", clientID: "c"))
        d.set(try JSONEncoder().encode(bad), forKey: ClientDiscoverer.defaultsKey)
        DiscoveryStub.setHandler { _ in reply(goodJSON) }
        let r = try await discoverer(d, DiscoveryClock(t0)).resolve(caURL: caURL, force: false)
        XCTAssertFalse(r.fromCache)
        XCTAssertEqual(DiscoveryStub.requests.count, 1, "cache hỏng: phải hỏi CA")
        XCTAssertEqual(r.config.issuer, "https://sso.example.com/realms/evg")
    }

    func testRejectedPayloadIsNotCached() async {
        let d = freshDefaults()
        DiscoveryStub.setHandler { _ in reply(#"{"issuer":"https://sso.example.com/realms/x","client_id":"bad id"}"#) }
        do { _ = try await discoverer(d, DiscoveryClock(t0)).resolve(caURL: caURL, force: false); XCTFail() }
        catch { XCTAssertEqual(error as? ClientDiscoveryError, .badPayload("client_id không hợp lệ (chỉ chữ/số ASCII, '.', '_', '-'; tối đa 128 ký tự)")) }
        XCTAssertNil(d.data(forKey: ClientDiscoverer.defaultsKey))
    }

    // MARK: Payload xấu

    func testRejectsMalformedPayloads() async {
        let longID = String(repeating: "a", count: 129)
        let longPattern = String(repeating: "a.", count: 600)
        let bad: [String] = [
            #"{"issuer":"http://sso.example.com/realms/x","client_id":"c"}"#,            // http không loopback
            #"{"issuer":"https://u:p@sso.example.com/realms/x","client_id":"c"}"#,      // userinfo
            #"{"issuer":"https://sso.example.com/realms/x?x=1","client_id":"c"}"#,      // query
            #"{"issuer":"https://sso.example.com/realms/x#f","client_id":"c"}"#,        // fragment
            #"{"issuer":"https://sso.example.com/realms x","client_id":"c"}"#,          // khoảng trắng
            #"{"issuer":"ftp://sso.example.com/realms/x","client_id":"c"}"#,           // sai scheme
            #"{"issuer":"https://sso.example.com/realms/x","client_id":"bad id"}"#,    // client_id có khoảng trắng
            #"{"issuer":"https://sso.example.com/realms/x","client_id":".leading"}"#,  // client_id bắt đầu bằng '.'
            #"{"issuer":"https://sso.example.com/realms/x","client_id":"\#(longID)"}"#,
            #"{"issuer":"https://sso.example.com/realms/x","client_id":"c","host_pattern":"*.a\nb"}"#,  // xuống dòng (ký tự điều khiển); "*" thì qua discovery, xem testHostPatternDiscoveryIsSyntaxOnlySoBroadPatternsPass
            #"{"issuer":"https://sso.example.com/realms/x","client_id":"c","host_pattern":"*.a b"}"#,  // khoảng trắng
            #"{"issuer":"https://sso.example.com/realms/x","client_id":"c","host_pattern":"*.ví.dụ"}"#, // không ASCII
            #"{"issuer":"https://sso.example.com/realms/x","client_id":"c","host_pattern":"\#(longPattern)"}"#,
            #"{"client_id":"c"}"#,                                                                  // thiếu issuer
            "không phải json",
        ]
        for (i, body) in bad.enumerated() {
            let d = freshDefaults()
            DiscoveryStub.setHandler { _ in reply(body) }
            do {
                _ = try await discoverer(d, DiscoveryClock(t0)).resolve(caURL: caURL, force: false)
                XCTFail("case \(i) phải bị từ chối")
            } catch {
                guard case .badPayload? = error as? ClientDiscoveryError else { return XCTFail("case \(i): \(error)") }
            }
            XCTAssertNil(d.data(forKey: ClientDiscoverer.defaultsKey), "case \(i) không được ghi cache")
        }
    }

    func testDebugPolicyAllowsOnlyDevHTTPIssuer() throws {
        let dev = ClientDiscovery(issuer: "http://keycloak:8080/realms/evg-dev", clientID: "c")
        XCTAssertNoThrow(try dev.validated(policy: .debug))
        XCTAssertThrowsError(try dev.validated(policy: .release))
        let loop = ClientDiscovery(issuer: "http://127.0.0.1:8080/realms/x", clientID: "c")
        XCTAssertNoThrow(try loop.validated(policy: .debug))
        let other = ClientDiscovery(issuer: "http://sso.other.example/realms/x", clientID: "c")
        XCTAssertThrowsError(try other.validated(policy: .debug), "http tới host không phải dev không được chấp nhận")
    }

    /// Discovery chỉ kiểm CÚ PHÁP (parity Go `ValidateHostPattern`). Mẫu quá rộng đi qua đây, bị từ chối khi kết nối.
    func testHostPatternValidationAcceptsCorporateExamples() throws {
        for ok in ["*.prod.evg.internal,localhost", "web1", "10.0.*", "*.a.example,!bad.a.example"] {
            XCTAssertNoThrow(try ClientDiscovery(issuer: "https://sso.example.com/r", clientID: "c", hostPattern: ok).validated(policy: .release), ok)
        }
    }

    func testHostPatternDiscoveryIsSyntaxOnlySoBroadPatternsPass() throws {
        for broad in ["*", "*.*", "?", "!a", ",a", "*,*"] {
            XCTAssertNoThrow(try ClientDiscovery(issuer: "https://sso.example.com/r", clientID: "c", hostPattern: broad).validated(policy: .release), broad)
        }
    }

    /// Chuỗi gộp dài (nhiều host_allow) là hợp lệ: giới hạn 253 chỉ của MỘT hostname, không của cả chuỗi.
    /// Mục `h\(100+i).corp.example` dài 17 byte; k mục nối bằng ',' có 18k-1 byte (k=17: 305; k=56: 1007; k=57: 1025).
    func testLongMultiItemHostPatternAcceptedUpTo1024AtDiscovery() throws {
        func hosts(_ k: Int) -> String { (0..<k).map { "h\(100 + $0).corp.example" }.joined(separator: ",") }
        for (k, bytes) in [(17, 305), (56, 1007)] {
            let p = hosts(k)
            XCTAssertEqual(p.utf8.count, bytes)
            XCTAssertNoThrow(try ClientDiscovery(issuer: "https://sso.example.com/r", clientID: "c", hostPattern: p).validated(policy: .release), "\(bytes) byte")
        }
        let tooLong = hosts(57)
        XCTAssertEqual(tooLong.utf8.count, 1025)
        XCTAssertThrowsError(try ClientDiscovery(issuer: "https://sso.example.com/r", clientID: "c", hostPattern: tooLong).validated(policy: .release))
    }

    func testHostPatternDiscoveryRejectsForeignCharacters() {
        let bads = ["a b", "a\tb", "a\nb", "a\rb", "a\u{7f}", "héllo.example", "a\u{0}b", "a\u{200B}b"]
        for bad in bads {
            XCTAssertThrowsError(try ClientDiscovery(issuer: "https://sso.example.com/r", clientID: "c", hostPattern: bad).validated(policy: .release), bad.debugDescription)
        }
    }

    func testClientIDPattern() {
        for ok in ["a", "sshtrust-ios", "ios.prod_1", "A" + String(repeating: "b", count: 127)] {
            XCTAssertTrue(ClientDiscovery.isClientID(ok), ok)
        }
        for bad in ["", "-x", ".x", "a b", "a/b", "é", "a" + String(repeating: "b", count: 128)] {
            XCTAssertFalse(ClientDiscovery.isClientID(bad), bad)
        }
    }

    func testOversizedPayloadRejected() async {
        let pad = String(repeating: "x", count: 70_000)
        DiscoveryStub.setHandler { _ in reply(#"{"issuer":"https://sso.example.com/r","client_id":"c","pad":"\#(pad)"}"#) }
        do { _ = try await discoverer(freshDefaults(), DiscoveryClock(t0)).resolve(caURL: caURL, force: false); XCTFail() }
        catch { XCTAssertEqual(error as? ClientDiscoveryError, .tooLarge) }
    }

    // MARK: Chuyển hướng, transport

    func testRedirectToOtherHostIsRefused() async {
        DiscoveryStub.setHandler { req in
            req.url?.host == "ca.example.com"
                ? DiscoveryStub.Reply(status: 302, location: "https://evil.example/v1/client-config")
                : reply(goodJSON)
        }
        do { _ = try await discoverer(freshDefaults(), DiscoveryClock(t0)).resolve(caURL: caURL, force: false); XCTFail() }
        catch { XCTAssertEqual(error as? ClientDiscoveryError, .redirectRefused("evil.example")) }
        XCTAssertTrue(DiscoveryStub.requests.allSatisfy { $0.url?.host == "ca.example.com" }, "không được gửi tới máy lạ")
    }

    func testHTTPSDowngradeRedirectIsRefused() async {
        DiscoveryStub.setHandler { req in
            req.url?.scheme == "https"
                ? DiscoveryStub.Reply(status: 302, location: "http://ca.example.com/v1/client-config")
                : reply(goodJSON)
        }
        do { _ = try await discoverer(freshDefaults(), DiscoveryClock(t0), policy: .debug).resolve(caURL: caURL, force: false); XCTFail() }
        catch { XCTAssertEqual(error as? ClientDiscoveryError, .redirectRefused("ca.example.com")) }
    }

    func testSameHostRedirectIsFollowed() async throws {
        DiscoveryStub.setHandler { req in
            req.url?.path == "/v1/client-config"
                ? DiscoveryStub.Reply(status: 302, location: "https://ca.example.com/v2/client-config?platform=ios")
                : reply(goodJSON)
        }
        let r = try await discoverer(freshDefaults(), DiscoveryClock(t0)).resolve(caURL: caURL, force: false)
        XCTAssertEqual(r.config.clientID, "sshtrust-ios")
    }

    func testInsecureCAURLIsNeverFetched() async {
        DiscoveryStub.setHandler { _ in reply(goodJSON) }
        let clock = DiscoveryClock(t0)
        do { _ = try await discoverer(freshDefaults(), clock, policy: .release).resolve(caURL: "http://localhost:8443", force: false); XCTFail() }
        catch {}
        do { _ = try await discoverer(freshDefaults(), clock, policy: .debug).resolve(caURL: "http://ca.example.com", force: false); XCTFail() }
        catch {}
        do { _ = try await discoverer(freshDefaults(), clock, policy: .release).resolve(caURL: "https://u:p@ca.example.com", force: false); XCTFail() }
        catch {}
        XCTAssertTrue(DiscoveryStub.requests.isEmpty, "ca_url không an toàn: không gửi request nào")
    }

    func testLoopbackCAAllowedInDebugOnly() async throws {
        DiscoveryStub.setHandler { _ in reply(goodJSON) }
        let r = try await discoverer(freshDefaults(), DiscoveryClock(t0), policy: .debug).resolve(caURL: "http://localhost:8443", force: false)
        XCTAssertEqual(r.config.issuer, "https://sso.example.com/realms/evg")
        XCTAssertEqual(DiscoveryStub.requests.first?.url?.absoluteString, "http://localhost:8443/v1/client-config?platform=ios")
    }

    func testCAUnreachableIsNetworkError() async {
        DiscoveryStub.setHandler { _ in DiscoveryStub.Reply(error: .timedOut) }
        do { _ = try await discoverer(freshDefaults(), DiscoveryClock(t0)).resolve(caURL: caURL, force: false); XCTFail() }
        catch {
            guard case .network? = error as? ClientDiscoveryError else { return XCTFail("\(error)") }
        }
    }

    // MARK: Đăng nhập luôn lấy cấu hình mới; cấu hình lấy từ CA, không từ Cài đặt

    @MainActor
    func testSignInRequestsFreshDiscoveryAndStartDoesNot() async {
        let recorder = ForceRecorder()
        let b = FakeBackend()
        let model = AppModel(profile: DeviceProfile(defaultName: "i", osVersion: "iOS 17"), makeBackend: { _, _ in b },
                             resolveClient: recorder.resolver(), defaults: freshDefaults(), now: { fixtureNow })
        await model.start(runLoop: false)
        XCTAssertEqual(recorder.calls.map(\.force), [false])
        await model.signIn()
        XCTAssertEqual(recorder.calls.map(\.force), [false, true], "đăng nhập phải lấy cấu hình mới từ CA")
    }
}

/// Ghi lại các lần AppModel hỏi cấu hình CA (URL, force).
final class ForceRecorder: @unchecked Sendable {
    struct Call: Equatable { let ca: String; let force: Bool }
    private let lock = NSLock()
    private var _calls: [Call] = []
    var calls: [Call] { lock.lock(); defer { lock.unlock() }; return _calls }
    func resolver() -> ClientResolver {
        { [self] ca, force in
            lock.lock(); _calls.append(Call(ca: ca, force: force)); lock.unlock()
            return DiscoveryResult(config: ClientDiscovery(issuer: "https://sso.example.com/realms/x", clientID: "sshtrust-ios",
                                                           hostPattern: "*.corp.example"),
                                   notice: nil, fromCache: false)
        }
    }
}
