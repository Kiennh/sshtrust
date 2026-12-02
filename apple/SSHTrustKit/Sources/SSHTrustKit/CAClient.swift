import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Thông tin thiết bị gửi khi enroll.
public struct DeviceInfo: Sendable {
    public var name: String
    /// "macos" hoặc "ios" (xem registry.Platform).
    public var platform: String
    public var osVersion: String
    public var serial: String?
    public init(name: String, platform: String, osVersion: String, serial: String? = nil) {
        self.name = name; self.platform = platform; self.osVersion = osVersion; self.serial = serial
    }
}

/// Kết quả `sign`: phản hồi của CA và chứng chỉ đã phân tích.
public struct SignedCertificate: Sendable {
    public let response: SignResponse
    public let certificate: SSHCertificate
}

/// Danh sách server kèm cờ báo CA không nhận thiết bị (đã xóa hoặc không thuộc tài khoản này):
/// khi đó danh sách chỉ có quyền cấp cho người dùng/nhóm, thiếu quyền cấp riêng cho thiết bị.
public struct ServerListing: Sendable, Equatable {
    public var servers: [MyServer]
    public var deviceUnrecognized: Bool
    public init(servers: [MyServer], deviceUnrecognized: Bool = false) {
        self.servers = servers; self.deviceUnrecognized = deviceUnrecognized
    }
    /// Warning shown when the CA does not recognize the requested device.
    public static func unrecognizedWarning(deviceID: String) -> String {
        SSHTrustLocalization.text("server.unrecognized_warning", SSHTrustLocalization.value(deviceID))
    }
}

/// Client của sshtrust-ca. Token được truyền vào từng lời gọi (lấy từ `OIDCClient.validAccessToken`).
public struct CAClient: Sendable {
    public let baseURL: URL
    private let session: URLSession
    private let now: @Sendable () -> Date

    public init(baseURL: URL, session: URLSession = CAClient.defaultSession(), now: @escaping @Sendable () -> Date = { Date() }) {
        self.baseURL = baseURL
        self.session = session
        self.now = now
    }

    public static func defaultSession() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 30
        return URLSession(configuration: cfg)
    }

    // MARK: Endpoint

    /// POST /v1/devices. Ký EnrollMessage bằng khóa thiết bị.
    public func enroll(token: String, keyStore: any KeyStore, info: DeviceInfo) async throws -> DeviceResponse {
        let dev = try keyStore.deviceKey()
        let ts = Int64(now().timeIntervalSince1970)
        let proof = try await dev.proof(for: PoP.enrollMessage(timestamp: ts, devicePublicKey: dev.publicKey))
        let att = try await keyStore.attestation(for: dev)
        let req = EnrollRequest(
            name: info.name, platform: info.platform, osVersion: info.osVersion, serial: info.serial,
            devicePublicKey: dev.publicKey.authorizedKey, keyProtection: keyStore.protection.rawValue,
            attestation: att?.base64EncodedString(), timestamp: ts, proof: proof)
        return try await send("POST", "/v1/devices", token: token, body: req)
    }

    /// GET /v1/devices.
    public func devices(token: String) async throws -> [DeviceResponse] {
        try await sendList("GET", "/v1/devices", token: token)
    }

    /// POST /v1/devices/{id}/revoke.
    public func revokeDevice(token: String, id: String) async throws {
        _ = try await raw("POST", "/v1/devices/" + Self.escape(id) + "/revoke", token: token, body: nil, accept: "application/json")
    }

    /// POST /v1/ssh/sign. Ký SignMessage bằng khóa thiết bị cho khóa người dùng.
    public func sign(token: String, keyStore: any KeyStore, deviceID: String, principals: [String] = []) async throws -> SignedCertificate {
        try await sign(token: token, keyStore: keyStore, deviceID: deviceID, userKey: try keyStore.userKey(), principals: principals)
    }

    /// POST /v1/ssh/sign cho một khóa người dùng do bên gọi cung cấp (ví dụ khóa tạm, chỉ trong bộ nhớ).
    /// Khóa thiết bị của `keyStore` ký SignMessage gắn với đúng khóa công khai đó.
    public func sign(token: String, keyStore: any KeyStore, deviceID: String, userKey user: any SigningKey,
                     principals: [String] = []) async throws -> SignedCertificate {
        let dev = try keyStore.deviceKey()
        let ts = Int64(now().timeIntervalSince1970)
        let proof = try await dev.proof(for: PoP.signMessage(timestamp: ts, deviceID: deviceID, sshPublicKey: user.publicKey))
        let req = SignRequest(deviceID: deviceID, sshPublicKey: user.publicKey.authorizedKey,
                              principals: principals.isEmpty ? nil : principals, timestamp: ts, proof: proof)
        let resp: SignResponse = try await send("POST", "/v1/ssh/sign", token: token, body: req)
        do {
            let cert = try SSHCertificate(authorizedKey: resp.certificate)
            return SignedCertificate(response: resp, certificate: cert)
        } catch {
            throw CAError.invalidResponse(SSHTrustLocalization.text("ca.invalid.certificate"))
        }
    }

    /// GET /v1/servers (q lọc phía server). `deviceId` không rỗng thì CA gộp cả server cấp riêng cho thiết bị đó
    /// (`via: "device"`); thiết bị không thuộc người gọi/không tồn tại/sai định dạng đều là 404.
    public func servers(token: String, query: String = "", deviceId: String? = nil) async throws -> [MyServer] {
        var items: [URLQueryItem] = []
        if !query.isEmpty { items.append(.init(name: "q", value: query)) }
        if let d = deviceId, !d.isEmpty { items.append(.init(name: "device_id", value: d)) }
        return try await sendList("GET", "/v1/servers", query: items, token: token)
    }

    /// Như `servers` nhưng chịu được 404 do `deviceId`: thử lại không có device_id và đặt
    /// `deviceUnrecognized` để app cảnh báo (cùng cách `fetchServers` của CLI Go). Lỗi khác ném nguyên.
    public func serverListing(token: String, query: String = "", deviceId: String?) async throws -> ServerListing {
        do {
            return ServerListing(servers: try await servers(token: token, query: query, deviceId: deviceId))
        } catch let e as CAError {
            guard let d = deviceId, !d.isEmpty, e.code == "not_found" else { throw e }
            return ServerListing(servers: try await servers(token: token, query: query), deviceUnrecognized: true)
        }
    }

    /// GET /v1/audit/me.
    public func auditMe(token: String, query: AuditQuery = AuditQuery()) async throws -> AuditPage {
        try await send("GET", "/v1/audit/me", query: query.queryItems(), token: token)
    }

    /// GET /v1/ca/user.pub (không cần token): khóa công khai của User CA.
    public func userCAPublicKey() async throws -> String {
        let (data, _) = try await raw("GET", "/v1/ca/user.pub", token: nil, body: nil, accept: "text/plain")
        guard let s = String(data: data, encoding: .utf8), !s.isEmpty else {
            throw CAError.invalidResponse(SSHTrustLocalization.text("ca.invalid.user_pub_empty"))
        }
        return s
    }

    // MARK: Hạ tầng

    static func escape(_ s: String) -> String {
        s.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed.subtracting(CharacterSet(charactersIn: "/"))) ?? s
    }

    /// Go mã hóa slice nil thành `null`: coi như danh sách rỗng.
    private func sendList<T: Decodable>(_ method: String, _ path: String, query: [URLQueryItem] = [], token: String?) async throws -> [T] {
        let r: [T]? = try await send(method, path, query: query, token: token)
        return r ?? []
    }

    private func send<T: Decodable>(_ method: String, _ path: String, query: [URLQueryItem] = [], token: String?,
                                    body: (any Encodable)? = nil) async throws -> T {
        let (data, _) = try await raw(method, path, query: query, token: token, body: body, accept: "application/json")
        do {
            return try APIDate.makeDecoder().decode(T.self, from: data)
        } catch {
            throw CAError.invalidResponse(SSHTrustLocalization.text("ca.invalid.json"))
        }
    }

    private func raw(_ method: String, _ path: String, query: [URLQueryItem] = [], token: String?,
                     body: (any Encodable)?, accept: String) async throws -> (Data, HTTPURLResponse) {
        guard var comps = URLComponents(url: baseURL, resolvingAgainstBaseURL: false) else {
            throw CAError.invalidResponse(SSHTrustLocalization.text("ca.invalid.url"))
        }
        let basePath = comps.percentEncodedPath.hasSuffix("/") ? String(comps.percentEncodedPath.dropLast()) : comps.percentEncodedPath
        comps.percentEncodedPath = basePath + path
        if !query.isEmpty { comps.queryItems = query }
        guard let url = comps.url else { throw CAError.invalidResponse(SSHTrustLocalization.text("ca.invalid.url")) }

        var req = URLRequest(url: url)
        req.httpMethod = method
        req.setValue(accept, forHTTPHeaderField: "Accept")
        if let token { req.setValue("Bearer " + token, forHTTPHeaderField: "Authorization") }
        if let body {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try APIDate.makeEncoder().encode(AnyEncodable(body))
        }
        let data: Data, http: HTTPURLResponse
        do {
            (data, http) = try await HTTPGuard.data(for: req, session: session)
        } catch let e as HTTPGuardError {
            throw CAError.invalidResponse(e.message)
        } catch {
            throw CAError.network((error as? URLError)?.localizedDescription ?? error.localizedDescription)
        }
        guard (200..<300).contains(http.statusCode) else {
            let apiError = try? JSONDecoder().decode(ErrorResponse.self, from: data.prefix(64 << 10))
            throw CAError.httpCode(method: method, path: path, status: http.statusCode,
                                   message: apiError?.error ?? "", code: apiError?.code,
                                   params: apiError?.params ?? [:])
        }
        return (data, http)
    }
}

private struct AnyEncodable: Encodable {
    let value: any Encodable
    init(_ v: any Encodable) { value = v }
    func encode(to e: Encoder) throws { try value.encode(to: e) }
}
