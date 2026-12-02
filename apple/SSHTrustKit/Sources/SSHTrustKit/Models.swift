import Foundation

// Model Codable khớp JSON của internal/api/types.go. Go mã hóa slice nil thành `null`,
// nên các mảng được giải mã dung thứ null/thiếu.

public struct EnrollRequest: Codable, Equatable, Sendable {
    public var name: String
    public var platform: String
    public var osVersion: String
    public var serial: String?
    public var devicePublicKey: String
    public var keyProtection: String
    public var attestation: String?
    public var timestamp: Int64
    public var proof: String

    enum CodingKeys: String, CodingKey {
        case name, platform, serial, attestation, timestamp, proof
        case osVersion = "os_version"
        case devicePublicKey = "device_public_key"
        case keyProtection = "key_protection"
    }

    public init(name: String, platform: String, osVersion: String, serial: String? = nil,
                devicePublicKey: String, keyProtection: String, attestation: String? = nil,
                timestamp: Int64, proof: String) {
        self.name = name; self.platform = platform; self.osVersion = osVersion; self.serial = serial
        self.devicePublicKey = devicePublicKey; self.keyProtection = keyProtection
        self.attestation = attestation; self.timestamp = timestamp; self.proof = proof
    }
}

public struct DeviceResponse: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var name: String
    public var platform: String
    public var keyProtection: String
    public var attested: Bool
    public var status: String
    public var createdAt: Date
    public var lastSeenAt: Date
    public var ownerUsername: String?
    public var ownerSub: String?

    enum CodingKeys: String, CodingKey {
        case id, name, platform, attested, status
        case keyProtection = "key_protection"
        case createdAt = "created_at"
        case lastSeenAt = "last_seen_at"
        case ownerUsername = "owner_username"
        case ownerSub = "owner_sub"
    }
}

public struct SignRequest: Codable, Equatable, Sendable {
    public var deviceID: String
    public var sshPublicKey: String
    public var principals: [String]?
    public var timestamp: Int64
    public var proof: String

    enum CodingKeys: String, CodingKey {
        case principals, timestamp, proof
        case deviceID = "device_id"
        case sshPublicKey = "ssh_public_key"
    }

    public init(deviceID: String, sshPublicKey: String, principals: [String]? = nil, timestamp: Int64, proof: String) {
        self.deviceID = deviceID; self.sshPublicKey = sshPublicKey
        self.principals = principals; self.timestamp = timestamp; self.proof = proof
    }
}

public struct SignResponse: Codable, Equatable, Sendable {
    public var certificate: String
    /// Go mã hóa uint64 thành chuỗi (`json:",string"`).
    public var serial: UInt64
    public var principals: [String]
    public var validUntil: Date
    public var userCA: String
    public var hostCA: String?

    enum CodingKeys: String, CodingKey {
        case certificate, serial, principals
        case validUntil = "valid_until"
        case userCA = "user_ca"
        case hostCA = "host_ca"
    }

    public init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        certificate = try c.decode(String.self, forKey: .certificate)
        serial = try decodeStringUInt64(c, .serial)
        principals = try c.decodeIfPresent([String].self, forKey: .principals) ?? []
        validUntil = try c.decode(Date.self, forKey: .validUntil)
        userCA = try c.decode(String.self, forKey: .userCA)
        hostCA = try c.decodeIfPresent(String.self, forKey: .hostCA)
    }

    public func encode(to e: Encoder) throws {
        var c = e.container(keyedBy: CodingKeys.self)
        try c.encode(certificate, forKey: .certificate)
        try c.encode(String(serial), forKey: .serial)
        try c.encode(principals, forKey: .principals)
        try c.encode(validUntil, forKey: .validUntil)
        try c.encode(userCA, forKey: .userCA)
        try c.encodeIfPresent(hostCA, forKey: .hostCA)
    }
}

func decodeStringUInt64<K: CodingKey>(_ c: KeyedDecodingContainer<K>, _ k: K) throws -> UInt64 {
    let s = try c.decode(String.self, forKey: k)
    guard let v = UInt64(s) else {
        throw DecodingError.dataCorruptedError(forKey: k, in: c, debugDescription: "serial không phải uint64: \(s)")
    }
    return v
}

public struct MyAccount: Codable, Equatable, Sendable {
    public var account: String
    public var principal: String
    /// "user" hoặc "group:<role>".
    public var via: String
    /// Hạn muộn nhất trong các grant khớp; nil = không hết hạn.
    public var expiresAt: Date?
    public var sensitive: Bool
    public var hardwareKeyRequired: Bool

    enum CodingKeys: String, CodingKey {
        case account, principal, via, sensitive
        case expiresAt = "expires_at"
        case hardwareKeyRequired = "hardware_key_required"
    }

    public init(account: String, principal: String, via: String, expiresAt: Date? = nil,
                sensitive: Bool = false, hardwareKeyRequired: Bool = false) {
        self.account = account; self.principal = principal; self.via = via
        self.expiresAt = expiresAt; self.sensitive = sensitive; self.hardwareKeyRequired = hardwareKeyRequired
    }
}

public struct MyServer: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var name: String
    /// Tên định danh của máy: host certificate, known_hosts và host_pattern kiểm theo tên này.
    public var hostname: String
    /// Địa chỉ nơi nối tới (IP hoặc tên miền), "" = nối thẳng `hostname`. Không bao giờ là principal.
    /// Đích kết nối là `connectHost`; xem `ServerLogic.connectHost` và `SSHCommand.args`.
    public var address: String
    public var port: Int
    public var env: String
    public var description: String
    /// Tags assigned to this server. Older CA responses may omit this field.
    public var tags: [String]
    public var accounts: [MyAccount]

    public init(id: String, name: String, hostname: String, address: String = "", port: Int = 22, env: String = "dev",
                description: String = "", tags: [String] = [], accounts: [MyAccount] = []) {
        self.id = id; self.name = name; self.hostname = hostname; self.address = address; self.port = port
        self.env = env; self.description = description; self.tags = tags; self.accounts = accounts
    }

    public init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        name = try c.decode(String.self, forKey: .name)
        hostname = try c.decode(String.self, forKey: .hostname)
        // CA cũ (trước API 0.14.0) không có trường này, và cache cũ cũng vậy: thiếu = "" (nối hostname).
        address = try c.decodeIfPresent(String.self, forKey: .address) ?? ""
        port = try c.decode(Int.self, forKey: .port)
        env = try c.decode(String.self, forKey: .env)
        description = try c.decodeIfPresent(String.self, forKey: .description) ?? ""
        tags = try c.decodeIfPresent([String].self, forKey: .tags) ?? []
        accounts = try c.decodeIfPresent([MyAccount].self, forKey: .accounts) ?? []
    }
}

public enum ServerEnv {
    public static let dev = "dev", staging = "staging", prod = "prod"
}

/// Giá trị JSON tùy ý (trường `detail` của audit).
public enum JSONValue: Codable, Equatable, Sendable {
    case null, bool(Bool), number(Double), string(String), array([JSONValue]), object([String: JSONValue])

    public init(from d: Decoder) throws {
        let c = try d.singleValueContainer()
        if c.decodeNil() { self = .null }
        else if let v = try? c.decode(Bool.self) { self = .bool(v) }
        else if let v = try? c.decode(Double.self) { self = .number(v) }
        else if let v = try? c.decode(String.self) { self = .string(v) }
        else if let v = try? c.decode([JSONValue].self) { self = .array(v) }
        else { self = .object(try c.decode([String: JSONValue].self)) }
    }

    public func encode(to e: Encoder) throws {
        var c = e.singleValueContainer()
        switch self {
        case .null: try c.encodeNil()
        case .bool(let v): try c.encode(v)
        case .number(let v): try c.encode(v)
        case .string(let v): try c.encode(v)
        case .array(let v): try c.encode(v)
        case .object(let v): try c.encode(v)
        }
    }
}

public struct AuditEvent: Codable, Equatable, Sendable, Identifiable {
    public var id: Int64
    public var at: Date
    public var source: String
    public var action: String
    public var result: String
    public var actorSub: String
    public var actorUsername: String
    public var targetType: String
    public var targetID: String
    public var user: String
    public var userSub: String
    public var server: String
    public var account: String
    public var deviceID: String
    public var serial: UInt64?
    public var remoteAddr: String
    public var verified: Bool?
    public var detail: [String: JSONValue]

    enum CodingKeys: String, CodingKey {
        case id, at, source, action, result, user, server, account, serial, verified, detail
        case actorSub = "actor_sub"
        case actorUsername = "actor_username"
        case targetType = "target_type"
        case targetID = "target_id"
        case userSub = "user_sub"
        case deviceID = "device_id"
        case remoteAddr = "remote_addr"
    }

    public init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        func s(_ k: CodingKeys) throws -> String { try c.decodeIfPresent(String.self, forKey: k) ?? "" }
        id = try c.decode(Int64.self, forKey: .id)
        at = try c.decode(Date.self, forKey: .at)
        source = try s(.source); action = try s(.action); result = try s(.result)
        actorSub = try s(.actorSub); actorUsername = try s(.actorUsername)
        targetType = try s(.targetType); targetID = try s(.targetID)
        user = try s(.user); userSub = try s(.userSub)
        server = try s(.server); account = try s(.account); deviceID = try s(.deviceID)
        if let str = try c.decodeIfPresent(String.self, forKey: .serial) {
            guard let v = UInt64(str) else {
                throw DecodingError.dataCorruptedError(forKey: .serial, in: c, debugDescription: "serial không phải uint64")
            }
            serial = v
        } else { serial = nil }
        remoteAddr = try s(.remoteAddr)
        verified = try c.decodeIfPresent(Bool.self, forKey: .verified)
        detail = try c.decodeIfPresent([String: JSONValue].self, forKey: .detail) ?? [:]
    }

    public func encode(to e: Encoder) throws {
        var c = e.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id); try c.encode(at, forKey: .at)
        try c.encode(source, forKey: .source); try c.encode(action, forKey: .action)
        try c.encode(result, forKey: .result)
        try c.encode(actorSub, forKey: .actorSub); try c.encode(actorUsername, forKey: .actorUsername)
        try c.encode(targetType, forKey: .targetType); try c.encode(targetID, forKey: .targetID)
        try c.encode(user, forKey: .user); try c.encode(userSub, forKey: .userSub)
        try c.encode(server, forKey: .server); try c.encode(account, forKey: .account)
        try c.encode(deviceID, forKey: .deviceID)
        try c.encodeIfPresent(serial.map(String.init), forKey: .serial)
        try c.encode(remoteAddr, forKey: .remoteAddr)
        try c.encodeIfPresent(verified, forKey: .verified)
        try c.encode(detail, forKey: .detail)
    }
}

public struct AuditPage: Codable, Equatable, Sendable {
    public var events: [AuditEvent]
    public var nextCursor: String?

    enum CodingKeys: String, CodingKey {
        case events
        case nextCursor = "next_cursor"
    }

    public init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        events = try c.decodeIfPresent([AuditEvent].self, forKey: .events) ?? []
        nextCursor = try c.decodeIfPresent(String.self, forKey: .nextCursor)
    }
}

/// Bộ lọc của GET /v1/audit/me.
public struct AuditQuery: Equatable, Sendable {
    public var actions: [String] = []
    public var server = "", account = "", deviceID = "", serial = "", result = ""
    public var from: Date?, to: Date?
    public var limit = 0
    public var cursor = ""

    public init() {}

    func queryItems() -> [URLQueryItem] {
        var items: [URLQueryItem] = []
        func add(_ k: String, _ v: String) { if !v.isEmpty { items.append(.init(name: k, value: v)) } }
        for a in actions { items.append(.init(name: "action", value: a)) }
        add("server", server); add("account", account); add("device_id", deviceID)
        add("serial", serial); add("result", result)
        if let f = from { items.append(.init(name: "from", value: APIDate.string(f))) }
        if let t = to { items.append(.init(name: "to", value: APIDate.string(t))) }
        if limit > 0 { items.append(.init(name: "limit", value: String(limit))) }
        add("cursor", cursor)
        return items
    }
}

struct ErrorResponse: Codable {
    var error: String
    var code: String?
    var params: [String: String]?
}

/// Ngày RFC 3339 do Go sinh (có/không phần giây thập phân).
enum APIDate {
    static func string(_ d: Date) -> String {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return f.string(from: d)
    }

    static func parse(_ s: String) -> Date? {
        let a = ISO8601DateFormatter()
        a.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = a.date(from: s) { return d }
        let b = ISO8601DateFormatter()
        b.formatOptions = [.withInternetDateTime]
        return b.date(from: s)
    }

    static func makeDecoder() -> JSONDecoder {
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .custom { d in
            let s = try d.singleValueContainer().decode(String.self)
            guard let date = parse(s) else {
                throw DecodingError.dataCorrupted(.init(codingPath: d.codingPath, debugDescription: "ngày không hợp lệ: \(s)"))
            }
            return date
        }
        return dec
    }

    static func makeEncoder() -> JSONEncoder {
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .custom { date, e in
            var c = e.singleValueContainer()
            try c.encode(string(date))
        }
        return enc
    }
}

/// Bộ mã hóa/giải mã JSON cùng định dạng ngày với CA (dùng cho cache trên đĩa của app).
public enum APICoding {
    public static func makeDecoder() -> JSONDecoder { APIDate.makeDecoder() }
    public static func makeEncoder() -> JSONEncoder { APIDate.makeEncoder() }
}
