import Foundation

/// Chứng chỉ người dùng OpenSSH (`...-cert-v01@openssh.com`), chỉ đọc các trường UI cần.
public struct SSHCertificate: Equatable, Sendable {
    public enum Kind: UInt32, Sendable { case user = 1, host = 2 }

    /// Blob SSH wire đầy đủ của chứng chỉ (dùng làm danh tính trong ssh-agent).
    public let blob: Data
    public let keyType: String
    public let serial: UInt64
    public let kind: Kind
    public let keyID: String
    public let principals: [String]
    /// Epoch giây; `validBefore == UInt64.max` nghĩa là không hết hạn.
    public let validAfter: UInt64
    public let validBefore: UInt64
    public let criticalOptions: [String: Data]
    public let extensions: [String: Data]
    /// Điểm P-256 chưa nén (65 byte) của khóa được chứng nhận; nil nếu không phải ecdsa-sha2-nistp256.
    public let ecdsaPoint: Data?

    static let forever = UInt64.max

    public var validAfterDate: Date { Date(timeIntervalSince1970: Double(min(validAfter, UInt64(Int32.max) * 100))) }
    /// nil khi chứng chỉ không hết hạn.
    public var expiry: Date? {
        validBefore == Self.forever ? nil : Date(timeIntervalSince1970: Double(min(validBefore, UInt64(Int32.max) * 100)))
    }

    /// Thời gian còn lại; nil nếu không hết hạn, âm/0 nếu đã hết.
    public func remaining(now: Date = Date()) -> TimeInterval? { expiry.map { $0.timeIntervalSince(now) } }

    public func isExpired(now: Date = Date()) -> Bool {
        guard let r = remaining(now: now) else { return false }
        return r <= 0
    }

    public func isValid(now: Date = Date()) -> Bool {
        now >= validAfterDate && !isExpired(now: now)
    }

    /// Username phần trước '@' của KeyID `<preferred_username>@<device-id>`.
    public var keyIDUsername: String? { keyID.split(separator: "@", maxSplits: 1).first.map(String.init) }
    /// Device id phần sau '@' của KeyID.
    public var keyIDDeviceID: String? {
        let parts = keyID.split(separator: "@", maxSplits: 1)
        return parts.count == 2 ? String(parts[1]) : nil
    }

    public init(authorizedKey line: String) throws {
        let fields = line.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\n" || $0 == "\r" })
        guard fields.count >= 2, fields[0].hasSuffix("-cert-v01@openssh.com"),
              let blob = Data(base64Encoded: String(fields[1])) else {
            throw SSHWireError.invalidFormat("không phải chứng chỉ OpenSSH")
        }
        try self.init(blob: blob)
    }

    public init(blob: Data) throws {
        self.blob = blob
        var r = SSHReader(blob)
        keyType = try r.utf8String()
        guard keyType.hasSuffix("-cert-v01@openssh.com") else {
            throw SSHWireError.invalidFormat("kiểu chứng chỉ không hợp lệ")
        }
        _ = try r.string() // nonce
        // Trường khóa công khai tùy kiểu.
        switch keyType {
        case "ecdsa-sha2-nistp256-cert-v01@openssh.com":
            _ = try r.string(); ecdsaPoint = try r.string()
        case "ecdsa-sha2-nistp384-cert-v01@openssh.com",
             "ecdsa-sha2-nistp521-cert-v01@openssh.com":
            _ = try r.string(); _ = try r.string(); ecdsaPoint = nil
        case "ssh-ed25519-cert-v01@openssh.com":
            _ = try r.string(); ecdsaPoint = nil
        case "ssh-rsa-cert-v01@openssh.com":
            _ = try r.string(); _ = try r.string(); ecdsaPoint = nil
        default:
            throw SSHWireError.unsupportedKeyType(keyType)
        }
        serial = try r.uint64()
        guard let k = Kind(rawValue: try r.uint32()) else { throw SSHWireError.invalidFormat("loại chứng chỉ không hợp lệ") }
        kind = k
        keyID = try r.utf8String()
        var pr = SSHReader(try r.string())
        var ps: [String] = []
        while !pr.isAtEnd { ps.append(try pr.utf8String()) }
        principals = ps
        validAfter = try r.uint64()
        validBefore = try r.uint64()
        criticalOptions = try Self.parseOptions(try r.string())
        extensions = try Self.parseOptions(try r.string())
        _ = try r.string() // reserved
        _ = try r.string() // signature key
        _ = try r.string() // signature
        guard r.isAtEnd else { throw SSHWireError.invalidFormat("dữ liệu thừa sau chứng chỉ") }
    }

    private static func parseOptions(_ d: Data) throws -> [String: Data] {
        var r = SSHReader(d)
        var out: [String: Data] = [:]
        while !r.isAtEnd {
            let name = try r.utf8String()
            out[name] = try r.string()
        }
        return out
    }
}

public extension SSHCertificate {
    /// Giống `CertCovers` của Go: chứng chỉ người dùng cho đúng khóa `key`, đã có hiệu lực, còn ít nhất
    /// `minLeft` giây và có principal `principal`.
    func covers(key: SSHPublicKey, principal: String, now: Date = Date(), minLeft: TimeInterval = 180) -> Bool {
        guard kind == .user, ecdsaPoint == key.x963, now >= validAfterDate else { return false }
        if let r = remaining(now: now), r < minLeft { return false }
        return principals.contains(principal)
    }
}
