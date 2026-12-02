import Foundation
import SSHTrustKit

/// Mẫu host của dòng `@cert-authority` trong known_hosts. Bản sao quy tắc `HostPattern.isAcceptable` của iOS
/// (apple/ios, SSHTrustiOSCore/SSHTrustTerminal): app macOS không import module iOS nên giữ bản riêng, có test
/// đối chiếu cùng danh sách ca. Chặt hơn iOS ở một điểm: chỉ ASCII in được (CA và `ValidateHostPattern` của Go chỉ phát ASCII).
public enum HostPatternRules {
    public static let maxPatternBytes = 1024
    /// Giới hạn của MỘT mục trong danh sách (DNS 253 ký tự), không áp cho cả chuỗi.
    public static let maxItemBytes = 253

    public static var rejectionMessage: String { MacLocalization.text("mac.host.pattern_rejected") }

    /// Đủ cụ thể để xác minh host key bằng host certificate. Từ chối `*` trần, mẫu rỗng và mẫu chỉ có mục phủ định.
    public static func isAcceptable(_ pattern: String) -> Bool {
        guard !pattern.isEmpty, pattern.utf8.count <= maxPatternBytes else { return false }
        for u in pattern.unicodeScalars where u.value < 0x21 || u.value > 0x7e { return false }
        var positives = 0
        for item in pattern.split(separator: ",", omittingEmptySubsequences: false) {
            if item.isEmpty || item.utf8.count > maxItemBytes { return false }
            if item.hasPrefix("!") { continue }
            positives += 1
            guard item.contains(where: { $0.isLetter || $0.isNumber }) else { return false }
        }
        return positives > 0
    }

    /// Host có thuộc phạm vi host certificate của CA không (bản port của `HostCertified` trong internal/agent/sshexec.go).
    /// Mẫu: danh sách cách nhau bởi dấu phẩy, `*` và `?` theo kiểu glob, tiền tố `!` loại trừ. So sánh không phân biệt
    /// hoa/thường, theo byte như Go. Mẫu có port `[host]:port` không khớp hostname trần.
    public static func certifies(host: String, pattern: String) -> Bool {
        guard !host.isEmpty, !pattern.isEmpty else { return false }
        let h = host.lowercased()
        var certified = false
        for raw in pattern.split(separator: ",", omittingEmptySubsequences: false) {
            let neg = raw.hasPrefix("!")
            let p = (neg ? raw.dropFirst() : raw).lowercased()
            if p.isEmpty || !glob(p, h) { continue }
            if neg { return false }
            certified = true
        }
        return certified
    }

    /// `*` khớp mọi chuỗi (kể cả rỗng), `?` khớp đúng một byte. Một điểm quay lui, như `globMatch` của Go.
    static func glob(_ pat: String, _ s: String) -> Bool {
        let p = Array(pat.utf8), t = Array(s.utf8)
        let star = UInt8(ascii: "*"), any = UInt8(ascii: "?")
        var pi = 0, i = 0, starAt = -1, mark = 0
        while i < t.count {
            if pi < p.count, p[pi] == star {
                starAt = pi; mark = i; pi += 1
            } else if pi < p.count, p[pi] == any || p[pi] == t[i] {
                pi += 1; i += 1
            } else if starAt >= 0 {
                pi = starAt + 1; mark += 1; i = mark
            } else {
                return false
            }
        }
        while pi < p.count, p[pi] == star { pi += 1 }
        return pi == p.count
    }

    /// Lý do từ chối một mẫu (thông điệp tiếng Việt), dùng cho cả trường hợp CA không công bố mẫu.
    public static func refusal(for pattern: String) -> String {
        if pattern.isEmpty {
            return MacLocalization.text("mac.host.no_pattern")
        }
        return rejectionMessage
    }
}

/// Dòng `@cert-authority` của known_hosts, dựng từ host CA do CA trả về.
public enum KnownHostsLine {
    /// `@cert-authority <pattern> ecdsa-sha2-nistp256 <base64>`. Ném `ConnectError` nếu mẫu không đủ cụ thể hoặc
    /// host CA không phải một khóa ECDSA P-256 hợp lệ. Dòng đầu ra luôn dựng lại từ khóa đã parse.
    public static func make(pattern: String, hostCA: String?) throws -> String {
        guard HostPatternRules.isAcceptable(pattern) else {
            throw ConnectError(message: HostPatternRules.refusal(for: pattern))
        }
        guard let key = parseHostCA(hostCA) else {
            throw ConnectError(message: MacLocalization.text("mac.host.bad_host_key", SSHPublicKey.keyType))
        }
        return "@cert-authority \(pattern) \(SSHPublicKey.keyType) \(key.blob.base64EncodedString())"
    }

    /// Một dòng `ecdsa-sha2-nistp256 <base64> [comment]`, không ký tự điều khiển, base64 chuẩn tắc, blob parse được
    /// (cùng luật với `HostCA.parse` của iOS).
    static func parseHostCA(_ raw: String?) -> SSHPublicKey? {
        guard let t = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty else { return nil }
        for u in t.unicodeScalars where u.properties.generalCategory == .control && u != "\t" { return nil }
        let fields = t.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        guard fields.count >= 2, fields[0] == SSHPublicKey.keyType,
              let key = try? SSHPublicKey(authorizedKey: fields[0] + " " + fields[1]),
              key.blob.base64EncodedString() == fields[1] else { return nil }
        return key
    }
}

/// Lấy cấu hình công khai từ CA (`GET /v1/client-config`, không cần token). Chỉ dùng `host_pattern`:
/// issuer và client_id của app macOS do CLI lấy, còn app dùng khóa phần mềm trực tiếp chỉ cần mẫu host.
public enum CADiscovery {
    /// Giới hạn kích thước phản hồi (khớp iOS: 64 KB).
    public static let maxBodyBytes = 64 * 1024

    public static func hostPattern(caBaseURL: URL, session: URLSession = CAClient.defaultSession()) async throws -> String {
        guard var comps = URLComponents(url: caBaseURL.appendingPathComponent("v1/client-config"), resolvingAgainstBaseURL: false) else {
            throw ConnectError(message: MacLocalization.text("mac.host.ca_address_invalid"))
        }
        comps.queryItems = [URLQueryItem(name: "platform", value: "desktop")]
        guard let url = comps.url else { throw ConnectError(message: MacLocalization.text("mac.host.ca_address_invalid")) }
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.setValue("application/json", forHTTPHeaderField: "Accept")

        let data: Data
        let http: HTTPURLResponse
        do {
            (data, http) = try await HTTPGuard.data(for: req, session: session, maxBytes: maxBodyBytes)
        } catch let e as HTTPGuardError {
            throw ConnectError(message: MacLocalization.text("mac.host.pattern_invalid_response", MacLocalization.clean(e.message)))
        } catch {
            throw ConnectError(message: MacLocalization.text("mac.host.pattern_unreachable", error.localizedDescription))
        }
        if http.statusCode == 404 {
            throw ConnectError(message: MacLocalization.text("mac.host.no_client_config"))
        }
        guard http.statusCode == 200 else {
            throw ConnectError(message: MacLocalization.text("mac.host.pattern_http", Int(http.statusCode)))
        }
        struct Body: Decodable {
            let hostPattern: String?
            enum CodingKeys: String, CodingKey { case hostPattern = "host_pattern" }
        }
        guard let body = try? JSONDecoder().decode(Body.self, from: data) else {
            throw ConnectError(message: MacLocalization.text("mac.host.config_unreadable"))
        }
        return body.hostPattern ?? ""
    }
}
