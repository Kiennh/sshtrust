import Foundation
import SSHTrustKit

/// Mẫu host của dòng `@cert-authority` trong known_hosts. Bản sao quy tắc `HostPattern.isAcceptable` của iOS
/// (apple/ios, SSHTrustiOSCore/SSHTrustTerminal): app macOS không import module iOS nên giữ bản riêng, có test
/// đối chiếu cùng danh sách ca. Chặt hơn iOS ở một điểm: chỉ ASCII in được (CA và `ValidateHostPattern` của Go chỉ phát ASCII).
public enum HostPatternRules {
    public static let maxPatternBytes = 1024
    /// Giới hạn của MỘT mục trong danh sách (DNS 253 ký tự), không áp cho cả chuỗi.
    public static let maxItemBytes = 253

    public static let rejectionMessage = "Mẫu host CA phải cụ thể (ví dụ *.corp.example), chỉ gồm ASCII in được không khoảng trắng, và không chỉ gồm ký tự đại diện như \"*\"."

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
            return "CA không công bố host_pattern (host_allow chưa cấu hình), nên app không xác minh được host key; từ chối kết nối. Nhờ quản trị viên bật host_allow trên CA."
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
            throw ConnectError(message: "CA trả host CA không phải khóa ssh \(SSHPublicKey.keyType) hợp lệ; không ghi known_hosts, từ chối kết nối.")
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
            throw ConnectError(message: "Địa chỉ CA không hợp lệ.")
        }
        comps.queryItems = [URLQueryItem(name: "platform", value: "desktop")]
        guard let url = comps.url else { throw ConnectError(message: "Địa chỉ CA không hợp lệ.") }
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.setValue("application/json", forHTTPHeaderField: "Accept")

        let data: Data
        let resp: URLResponse
        do {
            (data, resp) = try await session.data(for: req)
        } catch {
            throw ConnectError(message: "Không kết nối được CA để lấy host_pattern (\(error.localizedDescription)); không kết nối.")
        }
        guard let http = resp as? HTTPURLResponse else { throw ConnectError(message: "CA trả phản hồi không hợp lệ khi lấy host_pattern.") }
        if http.statusCode == 404 {
            throw ConnectError(message: "CA không có /v1/client-config (CA cũ), nên app không biết host_pattern; không kết nối.")
        }
        guard http.statusCode == 200 else {
            throw ConnectError(message: "CA trả HTTP \(http.statusCode) khi lấy host_pattern; thử lại sau.")
        }
        guard data.count <= maxBodyBytes else { throw ConnectError(message: "cấu hình từ CA quá lớn (tối đa 64 KB).") }
        struct Body: Decodable {
            let hostPattern: String?
            enum CodingKeys: String, CodingKey { case hostPattern = "host_pattern" }
        }
        guard let body = try? JSONDecoder().decode(Body.self, from: data) else {
            throw ConnectError(message: "cấu hình từ CA không đọc được; không kết nối.")
        }
        return body.hostPattern ?? ""
    }
}
