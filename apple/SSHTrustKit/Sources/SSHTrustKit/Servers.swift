import Foundation
#if canImport(Darwin)
import Darwin
#endif

// Logic tương đương internal/agent/servers.go (UsableAccounts, NeedsMFA, MatchServers, SafeAddress, ConnectHost, Endpoint, ...).

public enum MatchTier: Int, Sendable { case none, exact, prefix, contains }

public enum ServerLogic {
    // MARK: Địa chỉ nối tới (API 0.14.0)

    /// Địa chỉ IP (IPv4 hoặc IPv6) hoặc tên miền, như `SafeAddress` của Go: không port, không `@`, không zone (`%en0`),
    /// không khoảng trắng/dấu nháy, không bắt đầu bằng `-`. "" KHÔNG phải địa chỉ hợp lệ: người gọi kiểm `isEmpty` trước.
    public static func isSafeAddress(_ a: String) -> Bool {
        isIPv4(a) || isIPv6(a) || a.range(of: "^[A-Za-z0-9][A-Za-z0-9._-]{0,252}\\z", options: .regularExpression) != nil
    }

    private static func isIPv4(_ a: String) -> Bool {
        let octet = "(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
        return a.range(of: "^\(octet)(\\.\(octet)){3}\\z", options: .regularExpression) != nil
    }

    /// Chỉ chấp nhận ký tự của dạng hex/':'/'.' trước khi hỏi `inet_pton`: loại trừ zone, ngoặc, port và NUL.
    private static func isIPv6(_ a: String) -> Bool {
        guard a.contains(":"), a.range(of: "^[0-9A-Fa-f:.]+\\z", options: .regularExpression) != nil else { return false }
        var addr = in6_addr()
        return inet_pton(AF_INET6, a, &addr) == 1
    }

    /// Tên mà ssh thực sự nối tới: `address` của CA nếu có, không thì `hostname` (như `ConnectHost` của Go).
    /// `hostname` vẫn là định danh của host: host certificate, known_hosts và host_pattern kiểm theo nó.
    public static func connectHost(_ s: MyServer) -> String {
        s.address.isEmpty ? s.hostname : s.address
    }

    /// Đích kết nối cho người đọc, đã làm sạch để hiển thị: "host:port", hoặc "address:port, host hostname" khi có address.
    public static func endpoint(_ s: MyServer) -> String {
        if s.address.isEmpty { return clean("\(s.hostname):\(s.port)") }
        return clean("\(s.address):\(s.port), host \(s.hostname)")
    }

    /// Thay ký tự điều khiển, ký tự định dạng Unicode (Cf: bidi, zero-width) và khoảng trắng đặc biệt bằng dấu cách,
    /// như `Clean` của Go. Dữ liệu CA không được đổi bố cục hay che nội dung trên màn hình.
    public static func clean(_ s: String) -> String {
        var out = String.UnicodeScalarView()
        for u in s.unicodeScalars {
            let cat = u.properties.generalCategory
            let blank = cat == .control || cat == .format || u == " " || u == "\u{2028}" || u == "\u{2029}"
            out.append(blank ? Unicode.Scalar(UInt8(0x20)) : u)
        }
        return String(out)
    }

    /// Bỏ account có grant đã hết hạn (cache có thể cũ vài phút), sắp xếp theo tên.
    public static func usableAccounts(_ s: MyServer, now: Date = Date()) -> [MyAccount] {
        s.accounts
            .filter { a in a.expiresAt.map { $0 > now } ?? true }
            .sorted { $0.account < $1.account }
    }

    /// True khi có account dùng được cần MFA bước cao (acr).
    public static func needsMFA(_ s: MyServer, now: Date = Date()) -> Bool {
        usableAccounts(s, now: now).contains { $0.sensitive }
    }

    /// Hạn grant sớm nhất trong các account dùng được; nil nếu không có hạn.
    public static func earliestExpiry(_ s: MyServer, now: Date = Date()) -> Date? {
        usableAccounts(s, now: now).compactMap(\.expiresAt).min()
    }

    /// Khớp tên người dùng gõ: tier tốt nhất có kết quả (khớp đúng tên, tiền tố tên, chứa trong tên/hostname/address).
    public static func matchServers(_ servers: [MyServer], query: String) -> (MatchTier, [MyServer]) {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if q.isEmpty { return (.none, []) }
        var exact: [MyServer] = [], prefix: [MyServer] = [], contains: [MyServer] = []
        for s in servers {
            let n = s.name.lowercased(), h = s.hostname.lowercased(), a = s.address.lowercased()
            if n == q { exact.append(s) }
            else if n.hasPrefix(q) { prefix.append(s) }
            else if n.contains(q) || h.contains(q) || a.contains(q) { contains.append(s) }
        }
        if !exact.isEmpty { return (.exact, exact) }
        if !prefix.isEmpty { return (.prefix, prefix) }
        if !contains.isEmpty { return (.contains, contains) }
        return (.none, [])
    }

    /// Lọc lỏng cho danh sách/tìm kiếm: mọi từ phải xuất hiện trong name, hostname, address, mô tả, env hoặc tên account.
    public static func filterServers(_ servers: [MyServer], query: String) -> [MyServer] {
        let words = query.lowercased().split(whereSeparator: { $0.isWhitespace })
        if words.isEmpty { return servers }
        return servers.filter { s in
            let hay = ([s.name, s.hostname, s.address, s.description, s.env] + s.accounts.map(\.account)).joined(separator: "\n").lowercased()
            return words.allSatisfy { hay.contains($0) }
        }
    }

    public enum PickError: Error, Equatable {
        case noAccess(server: String)
        case noSuchAccount(server: String, account: String, available: [String])
        case needAccountChoice
    }

    /// Chọn account đăng nhập: account yêu cầu (lỗi nếu không có quyền), account duy nhất, hoặc `needAccountChoice`.
    public static func pickAccount(_ s: MyServer, want: String = "", now: Date = Date()) throws -> MyAccount {
        let acc = usableAccounts(s, now: now)
        if acc.isEmpty { throw PickError.noAccess(server: s.name) }
        if !want.isEmpty {
            if let a = acc.first(where: { $0.account == want }) { return a }
            throw PickError.noSuchAccount(server: s.name, account: want, available: acc.map(\.account))
        }
        if acc.count == 1 { return acc[0] }
        throw PickError.needAccountChoice
    }

    /// Cùng quy tắc với `ValidServer` của Go: không đưa dữ liệu CA chưa kiểm tra vào dòng lệnh/ssh_config.
    public static func isValid(_ s: MyServer) -> Bool {
        func m(_ p: String, _ v: String) -> Bool { v.range(of: p, options: .regularExpression) != nil }
        guard m("^[a-z0-9][a-z0-9.-]{0,62}\\z", s.name),
              m("^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}\\z", s.hostname),
              s.address.isEmpty || isSafeAddress(s.address),
              (1...65535).contains(s.port) else { return false }
        return s.accounts.allSatisfy { m("^[a-z_][a-z0-9_-]{0,31}\\z", $0.account) }
    }

    /// "5 phút", "7 giờ 12 phút", "3 ngày" (giống HumanDuration của Go).
    public static func humanDuration(_ d: TimeInterval) -> String {
        if d <= 0 { return SSHTrustLocalization.text("duration.expired") }
        if d < 60 { return SSHTrustLocalization.text("duration.under_minute") }
        if d < 3600 { return SSHTrustLocalization.text("duration.minutes", Int64(d / 60)) }
        if d < 48 * 3600 {
            let h = Int64(d / 3600), m = Int64(d / 60) % 60
            return m == 0 ? SSHTrustLocalization.text("duration.hours", h) : SSHTrustLocalization.text("duration.hours_minutes", h, m)
        }
        return SSHTrustLocalization.text("duration.days", Int64(d / 86400))
    }
}
