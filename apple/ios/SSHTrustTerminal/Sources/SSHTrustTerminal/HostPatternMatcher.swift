import Foundation

/// Khớp hostname với mẫu host kiểu OpenSSH (`match_pattern_list`), dùng cho `host_pattern` (mẫu của dòng
/// `@cert-authority` trong known_hosts): danh sách phân tách bằng ',', `*` và `?` là ký tự đại diện, tiền tố `!` là
/// phủ định. Không phân biệt hoa thường theo ASCII (không dùng Unicode lowercased, xem `ASCIICase`). Một mục phủ định khớp thì cả danh sách không khớp.
///
/// Quy tắc "đủ cụ thể" giống `HostPattern.isAcceptable` của SSHTrustiOSCore: mẫu không có mục dương nào chứa chữ/số
/// (ví dụ `*`) bị từ chối, nên host CA không bao giờ được tin cho mọi host.
public enum HostPatternMatcher {
    /// Giới hạn toàn chuỗi `host_pattern` (khớp CA và CLI Go `maxHostPatternLen`). Chỉ kiểm CÚ PHÁP ở discovery
    /// (`ClientDiscovery`); ở đây dùng để chặn chuỗi quá dài khi kết nối.
    public static let maxPatternBytes = 1024
    /// Giới hạn của MỘT hostname (DNS, 253 ký tự). Áp cho từng mục trong danh sách, KHÔNG áp cho cả chuỗi:
    /// một danh sách nhiều mục (`a.example,b.example,...`) có thể dài hơn 253 ký tự và vẫn hợp lệ.
    public static let maxItemBytes = 253

    public static func isAcceptable(_ pattern: String) -> Bool {
        guard !pattern.isEmpty, pattern.utf8.count <= maxPatternBytes else { return false }
        for u in pattern.unicodeScalars where u.properties.isWhitespace || u.properties.generalCategory == .control { return false }
        var positives = 0
        for item in pattern.split(separator: ",", omittingEmptySubsequences: false) {
            if item.isEmpty || item.utf8.count > maxItemBytes { return false }
            if item.hasPrefix("!") { continue }
            positives += 1
            guard item.contains(where: { $0.isLetter || $0.isNumber }) else { return false }
        }
        return positives > 0
    }

    public static func matches(hostname: String, pattern: String) -> Bool {
        guard isAcceptable(pattern) else { return false }
        let host = ASCIICase.lower(hostname)
        var positive = false
        for raw in pattern.split(separator: ",") {
            var item = Substring(raw)
            let negated = item.hasPrefix("!")
            if negated { item = item.dropFirst() }
            if glob(ASCIICase.lower(String(item)), host) {
                if negated { return false }
                positive = true
            }
        }
        return positive
    }

    /// Glob `*`/`?` lặp (không đệ quy) trên byte.
    static func glob(_ p: [UInt8], _ s: [UInt8]) -> Bool {
        var pi = 0, si = 0, star = -1, mark = 0
        while si < s.count {
            if pi < p.count, p[pi] == UInt8(ascii: "*") {
                star = pi; mark = si; pi += 1
            } else if pi < p.count, p[pi] == UInt8(ascii: "?") || p[pi] == s[si] {
                pi += 1; si += 1
            } else if star >= 0 {
                pi = star + 1; mark += 1; si = mark
            } else {
                return false
            }
        }
        while pi < p.count, p[pi] == UInt8(ascii: "*") { pi += 1 }
        return pi == p.count
    }
}
