import Foundation
import SSHTrustKit

/// Danh sách server lần cuối lấy được từ CA (như servers.json của CLI Go), để khi CA sập (mạng hoặc 5xx) app vẫn
/// liệt kê và kết nối được tới server đã được cấp quyền, nhờ chứng chỉ còn hạn kiểm offline bởi sshd.
/// Cache của CA khác hoặc thiết bị khác bị coi như không có.
public struct ServerCache: Codable, Equatable, Sendable {
    public var caURL: String
    public var deviceID: String
    public var fetchedAt: Date
    public var servers: [MyServer]

    static let key = "sshtrust.serverCache"
    /// Thiết bị đã từng được xác nhận `active`: dùng để khởi động offline mà không tụt về "chờ duyệt".
    static let readyKey = "sshtrust.readyDevice"

    static func load(_ d: UserDefaults, caURL: String, deviceID: String) -> ServerCache? {
        guard let data = d.data(forKey: key),
              let c = try? APICoding.makeDecoder().decode(ServerCache.self, from: data),
              c.caURL == caURL, c.deviceID == deviceID else { return nil }
        return c
    }

    func save(_ d: UserDefaults) {
        if let data = try? APICoding.makeEncoder().encode(self) { d.set(data, forKey: Self.key) }
    }

    static func clear(_ d: UserDefaults) {
        d.removeObject(forKey: key)
        d.removeObject(forKey: readyKey)
    }

    /// Lỗi tạm thời của CA (không kết nối được, hoặc 5xx từ CA/proxy): dùng cache thay vì báo lỗi.
    /// 4xx là câu trả lời thật (đăng nhập, chính sách) nên không được che.
    static func isCAUnavailable(_ e: Error) -> Bool {
        guard let c = e as? CAError else { return false }
        switch c {
        case .network: return true
        case .http(_, _, let status, _): return status >= 500
        default: return false
        }
    }
}
