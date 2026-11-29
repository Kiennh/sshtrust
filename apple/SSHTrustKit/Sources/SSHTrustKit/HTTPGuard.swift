import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Lỗi của `HTTPGuard`: phản hồi là chuyển hướng (bị từ chối) hoặc thân vượt giới hạn.
public enum HTTPGuardError: Error, Equatable, Sendable {
    case redirectRefused(status: Int)
    case bodyTooLarge(limit: Int)
    case notHTTP

    /// Mô tả tiếng Việt, để bên gọi ghép vào thông điệp lỗi của mình.
    public var message: String {
        switch self {
        case .redirectRefused(let status):
            return "phản hồi là chuyển hướng HTTP \(status); app không theo chuyển hướng để không gửi token hoặc nội dung yêu cầu tới địa chỉ khác, hãy kiểm tra địa chỉ"
        case .bodyTooLarge(let limit):
            return "phản hồi lớn hơn \(limit) byte"
        case .notHTTP:
            return "không phải HTTP"
        }
    }
}

/// Gửi yêu cầu HTTP tới CA hoặc IdP với hai ràng buộc (R5-01, cùng ý với R4-03 bên Go):
/// - không theo chuyển hướng: `URLSessionTaskDelegate` gắn cho TỪNG yêu cầu, gọi `completionHandler(nil)`
///   nên URLSession trả nguyên phản hồi 3xx, không gửi lại Bearer token hay thân POST (PoP, khóa, attestation) sang nơi khác;
/// - thân có giới hạn: đọc từng byte và dừng khi vượt giới hạn, không buffer phản hồi không giới hạn.
///   Phản hồi lỗi (không 2xx) chỉ giữ tối đa 64 KB đầu, đủ cho thông điệp JSON của CA.
///
/// Gắn delegate theo yêu cầu (không theo session) nên áp dụng cả khi bên gọi truyền session tự tạo.
public enum HTTPGuard {
    /// Giới hạn thân phản hồi thành công của CA/OIDC (khớp Go: 4 MiB).
    public static let maxResponseBytes = 4 << 20
    /// Phần đầu tối đa giữ lại từ phản hồi lỗi.
    public static let maxErrorBodyBytes = 64 << 10

    public static func data(for request: URLRequest, session: URLSession,
                            maxBytes: Int = maxResponseBytes) async throws -> (Data, HTTPURLResponse) {
        let (bytes, response) = try await session.bytes(for: request, delegate: RedirectRefusal.shared)
        guard let http = response as? HTTPURLResponse else { throw HTTPGuardError.notHTTP }
        if (300..<400).contains(http.statusCode) {
            throw HTTPGuardError.redirectRefused(status: http.statusCode)
        }
        let ok = (200..<300).contains(http.statusCode)
        let limit = ok ? maxBytes : min(maxBytes, maxErrorBodyBytes)
        if ok, http.expectedContentLength > Int64(limit) {
            throw HTTPGuardError.bodyTooLarge(limit: limit)
        }
        var data = Data()
        for try await byte in bytes {
            data.append(byte)
            if data.count > limit {
                if ok { throw HTTPGuardError.bodyTooLarge(limit: limit) }
                break
            }
        }
        return (data, http)
    }
}

/// Từ chối mọi chuyển hướng. Không có trạng thái nên dùng chung một thể hiện.
final class RedirectRefusal: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    static let shared = RedirectRefusal()

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
