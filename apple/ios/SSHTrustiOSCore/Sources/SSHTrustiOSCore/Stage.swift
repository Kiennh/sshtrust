import Foundation
import SSHTrustKit

/// Giai đoạn onboarding: đăng nhập -> enroll -> chờ admin duyệt -> sẵn sàng (cùng khung với app macOS).
public enum Stage: Equatable, Sendable {
    case signedOut
    case needsEnroll
    case pending(deviceID: String)
    case ready(deviceID: String)
    case revoked(deviceID: String)

    public var deviceID: String? {
        switch self {
        case .pending(let d), .ready(let d), .revoked(let d): return d
        default: return nil
        }
    }

    /// `devices == nil` nghĩa là chưa hỏi được CA (mất mạng): giữ giả định gần nhất thay vì tụt bậc.
    public static func resolve(signedIn: Bool, deviceID: String, devices: [DeviceResponse]?, previous: Stage? = nil) -> Stage {
        guard signedIn else { return .signedOut }
        guard !deviceID.isEmpty else { return .needsEnroll }
        guard let devices else {
            if let p = previous, p.deviceID == deviceID { return p }
            return .pending(deviceID: deviceID)
        }
        guard let d = devices.first(where: { $0.id == deviceID }) else { return .needsEnroll }
        switch d.status {
        case "active": return .ready(deviceID: deviceID)
        case "revoked": return .revoked(deviceID: deviceID)
        default: return .pending(deviceID: deviceID)
        }
    }

    public var isReady: Bool { if case .ready = self { return true }; return false }
    public var isPending: Bool { if case .pending = self { return true }; return false }

    public var title: String {
        switch self {
        case .signedOut: return IOSCoreLocalization.text("Chưa đăng nhập")
        case .needsEnroll: return IOSCoreLocalization.text("Chưa đăng ký thiết bị")
        case .pending: return IOSCoreLocalization.text("Chờ admin duyệt thiết bị")
        case .ready: return IOSCoreLocalization.text("Sẵn sàng")
        case .revoked: return IOSCoreLocalization.text("Thiết bị đã bị thu hồi")
        }
    }
}
