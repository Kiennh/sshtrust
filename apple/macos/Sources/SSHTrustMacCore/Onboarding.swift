import Foundation
import SSHTrustKit

/// Giai đoạn onboarding: đăng nhập -> enroll -> chờ admin duyệt -> sẵn sàng.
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

    /// Suy ra giai đoạn từ dữ kiện: đã đăng nhập chưa, id thiết bị đã lưu, danh sách thiết bị CA trả về.
    /// `devices == nil` nghĩa là chưa hỏi được CA (mất mạng): giữ giả định gần nhất thay vì tụt bậc.
    public static func resolve(signedIn: Bool, deviceID: String, devices: [DeviceResponse]?, previous: Stage? = nil) -> Stage {
        guard signedIn else { return .signedOut }
        guard !deviceID.isEmpty else { return .needsEnroll }
        guard let devices else {
            if let p = previous, p.deviceID == deviceID { return p }
            return .pending(deviceID: deviceID) // chưa biết: coi như chờ, lần refresh sau sẽ sửa
        }
        guard let d = devices.first(where: { $0.id == deviceID }) else { return .needsEnroll } // thiết bị đã bị xóa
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
        case .signedOut: return MacLocalization.text("mac.onb.signed_out")
        case .needsEnroll: return MacLocalization.text("mac.onb.needs_enroll")
        case .pending: return MacLocalization.text("mac.onb.pending")
        case .ready: return MacLocalization.text("mac.onb.ready")
        case .revoked: return MacLocalization.text("mac.onb.revoked")
        }
    }
}

/// Trạng thái hiển thị trên icon menu bar.
public enum TrayStatus: Equatable, Sendable {
    case signedOut, pending, ready, hasCert, expiring

    /// Chứng chỉ còn dưới ngưỡng này thì báo "sắp hết hạn".
    public static let expiringThreshold: TimeInterval = 600

    public static func compute(stage: Stage, certs: [SSHCertificate], now: Date = Date()) -> TrayStatus {
        switch stage {
        case .signedOut, .needsEnroll, .revoked: return .signedOut
        case .pending: return .pending
        case .ready:
            let remaining = certs.filter { $0.kind == .user && $0.isValid(now: now) }.compactMap { $0.remaining(now: now) }
            guard let best = remaining.max() else { return .ready }
            return best < expiringThreshold ? .expiring : .hasCert
        }
    }

    public var symbol: String {
        switch self {
        case .signedOut: return "lock.slash"
        case .pending: return "hourglass"
        case .ready: return "terminal"
        case .hasCert: return "checkmark.shield.fill"
        case .expiring: return "exclamationmark.shield.fill"
        }
    }

    public var label: String {
        switch self {
        case .signedOut: return MacLocalization.text("mac.onb.signed_out")
        case .pending: return MacLocalization.text("mac.onb.pending_short")
        case .ready: return MacLocalization.text("mac.onb.no_cert")
        case .hasCert: return MacLocalization.text("mac.onb.has_cert")
        case .expiring: return MacLocalization.text("mac.onb.expiring")
        }
    }
}

public extension StateDir {
    /// Mọi chứng chỉ đang lưu trong `certs/` (để tính trạng thái icon).
    func allCerts() -> [SSHCertificate] {
        let dir = url.appendingPathComponent("certs", isDirectory: true)
        let files = (try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)) ?? []
        return files.filter { $0.lastPathComponent.hasSuffix("-cert.pub") }.compactMap {
            (try? String(contentsOf: $0, encoding: .utf8)).flatMap { try? SSHCertificate(authorizedKey: $0) }
        }
    }
}
