import Foundation

/// `config.json` của CLI Go (`<state>/config.json`) — nguồn cấu hình dùng chung giữa app và `sshtrust`.
/// Các khóa chia sẻ: ca_url, issuer, client_id, host_pattern, device_id, key_protection. Khóa khác trong file
/// (do CLI thêm sau này) được giữ nguyên khi ghi. Tên thiết bị và ưu tiên Secure Enclave chỉ có ở app (UserDefaults).
public struct ConfigFile: Sendable {
    public let url: URL
    public init(dir: URL) { url = dir.appendingPathComponent("config.json") }

    func read() -> [String: Any]? {
        guard let d = try? Data(contentsOf: url) else { return nil }
        return (try? JSONSerialization.jsonObject(with: d)) as? [String: Any]
    }

    public var exists: Bool { FileManager.default.fileExists(atPath: url.path) }

    /// Phủ giá trị trong file lên `base`. `device_id`/`key_protection` lấy theo file kể cả khi rỗng (CLI là nguồn sự thật).
    /// `issuer`/`client_id`/`host_pattern` lấy theo file: khóa vắng nghĩa là "tự động từ CA", không lấy từ `base`
    /// (UserDefaults có thể còn giá trị mặc định cũ). Khi file chưa có, `base` được chuẩn hóa như bình thường.
    public func overlay(_ base: AppSettings) -> AppSettings {
        guard let j = read() else { return base.normalized() }
        var s = base
        func str(_ k: String) -> String? { (j[k] as? String).flatMap { $0.isEmpty ? nil : $0 } }
        if let v = str("ca_url") { s.caURL = v }
        s.issuer = str("issuer") ?? ""
        s.clientID = str("client_id") ?? ""
        s.hostPattern = str("host_pattern") ?? ""
        s.deviceID = (j["device_id"] as? String) ?? ""
        s.keyProtection = (j["key_protection"] as? String) ?? ""
        return s.normalized()
    }

    /// Ghi (gộp) các khóa chia sẻ, giữ khóa lạ; 0600.
    /// `issuer`/`client_id`/`host_pattern` chỉ ghi khi người dùng nhập (khác rỗng); rỗng thì XÓA khóa khỏi file
    /// để CLI tự lấy từ CA. Mặc định cũ của app (`client_id`=sshtrust-client, `host_pattern`=*) cũng bị xóa.
    public func write(_ s: AppSettings) throws {
        var j = read() ?? [:]
        let n = s.normalized()
        j["ca_url"] = n.caURL
        for (key, value) in [("issuer", n.issuer), ("client_id", n.clientID), ("host_pattern", n.hostPattern)] {
            if value.isEmpty { j.removeValue(forKey: key) } else { j[key] = value }
        }
        if s.deviceID.isEmpty { j.removeValue(forKey: "device_id") } else { j["device_id"] = s.deviceID }
        if s.keyProtection.isEmpty { j.removeValue(forKey: "key_protection") } else { j["key_protection"] = s.keyProtection }
        let d = try JSONSerialization.data(withJSONObject: j, options: [.prettyPrinted, .sortedKeys])
        try FileIO.writeAtomic(d, to: url, mode: 0o600)
    }
}

/// Cách AppModel nạp/lưu cấu hình. Mặc định UserDefaults; chế độ CLI dùng thêm `config.json` dùng chung.
public struct SettingsIO: Sendable {
    public var load: @Sendable () -> AppSettings
    public var save: @Sendable (AppSettings) -> Void

    public init(load: @escaping @Sendable () -> AppSettings, save: @escaping @Sendable (AppSettings) -> Void) {
        self.load = load; self.save = save
    }

    public static func defaults(_ ud: UserDefaults) -> SettingsIO {
        nonisolated(unsafe) let d = ud // UserDefaults an toàn luồng
        return SettingsIO(load: { AppSettings.load(d) }, save: { $0.save(d) })
    }

    public static func shared(file: ConfigFile, defaults ud: UserDefaults) -> SettingsIO {
        nonisolated(unsafe) let d = ud
        return SettingsIO(load: { file.overlay(AppSettings.load(d)) },
                   save: { $0.save(d); try? file.write($0) })
    }
}
