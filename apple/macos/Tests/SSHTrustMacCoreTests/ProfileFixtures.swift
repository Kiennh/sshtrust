import Foundation
@testable import SSHTrustMacCore

// Thư mục ~/.sshtrust giả cho test nhiều CA: profiles.json (như CLI ghi) và profiles/<tên>/config.json của từng CA.

/// Thư mục gốc mới (chưa có gì). Người gọi xóa khi xong.
func tempHome() -> URL {
    FileManager.default.temporaryDirectory.appendingPathComponent("sshtrust-home-" + UUID().uuidString, isDirectory: true)
}

/// Ghi profiles.json đúng dạng CLI: {"version":1,"default":...,"profiles":[{"name","ca_url"}]}.
func writeProfiles(_ home: URL, _ profiles: [(name: String, url: String)], default def: String?) throws {
    try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
    let f = ProfileFile(defaultName: def, profiles: profiles.map { CAProfile(name: $0.name, caURL: $0.url) })
    try FileIO.writeAtomic(try JSONEncoder().encode(f), to: ProfileLayout.profilesFile(home: home), mode: 0o600)
}

/// Ghi config.json của một CA (device_id, key_protection) như CLI và app làm.
func writeConfig(_ home: URL, _ name: String, url: String, deviceID: String = "", keyProtection: String = "") throws {
    let dir = ProfileLayout.directory(home: home, profile: name)
    var j: [String: Any] = ["ca_url": url]
    if !deviceID.isEmpty { j["device_id"] = deviceID }
    if !keyProtection.isEmpty { j["key_protection"] = keyProtection }
    try FileIO.writeAtomic(try JSONSerialization.data(withJSONObject: j, options: [.sortedKeys]),
                           to: dir.appendingPathComponent("config.json"), mode: 0o600)
}

/// device_id đã ghi của một CA (đọc lại từ đĩa, không từ bộ nhớ của app).
func persistedDeviceID(_ home: URL, _ name: String) -> String {
    ConfigFile(dir: ProfileLayout.directory(home: home, profile: name)).overlay(AppSettings()).deviceID
}
