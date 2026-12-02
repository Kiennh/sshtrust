import Foundation
import SSHTrustKit

// Nhiều CA (docs/vi/dev/plans/multi-ca.md, "App macOS"). Nguồn sự thật là CLI Go: app đọc `~/.sshtrust/profiles.json`,
// còn thêm/xóa/đặt mặc định đi qua lệnh `sshtrust ca ...` (app không tự ghi profiles.json).
//
//   ~/.sshtrust/profiles.json          {"version":1,"default":"trust","profiles":[{"name":"trust","ca_url":"..."}]}
//   ~/.sshtrust/profiles/<tên>/        toàn bộ trạng thái của một CA (config.json, certs/, servers.json, known_hosts, run/)

/// Một CA mà app kết nối. `name` là tên profile (`--ca <tên>` của CLI), `caURL` là địa chỉ đúng như người dùng nhập.
public struct CAProfile: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var name: String
    public var caURL: String

    public var id: String { name }

    public init(name: String, caURL: String) {
        self.name = name
        self.caURL = caURL
    }

    enum CodingKeys: String, CodingKey {
        case name
        case caURL = "ca_url"
    }
}

/// `profiles.json` của CLI. `defaultName` là khóa "default" trong file.
public struct ProfileFile: Codable, Equatable, Sendable {
    public var version: Int
    public var defaultName: String?
    public var profiles: [CAProfile]

    public init(version: Int = ProfileLayout.supportedVersion, defaultName: String?, profiles: [CAProfile]) {
        self.version = version
        self.defaultName = defaultName
        self.profiles = profiles
    }

    enum CodingKeys: String, CodingKey {
        case version
        case defaultName = "default"
        case profiles
    }
}

/// Đường dẫn và kiểm tra `profiles.json`. Chỉ đọc; ghi do CLI làm.
public enum ProfileLayout {
    public static let fileName = "profiles.json"
    public static let directoryName = "profiles"
    public static let supportedVersion = 1

    public static func isValidName(_ s: String) -> Bool {
        s.range(of: "^[a-z0-9][a-z0-9-]{0,31}\\z", options: .regularExpression) != nil
    }

    public static func profilesFile(home: URL) -> URL {
        home.appendingPathComponent(fileName)
    }

    /// Thư mục trạng thái của một CA: `<home>/profiles/<tên>`.
    public static func directory(home: URL, profile name: String) -> URL {
        home.appendingPathComponent(directoryName, isDirectory: true).appendingPathComponent(name, isDirectory: true)
    }

    /// StateDir của một CA. Khóa, token, cache và chứng chỉ đều nằm trong thư mục này, nên tách theo CA.
    public static func stateDir(home: URL, profile name: String) -> StateDir {
        StateDir(url: directory(home: home, profile: name), sharedWithCLI: true)
    }

    /// Đọc `profiles.json`. Trả nil khi chưa có file (CLI chưa có CA nào hoặc chưa di trú); ném lỗi nếu file hỏng.
    public static func load(home: URL) throws -> ProfileFile? {
        let url = profilesFile(home: home)
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch {
            throw ConnectError(message: "Không đọc được \(url.path): \(error.localizedDescription)")
        }
        let file: ProfileFile
        do {
            file = try JSONDecoder().decode(ProfileFile.self, from: data)
        } catch {
            throw ConnectError(message: "profiles.json hỏng, chạy `sshtrust ca list` để kiểm tra: \(error.localizedDescription)")
        }
        try validate(file)
        return file
    }

    /// Cùng luật với `profileFile.validate` của Go: phiên bản, tên (không trùng), địa chỉ CA, mặc định có trong danh sách.
    public static func validate(_ f: ProfileFile) throws {
        guard f.version == supportedVersion else {
            throw ConnectError(message: "profiles.json phiên bản \(f.version) không được hỗ trợ (cần \(supportedVersion)); cập nhật app.")
        }
        var names = Set<String>()
        for p in f.profiles {
            guard isValidName(p.name) else {
                throw ConnectError(message: "tên CA \"\(SSHCommand.clean(p.name))\" không hợp lệ (chữ thường, số, '-'; tối đa 32 ký tự)")
            }
            guard names.insert(p.name).inserted else {
                throw ConnectError(message: "tên CA \"\(SSHCommand.clean(p.name))\" bị trùng trong profiles.json")
            }
            try checkCAURL(p.caURL)
        }
        if let d = f.defaultName, !names.contains(d) {
            throw ConnectError(message: "CA mặc định \"\(SSHCommand.clean(d))\" không có trong danh sách")
        }
    }

    /// Địa chỉ CA: https, hoặc http tới loopback (cùng luật với `AppSettings.caBaseURL`). Ném lỗi tiếng Việt.
    public static func checkCAURL(_ raw: String) throws {
        var s = AppSettings()
        s.caURL = raw
        _ = try s.caBaseURL()
    }

    /// Profile mặc định khi lệnh chỉ cần một CA: mặc định đã ghi; không có thì CA duy nhất; còn lại là nil (phải chọn).
    public static func resolveDefault(_ f: ProfileFile?) -> String? {
        guard let f else { return nil }
        if let d = f.defaultName { return d }
        return f.profiles.count == 1 ? f.profiles[0].name : nil
    }
}

/// Một dòng của `sshtrust ca list --json`.
public struct CAListRow: Codable, Equatable, Sendable {
    public let name: String
    public let caURL: String
    public let isDefault: Bool
    public let enrolled: Bool

    enum CodingKeys: String, CodingKey {
        case name
        case caURL = "ca_url"
        case isDefault = "default"
        case enrolled
    }
}

/// Các lệnh `sshtrust ca ...` mà app gọi để quản lý profile. Mọi việc ghi nằm ở CLI.
public struct ProfileCommands: Sendable {
    public let runner: CLIRunner

    public init(runner: CLIRunner) { self.runner = runner }

    /// `ca list --json`. Khi chưa có profiles.json, lệnh này di trú trạng thái một-CA cũ (CLI làm).
    public func list() async throws -> [CAListRow] {
        let out = try await run(["ca", "list", "--json"])
        do {
            return try JSONDecoder().decode([CAListRow].self, from: out)
        } catch {
            throw ConnectError(message: "sshtrust trả về danh sách CA không đọc được: \(error.localizedDescription)")
        }
    }

    public func add(url: String, name: String?) async throws {
        var args = ["ca", "add", url]
        if let name, !name.isEmpty { args += ["--name", name] }
        _ = try await run(args)
    }

    /// `--yes`: app không có terminal để xác nhận. `local`: chỉ xóa trên máy, không thu hồi thiết bị ở CA.
    public func remove(name: String, local: Bool) async throws {
        _ = try await run(["ca", "remove", name, "--yes"] + (local ? ["--local"] : []))
    }

    public func setDefault(name: String) async throws {
        _ = try await run(["ca", "default", name])
    }

    private func run(_ args: [String]) async throws -> Data {
        let r = try await runner.run(args, env: [:], timeout: 120)
        guard r.code == 0 else { throw CLIBackend.error(from: r.err, code: r.code) }
        return r.out
    }
}

/// Một server gộp từ mọi CA. `profile` là CA mà server thuộc về: chứng chỉ và lệnh ssh luôn đi qua CA đó.
public struct ServerEntry: Identifiable, Equatable, Sendable {
    public let profile: String
    public let server: MyServer

    public var id: String { profile + "/" + server.id }

    public init(profile: String, server: MyServer) {
        self.profile = profile
        self.server = server
    }
}
