import Foundation

/// Một lệnh đã gõ trong terminal.
public struct HistoryEntry: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID
    public var text: String
    public var lastUsed: Date
    public var uses: Int
    public init(id: UUID = UUID(), text: String, lastUsed: Date, uses: Int = 1) {
        self.id = id; self.text = text; self.lastUsed = lastUsed; self.uses = uses
    }
}

/// Lịch sử lệnh theo máy chủ (khóa = `ExternalServer.historyKey` hoặc `ca:<server>:<account>`), mới nhất ở đầu.
///
/// Lưu trên đĩa vì người dùng yêu cầu (khác với nội dung terminal, vốn chỉ ở bộ nhớ): một file JSON trong Application Support,
/// bảo vệ file mức `complete` (khóa khi máy khóa), loại khỏi backup iCloud/iTunes. Lệnh có thể chứa thông tin nhạy cảm nên
/// `CommandRecorder` bỏ qua dòng gõ ở lời nhắc mật khẩu, trong chương trình toàn màn hình (vim...), và dòng bắt đầu bằng dấu cách.
/// Có công tắc tắt hẳn và nút xóa theo máy chủ.
@MainActor
public final class CommandHistoryStore: ObservableObject {
    /// Tăng mỗi lần dữ liệu đổi để SwiftUI vẽ lại.
    @Published public private(set) var revision = 0
    @Published public var isEnabled: Bool {
        didSet { defaults.set(isEnabled, forKey: Self.enabledKey) }
    }

    public static let enabledKey = "terminal.history.enabled"
    public static let maxPerServer = 300
    public static let maxLength = 2000

    private let url: URL?
    private let defaults: UserDefaults
    private var data: [String: [HistoryEntry]] = [:]
    private let now: () -> Date

    /// `url == nil`: chỉ trong bộ nhớ (test).
    public init(url: URL? = CommandHistoryStore.defaultURL(), defaults: UserDefaults = .standard, now: @escaping () -> Date = { Date() }) {
        self.url = url; self.defaults = defaults; self.now = now
        self.isEnabled = defaults.object(forKey: Self.enabledKey) as? Bool ?? true
        if let url, let d = try? Data(contentsOf: url), let m = try? JSONDecoder().decode([String: [HistoryEntry]].self, from: d) { data = m }
    }

    nonisolated public static func defaultURL() -> URL? {
        guard let base = try? FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true) else { return nil }
        return base.appendingPathComponent("command-history.json")
    }

    /// Mới nhất trước; `query` lọc theo chuỗi con không phân biệt hoa thường.
    public func entries(for key: String, matching query: String = "") -> [HistoryEntry] {
        let all = data[key] ?? []
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { return all }
        return all.filter { $0.text.range(of: q, options: [.caseInsensitive, .diacriticInsensitive]) != nil }
    }

    public func count(for key: String) -> Int { data[key]?.count ?? 0 }

    /// Ghi một lệnh; trùng thì đưa lên đầu. Bỏ qua khi tắt, rỗng, quá dài hoặc có ký tự điều khiển.
    public func record(_ command: String, for key: String) {
        guard isEnabled else { return }
        let c = command.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !c.isEmpty, c.count <= Self.maxLength, !c.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }) else { return }
        var list = data[key] ?? []
        var uses = 1
        if let i = list.firstIndex(where: { $0.text == c }) { uses = list[i].uses + 1; list.remove(at: i) }
        list.insert(HistoryEntry(text: c, lastUsed: now(), uses: uses), at: 0)
        if list.count > Self.maxPerServer { list.removeLast(list.count - Self.maxPerServer) }
        data[key] = list
        changed()
    }

    public func remove(_ id: UUID, for key: String) {
        guard var list = data[key], let i = list.firstIndex(where: { $0.id == id }) else { return }
        list.remove(at: i)
        data[key] = list.isEmpty ? nil : list
        changed()
    }

    public func clear(for key: String) {
        guard data[key] != nil else { return }
        data[key] = nil
        changed()
    }

    public func clearAll() {
        data = [:]
        changed()
    }

    /// Xóa lịch sử của mọi khóa có tiền tố (khi xóa một CA: `CAScope.historyPrefix`).
    public func removeKeys(withPrefix prefix: String) {
        let kept = data.filter { !$0.key.hasPrefix(prefix) }
        guard kept.count != data.count else { return }
        data = kept
        changed()
    }

    private func changed() {
        revision += 1
        save()
    }

    private func save() {
        guard let url else { return }
        do {
            let d = try JSONEncoder().encode(data)
            #if os(iOS)
            try d.write(to: url, options: [.atomic, .completeFileProtection])
            #else
            try d.write(to: url, options: [.atomic])
            #endif
            var u = url
            var rv = URLResourceValues(); rv.isExcludedFromBackup = true
            try? u.setResourceValues(rv)
        } catch { /* không ghi được thì giữ trong bộ nhớ; không báo lỗi chặn terminal */ }
    }
}

// MARK: - Ghi lệnh từ luồng phím

/// Ảnh chụp dòng lệnh trên màn hình terminal (do app đọc từ SwiftTerm).
public struct ScreenLine: Equatable, Sendable {
    /// Toàn bộ dòng logic chứa con trỏ (đã nối các hàng bị xuống dòng tự động), chưa cắt phần đuôi.
    public var text: String
    /// Vị trí con trỏ trong `text` (tính theo ký tự).
    public var cursorOffset: Int
    /// Đang ở màn hình phụ (vim, less, htop...).
    public var alternateScreen: Bool
    public init(text: String, cursorOffset: Int, alternateScreen: Bool) {
        self.text = text; self.cursorOffset = cursorOffset; self.alternateScreen = alternateScreen
    }
}

/// Dựng lại "lệnh đã gõ" từ luồng byte người dùng gửi đi, để ghi lịch sử.
///
/// - Dòng gõ thuần (ký tự, Backspace, Ctrl-U/W) lấy từ bộ đệm phím, chính xác kể cả khi mạng chậm.
/// - Dòng có Tab/mũi tên/Ctrl-R/... (nội dung do shell quyết định) lấy từ màn hình lúc nhấn Enter: phần sau lời nhắc đã chụp
///   khi bắt đầu gõ, cắt ở khoảng trống >= 4 dấu cách (loại lời nhắc bên phải của zsh).
/// - KHÔNG ghi: dòng gõ ở lời nhắc có "password/passphrase/mã..." (shell tắt echo), màn hình phụ (vim, less...), dòng bắt đầu
///   bằng dấu cách (quy ước `HISTCONTROL=ignorespace`), dán nhiều dòng, Ctrl-C hủy dòng.
public final class CommandRecorder {
    public typealias Snapshot = () -> ScreenLine?

    public var isEnabled = true
    private let snapshot: Snapshot
    private let onCommand: (String) -> Void

    private var typed = ""
    private var started = false
    private var prompt: String?
    private var promptWidth = 0
    private var dirty = false
    private var skip = false
    private var inPaste = false

    static let secretMarkers = ["password", "passphrase", "passcode", "mật khẩu", "密码", "verification code", "one-time", "otp", "secret", "token"]

    public init(snapshot: @escaping Snapshot, onCommand: @escaping (String) -> Void) {
        self.snapshot = snapshot; self.onCommand = onCommand
    }

    /// Quên dòng đang gõ (ví dụ kết nối lại).
    public func reset() {
        typed = ""; started = false; prompt = nil; promptWidth = 0; dirty = false; skip = false; inPaste = false
    }

    private func begin() {
        guard !started else { return }
        started = true
        guard let s = snapshot() else { prompt = nil; return }
        if s.alternateScreen { skip = true; return }
        let p = String(s.text.prefix(max(0, s.cursorOffset)))
        prompt = p
        promptWidth = max(0, s.cursorOffset)
        let low = p.lowercased()
        if Self.secretMarkers.contains(where: { low.contains($0) }) { skip = true }
    }

    public func feed(_ bytes: [UInt8]) {
        guard !bytes.isEmpty else { return }
        var i = 0
        var run: [UInt8] = []
        func flushText() {
            guard !run.isEmpty else { return }
            begin()
            typed += String(decoding: run, as: UTF8.self)
            run.removeAll()
        }
        while i < bytes.count {
            let b = bytes[i]
            switch b {
            case 0x1b:
                flushText(); begin()
                i += 1
                guard i < bytes.count else { dirty = true; continue }
                if bytes[i] == 0x5b { // CSI
                    var j = i + 1
                    while j < bytes.count, !(0x40...0x7e).contains(bytes[j]) { j += 1 }
                    let body = String(decoding: bytes[(i + 1)..<min(j, bytes.count)], as: UTF8.self)
                    let fin = j < bytes.count ? bytes[j] : 0
                    if fin == 0x7e, body == "200" { inPaste = true }
                    else if fin == 0x7e, body == "201" { inPaste = false }
                    else { dirty = true }
                    i = j + 1
                } else if bytes[i] == 0x4f { dirty = true; i += 2 } // SS3 (mũi tên chế độ ứng dụng, F1-F4)
                else { dirty = true; i += 1 }                       // Alt+phím
                continue
            case 0x0d, 0x0a:
                flushText()
                if inPaste { begin(); skip = true } else { commit() }
            case 0x03:
                flushText(); reset() // Ctrl-C hủy dòng
            case 0x15:
                flushText(); begin(); typed = ""
            case 0x17:
                flushText(); begin()
                var t = Substring(typed)
                while t.last == " " { t.removeLast() }
                while let l = t.last, l != " " { t.removeLast() }
                typed = String(t)
            case 0x7f, 0x08:
                flushText(); begin()
                if !typed.isEmpty { typed.removeLast() }
            case 0x09:
                flushText(); begin(); dirty = true
            case 0x00...0x1f:
                flushText(); begin(); dirty = true
            default:
                run.append(b)
            }
            i += 1
        }
        flushText()
    }

    private func commit() {
        defer { reset() }
        guard isEnabled, started, !skip else { return }
        var cmd: String
        if !dirty {
            cmd = typed
        } else {
            guard let c = screenCommand() else { return }
            cmd = c
        }
        guard let first = cmd.first, !first.isWhitespace else { return } // ignorespace; rỗng
        cmd = cmd.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cmd.isEmpty else { return }
        onCommand(cmd)
    }

    private func screenCommand() -> String? {
        guard let prompt, let now = snapshot(), !now.alternateScreen, now.text.hasPrefix(prompt) else { return nil }
        // Cắt theo cột con trỏ lúc bắt đầu gõ (không theo độ dài chuỗi lời nhắc: ô trống cuối lời nhắc có thể không được ghi ra).
        var rest = String(now.text.dropFirst(min(promptWidth, now.text.count)))
        // Lời nhắc bên phải (RPROMPT): cắt ở khoảng trống dài.
        if let r = rest.range(of: " {4,}", options: .regularExpression) { rest = String(rest[rest.startIndex..<r.lowerBound]) }
        while rest.last?.isWhitespace == true { rest.removeLast() }
        return rest.isEmpty ? nil : rest
    }
}
