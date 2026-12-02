import Foundation

/// Phím đặc biệt gửi tới terminal.
public enum SpecialKey: String, Codable, CaseIterable, Sendable {
    case esc, tab, enter, backspace, delete, insert
    case up, down, left, right, home, end, pageUp, pageDown
    case f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12

    public var title: String {
        switch self {
        case .esc: return "Esc"; case .tab: return "Tab"; case .enter: return "Enter"; case .backspace: return "⌫"
        case .delete: return "Del"; case .insert: return "Ins"
        case .up: return "↑"; case .down: return "↓"; case .left: return "←"; case .right: return "→"
        case .home: return "Home"; case .end: return "End"; case .pageUp: return "PgUp"; case .pageDown: return "PgDn"
        default: return rawValue.uppercased()
        }
    }

    /// Chuỗi byte; mũi tên/Home/End đổi theo chế độ con trỏ ứng dụng (DECCKM) mà vim/less... bật.
    public func bytes(applicationCursor: Bool) -> [UInt8] {
        let esc: UInt8 = 0x1b
        func csi(_ s: String) -> [UInt8] { [esc, 0x5b] + Array(s.utf8) }
        func ss3(_ s: String) -> [UInt8] { [esc, 0x4f] + Array(s.utf8) }
        func cursor(_ c: String) -> [UInt8] { applicationCursor ? ss3(c) : csi(c) }
        switch self {
        case .esc: return [esc]
        case .tab: return [0x09]
        case .enter: return [0x0d]
        case .backspace: return [0x7f]
        case .delete: return csi("3~")
        case .insert: return csi("2~")
        case .up: return cursor("A"); case .down: return cursor("B"); case .right: return cursor("C"); case .left: return cursor("D")
        case .home: return cursor("H"); case .end: return cursor("F")
        case .pageUp: return csi("5~"); case .pageDown: return csi("6~")
        case .f1: return ss3("P"); case .f2: return ss3("Q"); case .f3: return ss3("R"); case .f4: return ss3("S")
        case .f5: return csi("15~"); case .f6: return csi("17~"); case .f7: return csi("18~"); case .f8: return csi("19~")
        case .f9: return csi("20~"); case .f10: return csi("21~"); case .f11: return csi("23~"); case .f12: return csi("24~")
        }
    }
}

/// Việc một nút phím tắt làm.
public enum ShortcutAction: Codable, Equatable, Sendable {
    case key(SpecialKey)
    /// Ctrl + một ký tự: chữ cái a-z hoặc một trong `[ \ ] ^ _ @ ?`.
    case ctrl(String)
    /// Alt/Meta + một ký tự (gửi ESC rồi ký tự).
    case alt(String)
    /// Chèn nguyên văn (không Enter).
    case text(String)
    /// Chèn rồi Enter (chạy ngay).
    case textLine(String)
    /// Ctrl dính: phím kế tiếp gõ trên bàn phím được chuyển thành Ctrl+phím.
    case toggleCtrl
    /// Alt dính cho phím kế tiếp.
    case toggleAlt
    /// Mở lịch sử lệnh.
    case history

    public static let maxTextLength = 200

    /// Byte cần gửi; nil cho nút không gửi byte (Ctrl/Alt dính, Lịch sử) hoặc cấu hình sai.
    public func bytes(applicationCursor: Bool) -> [UInt8]? {
        switch self {
        case .key(let k): return k.bytes(applicationCursor: applicationCursor)
        case .ctrl(let c): return Self.controlByte(c).map { [$0] }
        case .alt(let c): return Self.singleCharacter(c).map { [0x1b] + Array($0.utf8) }
        case .text(let t): return t.isEmpty ? nil : Array(t.utf8)
        case .textLine(let t): return t.isEmpty ? nil : Array(t.utf8) + [0x0d]
        case .toggleCtrl, .toggleAlt, .history: return nil
        }
    }

    static func singleCharacter(_ s: String) -> String? { s.count == 1 ? s : nil }

    /// Ctrl+c -> 0x03, Ctrl+[ -> 0x1b, Ctrl+? -> 0x7f...
    public static func controlByte(_ s: String) -> UInt8? {
        guard let ch = singleCharacter(s), let a = ch.unicodeScalars.first, a.isASCII else { return nil }
        let v = UInt8(a.value)
        switch v {
        case 0x61...0x7a: return v & 0x1f            // a-z
        case 0x41...0x5a: return v & 0x1f            // A-Z
        case 0x40: return 0x00                       // @
        case 0x5b...0x5f: return v & 0x1f            // [ \ ] ^ _
        case 0x3f: return 0x7f                       // ?
        default: return nil
        }
    }

    /// Cấu hình hợp lệ để lưu.
    public var isValid: Bool {
        switch self {
        case .ctrl(let c): return Self.controlByte(c) != nil
        case .alt(let c): return Self.singleCharacter(c) != nil
        case .text(let t), .textLine(let t):
            return !t.isEmpty && t.count <= Self.maxTextLength && !t.unicodeScalars.contains { $0.properties.generalCategory == .control }
        default: return true
        }
    }

    public var summary: String {
        switch self {
        case .key(let k): return IOSCoreLocalization.text("ios.shortcuts.key_title", String(describing: k.title))
        case .ctrl(let c): return "Ctrl+\(c.uppercased())"
        case .alt(let c): return "Alt+\(c)"
        case .text(let t): return IOSCoreLocalization.text("ios.shortcuts.insert", String(describing: t))
        case .textLine(let t): return IOSCoreLocalization.text("ios.shortcuts.run_text", String(describing: t))
        case .toggleCtrl: return IOSCoreLocalization.text("ios.shortcuts.ctrl_toggle")
        case .toggleAlt: return IOSCoreLocalization.text("ios.shortcuts.alt_toggle")
        case .history: return IOSCoreLocalization.text("ios.shortcuts.open_history")
        }
    }
}

/// Một nút trên thanh phím tắt của terminal.
public struct KeyShortcut: Codable, Identifiable, Equatable, Sendable {
    public var id: String
    public var label: String
    public var action: ShortcutAction
    public init(id: String = UUID().uuidString, label: String, action: ShortcutAction) {
        self.id = id; self.label = label; self.action = action
    }

    public static let maxLabelLength = 10

    public var isValid: Bool {
        let l = label.trimmingCharacters(in: .whitespacesAndNewlines)
        return !l.isEmpty && l.count <= Self.maxLabelLength && action.isValid
    }
}

/// Danh sách nút phím tắt người dùng cấu hình; lưu ở UserDefaults (không bí mật).
@MainActor
public final class ShortcutStore: ObservableObject {
    @Published public private(set) var shortcuts: [KeyShortcut]

    public static let defaultsKey = "terminal.shortcuts.v1"
    public static let maxCount = 40
    private let defaults: UserDefaults

    public static var factory: [KeyShortcut] {
        func k(_ id: String, _ l: String, _ a: ShortcutAction) -> KeyShortcut { KeyShortcut(id: "default." + id, label: l, action: a) }
        return [
            k("esc", "Esc", .key(.esc)), k("tab", "Tab", .key(.tab)),
            k("ctrl", "Ctrl", .toggleCtrl), k("alt", "Alt", .toggleAlt),
            k("up", "↑", .key(.up)), k("down", "↓", .key(.down)), k("left", "←", .key(.left)), k("right", "→", .key(.right)),
            k("home", "Home", .key(.home)), k("end", "End", .key(.end)),
            k("pgup", "PgUp", .key(.pageUp)), k("pgdn", "PgDn", .key(.pageDown)),
            k("c", "^C", .ctrl("c")), k("d", "^D", .ctrl("d")), k("z", "^Z", .ctrl("z")), k("l", "^L", .ctrl("l")),
            k("pipe", "|", .text("|")), k("tilde", "~", .text("~")), k("slash", "/", .text("/")), k("dash", "-", .text("-")),
            k("history", IOSCoreLocalization.text("ios.shortcuts.history_title"), .history),
        ]
    }

    public init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        if let d = defaults.data(forKey: Self.defaultsKey), let list = try? JSONDecoder().decode([KeyShortcut].self, from: d) {
            shortcuts = list.filter { $0.isValid }
        } else {
            shortcuts = Self.factory
        }
    }

    private func save() {
        if let d = try? JSONEncoder().encode(shortcuts) { defaults.set(d, forKey: Self.defaultsKey) }
    }

    public func add(_ s: KeyShortcut) throws {
        guard shortcuts.count < Self.maxCount else { throw ExternalError(IOSCoreLocalization.text("ios.shortcuts.max_count", String(describing: Self.maxCount))) }
        try check(s)
        shortcuts.append(s)
        save()
    }

    public func update(_ s: KeyShortcut) throws {
        try check(s)
        guard let i = shortcuts.firstIndex(where: { $0.id == s.id }) else { return }
        shortcuts[i] = s
        save()
    }

    private func check(_ s: KeyShortcut) throws {
        guard s.isValid else {
            throw ExternalError(IOSCoreLocalization.text("ios.shortcuts.invalid", String(describing: KeyShortcut.maxLabelLength), String(describing: ShortcutAction.maxTextLength)))
        }
    }

    public func remove(_ id: String) {
        shortcuts.removeAll { $0.id == id }
        save()
    }

    public func move(from: IndexSet, to: Int) {
        var l = shortcuts
        let moving = from.sorted().map { l[$0] }
        for i in from.sorted(by: >) { l.remove(at: i) }
        let dest = to - from.filter { $0 < to }.count
        l.insert(contentsOf: moving, at: max(0, min(dest, l.count)))
        shortcuts = l
        save()
    }

    public func resetToDefaults() {
        shortcuts = Self.factory
        defaults.removeObject(forKey: Self.defaultsKey)
    }
}
