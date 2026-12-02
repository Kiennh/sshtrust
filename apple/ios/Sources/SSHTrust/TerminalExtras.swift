import SSHTrustiOSCore
import SwiftUI

// MARK: - Lịch sử lệnh

/// Lịch sử lệnh của một máy chủ. Cuộn dọc để xem/chọn; vuốt TRÁI một dòng = dùng lệnh (chèn vào dòng lệnh, chưa chạy);
/// vuốt PHẢI = xóa khỏi lịch sử. Chạm một dòng để chọn, rồi chọn "Chèn" hoặc "Chạy ngay".
struct HistorySheet: View {
    @ObservedObject var history: CommandHistoryStore
    let historyKey: String
    let title: String
    let canInsert: Bool
    /// `(lệnh, chạy ngay)`.
    let onUse: (String, Bool) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var query = ""
    @State private var selected: UUID?

    var entries: [HistoryEntry] { history.entries(for: historyKey, matching: query) }
    var selectedEntry: HistoryEntry? { entries.first { $0.id == selected } }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                if !history.isEnabled {
                    Label("Đang tắt lưu lịch sử (Cài đặt > Terminal). Lệnh mới sẽ không được ghi.", systemImage: "pause.circle")
                        .font(.footnote).foregroundColor(.orange).padding(8)
                }
                if entries.isEmpty {
                    Spacer()
                    Text(query.isEmpty ? "Chưa có lệnh nào được lưu cho máy này." : "Không có lệnh khớp.")
                        .foregroundColor(.secondary).padding()
                    Spacer()
                } else {
                    List {
                        Section {
                            ForEach(entries) { e in
                                row(e)
                                    .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                                        Button { onUse(e.text, false) } label: { Label("Dùng", systemImage: "arrow.down.to.line") }
                                            .tint(.green)
                                    }
                                    .swipeActions(edge: .leading, allowsFullSwipe: true) {
                                        Button(role: .destructive) { history.remove(e.id, for: historyKey) } label: { Label("Xóa", systemImage: "trash") }
                                    }
                            }
                        } footer: {
                            Text("Vuốt trái: dùng lệnh · Vuốt phải: xóa khỏi lịch sử · Chạm: chọn")
                        }
                    }
                    .listStyle(.plain)
                }
                if let e = selectedEntry { actionBar(e) }
            }
            .navigationTitle("Lịch sử · \(title)")
            .navigationBarTitleDisplayMode(.inline)
            .searchable(text: $query, placement: .navigationBarDrawer(displayMode: .automatic), prompt: "Tìm lệnh")
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Xong") { dismiss() } } }
        }
        .presentationDetents([.medium, .large])
        .preferredColorScheme(.dark)
    }

    func row(_ e: HistoryEntry) -> some View {
        Button { selected = e.id } label: {
            HStack(alignment: .firstTextBaseline) {
                Text(e.text).font(.system(.callout, design: .monospaced)).lineLimit(3).multilineTextAlignment(.leading)
                Spacer(minLength: 8)
                if e.uses > 1 { Text("×\(e.uses)").font(.caption2).foregroundColor(.secondary) }
            }
        }
        .buttonStyle(.plain)
        .listRowBackground(selected == e.id ? Color.accentColor.opacity(0.25) : nil)
    }

    func actionBar(_ e: HistoryEntry) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(e.text).font(.system(.footnote, design: .monospaced)).lineLimit(4)
            HStack {
                Button { onUse(e.text, false) } label: { Label("Chèn", systemImage: "arrow.down.to.line") }
                    .buttonStyle(.borderedProminent).disabled(!canInsert)
                Button { onUse(e.text, true) } label: { Label("Chạy ngay", systemImage: "return") }
                    .buttonStyle(.bordered).disabled(!canInsert)
                Spacer()
                Button(role: .destructive) { history.remove(e.id, for: historyKey); selected = nil } label: { Image(systemName: "trash") }
                    .buttonStyle(.bordered)
            }
            if !canInsert { Text("Chưa kết nối nên chưa chèn được.").font(.caption).foregroundColor(.orange) }
        }
        .padding(12).frame(maxWidth: .infinity, alignment: .leading)
        .background(.regularMaterial)
    }
}

// MARK: - Cấu hình phím tắt

struct ShortcutsEditor: View {
    @ObservedObject var store: ShortcutStore
    @Environment(\.dismiss) private var dismiss
    @State private var editing: KeyShortcut?
    @State private var adding = false
    @State private var confirmReset = false

    var body: some View {
        List {
            Section {
                ForEach(store.shortcuts) { s in
                    Button { editing = s } label: {
                        HStack {
                            Text(s.label).font(.system(.body, design: .monospaced)).frame(minWidth: 56, alignment: .leading)
                            Text(s.action.summary).font(.callout).foregroundColor(.secondary).lineLimit(1)
                        }
                    }
                    .buttonStyle(.plain)
                }
                .onDelete { idx in idx.map { store.shortcuts[$0].id }.forEach(store.remove) }
                .onMove { store.move(from: $0, to: $1) }
            } header: { Text("Thanh phím tắt (thứ tự từ trái sang phải)") } footer: {
                Text("Chạm để sửa, vuốt để xóa, bấm Sửa để đổi thứ tự. Ctrl/Alt \"giữ\" sáng lên và áp cho phím kế tiếp bạn gõ. Mũi tên, trang, xóa lặp khi giữ.")
            }
            Section {
                Button { adding = true } label: { Label("Thêm nút", systemImage: "plus.circle") }
                    .disabled(store.shortcuts.count >= ShortcutStore.maxCount)
                Button("Khôi phục mặc định", role: .destructive) { confirmReset = true }
            }
        }
        .navigationTitle("Phím tắt")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) { EditButton() }
        }
        .sheet(item: $editing) { s in ShortcutForm(store: store, original: s) }
        .sheet(isPresented: $adding) { ShortcutForm(store: store, original: nil) }
        .confirmationDialog("Khôi phục thanh phím tắt mặc định? Các nút bạn đã thêm/sửa sẽ mất.", isPresented: $confirmReset, titleVisibility: .visible) {
            Button("Khôi phục", role: .destructive) { store.resetToDefaults() }
        }
    }
}

struct ShortcutForm: View {
    @ObservedObject var store: ShortcutStore
    let original: KeyShortcut?
    @Environment(\.dismiss) private var dismiss

    enum Kind: String, CaseIterable, Identifiable {
        case key = "Phím đặc biệt", ctrl = "Ctrl + ký tự", alt = "Alt + ký tự", text = "Chèn văn bản", textLine = "Chạy lệnh (Enter)"
        case toggleCtrl = "Ctrl (giữ)", toggleAlt = "Alt (giữ)", history = "Mở lịch sử"
        var id: String { rawValue }
    }

    @State private var label = ""
    @State private var kind: Kind = .key
    @State private var key: SpecialKey = .esc
    @State private var char = ""
    @State private var text = ""
    @State private var error: String?

    var action: ShortcutAction {
        switch kind {
        case .key: return .key(key)
        case .ctrl: return .ctrl(char)
        case .alt: return .alt(char)
        case .text: return .text(text)
        case .textLine: return .textLine(text)
        case .toggleCtrl: return .toggleCtrl
        case .toggleAlt: return .toggleAlt
        case .history: return .history
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Nhãn nút") {
                    TextField("Nhãn (tối đa \(KeyShortcut.maxLabelLength) ký tự)", text: $label)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                }
                Section("Hành động") {
                    Picker("Loại", selection: $kind) { ForEach(Kind.allCases) { Text(LocalizedStringKey($0.rawValue)).tag($0) } }
                    switch kind {
                    case .key:
                        Picker("Phím", selection: $key) { ForEach(SpecialKey.allCases, id: \.self) { Text($0.title).tag($0) } }
                    case .ctrl, .alt:
                        TextField("Một ký tự (ví dụ c)", text: $char).textInputAutocapitalization(.never).autocorrectionDisabled()
                    case .text, .textLine:
                        TextField("Văn bản (ví dụ sudo , | grep )", text: $text, axis: .vertical)
                            .textInputAutocapitalization(.never).autocorrectionDisabled().lineLimit(1...3)
                    default: EmptyView()
                    }
                    Text(action.summary).font(.footnote).foregroundColor(.secondary)
                }
                if let e = error { Section { Text(e).foregroundColor(.red) } }
            }
            .navigationTitle(original == nil ? "Thêm nút" : "Sửa nút")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Hủy") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) { Button("Lưu", action: save) }
            }
            .onAppear(perform: load)
        }
    }

    func load() {
        guard let o = original else { return }
        label = o.label
        switch o.action {
        case .key(let k): kind = .key; key = k
        case .ctrl(let c): kind = .ctrl; char = c
        case .alt(let c): kind = .alt; char = c
        case .text(let t): kind = .text; text = t
        case .textLine(let t): kind = .textLine; text = t
        case .toggleCtrl: kind = .toggleCtrl
        case .toggleAlt: kind = .toggleAlt
        case .history: kind = .history
        }
    }

    func save() {
        let s = KeyShortcut(id: original?.id ?? UUID().uuidString, label: label.trimmingCharacters(in: .whitespacesAndNewlines), action: action)
        do {
            if original == nil { try store.add(s) } else { try store.update(s) }
            dismiss()
        } catch { self.error = AppModel.message(for: error) }
    }
}
