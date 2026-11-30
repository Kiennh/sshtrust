import AppKit
import AuthenticationServices
import SSHTrustKit
import SSHTrustMacCore
import SwiftUI

@main
struct SSHTrustApp: App {
    @StateObject private var model: AppModel

    init() {
        // Chế độ nhẹ: app chỉ là giao diện của CLI `sshtrust` (Go). Mỗi CA là một profile trong ~/.sshtrust
        // (profiles.json, thư mục profiles/<tên>/) với token, khóa, thiết bị và chứng chỉ riêng; CLI làm mọi việc đó.
        let home = CLILocator.stateDirectory()
        let defaults = UserDefaults.standard
        let runner = LocatedCLIRunner()
        let m = AppModel(
            makeBackend: { profile, settings in
                guard let bin = CLILocator.find() else {
                    throw ConnectError(message: "Không tìm thấy binary sshtrust. Dựng lại app bằng apple/macos/build-app.sh (đã gói sshtrust), hoặc cài sshtrust vào /usr/local/bin, hoặc đặt SSHTRUST_BIN.")
                }
                let config = ConfigFile(dir: ProfileLayout.directory(home: home, profile: profile.name))
                return CLIBackend(profile: profile.name, settings: settings, runner: ProcessCLIRunner(executable: bin), config: config)
            },
            home: home, cli: runner, launcher: TerminalAppLauncher(), defaults: defaults)
        _model = StateObject(wrappedValue: m)
        Task { @MainActor in await m.start() }
    }

    var body: some Scene {
        MenuBarExtra {
            MenuView(model: model)
        } label: {
            TrayLabel(symbol: model.tray.symbol)
        }
        .menuBarExtraStyle(.window)

        Window("SSHTrust", id: "main") {
            MainView(model: model)
        }
    }
}

/// Chạy `sshtrust` tìm binary lúc gọi (không lúc khởi động app): cài sau khi mở app vẫn dùng được.
struct LocatedCLIRunner: CLIRunner {
    var executable: String { CLILocator.find() ?? "sshtrust" }

    func run(_ args: [String], env: [String: String], timeout: TimeInterval) async throws -> CLIResult {
        try await ProcessCLIRunner(executable: executable).run(args, env: env, timeout: timeout)
    }
}

/// Menu bar label. It is created at launch (unlike the popover content), so it
/// opens the main window once, which keeps the app usable even when macOS
/// hides the status item (crowded menu bar, notch).
private struct TrayLabel: View {
    let symbol: String
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        HStack(spacing: 3) {
            Image(systemName: symbol)
            Text("SSH")
        }
            .onAppear {
                openWindow(id: "main")
                NSApp.activate(ignoringOtherApps: true)
                DispatchQueue.main.async { Self.centerOnPrimaryScreen() }
            }
    }

    /// A restored frame can land on a secondary display; start on the primary one.
    private static func centerOnPrimaryScreen() {
        guard let screen = NSScreen.screens.first,
              let win = NSApp.windows.first(where: { $0.title == "SSHTrust" && $0.canBecomeKey })
        else { return }
        let area = screen.visibleFrame
        win.setFrameOrigin(NSPoint(x: area.midX - win.frame.width / 2,
                                   y: area.midY - win.frame.height / 2))
    }
}
