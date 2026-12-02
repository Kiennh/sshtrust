import Foundation

/// Kết quả một lần chạy CLI `sshtrust`.
public struct CLIResult: Sendable {
    public let code: Int32
    public let out: Data
    public let err: String
    public init(code: Int32, out: Data, err: String) { self.code = code; self.out = out; self.err = err }
}

/// Chạy binary `sshtrust` (client Go). Tách thành protocol để test mà không cần binary thật.
public protocol CLIRunner: Sendable {
    /// Đường dẫn binary dùng để mở Terminal chạy `sshtrust ssh ...`.
    var executable: String { get }
    func run(_ args: [String], env: [String: String], timeout: TimeInterval) async throws -> CLIResult
}

public enum CLILocator {
    /// Thứ tự: `SSHTRUST_BIN`, trong app (Contents/Helpers/sshtrust), rồi các chỗ cài thông dụng.
    public static func find(env: [String: String] = ProcessInfo.processInfo.environment,
                            bundleExecutableDir: URL? = Bundle.main.executableURL?.deletingLastPathComponent(),
                            home: String = NSHomeDirectory()) -> String? {
        var c: [String] = []
        if let e = env["SSHTRUST_BIN"], !e.isEmpty { c.append(e) }
        // Contents/Helpers/sshtrust (không đặt ở MacOS/: trùng tên SSHTrust trên ổ không phân biệt hoa/thường).
        if let d = bundleExecutableDir { c.append(d.deletingLastPathComponent().appendingPathComponent("Helpers/sshtrust").path) }
        c += ["/usr/local/bin/sshtrust", "/opt/homebrew/bin/sshtrust", home + "/.local/bin/sshtrust", home + "/go/bin/sshtrust"]
        return c.first { FileManager.default.isExecutableFile(atPath: $0) }
    }

    /// Thư mục trạng thái dùng chung với CLI: `SSHTRUST_HOME` hoặc `~/.sshtrust`.
    public static func stateDirectory(env: [String: String] = ProcessInfo.processInfo.environment,
                                      home: String = NSHomeDirectory()) -> URL {
        if let h = env["SSHTRUST_HOME"], !h.isEmpty { return URL(fileURLWithPath: h, isDirectory: true) }
        return URL(fileURLWithPath: home, isDirectory: true).appendingPathComponent(".sshtrust", isDirectory: true)
    }
}

public struct CLIRunError: Error, LocalizedError, Equatable {
    public let message: String
    public var errorDescription: String? { message }
}

/// Chạy bằng `Process`. stdin là /dev/null nên mọi câu hỏi xác nhận của CLI phải được tắt bằng `--yes`.
public struct ProcessCLIRunner: CLIRunner {
    public let executable: String
    public init(executable: String) { self.executable = executable }

    public func run(_ args: [String], env: [String: String], timeout: TimeInterval) async throws -> CLIResult {
        let exe = executable
        return try await withCheckedThrowingContinuation { cont in
            DispatchQueue.global().async {
                let p = Process()
                p.executableURL = URL(fileURLWithPath: exe)
                p.arguments = args
                var e = ProcessInfo.processInfo.environment
                for (k, v) in env { e[k] = v }
                p.environment = e
                p.standardInput = FileHandle.nullDevice
                let outPipe = Pipe(), errPipe = Pipe()
                p.standardOutput = outPipe; p.standardError = errPipe
                do { try p.run() } catch {
                    cont.resume(throwing: CLIRunError(message: MacLocalization.text("mac.cli.run_failed", exe, error.localizedDescription)))
                    return
                }
                var outData = Data(), errData = Data()
                let g = DispatchGroup()
                g.enter(); DispatchQueue.global().async { outData = outPipe.fileHandleForReading.readDataToEndOfFile(); g.leave() }
                g.enter(); DispatchQueue.global().async { errData = errPipe.fileHandleForReading.readDataToEndOfFile(); g.leave() }
                let killer = DispatchWorkItem { if p.isRunning { p.terminate() } }
                DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: killer)
                p.waitUntilExit()
                killer.cancel()
                g.wait()
                cont.resume(returning: CLIResult(code: p.terminationStatus, out: outData,
                                                 err: String(decoding: errData, as: UTF8.self)))
            }
        }
    }
}
