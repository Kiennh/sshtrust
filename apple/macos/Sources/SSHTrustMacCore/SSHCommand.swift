import Foundation
import SSHTrustKit

/// Dựng dòng lệnh `ssh` giống `SSHArgs` / `ValidServer` của internal/agent (Go).
/// Dữ liệu server do CA trả về chỉ được tin cho việc "được truy cập gì", không tin cho các byte
/// đi vào dòng lệnh: mọi trường đều được kiểm tra bằng regexp chặt trước khi dùng.
public enum SSHCommand {
    public struct ValidationError: Error, Equatable, LocalizedError {
        public let message: String
        public var errorDescription: String? { message }
    }

    /// Chứng chỉ phải còn ít nhất chừng này mới được dùng lại (khớp `MinCertLife` của Go).
    public static let minCertLife: TimeInterval = 180

    /// Đường dẫn tuyệt đối của ssh: không tìm theo PATH để tránh bị chiếm.
    public static let sshProgram = "/usr/bin/ssh"

    // MARK: Kiểm tra dữ liệu không tin cậy

    /// Ký tự điều khiển (kể cả ESC) và khoảng trắng đặc biệt thành dấu cách, để hiển thị an toàn.
    public static func clean(_ s: String) -> String {
        String(s.unicodeScalars.map { u -> Character in
            let ctl = u.properties.generalCategory == .control
            return (ctl || u == "\u{00A0}" || u == "\u{2028}" || u == "\u{2029}") ? " " : Character(u)
        })
    }

    private static func matches(_ pattern: String, _ v: String) -> Bool {
        v.range(of: pattern, options: .regularExpression) != nil
    }

    public static func isValidServerName(_ s: String) -> Bool { matches("^[a-z0-9][a-z0-9.-]{0,62}\\z", s) }
    public static func isValidAccount(_ s: String) -> Bool { matches("^[a-z_][a-z0-9_-]{0,31}\\z", s) }
    /// Không bắt đầu bằng '-', không khoảng trắng/dấu nháy (như `SafeHostname` của Go).
    public static func isSafeHostname(_ s: String) -> Bool { matches("^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}\\z", s) }

    /// Tương đương `ValidServer` của Go.
    public static func validate(_ s: MyServer) throws {
        if !isValidServerName(s.name) {
            throw ValidationError(message: MacLocalization.text("mac.validation.server", MacLocalization.clean(s.name)))
        }
        if !isSafeHostname(s.hostname) {
            throw ValidationError(message: MacLocalization.text("mac.validation.hostname", MacLocalization.clean(s.name), MacLocalization.clean(s.hostname)))
        }
        if !s.address.isEmpty && !ServerLogic.isSafeAddress(s.address) {
            throw ValidationError(message: MacLocalization.text("mac.validation.address", MacLocalization.clean(s.name), MacLocalization.clean(s.address)))
        }
        if !(1...65535).contains(s.port) {
            throw ValidationError(message: MacLocalization.text("mac.validation.port", MacLocalization.clean(s.name), s.port))
        }
        for a in s.accounts where !isValidAccount(a.account) {
            throw ValidationError(message: MacLocalization.text("mac.validation.account", MacLocalization.clean(s.name), MacLocalization.clean(a.account)))
        }
    }

    public static func principal(server: String, account: String) -> String { server + ":" + account }

    // MARK: Trích dẫn

    /// Giá trị trong `-o Key=value`: ssh tách theo khoảng trắng và '%' mở rộng token.
    public static func optionValue(_ path: String) throws -> String {
        for u in path.unicodeScalars where u == "\"" || u.properties.generalCategory == .control {
            throw ValidationError(message: MacLocalization.text("mac.validation.path", MacLocalization.clean(path.debugDescription)))
        }
        var p = path.replacingOccurrences(of: "%", with: "%%")
        if p.contains(" ") || p.contains("\t") { p = "\"" + p + "\"" }
        return p
    }

    /// Trích dẫn một đối số cho sh/zsh: luôn dùng dấu nháy đơn.
    public static func shellQuote(_ s: String) -> String {
        "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    // MARK: Đối số ssh

    public struct Params: Equatable, Sendable {
        public var server: MyServer
        public var account: String
        /// `IdentityFile` của khóa phần mềm (khóa riêng OpenSSH). Bỏ qua khi dùng agent (`agentSocket != nil`).
        public var keyPath: String
        /// File chứng chỉ. Khóa phần mềm: `CertificateFile`. Dùng agent: chính file này là `IdentityFile`.
        public var certPath: String
        /// known_hosts chứa host CA của sshtrust; nil = chưa có.
        public var knownHosts: String?
        /// Socket ssh-agent của app (khóa Secure Enclave); nil = khóa phần mềm, ssh đọc thẳng `keyPath`.
        public var agentSocket: String?
        /// `host_pattern` mà CA công bố. Host khớp mẫu này được CA cấp host certificate: khi có known_hosts thì chỉ dùng file đó
        /// và ép `StrictHostKeyChecking=yes` (như `HostCertified` của Go). nil/rỗng = không host nào được coi là chứng nhận.
        public var caHostPattern: String?
        /// File KRL của Host CA (`RevokedHostKeys`): host certificate đã thu hồi bị từ chối. nil = không có KRL.
        public var revokedHostKeys: String?
        public init(server: MyServer, account: String, keyPath: String, certPath: String, knownHosts: String? = nil,
                    agentSocket: String? = nil, caHostPattern: String? = nil, revokedHostKeys: String? = nil) {
            self.server = server; self.account = account; self.keyPath = keyPath
            self.certPath = certPath; self.knownHosts = knownHosts; self.agentSocket = agentSocket
            self.caHostPattern = caHostPattern; self.revokedHostKeys = revokedHostKeys
        }
    }

    /// Đường dẫn socket agent: tuyệt đối, và không có `$` (ssh mở rộng `${VAR}` trong `IdentityAgent`, còn
    /// `none`/`SSH_AUTH_SOCK` là giá trị đặc biệt), ngoài ra theo cùng quy tắc `optionValue` như các đường dẫn khác.
    static func agentOptionValue(_ path: String) throws -> String {
        guard path.hasPrefix("/"), !path.contains("$") else {
            throw ValidationError(message: MacLocalization.text("mac.validation.agent_path", MacLocalization.clean(path.debugDescription)))
        }
        return try optionValue(path)
    }

    /// Vector đối số (không gồm tên chương trình), khớp `SSHArgs` của internal/agent (Go):
    /// Khóa phần mềm:
    /// `-p PORT -l ACCOUNT -o IdentitiesOnly=yes -o IdentityFile=K -o CertificateFile=C [known_hosts] [-o RevokedHostKeys=R] [-o HostKeyAlias=HOSTNAME] -- HOST|ADDRESS`
    ///
    /// Agent (khóa Secure Enclave):
    /// `-p PORT -l ACCOUNT -o IdentityAgent=S -o ForwardAgent=no -o IdentitiesOnly=yes -o IdentityFile=C [known_hosts] [-o RevokedHostKeys=R] [-o HostKeyAlias=HOSTNAME] -- HOST|ADDRESS`
    ///
    /// Đích là `ServerLogic.connectHost` (address của CA nếu có, không thì hostname). `HostKeyAlias` chỉ có khi có address;
    /// host certificate, known_hosts và `StrictHostKeyChecking` luôn kiểm theo hostname.
    ///
    /// `[known_hosts]` (chỉ khi có known_hosts của sshtrust, tức `knownHosts != nil`), hai nhánh:
    /// - Host ĐƯỢC CA chứng nhận (hostname khớp `caHostPattern`, `HostPatternRules.certifies`):
    ///   `-o UserKnownHostsFile=<kh> -o GlobalKnownHostsFile=none -o StrictHostKeyChecking=yes`. Chỉ file của sshtrust được
    ///   đọc: khóa host thường học trước đó trong ~/.ssh/known_hosts không thay được chứng chỉ, và @cert-authority của người
    ///   dùng không thêm được CA khác cho host này. Strict từ chối khóa lạ thay vì TOFU.
    /// - Host KHÔNG được chứng nhận: `-o UserKnownHostsFile=~/.ssh/known_hosts <kh>` (MỘT đối số, file người dùng ĐỨNG TRƯỚC).
    ///   ssh ghi host mới (TOFU) vào file ĐẦU TIÊN của UserKnownHostsFile; nếu file của sshtrust đứng trước, khóa lạ sẽ bị ghi
    ///   vào đó (từng xảy ra: mất dòng Host CA). File của sshtrust vẫn được đọc để lấy dòng @cert-authority.
    ///   Không có GlobalKnownHostsFile, không StrictHostKeyChecking.
    ///
    /// Khối này đứng trước `RevokedHostKeys` và `HostKeyAlias` (ssh giữ giá trị đầu tiên của mỗi tùy chọn, nên các tùy chọn
    /// kiểm host được đặt trước mọi tùy chọn khác do người dùng thêm vào sau `--`/Extra).
    ///
    /// Nhánh agent dùng file chứng chỉ làm `IdentityFile` thay vì `.pub` của khóa + `CertificateFile`: đã thử với
    /// OpenSSH 10.3, khi agent giữ blob chứng chỉ thì tổ hợp `IdentityFile=<khóa>.pub` + `CertificateFile` làm ssh đòi
    /// khóa riêng trên đĩa và đăng nhập thất bại; `IdentityFile=<cert>` thì ssh khớp đúng danh tính trong agent.
    public static func args(_ p: Params) throws -> [String] {
        try validate(p.server)
        guard isValidAccount(p.account) else {
            throw ValidationError(message: MacLocalization.text("mac.cmd.bad_account", clean(p.account)))
        }
        var a = [
            "-p", String(p.server.port),
            "-l", p.account,
        ]
        if let sock = p.agentSocket {
            // ForwardAgent=no: nếu người dùng cấu hình `ForwardAgent yes`, ssh sẽ chuyển tiếp chính agent Secure Enclave
            // này sang server và root ở đó xin ký được. Đặt sau IdentityAgent, trước mọi tùy chọn khác (ssh lấy giá trị đầu tiên).
            a += ["-o", "IdentityAgent=" + (try agentOptionValue(sock)),
                  "-o", "ForwardAgent=no",
                  "-o", "IdentitiesOnly=yes",
                  "-o", "IdentityFile=" + (try optionValue(p.certPath))]
        } else {
            a += ["-o", "IdentitiesOnly=yes",
                  "-o", "IdentityFile=" + (try optionValue(p.keyPath)),
                  "-o", "CertificateFile=" + (try optionValue(p.certPath))]
        }
        // Như `SSHArgs` của Go (xem comment trên `args`). Chỉ khi có known_hosts của sshtrust.
        if let kh = p.knownHosts {
            let khValue = try optionValue(kh)
            if HostPatternRules.certifies(host: p.server.hostname, pattern: p.caHostPattern ?? "") {
                // Host được CA chứng nhận: chỉ file của sshtrust, không known_hosts của người dùng, không file hệ thống,
                // và strict (không TOFU).
                a += ["-o", "UserKnownHostsFile=" + khValue,
                      "-o", "GlobalKnownHostsFile=none",
                      "-o", "StrictHostKeyChecking=yes"]
            } else {
                // Host khác: ~/.ssh/known_hosts ĐỨNG TRƯỚC (TOFU ghi vào file đầu tiên); file của sshtrust chỉ để đọc
                // dòng @cert-authority. Một đối số duy nhất, như Go.
                a += ["-o", "UserKnownHostsFile=~/.ssh/known_hosts " + khValue]
            }
        }
        if let rk = p.revokedHostKeys {
            a += ["-o", "RevokedHostKeys=" + (try optionValue(rk))]
        }
        // Có address: nối tới address, nhưng nhận diện host bằng hostname (host certificate và known_hosts mang hostname
        // làm principal). Đặt trước `--`, sau các tùy chọn kiểm host (như SSHArgs của Go).
        if !p.server.address.isEmpty {
            a += ["-o", "HostKeyAlias=" + (try optionValue(p.server.hostname))]
        }
        a += ["--", ServerLogic.connectHost(p.server)]
        return a
    }

    /// Nội dung file `.command` mà Terminal.app sẽ chạy. Mọi đối số đều đã qua `args`, rồi được
    /// trích dẫn bằng dấu nháy đơn; không có phép nối chuỗi nào từ dữ liệu server ngoài hai bước đó.
    /// Script tự xóa chính nó trước khi chạy ssh.
    public static func terminalScript(args: [String], title: String) -> String {
        terminalScript(command: [sshProgram] + args, title: title)
    }

    /// Như trên nhưng với lệnh tùy ý (vd `sshtrust ssh account@server`).
    public static func terminalScript(command: [String], title: String) -> String {
        let cmd = command.map(shellQuote).joined(separator: " ")
        let exitFormat = MacLocalization.text("mac.ssh.exit", "%s")
        return """
        #!/bin/zsh
        rm -f -- "$0"
        printf '\\033]0;%s\\007' \(shellQuote(clean(title)))
        \(cmd)
        code=$?
        if [ "$code" -ne 0 ]; then
          printf '\\n%s\\n' "$(printf \(shellQuote(exitFormat)) "$code")"
          read -r _
        fi
        exit "$code"

        """
    }

    /// Dạng hiển thị cho người đọc (không dùng để chạy).
    public static func displayCommand(args: [String]) -> String {
        ([sshProgram] + args).map(shellQuote).joined(separator: " ")
    }
}
