import Foundation

/// Kiểm tra dữ liệu mà ssh-agent / helper được yêu cầu ký có đúng là yêu cầu xác thực SSH (RFC 4252) hay không.
/// Ngăn một tiến trình cục bộ lạ xin khóa người dùng ký thứ khác (ví dụ chữ ký `SSHSIG`, dữ liệu tùy ý).
/// Cùng logic với `isUserAuthFor` của Go (`internal/agent/seagent.go`):
///
///     string session id, byte 50, string user, string "ssh-connection",
///     string method, bool true, string algo, string blob [, string hostkey]
///
/// `method` là `publickey` (không được còn byte thừa) hoặc `publickey-hostbound-v00@openssh.com` (thêm đúng một
/// string hostkey, rồi hết). Mọi độ dài đọc qua `SSHReader` đã kiểm tra với số byte còn lại nên không tràn số.
public enum UserAuthRequest {
    public static let certAlgorithm = "ecdsa-sha2-nistp256-cert-v01@openssh.com"
    static let messageUserAuthRequest: UInt8 = 50

    public struct Parsed: Equatable, Sendable {
        public let method: String
        public let algorithm: String
        public let blob: Data
    }

    /// nil nếu `data` không phải yêu cầu userauth `publickey` hợp lệ.
    public static func parse(_ data: Data) -> Parsed? {
        var r = SSHReader(data)
        do {
            _ = try r.string()                               // session id
            guard try r.byte() == messageUserAuthRequest else { return nil }
            _ = try r.string()                               // user
            guard try r.utf8String() == "ssh-connection" else { return nil }
            let method = try r.utf8String()
            guard method == "publickey" || method == "publickey-hostbound-v00@openssh.com" else { return nil }
            guard try r.byte() == 1 else { return nil }      // "has signature" phải là true
            let algo = try r.utf8String()
            let blob = try r.string()
            if method == "publickey-hostbound-v00@openssh.com" { _ = try r.string() } // host key
            guard r.isAtEnd else { return nil }
            return Parsed(method: method, algorithm: algo, blob: blob)
        } catch { return nil }
    }

    /// `data` là yêu cầu userauth cho đúng thuật toán `algo` và blob khóa/chứng chỉ `blob`.
    public static func isFor(_ data: Data, algorithm algo: String, blob: Data) -> Bool {
        guard let p = parse(data) else { return false }
        return p.algorithm == algo && p.blob == blob
    }
}
