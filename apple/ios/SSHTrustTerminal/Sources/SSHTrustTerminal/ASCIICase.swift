import Foundation

/// Hạ chữ CHỈ ASCII (A-Z -> a-z) trên byte UTF-8. Không dùng `String.lowercased()` của Unicode: nó gộp các ký tự
/// khác nhau về cùng một chữ (ví dụ KELVIN SIGN U+212A -> "k"), khiến principal/hostname giả "\u{212A}ey.corp.example"
/// khớp "key.corp.example". Hostname hợp lệ là ASCII (IDN phải ở dạng punycode); byte > 0x7F giữ nguyên nên không bao giờ
/// khớp với phần ASCII.
enum ASCIICase {
    static func lower(_ s: String) -> [UInt8] {
        s.utf8.map { $0 >= 0x41 && $0 <= 0x5A ? $0 + 0x20 : $0 }
    }

    static func equalIgnoringCase(_ a: String, _ b: String) -> Bool { lower(a) == lower(b) }
}
