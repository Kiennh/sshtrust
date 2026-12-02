# SSHTrust Android (giai đoạn 3)

- Kotlin, Android 9+ (API 28). SSH: sshj hoặc Apache MINA SSHD. Terminal: Termux `terminal-view`.
- Khóa: Android Keystore, ưu tiên StrongBox; `setUserAuthenticationRequired(true)` (vân tay/khuôn mặt khi ký).
- Attestation (thiết kế, chưa có mã): Key Attestation (chuỗi chứng chỉ về Google root) + Play Integrity, `key_protection=android_keystore`. Tổng quan các loại khóa và trạng thái: `docs/vi/dev/keys.md`.
- Đăng nhập: Custom Tabs (AppAuth-Android), PKCE, redirect `sshtrust://callback`.
- Proof-of-possession: như iOS, xem `internal/api/types.go`.
- Chế độ tương thích Termius/JuiceSSH (tùy chọn): khóa phần mềm, CA giới hạn TTL và principal.
- i18n: `res/values/` là catalog tiếng Việt (`vi`) và fallback cuối; thêm catalog tiếng Anh trong `res/values-en/`.
- Cho phép chọn ngôn ngữ từng ứng dụng bằng `locales_config.xml` và `AppCompatDelegate.setApplicationLocales`; ngôn ngữ hệ thống là mặc định khi người dùng chưa chọn.
- Lỗi từ CA phải dịch theo `code` + `params`; chỉ dùng trường `error` tiếng Việt làm dự phòng khi CA cũ không trả mã.
- Không hard-code chuỗi hiển thị trong Kotlin/Compose; dùng resource string và placeholder có tên. Dùng thuật ngữ thống nhất trong `docs/i18n-glossary.md`.
