# SSHTrust Android (giai đoạn 3)

- Kotlin, Android 9+ (API 28). SSH: sshj hoặc Apache MINA SSHD. Terminal: Termux `terminal-view`.
- Khóa: Android Keystore, ưu tiên StrongBox; `setUserAuthenticationRequired(true)` (vân tay/khuôn mặt khi ký).
- Attestation (thiết kế, chưa có mã): Key Attestation (chuỗi chứng chỉ về Google root) + Play Integrity, `key_protection=android_keystore`. Tổng quan các loại khóa và trạng thái: `docs/keys.md`.
- Đăng nhập: Custom Tabs (AppAuth-Android), PKCE, redirect `sshtrust://callback`.
- Proof-of-possession: như iOS, xem `internal/api/types.go`.
- Chế độ tương thích Termius/JuiceSSH (tùy chọn): khóa phần mềm, CA giới hạn TTL và principal.
