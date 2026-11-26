# SSHTrust iOS (giai đoạn 3)

- Swift, iOS 15+. SSH: SwiftNIO SSH. Terminal: SwiftTerm.
- Khóa thiết bị + khóa SSH: Secure Enclave (CryptoKit `SecureEnclave.P256.Signing`), yêu cầu Face ID khi ký.
- Attestation: App Attest (DeviceCheck) gửi trong `attestation` khi `POST /v1/devices`, `key_protection=secure_enclave`.
- Đăng nhập: `ASWebAuthenticationSession`, Authorization Code + PKCE, redirect `sshtrust://callback`.
- Proof-of-possession: ký `EnrollMessage` / `SignMessage` (xem `internal/api/types.go`), chữ ký định dạng SSH wire (`ecdsa-sha2-nistp256`).
- Chế độ tương thích (tùy chọn): xuất khóa phần mềm + cert sang ứng dụng SSH khác hỗ trợ OpenSSH certificate; CA tự giới hạn TTL 1h và loại principal `prod-*`.
