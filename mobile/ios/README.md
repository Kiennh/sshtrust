# SSHTrust iOS (giai đoạn 3)

- Swift, iOS 16+. SSH: SwiftNIO SSH (vendor 0.15.2 + bản vá host certificate). Terminal: SwiftTerm.
- Khóa thiết bị + khóa SSH: Secure Enclave (CryptoKit `SecureEnclave.P256.Signing`), yêu cầu Face ID khi ký.
- Attestation (đích, chưa làm; cần Apple Developer trả phí): App Attest (DeviceCheck) gửi trong `attestation` khi `POST /v1/devices`, `key_protection=secure_enclave`. Cho tới khi có, CA coi thiết bị là khóa phần mềm (xem `docs/vi/dev/keys.md`).
- Đăng nhập: `ASWebAuthenticationSession`, Authorization Code + PKCE, redirect `sshtrust://callback`.
- Proof-of-possession: ký `EnrollMessage` / `SignMessage` (xem `internal/api/types.go`), chữ ký định dạng SSH wire (`ecdsa-sha2-nistp256`).
- Chế độ tương thích (tùy chọn): xuất khóa phần mềm + cert sang ứng dụng SSH khác hỗ trợ OpenSSH certificate; CA tự giới hạn TTL 1h và loại principal `prod-*`.

## Trạng thái hiện tại

Bản đầu của app nằm ở `apple/ios` (SwiftUI, iOS 16+, dùng chung `apple/SSHTrustKit`): đăng nhập PKCE, enroll `platform=ios`,
chờ duyệt, danh sách server, xin cert `<server>:<account>`, xuất khóa/cert/known_hosts (chế độ tương thích, mặc định tắt), nhật ký, cài đặt.
Terminal nhúng (SwiftNIO SSH vendor + SwiftTerm): "Kết nối" ở màn chi tiết chứng chỉ, ký bằng khóa Secure Enclave/phần mềm, xác minh host qua chứng chỉ host (xem `apple/ios/README.md`).
Khóa: Secure Enclave (`SecureEnclaveKeyStore`, `key_protection=secure_enclave`) trên máy thật, khóa phần mềm trong Keychain trên Simulator hoặc khi tắt ưu tiên SE. Chế độ tương thích bị vô hiệu khi dùng SE.

## Việc tiếp theo

- Secure Enclave đã cài (CryptoKit, chạy được với Personal Team); cần chạy thử trên iPhone thật theo checklist ở `apple/ios/README.md`.
- App Attest: cần Apple Developer trả phí, chưa làm (`attestation` hiện nil).
- Chạy thử trên simulator/thiết bị thật (cả terminal nhúng, checklist ở `apple/ios/README.md`).
