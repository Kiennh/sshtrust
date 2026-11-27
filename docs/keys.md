# Các loại khóa và mức bảo vệ

Tài liệu gốc về khóa trong SSHTrust. Các README khác chỉ trỏ về đây, không lặp lại. Khi đổi hành vi (loại khóa mới, bộ xác minh attestation, luật chính sách) thì sửa ở đây trước.

## 1. Quyết định đã chốt

- **Một thuật toán duy nhất: ECDSA P-256** (`ecdsa-sha2-nistp256`) cho khóa thiết bị, khóa người dùng, khóa host và chứng chỉ. Lý do: Secure Enclave không hỗ trợ Ed25519, nên chọn mẫu số chung của mọi nền tảng.
  **Khoảng trống hiện tại:** CA mới kiểm loại khóa ở khóa host (`POST /v1/hosts/sign` từ chối khóa không phải P-256). Khóa thiết bị (`POST /v1/devices`) chỉ được kiểm là khóa SSH hợp lệ và chữ ký proof, chưa bị ép là P-256; cần thêm kiểm tra ở `internal/server` (kèm test) nếu muốn quyết định này được CA bảo đảm.
- **Hai khóa mỗi thiết bị:**
  - *Khóa thiết bị* (`device_public_key`): định danh lâu dài, ký proof-of-possession (`EnrollMessage`, `SignMessage` trong `internal/api/types.go`). CA đăng ký khóa này và admin duyệt thiết bị theo nó.
  - *Khóa người dùng* (khóa được chứng nhận): CA ký thành chứng chỉ SSH ngắn hạn. Với khóa phần cứng, khóa này nằm trong chip và không đưa ra ngoài.
- **CA không tin lời khai của client** về mức bảo vệ khóa. Chỉ thiết bị đã qua xác minh attestation mới được đối xử như khóa phần cứng (mục 3).
- **Khóa phần cứng là bắt buộc cho `prod`** (và với mọi principal khớp `policy.software_key_denied`). Xem [README, mục Quản lý server](../README.md#quản-lý-server-tài-khoản-và-quyền-truy-cập).
- Không đưa khóa CA vào repo (xem `CLAUDE.md`); đó là khóa của CA, không liên quan tới khóa thiết bị ở đây.

## 2. Các loại khóa (`key_protection`)

Giá trị hợp lệ định nghĩa ở `internal/registry/registry.go`; giá trị ngoài danh sách bị CA từ chối (400).

| `key_protection` | Nền tảng | Khóa nằm ở | Xuất được | Bằng chứng (attestation) dự kiến | Trạng thái cài đặt |
| --- | --- | --- | --- | --- | --- |
| `software` | Mọi nền tảng | Desktop Go: file `0600` (`device_ecdsa`, `id_ecdsa`) trong thư mục trạng thái. Apple: Keychain (CryptoKit) | Có | Không có | **Đã cài** (client Go, app Apple). Là loại duy nhất CA hiện công nhận |
| `tpm` | Windows, Linux | TPM 2.0 | Không | Quote/chuỗi chứng chỉ TPM | **Chưa cài** (giai đoạn 2); `internal/agent/keystore.go` mới có `SoftwareKeyStore` |
| `secure_enclave` | macOS, iOS | Secure Enclave | Không | App Attest (cần Apple Developer trả phí) | `SecureEnclaveKeyStore` **đã cài** trong `apple/` và nối vào app iOS (chưa chạy trên iPhone thật; app macOS chưa nối); **chưa có attestation**; CLI Go chưa dùng (cần ký Developer ID + entitlement) |
| `android_keystore` | Android | Keystore, ưu tiên StrongBox | Không | Key Attestation + Play Integrity | **Mới có thiết kế** (`mobile/android/README.md`), chưa có mã |
| `fido2` | Khóa bảo mật USB/NFC | Thẻ FIDO2 | Không | Attestation của thẻ | **Chỗ giữ chỗ** trong enum, chưa có client lẫn thiết kế |

Khóa phần mềm vẫn có chỗ dùng chính đáng, luôn với quyền hạn chế (mục 4).

## 3. CA đối xử với từng loại thế nào

`key_protection` trong yêu cầu đăng ký (`POST /v1/devices`) chỉ là **khai báo**. CA gọi bộ xác minh attestation rồi lưu `attested`. Thiết bị được coi là **khóa phần cứng** khi và chỉ khi:

```
attested = true  VÀ  key_protection ≠ software  VÀ  key_protection hợp lệ
```

(`policy.HardwareBacked`, `internal/policy/policy.go`). Mọi thiết bị khác là **khóa phần mềm**, dù đã khai `tpm` hay `secure_enclave`.

| | Khóa phần cứng (đã attested) | Khóa phần mềm |
| --- | --- | --- |
| TTL chứng chỉ | `policy.default_ttl`; ngắn hơn khi nhạy cảm (`policy.sensitive_ttl`) | không quá `policy.software_key_ttl` |
| Principal của server `env=prod` | được cấp (nếu có grant) | **bị loại** |
| Principal khớp `policy.software_key_denied` | được cấp | **bị loại** |
| Step-up MFA | theo độ nhạy cảm của principal (độc lập với loại khóa) | như bên trái |

Nếu mọi principal được yêu cầu đều bị loại, CA trả `ErrNoPrincipals` thay vì cấp chứng chỉ rỗng.

`policy.require_attestation` điều khiển việc thiếu bằng chứng:

| Giá trị | Lúc đăng ký | Lúc xin chứng chỉ |
| --- | --- | --- |
| `off` | không bắt buộc | không bắt buộc |
| `record` (mặc định) | ghi nhận kết quả, vẫn cho đăng ký | thiết bị chưa attested đi theo luật khóa phần mềm |
| `enforce` | attestation lỗi → 403 | thiết bị chưa attested bị từ chối (`ErrNotAttested`) |

## 4. Khi nào dùng khóa phần mềm

- **dev / staging:** tiện cho phát triển; TTL ngắn, không vào prod.
- **Chế độ tương thích Termius/JuiceSSH** (mặc định tắt): xuất khóa + chứng chỉ sang ứng dụng SSH khác. Vì khóa ra khỏi thiết bị nên luôn là khóa phần mềm, CA giới hạn TTL và loại principal `prod-*`. Bị vô hiệu khi thiết bị dùng Secure Enclave.
- **Agent trên server** (kế hoạch, `docs/plans/agent-clients.md`, K5): mặc định không vào prod trừ khi khóa có attestation (TPM); cờ `allow_software_key` theo agent, mặc định tắt, chỉ admin đặt, có audit.
- **App Apple khi chưa có Apple Developer account:** dùng khóa phần mềm trong Keychain (`AfterFirstUnlockThisDeviceOnly`, không đồng bộ iCloud); chỉ dùng nội bộ.

## 5. Trạng thái hiện tại và hệ quả

CA **chưa có bộ xác minh attestation thật**: `server.NoAttestation` (`internal/server/server.go`) luôn trả "không có bằng chứng", và không nơi nào nối bộ xác minh khác vào. Do đó:

- **Mọi thiết bị đều là khóa phần mềm**, kể cả khai `tpm` hay `secure_enclave`.
- **Chưa ai xin được chứng chỉ vào server `prod`**, dù grant đã đủ, vì principal prod bị loại cho khóa phần mềm.
- `require_attestation: enforce` hiện nghĩa là **từ chối mọi thiết bị**; đừng bật cho tới khi có verifier.

Muốn mở prod cần, theo thứ tự:

1. Bộ xác minh attestation cho ít nhất một nền tảng (TPM cho Windows/Linux là ứng viên không phụ thuộc tài khoản trả phí) nối vào `server.Server.Attestation`, kèm test.
2. Keystore tương ứng ở client (TPM: `internal/agent`; Secure Enclave: đóng gói `.app` ký Developer ID, hoặc app Apple kèm App Attest).
3. Chạy thử với `require_attestation: record`, kiểm `attested` trong audit/registry, rồi mới cân nhắc `enforce`.
4. Chạy kiểm tra bảo mật (`security-reviewer`) trước khi mở prod.

## 6. Nơi định nghĩa trong mã

| Nội dung | Chỗ |
| --- | --- |
| Các giá trị `key_protection` | `internal/registry/registry.go` |
| `HardwareBacked`, quyết định cấp quyền, TTL | `internal/policy/policy.go` (`DecideAccess`) |
| Principal cần khóa phần cứng, nhạy cảm | `internal/policy/access.go` (`ServerHardwareKeyRequired`, `ServerSensitive`) |
| Đăng ký thiết bị, gọi bộ xác minh | `internal/server/server.go` |
| Cấu hình | `policy.software_key_ttl`, `software_key_denied`, `require_attestation` trong `configs/ca.*.yaml` |
| Keystore client | Go: `internal/agent/keystore.go`; Apple: `apple/` (`KeyStore.swift`, `SoftwareKeychainKeyStore.swift`, `SecureEnclaveKeyStore.swift`) |
| Hợp đồng API | `api/openapi.yaml` (`key_protection`, `attestation`, `hardware_key_required`) |
