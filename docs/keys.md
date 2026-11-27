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
| `secure_enclave` | macOS, iOS | Secure Enclave | Không | App Attest (cần Apple Developer trả phí) | `SecureEnclaveKeyStore` **đã cài** trong `apple/` và nối vào app iOS (chưa chạy trên iPhone thật). macOS: **đã nối** vào app GUI và CLI `sshtrust` (CLI qua binary phụ `sshtrust-se`, mục 2.1); chưa thử với hộp Touch ID thật; **chưa có attestation** |
| `android_keystore` | Android | Keystore, ưu tiên StrongBox | Không | Key Attestation + Play Integrity | **Mới có thiết kế** (`mobile/android/README.md`), chưa có mã |
| `fido2` | Khóa bảo mật USB/NFC | Thẻ FIDO2 | Không | Attestation của thẻ | **Chỗ giữ chỗ** trong enum, chưa có client lẫn thiết kế |

Khóa phần mềm vẫn có chỗ dùng chính đáng, luôn với quyền hạn chế (mục 4).

### 2.1. Secure Enclave trên macOS (không cần Apple Developer account)

Đã thử trên máy thật (Apple M1): `SecureEnclave.P256.Signing.PrivateKey` của CryptoKit tạo, ký và nạp lại khóa được từ binary ký ad-hoc, **không cần entitlement**, miễn là blob `dataRepresentation` (mờ, chỉ dùng được trên đúng chip này) do ứng dụng tự lưu, không đi qua Keychain dữ liệu bảo vệ. Vì vậy:

- **Lưu blob:** file `0600` trong thư mục trạng thái (`device_se`, `id_se`), không dùng Keychain (chữ ký ad-hoc đổi mỗi lần build nên Keychain hỏi lại quyền, mất blob là mất khóa).
- **Điều kiện ký:** `biometryCurrentSet` nếu Mac có Touch ID, ngược lại `userPresence` (mật khẩu đăng nhập). Mỗi lần ký hiện một hộp xác thực: một lần cho proof-of-possession khi xin chứng chỉ, một lần cho mỗi kết nối ssh. `none` chỉ có trong bản debug để test.
- **Khóa không xuất được** nên `ssh -i` không dùng được; ssh lấy chữ ký qua **ssh-agent do chính SSHTrust phục vụ**: app GUI mở socket trong thư mục trạng thái, CLI mở socket tạm trong lúc chạy `ssh` (CLI chạy ssh như tiến trình con thay vì `exec`). Chứng chỉ vẫn ghi ra đĩa như cũ.
- **CLI Go không gọi được CryptoKit** nên dùng binary phụ `sshtrust-se` (Swift, dựng từ `apple/macos`), đặt cạnh `sshtrust`. Giao thức (stdin/stdout, không shell): `sshtrust-se available` (exit 0/1), `pubkey --dir D --role device|user` (in dòng authorized_keys, tạo nếu chưa có), `sign --dir D --role device|user` (đọc thông điệp thô từ stdin, in base64 của r‖s 64 byte), `delete --dir D`. Thiếu binary hoặc máy không có Secure Enclave thì CLI rơi về khóa phần mềm và báo rõ.
- **Dạng đối số ssh** (đã thử với OpenSSH 10.3): `-o IdentityAgent=<sock> -o IdentitiesOnly=yes -o IdentityFile=<file chứng chỉ *-cert.pub>`, **không** có `CertificateFile`. Dạng `IdentityFile=<.pub>` + `CertificateFile` bị ssh từ chối ("bad permissions", đòi khóa riêng trên đĩa) khi agent giữ blob chứng chỉ. Agent chỉ liệt kê và ký theo blob chứng chỉ, nên cũng không ghi file `.pub` của khóa người dùng. CLI thêm `ForwardAgent=no`; đường dẫn socket không được chứa `$` (ssh mở rộng `${VAR}` trong `IdentityAgent`).
- **Không tự đổi loại khóa** của thiết bị đã enroll (khóa thiết bị là định danh ở CA): muốn đổi phải "Quên thiết bị" (app) hoặc `sshtrust logout --forget-device` (CLI) rồi enroll lại. `logout` thường giữ khóa. CLI chọn loại khóa lúc enroll theo `SSHTRUST_KEY_PROTECTION` (`software` tắt Secure Enclave, `secure_enclave` ép dùng và không rơi về); `SSHTRUST_SE_HELPER` (đường dẫn tuyệt đối) ghi đè nơi tìm `sshtrust-se`, chỉ để test hoặc triển khai tùy biến.
- Chưa có attestation nên CA vẫn ghi `attested=false` và đối xử như khóa phần mềm (mục 5): nối Secure Enclave **không** mở được prod.
- **Rủi ro còn lại** (đã rà soát, chấp nhận ở giai đoạn này; kẻ tấn công chạy mã cùng UID nhưng không chạm được cảm biến):
  - Blob `device_se`/`id_se` dùng được từ mọi binary CryptoKit cùng UID, nên `sshtrust-se` không phải ranh giới bảo mật. Chốt chặn thật là hộp xác thực khi ký. Vì vậy helper chỉ ký thông điệp đúng miền của từng role (PoP cho `device`, userauth cho `user`) và hộp xác thực nêu rõ thao tác, nhưng kẻ cùng UID vẫn có thể gọi thẳng CryptoKit và dựa vào việc người dùng bấm duyệt nhầm.
  - Kẻ cùng UID có thể thay `id_se` bằng khóa Secure Enclave tạo với `[.privateKeyUsage]` (không đòi xác thực); CryptoKit không cho kiểm access control của blob. Cùng UID thường cũng thay được chính binary `sshtrust`, nên chưa có biện pháp riêng.
  - Agent của CLI và của app chỉ kiểm UID của peer, không kiểm PID: kiểm PID làm hỏng `ssh -J`, `ssh -f` và ControlMaster. Trong lúc agent chạy, tiến trình cùng UID có thể xin ký một yêu cầu userauth hợp lệ cho chứng chỉ đang nạp (hộp xác thực vẫn hiện). Agent chỉ ký userauth cho đúng chứng chỉ đã nạp, có giới hạn gói, timeout và số kết nối.
  - CLI luôn thêm `ForwardAgent=no`, app cũng vậy: agent ký bằng khóa cần xác thực không được chuyển tiếp sang server.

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
- **Chế độ tương thích Termius/JuiceSSH** (mặc định tắt): xuất khóa + chứng chỉ sang ứng dụng SSH khác. Vì khóa ra khỏi thiết bị nên luôn là khóa phần mềm, CA giới hạn TTL và loại principal `prod-*`. Bị vô hiệu khi thiết bị dùng Secure Enclave (kể cả macOS).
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
