# Các loại khóa và mức bảo vệ

Tài liệu gốc về khóa trong SSHTrust. Các README khác chỉ trỏ về đây, không lặp lại. Khi đổi hành vi (loại khóa mới, bộ xác minh attestation, luật chính sách) thì sửa ở đây trước.

## 1. Quyết định đã chốt

- **Một thuật toán duy nhất: ECDSA P-256** (`ecdsa-sha2-nistp256`) cho khóa thiết bị, khóa người dùng, khóa host và chứng chỉ. Lý do: Secure Enclave không hỗ trợ Ed25519, nên chọn mẫu số chung của mọi nền tảng.
  CA bảo đảm quyết định này ở mọi đường vào: khóa thiết bị (`POST /v1/devices`), khóa người dùng (`POST /v1/ssh/sign`) và khóa host (`POST /v1/hosts/sign`) đều bị từ chối nếu không phải đúng một khóa `ecdsa-sha2-nistp256` thuần (không nhận certificate hay loại khác; `parseP256Key` trong `internal/server/keys.go`, `policy.CheckKeyType`).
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

- **Một khóa cho cả thiết bị và SSH:** CA chỉ ưu đãi phần cứng cho chứng chỉ trên **chính khóa thiết bị** (`policy.HardwareBackedKey`, mục 3), nên với `secure_enclave` khóa được chứng nhận là `device_se`, không còn khóa `id_se` riêng. Thiết bị đã enroll bằng bản cũ có `id_se` thì khóa SSH tự đổi sang `device_se` ở lần xin chứng chỉ kế tiếp (CA không quan tâm khóa người dùng đổi); blob `id_se` cũ được xóa khi "Quên thiết bị". Khóa này ký hai miền thông điệp khác hẳn nhau: proof-of-possession (`sshtrust-enroll-v1\n…`/`sshtrust-sign-v1\n…`) và yêu cầu userauth của ssh (bắt đầu bằng độ dài 4 byte của session id); helper và agent từ chối mọi thứ ngoài hai miền đó.
- **Lưu blob:** file `0600` trong thư mục trạng thái (`device_se`), không dùng Keychain (chữ ký ad-hoc đổi mỗi lần build nên Keychain hỏi lại quyền, mất blob là mất khóa).
- **Điều kiện ký:** `biometryCurrentSet` nếu Mac có Touch ID, ngược lại `userPresence` (mật khẩu đăng nhập). Mỗi lần ký hiện một hộp xác thực: một lần cho proof-of-possession khi xin chứng chỉ, một lần cho mỗi kết nối ssh. `none` chỉ có trong bản debug để test.
- **Khóa không xuất được** nên `ssh -i` không dùng được; ssh lấy chữ ký qua **ssh-agent do chính SSHTrust phục vụ**: app GUI mở socket trong thư mục trạng thái, CLI mở socket tạm trong lúc chạy `ssh` (CLI chạy ssh như tiến trình con thay vì `exec`). Chứng chỉ vẫn ghi ra đĩa như cũ.
- **CLI Go không gọi được CryptoKit** nên dùng binary phụ `sshtrust-se` (Swift, dựng từ `apple/macos`), đặt cạnh `sshtrust`. Giao thức (stdin/stdout, không shell): `sshtrust-se available` (exit 0/1), `pubkey --dir D --role device|user` (in dòng authorized_keys, tạo nếu chưa có), `sign --dir D --role device|user` (đọc thông điệp thô từ stdin, in base64 của r‖s 64 byte), `delete --dir D`. Thiếu binary hoặc máy không có Secure Enclave thì CLI rơi về khóa phần mềm và báo rõ.
- **Dạng đối số ssh** (đã thử với OpenSSH 10.3): `-o IdentityAgent=<sock> -o IdentitiesOnly=yes -o IdentityFile=<file chứng chỉ *-cert.pub>`, **không** có `CertificateFile`. Dạng `IdentityFile=<.pub>` + `CertificateFile` bị ssh từ chối ("bad permissions", đòi khóa riêng trên đĩa) khi agent giữ blob chứng chỉ. Agent chỉ liệt kê và ký theo blob chứng chỉ, nên cũng không ghi file `.pub` của khóa người dùng. CLI thêm `ForwardAgent=no`; đường dẫn socket không được chứa `$` (ssh mở rộng `${VAR}` trong `IdentityAgent`).
- **Không tự đổi loại khóa** của thiết bị đã enroll (khóa thiết bị là định danh ở CA): muốn đổi phải "Quên thiết bị" (app) hoặc `sshtrust unenroll` (CLI: tự thu hồi thiết bị ở CA rồi xóa khóa cục bộ; CA lỗi thì giữ khóa, `--local` chỉ xóa cục bộ) rồi enroll lại — thiết bị mới có khóa mới nên cần admin duyệt lại. `sshtrust logout --forget-device` chỉ xóa cục bộ, không thu hồi ở CA. `logout` thường giữ khóa. CLI chọn loại khóa lúc enroll theo `SSHTRUST_KEY_PROTECTION` (`software` tắt Secure Enclave, `secure_enclave` ép dùng và không rơi về); `SSHTRUST_SE_HELPER` (đường dẫn tuyệt đối) ghi đè nơi tìm `sshtrust-se`, chỉ để test hoặc triển khai tùy biến.
- Chưa có attestation thật nên CA ghi `attested=false` và đối xử như khóa phần mềm (mục 5): chỉ nối Secure Enclave thì **không** mở được prod. Muốn mở prod trước khi có verifier thì quản trị viên xác nhận thủ công (mục 3.1).
- **Rủi ro còn lại** (đã rà soát, chấp nhận ở giai đoạn này; kẻ tấn công chạy mã cùng UID nhưng không chạm được cảm biến):
  - Blob `device_se`/`id_se` dùng được từ mọi binary CryptoKit cùng UID, nên `sshtrust-se` không phải ranh giới bảo mật. Chốt chặn thật là hộp xác thực khi ký. Vì vậy helper chỉ ký thông điệp đúng miền của từng role (PoP cho `device`, userauth cho `user`) và hộp xác thực nêu rõ thao tác, nhưng kẻ cùng UID vẫn có thể gọi thẳng CryptoKit và dựa vào việc người dùng bấm duyệt nhầm.
  - Kẻ cùng UID có thể thay `device_se` bằng khóa Secure Enclave tạo với `[.privateKeyUsage]` (không đòi xác thực); CryptoKit không cho kiểm access control của blob. Khi thiết bị đã được xác nhận phần cứng, khóa mới có public key khác nên không trùng khóa đã xác nhận và CA coi là khóa phần mềm: rủi ro này chỉ còn với thiết bị chưa xác nhận. Cùng UID thường cũng thay được chính binary `sshtrust`, nên chưa có biện pháp riêng.
  - Agent của CLI và của app chỉ kiểm UID của peer, không kiểm PID: kiểm PID làm hỏng `ssh -J`, `ssh -f` và ControlMaster. Trong lúc agent chạy, tiến trình cùng UID có thể xin ký một yêu cầu userauth hợp lệ cho chứng chỉ đang nạp (hộp xác thực vẫn hiện). Agent chỉ ký userauth cho đúng chứng chỉ đã nạp, có giới hạn gói, timeout và số kết nối.
  - CLI luôn thêm `ForwardAgent=no`, app cũng vậy: agent ký bằng khóa cần xác thực không được chuyển tiếp sang server.

## 3. CA đối xử với từng loại thế nào

`key_protection` trong yêu cầu đăng ký (`POST /v1/devices`) chỉ là **khai báo**. CA gọi bộ xác minh attestation rồi lưu `attested`. Thiết bị được coi là **khóa phần cứng** khi và chỉ khi:

```
attested = true  VÀ  key_protection ≠ software  VÀ  key_protection hợp lệ
```

(`policy.HardwareBacked`, `internal/policy/policy.go`). Mọi thiết bị khác là **khóa phần mềm**, dù đã khai `tpm` hay `secure_enclave`. `attested` đến từ bộ xác minh attestation (`attestation_method=platform`) hoặc, khi `policy.admin_attestation` bật, từ quản trị viên (`attestation_method=admin`, mục 3.1). Ngoài ra chỉ chứng chỉ trên **chính khóa thiết bị** mới được hưởng (`policy.HardwareBackedKey`).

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

### 3.1. Xác nhận phần cứng thủ công bởi quản trị viên

Khi chưa có verifier attestation thật, quản trị viên có thể đánh dấu một thiết bị là khóa phần cứng sau khi tự kiểm bằng cách ngoài hệ thống (ví dụ xem trực tiếp máy, hoặc đối chiếu inventory MDM). Đây là **tin quản trị viên thay cho bằng chứng phần cứng**: CA không chứng minh được khóa nằm trong chip.

- **Mặc định tắt:** `policy.admin_attestation: false`; `configs/ca.prod.example.yaml` giữ `false` cho tới khi chủ hệ thống chủ động bật. Tắt thì endpoint trả 403.
- **Endpoint:** `POST /v1/admin/devices/{id}/attest` với `{"note": "..."}` và `DELETE /v1/admin/devices/{id}/attest` để rút lại (cần vai trò admin, như `approve`).
- **Điều kiện:** thiết bị đang `active`; `key_protection` ≠ `software` (không xác nhận được thiết bị khai khóa phần mềm); `note` bắt buộc, tối thiểu 10 ký tự (nói rõ đã kiểm bằng cách nào); **quản trị viên không được xác nhận thiết bị của chính mình** (tách nhiệm vụ).
- **Lưu và audit:** thiết bị ghi `attested=true`, `attestation_method=admin`, `attested_by`, `attested_at`, `attestation_note`. Audit `device.attest` và `device.unattest` ghi admin, thiết bị, vân tay khóa thiết bị và ghi chú. Thu hồi thiết bị (`device.revoke`) vẫn là cách cắt quyền nhanh nhất.
- **Gắn với khóa:** chỉ chứng chỉ trên chính khóa thiết bị mới được hưởng (`HardwareBackedKey`). Thiết bị enroll lại bằng khóa mới là thiết bị mới, mất xác nhận.
- **Không ghi đè bằng chứng thật:** thiết bị đã `attestation_method=platform` thì thao tác này bị từ chối; về sau verifier thật thay thế cách này. Admin portal hiển thị "xác nhận thủ công" khác với "đã xác minh".
- **Lưu trữ tách khỏi `attested`:** cột `attested` chỉ có nghĩa "attestation của nền tảng" (`platform`); xác nhận admin chỉ ghi `attestation_method=admin` (+ `attested_by/at/note`) và **không** bật `attested`, nên một bản CA cũ (không biết cờ) khi rollback vẫn đọc thiết bị đó là khóa phần mềm. Policy suy ra trạng thái hiệu lực (`EffectiveAttested`: `platform`, hoặc `admin` khi cờ bật). `DeviceResponse.attested` trả giá trị hiệu lực này, `attestation_method` cho biết nguồn. `device_fingerprint` (SHA-256 khóa thiết bị) và `serial` chỉ có ở dạng admin để quản trị viên đối chiếu trước khi xác nhận.
- **Công tắc ngắt:** `admin_attestation: false` thì policy **bỏ qua mọi xác nhận admin đã có** (thiết bị lại là khóa phần mềm), không chỉ chặn endpoint; `DELETE` vẫn dùng được khi cờ tắt. Khi cờ bật CA ghi cảnh báo lúc khởi động. Khi CA **khởi động với cờ tắt**, nó thu hồi mọi chứng chỉ còn hạn của thiết bị xác nhận thủ công (xác nhận vẫn được giữ; audit `device.attest_revoked_policy`, hỏng thì CA dừng); các bản CA chạy chồng nhau chỉ cắt xong sau khi từng bản khởi động lại.
- **`enforce` không lỏng hơn:** `require_attestation: enforce` chỉ nhận `platform`; cấu hình vừa `enforce` vừa `admin_attestation: true` bị từ chối lúc khởi động.
- **Gỡ xác nhận thu hồi chứng chỉ:** `DELETE` thu hồi mọi chứng chỉ còn hạn của thiết bị (có thể đang mang principal prod), trong cùng giao dịch. Chạy song song với `/v1/ssh/sign` (R2-02): bước kiểm lại sau khi ghi cert đọc thiết bị bằng `SELECT ... FOR SHARE` (`GetDeviceForRecheck`), nên nó chờ giao dịch gỡ xác nhận đang giữ khóa dòng rồi thấy trạng thái mới (từ chối và thu hồi cert vừa cấp); nếu nó chạy trước thì cert đã commit và lệnh thu hồi của `DELETE` thấy cert đó. Không còn cửa sổ mà cert mang quyền phần cứng thoát cả hai. Admin khác xác nhận lại thì thay thế xác nhận cũ, audit ghi người trước.
- **Ghi chú:** cắt khoảng trắng, 10 đến 500 ký tự Unicode, một dòng, không ký tự điều khiển hay ký tự định dạng (bidi, zero-width), và có tối thiểu 10 chữ cái hoặc chữ số (ký tự lấp đầy như U+3164, dấu kết hợp, ký hiệu không tính, để ghi chú không trông như trống). Luật chữ/số kiểm ở server và cả hai store; DB chỉ CHECK độ dài. `POST` cần đăng nhập gần đây như `approve`; `DELETE` thì không (chỉ rút quyền). Mã lỗi: `admin_attestation_disabled`, `self_attest`, `device_not_active`, `software_key`, `platform_attested`, `not_admin_attested`. Ghi chú chỉ có ở endpoint admin, chủ thiết bị không thấy.
- Quyền vào prod vẫn theo `sensitive` (cần step-up MFA, TTL `sensitive_ttl`) và grant: xác nhận phần cứng chỉ gỡ luật "không cấp cho khóa phần mềm".
- **Rủi ro còn lại:** một tài khoản admin bị chiếm có thể mở prod cho thiết bị khóa phần mềm của người khác (không cho thiết bị của chính mình). Tách nhiệm vụ dựa trên `sub` Keycloak: một người có hai tài khoản vẫn lách được. Giảm thiểu: đăng nhập lại, audit đủ trường (kể cả bị từ chối), công tắc ngắt, ưu đãi chỉ cho chứng chỉ trên đúng khóa thiết bị.
- **Triển khai:** áp migration `0010` trước rồi mới chạy CA mới.

### 3.2. Thu hồi và xoá hẳn thiết bị bởi quản trị viên

Thu hồi (`POST /v1/devices/{id}/revoke`, chủ thiết bị hoặc admin; CLI `sshtrust unenroll`) giữ lại bản ghi `revoked`. Xoá hẳn (`DELETE /v1/admin/devices/{id}`, chỉ admin qua admin portal) bỏ bản ghi khỏi danh sách thiết bị, dùng khi dọn thiết bị cũ, mất máy hay khóa lộ.

- **Một giao dịch nguyên tử:** chưa `revoked` thì thu hồi trước — mọi chứng chỉ còn hạn của thiết bị vào KRL; xoá grant riêng của thiết bị (`subject_type=device`); xoá bản ghi thiết bị; ghi "bia mộ" (`deleted_devices`: id, chủ, tên, vân tay khóa, admin xoá, thời điểm). Lỗi giữa chừng thì không có gì đổi.
- **KRL không mất serial:** bản ghi chứng chỉ (`issued_certs`) không bị xoá; KRL dựng từ đó (`revoked` và chưa hết hạn), nên serial đã thu hồi ở lại KRL tới khi chứng chỉ hết hạn dù thiết bị không còn. Migration `0011` bỏ khóa ngoại `issued_certs.device_id → devices` (không cascade). Một chứng chỉ được cấp song song đúng lúc xoá được quét thu hồi thêm một lượt sau khi giao dịch commit; xin chứng chỉ sau đó bị từ chối (`unknown device`).
- **Khóa bị loại vĩnh viễn:** ID thiết bị suy ra từ khóa công khai, nên bia mộ làm CA từ chối enroll lại **đúng khóa đó** (409 `device_deleted`, audit `device.enroll` denied), kể cả bởi người dùng khác. Lý do: thiết bị thường bị xoá vì mất máy hay lộ khóa; nếu cho enroll lại, khóa đó quay về như một thiết bị `pending` "mới" và mọi thứ gắn với ID cũ (grant tạo đúng lúc xoá, chứng chỉ cũ) có thể sống lại khi được duyệt. Chủ thiết bị xoá khóa cục bộ (`sshtrust unenroll --local`, hoặc "Quên thiết bị" trên app) rồi enroll bằng **khóa mới**: thiết bị mới, `pending`, cần duyệt lại, không mang theo grant thiết bị hay xác nhận phần cứng cũ.
- **Quyền:** thao tác nguy hiểm như `approve`/`attest` (đăng nhập gần đây, token client nâng quyền nếu cấu hình; token CLI ⇒ 403). Quản trị viên **không xoá được thiết bị của chính mình** (403 `self_delete`, tách nhiệm vụ như `attest`): xoá hẳn xoá bản ghi khỏi registry và loại khóa, nên cần người thứ hai; tự cắt quyền thì dùng thu hồi. Chỉ cần cắt quyền nhanh thì dùng thu hồi (không cần đăng nhập lại).
- **Audit giữ nguyên:** mọi sự kiện cũ của thiết bị còn nguyên; thêm `device.delete` (admin, chủ thiết bị, tên, vân tay, `previous_status`, `previously_revoked`, `revoked_certs`, `deleted_grants`), kể cả khi bị từ chối. Gọi lại sau khi đã xoá ⇒ 404.
- **Triển khai:** áp migration `0011` trước rồi mới chạy CA mới. CA cũ vẫn chạy được trên schema mới nhưng không kiểm bia mộ, nên chỉ xoá thiết bị khi mọi bản CA đã lên bản mới (nếu không, bản cũ có thể nhận enroll lại khóa vừa xoá; thiết bị đó vẫn `pending`, cần duyệt).

### 3.3. Principal cũ (legacy) và quy tắc tên

Principal cũ là tên nhóm Keycloak ngay dưới `policy.group_prefix` và claim tùy chọn `ssh_principals`. Chúng **không** đi qua grant, nên tên phải chặt, nếu không một nhóm/claim đặt tên lạ sẽ lách luật `sensitive`/`software_key_denied` (so khớp glob nguyên chuỗi) rồi bị Vault tách ra nhiều principal (CA nối danh sách bằng dấu `,`; tên `dev,prod-web` thành `dev` + `prod-web`, tên `dev,root` thành `dev` + `root`).

- **Chỉ nhận** tên khớp `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` (`policy.ValidLegacyPrincipal`). Tên khác (chứa `,`, `:`, khoảng trắng, glob `*?[`, ký tự điều khiển, rỗng, quá 64 ký tự) bị bỏ qua, không lỗi: người dùng chỉ không nhận principal đó. Áp cho cả nhóm lẫn `ssh_principals`.
- **Chiều sâu:** `IssueUser`/`IssueHost` của cả hai bộ ký (local, Vault) từ chối principal/hostname rỗng, chứa `,`, khoảng trắng hay ký tự điều khiển, kể cả khi policy sai.
- **`root` luôn nhạy cảm và chỉ cho khóa phần cứng**, kể cả principal cũ `root` (nhóm `/ssh/root` hay claim): cần step-up MFA, TTL `sensitive_ttl`, bị loại với khóa phần mềm, không phụ thuộc `policy.sensitive`/`software_key_denied` có liệt kê `root` hay không (như account `root` của server trong grant).

### 3.4. Extension của chứng chỉ người dùng

Mặc định chứng chỉ có `permit-pty`, `permit-agent-forwarding`, `permit-port-forwarding`. Chứng chỉ có **bất kỳ principal nhạy cảm** (prod, `root`, `policy.sensitive`) **không** có `permit-agent-forwarding` (agent chuyển tiếp sang server prod cho phép kẻ có root ở đó ký thay người dùng); `permit-port-forwarding` được giữ vì các luồng làm việc hợp lệ (tunnel DB) và đã bị chặn bằng grant/prod. Muốn tắt cả port-forwarding trên prod thì đặt `AllowTcpForwarding no` ở sshd của node. `Decision.Sensitive` mang cờ này từ policy sang server.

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
| Xoá hẳn thiết bị, bia mộ khóa | `internal/server/devicedelete.go`, `internal/registry/device_delete.go`, migration `0011` |
| Cấu hình | `policy.software_key_ttl`, `software_key_denied`, `require_attestation`, `admin_attestation` trong `configs/ca.*.yaml` |
| Keystore client | Go: `internal/agent/keystore.go`; Apple: `apple/` (`KeyStore.swift`, `SoftwareKeychainKeyStore.swift`, `SecureEnclaveKeyStore.swift`) |
| Hợp đồng API | `api/openapi.yaml` (`key_protection`, `attestation`, `hardware_key_required`) |
| Tên principal cũ, extension chứng chỉ (mục 3.3, 3.4) | `internal/policy/policy.go` (`principalsFor`, `ValidLegacyPrincipal`), `internal/ca/ca.go` (`UserExtensions`, `checkNames`) |
| Xác minh chứng chỉ Vault trả về (mục 8) | `internal/ca/vault.go` (`verifyCert`) |
| KRL User CA và Host CA, thu hồi host cert, mốc xoay secret node (mục 9) | `internal/server/krl.go`, `internal/server/server.go` (`hostSign`, `recheckHostSign`), `internal/registry` (`RevokeHostCerts`, `RevokeHostSerial`, `RevokedHostSerials`, `RotateNodeClient`, `GetServerForRecheck`), `internal/policy/host.go` (`NodeTokenPredatesRotation`, `NodeTokenRotationSkew`), `internal/authn/keycloak.go` (`IssuedAt`), `internal/keycloakadmin` (`PurgeRotatedSecret`), migration `0017` |
| Grant theo role Keycloak (mục 7) | `internal/policy/access.go` (`GrantRoles`, `AccessSubjects`), `internal/registry/access.go` (`ValidRoleName`, `ReservedRole`), `internal/authn/keycloak.go` (`parseRealmRoles`), migration `0014` |

## 7. Grant theo role Keycloak (`subject_type=role`)

Bên cạnh `user`, `group` và `device`, grant có thể cấp cho một **realm role** của Keycloak: `subject_type: role`, `subject` = tên realm role (claim `realm_access.roles` của access token). Grant role khớp khi token của người dùng mang **đúng** role đó (so khớp chính xác, phân biệt hoa thường, không glob).

- **Cùng luật với grant group, không yếu hơn:** chỉ quyết định *ai* được principal `<server>:<account>`; mọi luật còn lại tính theo server/account, không theo nguồn grant: `sensitive` (prod, `root`, `policy.sensitive`) ⇒ step-up MFA (`acr`) và TTL `sensitive_ttl`; prod và `policy.software_key_denied` ⇒ loại cho khóa phần mềm; hạn của grant giới hạn TTL; kiểm thiết bị, proof-of-possession, đăng nhập lại cho admin như cũ. `KeyID` (`<preferred_username>@<device-id>`) và định dạng principal không đổi; realm role **không** bao giờ thành principal cũ (chỉ nhóm dưới `group_prefix` và `ssh_principals` mới là principal cũ).
- **Chỉ realm role.** Client role (`resource_access`) chưa dùng để cấp quyền SSH: role của client trong token phụ thuộc client nào đăng nhập (`azp` của CLI, app di động, portal khác nhau), nên cùng một người có quyền khác nhau tùy ứng dụng và portal không hiển thị đúng được. Tên realm role cấm dấu `:`, để dành dạng `<client>:<role>` nếu sau này cần.
- **Tên hợp lệ:** khớp `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` (tối đa 128 ký tự, không khoảng trắng, không `/`, không `:`).
- **Role bị cấm cấp** (CA từ chối tạo grant, DB có CHECK, và policy bỏ qua dù token có): `offline_access`, `uma_authorization` và mọi `default-roles-*` (không phân biệt hoa thường). Keycloak gán các role này cho **mọi** người dùng, nên grant cho chúng tương đương cấp quyền cho cả realm.
- **Cẩn thận role tổng hợp (composite):** token chứa role hiệu lực, kể cả role con của composite. Thêm một role vào `default-roles-<realm>` là cấp nó cho mọi người dùng; CA không phát hiện được việc này.
- **Các đường mở rộng ngầm (ai sửa được chúng là gián tiếp cấp được quyền SSH):** CA chỉ thấy role hiệu lực trong token, không biết role đến từ đâu. Ngoài gán role trực tiếp cho người dùng, một người có thể mang realm role qua:
  - **Role mapping của group:** role gán cho **bất kỳ** group nào người dùng thuộc về (kể cả group cha, và group **nằm ngoài** `group_prefix` — `group_prefix` chỉ giới hạn grant `group` và principal cũ, không giới hạn role) đều vào token.
  - **Mapper của Identity Provider:** mapper "Hardcoded role" hay "Advanced claim to role" (và các mapper role khác) của IdP liên kết (Google, Azure AD, SAML…) gán role cho người dùng đăng nhập qua IdP đó, có khi dựa trên claim do bên ngoài kiểm soát.
  - **Role tổng hợp:** thêm role SSH làm role con của một composite (kể cả `default-roles-<realm>`) cấp nó cho mọi người mang composite. Scope mapping khai composite thì role con cũng lọt vào token dù không khai riêng.

  Vì vậy quyền quản lý group, role mapping, IdP và mapper của IdP, composite role trong realm tương đương quyền cấp SSH cho mọi grant role. Chỉ giao các quyền đó (`manage-users`, `manage-realm`, `manage-identity-providers`…) cho người được phép cấp SSH, và rà định kỳ role mapping của các role có grant.
- **Đưa role vào token (quy tắc bắt buộc):** client mà người dùng đăng nhập để xin chứng chỉ (CLI, app; trong realm dev là `sshtrust-client`) dùng **một client scope riêng** chỉ có đúng mapper "User Realm Role" (claim `realm_access.roles`); **không** dùng client scope `roles` có sẵn (scope đó còn mang client role vào `resource_access` và audience, và bị client khác dùng chung) và **không** bật `fullScopeAllowed` (bật thì mọi realm role của người dùng vào token). Với `fullScopeAllowed=false`, token chỉ chứa các realm role đã khai trong **Scope mapping** của client (hoặc của client scope); role chưa khai thì không có trong token và grant không khớp.
- **Scope mapping là bộ lọc tiện dụng, KHÔNG phải kiểm soát bảo mật:** nó giữ token gọn và tránh role không liên quan vô tình khớp grant, nhưng không chặn được ai tự gán role: người sửa được scope mapping, role mapping của group, IdP hay composite (xem trên) vẫn đưa được role vào token. Kiểm soát thật là ai được tạo grant role trên CA (admin, audit `grant.create`) và ai quản lý role mapping trên Keycloak.
- **Claim `realm_access` sai kiểu:** CA đọc `realm_access` tách khỏi các claim khác. `realm_access` không phải object (chuỗi, mảng, số), `roles` không phải mảng, hoặc **bất kỳ** phần tử nào của `roles` không phải chuỗi ⇒ CA coi như token **không có realm role nào** (bỏ cả danh sách, fail-closed: không đoán phần nào đáng tin) và ghi log WARN; token vẫn hợp lệ cho các claim khác (người dùng, group, `resource_access`), nên grant `user`/`group`/`device` vẫn dùng được. `realm_access` vắng hoặc `null`, hay `roles` vắng/`null` ⇒ không role, không log.
- **Audit `cert.issue`:** ngoài `principals`, detail ghi nguồn quyền: `via` (principal → nguồn thắng: `user`, `device`, `group:<g>`, `role:<r>`, hoặc `legacy:group:<g>`/`legacy:claim` cho principal cũ), `grant_ids` (mọi grant tạo nên principal trong chứng chỉ), `matched_groups`/`matched_roles` (group dưới `group_prefix` và realm role đã lọc thực sự góp vào chứng chỉ, không phải toàn bộ role của token). Mỗi danh sách/bảng tối đa 32 phần tử; vượt thì cắt và đặt `<tên>_truncated: true`.
- **Giới hạn đã biết (L1, chưa sửa):** `/v1/ssh/sign` chưa kiểm `azp` thuộc danh sách client người dùng được phép. Mọi client trong realm cấp được access token có `aud: sshtrust-ca` đều dùng được token của mình để xin chứng chỉ; nếu client đó có scope mapping rộng hơn (hoặc `fullScopeAllowed`), token mang thêm realm role và khớp thêm grant role. Giảm thiểu tạm thời: chỉ client người dùng (và admin portal) có mapper audience `sshtrust-ca`.
- **Thu hồi:** xóa grant role thu hồi mọi chứng chỉ còn hạn mang principal đó của **mọi** người dùng (như grant group, vì CA không biết ai giữ role). Gỡ role khỏi người dùng trên Keycloak chỉ chặn cấp mới; chứng chỉ đã cấp còn hiệu lực tới hết hạn (TTL ngắn) như với group.
- **Hiển thị:** `GET /v1/servers` trả `via: "role:<tên>"`; thứ tự ưu tiên `user`, `device`, `group:*`, `role:*`. `GET /v1/admin/users/{username}/access` không liệt kê grant role (CA chỉ biết role khi người dùng xuất trình token), như group. Lọc `GET /v1/admin/grants?subject_type=role[&subject=<tên>]`. Audit `grant.create`/`grant.delete` ghi `subject_type=role`, `subject=<tên>` như group. Seed cấu hình nhận `subject_type: role`.
- **Triển khai:** áp migration `0014` trước rồi mới chạy CA mới. CA cũ đọc được bảng nhưng không khớp grant role (không cấp thêm quyền).

## 8. Xác minh chứng chỉ do Vault trả về

CA không tin Vault bằng mù quáng: sau mỗi lần ký, `VaultIssuer` (`verifyCert`) kiểm chứng chỉ trả về rồi mới giao đi; sai một điều kiện là lỗi (500, log ERROR) và **không** trả chứng chỉ nào:

- khóa công khai trong chứng chỉ đúng khóa đã yêu cầu; `CertType` đúng (user/host);
- chứng chỉ người dùng: `KeyId` đúng `<preferred_username>@<device-id>` đã gửi (host cert: Vault tự đặt `KeyId`, không ghim);
- `ValidPrincipals` đúng **tập** principal/hostname đã yêu cầu (không thừa, không thiếu; thứ tự và trùng lặp không quan trọng);
- khóa ký (`SignatureKey`) đúng khóa CA đã nạp lúc khởi động (User CA cho cert người dùng, Host CA cho cert host) và chữ ký hợp lệ;
- `ValidBefore` không quá `now + TTL yêu cầu + 2 phút` (Vault role có `max_ttl`/`ttl` khác không làm cert sống lâu hơn policy), và chưa hết hạn; `ValidAfter` không ở tương lai quá 2 phút;
- critical options và extensions **đúng bằng** những gì CA đã gửi (cert người dùng: `source-address` nếu có, extensions của mục 3.4). CA luôn gửi `extensions` khác rỗng (ít nhất `permit-pty`), nên `default_extensions` của role Vault không có tác dụng: Vault chỉ dùng giá trị mặc định khi yêu cầu không có extension, và CA không bao giờ gửi như vậy. `deploy/vault/setup.sh` đặt `default_extensions {"permit-pty": ""}` cho role người dùng; giá trị đó vô hại và đã được kiểm. Nhưng role **không** được đặt `default_critical_options` hay `default_extensions` mà CA có thể không gửi: nếu Vault cộng thêm giá trị mặc định vào cert thì cert khác những gì CA đã gửi và bị từ chối (verifyCert so khớp chính xác). Cert host không mang critical option hay extension nào.
- `Serial` khác 0: `ssh-keygen -k` từ chối spec `serial: 0` ("revoke serial failed"), một serial 0 trong KRL làm hỏng cả KRL của CA đó. `verifyCert` coi serial 0 là lỗi (500, log ERROR, không trả cert), bộ ký local không bao giờ sinh serial 0, và cả hai store từ chối ghi cert có serial 0 (`RecordCert`, `RecordHostCert`). Chiều sâu: `BuildKRL` bỏ qua serial 0 và log ERROR thay vì làm hỏng cả KRL.

Cấu hình bị từ chối lúc khởi động (`config.Validate`): `signer.type` khác `local`|`vault` (không còn rơi về `local`), `signer.vault.user_mount` = `host_mount`, `signer.local.user_ca_key` = `host_ca_key`. `VaultIssuer.Init` và `NewLocalIssuer` cũng từ chối khi hai khóa CA lấy về là **cùng một khóa**: một khóa không được vừa là User CA vừa là Host CA (tách hai khóa để lộ hoặc xoay khóa này không kéo theo khóa kia, và để `@cert-authority` của client không tin nhầm).

## 9. Thu hồi chứng chỉ host, KRL của Host CA

Chứng chỉ host (`host_certs`) có cờ `revoked` từ migration `0002`; từ API 0.13.0 CA đặt cờ này và phát KRL của **Host CA**.

- **Khi nào thu hồi** (cùng giao dịch với thay đổi server, mọi cert host còn hạn có `hostnames` chứa hostname **cũ** của server, hoặc do `node_client` **cũ** của server xin; so khớp hostname không phân biệt hoa thường): xóa server (`DELETE /v1/admin/servers/{id}`); đổi `hostname`; đổi hoặc bỏ `node_client`. Xoay secret của client node (`POST .../node-client/rotate-secret`) thu hồi cert host do client đó xin, vì secret cũ có thể đã lộ (kẻ giữ secret xin được cert cho khóa của hắn); thu hồi này chạy sau khi Keycloak đã xoay, lỗi thì audit `revoke_host_certs_failed` và log ERROR nhưng secret mới vẫn được trả (khi đó mốc xoay dưới đây cũng chưa ghi: **xoay lại** secret). Số cert thu hồi nằm trong `revoked_host_certs` của phản hồi và audit.
- **Token cũ sau khi xoay secret (R2-01):** access token đã cấp bằng secret cũ vẫn hợp lệ offline (chữ ký JWKS) tới `exp`, nên chỉ thu hồi cert chưa đủ: kẻ giữ secret cũ vẫn xin được cert host mới ngay sau đó. Vì vậy CA ghi **mốc xoay** `servers.node_client_rotated_at` (migration `0017`, NULL = chưa từng xoay) trong **cùng giao dịch** với việc thu hồi cert host, rồi từ chối token của client đó có `iat` **không lớn hơn mốc + `NodeTokenRotationSkew`** (60 giây; so theo giây, mốc làm tròn xuống; biên chỉ lệch về phía chặt, xem dưới) ở `POST /v1/hosts/sign`, `GET /v1/node/principals` và `POST /v1/node/events`: 403, thông điệp "token cấp trước khi xoay secret của client node; hãy xin token mới bằng secret mới", audit `host_cert.deny` ghi lý do. Token thiếu `iat` bị coi là cấp trước (fail closed) nhưng chỉ với server đã từng xoay; server chưa xoay không bị ảnh hưởng. **Lệch đồng hồ, cả hai chiều (R3-01):** `iat` do đồng hồ Keycloak đặt còn mốc do đồng hồ CA đặt. (a) Keycloak **chậm** hơn CA: token mới cấp ngay sau lúc xoay có `iat` nhỏ hơn mốc nên bị từ chối cho tới khi đồng hồ Keycloak qua mốc. (b) Keycloak **nhanh** hơn CA một khoảng `d`: token cũ cấp ngay trước lúc xoay có `iat` tới `mốc + d`; so thẳng `iat <= mốc` sẽ để nó lọt (sống tới `exp`, và cert host xin bằng nó ghi sau lượt thu hồi nên không lên KRL, sống tới `host_ttl`). Vì vậy CA từ chối `iat <= mốc + 60s` (`policy.NodeTokenRotationSkew`): chặn được token cũ khi Keycloak nhanh hơn CA tới 60 giây (giá trị đủ rộng cho đồng hồ chạy NTP, nơi lệch cỡ mili giây, và cho máy mất đồng bộ nhẹ; đủ hẹp để cái giá là token **mới** bị từ chối ≲ 60 giây đầu sau lúc xoay, vì admin còn phải đưa secret mới cho node, và node chỉ cần xin lại token). Hệ quả: node lấy token mới trong 60 giây đầu sau khi xoay sẽ nhận 403 (node đã thử lại một lần; lần gia hạn kế tiếp sẽ thành công), không lệch về phía dễ dãi. Giới hạn: nếu Keycloak nhanh hơn CA **hơn 60 giây** thì token cũ vẫn có thể lọt; cả hai phải chạy NTP và nên cảnh báo khi lệch quá vài giây. Mốc chỉ tăng và gắn với một client như pin `sub`: đổi hoặc bỏ `node_client` thì xóa mốc (cert của client cũ đã bị thu hồi lúc đổi). Còn lại: xóa server rồi tạo lại với cùng `node_client`, hoặc gỡ `node_client` rồi gắn lại, xóa mốc nên token cũ (sống tối đa tới `exp`, vài phút) lại hợp lệ; nghi lộ secret thì xoay secret **sau** khi thao tác đó, và đặt `accessTokenLifespan` của client node ngắn.
- **Triển khai mốc xoay:** áp migration `0017` trước rồi mới chạy CA mới (CA mới đọc cột `node_client_rotated_at`; CA cũ chạy được trên schema mới nhưng không biết mốc nên không chặn token cũ: chỉ xoay secret khi mọi bản CA đã lên bản mới).
- **Realm có client policy `secret-rotation` (R3-03):** nếu realm bật executor `secret-rotation` (Keycloak ≥ 21), khi tạo lại secret Keycloak giữ secret cũ làm "rotated secret" còn hiệu lực trong thời gian ân hạn: kẻ giữ secret cũ vẫn xin được token **mới** (với `iat` lớn hơn mốc nên mốc xoay không chặn). Vì vậy ngay sau khi tạo lại secret (và **trước** khi ghi mốc, để mọi token cấp bằng secret cũ đều có `iat` không vượt mốc), CA gọi `DELETE /admin/realms/{realm}/clients/{id}/client-secret/rotated` (`keycloakadmin.PurgeRotatedSecret`, cùng quyền `manage-clients`, chỉ với client do CA tạo cho đúng server). Keycloak không có endpoint hoặc không có rotated secret (404, 405) thì bỏ qua. Lỗi khác (500, mạng, 401/403) **không** làm mất secret mới: CA log ERROR và ghi audit `node_client.rotate_secret` với `detail.rotated_secret_purge_failed = true` (kèm `rotated_secret_purge_error`), rồi vẫn trả secret mới; khi đó phải xử lý tay: vào Keycloak (client `<node_client>` → Credentials) xóa rotated secret, hoặc gỡ executor `secret-rotation` khỏi client policy của realm, hoặc xoay lại secret. Khuyến nghị cấu hình realm: **không áp client policy `secret-rotation` cho client node** (CA tự quản lý vòng đời secret của chúng).
- **Xóa mẫu host_allow không thu hồi cert (R2-06):** xóa mẫu `policy.host_allow` (qua `DELETE /v1/admin/host-allow`) hoặc bỏ rule `policy.hosts` rồi khởi động lại **chỉ chặn cấp cert mới**; cert host đã cấp theo mẫu đó vẫn hợp lệ tới hết `host_ttl` (tối đa 30 ngày mặc định). Cần cắt ngay thì đổi hostname/`node_client` của server hoặc xoay secret của client (thu hồi cert như trên), hoặc xóa server.
- **Hệ quả vận hành:** cert host của chính server còn dùng cũng bị thu hồi; node xin cert mới ở lần gia hạn kế tiếp (hoặc khi khởi động lại). Trong lúc đó client dùng KRL host sẽ từ chối host.
- **Phục vụ:** `GET /v1/krl` (User CA, như trước) và `GET /v1/krl/host` (Host CA; 404 nếu CA không có Host CA). Công khai, không token (KRL không chứa bí mật). Cả hai: KRL dựng bằng `ssh-keygen -k` được **cache 5 giây** trong bộ nhớ mỗi bản CA (một lần dựng phục vụ mọi request trong khoảng đó; **lỗi dựng cache 2 giây** để các request đang chờ dùng chung kết quả lỗi thay vì mỗi request dựng lại tuần tự; request chờ tới lượt dựng thì rời đi ngay khi client đã ngắt kết nối, và không dựng cho client đã đi) và **giới hạn tần suất theo IP** (`rate_limits.krl_per_minute`, mặc định 120, 429 kèm `Retry-After`, chung cho cả hai đường dẫn; khóa theo IP của client như `/install.sh`, xem mục 11). Thu hồi vì vậy có hiệu lực trên KRL muộn tối đa 5 giây ở mỗi bản.
- **`krl_version`:** như KRL User CA, `krl_version` = thời điểm dựng (unix giây), tăng đơn điệu; bên nhận chấp nhận version **bằng**, từ chối **nhỏ hơn** bản đã cài.
- **`host_pattern` và `@cert-authority`:** client lấy mẫu host từ `GET /v1/client-config` (`host_pattern`). Khi CA không công bố `host_pattern` (`expose_host_pattern: false`, hoặc host_allow lẫn `policy.hosts` đều rỗng, hoặc danh sách quá 1024 ký tự), client **không bao giờ** dùng `*` làm mặc định (`@cert-authority *` tin Host CA cho mọi host): nó không ghi dòng `@cert-authority` và không ép host cert; host chưa có cert vẫn dùng TOFU như thường. CA nên giữ `expose_host_pattern: true` và host_allow/`policy.hosts` khác rỗng.
- **Hợp đồng cho client (chưa cài, giao `desktop-client`/mobile sau):** CLI/app tải `GET <ca_url>/v1/krl/host` định kỳ (đề xuất mỗi 5–15 phút và khi chạy `sshtrust ssh`), kiểm `krl_version` không lùi, ghi file KRL cạnh `known_hosts`, và đặt `RevokedHostKeys <file>` cho `ssh` (OpenSSH nhận KRL; mục `serial` trong KRL khớp theo khóa CA của KRL nên áp cho cert ký bởi Host CA). Tải lỗi thì giữ KRL cũ và báo cảnh báo, không bỏ qua im lặng; quá hạn dài (đề xuất > 24 giờ) thì cảnh báo mạnh. Cho tới khi client cài việc này, thu hồi host cert chỉ có hiệu lực với bên nào tự dùng KRL host (KRL host ở đây là cơ chế, không phải thay cho `host_ttl` ngắn).
- **`hosts/sign` đua với thay đổi server (R3-02):** sau khi ghi cert (`RecordHostCert`), `POST /v1/hosts/sign` đọc lại các server liên quan (server có `node_client` = azp của token, hoặc có hostname trùng một hostname trong yêu cầu) bằng `SELECT ... FOR SHARE` (`GetServerForRecheck`; như recheck thiết bị R2-02) rồi so với bản đã dùng để quyết định. Xóa server, đổi `hostname`, đổi/bỏ `node_client` (hoặc sub ghim), hay xoay secret (mốc thay đổi, hoặc token thành cũ theo mốc mới) đều UPDATE/DELETE đúng dòng đó nên được tuần tự hóa: hoặc recheck thấy thay đổi, hoặc thay đổi chạy sau khi cert đã ghi và tự thu hồi nó. Thấy thay đổi thì CA thu hồi cert vừa ghi (`RevokeHostSerial`, lên KRL Host CA), audit `host_cert.deny` và trả 409 ("cấu hình server vừa thay đổi trong lúc cấp chứng chỉ host; hãy xin lại"); lỗi đọc lại cũng thu hồi (fail closed, 500). Còn lại: client chỉ có trong `policy.hosts` tĩnh mà chưa có server nào lúc quyết định, rồi admin tạo server mang `node_client` đó và xoay secret ngay trong cùng khoảnh khắc ký (hai thao tác admin, trong đó một thao tác cần đăng nhập gần đây, chen vào một request); giảm thiểu: `host_ttl` ngắn, và xoay/đổi hostname lại nếu nghi ngờ.

## 10. Rủi ro đã biết, chưa sửa

- **Proof enroll không gắn `sub`** (L5): `EnrollMessage` chỉ ký thời gian và khóa thiết bị, không ký `sub` của người đăng ký. Ai có chữ ký proof còn hạn (cửa sổ ngắn, và khóa thiết bị riêng không lộ) có thể dùng token của chính mình để đăng ký khóa đó; thiết bị vẫn `pending` cần admin duyệt và proof gắn với khóa, nên rủi ro thấp. Sửa đúng cách là đổi định dạng sang `sshtrust-enroll-v2` (thêm `sub`) kèm test vector mobile và kế hoạch tương thích client cũ; **chưa làm** (đổi PoP phải tăng hậu tố, xem `internal/api/types.go`).
- **Claim `typ`:** CA chỉ nhận access token Keycloak (`typ` = `Bearer`, kể cả token service account); ID token (`typ` = `ID`), refresh/offline token bị từ chối dù có `aud` đúng. Token thiếu `typ` cũng bị từ chối (fail closed).
- **Giới hạn TTL cấu hình:** `policy.default_ttl`, `sensitive_ttl`, `software_key_ttl` phải trong `1m..24h` (`config.Validate`); ngoài khoảng đó CA không khởi động. `auto_approve: true` ghi cảnh báo mỗi lần khởi động (chỉ dev).
- **Sau reverse proxy mà chưa đặt `http.trusted_proxies`** (M2): CA mặc định không tin `X-Forwarded-For`, nên sau Caddy mọi request mang địa chỉ container Caddy: rate limit theo IP (`/dl/*`, `/install.sh`, `/i/*`, `/v1/client-config`, `/v1/krl*`) thành một ngân sách chung cho cả Internet (một người ngoài vài chục request/phút làm mọi node/client nhận 429) và cột `remote_addr` của audit và chứng chỉ chỉ ghi IP Caddy. Production phải đặt `http.trusted_proxies` (mục 11); `configs/ca.prod.example.yaml` đặt sẵn IP ghim của Caddy trong compose prod của repo, và CA ghi WARN lúc khởi động khi `trusted_proxies` rỗng mà `public_url` là https và CA không tự bật TLS (tức có proxy đứng trước).
- **Khóa host trần đã TOFU vô hiệu hóa thu hồi host cert (R3, rủi ro đã chấp nhận):** thu hồi host cert đi theo **serial** (KRL của Host CA). Nếu `~/.ssh/known_hosts` của client đã có khóa host **trần** của host đó (TOFU từ trước khi chuyển sang host cert), kẻ giữ khóa host bị lộ chào thuật toán trần (không kèm cert) thì `ssh` khớp khóa trần trong `known_hosts` và `RevokedHostKeys` theo serial không áp dụng. Giảm thiểu: khi chuyển host sang host cert, xóa khóa trần cũ của các host thuộc `host_pattern` khỏi `~/.ssh/known_hosts`; hoặc, khi biết khóa host bị lộ, thu hồi cả **khóa** (KRL theo khóa) chứ không chỉ cert. Về sau có thể ép `HostKeyAlgorithms` chỉ nhận cert cho host khớp `host_pattern`; **chưa làm** vì sẽ chặn các host đang chuyển đổi chưa có cert.
- **App iOS chưa kiểm KRL Host CA (R3, rủi ro đã chấp nhận):** `SSHTrustTerminal` (`HostKeyVerifier`) chưa tải và kiểm KRL của Host CA, nên host cert đã bị thu hồi vẫn được app iOS chấp nhận tới hết `host_ttl` (mặc định 30 ngày, tối đa theo cấu hình; đặt `host_ttl` ngắn nếu dùng iOS cho host nhạy cảm). Các client khác: CLI Go có KRL; app macOS fail-closed (Connector từ chối khi chưa có KRL).

## 11. Triển khai sau reverse proxy: `http.trusted_proxies`

- **Cấu hình:** `http.trusted_proxies` trong `ca.yaml` là danh sách CIDR (`172.18.0.0/16`, `fd00::/8`) hoặc IP đơn (`172.18.0.2` = `/32`, `::1` = `/128`); mặc định rỗng = không bao giờ đọc `X-Forwarded-For`. `config.Validate` từ chối mục không phải CIDR/IP và `/0` (tin mọi địa chỉ = không có proxy).
- **Cách CA xác định client** (`internal/server/clientip.go`): chỉ khi peer TCP thuộc danh sách mới đọc `X-Forwarded-For` (mọi dòng header nối lại), duyệt từ **phải** sang trái và lấy phần tử đầu tiên **không** thuộc danh sách; phần bên trái do client tự ghi nên không bao giờ được đọc. Header hỏng (phần tử không phải IP trần, phần tử rỗng, quá 32 phần tử), vắng, hoặc toàn proxy tin cậy thì dùng địa chỉ peer. IPv4-mapped IPv6 gập về IPv4, zone bị bỏ; IPv6 khác gom theo `/64` cho rate limit.
- **Dùng ở đâu:** khóa rate limit theo IP, `remote_addr` của audit và `issued_certs`/`host_certs`, `consumed_ip` của install session, và log `remote` của lỗi xác thực.
- **Phía proxy:** Caddy phải ghi đè hoặc nối thêm `X-Forwarded-For` bằng IP peer mà Caddy thấy (mặc định của `reverse_proxy` khi Caddy không được cấu hình `trusted_proxies` cho nguồn đó: header của client bị thay bằng IP peer). Nếu có CDN/tunnel đứng trước Caddy (vd Cloudflare), phải cho Caddy tin dải của CDN (`trusted_proxies` của Caddy) **và** thêm cùng dải đó vào `http.trusted_proxies` của CA, nếu không CA thấy IP của CDN.
- **Điều kiện an toàn:** chỉ liệt kê proxy do bạn kiểm soát và đảm bảo client ngoài không tới được CA trực tiếp (cổng của CA chỉ mở trong mạng Docker/nội bộ). Peer không thuộc danh sách tự ghi `X-Forwarded-For` vẫn bị bỏ qua, nhưng một dải quá rộng (vd cả mạng công ty) cho mọi máy trong dải đó quyền đặt IP tùy ý ở phần header mà proxy tin cậy không ghi đè.
