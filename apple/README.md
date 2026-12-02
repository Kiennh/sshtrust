# SSHTrust cho Apple (macOS + iOS)

Giai đoạn 1: Swift package `SSHTrustKit` (dùng chung cho app macOS và iOS). Giai đoạn 2: app menu bar macOS trong `apple/macos`.

## Cấu trúc

```
apple/SSHTrustKit/
  Package.swift                 # macOS 13+, iOS 16+, không phụ thuộc bên thứ ba
  Sources/SSHTrustKit/
    SSHWire.swift               # đọc/ghi SSH wire (uint32/uint64/string/mpint)
    SSHPublicKey.swift          # khóa công khai ecdsa-sha2-nistp256, dạng authorized_keys
    PoP.swift                   # EnrollMessage/SignMessage + chữ ký SSH wire (khớp internal/api/types.go)
    KeyStore.swift              # protocol KeyStore / SigningKey / UserSigningKey, KeyProtection
    SoftwareKeychainKeyStore.swift  # khóa P-256 phần mềm (CryptoKit) trong Keychain
    SecureEnclaveKeyStore.swift # khóa P-256 trong Secure Enclave (CryptoKit), blob lưu Keychain, lỗi tiếng Việt
    Keychain.swift              # SecretStorage: Keychain thật + bản trong bộ nhớ cho test
    FileSecretStorage.swift     # SecretStorage bằng file (thư mục 0700, file 0600, ghi nguyên tử) cho blob Secure Enclave trên macOS
    TokenStore.swift            # TokenSet (không in token ra log) + KeychainTokenStore
    Models.swift                # Codable cho device, sign, MyServer/MyAccount, audit
    CAError.swift               # lỗi CA: `code` tiếng Anh, `userMessage` tiếng Việt
    CAClient.swift              # enroll, devices, sign, servers, audit/me, user.pub
    OIDC.swift                  # Authorization Code + PKCE, refresh, OIDCClient
    ASWebAuthenticationBrowser.swift  # gắn ASWebAuthenticationSession (iOS/macOS)
    SSHCertificate.swift        # đọc chứng chỉ OpenSSH: KeyID, principals, hạn dùng
    Servers.swift               # UsableAccounts / NeedsMFA / MatchServers ... như servers.go
  Tests/SSHTrustKitTests/
    Resources/pop_vectors.json  # bản sao của internal/api/testdata/pop_vectors.json
```

## App iOS (`apple/ios`)

SwiftUI, dựng bằng XcodeGen (`project.yml`), logic không UI trong package `SSHTrustiOSCore`. Xem `apple/ios/README.md`.

## App macOS (`apple/macos`)

```
Package.swift            # SPM: executable SSHTrust + sshtrust-se, library SSHTrustMacCore + SSHTrustSEHelper, test
Info.plist               # LSUIElement, URL scheme sshtrust, ATS chỉ cho phép mạng local
build-app.sh             # dựng build/SSHTrust.app (có Contents/Helpers/{sshtrust,sshtrust-se}), ký ad-hoc (không Developer ID, không notarize)
build-helper.sh          # dựng build/sshtrust-se (release, ký ad-hoc --identifier vn.evgcorp.sshtrust.se)
project.yml              # XcodeGen -> SSHTrustMac.xcodeproj (được commit): mở trong Xcode, ký bằng Personal Team
Base.xcconfig            # cấu hình chung của project; `#include?` Local.xcconfig (gitignore, chứa DEVELOPMENT_TEAM)
Local.xcconfig.example   # mẫu để điền Team ID
Sources/SSHTrustMacCore/ # logic không UI: AppModel (view-model), Stage/TrayStatus (state machine onboarding),
                         # SSHCommand (dựng/escape lệnh ssh), Connector (xin cert + mở Terminal),
                         # Backend (LiveBackend: Keycloak+CA+khóa), KeyStoreSelection (chọn SE/phần mềm, KeyStatus),
                         # SSHAgent (ssh-agent cho khóa Secure Enclave), Files (thư mục trạng thái, cache), Settings
Sources/SSHTrustSEHelper/# lõi của sshtrust-se (phân tích tham số, giao thức stdin/stdout) để test được
Sources/sshtrust-se/     # main.swift mỏng của binary phụ cho CLI Go
Sources/SSHTrust/        # SwiftUI: MenuBarExtra, cửa sổ chính (Trạng thái / Nhật ký / Cài đặt)
Tests/SSHTrustMacCoreTests/ Tests/SSHTrustSEHelperTests/
```

Build và chạy (cần stack dev: `make up`, và `127.0.0.1 keycloak` trong /etc/hosts):

```sh
cd apple/macos
swift test                 # unit test logic (không cần mạng/UI)
./build-app.sh             # -> build/SSHTrust.app
open build/SSHTrust.app    # icon xuất hiện trên menu bar
```

### Dựng bằng Xcode (ký Personal Team)

Ngoài `build-app.sh` (ký ad-hoc, vẫn là đường dự phòng), `apple/macos/SSHTrustMac.xcodeproj` dựng app có ký bằng danh tính
"Apple Development" của Personal Team (tài khoản Apple miễn phí). Project sinh từ `project.yml` bằng XcodeGen
(`brew install xcodegen`, rồi `cd apple/macos && xcodegen generate`); `.xcodeproj` được commit để mở được ngay, sửa `project.yml`
thì sinh lại. Project không sao chép mã: app dùng `Sources/SSHTrust`, còn `SSHTrustMacCore` và `SSHTrustSEHelper` lấy từ package
`Package.swift` cùng thư mục (nguồn của `swift test`), `SSHTrustKit` từ `../SSHTrustKit`.

Cách dựng và chạy:

1. Xcode, Settings, Accounts: đăng nhập Apple ID, sẽ có team "<tên> (Personal Team)".
2. `open apple/macos/SSHTrustMac.xcodeproj`, chọn scheme `SSHTrustApp`, target `SSHTrustApp`, tab Signing & Capabilities, chọn
   Team. Hoặc không bấm gì trong Xcode mà tạo `Local.xcconfig` (copy từ `Local.xcconfig.example`, đã gitignore) và điền
   `DEVELOPMENT_TEAM = <Team ID>`. Team ID là chuỗi 10 ký tự của team; số trong ngoặc ở tên danh tính "Apple Development: ... (XXXXXXXXXX)"
   là ID của chứng chỉ, không phải Team ID. Không ghi Team ID vào file được commit.
3. Run (Cmd+R) hoặc dòng lệnh:
   ```sh
   xcodebuild -project SSHTrustMac.xcodeproj -scheme SSHTrustApp -configuration Debug build DEVELOPMENT_TEAM=<Team ID>
   xcodebuild -project SSHTrustMac.xcodeproj -scheme SSHTrustApp -configuration Debug build CODE_SIGNING_ALLOWED=NO   # không ký
   ```
   Thiếu `Local.xcconfig` thì project vẫn dựng được (chỉ không ký nếu chưa chọn Team).

Ghi chú:
- Tên target/scheme là `SSHTrustApp` (sản phẩm vẫn là `SSHTrust.app`) và target helper là `SSHTrustSETool`, vì tên `SSHTrust` và
  `sshtrust-se` đã là product của package cục bộ: đặt trùng thì `xcodebuild -scheme SSHTrust` dựng nhầm executable trần của package.
- Helper `sshtrust-se` được dựng thành target riêng và nhúng vào `Contents/MacOS/sshtrust-se`, ký lại cùng danh tính với app.
  Cờ test `SSHTRUST_SE_POLICY=none` (tắt xác thực) chỉ có trong bản Debug: bản Release không chứa, kiểm bằng
  `strings -a .../SSHTrust.app/Contents/MacOS/sshtrust-se | grep SSHTRUST_SE_POLICY` (phải rỗng). Vì vậy không phát hành bản Debug.
- Không bật App Sandbox (app mở socket trong Application Support, chạy Terminal.app và `/usr/bin/ssh`). Hardened Runtime bật cho
  cả app và helper (helper ký và chạy được trên Secure Enclave dưới Hardened Runtime). Không có file entitlements.
- `Info.plist` dùng chung với `build-app.sh` (LSUIElement, URL scheme `sshtrust`, ATS chỉ cho phép mạng local).
- Cả hai đường ký đều không có attestation (xem mục Khóa).

Luồng: đăng nhập (ASWebAuthenticationSession, PKCE) -> đăng ký thiết bị (tên mặc định = tên máy, gửi
phiên bản macOS + serial như CLI) -> chờ admin duyệt (tự poll 5 giây) -> chọn `account@server` trên menu.
Duyệt thiết bị trong dev: duyệt trong admin portal, màn hình Thiết bị (xem `docs/vi/admin/access-management.md`; token CLI không gọi được `/v1/admin/*`).

**Chế độ nhẹ (mặc định của app macOS): app là giao diện của CLI `sshtrust` (Go).** App không tự giữ khóa/token nữa:
đăng nhập, enroll, unenroll, danh sách server, nhật ký và kết nối đều gọi `sshtrust` (`login`, `enroll --json`, `unenroll --yes`,
`servers --json`, `log --json`, `status --json`, và Terminal chạy `sshtrust ssh <account>@<server>`). Cấu hình, khóa, token, chứng chỉ
dùng chung với dòng lệnh: `~/.sshtrust/` (hoặc `SSHTRUST_HOME`; `config.json` là nguồn cấu hình, app chỉ ghi `ca_url`,
`device_id`, `key_protection`, xem "Cài đặt" bên dưới) và Keychain/Secure Enclave của CLI. Một máy = một thiết bị ở mỗi CA, dù bấm trên
app hay gõ lệnh.

**Nhiều CA (profile).** Mỗi CA là một profile: `~/.sshtrust/profiles.json` (do CLI ghi, app chỉ đọc) và thư mục
`~/.sshtrust/profiles/<tên>/` gồm `config.json`, token, khóa, chứng chỉ, cache server và `known_hosts` riêng. App đọc
`profiles.json`; khi file chưa có thì chạy `sshtrust ca list --json` để CLI tạo hoặc di trú trạng thái một-CA cũ. Mọi lệnh
của app nhắm một CA bằng `--ca <tên>` đặt SAU lệnh con (`sshtrust status --json --ca trust`; CLI từ chối `--ca` đứng trước
lệnh con). Danh sách server gộp từ mọi CA đang sẵn sàng, nhóm theo CA; CA chưa đăng nhập bị ẩn. Lệnh ssh mở trong Terminal và
chứng chỉ luôn đi qua CA của server đó. Tên thiết bị và ưu tiên Secure Enclave vẫn nằm ở UserDefaults của app (ưu tiên tắt → app đặt
`SSHTRUST_KEY_PROTECTION=software` khi enroll).
App tìm binary theo thứ tự: `SSHTRUST_BIN`, `Contents/Helpers/sshtrust` (do `build-app.sh` gói; không đặt ở `MacOS/` vì
macOS không phân biệt hoa/thường, trùng tên `SSHTrust`), `/usr/local/bin`, `/opt/homebrew/bin`, `~/.local/bin`, `~/go/bin`. Bản dựng từ
Xcode (`project.yml`) chưa gói `sshtrust`: cài vào một trong các chỗ trên hoặc đặt `SSHTRUST_BIN`. Mã `LiveBackend`/`Connector`/
`SSHAgent` (app tự giữ khóa) còn trong repo cho test; app macOS không khởi tạo `LiveBackend` và `SSHAgent` (`agent: nil`).
`LiveBackend` nhận issuer/client_id qua tham số `OIDCConfig`, không đọc từ Cài đặt. Đoạn "Kết nối" dưới đây mô tả cách cũ đó.

Cài đặt (tab Cài đặt): danh sách CA (chọn CA đang làm việc, đặt mặc định, xóa), form **Thêm CA** (địa chỉ https hoặc http
tới localhost, tên tùy chọn) và tùy chọn Secure Enclave. Thêm, đặt mặc định và xóa gọi `sshtrust ca add|default|remove`; xóa
hỏi "thu hồi thiết bị ở CA rồi xóa" hoặc "chỉ xóa trên máy". Địa chỉ một CA không đổi được: xóa rồi thêm lại. Keycloak (issuer),
Client ID và mẫu host của `known_hosts` không nhập tay: CLI gọi `GET <ca_url>/v1/client-config` và cache trong thư mục của CA
đó. Tab Trạng thái có ô chọn CA (khi có nhiều CA) và hiện issuer, client_id CLI đang dùng (chỉ đọc, ghi chú "(từ CA)").

Khi lưu, app ghi `config.json` của CA đang chọn chỉ với `ca_url`, `device_id`, `key_protection`; mọi khóa khác trong file (kể cả khóa lạ do CLI
thêm) được giữ nguyên. Ba khóa `issuer`, `client_id`, `host_pattern` do bản cũ ghi bị XÓA khi app ghi file và bị bỏ qua khi đọc:
CLI luôn lấy chúng từ CA. UserDefaults: các khóa `sshtrust.issuer`, `sshtrust.clientID`, `sshtrust.hostPattern` của bản cũ bị bỏ
qua khi đọc và xóa ở lần lưu đầu tiên. App không xóa ngầm khi khởi động.

CA chưa có `/v1/client-config` thì CLI báo lỗi khi đăng nhập (thiếu issuer); app không còn ô nhập để vượt qua, cần CA có endpoint này.

Kết nối: xin cert đúng principal `<server>:<account>` nếu chưa có cert còn >= 3 phút cho đúng khóa, ghi
`certs/<server>__<account>-cert.pub`, `id_ecdsa` (0600) và `known_hosts` vào
`~/Library/Application Support/SSHTrust/`, rồi mở Terminal.app chạy script `.command` (tự xóa) gọi
`/usr/bin/ssh`. Khóa phần mềm: `IdentityFile` + `CertificateFile` + `IdentitiesOnly=yes`, không dùng ssh-agent/ssh-add.
Khóa Secure Enclave: không ghi `id_ecdsa`; chứng chỉ được nạp vào ssh-agent do chính app phục vụ
(`<StateDir>/run/agent.sock`) và ssh chạy với `IdentityAgent=<sock>` + `IdentitiesOnly=yes` + `IdentityFile=<file chứng chỉ>`
(xem "Khóa" bên dưới). Mọi trường server từ CA được kiểm tra (`SSHCommand.validate`, cùng quy tắc `ValidServer` của Go) và từng
đối số được bọc nháy đơn; server không hợp lệ bị ẩn khỏi danh sách.

Lưu ý khi ký ad-hoc: mỗi lần build lại, chữ ký mã đổi nên Keychain có thể hỏi lại quyền truy cập
item `vn.evgcorp.sshtrust.*`. Khóa riêng của khóa phần mềm vẫn có bản ghi ra đĩa (0600) trong lúc đăng nhập;
đăng xuất xóa file này, chứng chỉ và cache.

## Khóa

Thiết kế gốc: [docs/vi/dev/keys.md](../docs/vi/dev/keys.md) (mục 2.1 cho Secure Enclave trên macOS). Mặc định app macOS và iOS chọn
Secure Enclave nếu máy có và người dùng không tắt "Ưu tiên Secure Enclave"; không thì dùng khóa phần mềm.
Luật chọn (`KeyStoreSelection.choose`, cùng cho iOS và macOS): thiết bị đã enroll giữ nguyên loại khóa đã ghi
(`AppSettings.keyProtection`), không tự đổi; muốn đổi phải "Quên thiết bị" rồi đăng ký lại.

- **Khóa phần mềm** (`key_protection=software`): ECDSA P-256 (CryptoKit), lưu Keychain
  (`AfterFirstUnlockThisDeviceOnly`, không đồng bộ iCloud).
- **Secure Enclave** (`key_protection=secure_enclave`): `SecureEnclaveKeyStore`, không cần entitlement hay Developer
  account, không chạy trên iOS Simulator. Khóa không xuất được. `attestation(for:)` trả nil vì App Attest cần tài khoản
  trả phí, nên **CA vẫn ghi `attested=false` và đối xử như khóa phần mềm** (TTL ngắn, không vào prod); nối SE không tự mở prod.
  CA chỉ coi là khóa phần cứng khi quản trị viên xác nhận thủ công thiết bị (docs/vi/dev/keys.md mục 3.1) hoặc có attestation thật, và
  chỉ ưu đãi cho chứng chỉ trên CHÍNH khóa thiết bị, nên:
  - **Một khóa cho cả thiết bị và SSH:** `SecureEnclaveKeyStore.userKey()` trả khóa thiết bị (`device_se`), không còn khóa
    `id_se` riêng. Xuất PEM luôn nil. `deleteAll()` vẫn xóa `id_se` cũ nếu còn. Thiết bị enroll bằng bản cũ: chứng chỉ trên
    `id_se` không còn khớp khóa (`SSHCertificate.covers`), nên lần xin kế tiếp tự xin chứng chỉ mới cho `device_se`.
    Áp dụng cả cho app iOS khi dùng Secure Enclave (cùng `SecureEnclaveKeyStore`).
  - Khóa này ký hai miền thông điệp khác nhau (PoP `sshtrust-enroll-v1\n`/`sshtrust-sign-v1\n` và userauth của ssh); helper và
    agent chỉ ký đúng miền, từ chối chéo.
  - iOS: blob khóa lưu Keychain; điều kiện ký `biometryCurrentSet` (mặc định không đổi).
  - macOS: blob lưu file 0600 trong `<StateDir>/se-keys/` (`FileSecretStorage`; không dùng Keychain vì chữ ký ad-hoc đổi
    mỗi lần build). Điều kiện ký chọn bởi `SecureEnclaveAccessPolicy.macOSDefault()`: `biometryCurrentSet` nếu có Touch ID
    dùng được, ngược lại `userPresence`. Mỗi lần ký (proof-of-possession lúc xin chứng chỉ; mỗi kết nối ssh) hiện hộp xác thực.
  - `SecureEnclaveAccessPolicy.none` (không xác thực) chỉ được biên dịch trong bản `DEBUG`; bản release không có đường bật.
    Bản debug của `sshtrust-se` đọc `SSHTRUST_SE_POLICY=none` để test tự động; `build-helper.sh` luôn dựng release và từ chối
    binary còn chứa cờ này.
- Ký bằng Personal Team (project Xcode) không đổi gì về attestation: App Attest cần tài khoản Apple Developer trả phí (capability),
  Personal Team không có, nên CA vẫn ghi `attested=false` và coi là khóa phần mềm. Khóa Secure Enclave qua CryptoKit không cần
  entitlement nên chạy giống nhau ở bản ký ad-hoc và bản ký Personal Team.
- `SigningKey.sign` là `async throws` để khóa phần cứng có thể đòi sinh trắc học.

### ssh-agent trong app macOS (`SSHAgentServer`)

Khóa Secure Enclave không xuất được nên `ssh -i` không dùng được. App phục vụ ssh-agent tối thiểu qua unix socket
`<StateDir>/run/agent.sock` (thư mục 0700, socket 0600, xóa socket cũ khi khởi động, đóng kết nối khác UID bằng
`getpeereid`; giới hạn gói 256 KiB, timeout đọc, tối đa 8 kết nối; các lần ký tuần tự). Chỉ hỗ trợ
`REQUEST_IDENTITIES` (11) và `SIGN_REQUEST` (13); mọi loại khác, kể cả extension `session-bind@openssh.com`, trả
`SSH_AGENT_FAILURE`. Danh tính = blob chứng chỉ (comment = KeyID) còn hạn mà app đã nạp; chỉ ký cho đúng blob đó, bằng khóa
Secure Enclave của thiết bị (`device_se`) và chỉ cho yêu cầu userauth. Agent chạy khi khóa là Secure Enclave (cùng app), dừng và dọn socket khi thoát hoặc đăng xuất,
tự dựng lại khi cần. Khóa riêng không bao giờ ra khỏi chip và không có `id_ecdsa` trên đĩa.

Đối số ssh nhánh agent: `-o IdentityAgent=<sock> -o IdentitiesOnly=yes -o IdentityFile=<file chứng chỉ>`. Đã thử với
OpenSSH 10.3: dùng `IdentityFile=<khóa>.pub` + `CertificateFile` (khi agent giữ blob chứng chỉ) làm ssh đòi khóa riêng trên
đĩa và đăng nhập thất bại, còn `IdentityFile=<chứng chỉ>` thì ssh khớp đúng danh tính trong agent.

### Binary `sshtrust-se` (cho CLI Go)

CLI Go không gọi được CryptoKit nên dùng binary phụ Swift, dựng bằng `apple/macos/build-helper.sh` ->
`apple/macos/build/sshtrust-se` (cũng nằm trong `.app` ở `Contents/MacOS/`). Giao thức cố định, không shell:

| Lệnh | Kết quả |
| --- | --- |
| `sshtrust-se available` | exit 0 nếu có Secure Enclave, ngược lại 1 |
| `sshtrust-se pubkey --dir D --role device\|user` | một dòng authorized_keys; tạo khóa nếu chưa có. Hai role dùng cùng một khóa (`device_se`) nên in cùng public key |
| `sshtrust-se sign --dir D --role device\|user` | stdin = thông điệp thô (1 byte đến 1 MiB); stdout = base64 của r‖s (64 byte) + `\n`, ký SHA-256 của thông điệp. Chỉ ký đúng miền của role: `device` nhận PoP (`sshtrust-enroll-v1\n`/`sshtrust-sign-v1\n`), `user` nhận userauth cho chứng chỉ của khóa này; ngoài miền thì exit 1, không chạm Secure Enclave |
| `sshtrust-se delete --dir D` | xóa khóa (`device_se`, và `id_se` của bản cũ nếu còn) |

Lỗi: stdout rỗng, thông điệp tiếng Việt ở stderr, mã thoát 2 = người dùng hủy xác thực, 3 = không có Secure Enclave
hoặc thiếu sinh trắc học, 1 = lỗi khác. `--dir` bắt buộc là đường dẫn tuyệt đối; tham số lạ hoặc lặp bị từ chối.

## Đăng nhập

`OIDCFlow` (lõi, không UI) tạo URL + PKCE S256, kiểm tra `state`, đổi code, refresh.
`OIDCClient` lưu token vào `TokenStore` và tự refresh. App truyền một `BrowserAuthenticating`;
trên iOS/macOS dùng `ASWebAuthenticationBrowser` (trình duyệt hệ thống, không WebView nhúng).
Redirect mặc định `sshtrust://callback` (đã có trong client `sshtrust-client` của realm dev); app phải khai
URL scheme `sshtrust` trong Info.plist.

## Chạy test

```sh
cd apple/SSHTrustKit
swift test
# build cho iOS Simulator:
xcodebuild -scheme SSHTrustKit -destination 'generic/platform=iOS Simulator' build
```

Test PoP đọc `pop_vectors.json` do Go sinh: so `message_hex` từng byte, kiểm tra mọi proof Go
(accept/reject) và để Swift tự ký bằng khóa test trong vector. Khi đổi định dạng thông điệp
(tăng hậu tố `-v1`) hoặc sinh lại vector:

```sh
go test ./internal/api -run TestPoPVectors -update
cp internal/api/testdata/pop_vectors.json apple/SSHTrustKit/Tests/SSHTrustKitTests/Resources/
```

`testResourceMatchesGoFile` báo lỗi nếu bản sao lệch bản gốc.

Đối chiếu ngược (Swift ký, Go xác minh bằng `api.VerifyProof`): chạy test với
`SSHTRUST_EXPORT_SWIFT_PROOFS=<thư mục>` để xuất proof, rồi xác minh bằng một chương trình Go nhỏ
gọi `api.VerifyProof` (đã làm thủ công khi phát triển; chưa tự động hóa vì Go không do vùng này sở hữu).

## Việc tiếp theo

- App iOS: bản đầu đã có trong `apple/ios` (xem README ở đó). Còn: terminal nhúng (SwiftNIO SSH + SwiftTerm), chạy thử trên simulator/thiết bị. App macOS: màn Admin (giai đoạn sau), notarize.
- `SecureEnclaveKeyStore` đã nối vào app iOS (chưa thử trên iPhone thật, xem checklist ở `apple/ios/README.md`) và app macOS
  (ssh-agent + `sshtrust-se`; đã kiểm chứng đăng nhập sshd cục bộ với khóa SE policy không xác thực; hộp Touch ID thật và chạy
  GUI với stack dev chưa kiểm chứng). Còn: App Attest khi có Apple Developer trả phí.
- Chế độ tương thích Termius/JuiceSSH (mặc định tắt): đã có trên iOS (xuất khóa + cert + known_hosts, chỉ với khóa phần mềm; bị vô hiệu khi dùng Secure Enclave); chưa có trên macOS.
- Khóa phần mềm trên macOS vẫn ghi `id_ecdsa` ra đĩa lúc kết nối (khóa Secure Enclave thì không).
