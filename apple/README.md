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
Package.swift            # SPM: executable SSHTrust + library SSHTrustMacCore + test, phụ thuộc ../SSHTrustKit
Info.plist               # LSUIElement, URL scheme sshtrust, ATS chỉ cho phép mạng local
build-app.sh             # dựng build/SSHTrust.app, ký ad-hoc (không Developer ID, không notarize)
Sources/SSHTrustMacCore/ # logic không UI: AppModel (view-model), Stage/TrayStatus (state machine onboarding),
                         # SSHCommand (dựng/escape lệnh ssh), Connector (xin cert + mở Terminal),
                         # Backend (LiveBackend: Keycloak+CA+Keychain), Files (thư mục trạng thái, cache), Settings
Sources/SSHTrust/        # SwiftUI: MenuBarExtra, cửa sổ chính (Trạng thái / Nhật ký / Cài đặt)
Tests/SSHTrustMacCoreTests/
```

Build và chạy (cần stack dev: `make up`, và `127.0.0.1 keycloak` trong /etc/hosts):

```sh
cd apple/macos
swift test                 # unit test logic (không cần mạng/UI)
./build-app.sh             # -> build/SSHTrust.app
open build/SSHTrust.app    # icon xuất hiện trên menu bar
```

Luồng: đăng nhập (ASWebAuthenticationSession, PKCE) -> đăng ký thiết bị (tên mặc định = tên máy, gửi
phiên bản macOS + serial như CLI) -> chờ admin duyệt (tự poll 5 giây) -> chọn `account@server` trên menu.
Duyệt thiết bị trong dev: bước 5 của mục "Client macOS" ở README gốc (dùng token của `kien`).

Kết nối: xin cert đúng principal `<server>:<account>` nếu chưa có cert còn >= 3 phút cho đúng khóa, ghi
`certs/<server>__<account>-cert.pub`, `id_ecdsa` (0600) và `known_hosts` vào
`~/Library/Application Support/SSHTrust/`, rồi mở Terminal.app chạy script `.command` (tự xóa) gọi
`/usr/bin/ssh` với `IdentityFile` + `CertificateFile` + `IdentitiesOnly=yes`. Không dùng ssh-agent/ssh-add.
Mọi trường server từ CA được kiểm tra (`SSHCommand.validate`, cùng quy tắc `ValidServer` của Go) và từng
đối số được bọc nháy đơn; server không hợp lệ bị ẩn khỏi danh sách.

Lưu ý khi ký ad-hoc: mỗi lần build lại, chữ ký mã đổi nên Keychain có thể hỏi lại quyền truy cập
item `vn.evgcorp.sshtrust.*`. Khóa riêng của khóa phần mềm vẫn có bản ghi ra đĩa (0600) trong lúc đăng nhập;
đăng xuất xóa file này, chứng chỉ và cache.

## Khóa

Chưa có Apple Developer account nên dùng khóa phần mềm: ECDSA P-256 (CryptoKit), lưu Keychain
(`AfterFirstUnlockThisDeviceOnly`, không đồng bộ iCloud), gửi `key_protection=software`.
CA vì vậy giới hạn TTL/principal và không cấp server prod cho thiết bị này.

`SecureEnclaveKeyStore` (`protection == .secureEnclave`) đã có cho iOS/macOS máy có SE, không cần entitlement
(Personal Team đủ), không chạy trên Simulator. `attestation(for:)` trả nil vì App Attest cần tài khoản trả phí.
App iOS tự chọn SE nếu có, xem `apple/ios/README.md`. App macOS chưa nối SE.
`SigningKey.sign` là `async throws` để khóa phần cứng có thể đòi sinh trắc học.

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

- App iOS: bản đầu đã có trong `apple/ios` (xem README ở đó). Còn: terminal nhúng (SwiftNIO SSH + SwiftTerm), chạy thử trên simulator/thiết bị. App macOS: màn Admin (giai đoạn sau), Secure Enclave + notarize.
- `SecureEnclaveKeyStore` đã cài và nối vào app iOS (đã chạy trên SE của Mac Apple Silicon với policy không sinh trắc học; chưa thử trên iPhone thật, xem checklist ở `apple/ios/README.md`). Còn: nối vào app macOS, App Attest khi có Apple Developer trả phí.
- Chế độ tương thích Termius/JuiceSSH (mặc định tắt): đã có trên iOS (xuất khóa + cert + known_hosts, chỉ với khóa phần mềm; bị vô hiệu khi dùng Secure Enclave); chưa có trên macOS.
- Nạp khóa + chứng chỉ vào ssh-agent (macOS) để khóa riêng không phải nằm trên đĩa: chưa làm.
