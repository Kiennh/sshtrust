# SSHTrust iOS (SwiftUI)

Bản đầu của app iOS, đi cùng luồng với app macOS và dùng lại `../SSHTrustKit` (OIDC PKCE, CAClient,
KeyStore phần mềm + Secure Enclave, PoP khớp vector Go). Có terminal SSH nhúng (SwiftNIO SSH + SwiftTerm, xem mục "Terminal nhúng").
Chỉ dùng nội bộ (chưa có Apple Developer account trả phí).

## Cấu trúc

```
project.yml                 # XcodeGen -> SSHTrust.xcodeproj (chỉ commit project.yml; .xcodeproj và Info.plist là file sinh)
Package.resolved            # ghim commit mọi phụ thuộc từ xa của app (SwiftTerm, NIO, swift-crypto...); regen.sh chép vào xcworkspace
regen.sh                    # xcodegen generate + đặt Package.resolved đúng chỗ (xcodegen xóa xcworkspace mỗi lần sinh lại)
SSHTrustiOSCore/            # Swift package: logic không UI, `swift test` chạy được trên macOS
  Sources/SSHTrustiOSCore/  # Stage (state machine), AppModel, Backend (LiveBackend), Settings, ClientDiscovery (cấu hình từ CA), Validation, CertExport
  Tests/SSHTrustiOSCoreTests/
SSHTrustTerminal/           # Swift package: phiên SSH nhúng (SSHClientSession, HostKeyVerifier, KeyBridge), `swift test` chạy được trên macOS
  Sources/SSHTrustTerminal/
  Tests/SSHTrustTerminalTests/  # gồm test tích hợp với sshd thật (xem "Đã kiểm chứng / chưa")
Vendor/swift-nio-ssh/       # swift-nio-ssh 0.15.2 + một bản vá host certificate (SSHTRUST-PATCH.md)
Sources/SSHTrust/           # SwiftUI: tab Máy chủ (+ máy chủ ngoài, onboarding, chi tiết chứng chỉ, TerminalScreen, ShortcutBar, lịch sử, khóa SSH), Nhật ký, Cài đặt
```

Khối mới (máy chủ ngoài, phím tắt, lịch sử): `SSHTrustTerminal/ExternalKey.swift` (khóa riêng + parser OpenSSH), `ExternalHostTrust.swift` (ghim host key),
`SSHClientSession(external:)`; `SSHTrustiOSCore/ExternalServers.swift` (`ExternalStore`), `CommandHistory.swift` (`CommandHistoryStore`, `CommandRecorder`),
`TerminalShortcuts.swift` (`ShortcutStore`). `SSHTrustiOSCore` giờ phụ thuộc `SSHTrustTerminal` (để dùng `ExternalPrivateKey`).

`SSHTrustiOSCore` là bản gọn của `SSHTrustMacCore` (không import được vì macOS-only): cùng `Stage`, `AppSettings`,
`Validation` (= `SSHCommand.validate`), cùng quy tắc chọn account và principal `<server>:<account>`.

## Dựng

```sh
cd apple/ios
./regen.sh                              # = xcodegen generate (cần /opt/homebrew/bin/xcodegen) + chép Package.resolved
xcodebuild -project SSHTrust.xcodeproj -scheme SSHTrust -configuration Debug   # hoặc Release
  -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO
  -skipPackagePluginValidation -onlyUsePackageVersionsFromResolvedFile build
cd SSHTrustiOSCore && swift test        # unit test logic
cd ../SSHTrustTerminal && swift test    # xác minh host key, cầu nối khóa, tích hợp sshd cục bộ
```

**Ghim phụ thuộc (chuỗi cung ứng).** SwiftTerm ghim theo COMMIT `b30669619244453a66b14a6b10ec859e3016d6fd` (v1.99.4) trong `project.yml`
(tag có thể bị dời, commit thì không). `Package.resolved` ở `apple/ios/` ghim commit của mọi phụ thuộc từ xa (swift-nio, swift-crypto,
swift-atomics, swift-asn1, swift-collections, swift-system, SwiftTerm và phụ thuộc của nó: swift-png, h, swift-argument-parser); NIO, swift-crypto,
swift-atomics còn ghim `exact` trong `Vendor/swift-nio-ssh/Package.swift`. `xcodegen generate` xóa `SSHTrust.xcodeproj` (gồm
`project.xcworkspace/xcshareddata/swiftpm/Package.resolved`) và Xcode không tự ghi lại file này cho project do XcodeGen sinh, nên dùng `./regen.sh` (chép file đã
commit vào đúng chỗ) và build với `-onlyUsePackageVersionsFromResolvedFile` (không resolve lệch file). Đổi phụ thuộc có chủ đích: sửa
`project.yml`/`Package.swift`, chạy `xcodebuild -resolvePackageDependencies`, đối chiếu phiên bản mới trong `~/Library/Developer/Xcode/DerivedData/SSHTrust-*/SourcePackages/workspace-state.json`
rồi cập nhật `Package.resolved` và commit.

**Vì sao `-skipPackagePluginValidation`:** SwiftTerm có build tool plugin `SwiftTermBuildInfoPlugin`; xcodebuild dòng lệnh không có hộp "Trust & Enable" nên dừng nếu không
có cờ này (trong Xcode: bấm Trust & Enable). Mã plugin đã được đọc: chỉ chạy `SwiftTermBuildInfoGenerator` (target trong cùng package) để sinh thông tin build,
gọi `git`/`infocmp` cục bộ, không truy cập mạng. Khi nâng SwiftTerm phải đọc lại plugin trước khi giữ cờ này.

Thông số: iOS 16+, bundle id `vn.evgcorp.sshtrust.ios`, URL scheme `sshtrust` (redirect `sshtrust://callback`),
ATS chỉ cho phép http local ở bản Debug (`NSAllowsLocalNetworking`), Release chỉ https (xem mục Mạng). Chạy bản Debug
với stack dev (`make up`): trên iOS Simulator `localhost` là máy host nhưng `keycloak` thì không phân giải; thêm `keycloak`
vào hosts của host (simulator dùng DNS của host). Trên thiết bị thật bản Debug chỉ http tới localhost/keycloak, nên cần
dựng CA/Keycloak qua https (hoặc truyền cấu hình cấp sẵn).

## Luồng

Đăng nhập (`ASWebAuthenticationSession`) -> đăng ký thiết bị (`platform=ios`, tên mặc định `UIDevice.name`,
`os_version="iOS x.y"`, không serial, `key_protection=secure_enclave` trên máy thật, `software` trên Simulator) -> chờ admin duyệt (poll 5 giây) -> danh sách
`account@server` từ CA (tìm kiếm) -> chọn một dòng thì xin cert principal `<server>:<account>` -> màn chi tiết
(KeyID, principals, thời hạn còn lại). Tab Nhật ký (`/v1/audit/me`), Cài đặt (Địa chỉ CA, chế độ tương thích, ghim host CA, cấu hình đang dùng lấy từ CA, đăng xuất, quên thiết bị). Token và khóa nằm trong Keychain của Kit; token không được log.
Chứng chỉ chỉ giữ trong bộ nhớ, không ghi đĩa.

## Chế độ tương thích Termius/JuiceSSH

Mặc định TẮT (Cài đặt). Khi bật, màn chi tiết cert có nút "Tạo khóa tạm + chứng chỉ": MỖI LẦN xuất app sinh một khóa
user P-256 TẠM (không phải `id_ecdsa` của thiết bị), khóa thiết bị ký PoP (`SignMessage`) gắn với khóa tạm rồi CA cấp cert
cho khóa đó (`CAClient.sign(..., userKey:)` trong Kit, `EphemeralExport` trong Core). Khóa tạm chỉ ở bộ nhớ màn hình,
không ghi Keychain/đĩa, hợp lệ tới khi cert hết hạn (CA giới hạn 1 giờ, loại `prod-*`). Lộ cả khóa lẫn cert = người khác SSH
được tới đúng `server:account` đó cho tới khi hết hạn; hộp cảnh báo nói đúng điều này.

- Khóa riêng: chỉ có nút Sao chép (clipboard `localOnly`, hết hạn 60 giây), KHÔNG có chia sẻ. Chứng chỉ và known_hosts (công
  khai) có share sheet `UIActivityViewController` với `excludedActivityTypes` (thư, tin nhắn, AirDrop, mạng xã hội, lưu ảnh,
  Books, PDF, in, danh bạ...). Đây là danh sách chặn nên không đầy đủ (extension bên thứ ba vẫn hiện), vì thế khóa riêng không đi qua nó.
- Khi khóa thiết bị là Secure Enclave thì không xuất (nếu cho khóa tạm phần mềm đi cùng device key SE, CA sẽ coi là
  thiết bị phần cứng và nới TTL/prod).
- known_hosts: dòng `@cert-authority <mẫu> <host CA>` chỉ xuất khi (1) mẫu host do CA cấp (`host_pattern`) và cụ thể (không có thì không xuất; `*` trần bị từ chối), (2) host CA parse được như đúng một khóa `ecdsa-sha2-nistp256` (một dòng, base64 chuẩn tắc, không ký tự điều
  khiển; dòng xuất dựng lại từ khóa đã parse, bỏ comment), (3) fingerprint khớp bản ghim: TOFU lần đầu theo từng CA URL, hoặc
  `host_ca_fingerprint` cấp sẵn (khi có thì không TOFU). Khác ghim -> từ chối known_hosts + cảnh báo; Cài đặt có "Xóa ghim host CA".
  Khóa + cert vẫn xuất được khi known_hosts bị từ chối (kèm lý do trên màn hình).

## Mạng, ATS và cấu hình từ CA

**Client chỉ có một thứ để nhập: Địa chỉ CA (`ca_url`).** Issuer Keycloak, client ID và mẫu host (`host_pattern`) KHÔNG còn là
cài đặt của client, chúng chỉ đến từ CA qua discovery (mục dưới). Các khóa UserDefaults cũ `sshtrust.issuer`,
`sshtrust.clientID`, `sshtrust.hostPattern` được bỏ và xóa khi khởi động. Khóa `issuer`, `client_id`, `host_pattern` trong
Managed App Config và build setting `SSHTRUST_ISSUER`, `SSHTRUST_CLIENT_ID`, `SSHTRUST_HOST_PATTERN` bị bỏ qua (không còn đọc).

- Release: chỉ `https` (ATS mặc định, không có exception); Địa chỉ CA mặc định TRỐNG cho tới khi nhập. Debug (`#if DEBUG`
  trong `TransportPolicy`): cho `http` tới `localhost`, `127.0.0.1`, `::1`, `keycloak` (liệt kê rõ vì stack dev đặt
  `KC_HOSTNAME=http://keycloak:8080`) và `<tên-máy>.local` đúng một nhãn. Mặc định Debug là stack dev (`http://localhost:8443`).
  Info.plist: Release không có `NSAppTransportSecurity`; Debug được thêm `NSAllowsLocalNetworking` bởi script postBuild trong `project.yml`.
- Cấp sẵn (khi có thì ô Địa chỉ CA chỉ đọc): Managed App Config `com.apple.configuration.managed` với khóa `ca_url` và
  `host_ca_fingerprint`; hoặc build setting `SSHTRUST_CA_URL`, `SSHTRUST_HOST_CA_FINGERPRINT` (truyền
  `xcodebuild ... SSHTRUST_CA_URL=https://ca.corp`) -> khóa Info.plist `SSHTrustCAURL`, `SSHTrustHostCAFingerprint`. Managed thắng build setting.
- Một thao tác cấu hình tại một thời điểm: đăng nhập (`signIn`, giữ suốt lúc chờ trình duyệt), đổi CA/cài đặt (`apply`), quên thiết bị và khởi động
  dùng chung khóa lỏng `configBusy` trên MainActor. Thao tác đến khi đang bận bị từ chối với thông báo "thử lại sau", không ghi đè backend/client.
- Đổi CA thủ công: hộp xác nhận hiện host đích. `AppModel.apply` lấy cấu hình từ CA MỚI trước; nếu CA mới không trả lời được
  (hoặc không có `/v1/client-config`) thì giữ nguyên CA cũ, không đăng xuất, không xóa thiết bị. Nếu thành công: đăng xuất phiên của CA cũ
  (bằng backend cũ), xóa cache discovery, xóa thiết bị và yêu cầu đăng nhập/đăng ký lại.

### Cấu hình từ CA (discovery, `SSHTrustiOSCore/ClientDiscovery.swift`)

- Yêu cầu: `GET {ca_url}/v1/client-config?platform=ios`, công khai, không xác thực, không gửi token. Trả 200 với JSON
  `{"issuer":"https://...","client_id":"...","host_pattern":"*.prod.evg.internal,localhost"}`. Cần CA hợp đồng 0.12.0 trở lên:
  CA trả 404 thì app báo "CA không cung cấp /v1/client-config: cần CA mới (API ≥ 0.12.0 cho iOS)."
- Phiên HTTP: timeout ~10 giây; body tối đa 64 KB (đọc dần, cắt khi vượt); không theo redirect sang máy khác; không hạ https -> http;
  tối đa 3 lần chuyển hướng cùng máy. `ca_url` phải https (http chỉ trong Debug theo chính sách trên).
- Kiểm tra từng trường, cả khi đọc lại cache: `issuer` là URL https (hoặc http theo chính sách Debug), không có userinfo, query,
  fragment, khoảng trắng hay ký tự điều khiển; `client_id` khớp `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`; `host_pattern` (nếu có) chỉ kiểm CÚ PHÁP, đúng parity với Go
  `ValidateHostPattern`: ASCII in được, không khoảng trắng/ký tự điều khiển, tối đa 1024 byte. Discovery KHÔNG kiểm "đủ cụ thể": CA có
  nhiều host_allow thì chuỗi gộp có thể dài (kể cả > 253) hoặc chỉ gồm ký tự đại diện (`*`), và discovery vẫn thành công. `host_pattern`
  vắng hoặc rỗng nghĩa là CA không cấp mẫu host. Giới hạn 253 là của MỘT hostname (áp từng mục, không áp cả chuỗi).
- Phần "đủ cụ thể" (`HostPatternMatcher.isAcceptable`, cùng quy tắc với `HostPattern` của Core) áp ở nơi KẾT NỐI
  (`prepareTerminal`, trước khi xin chứng chỉ), ở `HostKeyVerifier` và ở `KnownHostsDecision` (ghi known_hosts). Mẫu `*` hay chỉ ký tự đại diện
  bị từ chối với thông điệp rõ (không rơi về `*`); mẫu rỗng báo "CA không cấp mẫu host".
- Cache: UserDefaults khóa `sshtrust.clientDiscovery` (không lưu Keychain), gắn `ca_url`. Còn hạn 12 giờ thì dùng luôn (trừ khi đăng nhập/đổi CA).
  Cache cũ chỉ dùng khi CA không trả lời được (lỗi mạng hoặc HTTP 5xx), tối đa 7 ngày; khi đăng nhập chỉ dùng nếu là lỗi mạng.
  404, payload bị từ chối, redirect bị từ chối: không bao giờ dùng cache. Cache hỏng hoặc khác `ca_url` coi như không có. Luật này giống CLI (`internal/agent/discovery.go`).
- Khởi động: dùng cache còn hạn hoặc hỏi CA. **Đăng nhập (`signIn`) luôn hỏi lại CA** (`force`). Nếu issuer đổi, app báo và token cũ không dùng được.
- CA không cấp `host_pattern`: app KHÔNG kết nối terminal (từ chối trước khi xin chứng chỉ, thông điệp tiếng Việt), không rơi về `*`;
  known_hosts không được xuất. Nút "Kết nối" bị khóa trong trường hợp này.

### Token gắn với issuer và client_id (M1, `BoundTokenStore` trong SSHTrustKit)

- Token trong Keychain được lưu cùng `issuer` và `client_id` đã cấp nó. Đọc với cặp hiện hành khác bản đã lưu (CA đổi issuer hoặc client):
  token bị XÓA cục bộ và trả nil. Refresh, revoke và `id_token_hint` KHÔNG bao giờ gửi tới issuer khác; người dùng đăng nhập lại.
- Token của bản cũ (không có binding) cũng bị bỏ ở lần đọc đầu tiên: cần đăng nhập lại một lần sau khi cập nhật bản này.
- Lớp này nằm trong `SSHTrustKit` (thêm mới, không sửa `OIDCClient`/`TokenSet`) nên macOS không đổi hành vi; chỉ iOS dùng `BoundTokenStore`.

## Nhiều CA (profile)

Xem `docs/vi/dev/plans/multi-ca.md`. Mỗi CA là một profile (Cài đặt > Các CA) với `AppModel` riêng, có `scopeID` (`CAScope`,
`CAProfile.swift`); `CAHub` (`CAHub.swift`) giữ danh sách profile và gộp danh sách server theo CA.

- Token, khóa thiết bị, device ID, cache server và discovery, ghim host CA, cài đặt và lịch sử lệnh nằm dưới khóa/service
  riêng của profile (`sshtrust.<id>.*`, service Keychain `...<id>`). Token và khóa của CA này không đọc được ở CA khác.
- Profile `default` là CA cũ được di trú: dùng đúng khóa cũ, không mất đăng nhập, khóa hay cache.
- MDM: `ca_url` (CA chính; `host_ca_fingerprint` chỉ áp cho nó) và `ca_urls` (mảng, thêm CA cấp sẵn). Profile cấp sẵn không
  đổi tên, đổi URL hay xóa được.
- Đổi địa chỉ một CA xóa khóa thiết bị và token của CA cũ trên máy (không dùng lại khóa cho CA khác); địa chỉ trùng CA khác bị từ chối.
- Xóa CA xóa mọi dữ liệu của CA đó trên máy (token, khóa, cache, cài đặt, ghim, lịch sử); CA khác không đổi.
- Terminal và xuất chứng chỉ luôn dùng đúng CA của server. Lịch sử lệnh tách theo CA (hai CA có thể cùng tên server).
- Chưa kiểm chứng trên simulator/iPhone: có `swift test` (SSHTrustiOSCore) và `xcodebuild` cho simulator (Debug, Release).

## Khóa: Secure Enclave hay phần mềm

`KeyStoreSelection` (SSHTrustiOSCore) chọn lúc chạy: chưa enroll thì Secure Enclave nếu bật "Ưu tiên Secure Enclave"
(mặc định bật) và `SecureEnclave.isAvailable`, ngược lại khóa phần mềm (Simulator). Đã enroll thì giữ đúng loại khóa
đã ghi (`keyProtection` trong UserDefaults; bản cũ không có = phần mềm); muốn đổi phải Cài đặt > "Quên thiết bị" rồi
đăng ký lại, vì khóa thiết bị là định danh ở CA.

`SecureEnclaveKeyStore` (Kit): khóa thiết bị và khóa SSH ECDSA P-256 sinh trong SE, chỉ lưu `dataRepresentation` (blob
mờ) vào Keychain (`ThisDeviceOnly`, không iCloud), tải lại được sau khi khởi động lại. Access control mặc định
`.privateKeyUsage + .biometryCurrentSet` (Face ID/Touch ID mỗi lần ký; khóa vô hiệu khi đổi tập sinh trắc học, khi đó
báo lỗi tiếng Việt và phải quên thiết bị). Có thể đổi `.userPresence` (cho phép passcode) qua tham số `accessPolicy`.
Hủy xác thực sinh trắc học trả `SecureEnclaveError.userCancelled` với thông điệp tiếng Việt.

Hệ quả: khóa SE không xuất được (`exportOpenSSHPrivateKey` = nil) nên **chế độ tương thích Termius bị vô hiệu** khi
dùng SE (UI khóa công tắc, `apply` từ chối bật). Dùng SSH với khóa SE bằng **terminal nhúng** (mục dưới). Chưa có App Attest
(cần tài khoản trả phí): `attestation(for:)` trả nil, CA ghi `attested=false`; nếu CA đặt `require_attestation: enforce`
thì thiết bị bị từ chối (xem phần Go trong báo cáo, mặc định `record` thì cho qua).

## Terminal nhúng (SSH ngay trong app)

Màn chi tiết chứng chỉ có nút "Kết nối" (nút bị khóa nếu CA không cấp mẫu host): mở màn terminal toàn
màn hình (`TerminalScreen`, SwiftTerm), xin/dùng lại chứng chỉ principal `<server>:<account>` như luồng cũ, rồi mở phiên SSH
tới `address:port` (hoặc `hostname:port` khi CA không cấp address; API 0.14.0) với user SSH = account. Mọi kiểm tra host (chứng chỉ host, principal, `host_pattern`, known_hosts) dùng `hostname`, KHÔNG dùng address; address không hợp lệ (không phải IP/tên miền thuần) bị từ chối trước khi nối. Xác thực DUY NHẤT bằng `publickey` với chứng chỉ người dùng, ký trực tiếp bằng khóa
của thiết bị (Secure Enclave: Face ID/Touch ID mỗi lần ký; khóa phần mềm trên Simulator chạy cùng đường mã). Không password,
không keyboard-interactive, không khóa trần. Trình tự: pty-req `xterm-256color` (cols/rows thật của SwiftTerm), shell, window-change
khi xoay máy/đổi cỡ. Thanh phím tắt (Esc, Ctrl, Tab, mũi tên...) là `ShortcutBar` tự cấu hình (xem "Terminal: phím tắt và lịch sử lệnh"); nút Ctrl-C ở thanh trên.

**Xác minh host key (fail-closed, không có nút bỏ qua).** Client chỉ thương lượng thuật toán `ecdsa-sha2-nistp256-cert-v01@openssh.com`
(xem `Vendor/swift-nio-ssh/SSHTRUST-PATCH.md`: SwiftNIO SSH gốc chỉ quảng bá khóa trần nên không bao giờ thấy chứng chỉ host). Vì vậy máy
chủ không có chứng chỉ host P-256 thì thương lượng thất bại với lỗi tiếng Việt. Khi máy chủ trình chứng chỉ, `HostKeyVerifier` chỉ cho qua khi
TẤT CẢ đúng: (1) hostname thuộc mẫu host CA (`host_pattern`, kiểu OpenSSH: `,` `*` `?` `!`; mẫu trống/`*` trần bị từ chối),
(2) chứng chỉ do đúng host CA đã ghim ký (khóa CA khớp và chữ ký mật mã hợp lệ), (3) loại `host`, có hạn, đã có hiệu lực, chưa hết hạn, không có
critical option, (4) principals chứa đúng hostname (so nguyên văn không phân biệt hoa thường; principals rỗng KHÔNG phải "mọi host"). Host CA lấy
từ phản hồi CA và ghim bằng đúng cơ chế known_hosts (TOFU theo CA URL hoặc `host_ca_fingerprint` cấp sẵn); đổi khóa host CA so với bản ghim thì từ chối.
Host CA ghim lần đầu được báo trên màn hình.

**Face ID và event loop.** NIOSSH ký payload userauth đồng bộ trên event loop, nên hộp Face ID chặn luồng đó cho tới khi xong. Mỗi phiên có
`MultiThreadedEventLoopGroup(numberOfThreads: 1)` riêng (tắt khi phiên đóng) để không chặn việc khác. Hủy Face ID -> thông báo tiếng Việt
("Bạn đã hủy xác thực sinh trắc học...") và phiên đóng, không treo; bấm "Ngắt kết nối" lúc Face ID đang hiện: trạng thái đóng ngay, không còn offer khóa nào gửi đi.
Với khóa SE, một lần kết nối mới (xin chứng chỉ mới) có thể hỏi Face ID hai lần: ký proof xin chứng chỉ rồi ký đăng nhập SSH; dùng lại chứng chỉ còn hạn thì chỉ một lần.

**Dữ liệu phiên.** Chỉ ở bộ nhớ: không ghi đĩa nội dung terminal, không log token/chứng chỉ/dữ liệu phiên/nội dung gõ. Chứng chỉ chỉ ở bộ nhớ; chứng chỉ hết hạn
thì "Kết nối lại" xin chứng chỉ mới (phiên đang mở có thể tiếp tục, không tái xác thực). Máy chủ không được ghi/đọc clipboard của iPhone hay tự mở liên kết (OSC 52/8 bị bỏ qua).

**App xuống nền: ĐÓNG phiên** (quyết định có chủ đích): iOS sớm ngắt socket của app nền, giữ phiên dở dang chỉ tạo trạng thái mơ hồ; phiên đóng
ngay khi `scenePhase == .background`, màn hình terminal bị che khi không `active` (ảnh app switcher), mở lại thì bấm "Kết nối lại" (xác thực lại, chứng chỉ mới nếu cần). Không có keepalive.

**Độ bền của phiên.** Máy chủ không được mở kênh vào app (mọi kênh do server khởi tạo bị từ chối: không forwarding/agent/X11). Hẹn giờ 30 giây cho kết nối + bắt tay + xác minh host (tới lúc bắt đầu xác thực),
rồi 30 giây riêng cho xác thực + mở shell tính từ SAU khi ký xong; thời gian chờ Face ID không bị tính (event loop bị chặn lúc đó; hẹn giờ trễ quá 2 giây được hoãn, không cắt phiên). "Ngắt kết nối" (và mọi lần đóng phiên) vô hiệu `LAContext` gắn với khóa
để HỦY hộp Face ID đang chờ; nếu hệ thống không hủy được lần ký đã chạy thì lần ký đó có thể hoàn tất nhưng kết quả bị bỏ. So khớp hostname/principal chỉ hạ chữ ASCII (không dùng Unicode `lowercased`, tránh KELVIN SIGN U+212A giả "k").
`HostKeyVerifier` kiểm chữ ký CA (CryptoKit, độc lập thư viện) TRƯỚC khi diễn giải trường, nên chứng chỉ sai chữ ký luôn báo lỗi chữ ký dù còn hết hạn/sai tên.
Bàn phím bên thứ ba bị chặn toàn app (`application(_:shouldAllowExtensionPointIdentifier:)` trả false cho `.keyboard`), vì nó thấy mọi phím gõ.

Giới hạn: máy của CA chỉ ECDSA P-256 (host và user); máy ngoài ed25519/ECDSA (không RSA), chưa có port forwarding/SFTP/agent forwarding, chưa có nhiều tab/phiên song song, không lưu nội dung cuộn (chỉ lịch sử lệnh, xem trên).
Info.plist có `NSLocalNetworkUsageDescription` (iOS hỏi quyền Mạng cục bộ khi tới máy chủ trong LAN).

## Máy chủ ngoài (không qua CA)

Tab Máy chủ có phần **Máy chủ của tôi**, luôn hiện (không cần đăng nhập SSHTrust): "Thêm máy chủ" nhập tên, địa chỉ, cổng, tên đăng nhập, rồi chọn
**Khóa SSH** hoặc **Mật khẩu**. Chạm một dòng để mở terminal; vuốt trái để Sửa/Xóa.

- **Khóa SSH** (Cài đặt > Khóa SSH của tôi, hoặc từ form máy chủ): tạo khóa Ed25519 (khuyên dùng) hoặc ECDSA P-256 ngay trên máy, hoặc nhập khóa riêng
  OpenSSH (`-----BEGIN OPENSSH PRIVATE KEY-----`, **không passphrase**: Ed25519, ECDSA P-256/384/521; dán hoặc chọn file). RSA, khóa PEM kiểu cũ và khóa có
  passphrase chưa hỗ trợ (báo lỗi tiếng Việt kèm cách chuyển). Khóa riêng lưu trong Keychain (`ThisDeviceOnly`, không iCloud, không vào backup), metadata
  (tên, loại, dấu vân tay, khóa công khai) ở UserDefaults. Chỉ khóa công khai được hiển thị/sao chép/chia sẻ để dán vào `~/.ssh/authorized_keys`. Không xóa được khóa
  đang có máy chủ dùng. Khóa này **không** liên quan khóa thiết bị do CA chứng nhận (Secure Enclave/P-256) và không bị ràng buộc bởi luật P-256 của SSHTrust.
- **Mật khẩu**: lưu trong Keychain, hoặc bật "Hỏi mật khẩu mỗi lần" (không lưu; nhập trên màn terminal, chỉ giữ trong bộ nhớ tới khi kết nối xong).
  Chỉ phương thức `password` của SSH; máy chủ chỉ có keyboard-interactive (PAM) thì báo lỗi rõ.
- **Host key (fail-closed, TOFU có xác nhận)**: không có host CA nên client thương lượng host key trần (`ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`;
  bản vá NIOSSH nay cấu hình được danh sách này theo phiên, xem `Vendor/swift-nio-ssh/SSHTRUST-PATCH.md`). Lần đầu: phiên DỪNG TRƯỚC khi xác thực (chưa
  gửi mật khẩu/khóa), app hiện dấu vân tay `SHA256:...` để bạn đối chiếu với máy chủ rồi chọn "Tin cậy và kết nối" (ghim theo `host:cổng`). Các lần sau
  phải khớp đúng bản ghim; khác = từ chối cứng với cảnh báo đỏ (không có nút bỏ qua). Xóa ghim chỉ ở màn Sửa máy chủ ("Xóa ghim host key…").
- Đăng nhập một lần duy nhất bằng phương thức đã chọn (khóa sai/mật khẩu sai là dừng, không thử phương thức khác). Máy chủ ngoài không được mở kênh vào app (như máy của CA).

## Terminal: phím tắt và lịch sử lệnh

**Thanh phím tắt cấu hình được** (thay `TerminalAccessory` mặc định của SwiftTerm; `ShortcutBar`). Cài đặt > Phím tắt bàn phím, hoặc menu `...` trên màn terminal:
thêm/sửa/xóa/sắp xếp nút. Mỗi nút có nhãn (<= 10 ký tự) và một hành động: phím đặc biệt (Esc, Tab, mũi tên, Home/End, PgUp/PgDn, Del, Ins, F1-F12, Enter, Backspace;
mũi tên/Home/End đổi theo chế độ con trỏ ứng dụng của vim/less), Ctrl+ký tự, Alt+ký tự, chèn văn bản, chạy lệnh (văn bản + Enter), Ctrl/Alt **dính** (sáng
lên, áp cho phím kế tiếp trên bàn phím) hoặc mở lịch sử. Mặc định: Esc Tab Ctrl Alt ↑↓←→ Home End PgUp PgDn ^C ^D ^Z ^L | ~ / - và Lịch sử. Mũi tên, trang, xóa lặp khi giữ.
Lưu ở UserDefaults (không bí mật), kiểm tra hợp lệ khi lưu (Ctrl/Alt đúng một ký tự, văn bản <= 200 ký tự không có ký tự điều khiển, tối đa 40 nút).

**Lịch sử lệnh theo máy chủ**: nút đồng hồ trên thanh trên (và nút Lịch sử trên thanh phím tắt) mở bảng lịch sử của đúng máy chủ đang dùng (máy ngoài theo id, máy của CA
theo `server:account`), mới nhất trước, có ô tìm kiếm. **Cuộn dọc** để chọn; chạm để chọn một dòng rồi "Chèn" hoặc "Chạy ngay"; **vuốt TRÁI = dùng lệnh**
(chèn vào dòng lệnh, chưa chạy: bạn xem/sửa rồi tự Enter); **vuốt PHẢI = xóa khỏi lịch sử**. Mỗi máy tối đa 300 lệnh, lệnh trùng được đưa lên đầu.

Cách ghi lịch sử (`CommandRecorder`, dựng lại dòng lệnh từ phím bạn gõ): dòng gõ thuần lấy từ bộ đệm phím; dòng có Tab/mũi tên/Ctrl-R... lấy từ màn hình lúc Enter
(phần sau lời nhắc, cắt lời nhắc bên phải của zsh). **Không ghi**: dòng gõ ở lời nhắc có `password/passphrase/passcode/mật khẩu/otp/token...`, khi đang ở màn hình
phụ (vim, less, htop), dòng bắt đầu bằng dấu cách (như `HISTCONTROL=ignorespace`), dán nhiều dòng, dòng bị Ctrl-C. Heuristic nên không hoàn hảo (ví dụ lệnh có
mật khẩu ngay trong tham số vẫn được ghi: dùng dấu cách đầu dòng hoặc tắt lịch sử). Lưu trong một file JSON ở Application Support với bảo vệ file `complete` và loại khỏi backup;
Cài đặt > Terminal có công tắc tắt hẳn, xóa toàn bộ, và menu `...` trên terminal xóa riêng một máy. Đây là ngoại lệ có chủ đích của nguyên tắc "nội dung terminal chỉ ở bộ nhớ": chỉ dòng lệnh bạn gõ được lưu, không lưu đầu ra.

## Chạy trên iPhone với tài khoản miễn phí

Dùng Apple ID thường (Personal Team), không cần trả phí:

1. Xcode > Settings > Accounts: thêm Apple ID. Mở `SSHTrust.xcodeproj`, target SSHTrust > Signing & Capabilities:
   Team = "<tên bạn> (Personal Team)". Đổi Bundle Identifier thành giá trị duy nhất (ví dụ `vn.evgcorp.sshtrust.ios.<tên>`),
   vì id mặc định có thể đã bị Apple ID khác giữ. (Làm trong Xcode; `project.yml` giữ `CODE_SIGN_STYLE: Automatic`.)
2. iPhone: Cài đặt > Quyền riêng tư & Bảo mật > Chế độ nhà phát triển (Developer Mode) > bật, khởi động lại. Cắm cáp, chọn iPhone
   làm destination, Run. Lần đầu: Cài đặt > Cài đặt chung > VPN & Quản lý thiết bị > tin cậy chứng chỉ nhà phát triển của bạn.
3. Giới hạn của Personal Team: app hết hạn sau 7 ngày (phải Run lại từ Xcode; khóa trong Keychain vẫn còn nếu giữ nguyên
   bundle id, nhưng nếu đổi bundle id/team thì mất), tối đa 3 app đang cài cùng lúc, không có App Attest/DeviceCheck/Push/iCloud
   và các capability trả phí khác.
4. Vẫn dùng được: URL scheme `sshtrust://` (khai trong Info.plist, không cần entitlement), `ASWebAuthenticationSession`,
   Keychain của app, và Secure Enclave qua CryptoKit (không cần entitlement).
5. Mạng: iPhone phải tới được CA và Keycloak. Đặt Địa chỉ CA về IP/hostname của máy dev trong tab Cài đặt (xem mục Dựng); issuer và client ID lấy từ CA, không cần nhập;
   (Release chỉ https; Debug chỉ http tới localhost/keycloak.)

Checklist kiểm tra Secure Enclave thật (làm thủ công, chưa ai chạy trong repo này):

- [ ] Máy đã đặt passcode và đăng ký Face ID/Touch ID (nếu không, tạo khóa báo lỗi rõ ràng).
- [ ] Cài đặt > Khóa: công tắc "Ưu tiên Secure Enclave" bật; tab Cài đặt hiển thị "Khóa: Secure Enclave" sau khi đăng ký.
- [ ] Đăng nhập, đăng ký thiết bị: Face ID hiện khi app ký proof; trên CA, thiết bị có `key_protection=secure_enclave`
      (`GET /v1/devices` hoặc admin portal), `attested=false`.
- [ ] Admin duyệt, xin chứng chỉ cho một server: Face ID hiện; chứng chỉ có KeyID `<user>@<device-id>`. Bấm hủy Face ID: thấy thông báo
      tiếng Việt "Bạn đã hủy xác thực...", app không treo.
- [ ] Thoát hẳn app, mở lại: thiết bị vẫn ở trạng thái đã đăng ký (khóa tải lại từ Keychain), xin chứng chỉ lại được.
- [ ] Bật chế độ tương thích: công tắc bị khóa, màn chi tiết cert hướng dẫn dùng terminal nhúng.
- [ ] Cài đặt > Quên thiết bị, đăng ký lại: ra device id mới (khóa mới).
- [ ] (Tùy chọn) Thêm một vân tay mới rồi ký: với `.biometryCurrentSet` phải báo khóa không còn dùng được.

Checklist terminal nhúng trên iPhone thật (làm thủ công, chưa ai chạy trong repo này; cần một máy chủ có `HostCertificate` do host CA của SSHTrust ký và `TrustedUserCAKeys` = user CA):

- [ ] CA cấp `host_pattern` đúng (Cài đặt > Trạng thái > "Mẫu host (từ CA)"); chi tiết cert > "Kết nối": hộp Face ID/Touch ID hiện khi ký đăng nhập SSH (và lần nữa nếu vừa xin chứng chỉ mới).
- [ ] Vào được shell; `echo $TERM` ra `xterm-256color`; gõ lệnh, màu/vim/htop hiển thị đúng; thanh phụ phím Esc/Ctrl/Tab/mũi tên hoạt động (Ctrl+C trên thanh phụ và nút Ctrl-C ở trên).
- [ ] Xoay máy / mở-đóng bàn phím: `stty size` đổi đúng (resize).
- [ ] Hủy hộp Face ID: thấy "Bạn đã hủy xác thực sinh trắc học...", không treo, "Kết nối lại" chạy được.
- [ ] Máy chủ trình khóa trần (tắt `HostCertificate`): bị từ chối với thông báo "không có chứng chỉ host P-256". Host cert do CA lạ ký / hết hạn / sai tên máy: bị từ chối đúng nguyên nhân. Máy ngoài mẫu host: bị từ chối.
- [ ] Đổi host CA trên CA (hoặc ghim sai fingerprint): bị từ chối cảnh báo "đã ĐỔI".
- [ ] Gõ `exit`: phiên đóng, hiện "Phiên đã kết thúc"; "Ngắt kết nối" đóng phiên, phía máy chủ thấy kết nối đóng.
- [ ] Đưa app xuống nền khi đang kết nối: phiên đóng, ảnh app switcher không lộ nội dung; mở lại báo đã ngắt.
- [ ] Server từ chối chứng chỉ (principal bị thu hồi): báo "Máy chủ từ chối chứng chỉ", không thử phương thức khác.
- [ ] App switcher: ảnh chụp khi đang ở terminal chỉ thấy màn đen "SSHTrust" (không lộ nội dung); Face ID hiện không làm hỏng giao diện.
- [ ] Quay màn hình / AirPlay KHÔNG bị chặn (app không chặn): người dùng tự chịu trách nhiệm khi chiếu terminal; Sao chép vào clipboard (Universal Clipboard) là hành động chủ động của người dùng.
- [ ] Bàn phím bên thứ ba (nếu đã cài) không xuất hiện trong app.
- [ ] Bấm "Ngắt kết nối" khi hộp Face ID còn hiện: hộp biến mất, không treo; máy chủ treo im lặng: sau ~30 giây báo hết thời gian chờ.
- [ ] Lần đầu tới máy trong LAN: iOS hỏi quyền Mạng cục bộ, cho phép thì kết nối được.

Checklist máy chủ ngoài, phím tắt, lịch sử (làm thủ công, chưa ai chạy trên simulator/iPhone; runtime simulator hiện không có):

- [ ] Thêm máy chủ ngoài bằng khóa Ed25519 vừa tạo: dán khóa công khai vào `authorized_keys`, kết nối: hiện hộp dấu vân tay lần đầu, đối chiếu khớp `ssh-keygen -lf`, "Tin cậy và kết nối" vào được shell.
- [ ] Kết nối lần hai không hỏi lại; đổi host key trên máy chủ (hoặc sửa ghim) thì bị từ chối đỏ, không gửi khóa/mật khẩu; "Xóa ghim host key…" rồi kết nối lại thì hỏi lại.
- [ ] Máy dùng mật khẩu: lưu mật khẩu vào Keychain và kết nối; "Hỏi mỗi lần" hiện ô mật khẩu trên màn terminal; mật khẩu sai báo từ chối và không tự thử lại.
- [ ] Nhập khóa riêng bằng dán/chọn file: Ed25519 và ECDSA OK; khóa có passphrase/RSA báo lỗi đúng. Xóa khóa đang dùng bị chặn.
- [ ] Thanh phím tắt: Esc/Tab/mũi tên/Home/End hoạt động trong vim và bash (mũi tên đúng cả khi vim bật chế độ ứng dụng); Ctrl dính + `c` ra ^C rồi tự tắt; giữ mũi tên thì lặp.
- [ ] Sửa cấu hình: thêm nút "Chạy lệnh" (`git status`), đổi thứ tự, xóa, khôi phục mặc định; thanh trong terminal cập nhật ngay.
- [ ] Lịch sử: gõ vài lệnh, mở bảng lịch sử: có đúng các lệnh (kể cả dòng dùng Tab); vuốt trái dùng lệnh chèn vào dòng; vuốt phải xóa; gõ mật khẩu sudo và lệnh trong vim KHÔNG xuất hiện; dòng bắt đầu bằng dấu cách không xuất hiện; tắt công tắc thì không ghi.

## Đã kiểm chứng / chưa

Lượt "cấu hình từ CA" (chỉ `ca_url` ở client; token gắn issuer/client_id; xem các mục trên):

- Đã chạy (macOS, máy dev): `swift test` `SSHTrustKit` 90 test xanh (gồm 6 test `BoundTokenStore`: token gắn đúng cặp, cặp khác thì xóa,
  token bản cũ bị bỏ, refresh giữ binding). `swift test` `SSHTrustiOSCore` 112 test xanh (gồm 25 test discovery với URLProtocol giả, không gọi mạng:
  payload hợp lệ và 14 payload xấu, 404, redirect sang máy khác / hạ https / cùng máy, http không loopback, cache còn hạn / cũ / quá 7 ngày /
  force / lỗi mạng, cache hỏng và khác `ca_url`, issuer đổi, đăng nhập luôn hỏi CA; CA không cấp `host_pattern` thì từ chối trước khi xin chứng chỉ;
  đổi CA lỗi thì giữ nguyên). `swift test` `SSHTrustTerminal` 66 test xanh (gồm test với sshd thật của macOS).
- Đã build: `xcodebuild` target SSHTrust cấu hình Debug và Release, `generic/platform=iOS Simulator`, `BUILD SUCCEEDED`. Info.plist đã build đúng:
  Release không có ATS; Debug có `NSAllowsLocalNetworking`; chỉ còn `SSHTrustCAURL` và `SSHTrustHostCAFingerprint` (không còn Issuer/ClientID/HostPattern).
- CHƯA chạy: app trên simulator (máy này không có runtime iOS Simulator, nên không cài/khởi chạy được app) và trên iPhone; chưa thử với CA
  hợp đồng 0.12.0 thật (`/v1/client-config` mới chỉ có trong test giả); chưa đăng nhập Keycloak thật; chưa kiểm Managed App Config trên máy thật;
  chưa thử hộp xác nhận đổi CA và luồng "CA đổi issuer" trên giao diện.



- Đã chạy: `swift test` trong `SSHTrustKit` và `SSHTrustiOSCore` (macOS; Debug và `-c release`), `xcodebuild ... build` cho
  `generic/platform=iOS Simulator` ở cả Debug và Release; kiểm tra Info.plist đã build (Debug có ATS local, Release không có).
- Terminal nhúng, đã chạy: `swift test` trong `SSHTrustTerminal` gồm test tích hợp với **sshd thật của macOS** (OpenSSH, 127.0.0.1, cổng cao, CA/khóa sinh tạm bằng
  `ssh-keygen` trong thư mục tạm, xóa sau test; bỏ qua nếu thiếu sshd hoặc đặt `SSHTRUST_SKIP_SSHD=1`): đăng nhập bằng chứng chỉ người dùng + khóa P-256 phần mềm,
  host cert được xác minh, shell tương tác thật (lệnh, `$TERM`, `stty size` trước/sau resize, Ctrl-C, `exit`), log sshd xác nhận "Accepted publickey ... ECDSA-CERT";
  từ chối: host cert do CA lạ ký, khóa trần, hết hạn, sai principal, host CA ghim khác, host ngoài mẫu, mẫu `*`, chứng chỉ người dùng bị server từ chối (không thử phương thức khác).
- Máy chủ ngoài, đã chạy: `swift test` trong `SSHTrustTerminal` có test với **sshd thật**: đăng nhập bằng khóa Ed25519 + host key ghim, shell tương tác; host chưa ghim dừng trước xác thực (sshd không thấy đăng nhập);
  host key đổi bị từ chối; khóa sai và mật khẩu sai bị từ chối không thử lại; máy tắt password auth báo đúng; parser khóa OpenSSH khớp khóa công khai do `ssh-keygen` sinh cho Ed25519/P-256/P-384/P-521, từ chối khóa mã hóa/RSA/PEM cũ/bị cắt/bị sửa.
  `SSHTrustiOSCore`: `ExternalStore` (mật khẩu/khóa không lọt vào UserDefaults), `CommandHistoryStore`, `CommandRecorder` (lời nhắc mật khẩu, màn hình phụ, Tab, dán), `ShortcutStore`. Cả bản Debug và Release build được cho iOS Simulator.
  Chưa chạy: toàn bộ giao diện mới (form máy chủ, khóa, bảng lịch sử và vuốt, thanh phím tắt, hộp dấu vân tay, nhập mật khẩu) trên simulator/iPhone; chỉ mới biên dịch.
- Chưa chạy: Face ID/Secure Enclave thật với terminal (test dùng khóa phần mềm; cầu nối `SecureEnclave.P256.Signing.PrivateKey` -> NIOSSH biên dịch được nhưng chưa ký thử trên chip),
  hủy hộp Face ID bằng `LAContext.invalidate()` (chỉ biên dịch, test dùng khóa phần mềm), chặn bàn phím bên thứ ba, `TerminalScreen`/SwiftTerm trên simulator hoặc iPhone, `TerminalAccessory`, xuống nền, hộp quyền Mạng cục bộ;
- Chưa chạy: app trên simulator/thiết bị (runtime simulator đang unavailable, chưa ký được); chưa thử đăng nhập
  Keycloak thật, share sheet (xem danh sách loại trừ thực tế hiện gì), clipboard, hộp xác nhận, và hành vi ATS/Managed App Config trên máy thật.

## Hạn chế và việc tiếp theo

- Secure Enclave đã có (xem trên) nhưng chưa chạy trên iPhone thật; App Attest cần Apple Developer trả phí, chưa làm.
- `Quên thiết bị` chỉ xóa khóa của loại đang dùng; khóa của loại kia (nếu đã đổi ưu tiên giữa chừng) còn mồ côi trong Keychain.
- Terminal nhúng chưa chạy trên thiết bị (xem checklist); NIOSSH phải vendor kèm bản vá host certificate, nên đề xuất upstream cấu hình host key algorithm cho client để bỏ bản vá.
  Chỉ P-256; chưa có port forwarding/SFTP, nhiều phiên song song, keepalive, hay xuất bản ghi phiên.
- Chưa nhận callback qua `onOpenURL` ngoài ASWebAuthenticationSession; chưa có UI iPad riêng.
- Breaking với bản trước: token cũ bị bỏ (đăng nhập lại một lần); Managed App Config/build setting `issuer`, `client_id`, `host_pattern` không còn tác dụng; CA phải là bản 0.12.0 trở lên cho iOS.
- Không có cache danh sách server trên đĩa (mở app là tải lại).
