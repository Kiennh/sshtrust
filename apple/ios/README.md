# SSHTrust iOS (SwiftUI)

Bản đầu của app iOS, đi cùng luồng với app macOS và dùng lại `../SSHTrustKit` (OIDC PKCE, CAClient,
KeyStore phần mềm + Secure Enclave, PoP khớp vector Go). Không có thư viện bên thứ ba. Chỉ dùng nội bộ (chưa có Apple Developer account trả phí).

## Cấu trúc

```
project.yml                 # XcodeGen -> SSHTrust.xcodeproj (chỉ commit project.yml; .xcodeproj và Info.plist là file sinh)
SSHTrustiOSCore/            # Swift package: logic không UI, `swift test` chạy được trên macOS
  Sources/SSHTrustiOSCore/  # Stage (state machine), AppModel, Backend (LiveBackend), Settings, Validation, CertExport
  Tests/SSHTrustiOSCoreTests/
Sources/SSHTrust/           # SwiftUI: tab Máy chủ (+ onboarding, chi tiết chứng chỉ), Nhật ký, Cài đặt
```

`SSHTrustiOSCore` là bản gọn của `SSHTrustMacCore` (không import được vì macOS-only): cùng `Stage`, `AppSettings`,
`Validation` (= `SSHCommand.validate`), cùng quy tắc chọn account và principal `<server>:<account>`.

## Dựng

```sh
cd apple/ios
xcodegen generate                       # cần /opt/homebrew/bin/xcodegen
xcodebuild -project SSHTrust.xcodeproj -scheme SSHTrust -configuration Debug   # hoặc Release
  -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO build
cd SSHTrustiOSCore && swift test        # unit test logic
```

Thông số: iOS 16+, bundle id `vn.evgcorp.sshtrust.ios`, URL scheme `sshtrust` (redirect `sshtrust://callback`),
ATS chỉ cho phép http local ở bản Debug (`NSAllowsLocalNetworking`), Release chỉ https (xem mục Mạng). Chạy bản Debug
với stack dev (`make up`): trên iOS Simulator `localhost` là máy host nhưng `keycloak` thì không phân giải; thêm `keycloak`
vào hosts của host (simulator dùng DNS của host). Trên thiết bị thật bản Debug chỉ http tới localhost/keycloak, nên cần
dựng CA/Keycloak qua https (hoặc truyền cấu hình cấp sẵn).

## Luồng

Đăng nhập (`ASWebAuthenticationSession`) -> đăng ký thiết bị (`platform=ios`, tên mặc định `UIDevice.name`,
`os_version="iOS x.y"`, không serial, `key_protection=secure_enclave` trên máy thật, `software` trên Simulator) -> chờ admin duyệt (poll 5 giây) -> danh sách
`account@server` từ CA (tìm kiếm) -> chọn một dòng thì xin cert principal `<server>:<account>` -> màn chi tiết
(KeyID, principals, thời hạn còn lại). Tab Nhật ký (`/v1/audit/me`), Cài đặt (CA URL, issuer, client id, mẫu host,
chế độ tương thích, ghim host CA, đăng xuất, quên thiết bị). Token và khóa nằm trong Keychain của Kit; token không được log.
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
- known_hosts: dòng `@cert-authority <mẫu> <host CA>` chỉ xuất khi (1) mẫu host đã đặt và cụ thể (mặc định RỖNG, `*` trần bị
  từ chối), (2) host CA parse được như đúng một khóa `ecdsa-sha2-nistp256` (một dòng, base64 chuẩn tắc, không ký tự điều
  khiển; dòng xuất dựng lại từ khóa đã parse, bỏ comment), (3) fingerprint khớp bản ghim: TOFU lần đầu theo từng CA URL, hoặc
  `host_ca_fingerprint` cấp sẵn (khi có thì không TOFU). Khác ghim -> từ chối known_hosts + cảnh báo; Cài đặt có "Xóa ghim host CA".
  Khóa + cert vẫn xuất được khi known_hosts bị từ chối (kèm lý do trên màn hình).

## Mạng, ATS và cấu hình cấp sẵn

- Release: chỉ `https` (ATS mặc định, không có exception); CA URL/Issuer mặc định TRỐNG cho tới khi cấu hình. Không còn
  `http`. Debug (`#if DEBUG` trong `TransportPolicy`): cho `http` tới `localhost`, `127.0.0.1`, `::1` và `keycloak` (liệt kê
  rõ vì stack dev đặt `KC_HOSTNAME=http://keycloak:8080` và OIDC so issuer tuyệt đối; host một nhãn khác KHÔNG còn được coi là
  local). Mặc định Debug vẫn là stack dev. Info.plist: Release không có `NSAppTransportSecurity`; Debug được thêm
  `NSAllowsLocalNetworking` bởi script postBuild trong `project.yml` (PlistBuddy trên Info.plist đã build).
- Cấp sẵn (khi có thì ô CA/Issuer/Client ID/mẫu host chỉ đọc, ghi đè mọi chỉnh sửa, không ghi xuống UserDefaults):
  Managed App Config `com.apple.configuration.managed` với khóa `ca_url`, `issuer`, `client_id`, `host_pattern`,
  `host_ca_fingerprint`; hoặc build setting `SSHTRUST_CA_URL`, `SSHTRUST_ISSUER`, `SSHTRUST_CLIENT_ID`, `SSHTRUST_HOST_PATTERN`,
  `SSHTRUST_HOST_CA_FINGERPRINT` (truyền `xcodebuild ... SSHTRUST_CA_URL=https://ca.corp`) -> khóa Info.plist `SSHTrustCAURL`...
  Managed thắng build setting.
- Đổi CA/Issuer thủ công: hộp xác nhận hiện host đích (và phải đăng nhập/đăng ký lại); `AppModel.apply` từ chối nếu thiếu
  `confirmedEndpoints`. Ô cấu hình sai (http ở Release, mẫu `*`...) hiện lỗi đỏ và nút Lưu bị khóa.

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
dùng SE (UI khóa công tắc, `apply` từ chối bật). Dùng SSH với khóa SE cần terminal nhúng (chưa có). Chưa có App Attest
(cần tài khoản trả phí): `attestation(for:)` trả nil, CA ghi `attested=false`; nếu CA đặt `require_attestation: enforce`
thì thiết bị bị từ chối (xem phần Go trong báo cáo, mặc định `record` thì cho qua).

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
5. Mạng: iPhone phải tới được CA và Keycloak. Đặt Địa chỉ CA/Issuer về IP/hostname của máy dev trong tab Cài đặt (xem mục Dựng);
   (Release chỉ https; Debug chỉ http tới localhost/keycloak.)

Checklist kiểm tra Secure Enclave thật (làm thủ công, chưa ai chạy trong repo này):

- [ ] Máy đã đặt passcode và đăng ký Face ID/Touch ID (nếu không, tạo khóa báo lỗi rõ ràng).
- [ ] Cài đặt > Khóa: công tắc "Ưu tiên Secure Enclave" bật; tab Cài đặt hiển thị "Khóa: Secure Enclave" sau khi đăng ký.
- [ ] Đăng nhập, đăng ký thiết bị: Face ID hiện khi app ký proof; trên CA, thiết bị có `key_protection=secure_enclave`
      (`GET /v1/devices` hoặc admin portal), `attested=false`.
- [ ] Admin duyệt, xin chứng chỉ cho một server: Face ID hiện; chứng chỉ có KeyID `<user>@<device-id>`. Bấm hủy Face ID: thấy thông báo
      tiếng Việt "Bạn đã hủy xác thực...", app không treo.
- [ ] Thoát hẳn app, mở lại: thiết bị vẫn ở trạng thái đã đăng ký (khóa tải lại từ Keychain), xin chứng chỉ lại được.
- [ ] Bật chế độ tương thích: công tắc bị khóa, màn chi tiết cert báo "không dùng được với Secure Enclave".
- [ ] Cài đặt > Quên thiết bị, đăng ký lại: ra device id mới (khóa mới).
- [ ] (Tùy chọn) Thêm một vân tay mới rồi ký: với `.biometryCurrentSet` phải báo khóa không còn dùng được.

## Đã kiểm chứng / chưa

- Đã chạy: `swift test` trong `SSHTrustKit` và `SSHTrustiOSCore` (macOS; Debug và `-c release`), `xcodebuild ... build` cho
  `generic/platform=iOS Simulator` ở cả Debug và Release; kiểm tra Info.plist đã build (Debug có ATS local, Release không có).
- Chưa chạy: app trên simulator/thiết bị (runtime simulator đang unavailable, chưa ký được); chưa thử đăng nhập
  Keycloak thật, share sheet (xem danh sách loại trừ thực tế hiện gì), clipboard, hộp xác nhận, và hành vi ATS/Managed App Config trên máy thật.

## Hạn chế và việc tiếp theo

- Secure Enclave đã có (xem trên) nhưng chưa chạy trên iPhone thật; App Attest cần Apple Developer trả phí, chưa làm.
- `Quên thiết bị` chỉ xóa khóa của loại đang dùng; khóa của loại kia (nếu đã đổi ưu tiên giữa chừng) còn mồ côi trong Keychain.
- Chưa có terminal nhúng: dự kiến SwiftNIO SSH + SwiftTerm (cần thêm package, kiểm tra mạng trước).
- Chưa nhận callback qua `onOpenURL` ngoài ASWebAuthenticationSession; chưa có UI iPad riêng.
- Không có cache danh sách server trên đĩa (mở app là tải lại).
