# Luồng của CLIENT DESKTOP (`sshtrust`)

Tài liệu rà soát mã thật tại `cmd/sshtrust/*` và `internal/agent/*` (HEAD `619a5c8`). Mỗi sơ đồ bám theo hàm được nêu ở mục "Mã nguồn". Thứ gì chưa có trong mã được ghi "chưa cài" (mục 3), không vẽ như đã có.

## 1. Tổng quan

### 1.1 Participant dùng trong các sơ đồ

| Alias | Ý nghĩa | Ghi chú theo mã |
| --- | --- | --- |
| U | Người dùng | Gõ lệnh, xác thực ở trình duyệt, Touch ID hoặc mật khẩu đăng nhập |
| C | Client CLI sshtrust | `cmd/sshtrust` (struct `app`) và `internal/agent` |
| KS | Keystore thiết bị | `SoftwareKeyStore` (file) hoặc `SecureEnclaveKeyStore` (binary phụ `sshtrust-se`). TPM chưa cài |
| AG | ssh-agent | Agent hệ thống (`SSH_AUTH_SOCK`, named pipe trên Windows) hoặc agent tạm trong tiến trình (`SEAgentServer`) |
| SSH | ssh (OpenSSH client) | Tìm bằng `exec.LookPath("ssh")`; chạy với argv riêng, không qua shell |
| KC | Keycloak | OIDC issuer do CA công bố |
| CA | CA server | `ca_url` của profile |
| N | Node agent | Client desktop không gọi trực tiếp |
| S | Server SSH (sshd) | Đích của `ssh` |
| V | Vault | Client desktop không gọi trực tiếp |
| FS | File cục bộ | `~/.sshtrust` (đổi bằng `SSHTRUST_HOME`) và kho token của hệ điều hành |

### 1.2 Bố cục thư mục trạng thái

```text
~/.sshtrust/                         thư mục gốc (0700, EnsurePrivateDir)
  profiles.json                      danh sách CA (profile) và CA mặc định
  .lock                              khóa liên tiến trình của thư mục gốc
  .refresh                           dấu thời gian cho lần __refresh nền gần nhất
  ssh_config                         do sync-config sinh ra, gộp mọi CA
  profiles/TÊN/                      toàn bộ trạng thái của một CA (xem bảng b cuối file)
```

Mỗi profile là một "state dir" độc lập: token (gắn issuer + client_id), khóa thiết bị, chứng chỉ, discovery, cache server, Host CA, KRL. Lệnh luôn chạy với `dir = profiles/TÊN`.

### 1.3 Danh sách lệnh trong `commandTree()`

`ssh`, `connect`, `servers`, `cert`, `sync-config`, `log`, `status`, `login`, `enroll`, `unenroll`, `logout`, `completion`, `version`, `__complete` (ẩn), `__refresh` (ẩn), `ca add|list|remove|default`. Lệnh `admin` đã bỏ (in thông báo, mã 2). Không có lệnh `ca use` (tên đúng là `ca default`) và không có lệnh `fleet`/`migrate` riêng: `fleet.go` là cơ chế chạy một lệnh trên nhiều CA, `migrate.go` chạy tự động ở lần mở state đầu tiên.

Cờ `--ca TÊN|URL` có ở: `ssh`, `connect`, `servers`, `cert`, `log`, `status`, `login`, `enroll`, `unenroll`, `logout`, `sync-config`. Riêng `sync-config` từ chối cờ này (`caScoped` có nhưng `runProfiles` báo lỗi).

### 1.4 Mã thoát

`0` thành công. `2` lỗi cách dùng (`errUsage`, lệnh không hợp lệ, lệnh `ca` trống). `130` người dùng hủy (`ErrCancelled`). `77` cần đăng nhập (`agent.LoginRequired`: không có token, phiên hết hạn, hoặc CA trả 401 trừ `reauth_required`); với `--json`, stdout nhận thêm một dòng `{"error_code":"login_required","error":...}`, app macOS dựa vào tín hiệu này thay vì tìm cụm từ trong stderr (riêng lệnh `ssh` không có `--json`, và mã của lệnh từ xa có thể trùng 77). Mã của chính `ssh` khi chạy như tiến trình con (`errExit`). Còn lại `1`.

## 2. Các luồng

### 2.1 Điều phối lệnh và chọn CA

Mọi lệnh đi qua `run` rồi `runProfiles`: phân giải lệnh, mở thư mục trạng thái (di trú nếu cần), chọn một CA hoặc cả nhóm CA rồi gọi `dispatch`.

Lệnh/điểm vào: mọi lệnh `sshtrust ...` (`main.run`, `runProfiles`, `openState`).

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant FS as File cục bộ
U->>C: sshtrust LỆNH [cờ] [--ca TÊN]
C->>C: Resolve theo commandTree rồi ParseArgs, sai cờ thì thoát mã 2
alt version, help, __complete
    C-->>U: in kết quả, không đọc cấu hình, mã 0
else completion
    C-->>U: in script shell, không chạm thư mục trạng thái
else lệnh cần trạng thái
    C->>FS: openState: LockState(.lock), chờ tối đa 2 giây
    C->>FS: recoverStaging rồi đọc và validate profiles.json
    opt chưa có profiles.json
        C->>FS: migrateLegacy (xem 2.2)
    end
    C->>FS: resumeTokenMoves rồi nhả khóa .lock
    alt nhóm ca
        C->>C: cmdCA (2.3 đến 2.6)
    else sync-config
        C->>C: từ chối --ca và SSHTRUST_CA, chạy trên mọi profile
    else status không chọn CA và có từ 2 profile
        C->>C: statusAll, lần lượt từng CA
    else servers, connect, ssh, __refresh
        C->>C: có selector thì một CA, không thì mọi CA (fleet)
    else lệnh một CA
        C->>C: choose: --ca, SSHTRUST_CA, SSHTRUST_CA_URL, mặc định, CA duy nhất
        C->>FS: openProfile: CheckCAURL rồi đọc profiles/TÊN/config.json
        C->>C: dispatch tới cmdLogin, cmdEnroll, cmdCert, ...
    end
end
```

Mã nguồn:
- `cmd/sshtrust/main.go`: `run`, `report`, `hasHandler`, `dispatch`
- `cmd/sshtrust/cmd_ca.go`: `runProfiles`, `selector`, `resolveSelector`, `fleetDispatch`, `statusAll`
- `cmd/sshtrust/profiles.go`: `openState`, `withStateLock`, `profileFile.choose`, `openProfile`, `setPeers`
- `internal/agent/cli.go`: `Resolve`, `ParseArgs`; `internal/agent/statelock.go`: `LockState`

Nhánh lỗi và luật an toàn:
- Khóa `.lock` chỉ giữ trong lúc đọc, di trú, đọc-sửa-ghi `profiles.json`; không giữ khi chờ mạng hoặc chờ người dùng. Không khóa được trong 2 giây thì lỗi "tiến trình sshtrust khác đang chạy?" (không treo vô hạn). Nền tảng không có khóa tệp: từ chối đổi trạng thái (`ErrStateLockUnsupported`).
- `SSHTRUST_CA_URL` chỉ chọn profile đã có, không bao giờ tạo profile; URL chưa có thì lỗi kèm gợi ý `sshtrust ca add`. Nhiều CA, không có mặc định, không có `--ca`: lỗi liệt kê tên các CA.
- `__refresh` dùng `readStateNoMigrate`: không di trú, không có `profiles.json` thì không làm gì. `__complete` cũng không di trú.
- `openProfile` ép `ca_url` của profile lên cấu hình, bất kể `config.json` hay môi trường nói gì; `CheckCAURL` chỉ nhận https, hoặc http tới loopback, không có userinfo.
- Cờ `--ca` đặt trước tên lệnh bị bắt và in gợi ý "đặt sau tên lệnh".
- Biến `SSHTRUST_ISSUER`, `SSHTRUST_CLIENT_ID`, `SSHTRUST_HOST_PATTERN` đã bỏ: chỉ in cảnh báo một lần mỗi lần chạy (`warnRetiredEnv`).

### 2.2 Di trú trạng thái một-CA sang profile

Trạng thái kiểu cũ (file nằm thẳng trong `~/.sshtrust`) tự được chuyển vào `profiles/TÊN/` ở lần mở state đầu tiên. Từng bước có thể hoàn tác; điểm commit là ghi `profiles.json`.

Lệnh/điểm vào: tự động ở `openState`, `withPF`, `prepareProfilesLocked` (không có lệnh riêng).

```mermaid
sequenceDiagram
autonumber
participant C as Client CLI sshtrust
participant FS as File cục bộ
opt dư .migrating hoặc một profiles/TÊN mà không có profiles.json
    C->>FS: recoverStaging: đưa entry về lại thư mục gốc
end
C->>FS: liệt kê entry cũ (config.json, id_ecdsa, device_se, certs, known_hosts, ...) trừ file token
C->>FS: ca_url lấy từ config.json cũ, rỗng thì SSHTRUST_CA_URL (chỉ lần di trú này)
C->>FS: đọc token cũ vào bộ nhớ, lỗi khác ErrNoToken thì dừng khi chưa đổi gì
C->>FS: mkdir .migrating rồi rename từng entry vào đó, kèm .token-pending nếu có token
C->>FS: rename .migrating thành profiles/TÊN
C->>FS: ghi profiles.json (điểm commit)
alt ghi profiles.json lỗi
    C->>FS: rename ngược và restoreStaging, giữ nguyên trạng thái cũ
end
C->>FS: finishTokenMove: lưu token vào kho của profile (khóa theo đường dẫn mới)
C->>FS: xóa token cũ ở thư mục gốc rồi xóa .token-pending
C->>FS: xóa ssh_config cũ vì nó chứa đường dẫn khóa cũ
Note over C,FS: lần chạy sau nếu còn .token-pending thì resumeTokenMoves lưu lại token
```

Mã nguồn:
- `cmd/sshtrust/migrate.go`: `prepareProfilesLocked`, `recoverStaging`, `restoreStaging`, `legacyCAURL`, `migrateLegacy`, `finishTokenMove`, `resumeTokenMoves`
- `cmd/sshtrust/profiles.go`: `canonicalCAURL`, `deriveProfileName`, `writeProfiles`

Nhánh lỗi và luật an toàn:
- Chỉ chuyển các file nằm trong `legacyStateNames` (và `known_hosts.bak*`); file lạ để nguyên.
- Không có `ca_url` ở đâu cả thì không làm gì (entry cũ để nguyên). `ca_url` sai thì lỗi, chưa đổi gì.
- Token Keychain và blob DPAPI gắn với đường dẫn thư mục, nên token được lưu lại ở kho của profile rồi mới xóa bản cũ; token cũ không đọc được thì dừng, chờ mở khóa kho bảo mật.
- Thư mục `profiles/` có nội dung mà không có `.migrating` và không có `profiles.json`: dừng, yêu cầu xử lý thủ công (không đoán trạng thái nào đúng).
- `cmdLogin` sau này xóa `.token-pending` và token cũ ở gốc vì token mới là bản đúng.

### 2.3 ca add

Thêm một CA thành profile. Hỏi CA về `host_pattern` ngoài khóa; từ chối nếu chồng lấn với CA khác.

Lệnh/điểm vào: `sshtrust ca add URL [--name TÊN]` (`cmdCA` rồi `caAdd`).

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant CA as CA server
participant FS as File cục bộ
U->>C: sshtrust ca add URL [--name TÊN]
C->>FS: withPF (khóa .lock): đọc profiles.json, chụp snapshot
C->>C: newProfile: canonicalCAURL, từ chối trùng URL hoặc tên, tên mặc định từ nhãn đầu của host
C->>CA: GET /v1/client-config (công khai, không token, không giữ khóa)
alt CA trả lời
    CA-->>C: issuer, client_id, host_pattern, required_acr
else lỗi mạng hoặc 404
    C-->>U: cảnh báo, host_pattern sẽ được kiểm khi đăng nhập
end
C->>C: clashesWith: HostPatternOverlap với host_pattern đã cache của các profile khác
alt có chồng lấn
    C-->>U: từ chối, nêu tên hai CA, không ghi gì
end
C->>FS: withPF lần hai: kiểm danh sách không đổi và thư mục profile chưa tồn tại
C->>FS: xóa token còn sót của đường dẫn thư mục này
C->>FS: ghi profiles.json, đặt mặc định nếu đây là CA đầu tiên
C->>FS: ghi profiles/TÊN/config.json chỉ có ca_url
alt ghi config.json lỗi
    C->>FS: khôi phục profiles.json như cũ
end
C-->>U: Đã thêm CA, gợi ý sshtrust login --ca TÊN
```

Mã nguồn:
- `cmd/sshtrust/cmd_ca.go`: `caAdd`, `withPF`, `positional`
- `cmd/sshtrust/profiles.go`: `newProfile`, `clashesWith`, `cachedHostPattern`, `writeProfiles`
- `internal/agent/discovery.go`: `FetchClientConfig`; `internal/agent/hostpattern.go`: `HostPatternOverlap`

Nhánh lỗi và luật an toàn:
- Khóa `.lock` không giữ trong lúc chờ CA trả lời; sau đó kiểm lại danh sách (nếu có tiến trình khác chen vào: lỗi "chạy lại lệnh").
- `host_pattern` chồng nhau (so conservative, `!` bị bỏ qua) thì không thêm CA; CA chưa có cache `host_pattern` thì không coi là chồng (kiểm lại ở lần đăng nhập hoặc ghi Host CA).
- Thư mục `profiles/TÊN` còn sót thì từ chối (không dùng lại khóa hay token của CA cũ).
- Tên profile chỉ `[a-z0-9][a-z0-9-]{0,31}`; URL phải qua `CheckCAURL`.

### 2.4 ca list

Liệt kê profile (bảng hoặc JSON). Không dùng mạng.

Lệnh/điểm vào: `sshtrust ca list [--json]` (`caList`).

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant FS as File cục bộ
U->>C: sshtrust ca list [--json]
C->>FS: withPF: khóa .lock, di trú nếu cần, đọc profiles.json
loop mỗi profile
    C->>FS: đọc profiles/TÊN/config.json lấy device_id
    C->>C: Enrolled = device_id khác rỗng, Default = trùng mặc định
end
alt --json
    C-->>U: mảng JSON name, ca_url, default, enrolled
else bảng
    C-->>U: TÊN, MẶC ĐỊNH, THIẾT BỊ, CA (qua agent.Clean)
end
```

Mã nguồn: `cmd/sshtrust/cmd_ca.go`: `cmdCA`, `caList`; `cmd/sshtrust/main.go`: `readConfig`.

Nhánh lỗi và luật an toàn:
- Không có profile nào thì in hướng dẫn `ca add` (không phải lỗi).
- "Đã đăng ký" chỉ nghĩa là máy có `device_id` cục bộ, không hỏi CA.

### 2.5 ca default

Đặt CA mặc định dùng khi không có `--ca`.

Lệnh/điểm vào: `sshtrust ca default TÊN` (`caDefault`).

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant FS as File cục bộ
U->>C: sshtrust ca default TÊN
C->>FS: withPF: khóa .lock, đọc profiles.json
C->>C: tìm profile theo tên (chữ thường)
alt không có
    C-->>U: lỗi không có CA, gợi ý ca list
else có
    C->>FS: ghi profiles.json với default = TÊN (0600, nguyên tử)
    C-->>U: CA mặc định: TÊN
end
```

Mã nguồn: `cmd/sshtrust/cmd_ca.go`: `caDefault`; `cmd/sshtrust/profiles.go`: `writeProfiles`.

Nhánh lỗi và luật an toàn:
- Chỉ nhận tên profile, không nhận URL (khác với `--ca`).
- Mặc định bị xóa khi `ca remove` xóa đúng CA đó (xem 2.6); không tự chọn CA khác.

### 2.6 ca remove

Xóa một CA khỏi máy: thu hồi thiết bị ở CA trước (trừ `--local`), rồi xóa token, cache, khóa và profile.

Lệnh/điểm vào: `sshtrust ca remove TÊN [--local] [--yes]` (`caRemove`).

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant KC as Keycloak
participant CA as CA server
participant KS as Keystore thiết bị
participant FS as File cục bộ
U->>C: sshtrust ca remove TÊN [--local] [--yes]
C->>FS: withPF: tìm profile (nhả khóa ngay sau khi đọc)
alt không có --yes
    C->>U: hỏi xác nhận (cần terminal tương tác)
    U-->>C: có hoặc không
end
alt không --local và đã có device_id
    C->>KC: lấy access token (xem 2.10)
    C->>CA: POST /v1/devices/ID/revoke (404 coi như đã thu hồi)
end
C->>KS: Forget: xóa khóa thiết bị và khóa người dùng (kể cả blob Secure Enclave)
C->>FS: xóa certs/, đặt device_id rỗng trong config.json
C->>FS: Logout --local: xóa token trong kho, xóa servers.json
C->>FS: withPF: RemoveAll profiles/TÊN rồi ghi lại profiles.json
C-->>U: Đã xóa CA, nhắc chạy sync-config nếu ssh_config còn tồn tại
```

Mã nguồn:
- `cmd/sshtrust/cmd_ca.go`: `caRemove`; `cmd/sshtrust/cmd_unenroll.go`: `unenroll`; `cmd/sshtrust/main.go`: `forgetDevice`
- `internal/agent/login.go`: `Logout`; `internal/agent/servercache.go`: `RemoveCaches`

Nhánh lỗi và luật an toàn:
- Không có terminal tương tác và không có `--yes`: từ chối (không tự đồng ý). Người dùng từ chối: `ErrCancelled`, mã 130.
- CA không thu hồi được thiết bị (mạng, hết phiên, 4xx khác 404): dừng, không xóa gì (khóa và profile còn nguyên); dùng `--local` để bỏ qua CA (thiết bị vẫn còn trên CA tới khi bị thu hồi).
- Chưa có thiết bị (`device_id` rỗng và `key_protection` rỗng): bước unenroll chỉ in "chưa đăng ký", các bước xóa token và profile vẫn chạy.
- Logout ở đây luôn `--local`: không thu hồi refresh token và không kết thúc phiên SSO Keycloak.
- `ssh_config` chung không tự cập nhật.

### 2.7 Discovery: GET /v1/client-config

Lấy `issuer`, `client_id`, `host_pattern`, `required_acr` từ CA (nguồn duy nhất, client không đặt tay). Lệnh nào cần issuer đều qua `ensureConfig`; kết quả cache 12 giờ.

Lệnh/điểm vào: `ensureConfig` (gọi từ `a.token`, `login`, `status`, `connect`, `logout`); `Discoverer.Get`.

```mermaid
sequenceDiagram
autonumber
participant C as Client CLI sshtrust
participant FS as File cục bộ
participant CA as CA server
C->>C: checkDiscoveryURL: chỉ https, hoặc http tới loopback
C->>FS: đọc discovery.json, khớp ca_url và qua Validate thì dùng
alt cache còn trẻ hơn 12 giờ và không force
    FS-->>C: dùng bản cache
else cần hỏi CA (hết hạn hoặc login force)
    C->>CA: GET /v1/client-config (timeout 10 giây, tối đa 64 KiB)
    alt 200
        CA-->>C: JSON issuer, client_id, host_pattern, required_acr
        C->>C: Validate từng trường (https, regexp client_id, host_pattern ASCII không khoảng trắng)
        C->>FS: ghi discovery.json 0600 nguyên tử, cảnh báo nếu issuer đổi
    else 404
        CA-->>C: ErrDiscoveryUnsupported, cần CA API 0.11.0 trở lên
    else lỗi mạng hoặc 5xx
        alt cache không quá 7 ngày và (không force hoặc là lỗi mạng)
            C->>FS: dùng cache cũ kèm cảnh báo
        else
            C-->>C: trả lỗi, không dùng cache
        end
    end
end
C->>C: apply: Login.Issuer, ClientID, ACR và cờ AdoptLegacy theo cache có trước lượt chạy này
```

Mã nguồn:
- `internal/agent/discovery.go`: `Discoverer.Get`, `FetchClientConfig`, `discoveryHTTPClient`, `classifyFetchError`, `LoadDiscoveryCache`, `SaveDiscoveryCache`, `ClientDiscovery.Validate`
- `cmd/sshtrust/main.go`: `ensureConfig`, `apply`, `discoveryError`

Nhánh lỗi và luật an toàn:
- Chuyển hướng chỉ trong cùng host, tối đa 3 lần, không bao giờ từ https xuống http; chuyển hướng bị từ chối thì không dùng cache (có thể có kẻ tấn công).
- Chỉ lỗi tạm thời (mạng, 5xx) mới được thay bằng cache cũ; 404, trạng thái khác, payload bị từ chối thì trả lỗi. `login` (force) chỉ dùng cache khi không kết nối được, vì đó là lúc người dùng chọn trang đăng nhập để gõ mật khẩu.
- CLI gọi không kèm `?platform=`; CA coi vắng là client desktop (xem mục 3).
- Token cũ chưa ghi issuer/client_id chỉ được "nhận lại" nếu cache trước lượt chạy khớp issuer và client_id hiện tại; nếu `config.json` đời cũ nêu issuer khác thì từ chối bất kể cache.
- Tin cậy issuer = tin kênh TLS tới CA (không ghim phía client; quyết định đã ghi trong docs/vi/dev/client-config.md).

### 2.8 login (trình duyệt, Authorization Code + PKCE)

Đăng nhập Keycloak qua trình duyệt, redirect về cổng loopback. Gửi `acr_values` nếu CA yêu cầu để Keycloak step-up MFA.

Lệnh/điểm vào: `sshtrust login [--ca TÊN]` (`cmdLogin`, `Login.Browser`).

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant KC as Keycloak
participant CA as CA server
participant FS as File cục bộ
U->>C: sshtrust login
C->>CA: GET /v1/client-config (force, xem 2.7)
C->>KC: GET ISSUER/.well-known/openid-configuration
C->>C: kiểm token_endpoint và authorization_endpoint (https hoặc loopback)
C->>C: mở cổng 127.0.0.1 ngẫu nhiên, tạo PKCE S256 và state, thêm acr_values nếu có
C->>U: in URL (đã Clean) và mở trình duyệt (open, rundll32, xdg-open)
U->>KC: mật khẩu và MFA
KC-->>C: redirect 127.0.0.1:PORT/callback với code và state
alt state sai hoặc code trống
    C-->>KC: HTTP 400, vẫn chờ phiên thật
else Keycloak trả error
    C-->>U: lỗi, kèm gợi ý offline_access nếu liên quan
end
C->>KC: POST token_endpoint: code và code_verifier (không theo redirect, 30 giây mỗi request)
KC-->>C: access_token, refresh_token (offline_access), id_token
C->>FS: Save token kèm issuer và client_id vào kho token
C->>C: warnACRMismatch: đọc claim acr không kiểm chữ ký, chỉ để cảnh báo
C->>FS: xóa .token-pending và token cũ ở gốc nếu có, RemoveCaches (servers.json)
C->>CA: GET /v1/servers (tối đa 5 giây) để làm nóng cache
C->>FS: ghi servers.json
C-->>U: Đăng nhập thành công
```

Mã nguồn:
- `cmd/sshtrust/main.go`: `cmdLogin`, `warnACRMismatch`; `cmd/sshtrust/cmd_servers.go`: `refreshServersQuiet`
- `internal/agent/login.go`: `Login.Browser`, `oauth`, `keycloakCtx`, `checkKeycloakEndpoint`, `explainLoginError`, `ACRMismatch`, `Save`

Nhánh lỗi và luật an toàn:
- `required_acr` sai mẫu `^[A-Za-z0-9._-]{1,64}$` thì từ chối trước khi mở trình duyệt.
- Hết 5 phút không có callback: lỗi "login timed out". Ctrl-C: hủy theo `ctx`.
- `state` lạ không làm hỏng phiên đăng nhập thật (chống yêu cầu cục bộ chen vào).
- Mọi lời gọi Keycloak có timeout 30 giây/lần, không theo redirect (tránh gửi lại code, verifier, refresh token đi nơi khác). Endpoint chỉ chấp nhận https hoặc http loopback, kiểm trước khi gửi gì tới đó và trước khi mở trình duyệt.
- Token được ghi kèm `issuer` và `client_id`; không bao giờ được trình ra cho issuer khác (xem 2.10).
- Không đạt acr: chỉ cảnh báo, CA sẽ từ chối principal nhạy cảm ở bước ký.
- Làm nóng `servers.json` lỗi thì bỏ qua im lặng.

### 2.9 login --device (Device Authorization Grant)

Cho máy không có trình duyệt. Không step-up MFA được (Keycloak không nhận `acr_values` ở device grant).

Lệnh/điểm vào: `sshtrust login --device` (`Login.Device`).

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant KC as Keycloak
participant FS as File cục bộ
U->>C: sshtrust login --device
C->>C: ensureConfig force (2.7), ValidateRequiredACR
C->>KC: GET ISSUER/.well-known/openid-configuration
alt CA có required_acr
    C-->>U: cảnh báo: device grant không đòi được MFA, hãy dùng sshtrust login nếu bị từ chối
end
C->>C: kiểm device_authorization_endpoint
C->>KC: POST device_authorization_endpoint (client_id, scope openid offline_access)
KC-->>C: device_code, user_code, verification_uri
C->>C: kiểm verification_uri và verification_uri_complete (https hoặc loopback)
C->>U: in địa chỉ và mã (đã Clean)
U->>KC: mở địa chỉ trên máy khác, nhập mã, đăng nhập
loop thăm dò theo interval của Keycloak
    C->>KC: POST token_endpoint (grant device_code)
    KC-->>C: authorization_pending hoặc token
end
C->>FS: Save token kèm issuer và client_id
C->>C: warnACRMismatch, xóa cache và làm nóng servers.json như 2.8
```

Mã nguồn: `internal/agent/login.go`: `Login.Device`, `oauth`, `checkKeycloakEndpoint`; `cmd/sshtrust/main.go`: `cmdLogin`.

Nhánh lỗi và luật an toàn:
- Vòng chờ không có giới hạn tổng (người dùng có thời gian nhập mã); mỗi request vẫn bị giới hạn 30 giây. Ctrl-C để thoát.
- URL xác minh sai transport thì từ chối, không in ra.
- Token nhận được có thể thiếu acr: sau đó `ssh` tới server nhạy cảm sẽ bị CA từ chối (403 "step-up", `Explain` chỉ `sshtrust login`).

### 2.10 Lấy access token (refresh, ràng buộc issuer)

Mọi lệnh gọi CA đều lấy token qua `a.token` -> `Login.Token`. Token chỉ trình ra cho đúng issuer và client_id đã cấp nó.

Lệnh/điểm vào: `app.token`, `Login.Token`, `tokenInteractive`, `relogin`.

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant KC as Keycloak
participant FS as File cục bộ
C->>C: ensureConfig (2.7) lấy issuer và client_id
C->>FS: Load token từ kho (Keychain, DPAPI, hoặc token.json)
alt chưa có token
    C-->>U: lỗi chưa đăng nhập, chạy sshtrust login
else đã có
    C->>C: checkBinding: issuer và client_id lưu cùng token phải khớp hiện tại
    alt không khớp, hoặc token cũ không có ghi nhận và không được AdoptLegacy
        C->>FS: Delete token, không gửi gì tới issuer hiện tại
        C-->>U: lỗi phải đăng nhập lại
    else khớp
        C->>KC: GET ISSUER/.well-known/openid-configuration
        C->>KC: POST token_endpoint với refresh_token (chỉ khi access token hết hạn)
        KC-->>C: access token mới, refresh token mới nếu xoay
        C->>FS: Save token (giữ id_token cũ nếu bản mới không có, ghi binding)
    end
end
opt lệnh tương tác và token bị yêu cầu đăng nhập lại
    C->>U: Đăng nhập lại ngay bây giờ? mặc định có
    U-->>C: có thì chạy cmdLogin (2.8) rồi lấy token lại
end
```

Mã nguồn:
- `internal/agent/login.go`: `Login.Token`, `checkBinding`, `bindingFailure`, `hasBinding`
- `internal/agent/tokenjson.go`: `withBinding`, `marshalToken`, `unmarshalToken`
- `cmd/sshtrust/cmd_servers.go`: `tokenInteractive`, `relogin`, `confirm`

Nhánh lỗi và luật an toàn:
- Refresh lỗi: "phiên hết hạn, chạy lại `sshtrust login`" (kiểu `ErrLoginRequired`). Không lưu được token mới thì chỉ cảnh báo, lần sau refresh lại.
- Issuer hoặc client_id đổi (CA công bố issuer khác, đổi `ca_url`): token bị xóa và không gửi refresh token tới nơi mới.
- Mỗi lần gọi có một request tới `.well-known` của Keycloak (go-oidc), kể cả khi access token còn hạn: lệnh cần token mà Keycloak không tới được thì lỗi mạng.
- Nhiều CA: các lượt tải song song tắt `interactive` nên không hỏi đăng nhập, chỉ báo lỗi (xem 2.19).
- `confirm` trả "không" khi EOF, nên script không tự đồng ý.

### 2.11 logout

Kết thúc phiên Keycloak (thu hồi refresh token, mở trình duyệt đăng xuất SSO) rồi luôn xóa token cục bộ.

Lệnh/điểm vào: `sshtrust logout [--local] [--forget-device]` (`dispatch` nhánh `logout`, `Login.Logout`).

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant KC as Keycloak
participant FS as File cục bộ
U->>C: sshtrust logout [--local] [--forget-device]
alt không --local
    C->>C: ensureConfig, không lấy được issuer thì cảnh báo và chuyển sang --local
end
C->>FS: Load token từ kho
opt không local, có token và issuer, client_id còn khớp
    C->>KC: GET ISSUER/.well-known/openid-configuration (tổng 5 giây)
    C->>KC: POST revocation_endpoint: refresh_token (RFC 7009, không theo redirect)
    C->>U: mở trình duyệt tới end_session_endpoint kèm id_token_hint
    U->>KC: kết thúc phiên SSO
end
C->>FS: Delete token ở mọi nơi (Keychain, DPAPI, token.json)
C->>FS: RemoveCaches: xóa servers.json
opt --forget-device
    C->>C: forgetDevice (xem 2.29), chỉ xóa cục bộ, không thu hồi ở CA
end
C-->>U: Đã đăng xuất
```

Mã nguồn: `cmd/sshtrust/main.go`: `dispatch` (case `logout`), `forgetDevice`; `internal/agent/login.go`: `Logout`, `endRemoteSession`, `revoke`, `endSessionURL`.

Nhánh lỗi và luật an toàn:
- Bước phía Keycloak không bao giờ làm logout thất bại: lỗi chỉ được in cảnh báo, token cục bộ luôn bị xóa. Binding không khớp: không gửi gì tới issuer hiện tại, chỉ xóa cục bộ.
- Không in URL đăng xuất vì nó chứa `id_token_hint`.
- Logout không thu hồi hay gỡ chứng chỉ đã cấp: chứng chỉ trong ssh-agent và các file `*-cert.pub` còn cho tới khi hết hạn.
- `--local`: không liên hệ Keycloak, không mở trình duyệt (máy không có trình duyệt).

### 2.12 Chọn loại khóa và mở keystore

Loại khóa chọn một lần lúc enroll rồi giữ nguyên; thiết bị đã đăng ký luôn mở lại đúng loại đã ghi trong `config.json`.

Lệnh/điểm vào: `ChooseEnrollKeyStore` (lúc enroll lần đầu), `KeyStoreFor` (mọi lệnh khác, trong `newApp`).

```mermaid
sequenceDiagram
autonumber
participant C as Client CLI sshtrust
participant KS as Keystore thiết bị
participant FS as File cục bộ
alt thiết bị đã enroll (device_id có trong config.json)
    C->>FS: đọc key_protection, trống nghĩa là software
    alt software
        C->>KS: SoftwareKeyStore (device_ecdsa, id_ecdsa)
    else secure_enclave
        C->>KS: SecureEnclaveKeyStore (tìm sshtrust-se khi cần ký)
    else giá trị khác (ví dụ tpm)
        C->>KS: brokenKeyStore: mọi thao tác khóa trả lỗi, không rơi về khóa khác
    end
else chưa enroll, đọc SSHTRUST_KEY_PROTECTION
    alt software
        C->>KS: khóa phần mềm
    else auto, trống, hoặc secure_enclave
        C->>C: không phải macOS thì rơi về phần mềm (secure_enclave ép thì lỗi)
        C->>KS: FindSEHelper rồi sshtrust-se available
        alt có helper và máy dùng được
            C->>KS: SecureEnclaveKeyStore
        else không
            C-->>C: rơi về khóa phần mềm kèm thông báo, hoặc lỗi nếu ép secure_enclave
        end
    end
end
```

Mã nguồn:
- `internal/agent/sekeystore.go`: `ChooseEnrollKeyStore`, `KeyStoreFor`, `brokenKeyStore`, `SoftwareKeyStore.Forget`, `SecureEnclaveKeyStore`
- `internal/agent/keystore.go`: `SoftwareKeyStore.loadOrCreate`; `internal/agent/sehelper.go`: `FindSEHelper`, `checkSEHelper`

Nhánh lỗi và luật an toàn:
- Không bao giờ tự đổi loại khóa của thiết bị đã enroll (khóa thiết bị là định danh ở CA). Muốn đổi: `unenroll` rồi `enroll` (thiết bị mới, cần duyệt lại).
- Khóa phần mềm: P-256 sinh bằng `crypto/rand`, ghi nguyên tử `device_ecdsa`, `id_ecdsa` (0600) và `.pub` (0644); nạp lại thì siết quyền về 0600 (`tightenFile`, bỏ qua trên Windows, nơi chỉ dựa vào ACL của hồ sơ người dùng).
- Helper phải là file thường, có quyền thực thi, nhóm và người khác không được ghi; `SSHTRUST_SE_HELPER` phải là đường dẫn tuyệt đối; PATH không bao giờ được dò.
- Khóa phần cứng chưa có attestation thật: CA vẫn xử lý như khóa phần mềm cho tới khi admin xác nhận (docs/vi/dev/keys.md mục 3.1).
- Windows, Linux chỉ có khóa phần mềm. TPM chưa cài (mục 3).

### 2.13 Khóa Secure Enclave qua sshtrust-se

Go không gọi được CryptoKit nên mọi thao tác khóa đi qua binary phụ `sshtrust-se` (Swift). Một khóa P-256 duy nhất vừa là khóa thiết bị vừa là khóa được chứng nhận.

Lệnh/điểm vào: `SecureEnclaveKeyStore.DeviceKey`, `UserKey`, `seSigner.SignWithAlgorithm`, `Forget` (`internal/agent/sehelper.go`).

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant KS as Keystore thiết bị (sshtrust-se, Secure Enclave)
participant FS as File cục bộ
C->>KS: sshtrust-se pubkey --dir D --role device (timeout 20 giây)
KS->>FS: tạo blob device_se nếu chưa có
KS-->>C: một dòng authorized_keys ecdsa-sha2-nistp256
C->>C: kiểm đúng một khóa và đúng loại P-256
C->>KS: sshtrust-se pubkey --dir D --role user
C->>C: khóa user phải bằng khóa device, lệch thì từ chối (helper lệch phiên bản)
C->>KS: sshtrust-se sign --dir D --role device hoặc user, stdin là thông điệp (timeout 2 phút)
KS->>U: hộp Touch ID hoặc mật khẩu đăng nhập
alt người dùng xác thực
    U-->>KS: đồng ý
    KS-->>C: base64 của r nối s, 64 byte
    C->>C: ecdsa.Verify với khóa công khai, rồi Verify kiểu SSH
else hủy
    KS-->>C: thoát mã 2, thành ErrSECancelled (mã 130 ở CLI)
end
C->>KS: sshtrust-se delete --dir D (khi unenroll hoặc forget-device)
```

Mã nguồn:
- `internal/agent/sehelper.go`: `seHelper.run`, `pubkey`, `delete`, `seSigner.SignWithAlgorithm`, `SEError`, `FindSEHelper`
- `internal/agent/sekeystore.go`: `SecureEnclaveKeyStore.signer`, `UserKey`, `Forget`

Nhánh lỗi và luật an toàn:
- Chữ ký không khớp khóa công khai thì không bao giờ được trả đi tiếp (lỗi tại client, không để CA hay sshd phát hiện).
- Mỗi lần ký là một hộp xác thực; các lần ký được tuần tự hóa bằng `signMu`. Quá thời gian chờ: lỗi (mã -1). Exit 3: máy không có Secure Enclave hoặc chưa có Touch ID hoặc mật khẩu. Đầu ra helper tối đa 8 KiB.
- `Forget`: nếu helper không chạy được vẫn xóa trực tiếp các file `device_se`, `device_se-cert.pub`, `id_se*` rồi trả lỗi của helper.
- Ranh giới an toàn thật là hộp xác thực khi ký, không phải bản thân helper (chấp nhận, docs/vi/dev/keys.md 2.1). Việc helper chỉ ký thông điệp đúng miền của từng role nằm ở mã Swift, ngoài phạm vi rà soát này.
- Chỉ macOS (`seEligibleOS`); nơi khác báo lỗi "chỉ dùng được trên macOS".

### 2.14 enroll

Đăng ký thiết bị với CA: gửi khóa công khai của thiết bị kèm chứng minh sở hữu (proof-of-possession) rồi ghi `device_id` cục bộ.

Lệnh/điểm vào: `sshtrust enroll [--name TÊN] [--json]` (`cmdEnroll`, `CAClient.Enroll`).

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant KS as Keystore thiết bị
participant KC as Keycloak
participant CA as CA server
participant FS as File cục bộ
U->>C: sshtrust enroll [--name TÊN] [--json]
C->>KC: lấy access token (2.10)
opt chưa có device_id
    C->>KS: ChooseEnrollKeyStore (2.12), loại khóa chọn một lần
end
C->>KS: DeviceKey (sinh khóa nếu chưa có)
C->>KS: ký thông điệp sshtrust-enroll-v1 gồm timestamp và khóa công khai (có thể hiện Touch ID)
C->>CA: POST /v1/devices: name, platform, os_version, serial, device_public_key, key_protection, timestamp, proof
CA-->>C: DeviceResponse với id, status (thường pending)
C->>FS: ghi config.json: device_id và key_protection (0600, nguyên tử)
C->>CA: GET /v1/servers với device_id (3 giây) làm mới cache
C->>FS: ghi servers.json
alt --json
    C-->>U: JSON thiết bị
else
    C-->>U: tên, id, trạng thái, nhắc chờ admin duyệt hoặc xác nhận phần cứng
end
```

Mã nguồn:
- `cmd/sshtrust/main.go`: `cmdEnroll`, `saveConfig`; `internal/agent/client.go`: `CAClient.Enroll`
- `internal/api/types.go`: `EnrollMessage`, `Prove`; `internal/agent/hwinfo_darwin.go`: `osVersion`, `serialNumber`

Nhánh lỗi và luật an toàn:
- Thông điệp PoP có hậu tố `-v1`; CA kiểm tuổi timestamp (lệch quá ±2 phút: 403, `Explain` gợi ý kiểm đồng hồ).
- Thiết bị mới ở trạng thái `pending`; chưa xin được chứng chỉ cho tới khi admin duyệt.
- Thiết bị đã bị xóa hẳn: CA từ chối đúng khóa đó (409 `device_deleted`, docs/vi/dev/keys.md 3.2); phải `unenroll --local` rồi enroll lại bằng khóa mới.
- `serial` và `os_version` chỉ lấy được trên macOS (`sw_vers`, `ioreg`); nền tảng khác gửi rỗng hoặc chuỗi mặc định.
- Khóa Secure Enclave: CA hiện chỉ ghi `attested=false`, nên vẫn xử lý như khóa phần mềm tới khi admin xác nhận (thông báo in ra sau enroll).
- `config.json` chỉ lưu `ca_url`, `device_id`, `key_protection`; khóa `issuer`, `client_id`, `host_pattern` đời cũ bị bỏ ở lần ghi này.
- Máy đã có `device_id` vẫn gửi lại `POST /v1/devices` với khóa hiện có (không có nhánh bỏ qua trong mã client).

### 2.15 cert

Xin chứng chỉ SSH ngắn hạn cho các principal chỉ định (hoặc mọi principal được phép) và nạp vào ssh-agent; đồng thời cập nhật Host CA và KRL.

Lệnh/điểm vào: `sshtrust cert [-s SERVER[:ACCOUNT]]... [-p PRINCIPAL]...` (`cmdCert`).

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant KS as Keystore thiết bị
participant AG as ssh-agent
participant CA as CA server
participant FS as File cục bộ
U->>C: sshtrust cert -s sshd-1:ubuntu -p sshd-2:root
C->>C: phải có device_id, nếu không thì báo chạy sshtrust enroll
opt có -s
    C->>FS: đọc servers.json, quá 10 phút thì hỏi CA (2.19)
    C->>C: principalsFor: uniqueServer và PickAccount thành principal SERVER:ACCOUNT
end
C->>CA: xin chứng chỉ có PoP (2.16), principal rỗng nghĩa là mọi principal được phép
CA-->>C: chứng chỉ, serial, principals, valid_until, user_ca, host_ca
C->>KS: UserKey lấy khóa riêng (nil với Secure Enclave)
C->>FS: ghi UserKeyPath-cert.pub (0644)
C->>AG: nạp khóa và chứng chỉ nếu khóa xuất được (2.17)
C->>FS: StoreServerCerts: certs/SERVER__ACCOUNT-cert.pub cho từng principal (0644)
C->>FS: hostKRL.Refresh (2.25)
C->>FS: syncKnownHosts với host_ca của câu trả lời (2.24), ghi host_ca.json
C->>CA: GET /v1/servers làm mới cache (3 giây)
C-->>U: KeyID, principals, hạn, hướng dẫn dùng ssh, đường dẫn Host CA và KRL
```

Mã nguồn:
- `cmd/sshtrust/main.go`: `cmdCert`; `cmd/sshtrust/cmd_servers.go`: `principalsFor`, `uniqueServer`
- `internal/agent/client.go`: `InstallCert`; `internal/agent/sshexec.go`: `StoreServerCerts`
- `cmd/sshtrust/hostca.go`: `syncKnownHosts`, `recordHostCA`

Nhánh lỗi và luật an toàn:
- Chưa enroll thì không gọi CA. Lỗi 403 từ CA được `Explain` thành gợi ý cụ thể: thiết bị chưa duyệt, cần step-up MFA, không có principal phù hợp (prod không cấp cho khóa phần mềm hoặc khóa phần cứng chưa được xác nhận), sai PoP.
- Agent không đáng tin (khác UID, pipe Windows lạ): chứng chỉ vẫn được ghi ra file nhưng khóa không bị gửi vào agent; in cảnh báo kèm cách dùng `ssh -i`.
- Khóa Secure Enclave: không nạp được vào ssh-agent hệ thống (`raw == nil`); dùng `sshtrust ssh` (agent tạm).
- Lưu Host CA lỗi chỉ cảnh báo (ở `cert`, không fatal); ở `ssh` khi buộc xin lại thì fatal (2.22).
- Khi nhiều CA, không khuyên thêm `UserKnownHostsFile` toàn cục (sẽ tin Host CA của mọi CA cho mọi host).
- Chứng chỉ có `KeyId = username@device-id` do CA đặt; client không tự đặt.

### 2.16 Xin chứng chỉ có proof-of-possession (sign và signRetry)

Phần dùng chung của `cert` và `ssh`: ký thông điệp bằng khóa thiết bị, gửi `POST /v1/ssh/sign`, tự thử lại khi gặp 409 hoặc hết phiên.

Lệnh/điểm vào: `signRetry`, `CAClient.Sign`.

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant KS as Keystore thiết bị
participant KC as Keycloak
participant CA as CA server
C->>KC: tokenInteractive: lấy access token (2.10)
loop tối đa một lần thử lại mỗi loại lỗi
    C->>KS: DeviceKey và UserKey
    C->>KS: ký sshtrust-sign-v1: timestamp, device_id, khóa người dùng (Touch ID nếu Secure Enclave)
    C->>CA: POST /v1/ssh/sign: device_id, ssh_public_key, principals, timestamp, proof
    alt thành công
        CA-->>C: certificate, serial, principals, valid_until, user_ca, host_ca
        C->>C: parse authorized_keys phải là *ssh.Certificate
    else 409 quyền đổi giữa chừng, lần đầu
        CA-->>C: 409, client thử lại một lần
    else hết phiên (401 hoặc refresh lỗi) và có terminal
        C->>U: Đăng nhập lại ngay bây giờ?
        U-->>C: có thì cmdLogin (2.8) rồi lấy token lại và thử lại một lần
    end
end
```

Mã nguồn:
- `cmd/sshtrust/cmd_ssh.go`: `signRetry`; `internal/agent/client.go`: `CAClient.Sign`, `do`, `request`
- `internal/api/types.go`: `SignMessage`, `Prove`, `MaxClockSkew`; `internal/agent/errors.go`: `Explain`, `explainForbidden`

Nhánh lỗi và luật an toàn:
- Gọi CA không theo redirect (redirect sẽ gửi lại bearer token và thân yêu cầu), thân trả lời tối đa 4 MiB, lỗi 4xx và 5xx thành `HTTPError` với thông điệp đã `Clean`.
- Khóa được chứng nhận gửi lên là khóa người dùng (với Secure Enclave trùng khóa thiết bị), PoP ký bằng khóa thiết bị: CA cần cả hai để cấp.
- Không có terminal tương tác: hết phiên thì trả lỗi, không hỏi.
- Mọi cảnh báo chứa văn bản từ CA đi qua `Clean` hoặc `CleanLines` (R4-05, R5-03).

### 2.17 Nạp chứng chỉ vào ssh-agent và kiểm chủ socket

Trước khi gửi khóa riêng vào agent, client kiểm tiến trình phục vụ socket; sai chủ thì không gửi gì.

Lệnh/điểm vào: `InstallCert`, `dialAgent` (`agentconn_other.go`, `agentconn_windows.go`).

```mermaid
sequenceDiagram
autonumber
participant C as Client CLI sshtrust
participant AG as ssh-agent
participant FS as File cục bộ
C->>FS: ghi UserKeyPath-cert.pub (0644)
alt khóa không xuất được (Secure Enclave)
    C-->>C: không nạp, trả agentLoaded=false
else khóa phần mềm
    C->>C: đọc SSH_AUTH_SOCK, agentTarget quyết định unix hay named pipe
    alt macOS và Linux (unix socket)
        C->>AG: Dial rồi đọc uid của peer (LOCAL_PEERCRED hoặc SO_PEERCRED)
        C->>C: uid phải bằng uid của mình hoặc root, nếu không thì ErrUntrustedAgent
    else Windows
        C->>AG: mở named pipe (mặc định openssh-ssh-agent) với impersonation ẩn danh
        C->>C: verifyPipeServer: PID tạo trước lúc quay số, chủ là người dùng hiện tại hoặc LocalSystem hoặc đúng service ssh-agent theo SCM
    else hệ điều hành khác
        C-->>C: fail closed, không chấp nhận socket nào
    end
    alt không có agent
        C-->>C: không phải lỗi, chứng chỉ đã ở file cho ssh -i
    else agent hợp lệ
        C->>AG: Add khóa và chứng chỉ, lifetime bằng thời hạn chứng chỉ, comment là KeyId
    end
end
```

Mã nguồn:
- `internal/agent/client.go`: `InstallCert`, `dialAgentFn`
- `internal/agent/agentconn.go`: `agentTarget`, `UntrustedAgentError`, `agentOwnerAllowed`, `agentServiceMatches`, `UntrustedAgentHint`
- `internal/agent/agentconn_other.go`, `internal/agent/agentconn_windows.go`: `dialAgent`, `verifyPipeServer`, `isSSHAgentService`
- `internal/agent/peer_unix.go`, `internal/agent/seagent_peer_*.go`, `internal/agent/peer_owner.go`

Nhánh lỗi và luật an toàn:
- Không xác minh được chủ agent thì fail closed: không gửi khóa (chống tiến trình của người dùng khác tạo trước pipe hay socket để lấy khóa riêng). Lỗi này mang kiểu `ErrUntrustedAgent`; `cert` in cảnh báo cộng hướng dẫn, và không coi là lỗi dừng.
- Windows: unix socket trong `SSH_AUTH_SOCK` bị từ chối (không có kiểm chủ); chỉ named pipe đã xác minh.
- Chứng chỉ đã hết hạn lúc nạp: lỗi "certificate already expired".
- Khóa riêng đi qua agent chỉ ở khóa phần mềm; chuyển tiếp agent không do client bật (SSH path khóa phần mềm không thêm `ForwardAgent`, xem mục 3).

### 2.18 status (và --json, nhiều CA)

Hiển thị CA, issuer, thiết bị, chứng chỉ hiện tại và số server truy cập được. Bản `--json` dành cho app macOS và không bao giờ hỏi đăng nhập.

Lệnh/điểm vào: `sshtrust status [--json] [--ca TÊN]` (`cmdStatus`, `cmdStatusJSON`, `statusReport`, `statusAll`).

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant KC as Keycloak
participant CA as CA server
participant FS as File cục bộ
U->>C: sshtrust status [--json]
alt nhiều CA và không chọn CA
    C->>C: statusAll: lần lượt từng profile, lỗi một CA chỉ in có tiền tố tên CA
end
C->>C: ensureConfig (2.7), lỗi bị nuốt, a.token báo sau
C->>FS: đọc device_id, key_protection, UserKeyPath-cert.pub
C->>KC: a.token (2.10)
alt chưa đăng nhập
    C-->>U: bản thường in thông điệp và thoát mã 0, bản JSON logged_in=false mã 0
else đã đăng nhập
    C->>CA: GET /v1/devices
    CA-->>C: danh sách thiết bị
    opt bản thường
        C->>CA: GET /v1/servers với device_id
        C->>FS: ghi servers.json
    end
    C-->>U: CA, Keycloak, thiết bị, loại khóa, chứng chỉ còn hạn hay HẾT HẠN, nhãn attestation
end
```

Mã nguồn:
- `cmd/sshtrust/main.go`: `cmdStatus`, `cmdStatusJSON`, `statusReport`, `attestationLabel`, `statusJSON`
- `cmd/sshtrust/cmd_ca.go`: `statusAll`; `internal/agent/client.go`: `CAClient.Devices`

Nhánh lỗi và luật an toàn:
- `--json` chỉ coi `ErrLoginRequired` là `logged_in=false`; lỗi CA khác trả mã 1 để app giữ trạng thái cũ. Các trường JSON chỉ được thêm, không đổi tên (hợp đồng với app macOS).
- Nhãn attestation phản ánh giá trị hiệu lực CA trả về: khóa phần cứng chưa được xác nhận hay admin đã xác nhận nhưng CA tắt `admin_attestation` đều được nói rõ là bị xử lý như khóa phần mềm.
- Bản `status` thường chỉ đọc cache chứng chỉ của khóa người dùng (`id_ecdsa-cert.pub` hoặc `device_se-cert.pub`), không đọc `certs/`.
- Mọi chuỗi từ CA đi qua `agent.Clean` trước khi in.

### 2.19 servers (cache và nhóm CA)

Liệt kê server được vào, từ cache 10 phút hoặc hỏi CA. Với nhiều CA, tải song song và gộp.

Lệnh/điểm vào: `sshtrust servers [LỌC] [--json] [--refresh] [--ca TÊN]` (`cmdServers`, `loadFleet`, `loadServers`).

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant KC as Keycloak
participant CA as CA server
participant FS as File cục bộ
U->>C: sshtrust servers [LỌC] [--json] [--refresh]
C->>C: loadFleet: mỗi CA một goroutine, đệm đầu ra riêng, tắt hỏi tương tác
loop từng CA
    C->>FS: đọc servers.json (bỏ nếu ca_url khác)
    alt cache trẻ hơn 10 phút và không --refresh
        FS-->>C: dùng cache
    else
        C->>KC: lấy access token (2.10)
        C->>CA: GET /v1/servers?device_id=ID
        alt CA trả 404 vì device_id lạ
            C->>CA: GET /v1/servers không device_id, kèm cảnh báo nên enroll lại
        end
        alt thành công
            CA-->>C: danh sách server
            C->>FS: ghi servers.json 0600
        else lỗi mạng hoặc 5xx và có cache
            C-->>U: cảnh báo, dùng danh sách đã lưu
        end
    end
end
C->>C: gộp theo CA, báo CA lỗi kèm tiền tố, chỉ lỗi khi mọi CA lỗi
C-->>U: bảng TÊN, ENV, HOST:PORT, ACCOUNT, CỜ (MFA, HW), HẠN, MÔ TẢ (cột CA nếu nhiều CA) hoặc JSON
```

Mã nguồn:
- `cmd/sshtrust/cmd_servers.go`: `cmdServers`, `loadServers`, `fetchServers`, `saveServers`, `renderRows`
- `cmd/sshtrust/fleet.go`: `loadFleet`, `members`, `writePrefixed`
- `internal/agent/servercache.go`: `LoadServerCache`, `SaveServerCache`, `CacheTTL`; `internal/agent/caapi.go`: `Servers`

Nhánh lỗi và luật an toàn:
- Chỉ lỗi mạng hoặc 5xx mới dùng lại cache cũ; 4xx (đăng nhập, chính sách) là câu trả lời thật nên không bị che.
- Do `loadFleet` tắt `interactive` cho mọi thành viên (kể cả khi chỉ có một CA), hết phiên ở bước tải danh sách chỉ báo lỗi chứ không hỏi đăng nhập lại; hỏi đăng nhập chỉ xảy ra ở bước xin chứng chỉ của `ssh`/`connect` (2.16).
- Cache của CA khác (khác `ca_url`) coi như không có. Mọi chuỗi từ CA đi qua `Clean`; `--json` in nguyên dữ liệu CA (không qua `Clean`, dành cho máy đọc).
- Cột HẠN là hạn grant sớm nhất; account hết hạn bị loại (cache có thể cũ vài phút).

### 2.20 ssh / connect: chọn server và account

Phân giải tên server (khớp chính xác, rồi tiền tố, rồi chứa; chấp nhận alias `.sshtrust`) hoặc mở bộ chọn tương tác, rồi chọn account.

Lệnh/điểm vào: `sshtrust ssh [ACCOUNT@]SERVER [--print] [--refresh] [-- ...]` và `sshtrust connect` (`cmdSSH`, `chooseFleetTarget`).

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant FS as File cục bộ
U->>C: sshtrust ssh [ACCOUNT@]SERVER [-- tham số ssh]
alt không có đích và không có terminal
    C-->>U: lỗi cách dùng mã 2
end
C->>C: loadFleet (2.19), tổng server bằng 0 thì báo chưa được cấp quyền
alt không có đích (connect hoặc ssh không đối số)
    C->>U: bộ chọn server (lọc, mũi tên, Enter, Esc hoặc Ctrl-C để hủy)
else có đích
    C->>C: ParseTarget rồi matchTypedFleet trên mọi CA
    alt 0 kết quả
        C-->>U: lỗi không tìm thấy server
    else nhiều CA hoặc nhiều server khớp
        C->>U: bộ chọn nếu có terminal, không thì lỗi liệt kê tên (và gợi ý --ca)
    end
end
C->>C: PickAccount: dùng account nêu rõ, một account duy nhất, hoặc phải chọn
opt nhiều account chưa chỉ định
    C->>U: bộ chọn account, không có terminal thì lỗi gợi ý ACCOUNT@SERVER
end
C-->>U: in tên CA chứa server (stderr)
C->>FS: connect: tiếp tục ở 2.22 hoặc 2.23
```

Mã nguồn:
- `cmd/sshtrust/cmd_ssh.go`: `cmdSSH`, `serverItems`, `accountItems`
- `cmd/sshtrust/fleet.go`: `chooseFleetTarget`, `matchFleet`, `matchTypedFleet`, `fleetItems`
- `internal/agent/servers.go`: `ParseTarget`, `MatchServers`, `PickAccount`, `UsableAccounts`; `internal/agent/picker*.go`: `PickInteractive`

Nhánh lỗi và luật an toàn:
- Hai server cùng tên ở hai CA không bao giờ bị chọn ngầm: hỏi (có terminal) hoặc báo lỗi (không có terminal) và yêu cầu `--ca`.
- Bộ chọn chỉ chạy khi cả stdin và stdout là terminal; khôi phục terminal ở mọi đường thoát (kể cả SIGINT, SIGTERM).
- Tham số sau `--` được tách thành tùy chọn ssh (đặt trước đích) và lệnh từ xa (đặt sau); không qua shell.
- `--print` chỉ in lệnh sẽ chạy; `--refresh` làm mới danh sách trước khi tìm.

### 2.21 ensureCert: tái dùng chứng chỉ hay xin mới

Trước mỗi kết nối, đảm bảo có chứng chỉ đúng khóa, đúng principal SERVER:ACCOUNT, còn ít nhất 3 phút và do đúng CA đã ghi nhận ký.

Lệnh/điểm vào: `ensureCert`, `signedByRecordedCA` (`cmd/sshtrust/cmd_ssh.go`, `hostca.go`).

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant KS as Keystore thiết bị
participant CA as CA server
participant FS as File cục bộ
C->>KS: UserKey lấy khóa công khai hiện tại
C->>FS: đọc certs/SERVER__ACCOUNT-cert.pub và host_ca.json
alt không force, chứng chỉ phủ principal, đúng khóa, còn từ 3 phút, ký bởi user_ca đã ghi
    C-->>C: tái dùng, không gọi CA
else cần xin mới
    C->>C: phải có device_id
    opt account nhạy cảm
        C-->>U: nhắc cần MFA, nếu CA từ chối thì sshtrust login
    end
    C->>CA: xin chứng chỉ cho đúng một principal (2.16)
    CA-->>C: chứng chỉ và host_ca
    C->>C: chứng chỉ phải chứa đúng principal đã xin
    C->>FS: StoreServerCerts, syncKnownHosts (2.24), ghi host_ca.json kèm user_ca
    C-->>U: Đã xin chứng chỉ PRINCIPAL, hết hạn HH:MM
end
```

Mã nguồn:
- `cmd/sshtrust/cmd_ssh.go`: `ensureCert`, `hasPrincipal`
- `cmd/sshtrust/hostca.go`: `signedByRecordedCA`, `userCAKey`
- `internal/agent/sshexec.go`: `CertCovers`, `ServerCertPath`, `StoreServerCerts`, `MinCertLife`

Nhánh lỗi và luật an toàn:
- Chứng chỉ do CA khác ký (đổi `ca_url`, CA dựng lại) không được tái dùng dù còn hạn và đúng principal (R5-02). Không có `user_ca` trong `host_ca.json` (bản ghi đời cũ hoặc chưa có): không tái dùng, ký lại một lần rồi ghi.
- CA không cấp đúng principal đã xin (quyền vừa đổi, hoặc prod đòi khóa phần cứng đã xác nhận): lỗi, không chạy ssh với chứng chỉ khác.
- `force` (khi cần học lại Host CA) bỏ qua tái dùng, và lưu Host CA lỗi là fatal.
- Đường dẫn chứng chỉ theo tên server và account đã được kiểm regex nên không thoát khỏi `certs/`.

### 2.22 ssh / connect: kiểm Host CA rồi chạy ssh (khóa phần mềm)

Từ chối kết nối (fail-closed) thay vì để ssh TOFU khi host thuộc `host_pattern` mà không có Host CA tin cậy. Sau khi qua mọi kiểm tra, chạy `ssh` thật.

Lệnh/điểm vào: `app.connect` (`cmd/sshtrust/cmd_ssh.go`), `agent.SSHArgs`.

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant CA as CA server
participant FS as File cục bộ
participant SSH as ssh (OpenSSH client)
participant S as Server SSH (sshd)
C->>C: ValidServer: kiểm mọi trường CA trả về, overlapError với các CA khác
C->>C: ensureConfig, hostPatternState phải biết (CA, cache, hoặc host_ca.json)
C->>FS: knownHostsPath và certified = HostCertified(hostname, host_pattern)
alt known_hosts vắng, host được chứng nhận, CA có thể có Host CA
    C->>C: force = true, buộc xin chứng chỉ mới để học Host CA
end
C->>CA: ensureCert (2.21), có thể gọi POST /v1/ssh/sign
C->>C: checkKnownHosts: known_hosts hỏng mà host được chứng nhận thì từ chối
C->>FS: hostKRL.Refresh (2.25), cache dưới 5 phút thì không hỏi CA
C->>C: SSHArgs dựng argv: -p, -l, IdentityFile, CertificateFile, known_hosts, RevokedHostKeys
C-->>U: Kết nối ACCOUNT@SERVER [ENV] (host:port)
alt --print
    C-->>U: in lệnh ssh, không chạy
else chạy
    C->>SSH: FindSSH rồi execSSH: syscall.Exec trên Unix, tiến trình con rồi thoát cùng mã trên Windows
    SSH->>S: SSH handshake, host cert kiểm bằng known_hosts của sshtrust, StrictHostKeyChecking yes
    S-->>SSH: xác thực bằng chứng chỉ người dùng
end
```

Mã nguồn:
- `cmd/sshtrust/cmd_ssh.go`: `connect`
- `cmd/sshtrust/hostca.go`: `hostPatternState`, `hostCAMayExist`, `knownHostsPath`, `checkKnownHosts`, `noteNoHostPattern`, `overlapError`
- `internal/agent/sshexec.go`: `SSHArgs`, `sshValue`, `HostCertified`, `SplitSSHArgs`, `FindSSH`, `DisplayCommand`
- `cmd/sshtrust/exec_unix.go`, `cmd/sshtrust/exec_windows.go`: `execProgram`

Nhánh lỗi và luật an toàn:
- Luật StrictHostKeyChecking:
  - Host thuộc `host_pattern` và có known_hosts của sshtrust: `UserKnownHostsFile=<file sshtrust>`, `GlobalKnownHostsFile=none`, `StrictHostKeyChecking=yes`. Chỉ dòng `@cert-authority` của sshtrust được tin; khóa trần trong `~/.ssh/known_hosts` không thay được chứng chỉ host.
  - Host ngoài pattern: `UserKnownHostsFile=~/.ssh/known_hosts FILE_SSHTRUST` (file người dùng đứng trước để khóa học theo TOFU không bao giờ ghi vào file của sshtrust).
  - Host trong pattern nhưng CA chưa có Host CA: đi TOFU như bình thường, in cảnh báo.
- Không biết `host_pattern` ở đâu cả (CA không trả lời, không cache, không `host_ca.json`): từ chối kết nối để không TOFU host có thể được chứng nhận (R4-01).
- known_hosts vắng mà không có bản ghi "CA không có Host CA" còn hiệu lực (12 giờ): bỏ qua cache chứng chỉ để học lại Host CA; không học được thì từ chối (không chuyển sang TOFU).
- CA trả Host CA nhưng không lưu được: từ chối. known_hosts là symlink, thư mục, hoặc file lạ đã bị chuyển `.bak`: từ chối với host được chứng nhận, chỉ cảnh báo với host ngoài pattern.
- `overlapError`: `host_pattern` chồng với CA khác thì không kết nối và gỡ dòng Host CA của mọi CA liên quan khỏi known_hosts.
- Đường dẫn đưa vào `-o Key=value` bị từ chối nếu chứa `"`, `$` hoặc ký tự điều khiển (OpenSSH mở rộng `${VAR}`); mọi giá trị khác truyền riêng từng phần tử argv, không qua shell.
- Có `address`: kết nối tới địa chỉ nhưng `HostKeyAlias=hostname` để chứng chỉ host kiểm theo hostname.
- Trên Unix `Exec` thay tiến trình nên mã thoát là của `ssh`; Windows chạy tiến trình con rồi `os.Exit` với mã của nó.

### 2.23 ssh / connect với khóa Secure Enclave (agent tạm)

Khóa không xuất được nên ssh lấy chữ ký qua ssh-agent tạm do chính `sshtrust` phục vụ; `ssh` chạy như tiến trình con (không `exec`).

Lệnh/điểm vào: `connectSE` rồi `RunSSHWithSEAgent`, `StartSEAgent` (`cmd/sshtrust/cmd_ssh.go`, `internal/agent/sessh_unix.go`, `seagent.go`).

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant KS as Keystore thiết bị (Secure Enclave)
participant AG as ssh-agent
participant SSH as ssh (OpenSSH client)
participant S as Server SSH (sshd)
C->>C: connect: kiểm Host CA và ensureCert như 2.22
C->>KS: UserKey rồi đọc chứng chỉ, CertCovers phải khớp khóa Secure Enclave hiện tại
C-->>U: Khóa Secure Enclave: sẽ hỏi Touch ID hoặc mật khẩu để ký phiên SSH
C->>AG: StartSEAgent: thư mục tạm 0700, socket 0600, chỉ nhận cùng UID
C->>SSH: chạy ssh với IdentityAgent=SOCK, ForwardAgent=no, IdentitiesOnly=yes, IdentityFile=FILE chứng chỉ
SSH->>S: handshake, kiểm host cert bằng known_hosts của sshtrust
SSH->>AG: yêu cầu liệt kê khóa
AG-->>SSH: đúng một chứng chỉ
SSH->>AG: yêu cầu ký SSH_MSG_USERAUTH_REQUEST cho chứng chỉ đó
AG->>KS: seSigner.Sign (2.13)
KS->>U: hộp Touch ID hoặc mật khẩu
U-->>KS: xác thực
KS-->>AG: chữ ký
AG-->>SSH: chữ ký
SSH->>S: xác thực bằng chứng chỉ
S-->>SSH: phiên SSH
SSH-->>C: mã thoát của ssh, hoặc 128 cộng số tín hiệu
C->>AG: Close: xóa socket và thư mục tạm
```

Mã nguồn:
- `cmd/sshtrust/cmd_ssh.go`: `connectSE`, `printAgentSock`
- `internal/agent/sessh_unix.go`: `RunSSHWithSEAgent`, `withAuthSock`; `internal/agent/sessh_windows.go`
- `internal/agent/seagent.go`: `StartSEAgent`, `seAgent`, `isUserAuthFor`, `guardedConn`, `SEAgentServer.serve`
- `internal/agent/sshexec.go`: `SSHArgs` (nhánh `AgentSock`)

Nhánh lỗi và luật an toàn:
- Agent chỉ liệt kê đúng một chứng chỉ và chỉ ký yêu cầu userauth (`publickey` hoặc biến thể host-bound) cho đúng chứng chỉ đó; mọi thao tác khác (thêm, xóa, khóa, extension, cờ ký RSA) bị từ chối. Yêu cầu ký sai khối dữ liệu bị từ chối.
- Chỉ phục vụ kết nối cùng UID (`peerIsSelf`; hệ điều hành không đọc được UID: không nhận ai). Tối đa 8 kết nối đồng thời, gói tối đa 256 KiB, không hoạt động 60 giây thì ngắt. Kiểm UID chứ không kiểm PID vì kiểm PID làm hỏng `ssh -J`, `-f`, ControlMaster (rủi ro đã chấp nhận, docs/vi/dev/keys.md 2.1).
- Đường dẫn socket không chứa `$` và không quá 100 byte (lỗi thì chuyển sang `/tmp`). `ForwardAgent=no` luôn được thêm ở đường này.
- Chứng chỉ không khớp khóa Secure Enclave hiện tại (đổi khóa, thiết bị enroll lại): lỗi, nhắc chạy `sshtrust ssh` lại để xin mới.
- SIGINT, SIGTSTP bị nuốt khi ssh chạy (để ssh tự xử lý Ctrl-C và Ctrl-Z), SIGTERM, SIGHUP chuyển cho ssh. Windows không hỗ trợ (báo lỗi).
- `--print` in lệnh với socket giả `/tmp/sshtrust-agent/a` chỉ để tham khảo.

### 2.24 Host CA, known_hosts và host_ca.json

Quản lý khóa Host CA (cho `@cert-authority`) và bản ghi `host_ca.json` đi kèm. Đây là chỗ client chống TOFU cho host được chứng nhận.

Lệnh/điểm vào: `syncKnownHosts` (sau câu trả lời ký), `knownHostsPath` (đường chỉ đọc), `SyncKnownHosts`, `WriteKnownHosts`.

```mermaid
sequenceDiagram
autonumber
participant C as Client CLI sshtrust
participant CA as CA server
participant FS as File cục bộ
C->>CA: câu trả lời của POST /v1/ssh/sign có thể kèm host_ca
alt host_pattern chưa biết
    C-->>C: không làm gì
else host_ca không rỗng
    C->>C: overlapError: host_pattern chồng CA khác thì từ chối
    C->>FS: SyncKnownHosts ghi dòng cert-authority với host_pattern và host_ca (0644)
    Note over C,FS: file lạ đổi thành known_hosts.bak, symlink hoặc thư mục thì từ chối, không bao giờ ghi vào thư mục ssh thật
else host_ca rỗng (CA ngừng công bố)
    C->>FS: gỡ dòng của sshtrust khỏi known_hosts (file lạ đổi .bak)
    C-->>C: cảnh báo nếu trước đó có Host CA
end
C->>FS: ghi host_ca.json: ca_url, has_host_ca, host_pattern, checked_at, user_ca (0600)
Note over C,FS: đường chỉ đọc knownHostsPath không có câu trả lời của CA nên không bao giờ gỡ khóa theo CA
C->>FS: knownHostsPath: không có host_ca.json cho ca_url này thì gỡ dòng của sshtrust rồi trả rỗng
C->>FS: có bản ghi thì SyncKnownHosts với host_pattern hiện hành, sửa mẫu lỗi thời, giữ khóa
```

Mã nguồn:
- `cmd/sshtrust/hostca.go`: `syncKnownHosts`, `recordHostCA`, `knownHostsPath`, `hostCAMayExist`, `signedByRecordedCA`, `hostPatternState`
- `internal/agent/knownhosts.go`: `SyncKnownHosts`, `WriteKnownHosts`, `parseKnownHosts`, `takeOwnLine`, `setAside`, `reserveBakName`, `refuseSSHDir`, `knownHostsPattern`
- `internal/agent/hostca_state.go`: `HostCAState`, `LoadHostCAState`, `SaveHostCAState`; `internal/agent/hostpattern.go`

Nhánh lỗi và luật an toàn:
- Không bao giờ dùng `*` làm `host_pattern` mặc định: CA không công bố mẫu thì không ghi `@cert-authority` và không ép host cert (host chưa có chứng chỉ vẫn TOFU, in lưu ý `noHostPatternNotice`).
- Dòng ghi ra là `@cert-authority PATTERN,[PATTERN]:* KEY` (mỗi phần tử cũng có dạng `[host]:*` để host ở cổng khác 22 vẫn được kiểm). `host_pattern` hoặc khóa chứa xuống dòng hoặc ký tự điều khiển bị từ chối (chống chèn dòng).
- Không có đúng một dòng `@cert-authority` hợp lệ trong file: cả file được đổi `known_hosts.bak`, `.bak.1`, ... (tạo bằng `O_EXCL`, không ghi đè); dòng lạ bên cạnh dòng CA được chuyển sang `.bak`. Không xóa gì của người dùng.
- Từ chối ghi hay xóa khi thư mục chứa là `~/.ssh` thật (so bằng `os.SameFile`, nhận ra symlink và APFS không phân biệt hoa thường).
- `host_ca.json` gắn với `ca_url`: bản ghi của CA khác bị bỏ qua. Bản ghi "CA không có Host CA" chỉ tin trong 12 giờ (`hostCARecheckAfter`) và chỉ khi `host_pattern` không đổi; thời điểm ở tương lai (đồng hồ lùi) coi như chưa biết.
- Rủi ro đã chấp nhận (docs/vi/dev/keys.md mục 10): CA bị chiếm trả câu ký không có `host_ca` thì khóa Host CA bị gỡ, host được chứng nhận chưa có known_hosts rơi về TOFU.

### 2.25 KRL của Host CA phía client

Tải, kiểm và lưu KRL của Host CA để ssh từ chối host cert đã thu hồi (`RevokedHostKeys`). Có chống lùi phiên bản và chạy được khi CA ngừng.

Lệnh/điểm vào: `HostKRLStore.Refresh` (gọi từ `cert`, `ssh`/`connect`, `sync-config`, `__refresh`).

```mermaid
sequenceDiagram
autonumber
participant C as Client CLI sshtrust
participant CA as CA server
participant FS as File cục bộ
C->>FS: load: đọc host_krl và host_krl.json, kiểm ParseKRL, ca_url và SHA-256
alt meta hợp lệ và trẻ hơn 5 phút
    C-->>C: trả đường dẫn host_krl, không hỏi CA
else cần làm mới
    C->>CA: GET /v1/krl/host (công khai, redirect cùng host, tối đa 16 MiB)
    alt 200 và là KRL hợp lệ
        CA-->>C: KRL nhị phân
        alt krl_version nhỏ hơn mốc đã lưu
            C-->>C: coi là lùi (ErrKRLRollback), dùng bản cũ kèm cảnh báo
        else
            C->>FS: khóa host_krl.lock tối đa 2 giây, kiểm lại mốc trong khóa
            C->>FS: ghi host_krl trước, host_krl.json sau (0600, nguyên tử)
        end
    else 404, lỗi mạng, hoặc không phải KRL
        C-->>C: dùng bản đã lưu kèm cảnh báo (cảnh báo mạnh nếu cũ hơn 24 giờ)
    end
end
C-->>C: trả đường dẫn host_krl hoặc rỗng nếu chưa từng có bản nào
```

Mã nguồn: `internal/agent/krl_host.go`: `HostKRLStore.Refresh`, `load`, `adopt`, `save`, `lock`, `CacheAge`, `FetchHostKRL`, `ParseKRL`; `cmd/sshtrust/cmd_ssh.go`, `cmd_syncconfig.go`, `cmd_servers.go` (`cmdRefresh`).

Nhánh lỗi và luật an toàn:
- Không có bản nào và không tải được: cảnh báo "ssh sẽ KHÔNG kiểm host cert đã thu hồi" rồi chạy ssh không có `RevokedHostKeys` (không từ chối kết nối; đây là chỗ không fail-closed).
- Mốc chống lùi `krl_version` bị kẹp tới `giờ máy + 5 phút` để đồng hồ CA nhảy tới không ghim mốc vào tương lai; muốn chấp nhận KRL của CA vừa dựng lại phải xóa `host_krl.json`.
- `host_krl.json` vắng, hỏng hoặc lệch hash: vẫn dùng file KRL hợp lệ (không rõ tuổi) vì bỏ nó là mất mọi thu hồi đã biết. Ghi KRL trước, meta sau, nên ngắt giữa chừng chỉ gây lệch hash.
- Không khóa được trong 2 giây: ghi không khóa kèm cảnh báo, mốc vẫn kiểm lại.
- `ssh` thuần (không qua sshtrust) chỉ thấy KRL tới lần chạy sshtrust gần nhất; `sync-config` cảnh báo nếu KRL cũ hơn 24 giờ.

### 2.26 sync-config

Sinh `~/.sshtrust/ssh_config` cho mọi CA để dùng `ssh SERVER.sshtrust` thuần OpenSSH. Từ chối ghi khi cấu hình sẽ để ssh TOFU host được chứng nhận.

Lệnh/điểm vào: `sshtrust sync-config [--install] [--yes] [--refresh]` (`cmdSyncConfig`, `RenderSSHConfigFleet`).

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant CA as CA server
participant FS as File cục bộ
U->>C: sshtrust sync-config
C->>C: có CA dùng Secure Enclave thì từ chối (không có khóa riêng để ghi IdentityFile)
C->>C: overlapError cho từng CA, gom lỗi, chồng lấn thì dừng
C->>CA: loadFleet: danh sách server mọi CA (2.19)
C->>C: server trùng tên ở nhiều CA bị bỏ khỏi ssh_config
loop từng CA
    C->>FS: knownHostsPath rồi checkKnownHosts cho host được chứng nhận
    alt known_hosts thiếu Host CA mà CA có thể có
        C-->>U: từ chối, chạy sshtrust cert -s SERVER rồi thử lại
    end
    C->>CA: hostKRL.Refresh (2.25)
end
C->>C: RenderSSHConfigFleet: mỗi CA một nhóm Host SERVER.sshtrust, bỏ server có trường không hợp lệ
C->>FS: ghi ssh_config 0600 nguyên tử ở thư mục gốc
C-->>U: Đã ghi file, danh sách server bị bỏ qua, dòng Include cần thêm
```

Mã nguồn:
- `cmd/sshtrust/cmd_syncconfig.go`: `cmdSyncConfig`, `certifiedServer`, `includePath`
- `internal/agent/sshconfig.go`: `RenderSSHConfigFleet`, `renderGroup`, `SSHAlias`, `IncludeLine`
- `cmd/sshtrust/cmd_ca.go`: `fleetDispatch` (luôn mọi profile); `internal/agent/sshexec.go`: `ValidServer`, `HostCertified`

Nhánh lỗi và luật an toàn:
- Alias có hậu tố `.sshtrust` để tên server do CA đặt (ví dụ `github.com`) không bao giờ thành `Host` thật.
- Mỗi giá trị ghi vào file đã qua regexp chặt (`ValidServer`, `sshValue`); server có trường lạ bị bỏ qua và liệt kê, không dừng cả lệnh. Account hết hạn bị bỏ; server có nhiều account dùng `Match originalhost ... user ...` để chọn đúng chứng chỉ.
- Host được chứng nhận có `StrictHostKeyChecking yes`, `GlobalKnownHostsFile none`; host khác có `~/.ssh/known_hosts` đứng trước. Không biết `host_pattern` thì không host nào được coi là chứng nhận (khoảng hở đã chấp nhận khi CA không trả lời và không có bản lưu).
- Không xin chứng chỉ nên không tự học được Host CA: bản ghi nói CA không có Host CA thì chỉ cảnh báo.
- Chứng chỉ không tự gia hạn theo đường này: hết hạn thì `sshtrust cert -s SERVER`.

### 2.27 sync-config --install

Chèn dòng `Include ~/.sshtrust/ssh_config` vào đầu `~/.ssh/config`, có xác nhận và sao lưu.

Lệnh/điểm vào: `sshtrust sync-config --install [--yes]` (`installInclude`).

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant FS as File cục bộ
C->>FS: đọc ~/.ssh/config (chưa có thì coi là rỗng, giữ quyền hiện có, mặc định 0600)
alt đã có đúng dòng Include
    C-->>U: không cần làm gì
end
C->>FS: conflictingHosts: quét Host và Match host, theo Include (sâu tối đa 5, tối đa 64 file)
alt có Host hoặc Match trùng đúng alias sshtrust
    C-->>U: từ chối chèn
else có mẫu wildcard khớp alias
    C-->>U: cảnh báo, vẫn tiếp tục
end
alt không --yes
    C->>U: Thêm dòng Include vào đầu file (bản cũ được sao lưu)?
    U-->>C: có hoặc không
end
C->>FS: ghi ~/.ssh/config.sshtrust-bak-THỜI GIAN (0600)
C->>FS: ghi lại ~/.ssh/config với dòng Include đứng đầu (nguyên tử, giữ quyền cũ)
C-->>U: Đã thêm Include
```

Mã nguồn: `cmd/sshtrust/cmd_syncconfig.go`: `installInclude`, `conflictingHosts`, `hostScan.scan`, `hostScan.include`, `hasInclude`.

Nhánh lỗi và luật an toàn:
- Trùng alias chính xác thì từ chối để không đổi hướng kết nối đang dùng. Include dùng biến hoặc token (`$`, `%`) thì không kiểm được, chỉ cảnh báo.
- Không sao lưu được thì dừng, không sửa file. Người dùng từ chối: giữ nguyên.
- Không có bước gỡ Include (chưa cài).

### 2.28 log

Xem nhật ký của chính người dùng (xin chứng chỉ, đăng nhập SSH, thiết bị).

Lệnh/điểm vào: `sshtrust log [--limit N] [--since 24h] [--json]` (`cmdLog`).

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant KC as Keycloak
participant CA as CA server
U->>C: sshtrust log --limit 50 --since 7d
C->>C: parseLimit: mặc định 20, nhỏ nhất 1, tối đa 500
C->>C: ParseSpan: h, m, d, w, rồi tính mốc from
C->>KC: tokenInteractive: access token, hết phiên thì hỏi đăng nhập lại (2.10)
C->>CA: GET /v1/audit/me với limit và from
CA-->>C: events (mới nhất trước), next_cursor
alt --json
    C-->>U: JSON, events rỗng là mảng rỗng
else
    C-->>U: bảng THỜI GIAN, HÀNH ĐỘNG, KẾT QUẢ, ĐÍCH, CHI TIẾT (đã Clean)
    opt còn trang tiếp
        C-->>U: nhắc tăng --limit hoặc thu hẹp --since
    end
end
```

Mã nguồn: `cmd/sshtrust/cmd_log.go`: `cmdLog`, `parseLimit`, `renderAudit`, `auditDetail`; `internal/agent/caapi.go`: `AuditMe`, `AuditQuery.Values`; `internal/agent/servers.go`: `ParseSpan`.

Nhánh lỗi và luật an toàn:
- `--limit` không phải số nguyên dương: lỗi cách dùng; vượt 500 thì bị kẹp về 500. `--since` sai định dạng hoặc không dương: lỗi.
- Chỉ gọi `/v1/audit/me` (nhật ký của chính mình); CLI không còn lệnh admin và không gọi `/v1/admin/*`.
- Client không phân trang tiếp (không dùng `next_cursor`), chỉ báo còn nữa.

### 2.29 unenroll và forget-device

`unenroll` thu hồi thiết bị ở CA rồi xóa khóa cục bộ; `--local` chỉ xóa cục bộ. `forgetDevice` cũng được `logout --forget-device` và `ca remove` dùng.

Lệnh/điểm vào: `sshtrust unenroll [--yes] [--local]` (`cmdUnenroll`, `unenroll`, `forgetDevice`).

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant KS as Keystore thiết bị
participant KC as Keycloak
participant CA as CA server
participant FS as File cục bộ
U->>C: sshtrust unenroll [--yes] [--local]
alt chưa có device_id và key_protection
    C-->>U: chưa đăng ký, không có gì để hủy
end
opt không --yes
    C->>U: xác nhận (không có terminal thì lỗi cách dùng)
    U-->>C: có hoặc không (không thì ErrCancelled, mã 130)
end
alt không --local và có device_id
    C->>KC: lấy access token (2.10), chưa đăng nhập thì giữ nguyên khóa và báo chạy sshtrust login
    C->>CA: POST /v1/devices/ID/revoke
    alt thành công hoặc 404
        CA-->>C: chứng chỉ còn hạn của thiết bị lên KRL
        C->>FS: RemoveCaches (servers.json)
    else lỗi khác
        C-->>U: giữ nguyên khóa cục bộ, gợi ý --local
    end
end
C->>KS: Forget: xóa khóa thiết bị và khóa người dùng (Secure Enclave qua helper delete)
C->>FS: xóa certs/ và file chứng chỉ cạnh khóa
C->>FS: ghi lại config.json không còn device_id và key_protection
C-->>U: nhắc chạy sshtrust enroll để đăng ký lại
```

Mã nguồn:
- `cmd/sshtrust/cmd_unenroll.go`: `cmdUnenroll`, `unenroll`; `cmd/sshtrust/main.go`: `forgetDevice`
- `internal/agent/sekeystore.go`: `SoftwareKeyStore.Forget`, `SecureEnclaveKeyStore.Forget`; `internal/agent/caapi.go`: `RevokeDevice`

Nhánh lỗi và luật an toàn:
- Thu hồi ở CA trước, xóa khóa sau; CA lỗi thì giữ khóa để thử lại (không để thiết bị vẫn đăng ký ở CA mà mất khóa).
- `--local` và `logout --forget-device` không thu hồi ở CA: thiết bị vẫn còn tới khi chủ hoặc admin thu hồi (lệnh in rõ id thiết bị và nhắc).
- Xóa khóa lỗi một phần: in cảnh báo, vẫn xóa `certs/` và `device_id` (không để cấu hình trỏ tới khóa đã mất).
- Thiết bị enroll lại là thiết bị mới (khóa mới), cần admin duyệt lại; khóa đã bị xóa hẳn ở CA bị loại vĩnh viễn (docs/vi/dev/keys.md 3.2).
- Chứng chỉ đã cấp không bị thu hồi từ phía client; thu hồi do CA.

### 2.30 completion, __complete và __refresh

`completion SHELL` in script; script gọi `__complete` để gợi ý (chỉ đọc cache, không mạng); nếu cache cũ thì sinh tiến trình nền `__refresh` làm mới.

Lệnh/điểm vào: `sshtrust completion bash|zsh|fish|powershell`, `sshtrust __complete WORDS...`, `sshtrust __refresh`.

```mermaid
sequenceDiagram
autonumber
participant U as Người dùng
participant C as Client CLI sshtrust
participant FS as File cục bộ
participant KC as Keycloak
participant CA as CA server
U->>C: sshtrust completion zsh
C-->>U: script shell (tên lệnh nhúng sẵn, phần sâu hơn gọi __complete)
U->>C: nhấn TAB, shell gọi sshtrust __complete các từ
C->>FS: readStateNoMigrate: đọc profiles.json, không di trú, không tạo gì
C->>FS: đọc servers.json của từng profile, gộp tên server, bỏ trùng
alt có cache quá 10 phút và có profile
    C->>FS: spawnBackgroundRefresh: kiểm .refresh nhỏ hơn 1 phút thì bỏ
    C->>C: chạy sshtrust __refresh tách khỏi shell (Setsid hoặc DETACHED_PROCESS)
end
C-->>U: danh sách gợi ý, luôn mã 0, không bao giờ in lỗi
C->>KC: __refresh: lấy access token từng profile (song song, tối đa 8 giây)
C->>CA: GET /v1/servers rồi ghi servers.json (không in gì)
C->>CA: GET /v1/krl/host rồi cập nhật host_krl (cảnh báo bị tắt)
```

Mã nguồn:
- `cmd/sshtrust/cmd_completion.go`: `cmdCompletion`, `runComplete`, `spawnBackgroundRefresh`; `cmd/sshtrust/bg_unix.go`, `bg_windows.go`: `detach`
- `cmd/sshtrust/fleet.go`: `refreshAll`; `cmd/sshtrust/cmd_servers.go`: `cmdRefresh`
- `internal/agent/complete.go`: `Complete`; `internal/agent/completion_scripts.go`: `CompletionScript`

Nhánh lỗi và luật an toàn:
- `__complete` có `recover()` và không bao giờ in lỗi, luôn thoát mã 0 để shell không bao giờ bị treo hay rác. PowerShell dùng `--next` thay cho đối số rỗng.
- Không có `profiles.json` (chưa từng chạy): vẫn gợi ý tên lệnh nhưng không có server; không làm gì khác.
- `__refresh` chạy không cần terminal: nếu cần đăng nhập lại thì chỉ im lặng bỏ qua (không hỏi); nó vẫn có thể refresh token và ghi token store, và hỏi discovery nếu cache hết hạn.
- Gợi ý server chỉ lấy tên, không chạy lệnh hay đọc dữ liệu nhạy cảm ngoài `servers.json`.

### 2.31 Kho token theo hệ điều hành

Token (access, refresh, id_token cùng binding issuer/client_id) được lưu theo từng profile ở kho phù hợp với hệ điều hành, có rơi về file khi kho chính không dùng được.

Lệnh/điểm vào: `DefaultTokenStore(dir)`, `FallbackTokenStore`.

```mermaid
sequenceDiagram
autonumber
participant C as Client CLI sshtrust
participant FS as File cục bộ (kho token)
alt macOS
    C->>FS: Primary: Keychain đăng nhập qua security add-generic-password, service sshtrust, account SHA-256 của dir
    C->>FS: Secondary: profiles/TÊN/token.json 0600
else Windows
    C->>FS: Primary: token.dpapi mã hóa DPAPI theo người dùng, entropy từ đường dẫn dir
    C->>FS: Secondary: token.json 0600
else Linux và hệ khác
    C->>FS: chỉ token.json 0600 (libsecret chưa cài)
end
Note over C,FS: Save ghi vào Primary rồi xóa bản Secondary, Primary lỗi thì ghi Secondary và cảnh báo một lần mỗi tiến trình
Note over C,FS: Load thử Primary, không có hoặc hỏng thì thử Secondary, Delete xóa cả hai
```

Mã nguồn:
- `internal/agent/tokenstore.go`: `FileTokenStore`, `FallbackTokenStore`, `warnFileFallback`; `internal/agent/tokenstore_other.go`
- `internal/agent/keychain_darwin.go`: `KeychainTokenStore`, `NewKeychainTokenStore`, `DefaultTokenStore`
- `internal/agent/dpapi_windows.go`: `DPAPITokenStore`, `DefaultTokenStore`; `internal/agent/tokenjson.go`

Nhánh lỗi và luật an toàn:
- Kho theo đường dẫn thư mục: Keychain account và entropy DPAPI suy ra từ `dir`, nên token không dùng lại được ở thư mục (profile) khác; đó là lý do di trú phải lưu lại token (2.2).
- macOS: bí mật đi qua argv của `/usr/bin/security` vài mili giây (ghi chú trong mã: không tệ hơn `token.json` 0600 trước đây); Keychain bị khóa thì rơi về file kèm cảnh báo.
- `FileTokenStore` siết quyền file về 0600 khi nạp (không áp dụng trên Windows).
- `Delete` xóa mọi nơi để `logout` không để lại token.

### 2.32 Khóa tệp và ghi nguyên tử

Hai khóa liên tiến trình (`.lock` của thư mục gốc, `host_krl.lock` của từng profile) và quy ước ghi tệp nguyên tử dùng ở mọi luồng trên.

Lệnh/điểm vào: `LockState`, `lockExclusive`, `WriteFileAtomic`, `EnsurePrivateDir`.

```mermaid
sequenceDiagram
autonumber
participant C as Client CLI sshtrust
participant FS as File cục bộ
C->>FS: EnsurePrivateDir: tạo thư mục 0700, siết nếu người khác đọc được (bỏ qua trên Windows)
C->>FS: mở .lock hoặc host_krl.lock (0600)
loop thử không chặn mỗi 50 ms, tối đa 2 giây
    C->>FS: flock LOCK_EX và LOCK_NB (Unix) hoặc LockFileEx FAIL_IMMEDIATELY (Windows)
end
alt lấy được khóa
    C->>FS: đọc, sửa, ghi trong lúc giữ khóa
    C->>FS: WriteFileAtomic: tạo file tạm cùng thư mục, chmod, rename đè
    C->>FS: nhả khóa và đóng file
else quá 2 giây
    C-->>C: .lock thì báo tiến trình khác đang chạy, host_krl.lock thì ghi không khóa kèm cảnh báo
end
```

Mã nguồn: `internal/agent/statelock.go`, `filelock.go`, `filelock_unix.go`, `filelock_windows.go`, `filelock_other.go`, `perm.go`, `servercache.go` (`writeFileAtomic`); `cmd/sshtrust/profiles.go`: `withStateLock`.

Nhánh lỗi và luật an toàn:
- Không dùng `flock` chặn vô hạn để `ssh` không treo sau một tiến trình bị dừng hay NFS hỏng.
- Hệ điều hành không phải Linux, macOS, Windows: `LockState` từ chối (không đổi trạng thái khi không khóa được); `host_krl.lock` thì không làm gì (chỉ còn kiểm chống lùi).
- Ghi nguyên tử không bao giờ ghi xuyên symlink (rename thay vì mở đè); `tightenFile` siết lại file bí mật có quyền rộng (token, khóa).

## 3. Chưa cài và chỗ mã khác tài liệu

### 3.1 Chưa cài (không vẽ thành luồng)

- **Khóa TPM 2.0** (Windows, Linux): chưa cài. `internal/agent/keystore.go` chỉ có `SoftwareKeyStore` và `SecureEnclaveKeyStore`; `key_protection` khác (ví dụ `tpm`) rơi vào `brokenKeyStore`, mọi thao tác khóa báo lỗi.
- **Pageant, ssh-agent riêng của Windows ngoài named pipe OpenSSH**: chưa cài. Windows chỉ nạp khóa vào agent qua named pipe đã xác minh.
- **libsecret** (kho khóa Linux) cho token: chưa cài, Linux dùng `token.json` 0600.
- **DPAPI** chỉ bảo vệ token trên Windows, không phải loại khóa SSH. Khóa phần mềm trên Windows là file `device_ecdsa`, `id_ecdsa` thường, chỉ dựa vào ACL hồ sơ người dùng (`tightenFile` bị bỏ qua trên Windows).
- **Secure Enclave trên Windows, Linux**: không có; `sshtrust-se` chỉ macOS.
- **Attestation thật** (App Attest, TPM quote): chưa có. Khóa Secure Enclave được CA coi là khóa phần mềm cho tới khi admin xác nhận thủ công.
- **Gỡ dòng `Include`** khỏi `~/.ssh/config`: không có lệnh; **`ca rename`/`ca use`**: không có (chỉ `ca default`).
- **Chuyển tiếp phân trang** của `sshtrust log` (`next_cursor`): chỉ nhắc, không tự lấy trang sau.
- **Lệnh quản trị** (`admin ...`): đã bỏ khỏi CLI (in thông báo, mã 2); quản trị làm trên admin portal.

### 3.2 Chỗ mã khác tài liệu hiện có (phát hiện khi rà soát)

1. `README.md` (mục Thu hồi chứng chỉ host, "Phía client chưa dùng KRL này (...) đang làm, chưa xong"): đã lạc hậu. Mã có `internal/agent/krl_host.go` và `HostKRLStore.Refresh` được `cert`, `ssh`/`connect`, `sync-config`, `__refresh` gọi (2.25); `docs/vi/dev/keys.md` mục 9 đã mô tả đúng "đã cài".
2. `docs/vi/dev/plans/multi-ca.md`, mục Desktop CLI: "`SSHTRUST_CA_URL` ... nếu chưa có thì tạo profile". Mã không tạo profile (`resolveSelector` báo lỗi kèm `ca add`; chỉ `legacyCAURL` dùng nó một lần khi di trú); README đã nói đúng.
3. `README.md` mục "Chỉ có một thứ để nhập": "CLI và app macOS dùng `platform=desktop`". `FetchClientConfig` của CLI không gửi `?platform=` (vắng nghĩa là desktop ở CA, kết quả như nhau). Cần sửa câu cho CLI hoặc thêm tham số.
4. `README.md` bảng thành phần: `cmd/sshtrust` chỉ liệt kê `login`, `enroll`, `cert`, `status`; thực tế còn `connect`, `ssh`, `servers`, `sync-config`, `log`, `unenroll`, `logout`, `completion`, `ca ...`.
5. `docs/vi/dev/keys.md` mục 2.1 ("CLI luôn thêm `ForwardAgent=no`") đúng chỉ cho đường Secure Enclave (`SSHParams.AgentSock`). `SSHArgs` cho khóa phần mềm không thêm `ForwardAgent`; chứng chỉ có principal nhạy cảm đã không có `permit-agent-forwarding` ở phía CA (mục 3.4) nên không có lỗ hổng, nhưng câu "luôn" nên ghi rõ phạm vi.
6. Hành vi chưa được tài liệu nêu: `loadFleet` tắt `interactive` cho mọi thành viên kể cả khi chỉ có một CA, nên `servers`, `ssh`, `connect`, `sync-config` hết phiên ở bước tải danh sách (cache cũ hơn 10 phút) sẽ báo lỗi thay vì hỏi đăng nhập lại; hỏi lại chỉ xảy ra ở bước xin chứng chỉ (`signRetry`). Nên ghi vào README hoặc sửa mã cho nhất quán với chú thích của `tokenInteractive`.
7. `KRL`: README nói client không từ chối kết nối khi thiếu KRL, và mã đúng như vậy (chạy ssh không `RevokedHostKeys` kèm cảnh báo). Điều này là fail-open có chủ đích cho KRL (khác với Host CA là fail-closed); nên nêu rõ trong docs/vi/dev/keys.md mục 9 để người đọc không hiểu nhầm.

## Bảng tra cứu client

### (a) Lệnh, endpoint CA và Keycloak, file cục bộ

Quy ước: thư mục `P/` là `~/.sshtrust/profiles/TÊN/`; `R/` là `~/.sshtrust/`. Mọi lệnh đều đọc `R/profiles.json`, cần khóa `R/.lock` ngắn, và có thể kích hoạt di trú (2.2), trừ `version`, `completion`, `__complete`, `__refresh` (không di trú). "Token" là đọc kho token; mọi lệnh gọi CA có phiên đăng nhập đều lấy access token qua Keycloak (GET `.well-known/openid-configuration`, và POST `token_endpoint` khi cần refresh).

| Lệnh | Endpoint CA | Endpoint Keycloak | File đọc | File ghi |
| --- | --- | --- | --- | --- |
| `login` | `GET /v1/client-config` (luôn hỏi mới), `GET /v1/servers` (làm nóng) | discovery, authorization (trình duyệt), `POST token_endpoint` | `P/config.json`, `P/discovery.json`, `P/.token-pending` | `P/discovery.json`, token (kho), `P/servers.json` (xóa rồi ghi), xóa `P/.token-pending` |
| `login --device` | như trên | discovery, `POST device_authorization_endpoint`, `POST token_endpoint` (thăm dò) | như trên | như trên |
| `logout` | `GET /v1/client-config` (cache được) | discovery, `POST revocation_endpoint`, `end_session_endpoint` (trình duyệt) | token, `P/discovery.json` | xóa token, xóa `P/servers.json` |
| `logout --forget-device` | như `logout` | như `logout` | thêm `P/config.json`, khóa | xóa khóa, `P/certs/`, sửa `P/config.json` |
| `enroll` | `POST /v1/devices`, `GET /v1/servers` | token (refresh) | `P/config.json`, khóa, `P/discovery.json` | `P/device_ecdsa(.pub)` hoặc blob `P/device_se`, `P/config.json`, `P/servers.json` |
| `cert` | `POST /v1/ssh/sign`, `GET /v1/servers` (nếu `-s` và cache cũ, rồi làm mới), `GET /v1/krl/host` (cache quá 5 phút) | token | `P/config.json`, khóa, `P/servers.json`, `P/host_ca.json`, `P/known_hosts` | `P/id_ecdsa-cert.pub` (hoặc `device_se-cert.pub`), `P/certs/*`, `P/known_hosts`, `P/host_ca.json`, `P/host_krl*`, `P/servers.json`, ssh-agent |
| `status` | `GET /v1/devices`, `GET /v1/servers` | token | `P/config.json`, `P/discovery.json`, `P/*-cert.pub` | `P/servers.json` (bản thường) |
| `status --json` | `GET /v1/devices` | token | như `status` | không ghi gì ngoài cập nhật token |
| `servers` | `GET /v1/servers` (cache quá 10 phút hoặc `--refresh`) | token (khi hỏi CA) | `P/servers.json` | `P/servers.json` |
| `ssh`, `connect` | `GET /v1/servers` (cache cũ), `POST /v1/ssh/sign` (thiếu hoặc sắp hết hạn chứng chỉ), `GET /v1/krl/host` (quá 5 phút), `GET /v1/client-config` (cache hết hạn) | token (khi gọi CA) | `P/servers.json`, `P/certs/*`, `P/host_ca.json`, `P/known_hosts`, khóa, `P/host_krl*` | `P/certs/*`, `P/known_hosts`, `P/host_ca.json`, `P/host_krl*`, `P/servers.json`, socket tạm (Secure Enclave) |
| `sync-config` | `GET /v1/servers`, `GET /v1/krl/host` | token | mọi profile như `ssh` | `R/ssh_config` (0600) |
| `sync-config --install` | như trên | như trên | thêm `~/.ssh/config` và các file Include | `~/.ssh/config`, `~/.ssh/config.sshtrust-bak-THỜI GIAN` |
| `log` | `GET /v1/audit/me` | token | không đọc cache | không ghi |
| `unenroll` | `POST /v1/devices/ID/revoke` | token | `P/config.json`, khóa | xóa khóa, `P/certs/`, `P/servers.json`, sửa `P/config.json` |
| `unenroll --local` | không | không | `P/config.json` | xóa khóa, `P/certs/`, sửa `P/config.json` |
| `ca add` | `GET /v1/client-config` (công khai) | không | `R/profiles.json`, `P/discovery.json` hoặc `P/host_ca.json` của CA khác | `R/profiles.json`, `P/config.json` |
| `ca list` | không | không | `R/profiles.json`, `P/config.json` | không ghi (trừ di trú) |
| `ca default` | không | không | `R/profiles.json` | `R/profiles.json` |
| `ca remove` | `POST /v1/devices/ID/revoke` (trừ `--local`) | token | như `unenroll` | xóa cả `P/`, token, `R/profiles.json` |
| `completion` | không | không | không | không |
| `__complete` | không | không | `R/profiles.json`, `P/servers.json` | `R/.refresh` (có thể sinh `__refresh`) |
| `__refresh` | `GET /v1/servers`, `GET /v1/krl/host` | token | `R/profiles.json`, `P/*` | `P/servers.json`, `P/host_krl*`, token |
| `version`, `help` | không | không | không | không |

### (b) File trạng thái trong thư mục state

Quyền ghi là quyền do mã đặt; thư mục luôn 0700 (`EnsurePrivateDir`, trừ Windows).

| Tên | Vị trí | Nội dung | Quyền | Ai ghi |
| --- | --- | --- | --- | --- |
| `profiles.json` | `R/` | version, default, danh sách `name` và `ca_url` | 0600 | `ca add`, `ca default`, `ca remove`, di trú |
| `.lock` | `R/` | tệp trống để khóa liên tiến trình | 0600 | `LockState` |
| `.refresh` | `R/` | tệp trống, mtime giới hạn `__refresh` mỗi phút | 0600 | `spawnBackgroundRefresh` (từ `__complete`) |
| `ssh_config` | `R/` | khối Host cho mọi CA, một nhóm mỗi CA | 0600 | `sync-config` |
| `.migrating/` | `R/` | thư mục tạm lúc di trú | 0700 | `migrateLegacy` (xóa sau) |
| `config.json` | `P/` | `ca_url`, `device_id`, `key_protection` | 0600 | `ca add`, `enroll`, `forgetDevice` |
| `token.json` | `P/` | token dạng JSON kèm id_token, issuer, client_id (Linux, hoặc fallback) | 0600 | `Login.Save` (FileTokenStore) |
| `token.dpapi` | `P/` | token mã hóa DPAPI (Windows) | 0600 | `DPAPITokenStore` |
| Keychain item `sshtrust` | Keychain đăng nhập | token (macOS), account là 8 byte đầu SHA-256 của đường dẫn thư mục | do Keychain | `KeychainTokenStore` |
| `.token-pending` | `P/` | dấu "token còn đang chuyển" | 0600 | di trú, xóa bởi `cmdLogin` hoặc `finishTokenMove` |
| `discovery.json` | `P/` | `ca_url`, `fetched_at`, issuer, client_id, host_pattern, required_acr | 0600 | `Discoverer.Get` |
| `servers.json` | `P/` | `ca_url`, `fetched_at`, danh sách server | 0600 | `login`, `enroll`, `status`, `servers`, `ssh`, `__refresh`; xóa bởi `logout`, `unenroll`, `login` |
| `device_ecdsa`, `device_ecdsa.pub` | `P/` | khóa thiết bị phần mềm (PEM OpenSSH) và khóa công khai | 0600, 0644 | `SoftwareKeyStore` lúc enroll lần đầu |
| `id_ecdsa`, `id_ecdsa.pub` | `P/` | khóa người dùng phần mềm được chứng nhận | 0600, 0644 | `SoftwareKeyStore` lúc xin chứng chỉ lần đầu |
| `id_ecdsa-cert.pub` | `P/` | chứng chỉ gần nhất cho khóa phần mềm (cho `ssh -i`) | 0644 | `cert` (`InstallCert`) |
| `device_se` | `P/` | blob mờ của khóa Secure Enclave (dùng cho cả thiết bị và SSH) | 0600 (do helper) | `sshtrust-se pubkey` |
| `device_se-cert.pub` | `P/` | chứng chỉ gần nhất cho khóa Secure Enclave | 0644 | `cert` |
| `id_se`, `id_se.pub`, `id_se-cert.pub` | `P/` | khóa người dùng Secure Enclave đời cũ, chỉ còn để xóa | - | chỉ `Forget` xóa |
| `certs/SERVER__ACCOUNT-cert.pub` | `P/certs/` | chứng chỉ cho từng principal SERVER:ACCOUNT | 0644 | `cert`, `ssh`/`connect` (`StoreServerCerts`) |
| `known_hosts` | `P/` | đúng một dòng `@cert-authority PATTERN KEY` của Host CA | 0644 | `syncKnownHosts`, `knownHostsPath` (đổi mẫu hoặc gỡ) |
| `known_hosts.bak`, `.bak.N` | `P/` | file lạ hoặc dòng lạ đã dời ra | 0644 hoặc quyền gốc | `setAside`, `takeOwnLine` |
| `host_ca.json` | `P/` | `ca_url`, `has_host_ca`, `host_pattern`, `checked_at`, `user_ca` | 0600 | `recordHostCA` (sau câu trả lời ký) |
| `host_krl` | `P/` | KRL nhị phân của Host CA | 0600 | `HostKRLStore.save` |
| `host_krl.json` | `P/` | `ca_url`, mốc `krl_version`, SHA-256, `fetched_at` | 0600 | `HostKRLStore.save` (sau `host_krl`) |
| `host_krl.lock` | `P/` | tệp khóa ghi KRL | 0600 | `HostKRLStore.lock` |
| `admin_cache.json` | `P/` | cache admin đời cũ, không đọc | - | chỉ bị xóa bởi `RemoveCaches` |
| thư mục `sshtrust-XXXX/` và socket `a` | `$TMPDIR` hoặc `/tmp` | ssh-agent tạm của Secure Enclave, tồn tại khi `ssh` chạy | 0700 và 0600 | `StartSEAgent` (xóa khi kết thúc) |
