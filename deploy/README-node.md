# sshtrust-node trên server (prod)

`sshtrust-node` là binary tĩnh, tùy chọn: server chỉ cần OpenSSH + cấu hình. Node **không giữ khóa CA**; nó chỉ kéo
User CA, KRL (mỗi phút), danh sách principals, xin và gia hạn host certificate P-256 cho sshd, và (tùy chọn) gửi log đăng nhập về CA.
CA hoặc Keycloak sập thì node giữ nguyên mọi file đang có (không xóa KRL, principals hay host certificate).

## Nhiệm vụ của sshtrust-node

Node là cầu nối một chiều từ CA xuống `sshd` của server (kéo về), cộng với một luồng gửi log ngược lên CA. Nó chỉ ghi vào
`/etc/ssh/sshtrust/` và không sửa `sshd_config` (chỉ reload `sshd` khi host certificate đổi, xem nhiệm vụ 5).

| # | Nhiệm vụ | Nguồn (CA) | Đích trên server | Chu kỳ | Bật khi |
| --- | --- | --- | --- | --- | --- |
| 1 | **Đồng bộ User CA**: khóa công khai của CA để `sshd` tin chứng chỉ người dùng (`TrustedUserCAKeys`). Có thể ghim bằng `-user-ca-fingerprint` (một hoặc nhiều vân tay; có ghim thì MỌI khóa trong file phải khớp, xem "Ghim User CA"). | `GET /v1/ca/user.pub` | `user_ca.pub` | mỗi phút | luôn |
| 2 | **Đồng bộ KRL** (danh sách thu hồi): `sshd` từ chối chứng chỉ có serial nằm trong KRL dù còn hạn (`RevokedKeys`). Thu hồi thiết bị, người dùng hoặc quyền ở CA có hiệu lực trên server sau tối đa ~1 phút. Node từ chối KRL có `krl_version` nhỏ hơn bản đang cài (chống đưa lại bản cũ để bỏ thu hồi). | `GET /v1/krl` | `revoked.krl` | mỗi phút | luôn |
| 3 | **Đồng bộ principals**: `<server>:<account>` nào được đăng nhập account Unix nào (`AuthorizedPrincipalsFile`). Quyền cấp và xóa ở CA (grant) đến server qua đây; principal không bao giờ được gộp giữa các server. | `GET /v1/node/principals` | `principals/<account>` | mỗi phút | khi có client Keycloak (`-token-url`, `-client-id`, secret) |
| 4 | **Gửi log đăng nhập** (`login`, `login_failed`) từ journald hoặc `auth.log` về CA để audit; CA đánh dấu `verified` khi serial và `KeyID` khớp chứng chỉ đã cấp. | `POST /v1/node/events` | (không ghi file; trạng thái ở `ship.state`) | liên tục, theo lô | khi `-ship-logins` (cần cấu hình client như mục 3 và sshd `LogLevel VERBOSE`) |
| 5 | **Cấp và gia hạn host certificate** P-256 cho khóa host `ssh_host_ecdsa_key`, để máy khách chỉ tin host CA (app iOS **chỉ** kết nối tới máy trình chứng chỉ host `ecdsa-sha2-nistp256-cert-v01@openssh.com`). Node chứng minh sở hữu khóa host, **xác minh** chứng chỉ CA trả về (loại, khóa, principals, hạn, chữ ký, ghim host CA) rồi mới ghi, sau đó `sshd -t` và reload `sshd`. Xem mục "Host certificate". | `POST /v1/hosts/sign` | `ssh_host_ecdsa_key-cert.pub` | kiểm tra mỗi chu kỳ; xin mới khi chưa có, hết hạn, sai khóa/tên, bị thu hồi (KRL của Host CA), hoặc còn dưới 1/3 đời | khi `-host-cert` (`SSHTRUST_HOST_CERT=1`, installer đặt sẵn) và có cấu hình client như mục 3 |

Ghi chú:
- Nhiệm vụ 1 và 2 không thể tắt và không cần đăng nhập Keycloak. Nhiệm vụ 3, 4 và 5 cần service account của node (xem "Service account Keycloak").
- Không có chế độ "chỉ gửi log": thiếu 1 và 2 thì server không nhận khóa CA mới (xoay CA) và không từ chối chứng chỉ đã thu hồi cho tới khi hết hạn;
  thiếu 3 thì không ai đăng nhập được bằng chứng chỉ trừ khi bạn tự quản file principals.
- Lỗi mạng, CA hoặc Keycloak sập: node giữ nguyên mọi file hiện có, không xóa KRL hay principals, và thử lại ở chu kỳ sau.
  Việc gửi log chạy tách biệt, không bao giờ chặn sshd hay các đồng bộ trên.
- Host certificate (nhiệm vụ 5) chạy tách biệt với các đồng bộ trên: CA từ chối (403: hostname của server chưa khớp, xem "Host certificate") hoặc sập thì User CA, KRL, principals vẫn đồng bộ bình thường, node giữ chứng chỉ cũ (còn hạn tới ngày hết hạn) và thử lại với backoff.
- Node **không giữ khóa CA** và không ký gì; mọi quyết định cấp hay thu hồi nằm ở CA.

## Luồng cài một server mới

Từ lúc admin đăng nhập tới lúc node chạy (A–E). Giai đoạn B và C là thao tác nguy hiểm: admin phải **đăng nhập lại bằng client nâng quyền** (`prompt=login` + MFA) để lấy token ngắn hạn có `manage-clients`, và token đó phải còn trong `admin_reauth_max_age` (mục "Thao tác nguy hiểm: client nâng quyền").

```mermaid
sequenceDiagram
  autonumber
  actor Admin as Admin (portal)
  participant KC as Keycloak
  participant CA as CA SSHTrust
  participant Node as Server (node)
  Note over Admin,KC: A. Admin đăng nhập (token thường)
  Admin->>KC: đăng nhập + MFA (client portal thường)
  KC-->>Admin: access token thường (auth_time, nhóm admin, view-users, không có manage-clients)
  Note over Admin,CA: B. Tạo server (cần token nâng quyền)
  Admin->>KC: đăng nhập lại (client nâng quyền, prompt=login + MFA)
  KC-->>Admin: token ngắn hạn mang manage-clients
  Admin->>CA: POST /v1/admin/servers (provision_node_client) kèm token nâng quyền
  CA->>CA: kiểm tra azp + auth_time, ghi server vào DB
  CA->>KC: tạo client node (token của admin)
  KC-->>CA: client + secret
  CA-->>Admin: 201 server (secret hiện một lần)
  Note over Admin,CA: C. Tạo phiên cài (cần token nâng quyền)
  Admin->>KC: đăng nhập lại (client nâng quyền, prompt=login + MFA)
  KC-->>Admin: token ngắn hạn mang manage-clients
  Admin->>CA: POST /v1/admin/servers/{id}/install-sessions kèm token nâng quyền
  CA->>CA: kiểm tra azp + auth_time
  CA->>KC: đọc secret hiện tại (không xoay)
  KC-->>CA: secret
  CA->>CA: mã hóa AES-GCM (khóa từ install token), lưu hash + ciphertext
  CA-->>Admin: lệnh curl https://CA/i/{token} | sudo bash
  Note over Admin,Node: D. Chạy lệnh trên server thật
  Admin->>Node: dán lệnh vào terminal server
  Node->>CA: GET /i/{token} (không cần xác thực)
  CA->>CA: dùng phiên một lần, giải mã secret (không gọi Keycloak)
  CA-->>Node: script cài đã nhúng secret
  Node->>Node: cài User CA, KRL, sshd drop-in, principals, systemd, xin host certificate, secret vào file 0600
  Note over Node,CA: E. Node vận hành
  Node->>KC: xin token (client_credentials)
  KC-->>Node: access token
  Node->>CA: đồng bộ principals/KRL, gửi log đăng nhập
  CA-->>Node: principals, KRL
```

- **A. Đăng nhập (token thường).** Admin đăng nhập portal bằng client portal thường (`keycloak.admin_portal_client`, ví dụ `sshtrust-admin`), MFA nếu realm bắt buộc. Access token mang `auth_time`, nhóm admin và chỉ role `view-users` của `realm-management`; **không có `manage-clients`**. Token này đủ cho mọi thao tác đọc, tìm người dùng, thu hồi; CA chỉ nhận `/v1/admin/*` từ token của hai client admin; token CLI `sshtrust-client` luôn bị **403** ở `/v1/admin/*` (không còn lệnh `sshtrust admin`: admin chỉ làm việc qua admin portal).
- **B. Tạo server.** Portal đăng nhập lại bằng client nâng quyền (`keycloak.admin_elevated_client`, ví dụ `sshtrust-admin-elevated`; Keycloak đòi mật khẩu + MFA vì `prompt=login`) và nhận token ngắn hạn có `manage-clients`. CA kiểm token **trước khi ghi gì**: không phải client nâng quyền hoặc `auth_time` quá `admin_reauth_max_age` thì trả **401 `reauth_required`** (kèm `elevated: true` khi cần client nâng quyền), chưa ghi gì. Token thiếu role `realm-management` thì Keycloak từ chối và CA trả **403 `keycloak_forbidden`**. CA ghi server vào DB rồi tạo client node bằng token của admin; **Keycloak lỗi khi tạo client thì CA rollback (xóa) server vừa ghi**, không để server mồ côi. Secret client chỉ hiện một lần trong response 201.
- **C. Tạo phiên cài.** Cùng yêu cầu như B (token nâng quyền còn mới; quá hạn hoặc sai client: 401 `reauth_required`, chưa ghi gì; thiếu role: 403 `keycloak_forbidden`). CA **đọc** secret hiện tại của client node (không xoay, node cũ không bị ảnh hưởng), mã hóa AES-GCM bằng khóa dẫn xuất từ install token và lưu hash + ciphertext. Install token (trong lệnh `curl .../i/<token>`) **chỉ xuất hiện trong response tạo phiên**; DB chỉ có hash và ciphertext nên không tự lấy lại được: mất lệnh thì tạo phiên mới. Lệnh này là credential (xem mục link `/i/`).
- **D. Chạy lệnh trên server.** `GET /i/<token>` không cần xác thực (token là bí mật bearer, 15 phút, một lần); CA đánh dấu phiên đã dùng, giải mã secret và trả script, không gọi Keycloak. Script kiểm máy, cài binary `sshtrust-node`, User CA, KRL, drop-in sshd, principals, host certificate (nếu CA cho phép) và unit systemd; secret đi qua stdin vào `/etc/sshtrust/node-client-secret` (`root:root` `0600`) rồi chạy thử đồng bộ trước khi sshd tin CA (mục "Cài đặt").
- **E. Node vận hành.** Node xin access token bằng `client_credentials` với client riêng của nó rồi đồng bộ principals/KRL mỗi phút, gia hạn host certificate khi cần và gửi log đăng nhập; không giữ khóa CA, và CA hay Keycloak sập thì giữ nguyên trạng thái cũ.

## Cài đặt

### Cài nhanh bằng một lệnh

#### Từ admin portal: link một lần (khuyến nghị)

Admin portal tạo link một lần (hiệu lực 15 phút, dùng được một lần). Trên server chạy đúng một lệnh, **không tham số, không biến môi trường, không hỏi gì**:

```bash
curl -fsSL https://ca.local/i/<token> | sudo bash
```

CA thay sáu giá trị ngay trong script trước khi phục vụ: URL CA, token endpoint Keycloak, vân tay User CA, **client ID, tên server và client secret** của node.
**Tạo phiên cài KHÔNG xoay secret của node.** CA dùng token nâng quyền của chính admin đó gọi Keycloak Admin API để **đọc** secret hiện tại của client node (xem mục "Keycloak Admin API bằng token của admin"), mã hóa AES-GCM bằng khóa dẫn xuất từ install token rồi chỉ lưu hash của token và ciphertext (DB không có secret rõ, cũng không có token). `GET /i/<token>` chỉ giải mã và trả script, **không gọi Keycloak**. Hệ quả: node cũ không bị vô hiệu khi tạo phiên, link hết hạn hay không bao giờ được dùng không làm hỏng gì, và cài lại node dùng đúng secret đang có. Muốn đổi secret thì admin dùng thao tác riêng, nguy hiểm: `POST /v1/admin/servers/{id}/node-client/rotate-secret` (đòi đăng nhập lại; trả secret mới một lần; sau đó phải cài lại hoặc cập nhật secret trên node đang chạy). Trong script secret chỉ nằm trong
biến shell (không export) và đi qua stdin vào `/etc/sshtrust/node-client-secret` (`root:root` `0600`): không vào dòng lệnh hay môi trường của tiến trình con, unit systemd, log hay
đầu ra của `--dry-run`. Mặc định gửi log đăng nhập (`SSHTRUST_SHIP_LOGINS=1`) và **không** cứng hóa sshd (`SSHTRUST_HARDEN=0`); người dùng nâng cao vẫn ghi đè được bằng biến
`SSHTRUST_*` đặt sau `sudo`. Cài lại (node đã có): secret mới được ghi ra file tạm và chỉ thay secret đang dùng **sau khi** bước chạy thử đồng bộ thành công; cài hỏng không
làm hỏng cấu hình node đang chạy; vì secret trên Keycloak không đổi nên node cũ vẫn đồng bộ bình thường kể cả khi lần cài lại thất bại.

**Giới hạn và lưu ý bảo mật của link `/i/`:**

- **URL `/i/<token>` là bí mật bearer** (ai có URL trong 15 phút và chưa ai dùng là lấy được script mang secret của node). **Tắt log đường dẫn `/i/*` ở reverse proxy/WAF/cloudflared**, không cho proxy/WAF ghi body response của `/i/` (body chứa secret), không gửi link qua chat/email (bộ quét link tự mở và **tiêu thụ token**), không đưa vào lịch sử shell chia sẻ hay ticket.
- **Link `/i/` là CREDENTIAL, không chỉ là link tải:** script nó phục vụ chứa secret **ĐANG DÙNG** của node (không phải secret dùng một lần). Bộ mở link tự động (unfurler của chat, bộ quét email, proxy bảo mật) gửi `GET` tới URL; một `GET` như vậy vừa **tiêu thụ link** vừa đưa secret vào hệ thống đó. **Tuyệt đối không dán link vào chat, ticket, email, wiki hay công cụ ghi lại nội dung**; chỉ dán thẳng vào terminal của server đích. Nghi link đã lộ (kể cả đã được dùng) thì coi secret node là lộ và **xoay ngay bằng `rotate-secret`** (cài lại node sau đó bằng phiên mới).
- **Không lưu, chép hay chia sẻ script** đã tải: nó chứa secret. Nên chạy thẳng `curl ... | sudo bash`. Chạy từ file thì script in cảnh báo lớn "xóa file sau khi chạy" (không dừng). Chạy với `xtrace` (`bash -x`, `set -x`, `SHELLOPTS=xtrace`) bị **từ chối trước khi đọc secret** (xtrace in secret ra log).
- **Link dùng một lần, nhưng secret không bị xoay:** link hết hạn hoặc không bao giờ được dùng thì không có hậu quả gì (secret trên Keycloak vẫn như cũ, node cũ vẫn chạy). Mọi lỗi sau khi tải script (thiếu sshd, xung đột cấu hình, đồng bộ thử thất bại...) làm link đã tiêu thụ nên **không chạy lại cùng lệnh được**; script nói rõ điều này và bạn chỉ cần **tạo lệnh cài mới trong admin portal** sau khi xử lý nguyên nhân. Node đã cài từ trước vẫn đồng bộ bình thường với secret cũ, và file của nó trên đĩa không bị đổi bởi cài hỏng (secret chỉ thay sau khi chạy thử đạt). Rủi ro còn lại của link là lộ bearer trong 15 phút (xem trên): ai lấy được link trước bạn có được script mang secret của node, và secret đó vẫn là secret đang dùng, nên nếu nghi lộ phải xoay bằng thao tác rotate-secret riêng.
- **`--dry-run` và `--uninstall` không dùng được với link `/i/`:** script từ chối ngay, trước khi đọc secret (link đã bị tiêu thụ khi tải script, nên đừng dùng link để thử). Dùng `/install.sh` cho hai việc đó.
- Kiểm tra không phá hủy (root, hệ điều hành, kiến trúc, systemd, có `sshd`) chạy đầu tiên, trước khi cài bất kỳ gói nào; nhưng vì link đã bị dùng nên nếu máy không đạt thì vẫn cần lệnh mới. Hãy kiểm máy mục tiêu (`/install.sh` kèm `--dry-run`) trước khi tạo link thật.
- **Rate limit:** sau cloudflared/reverse proxy, CA thấy mọi client cùng một IP nên hạn mức theo IP dùng chung; hãy giới hạn tốc độ `/i/*` và `/dl/*` ở proxy.

#### Từ `/install.sh`: cài thủ công, `--dry-run`, `--uninstall`

`GET /install.sh` là bản chung: chỉ điền URL CA, token endpoint và vân tay User CA; client ID, tên server và secret phải tự cung cấp (script coi các giá trị chưa điền là "chưa đặt"):

```bash
curl -fsSL https://ca.local/install.sh | sudo SSHTRUST_CLIENT_ID=sshtrust-node-db1-prod SSHTRUST_CLIENT_SECRET_FILE=/root/secret bash
```

Binary tải từ `https://<ca>/dl/`.

#### Hệ điều hành, phụ thuộc và đầu ra

- **Hệ điều hành** (đọc `/etc/os-release`): hỗ trợ chính thức **Ubuntu 20.04+** và **Rocky Linux 8/9** (cùng họ RHEL: AlmaLinux, RHEL, CentOS 8/9). Debian và họ khác chạy được kèm cảnh báo "CHƯA kiểm thử".
  Dòng đầu tiên của script luôn là: `Hệ điều hành: Rocky Linux 9.4 (dnf), kiến trúc amd64 — được hỗ trợ`.
- **Phụ thuộc:** thiếu `curl`, `ssh-keygen` (`openssh-client`/`openssh-clients`), `awk`, `cmp`... thì script tự cài bằng `apt-get install -y` hoặc `dnf install -y`
  (`SSHTRUST_NO_DEPS=1` để tắt: thiếu thì dừng). **Không** tự cài `openssh-server`: thiếu `sshd` thì script dừng và nói cách cài (server phải chạy OpenSSH sẵn).
- **sshd không hỗ trợ `Include` (OpenSSH < 8.2, ví dụ Rocky 8 có OpenSSH 8.0):** script thử parse thật một file cấu hình nhỏ có `Include`; nếu sshd báo `Bad configuration option: Include` thì dùng chế độ
  **inline**: chèn khối `# BEGIN sshtrust` ... `# END sshtrust` ở **đầu** `/etc/ssh/sshd_config` (trước mọi `Match`) chứa đúng các chỉ thị của drop-in, không ghi `00-sshtrust.conf`.
  Mọi kiểm tra hiệu lực (`sshd -t`, `sshd -T`, quét `Match`) vẫn chạy và rollback khôi phục `sshd_config` như cũ; chạy lại thì khối được ghi lại đúng chỗ (không đổi thì không reload);
  `--uninstall` gỡ khối. Khối bị hỏng (thiếu/lặp dòng đánh dấu) thì script dừng ngay từ bước kiểm tra, chưa đổi gì. Khi sshd về sau có `Include`, chạy lại sẽ chuyển khối inline sang drop-in.
- **SELinux (Rocky/RHEL):** nếu `getenforce` báo Enforcing/Permissive, sau khi ghi file script chạy `restorecon -R` trên `/etc/ssh/sshtrust`, `/etc/sshtrust`, binary, unit và `sshd_config`; cuối cùng
  (Enforcing) tìm AVC liên quan `sshd`/`sshtrust` bằng `ausearch -m avc -ts recent` (hoặc journal kernel) và cảnh báo nếu có. Chưa kiểm chứng trên SELinux thật (xem mục kiểm thử).
- **systemd:** Rocky 8 có systemd 239 (< 240): bước chạy thử chạy ngoài sandbox của dịch vụ (đường dự phòng, có ghi chú). Ubuntu 22.10+ dùng socket activation (`ssh.socket`): nếu `ssh.service` chưa chạy thì không reload,
  cấu hình áp dụng ở kết nối kế tiếp.
- **Đầu ra:** mỗi bước một dòng (`[3/12] Tải sshtrust-node ... ok`); chi tiết chỉ khi lỗi hoặc `SSHTRUST_VERBOSE=1`. Kết thúc bằng **một khối kết quả**: thành công là
  `✔ CÀI XONG: <server> (<client id>)` kèm checklist (node active, đồng bộ CA, sshd tin User CA, KRL, số tài khoản đã nhận principals) và những việc **còn** phải làm;
  thất bại là dòng cuối `✘ LỖI ở bước <tên bước>: <nguyên nhân> — <cách sửa>` (thông điệp chi tiết nằm ngay phía trên) và mã thoát khác 0.
- **Kiểm tra cuối:** với mỗi file trong `/etc/ssh/sshtrust/principals/` (do node ghi) script kiểm tài khoản Unix có tồn tại (`getent passwd`); thiếu thì **cảnh báo có tên** và liệt kê trong "Việc cần làm tiếp" (không làm cài thất bại: node không tạo user).

Script chạy lại được nhiều lần (nâng cấp: thay binary, ghi lại cấu hình, restart node). Thứ tự an toàn:

1. Kiểm tra thiết lập sshd sẵn có: (a) `sshd -T`: nếu `RevokedKeys`, `TrustedUserCAKeys` hoặc `AuthorizedPrincipalsFile` đã được đặt khác giá trị của sshtrust; (b) quét VĂN BẢN `sshd_config` và các file `Include`: nếu ba chỉ thị đó xuất hiện sau một dòng `Match`; (c) `sshd_config` chưa có `Include` mà `sshd_config.d` có file `.conf` sót. Gặp một trong ba thì **dừng, chưa đổi gì** (xem "Xung đột với cấu hình sshd sẵn có").
2. Tải binary và `user.pub` vào thư mục tạm `0700` của script, kiểm checksum và vân tay (sai thì dừng, máy chưa bị đụng tới).
3. Chép secret sang `/etc/sshtrust/node-client-secret`, cài binary (`install` rồi `mv` atomic; bản cũ được giữ thành `.prev` cho tới khi bước 4 thành công), ghi `user_ca.pub`.
4. **Chạy thử `sshtrust-node -once` trong cùng sandbox với dịch vụ** (`systemd-run` với `PrivateTmp`, `ProtectHome`, `ProtectSystem=strict`; phải đồng bộ được KRL/principals, thất bại thì dừng trước khi sửa sshd và **trả binary về bản cũ**, hoặc gỡ binary nếu là cài mới; có `RuntimeMaxSec=120` để unit tạm bị dừng đúng hạn). Không có `systemd-run` (hoặc systemd < 240, như Rocky 8) thì chạy ngoài sandbox và script ghi chú rõ.
4b. **Cấp host certificate** (bước 9/13, trừ khi `SSHTRUST_HOST_CERT=0`; chi tiết ở mục "Host certificate"): bảo đảm có khóa host ECDSA P-256 `/etc/ssh/ssh_host_ecdsa_key` (chưa có thì `ssh-keygen -q -t ecdsa -b 256 -N ''`; **không bao giờ ghi đè** khóa có sẵn; có sẵn nhưng không phải P-256 thì dừng ngay từ bước kiểm tra, chưa đổi gì), rồi chạy thêm một lần `sshtrust-node -once` (cũng trong sandbox của dịch vụ) với `SSHTRUST_HOST_CERT=1` để xin chứng chỉ từ CA, không reload `sshd` (script tự reload ở bước 6). **Làm trước khi sshd được cấu hình**, và là best-effort: CA từ chối (403) hay lỗi thì script chỉ cảnh báo, **không bật `HostCertificate`**, không làm hỏng `sshd` và vẫn cài xong.
5. Ghi unit và bật dịch vụ `sshtrust-node`, rồi chờ vài giây và kiểm `systemctl is-active` và (có journald) log của dịch vụ tìm lỗi đọc secret/đồng bộ principals. Có lỗi thì script **thoát mã 1, không in khối "✔ CÀI XONG"** mà in dòng `✘ LỖI ở bước ...`, chỉ cách khắc phục, và **sshd chưa bị đổi gì** (nếu làm ngược lại, sshd sẽ tin CA trong khi KRL không bao giờ được cập nhật). Node đọc secret lười nên dịch vụ có thể "active" mà đồng bộ lỗi mỗi phút; bước này bắt trường hợp đó. Bước chạy thử ở trên đã ghi sẵn `user_ca.pub`, KRL và principals nên node chạy được trước khi sshd tin CA.
6. Ghi drop-in sshd (khi đã có host certificate thì thêm `HostCertificate /etc/ssh/sshtrust/ssh_host_ecdsa_key-cert.pub`), `sshd -t`, rồi `sshd -T` (kết nối mẫu và từng ngữ cảnh lấy từ các dòng `Match`) kiểm cấu hình hiệu lực: sai thì **khôi phục** như cũ và dừng. Riêng phần host certificate sai (`sshd -T` không thấy `hostcertificate`, hoặc một khóa host sshd đang trình bị mất) thì khôi phục và ghi lại cấu hình **không có** `HostCertificate`, cài vẫn xong. Cuối cùng `reload` sshd (không restart, không cắt phiên đang chạy; không reload nếu cấu hình sshd không đổi; reload cả khi chỉ chứng chỉ host đổi).

**Giới hạn tải:** CA giới hạn `/dl/` 10 lần/phút/IP. Script chỉ tải mỗi file một lần, không tự thử lại; gặp HTTP 429 thì in `Retry-After`
và thoát (chưa đổi gì): đợi đủ số giây đó rồi chạy lại. Nhiều server sau cùng một IP (NAT) dùng chung hạn mức: cài lần lượt.

Biến môi trường (đặt sau `sudo`; **không** nên đặt secret ở đây, xem mục "Secret"):

| Biến | Mặc định | Ý nghĩa |
| --- | --- | --- |
| `SSHTRUST_CLIENT_ID` | (bắt buộc với `/install.sh`; link `/i/<token>` nhúng sẵn) | Client Keycloak của node (xem mục Service account Keycloak) |
| `SSHTRUST_CLIENT_SECRET_FILE` | | File secret có sẵn (khuyến nghị), đường dẫn tuyệt đối, **chủ là root** (chủ khác bị từ chối; mode cho group/others truy cập thì cảnh báo). Script **luôn chép** nội dung sang `/etc/sshtrust/node-client-secret` (`root:root` `0600`, thư mục `0700`) và unit chỉ trỏ vào đó, dù file nằm ở `/tmp`, `/home`, sau symlink hay đường dẫn có `..`. File nguồn giữ nguyên (xóa nếu không cần). Trỏ chính vào `/etc/sshtrust/node-client-secret` (chạy lại) thì giữ nguyên |
| (không đặt secret) | | Có terminal thì script nhắc nhập (không echo); chạy lại mà file secret đã có thì dùng lại |
| `SSHTRUST_CLIENT_SECRET` | | **Không khuyến nghị**, chỉ là phương án cuối. Xem mục "Secret": qua `sudo VAR=... bash` giá trị nằm trong dòng lệnh của sudo/env; script in cảnh báo khi dùng |
| `SSHTRUST_USER_CA_FINGERPRINT` | điền sẵn bởi CA | Ghim User CA; nhiều vân tay ngăn bằng dấu phẩy hoặc khoảng trắng (xoay khóa) |
| `SSHTRUST_FORCE` | `0` | `1` = bỏ qua chặn an toàn: sshd có sẵn `RevokedKeys`/`TrustedUserCAKeys`/`AuthorizedPrincipalsFile` khác (xem dưới), hoặc `sshd -t` đang lỗi khi `--uninstall`. Chỉ dùng khi hiểu hậu quả |
| `SSHTRUST_SERVER` | | Tên server trong CA (cần khi CA liệt kê nhiều server cho client) |
| `SSHTRUST_SHIP_LOGINS` | `1` | `0` để không gửi log đăng nhập về CA |
| `SSHTRUST_NODE_SHA256` | | Ghim sha256 của binary (ưu tiên hơn `SHA256SUMS`) |
| `SSHTRUST_HARDEN` | `0` | `1` = thêm `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `AuthorizedKeysFile none` |
| `SSHTRUST_HOST_CERT` | `1` | `1` = cấp và tự gia hạn host certificate P-256 (app iOS cần), `0` = tắt (hành vi cũ, không đụng khóa host, không thêm `HostCertificate`). CA chỉ cấp cho hostname của server trong registry (khớp mẫu hostname được phép của CA: admin portal hoặc `policy.host_allow`; CA cũ: mục `policy.hosts`), xem "Host certificate" |
| `SSHTRUST_HOST_NAMES` | hostname của server trong CA | Tên host để chứng nhận (principals của host certificate), ngăn bằng dấu phẩy. **Thường không cần đặt**: node tự lấy hostname của server từ CA (`GET /v1/node/principals`, `servers[].hostname`; với CA cũ không trả trường này thì dùng hostname máy `uname -n` kèm cảnh báo). Đặt khi tên bạn muốn xin khác; với CA mới phải **đúng bằng** hostname của server trong CA (một tên, không alias), với CA cũ phải khớp mục `policy.hosts`. Chỉ `A-Za-z0-9 . , : -`, không wildcard |
| `SSHTRUST_HOST_CA_FINGERPRINT` | | Ghim host CA (`ssh-keygen -l -f host_ca.pub`); nhiều vân tay ngăn bằng dấu phẩy khi xoay khóa. Không đặt = chỉ cảnh báo "host CA chưa ghim" |
| `SSHTRUST_NO_DEPS` | `0` | `1` = không tự cài `curl`/`ssh-keygen`/... thiếu bằng `apt-get`/`dnf` (thiếu thì dừng) |
| `SSHTRUST_VERBOSE` | `0` | `1` = in chi tiết từng bước (mặc định mỗi bước một dòng, chi tiết khi lỗi) |
| `SSHTRUST_INSECURE_DEV` | | `1` = cho phép CA `http://`; CHỈ dev, truyền xuống node |

Cờ (qua `bash -s -- <cờ>`): `--dry-run` (kiểm tra đầu vào, tải binary/`user.pub` vào thư mục tạm để kiểm checksum và vân tay, in việc sẽ
làm, **không ghi gì vào hệ thống**, không chạy `-once`), `--uninstall` (gỡ theo thứ tự an toàn: kiểm `sshd -t` trước, gỡ drop-in sshd, validate và reload sshd,
**sau đó** mới disable node và xóa unit, drop-in systemd, binary; **giữ** `/etc/ssh/sshtrust` (gồm cả `ssh_host_ecdsa_key-cert.pub`), secret và **khóa host `/etc/ssh/ssh_host_ecdsa_key` (không bao giờ bị xóa)**, script in lệnh xóa tay). Gỡ drop-in cũng gỡ `HostCertificate`: sau khi reload, sshd không còn trình chứng chỉ host.
Nếu `sshd -t` đang lỗi từ trước, `--uninstall` dừng sớm và chưa gỡ gì: gỡ node lúc đó nghĩa là node tắt mà sshd vẫn tin User CA và KRL
không bao giờ được cập nhật nữa, lại không reload được sshd. Sửa cấu hình sshd rồi chạy lại, hoặc `SSHTRUST_FORCE=1` nếu chấp nhận rủi ro đó.
Nếu `sshd -t` hỏng ngay sau khi gỡ drop-in, hoặc **reload sshd lỗi**, script khôi phục drop-in và dừng, **không tắt node** (trừ `SSHTRUST_FORCE=1`).

```bash
curl -fsSL https://ca.local/install.sh | sudo SSHTRUST_CLIENT_ID=... SSHTRUST_CLIENT_SECRET_FILE=... bash -s -- --dry-run
curl -fsSL https://ca.local/install.sh | sudo bash -s -- --uninstall
```

Lưu ý bảo mật:

- **Secret (`SSHTRUST_CLIENT_SECRET_FILE` thay vì `SSHTRUST_CLIENT_SECRET`):** script không bao giờ đặt secret vào unit hay vào dòng lệnh của chính nó và gỡ
  biến khỏi môi trường ngay khi chạy. Nhưng cách *truyền* biến thì ngoài tầm kiểm soát của script: với `sudo SSHTRUST_CLIENT_SECRET=... bash` giá trị nằm trong
  dòng lệnh của sudo/env, người dùng khác trên máy thấy được qua `ps`, và có thể vào log của sudo (cùng lịch sử shell). Vì vậy tài liệu không dùng
  biến này trong ví dụ. Hãy tạo file (`umask 077; printf '%s' '<secret>' > /root/node-secret`, chủ root, `0600`) rồi dùng `SSHTRUST_CLIENT_SECRET_FILE`, hoặc
  chạy trong terminal để nhập. Nếu đã lỡ dùng biến, xoay secret ở Keycloak.
- **Khối `Match` có thể ghi đè ba chỉ thị:** `RevokedKeys`, `TrustedUserCAKeys` và `AuthorizedPrincipalsFile` được phép đặt trong khối `Match`, và giá trị trong `Match` THẮNG drop-in toàn cục với các kết nối khớp. Ví dụ `Match Address 10.0.0.0/8` + `RevokedKeys none` vô hiệu hóa KRL của sshtrust với client dải 10.x (khóa đã thu hồi dùng lại được); `AuthorizedPrincipalsFile none` trong `Match` làm sshd so principal của cert với tên user thay vì file do node đồng bộ, nên cert mang principal "legacy" (không có `:`) có thể vào account mà không qua grant. `sshd -T` thường chỉ cho thấy một kết nối mẫu nên không thấy các trường hợp này. Vì vậy script quét văn bản `sshd_config` và mọi file `Include` (theo thứ tự sshd đọc, không phân biệt hoa/thường, cả dạng `Directive=value`, cả giá trị `none`): thấy một dòng của ba chỉ thị này sau một dòng `Match` thì **dừng**, in `file:dòng` và cách xử lý (xóa chúng khỏi khối Match). `Match` chỉ chứa chỉ thị khác (`PermitRootLogin`, ...) không bị chặn. Chỉ `SSHTRUST_FORCE=1` mới đi tiếp, kèm cảnh báo nói rõ khối Match nào ghi đè. Sau khi ghi drop-in, script còn chạy `sshd -T -C` cho mỗi dòng `Match` tìm được (user/address/host/localaddress/localport); điều kiện không dựng lại được (như `Group` hoặc phủ định) được báo là **chưa kiểm hết** để bạn tự kiểm. Khi `sshd_config` chưa có `Include` mà `sshd_config.d` có file `.conf` sót, chèn `Include` sẽ làm chúng có hiệu lực (và thắng `sshd_config` chính): script cũng dừng (trừ FORCE).
- **Xung đột với cấu hình sshd sẵn có:** sshd giữ giá trị ĐẦU TIÊN của chỉ thị đơn trị và drop-in `00-sshtrust.conf` được đọc đầu tiên, nên nó có thể âm thầm
  thay `RevokedKeys` (khóa đã thu hồi dùng lại được), `TrustedUserCAKeys` (người dùng của CA khác bị khóa ngoài) hoặc `AuthorizedPrincipalsFile` sẵn có. Trước khi đổi
  bất cứ thứ gì script đọc `sshd -T` (cả dạng có `-C` để tính khối `Match`); chỉ thị nào đã khác mặc định (`none`) và khác giá trị của sshtrust thì script **dừng**,
  in giá trị hiện có và cách xử lý (sshd chỉ nhận MỘT file `RevokedKeys`/`TrustedUserCAKeys`: gộp tay hoặc chuyển sang CA của sshtrust trước). Chỉ `SSHTRUST_FORCE=1` mới đi tiếp
  (kèm cảnh báo lớn). Sau khi ghi drop-in, script kiểm lại `sshd -T`: `revokedkeys`/`trustedusercakeys` sai thì **khôi phục** cấu hình cũ và dừng (kể cả khi FORCE);
  `authorizedprincipalsfile` sai cũng khôi phục và dừng, trừ khi `SSHTRUST_FORCE=1` (khi đó chỉ cảnh báo).
- **Ghim User CA:** `SSHTRUST_USER_CA_FINGERPRINT` (script) và `-user-ca-fingerprint` (node) nhận một hoặc nhiều vân tay `SHA256:...` ngăn bằng dấu phẩy
  hoặc khoảng trắng (xoay khóa: ghim cả cũ và mới). Khi có ghim, **mọi khóa trong file tải về phải khớp một vân tay trong ghim**; có một khóa lạ (ví dụ bị nối thêm)
  thì từ chối cả file, giữ nguyên file cũ và báo lỗi. File ghi ra chỉ gồm các khóa khớp, dạng `<kiểu> <base64>` mỗi dòng (dòng comment/trống được phép ở nguồn và bị bỏ;
  dòng có tùy chọn hoặc chứng chỉ bị từ chối). Không ghim (chỉ khi chạy node tay): giữ hành vi cũ, chấp nhận mọi khóa hợp lệ và node chỉ cảnh báo; script cài nhanh luôn có ghim.
- **Binary:** tải và kiểm checksum trong thư mục tạm `0700` của script, rồi `install -m 0755 -o 0 -g 0` sang tên tạm cùng thư mục đích và `mv` (atomic); checksum không bao giờ tính trên file nằm ở thư mục người khác ghi được.
- **Checksum:** `SHA256SUMS` do chính CA phục vụ, cùng nguồn với binary, nên chỉ chống file hỏng/tải dở, **không chống CA bị chiếm**
  (kẻ chiếm CA đổi cả binary lẫn checksum). Muốn chắc hơn, lấy sha256 qua kênh khác (ví dụ từ CI hoặc `make node-dist` của bạn; prod: `sha256sum` trong image CA đã build) và đặt
  `SSHTRUST_NODE_SHA256`. Vân tay User CA do CA tự tính, cùng giới hạn đó; nếu cần, so với vân tay bạn lưu trước (`ssh-keygen -l -f user_ca.pub`).
- **Hardening mặc định tắt** để không khóa admin ra ngoài: mặc định script chỉ **thêm** `TrustedUserCAKeys`, `AuthorizedPrincipalsFile`, `RevokedKeys`,
  `PubkeyAuthentication yes`, `LogLevel VERBOSE`; mật khẩu và `authorized_keys` vẫn dùng được. Bật `SSHTRUST_HARDEN=1` chỉ khi đã đăng nhập thử
  bằng chứng chỉ thành công (giữ phiên hiện tại mở).
- **Tên file `00-sshtrust.conf`:** sshd lấy giá trị ĐẦU TIÊN cho chỉ thị đơn trị, và các file trong `sshd_config.d` được đọc theo thứ tự tên;
  file như `50-cloud-init.conf` (`PasswordAuthentication yes`) sẽ thắng một file tên `sshtrust.conf`. Tiền tố `00-` đảm bảo drop-in này thắng.
  `sshd_config` cũ không có `Include /etc/ssh/sshd_config.d/*.conf`: script sao lưu sang `/etc/ssh/sshd_config.sshtrust-bak` và chèn dòng Include ở ĐẦU file
  (phải đứng trước mọi `Match`). Sau khi ghi, script kiểm tra `sshd -T`; nếu thiết lập cùng tên ở trước Include đang thắng, nó cảnh báo.
- Mọi giá trị đưa vào unit systemd chỉ được chứa `A-Za-z0-9:/._+=@-` (chống chèn dòng/biến); ký tự lạ bị từ chối. Cấu hình không bí mật nằm ở
  `/etc/systemd/system/sshtrust-node.service.d/10-config.conf`.

Sau khi cài: tạo sẵn account Unix tương ứng (node chỉ ghi principals) và thêm server trong CA với `node_client` = `SSHTRUST_CLIENT_ID`.
Kiểm tra: `journalctl -u sshtrust-node -f`, tìm `principals updated`.

Dev/CI: `make node-dist` build `bin/dist/sshtrust-node-linux-{amd64,arm64}` và `bin/dist/SHA256SUMS` (compose dev mount thư mục này vào CA tại
`/dist`, khớp `node_dist_dir` trong `configs/ca.dev.yaml`; `make up` đã phụ thuộc `node-dist`). Prod KHÔNG dùng `bin/dist`: image CA
(`make prod-build`) tự build node và `SHA256SUMS` từ cùng commit và đặt tại `/opt/sshtrust/dist` (`node_dist_dir` của `configs/ca.prod.example.yaml`),
xem `deploy/README-prod.md` mục 8. `make lint` kiểm cú pháp `install-node.sh` và việc unit nhúng trong script khớp `deploy/sshtrust-node.service`. `deploy/installtest/run.sh [kịch_bản...]` chạy các kịch bản của installer trong Docker (sshd thật, systemd giả; cần Docker và, cho kịch bản tự cài phụ thuộc, mạng tới kho gói; không nằm trong `make lint test`): xung đột `RevokedKeys`/`Match`, rollback, secret ở `/tmp`, ghim vân tay, thứ tự gỡ, giới hạn 429, khôi phục binary, chế độ phiên (secret nhúng, không lộ qua argv/môi trường/log), đầu ra gọn và khối `✘ LỖI`, tự cài phụ thuộc, sshd không có `Include` (inline), tài khoản Unix thiếu, và host certificate (`hostcert_*`: cấp thành công và sshd thật trình chứng chỉ cho client chỉ tin host CA; CA từ chối 403 / lỗi vẫn cài xong không có `HostCertificate`; tạo khóa host; khóa P-384 bị từ chối; `HostKey` tường minh; `sshd -t` lỗi khi có `HostCertificate` (cài tiếp không có, gỡ biến khỏi dịch vụ); `HostCertificate` của người khác; cài lại; gỡ giữ khóa host; dry-run; inline; ghim host CA sai). `fake_ca.py` giả lập `POST /v1/hosts/sign` (ký bằng `ssh-keygen -s`, `/srv/hostsign_deny` = 403). Chọn distro bằng `DISTRO=debian|ubuntu|rocky9|rocky8|all` (mặc định `debian`; `IMAGE=...` đổi image gốc). **Giới hạn:** trong container không có systemd thật (`systemctl`, `systemd-run`, `journalctl` là bản giả) và không có SELinux thật (`getenforce`, `restorecon`, `ausearch` là bản giả ghi lại lời gọi); hai phần đó chỉ kiểm chứng trên server thật.

### Cài thủ công

```bash
install -m 0755 sshtrust-node /usr/local/bin/sshtrust-node
install -m 0644 deploy/sshtrust-node.service /etc/systemd/system/
install -m 0644 deploy/sshd/sshtrust.conf /etc/ssh/sshd_config.d/00-sshtrust.conf   # tiền tố 00-: xem ghi chú ở trên; sshd đọc từ /etc/ssh/sshtrust
# Host certificate (tùy chọn): xem mục "Host certificate" (xin chứng chỉ bằng `sshtrust-node -once -host-cert`, rồi bỏ comment HostCertificate trong drop-in)
systemctl daemon-reload && systemctl enable --now sshtrust-node
```

## Host certificate (app iOS cần)

App iOS chỉ kết nối tới máy trình chứng chỉ host `ecdsa-sha2-nistp256-cert-v01@openssh.com` do host CA ký; server cài mà không có `HostCertificate` thì app báo "máy chủ không có chứng chỉ host P-256". Node tự cấp và gia hạn chứng chỉ đó (nhiệm vụ 5), installer bật sẵn toàn bộ luồng (`SSHTRUST_HOST_CERT=1` mặc định).

**Luồng.** Node đọc khóa host riêng `-host-key` (mặc định `/etc/ssh/ssh_host_ecdsa_key`; **chỉ ECDSA P-256**, khóa khác bị từ chối với thông báo rõ; nội dung khóa không bao giờ vào log) và gọi `POST /v1/hosts/sign` bằng token service account: thân JSON có `host_public_key`, `hostnames`, `timestamp` và `proof` là chữ ký SSH của chính khóa host trên `HostSignMessage` (chứng minh node giữ khóa; **không** chứng minh node sở hữu hostname, nên hostname do phía CA khống chế: hostname của server trong registry + mẫu hostname được phép (`policy.host_allow` trong YAML hợp mẫu admin thêm ở portal), hoặc `policy.hosts`). Chứng chỉ CA trả về được **xác minh trước khi ghi** (fail-closed): là host certificate, đúng khóa host, `ValidPrincipals` đúng bằng tên đã xin (không thừa), không có critical option, hạn hữu hạn và còn hiệu lực, chữ ký CA hợp lệ, và (nếu ghim) khóa CA khớp một vân tay trong `-host-ca-fingerprint`. Sai một điều là từ chối, **không ghi gì**, giữ chứng chỉ cũ. Ghi atomic vào `<dir>/ssh_host_ecdsa_key-cert.pub` (`0644`; node chỉ ghi được trong `/etc/ssh/sshtrust`). Khi file đổi thật: node kiểm trạng thái unit bằng `systemctl is-active <unit>` (R6-04). Nếu unit **inactive/failed/unknown** thì KHÔNG chạy `sshd -t`, KHÔNG reload, không báo lỗi và không backoff: chứng chỉ đã nằm trên đĩa nên sshd khởi động sau sẽ đọc (kể cả khi dùng socket activation `ssh.socket`, vì `sshd -i` đọc chứng chỉ theo từng kết nối). Nếu unit **active** thì `sshd -t` (`-host-cert-check-cmd`) rồi `systemctl reload ssh|sshd` (`-host-cert-reload-cmd`, argv không qua shell), đúng một lần. Lỗi `systemctl` không rõ nguyên nhân thì giữ trạng thái "chờ reload" và thử lại ở chu kỳ sau. Hai cờ `-host-cert-reload-cmd`/`-host-cert-check-cmd` tùy chỉnh giữ nguyên hành vi: không gọi `is-active`; `none` = không reload. Lỗi reload chỉ log ERROR và thử lại ở các chu kỳ sau, **không bao giờ xóa chứng chỉ** (chứng chỉ cũ còn hợp lệ tới hạn). Trạng thái "cần reload" nằm trong bộ nhớ, nên **mỗi lần node khởi động**, ở lần kiểm tra đầu tiên, nếu chứng chỉ trong file hợp lệ và sshd đang active thì node reload sshd một lần (sau `sshd -t`; idempotent): bảo đảm sshd không trình chứng chỉ cũ chỉ vì tiến trình trước chết giữa lúc ghi và reload. **Cảnh báo vận hành:** vì vậy khi sshd đang active, mỗi lần node khởi động (kể cả khi node crash-loop với `RestartSec`) sshd bị HUP thêm một lần; node sẽ ghi một dòng cảnh báo về việc này. Nếu thấy node restart lặp, sửa lỗi khởi động trước, đừng để reload sshd lặp theo. Chứng chỉ bị từ chối nếu có extension (host cert không có), nếu ký bằng chính khóa host, hoặc có critical option. Không có endpoint CA nào trả host CA pub cho node, nên vân tay host CA phải do admin cấp (`ssh-keygen -l -f host_ca.pub` từ khóa host CA của CA) qua `SSHTRUST_HOST_CA_FINGERPRINT`; không đặt thì node chỉ cảnh báo "host CA not pinned".

**Khi nào xin chứng chỉ mới.** Kiểm tra mỗi chu kỳ đồng bộ (mặc định 1 phút) và xin mới khi: chưa có file; chứng chỉ hết hạn, hỏng, ký bởi CA không còn được ghim, hoặc không khớp khóa host hay danh sách tên đã cấu hình; chứng chỉ bị thu hồi trong KRL của Host CA (mục "Thu hồi host certificate"); hoặc phần đời còn lại `< 1/3` tổng đời (`ValidBefore - ValidAfter`; với `host_ttl: 720h` nghĩa là còn dưới ~10 ngày). Lỗi CA không chặn User CA/KRL/principals; sau lỗi node chờ backoff 1, 2, 4, 8 rồi 15 phút giữa các lần xin (CA giới hạn `hosts.sign` 10 lần/phút/sub). Với `-once` chỉ cấp một lần.

**Điều kiện phía CA (CA >= 0.7.0): mẫu hostname được phép + hostname của server.** Admin CA cấu hình **một lần** danh sách mẫu hostname được phép dùng chung (không cần mục riêng cho từng server). Danh sách hiệu lực = mẫu trong `policy.host_allow` của YAML (sàn cố định, admin portal không gỡ được) **hợp** mẫu admin thêm ở portal (mục "hostname được phép", `GET/POST/DELETE /v1/admin/host-allow`, CA >= 0.8.0). YAML:

```yaml
policy:
  host_ttl: 720h
  host_allow: ["*.prod.evg.internal"]   # tên chính xác hoặc glob theo nhãn; rỗng và portal chưa thêm mẫu = tắt cách này
```

Node của một server (server có `node_client` = client của node, tạo trong admin portal) được cấp host certificate cho **đúng một tên: hostname của server đó trong registry**, nếu hostname khớp danh sách hiệu lực. Chứng chỉ chỉ mang đúng tên đó (không thêm tên ngắn hay alias). CA đọc registry ở mỗi yêu cầu: **thêm/sửa/xóa server, đổi hostname hay `node_client` có hiệu lực ngay, không cần khởi động lại CA**; **thêm/gỡ mẫu hostname được phép ở admin portal cũng có hiệu lực ngay** (CA đọc từ DB mỗi yêu cầu, mọi bản CA; cần đăng nhập lại/token nâng quyền, có audit `host_allow.add`/`host_allow.remove`). **Chỉ nội dung YAML** (`policy.host_allow`) mới cần khởi động lại CA. Gỡ mẫu chỉ ngăn cấp mới: chứng chỉ đã cấp còn hợp lệ tới hết `host_ttl`. Mẫu admin thêm mở rộng phạm vi hostname mà node được cấp chứng chỉ, nên rà audit `host_allow.add`. Server do CA tự tạo client (`provision_node_client`) được ghim `sub` của service account, nên node bị chiếm chỉ xin được cert cho hostname của server của chính nó. Chi tiết và mô hình đe dọa: `configs/ca.prod.example.yaml`.

**Thu hồi host certificate.** Từ API 0.13.0, CA đánh dấu thu hồi cert host còn hạn khi **xóa server, đổi hostname, đổi hoặc bỏ `node_client`, hoặc xoay secret của client node**. Các cert bị thu hồi nằm trong KRL của Host CA, lấy công khai tại `GET /v1/krl/host` (cache 5 giây; dùng chung ngân sách `rate_limits.krl_per_minute` với `/v1/krl`). **Node dùng KRL này để tự gia hạn:** ở mỗi chu kỳ kiểm tra, node tải `GET /v1/krl/host` từ đúng `-ca` (tối đa 4 MiB; chuyển hướng sang host khác bị từ chối), chạy `ssh-keygen -Q` (đúng phép kiểm mà ssh làm với `RevokedHostKeys`) và, nếu serial của chứng chỉ đang dùng nằm trong KRL, xin chứng chỉ mới như khi hết hạn rồi reload sshd. Chứng chỉ bị thu hồi vì vậy không còn được sshd trình sau chu kỳ kế tiếp (tối đa khoảng một phút sau khi CA thu hồi, cộng thời gian CA cấp cert mới). Lỗi tải, KRL hỏng hoặc thiếu `ssh-keygen` (gói `openssh-client`/`openssh-clients`) làm node log **WARN** và **giữ chứng chỉ hiện có** (kiểm thu hồi fail-open; gia hạn theo hạn vẫn chạy). Nếu chứng chỉ vừa xin cũng bị thu hồi, các lần xin sau chờ backoff (1, 2, 4... phút, tối đa 15 phút) thay vì xin mỗi phút. Client khác node: CLI `sshtrust` tải KRL host và đặt `RevokedHostKeys`; app iOS chưa làm (xem `docs/vi/dev/keys.md` mục 9). Với client chưa kiểm KRL, cert đã cấp vẫn được chấp nhận tới hết `host_ttl`, nên giữ TTL ngắn (mặc định 7 ngày trong mẫu prod). Cắt tuyệt đối sớm hơn chỉ còn cách đổi khóa Host CA, khi đó mọi client phải tin khóa mới.

**Tên host node xin.** Nếu không đặt `SSHTRUST_HOST_NAMES`, node lấy hostname của server từ `GET /v1/node/principals` (`servers[].hostname`; `SSHTRUST_SERVER` chọn server nếu CA liệt kê nhiều) ở **mỗi** lần kiểm tra (nên đổi tên server trong portal làm node tự xin lại chứng chỉ cho tên mới, không cần khởi động lại node). CA cũ không trả `hostname`, hoặc không có server nào gắn client này: node dùng `os.Hostname()` như trước và log **WARN** rõ lý do (chỉ một lần mỗi lần đổi nguồn). CA hoặc mạng lỗi lúc lấy tên là lỗi, không rơi âm thầm sang `os.Hostname()`: node giữ chứng chỉ cũ và thử lại với backoff. Tên được chuẩn hóa (chữ thường, bỏ dấu chấm cuối, IP dạng chuẩn); wildcard bị từ chối. Hostname của server trong portal phải là **tên máy khách dùng để kết nối** (host certificate chỉ có hiệu lực với tên nằm trong principals).

**403 từ CA.** Node log lý do CA nêu (`CA answered 403 Forbidden: "..."`). Kiểm theo thứ tự: (1) trong admin portal server của máy này có `node_client` = `SSHTRUST_CLIENT_ID` và hostname **bằng** tên node xin (trùng tên dùng để ssh tới); (2) hostname đó khớp một mẫu hostname được phép của CA (admin portal cũng từ chối sai ngay khi lưu); nếu chưa có mẫu, thêm ở admin portal (mục hostname được phép; có hiệu lực ngay, không cần khởi động lại CA) hoặc vào `policy.host_allow` của YAML (cần khởi động lại CA); (3) danh sách hiệu lực không rỗng (YAML rỗng và portal chưa thêm mẫu nào thì node gắn server chưa xin được); (4) hai server có node khác nhau không được trùng hostname; (5) với client CA tự tạo, token phải có đúng `sub` đã ghim. Cách khác: đặt `SSHTRUST_HOST_NAMES` đúng bằng hostname của server trong CA.

**CA cũ / mục `policy.hosts` tĩnh.** Vẫn dùng được song song (mỗi nguồn tự kiểm đủ điều kiện): mục cho client của node với hostname khớp (production: mỗi node một client, hostname chính xác, ghim `subject`), sửa xong phải khởi động lại CA:

```yaml
policy:
  hosts:
    - client: sshtrust-node-db1-prod            # = SSHTRUST_CLIENT_ID của node
      subject: "<sub-service-account-sshtrust-node-db1-prod>"
      hostnames: ["db1.prod.evg.internal"]      # = SSHTRUST_HOST_NAMES (hoặc hostname máy nếu CA cũ không trả hostname)
```

**Installer.** Bước "Cấp host certificate" (trước khi sshd được cấu hình): (1) bảo đảm khóa host P-256 như mô tả ở "Cài đặt"; (2) chạy node `-once` xin chứng chỉ; (3) chỉ khi xin được mới thêm vào drop-in/khối inline của sshd `HostCertificate /etc/ssh/sshtrust/ssh_host_ecdsa_key-cert.pub`, kiểm bằng `sshd -t` và `sshd -T`; (4) đặt `SSHTRUST_HOST_CERT=1` (kèm `SSHTRUST_HOST_NAMES`, `SSHTRUST_HOST_CA_FINGERPRINT` nếu có) vào cấu hình dịch vụ để node tự gia hạn. Lưu ý:

- **`HostKey` chỉ được thêm khi cần.** Một dòng `HostKey` làm sshd ngừng nạp các khóa host mặc định (RSA, Ed25519) và máy khách sẽ thấy khóa host đổi. Vì vậy installer chỉ thêm `HostKey /etc/ssh/ssh_host_ecdsa_key` khi `sshd_config` đã liệt kê `HostKey` tường minh mà không có khóa ECDSA; mặc định không thêm gì (sshd tự nạp khóa ECDSA mặc định). Sau khi ghi, `sshd -T` phải cho thấy `hostcertificate` và mọi khóa host trước đó vẫn còn, nếu không thì khôi phục và cài tiếp không có host certificate.
- **`sshd -t` lỗi khi có `HostCertificate`** (file chứng chỉ hỏng, quirk của sshd): installer khôi phục cấu hình, cảnh báo và cài tiếp không có `HostCertificate`/`HostKey`; đồng thời gỡ `SSHTRUST_HOST_CERT` khỏi `10-config.conf` của dịch vụ và restart node (node không xin chứng chỉ vô ích). Nếu `sshd -t` vẫn lỗi khi đã bỏ phần này thì dừng như thường lệ (lỗi nằm ở cấu hình sshd có sẵn).
- **CA từ chối (403) hoặc lỗi:** installer **vẫn cài xong**, không bật `HostCertificate`, in cảnh báo (kèm lý do CA nêu và tên node đã xin) cùng hướng dẫn: hostname của server trong portal phải bằng tên đó và khớp một mẫu hostname được phép (thêm mẫu ở admin portal, mục hostname được phép, hoặc vào `policy.host_allow` của YAML; không cần khởi động lại CA khi sửa server hay thêm mẫu qua portal, chỉ đổi YAML mới cần), hoặc chạy lại với `SSHTRUST_HOST_NAMES=<hostname của server trong CA>`; với CA cũ in thêm mẫu `policy.hosts`. Sau đó **chạy lại installer** (an toàn), ghi vào "Việc cần làm tiếp".
- **sshd đã có `HostCertificate` khác** (của bạn): installer bỏ qua tính năng này và cảnh báo (hai chứng chỉ cho một khóa host làm sshd không đoán được).
- **Khóa host có sẵn không phải P-256** (`ssh_host_ecdsa_key` là P-384/P-521): installer **dừng ngay từ đầu, chưa đổi gì**. Chạy lại với `SSHTRUST_HOST_CERT=0`, hoặc tự thay khóa bằng P-256 sau khi sao lưu khóa cũ (máy khách đã lưu khóa cũ sẽ báo đổi khóa host). Installer không bao giờ ghi đè hay xóa khóa host.
- sshd **bỏ qua** `HostCertificate` trỏ tới file chưa có (đã kiểm chứng với OpenSSH 9.x: `sshd -t` thoát 0 và chỉ in `Could not load host certificate`; sshd vẫn chạy, nhưng không trình chứng chỉ); installer vẫn chỉ bật sau khi đã có file.

**Chưa kiểm chứng:** (1) trên systemd thật, `sshd -t` và `systemctl reload` chạy từ trong sandbox của dịch vụ (`ProtectSystem=strict`, `NoNewPrivileges`); installtest dùng systemctl giả, và với `RELOAD_CMD=none` nên node không reload trong kịch bản; (2) SELinux Enforcing (nhãn của khóa host do installer tạo và của file chứng chỉ); (3) kết nối từ app iOS thật tới server đã cài. Khi node khởi động lúc cài (dịch vụ đã bật, sshd đang active nhưng chưa có `HostCertificate`), reload khởi động nói trên chạy một lần "vô ích" rồi installer tự reload sau khi ghi cấu hình sshd. Nếu sshd chưa active, node không reload gì (xem mục Luồng).

**Cài thủ công.** Chạy `sshtrust-node -once -host-cert -host-names <tên>` (cùng biến client như mục 3) để có file, rồi bỏ comment `HostCertificate` trong drop-in và `systemctl reload ssh|sshd`; đặt `SSHTRUST_HOST_CERT=1` trong unit để node tự gia hạn.

**Kiểm tra.**

```bash
sudo ssh-keygen -L -f /etc/ssh/sshtrust/ssh_host_ecdsa_key-cert.pub       # principals, hạn, CA ký
sudo sshd -T | grep -i -E 'hostkey|hostcertificate'                         # sshd đã nạp chưa
# sshd có đang trình chứng chỉ không (ssh-keyscan KHÔNG hỗ trợ kiểu cert: "Unknown key type"):
# (StrictHostKeyChecking=yes + known_hosts rỗng: ssh in dòng chứng chỉ rồi dừng ở bước xác minh khóa host, không thử đăng nhập)
ssh -v -o HostKeyAlgorithms=ecdsa-sha2-nistp256-cert-v01@openssh.com -o BatchMode=yes \
    -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/dev/null <user>@<host> true 2>&1 | grep 'Server host certificate'
journalctl -u sshtrust-node | grep -i 'host cert'
```

Máy khách tin host CA bằng một dòng `known_hosts`: `@cert-authority <tên> <host_ca.pub>`. Không có dòng `Server host certificate`, và `no matching host key type found` ở lệnh `ssh -v` trên, nghĩa là sshd chưa trình chứng chỉ (chưa reload, hoặc `HostCertificate` chưa được bật).

**Xử lý lỗi.**

| Log / triệu chứng | Nguyên nhân | Cách xử lý |
| --- | --- | --- |
| `requesting host certificate: CA answered 403 Forbidden: "..." (the CA certifies only the hostname of this node's server ...)` | Hostname của server trong CA khác tên node xin, nằm ngoài mẫu hostname được phép, chưa có mẫu nào (YAML rỗng và portal chưa thêm), trùng hostname server khác, hoặc `sub` ghim sai; CA cũ: thiếu mục `policy.hosts` | Xem "403 từ CA" ở mục Host certificate: sửa hostname server trong portal hoặc thêm mẫu ở portal (mục hostname được phép) (đều có hiệu lực ngay), hoặc đặt `SSHTRUST_HOST_NAMES` đúng hostname đó; chỉ đổi YAML `policy.host_allow` mới cần khởi động lại CA |
| `requesting host certificate: CA answered 429` | Vượt hạn mức `hosts.sign` | Node tự backoff; đừng chạy `-once` liên tục |
| `host key ... is ..., not ECDSA P-256` | Khóa host không phải P-256 | Xem trên; đặt `-host-key` trỏ tới khóa P-256 |
| `rejecting the CA's host certificate (nothing written): ...` | Chứng chỉ trả về sai (principals khác tên đã xin, sai khóa, loại user, hết hạn, chữ ký sai) hoặc ký bởi khóa không có trong `SSHTRUST_HOST_CA_FINGERPRINT` | Kiểm tra cấu hình host CA ở CA; khi xoay host CA thì ghim cả vân tay cũ và mới |
| `host CA KRL not checked: ...` (WARN) | Không tải được `GET /v1/krl/host` (CA sập, 404 khi CA không có Host CA, proxy trả trang HTML, KRL quá 4 MiB), hoặc thiếu `ssh-keygen` | Chứng chỉ hiện có được giữ và vẫn gia hạn theo hạn. Thiếu `ssh-keygen`: cài `openssh-client` (Debian/Ubuntu) hoặc `openssh-clients` (RHEL). CA lỗi: kiểm `GET /v1/krl/host` từ server (phải trả 200 với KRL) |
| `not reloading sshd, "sshd -t" failed` / `reloading sshd ... failed` | Cấu hình sshd đang lỗi, hoặc `systemctl reload` lỗi | Sửa cấu hình sshd; node thử lại reload ở chu kỳ sau, file chứng chỉ vẫn được giữ |
| `reading host key: permission denied` | Node không đọc được khóa host | Node PHẢI chạy root (unit không có `User=`): khóa host là `0600 root:root`. Không chuyển sang user khác và không đổi chủ `/etc/ssh/sshtrust` (xem comment trong `sshtrust-node.service`) |

## Xoay User CA khi ghim vân tay (runbook)

`GET /v1/ca/user.pub` chỉ phát MỘT khóa, và script cài nhanh nhúng MỘT vân tay (CA điền sẵn lúc phục vụ `install.sh`). Hệ quả:

- Node đã ghim khóa cũ mà CA đổi sang khóa mới: node **từ chối** file mới và giữ khóa cũ (log lỗi mỗi phút). Tức là fail-closed với cert mới (ký bằng khóa mới) nhưng sshd vẫn tin khóa cũ cho tới khi bạn xử lý.
- Xoay chủ động (khóa không bị lộ): trước khi CA đổi khóa, trên MỌI node đặt `SSHTRUST_USER_CA_FINGERPRINT=<vân tay cũ>,<vân tay mới>` (drop-in `/etc/systemd/system/sshtrust-node.service.d/10-config.conf`, rồi `systemctl daemon-reload && systemctl restart sshtrust-node`), sau đó đổi khóa ở CA, rồi khi mọi cert cũ hết hạn thì bỏ vân tay cũ. Vì CA chỉ phát một khóa, `user_ca.pub` trên node chỉ gồm khóa đang được phát; cert ký bằng khóa cũ ngừng được tin ngay khi node đồng bộ khóa mới (tối đa ~1 phút).
- Xoay KHẨN CẤP do lộ khóa: chạy lại installer (lệnh trong portal; `install.sh` mới mang vân tay mới) trên MỌI node, hoặc đặt tay danh sách `cũ,mới` như trên rồi restart node. Không xoay xong trên một node thì node đó vẫn tin khóa đã lộ.
- Ghim khắt khe: mọi dòng trong `user.pub` tải về phải là khóa công khai hợp lệ (comment `#` và dòng trống được phép, tối đa 20 khóa, không options/chứng chỉ) và khớp một vân tay trong ghim; node và script dùng cùng quy tắc.

## Biến môi trường (hoặc cờ tương ứng)

| Biến | Cờ | Ý nghĩa |
| --- | --- | --- |
| `SSHTRUST_CA_URL` | `-ca` | URL gốc của CA, bắt buộc `https://` |
| `SSHTRUST_USER_CA_FINGERPRINT` | `-user-ca-fingerprint` | Ghim User CA (`ssh-keygen -l -f user_ca.pub`). Nhiều vân tay ngăn bằng dấu phẩy/khoảng trắng; mọi khóa trong file tải về phải khớp, nếu không từ chối cả file |
| `SSHTRUST_TOKEN_URL` | `-token-url` | Token endpoint Keycloak (`.../realms/<realm>/protocol/openid-connect/token`) |
| `SSHTRUST_CLIENT_ID` | `-client-id` | Client ID của node, ví dụ `sshtrust-node-db1-prod` |
| `SSHTRUST_CLIENT_SECRET_FILE` | `-client-secret-file` | File chứa secret (đọc lại mỗi lần xin token nên xoay secret không cần restart) |
| `SSHTRUST_CLIENT_SECRET` | (không có cờ) | Secret trực tiếp; chỉ cho dev/container, ưu tiên `_FILE`. Không có cờ dòng lệnh vì lộ qua `ps` (đặt biến qua `sudo VAR=...` cũng lộ trong dòng lệnh của sudo/env) |
| `SSHTRUST_SERVER` | `-server` | Tên server trong CA mà host này là. Bắt buộc nếu CA liệt kê hơn một server cho client (bình thường CA ràng buộc `node_client` 1-1 nên chỉ có một) |
| `SSHTRUST_SHIP_LOGINS` | `-ship-logins` | `1` = gửi log đăng nhập về CA (mặc định tắt) |
| `SSHTRUST_JOURNAL_UNIT` | `-journal-unit` | Unit sshd trong journald (mặc định `ssh`; RHEL: `sshd`) |
| `SSHTRUST_AUTH_LOG` | `-auth-log` | Đọc file syslog thay vì journald, ví dụ `/var/log/auth.log` |
| `SSHTRUST_INSECURE_DEV` | `-insecure-dev` | CHỈ DEV: cho phép `http://` |
| `SSHTRUST_HOST_CERT` | `-host-cert` | `1` = cấp và gia hạn host certificate (mặc định tắt; installer đặt `1`). Bắt buộc có cấu hình client |
| `SSHTRUST_HOST_KEY` | `-host-key` | Khóa host riêng ECDSA P-256 (mặc định `/etc/ssh/ssh_host_ecdsa_key`) |
| `SSHTRUST_HOST_NAMES` | `-host-names` | Tên host cần chứng nhận, ngăn bằng dấu phẩy; mặc định hostname của server trong CA (`GET /v1/node/principals`), CA cũ không trả thì `os.Hostname()` kèm WARN. Phải đúng bằng hostname của server trong CA (hoặc khớp `policy.hosts` với CA cũ) |
| `SSHTRUST_HOST_CERT_FILE` | `-host-cert-file` | Nơi ghi chứng chỉ (mặc định `<dir>/ssh_host_ecdsa_key-cert.pub`; sshd trỏ vào đây bằng `HostCertificate`) |
| `SSHTRUST_HOST_CA_FINGERPRINT` | `-host-ca-fingerprint` | Ghim host CA: chữ ký chứng chỉ phải do khóa có vân tay `SHA256:...` này (nhiều vân tay ngăn bằng dấu phẩy/khoảng trắng); không đặt = cảnh báo |
| `SSHTRUST_HOST_CERT_RELOAD_CMD` | `-host-cert-reload-cmd` | Lệnh reload sshd sau khi file đổi (argv, không qua shell); mặc định `systemctl reload <SSHTRUST_JOURNAL_UNIT>`; `none` = không reload |
| `SSHTRUST_HOST_CERT_CHECK_CMD` | `-host-cert-check-cmd` | Lệnh phải thành công trước khi reload; mặc định `sshd -t`; `none` = bỏ qua |

Đồng bộ principals bật khi đủ ba thứ `-token-url`, `-client-id` và secret; thiếu một thứ thì node thoát với lỗi cấu hình
(không chạy nửa vời). `-ship-logins` và `-host-cert` bắt buộc phải có cấu hình đó.

## Service account Keycloak

Mỗi node một client riêng: confidential, chỉ bật **Service accounts** (tắt Standard flow và Direct access grants), có mapper
audience `sshtrust-ca`. Trong CA: server có `node_client` = client ID này (API `/v1/admin/servers`), và, để có host certificate,
hostname của server khớp mẫu hostname được phép của CA (`policy.host_allow` trong YAML hoặc mẫu thêm ở admin portal; không cần mục `policy.hosts` riêng cho từng node; CA tự tạo client thì đã ghim `sub`; xem mục "Host certificate"). Node nhận principal từ `GET /v1/node/principals`, gửi sự kiện tới `POST /v1/node/events` và xin host certificate ở `POST /v1/hosts/sign`.

## Keycloak Admin API bằng token của admin (tùy chọn)

Mặc định **TẮT**: admin tự tạo client Keycloak cho mỗi node rồi điền `node_client` khi tạo server, và tự gõ `username` khi thêm quyền. Khi bật `keycloak.admin_api: true`, CA gọi Keycloak Admin API bằng **chính access token của admin đang đăng nhập admin portal** (token đi kèm request tới CA). `keycloak.admin_portal_client` (portal thường, ví dụ `sshtrust-admin`, chỉ mang `view-users`) **bắt buộc ở mọi cấu hình**, kể cả khi `admin_api` tắt. Bật `admin_api` thì **bắt buộc** khai thêm `keycloak.admin_elevated_client` (client nâng quyền, ví dụ `sshtrust-admin-elevated`, mang thêm `manage-clients` trong token ngắn hạn). Hai client phải khác nhau. **Không còn service account `provisioner`/`directory`, không còn `client_secret_file` nào trên CA.** CA từ chối khởi động nếu cấu hình còn `keycloak.provisioner` hoặc `keycloak.directory` (bản cũ).

CA chỉ gọi các endpoint sau (`/admin/realms/<realm>`), mỗi lần là thay mặt đúng một admin:

| Việc | Endpoint | Role `realm-management` cần |
| --- | --- | --- |
| Tạo/xóa client node khi tạo/xóa server | `POST /clients`, `GET /clients?clientId=...`, `DELETE /clients/{id}` | `manage-clients` (token nâng quyền) |
| Đọc secret hiện tại của node khi admin tạo phiên cài `/i/` (không xoay) | `GET /clients/{id}/client-secret` | `manage-clients` (token nâng quyền) |
| Xoay secret node (thao tác riêng `rotate-secret`, đòi đăng nhập lại) | `POST /clients/{id}/client-secret` | `manage-clients` (token nâng quyền) |
| Tìm người dùng khi thêm quyền; kiểm tra username khi tạo grant | `GET /users?search=...`, `GET /users?username=...&exact=true` | `view-users` (token thường đủ) |

Secret của client node hiện **một lần** trong portal (response của `POST /v1/admin/servers`, và của `rotate-secret`); CA không lưu secret rõ: với phiên cài `/i/` chỉ giữ ciphertext AES-GCM mà khóa nằm ở install token (không lưu ở CA), và chỉ tới khi phiên hết hạn hay đã dùng. Keycloak lỗi thì thao tác trả lỗi (fail-closed), không ảnh hưởng node, chứng chỉ hay grant đã có.

### Thao tác nguy hiểm: client nâng quyền

Vấn đề cần tránh: nếu token portal thường mang `manage-clients`, kẻ nào có token đó (XSS trên portal, token bị lấy từ trình duyệt) gọi thẳng Keycloak Admin API và **bỏ qua kiểm tra `auth_time` của CA** (CA không đứng giữa lời gọi đó). Vì vậy quyền `manage-clients` **không nằm trong token portal thường**:

- **Hai client OIDC public (PKCE S256) cho portal.** `admin_portal_client` (ví dụ `sshtrust-admin`): scope mapping chỉ `view-users`. `admin_elevated_client` (ví dụ `sshtrust-admin-elevated`): scope mapping `manage-clients` + `view-users`, `fullScopeAllowed=false`, `access.token.lifespan` ngắn (dev 300 giây), **không** `offline_access`, có mapper `groups` và audience `sshtrust-ca` như client thường, **không refresh token**, redirect URI chỉ `/auth/popup-callback` và **flow đăng nhập riêng không có bước Cookie** (bắt buộc, xem "Cấu hình bắt buộc cho client nâng quyền"). Portal chỉ dùng client nâng quyền khi cần thao tác nguy hiểm, và **đăng nhập lại** (`prompt=login`, Keycloak áp MFA nếu realm bắt buộc) thay vì tái dùng phiên.
- **CA chỉ nhận `/v1/admin/*` từ token có `azp` là `admin_portal_client` hoặc `admin_elevated_client`**, ở mọi cấu hình (kể cả `admin_api` tắt, khi đó chỉ còn `admin_portal_client`): token của `sshtrust-client` CLI hay client khác luôn bị **403**. Không còn nhóm lệnh `sshtrust admin ...` trong CLI; admin làm việc qua admin portal. Thao tác nguy hiểm (danh sách do CA định nghĩa, xem `api/openapi.yaml`; hiện 8 thao tác: tạo server có provision client node, đổi `node_client`, xóa server, tạo phiên cài, tạo grant, `rotate-secret`, duyệt thiết bị, đổi env của server) còn đòi `azp == admin_elevated_client` **và** `auth_time` trong vòng `admin_reauth_max_age` (cùng cấp `admin_group`, ví dụ `5m`; dev: `ADMIN_REAUTH_MAX_AGE`). Sai client hoặc quá hạn: 401 `reauth_required` (kèm `elevated: true` khi cần client nâng quyền), chưa ghi gì. Token không có `auth_time`: 403 `auth_time_missing`.
- **Quyền của user và quyền của token tách nhau.** Nhóm admin vẫn giữ role `manage-clients` + `view-users` (quyền của USER); token chỉ mang role khi scope mapping của client cho phép. Keycloak Admin API kiểm role trong **token**, nên token portal thường (không có `manage-clients`) bị Keycloak từ chối 403 khi tạo/xoay/xóa client, kể cả khi gọi thẳng. Đã kiểm chứng trên Keycloak 26.0 (xem "Mức kiểm chứng").
- **`sshtrust-client` (CLI) và mọi client có audience `sshtrust-ca`** phải đặt `fullScopeAllowed=false` (không gắn client scope `roles` có sẵn, không có mapper client roles/`resource_access`, không bật full scope) để token của chúng không mang role `realm-management`.

### Thiết lập trong Keycloak (dev và prod đều cần đủ 5 điều kiện)

1. **Cấp role cho nhóm admin SSHTrust, không cấp rộng hơn.** Groups > `sshtrust` > `admins` > Role mapping > Assign role > lọc theo clients > `realm-management` > chọn **`manage-clients`** và **`view-users`**, không gì khác (không `realm-admin`, `manage-users`, `manage-realm`; không gán vào role mặc định của realm hay cho từng người ngoài nhóm). Trong Keycloak hai role này đã gồm quyền xem/liệt kê cần thiết (`view-users` kéo theo `query-users`, `query-groups`). Phạm vi thực tế = thành viên nhóm `admin_group`. Đây là quyền của người dùng; token chỉ mang role khi bước 2 cho phép.
2. **Giới hạn role trong token từng client (scope mapping, tắt "Full scope allowed").** Với **cả hai** client admin: Clients > client > Client scopes > `<client>-dedicated` > Scope: **tắt "Full scope allowed"**, rồi Assign role của `realm-management` theo bảng: `sshtrust-admin` chỉ **`view-users`**; `sshtrust-admin-elevated` **`manage-clients`** và **`view-users`**. Client phải có client scope mặc định `roles` (mapper "client roles"). Token khi đó chỉ mang các role đó (giao với role người dùng có). Client nâng quyền: Access Token Lifespan ngắn (Advanced > Advanced settings, dev 300 giây), không gán `offline_access`, không bật Direct access grants/Implicit. **Mọi client khác có audience `sshtrust-ca`** (ví dụ `sshtrust-client` CLI, client node, app iOS) đặt "Full scope allowed" **tắt** và **không** gán scope mapping `realm-management`. Bật "Full scope allowed" ở client portal làm sụp đổ thiết kế (token mang mọi role của user, kể cả `manage-clients`). Người không thuộc nhóm đăng nhập được nhưng token không có role, nên Keycloak trả 403.
3. **Claim `auth_time` trong access token của cả hai client.** Từ Keycloak 25 claim này do client scope `basic` (mapper "auth time") cung cấp; hai client phải có `basic` trong default client scopes. Keycloak cũ hơn (theo hiểu biết, chưa kiểm chứng) luôn đặt sẵn `auth_time`. Chỉ có khi đăng nhập bằng Authorization Code (portal dùng PKCE); luồng `password` (direct grant) không có `auth_time`.
4. **Redirect URI của client nâng quyền thu hẹp đúng trang popup, không `/*`:** chỉ `<origin>/auth/popup-callback` cho từng origin portal (dev `http://localhost:5173/auth/popup-callback`, `http://localhost:5174/auth/popup-callback`; prod thêm `<ADMIN_PUBLIC_URL>/auth/popup-callback`). Web origins như client portal. Client thường (`sshtrust-admin`) vẫn dùng `<origin>/*` hoặc đường dẫn `/auth/callback` của nó.
5. **BẮT BUỘC cho prod: client nâng quyền KHÔNG được lấy token bằng SSO ngầm** (xem mục ngay dưới). Thiếu điều kiện này thì client nâng quyền gần như vô nghĩa (rủi ro M-A).

#### Cấu hình bắt buộc cho client nâng quyền: luồng đăng nhập không có bước Cookie (M-A)

Vấn đề: mặc định flow `browser` của Keycloak có bước **Cookie** (SSO). Script chạy trong trang portal (XSS) hay extension trình duyệt tự gọi `/auth?client_id=sshtrust-admin-elevated&prompt=none` (PKCE tự tạo, redirect tới trang popup hợp lệ) sẽ nhận code, đổi ra token có `manage-clients` **mà không cần nhập lại mật khẩu**; Keycloak Admin API không xét `auth_time` nên gọi thẳng Keycloak vẫn được. Cách chặn: gán cho riêng client nâng quyền một flow đăng nhập **không có Cookie**, nên SSO hiện có không đủ và phải nhập lại mật khẩu (và OTP nếu đã cấu hình) mỗi lần:

1. **Flow `browser-reauth` cho client nâng quyền.** Authentication > Flows > Duplicate flow `browser` thành `browser-reauth`, rồi **xóa** các bước `Cookie`, `Kerberos` và `Identity Provider Redirector` (và `Organization` nếu có); giữ subflow `forms` với `Username Password Form` **Required** và `Browser - Conditional OTP` **Conditional** (`Condition - user configured` Required + `OTP Form` Required). Rồi Clients > `sshtrust-admin-elevated` > Advanced > Authentication flow overrides > **Browser Flow = `browser-reauth`**. Flow `browser` chung của realm giữ nguyên (client portal thường vẫn SSO ngầm bình thường). Cần MFA mạnh hơn OTP (WebAuthn) thì thay bước OTP bằng bước tương ứng trong flow này.
2. **Không cấp refresh token cho client nâng quyền:** Advanced > OpenID Connect Compatibility Modes > **Use refresh tokens = Off** (attribute `use.refresh.tokens=false`); thêm `client.session.idle.timeout`/`client.session.max.lifespan` ngắn (dev 300 giây) để phiên client này hết nhanh. Token chỉ sống `access.token.lifespan` rồi lấy lại bằng đăng nhập mới.
3. **Redirect URI hẹp** như điều kiện 4 ở trên.

Realm mẫu `deploy/keycloak/evg-dev-realm.json` đã có đủ: flow `browser-reauth` (+ `browser-reauth forms`, `browser-reauth Conditional OTP`) gán qua `authenticationFlowBindingOverrides.browser` (phải là **id** của flow, nên flow có id cố định `5b1f7d3e-8c6a-4f0e-9a2d-3e7c1b0a4d55`), `use.refresh.tokens=false`, `client.session.*` 300 giây, redirect URI hẹp. Vì Keycloak import `authenticationFlows` thì **không tự thêm các flow mặc định**, file chứa luôn bản sao các flow mặc định của Keycloak 26.0 (`browser`, `direct grant`, `registration`, `reset credentials`, ...); nâng phiên bản Keycloak thì tạo lại bản sao này (partial-export) nếu flow mặc định đổi.

**Cách kiểm tra (làm trên prod sau mỗi lần đổi realm):** đăng nhập portal bình thường (có SSO cookie), rồi trong CÙNG trình duyệt mở URL (thay `<sso>`, `<realm>`, `<origin>`; `code_challenge` là chuỗi bất kỳ 43 ký tự `A-Za-z0-9-_`):

```
https://<sso>/realms/<realm>/protocol/openid-connect/auth?client_id=sshtrust-admin-elevated&response_type=code&scope=openid&redirect_uri=<origin>/auth/popup-callback&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256&state=x&prompt=none
```

Kết quả đúng: bị chuyển hướng về `<origin>/auth/popup-callback?error=login_required&...` (**không có `code=`**). Có `code=` nghĩa là client nâng quyền vẫn dùng được SSO: cấu hình SAI, không đưa prod. Đối chứng (chứng tỏ cookie còn hợp lệ): cùng URL với `client_id=sshtrust-admin` và `redirect_uri=<origin>/auth/callback` phải trả `code=`. Bỏ `&prompt=none` thì client nâng quyền phải hiện form đăng nhập (không tự đăng nhập).

Audience: token của admin vẫn có `aud` `sshtrust-ca` (mapper audience trên cả hai client) để CA chấp nhận; Keycloak tự thêm `realm-management` vào `aud` vì có role của client đó trong token (audience resolve). CA không cần và không dùng audience này.

Trong cấu hình CA (xem `configs/ca.prod.example.yaml`):

```yaml
keycloak:
  admin_portal_client: "sshtrust-admin"          # bắt buộc ở mọi cấu hình, kể cả admin_api tắt
  admin_api: true
  admin_elevated_client: "sshtrust-admin-elevated"   # bắt buộc khi admin_api: true
admin_reauth_max_age: 5m
```

Tối thiểu (không bật `admin_api`) chỉ cần `admin_portal_client`; thiếu khóa này CA từ chối khởi động.

Dev: `make up` (qua `make real-config`) **luôn** ghi `admin_portal_client` (= `ADMIN_CLIENT_ID`, mặc định `sshtrust-admin`) dưới `keycloak:` của `deploy/.generated/ca.yaml`, kể cả khi `ADMIN_API` tắt. Đặt `ADMIN_API=true` trong `.env` (tùy chọn `ADMIN_REAUTH_MAX_AGE=5m`, `ADMIN_ELEVATED_CLIENT_ID` mặc định `sshtrust-admin-elevated`) để ghi thêm `admin_api`, `admin_elevated_client` (= `ADMIN_ELEVATED_CLIENT_ID`) và `admin_reauth_max_age`. `make real-config` dừng với thông báo tiếng Việt nếu `ADMIN_CLIENT_ID` sai định dạng (`^[A-Za-z0-9._-]{1,100}$`), hoặc khi `ADMIN_API=true` mà `ADMIN_ELEVATED_CLIENT_ID` sai định dạng/trùng `ADMIN_CLIENT_ID`. Compose truyền `VITE_OIDC_ELEVATED_CLIENT_ID` (= `ADMIN_ELEVATED_CLIENT_ID`) vào bundle portal. Realm mẫu `deploy/keycloak/evg-dev-realm.json` đã cấu hình đúng như trên: nhóm `/sshtrust/admins` giữ hai role, `sshtrust-admin` chỉ scope mapping `view-users`, `sshtrust-admin-elevated` mang `manage-clients` + `view-users`, mọi client khác `fullScopeAllowed=false`. `.env` còn `PROVISIONER_*` / `DIRECTORY_*` thì `make up` dừng với hướng dẫn chuyển đổi.

**Dọn bản cũ (dev):** xóa tay file `deploy/dev-secrets/keycloak-provisioner.secret` và `deploy/dev-secrets/keycloak-directory.secret` (không còn dùng; `make real-config` cảnh báo nếu còn), và xóa client `sshtrust-provisioner` / `sshtrust-directory` (cùng service account) trên Keycloak dev nếu còn. Realm đã import từ bản trước **không tự cập nhật**: import lại realm mẫu (xóa realm `evg-dev` rồi import, hoặc `make down` rồi `up` với Keycloak dev có import), hoặc sửa tay theo bước 2 và 5 (bỏ `manage-clients` khỏi `sshtrust-admin`, tạo `sshtrust-admin-elevated` kèm flow `browser-reauth`, tắt full scope ở `sshtrust-client`).

**Nâng cấp từ bản cũ:** (0) cấu hình CA cũ không có `keycloak.admin_portal_client` thì **CA từ chối khởi động**: đặt khóa này (ví dụ `admin_portal_client: "sshtrust-admin"`, dev: `ADMIN_CLIENT_ID` trong `.env` rồi `make up`) và đảm bảo client đó **tồn tại trên Keycloak** (realm mẫu `evg-dev-realm.json` đã có `sshtrust-admin`); token `sshtrust-client` (CLI) không còn dùng được ở `/v1/admin/*` (luôn 403) và nhóm lệnh `sshtrust admin ...` đã bị xóa khỏi CLI, admin dùng admin portal; (1) xóa `PROVISIONER_*`/`DIRECTORY_*` khỏi `.env` hoặc `keycloak.provisioner`/`keycloak.directory` khỏi cấu hình CA, đặt `admin_api: true` cùng `admin_portal_client` và `admin_elevated_client`; (2) làm 5 bước trên (**bắt buộc gỡ `manage-clients` khỏi token của client portal thường** nếu trước đó đã gán, và **gán flow `browser-reauth` cho client nâng quyền** rồi chạy phép kiểm tra `prompt=none`); (3) trên Keycloak xóa client `sshtrust-provisioner`/`sshtrust-directory` (và service account của chúng) cùng các file secret tương ứng; (4) admin đăng xuất rồi đăng nhập lại portal để token mới có đúng role và `auth_time`; (5) áp migration `migrations/0007_install_session_secret.sql` (thêm cột ciphertext cho phiên cài) và tạo phiên cài mới sau khi nâng cấp: bản này không xoay secret khi tạo phiên nên node đang chạy không bị ảnh hưởng, còn link `/i/` tạo bằng bản cũ (secret đã xoay lúc tạo, không có ciphertext) nên bỏ và thay bằng link mới.

### Hệ quả bảo mật

- **Quyền `manage-clients` gắn với tài khoản người và chỉ nằm trong token nâng quyền ngắn hạn**, không còn trong một secret dùng chung trên CA và không còn trong token portal thường: lộ CA, file cấu hình hay token portal thường không cho sửa client Keycloak; mọi thao tác trong Keycloak admin events mang danh tính admin thật; quyền bị thu hồi khi gỡ người đó khỏi nhóm (token còn sống tối đa `access.token.lifespan`, dev 300 giây) và thao tác nguy hiểm còn đòi đăng nhập lại có MFA (nếu realm bật).
- **Token nâng quyền không lấy được bằng SSO ngầm (M-A):** nhờ flow `browser-reauth` (không có bước Cookie), XSS/extension gọi `prompt=none` cho client nâng quyền chỉ nhận `login_required`; muốn token `manage-clients` phải nhập mật khẩu (và OTP). Đây là **yêu cầu bắt buộc** cho prod, kiểm bằng phép thử `prompt=none` ở trên. Kẻ chiếm được trang portal vẫn có thể bắt người dùng nhập mật khẩu trong popup giả (phishing trong trang); CSP và popup chỉ mở tới origin Keycloak giảm rủi ro đó nhưng không loại bỏ.
- **Vẫn rộng trong cửa sổ token nâng quyền:** `manage-clients` cho phép sửa/xóa BẤT KỲ client nào trong realm (đổi redirect URI, secret, bật flow...), và `view-users` đọc được danh sách người dùng của cả realm. Kẻ có token nâng quyền còn sống (tối đa `access.token.lifespan`) gọi thẳng Keycloak được, **không qua CA** nên không bị `auth_time`/azp của CA chặn. Khuyến nghị: đặt SSHTrust trong **realm riêng**, hoặc dùng Keycloak **fine-grained admin permissions** để giới hạn nhóm admin vào các client do SSHTrust tạo; bật và theo dõi **admin events** (CREATE/UPDATE/DELETE trên CLIENT).
- **Rủi ro H1 còn lại nếu Keycloak prod không ràng buộc scope:** thiết kế dựa vào hai điều kiện ở Keycloak (scope mapping của client portal thường không có `manage-clients`; "Full scope allowed" tắt ở mọi client có audience `sshtrust-ca`). CA không kiểm được cấu hình Keycloak; nếu prod để "Full scope allowed" bật hoặc gán `manage-clients` cho client thường, token thường lại mang `manage-clients` và quay về trạng thái bị chặn phát hành. Hãy kiểm sau mỗi lần đổi realm (giải mã access token của client thường: `resource_access.realm-management.roles` không được có `manage-clients`).
- **Portal (XSS):** token nằm trong trình duyệt của admin; XSS trên portal lấy được token thường và, nếu admin đang trong cửa sổ nâng quyền, cả token nâng quyền. Giảm thiểu: serve portal với **CSP chặt** (`default-src 'self'`, không `unsafe-inline`/`unsafe-eval` cho script, `connect-src` chỉ CA và Keycloak, `frame-ancestors 'none'`), không nhúng script bên thứ ba, giữ token nâng quyền trong bộ nhớ (không `localStorage`) và bỏ ngay sau thao tác, giữ `access.token.lifespan` của client nâng quyền ngắn, không dùng chung origin với ứng dụng khác. Nginx của image admin (`deploy/admin/Dockerfile`) là nơi phát CSP duy nhất (`default-src 'self'`, `connect-src` tới issuer và CA, `frame-src 'self'` + issuer cho gia hạn ngầm, `frame-ancestors 'none'`); Caddy prod chỉ chuyển tiếp CSP đó và thêm HSTS. Chưa kiểm chứng trong trình duyệt; xem `deploy/README-prod.md`, mục 2.
- **Phiên cài không xoay secret:** lộ link `/i/` trong cửa sổ 15 phút làm lộ secret đang dùng của node (không phải secret dùng một lần), nhưng DB của CA chỉ giữ hash + ciphertext nên đọc DB không đủ để lấy secret (cần thêm install token). Xoay secret chỉ qua `rotate-secret`, nằm trong danh sách thao tác đòi token nâng quyền + đăng nhập lại. Link `/i/` đã dán vào chat/ticket phải coi là lộ (unfurler gọi GET).
- Reverse proxy/WAF/log tập trung **không được ghi response body** của `POST /v1/admin/servers` (chứa secret client một lần), của `/i/*` (chứa secret node) và của endpoint tìm người dùng (chứa thông tin người dùng).
- CA giới hạn thêm phía mình: tìm người dùng tối thiểu 2 ký tự, tối đa 20 kết quả, 60 lần/phút cho mỗi admin. Đây là giảm thiểu, không thay thế việc giới hạn quyền ở Keycloak.

### Khi lỗi và ranh giới

- Client ID đã tồn tại trong Keycloak: CA trả **409** và **không bao giờ** nhận (adopt) client có sẵn; chọn `node_client` khác, hoặc tạo server không provision và dùng client tự tạo.
- Xóa server chỉ xóa client do SSHTrust tạo, nhận biết bằng attribute `sshtrust_server_id` khớp server; client tạo tay không bị xóa.
- Đổi hoặc xóa `node_client` của server (PUT): CA xóa client cũ nếu nó do SSHTrust tạo cho chính server này (không bao giờ xóa client tạo tay); client mới không tự tạo, phải tự tạo. Keycloak lỗi thì client cũ còn hiệu lực cho tới khi xóa tay (response có `old_node_client_note`).
- Token thiếu role (admin chưa vào nhóm, hoặc token cũ trước khi cấp role): Keycloak trả 403, CA báo lỗi `keycloak_forbidden`; đăng nhập lại portal. Token thường dùng cho thao tác nguy hiểm, hoặc quá `admin_reauth_max_age`: 401 `reauth_required`, đăng nhập lại bằng client nâng quyền. Không có `auth_time`: 403 `auth_time_missing`.
- Keycloak không phản hồi: thao tác lỗi, tạo grant user bị từ chối (fail-closed); không ảnh hưởng node đang chạy (node chỉ dùng client riêng của nó).

**Mức kiểm chứng:** trên Keycloak 26.0 (container dev tạm, import `evg-dev-realm.json`, đăng nhập Authorization Code + PKCE S256 bằng user `kien`, gọi thẳng Admin API):

| Token của client | `resource_access.realm-management` | Tạo / đọc secret / xoay / xóa client | Tìm user | Tạo user |
| --- | --- | --- | --- | --- |
| `sshtrust-admin` (portal thường) | `view-users`, `query-users`, `query-groups` | **403** (tạo), **403** (đọc secret, xoay) | 200 | 403 |
| `sshtrust-admin-elevated` | thêm `manage-clients` | 201 / 200 / 200 / 204 | 200 | 403 |
| `sshtrust-client` (CLI) | không có | **403** | 403 | không thử |

Cả ba token có `auth_time` và `exp - iat` = 300 giây; hai token admin có `aud` = `[sshtrust-ca, realm-management]`, token CLI chỉ `sshtrust-ca`. Kết luận then chốt: **Keycloak Admin API kiểm role trong token chứ không phải role của user**, nên user thuộc nhóm có `manage-clients` mà token client thường không mang role đó vẫn bị 403 (nếu hành vi này khác ở bản Keycloak của bạn, thiết kế mất tác dụng; phương án thay thế: nhóm admin tách `/sshtrust/admins-elevated` chỉ có quyền `manage-clients` hoặc fine-grained admin permissions). Kiểm chứng riêng cho M-A (Keycloak 26.0 tạm, import đúng `evg-dev-realm.json` với flow `browser-reauth`), trong cùng một trình duyệt giả lập có SSO cookie hợp lệ từ đăng nhập `sshtrust-admin`:

| Phép thử | Kết quả |
| --- | --- |
| Đối chứng: `prompt=none` cho `sshtrust-admin` | 302 kèm `code` (cookie hợp lệ) |
| `prompt=none` cho `sshtrust-admin-elevated`, redirect `/auth/popup-callback` | 302 `error=login_required`, **không có code** |
| `/auth` (không prompt) cho client nâng quyền khi đã có SSO | hiện form đăng nhập |
| Đăng nhập nhập mật khẩu cho client nâng quyền (redirect popup) | token có `manage-clients`, **không có refresh token**, `exp - iat` = 300, tạo client 201, xóa 204 |
| Client nâng quyền với redirect `/cb` (không liệt kê) | 400 (bị từ chối) |
| Client nâng quyền với `http://localhost:5173/auth/popup-callback` | đăng nhập thành công |
| Token portal thường tạo client / tìm user | 403 / 200 |

Realm khởi động bình thường với flow tùy biến (import cần `id` cố định cho flow). **Chưa kiểm chứng:** `prompt=login`, nhánh OTP (realm dev không bật MFA/OTP; user `kien` không có OTP nên nhánh Conditional bị bỏ qua), và popup thật trong trình duyệt (chỉ giả lập bằng HTTP). **Chưa kiểm chứng:** Keycloak thật của bạn (phiên bản, fine-grained permissions, MFA), và việc Admin API có chấp nhận token khi bỏ `realm-management` khỏi `aud` hay không (không thử).

## Thử grant theo realm role (Keycloak dev)

Realm mẫu `evg-dev` có sẵn realm role `ssh-ops`, đã gán cho user `kien`. Client `sshtrust-client` giữ `fullScopeAllowed=false` nên chỉ role được scope-mapping (`ssh-ops`, không role nào khác) mới vào token; client này dùng scope riêng `sshtrust-realm-roles` (chỉ mapper realm roles, không có mapper client roles) nên token mang `realm_access.roles` mà không mang `resource_access`. Không thêm scope `roles` có sẵn của Keycloak vào client người dùng: scope đó gồm cả mapper client roles, và nếu ai bật full scope thì token CLI mang `resource_access.realm-management.*`.

1. Tạo grant `subject_type=role`, `subject=ssh-ops` (admin portal hoặc API grant) cho server và account cần thử.
2. Đăng nhập lại bằng `sshtrust` (token cũ không có role mới), rồi kiểm tra token: giải mã phần payload của access token (`cut -d. -f2 | base64 -d | jq .realm_access`) và xác nhận `roles` chứa `ssh-ops` (không có `default-roles-*`, `offline_access`).
3. Token thiếu `realm_access` thì grant role không khớp (fail-closed): đúng thiết kế, không phải lỗi CA.

Realm đã import từ bản trước không tự cập nhật: import lại realm mẫu, hoặc làm tay:

1. Tạo role `ssh-ops` và gán cho user.
2. Tạo scope `sshtrust-realm-roles`: Client scopes > Create (Type: None, Protocol: OpenID Connect, tắt "Include in token scope", tắt "Display on consent screen"). Tab Mappers > Configure a new mapper (By configuration) > **User Realm Role**: Name `realm roles`, Token Claim Name `realm_access.roles`, Claim JSON Type `String`, Multivalued **ON**, Add to access token **ON**, Add to ID token và Add to userinfo **OFF**. Không thêm mapper User Client Role.
3. Clients > `sshtrust-client` > Client scopes > Add client scope `sshtrust-realm-roles` (Default); gỡ `roles` nếu đang có.
4. Tab `sshtrust-client-dedicated` > Scope: giữ "Full scope allowed" tắt và Assign role `ssh-ops` (chỉ role này).

Lưu ý: nếu `ssh-ops` là role composite thì scope mapping cũng cho các role con lọt vào token; để role grant là role đơn. Client admin (`sshtrust-admin`, `sshtrust-admin-elevated`) vẫn dùng scope `roles` vì cần `resource_access` cho quyền admin.

## Quyền file

| Đường dẫn | Chủ / quyền | Ghi chú |
| --- | --- | --- |
| `/etc/sshtrust/node-client-secret` | `root:root` `0600` (thư mục `0700`) | Secret của node; unit luôn trỏ vào đây (installer chép vào, kể cả khi bạn đưa file ở nơi khác). Node cảnh báo nếu group/others đọc được |
| `/etc/ssh/sshtrust/` | `root:root` `0755` | Thư mục duy nhất node được ghi (unit dùng `ProtectSystem=strict`) |
| `.../user_ca.pub`, `revoked.krl` | `0644` | Ghi atomic (file tạm + rename); sshd đọc lại ở mỗi kết nối nên không cần reload |
| `.../principals/<account>` | `0644` | Mỗi dòng một principal (`<server>:<account>`) |
| `.../principals/.managed` | `0644` | Danh sách account do node tạo. **Node chỉ xóa/ghi đè file có trong danh sách này**; file do người vận hành viết tay được giữ nguyên (và node báo lỗi nếu CA cấp quyền cho account đó) |
| `.../ssh_host_ecdsa_key-cert.pub` | `0644` | Host certificate do node ghi atomic (sau khi xác minh); sshd đọc qua `HostCertificate`, **chỉ nạp lúc khởi động/reload** nên node reload sshd khi file đổi |
| `/etc/ssh/ssh_host_ecdsa_key` | `root:root` `0600` | Khóa host P-256 của sshd. Node chỉ **đọc** (để ký proof); installer tạo nếu chưa có và **không bao giờ ghi đè hay xóa** |
| `.../ship.state` | `0600` | Vị trí đã gửi tới đâu (khởi động lại không gửi lặp/không mất) |
| `.../revoked.krl.state` | `0600` | Phiên bản KRL đã áp dụng (chống lùi) |

**Node chạy root, không đổi chủ thư mục (R6-05).** Unit không có `User=`. Đừng chạy node bằng user khác rồi chown `/etc/ssh/sshtrust` cho user đó: `StrictModes yes` (mặc định) của sshd kiểm file principals và mọi thư mục cha tới `/`, chủ phải là root hoặc chính user đăng nhập, không ghi được bởi nhóm/người khác. Vi phạm thì sshd báo `bad ownership or modes` và **mọi đăng nhập bằng chứng chỉ bị từ chối**. Ngoài ra user non-root không đọc được `/etc/ssh/ssh_host_ecdsa_key` (0600 root), không reload được sshd, và được trao user CA/KRL/principals thì tương đương root qua SSH. Muốn giảm quyền: xem "Hardening có thể thêm" bên dưới, không đổi chủ thư mục.

**Principal không bao giờ được gộp giữa các server** (một principal `<server>:<account>` là thứ gắn cert với server; gộp thì cert của server dev đăng nhập được server prod). Quy tắc:

- CA trả hơn một server mà `-server` rỗng: node báo lỗi, **giữ nguyên mọi file** (với `-once` thoát mã 1).
- `-server` đặt mà CA có liệt kê server khác nhưng không có tên đó (gõ sai hoặc CA đổi gán): lỗi, giữ nguyên file. CA trả danh sách server **rỗng** thì coi là "node không phục vụ server nào": file do node tạo bị xóa (thu hồi có hiệu lực).
- Cùng một tên server xuất hiện hai lần: lỗi. Principal không bắt đầu bằng `<tên server>:` bị bỏ và ghi log lỗi.

Hành vi principals: tên account phải khớp `^[a-z_][a-z0-9_-]{0,31}$` và principal `<server>:<account>` ký tự an toàn, nếu
không bị bỏ qua và ghi log lỗi. Lỗi mạng, HTTP hoặc JSON hỏng thì **giữ nguyên** file hiện có. Khi CA trả thành công mà account
không còn principal nào thì file của account đó bị xóa (thu hồi quyền có hiệu lực ở lần đồng bộ kế tiếp, tối đa ~1 phút).
File đã có sẵn trước khi dùng node (viết tay) phải được xóa/đổi tên để node tiếp quản.

## Hardening có thể thêm (chưa kiểm chứng)

Các tùy chọn systemd dưới đây do reviewer đề xuất, **CHƯA thêm vào `deploy/sshtrust-node.service`** vì chưa chạy được trên Linux thật.
Thêm từng cái vào unit, rồi thử trên node thật (trên một server thử nghiệm): `systemctl daemon-reload`, `systemctl restart sshtrust-node`,
kiểm `journalctl -u sshtrust-node` (không lỗi `Permission denied`/`Operation not permitted`), kiểm `sshd -t` và một đăng nhập bằng chứng chỉ.
Không áp hàng loạt.

- `PrivateDevices=yes`
- `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectKernelLogs=yes`
- `ProtectControlGroups=yes`, `ProtectClock=yes`
- `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` (node cần mạng tới CA và Keycloak; AF_NETLINK có thể cần tùy hệ điều hành)
- `RestrictSUIDSGID=yes`, `LockPersonality=yes`
- `MemoryDenyWriteExecute=yes`
- `RestrictNamespaces=yes`

Không khuyến nghị `CapabilityBoundingSet=` rỗng khi chưa thử: nó áp cho cả tiến trình con `sshd -t` và `systemctl reload`, có thể làm
reload thất bại. Đổi chủ thư mục `/etc/ssh/sshtrust` hoặc chạy node bằng user khác **không** là cách hardening (xem mục "Quyền file").

## Gửi log đăng nhập

Bật `LogLevel VERBOSE` trong sshd (đã có trong `deploy/sshd/sshtrust.conf`) để dòng đăng nhập có `ID <key_id> (serial N) CA ...`.
Node đọc:

- **journald (khuyến nghị):** `journalctl -u ssh -f -o json`. Thời gian và unit do journald gán, an toàn hơn file syslog, NHƯNG chỉ
  khi node lọc theo `_COMM` là `sshd` hoặc `sshd-session` (R4-06: dòng thiếu `_COMM` bị bỏ qua, fail closed). Lý do: `journalctl -u ssh`
  còn khớp tiến trình cục bộ nằm trong ssh.service khi phiên không có scope riêng (thiếu pam_systemd). Giới hạn còn lại: `_COMM` là
  tên tiến trình và `prctl(PR_SET_NAME)` đổi được, nên chặn được `logger` hay script thường nhưng KHÔNG chặn giả mạo có chủ ý.
  Chạy node với root hoặc nhóm `systemd-journal`.
  **Trước khi bật `-ship-logins`, kiểm trên node:** `journalctl -u ssh -o json --output-fields=MESSAGE,SYSLOG_IDENTIFIER,_COMM -n 3`.
  Nếu `_COMM` không xuất hiện trong kết quả thì node sẽ KHÔNG ship sự kiện đăng nhập nào (fail closed), không phải lỗi mạng.
- **file:** `-auth-log /var/log/auth.log` (rsyslog; nhận cả dấu thời gian RFC 3339 và dạng truyền thống). Chạy root hoặc nhóm `adm`.
  Nguồn file KHÔNG đáng tin: ai cũng ghi được dòng kiểu sshd (`logger -t sshd`); CA chỉ đánh dấu `verified` khi serial khớp chứng chỉ nó đã cấp.
  Log xoay vòng (đổi inode hoặc cắt) được xử lý; cắt tại chỗ (copytruncate) chỉ phát hiện ở lần poll kế tiếp (1 giây).

Chỉ đăng nhập bằng **chứng chỉ** được báo là `login`; khóa thường/mật khẩu bị bỏ qua. Đăng nhập thất bại được báo là `login_failed`. Sự kiện được gửi
theo lô ≤ 200; CA không với tới được thì node giữ lô và thử lại với backoff (2 giây tăng tới 5 phút), hàng đợi tối đa 10 000 sự kiện trong bộ nhớ (đầy thì
dừng đọc log, log vẫn là nguồn gốc nên không mất). Đăng nhập thất bại **không kèm chứng chỉ** (nhiễu từ máy quét) được gộp: lặp lại cùng (account, IP) trong 1 phút chỉ gửi một sự kiện (schema không có trường đếm nên số lần lặp chỉ ghi vào log của node), và tối đa 60 sự kiện loại này mỗi phút. Đăng nhập thành công và thất bại có chứng chỉ không bao giờ bị giới hạn. Việc này chạy tách biệt: không bao giờ chặn sshd hay đồng bộ KRL/principals.
Lần chạy đầu chỉ gửi từ thời điểm bật, không gửi lại lịch sử.

Kiểm tra: `journalctl -u sshtrust-node -f` (log JSON: `login events sent`, `principals updated`, ...).

## Giới hạn login_failed: chỉ miễn cho CA tin cậy

Đăng nhập thất bại chỉ không bị gộp/giới hạn khi `ca_fingerprint` của chứng chỉ nằm trong `user_ca.pub` mà node đã đồng bộ (đọc lại khi file đổi, ví dụ khi xoay CA). Kẻ tấn công tự ký chứng chỉ bằng CA lạ (mỗi lần một serial/key_id mới) bị xử lý như thất bại thường: gộp theo (account, IP), tối đa 60 sự kiện/phút, và node **bỏ** `key_id`, `serial`, `ca_fingerprint` khỏi sự kiện đó (giá trị do kẻ tấn công chọn).

## Xử lý sự cố: `-server` không khớp CA

Log ERROR mỗi chu kỳ (mặc định mỗi phút), ví dụ:

```
principals sync failed: principals: -server / SSHTRUST_SERVER is "prod-1" but the CA lists only [dev-1] for this client ...
```

Nghĩa là CA đang gắn client của node này với server khác (admin đã gán lại `node_client`) hoặc `-server` gõ sai. Trong lúc đó node **không cập nhật principals**: file hiện có giữ nguyên, nên thu hồi quyền ở CA chưa tới được host này. Xử lý: (1) sửa `SSHTRUST_SERVER` cho đúng tên server trong CA rồi `systemctl restart sshtrust-node`; hoặc (2) nhờ admin gán lại `node_client` về đúng server (`PUT /v1/admin/servers/<id>`). Nếu host này thực sự không còn phục vụ server nào, CA trả danh sách rỗng và node tự xóa file principals do nó tạo.

## Nâng cấp DB CA (dev)

DB dev có sẵn từ trước không nhận migration mới (Postgres chỉ chạy `initdb` khi volume trống). Chạy `make migrate`: áp các `migrations/*.sql` chưa áp, ghi bảng `schema_migrations`, chạy lại an toàn; DB cũ chưa có bảng này được nhận diện qua bảng/index của 0001-0005. Migration 0005 (unique `node_client`) dừng và liệt kê các server trùng `node_client`; sửa bằng `UPDATE servers SET node_client = '' WHERE name = '<server>';` rồi chạy lại. Migration 0008 (`subject_type` của grant thêm `device`, grant thiết bị phải có `subject` là ID 32 hex) và 0009 (index phân trang grant) cần áp trước khi chạy bản CA hỗ trợ grant thiết bị; bản CA cũ bỏ qua grant thiết bị (fail-closed) nhưng khi xóa một grant thiết bị sẽ thu hồi thừa cert của mọi người mang principal đó, nên nâng cấp mọi bản CA cùng lúc. Prod: áp bằng công cụ migrate của bạn theo đúng thứ tự file.
