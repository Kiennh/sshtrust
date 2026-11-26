# sshtrust-node trên server (prod)

`sshtrust-node` là binary tĩnh, tùy chọn: server chỉ cần OpenSSH + cấu hình. Node **không giữ khóa CA**; nó chỉ kéo
User CA, KRL (mỗi phút), danh sách principals và (tùy chọn) gửi log đăng nhập về CA. CA hoặc Keycloak sập thì node
giữ nguyên mọi file đang có (không xóa KRL hay principals).

## Nhiệm vụ của sshtrust-node

Node là cầu nối một chiều từ CA xuống `sshd` của server (kéo về), cộng với một luồng gửi log ngược lên CA. Nó chỉ ghi vào
`/etc/ssh/sshtrust/` và không sửa `sshd_config`.

| # | Nhiệm vụ | Nguồn (CA) | Đích trên server | Chu kỳ | Bật khi |
| --- | --- | --- | --- | --- | --- |
| 1 | **Đồng bộ User CA**: khóa công khai của CA để `sshd` tin chứng chỉ người dùng (`TrustedUserCAKeys`). Có thể ghim bằng `-user-ca-fingerprint` (một hoặc nhiều vân tay; có ghim thì MỌI khóa trong file phải khớp, xem "Ghim User CA"). | `GET /v1/ca/user.pub` | `user_ca.pub` | mỗi phút | luôn |
| 2 | **Đồng bộ KRL** (danh sách thu hồi): `sshd` từ chối chứng chỉ có serial nằm trong KRL dù còn hạn (`RevokedKeys`). Thu hồi thiết bị, người dùng hoặc quyền ở CA có hiệu lực trên server sau tối đa ~1 phút. Node từ chối KRL có `krl_version` nhỏ hơn bản đang cài (chống đưa lại bản cũ để bỏ thu hồi). | `GET /v1/krl` | `revoked.krl` | mỗi phút | luôn |
| 3 | **Đồng bộ principals**: `<server>:<account>` nào được đăng nhập account Unix nào (`AuthorizedPrincipalsFile`). Quyền cấp và xóa ở CA (grant) đến server qua đây; principal không bao giờ được gộp giữa các server. | `GET /v1/node/principals` | `principals/<account>` | mỗi phút | khi có client Keycloak (`-token-url`, `-client-id`, secret) |
| 4 | **Gửi log đăng nhập** (`login`, `login_failed`) từ journald hoặc `auth.log` về CA để audit; CA đánh dấu `verified` khi serial và `KeyID` khớp chứng chỉ đã cấp. | `POST /v1/node/events` | (không ghi file; trạng thái ở `ship.state`) | liên tục, theo lô | khi `-ship-logins` (cần cấu hình client như mục 3 và sshd `LogLevel VERBOSE`) |

Ghi chú:
- Nhiệm vụ 1 và 2 không thể tắt và không cần đăng nhập Keycloak. Nhiệm vụ 3 và 4 cần service account của node (xem "Service account Keycloak").
- Không có chế độ "chỉ gửi log": thiếu 1 và 2 thì server không nhận khóa CA mới (xoay CA) và không từ chối chứng chỉ đã thu hồi cho tới khi hết hạn;
  thiếu 3 thì không ai đăng nhập được bằng chứng chỉ trừ khi bạn tự quản file principals.
- Lỗi mạng, CA hoặc Keycloak sập: node giữ nguyên mọi file hiện có, không xóa KRL hay principals, và thử lại ở chu kỳ sau.
  Việc gửi log chạy tách biệt, không bao giờ chặn sshd hay các đồng bộ trên.
- **Chưa làm:** gia hạn host certificate (`POST /v1/hosts/sign`) còn là TODO trong `cmd/sshtrust-node/main.go`; node chưa tự gia hạn host cert.
- Node **không giữ khóa CA** và không ký gì; mọi quyết định cấp hay thu hồi nằm ở CA.

## Cài đặt

### Cài nhanh bằng một lệnh

Trên server (cần root, Linux + systemd + OpenSSH, `curl`):

```bash
curl -fsSL https://ca.local/install.sh | sudo SSHTRUST_CLIENT_ID=sshtrust-node-db1-prod SSHTRUST_CLIENT_SECRET_FILE=/root/secret bash
```

CA phục vụ `install.sh` với URL CA, token endpoint Keycloak và vân tay User CA đã điền sẵn; binary tải từ `https://<ca>/dl/`.
Script chạy lại được nhiều lần (nâng cấp: thay binary, ghi lại cấu hình, restart node). Thứ tự an toàn:

1. Kiểm tra thiết lập sshd sẵn có: (a) `sshd -T`: nếu `RevokedKeys`, `TrustedUserCAKeys` hoặc `AuthorizedPrincipalsFile` đã được đặt khác giá trị của sshtrust; (b) quét VĂN BẢN `sshd_config` và các file `Include`: nếu ba chỉ thị đó xuất hiện sau một dòng `Match`; (c) `sshd_config` chưa có `Include` mà `sshd_config.d` có file `.conf` sót. Gặp một trong ba thì **dừng, chưa đổi gì** (xem "Xung đột với cấu hình sshd sẵn có").
2. Tải binary và `user.pub` vào thư mục tạm `0700` của script, kiểm checksum và vân tay (sai thì dừng, máy chưa bị đụng tới).
3. Chép secret sang `/etc/sshtrust/node-client-secret`, cài binary (`install` rồi `mv` atomic; bản cũ được giữ thành `.prev` cho tới khi bước 4 thành công), ghi `user_ca.pub`.
4. **Chạy thử `sshtrust-node -once` trong cùng sandbox với dịch vụ** (`systemd-run` với `PrivateTmp`, `ProtectHome`, `ProtectSystem=strict`; phải đồng bộ được KRL/principals, thất bại thì dừng trước khi sửa sshd và **trả binary về bản cũ**, hoặc gỡ binary nếu là cài mới; có `RuntimeMaxSec=120` để unit tạm bị dừng đúng hạn). Không có `systemd-run` (hoặc systemd < 240) thì chạy ngoài sandbox và script ghi chú rõ.
5. Ghi unit và bật dịch vụ `sshtrust-node`, rồi chờ vài giây và kiểm `systemctl is-active` và (có journald) log của dịch vụ tìm lỗi đọc secret/đồng bộ principals. Có lỗi thì script **thoát mã 1, không in "Hoàn tất"**, chỉ cách khắc phục, và **sshd chưa bị đổi gì** (nếu làm ngược lại, sshd sẽ tin CA trong khi KRL không bao giờ được cập nhật). Node đọc secret lười nên dịch vụ có thể "active" mà đồng bộ lỗi mỗi phút; bước này bắt trường hợp đó. Bước chạy thử ở trên đã ghi sẵn `user_ca.pub`, KRL và principals nên node chạy được trước khi sshd tin CA.
6. Ghi drop-in sshd, `sshd -t`, rồi `sshd -T` (kết nối mẫu và từng ngữ cảnh lấy từ các dòng `Match`) kiểm cấu hình hiệu lực: sai thì **khôi phục** như cũ và dừng. Cuối cùng `reload` sshd (không restart, không cắt phiên đang chạy; không reload nếu cấu hình sshd không đổi).

**Giới hạn tải:** CA giới hạn `/dl/` 10 lần/phút/IP. Script chỉ tải mỗi file một lần, không tự thử lại; gặp HTTP 429 thì in `Retry-After`
và thoát (chưa đổi gì): đợi đủ số giây đó rồi chạy lại. Nhiều server sau cùng một IP (NAT) dùng chung hạn mức: cài lần lượt.

Biến môi trường (đặt sau `sudo`; **không** nên đặt secret ở đây, xem mục "Secret"):

| Biến | Mặc định | Ý nghĩa |
| --- | --- | --- |
| `SSHTRUST_CLIENT_ID` | (bắt buộc) | Client Keycloak của node (xem mục Service account Keycloak) |
| `SSHTRUST_CLIENT_SECRET_FILE` | | File secret có sẵn (khuyến nghị), đường dẫn tuyệt đối, **chủ là root** (chủ khác bị từ chối; mode cho group/others truy cập thì cảnh báo). Script **luôn chép** nội dung sang `/etc/sshtrust/node-client-secret` (`root:root` `0600`, thư mục `0700`) và unit chỉ trỏ vào đó, dù file nằm ở `/tmp`, `/home`, sau symlink hay đường dẫn có `..`. File nguồn giữ nguyên (xóa nếu không cần). Trỏ chính vào `/etc/sshtrust/node-client-secret` (chạy lại) thì giữ nguyên |
| (không đặt secret) | | Có terminal thì script nhắc nhập (không echo); chạy lại mà file secret đã có thì dùng lại |
| `SSHTRUST_CLIENT_SECRET` | | **Không khuyến nghị**, chỉ là phương án cuối. Xem mục "Secret": qua `sudo VAR=... bash` giá trị nằm trong dòng lệnh của sudo/env; script in cảnh báo khi dùng |
| `SSHTRUST_USER_CA_FINGERPRINT` | điền sẵn bởi CA | Ghim User CA; nhiều vân tay ngăn bằng dấu phẩy hoặc khoảng trắng (xoay khóa) |
| `SSHTRUST_FORCE` | `0` | `1` = bỏ qua chặn an toàn: sshd có sẵn `RevokedKeys`/`TrustedUserCAKeys`/`AuthorizedPrincipalsFile` khác (xem dưới), hoặc `sshd -t` đang lỗi khi `--uninstall`. Chỉ dùng khi hiểu hậu quả |
| `SSHTRUST_SERVER` | | Tên server trong CA (cần khi CA liệt kê nhiều server cho client) |
| `SSHTRUST_SHIP_LOGINS` | `1` | `0` để không gửi log đăng nhập về CA |
| `SSHTRUST_NODE_SHA256` | | Ghim sha256 của binary (ưu tiên hơn `SHA256SUMS`) |
| `SSHTRUST_HARDEN` | `0` | `1` = thêm `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `AuthorizedKeysFile none` |
| `SSHTRUST_INSECURE_DEV` | | `1` = cho phép CA `http://`; CHỈ dev, truyền xuống node |

Cờ (qua `bash -s -- <cờ>`): `--dry-run` (kiểm tra đầu vào, tải binary/`user.pub` vào thư mục tạm để kiểm checksum và vân tay, in việc sẽ
làm, **không ghi gì vào hệ thống**, không chạy `-once`), `--uninstall` (gỡ theo thứ tự an toàn: kiểm `sshd -t` trước, gỡ drop-in sshd, validate và reload sshd,
**sau đó** mới disable node và xóa unit, drop-in systemd, binary; **giữ** `/etc/ssh/sshtrust` và secret, script in lệnh xóa tay).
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
  (kẻ chiếm CA đổi cả binary lẫn checksum). Muốn chắc hơn, lấy sha256 qua kênh khác (ví dụ từ CI hoặc `make node-dist` của bạn) và đặt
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
`/dist`, khớp `node_dist_dir` trong `configs/ca.dev.yaml`). `make lint` kiểm cú pháp `install-node.sh` và việc unit nhúng trong script khớp `deploy/sshtrust-node.service`. `deploy/installtest/run.sh [kịch_bản...]` chạy các kịch bản của installer trong Docker (Debian 12, sshd thật, systemd giả; cần Docker, không nằm trong `make lint test`): xung đột `RevokedKeys`/`Match`, rollback, secret ở `/tmp`, ghim vân tay, thứ tự gỡ, giới hạn 429, khôi phục binary.

### Cài thủ công

```bash
install -m 0755 sshtrust-node /usr/local/bin/sshtrust-node
install -m 0644 deploy/sshtrust-node.service /etc/systemd/system/
install -m 0644 deploy/sshd/sshtrust.conf /etc/ssh/sshd_config.d/00-sshtrust.conf   # tiền tố 00-: xem ghi chú ở trên; sshd đọc từ /etc/ssh/sshtrust
systemctl daemon-reload && systemctl enable --now sshtrust-node
```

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

Đồng bộ principals bật khi đủ ba thứ `-token-url`, `-client-id` và secret; thiếu một thứ thì node thoát với lỗi cấu hình
(không chạy nửa vời). `-ship-logins` bắt buộc phải có cấu hình đó.

## Service account Keycloak

Mỗi node một client riêng: confidential, chỉ bật **Service accounts** (tắt Standard flow và Direct access grants), có mapper
audience `sshtrust-ca`. Trong CA: server có `node_client` = client ID này (API `/v1/admin/servers`), và (khuyến nghị)
mục `policy.hosts` ghim `subject`. Node nhận principal từ `GET /v1/node/principals` và gửi sự kiện tới `POST /v1/node/events`.

## Quyền file

| Đường dẫn | Chủ / quyền | Ghi chú |
| --- | --- | --- |
| `/etc/sshtrust/node-client-secret` | `root:root` `0600` (thư mục `0700`) | Secret của node; unit luôn trỏ vào đây (installer chép vào, kể cả khi bạn đưa file ở nơi khác). Node cảnh báo nếu group/others đọc được |
| `/etc/ssh/sshtrust/` | `root:root` `0755` | Thư mục duy nhất node được ghi (unit dùng `ProtectSystem=strict`) |
| `.../user_ca.pub`, `revoked.krl` | `0644` | Ghi atomic (file tạm + rename); sshd đọc lại ở mỗi kết nối nên không cần reload |
| `.../principals/<account>` | `0644` | Mỗi dòng một principal (`<server>:<account>`) |
| `.../principals/.managed` | `0644` | Danh sách account do node tạo. **Node chỉ xóa/ghi đè file có trong danh sách này**; file do người vận hành viết tay được giữ nguyên (và node báo lỗi nếu CA cấp quyền cho account đó) |
| `.../ship.state` | `0600` | Vị trí đã gửi tới đâu (khởi động lại không gửi lặp/không mất) |
| `.../revoked.krl.state` | `0600` | Phiên bản KRL đã áp dụng (chống lùi) |

**Principal không bao giờ được gộp giữa các server** (một principal `<server>:<account>` là thứ gắn cert với server; gộp thì cert của server dev đăng nhập được server prod). Quy tắc:

- CA trả hơn một server mà `-server` rỗng: node báo lỗi, **giữ nguyên mọi file** (với `-once` thoát mã 1).
- `-server` đặt mà CA có liệt kê server khác nhưng không có tên đó (gõ sai hoặc CA đổi gán): lỗi, giữ nguyên file. CA trả danh sách server **rỗng** thì coi là "node không phục vụ server nào": file do node tạo bị xóa (thu hồi có hiệu lực).
- Cùng một tên server xuất hiện hai lần: lỗi. Principal không bắt đầu bằng `<tên server>:` bị bỏ và ghi log lỗi.

Hành vi principals: tên account phải khớp `^[a-z_][a-z0-9_-]{0,31}$` và principal `<server>:<account>` ký tự an toàn, nếu
không bị bỏ qua và ghi log lỗi. Lỗi mạng, HTTP hoặc JSON hỏng thì **giữ nguyên** file hiện có. Khi CA trả thành công mà account
không còn principal nào thì file của account đó bị xóa (thu hồi quyền có hiệu lực ở lần đồng bộ kế tiếp, tối đa ~1 phút).
File đã có sẵn trước khi dùng node (viết tay) phải được xóa/đổi tên để node tiếp quản.

## Gửi log đăng nhập

Bật `LogLevel VERBOSE` trong sshd (đã có trong `deploy/sshd/sshtrust.conf`) để dòng đăng nhập có `ID <key_id> (serial N) CA ...`.
Node đọc:

- **journald (khuyến nghị):** `journalctl -u ssh -f -o json`. Thời gian và unit do journald gán, người dùng cục bộ không giả mạo được. Chạy
  node với root hoặc nhóm `systemd-journal`.
- **file:** `-auth-log /var/log/auth.log` (rsyslog; nhận cả dấu thời gian RFC 3339 và dạng truyền thống). Chạy root hoặc nhóm `adm`.
  Người dùng cục bộ có thể ghi dòng giả vào syslog (`logger -t sshd`); CA chỉ đánh dấu `verified` khi serial khớp chứng chỉ nó đã cấp.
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

DB dev có sẵn từ trước không nhận migration mới (Postgres chỉ chạy `initdb` khi volume trống). Chạy `make migrate`: áp các `migrations/*.sql` chưa áp, ghi bảng `schema_migrations`, chạy lại an toàn; DB cũ chưa có bảng này được nhận diện qua bảng/index của 0001-0005. Migration 0005 (unique `node_client`) dừng và liệt kê các server trùng `node_client`; sửa bằng `UPDATE servers SET node_client = '' WHERE name = '<server>';` rồi chạy lại. Prod: áp bằng công cụ migrate của bạn theo đúng thứ tự file.
