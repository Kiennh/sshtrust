# Vault cho SSHTrust (production)

Vault giữ khóa CA (User CA và Host CA, ECDSA P-256). Khóa do Vault tự sinh và **không bao giờ ra khỏi Vault**; CA của SSHTrust chỉ gọi `ssh-user/sign/...` và `ssh-host/sign/...`.
Service `vault` trong `deploy/docker-compose.prod.yml` là Vault chuẩn (storage `raft`, dữ liệu bền trong volume `vault_data`), **không phải dev-mode**. Bạn tự khởi tạo (init) và mở khóa (unseal) theo runbook dưới đây.

Các file liên quan: `deploy/vault/vault.hcl` (cấu hình server), `deploy/vault/setup.sh` (bật secrets engine, role, policy), `deploy/prod/.env`, `deploy/prod/ca.yaml`.

## Tóm tắt kiến trúc và đánh đổi

- Vault chạy trong mạng compose, CA gọi qua `http://vault:8200`.
- **Listener không TLS (đánh đổi có chủ đích).** CA dùng http client mặc định của Go, không có tùy chọn CA cert riêng, nên Vault dùng TLS với chứng chỉ tự ký sẽ bị CA từ chối. Vì vậy cổng 8200 chỉ tới được từ container trong mạng compose (CA). **Compose KHÔNG publish cổng 8200 ra host, kể cả loopback (R6-03):** user cục bộ không đặc quyền có thể `PUT 127.0.0.1:8200/v1/sys/init` trong khoảng giữa lúc Vault lên và lúc admin init, và lấy unseal key + root token. Admin chạy init/unseal/setup bằng `docker compose exec vault ...` (mục 0). Không thêm `ports:` cho `vault`, không đặt reverse proxy trước cổng này (test tĩnh `deploy/compose_prod_test.sh` giữ điều này).
  Hệ quả: ai có quyền trên host (hoặc trong mạng compose) đều thấy token Vault của CA trên đường truyền nội bộ. Bù lại bằng: token chỉ có policy `sshtrust-ca` (ký + đọc public key), audit device bật, host được khóa chặt.
- **Bật TLS khi cần:** dùng chứng chỉ của CA công khai hợp lệ cho một hostname mà container CA phân giải được, đặt `tls_cert_file`/`tls_key_file` (và bỏ `tls_disable`) trong `vault.hcl`, rồi đổi `signer.vault.addr` trong `ca.yaml` thành `https://<hostname>:8200`. Không khuyến nghị đặt `SSL_CERT_FILE` trỏ tới bundle riêng trong container CA: biến này thay TOÀN BỘ root CA hệ thống nên các kết nối TLS công khai khác của CA (vd Keycloak/OIDC) sẽ hỏng.
- `ui = false`, `disable_mlock = true`: mlock tắt có chủ ý vì raft dùng mmap và `mlock` báo `cannot allocate memory` khi giới hạn memlock của container thấp. Hệ quả: **host bắt buộc tắt swap** (`swapoff -a`, bỏ dòng swap trong `/etc/fstab`) **hoặc mã hóa swap**, nếu không khóa CA đang unseal có thể bị ghi ra đĩa.
- Thư mục dữ liệu trong container là `/vault/file` (volume `vault_data`): đây là thư mục image Vault tự chown cho user `vault`; volume ở đường dẫn khác sẽ thuộc root và Vault không mở được `vault.db`.

## 0. Yêu cầu

- Docker Compose; `deploy/prod/.env` và `deploy/prod/ca.yaml` đã chuẩn bị theo đầu file `deploy/docker-compose.prod.yml`.
- Máy admin có shell vào host chạy compose. **Không có cổng 8200 trên host (R6-03)**: mọi lệnh `vault` chạy TRONG container `vault`
  qua `docker compose exec`. Không cần CLI `vault` trên host và không đặt `VAULT_ADDR` trên host. Đặt một lần (sh/bash):
  ```sh
  V="docker compose --env-file deploy/prod/.env -f deploy/docker-compose.prod.yml exec -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN vault vault"
  ```
  Dùng `$V <lệnh vault>` (vd `$V status`). `-e VAULT_TOKEN` (không gán giá trị) lấy token từ biến môi trường của host, nên token
  không nằm trong dòng lệnh; đọc bằng `read -rs VAULT_TOKEN` rồi `export VAULT_TOKEN` khi cần. `exec` không có `-T` nên có TTY:
  đủ cho `operator init` và `operator unseal` (nhập key khi được hỏi). Lệnh không cần TTY (đưa stdin từ file) thì thêm `-T`.

## 1. Khởi động Vault

```sh
docker compose --env-file deploy/prod/.env -f deploy/docker-compose.prod.yml up -d vault
docker compose --env-file deploy/prod/.env -f deploy/docker-compose.prod.yml ps vault   # healthy
$V status         # Initialized false, Sealed true là bình thường
```

Healthcheck dùng `/v1/sys/health?standbyok=true&sealedcode=200&uninitcode=200` nên **không đỏ** khi Vault chưa init hoặc đang sealed; nó chỉ đỏ khi tiến trình không trả lời.

## 2. Init (một lần duy nhất)

```sh
$V operator init -key-shares=5 -key-threshold=3
```

Lệnh in 5 unseal key và 1 initial root token **một lần duy nhất**, Vault không lưu lại bản rõ nào. Ngay lập tức:

- Chia 5 unseal key cho **ít nhất 3 người khác nhau** (hoặc 5 người), mỗi người một key, mỗi key cất ở nơi riêng (trình quản lý mật khẩu của từng người, két, bản in). Cần 3/5 key để unseal, nên không ai tự mở được một mình và mất 2 key vẫn còn mở được.
- **Không** lưu các key chung một chỗ, không commit vào repo, không dán vào chat/ticket/email, không để trong `.env`, không ghi vào log CI.
- Xóa output khỏi terminal và lịch sử shell (`history -c`, hoặc chạy lệnh trong shell tạm).
- Root token chỉ dùng trong các bước 4-6 rồi thu hồi (mục 7).

## 3. Unseal

Mỗi người giữ key nhập lần lượt (3 lần, mỗi lần một key khác nhau):

```sh
$V operator unseal         # nhập key khi được hỏi (không đưa key vào đối số lệnh); lặp 3 lần, mỗi lần một key
$V status                  # Sealed false
```

## 4. Cấu hình secrets engine, role, policy

```sh
read -rs VAULT_TOKEN && export VAULT_TOKEN   # initial root token, không ghi vào lịch sử shell
# Script chạy TRONG container vault (không có cổng trên host; stdin lấy từ file trên host). Đã kiểm tra chạy được bằng sh
# trong image trước đây; CHƯA kiểm chứng lại sau khi bỏ cổng (R6-03). Nếu sh của image không hỗ trợ pipefail, báo lại:
#   docker compose --env-file deploy/prod/.env -f deploy/docker-compose.prod.yml exec -T \
#     -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN vault sh -s < deploy/vault/setup.sh
```

`setup.sh` bật hai secrets engine `ssh-user` và `ssh-host`, để Vault sinh khóa EC P-256, tạo role `sshtrust-user`/`sshtrust-host` và policy `sshtrust-ca` (chỉ ký và đọc public key, không đọc/ghi khóa). Cuối script in public key User CA và Host CA. **Chạy một lần**: chạy lại sẽ lỗi vì mount đã tồn tại, và không bao giờ chạy lại `config/ca` với `generate_signing_key=true` trên Vault đang dùng (sẽ thay khóa CA).

Sửa `allowed_domains` của role `sshtrust-host` trong `setup.sh` cho đúng miền của bạn *trước khi* chạy.

**Chạy lại trên Vault đã có** (ví dụ để áp role đã thu hẹp, M3): `setup.sh` giờ idempotent. Mount đã có thì bỏ qua,
`config/ca` chỉ được ghi khi CA chưa có khóa (không bao giờ thay khóa CA), role và policy được ghi lại. Vẫn chạy
với `VAULT_TOKEN=<token có quyền>` trong môi trường host (`read -rs`), rồi dùng lệnh `exec -T ... vault sh -s < deploy/vault/setup.sh`
ở mục 4.

**Role nào cho phép gì** (đối chiếu với những gì CA gửi, xem chú thích đầu `setup.sh`):

- `sshtrust-user`: extension cho phép = `permit-pty,permit-agent-forwarding,permit-port-forwarding` (đúng `DefaultUserExtensions`
  của CA, không có X11); `max_ttl` = 8h khớp `policy.default_ttl`; `allow_user_key_ids` bắt buộc vì CA đặt `KeyID`
  (`<username>@<device-id>`, sshd log dựa vào định dạng này). Vault không ràng buộc được key id theo mẫu.
  `allowed_users "*"` còn lại vì principal có cả dạng `<server>:<account>` lẫn tên nhóm trần; kiểm soát principal nằm ở policy CA.
- `allowed_critical_options: source-address,force-command`: chứng chỉ workload (profil lệnh + IP nguồn, xem
  `docs/vi/dev/plans/agent-clients.md`) mang hai critical option này; CA gửi đúng chúng và từ chối chứng chỉ có tập khác yêu cầu.
  Giá trị rỗng nghĩa là Vault cho phép mọi critical option, nên KHÔNG để rỗng. Khi nâng Vault, kiểm lại hành vi này.
- `default_extensions: {}` (L8 của rà soát): Vault không tự thêm extension. Mặc định `permit-pty` làm chứng chỉ khác tập
  CA đã yêu cầu, và CA sẽ từ chối. Workload không có PTY, nên extension đúng là tập CA gửi, không phải tập mặc định của Vault.
- `sshtrust-host`: `max_ttl` = 720h khớp mặc định `host_ttl`. Thu hẹp thêm theo hostname thật: liệt kê FQDN đúng trong
  `allowed_domains` và đặt `allow_subdomains=false` (chỉ khi mọi `policy.hosts`/`host_allow` là tên chính xác; mẫu glob cần `allow_subdomains`).

Nâng `policy.default_ttl` hoặc `policy.host_ttl` thì nâng `max_ttl` tương ứng cùng lúc; nếu không, Vault giới hạn TTL theo `max_ttl`.

## 5. Bật audit device

```sh
vault audit enable file file_path=/vault/logs/audit.log
```

Kiểm tra trước khi cấp chứng chỉ đầu tiên: `vault audit list` phải có `file/`. Log nằm trong volume `vault_logs`. Ghi lại mọi request tới Vault (giá trị nhạy cảm được băm HMAC). Nếu audit device không ghi được (đầy đĩa), Vault **từ chối request**, nên theo dõi dung lượng volume và xoay log (vd `logrotate` trên volume, rồi `kill -HUP` Vault: `docker compose ... kill -s HUP vault`).
Xem log: `docker compose --env-file deploy/prod/.env -f deploy/docker-compose.prod.yml exec vault tail -n 50 /vault/logs/audit.log`.

## 6. Lấy public key CA và token cho CA

**Public key** (public, không bí mật). Cách chuẩn là lấy qua CA của SSHTrust sau khi CA chạy (`GET /v1/ca/user.pub`, xem `deploy/README-node.md`); cũng đọc trực tiếp từ Vault được:

```sh
vault read -field=public_key ssh-user/config/ca    # User CA: sshd TrustedUserCAKeys
vault read -field=public_key ssh-host/config/ca    # Host CA: dòng known_hosts "@cert-authority"
```

Cách cấu hình `TrustedUserCAKeys`, ghim vân tay và `known_hosts` cho host CA: xem `deploy/README-node.md` (không lặp lại ở đây).

**Token cho CA** (không dùng root token). Tạo token orphan, periodic, chỉ có policy `sshtrust-ca`:

```sh
vault token create -orphan -policy=sshtrust-ca -period=768h -display-name=sshtrust-ca -field=token
```

- Đặt giá trị vào `deploy/prod/.env`: `SSHTRUST_VAULT_TOKEN=<token>` (file này bị `.gitignore`; quyền `chmod 600`).
- `-orphan`: token không chết khi token cha bị thu hồi (vd khi thu hồi root token ở mục 7).
- **Không dùng `-no-default-policy`.** CA tự gia hạn token bằng `auth/token/renew-self` (và `lookup-self`), hai quyền này nằm trong policy `default`. Token tạo với `-no-default-policy` bị 403 ở `renew-self` nên không tự gia hạn được và sẽ chết sau một chu kỳ. Policy `sshtrust-ca` không cần sửa gì thêm.
- `-period=768h` (32 ngày): token periodic không có hạn tối đa, nhưng **mỗi lần gia hạn mới sống thêm đúng một chu kỳ, và nếu không gia hạn trong chu kỳ thì chết**. Vẫn nên giữ 768h: lúc CA tắt bảo trì (CA không chạy thì không ai gia hạn) token vẫn sống đủ lâu, và Vault sealed một thời gian cũng không làm token chết (xem mục 8).

**CA tự gia hạn token (không cần cron hay `vault token renew`).** Hành vi của CA:

- Lúc khởi động CA gọi `lookup-self`. Thành công: log INFO `vault token renewal enabled` (kèm `periodic`, `full_ttl`, `ttl`, `expires_at`, `next_renewal_at`, `max_expires_at` nếu có). Thất bại (403 hoặc Vault sealed): log ERROR `vault token lookup-self failed; token renewal not started yet, retrying ...` rồi thử lại, không thoát.
- Lịch: gia hạn khi thời gian còn lại của token xuống khoảng một nửa TTL đầy đủ. Với `-period=768h` là khoảng 384h (16 ngày) một lần. CA khởi động khi token còn dưới một nửa thì gia hạn ngay. Mỗi lần thành công: INFO `vault token renewed`.
- Gia hạn lỗi (Vault sealed trả 503, mạng, 403): thử lại với backoff 30s, 1m, 2m, 4m, tối đa 5m (không bao giờ quá nửa thời gian còn lại của token). Mỗi lần lỗi ghi ERROR `vault token renewal failed; retrying...` kèm `err`, `attempt`, `retry_in`, `token_remaining_estimate`, `token_expires_at`; khi khôi phục ghi INFO `vault token renewal recovered`. Tiến trình không thoát.
- Không chạy vòng lặp gia hạn, chỉ ghi WARN: root token (`vault token is a root token: not renewing it; ...`; không dùng root cho CA), token không hết hạn (`vault token never expires`), token non-renewable (`vault token is not renewable ...`).
- Token có `explicit_max_ttl`: WARN `approaches its explicit max TTL` khi còn dưới 7 ngày; chạm trần thì WARN `vault token reached its maximum TTL...` rồi dừng gia hạn (phải xoay token). Token theo lệnh ở trên không có max TTL.
- Token chết vĩnh viễn (hết hạn, bị revoke): mọi lần ký bị Vault từ chối 401/403. Client nhận HTTP 500 chung; log CA có ERROR `vault rejected the CA token...` (tối đa 1 lần/phút) kèm gợi ý xoay token, và vòng lặp gia hạn ghi ERROR khoảng 5 phút/lần. Xử lý: xoay token (bên dưới); CA chỉ đọc token lúc khởi động nên vẫn cần `up -d ca`.

**Theo dõi.** `/healthz` của CA **không** phản ánh trạng thái token (chủ đích), nên theo dõi bằng log CA (`docker compose ... logs ca`). Đặt cảnh báo trên:

- ERROR có msg bắt đầu `vault token renewal failed`, `vault token lookup-self failed`, `vault rejected the CA token`;
- mọi dòng WARN có `vault token`.

Kiểm tra tay (token CA đặt trong `VAULT_TOKEN` của host, xem mục 0): `$V token lookup` (xem `ttl`; sau lần gia hạn đầu `ttl` quay về 768h).

**Thay token env bằng file hoặc AppRole (hướng dẫn; CA hiện chưa hỗ trợ):** CA hiện đọc token CHỈ từ biến môi trường
`SSHTRUST_VAULT_TOKEN` (`cmd/sshtrust-ca/main.go`), nên `.env` vẫn là nơi chứa token. Để giảm rủi ro lộ qua `.env`/`docker inspect`:

- Ngắn hạn, không đổi code: đưa token vào file có quyền 600 ngoài repo, rồi trong compose dùng `secrets:` mount tại `/run/secrets/`
  và đặt `entrypoint` là `sh -c 'SSHTRUST_VAULT_TOKEN=$(cat /run/secrets/vault_token) exec sshtrust-ca -config /etc/sshtrust/ca.yaml'`.
  Cách này CHƯA kiểm chứng trong repo (cần thử trên môi trường thật trước khi dùng).
- Bền vững: AppRole (`role_id` + `secret_id` đọc từ file, CA tự đăng nhập và gia hạn). Cần ca-backend thêm đường đăng nhập
  AppRole vào `internal/ca`/`cmd/sshtrust-ca`; việc này chưa có. Khi làm, policy `sshtrust-ca` và cấu hình periodic giữ nguyên.

Dù dùng cách nào, bật audit device (mục 5) và thu hồi token cũ khi đổi.

**Xoay token** (cách không đổi): tạo token mới như trên, cập nhật `.env`, rồi `docker compose ... up -d ca` (tạo lại container CA để nạp env mới; CA đọc token lúc khởi động) và `vault token revoke <token cũ>`.

- Token không thể xem lại sau khi tạo; mất thì tạo cái mới (key CA không đổi).

Áp cấu hình và khởi động CA:

```sh
cp configs/ca.prod.example.yaml deploy/prod/ca.yaml    # signer.vault.addr: http://vault:8200 (đã mặc định)
docker compose --env-file deploy/prod/.env -f deploy/docker-compose.prod.yml up -d
```

## 7. Thu hồi root token

Sau khi cài đặt xong:

```sh
vault token revoke -self      # với VAULT_TOKEN là initial root token
unset VAULT_TOKEN
```

Cần quyền root lại (đổi policy, role, ...): tạo root token tạm bằng unseal key (cần 3/5 người), dùng xong thu hồi ngay:

```sh
vault operator generate-root -init                 # in Nonce và OTP; giữ OTP
vault operator generate-root -nonce=<nonce>        # mỗi người nhập key của mình (3 lần)
vault operator generate-root -decode=<encoded_token> -otp=<otp>    # ra root token
# ... làm việc ... rồi: vault token revoke -self
```

## 8. Khởi động lại và reboot: phải unseal lại

Vault luôn **sealed** sau mỗi lần container/host khởi động lại (khóa giải mã nằm ở các unseal key, không lưu trên đĩa). `restart: unless-stopped` chỉ đưa Vault lên chứ không mở khóa.

Hệ quả với CA: lúc khởi động `cmd/sshtrust-ca` gọi Vault để đọc public key và **thoát lỗi (fatal) nếu Vault sealed hoặc không trả lời**. Compose không chặn CA bằng `depends_on` vào Vault, nên sau reboot CA sẽ thoát rồi được `restart: unless-stopped` khởi động lại liên tục tới khi bạn unseal (3 người nhập key); sau đó CA tự lên ở lần thử kế tiếp, không cần thao tác thêm. Trong lúc Vault sealed: không cấp được chứng chỉ mới; chứng chỉ đang có vẫn dùng được tới khi hết hạn; node vẫn kéo KRL/principals từ CA nếu CA đang chạy (khi CA thoát lỗi thì node giữ nguyên trạng thái cũ). Nếu Vault bị sealed khi CA đang chạy, CA không thoát nhưng mọi lần ký lỗi tới khi unseal. Vòng gia hạn token của CA (mục 6) ghi ERROR `vault token renewal failed; retrying...` trong lúc sealed và tự phục hồi sau khi unseal (INFO `vault token renewal recovered`), không cần khởi động lại CA. Token chỉ chết nếu Vault sealed quá thời gian còn lại của token: với period 768h và lịch gia hạn mỗi ~16 ngày, token luôn còn ít nhất 16 ngày sau lần gia hạn gần nhất, nên gần như không xảy ra trừ khi Vault sealed kéo dài hàng tuần (khi đó phải xoay token theo mục 6).

Cách giảm tác động:
- Giữ runbook unseal thủ công và danh sách người giữ key luôn cập nhật; tránh reboot host ngoài giờ.
- Cảnh báo (monitor) khi `vault status` báo sealed hoặc `/v1/sys/health` trả 503.
- Auto-unseal bằng cloud KMS/HSM (stanza `seal` trong `vault.hcl`) là việc sau; cần chuyển sang cấu hình có seal và migrate bằng `vault operator unseal -migrate`.

## 9. Backup

Dùng snapshot raft (chạy khi Vault đã unseal, cần token có quyền; dùng root tạm theo mục 7 hoặc token backup riêng):

```sh
vault operator raft snapshot save snapshot-$(date +%F).snap
# Hoặc không cần CLI trên host (ghi ra stdout rồi lưu về host):
docker compose --env-file deploy/prod/.env -f deploy/docker-compose.prod.yml exec -T \
  -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN vault \
  vault operator raft snapshot save /dev/stdout > snapshot-$(date +%F).snap
chmod 600 snapshot-*.snap
```

- Snapshot chứa khóa CA, mã hóa bằng chính unseal key: **ai có snapshot + đủ 3 unseal key là có khóa CA**. Lưu snapshot ở nơi riêng, tách khỏi nơi giữ unseal key và khỏi host chạy Vault (kho đã mã hóa, quyền truy cập hạn chế). Không đưa vào repo.
- Backup định kỳ (hằng ngày) và sau mỗi thay đổi role/policy. Thử khôi phục định kỳ trên Vault tạm: `vault operator raft snapshot restore <file>` (cần unseal key lúc init của snapshot).
- Không backup bằng cách sao chép thô volume `vault_data` khi Vault đang chạy.

## 10. Rủi ro: mất unseal key

Mất từ 3 unseal key trở lên (không còn đủ 3/5) = **mất vĩnh viễn khả năng mở Vault và khóa CA**, kể cả khi còn snapshot. Cách xử lý duy nhất: dựng Vault mới (init lại, chạy `setup.sh` để sinh khóa CA mới), rồi **phát hành lại niềm tin CA**: cập nhật `TrustedUserCAKeys` trên toàn bộ node/server, cập nhật `@cert-authority` ở máy khách cho Host CA, cấp lại mọi chứng chỉ. Trong thời gian đó không ai đăng nhập được bằng chứng chỉ. Vì thế: giữ key đủ chỗ (mục 2), kiểm tra định kỳ rằng từng người còn key (diễn tập unseal trên bản khôi phục).
Nghi lộ key hoặc đổi người giữ key: `vault operator rekey` (cần 3/5 key hiện tại) để sinh bộ key mới.

## Dùng Vault bên ngoài thay vì trong compose

- Xóa service `vault`, volume `vault_data`/`vault_logs` khỏi `deploy/docker-compose.prod.yml` (hoặc không `up` service này), và không dùng `vault.hcl`.
- Trong `deploy/prod/ca.yaml` đặt `signer.vault.addr: "https://vault.example.net:8200"`. Địa chỉ phải là HTTPS với chứng chỉ mà **root CA hệ thống của image CA tin cậy** (CA công khai); CA không có tùy chọn CA cert riêng.
- Chạy `setup.sh` (mục 4) và tạo token (mục 6) trên Vault đó; mọi mục khác về unseal, audit, backup áp dụng theo cách vận hành của Vault ngoài.
