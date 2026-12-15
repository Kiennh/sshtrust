# Workload access trên server (runbook cho quản trị viên và node-devops)

Thiết kế, ranh giới tin cậy và API: [docs/vi/dev/plans/agent-clients.md](../docs/vi/dev/plans/agent-clients.md).
File này chỉ nói việc làm trên server và trên vận hành. Đây là phần của `sshtrust-node` (tùy chọn, như mọi tính năng node).

## 1. Ý tưởng trên server

Workload (runner CI, agent AI) không có khóa SSH dài hạn. Nó xin **chứng chỉ ngắn hạn** cho một **mục quyền** đã được admin
duyệt. Chứng chỉ mang:

- `force-command = sshtrust-node exec <profile>@<version>`: sshd chỉ chạy profile đó, không shell;
- `source-address` (nếu mục quyền có CIDR): sshd từ chối kết nối từ IP khác;
- principal `<server>:<account>`, `KeyID = wl-<workload>@<fp16>`.

`sshtrust-node exec` đọc profile từ `/etc/sshtrust/exec.d/<profile>@<version>.json` (root sở hữu, không ghi cho người khác),
kiểm tham số theo profile, chạy argv bằng `execve` (không qua shell) và ghi **một dòng JSON vào journald**
(`event`, `outcome`, `user`, `client` = "ip port", `profile`, `argv`, `exit_code`, `duration_ms`). `client` khớp dòng
`Accepted publickey for <account> from <ip> port <port> ... ID wl-...` của sshd, nên hai dòng đối chiếu được với nhau.

## 2. Cài đặt trên server

1. Cài hoặc nâng `sshtrust-node` như bình thường (`install-node.sh`). Unit mẫu `deploy/sshtrust-node.service` đã có
   `/etc/sshtrust/exec.d` trong `ReadWritePaths`; installer tạo thư mục này trước khi chạy trial sync.
2. Node đồng bộ profile cùng vòng với principals (`GET /v1/node/exec-profiles`, node token). Khi CA tắt workload
   (`workload.enabled` = false, CA trả 404), node **xóa** các profile cũ: không profile nào chạy được. Lỗi mạng/5xx thì giữ nguyên file.
3. Tạo tài khoản đăng nhập không tương tác (xem mục 3):
   `sudo sh deploy/workload/setup-accounts.sh deploy ops`
4. Kiểm sshd (xem mục 4): `sudo sshtrust-node check-sshd` phải thoát 0.

## 3. Tài khoản `deploy` và `ops`

- Shell `/bin/sh` (không `nologin`: sshd chạy force-command qua shell đăng nhập), **trường mật khẩu `*`**, không `authorized_keys`
  (`AuthorizedKeysFile none` trong drop-in sshtrust). **Không khóa bằng `usermod -L` / `passwd -l`**: OpenSSH từ chối mọi đăng
  nhập vào tài khoản bị khóa, kể cả bằng chứng chỉ ("account is locked"). `setup-accounts.sh` đã đặt `*`.
- Không thuộc `sudo`, `wheel`, `admin`: script từ chối chạy nếu có.
- Quyền sudo **tối thiểu**, một file mỗi tài khoản: `/etc/sudoers.d/sshtrust-deploy`, `/etc/sudoers.d/sshtrust-ops`
  (mẫu trong `deploy/workload/sudoers/`). Sudo khớp đối số theo glob, không theo regex: không bao giờ cấp `*` cho đối số,
  không cấp shell, `env`, `find -exec`, trình soạn thảo, trình quản lý gói. Kiểm bằng `visudo -cf <file>`.
- Chỉ cấp những lệnh mà profile thực sự chạy. Thêm profile mới = thêm dòng sudo mới, do admin làm.

## 4. ForceCommand trong sshd phá force-command của chứng chỉ

Một `ForceCommand` trong `sshd_config` (toàn cục hoặc khối `Match`, kể cả trong `Include`) **ghi đè** force-command của chứng chỉ:
sshd chạy lệnh cấu hình thay vì profile. Đã kiểm trong e2e (`deploy/workload/e2e.sh`: lệnh cấu hình `overridden` thay cho profile).

- `sshtrust-node check-sshd [-config /etc/ssh/sshd_config]`: liệt kê từng `ForceCommand` (file, dòng, khối). Thoát 0 nếu không có, 1 nếu có, 2 nếu không đọc được cấu hình.
- Khi `sshtrust-node` khởi động, nó ghi cảnh báo (`ForceCommand in sshd configuration overrides workload force-command`) vào log.
- Installer in dòng `!` trong bước kiểm cuối nếu `check-sshd` không sạch.

Xử lý: xóa `ForceCommand`, hoặc chuyển các account workload ra khỏi khối `Match` đó. Không cấp quyền dựa vào `ForceCommand` của sshd.

## 5. Vault (CA ký chứng chỉ qua Vault)

Role `sshtrust-user` (`deploy/vault/setup.sh`) phải có:

- `allowed_critical_options: "source-address,force-command"` (không để rỗng: rỗng nghĩa là cho mọi critical option);
- `default_extensions: {}` (L8): CA so khớp extension với yêu cầu và từ chối chứng chỉ có extension thừa.

`setup.sh` ghi lại role mỗi lần chạy. Sau khi đổi, chạy lại `setup.sh` rồi thử cấp một chứng chỉ workload dev.

## 6. Dev: client Keycloak cho agent, và bật workload

- Realm dev (`deploy/keycloak/evg-dev-realm.json`) có client `sshtrust-agent-dev` (service account, `aud` = `sshtrust-workload`).
  Secret trong file là **chỉ dùng cho dev**, như các client dev khác. Không dùng chung client với node: CA cấm workload trỏ vào `node_client`.
- Khối `workload:` trong `configs/ca.dev.yaml` đang **chú thích** (mẫu). Lý do: issuer kind `keycloak` phải là `https`, còn Keycloak
  dev chạy `http://keycloak:8080`, nên CA từ chối khởi động nếu bật. Để thử, đưa Keycloak dev lên https (Caddy) rồi bỏ chú thích.
  Audience của issuer phải khác `keycloak.audience` (`sshtrust-ca`).
- Lấy token thử: `POST <issuer>/protocol/openid-connect/token` với `grant_type=client_credentials`, client `sshtrust-agent-dev`.
  CLI đọc cùng cấu hình qua `SSHTRUST_KEYCLOAK_CLIENT_ID`, `SSHTRUST_KEYCLOAK_CLIENT_SECRET_FILE` (file 0600),
  `SSHTRUST_KEYCLOAK_TOKEN_URL`.

## 7. Mẫu workflow

- `deploy/workload/examples/github-actions.yml`: job GitHub với `id-token: write`, không secret trong file.
- `deploy/workload/examples/gitlab-ci.yml`: job GitLab với `id_tokens` (`aud: sshtrust-ca`), CLI đọc `SSHTRUST_ID_TOKEN`.

Các file này là mẫu, **không** nằm trong `.github/workflows` của repo này (chúng sẽ chạy). Thay `SSHTRUST_CA` và tên server/account.
Lần đầu, `workload enroll` tạo hồ sơ `pending`: lệnh thoát với mã "đang chờ duyệt" cho tới khi admin duyệt trên portal.

## 8. Runbook vận hành

| Việc | Cách làm | Ghi chú |
| --- | --- | --- |
| Tạm ngưng một workload | Portal Workloads, hoặc `POST /v1/admin/workloads/{id}/suspend` | Cắt ngay; thu hồi chứng chỉ còn hạn vào KRL của CA (node đọc trong ~1 phút). |
| Thu hồi chứng chỉ đang sống | `POST /v1/admin/workloads/{id}/revoke-certs` | Thu hồi mọi chứng chỉ còn hạn của workload vào KRL; không đổi trạng thái workload hay mục quyền. |
| Thu hồi một mục quyền | `DELETE /v1/admin/workloads/{id}/access/{aid}` | Mục quyền đóng. Chứng chỉ không ghi mục quyền nên lệnh này thu hồi **mọi** chứng chỉ còn hạn của workload, không chỉ của mục này. |
| Gỡ một profile khỏi server | Không sửa profile: admin thu hồi mục quyền dùng nó | Node xóa file khi CA không còn liệt kê profile (đồng bộ cùng vòng principals). |
| Xoay secret của agent (dev/prod) | Keycloak: client `sshtrust-agent-*` → Credentials → Regenerate secret; cập nhật file secret ở CI/máy agent; xóa secret cũ khỏi kho | Token đã cấp sống tối đa 300 s (access.token.lifespan). Tạm ngưng workload trước nếu nghi ngờ bị lộ. |
| Kiểm một lần chạy | `journalctl -t sshtrust-node \| grep sshtrust-node.exec` và `journalctl -u ssh \| grep "Accepted publickey for <account>"` | Ghép theo `client` ("ip port") và thời gian. `ID wl-...` nằm ở dòng sshd. |
| Xác nhận không còn ForceCommand | `sshtrust-node check-sshd` | Thoát 1 nếu có; sửa theo mục 4. |

Lưu ý khi tắt cả tính năng: đặt `workload.enabled: false` trên CA. Node sẽ xóa profile ở vòng đồng bộ kế tiếp; chứng chỉ
đang sống vẫn hợp lệ tới hết TTL (≤ 15 phút), trừ khi đã thu hồi.

## 9. Kiểm chứng

- `make lint test` chạy test đơn vị: biên dịch profile, bind tham số, tách lệnh gốc, ownership, đồng bộ, sshd check.
- `make workload-e2e` (chạy tay, cần Docker và `make dev-keys`): sshd OpenSSH thật trong container, `sshtrust-node exec`,
  ssh client với chứng chỉ ký bằng khóa CA dev. Kiểm force-command, source-address, enum/regex/thừa/thiếu/ký tự lạ (không shell),
  `max_runtime`, file profile không thuộc root, ForceCommand ghi đè và `check-sshd`, và đối chiếu audit với dòng đăng nhập sshd.
  **Không bao phủ** CA cấp chứng chỉ từ token workload, token Keycloak và node đồng bộ profile từ CA thật (các phần này có test ở `internal/server` và `internal/node`).
