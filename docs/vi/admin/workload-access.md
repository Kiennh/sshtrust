# Workload access: SSH cho runner CI/CD và agent AI

Dành cho quản trị viên. Thiết kế đầy đủ và lý do: [plans/agent-clients.md](../dev/plans/agent-clients.md). Khóa, attestation, luật `prod`: [dev/keys.md](../dev/keys.md).

**Workload** là bên cần SSH sang server khác để chạy lệnh mà không có người ngồi trước máy: runner CI/CD (GitHub, GitLab) hoặc agent AI. Workload không dùng khóa dài hạn: mỗi lần chạy nó lấy token ngắn hạn của nền tảng, sinh một khóa P-256 tạm trong bộ nhớ và xin chứng chỉ SSH sống tối đa 15 phút.

## 1. Nguyên tắc cần nhớ

- **Mọi quyết định là của admin, bằng tay trên portal.** Không có đường tự duyệt (không cờ cấu hình, không duyệt theo luật, không duyệt bởi bot hay workload khác). Workload (kể cả agent AI) chỉ *xin*; chữ nó gửi (tên, mô tả, `owner`, `reason`) là dữ liệu không tin cậy.
- **Quy định vận hành:** không dùng agent AI cầm token admin hay điều khiển trình duyệt đã đăng nhập để bấm duyệt thay mình. CA không phân biệt được việc này; nó chỉ ép được token người, đăng nhập mới và ghi rõ ai duyệt.
- **Một mục quyền = server + account + profile lệnh + TTL + IP nguồn.** Chứng chỉ mang `force-command` và `source-address`, sshd tự ép.
- **Hết hạn xem lại thì đóng, không tự gia hạn.** Khi workload quá `review_due` (mặc định 90 ngày), mọi mục đã duyệt về `pending`; phải duyệt lại (phiếu mới, digest mới).

## 2. Cấu hình CA (`workload:`)

Mặc định tắt (`enabled: false`). Mẫu có chú thích trong `configs/ca.dev.yaml`. Nạp cấu hình nghiêm ngặt: khóa lạ (kể cả `auto_approve`) bị từ chối.

```yaml
workload:
  enabled: true
  max_ttl: 15m
  max_token_age: 10m
  max_servers: 20
  sensitive_approvals: 1     # 1 = một admin duyệt, có ghi danh tính; đặt 2+ nếu cần chặt hơn
  review_days: 90
  max_pending: 50
  pending_ttl: 168h
  requests_per_minute: 30    # mỗi workload, mỗi replica
  issuers:
    - name: github
      kind: github           # github | gitlab | kubernetes | oidc | keycloak
      issuer: https://token.actions.githubusercontent.com
      audience: sshtrust-ca
      require_claims: { repository_owner: evgcorp }
```

Ràng buộc khi nạp: `issuer` phải `https`; kind đa tenant (`github`, `gitlab`, `oidc`) bắt buộc `require_claims`; issuer `keycloak` phải là service account và `audience` khác `keycloak.audience`; `sensitive_approvals >= 1`. Issuer chỉ thêm được ở YAML, không thêm được từ portal.

Vault: role ký user phải cho phép `force-command,source-address` và có `default_extensions` rỗng (xem `deploy/vault/README.md`).

## 3. Đăng ký và duyệt

1. **Workload tự đăng ký:** `sshtrust workload enroll --name web-deploy --kind ci --owner <user> --request "server=web-stg-1 account=deploy profile=deploy-web ttl=5m reason='...'"`. CA xác minh token (issuer, chữ ký, `aud`, `exp`, tuổi `iat`, `require_claims`) rồi tạo hồ sơ `pending`. Phản hồi lỗi cho yêu cầu không hợp lệ cố ý chung (`access_request_invalid`); chi tiết nằm ở audit. Hoặc **admin đăng ký trước** ở portal (Workloads → Đăng ký workload).
2. **Duyệt** ở portal (cần đăng nhập mới). Màn hình tách khối *Đã xác minh bởi CA* (issuer, `sub`, claim ghim, ảnh chụp claim) với khối *Lời khai của workload* (hiển thị như chữ thường, đã làm sạch). Xem kỹ profile (argv, tham số, regex), server (đánh dấu prod/root), TTL, IP nguồn.
3. Admin **chỉ được thu hẹp** khi duyệt (bớt server, giảm TTL, đặt hạn, siết CIDR), không mở rộng.
4. **Mục nhạy cảm** (server `prod`, account `root`, mẫu `policy.sensitive`; CA tự tính): chỉ nhắm `server` tường minh, bắt buộc profile cố định (không shell), ghim workflow trong claim, ghi chú giải thích ≥ 10 ký tự, và đủ `sensitive_approvals` phiếu. Thiếu `source_cidrs` vẫn duyệt được nhưng chứng chỉ không khóa theo IP; portal cảnh báo. Nên dùng runner tự dựng hoặc IP ra cố định cho prod.
5. Mỗi phiếu ghi tên admin, giờ, digest nội dung đã xem, ghi chú. Tự duyệt (người tạo hoặc `owner` duyệt) bị đánh dấu `self_approved`; với `sensitive_approvals >= 2` không tính phiếu tự duyệt và hai phiếu phải từ hai admin khác nhau.

## 4. Profile lệnh

Mục quyền chỉ cho chạy một **profile** (`/v1/admin/exec-profiles`): `argv` cố định với placeholder `{param}`, tham số có `enum` hoặc `regex` (neo toàn chuỗi), `max_runtime`. Profile bất biến: sửa = phiên bản mới, và mục quyền ghim `profile_version` nên chuyển sang phiên bản mới là một lần duyệt mới. Regex quá rộng (`.*`) tương đương shell từ xa; portal cảnh báo. Node từ chối giá trị tham số bắt đầu bằng `-`.

Trên server: `sshtrust-node exec <profile>@<version>` đọc `/etc/sshtrust/exec.d/` (node tự đồng bộ từ CA, chỉ profile của server đó), chạy `execve` không shell, giới hạn `max_runtime`, ghi JSON vào journald: một dòng `outcome=start` TRƯỚC khi chạy (không ghi được thì lệnh không chạy) và một dòng kết thúc (`ran`, `interrupted` khi node nhận SIGHUP/SIGINT/SIGTERM, hoặc từ chối). Bộ lọc log phải chấp nhận cả `start` và `interrupted`. Dòng này đối chiếu được với `Accepted publickey ... ID wl-<tên>@<fp16> (serial N)` của sshd.

**Cảnh báo:** `ForceCommand` trong `sshd_config` (kể cả trong khối `Match`) ghi đè `force-command` của chứng chỉ. Kiểm bằng `sshtrust-node check-sshd` (daemon cũng cảnh báo khi khởi động; chỉ phát hiện, không chặn). `check-sshd [-accounts deploy,ops]` đọc `Include` theo `/etc/ssh`, dùng `sshd -T` khi chạy được, và cảnh báo thêm `PermitUserRC yes`, `PermitUserEnvironment yes`, `AcceptEnv` ngoài `LANG`/`LC_*` (installer đặt `PermitUserRC no`). Tài khoản `deploy`/`ops` tạo bằng `deploy/workload/setup-accounts.sh`.

**pty:** chỉ profile khai `pty: true` mới được cấp `permit-pty`; node từ chối terminal nếu profile không khai pty. Lệnh có terminal có thể tương tác nên CA không cho pty ở mục nhạy cảm. `force-command` trong chứng chỉ là `/usr/local/bin/sshtrust-node exec <profile>@<version>` (đường dẫn tuyệt đối; chứng chỉ cấp trước đó giữ dạng cũ tới khi hết hạn).

## 5. Phía workload

```
sshtrust workload enroll|status|ssh|cert
sshtrust workload ssh --access web-deploy-staging web-stg-1 -- web v1.2.3
```

Nguồn token tự nhận biết: GitHub (`ACTIONS_ID_TOKEN_*`, audience `sshtrust-ca`), GitLab (`SSHTRUST_ID_TOKEN`), file (`SSHTRUST_ID_TOKEN_FILE`, Kubernetes projected token), Keycloak client credentials (`SSHTRUST_KEYCLOAK_CLIENT_ID`, `SSHTRUST_KEYCLOAK_CLIENT_SECRET_FILE` mode 0600, `SSHTRUST_KEYCLOAK_TOKEN_URL`). Chỉ HTTPS. `--json` in một object; mã thoát: 0 ok, 1 lỗi khác, 2 dùng sai, 10 chờ duyệt, 11 bị từ chối/tạm ngưng, 12 hết hạn hoặc quá hạn xem lại, 13 lỗi token, 14 ssh lỗi, 15 CA từ chối yêu cầu, 16 thử lại sau. `workload ssh` chưa hỗ trợ Windows. Mẫu workflow GitHub/GitLab: `deploy/workload/examples/`.

## 6. Vận hành

- **Cắt nhanh:** Workloads → *Tạm ngưng* hoặc *Thu hồi chứng chỉ* (không cần đăng nhập mới; đưa chứng chỉ còn hạn vào KRL). Thu hồi mục quyền thu hồi mọi chứng chỉ còn hạn của workload. Gỡ server khỏi nhóm/tag cũng thu hồi chứng chỉ liên quan.
- **Đăng nhập mới bắt buộc:** đăng ký trước, duyệt, tạo mục, bỏ tạm ngưng, xóa, tạo phiên bản profile.
- **Audit:** `workload.enroll|create|update|suspend|resume|delete|revoke_certs`, `workload.access.create|approve|reject|revoke|expire`, `exec_profile.create`; `cert.issue` mang `via=workload`, workload, mục quyền, claim đã xác minh của lần chạy.
- Giới hạn tốc độ tính theo từng replica CA. Runbook chi tiết (tạm ngưng, thu hồi, xoay secret agent): `deploy/README-workload.md`.

## 7. Giới hạn đã biết

- Không có "một lần" nghiêm ngặt: chứng chỉ dùng được nhiều kết nối trong TTL (≤ 15 phút). Chặt hơn cần gateway (chưa có).
- Một admin duyệt sai hoặc bị chiếm tài khoản cấp được cả mục nhạy cảm khi `sensitive_approvals: 1`; giảm nhẹ bằng đăng nhập mới, ghi chú bắt buộc, audit, hoặc đặt 2.
- Chưa có thông báo ra ngoài portal; portal hiện số mục chờ duyệt.
- Tính năng nhạy cảm (prod/root) chỉ nên bật sau khi hoàn tất rà soát bảo mật toàn bộ (GĐ 5 của kế hoạch).
