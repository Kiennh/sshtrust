# Kế hoạch: SSH cho agent tự động và runner CI/CD (workload access)

Trạng thái: **đã triển khai GĐ 0–3 (2026-12-15), còn GĐ 4 (tài liệu) và GĐ 5 (rà soát bảo mật toàn bộ trước khi bật mục nhạy cảm); thiết kế chốt O1–O5 ở mục 11** (viết lại ngày 2026-12-11 trên commit `edda513`, chỉnh lần 2 cùng ngày: đăng ký + phê duyệt + lệnh được phép + luật trong DB/portal; chốt O2–O4 theo phản hồi của chủ dự án: một admin duyệt là đủ, cần ghi rõ ai duyệt; bản đầu dùng bảng `agent_clients`, hàng đợi duyệt và Telegram, xem `git log -- docs/vi/dev/plans/agent-clients.md`).
Người thực hiện: lead điều phối các agent trong `.claude/agents/` theo CLAUDE.md; agent ghi mã không tự commit, lead giao `committer` qua khối "Yêu cầu commit".

## 1. Mục tiêu và nguyên tắc

Hai loại **workload** cần SSH sang server khác để chạy lệnh, không có người ngồi trước máy: runner CI/CD (build, triển khai) và agent AI chạy trên server/container.

1. **Danh tính là token ngắn hạn, không phải bí mật dài hạn.** Token OIDC của nền tảng (GitHub, GitLab, Kubernetes) hoặc token service account Keycloak. Khóa SSH là khóa P-256 tạm trong bộ nhớ cho mỗi lần chạy; "thiết bị" ở đây là **workload** (một pipeline, một agent), không phải một khóa.
2. **Đăng ký một lần, có người phê duyệt, có hạn xem lại.** Workload mới ở trạng thái `pending` cho tới khi admin duyệt trên portal. Danh tính được CA xác minh từ token (không tin lời khai).
3. **Quyền cụ thể đến từng lệnh.** Mỗi mục quyền = server + account + **profile lệnh** (bất biến, có phiên bản) + TTL + IP nguồn. Chứng chỉ mang `force-command` và `source-address` nên sshd tự ép.
4. **Một admin duyệt là đủ, nhưng phải biết rõ ai duyệt:** mọi mục quyền (kể cả prod, `root`) cần ít nhất 1 admin duyệt, đăng nhập mới. Mỗi phiếu ghi tên admin, nội dung đã xem (băm) và ghi chú; mục nhạy cảm thêm giải thích bắt buộc. Việc bấm duyệt là xác nhận đã hiểu rủi ro. Tổ chức muốn chặt hơn đặt `workload.sensitive_approvals: 2` (mục 5.1).
5. **Luật và profile nằm trong DB, sửa trên portal**; chỉ danh sách issuer tin cậy và các trần an toàn nằm trong YAML (không ai thêm được nguồn tin cậy từ portal).
6. **Truy vết đầy đủ:** mọi quyết định duyệt, ai duyệt, nội dung đã duyệt (băm), và mỗi lần cấp chứng chỉ truy được về một lần chạy CI.

### Vùng tin cậy: AI chỉ ở vùng yêu cầu, mọi quyết định và kiểm tra lại do admin làm bằng tay

| Vùng | Ai/cái gì ở đó | AI có mặt? |
| --- | --- | --- |
| **Yêu cầu (không tin cậy)** | workload: runner CI, agent AI; token, `name`/`description`/`owner`/`reason` do workload khai; `SSH_ORIGINAL_COMMAND` | **Có thể có.** Agent AI là bên *xin*; coi như có thể bị prompt injection hay bị chiếm. Mọi chữ nó gửi là dữ liệu không tin cậy |
| **Quyết định (con người)** | portal và `/v1/admin/*`: duyệt, từ chối, thu hẹp, thu hồi, tạm ngưng, xem lại đến hạn (`review_due`), tạo phiên bản profile, đọc audit | **Không.** Hoàn toàn thao tác bằng tay admin |
| **Thực thi (xác định)** | CA (`DecideWorkload`, `approved_digest`), sshd, `sshtrust-node exec` | **Không.** Chỉ luật xác định, không mô hình nào ra quyết định |

Quy tắc kéo theo (mỗi mục có test ở mục 10):
1. **Không có đường duyệt tự động.** Không cờ cấu hình, route hay vai trò nào cho phép "tự duyệt", duyệt theo luật, duyệt bởi bot hay bởi workload khác. Bản đầu cũng không có kênh duyệt ngoài portal (đã bỏ Telegram).
2. **Route quyết định chỉ nhận token người.** Dùng nguyên `authorizeAdmin` (`policy.CheckHumanIdentity`, thuộc `AdminGroup`, `azp` là client portal) cộng `s.fresh` (đăng nhập mới) cho `approve`/`reject`/thu hồi/tạo profile. Token service account, client credentials, token workload và token node/host đều bị 403 trên mọi route admin mới.
3. **Không có AI trong màn hình duyệt:** không tóm tắt, không "khuyến nghị duyệt", không điền sẵn ghi chú bằng mô hình; lời khai của workload hiển thị nguyên văn như dữ liệu (escape, cắt độ dài), không bao giờ là thứ để hệ thống khác đọc rồi hành động.
4. **Xem lại đến hạn cũng là việc của admin:** hết `review_due` hay `expires_at` thì mục quyền tự đóng, **không tự gia hạn** dù workload xin; chỉ admin duyệt lại (phiếu mới, digest mới) mới mở lại. Kiểm tra lại, thu hồi, đối chiếu audit là thao tác tay, không có tác vụ nền nào "tự kiểm" rồi mở quyền.
5. Admin không dùng agent AI cầm token admin để bấm duyệt thay mình: CA không phân biệt được người thật với trình duyệt/công cụ do AI điều khiển sau đăng nhập, nên đây là **quy định vận hành** (ghi ở runbook), được hỗ trợ bằng đăng nhập mới bắt buộc, danh tính người duyệt ghi lại, và `sensitive_approvals: 2` khi cần.

Đã bỏ so với bản trước: Telegram, hàng đợi `access_requests`/`once`/`window` riêng, client Keycloak do CA tạo cho từng agent, đăng ký khóa thiết bị và PoP thiết bị cho workload, sửa bảng `grants`. JIT được thay bằng mục quyền có hạn (`expires_at`) mà workload tự xin thêm và admin duyệt (mục 4.4).

Ngoài phạm vi: gateway ghi phiên (GĐ 4 của dự án), cắt phiên đang mở, thông báo đẩy ra ngoài portal (portal hiện số mục chờ duyệt; thêm kênh sau nếu cần), `once` nghiêm ngặt (thay bằng TTL ngắn + `force-command`).

## 2. Kết quả khảo sát (khóa thiết kế)

| # | Phát hiện | Hệ quả |
| --- | --- | --- |
| K1 | `/v1/ssh/sign` bọc `s.human` và đòi thiết bị đã duyệt với `OwnerSub == sub`; `authn` chỉ có một verifier Keycloak. | Route workload riêng, middleware xác thực nhiều issuer riêng; không đụng `sign` hiện có. |
| K2 | `policy.IsServiceAccount` nhận mọi client credentials; node/host chỉ dựa vào ánh xạ `node_client`/`policy.hosts`. | Token workload chỉ có hiệu lực ở route workload. Workload kind `keycloak` không được trỏ vào client đang là node, host, admin hay client người dùng (kiểm lúc đăng ký, lúc duyệt và lúc ký). Test chéo bắt buộc. |
| K3 | `internal/ca` có `UserCertRequest.SourceAddress` (local và Vault, có xác minh `critical_options` sau khi Vault ký), **chưa có `force-command`**, chưa luật nào gán `source-address`. | Thêm `ForceCommand` ở cả hai bộ ký và phần xác minh Vault; role Vault cho phép `force-command,source-address`. Là phần cài `source-address` mà gateway cũng cần. |
| K4 | Principal nhạy cảm (prod, `root`, mẫu `policy.sensitive`) đòi step-up MFA và khóa phần cứng; workload không có cả hai. | Không vá bằng "grant giả MFA". Thay bằng admin duyệt có danh tính ghi lại + ràng buộc bù trên mục quyền (mục 5). |
| K5 | `nodeEvents` xác minh `ssh.login` bằng tra serial + `key_id` trong `issued_certs`; `issued_certs.device_id` là TEXT NOT NULL, không còn khóa ngoại (migration 0011). | Chứng chỉ workload ghi vào `issued_certs` như cũ: log đăng nhập đã xác minh và KRL chạy nguyên. |
| K6 | Node lấy principal từ `GET /v1/node/principals`: mọi account của server đều có `<server>:<account>`, không phụ thuộc grant. | Node không đổi phần principal; quyền nằm ở việc CA có ký principal đó. Node chỉ cần thêm đồng bộ profile lệnh (mục 7). |
| K7 | Thao tác nguy hiểm đi qua `s.fresh` (`reauth.go`, `AdminReauthOps`, `TestReauthRequiredForEveryDangerousOp`); `openapi_test.go` đòi mọi route có trong `openapi.yaml`; đổi định dạng PoP = tăng hậu tố `-v1`; rate limit theo replica. | Mỗi `op*` mới vào danh sách + test; mỗi route vào openapi cùng commit; thông điệp PoP mới có test vector; trần giới hạn là theo replica. |
| K8 | Grant hiện có đã có mục tiêu `server`/`server_group`/`tag` (`TargetType`), phân giải lúc ký. CA gọi Keycloak Admin API bằng token của chính admin (`keycloak.admin_api`). | Mục quyền workload dùng lại các kiểu mục tiêu này, nhưng mục nhạy cảm chỉ cho `server` tường minh (mục 5). Kiểm `owner` là người dùng có thật qua tra cứu thư mục khi `admin_api` bật. |
| K9 | `CLAUDE.md` chưa gán `internal/keycloakadmin`, `internal/node` cho agent nào; số migration trống tiếp theo là `0019`. | Lead cập nhật bảng sở hữu ở GĐ 0; migration mới là `0019_workloads.sql`. |

## 3. Mô hình dữ liệu (migration `0019_workloads.sql`, chỉ thêm file mới)

```sql
CREATE TABLE workloads (
    id            TEXT PRIMARY KEY CHECK (id ~ '^[0-9a-f]{32}$'),
    name          TEXT NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,40}$'),
    kind          TEXT NOT NULL CHECK (kind IN ('ci','agent')),
    description   TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 1000),   -- lời khai, không tin cậy
    owner         TEXT NOT NULL DEFAULT '',          -- preferred_username của người chịu trách nhiệm
    issuer        TEXT NOT NULL,                     -- tên issuer trong cấu hình
    subject       TEXT NOT NULL,                     -- `sub` đã xác minh, khớp chính xác
    claims        JSONB NOT NULL DEFAULT '{}',       -- claim ghim thêm, khớp chính xác
    seen_claims   JSONB NOT NULL DEFAULT '{}',       -- ảnh chụp claim đã xác minh lúc đăng ký (danh sách trắng, đã làm sạch)
    source_cidrs  TEXT[] NOT NULL DEFAULT '{}',
    status        TEXT NOT NULL CHECK (status IN ('pending','active','suspended','rejected')),
    origin        TEXT NOT NULL CHECK (origin IN ('self','admin')),
    created_by    TEXT NOT NULL DEFAULT '',          -- admin tạo (origin admin) hoặc ''
    review_due    TIMESTAMPTZ,                       -- hết hạn thì phải duyệt lại
    last_seen_at  TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (issuer, subject)
);

CREATE TABLE exec_profiles (             -- bất biến: sửa = phiên bản mới
    name         TEXT NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,40}$'),
    version      INTEGER NOT NULL CHECK (version >= 1),
    description  TEXT NOT NULL DEFAULT '',
    argv         JSONB,                  -- ["/usr/local/bin/deploy","{service}","{version}"]; NULL = shell
    params       JSONB NOT NULL DEFAULT '{}',    -- {"service":{"enum":["web","api"]},"version":{"regex":"^v[0-9.]+$"}}
    pty          BOOLEAN NOT NULL DEFAULT false,
    max_runtime  INTEGER NOT NULL CHECK (max_runtime BETWEEN 1 AND 3600),
    created_by   TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (name, version)
);

CREATE TABLE workload_access (           -- mục quyền
    id             TEXT PRIMARY KEY CHECK (id ~ '^[0-9a-f]{32}$'),
    workload_id    TEXT NOT NULL REFERENCES workloads(id) ON DELETE CASCADE,
    name           TEXT NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,40}$'),
    target_type    TEXT NOT NULL CHECK (target_type IN ('server','server_group','tag')),
    server_id      TEXT, group_id TEXT, tag TEXT,           -- như grants; mục nhạy cảm chỉ 'server'
    account        TEXT NOT NULL,
    profile        TEXT,                                    -- NULL = shell tự do (chỉ dev/staging, không root)
    profile_version INTEGER,
    ttl_secs       INTEGER NOT NULL CHECK (ttl_secs BETWEEN 60 AND 900),
    source_cidrs   TEXT[] NOT NULL DEFAULT '{}',            -- bổ sung cho workloads.source_cidrs (giao)
    sensitive      BOOLEAN NOT NULL,                        -- do CA tính khi tạo, không do người gọi khai
    expires_at     TIMESTAMPTZ,                             -- NULL = đến hạn xem lại của workload (JIT = đặt hạn)
    reason         TEXT NOT NULL DEFAULT '' CHECK (length(reason) <= 500),   -- lời khai, không tin cậy
    status         TEXT NOT NULL CHECK (status IN ('pending','approved','rejected','revoked')),
    approved_digest TEXT NOT NULL DEFAULT '',               -- sha256 nội dung đã duyệt (mục 5.3)
    requested_by   TEXT NOT NULL,                           -- 'workload' hoặc username admin
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (workload_id, name)
);

CREATE TABLE workload_approvals (
    access_id   TEXT NOT NULL REFERENCES workload_access(id) ON DELETE CASCADE,
    admin_sub   TEXT NOT NULL,
    admin_name  TEXT NOT NULL,
    decision    TEXT NOT NULL CHECK (decision IN ('approve','reject')),
    note        TEXT NOT NULL DEFAULT '' CHECK (length(note) <= 500),
    digest      TEXT NOT NULL,                              -- nội dung admin đã nhìn thấy
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (access_id, admin_sub)                      -- mỗi admin một phiếu
);
```

Quy tắc store (`memory.go` và `postgres_*.go`, cùng bộ `store_test.go`):
- Duyệt là một giao dịch: đếm phiếu `approve` khác nhau, đủ `required` thì `pending → approved` có điều kiện trạng thái, ghi `approved_digest` và audit. Hai admin bấm cùng lúc thì không vượt/thiếu phiếu.
- Một phiếu `reject` từ bất kỳ admin hợp lệ chuyển mục sang `rejected`.
- Tạm ngưng, thu hồi, xóa workload/mục quyền/server/account: thu hồi chứng chỉ còn sống của workload (`RevokeCertsForOwner("workload:"+id)`) trong cùng giao dịch.
- Profile đã được mục quyền tham chiếu thì không xóa được; phiên bản không sửa được.

## 4. Luồng đăng ký, phê duyệt, sử dụng

### 4.1. Đăng ký workload mới (hai cách)

**A. Workload tự đăng ký** (agent hoặc pipeline lần đầu chạy):
1. `sshtrust workload enroll --name web-deploy --kind ci --owner kien --request "server=web-stg-1 account=deploy profile=deploy-web ttl=5m reason='...'"` lấy token và gọi `POST /v1/workload/enroll`.
2. CA xác minh token: issuer trong cấu hình, chữ ký, `aud`, `exp`, tuổi `iat`, và `require_claims` của issuer (ví dụ GitHub: `repository_owner = evgcorp`; bắt buộc để token của repo bên ngoài không tạo được hồ sơ chờ). `sub` và các claim danh sách trắng được ghi vào `seen_claims` là **đã xác minh**; `name`, `description`, `owner`, `reason` là **lời khai**.
3. CA tạo `workloads.status=pending` (nếu `(issuer, sub)` đã có thì trả hồ sơ cũ) và các mục quyền `pending`. CA tự tính `sensitive` từ server/account/profile, bỏ qua mọi cờ do client gửi. Trần `workload.max_pending` và rate limit theo issuer; hồ sơ `pending` quá `pending_ttl` (7 ngày) bị dọn.
4. Workload chưa thể xin chứng chỉ. `sshtrust workload status` (`GET /v1/workload/me`) cho biết `pending/active` và trạng thái từng mục quyền.

**B. Admin đăng ký trước** (nhập tay danh tính biết trước, ví dụ `sub` GitHub): portal Workloads → "Đăng ký workload": chọn issuer, `sub`, claim ghim, `owner`, loại. Hồ sơ vẫn `pending` cho tới khi có phiếu duyệt. Người tạo ghi vào `created_by`; nếu chính người đó duyệt thì phiếu và audit đánh dấu `self_approved` (hiện rõ trên portal), cùng tinh thần R5-02 ở `keys.md`.

### 4.2. Ai phê duyệt

| Loại mục quyền | Số phiếu `approve` (khác nhau) | Điều kiện người duyệt |
| --- | --- | --- |
| Không nhạy cảm (dev/staging, account thường, có profile hoặc shell dev) | 1 | admin (nhóm `admin_group`, token client portal), đăng nhập mới (`opApproveWorkloadAccess`) |
| Nhạy cảm (server `prod`, `root`, khớp `policy.sensitive`) | `workload.sensitive_approvals` (mặc định **1**; đặt 2 trở lên nếu tổ chức muốn) | như trên, **và** ghi chú giải thích ≥ 10 ký tự; phiếu hiển thị tên admin, giờ, digest. Admin duyệt hồ sơ do chính mình tạo hoặc là `owner` thì đánh dấu `self_approved` |

Danh tính người duyệt là yêu cầu cốt lõi: `workload_approvals` lưu `admin_sub` + `admin_name`; audit `workload.access.approve` nêu ai, lúc nào, `n/N` phiếu, `self_approved`; chứng chỉ phát sinh sau đó truy ngược được tới mục quyền và phiếu duyệt (`cert.issue` mang `access`, `approved_digest`). Khi `sensitive_approvals ≥ 2`, các phiếu phải từ admin khác nhau và không ai trong số đó là `self_approved`.

Duyệt hồ sơ workload (danh tính) và duyệt mục quyền là hai bước riêng: mục quyền chỉ hiệu lực khi workload `active`; workload `active` khi có ít nhất một mục quyền được duyệt đủ phiếu lần đầu. Admin **chỉ được thu hẹp** khi duyệt (bớt server, giảm TTL, thêm `expires_at`, siết CIDR, chọn profile hẹp hơn), không mở rộng; sau khi thu hẹp, các phiếu đã có tính lại theo nội dung mới (`digest` khác thì phiếu cũ không còn giá trị).

### 4.3. Thông tin phê duyệt (portal hiển thị để admin quyết định)

Màn hình duyệt chia hai khối tách bạch:

- **Đã xác minh bởi CA:** issuer, `sub`, claim ghim và ảnh chụp claim (repository, `job_workflow_ref`, `ref`, `run_id`…), thời điểm thấy gần nhất, IP nguồn của lần gọi đăng ký.
- **Lời khai của workload (không tin cậy, đã escape, cắt độ dài, đặt trong khối code, bidi/điều khiển bị loại):** tên, mô tả, `owner` khai, `reason`.

Cộng với: danh sách server sẽ được chạm (kèm env, đánh dấu prod/root), account, **nội dung chính xác của profile** (argv, tham số, regex, thời gian chạy tối đa, pty), TTL, CIDR, `expires_at`, cờ nhạy cảm và lý do cờ, các phiếu đã có (ai, lúc nào, ghi chú), các workload khác cùng `owner` hoặc cùng `sub`, cảnh báo nếu `sub` khớp tập "yếu" (ví dụ thiếu ghim workflow cho mục nhạy cảm).

Trước khi bấm duyệt, portal tóm tắt rủi ro bằng lời ("workload này sẽ chạy `<profile>` bằng account `<account>` trên `<server>` trong `<ttl>`"; mục nhạy cảm thêm "không có IP nguồn" nếu `source_cidrs` rỗng). Bấm duyệt là xác nhận đã hiểu. Ghi nhận khi duyệt: `workload_approvals` (admin, quyết định, ghi chú ≥ 10 ký tự cho mục nhạy cảm, `digest`), audit `workload.access.approve|reject` với `n/N` phiếu, `self_approved`, `via=portal`.

### 4.4. Chạy lệnh nào, và xin thêm quyền (JIT)

- Lệnh nào: **chỉ** profile gắn trong mục quyền. Chứng chỉ có `force-command = /usr/local/bin/sshtrust-node exec <profile>@<version>` (đường dẫn tuyệt đối, `api.NodeBinaryPath`); node đọc `SSH_ORIGINAL_COMMAND` (các token cách nhau bằng khoảng trắng, chỉ ký tự `[A-Za-z0-9._:/@=,+-]`), đối chiếu `params` theo thứ tự, chạy `execve` không qua shell. Ngoài profile thì sshd/node từ chối.
- Shell tự do (`profile` NULL, pty): chỉ dev/staging, không `root`, và bị đánh dấu rủi ro cao trên màn hình duyệt.
- Sửa profile = phiên bản mới (`opCreateExecProfileVersion`, đăng nhập mới). Mục quyền ghim `profile_version`; chuyển sang phiên bản mới là một lần duyệt mới (cùng số phiếu theo độ nhạy cảm), nên sửa profile không bao giờ âm thầm đổi thứ workload đã được phép chạy.
- JIT: workload gọi lại `enroll` với `--request` mới (hoặc admin thêm mục) → mục `pending` với `expires_at` do admin đặt lúc duyệt (ví dụ 2 giờ). Hết hạn thì mục tự đóng; chứng chỉ đã cấp sống tối đa TTL.
- Đến `review_due` (mặc định 90 ngày, `workload.review_days`) workload tự về `pending` để owner/admin xem lại.

### 4.5. Dùng hằng ngày

`sshtrust workload ssh --access web-deploy-staging web-stg-1 -- web v1.2.3`: token → khóa tạm → `POST /v1/workload/ssh/sign` → ssh-agent riêng → ssh với host cert tin qua Host CA. Mỗi lần ký ghi audit `cert.issue` (`via=workload`, workload, mục quyền, claim đã xác minh của lần chạy, server, profile, vân tay khóa).

## 5. Chính sách (`internal/policy/workload.go`, mọi thay đổi có test)

### 5.1. Cấu hình YAML (trần an toàn, không sửa được từ portal)

```yaml
workload:
  enabled: false
  max_ttl: 15m
  max_token_age: 10m
  max_servers: 20
  sensitive_approvals: 1          # mặc định 1: một admin duyệt, có ghi danh tính; 2+ nếu cần chặt hơn
  review_days: 90
  max_pending: 50
  pending_ttl: 168h
  requests_per_minute: 30        # mỗi workload, mỗi replica
  issuers:
    - name: github
      kind: github               # github | gitlab | kubernetes | oidc | keycloak
      issuer: https://token.actions.githubusercontent.com
      audience: sshtrust-ca
      require_claims: { repository_owner: evgcorp }   # bắt buộc với issuer đa tenant
    - name: agents
      kind: keycloak             # dùng keycloak.issuer; token phải là service account
      audience: sshtrust-ca
```

Kiểm tra nạp (sai là CA không khởi động): `issuer` là URL `https`, chỉ RS256/ES256, mỗi issuer verifier riêng; `kind` đa tenant (`github`, `gitlab`, `oidc`) bắt buộc `require_claims` không rỗng; `kind: github` cấm `sub` chứa `:pull_request` (áp ở đăng ký, duyệt và ký); `sensitive_approvals ≥ 1` (không WARN khi bằng 1: đã chốt ở O4); không thuật ngữ đại diện trong `sub` (`*?[`).

### 5.2. Quyết định cấp chứng chỉ

`DecideWorkload(cfg, tokenClaims, workload, access, servers, profile, now)`:
1. Workload `active`, chưa quá `review_due`; `(issuer, sub)` và `claims` ghim khớp chính xác (chuỗi; kiểu mảng/số không khớp); `require_claims` của issuer thỏa.
2. Mục quyền `approved`, chưa quá `expires_at`, `approved_digest` khớp băm tính lại từ nội dung hiện tại (DB bị sửa tay thì từ chối); `profile@version` còn tồn tại.
3. Mỗi server yêu cầu thuộc mục tiêu (phân giải lúc ký) và có `account`. **Mục không nhạy cảm không bao giờ cấp principal nhạy cảm, tính tại lúc ký** (server đổi env sang prod, tag mở rộng sang prod: principal đó bị loại, không cần ai nhớ gỡ).
4. Mục nhạy cảm: chỉ mục tiêu `server` tường minh, bắt buộc có profile (không shell) và profile **không pty** (W5-M3: lệnh có terminal có thể tương tác; từ chối ở tạo/enroll, duyệt và ký, không bao giờ cấp `permit-pty` cho mục nhạy cảm kể cả DB bị sửa tay; phiên bản profile có pty vẫn dùng được cho mục không nhạy cảm), claim ghim có `job_workflow_ref` hoặc tương đương; thiếu thì không thể duyệt (và nếu bằng cách nào đó lọt vào DB thì ký từ chối `workload_access_too_weak`). `source_cidrs` **không bắt buộc** (O3): rỗng thì chứng chỉ không có `source-address`, portal cảnh báo khi duyệt; khuyến nghị đặt khi runner có IP cố định. TTL ≤ `policy.sensitive_ttl`.
5. TTL = `min(ttl_secs, workload.max_ttl, hạn mục, hạn xem lại)`; `source-address` = CIDR giao nhau; extension chỉ `permit-pty` khi profile có pty và mục không nhạy cảm; không agent/port/X11 forwarding, không `permit-user-rc`.
6. Sau `RecordCert`, kiểm lại bằng một lần đọc mới (cùng mẫu `recheckIssuance`): nếu workload/mục vừa bị tạm ngưng, thu hồi hay đổi thì thu hồi serial vừa ký và trả `access_changed`. Lỗi ghi audit thì thu hồi serial, không trả chứng chỉ (fail-closed).

### 5.3. `approved_digest`

`sha256` của biểu diễn chuẩn (canonical JSON) gồm: workload id, issuer, subject, claim ghim, mục tiêu đã phân giải sơ bộ (loại + id), account, profile@version và nội dung profile, TTL, CIDR, `sensitive`, `expires_at`. Mỗi phiếu lưu digest mà admin đã xem; duyệt đủ khi đủ phiếu có **cùng** digest với nội dung hiện tại.

## 6. API (chủ hợp đồng: `ca-backend`; `internal/api/types.go` + `api/openapi.yaml`)

Phía workload (middleware `s.workloadAuth`, token nền tảng/Keycloak; không qua `s.auth`/`s.human`):

| Route | Mô tả |
| --- | --- |
| `POST /v1/workload/enroll` | đăng ký hoặc xin thêm quyền (mục 4.1, 4.4); không cấp gì |
| `GET /v1/workload/me` | trạng thái workload và các mục quyền (poll) |
| `POST /v1/workload/ssh/sign` | `{access, servers[], ssh_public_key, timestamp, proof}` → `{certificate, serial, principals, valid_until, user_ca, host_ca}` |

Phía admin (`s.admin`; nguy hiểm qua `s.fresh`):

| Route | Reauth |
| --- | --- |
| `GET /v1/admin/workloads?status=&kind=&owner=`, `GET /v1/admin/workloads/{id}` | không |
| `POST /v1/admin/workloads` (đăng ký trước) | `opCreateWorkload` |
| `PUT /v1/admin/workloads/{id}` (đổi mô tả/owner/CIDR; đổi issuer/sub/claim ghim đưa về `pending`) | `opUpdateWorkloadBinding` khi đổi danh tính, ngược lại không |
| `POST /v1/admin/workloads/{id}/suspend`, `/revoke-certs` | không (cắt nhanh, thu hồi chứng chỉ còn hạn vào KRL) |
| `POST /v1/admin/workloads/{id}/resume`, `DELETE /v1/admin/workloads/{id}` | `opResumeWorkload`, `opDeleteWorkload` |
| `POST /v1/admin/workloads/{id}/access` (thêm mục, `pending`) | `opCreateWorkloadAccess` |
| `POST /v1/admin/workloads/{id}/access/{aid}/approve` `{narrow:{…}, note}` | `opApproveWorkloadAccess` |
| `POST /v1/admin/workloads/{id}/access/{aid}/reject` `{note}`, `DELETE …/access/{aid}` (thu hồi) | không |
| `GET /v1/admin/exec-profiles`, `GET /v1/admin/exec-profiles/{name}` | không |
| `POST /v1/admin/exec-profiles/{name}/versions` | `opCreateExecProfileVersion` |

Phía node: `GET /v1/node/exec-profiles` (token node, `NodeOwnsServer`): chỉ các `profile@version` mà mục quyền `approved` nhắm tới server của node đó.

Proof-of-possession: `WorkloadSignMessage(timestamp, access, servers sắp xếp, fingerprint khóa)` với tiền tố `sshtrust-workload-sign-v1`, ký bằng chính khóa tạm sắp được chứng nhận; thêm vào `internal/api/testdata/pop_vectors.json`. `EnrollMessage` và `SignMessage` không đổi.

Chứng chỉ: principal `<server>:<account>` mỗi server; `KeyID = wl-<workload>@<fp16>` (`<fp16>` = 16 hex đầu SHA-256 khóa tạm, giữ dạng `<tên>@<mã>` mà log sshd và `nodeEvents` dựa vào); `issued_certs.owner_sub = workload:<id>`, `device_id = <fp16>`.

Audit mới: `workload.enroll|create|update|suspend|resume|delete|revoke_certs`, `workload.access.create|approve|reject|revoke|expire`, `exec_profile.create`; `cert.issue`/`cert.deny` mang `via=workload`. Claim ghi vào audit và `seen_claims` lấy từ danh sách trắng (`repository`, `run_id`, `job_workflow_ref`, `ref`, `sha`, `actor`, `pipeline_id`), làm sạch (điều khiển, bidi, độ dài) vì nhiều giá trị (tên nhánh) do người ngoài đặt.

## 7. Client, node, portal

- **`desktop-client`** (`cmd/sshtrust`, `internal/agent`): `sshtrust workload enroll|status|ssh|cert`. Nguồn token tự nhận biết: GitHub (`ACTIONS_ID_TOKEN_*`, `audience=sshtrust-ca`), GitLab (`SSHTRUST_ID_TOKEN`), file (Kubernetes projected token), Keycloak client credentials (secret từ file 0600, không dùng chung kho với token người dùng). Thứ tự khuyến nghị: token nền tảng > Keycloak `private_key_jwt` > client secret. Khóa tạm trong bộ nhớ, ssh-agent riêng (socket tạm 0700, cùng mẫu Secure Enclave ở `keys.md` mục 2.1), `ForwardAgent=no`, `BatchMode=yes`, `StrictHostKeyChecking=yes` với known_hosts dựng từ Host CA. Đầu ra `--json` và mã thoát ổn định (đang chờ duyệt, bị từ chối, hết hạn, token lỗi, ssh lỗi) để agent AI tự xử lý. Chỉ HTTPS, không cờ bỏ qua TLS.
- **`node-devops`** (`cmd/sshtrust-node`, `deploy/`): `sshtrust-node exec <profile>@<version>` (đọc profile từ `/etc/sshtrust/exec.d/`, đồng bộ qua `GET /v1/node/exec-profiles` cùng vòng đồng bộ principal; từ chối nếu thiếu profile hoặc phiên bản; `execve` không shell; giới hạn `max_runtime`; một dòng JSON vào journald với profile, argv, mã thoát, thời lượng để đối chiếu dòng `Accepted publickey ... ID wl-...@... (serial N)` của sshd). Account tự động (`deploy`, `ops`) là account riêng, sudo tối thiểu, không shell tương tác. Vault: role cho phép `force-command,source-address`. Realm dev: client service account cho agent; `configs/ca.dev.yaml` có issuer mẫu; mẫu workflow GitHub/GitLab; runbook (tạm ngưng workload, thu hồi, xoay secret agent).
- **`admin-portal`** (`web/admin`): trang **Workloads** (danh sách, huy hiệu số mục chờ duyệt, chi tiết hai khối đã xác minh / lời khai, phiếu duyệt, thu hẹp khi duyệt, tạm ngưng/thu hồi chứng chỉ, chứng chỉ gần đây qua `GET /v1/admin/certs`) và trang **Exec profiles** (xem, tạo phiên bản mới, xem mục quyền đang dùng). Chỉ gọi endpoint có trong openapi; mọi thao tác nguy hiểm đi qua `useDangerous`.

## 8. Giới hạn đã biết

- **Không có "một lần" nghiêm ngặt.** Chứng chỉ dùng được nhiều kết nối trong TTL (≤ 15 phút). Giảm nhẹ: khóa chỉ ở bộ nhớ job, `force-command`, `source-address`, thu hồi qua KRL. Chặt hơn cần gateway.
- **Runner IP động** (runner do GitHub/GitLab cung cấp) không đặt được `source_cidrs`; vẫn được mục nhạy cảm (O3) nhưng chứng chỉ không bị khóa theo IP, chỉ còn `force-command`, TTL ngắn, ghim workflow và thu hồi. Nên dùng runner tự dựng hoặc IP ra cố định cho prod khi có thể.
- **Agent AI bị chiếm quyền (prompt injection)** chỉ làm được trong mục quyền đã duyệt; nó có thể *xin thêm* quyền với `reason` thuyết phục, nhưng AI chỉ nằm ở vùng yêu cầu (mục 1): hồ sơ `pending` không cấp gì, lý do hiển thị như dữ liệu không tin cậy, và duyệt, kiểm tra lại là thao tác tay của admin, không có đường tự duyệt; mục nhạy cảm cần ghi chú giải thích và được ghi danh tính người duyệt (2 admin nếu tổ chức đặt `sensitive_approvals: 2`).
- **Không chặn kỹ thuật được admin dùng AI ở máy mình** (dán nội dung vào công cụ AI, hoặc để công cụ AI điều khiển trình duyệt đã đăng nhập). CA chỉ ép được: token người, đăng nhập mới, ghi rõ ai duyệt. Phần còn lại là quy định vận hành.
- **Mệt mỏi duyệt:** nhiều mục chờ có thể khiến admin bấm nhanh. Giảm nhẹ: thu hẹp-chỉ, digest buộc xem đúng nội dung, trần `max_pending`, `review_due`.
- Rate limit theo replica; đua giữa ký và thu hồi được đóng bằng kiểm lại sau `RecordCert` (mục 5.2.6).
- Kênh thông báo: chỉ portal; không có đẩy ra ngoài ở bản này.

## 9. Giai đoạn và phân việc

Nguyên tắc: hai agent ghi mã không chạy song song trên cùng thư mục; `ca-backend` đóng băng hợp đồng API trước khi `desktop-client`, `admin-portal`, `node-devops` bắt đầu. Mỗi giai đoạn kết thúc bằng `make lint test` xanh (web: `npm run lint && npm test && npm run build`) và "Yêu cầu commit" riêng; sửa lỗi là commit riêng.

| GĐ | Agent | Việc | Hoàn thành khi |
| --- | --- | --- | --- |
| 0 | lead | CLAUDE.md (bảng sở hữu K9, ghi chú `KeyID` workload); commit tài liệu (O1–O5 đã chốt ở mục 11) | tài liệu đã commit |
| 1 | `ca-backend` (opus) | Migration `0019`; registry (interface + memory + postgres + `store_test.go`); `ca.UserCertRequest.ForceCommand` (local, Vault, xác minh sau ký); `authn` nhiều issuer + `require_claims`; `config` `workload:`; `policy/workload.go` (+ digest); `types.go` + `openapi.yaml` (đóng băng) | policy/registry/ca có test; `TestOpenAPICoversRoutes` pass |
| 1t | `test-engineer` (haiku) | Bảng hành vi từ chối (mục 10) | test đỏ lộ bug mã bảo mật → trả `ca-backend` |
| 2 | `ca-backend` | Handler workload + admin + `node/exec-profiles`, `workloadAuth`, kiểm lại sau `RecordCert`, `op*` mới vào `reauth.go` + `TestReauthRequiredForEveryDangerousOp`, rate limit, dọn `pending`/hết hạn, e2e CA ↔ client ↔ sshd (`force-command` + `source-address`) | e2e pass |
| 2r | `security-reviewer` (opus, chỉ đọc) | K2/K4, confused deputy giữa issuer, `require_claims`, phiếu/digest/đua duyệt, tự duyệt, bypass `force-command`, nhiễm bẩn audit/portal | không còn mức cao |
| 3a ∥ 3b ∥ 3c | `desktop-client`, `admin-portal`, `node-devops` (sonnet) | Mục 7 (khác thư mục) | test/lint xanh; demo dev end-to-end |
| 4 | `ops-runner` + lead | `make lint test`, coverage; `docs/vi/admin/workload-access.md` (+ `en`); README gốc | tất cả xanh |
| 5 | `security-reviewer` | Rà toàn bộ trước khi bật mục nhạy cảm | báo cáo sạch |

## 10. Ma trận kiểm thử bắt buộc

- **Token/issuer:** sai `iss`/`aud`, hết hạn, `nbf` tương lai, `iat` quá cũ, `alg=none`, nhầm HS/RS, thiếu `sub`, issuer lạ, xoay JWKS; token GitHub của repo ngoài tổ chức bị `require_claims` chặn **trước** khi tạo hồ sơ chờ; `sub` `:pull_request` bị từ chối ở đăng ký, duyệt và ký.
- **Đăng ký:** trùng `(issuer, sub)`; vượt `max_pending`; client gửi `sensitive:false` cho server prod vẫn bị tính nhạy cảm; lời khai chứa markdown/HTML/bidi/điều khiển/quá dài; `owner` không tồn tại.
- **Không AI trong đường quyết định:** mọi route admin workload mới trả 403 với token service account/client credentials, token workload, node, host; không có đường để workload gọi `approve`/`reject`; không có cờ cấu hình auto-approve (test quét cấu hình và route); mục hết `review_due`/`expires_at` không tự mở lại khi workload gọi `enroll` lại; hiển thị lời khai chỉ qua escape, không có bước tóm tắt/khuyến nghị.
- **Duyệt:** tự duyệt (người tạo/owner/người yêu cầu); cùng admin bấm hai lần; hai admin đồng thời; đủ phiếu nhưng digest khác (admin A duyệt bản cũ, nội dung đổi); thu hẹp được, mở rộng bị từ chối; reject chặn; duyệt sau `pending_ttl`; mục nhạy cảm với `sensitive_approvals=1` (mặc định) cần ghi chú ≥ 10 ký tự và phiếu ghi đúng admin; tự duyệt đánh dấu `self_approved`; với `sensitive_approvals=2` thì tự duyệt không được tính và hai phiếu phải khác admin.
- **Chính sách:** mục không nhạy cảm + server đổi sang prod → principal bị loại; tag mở rộng sang prod; mục nhạy cảm dùng tag/group bị từ chối; không profile ở prod/root; mục nhạy cảm không `source_cidrs` vẫn cấp được (chứng chỉ không có `source-address`); `approved_digest` bị sửa tay trong DB → từ chối; `review_due` và `expires_at` qua hạn; TTL = min các trần.
- **Profile/lệnh:** profile bất biến; mục ghim `profile_version`; node chỉ nhận profile của server mình; `exec` từ chối ký tự lạ, thừa/thiếu tham số, regex/enum sai, không qua shell, vượt `max_runtime`.
- **Chứng chỉ (local và Vault):** đúng `force-command`, `source-address` (giao CIDR), extension đúng tập; Vault trả sai tùy chọn thì CA từ chối.
- **Chéo danh tính:** token người, node, admin, host, workload × mọi route; client của workload `keycloak` trùng `node_client` bị từ chối lúc đăng ký, duyệt và ký.
- **PoP:** khóa khác, `timestamp` cũ, đổi `access`/`servers` sau khi ký, test vector.
- **Thu hồi/đua:** tạm ngưng, thu hồi mục, xóa server/account → serial còn hạn vào KRL (Memory và Postgres); thu hồi đúng lúc đang ký → serial vừa ký bị thu hồi; audit lỗi → không trả chứng chỉ.
- **Reauth:** mọi `op*` mới có trong `AdminReauthOps` và `TestReauthRequiredForEveryDangerousOp`.
- **Rate limit:** theo workload và theo issuer cho `enroll`.

## 11. Quyết định đã chốt

- **O1.** Mục nhạy cảm (prod/root): cài đủ ở bản đầu nhưng chỉ bật sau GĐ 5 (rà soát bảo mật toàn bộ). Theo đề xuất mặc định, chưa có phản hồi riêng; đổi được bằng một dòng ở đây trước GĐ 1.
- **O2.** Khóa phần mềm vào prod chỉ qua mục quyền nhạy cảm. **Một admin duyệt là đủ**; điều bắt buộc là biết rõ ai là người duyệt từng hành động (phiếu có tên, giờ, digest, ghi chú; audit; truy ngược từ chứng chỉ). Tổ chức cần chặt hơn tự đặt `sensitive_approvals: 2`.
- **O3.** Không bắt buộc runner tự dựng hay IP ra cố định cho prod; `source_cidrs` là tùy chọn (khuyến nghị) và portal cảnh báo khi duyệt mục nhạy cảm thiếu nó.
- **O4.** `sensitive_approvals` mặc định **1**, không WARN lúc khởi động: việc admin bấm duyệt là xác nhận đã hiểu rủi ro (portal tóm tắt rủi ro ngay trước nút duyệt).
- **O5.** Luật và profile trong DB + portal; issuer và trần an toàn ở YAML.

## 12. Rủi ro đã biết

- Token OIDC của job lộ trong log: giới hạn bởi `aud` riêng, `require_claims`, tuổi `iat`, TTL ngắn, `source-address`, `force-command`.
- Một admin bị chiếm quyền (hoặc một admin duyệt sai) cấp được cả mục nhạy cảm với cấu hình mặc định `sensitive_approvals: 1`. Giảm nhẹ: đăng nhập mới (`s.fresh`), ghi chú bắt buộc, phiếu có danh tính + digest, audit đầy đủ, ràng buộc bù (profile cố định, ghim workflow, TTL ngắn, thu hồi nhanh); muốn hai người thì đặt 2.
- `force-command` chỉ an toàn bằng profile: profile cho đối số tự do tương đương shell từ xa. Portal cảnh báo regex quá rộng (`.*`) khi tạo phiên bản.
- Node là nơi ép profile: node bị chiếm có thể bỏ qua profile (nhưng đó đã là mất server).
- Kênh phê duyệt chỉ là portal: mất tài khoản admin = mất lớp duyệt, giảm nhẹ bằng MFA/đăng nhập mới của admin, hoặc `sensitive_approvals: 2`.
