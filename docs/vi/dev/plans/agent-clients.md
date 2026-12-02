# Kế hoạch: Agent client + cấp quyền SSH (vĩnh viễn / theo yêu cầu) + duyệt qua Telegram

Trạng thái: **kế hoạch, chưa triển khai** (khảo sát ngày 2026-11-27, trên commit `499d17c`).
Người thực hiện: lead điều phối các agent trong `.claude/agents/` theo CLAUDE.md; agent ghi mã không tự commit, lead giao `committer` qua khối "Yêu cầu commit".

## 1. Mục tiêu

Agent client là chương trình do AI agent điều khiển, chạy trên một server, và cần SSH sang server khác.

1. **Vĩnh viễn (standing):** admin cấp sẵn quyền, không hết hạn. Mỗi lần agent chạy vẫn xin chứng chỉ ngắn hạn, nên vẫn có log "khi nào chạy" (`cert.issue` + `ssh.login`).
2. **Theo yêu cầu (just-in-time):** agent xin quyền kèm lý do; admin duyệt **một lần** (`once`) hoặc **một khoảng thời gian** (`window`), hoặc từ chối.
3. **Duyệt qua Telegram:** admin nhận tin nhắn riêng và bấm nút; cùng logic CA với duyệt trên portal, có giới hạn chặt hơn (mục 7).

Ngoài phạm vi: gateway ghi phiên (giai đoạn 4), cắt phiên đang mở, push thay cho poll phía agent.

## 2. Kết quả khảo sát (những điều quyết định thiết kế)

| # | Phát hiện | Hệ quả |
| --- | --- | --- |
| K1 | `/v1/ssh/sign` bọc bởi `s.human` (`policy.CheckHumanIdentity` từ chối service account); thiết bị phải có `OwnerSub == id.Subject` (`policy.DecideAccess`). | Cần route riêng cho agent; tách thân handler `sign` thành hàm dùng chung, giữ nguyên `recheckIssuance` và audit fail-closed. |
| K2 | `policy.IsServiceAccount` nhận **mọi** client credentials; `CheckNodeIdentity` và `hostSign` chỉ dựa vào đó cộng ánh xạ `node_client`/`policy.hosts`. | Phải chặn chéo: token agent không dùng được route node/host, token node không dùng được route agent. Dựa vào bảng `agent_clients` (azp + sub), không dựa vào tên. |
| K3 | `grants.subject_type` có CHECK `IN ('user','group')`; `AccessFor(username, roles)` khớp theo username. | Migration đổi CHECK, thêm subject `agent`; khớp theo **tên agent đã đăng ký** (ánh xạ từ azp), không khớp `preferred_username` để người đặt username trùng không hưởng quyền của agent. |
| K4 | Principal nhạy cảm (prod, `root`, mẫu `Sensitive`) bắt buộc `RequiredACR` (MFA). Token service account không có MFA. | Nếu không xử lý, agent không bao giờ vào được prod/root. Quy tắc mới trong `internal/policy`: với danh tính agent, bước MFA được thay bằng **phê duyệt của admin đã qua đăng nhập mới** (grant do portal tạo qua `s.fresh`, hoặc request duyệt qua portal). Quyền duyệt qua Telegram không được áp cho principal nhạy cảm. |
| K5 | Prod/`SoftwareKeyDenied` từ chối khóa phần mềm. Agent trên server thường là khóa phần mềm. | Mặc định agent không vào prod trừ khi khóa có attestation (TPM). Có cờ `allow_software_key` theo agent, chỉ admin đặt, có audit. Quyết định mở O2. |
| K6 | Mọi route admin đi qua `s.admin` (token từ client của admin portal) và các thao tác nguy hiểm qua `s.fresh` (`reauth.go`, `AdminReauthOps`, test `TestReauthRequiredForEveryDangerousOp`). Tạo grant là thao tác nguy hiểm. | Duyệt request trên portal = `opApproveAccessRequest` (thêm vào danh sách + test). Telegram không có đăng nhập mới, nên là đường riêng với giới hạn riêng. |
| K7 | CA gọi Keycloak Admin API bằng **token của chính admin** (không có service account của CA); `keycloakadmin.CreateNodeClient` tạo client + secret. | Tạo client Keycloak cho agent theo đúng mẫu (`CreateAgentClient`), cần `keycloak.admin_api`, qua `s.fresh`, secret chỉ hiện một lần. Telegram **không** gọi được Keycloak Admin API (không có token admin). |
| K8 | Node báo `ssh.login`; CA đã xác minh serial + key_id + CA fingerprint + principal (`nodeEvents`, `Verified`). | Điểm gắn cho "một lần": sự kiện login đã xác minh khớp serial của chứng chỉ single-use thì CA thu hồi serial và đóng grant. |
| K9 | `openapi_test.go` yêu cầu mọi `mux.Handle` trong `server.go` có trong `api/openapi.yaml`. | Mỗi route mới (kể cả webhook Telegram) phải có trong openapi cùng commit. |
| K10 | Rate limit nằm trong bộ nhớ từng replica (`ratelimit.go`); CA phải stateless, nhiều replica. | Poller Telegram phải chọn một replica (advisory lock PostgreSQL) hoặc dùng webhook; mọi trạng thái (offset, message id, mã liên kết) nằm trong DB. |
| K11 | `CLAUDE.md` không liệt kê `internal/keycloakadmin`, `internal/node`, `internal/keycloakadmin/kctest` trong vùng sở hữu của agent nào. | Lead cập nhật bảng sở hữu: `internal/keycloakadmin` và package mới `internal/telegram` thuộc `ca-backend`. |
| K12 | Portal chỉ gọi endpoint có trong `openapi.yaml`; trang hiện có: Servers, Grants, Users, Devices, Certs, Audit. CLI desktop chỉ có luồng người dùng (OIDC). | Portal thêm trang Agents, hàng đợi Access requests, liên kết Telegram. CLI thêm nhóm lệnh `sshtrust agent …` dùng client credentials. |

## 3. Mô hình dữ liệu (migration `0006_agent_clients.sql`, chỉ thêm file mới)

```sql
CREATE TABLE agent_clients (
    id                  TEXT PRIMARY KEY CHECK (id ~ '^[0-9a-f]{32}$'),
    name                TEXT NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,40}$'),
    description         TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 1000),
    keycloak_client     TEXT NOT NULL UNIQUE,          -- azp của service account
    service_account_sub TEXT NOT NULL DEFAULT '',      -- ghim sub (xem O3)
    owner               TEXT NOT NULL,                 -- admin chịu trách nhiệm
    status              TEXT NOT NULL CHECK (status IN ('active','disabled')),
    allowed_envs        TEXT[] NOT NULL DEFAULT '{dev,staging}',  -- env được phép xin quyền
    allow_software_key  BOOLEAN NOT NULL DEFAULT false,
    created_by          TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- grants: thêm subject 'agent' và cờ dùng một lần
ALTER TABLE grants DROP CONSTRAINT grants_subject_type_check;   -- tên thật kiểm tra trong DB khi viết migration
ALTER TABLE grants ADD CONSTRAINT grants_subject_type_check CHECK (subject_type IN ('user','group','agent'));
ALTER TABLE grants ADD COLUMN single_use BOOLEAN NOT NULL DEFAULT false,
                   ADD COLUMN used_at    TIMESTAMPTZ,
                   ADD COLUMN request_id TEXT;                  -- grant sinh từ access request

CREATE TABLE access_requests (
    id               TEXT PRIMARY KEY CHECK (id ~ '^[0-9a-f]{32}$'),
    agent_id         TEXT NOT NULL REFERENCES agent_clients(id) ON DELETE CASCADE,
    server_id        TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    account          TEXT NOT NULL,
    reason           TEXT NOT NULL CHECK (length(reason) BETWEEN 1 AND 500),
    requested_secs   INTEGER NOT NULL CHECK (requested_secs BETWEEN 60 AND 86400),
    status           TEXT NOT NULL CHECK (status IN ('pending','approved','denied','expired','cancelled','consumed','revoked')),
    mode             TEXT CHECK (mode IN ('once','window')),
    approved_secs    INTEGER,
    decided_by       TEXT NOT NULL DEFAULT '',
    decided_via      TEXT NOT NULL DEFAULT '' CHECK (decided_via IN ('','portal','telegram')),
    decided_at       TIMESTAMPTZ,
    grant_id         TEXT,
    pending_until    TIMESTAMPTZ NOT NULL,                      -- hạn chờ duyệt
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- mỗi (agent, server, account) tối đa một yêu cầu đang chờ
CREATE UNIQUE INDEX access_requests_pending_uniq ON access_requests (agent_id, server_id, account) WHERE status = 'pending';
CREATE INDEX access_requests_status_idx ON access_requests (status, created_at DESC);

-- Telegram
CREATE TABLE admin_telegram (
    username         TEXT PRIMARY KEY,
    telegram_user_id BIGINT NOT NULL UNIQUE,
    linked_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE telegram_link_codes (
    code_hash  TEXT PRIMARY KEY,                 -- sha256, không lưu mã thô
    username   TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE telegram_notifications (
    request_id TEXT NOT NULL REFERENCES access_requests(id) ON DELETE CASCADE,
    chat_id    BIGINT NOT NULL,
    message_id BIGINT NOT NULL,
    nonce      TEXT NOT NULL,                    -- trong callback_data
    PRIMARY KEY (request_id, chat_id)
);
CREATE TABLE telegram_state (id BOOLEAN PRIMARY KEY DEFAULT true CHECK (id), update_offset BIGINT NOT NULL DEFAULT 0);
```

Quy tắc store (cả `memory.go` và `postgres_*.go`, cùng bộ test `store_test.go`):
- `AccessFor`: thêm tham số/đường cho agent (khớp `subject_type='agent'` và `subject = tên agent`); grant `single_use` đã `used_at` bị loại.
- `ClaimSingleUse(grantID, now)`: `UPDATE grants SET used_at = $now WHERE id = $1 AND single_use AND used_at IS NULL`, trả `ErrAlreadyUsed` nếu 0 dòng. Gọi **trước** khi ký (fail-closed: ký lỗi sau khi claim thì request coi như đã dùng, agent xin lại).
- Duyệt request là một transaction: `pending → approved` có điều kiện trạng thái (`WHERE status='pending' AND pending_until > now`), tạo grant, ghi audit. Hai admin duyệt cùng lúc thì chỉ một thắng.
- Vô hiệu hóa/xóa agent, xóa server/account, xóa grant: thu hồi chứng chỉ còn sống của agent trong cùng transaction (mở rộng `DeleteGrant`, `RevokeCertsForOwner`).

## 4. Chính sách (`internal/policy`, mọi thay đổi có test)

1. Kiểu danh tính `Actor`: `human` | `agent`. `DecideAccess` nhận thêm thông tin agent (tên, `allow_software_key`, `allowed_envs`).
2. Agent chỉ nhận principal từ grant `agent` (không nhận principal từ nhóm Keycloak/claim `ssh_principals`).
3. Bước MFA (`RequiredACR`) với agent: bỏ qua **chỉ khi** mọi principal nhạy cảm đến từ grant có dấu "đã duyệt bởi admin qua portal" (grant tạo bằng `s.fresh` hoặc request duyệt qua portal). Duyệt Telegram không bao giờ tạo grant loại này cho principal nhạy cảm.
4. TTL: `min(DefaultTTL, SensitiveTTL nếu nhạy cảm, SoftwareKeyTTL nếu khóa mềm, hạn grant, policy.agent_max_ttl)`. Grant `once`: TTL chứng chỉ ≤ `policy.agent_once_ttl` (mặc định 5 phút).
5. Khóa phần mềm: theo K5 (`allow_software_key` mặc định false; prod luôn cần attestation).
6. Agent `disabled` hoặc env ngoài `allowed_envs`: từ chối, audit `cert.deny` với lý do.
7. Chặn chéo K2: hàm `CheckAgentIdentity(id, agentRegistry)` và sửa `CheckNodeIdentity`/`hostSign` từ chối azp thuộc `agent_clients`.

Cấu hình mới trong `policy:`: `agent_max_ttl`, `agent_once_ttl`, `agent_max_window` (trần admin được chọn, mặc định 8h), `agent_request_pending_ttl` (mặc định 10 phút), `agent_max_pending_per_agent` (mặc định 5).

## 5. API (chủ hợp đồng: `ca-backend`; `internal/api/types.go` + `api/openapi.yaml`)

Phía agent (token service account của agent đã đăng ký, middleware mới `s.agentOnly`; nhận biết bằng azp + sub trong `agent_clients`):

| Route | Mô tả |
| --- | --- |
| `POST /v1/agent/devices` | enroll khóa ECDSA P-256 bằng PoP `EnrollMessage` (không đổi định dạng); thiết bị `pending` cho tới khi admin duyệt (dùng lại `approve`), chủ thiết bị = sub của agent |
| `POST /v1/agent/ssh/sign` | giống `/v1/ssh/sign` (PoP `SignMessage`), đi qua logic chung; KeyID `<preferred_username>@<device-id>` |
| `GET /v1/agent/servers` | server (trong `allowed_envs`) agent có quyền hiện tại và server có thể xin; không lộ server ngoài phạm vi |
| `POST /v1/agent/access-requests` | `{server, account, reason, seconds}` → 201 `pending`; trùng yêu cầu đang chờ thì trả yêu cầu cũ |
| `GET /v1/agent/access-requests/{id}` | trạng thái; hỗ trợ `?wait=25` (long-poll) để giảm poll |
| `POST /v1/agent/access-requests/{id}/cancel` | hủy yêu cầu đang chờ |

Phía admin (`s.admin`; thao tác nguy hiểm qua `s.fresh`):

| Route | Reauth |
| --- | --- |
| `GET/POST /v1/admin/agents`, `GET/PUT/DELETE /v1/admin/agents/{id}` | tạo có `provision_keycloak_client` → `opProvisionAgentClient`; xóa → `opDeleteAgent` |
| `POST /v1/admin/agents/{id}/disable` | không (thu hồi không bị làm chậm) |
| `POST /v1/admin/agents/{id}/rotate-secret` | `opRotateAgentSecret` |
| `GET /v1/admin/access-requests?status=&agent=&server=` | không |
| `POST /v1/admin/access-requests/{id}/approve` `{mode: once|window, seconds}` | `opApproveAccessRequest` |
| `POST /v1/admin/access-requests/{id}/deny` `{note}` | không |
| `POST /v1/admin/grants` | chấp nhận `subject_type: agent` (đã là `opCreateGrant`) |
| `POST /v1/admin/telegram/link-code`, `GET /v1/admin/telegram`, `DELETE /v1/admin/telegram` | link-code → `opLinkTelegram` (cần đăng nhập mới) |

Telegram (chỉ khi `mode: webhook`): `POST /v1/telegram/webhook`, không qua `s.auth`; bảo vệ bằng header `X-Telegram-Bot-Api-Secret-Token` so sánh hằng thời gian.

Audit action mới: `agent.create|update|disable|delete|rotate_secret`, `access_request.create|approve|deny|expire|cancel|consume`, `telegram.link|unlink`. Duyệt ghi `detail.via` (`portal`|`telegram`) và `telegram_user_id`. Thêm lọc theo agent ở `GET /v1/admin/audit` nếu cột `username` chưa đủ (KeyID agent là `service-account-<client>@<device>`, nên lọc theo `user` đã dùng được).

Cập nhật `AdminReauthOps` + bảng chú thích trong `reauth.go` + `TestReauthRequiredForEveryDangerousOp` cho mỗi `op*` mới.

## 6. Luồng chi tiết

**Standing:** admin tạo agent (portal, Keycloak client provision hoặc nhập client có sẵn) → agent enroll thiết bị → admin duyệt thiết bị → admin tạo grant `agent` (không hạn) → mỗi lần chạy agent gọi `agent/ssh/sign`, nhận chứng chỉ ngắn hạn → `ssh` → node báo `ssh.login` (đã xác minh) → admin xem Audit theo agent/server.

**JIT:** agent gọi `access-requests` → CA kiểm tra (agent active, env cho phép, account có thật, giới hạn pending, rate limit) → `pending` + gửi thông báo (portal hiện ngay, Telegram nếu bật) → admin duyệt:
- `window`: tạo grant `agent` có `expires_at = now + approved_secs`, request `approved`; agent poll thấy `approved` rồi gọi `sign`.
- `once`: tạo grant `single_use` với `expires_at = now + agent_once_ttl`; `sign` đầu tiên `ClaimSingleUse` thành công mới ký; sau đó, `ssh.login` đã xác minh khớp serial → request `consumed`, grant đóng, serial thu hồi. Nếu không ai login, grant tự hết hạn → `expired` (job dọn dẹp định kỳ cùng chu kỳ `RunAuditRetention`).
- Không ai duyệt trong `pending_until` → `expired` + sửa tin Telegram.
- Giới hạn của `once`: node ship event có trễ, phiên đã mở không bị cắt; đây là chấp nhận được và ghi trong tài liệu (muốn chặt hơn cần gateway, giai đoạn 4).

## 7. Telegram

- **Liên kết:** admin vào portal, bấm "Liên kết Telegram" (cần đăng nhập mới) → mã dùng một lần 5 phút (lưu `sha256`) → gửi `/link <mã>` cho bot trong DM → CA gắn `from.id` với username Keycloak của admin đang đăng nhập portal. Không tin tên hiển thị/username Telegram.
- **Danh sách cho phép trong cấu hình:** `telegram.approvers: [username…]` kiểm tra lại **mỗi lần bấm**, vì CA không có token admin để hỏi Keycloak xem còn thuộc `admin_group` hay không (K7). Gỡ khỏi danh sách hoặc `DELETE /v1/admin/telegram` là cách thu hồi ngay; liên kết tự hết hạn sau `telegram.link_ttl` (mặc định 30 ngày) và Keycloak event listener (`revokeUser`) cũng gỡ liên kết.
- **Tin nhắn:** DM từng approver; hiển thị agent, server, account, env, lý do (không tin cậy: escape, cắt độ dài, đặt trong khối code), thời lượng xin, hạn duyệt; nút `1 lần`, `15 phút`, `1 giờ`, `Từ chối` (chỉ các mức ≤ min(`telegram.max_window`, thời lượng xin)).
- **Callback:** `callback_data` chỉ chứa `request_id` + `nonce` lưu trong DB; kiểm tra `from.id` ↔ `admin_telegram` ↔ `approvers`, request `pending` và chưa hết hạn, env thuộc `telegram.approve_envs` (mặc định `dev,staging`), account không nhạy cảm, rồi gọi **cùng hàm duyệt** của portal (một transaction). Ngoài điều kiện: trả "hãy duyệt trên portal" kèm link, không cấp gì.
- **Hoàn tất:** sửa tin nhắn của mọi admin thành trạng thái cuối ("✅ Đã duyệt bởi … (1 lần)", "⛔ Từ chối", "⌛ Hết hạn"); bấm lại nút cũ chỉ báo "đã xử lý".
- **Chế độ chạy:** `poll` (mặc định, hợp với tunnel hiện tại): chỉ replica giữ `pg_try_advisory_lock` chạy `getUpdates`, `update_offset` lưu DB; `webhook`: route ở mục 5.
- **Bí mật:** `bot_token_env`, `webhook_secret_env` qua biến môi trường (`expandEnv` hiện chỉ cho phép ${VAR} ở các trường allow-list: thêm trường mới vào danh sách); không ghi log, không vào repo/`.env` thật.
- **Fail-closed:** gửi Telegram lỗi thì request vẫn `pending` và duyệt được trên portal; duyệt xong mà ghi audit lỗi thì không cấp (rollback transaction).

```yaml
telegram:
  enabled: false
  mode: poll                       # poll | webhook
  bot_token_env: TELEGRAM_BOT_TOKEN
  webhook_secret_env: TELEGRAM_WEBHOOK_SECRET
  approvers: [kien]                # username Keycloak được phép duyệt qua Telegram
  approve_envs: [dev, staging]     # prod/root/nhạy cảm luôn chuyển sang portal
  max_window: 1h
  link_ttl: 720h
```

## 8. Các giai đoạn và phân việc

Nguyên tắc: hai agent ghi mã không chạy song song trên cùng thư mục; `ca-backend` đóng băng hợp đồng API trước khi `desktop-client` và `admin-portal` bắt đầu. Mỗi giai đoạn kết thúc bằng `make lint test` xanh (web: `npm run lint && npm test && npm run build`) và "Yêu cầu commit" riêng cho từng nhóm; sửa lỗi là commit riêng.

| GĐ | Agent | Việc | Hoàn thành khi |
| --- | --- | --- | --- |
| 0 | lead | Chốt các câu hỏi mở (mục 10); cập nhật bảng sở hữu trong CLAUDE.md (K11); commit tài liệu này | O1–O5 có quyết định |
| 1 | `ca-backend` (opus) | Migration 0006; registry (interface + memory + postgres); policy (mục 4) + config `policy.agent_*`; types.go + openapi.yaml cho toàn bộ route mục 5 (đóng băng hợp đồng) | policy/registry có test; `TestOpenAPICoversRoutes` pass |
| 1t | `test-engineer` (haiku) | Test bảng hành vi từ chối: agent disabled, env ngoài phạm vi, token node dùng route agent và ngược lại, đua duyệt/thu hồi, single-use dùng hai lần, grant hết hạn giữa chừng | test đỏ lộ bug mã bảo mật → trả `ca-backend` |
| 2 | `ca-backend` | Handler: `agentOnly`, enroll/sign (tách logic chung với `sign`), access-requests, admin agents/access-requests, `CreateAgentClient` ở `keycloakadmin`, hook `consumed` trong `nodeEvents`, job hết hạn, rate limit (`agent_requests_per_minute`), `op*` mới vào `reauth.go` | e2e CA↔agent↔sshd trong `internal/agent` hoặc `server` test pass |
| 2r | `security-reviewer` (opus, chỉ đọc) | Rà K2/K3/K4, replay, single-use, đua, lộ secret, injection qua `reason` | không còn phát hiện mức cao; sửa lỗi = commit riêng |
| 3 | `ca-backend` | `internal/telegram` (client Bot API, poll + advisory lock, webhook, callback), liên kết, config `telegram:`, `expandEnv` | fake Telegram server test: hai admin bấm đồng thời, callback giả, người không thuộc `approvers`, hết hạn, prod → portal |
| 3r | `security-reviewer` | Rà Telegram: nonce, `from.id`, secret header, vòng đời liên kết, thông tin trong tin nhắn | như trên |
| 4a | `desktop-client` (sonnet) | `sshtrust agent enroll|request|status|cert|ssh` (client credentials từ `SSHTRUST_AGENT_CLIENT_ID/SECRET` hoặc file 0600, không lưu secret chung với token người), chờ duyệt có timeout, tự nạp chứng chỉ vào ssh-agent, gợi ý bash/zsh completion | test CLI + `internal/agent` pass; không đổi `EnrollMessage`/`SignMessage` |
| 4b | `admin-portal` (sonnet) | Trang Agents (tạo, vô hiệu, xoay secret hiển thị một lần), hàng đợi Access requests (duyệt/từ chối, chọn mode+thời lượng, hiển thị `via`), `GrantForm` thêm subject `agent`, liên kết Telegram, lọc Audit theo agent | `npm run lint && npm test && npm run build` xanh; chỉ gọi endpoint có trong openapi |
| 5 | `node-devops` (sonnet) | Realm dev: client `sshtrust-agent-dev` (service account, audience `sshtrust-ca`, không Standard/Direct Grant) và `configs/ca.dev.yaml`; `.env.example` thêm biến Telegram; deploy README + runbook (xoay secret, thu hồi agent, khôi phục khi Telegram lỗi); CI nếu cần | chạy được demo dev end-to-end |
| 6 | `ops-runner` + lead | Chạy `make lint test`, đo coverage package mới; cập nhật README gốc (mục dùng cho agent) | tất cả xanh |
| 7 | `security-reviewer` | Rà toàn bộ trước khi bật cho môi trường thật | báo cáo sạch |

Thứ tự phụ thuộc: 0 → 1 → (1t song song với đọc code của 2 nhưng không cùng thư mục: `1t` chỉ `_test.go`, chạy sau khi `ca-backend` dừng) → 2 → 2r → 3 → 3r → (4a ∥ 4b ∥ 5, khác thư mục) → 6 → 7.

## 9. Ma trận kiểm thử bắt buộc

- Policy: agent không nhận principal nhóm/claim; thiếu grant → `ErrNoPrincipals`; nhạy cảm không có phê duyệt portal → `ErrStepUp`; khóa mềm + prod → từ chối; TTL = min của các trần; grant `once` TTL ≤ `agent_once_ttl`.
- Chéo danh tính: token người ↔ route agent; token node ↔ route agent; token agent ↔ `hosts/sign`, `node/*`, `/v1/ssh/sign`, `/v1/admin/*`.
- Trạng thái request: mọi chuyển trạng thái hợp lệ và không hợp lệ; hai duyệt đồng thời; duyệt sau hết hạn; hủy sau duyệt.
- Single-use: hai `sign` đồng thời chỉ một thành công; `ssh.login` đã xác minh → serial thu hồi + `consumed`; login không xác minh không đóng grant.
- Thu hồi: disable agent, xóa grant/server/account → chứng chỉ còn sống lên KRL cùng transaction (cả Memory và Postgres).
- Telegram: xem GĐ 3; thêm replay `callback_data`, nonce sai, message cũ, offset sau khi restart.
- Audit: mỗi bước có sự kiện; ghi audit lỗi → không cấp (fail-closed).
- `reason`: ký tự điều khiển, markdown/HTML, quá dài, Unicode đảo chiều.

## 10. Câu hỏi mở (cần quyết định ở GĐ 0)

- **O1.** Agent vào prod/root: cho phép (qua grant do portal tạo, cần attestation) hay cấm hẳn ở giai đoạn đầu? Đề xuất: cho phép chỉ qua portal + attestation.
- **O2.** `allow_software_key` theo agent: giữ cờ này hay luôn bắt buộc TPM cho prod? Đề xuất: giữ cờ, mặc định false, chỉ áp cho dev/staging.
- **O3.** Ghim `service_account_sub`: lấy từ Keycloak khi provision (cần xem `CreateNodeClient` có trả được sub không) hay ghim ở lần enroll đầu (rủi ro TOFU)? Đề xuất: ghim khi provision; nhập tay thì bắt admin dán sub.
- **O4.** Telegram: danh sách `approvers` trong cấu hình có đủ làm lớp kiểm soát thứ hai không, hay cần thêm xác nhận bằng nhóm Keycloak lúc liên kết? Đề xuất: giữ như mục 7.
- **O5.** Có cần thông báo ngoài Telegram (email/webhook chung) không? Đề xuất: không làm ở giai đoạn này, chỉ để interface `Notifier` để thêm sau.

## 11. Rủi ro đã biết

- `once` không cắt phiên đã mở và phụ thuộc độ trễ ship event của node.
- Telegram là kênh ngoài hệ thống Keycloak: mất tài khoản Telegram của approver = mất lớp duyệt; giảm nhẹ bằng `approve_envs`, `max_window`, không áp cho nhạy cảm, và gỡ nhanh qua cấu hình.
- Rate limit theo replica (K10): trần thật có thể gấp N lần; chấp nhận như phần còn lại của CA, chặn thêm ở proxy.
- Agent bị chiếm quyền điều khiển (prompt injection) có thể xin quyền với `reason` thuyết phục: admin luôn thấy `reason` là dữ liệu không tin cậy, có trần thời lượng và env.
