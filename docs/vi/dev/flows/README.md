# Sơ đồ luồng dữ liệu của SSHTrust

Tài liệu tra cứu mọi luồng hiện có của hệ thống, vẽ bằng Mermaid, rà soát từ mã tại commit `619a5c8` (API 0.15.0). Đây là **tài liệu dẫn xuất**: mã là nguồn sự thật; các quyết định thiết kế nằm ở `docs/vi/dev/keys.md` và `docs/vi/dev/access.md` (đổi hành vi thì sửa ở đó trước, rồi cập nhật sơ đồ ở đây). Phần chưa có trong mã được đánh dấu **chưa cài** hoặc **DỰ KIẾN**, không vẽ như đã có.

## 1. Cách đọc

| Tệp | Nội dung | Số luồng |
| --- | --- | --- |
| [client.md](client.md) | CLI `sshtrust`: đăng nhập, enroll, xin cert, ssh/connect, known_hosts, KRL, nhiều CA | 32 (mục 2.x) |
| [ca.md](ca.md) | CA server: mọi route, policy, Vault, thu hồi, admin, khởi động | 35 (mục 3.x) |
| [node.md](node.md) | `sshtrust-node`, cài node, Vault/Keycloak, compose, topology | 26 (mục 4.x) |
| [portal.md](portal.md) | Admin portal, app Apple, bản đồ thành phần, gateway/agent/Telegram dự kiến | 22 (mục 5.x) |

- Mỗi luồng có: mục đích, điểm vào, sơ đồ, `Mã nguồn:` (file:hàm) và `Nhánh lỗi và luật an toàn:`.
- Cuối mỗi tệp có **bảng tra cứu** (route, lệnh, file trạng thái, cờ node, container, trạng thái thành phần). Xem Phụ lục B.
- Bắt đầu nhanh: bản đồ thành phần ở [portal.md mục 5.0](portal.md#50-bản-đồ-thành-phần-và-ranh-giới-tin-cậy); luồng "status rồi kết nối ssh" ghép từ 2.18, 2.21, 2.16, 2.22, 4.3 đến 4.5, 3.10.

### 1.1 Participant dùng thống nhất

| Alias | Thành phần |
| --- | --- |
| U | Người dùng hoặc quản trị viên |
| C | Client CLI `sshtrust` |
| APP | App Apple (iOS, macOS) |
| ADM | Admin portal (trình duyệt) |
| KS, AG, SSH, FS | Keystore thiết bị, ssh-agent, OpenSSH client, file cục bộ (chỉ trong client.md) |
| KC | Keycloak |
| CA | CA server `sshtrust-ca` |
| DB | Registry (PostgreSQL) |
| V | Vault (SSH secrets engine) |
| N | Node agent `sshtrust-node` |
| S | Server SSH (sshd) |
| SH, OP | Script `install.sh`, người vận hành (chỉ trong ca.md, node.md) |
| GW, TG | Gateway, Telegram (DỰ KIẾN, chỉ trong portal.md) |

## Phụ lục A. Tra cứu theo tình huống

| Tôi muốn biết | Xem |
| --- | --- |
| Gõ `sshtrust status` thì chuyện gì xảy ra | [client 2.18](client.md#218-status-và---json-nhiều-ca), [CA 3.4](ca.md), [CA 3.9](ca.md), [CA 3.13](ca.md) |
| Đăng nhập (trình duyệt, device flow) và giữ token | [client 2.8](client.md), [2.9](client.md), [2.10](client.md), [2.31](client.md) |
| Đăng ký thiết bị, PoP, attestation, chờ duyệt | [client 2.14](client.md), [CA 3.8](ca.md), [CA 3.17](ca.md), [CA 3.18](ca.md), [CA 3.20](ca.md) |
| Cấp chứng chỉ người dùng (tới Vault) | [client 2.16](client.md), [CA 3.10](ca.md), [CA 3.11](ca.md), [CA 3.34](ca.md) |
| Kết nối ssh tới server, kiểm host cert | [client 2.20](client.md) đến [2.25](client.md), [node 4.6](node.md) |
| Vì sao khóa phần mềm không vào được prod | [CA 3.11](ca.md), `docs/vi/dev/keys.md` mục 3 |
| Step-up MFA và đăng nhập lại cho thao tác nguy hiểm | [CA 3.3](ca.md), [portal 5.2](portal.md), [client 2.8](client.md) |
| Thu hồi: thiết bị, người dùng, cert, host cert, KRL | [CA 3.9](ca.md), [3.19](ca.md), [3.21](ca.md), [3.5](ca.md), [node 4.4](node.md), [4.7](node.md) |
| Node nhận User CA, KRL, principals như thế nào | [node 4.3](node.md), [4.4](node.md), [4.5](node.md), [CA 3.14](ca.md) |
| Cài một server mới bằng một lệnh | [CA 3.28](ca.md), [CA 3.7](ca.md), [node 4.12](node.md) đến [4.16](node.md) |
| Host certificate: xin, gia hạn, thu hồi | [node 4.6](node.md), [4.7](node.md), [4.8](node.md), [CA 3.12](ca.md) |
| Log đăng nhập sshd về CA, audit | [node 4.9](node.md), [CA 3.15](ca.md), [3.16](ca.md), [3.24](ca.md) |
| Tạo server, grant, nhóm, tag, host-allow | [CA 3.25](ca.md) đến [3.33](ca.md), [portal 5.5](portal.md) đến [5.10](portal.md) |
| Xoay secret của client node | [CA 3.29](ca.md), [portal 5.8](portal.md), [node 4.2](node.md) |
| CA khởi động, kiểm tra, tắt êm | [CA 3.1](ca.md), [CA 3.35](ca.md) |
| Triển khai prod, Vault, Keycloak, tunnel | [node 4.18](node.md) đến [4.26](node.md) |
| App iOS, macOS | [portal 5.12](portal.md) đến [5.16](portal.md) |
| Nhiều CA trên một client | [client 2.1](client.md) đến [2.6](client.md), [portal 5.18](portal.md) |
| Gateway, agent client, Telegram | [portal 5.19](portal.md) đến [5.21](portal.md) (DỰ KIẾN) |

## Phụ lục B. Bảng tra cứu theo từng tệp

| Cần tra | Vị trí |
| --- | --- |
| Lệnh CLI -> endpoint -> file cục bộ | [client.md, Bảng tra cứu client (a)](client.md#bảng-tra-cứu-client) |
| File trạng thái của client (tên, nội dung, quyền) | [client.md (b)](client.md#b-file-trạng-thái-trong-thư-mục-state) |
| Mọi route của CA (auth, handler, audit) | [ca.md (a)](ca.md#a-mọi-route) |
| Ma trận chủ thể x endpoint | [ca.md (b)](ca.md#b-ma-trận-chủ-thể-x-endpoint) |
| Mã audit action | [ca.md (c)](ca.md#c-mã-audit-action) |
| Cờ và biến môi trường của `sshtrust-node` | [node.md (a)](node.md#a-cờ-và-biến-môi-trường-của-sshtrust-node) |
| File trên node và quyền | [node.md (b)](node.md#b-file-trên-node) |
| Service, container, cổng, volume (dev và prod) | [node.md (c)](node.md#c-service-và-container) |
| Target Makefile và script | [node.md (d)](node.md#d-target-makefile-và-script-quan-trọng) |
| Trang portal -> endpoint -> đăng nhập gần đây | [portal.md (a)](portal.md#a-trang-portal-thao-tác-endpoint-và-yêu-cầu-đăng-nhập-gần-đây) |
| Trạng thái từng thành phần (đã cài, một phần, chưa cài) | [portal.md (b)](portal.md#b-trạng-thái-từng-thành-phần) |

## Phụ lục C. Điểm mã lệch tài liệu hiện có

Ghi nhận khi rà soát; chưa sửa tài liệu gốc hay mã. Mục đánh dấu **đã kiểm** do người lập tài liệu tự kiểm lại bằng grep; các mục còn lại là phát hiện của lượt rà soát từng vùng, nên đọc mã trước khi dựa vào.

### C.1 Mã chưa khớp thiết kế đã ghi (cân nhắc sửa mã)

1. **`CheckSchema` không được gọi (đã kiểm).** `docs/vi/dev/keys.md` mục 8 (R6-01b) nói CA dừng khi thiếu migration, nhưng `cmd/sshtrust-ca` không gọi `PostgresStore.CheckSchema` (chỉ test gọi). CA chưa áp migration vẫn lên, `/healthz` trả 200, rồi endpoint chạm cột mới trả 500.
2. **`rate_limits.auth_failed_per_minute` bị bỏ qua (đã kiểm).** `config.go` đọc và kiểm tra nhưng `main.go` không truyền vào `server.Limits`, nên luôn dùng 120/phút/IP. Giới hạn sign (30/phút), enroll (20/giờ), hosts/sign (10/phút) cũng không cấu hình được.
3. **`revokeDevice` không nguyên tử.** Thu hồi thiết bị của chính mình làm hai bước DB riêng (đổi trạng thái rồi đánh dấu cert). Lỗi ở bước hai trả 500 khi thiết bị đã `revoked` mà cert còn hạn chưa vào KRL; gọi lại thì idempotent. `docs/vi/dev/keys.md` mục 3.2 chỉ nói giao dịch nguyên tử cho xóa hẳn.
4. **Swift chưa gửi `acr_values`.** `ClientDiscovery` của iOS không có `required_acr` và `LiveBackend.login()` không truyền `acrValues` (API 0.15.0, commit `621f0b1`). CLI Go đã làm; app macOS đi qua CLI nên không bị.
5. **iOS không kiểm KRL host.** `HostKeyVerifier` không dùng KRL Host CA, khác CLI Go.
6. **`loadFleet` tắt đăng nhập tương tác.** Cache server cũ hơn 10 phút mà hết phiên thì `servers`, `ssh`, `connect`, `sync-config` báo lỗi thay vì hỏi đăng nhập lại; chỉ bước xin cert (`signRetry`) mới hỏi. Ngược với chú thích của `tokenInteractive`.
7. **Backoff host cert.** Comment ghi "...16m" nhưng `min(d, 15m)` nên bước cuối là 15 phút.
8. **Gateway.** `UserCertRequest.SourceAddress` đã có trong `internal/ca/vault.go` nhưng `internal/policy` chưa gán; cert prod hiện không bị ép đi qua gateway.

### C.2 Tài liệu lạc hậu (cân nhắc sửa tài liệu)

1. `README.md`: "Phía client chưa dùng KRL host" đã sai; CLI có `internal/agent/krl_host.go` (`docs/vi/dev/keys.md` mục 9 đúng).
2. `README.md`: "Tám thao tác nguy hiểm", nhưng `AdminReauthOps` (`internal/server/reauth.go`) và `web/admin/src/lib/dangerous.ts` liệt kê 17.
3. `README.md`: bảng thành phần chỉ nêu `login`, `enroll`, `cert`, `status` cho `cmd/sshtrust`; thiếu `connect`, `ssh`, `servers`, `sync-config`, `log`, `unenroll`, `logout`, `completion`, `ca`.
4. `README.md`: "CLI và app macOS dùng `platform=desktop`"; CLI không gửi `?platform=` (vắng nghĩa là desktop, kết quả như nhau).
5. `docs/vi/dev/keys.md` 2.1: "CLI luôn thêm `ForwardAgent=no`" chỉ đúng với đường Secure Enclave; đường khóa phần mềm không thêm (CA đã bỏ `permit-agent-forwarding` cho principal nhạy cảm nên không phải lỗ hổng).
6. `docs/vi/dev/keys.md` mục 9: nên nêu rõ KRL Host CA phía client là **fail-open có chủ đích** (không tải được và chưa có bản nào thì chạy ssh không `RevokedHostKeys`, chỉ cảnh báo), khác Host CA và known_hosts là fail-closed.
7. `docs/vi/dev/plans/multi-ca.md`: viết như kế hoạch nhưng đã cài (CLI, macOS, iOS); và "`SSHTRUST_CA_URL` chưa có thì tạo profile" sai (`resolveSelector` báo lỗi kèm gợi ý `ca add`).
8. `docs/vi/dev/plans/agent-clients.md`: migration `0006_agent_clients` trùng số với `0006_install_sessions` (số trống tiếp theo `0019`); K3 (CHECK `('user','group')` của grants) đã cũ vì nay có `role`, `device`, `everyone`; K12 thiếu trang Nhóm server và Host cert.
9. `web/admin/README.md` thiếu trang `/host-allow` (menu "Host cert"); `apple/README.md` "Việc tiếp theo" ghi iOS thiếu terminal nhúng nhưng `apple/ios/SSHTrustTerminal` đã có.
10. `api/openapi.yaml`: route `/i/{token}` với method khác GET trả 405 mà không được mô tả; mô tả 400 của `POST /v1/hosts/sign` chưa nêu các trường hợp 403 (proof sai, quá 16 hostnames) (chưa xác nhận).
11. Portal chỉ đọc `code` trong body JSON, không đọc header `WWW-Authenticate` (RFC 9470) mà CA có gửi.
12. `deploy/vault/README.md` mục 4 nói chạy lại `setup.sh` sẽ lỗi, nhưng script đã idempotent.
13. `configs/ca.prod.example.yaml` và `deploy/prod/ca.prod.example.yaml` nói Vault "cổng chỉ ra loopback của host", nhưng `docker-compose.prod.yml` không publish 8200.
14. `docker-compose.yml` (dev): comment nói `policy.hosts`, còn `configs/ca.dev.yaml` dùng `policy.host_allow`; compose dev không đặt `SSHTRUST_HOST_CERT` và dòng `HostCertificate` trong `deploy/sshd/sshtrust.conf` đang comment, nên sshd dev không có host cert.
15. `deploy/README-tunnel.md`: `make up` còn chạy `caddy`; 8443 và 5174 là của `caddy`, `ca` không publish cổng.
16. `deploy/embed.go` chỉ nhắc ba placeholder; `nodeinstall.go` còn `@@CLIENT_ID@@`, `@@SERVER@@`, `@@CLIENT_SECRET@@` cho `/i/TOKEN`.
17. `deploy/README-node.md`: bảng biến môi trường thiếu `-dir`, `-krl`, `-user-ca`, `-interval`, `-once`, `-principals-dir`, `-ship-state`.
18. `setup.sh` có hai policy `read` trên `public_key` không dùng (CA đọc hai đường đó không kèm token); README hướng dẫn `sh -s` trong khi script là bash với `pipefail`.

## Phụ lục D. Chưa cài (không vẽ như đã có)

| Hạng mục | Ghi chú |
| --- | --- |
| Gateway ghi phiên prod | `gateway/` chỉ có README; chưa ép `source-address` (xem C.1.8). Điều kiện chặn trước khi mở prod |
| Agent client JIT và Telegram | Chỉ có kế hoạch `docs/vi/dev/plans/agent-clients.md`; không có migration, route `/v1/agent/*`, lệnh `sshtrust agent` |
| Khóa TPM 2.0, Pageant, libsecret | Client chỉ có khóa phần mềm và Secure Enclave (macOS); `key_protection=tpm` rơi vào `brokenKeyStore` |
| Attestation thật (App Attest, TPM quote) | Chỉ có xác nhận thủ công của admin (`docs/vi/dev/keys.md` mục 3.1) |
| Listener Keycloak gọi `user revoke` | Thu hồi người dùng hiện chỉ do admin gọi |
| Metrics, rate limit dùng chung giữa các replica | Giới hạn theo từng tiến trình CA |
| Tách nhiệm vụ cho `approve` | `attest` và `delete` đã chặn tự thao tác trên thiết bị của mình, `approve` chưa |
| Nhập khóa CA có sẵn vào Vault, AppRole, auto-unseal, Kubernetes/HA, ghim `SSHTRUST_TAG` | `setup.sh` chỉ `generate_signing_key=true` |
| `mobile/ios`, `mobile/android` | Chỉ có README; app iOS thật nằm ở `apple/ios` |
| Lệnh gỡ `Include` khỏi `~/.ssh/config`, tự phân trang `sshtrust log` | Chưa có |

## Phụ lục E. Mục lục mọi luồng

### Client desktop (`sshtrust`)

- [1.1 Participant dùng trong các sơ đồ](client.md#11-participant-dùng-trong-các-sơ-đồ)
- [1.2 Bố cục thư mục trạng thái](client.md#12-bố-cục-thư-mục-trạng-thái)
- [1.3 Danh sách lệnh trong `commandTree()`](client.md#13-danh-sách-lệnh-trong-commandtree)
- [1.4 Mã thoát](client.md#14-mã-thoát)
- [2.1 Điều phối lệnh và chọn CA](client.md#21-điều-phối-lệnh-và-chọn-ca)
- [2.2 Di trú trạng thái một-CA sang profile](client.md#22-di-trú-trạng-thái-một-ca-sang-profile)
- [2.3 ca add](client.md#23-ca-add)
- [2.4 ca list](client.md#24-ca-list)
- [2.5 ca default](client.md#25-ca-default)
- [2.6 ca remove](client.md#26-ca-remove)
- [2.7 Discovery: GET /v1/client-config](client.md#27-discovery-get-v1client-config)
- [2.8 login (trình duyệt, Authorization Code + PKCE)](client.md#28-login-trình-duyệt-authorization-code--pkce)
- [2.9 login --device (Device Authorization Grant)](client.md#29-login---device-device-authorization-grant)
- [2.10 Lấy access token (refresh, ràng buộc issuer)](client.md#210-lấy-access-token-refresh-ràng-buộc-issuer)
- [2.11 logout](client.md#211-logout)
- [2.12 Chọn loại khóa và mở keystore](client.md#212-chọn-loại-khóa-và-mở-keystore)
- [2.13 Khóa Secure Enclave qua sshtrust-se](client.md#213-khóa-secure-enclave-qua-sshtrust-se)
- [2.14 enroll](client.md#214-enroll)
- [2.15 cert](client.md#215-cert)
- [2.16 Xin chứng chỉ có proof-of-possession (sign và signRetry)](client.md#216-xin-chứng-chỉ-có-proof-of-possession-sign-và-signretry)
- [2.17 Nạp chứng chỉ vào ssh-agent và kiểm chủ socket](client.md#217-nạp-chứng-chỉ-vào-ssh-agent-và-kiểm-chủ-socket)
- [2.18 status (và --json, nhiều CA)](client.md#218-status-và---json-nhiều-ca)
- [2.19 servers (cache và nhóm CA)](client.md#219-servers-cache-và-nhóm-ca)
- [2.20 ssh / connect: chọn server và account](client.md#220-ssh--connect-chọn-server-và-account)
- [2.21 ensureCert: tái dùng chứng chỉ hay xin mới](client.md#221-ensurecert-tái-dùng-chứng-chỉ-hay-xin-mới)
- [2.22 ssh / connect: kiểm Host CA rồi chạy ssh (khóa phần mềm)](client.md#222-ssh--connect-kiểm-host-ca-rồi-chạy-ssh-khóa-phần-mềm)
- [2.23 ssh / connect với khóa Secure Enclave (agent tạm)](client.md#223-ssh--connect-với-khóa-secure-enclave-agent-tạm)
- [2.24 Host CA, known_hosts và host_ca.json](client.md#224-host-ca-known_hosts-và-host_cajson)
- [2.25 KRL của Host CA phía client](client.md#225-krl-của-host-ca-phía-client)
- [2.26 sync-config](client.md#226-sync-config)
- [2.27 sync-config --install](client.md#227-sync-config---install)
- [2.28 log](client.md#228-log)
- [2.29 unenroll và forget-device](client.md#229-unenroll-và-forget-device)
- [2.30 completion, __complete và __refresh](client.md#230-completion-__complete-và-__refresh)
- [2.31 Kho token theo hệ điều hành](client.md#231-kho-token-theo-hệ-điều-hành)
- [2.32 Khóa tệp và ghi nguyên tử](client.md#232-khóa-tệp-và-ghi-nguyên-tử)
- [3.1 Chưa cài (không vẽ thành luồng)](client.md#31-chưa-cài-không-vẽ-thành-luồng)
- [3.2 Chỗ mã khác tài liệu hiện có (phát hiện khi rà soát)](client.md#32-chỗ-mã-khác-tài-liệu-hiện-có-phát-hiện-khi-rà-soát)

### CA server

- [3.1 Khởi động CA và tắt êm](ca.md#31-khởi-động-ca-và-tắt-êm)
- [3.2 Xác thực token JWT và chặn lỗi xác thực theo IP](ca.md#32-xác-thực-token-jwt-và-chặn-lỗi-xác-thực-theo-ip)
- [3.3 Chuỗi middleware phân quyền (human, admin, fresh, auditedAdmin) và CORS](ca.md#33-chuỗi-middleware-phân-quyền-human-admin-fresh-auditedadmin-và-cors)
- [3.4 Endpoint công khai: healthz, ca/user.pub, client-config](ca.md#34-endpoint-công-khai-healthz-causerpub-client-config)
- [3.5 KRL của User CA và Host CA](ca.md#35-krl-của-user-ca-và-host-ca)
- [3.6 Tải script cài node và binary](ca.md#36-tải-script-cài-node-và-binary)
- [3.7 Phiên cài một lần GET /i/{token}](ca.md#37-phiên-cài-một-lần-get-itoken)
- [3.8 Đăng ký thiết bị (enroll)](ca.md#38-đăng-ký-thiết-bị-enroll)
- [3.9 Liệt kê và thu hồi thiết bị của chính mình](ca.md#39-liệt-kê-và-thu-hồi-thiết-bị-của-chính-mình)
- [3.10 Cấp chứng chỉ người dùng POST /v1/ssh/sign](ca.md#310-cấp-chứng-chỉ-người-dùng-post-v1sshsign)
- [3.11 Chuỗi quyết định của policy khi cấp cert](ca.md#311-chuỗi-quyết-định-của-policy-khi-cấp-cert)
- [3.12 Cấp host certificate POST /v1/hosts/sign](ca.md#312-cấp-host-certificate-post-v1hostssign)
- [3.13 Danh sách server của tôi GET /v1/servers](ca.md#313-danh-sách-server-của-tôi-get-v1servers)
- [3.14 Node lấy danh sách principal GET /v1/node/principals](ca.md#314-node-lấy-danh-sách-principal-get-v1nodeprincipals)
- [3.15 Node báo sự kiện đăng nhập POST /v1/node/events](ca.md#315-node-báo-sự-kiện-đăng-nhập-post-v1nodeevents)
- [3.16 Nhật ký của tôi GET /v1/audit/me](ca.md#316-nhật-ký-của-tôi-get-v1auditme)
- [3.17 Admin duyệt thiết bị](ca.md#317-admin-duyệt-thiết-bị)
- [3.18 Admin xác nhận phần cứng và gỡ xác nhận (attest và unattest)](ca.md#318-admin-xác-nhận-phần-cứng-và-gỡ-xác-nhận-attest-và-unattest)
- [3.19 Admin xóa hẳn thiết bị](ca.md#319-admin-xóa-hẳn-thiết-bị)
- [3.20 Vòng đời thiết bị](ca.md#320-vòng-đời-thiết-bị)
- [3.21 Thu hồi toàn bộ thiết bị và cert của một người dùng](ca.md#321-thu-hồi-toàn-bộ-thiết-bị-và-cert-của-một-người-dùng)
- [3.22 Admin đọc dữ liệu: thiết bị, người dùng, quyền của user, tính năng, chứng chỉ](ca.md#322-admin-đọc-dữ-liệu-thiết-bị-người-dùng-quyền-của-user-tính-năng-chứng-chỉ)
- [3.23 Tra cứu thư mục người dùng Keycloak](ca.md#323-tra-cứu-thư-mục-người-dùng-keycloak)
- [3.24 Tra cứu audit của admin (JSON và CSV)](ca.md#324-tra-cứu-audit-của-admin-json-và-csv)
- [3.25 Tạo server (kèm tạo client Keycloak cho node)](ca.md#325-tạo-server-kèm-tạo-client-keycloak-cho-node)
- [3.26 Sửa server](ca.md#326-sửa-server)
- [3.27 Xóa server](ca.md#327-xóa-server)
- [3.28 Tạo phiên cài một lần cho node](ca.md#328-tạo-phiên-cài-một-lần-cho-node)
- [3.29 Xoay client secret của node](ca.md#329-xoay-client-secret-của-node)
- [3.30 Grant: tạo, liệt kê, xóa](ca.md#330-grant-tạo-liệt-kê-xóa)
- [3.31 Nhóm server](ca.md#331-nhóm-server)
- [3.32 Tag của server](ca.md#332-tag-của-server)
- [3.33 Quản lý host_allow do admin](ca.md#333-quản-lý-host_allow-do-admin)
- [3.34 Ký chứng chỉ qua Vault, xác minh cert Vault trả về và gia hạn token Vault](ca.md#334-ký-chứng-chỉ-qua-vault-xác-minh-cert-vault-trả-về-và-gia-hạn-token-vault)
- [3.35 Job nền: retention audit và dọn phiên cài](ca.md#335-job-nền-retention-audit-và-dọn-phiên-cài)

### Node agent, triển khai, Vault và Keycloak

- [4.1 Khởi động node, nạp cấu hình, vòng lặp đồng bộ](node.md#41-khởi-động-node-nạp-cấu-hình-vòng-lặp-đồng-bộ)
- [4.2 Lấy token client_credentials, xoay secret và thử lại khi 403](node.md#42-lấy-token-client_credentials-xoay-secret-và-thử-lại-khi-403)
- [4.3 Đồng bộ User CA và ghim vân tay](node.md#43-đồng-bộ-user-ca-và-ghim-vân-tay)
- [4.4 Đồng bộ KRL và chống lùi krl_version](node.md#44-đồng-bộ-krl-và-chống-lùi-krl_version)
- [4.5 Đồng bộ principals thành AuthorizedPrincipalsFile](node.md#45-đồng-bộ-principals-thành-authorizedprincipalsfile)
- [4.6 Xác định hostname, xin và gia hạn host certificate](node.md#46-xác-định-hostname-xin-và-gia-hạn-host-certificate)
- [4.7 Kiểm KRL của Host CA và chống vòng lặp thu hồi](node.md#47-kiểm-krl-của-host-ca-và-chống-vòng-lặp-thu-hồi)
- [4.8 Vòng đời host certificate trên node](node.md#48-vòng-đời-host-certificate-trên-node)
- [4.9 Gửi log đăng nhập sshd về CA (ship)](node.md#49-gửi-log-đăng-nhập-sshd-về-ca-ship)
- [4.10 Chế độ -once](node.md#410-chế-độ--once)
- [4.11 Giới hạn login_failed và danh sách CA tin cậy (trustedca)](node.md#411-giới-hạn-login_failed-và-danh-sách-ca-tin-cậy-trustedca)
- [4.12 Admin tạo phiên cài một lần (POST install-sessions)](node.md#412-admin-tạo-phiên-cài-một-lần-post-install-sessions)
- [4.13 Tiêu thụ link GET /i/TOKEN (một lần)](node.md#413-tiêu-thụ-link-get-itoken-một-lần)
- [4.14 Script chung /install.sh và tải binary /dl](node.md#414-script-chung-installsh-và-tải-binary-dl)
- [4.15 install-node.sh giai đoạn 1: kiểm tra, cấu hình, tải và ghim (chưa chạm sshd)](node.md#415-install-nodesh-giai-đoạn-1-kiểm-tra-cấu-hình-tải-và-ghim-chưa-chạm-sshd)
- [4.16 install-node.sh giai đoạn 2: cài, chạy thử, host cert, dịch vụ, cấu hình sshd](node.md#416-install-nodesh-giai-đoạn-2-cài-chạy-thử-host-cert-dịch-vụ-cấu-hình-sshd)
- [4.17 install-node.sh --uninstall](node.md#417-install-nodesh---uninstall)
- [4.18 Triển khai production: build, đẩy image, migrate, lên dịch vụ, đồng bộ lên server](node.md#418-triển-khai-production-build-đẩy-image-migrate-lên-dịch-vụ-đồng-bộ-lên-server)
- [4.19 CA gọi Vault: khởi tạo, ký user và host cert, gia hạn token](node.md#419-ca-gọi-vault-khởi-tạo-ký-user-và-host-cert-gia-hạn-token)
- [4.20 Vault prod: khởi động, init, unseal, setup.sh, audit, token cho CA](node.md#420-vault-prod-khởi-động-init-unseal-setupsh-audit-token-cho-ca)
- [4.21 Keycloak realm dev, client và vòng đời client của node](node.md#421-keycloak-realm-dev-client-và-vòng-đời-client-của-node)
- [4.22 Môi trường dev: make up, real-config, dev-keys, node-dist](node.md#422-môi-trường-dev-make-up-real-config-dev-keys-node-dist)
- [4.23 sshd thử nghiệm trong dev (profile sshd)](node.md#423-sshd-thử-nghiệm-trong-dev-profile-sshd)
- [4.24 Cloudflare Tunnel và Caddy làm cổng vào](node.md#424-cloudflare-tunnel-và-caddy-làm-cổng-vào)
- [4.25 Topology triển khai production](node.md#425-topology-triển-khai-production)
- [4.26 Topology môi trường dev](node.md#426-topology-môi-trường-dev)

### Admin portal, app Apple và phần kế hoạch

- [5.0 Bản đồ thành phần và ranh giới tin cậy](portal.md#50-bản-đồ-thành-phần-và-ranh-giới-tin-cậy)
- [5.1 Đăng nhập admin portal](portal.md#51-đăng-nhập-admin-portal)
- [5.2 Nâng quyền cho thao tác nguy hiểm (đăng nhập lại, WWW-Authenticate)](portal.md#52-nâng-quyền-cho-thao-tác-nguy-hiểm-đăng-nhập-lại-www-authenticate)
- [5.3 Thiết bị: duyệt, thu hồi, xác nhận phần cứng, xóa hẳn](portal.md#53-thiết-bị-duyệt-thu-hồi-xác-nhận-phần-cứng-xóa-hẳn)
- [5.4 Người dùng: xem quyền hiệu lực và thu hồi người dùng](portal.md#54-người-dùng-xem-quyền-hiệu-lực-và-thu-hồi-người-dùng)
- [5.5 Cấp và xóa quyền (Grants)](portal.md#55-cấp-và-xóa-quyền-grants)
- [5.6 Tạo và sửa server, tự tạo client Keycloak cho node](portal.md#56-tạo-và-sửa-server-tự-tạo-client-keycloak-cho-node)
- [5.7 Phiên cài node một lần (install session)](portal.md#57-phiên-cài-node-một-lần-install-session)
- [5.8 Xoay secret client của node](portal.md#58-xoay-secret-client-của-node)
- [5.9 Nhóm server và tag](portal.md#59-nhóm-server-và-tag)
- [5.10 Host allow (mẫu hostname được cấp host certificate)](portal.md#510-host-allow-mẫu-hostname-được-cấp-host-certificate)
- [5.11 Tra cứu Audit và Chứng chỉ, xuất CSV](portal.md#511-tra-cứu-audit-và-chứng-chỉ-xuất-csv)
- [5.12 App iOS: lấy cấu hình CA và đăng nhập](portal.md#512-app-ios-lấy-cấu-hình-ca-và-đăng-nhập)
- [5.13 Enroll thiết bị, proof-of-possession và chờ duyệt](portal.md#513-enroll-thiết-bị-proof-of-possession-và-chờ-duyệt)
- [5.14 Xin chứng chỉ SSH và chế độ tương thích xuất khóa tạm](portal.md#514-xin-chứng-chỉ-ssh-và-chế-độ-tương-thích-xuất-khóa-tạm)
- [5.15 Terminal SSH nhúng trên iOS và xác minh host certificate](portal.md#515-terminal-ssh-nhúng-trên-ios-và-xác-minh-host-certificate)
- [5.16 App macOS (menu bar): giao diện của CLI sshtrust](portal.md#516-app-macos-menu-bar-giao-diện-của-cli-sshtrust)
- [5.17 Tin cậy host trên các client: Host CA, @cert-authority và KRL](portal.md#517-tin-cậy-host-trên-các-client-host-ca-cert-authority-và-krl)
- [5.18 Nhiều CA (profile) trên một client](portal.md#518-nhiều-ca-profile-trên-một-client)
- [5.19 Gateway ghi phiên cho prod (DỰ KIẾN, CHƯA CÀI)](portal.md#519-gateway-ghi-phiên-cho-prod-dự-kiến-chưa-cài)
- [5.20 Agent client: cấp quyền vĩnh viễn và theo yêu cầu (DỰ KIẾN, CHƯA CÀI)](portal.md#520-agent-client-cấp-quyền-vĩnh-viễn-và-theo-yêu-cầu-dự-kiến-chưa-cài)
- [5.21 Duyệt qua Telegram (DỰ KIẾN, CHƯA CÀI)](portal.md#521-duyệt-qua-telegram-dự-kiến-chưa-cài)
