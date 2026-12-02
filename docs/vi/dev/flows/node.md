## 4. Node agent, triển khai và Vault/Keycloak (phía hạ tầng)

Phần này mô tả theo đúng mã nguồn hiện tại: `cmd/sshtrust-node`, `internal/node/*`, `deploy/*`, `Dockerfile`, `Makefile`, và phần CA gọi Vault (`internal/ca/vault*.go`) cùng các route node của `internal/server`.

Quy ước alias: U = người dùng/quản trị viên, ADM = Admin portal, C = Client CLI, KC = Keycloak, CA = CA server, DB = Registry (PostgreSQL), V = Vault, N = Node agent (sshtrust-node), S = Server SSH (sshd), SH = Script cài node (install.sh), OP = Vận hành (docker compose, make, systemd).

Tóm tắt kiến trúc node (chỉ để định hướng, chi tiết ở từng luồng):

- Node chạy root dưới systemd, không giữ khóa CA. Mỗi chu kỳ (`-interval`, mặc định 1 phút) node chạy: User CA, KRL (không cần token), rồi principals (cần token), rồi host cert (cần token). Mỗi bước lỗi độc lập, file cũ được giữ.
- Việc gửi log đăng nhập chạy ở goroutine riêng, không chặn sshd hay các đồng bộ trên.
- sshd chỉ đọc file trong `/etc/ssh/sshtrust/` qua `TrustedUserCAKeys`, `RevokedKeys`, `AuthorizedPrincipalsFile`, `HostCertificate`.

### 4.1 Khởi động node, nạp cấu hình, vòng lặp đồng bộ

Node đọc cờ và biến môi trường, kiểm tra từng giá trị (thoát mã 2 nếu sai), dựng các bộ đồng bộ rồi chạy vòng lặp theo `-interval`. Cấu hình sai thì thoát ngay, không chạy nửa vời.

Điểm vào: `sshtrust-node` (systemd unit `sshtrust-node.service`, `ExecStart=/usr/local/bin/sshtrust-node`), cờ `-ca`, `-dir`, `-interval`, `-once`, các biến `SSHTRUST_*` (xem bảng cuối file).

```mermaid
sequenceDiagram
  autonumber
  participant OP as Vận hành (systemd)
  participant N as Node agent
  participant CA as CA server
  participant KC as Keycloak
  OP->>N: khởi động sshtrust-node
  N->>N: ParseCAURL (https bắt buộc, http chỉ khi insecure-dev)
  N->>N: -interval phải dương, tạo thư mục user_ca và krl
  N->>N: ghim User CA (-user-ca-fingerprint) hoặc cảnh báo không ghim
  N->>N: đọc SSHTRUST_CLIENT_SECRET rồi Unsetenv
  alt có token-url hoặc client-id hoặc secret
    N->>N: đủ cả ba (token-url, client-id, secret) nếu không thoát mã 2
    N->>N: ParseTokenURL, dựng CAClient với TokenSource
  else không có thông tin client
    N->>N: chỉ đồng bộ User CA và KRL, không principals, ship, host cert
  end
  N->>N: ship-logins hoặc host-cert mà thiếu client thì thoát mã 2
  N->>N: dựng PrincipalsSyncer và HostCertRenewer nếu bật
  N->>CA: runAll lần đầu (xem 4.3 đến 4.7)
  CA-->>N: kết quả từng bước
  opt -ship-logins và không -once
    N->>N: chạy goroutine runShipper (xem 4.9)
  end
  loop mỗi interval
    N->>CA: runAll
    N->>KC: token khi cần (xem 4.2)
  end
  OP->>N: SIGTERM hoặc SIGINT dừng vòng lặp
```

Mã nguồn: `cmd/sshtrust-node/main.go:main`, `newHostCertRenewer`, `runShipper`; `internal/node/fetch.go:ParseCAURL`, `NewHTTPClient`; `internal/node/token.go:ParseTokenURL`.

Nhánh lỗi và luật an toàn:
- CA URL không phải https mà không có `-insecure-dev`: thoát mã 2. Có `-insecure-dev` thì ghi WARN.
- Bí mật chỉ nhận qua `-client-secret-file` (khuyến nghị, cảnh báo nếu group/others đọc được) hoặc env `SSHTRUST_CLIENT_SECRET` (WARN: `Unsetenv` không xóa được `/proc/<pid>/environ`). Không có cờ cho giá trị secret.
- `runAll` đếm số bước lỗi nhưng không dừng: lỗi KRL không cản principals, lỗi principals không cản host cert.
- `-host-cert` hay `-ship-logins` không có client credentials: thoát mã 2.
- HTTP client dùng timeout 20 giây, không theo redirect đổi scheme hoặc host, tối đa 5 redirect.

### 4.2 Lấy token client_credentials, xoay secret và thử lại khi 403

Node xin access token của service account Keycloak bằng `grant_type=client_credentials`, cache lại, và tự làm mới. Khi CA báo token cấp trước lần xoay secret (403), node lấy token mới bằng secret hiện tại và thử lại đúng một lần.

Điểm vào: mọi gọi tới `GET /v1/node/principals`, `POST /v1/node/events`, `POST /v1/hosts/sign` đi qua `CAClient.do`.

```mermaid
sequenceDiagram
  autonumber
  participant N as Node agent
  participant KC as Keycloak
  participant CA as CA server
  N->>N: Token: còn cache và chưa quá hạn trừ 30 giây thì dùng lại
  N->>N: SecretFunc đọc lại file secret mỗi lần xin token
  N->>KC: POST token-url, client_id, client_secret, grant_type client_credentials
  KC-->>N: access_token, expires_in
  N->>N: sống tối thiểu 40 giây, hết hạn ghi nhận trừ 30 giây
  N->>CA: yêu cầu với Authorization Bearer
  alt 200
    CA-->>N: nội dung
  else 401
    CA-->>N: 401
    N->>N: Invalidate cache, lần sau xin token mới
  else 403 với chữ token cấp trước khi xoay secret
    CA-->>N: 403 ErrNodeTokenRotated
    N->>N: invalidateIf chỉ bỏ token vừa bị từ chối
    N->>KC: xin token mới bằng secret hiện tại
    KC-->>N: access_token mới
    N->>CA: gửi lại đúng một lần
    CA-->>N: 200 hoặc vẫn 403 thì trả lỗi, không thử tiếp
  else 403 khác
    CA-->>N: 403 và lý do
    N->>N: không thử lại, trả HTTPError
  end
```

Mã nguồn: `internal/node/token.go:TokenSource.Token`, `fetch`, `Invalidate`, `invalidateIf`; `internal/node/caclient.go:CAClient.do`, `send`, `isStaleTokenRefusal`; phía CA `internal/policy/host.go:NodeTokenPredatesRotation`, `internal/server/access.go:nodePrincipals`.

Nhánh lỗi và luật an toàn:
- CA từ chối token có `iat` nhỏ hơn hoặc bằng thời điểm xoay secret cộng 60 giây (`NodeTokenRotationSkew`). Vì vậy ngay sau khi xoay, lần thử lại duy nhất có thể vẫn bị 403; chu kỳ kế tiếp (1 phút sau) sẽ qua.
- Thử lại dùng `invalidateIf(tok)` để nhiều goroutine (sync và shipper) không vứt token mới của nhau.
- Lỗi xin token (secret rỗng, file không đọc được, Keycloak trả khác 200, phản hồi quá 64 KiB hoặc không phải JSON bearer) trả lỗi, không lộ secret hay token trong log.
- Mọi phản hồi CA bị chặn theo `maxResp`; vượt quá thì lỗi, không cắt âm thầm.

### 4.3 Đồng bộ User CA và ghim vân tay

Mỗi chu kỳ node tải `GET /v1/ca/user.pub` (công khai, không token), kiểm, ghim vân tay và ghi atomic `user_ca.pub` cho sshd (`TrustedUserCAKeys`).

Điểm vào: tự động mỗi `-interval`; `-user-ca-fingerprint` hoặc `SSHTRUST_USER_CA_FINGERPRINT` để ghim; `-user-ca` đổi đường dẫn file.

```mermaid
sequenceDiagram
  autonumber
  participant N as Node agent
  participant CA as CA server
  participant V as Vault
  participant S as Server SSH
  N->>CA: GET /v1/ca/user.pub (không token)
  CA->>CA: UserCAPublicKey đã nạp lúc khởi động
  Note over CA,V: Khóa được CA đọc từ Vault một lần ở Init (xem 4.19)
  CA-->>N: khóa công khai ecdsa-sha2-nistp256
  N->>N: Fetch từ chối khác 200, rỗng, quá 16 MiB
  N->>N: Validate: mọi dòng là khóa công khai thuần, không phải certificate
  alt có ghim vân tay
    N->>N: UserCAPinFilter từng dòng: tối đa 20 khóa, không option
    N->>N: MỌI khóa phải khớp một vân tay ghim, nếu không bỏ cả file
    N->>N: ghi lại mỗi khóa một dòng chuẩn, bỏ comment và trùng lặp
  else không ghim
    N->>N: chỉ ValidateUserCA và đã cảnh báo ở lúc khởi động
  end
  N->>N: WriteFileAtomic user_ca.pub 0644 (tmp, fsync, rename)
  S->>S: đọc TrustedUserCAKeys ở mỗi kết nối, không cần reload
```

Mã nguồn: `internal/node/sync.go:Syncer.Run`, `syncOne`, `PinUserCA`, `NewSyncer`; `internal/node/validate.go:ValidateUserCA`, `UserCAPinFilter`, `ParseFingerprints`; `internal/node/fetch.go:Fetch`, `WriteFileAtomic`; `internal/server/server.go:userCA`.

Nhánh lỗi và luật an toàn:
- Mọi lỗi (mạng, status, rỗng, không parse, sai vân tay) giữ nguyên file cũ, đếm một bước lỗi, các bước khác vẫn chạy.
- Xoay khóa User CA: ghim cả vân tay cũ và mới (ngăn bằng dấu phẩy); khi đã chuyển xong thì bỏ vân tay cũ.
- Nếu file chưa có và lần đầu thất bại, sshd chưa có khóa để tin; script cài chỉ bật sshd sau khi lần chạy thử thành công (xem 4.16).
- `OnChange` của Syncer không được gán trong `main`, nên không reload sshd khi User CA hoặc KRL đổi (sshd tự đọc lại mỗi kết nối).

### 4.4 Đồng bộ KRL và chống lùi krl_version

Node tải `GET /v1/krl` (KRL của User CA, nhị phân), kiểm cấu trúc, so `krl_version` với trạng thái đã áp dụng để từ chối bản cũ hơn, rồi ghi `revoked.krl` cho `RevokedKeys`.

Điểm vào: tự động mỗi `-interval`; `-krl` đổi đường dẫn (trạng thái ở `<krl>.state`).

```mermaid
sequenceDiagram
  autonumber
  participant N as Node agent
  participant CA as CA server
  participant DB as Registry
  participant S as Server SSH
  N->>CA: GET /v1/krl (không token)
  CA->>CA: giới hạn krl_per_minute theo IP, cache KRL 5 giây
  CA->>DB: RevokedSerials chưa hết hạn
  DB-->>CA: danh sách serial
  CA->>CA: BuildKRL bằng ssh-keygen -k, krl_version là giờ CA (giây unix)
  CA-->>N: nhị phân KRL, Cache-Control no-store
  N->>N: ParseKRL: magic, version 1, header, các section khớp độ dài
  N->>N: KRLGuard.Gate đọc revoked.krl.state
  alt chưa có state (lần đầu)
    N->>N: chấp nhận mọi KRL hợp lệ
  else krl_version nhỏ hơn đã áp dụng
    N->>N: từ chối KRL rollback, giữ file cũ
  else cùng sha256
    N->>N: không làm gì
  else bằng hoặc lớn hơn với nội dung khác
    N->>N: chấp nhận
  end
  N->>N: kẹp mốc lưu về tối đa now cộng 5 phút nếu CA lệch đồng hồ
  N->>N: commit ghi state 0600 TRƯỚC khi thay file
  N->>N: WriteFileAtomic revoked.krl 0644
  S->>S: RevokedKeys đọc lại ở mỗi kết nối
```

Mã nguồn: `internal/node/krlstate.go:KRLGuard.Gate`, `load`, `save`; `internal/node/validate.go:ParseKRL`; `internal/server/krl.go:krl`; `internal/ca/krl.go`.

Nhánh lỗi và luật an toàn:
- State hỏng: node báo lỗi `KRL state ... (fix or remove it)` và giữ KRL cũ. Không âm thầm tắt bảo vệ, không âm thầm bỏ.
- Ghi state lỗi thì không thay file KRL (commit trước khi thay).
- KRL cũ còn hơn không có: lỗi mạng giữ bản đang có; chứng chỉ ngắn hạn giới hạn rủi ro còn lại.
- Nếu `krl_version` của CA vượt now cộng 5 phút, KRL vẫn được áp dụng nhưng mốc chỉ nhích tới cận kẹp; tới khi đồng hồ node đuổi kịp, KRL sinh trước mốc bị từ chối là rollback (có log, tự hết).
- Cài lần đầu: nếu `revoked.krl` chưa có thì sshd `RevokedKeys` trỏ file không tồn tại; script cài bảo đảm lần chạy thử đã tạo file trước khi bật cấu hình sshd.

### 4.5 Đồng bộ principals thành AuthorizedPrincipalsFile

Node lấy `GET /v1/node/principals`, chọn đúng một server, kiểm từng tên và ghi mỗi tài khoản Unix một file `principals/<account>` chứa `<server>:<account>`. Quyền cấp và thu hồi (grant) tới sshd qua đây.

Điểm vào: tự động mỗi `-interval` khi có client credentials; `-server` hoặc `SSHTRUST_SERVER`; `-principals-dir`.

```mermaid
sequenceDiagram
  autonumber
  participant N as Node agent
  participant KC as Keycloak
  participant CA as CA server
  participant DB as Registry
  participant S as Server SSH
  N->>KC: lấy token (xem 4.2)
  N->>CA: GET /v1/node/principals Bearer
  CA->>CA: CheckNodeIdentity: service account của client node
  CA->>DB: ListServers
  DB-->>CA: các server
  CA->>CA: giữ server có node_client bằng azp, ghim sub nếu có
  CA->>CA: server nào token cấp trước xoay secret thì 403
  CA-->>N: servers với name, hostname, accounts
  N->>N: BuildPrincipals chọn đúng một server (-server), không gộp server
  N->>N: kiểm account regex, principal regex, tiền tố server:
  N->>N: ApplyPrincipals: đọc manifest principals/.managed
  alt file chưa tồn tại
    N->>N: claim vào manifest TRƯỚC khi tạo file
  else file có sẵn nhưng không thuộc manifest
    N->>N: bỏ qua và báo lỗi, không ghi đè
  end
  N->>N: WriteFileAtomic 0644, mỗi dòng một principal
  N->>N: xóa file managed mà CA không còn liệt kê (thu hồi có hiệu lực)
  S->>S: AuthorizedPrincipalsFile /etc/ssh/sshtrust/principals/%u
```

Mã nguồn: `internal/node/principals.go:PrincipalsSyncer.Run`, `BuildPrincipals`, `selectServer`, `ApplyPrincipals`; `internal/server/access.go:nodePrincipals`.

Nhánh lỗi và luật an toàn:
- Mạng, HTTP, JSON hỏng: giữ nguyên mọi file. Chỉ một phản hồi parse được mới có quyền thay đổi file, khi đó là nguồn sự thật.
- CA liệt kê nhiều server mà `-server` rỗng, `-server` không có trong danh sách, hoặc trùng tên: lỗi, giữ nguyên file (log nêu rằng thu hồi ở CA chưa tới host này).
- Danh sách server rỗng được hiểu là node không phục vụ server nào: file do node tạo bị xóa.
- Principal sai ký tự hoặc không bắt đầu bằng `<tên server>:` bị bỏ và ghi log; chỉ có thể làm giảm quyền, không bao giờ tăng.
- Giới hạn: 4 MiB phản hồi, 4096 account, 1024 principal mỗi account. `.managed` bắt đầu bằng dấu chấm nên không đụng tên account hợp lệ.
- Lưu ý: danh sách trả về là tĩnh theo server (tất cả account của server); grant quyết định ai nhận principal trong chứng chỉ, không phải node.

### 4.6 Xác định hostname, xin và gia hạn host certificate

Node chứng minh sở hữu khóa host P-256 bằng proof-of-possession, xin `POST /v1/hosts/sign`, kiểm kỹ chứng chỉ trả về, ghi atomic, chạy `sshd -t` rồi reload sshd.

Điểm vào: `-host-cert` hoặc `SSHTRUST_HOST_CERT=1` (installer đặt 1), `-host-key`, `-host-names`, `-host-ca-fingerprint`, `-host-cert-file`, `-host-cert-reload-cmd`, `-host-cert-check-cmd`.

```mermaid
sequenceDiagram
  autonumber
  participant N as Node agent
  participant KC as Keycloak
  participant CA as CA server
  participant DB as Registry
  participant V as Vault
  participant S as Server SSH
  N->>N: LoadHostKey chỉ nhận ECDSA P-256, không passphrase
  alt -host-names đã đặt
    N->>N: NormalizeHostnames
  else để trống
    N->>CA: GET /v1/node/principals lấy hostname của server
    CA-->>N: servers[].hostname, CA cũ không trả thì os.Hostname kèm WARN
  end
  N->>N: inspect: cert hiện có hợp lệ và còn hơn 1/3 đời, không thì cần xin
  N->>N: HostSignMessage và Prove ký bằng khóa host (timestamp, tên, khóa)
  N->>CA: POST /v1/hosts/sign host_public_key, hostnames, timestamp, proof
  CA->>CA: giới hạn hosts.sign, chỉ service account, VerifyProof
  CA->>DB: ListServers và host_allow hiệu lực
  CA->>CA: DecideHostIn: đúng hostname của server trong registry
  CA->>V: POST ssh-host/sign/sshtrust-host (xem 4.19)
  V-->>CA: signed_key
  CA->>DB: RecordHostCert rồi recheck FOR SHARE, audit host_cert.issue
  CA-->>N: certificate, serial, hostnames, valid_until
  N->>N: VerifyHostCert: loại host, khóa, đúng principals, không option, có hạn, chữ ký, ghim host CA
  N->>N: WriteFileAtomic ssh_host_ecdsa_key-cert.pub 0644
  N->>N: StateCmd systemctl is-active, CheckCmd sshd -t
  N->>S: ReloadCmd systemctl reload ssh hoặc sshd
  S->>S: HostCertificate nạp lại, trình chứng chỉ cho client
```

Mã nguồn: `internal/node/hostcert.go:HostCertRenewer.Run`, `check`, `inspect`, `request`, `retryReload`, `VerifyHostCert`, `LoadHostKey`; `internal/node/hostnames.go:HostnameResolver.Resolve`; `internal/api` (`HostSignMessage`, `Prove`); `internal/server/server.go:hostSign`.

Nhánh lỗi và luật an toàn:
- Thất bại giữ chứng chỉ hiện có (còn hạn). Backoff trong bộ nhớ sau mỗi lỗi: 1, 2, 4, 8 rồi 15 phút (trần 15), xóa khi thành công hoặc khi node khởi động lại. Giữa các lần chờ `Run` trả nil.
- 403 từ CA kèm gợi ý: hostname của server trong registry phải nằm trong `policy.host_allow` hoặc mục `policy.hosts`; đặt `-host-names` đúng hostname đó.
- Chứng chỉ CA trả về không khớp (khác khóa, khác principals, có option hoặc extension, vô hạn, ký bởi chính khóa host, sai vân tay ghim): từ chối, không ghi gì.
- Không có `-host-ca-fingerprint`: chỉ WARN, chấp nhận chứng chỉ ký bởi bất kỳ khóa CA nào (CA có thể là kẻ giả).
- Reload mặc định chỉ khi `systemctl is-active` không phải inactive, failed, unknown (sshd chưa chạy thì tự đọc cert khi khởi động). Lệnh reload tùy chỉnh được giữ nguyên hành vi. Nếu `sshd -t` hoặc reload lỗi, file cert được giữ và việc reload được thử lại ở chu kỳ sau.
- Lần kiểm đầu tiên của mỗi tiến trình luôn đặt reload chờ (một lần) để bắt trường hợp tiến trình trước ghi file mà chưa reload.
- Tên host chứa wildcard hoặc ký tự lạ bị từ chối, tối đa 16 tên.

### 4.7 Kiểm KRL của Host CA và chống vòng lặp thu hồi

Mỗi lần kiểm, nếu cert còn dùng được và chưa gần hết hạn, node tải `GET /v1/krl/host` và hỏi `ssh-keygen -Q` xem serial có bị thu hồi không; bị thu hồi thì xin cert mới.

Điểm vào: trong `HostCertRenewer.check` mỗi chu kỳ khi `KRLURL` đặt (luôn đặt khi `-host-cert`).

```mermaid
sequenceDiagram
  autonumber
  participant N as Node agent
  participant CA as CA server
  participant DB as Registry
  N->>N: inspect cert: còn dùng được và hơn 1/3 đời
  N->>CA: GET /v1/krl/host (không token)
  CA->>DB: RevokedHostSerials chưa hết hạn
  DB-->>CA: serial host cert bị thu hồi
  CA-->>N: KRL của Host CA, 404 nếu CA không có Host CA
  N->>N: fetchHostKRL tối đa 4 MiB, ParseKRL
  N->>N: ghi KRL và cert vào thư mục tạm 0700 cạnh cert
  N->>N: ssh-keygen -Q -f krl cert
  alt REVOKED
    N->>N: lý do certificate revoked by the host CA
    N->>N: xin cert mới như 4.6
    N->>N: ghi nhớ issuedSerial của cert mới
  else ok
    N->>N: xóa streak, không làm gì
  else không kiểm được (thiếu ssh-keygen, KRL lỗi, mạng)
    N->>N: WARN mỗi vòng, fail-open: giữ cert, hết hạn vẫn được gia hạn
  end
  N->>N: vòng sau nếu cert vừa cấp cũng bị thu hồi thì streak tăng
  N->>N: chờ backoff của streak (1, 2, 4, 8, 15 phút) rồi mới xin tiếp
```

Mã nguồn: `internal/node/hostcert_revoke.go:revocationReason`, `revokedByHostKRL`, `fetchHostKRL`; `internal/server/krl.go:hostKRL`.

Nhánh lỗi và luật an toàn:
- Không kiểm được KRL là fail-open có chủ đích (khác KRL của User CA là fail-closed ở mức giữ file cũ): vẫn giữ cert và vẫn gia hạn khi gần hết hạn; log WARN mỗi vòng để người vận hành thấy.
- Dùng `ssh-keygen -Q` thay vì tự parse KRL để dùng đúng phép thử của OpenSSH.
- CA thu hồi host cert khi xóa hoặc đổi tên server, đổi `node_client`, xoay secret (docs/vi/dev/keys.md mục 9). Phía client chỉ có hiệu lực nếu dùng `RevokedHostKeys`.
- Cần gói openssh-client (`ssh-keygen`) trên node; installer cài nếu thiếu.

### 4.8 Vòng đời host certificate trên node

Trạng thái theo góc nhìn của `HostCertRenewer`. Không có trạng thái bền ngoài file cert; `failures`, `nextTry`, `reloadPending`, `issuedSerial` nằm trong bộ nhớ.

Điểm vào: mỗi chu kỳ `HostCertRenewer.Run`.

```mermaid
stateDiagram-v2
  [*] --> ChuaCo
  ChuaCo --> DangXin: khong co file cert
  DangXin --> ChoReload: CA tra cert hop le, ghi file
  DangXin --> Backoff: loi CA 403, mang, cert khong khop
  Backoff --> DangXin: het thoi gian cho 1, 2, 4, 8, 15 phut
  ChoReload --> HopLe: sshd -t dat va reload xong
  ChoReload --> ChoReload: sshd -t hoac reload loi, thu lai chu ky sau
  HopLe --> GanHetHan: con duoi 1/3 doi
  HopLe --> BiThuHoi: ssh-keygen -Q bao REVOKED
  HopLe --> KhongDung: sai khoa, sai ten, sai pin, het han
  GanHetHan --> DangXin
  BiThuHoi --> DangXin: co loop guard
  KhongDung --> DangXin
  HopLe --> HopLe: kiem tra, khong doi
  HopLe --> [*]: gỡ cài đặt, giữ file cert
```

Mã nguồn: `internal/node/hostcert.go` (`inspect`, `check`, `Run`, `defaultBackoff`), `internal/node/hostcert_revoke.go`. Thời hạn mặc định của CA là 720 giờ (`policy.DefaultHostTTL`), tối đa 2160 giờ.

Nhánh lỗi và luật an toàn:
- Ngưỡng gia hạn: còn dưới 1/3 tổng đời (`renewDivisor = 3`). Với 30 ngày, node bắt đầu xin từ ngày thứ 20.
- Trong mọi trạng thái lỗi, file cert cũ không bị xóa; sshd tiếp tục trình cert đang nạp cho tới khi hết hạn.
- Cert hết hạn mà không thể gia hạn: client tin Host CA sẽ từ chối host; đây là tín hiệu để vận hành xử lý (xem 4.6).

### 4.9 Gửi log đăng nhập sshd về CA (ship)

Node đọc sự kiện đăng nhập từ journald (mặc định) hoặc file syslog, lọc, gộp, gom lô tối đa 200 và `POST /v1/node/events`. Vị trí đã gửi lưu ở `ship.state`.

Điểm vào: `-ship-logins` hoặc `SSHTRUST_SHIP_LOGINS=1`; `-journal-unit`, `-auth-log`, `-ship-state`; yêu cầu sshd `LogLevel VERBOSE`. Bị bỏ qua khi `-once`.

```mermaid
sequenceDiagram
  autonumber
  participant S as Server SSH
  participant N as Node agent
  participant KC as Keycloak
  participant CA as CA server
  participant DB as Registry
  S->>S: ghi dòng Accepted hoặc Failed vào journald hoặc auth.log
  N->>N: loadPos từ ship.state, chưa có thì Initial là bây giờ
  N->>N: JournalSource: journalctl -u unit -o json -f, mỗi lần khởi động theo cursor
  N->>N: ParseJournalLine chỉ nhận _COMM sshd hoặc sshd-session
  N->>N: ParseSSHDMessage: chỉ login bằng certificate, mọi Failed là login_failed
  N->>N: FailedLimiter.Admit (xem 4.11)
  N->>N: collect gom tối đa 200 sự kiện trong 500 ms
  N->>KC: token (xem 4.2)
  N->>CA: POST /v1/node/events Bearer, events kèm server
  CA->>CA: CheckNodeIdentity, node chỉ gửi cho server của mình
  CA->>DB: ghi audit source node, bỏ trùng bằng idempotency key
  CA-->>N: accepted, duplicates, dropped, rejected
  N->>N: savePos ghi state 0600 sau khi CA nhận
  alt 400
    N->>CA: gửi từng sự kiện một, sự kiện bị từ chối thì bỏ
  else lỗi khác
    N->>N: backoff 2 giây tăng gấp đôi tới 5 phút, có jitter
  end
```

Mã nguồn: `internal/node/ship.go:Shipper.Run`, `collect`, `deliver`, `EventPoster.Post`, `loadPos`, `savePos`; `internal/node/source_journal.go:JournalSource.follow`; `internal/node/source_file.go:FileSource.tail`; `internal/node/authlog.go:ParseSSHDMessage`, `ParseJournalLine`, `ParseSyslogLine`; `cmd/sshtrust-node/main.go:runShipper`; `internal/server/audit.go:nodeEvents`.

Nhánh lỗi và luật an toàn:
- Chạy tách biệt khỏi sync; nếu `Shipper.Run` trả lỗi, `runShipper` chờ 30 giây rồi khởi động lại.
- Hàng đợi bộ nhớ 10 000 sự kiện: đầy thì dừng đọc log (log là bộ đệm), không mất sự kiện.
- State hỏng: bắt đầu từ cuối log và log ERROR (không phát lại lịch sử, không kẹt).
- Nguồn file không đáng tin (ai cũng `logger -t sshd` được): CA chỉ coi `verified` khi serial và KeyID khớp chứng chỉ đã cấp. Journald lọc `_COMM`; entry thiếu `_COMM` bị bỏ (fail closed) và log WARN tối đa 5 phút một lần.
- File xoay (đổi inode) hoặc cắt được xử lý; xoay lúc node đang tắt thì sự kiện file cũ không được gửi (WARN).
- Trường do kẻ tấn công điều khiển (account, KeyID) được kiểm: KeyID chứa ký tự điều khiển hoặc dài quá 256 byte thì bỏ `key_id` nhưng vẫn báo sự kiện.
- Cửa sổ giữa POST và ghi state có thể gửi lặp một lô; CA hấp thụ bằng idempotency key, vì vậy `At` được chuẩn hóa RFC 3339 nano UTC.

### 4.10 Chế độ -once

`-once` chạy đúng một vòng `runAll` rồi thoát, mã 1 nếu có bất kỳ bước nào lỗi. Installer dùng nó cho lần chạy thử và để xin host cert lần đầu.

Điểm vào: `sshtrust-node -once` (cùng biến môi trường như dịch vụ); installer chạy qua `run_node_once` trong sandbox `systemd-run`.

```mermaid
flowchart TD
  A["sshtrust-node -once"] --> B["nạp cờ và env, kiểm giá trị"]
  B --> C["runAll"]
  C --> C1["Syncer.Run: User CA và KRL"]
  C1 --> C2{"có client credentials"}
  C2 -->|"có"| C3["PrincipalsSyncer.Run"]
  C2 -->|"không"| C5
  C3 --> C4{"có -host-cert"}
  C4 -->|"có"| C4a["HostCertRenewer.Run"]
  C4 -->|"không"| C5
  C4a --> C5{"failed lớn hơn 0"}
  C5 -->|"có"| X1["exit 1"]
  C5 -->|"không"| X0["thoát mã 0"]
  C -.->|"-ship-logins"| W["WARN ship bị bỏ qua, không chạy shipper"]
  B -.->|"cấu hình sai"| X2["exit 2"]
```

Mã nguồn: `cmd/sshtrust-node/main.go` (đoạn `failed := runAll()` và nhánh `if *once`); `deploy/install-node.sh:run_node_once`, `trial_sync`, `obtain_host_cert`.

Nhánh lỗi và luật an toàn:
- Ở `obtain_host_cert` installer đặt `SSHTRUST_HOST_CERT_RELOAD_CMD=none` để node không reload sshd; installer tự reload sau khi ghi cấu hình sshd.
- Mã thoát của `-once` ở bước xin host cert không được dùng: lần chạy thử trước đó đã loại trừ các lỗi đồng bộ khác; installer xét sự hiện diện file cert và việc log có chuỗi `host certificate renewal failed` hay không.
- Lần chạy thử không bật host cert (`HC_ENV=0`), để thử đồng bộ không phụ thuộc host cert.

### 4.11 Giới hạn login_failed và danh sách CA tin cậy (trustedca)

`FailedLimiter` chặn nhiễu của máy quét; `CAKeyring` cho biết một vân tay CA có phải User CA mà node đang tin không (đọc lại `user_ca.pub` khi file đổi).

Điểm vào: tự động trong `Shipper.collect` cho mọi sự kiện; `TrustedCAs` gán từ `NewCAKeyring(userCAPath).Trusted`.

```mermaid
flowchart TD
  E["sự kiện từ nguồn log"] --> K{"Kind là login_failed"}
  K -->|"không, login"| OKS["gửi, không giới hạn"]
  K -->|"có"| T{"ca_fingerprint có trong CAKeyring"}
  T -->|"có, CA của ta"| OKT["gửi, không giới hạn"]
  T -->|"không hoặc rỗng"| STR["xóa key_id, serial, ca_fingerprint"]
  STR --> LIM{"PerWindow nhỏ hơn 0"}
  LIM -->|"có, tắt"| SEND["gửi"]
  LIM -->|"không"| DUP{"cùng account và remote_addr trong 1 phút"}
  DUP -->|"có"| COAL["gộp: chỉ đếm vào log"]
  DUP -->|"không"| CAP{"đã gửi 60 trong cửa sổ"}
  CAP -->|"có"| DROP["bỏ và đếm vào log"]
  CAP -->|"không"| SEND
```

Mã nguồn: `internal/node/failedlimit.go:FailedLimiter.Admit`, `flush`; `internal/node/trustedca.go:CAKeyring.Trusted`, `reload`; `internal/node/ship.go:Shipper.collect`.

Nhánh lỗi và luật an toàn:
- Đăng nhập thành công không bao giờ bị giới hạn. Thất bại có chứng chỉ của User CA tin cậy không bị giới hạn (chỉ CA của ta ký được, nên hiếm và quan trọng).
- Chứng chỉ do CA lạ ký không chứng minh gì (kẻ tấn công tạo vô hạn): xử lý như thất bại thường và xóa các trường do chúng chọn.
- Schema `NodeEvent` không có trường đếm nên số lần gộp chỉ ghi trong log node.
- `CAKeyring`: file thiếu hoặc không parse thì dùng tiếp tập cũ; trước lần nạp đầu tập rỗng (không tin ai).

### 4.12 Admin tạo phiên cài một lần (POST install-sessions)

Admin tạo lệnh `curl -fsSL <public_url>/i/<token> | sudo bash`. CA đọc (không xoay) secret hiện tại của client node bằng token của chính admin, mã hóa secret bằng khóa dẫn xuất từ token và lưu hash token cùng ciphertext.

Điểm vào: Admin portal gọi `POST /v1/admin/servers/{id}/install-sessions` (cần token nâng quyền và đăng nhập lại gần đây).

```mermaid
sequenceDiagram
  autonumber
  participant U as Quản trị viên
  participant ADM as Admin portal
  participant KC as Keycloak
  participant CA as CA server
  participant DB as Registry
  U->>ADM: chọn server, tạo lệnh cài
  ADM->>KC: đăng nhập lại client nâng quyền (manage-clients)
  KC-->>ADM: token ngắn hạn
  ADM->>CA: POST /v1/admin/servers/ID/install-sessions, ttl_seconds tùy chọn
  CA->>CA: kiểm azp, auth_time, ttl trong 60..3600 giây (mặc định 900)
  CA->>DB: GetServer, cần node_client do SSHTrust tạo
  CA->>CA: CheckProvisionableNodeClient, kiểm ký tự an toàn nhúng script
  CA->>KC: IsManagedNodeClient và ReadNodeClientSecret bằng token của admin
  KC-->>CA: secret hiện tại, không xoay
  CA->>CA: token 32 byte ngẫu nhiên, hash SHA-256 để tra
  CA->>CA: AES-256-GCM, khóa HKDF từ token, AAD là session, server, client
  CA->>DB: CreateInstallSession, phiên cũ cùng server bị thay thế
  CA->>DB: audit install_session.create, không ghi token hay secret
  CA-->>ADM: 201 command, install_url, expires_at, ttl_seconds
  ADM-->>U: hiển thị lệnh một lần
```

Mã nguồn: `internal/server/installsession.go:adminCreateInstallSession`, `newInstallToken`, `sealInstallSecret`, `installSecretKey`; `internal/server/nodeclient.go`; `internal/keycloakadmin`.

Nhánh lỗi và luật an toàn:
- 409: chưa có `public_url`, chưa bật `keycloak.admin_api`, server chưa có `node_client`, client không do SSHTrust tạo, secret hiện tại không nhúng an toàn được (cần `rotate-secret`), hoặc policy.hosts tin client mà không ghim subject.
- Tạo phiên không đổi gì trên Keycloak: node đang chạy không bị ảnh hưởng, phiên hết hạn không hỏng gì.
- Dọn dẹp: `ClearExpiredInstallSecrets` và `PurgeInstallSessions` mỗi lần tạo phiên và qua `RunInstallSessionCleanup` mỗi 10 phút (mọi bản CA chạy, idempotent).
- `rotate-secret` (`POST .../node-client/rotate-secret`) là thao tác riêng, nguy hiểm, huỷ các phiên chưa dùng (đang giữ secret cũ).

### 4.13 Tiêu thụ link GET /i/TOKEN (một lần)

Trên server đích, `curl .../i/<token>` tiêu thụ phiên nguyên tử, giải mã secret và trả script cài đã điền sáu giá trị. Không gọi Keycloak.

Điểm vào: `curl -fsSL https://<ca>/i/<token> | sudo bash`.

```mermaid
sequenceDiagram
  autonumber
  participant U as Quản trị viên
  participant SH as Script cài node
  participant CA as CA server
  participant DB as Registry
  U->>CA: GET /i/TOKEN (không xác thực)
  CA->>CA: chỉ GET, HEAD hoặc OPTIONS bị 405 để bộ quét không tiêu thụ
  CA->>CA: rate limit install theo IP, token phải khớp 43 ký tự base64url
  CA->>CA: kiểm template có đủ 6 placeholder trước khi tiêu thụ
  CA->>DB: ConsumeInstallSession theo hash, xóa ciphertext cùng câu lệnh
  DB-->>CA: phiên (một lần, chưa hết hạn)
  CA->>DB: GetServer, node_client phải còn như lúc tạo phiên
  CA->>CA: CheckProvisionableNodeClient lại, kiểm regex giá trị nhúng
  CA->>CA: openInstallSecret bằng token
  CA->>CA: renderSessionScript một lượt: CA_URL, TOKEN_URL, USER_CA_FP, CLIENT_ID, SERVER, CLIENT_SECRET
  CA->>DB: audit install_session.consume
  CA-->>U: script text/x-shellscript, Cache-Control no-store
  U->>SH: bash đọc script từ stdin
```

Mã nguồn: `internal/server/installsession.go:installSessionScript`; `internal/server/nodeinstall.go:renderSessionScript`, `renderScript`; `deploy/embed.go` (nhúng `install-node.sh`).

Nhánh lỗi và luật an toàn:
- Phiên đã dùng, hết hạn, sai token, server bị xóa, `node_client` đổi: 404 thông báo chung. Mọi lỗi sau khi tiêu thụ làm phiên cháy; phải tạo phiên mới.
- Link là bearer và script chứa secret đang dùng: không dán vào chat, ticket, email; tắt log đường dẫn `/i/*` và body response ở proxy.
- Trong script, chế độ phiên từ chối chạy khi có xtrace, và từ chối `--dry-run` hay `--uninstall` (dùng `/install.sh`).
- Thay thế placeholder một lượt (giá trị thay không bị quét lại), mỗi giá trị khớp regex chặt (không `@`, nháy, `$`, backtick, backslash, khoảng trắng); không bao giờ lấy URL từ header Host hay X-Forwarded-*.

### 4.14 Script chung /install.sh và tải binary /dl

`/install.sh` phục vụ cùng template nhưng chỉ điền ba giá trị công khai; `/dl/{name}` phục vụ binary node và `SHA256SUMS` từ `node_dist_dir`.

Điểm vào: `curl -fsSL https://<ca>/install.sh | sudo [SSHTRUST_*=...] bash [-s -- --dry-run|--uninstall]`.

```mermaid
sequenceDiagram
  autonumber
  participant U as Quản trị viên
  participant SH as Script cài node
  participant CA as CA server
  U->>CA: GET /install.sh
  CA->>CA: public_url rỗng thì 404, rate limit install
  CA->>CA: renderInstallScript điền CA_URL, TOKEN_URL, vân tay User CA
  CA-->>U: script, ba placeholder còn lại giữ nguyên là chưa đặt
  U->>SH: bash, biến SSHTRUST_CLIENT_ID và SSHTRUST_CLIENT_SECRET_FILE
  SH->>CA: GET /dl/sshtrust-node-linux-amd64 hoặc arm64
  CA->>CA: allowlist 3 tên, rate limit riêng 10 lần mỗi phút mỗi IP
  CA->>CA: os.OpenRoot trên node_dist_dir, chỉ file thường
  CA-->>SH: binary, application/octet-stream
  SH->>CA: GET /dl/SHA256SUMS
  CA-->>SH: bảng sha256
  SH->>SH: so sha256 với SSHTRUST_NODE_SHA256 ghim hoặc với SHA256SUMS
  SH->>CA: GET /v1/ca/user.pub
  CA-->>SH: khóa công khai
```

Mã nguồn: `internal/server/nodeinstall.go:installScript`, `download`, `distFiles`; `Dockerfile` (stage `node-dist`, `/opt/sshtrust/dist`); `Makefile:node-dist` (dev).

Nhánh lỗi và luật an toàn:
- `SHA256SUMS` cùng nguồn với binary nên chỉ chống hỏng hoặc tải dở, không chống CA bị chiếm; muốn chắc hơn đặt `SSHTRUST_NODE_SHA256` lấy qua kênh khác.
- HTTP 429 ở `/dl/`: script dừng, in `Retry-After`, không tự thử lại (thử nhanh chỉ làm tệ hơn). Nhiều server sau một NAT dùng chung hạn mức.
- Prod: binary nằm trong image CA (`/opt/sshtrust/dist`, root, 0555), không mount từ host; `node_dist_dir` khác giá trị này bị `prod-check` từ chối. Dev: `bin/dist` mount ở `/dist` (`make node-dist`).
- Chỉ hỗ trợ linux/amd64 và linux/arm64.

### 4.15 install-node.sh giai đoạn 1: kiểm tra, cấu hình, tải và ghim (chưa chạm sshd)

Giai đoạn này chỉ chuẩn bị trong thư mục tạm 0700; không đổi gì trên hệ thống ngoài việc có thể cài gói phụ thuộc. Mọi thứ nằm trong hàm `main` để tải dở không chạy nửa script.

Điểm vào: `bash install-node.sh` (từ `/i/TOKEN` hoặc `/install.sh`), cờ `--dry-run`, `--uninstall`; biến `SSHTRUST_*` (xem phần `usage` của script).

```mermaid
sequenceDiagram
  autonumber
  participant SH as Script cài node
  participant S as Server SSH
  participant CA as CA server
  SH->>SH: đóng stdin, tắt xtrace, đọc secret nhúng vào biến shell không export
  SH->>SH: chế độ phiên: từ chối xtrace, dry-run, uninstall
  SH->>SH: detect_os: Ubuntu 20.04+, Rocky 8/9, khác thì cảnh báo
  SH->>SH: mktemp 0700 làm WORK
  SH->>S: preflight: root, systemd, tìm sshd, ensure_deps, detect_include_support
  SH->>SH: resolve_config: kiểm placeholder, https, regex ký tự, ghim vân tay
  SH->>S: check_existing_sshd: sshd -T và quét Match, Include
  S-->>SH: xung đột RevokedKeys, TrustedUserCAKeys, Match thì dừng trừ SSHTRUST_FORCE
  SH->>S: check_host_key: khóa host phải là P-256, HostCertificate lạ
  SH->>CA: download_binary: /dl binary và SHA256SUMS, so sha256
  SH->>CA: fetch_user_ca: GET /v1/ca/user.pub
  SH->>SH: filter_user_ca: mọi khóa phải khớp ghim, tối đa 20, không certificate
  SH->>SH: resolve_secret: ghi secret ra file tạm 0600, chưa thay file thật
```

Mã nguồn: `deploy/install-node.sh:main`, `detect_os`, `preflight`, `resolve_config`, `check_existing_sshd`, `check_host_key`, `download_binary`, `fetch_user_ca`, `filter_user_ca`, `resolve_secret`.

Nhánh lỗi và luật an toàn:
- Các kiểm tra không phá hủy chạy trước khi cài gói nào; thiếu `sshd` thì dừng (không tự cài `openssh-server`).
- `die` và `fail` in khối kết quả `LỖI ở bước ...` và thoát khác 0. Trap EXIT hoàn nguyên binary, `user_ca.pub`, secret tạm.
- Xung đột sshd (RevokedKeys hay TrustedUserCAKeys có sẵn, khối Match ghi đè, Include quá sâu): dừng, `SSHTRUST_FORCE=1` mới tiếp tục. Chỉ thị hiệu lực sai sẽ bị kiểm lại ở 4.16.
- Secret: file nguồn phải thuộc root; secret nhập qua `/dev/tty` không echo; biến môi trường `SSHTRUST_CLIENT_SECRET` bị cảnh báo vì lộ qua `ps` và log sudo.
- Mọi giá trị đi vào unit systemd phải qua `is_safe` (chống chèn dòng hay biến).

### 4.16 install-node.sh giai đoạn 2: cài, chạy thử, host cert, dịch vụ, cấu hình sshd

Binary và User CA được cài, node chạy thử `-once` trong sandbox, xin host cert, bật dịch vụ và xác minh, và chỉ sau đó mới ghi cấu hình sshd rồi reload.

Điểm vào: tiếp nối 4.15 trong `main` (cùng một lần chạy).

```mermaid
sequenceDiagram
  autonumber
  participant SH as Script cài node
  participant N as Node agent
  participant CA as CA server
  participant KC as Keycloak
  participant S as Server SSH
  SH->>SH: install_binary: giữ binary cũ làm .prev, mv atomic
  SH->>SH: install_user_ca: sao lưu rồi ghi user_ca.pub
  SH->>N: trial_sync: systemd-run sandbox, node -once
  N->>KC: token client_credentials
  N->>CA: user.pub, krl, principals
  N-->>SH: 0 thì thay secret thật và xóa .prev, khác 0 thì hoàn nguyên
  SH->>S: obtain_host_cert: tạo khóa P-256 nếu chưa có, không ghi đè
  SH->>N: node -once với SSHTRUST_HOST_CERT=1, reload none
  N->>CA: POST /v1/hosts/sign
  CA-->>N: cert hoặc 403
  SH->>SH: HC_STATE ok, denied, failed, foreign hoặc nokey
  SH->>SH: install_node_service: unit, drop-in 10-config.conf, enable, restart
  SH->>SH: verify_node_service: chờ 5 giây, đọc log tìm lỗi đồng bộ
  SH->>S: configure_sshd: drop-in 00-sshtrust.conf, Include hoặc khối inline
  SH->>S: sshd -t và sshd -T, kiểm Match bằng sshd -T -C
  S-->>SH: lỗi thì rollback, lỗi do HostCertificate thì thử lại không có nó
  SH->>S: reload_sshd chỉ khi cấu hình hoặc cert đổi
  SH->>SH: post_checks, summary
```

Mã nguồn: `deploy/install-node.sh:install_binary`, `install_user_ca`, `run_node_once`, `trial_sync`, `obtain_host_cert`, `node_unit_content`, `write_unit_dropin`, `install_node_service`, `verify_node_service`, `configure_sshd`, `apply_sshd_config`, `rollback_sshd`, `reload_sshd`, `post_checks`, `summary`, `cleanup`.

Nhánh lỗi và luật an toàn:
- Thứ tự có chủ ý: node chạy và được xác minh trước khi sshd tin CA; nếu node không đồng bộ được thì sshd không bao giờ tin một CA mà KRL không được làm mới.
- Chạy thử lỗi: hoàn nguyên binary (hoặc xóa nếu cài mới), `user_ca.pub` cũ, bỏ secret tạm; KRL và principals đã ghi bởi lần thử được giữ (an toàn nhờ guard chống lùi).
- Host cert tùy chọn: CA 403, CA lỗi, khóa không phải P-256, `HostCertificate` lạ đều không làm hỏng cài đặt; sshd không được bật `HostCertificate`. Chỉ khi xin được mới đưa `SSHTRUST_HOST_CERT=1` vào unit và `HostCertificate` vào sshd (kèm `HostKey` chỉ khi sshd có `HostKey` tường minh mà không có ECDSA).
- Nếu `sshd -t` hoặc `sshd -T` thấy lỗi liên quan HostCertificate: hoàn nguyên cấu hình, gỡ biến host cert khỏi unit, ghi lại không có host cert.
- Cấu hình sshd: ghi drop-in `00-sshtrust.conf` (tiền tố 00 vì sshd lấy giá trị đầu tiên); sshd không hiểu `Include` (OpenSSH dưới 8.2) thì dùng khối `# BEGIN sshtrust`...`# END sshtrust` ở đầu `sshd_config`.
- `TrustedUserCAKeys`, `RevokedKeys` sai hiệu lực thì rollback và `die`; `AuthorizedPrincipalsFile` sai cũng rollback trừ khi `SSHTRUST_FORCE=1`.
- `SSHTRUST_HARDEN=1` tắt mật khẩu và authorized_keys: script nhắc giữ phiên hiện tại và thử đăng nhập bằng chứng chỉ ở phiên mới.
- Reload (không restart) chỉ khi cấu hình đổi; sshd dùng socket activation hoặc chưa chạy thì không cần.

### 4.17 install-node.sh --uninstall

Gỡ theo thứ tự an toàn: gỡ cấu hình sshd trước (kiểm, reload), rồi mới dừng và xóa node, tránh để sshd tin CA mà KRL không được làm mới.

Điểm vào: `curl -fsSL https://<ca>/install.sh | sudo bash -s -- --uninstall` (không dùng được với `/i/TOKEN`).

```mermaid
flowchart TD
  A["--uninstall (chỉ root, Linux, systemd)"] --> B["tìm drop-in 00-sshtrust.conf và khối inline"]
  B --> C{"có cái nào"}
  C -->|"không"| F
  C -->|"có"| D["sshd -t phải đạt TRƯỚC, nếu lỗi thì dừng trừ SSHTRUST_FORCE=1"]
  D --> E["sao lưu, xóa drop-in và khối inline"]
  E --> E2["sshd -t sau khi gỡ"]
  E2 -->|"lỗi"| R["khôi phục cấu hình, node vẫn chạy, dừng"]
  E2 -->|"đạt"| E3["reload sshd"]
  E3 -->|"lỗi"| R2["khôi phục và KHÔNG tắt node, trừ SSHTRUST_FORCE=1"]
  E3 -->|"đạt"| F["systemctl disable --now sshtrust-node"]
  F --> G["xóa unit, drop-in unit, binary, daemon-reload"]
  G --> H["giữ lại: khóa host, /etc/ssh/sshtrust, /etc/sshtrust, sshd_config.sshtrust-bak"]
```

Mã nguồn: `deploy/install-node.sh:do_uninstall`.

Nhánh lỗi và luật an toàn:
- Không bao giờ xóa khóa host của sshd, thư mục `/etc/ssh/sshtrust`, hay `/etc/sshtrust/node-client-secret`; xóa tay `rm -rf` nếu muốn.
- Sau gỡ, sshd không còn tin User CA của sshtrust; thiết lập cứng hóa (tắt mật khẩu) cũng bị gỡ theo.
- Cần xóa secret ở phía Keycloak nếu server không dùng nữa.

### 4.18 Triển khai production: build, đẩy image, migrate, lên dịch vụ, đồng bộ lên server

Image được build sẵn và đẩy lên registry; trên server, `prod-up` kiểm cấu hình, đưa Postgres lên, migrate rồi mới chạy toàn bộ. Server prod không có `make`, nên `prod-sync` đẩy các file compose cần thiết và bước chạy làm tay.

Điểm vào: `make prod-build prod-push`, `make prod-sync`, `make prod-check`, `make prod-migrate`, `make prod-up`.

```mermaid
sequenceDiagram
  autonumber
  participant OP as Vận hành
  participant DB as Registry (PostgreSQL)
  participant V as Vault
  participant CA as CA server
  OP->>OP: make prod-build: đọc deploy/prod/.env, kiểm bằng envcheck.sh
  OP->>OP: docker build sshtrust-ca (kèm node và SHA256SUMS) và sshtrust-admin
  OP->>OP: make prod-push lên registry, tag VERSION và latest
  OP->>OP: make prod-sync: rsync compose, scripts, migrations, vault.hcl, Caddyfile
  OP->>OP: trên server: prod-validate.sh kiểm .env và ca.yaml
  OP->>DB: docker compose up -d --wait postgres
  OP->>DB: exec sshtrust-migrate áp migrations chưa áp
  OP->>V: up -d, Vault sealed, init và unseal tay (xem 4.20)
  OP->>CA: up -d ca admin caddy
  CA->>DB: kiểm schema khi khởi động, thiếu migration thì thoát và restart
  CA->>V: Init đọc public key user và host
  V-->>CA: khóa công khai, sealed thì CA thoát lỗi và thử lại
  CA->>V: RunTokenRenewal gia hạn token (xem 4.19)
  CA-->>OP: /healthz ok (không phản ánh token Vault)
```

Mã nguồn: `Makefile:prod-build`, `prod-check`, `prod-migrate`, `prod-up`, `prod-push`, `prod-sync`; `deploy/prod-validate.sh`; `deploy/envcheck.sh`; `deploy/postgres/migrate.sh`; `deploy/docker-compose.prod.yml`; `Dockerfile`.

Nhánh lỗi và luật an toàn:
- `prod-validate.sh` được nguồn trong cùng shell với `docker compose` và ghim lại `SSHTRUST_SITE`, `SSHTRUST_HTTP_BIND` đã kiểm (compose ưu tiên biến môi trường của shell hơn `--env-file`).
- Kiểm: `POSTGRES_PASSWORD` tối thiểu 16 ký tự `A-Za-z0-9` (ghép vào DSN); `SSHTRUST_SITE` là hostname hoặc `:80`; bind phải là loopback khi `:80`; `http.trusted_proxies` chứa `198.18.250.2/32` (đọc IP Caddy từ compose); `node_dist_dir` đúng `/opt/sshtrust/dist` và có khi `public_url` bật.
- `prod-sync` chỉ đẩy lên (rsync không xóa), `deploy/prod/.env` và `ca.yaml` chỉ đẩy khi có ở máy local; không gồm `dev-secrets` hay `.generated`. `DRY=1` để xem trước, `DEPLOY_HOST` và `DEPLOY_DIR` đọc từ `.env`.
- Migration đọc từ thư mục `../migrations` trên host (không nằm trong image): checkout phải khớp image.
- Quên migrate: CA thoát với thông báo rõ rồi `restart: unless-stopped` thử lại, không hỏng dữ liệu.

### 4.19 CA gọi Vault: khởi tạo, ký user và host cert, gia hạn token

CA không giữ khóa. Lúc khởi động đọc khóa công khai từ `ssh-user/public_key` và `ssh-host/public_key`; ký bằng `POST <mount>/sign/<role>` với `X-Vault-Token`, rồi kiểm lại chứng chỉ trước khi trả; token periodic được tự gia hạn.

Điểm vào: `signer.type: vault` trong `ca.yaml`, token `SSHTRUST_VAULT_TOKEN`, khối `signer.vault` (`addr`, `user_mount`, `user_role`, `host_mount`, `host_role`).

```mermaid
sequenceDiagram
  autonumber
  participant CA as CA server
  participant V as Vault
  participant DB as Registry
  CA->>CA: takeVaultToken đọc rồi xóa SSHTRUST_VAULT_TOKEN khỏi env
  CA->>V: GET /v1/ssh-user/public_key (không token)
  V-->>CA: khóa User CA
  CA->>V: GET /v1/ssh-host/public_key
  V-->>CA: khóa Host CA, trùng khóa User CA thì từ chối khởi động
  CA->>V: GET auth/token/lookup-self rồi chạy RunTokenRenewal
  Note over CA,V: Gia hạn khi còn khoảng nửa TTL, lỗi thì backoff 30s tới 5 phút
  CA->>CA: IssueUser: key_id username@device, principals, ttl, extensions
  CA->>V: POST /v1/ssh-user/sign/sshtrust-user (X-Vault-Token)
  V-->>CA: data.signed_key
  CA->>CA: verifyCert: serial khác 0, loại, khóa, key id, principals, chữ ký, TTL cộng 2 phút
  CA->>CA: IssueHost: hostnames, ttl, cert_type host
  CA->>V: POST /v1/ssh-host/sign/sshtrust-host
  V-->>CA: signed_key, key id do Vault chọn
  CA->>DB: lưu chứng chỉ đã cấp, audit
  alt Vault 401 hoặc 403
    CA->>CA: ErrVaultTokenRejected, log ERROR tối đa mỗi phút
  end
```

Mã nguồn: `internal/ca/vault.go:VaultIssuer.Init`, `publicKey`, `IssueUser`, `IssueHost`, `sign`, `verifyCert`, `do`, `client`; `internal/ca/vault_token.go:RunTokenRenewal`, `lookupSelf`, `renewSelf`; `cmd/sshtrust-ca/main.go` (`takeVaultToken`, `go v.RunTokenRenewal(ctx)`).

Nhánh lỗi và luật an toàn:
- CA không theo redirect của Vault (không gửi `X-Vault-Token` tới host khác); client timeout 10 giây.
- Chứng chỉ Vault trả về không khớp yêu cầu (role cấu hình lệch, mount sai) bị từ chối, không bao giờ mở rộng quyền.
- Vault sealed hoặc chưa init lúc khởi động: CA thoát lỗi, compose khởi động lại tới khi unseal. Sealed lúc CA đang chạy: CA không thoát, mọi lần ký lỗi tới khi unseal; client nhận 500 chung.
- Token: orphan, periodic 768h, policy `sshtrust-ca` cộng `default` (cần `renew-self`, `lookup-self`; không dùng `-no-default-policy`). Root token hoặc token không hết hạn: chỉ WARN, không gia hạn. `explicit_max_ttl` chạm trần: WARN rồi dừng, phải xoay token.
- Vault chạy HTTP nội bộ (không TLS) có chủ đích, chỉ tới được trong mạng compose.
- Nhập khóa có sẵn vào Vault (import): chưa cài (setup.sh chỉ sinh khóa mới bằng `generate_signing_key=true`).

### 4.20 Vault prod: khởi động, init, unseal, setup.sh, audit, token cho CA

Quy trình thủ công lần đầu, mọi lệnh Vault chạy bên trong container qua `docker compose exec` vì cổng 8200 không publish ra host.

Điểm vào: `deploy/vault/README.md` mục 0 đến 8; `deploy/vault/setup.sh`.

```mermaid
sequenceDiagram
  autonumber
  participant OP as Vận hành
  participant V as Vault
  participant CA as CA server
  OP->>V: up -d vault, raft storage vault_data, healthcheck không đỏ khi sealed
  OP->>V: exec vault operator init -key-shares=5 -key-threshold=3
  V-->>OP: 5 unseal key và root token, chỉ hiện một lần
  OP->>V: exec vault operator unseal, 3 người nhập 3 key
  OP->>V: exec -T vault sh -s với setup.sh, VAULT_TOKEN là root
  V->>V: enable ssh-user và ssh-host nếu chưa có
  V->>V: config/ca generate_signing_key EC 256 chỉ khi CA chưa có khóa
  V->>V: ghi role sshtrust-user (ttl 8h, extensions, key id) và sshtrust-host (720h)
  V->>V: ghi policy sshtrust-ca: update trên sign, read public_key
  OP->>V: audit enable file /vault/logs/audit.log
  OP->>V: token create -orphan -policy=sshtrust-ca -period=768h
  V-->>OP: token cho CA
  OP->>OP: ghi SSHTRUST_VAULT_TOKEN vào deploy/prod/.env, chmod 600
  OP->>CA: up -d ca, CA gia hạn token (xem 4.19)
  OP->>V: token revoke -self thu hồi root token
```

Mã nguồn: `deploy/vault/setup.sh`, `deploy/vault/vault.hcl`, `deploy/docker-compose.prod.yml` (service `vault`), `deploy/vault/README.md`.

Nhánh lỗi và luật an toàn:
- Khóa CA do Vault sinh và không ra khỏi Vault. `setup.sh` idempotent: mount có thì bỏ qua, `config/ca` chỉ ghi khi chưa có khóa (ghi lại với `generate_signing_key=true` sẽ thay khóa CA); role và policy ghi lại mỗi lần.
- Role user: `allow_user_key_ids=true` (CA đặt `KeyID = username@device`), `allowed_users "*"`, extensions chỉ `permit-pty`, `permit-agent-forwarding`, `permit-port-forwarding`, `allowed_critical_options "source-address"` (rỗng nghĩa là cho mọi critical option). Role host: `allowed_domains "evg.internal,evgcorp.net"`, `allow_subdomains=true`. Nâng `policy.default_ttl` hoặc `host_ttl` thì phải nâng `max_ttl` cùng lúc.
- Vault luôn sealed sau mỗi lần khởi động lại: cần 3 trong 5 key. Mất từ 3 key trở lên là mất khóa CA vĩnh viễn: dựng Vault mới, phát hành lại niềm tin CA trên toàn bộ node và client.
- `disable_mlock = true` vì raft dùng mmap: host phải tắt swap hoặc mã hóa swap. Không publish cổng 8200 (kể cả loopback).
- Backup: `vault operator raft snapshot save` (chứa khóa CA, mã hóa bằng unseal key); không sao chép thô volume khi Vault đang chạy.

### 4.21 Keycloak realm dev, client và vòng đời client của node

Realm `evg-dev` được import khi Keycloak dev khởi động; client của node trong prod do CA tạo bằng token của admin (`provision_node_client`) hoặc xoay secret khi cần.

Điểm vào: `make keycloak-up` (realm dev); `POST /v1/admin/servers` kèm `provision_node_client` và `POST /v1/admin/servers/{id}/node-client/rotate-secret` (prod).

```mermaid
sequenceDiagram
  autonumber
  participant OP as Vận hành
  participant KC as Keycloak
  participant ADM as Admin portal
  participant CA as CA server
  participant N as Node agent
  OP->>KC: make keycloak-up (kiểm KC_ADMIN_PASSWORD khác admin)
  KC->>KC: start-dev --import-realm evg-dev-realm.json khi realm chưa có
  KC->>KC: client sshtrust-client, sshtrust-admin, sshtrust-admin-elevated (public, PKCE S256)
  KC->>KC: client sshtrust-ca và sshtrust-node-dev (confidential, service account)
  KC->>KC: mapper audience sshtrust-ca và mapper groups
  ADM->>KC: đăng nhập lại client nâng quyền
  ADM->>CA: POST /v1/admin/servers kèm provision_node_client
  CA->>KC: tạo client node, bật service account, mapper audience (token của admin)
  KC-->>CA: client và secret, CA ghim sub của service account
  CA-->>ADM: 201, secret hiện một lần
  N->>KC: client_credentials bằng client này (xem 4.2)
  KC-->>N: access token 5 phút, azp là client node
  ADM->>CA: rotate-secret khi cần
  CA->>KC: xoay secret, cấp mốc xoay, thu hồi host cert của server, hủy phiên cài chưa dùng
```

Mã nguồn: `deploy/keycloak/evg-dev-realm.json`, `deploy/docker-compose.keycloak.yml`, `internal/server/nodeclient.go`, `internal/server/nodeclient_rotate.go`, `internal/keycloakadmin`.

Nhánh lỗi và luật an toàn:
- Realm import chỉ chạy khi realm chưa tồn tại (không ghi đè realm đã sửa); đổi JSON thì `make keycloak-down` rồi `keycloak-up`.
- Keycloak dev: `sslRequired none`, http, secret client dev và mật khẩu user `kien` nằm trong repo; không phơi ra internet nếu chưa đặt mật khẩu mạnh, xóa user mẫu, chặn `/admin`.
- Client node trong realm dev là `sshtrust-node-dev` (token 300 giây). Node prod mỗi server một client riêng, chỉ bật service accounts, tắt standard flow và direct access grants, có mapper audience `sshtrust-ca`.
- Sau xoay secret, token cũ bị CA từ chối (xem 4.2); node đọc lại file secret mỗi lần xin token nên không cần restart.
- CA không có service account Keycloak riêng: mọi thao tác Admin API dùng token của chính admin (cần `manage-clients` và `view-users`).

### 4.22 Môi trường dev: make up, real-config, dev-keys, node-dist

`make up` sinh khóa CA dev, sinh `ca.yaml` từ `configs/ca.dev.yaml` cộng `.env`, build binary node cho `/dl`, rồi dựng postgres, ca, admin, caddy (và tùy chọn tunnel).

Điểm vào: `make up`, `make up TUNNEL=quick`, `make migrate`, `make down`.

```mermaid
sequenceDiagram
  autonumber
  participant OP as Vận hành
  participant DB as Registry (PostgreSQL)
  participant CA as CA server
  participant KC as Keycloak
  OP->>OP: make dev-keys: ssh-keygen ecdsa 256 vào deploy/dev-secrets (user_ca, host_ca)
  OP->>OP: make real-config: nạp .env, kiểm bằng envcheck.sh
  OP->>OP: sed và awk sinh deploy/.generated/ca.yaml, cắt mục seed
  OP->>OP: make node-dist: build sshtrust-node linux amd64 và arm64 kèm SHA256SUMS vào bin/dist
  OP->>DB: compose up -d --build postgres ca admin caddy
  DB->>DB: lần đầu volume trống: 00-migrate.sh áp migrations và ghi schema_migrations
  OP->>DB: make migrate khi DB đã có: sshtrust-migrate áp bản còn thiếu
  CA->>DB: kết nối, kiểm schema
  CA->>KC: tải JWKS của issuer https (Keycloak thật, không nằm trong compose này)
  OP->>OP: truy cập http://localhost:5174 (admin cộng CA) hoặc http://localhost:8443 (chỉ CA)
  opt CLOUDFLARE_TUNNEL_TOKEN hoặc TUNNEL=quick
    OP->>OP: bật profile tunnel hoặc tunnel-quick: cloudflared trỏ http://ca:8443
  end
```

Mã nguồn: `Makefile:dev-keys`, `real-config`, `node-dist`, `up`, `migrate`, `down`; `deploy/docker-compose.yml`; `deploy/postgres/migrate.sh`; `configs/ca.dev.yaml`.

Nhánh lỗi và luật an toàn:
- `real-config` từ chối khi thiếu `KEYCLOAK_ISSUER` hoặc `IOS_CLIENT_ID`, giá trị sai ký tự, hay còn biến cũ `PROVISIONER_*` hoặc `DIRECTORY_*`; sinh vào file tạm rồi `mv`, lỗi thì giữ `ca.yaml` cũ. CA từ chối khởi động nếu thiếu `keycloak.admin_portal_client`.
- Dev dùng khóa CA cục bộ (`signer.type: local`, khóa ở `deploy/dev-secrets/`, bị gitignore): không dùng cho prod; Vault dev chỉ là service tùy chọn (`vault`, dev-mode, token `dev-root`) và `ca.dev.yaml` không nối vào nó.
- `make down` chạy `down -v` (xóa volume, mất dữ liệu dev).
- `migrate.sh` nhận diện DB có từ trước (đánh dấu 0001 đến 0005 qua dấu vết bảng), mỗi migration trong một giao dịch cùng việc ghi version.
- Compose dev không chạy Keycloak: dùng Keycloak thật (issuer https) hoặc Keycloak dev riêng (`docker-compose.keycloak.yml`, mạng `sshtrust-sso`, cần issuer https qua tunnel).

### 4.23 sshd thử nghiệm trong dev (profile sshd)

Container Ubuntu có sshd, rsyslog và `sshtrust-node`, đồng bộ trước khi sshd chạy và ship log qua `/var/log/auth.log`.

Điểm vào: `docker compose --env-file .env -f deploy/docker-compose.yml --profile sshd up -d --build sshd`; cổng host `127.0.0.1:2222`.

```mermaid
sequenceDiagram
  autonumber
  participant OP as Vận hành
  participant N as Node agent
  participant S as Server SSH
  participant CA as CA server
  participant KC as Keycloak
  OP->>S: khởi động container sshd, hostname sshd-1.dev.evg.internal
  S->>S: entrypoint: touch auth.log, rsyslogd và tail log
  S->>N: lặp sshtrust-node -once cho tới khi thành công (SHIP_LOGINS=0)
  N->>KC: token (client và secret dev từ env, SSHTRUST_INSECURE_DEV)
  N->>CA: http://ca:8443 user.pub, krl, principals
  CA-->>N: dữ liệu, node ghi vào /etc/ssh/sshtrust
  S->>N: chạy nền sshtrust-node với SHIP_LOGINS=1 và AUTH_LOG
  S->>S: exec sshd -D, đọc sshtrust.conf trong sshd_config.d
  OP->>S: ssh -p 2222 bằng chứng chỉ người dùng
  S->>S: TrustedUserCAKeys, RevokedKeys, AuthorizedPrincipalsFile, LogLevel VERBOSE
  N->>CA: POST /v1/node/events từ auth.log
```

Mã nguồn: `deploy/sshd/Dockerfile`, `deploy/sshd/entrypoint.sh`, `deploy/sshd/sshtrust.conf`, `deploy/sshd/rsyslog.conf`, `deploy/docker-compose.yml` (service `sshd`).

Nhánh lỗi và luật an toàn:
- Chỉ dev: secret qua biến `SSHTRUST_CLIENT_SECRET`, URL http với `SSHTRUST_INSECURE_DEV=1`, nguồn log là file (không đáng tin bằng journald).
- Dòng `HostCertificate` trong `sshtrust.conf` đang bị comment và compose không đặt `SSHTRUST_HOST_CERT`, nên sshd dev không trình host cert (phải bật tay theo hướng dẫn trong file).
- `AuthorizedKeysFile none` và `PasswordAuthentication no`: chỉ đăng nhập bằng chứng chỉ.

### 4.24 Cloudflare Tunnel và Caddy làm cổng vào

Dev: Caddy là cổng vào (`:5174` admin cộng CA cùng origin, `:8443` chỉ CA), tunnel tùy chọn trỏ thẳng `http://ca:8443`. Prod: Caddy là cổng duy nhất, đứng sau tunnel hoặc tự cấp TLS.

Điểm vào: `deploy/caddy/Caddyfile` (dev), `deploy/prod/Caddyfile` (prod), biến `SSHTRUST_SITE`, `SSHTRUST_HTTP_BIND`.

```mermaid
sequenceDiagram
  autonumber
  participant U as Client hoặc node
  participant CF as Cloudflare Tunnel
  participant CY as Caddy
  participant CA as CA server
  participant ADM as Admin portal
  U->>CF: HTTPS tới hostname công khai (tùy chọn)
  CF->>CY: HTTP :80 qua cổng loopback 8000 hoặc mạng portal
  U->>CY: hoặc HTTPS trực tiếp, Caddy tự cấp TLS khi SITE là hostname
  CY->>CY: path /v1/*, /healthz, /install.sh, /i/*, /dl/*
  CY->>CA: reverse_proxy ca:8443, ghi đè X-Forwarded-For
  CY->>ADM: mọi path khác tới admin:8080 (SPA, nginx đặt CSP)
  CA->>CA: tin X-Forwarded-For chỉ khi peer là 198.18.250.2/32 (prod)
  CY-->>U: thêm HSTS, nosniff, no-referrer, bỏ header Server
```

Mã nguồn: `deploy/caddy/Caddyfile`, `deploy/prod/Caddyfile`, `deploy/docker-compose.prod.yml` (service `caddy`), `deploy/README-prod.md` mục 6 và 7, `deploy/README-tunnel.md`.

Nhánh lỗi và luật an toàn:
- `SSHTRUST_SITE=:80` bắt buộc `SSHTRUST_HTTP_BIND=127.0.0.1` (HTTP thuần): `prod-check` từ chối khác. Hostname thật thì bind `0.0.0.0` và cần DNAT 80 thành 8000, 443 thành 44300 trên host (chưa kiểm chứng ACME trong repo).
- Qua tunnel mọi client có thể hiện chung một IP nên chung một ngân sách rate limit ở CA, trừ khi Caddy và `http.trusted_proxies` của CA được cấu hình để tin tunnel (chưa kiểm chứng trong repo).
- Docker ghi rule publish trước ufw: chặn đúng cách là bind loopback hay dùng chain `DOCKER-USER`.
- Tắt log đường dẫn `/i/*` ở proxy vì token nằm trong URL.

### 4.25 Topology triển khai production

Sơ đồ topology container, mạng, volume, cổng của `deploy/docker-compose.prod.yml` (project `sshtrust-prod`).

Điểm vào: `make prod-up` (hoặc `docker compose --env-file deploy/prod/.env -f deploy/docker-compose.prod.yml up -d`).

```mermaid
flowchart TB
  subgraph NET["Internet và hạ tầng ngoài"]
    CLI["Client CLI và app, quản trị viên (trình duyệt)"]
    NODES["Server SSH có sshtrust-node (nhiều máy)"]
    KCX["Keycloak công ty (https, ngoài compose)"]
    CFT["Cloudflare Tunnel hoặc LB (tùy chọn)"]
  end
  subgraph HOST["Host chạy compose (sshtrust-prod)"]
    subgraph PORTAL["mạng portal 198.18.251.0/28"]
      ADM["admin: nginx 8080, read_only, cap_drop ALL"]
    end
    subgraph PROXY["mạng proxy 198.18.250.0/28"]
      CADDY["caddy 198.18.250.2: cổng 80 và 443 (host 8000 và 44300)"]
      CAS["ca 198.18.250.3: cổng 8443, read_only, tmpfs /tmp"]
    end
    subgraph DEF["mạng default (nội bộ)"]
      PG["postgres 17: 5432, không publish"]
      VLT["vault 1.18 raft: 8200 và 8201, không publish"]
    end
    VOL1[("pgdata")]
    VOL2[("vault_data và vault_logs")]
    VOL3[("caddy_data và caddy_config")]
    CFG[["ca.yaml mount ro, .env (POSTGRES_PASSWORD, SSHTRUST_VAULT_TOKEN)"]]
  end
  CLI -->|"https qua SSHTRUST_SITE"| CADDY
  CLI -.->|"tùy chọn"| CFT
  CFT -.->|"http 127.0.0.1:8000 hoặc caddy:80"| CADDY
  NODES -->|"/v1/*, /install.sh, /i/*, /dl/*"| CADDY
  NODES -->|"client_credentials"| KCX
  CADDY -->|"@ca path"| CAS
  CADDY -->|"còn lại"| ADM
  CAS -->|"DSN sslmode=disable"| PG
  CAS -->|"http://vault:8200 X-Vault-Token"| VLT
  CAS -->|"JWKS và Admin API (https egress)"| KCX
  PG --- VOL1
  VLT --- VOL2
  CADDY --- VOL3
  CFG -.-> CAS
```

Mã nguồn: `deploy/docker-compose.prod.yml`, `deploy/prod/Caddyfile`, `deploy/vault/vault.hcl`, `deploy/compose_prod_test.sh` (kiểm tĩnh).

Nhánh lỗi và luật an toàn:
- Chỉ `caddy` publish cổng (`${SSHTRUST_HTTP_BIND:-127.0.0.1}:8000:80` và `:44300:443`); `postgres`, `vault`, `ca`, `admin` không có `ports:`. `ca` nằm trên `default` và `proxy` nhưng `admin` chỉ trên `portal`, nên admin không thuộc dải CA tin.
- `ca` không `depends_on` `vault` (Vault sealed thì CA thoát rồi restart); `depends_on` Postgres healthy.
- Mọi service dùng log driver `local` 10 MB x 5 file; CA `stop_grace_period: 30s`; CA, admin, caddy, vault có `no-new-privileges`; CA, admin, caddy `cap_drop ALL` (caddy cộng `NET_BIND_SERVICE`).
- Không có Keycloak, cloudflared hay sshd trong compose prod.

### 4.26 Topology môi trường dev

Sơ đồ của `deploy/docker-compose.yml` (project `sshtrust`) và Keycloak dev tách riêng.

Điểm vào: `make up`; `make keycloak-up`.

```mermaid
flowchart TB
  subgraph DEVH["Máy dev"]
    BR["Trình duyệt, CLI, app"]
    subgraph MAIN["compose sshtrust (mạng default)"]
      CAD["caddy 2.10: 127.0.0.1:5174 thành 80, 127.0.0.1:8443"]
      CAD2["ca: 8443, không publish, chạy từ Dockerfile"]
      ADD["admin: nginx 8080, build từ web/admin"]
      PGD["postgres 17: 127.0.0.1:5432"]
      VLD["vault 1.18 dev-mode, token dev-root: 127.0.0.1:8200 (không chạy mặc định)"]
      SSD["sshd (profile sshd): 127.0.0.1:2222 thành 22"]
      CFD["cloudflared (profile tunnel hoặc tunnel-quick)"]
    end
    subgraph KCC["compose sshtrust-keycloak (mạng sshtrust-sso)"]
      KCD["keycloak 26.4: 127.0.0.1:8180, quản trị 127.0.0.1:9000"]
      KDB["keycloak-db postgres 17"]
    end
    FILES[["deploy/.generated/ca.yaml (ro), deploy/dev-secrets (ro), bin/dist (ro), migrations (ro)"]]
  end
  KCR["Keycloak thật (issuer https, từ .env)"]
  BR -->|"5174 admin và CA, 8443 chỉ CA"| CAD
  CAD -->|"@ca path"| CAD2
  CAD -->|"còn lại"| ADD
  CAD2 --> PGD
  CAD2 -.->|"signer local: khóa trong dev-secrets"| FILES
  CAD2 -->|"JWKS, Admin API"| KCR
  SSD -->|"http://ca:8443, INSECURE_DEV"| CAD2
  SSD -->|"client_credentials"| KCR
  CFD -.->|"http://ca:8443"| CAD2
  KCD --- KDB
  BR -.->|"khi dùng realm evg-dev"| KCD
```

Mã nguồn: `deploy/docker-compose.yml`, `deploy/docker-compose.keycloak.yml`, `deploy/caddy/Caddyfile`, `Makefile`.

Nhánh lỗi và luật an toàn:
- `make up` chỉ nêu `postgres ca admin caddy` (cộng cloudflared khi có token); `vault`, `sshd` bật tay.
- Dev dùng http, secret dev, khóa dev trong `deploy/dev-secrets/` (gitignore): không đưa vào prod.
- Compose dev không gia nhập mạng `sshtrust-sso` của Keycloak dev; muốn dùng Keycloak dev với CA phải qua issuer https (tunnel) vì CA đòi issuer https.

---

## Bảng tra cứu node và triển khai

### (a) Cờ và biến môi trường của sshtrust-node

| Cờ | Biến môi trường | Tác dụng | Mặc định |
| --- | --- | --- | --- |
| `-ca` | `SSHTRUST_CA_URL` | URL gốc của CA, bắt buộc https | rỗng (thoát mã 2) |
| `-dir` | (không có) | Thư mục chứa file của node | `/etc/ssh/sshtrust` |
| `-krl` | (không có) | Đường dẫn `RevokedKeys`, state ở `<path>.state` | `<dir>/revoked.krl` |
| `-user-ca` | (không có) | Đường dẫn `TrustedUserCAKeys` | `<dir>/user_ca.pub` |
| `-user-ca-fingerprint` | `SSHTRUST_USER_CA_FINGERPRINT` | Ghim, mọi khóa trong file phải khớp một vân tay `SHA256:` (nhiều vân tay cho xoay khóa) | rỗng (WARN, không ghim) |
| `-insecure-dev` | `SSHTRUST_INSECURE_DEV` | Cho phép CA URL và token URL http (chỉ dev) | tắt |
| `-interval` | (không có) | Chu kỳ đồng bộ | 1m |
| `-once` | (không có) | Chạy một vòng rồi thoát, mã 1 nếu có lỗi; bỏ qua `-ship-logins` | tắt |
| `-token-url` | `SSHTRUST_TOKEN_URL` | Token endpoint Keycloak của service account | rỗng |
| `-client-id` | `SSHTRUST_CLIENT_ID` | Client ID của node | rỗng |
| `-client-secret-file` | `SSHTRUST_CLIENT_SECRET_FILE` | File chứa secret (0600, đọc lại mỗi lần xin token) | rỗng |
| (không có cờ) | `SSHTRUST_CLIENT_SECRET` | Secret trực tiếp (yếu hơn, có WARN, bị `Unsetenv`) | rỗng |
| `-principals-dir` | (không có) | Thư mục `AuthorizedPrincipalsFile` | `<dir>/principals` |
| `-server` | `SSHTRUST_SERVER` | Tên server của host này; bắt buộc nếu CA liệt kê nhiều server | rỗng |
| `-ship-logins` | `SSHTRUST_SHIP_LOGINS` | Gửi log đăng nhập về CA, cần client và sshd `LogLevel VERBOSE` | tắt (installer đặt 1) |
| `-auth-log` | `SSHTRUST_AUTH_LOG` | Đọc file syslog thay journald | rỗng (journald) |
| `-journal-unit` | `SSHTRUST_JOURNAL_UNIT` | Unit sshd cho journald, và cho lệnh reload mặc định | `ssh` (RHEL: `sshd`) |
| `-ship-state` | (không có) | File lưu vị trí đã gửi | `<dir>/ship.state` |
| `-host-cert` | `SSHTRUST_HOST_CERT` | Xin và gia hạn host cert qua `POST /v1/hosts/sign` | tắt (installer đặt 1) |
| `-host-key` | `SSHTRUST_HOST_KEY` | Khóa host ECDSA P-256 để chứng minh sở hữu | `/etc/ssh/ssh_host_ecdsa_key` |
| `-host-names` | `SSHTRUST_HOST_NAMES` | Tên host cần chứng nhận, tối đa 16 | hostname server trong CA, hoặc `os.Hostname()` kèm WARN |
| `-host-cert-file` | `SSHTRUST_HOST_CERT_FILE` | Nơi ghi cert | `<dir>/ssh_host_ecdsa_key-cert.pub` |
| `-host-ca-fingerprint` | `SSHTRUST_HOST_CA_FINGERPRINT` | Ghim host CA | rỗng (WARN) |
| `-host-cert-reload-cmd` | `SSHTRUST_HOST_CERT_RELOAD_CMD` | Lệnh reload sau khi cert đổi (argv, không shell), `none` là bỏ | `systemctl reload <journal-unit>` kèm `systemctl is-active` |
| `-host-cert-check-cmd` | `SSHTRUST_HOST_CERT_CHECK_CMD` | Lệnh phải đạt trước khi reload, `none` là bỏ | `sshd -t` |

Biến của installer (`install-node.sh`): `SSHTRUST_CA_URL`, `SSHTRUST_TOKEN_URL`, `SSHTRUST_USER_CA_FINGERPRINT`, `SSHTRUST_CLIENT_ID`, `SSHTRUST_SERVER`, `SSHTRUST_CLIENT_SECRET_FILE`, `SSHTRUST_CLIENT_SECRET`, `SSHTRUST_SHIP_LOGINS` (mặc định 1), `SSHTRUST_NODE_SHA256`, `SSHTRUST_HARDEN` (mặc định 0), `SSHTRUST_HOST_CERT` (mặc định 1), `SSHTRUST_HOST_NAMES`, `SSHTRUST_HOST_CA_FINGERPRINT`, `SSHTRUST_FORCE`, `SSHTRUST_NO_DEPS`, `SSHTRUST_VERBOSE`, `SSHTRUST_INSECURE_DEV`.

Ghi chú: trong README-node.md hiện chỉ liệt kê các cờ có biến môi trường; các cờ `-dir`, `-krl`, `-user-ca`, `-interval`, `-once`, `-principals-dir`, `-ship-state` chưa có trong bảng đó.

### (b) File trên node

| Đường dẫn | Nội dung | Quyền | Ai ghi | sshd dùng thế nào |
| --- | --- | --- | --- | --- |
| `/usr/local/bin/sshtrust-node` | binary node (tĩnh) | 0755 root | install-node.sh (giữ `.prev` tới khi chạy thử đạt) | không dùng |
| `/etc/systemd/system/sshtrust-node.service` | unit (ProtectSystem=strict, ReadWritePaths, NoNewPrivileges, PrivateTmp, ProtectHome, root) | 0644 | install-node.sh | không dùng |
| `/etc/systemd/system/sshtrust-node.service.d/10-config.conf` | `Environment=` không chứa secret | 0644 | install-node.sh | không dùng |
| `/etc/sshtrust/node-client-secret` | client secret | 0600, thư mục 0700 | install-node.sh (thay sau khi chạy thử đạt) | không dùng, node đọc |
| `/etc/ssh/sshtrust/` | thư mục duy nhất node được ghi | 0755 root | unit `ExecStartPre` và installer | cha của mọi file dưới (StrictModes yêu cầu root sở hữu) |
| `/etc/ssh/sshtrust/user_ca.pub` | khóa User CA (đã ghim, canonical) | 0644 | node (và installer lần đầu) | `TrustedUserCAKeys` |
| `/etc/ssh/sshtrust/revoked.krl` | KRL của User CA | 0644 | node | `RevokedKeys` |
| `/etc/ssh/sshtrust/revoked.krl.state` | JSON `krl_version`, `generated_date`, `sha256` | 0600 | node | không dùng |
| `/etc/ssh/sshtrust/principals/<account>` | mỗi dòng `<server>:<account>` | 0644 | node | `AuthorizedPrincipalsFile .../principals/%u` |
| `/etc/ssh/sshtrust/principals/.managed` | danh sách account do node tạo | 0644 | node | không dùng |
| `/etc/ssh/sshtrust/ship.state` | vị trí đã gửi (journal cursor hoặc inode và offset) | 0600 | node | không dùng |
| `/etc/ssh/sshtrust/ssh_host_ecdsa_key-cert.pub` | host certificate | 0644 | node (xác minh rồi ghi atomic) | `HostCertificate` (chỉ nạp khi khởi động hoặc reload) |
| `/etc/ssh/ssh_host_ecdsa_key` | khóa host P-256 | 0600 root | ssh-keygen (installer nếu chưa có, không ghi đè) | `HostKey`; node chỉ đọc để ký proof |
| `/etc/ssh/sshd_config.d/00-sshtrust.conf` | `TrustedUserCAKeys`, `AuthorizedPrincipalsFile`, `RevokedKeys`, `PubkeyAuthentication yes`, `LogLevel VERBOSE`, tùy chọn `HostKey`, `HostCertificate`, cứng hóa | 0644 | install-node.sh | được `Include` đọc, thắng sshd_config chính vì tiền tố 00 |
| `/etc/ssh/sshd_config` | thêm `Include` hoặc khối `# BEGIN sshtrust` ... `# END sshtrust` ở đầu file | giữ nguyên quyền | install-node.sh (sao lưu ở `.sshtrust-bak`) | cấu hình chính |
| `/etc/ssh/sshd_config.sshtrust-bak` | bản sao lưu `sshd_config` gốc | giữ nguyên | install-node.sh | không dùng |

### (c) Service và container

| Môi trường | Service | Cổng | Volume | Secret và cấu hình |
| --- | --- | --- | --- | --- |
| Prod | `postgres` (postgres:17) | 5432 nội bộ, không publish | `pgdata`, `../migrations` (ro), `migrate.sh` (ro) | `POSTGRES_PASSWORD` (`.env`) |
| Prod | `vault` (hashicorp/vault:1.18, raft) | 8200 và 8201 nội bộ, không publish | `vault_data` (`/vault/file`), `vault_logs`, `vault.hcl` (ro) | unseal key (3 trong 5, giữ ngoài hệ thống), root token tạm |
| Prod | `ca` (`<registry>/sshtrust-ca:<tag>`) | 8443 nội bộ, IP 198.18.250.3 | `deploy/prod/ca.yaml` (ro), tmpfs `/tmp` 64 MB | `SSHTRUST_DB_DSN` (ghép từ `POSTGRES_PASSWORD`), `SSHTRUST_VAULT_TOKEN` |
| Prod | `admin` (`<registry>/sshtrust-admin:<tag>`) | 8080 nội bộ (mạng portal) | tmpfs `/tmp` | giá trị công khai nhúng lúc build (`VITE_*`) |
| Prod | `caddy` (caddy:2.10-alpine) | host `${SSHTRUST_HTTP_BIND:-127.0.0.1}`: 8000 thành 80, 44300 thành 443; IP 198.18.250.2 | `caddy_data`, `caddy_config`, `deploy/prod/Caddyfile` (ro) | `SSHTRUST_SITE` |
| Dev | `postgres` | 127.0.0.1:5432 | `../migrations`, `migrate.sh` (không có volume dữ liệu bền, `make down` dùng `-v`) | user và mật khẩu `sshtrust` |
| Dev | `ca` (build từ Dockerfile) | 8443 nội bộ | `.generated/ca.yaml` (ro), `dev-secrets` (ro), `../bin/dist` thành `/dist` (ro) | khóa dev local |
| Dev | `admin` (build từ `web/admin`) | 8080 nội bộ | không | build args công khai, client OIDC public |
| Dev | `caddy` | 127.0.0.1:5174 thành 80, 127.0.0.1:8443 | `deploy/caddy/Caddyfile` (ro) | không |
| Dev | `vault` (không chạy mặc định) | 127.0.0.1:8200 | không | dev-mode, token `dev-root`, không nối vào CA dev |
| Dev | `sshd` (profile `sshd`) | 127.0.0.1:2222 thành 22 | không | `NODE_CLIENT_ID`, `NODE_CLIENT_SECRET`, `NODE_SERVER` từ `.env` |
| Dev | `cloudflared` (profile `tunnel`) | không | không | `CLOUDFLARE_TUNNEL_TOKEN` (`.env`) |
| Dev | `cloudflared-quick` (profile `tunnel-quick`) | không | không | không |
| Dev (Keycloak riêng) | `keycloak` (quay.io/keycloak 26.4) | 127.0.0.1:8180 (đổi bằng `KC_PORT`), 127.0.0.1:9000 | `evg-dev-realm.json` (ro) | `KC_ADMIN_USER`, `KC_ADMIN_PASSWORD` (khác `admin`), `KC_PUBLIC_URL` |
| Dev (Keycloak riêng) | `keycloak-db` (postgres:17) | không publish | `keycloak-db` | `KC_DB_PASSWORD` |
| Ngoài compose | Keycloak thật, Vault ngoài | https | không | `KEYCLOAK_ISSUER` (`.env`), `signer.vault.addr` https chứng chỉ CA công khai |
| Chưa cài | Kubernetes, HA, auto-unseal Vault (KMS hoặc HSM), AppRole cho CA, nhập khóa CA có sẵn vào Vault, `SSHTRUST_TAG` ghim phiên bản (README-prod mục 4) | | | |

### (d) Target Makefile và script quan trọng

| Target hoặc script | Tác dụng |
| --- | --- |
| `make build` | build mọi `./cmd/...` vào `bin/` |
| `make test` | `go test -race ./...` |
| `make lint` | `check-install`, `go vet`, `gofmt -l` |
| `make check-install` | bash -n và kiểm `install-node.sh`, `check-install.sh` (unit khớp `sshtrust-node.service`, placeholder), `envcheck_test`, `produp_test`, `compose_tmpfs_test`, `compose_prod_test`, `image_dist_test`, so `ca.prod.example.yaml` và `pop_vectors.json` |
| `make clients` | build CLI `sshtrust` cho 5 mục tiêu desktop |
| `make node-dist` | build node linux amd64 và arm64 cộng `SHA256SUMS` vào `bin/dist` (dev, cho `/dl`) |
| `make dev-keys` | sinh khóa CA dev ECDSA P-256 vào `deploy/dev-secrets/` (không ghi đè) |
| `make real-config` | sinh `deploy/.generated/ca.yaml` từ `configs/ca.dev.yaml` cộng `.env` |
| `make up` (alias `up-real`) | dev-keys, real-config, node-dist rồi compose up (tùy chọn tunnel) |
| `make migrate` | áp migration còn thiếu lên DB dev |
| `make down` | `down -v` toàn bộ dev, kể cả profile |
| `make clean` | xóa `bin/` |
| `make keycloak-up`, `keycloak-down`, `keycloak-logs` | Keycloak dev riêng; `up` từ chối khi `KC_ADMIN_PASSWORD` chưa đặt hoặc là `admin` |
| `make test-tunnel` | `deploy/test-tunnel.sh`: thử Cloudflare Tunnel của CA dev |
| `make prod-build` | build và tag `sshtrust-ca` và `sshtrust-admin` (platform mặc định linux/amd64) |
| `make prod-push` | đẩy cả hai tag lên registry |
| `make prod-check` | kiểm `.env` và `ca.yaml` bằng `prod-validate.sh` |
| `make prod-migrate` | postgres lên, chờ healthy, chạy `sshtrust-migrate` |
| `make prod-up` | prod-validate, postgres, migrate rồi `up -d` trong cùng shell |
| `make prod-sync` | rsync file compose prod lên `DEPLOY_HOST`, `DRY=1` để xem trước |
| `deploy/install-node.sh` | installer node (embed vào CA, phục vụ ở `/install.sh` và `/i/TOKEN`) |
| `deploy/check-install.sh` | giữ unit nhúng trong installer khớp unit mẫu, giữ 6 dòng placeholder |
| `deploy/installtest/run.sh` | kịch bản installer trong Docker (cần Docker, không thuộc `make lint test`) |
| `deploy/envcheck.sh` | thư viện kiểm giá trị `.env` và `ca.yaml` (POSIX sh) |
| `deploy/prod-validate.sh` | kiểm cấu hình prod, được nguồn trong cùng shell với compose |
| `deploy/postgres/migrate.sh` | áp `migrations/*.sql`, ghi `schema_migrations` |
| `deploy/vault/setup.sh` | bật mount `ssh-user` và `ssh-host`, role, policy `sshtrust-ca` |
| `deploy/sshd/entrypoint.sh` | khởi động sshd dev với node đồng bộ trước |
| `Dockerfile` | build `sshtrust-ca`, stage `node-dist` cho `/opt/sshtrust/dist`, alpine với openssh-keygen, user 10001 |

---

## Chỗ mã khác tài liệu hiện có (ghi nhận khi rà soát)

1. `deploy/vault/README.md` mục 4 nói `setup.sh` "chạy một lần: chạy lại sẽ lỗi vì mount đã tồn tại", trong khi `setup.sh` hiện idempotent (mount có thì bỏ qua, `config/ca` chỉ ghi khi chưa có khóa) và cùng mục đó đoạn sau cũng nói vậy: mâu thuẫn nội bộ của tài liệu.
2. `configs/ca.prod.example.yaml` (và bản sao `deploy/prod/ca.prod.example.yaml`) ghi Vault trong compose có "cổng chỉ ra loopback của host", nhưng `docker-compose.prod.yml` không publish 8200 (R6-03); vault README mô tả đúng.
3. `deploy/docker-compose.yml` (comment service `sshd`) nói hostname khớp mẫu `policy.hosts`, còn `configs/ca.dev.yaml` dùng `policy.host_allow`; và compose dev không đặt `SSHTRUST_HOST_CERT`, `HostCertificate` trong `deploy/sshd/sshtrust.conf` đang comment nên sshd dev không xin hay trình host cert.
4. `deploy/README-tunnel.md`: "`make up` chạy postgres, ca, admin" nhưng mã còn chạy `caddy`; "CA vẫn chỉ bind 127.0.0.1:8443" nhưng `ca` không publish cổng nào, `127.0.0.1:8443` và `5174` là của `caddy`.
5. `deploy/embed.go` chú thích "placeholder `@@CA_URL@@`, `@@TOKEN_URL@@`, `@@USER_CA_FP@@`" cho `/install.sh`; mã (`nodeinstall.go`) có thêm ba placeholder `@@CLIENT_ID@@`, `@@SERVER@@`, `@@CLIENT_SECRET@@` cho `/i/TOKEN`.
6. `internal/node/hostcert.go` chú thích backoff "1m, 2m, 4m, 8m, 16m", nhưng `min(d, 15*time.Minute)` làm bước cuối là 15 phút.
7. `deploy/README-node.md` bảng biến môi trường không có các cờ `-dir`, `-krl`, `-user-ca`, `-interval`, `-once`, `-principals-dir`, `-ship-state` (chỉ có trong `-h` và mã).
8. `setup.sh` có policy `read` trên `ssh-user/public_key` và `ssh-host/public_key`, nhưng CA đọc hai đường đó không kèm token (`publicKey` dùng request không `X-Vault-Token`), nên hai dòng policy đó không được dùng.
9. `setup.sh` có shebang bash và `set -o pipefail`, còn README hướng dẫn chạy bằng `sh -s` trong image Vault; tài liệu tự ghi chưa kiểm chứng sau khi bỏ cổng (R6-03). Chưa chạy được trong lượt rà soát này (không có Docker).
10. Nhập khóa CA có sẵn vào Vault: không có trong `setup.sh` hay tài liệu (chỉ `generate_signing_key=true`): chưa cài.
