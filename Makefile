VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
BIN := bin

.PHONY: all build test lint clients node-dist check-install dev-keys up up-real real-config migrate test-tunnel down clean clients-localkeycloak-up keycloak-down keycloak-logs prod-check prod-build prod-push prod-up prod-migrate prod-sync workload-e2e

all: test build

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/ ./cmd/...

test:
	go test -race ./...

lint: check-install
	go vet ./...
	test -z "$$(gofmt -l .)"

# install-node.sh: cú pháp bash + khớp các dòng hardening của unit mẫu (deploy/sshtrust-node.service).
# envcheck.sh: thư viện kiểm tra .env của real-config, phải là POSIX sh hợp lệ (dash/bash).
# produp_test.sh chạy `make prod-check/prod-up/prod-build` với docker giả (không cần Docker), lặp lại với mọi shell có sẵn
# (/bin/sh, /bin/dash, bash: recipe make dùng SHELL, Ubuntu là dash; R4-01); check-pg-tests_test.sh kiểm bộ lọc log
# của job registry-pg (ci.yml) và so PG_TESTS với test đọc SSHTRUST_TEST_PG_DSN (R4-03).
check-install:
	bash -n deploy/install-node.sh
	bash deploy/check-install.sh
	sh -n deploy/envcheck.sh
	sh deploy/envcheck_test.sh
	sh -n deploy/prod-validate.sh
	sh -n deploy/check-pg-tests.sh
	sh deploy/check-pg-tests_test.sh
	sh deploy/produp_test.sh
	# compose_tmpfs_test.sh (R5-01): service read_only trong docker-compose.prod.yml phải có tmpfs /tmp (CA dựng KRL ở /tmp).
	sh -n deploy/compose_tmpfs_test.sh
	sh deploy/compose_tmpfs_test.sh
	# R6-01/R6-02/R6-03: test tĩnh compose prod (logging, không publish 8200/postgres, stop_grace CA, cấm anchor/merge/extends).
	sh -n deploy/compose_lib.sh
	sh -n deploy/compose_prod_test.sh
	sh deploy/compose_prod_test.sh
	# sshtrust-node + SHA256SUMS đóng gói trong image CA (Dockerfile stage node-dist), compose prod không mount /dist từ host.
	sh -n deploy/image_dist_test.sh
	sh deploy/image_dist_test.sh
	# Bản sao của mẫu CA prod trong deploy/prod phải giống hệt configs/ (không có script sinh nó): lệch thì sửa bằng cp.
	cmp -s configs/ca.prod.example.yaml deploy/prod/ca.prod.example.yaml || { echo "deploy/prod/ca.prod.example.yaml lệch configs/ca.prod.example.yaml: cp configs/ca.prod.example.yaml deploy/prod/ca.prod.example.yaml"; exit 1; }
	# Workload access (docs/vi/dev/plans/agent-clients.md): tài khoản deploy/ops (root) và e2e (chạy tay, make workload-e2e).
	sh -n deploy/workload/setup-accounts.sh
	sh -n deploy/workload/e2e.sh
	sh -n deploy/workload/e2e/entrypoint.sh
	# R5-06: test vector PoP phải giống nhau giữa Go và Swift (SSHTrustKit), lệch thì make lint đỏ (sửa bằng cp từ internal/api/testdata).
	cmp -s internal/api/testdata/pop_vectors.json apple/SSHTrustKit/Tests/SSHTrustKitTests/Resources/pop_vectors.json || { echo "pop_vectors.json lệch giữa internal/api/testdata và apple/SSHTrustKit/Tests/SSHTrustKitTests/Resources: cp internal/api/testdata/pop_vectors.json apple/SSHTrustKit/Tests/SSHTrustKitTests/Resources/pop_vectors.json"; exit 1; }

# E2E workload (chạy tay, cần Docker và `make dev-keys`): sshd OpenSSH thật + sshtrust-node exec + ssh client có chứng chỉ
# ký bằng khóa CA dev, kiểm force-command, source-address, luật tham số, max_runtime, audit. Không chạy trong `make test`.
workload-e2e:
	sh deploy/workload/e2e.sh

# Client CLI cho 5 mục tiêu desktop, build trong Docker (không cần Go trên máy host).
# Chạy root trong container để dùng named volume làm cache, rồi chown bin/ về user host.
# VERSION lấy từ git của host (container không có .git). Không có Docker thì dùng `make clients-local`.
GO_IMAGE ?= golang:1.26-alpine
clients:
	mkdir -p $(BIN)
	docker run --rm -v "$(CURDIR)":/src -w /src \
	  -v sshtrust-gomod:/go/pkg/mod -v sshtrust-gobuild:/root/.cache/go-build \
	  -e VERSION="$(VERSION)" -e HOST_UID="$$(id -u)" -e HOST_GID="$$(id -g)" \
	  $(GO_IMAGE) sh -euc '\
	    LDFLAGS="-s -w -X main.version=$$VERSION"; \
	    for t in linux/amd64 linux/arm64 darwin/arm64 darwin/amd64 windows/amd64; do \
	      os=$${t%/*}; arch=$${t#*/}; ext=""; [ "$$os" = windows ] && ext=.exe; \
	      CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -buildvcs=false -ldflags "$$LDFLAGS" -o $(BIN)/sshtrust-$$os-$$arch$$ext ./cmd/sshtrust; \
	    done; \
	    chown -R "$$HOST_UID:$$HOST_GID" $(BIN)'

# Như `clients` nhưng build bằng Go cài sẵn trên máy host.
clients-local:
	GOOS=linux  GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(BIN)/sshtrust-linux-amd64 ./cmd/sshtrust
	GOOS=linux   GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o $(BIN)/sshtrust-linux-arm64 ./cmd/sshtrust
	GOOS=darwin  GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o $(BIN)/sshtrust-darwin-arm64 ./cmd/sshtrust
	GOOS=darwin  GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(BIN)/sshtrust-darwin-amd64 ./cmd/sshtrust
	GOOS=windows GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(BIN)/sshtrust-windows-amd64.exe ./cmd/sshtrust

# sshtrust-node tĩnh cho server Linux + SHA256SUMS (CA phục vụ ở /dl/, xem deploy/install-node.sh).
# sha256 chạy trong bin/dist để tên file trong SHA256SUMS không có đường dẫn.
node-dist:
	mkdir -p $(BIN)/dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/dist/sshtrust-node-linux-amd64 ./cmd/sshtrust-node
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/dist/sshtrust-node-linux-arm64 ./cmd/sshtrust-node
	cd $(BIN)/dist && if command -v sha256sum >/dev/null 2>&1; then SUM="sha256sum"; else SUM="shasum -a 256"; fi; \
	  $$SUM sshtrust-node-linux-amd64 sshtrust-node-linux-arm64 > SHA256SUMS

# Sinh khóa CA cho môi trường dev (prod dùng Vault)
dev-keys:
	mkdir -p deploy/dev-secrets
	test -f deploy/dev-secrets/user_ca || ssh-keygen -q -t ecdsa -b 256 -N '' -C sshtrust-dev-user-ca -f deploy/dev-secrets/user_ca
	test -f deploy/dev-secrets/host_ca || ssh-keygen -q -t ecdsa -b 256 -N '' -C sshtrust-dev-host-ca -f deploy/dev-secrets/host_ca

# Dev với Keycloak THẬT (đọc .env ở gốc repo; ENV_FILE=... để đổi) + admin portal + tùy chọn Cloudflare Tunnel.
#   make up                # postgres, ca (:8443), admin portal (http://localhost:5174); named tunnel nếu
#                          # CLOUDFLARE_TUNNEL_TOKEN có giá trị
#   make up TUNNEL=quick   # quick tunnel (URL trycloudflare đổi mỗi lần chạy)
# Mọi lệnh compose dưới đây truyền --env-file: biến ${...} trong deploy/docker-compose.yml đọc từ file này.
# Chạy tay: docker compose --env-file .env -f deploy/docker-compose.yml ...
ENV_FILE ?= .env
COMPOSE = docker compose --env-file $(abspath $(ENV_FILE)) -f deploy/docker-compose.yml

# node-dist: chỉ cho DEV (compose dev mount bin/dist vào CA ở /dist). Prod không dùng bin/dist: binary node nằm trong image CA.
up: dev-keys real-config node-dist
	@set -e; \
	set -a; . $(abspath $(ENV_FILE)); set +a; \
	if [ "$(TUNNEL)" = "quick" ]; then \
	  $(COMPOSE) --profile tunnel-quick up -d --build postgres ca admin caddy cloudflared-quick; \
	  echo "URL quick tunnel (đổi mỗi lần chạy): $(COMPOSE) logs cloudflared-quick | grep trycloudflare"; \
	elif [ -n "$$CLOUDFLARE_TUNNEL_TOKEN" ]; then \
	  $(COMPOSE) --profile tunnel up -d --build postgres ca admin caddy cloudflared; \
	else \
	  $(COMPOSE) up -d --build postgres ca admin caddy; \
	fi; \
	echo "Qua caddy - Admin portal + CA (cùng origin): http://localhost:5174   CA riêng: http://localhost:8443"; \
	if [ -n "$${ADMIN_PUBLIC_URL:-}" ]; then echo "Admin portal (công khai): $$ADMIN_PUBLIC_URL"; fi

# Deprecated: đã gộp vào `make up` (giữ tên cũ để không gãy thói quen/tài liệu cũ).
up-real: up

# Nâng cấp DB dev đã có sẵn (không cần `make down`): áp migrations/*.sql chưa áp, ghi bảng
# schema_migrations (DB cũ chưa có bảng này được nhận diện qua bảng/index của 0001-0005). Idempotent.
# Chạy trong container postgres của compose (deploy/postgres/migrate.sh).
migrate:
	$(COMPOSE) up -d --wait postgres
	$(COMPOSE) exec -T postgres sshtrust-migrate

# Sinh deploy/.generated/ca.yaml từ configs/ca.dev.yaml + .env (`make up` gọi tự động). LUÔN ghi
# keycloak.admin_portal_client (= ADMIN_CLIENT_ID, mặc định sshtrust-admin; CA từ chối khởi động nếu thiếu, và chỉ nhận
# /v1/admin/* từ token của client này hoặc client nâng quyền; token client CLI luôn bị 403) kể cả khi ADMIN_API tắt;
# giá trị chỉ gồm chữ, số, '.', '_', '-' (tối đa 100 ký tự; kiểm bằng deploy/envcheck.sh, không grep).
# ADMIN_API=true thêm keycloak.admin_api: true (CA gọi Keycloak Admin
# API bằng token của CHÍNH admin đang đăng nhập; không còn service account provisioner/directory) cùng
# keycloak.admin_elevated_client (= ADMIN_ELEVATED_CLIENT_ID, client nâng quyền; phải khác ADMIN_CLIENT_ID và có cùng
# ràng buộc ký tự); ADMIN_REAUTH_MAX_AGE (vd 5m) đặt admin_reauth_max_age. PROVISIONER_* / DIRECTORY_*
# cũ trong .env bị TỪ CHỐI (không lặng lẽ bỏ qua). Mục `seed` (server/grant dev, đòi
# seed.enabled: true) bị CẮT BỎ: với Keycloak thật không có dữ liệu mẫu dev; tạo server/grant qua API admin.
# LUÔN ghi keycloak.ios_client_id (= IOS_CLIENT_ID, bắt buộc: client PKCE công khai của app iOS; CA công bố qua
# GET /v1/client-config, app KHÔNG nhập). DESKTOP_CLIENT_ID (tùy chọn) ghi đè keycloak.client_id (CLI/app macOS);
# để trống thì giữ mặc định của configs/ca.dev.yaml (sshtrust-client). Cả hai: bắt đầu bằng chữ/số, chỉ gồm chữ, số, '.', '_', '-', tối đa 128 ký tự (deploy/envcheck.sh)
# và khác audience, ADMIN_CLIENT_ID (và ADMIN_ELEVATED_CLIENT_ID khi ADMIN_API=true).
real-config:
	@set -e; \
	test -f $(ENV_FILE) || { echo "Thiếu file $(ENV_FILE): chạy 'cp .env.example .env' rồi điền giá trị."; exit 1; }; \
	set -a; . $(abspath $(ENV_FILE)); set +a; \
	LC_ALL=C; export LC_ALL; . deploy/envcheck.sh; \
	[ -n "$$KEYCLOAK_ISSUER" ] || { echo "Thiếu KEYCLOAK_ISSUER trong .env (dạng https://<sso>/realms/<realm>)."; exit 1; }; \
	[ -n "$$IOS_CLIENT_ID" ] || { echo "Thiếu IOS_CLIENT_ID trong .env."; exit 1; }; \
	issuer_ok "$$KEYCLOAK_ISSUER" || { echo "KEYCLOAK_ISSUER phải có dạng https://<sso>/realms/<realm>, chỉ gồm chữ, số, '.', '_', '-', '~', '%', ':', '/' (không khoảng trắng, không xuống dòng, tối đa 512 ký tự)."; exit 1; }; \
	aud="$${CA_AUDIENCE:-sshtrust-ca}"; adm="$${ADMIN_GROUP:-/sshtrust/admins}"; pfx="$${GROUP_PREFIX:-/ssh/}"; \
	path_ok "$$aud" 256 || { echo "CA_AUDIENCE chỉ gồm chữ, số, '.', '_', '-', '~', '%', ':', '/' (không khoảng trắng, tối đa 256 ký tự)."; exit 1; }; \
	path_ok "$$adm" 256 || { echo "ADMIN_GROUP chỉ gồm chữ, số, '.', '_', '-', '~', '%', ':', '/' (không khoảng trắng, tối đa 256 ký tự)."; exit 1; }; \
	path_ok "$$pfx" 256 || { echo "GROUP_PREFIX chỉ gồm chữ, số, '.', '_', '-', '~', '%', ':', '/' (không khoảng trắng, tối đa 256 ký tự)."; exit 1; }; \
	case "$${ADMIN_CA_URL:-http://localhost:8443}" in *'"'*|*'|'*|*'&'*|*'\'*) echo "ADMIN_CA_URL chứa ký tự không hợp lệ (dấu nháy kép, |, & hoặc \\)."; exit 1;; esac; \
	corsx=""; \
	if [ -n "$${ADMIN_PUBLIC_URL:-}" ]; then \
	  origin_ok "$$ADMIN_PUBLIC_URL" || { echo "ADMIN_PUBLIC_URL phải có dạng https://host[:port] (origin, không có đường dẫn hay '/' cuối; chỉ chữ, số, '.', '-', ':')."; exit 1; }; \
	  case "$$ADMIN_PUBLIC_URL" in https://*) ;; *) echo "CẢNH BÁO: ADMIN_PUBLIC_URL không phải https (chỉ nên dùng http cho thử nghiệm cục bộ)." >&2;; esac; \
	  corsx=", \"$$ADMIN_PUBLIC_URL\""; \
	fi; \
	puburl="http://localhost:8443"; \
	if [ -n "$${CA_PUBLIC_URL:-}" ]; then \
	  origin_ok "$$CA_PUBLIC_URL" || { echo "CA_PUBLIC_URL phải có dạng https://host[:port] (origin, không có đường dẫn hay '/' cuối; chỉ chữ, số, '.', '-', ':')."; exit 1; }; \
	  case "$$CA_PUBLIC_URL" in \
	    https://*|http://localhost|http://localhost:*|http://127.0.0.1|http://127.0.0.1:*) puburl="$$CA_PUBLIC_URL";; \
	    *) echo "Bỏ qua CA_PUBLIC_URL=$$CA_PUBLIC_URL cho ca.yaml (http chỉ hợp lệ với localhost/127.0.0.1); public_url giữ $$puburl." >&2;; \
	  esac; \
	fi; \
	old=""; \
	for v in PROVISIONER_CLIENT_ID PROVISIONER_CLIENT_SECRET DIRECTORY_CLIENT_ID DIRECTORY_CLIENT_SECRET; do \
	  case "$$v" in \
	    PROVISIONER_CLIENT_ID) x="$${PROVISIONER_CLIENT_ID:-}";; PROVISIONER_CLIENT_SECRET) x="$${PROVISIONER_CLIENT_SECRET:-}";; \
	    DIRECTORY_CLIENT_ID) x="$${DIRECTORY_CLIENT_ID:-}";; *) x="$${DIRECTORY_CLIENT_SECRET:-}";; \
	  esac; \
	  if [ -n "$$x" ]; then old="$$old $$v"; fi; \
	done; \
	if [ -n "$$old" ]; then \
	  echo "Không còn hỗ trợ$$old trong $(ENV_FILE): CA không dùng service account provisioner/directory nữa."; \
	  echo "Cách mới: xóa các dòng PROVISIONER_* / DIRECTORY_*, đặt ADMIN_API=true, rồi cấp role realm-management"; \
	  echo "manage-clients + view-users cho nhóm admin trên Keycloak (deploy/README-node.md, mục 'Keycloak Admin API bằng token của admin')."; \
	  exit 1; \
	fi; \
	api="$${ADMIN_API:-false}"; \
	case "$$api" in true|false) ;; *) echo "ADMIN_API chỉ nhận true hoặc false (hiện là '$$api')."; exit 1;; esac; \
	reauth="$${ADMIN_REAUTH_MAX_AGE:-}"; \
	if [ -n "$$reauth" ]; then \
	  duration_ok "$$reauth" || { echo "ADMIN_REAUTH_MAX_AGE phải là khoảng thời gian Go, ví dụ 5m, 90s, 1h."; exit 1; }; \
	fi; \
	pc="$${ADMIN_CLIENT_ID:-sshtrust-admin}"; ec="$${ADMIN_ELEVATED_CLIENT_ID:-sshtrust-admin-elevated}"; \
	ident_ok "$$pc" 100 || { echo "ADMIN_CLIENT_ID (client portal thường, luôn ghi vào keycloak.admin_portal_client) chỉ gồm chữ, số, '.', '_', '-' (tối đa 100 ký tự)."; exit 1; }; \
	ident_ok "$$ec" 100 || { echo "ADMIN_ELEVATED_CLIENT_ID (client nâng quyền) chỉ gồm chữ, số, '.', '_', '-' (tối đa 100 ký tự)."; exit 1; }; \
	if [ "$$api" = true ]; then \
	  [ "$$pc" != "$$ec" ] || { echo "ADMIN_CLIENT_ID và ADMIN_ELEVATED_CLIENT_ID phải KHÁC nhau: client nâng quyền (manage-clients, token ngắn hạn) tách khỏi client portal thường."; exit 1; }; \
	fi; \
	ios="$$IOS_CLIENT_ID"; dsk="$${DESKTOP_CLIENT_ID:-}"; \
	ident_ok "$$ios" 128 alnum || { echo "IOS_CLIENT_ID chỉ gồm chữ, số, '.', '_', '-', bắt đầu bằng chữ hoặc số, tối đa 128 ký tự."; exit 1; }; \
	[ "$$ios" != "$$aud" ] && [ "$$ios" != "$$pc" ] || { echo "IOS_CLIENT_ID không được trùng audience (CA_AUDIENCE) hoặc ADMIN_CLIENT_ID."; exit 1; }; \
	if [ "$$api" = true ]; then [ "$$ios" != "$$ec" ] || { echo "IOS_CLIENT_ID không được trùng ADMIN_ELEVATED_CLIENT_ID khi ADMIN_API=true."; exit 1; }; fi; \
	if [ -n "$$dsk" ]; then \
	  ident_ok "$$dsk" 128 alnum || { echo "DESKTOP_CLIENT_ID (tùy chọn) chỉ gồm chữ, số, '.', '_', '-', bắt đầu bằng chữ hoặc số, tối đa 128 ký tự."; exit 1; }; \
	  [ "$$dsk" != "$$aud" ] && [ "$$dsk" != "$$pc" ] || { echo "DESKTOP_CLIENT_ID không được trùng audience (CA_AUDIENCE) hoặc ADMIN_CLIENT_ID."; exit 1; }; \
	  if [ "$$api" = true ]; then [ "$$dsk" != "$$ec" ] || { echo "DESKTOP_CLIENT_ID không được trùng ADMIN_ELEVATED_CLIENT_ID khi ADMIN_API=true."; exit 1; }; fi; \
	fi; \
	for f in keycloak-provisioner.secret keycloak-directory.secret; do \
	  if [ -e deploy/dev-secrets/$$f ]; then echo "CẢNH BÁO: deploy/dev-secrets/$$f là secret cũ, không còn dùng; hãy xóa tay file này." >&2; fi; \
	done; \
	mkdir -p deploy/.generated; \
	gen=deploy/.generated; rm -f $$gen/ca.yaml.sed $$gen/ca.yaml.tmp; \
	sed -e "s|^  issuer: .*|  issuer: \"$$KEYCLOAK_ISSUER\"|" \
	    -e "s|^cors_origins: \[\([^]]*\)\].*|cors_origins: [\1$$corsx]|" \
	    -e "s|^public_url: .*|public_url: \"$$puburl\"|" \
	    -e "s|^  audience: .*|  audience: \"$$aud\"|" \
	    -e "s|^admin_group: [^ #]*|admin_group: \"$$adm\"|" \
	    -e "s|^  group_prefix: .*|  group_prefix: \"$$pfx\"|" \
	    configs/ca.dev.yaml > $$gen/ca.yaml.sed || { rm -f $$gen/ca.yaml.sed; echo "Không sinh được ca.yaml (sed lỗi); giữ nguyên deploy/.generated/ca.yaml cũ."; exit 1; }; \
	awk -v api="$$api" -v reauth="$$reauth" -v pc="$$pc" -v ec="$$ec" -v ios="$$ios" -v dsk="$$dsk" '\
	      /^seed:/ { skip = 1; next } \
	      skip && /^[^ \t#]/ { skip = 0 } \
	      skip { next } \
	      /^  (admin_api|admin_portal_client|admin_elevated_client|ios_client_id):/ { next } \
	      dsk != "" && /^  client_id:/ { next } \
	      reauth != "" && /^admin_reauth_max_age:/ { next } \
	      { print } \
	      /^  audience:/ { print "  ios_client_id: \"" ios "\""; if (dsk != "") { print "  client_id: \"" dsk "\"" } print "  admin_portal_client: \"" pc "\""; if (api == "true") { print "  admin_api: true"; print "  admin_elevated_client: \"" ec "\"" } } \
	      /^admin_group:/ && reauth != "" { print "admin_reauth_max_age: " reauth }' \
	  $$gen/ca.yaml.sed > $$gen/ca.yaml.tmp || { rm -f $$gen/ca.yaml.sed $$gen/ca.yaml.tmp; echo "Không sinh được ca.yaml (awk lỗi); giữ nguyên deploy/.generated/ca.yaml cũ."; exit 1; }; \
	rm -f $$gen/ca.yaml.sed; \
	[ -s $$gen/ca.yaml.tmp ] || { rm -f $$gen/ca.yaml.tmp; echo "ca.yaml sinh ra rỗng; dừng (giữ nguyên deploy/.generated/ca.yaml cũ)."; exit 1; }; \
	for k in '^keycloak:' '^  issuer: ' '^  audience: ' '^public_url: ' '^cors_origins: '; do \
	  grep -q -E "$$k" $$gen/ca.yaml.tmp || { rm -f $$gen/ca.yaml.tmp; echo "ca.yaml sinh ra thiếu khóa bắt buộc ($$k); dừng (giữ nguyên deploy/.generated/ca.yaml cũ)."; exit 1; }; \
	done; \
	if grep -q -E '^[[:space:]]*(seed:|servers:|grants:|enabled: true)' $$gen/ca.yaml.tmp; then \
	  rm -f $$gen/ca.yaml.tmp; echo "ca.yaml sinh ra vẫn còn mục seed dev; dừng (không ghi deploy/.generated/ca.yaml)."; exit 1; fi; \
	mv $$gen/ca.yaml.tmp $$gen/ca.yaml

# KEYCLOAK_ISSUER giả chỉ để compose phân giải được file khi .env thiếu/chưa điền (down không dùng giá trị đó).
down:
	KEYCLOAK_ISSUER="$${KEYCLOAK_ISSUER:-https://unset.invalid/realms/x}" $(if $(wildcard $(ENV_FILE)),docker compose --env-file $(abspath $(ENV_FILE)),docker compose) -f deploy/docker-compose.yml --profile tunnel --profile tunnel-quick --profile sshd down -v

# Xóa bin/ và artifact build của Apple (SwiftPM .build, DerivedData, build/ của app macOS). Không đụng project Xcode sinh ra
# (SSHTrust.xcodeproj) hay .swiftpm: muốn dựng lại thì chạy xcodegen.
clean:
	rm -rf $(BIN)
	find apple -type d \( -name .build -o -name DerivedData \) -prune -exec rm -rf {} +
	rm -rf apple/macos/build

# Keycloak DEV độc lập (deploy/docker-compose.keycloak.yml): Keycloak + Postgres riêng, import realm evg-dev.
# Không đọc .env; biến ghi đè (KC_PORT, KC_ADMIN_PASSWORD...) lấy từ môi trường shell.
KC_COMPOSE = docker compose -f deploy/docker-compose.keycloak.yml
# R5-03/R6-04: từ chối khi KC_ADMIN_PASSWORD chưa đặt hoặc vẫn là admin, MỌI KC_PUBLIC_URL (kể cả localhost: tunnel có thể
# được dựng tới 127.0.0.1:8180 mà quên đổi KC_PUBLIC_URL). Dev cục bộ: export KC_ADMIN_PASSWORD=<mật khẩu khác admin> một lần.
keycloak-up:
	@set -e; LC_ALL=C; export LC_ALL; . deploy/envcheck.sh; \
	kc_public_ok "$${KC_PUBLIC_URL:-}" "$${KC_ADMIN_PASSWORD:-}" || { echo "Từ chối: KC_ADMIN_PASSWORD chưa đặt hoặc vẫn là 'admin'. Keycloak dev luôn kiểm mật khẩu này (R6-04). Đặt một lần rồi chạy lại: export KC_ADMIN_PASSWORD='<mật khẩu khác admin>'. Khi phơi ra ngoài (KC_PUBLIC_URL khác localhost) còn phải xóa/đổi user mẫu 'kien' và chặn /admin ở tunnel (deploy/docker-compose.keycloak.yml)."; exit 1; }; \
	$(KC_COMPOSE) up -d --wait
	@echo "Keycloak: http://localhost:$${KC_PORT:-8180}  (user: $${KC_ADMIN_USER:-admin}, mật khẩu: KC_ADMIN_PASSWORD bạn đã đặt)  issuer: http://localhost:$${KC_PORT:-8180}/realms/evg-dev"

keycloak-logs:
	$(KC_COMPOSE) logs -f keycloak

# Xóa cả volume: lần up sau import lại realm từ deploy/keycloak/evg-dev-realm.json.
keycloak-down:
	$(KC_COMPOSE) down -v

# Thử Cloudflare Tunnel của CA (cần `make up`); xem deploy/test-tunnel.sh.
test-tunnel:
	bash deploy/test-tunnel.sh

# Image PRODUCTION (deploy/docker-compose.prod.yml). Cần deploy/prod/.env (SSHTRUST_REGISTRY, KEYCLOAK_ISSUER, ADMIN_CA_URL...).
#   make prod-build   # build sshtrust-ca (kèm sshtrust-node + SHA256SUMS trong /opt/sshtrust/dist) và sshtrust-admin,
#                     # tag $(VERSION) và latest (KEYCLOAK_ISSUER không có '/' cuối). Không cần make node-dist.
#   make prod-check   # kiểm .env: SITE, BIND (loopback khi :80), KEYCLOAK_ISSUER... (prod-up tự chạy)
#   make prod-up      # docker compose up -d sau prod-check (README-prod.md mục 7)
#   make prod-push    # đẩy cả hai tag lên registry (cần `docker login` trước)
# Build linux/amd64 (server prod); đổi bằng PLATFORM=linux/arm64.
PROD_ENV ?= deploy/prod/.env
PROD_CA ?= deploy/prod/ca.yaml
PLATFORM ?= linux/amd64
# Allowlist (deploy/envcheck.sh) cho giá trị nhúng vào bundle admin và CSP; quote khi truyền --build-arg.
prod-build:
	@set -e; test -f $(PROD_ENV) || { echo "Thiếu $(PROD_ENV)"; exit 1; }; set -a; . $(abspath $(PROD_ENV)); set +a; \
	: "$${SSHTRUST_REGISTRY:?}" "$${KEYCLOAK_ISSUER:?}"; \
	LC_ALL=C; export LC_ALL; . deploy/envcheck.sh; \
	prod_issuer_ok "$$KEYCLOAK_ISSUER" || { echo "KEYCLOAK_ISSUER phải là https://<sso>/realms/<realm> KHÔNG có '/' cuối (chỉ chữ, số, '.', '_', '-', '~', '%', ':', '/')."; exit 1; }; \
	pc="$${ADMIN_CLIENT_ID:-sshtrust-admin}"; ec="$${ADMIN_ELEVATED_CLIENT_ID:-sshtrust-admin-elevated}"; \
	adm="$${ADMIN_GROUP:-/sshtrust/admins}"; ca="$${ADMIN_CA_URL:-}"; \
	ident_ok "$$pc" 100 || { echo "ADMIN_CLIENT_ID chỉ gồm chữ, số, '.', '_', '-' (tối đa 100 ký tự)."; exit 1; }; \
	ident_ok "$$ec" 100 || { echo "ADMIN_ELEVATED_CLIENT_ID chỉ gồm chữ, số, '.', '_', '-' (tối đa 100 ký tự)."; exit 1; }; \
	path_ok "$$adm" 256 || { echo "ADMIN_GROUP chỉ gồm chữ, số, '.', '_', '-', '~', '%', ':', '/' (không khoảng trắng, tối đa 256 ký tự)."; exit 1; }; \
	[ -z "$$ca" ] || path_ok "$$ca" 256 || { echo "ADMIN_CA_URL chỉ gồm chữ, số, '.', '_', '-', '~', '%', ':', '/' (không khoảng trắng, tối đa 256 ký tự), hoặc để trống."; exit 1; }; \
	docker build --platform $(PLATFORM) --build-arg VERSION=$(VERSION) \
	  -t $$SSHTRUST_REGISTRY/sshtrust-ca:$(VERSION) -t $$SSHTRUST_REGISTRY/sshtrust-ca:latest -f Dockerfile .; \
	docker build --platform $(PLATFORM) \
	  --build-arg VITE_OIDC_ISSUER="$$KEYCLOAK_ISSUER" --build-arg VITE_CA_URL="$$ca" \
	  --build-arg VITE_OIDC_CLIENT_ID="$$pc" \
	  --build-arg VITE_OIDC_ELEVATED_CLIENT_ID="$$ec" \
	  --build-arg VITE_ADMIN_GROUP="$$adm" \
	  -t $$SSHTRUST_REGISTRY/sshtrust-admin:$(VERSION) -t $$SSHTRUST_REGISTRY/sshtrust-admin:latest \
	  -f deploy/admin/Dockerfile web/admin

# prod-check: kiểm PROD_ENV và PROD_CA (deploy/prod-validate.sh). Bắt SSHTRUST_HTTP_BIND khác loopback khi SSHTRUST_SITE
# là ":80" (HTTP không TLS: bind 0.0.0.0 phơi HTTP thuần ra mọi giao diện, đi vòng WAF/Access của tunnel); kiểm
# http.trusted_proxies chứa IP của Caddy. Không kiểm được mọi thứ: `docker compose ... up` tay vẫn bỏ qua bước này.
# Logic kiểm nằm trong deploy/prod-validate.sh để prod-up dùng ĐÚNG cùng một lần kiểm (cùng shell với compose).
prod-check:
	@set -e; set -- "$(abspath $(PROD_ENV))" "$(PROD_CA)"; . deploy/prod-validate.sh; \
	echo "prod-check: $(PROD_ENV) hợp lệ (SSHTRUST_SITE=$$SSHTRUST_SITE, SSHTRUST_HTTP_BIND=$$SSHTRUST_HTTP_BIND)."

# prod-migrate: áp migrations/*.sql lên Postgres của compose PROD (deploy/postgres/migrate.sh chạy trong container postgres).
# Migration đọc từ ../migrations của máy chạy compose: checkout phải đúng phiên bản của image đang triển khai.
# prod-up gọi bước này TRƯỚC `up -d` (CA dừng khi schema thiếu migration). Postgres được đưa lên và chờ healthy trước.
prod-migrate:
	@set -e; set -- "$(abspath $(PROD_ENV))" "$(PROD_CA)"; . deploy/prod-validate.sh; \
	pc() { SSHTRUST_SITE="$$SSHTRUST_SITE" SSHTRUST_HTTP_BIND="$$SSHTRUST_HTTP_BIND" docker compose --env-file $(abspath $(PROD_ENV)) -f deploy/docker-compose.prod.yml "$$@"; }; \
	pc up -d --wait postgres; \
	pc exec -T postgres sshtrust-migrate

# prod-up: kiểm (prod-validate.sh) rồi: postgres lên và healthy -> sshtrust-migrate -> up -d, TRONG CÙNG shell (R6-01).
# Quên migrate khi nâng cấp: CA dừng khi khởi động với thông báo rõ. Biến đã kiểm được truyền tường minh cho compose:
# compose ưu tiên biến môi trường của shell hơn --env-file, nên shell export sẵn (hoặc `make prod-up SSHTRUST_HTTP_BIND=...`)
# không được phép lệch khỏi giá trị đã kiểm.
prod-up:
	@set -e; set -- "$(abspath $(PROD_ENV))" "$(PROD_CA)"; . deploy/prod-validate.sh; \
	echo "prod-check: $(PROD_ENV) hợp lệ (SSHTRUST_SITE=$$SSHTRUST_SITE, SSHTRUST_HTTP_BIND=$$SSHTRUST_HTTP_BIND)."; \
	pc() { SSHTRUST_SITE="$$SSHTRUST_SITE" SSHTRUST_HTTP_BIND="$$SSHTRUST_HTTP_BIND" docker compose --env-file $(abspath $(PROD_ENV)) -f deploy/docker-compose.prod.yml "$$@"; }; \
	pc up -d --wait postgres; \
	pc exec -T postgres sshtrust-migrate; \
	pc up -d

prod-push:
	@set -e; set -a; . $(abspath $(PROD_ENV)); set +a; : "$${SSHTRUST_REGISTRY:?}"; \
	for img in sshtrust-ca sshtrust-admin; do \
	  docker push $$SSHTRUST_REGISTRY/$$img:$(VERSION); docker push $$SSHTRUST_REGISTRY/$$img:latest; \
	done

# prod-sync: đồng bộ CHỈ phần compose prod cần chạy lên server (chỉ đẩy lên, không xóa gì trên server; không đụng
# file khác trên server như bin/). Server đọc từ DEPLOY_HOST trong .env (vd DEPLOY_HOST=ads1, tên trong ~/.ssh/config);
# DEPLOY_DIR (mặc định ~/sshtrust) cũng đọc từ .env được. Ghi đè: make prod-sync DEPLOY_HOST=...
# deploy/prod/.env và ca.yaml (bí mật, bị .gitignore) chỉ được đẩy khi có ở local; không có thì giữ bản trên server.
# KHÔNG gồm dev-secrets/.generated.
# Server không có make: sau khi sync, chạy tay các bước của prod-up (README-prod.md mục 7). DRY=1 để xem trước.
DEPLOY_HOST ?= $(shell sed -n 's/^DEPLOY_HOST=//p' .env 2>/dev/null | tail -1)
DEPLOY_DIR ?= $(or $(shell sed -n 's/^DEPLOY_DIR=//p' .env 2>/dev/null | tail -1),~/sshtrust)
PROD_SYNC_FILES := deploy/docker-compose.prod.yml deploy/prod-validate.sh deploy/envcheck.sh \
	deploy/postgres/migrate.sh deploy/vault/vault.hcl deploy/vault/README.md deploy/README-prod.md \
	deploy/prod/Caddyfile migrations
PROD_SYNC_OPT := $(wildcard deploy/prod/.env deploy/prod/ca.yaml)
prod-sync:
	@test -n "$(DEPLOY_HOST)" || { echo "Thiếu DEPLOY_HOST: thêm DEPLOY_HOST=<host> vào .env (vd DEPLOY_HOST=ads1)."; exit 1; }
	@for f in $(PROD_SYNC_FILES); do test -e $$f || { echo "Thiếu $$f "; exit 1; }; done
	rsync -avR $(if $(DRY),-n) --exclude '.DS_Store' $(PROD_SYNC_FILES) $(PROD_SYNC_OPT) $(DEPLOY_HOST):$(DEPLOY_DIR)/
