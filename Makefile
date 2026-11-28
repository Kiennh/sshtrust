VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
BIN := bin

.PHONY: all build test lint clients node-dist check-install dev-keys up up-real real-config migrate test-tunnel down clean keycloak-up keycloak-down keycloak-logs prod-build prod-push

all: test build

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/ ./cmd/...

test:
	go test -race ./...

lint: check-install
	go vet ./...
	test -z "$$(gofmt -l .)"

# install-node.sh: cú pháp bash + khớp các dòng hardening của unit mẫu (deploy/sshtrust-node.service).
check-install:
	bash -n deploy/install-node.sh
	bash deploy/check-install.sh

# Client CLI cho 5 mục tiêu desktop
clients:
	GOOS=linux   GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(BIN)/sshtrust-linux-amd64 ./cmd/sshtrust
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

up: dev-keys real-config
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
# giá trị phải khớp regex ^[A-Za-z0-9._-]{1,100}$. ADMIN_API=true thêm keycloak.admin_api: true (CA gọi Keycloak Admin
# API bằng token của CHÍNH admin đang đăng nhập; không còn service account provisioner/directory) cùng
# keycloak.admin_elevated_client (= ADMIN_ELEVATED_CLIENT_ID, client nâng quyền; phải khác ADMIN_CLIENT_ID và khớp cùng
# regex); ADMIN_REAUTH_MAX_AGE (vd 5m) đặt admin_reauth_max_age. PROVISIONER_* / DIRECTORY_*
# cũ trong .env bị TỪ CHỐI (không lặng lẽ bỏ qua). Mục `seed` (server/grant dev, đòi
# seed.enabled: true) bị CẮT BỎ: với Keycloak thật không có dữ liệu mẫu dev; tạo server/grant qua API admin.
real-config:
	@set -e; \
	test -f $(ENV_FILE) || { echo "Thiếu file $(ENV_FILE): chạy 'cp .env.example .env' rồi điền giá trị."; exit 1; }; \
	set -a; . $(abspath $(ENV_FILE)); set +a; \
	[ -n "$$KEYCLOAK_ISSUER" ] || { echo "Thiếu KEYCLOAK_ISSUER trong .env (dạng https://<sso>/realms/<realm>)."; exit 1; }; \
	[ -n "$$IOS_CLIENT_ID" ] || { echo "Thiếu IOS_CLIENT_ID trong .env."; exit 1; }; \
	case "$$KEYCLOAK_ISSUER" in https://*) ;; *) echo "KEYCLOAK_ISSUER phải bắt đầu bằng https://"; exit 1;; esac; \
	aud="$${CA_AUDIENCE:-sshtrust-ca}"; adm="$${ADMIN_GROUP:-/sshtrust/admins}"; pfx="$${GROUP_PREFIX:-/ssh/}"; \
	for v in "$$KEYCLOAK_ISSUER" "$$aud" "$$adm" "$$pfx" "$${ADMIN_CLIENT_ID:-sshtrust-admin}" "$${ADMIN_ELEVATED_CLIENT_ID:-sshtrust-admin-elevated}" "$${ADMIN_CA_URL:-http://localhost:8443}"; do \
	  case "$$v" in *'"'*|*'|'*|*'&'*|*'\'*) echo "Giá trị trong .env chứa ký tự không hợp lệ (dấu nháy kép, |, & hoặc \\)."; exit 1;; esac; done; \
	corsx=""; \
	if [ -n "$${ADMIN_PUBLIC_URL:-}" ]; then \
	  echo "$$ADMIN_PUBLIC_URL" | grep -q -E '^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?$$' || { echo "ADMIN_PUBLIC_URL phải có dạng https://host[:port] (origin, không có đường dẫn hay '/' cuối)."; exit 1; }; \
	  case "$$ADMIN_PUBLIC_URL" in https://*) ;; *) echo "CẢNH BÁO: ADMIN_PUBLIC_URL không phải https (chỉ nên dùng http cho thử nghiệm cục bộ)." >&2;; esac; \
	  corsx=", \"$$ADMIN_PUBLIC_URL\""; \
	fi; \
	puburl="http://localhost:8443"; \
	if [ -n "$${CA_PUBLIC_URL:-}" ]; then \
	  echo "$$CA_PUBLIC_URL" | grep -q -E '^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?$$' || { echo "CA_PUBLIC_URL phải có dạng https://host[:port] (origin, không có đường dẫn hay '/' cuối)."; exit 1; }; \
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
	  echo "$$reauth" | grep -q -E '^([0-9]+(ms|s|m|h))+$$' || { echo "ADMIN_REAUTH_MAX_AGE phải là khoảng thời gian Go, ví dụ 5m, 90s, 1h."; exit 1; }; \
	fi; \
	pc="$${ADMIN_CLIENT_ID:-sshtrust-admin}"; ec="$${ADMIN_ELEVATED_CLIENT_ID:-sshtrust-admin-elevated}"; \
	echo "$$pc" | grep -q -E '^[A-Za-z0-9._-]{1,100}$$' || { echo "ADMIN_CLIENT_ID (client portal thường, luôn ghi vào keycloak.admin_portal_client) chỉ gồm chữ, số, '.', '_', '-' (tối đa 100 ký tự)."; exit 1; }; \
	if [ "$$api" = true ]; then \
	  echo "$$ec" | grep -q -E '^[A-Za-z0-9._-]{1,100}$$' || { echo "ADMIN_ELEVATED_CLIENT_ID (client nâng quyền) chỉ gồm chữ, số, '.', '_', '-' (tối đa 100 ký tự) khi ADMIN_API=true."; exit 1; }; \
	  [ "$$pc" != "$$ec" ] || { echo "ADMIN_CLIENT_ID và ADMIN_ELEVATED_CLIENT_ID phải KHÁC nhau: client nâng quyền (manage-clients, token ngắn hạn) tách khỏi client portal thường."; exit 1; }; \
	fi; \
	for f in keycloak-provisioner.secret keycloak-directory.secret; do \
	  if [ -e deploy/dev-secrets/$$f ]; then echo "CẢNH BÁO: deploy/dev-secrets/$$f là secret cũ, không còn dùng; hãy xóa tay file này." >&2; fi; \
	done; \
	mkdir -p deploy/.generated; \
	sed -e "s|^  issuer: .*|  issuer: \"$$KEYCLOAK_ISSUER\"|" \
	    -e "s|^cors_origins: \[\([^]]*\)\].*|cors_origins: [\1$$corsx]|" \
	    -e "s|^public_url: .*|public_url: \"$$puburl\"|" \
	    -e "s|^  audience: .*|  audience: \"$$aud\"|" \
	    -e "s|^admin_group: [^ #]*|admin_group: \"$$adm\"|" \
	    -e "s|^  group_prefix: .*|  group_prefix: \"$$pfx\"|" \
	    configs/ca.dev.yaml \
	  | awk -v api="$$api" -v reauth="$$reauth" -v pc="$$pc" -v ec="$$ec" '\
	      /^seed:/ { skip = 1; next } \
	      skip && /^[^ \t#]/ { skip = 0 } \
	      skip { next } \
	      /^  (admin_api|admin_portal_client|admin_elevated_client):/ { next } \
	      reauth != "" && /^admin_reauth_max_age:/ { next } \
	      { print } \
	      /^  audience:/ { print "  admin_portal_client: \"" pc "\""; if (api == "true") { print "  admin_api: true"; print "  admin_elevated_client: \"" ec "\"" } } \
	      /^admin_group:/ && reauth != "" { print "admin_reauth_max_age: " reauth }' \
	  > deploy/.generated/ca.yaml.tmp; \
	if grep -q -E '^[[:space:]]*(seed:|servers:|grants:|enabled: true)' deploy/.generated/ca.yaml.tmp; then \
	  echo "ca.yaml sinh ra vẫn còn mục seed dev; dừng (không ghi deploy/.generated/ca.yaml)."; exit 1; fi; \
	mv deploy/.generated/ca.yaml.tmp deploy/.generated/ca.yaml

# KEYCLOAK_ISSUER giả chỉ để compose phân giải được file khi .env thiếu/chưa điền (down không dùng giá trị đó).
down:
	KEYCLOAK_ISSUER="$${KEYCLOAK_ISSUER:-https://unset.invalid/realms/x}" $(if $(wildcard $(ENV_FILE)),docker compose --env-file $(abspath $(ENV_FILE)),docker compose) -f deploy/docker-compose.yml --profile tunnel --profile tunnel-quick --profile sshd down -v

clean:
	rm -rf $(BIN)

# Keycloak DEV độc lập (deploy/docker-compose.keycloak.yml): Keycloak + Postgres riêng, import realm evg-dev.
# Không đọc .env; biến ghi đè (KC_PORT, KC_ADMIN_PASSWORD...) lấy từ môi trường shell.
KC_COMPOSE = docker compose -f deploy/docker-compose.keycloak.yml
keycloak-up:
	$(KC_COMPOSE) up -d --wait
	@echo "Keycloak: http://localhost:$${KC_PORT:-8180}  (admin/admin)  issuer: http://localhost:$${KC_PORT:-8180}/realms/evg-dev"

keycloak-logs:
	$(KC_COMPOSE) logs -f keycloak

# Xóa cả volume: lần up sau import lại realm từ deploy/keycloak/evg-dev-realm.json.
keycloak-down:
	$(KC_COMPOSE) down -v

# Thử Cloudflare Tunnel của CA (cần `make up`); xem deploy/test-tunnel.sh.
test-tunnel:
	bash deploy/test-tunnel.sh

# Image PRODUCTION (deploy/docker-compose.prod.yml). Cần deploy/prod/.env (SSHTRUST_REGISTRY, KEYCLOAK_ISSUER, ADMIN_CA_URL...).
#   make prod-build   # build sshtrust-ca và sshtrust-admin, tag $(VERSION) và latest
#   make prod-push    # đẩy cả hai tag lên registry (cần `docker login` trước)
# Build linux/amd64 (server prod); đổi bằng PLATFORM=linux/arm64.
PROD_ENV ?= deploy/prod/.env
PLATFORM ?= linux/amd64
prod-build:
	@set -e; test -f $(PROD_ENV) || { echo "Thiếu $(PROD_ENV)"; exit 1; }; set -a; . $(abspath $(PROD_ENV)); set +a; \
	: "$${SSHTRUST_REGISTRY:?}" "$${KEYCLOAK_ISSUER:?}"; \
	docker build --platform $(PLATFORM) --build-arg VERSION=$(VERSION) \
	  -t $$SSHTRUST_REGISTRY/sshtrust-ca:$(VERSION) -t $$SSHTRUST_REGISTRY/sshtrust-ca:latest -f Dockerfile .; \
	docker build --platform $(PLATFORM) \
	  --build-arg VITE_OIDC_ISSUER=$$KEYCLOAK_ISSUER --build-arg VITE_CA_URL=$${ADMIN_CA_URL:-}\
	  --build-arg VITE_OIDC_CLIENT_ID=$${ADMIN_CLIENT_ID:-sshtrust-admin} \
	  --build-arg VITE_OIDC_ELEVATED_CLIENT_ID=$${ADMIN_ELEVATED_CLIENT_ID:-sshtrust-admin-elevated} \
	  --build-arg VITE_ADMIN_GROUP=$${ADMIN_GROUP:-/sshtrust/admins} \
	  -t $$SSHTRUST_REGISTRY/sshtrust-admin:$(VERSION) -t $$SSHTRUST_REGISTRY/sshtrust-admin:latest \
	  -f deploy/admin/Dockerfile web/admin

prod-push:
	@set -e; set -a; . $(abspath $(PROD_ENV)); set +a; : "$${SSHTRUST_REGISTRY:?}"; \
	for img in sshtrust-ca sshtrust-admin; do \
	  docker push $$SSHTRUST_REGISTRY/$$img:$(VERSION); docker push $$SSHTRUST_REGISTRY/$$img:latest; \
	done
