VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
BIN := bin

.PHONY: all build test lint clients node-dist check-install dev-keys up up-real real-config migrate test-tunnel down clean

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
	  $(COMPOSE) --profile tunnel-quick up -d --build postgres ca admin cloudflared-quick; \
	  echo "URL quick tunnel (đổi mỗi lần chạy): $(COMPOSE) logs cloudflared-quick | grep trycloudflare"; \
	elif [ -n "$$CLOUDFLARE_TUNNEL_TOKEN" ]; then \
	  $(COMPOSE) --profile tunnel up -d --build postgres ca admin cloudflared; \
	else \
	  $(COMPOSE) up -d --build postgres ca admin; \
	fi; \
	echo "Admin portal: http://localhost:5174   CA: http://localhost:8443"; \
	if [ -n "$${ADMIN_PUBLIC_URL:-}" ]; then echo "Admin portal (công khai): $$ADMIN_PUBLIC_URL"; fi

# Deprecated: đã gộp vào `make up` (giữ tên cũ để không gãy thói quen/tài liệu cũ).
up-real: up

# Nâng cấp DB dev đã có sẵn (không cần `make down`): áp migrations/*.sql chưa áp, ghi bảng
# schema_migrations (DB cũ chưa có bảng này được nhận diện qua bảng/index của 0001-0005). Idempotent.
# Chạy trong container postgres của compose (deploy/postgres/migrate.sh).
migrate:
	$(COMPOSE) up -d --wait postgres
	$(COMPOSE) exec -T postgres sshtrust-migrate

# Sinh deploy/.generated/ca.yaml từ configs/ca.dev.yaml + .env (`make up` gọi tự động). Thêm keycloak.provisioner /
# keycloak.directory khi .env đặt PROVISIONER_* / DIRECTORY_* (mỗi cặp: cả hai hoặc bỏ trống cả hai). Mục `seed` (server/grant dev, đòi
# seed.enabled: true) bị CẮT BỎ: với Keycloak thật không có dữ liệu mẫu dev; tạo server/grant qua API admin.
real-config:
	@set -e; \
	test -f $(ENV_FILE) || { echo "Thiếu file $(ENV_FILE): chạy 'cp .env.example .env' rồi điền giá trị."; exit 1; }; \
	set -a; . $(abspath $(ENV_FILE)); set +a; \
	[ -n "$$KEYCLOAK_ISSUER" ] || { echo "Thiếu KEYCLOAK_ISSUER trong .env (dạng https://<sso>/realms/<realm>)."; exit 1; }; \
	[ -n "$$IOS_CLIENT_ID" ] || { echo "Thiếu IOS_CLIENT_ID trong .env."; exit 1; }; \
	case "$$KEYCLOAK_ISSUER" in https://*) ;; *) echo "KEYCLOAK_ISSUER phải bắt đầu bằng https://"; exit 1;; esac; \
	aud="$${CA_AUDIENCE:-sshtrust-ca}"; adm="$${ADMIN_GROUP:-/sshtrust/admins}"; pfx="$${GROUP_PREFIX:-/ssh/}"; \
	for v in "$$KEYCLOAK_ISSUER" "$$aud" "$$adm" "$$pfx" "$${ADMIN_CLIENT_ID:-sshtrust-admin}" "$${ADMIN_CA_URL:-http://localhost:8443}"; do \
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
	pid="$${PROVISIONER_CLIENT_ID:-}"; psec="$${PROVISIONER_CLIENT_SECRET:-}"; \
	if [ -n "$$pid" ] || [ -n "$$psec" ]; then \
	  { [ -n "$$pid" ] && [ -n "$$psec" ]; } || { echo "PROVISIONER_CLIENT_ID và PROVISIONER_CLIENT_SECRET phải đặt cùng nhau (hoặc bỏ trống cả hai)."; exit 1; }; \
	  echo "$$pid" | grep -q -E '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$$' || { echo "PROVISIONER_CLIENT_ID không hợp lệ (chữ, số, . _ -)."; exit 1; }; \
	  [ "$$pid" != "$$aud" ] || { echo "PROVISIONER_CLIENT_ID không được trùng audience ($$aud)."; exit 1; }; \
	  mkdir -p deploy/dev-secrets; \
	  ( umask 077; printf '%s' "$$psec" > deploy/dev-secrets/keycloak-provisioner.secret ); \
	fi; \
	did="$${DIRECTORY_CLIENT_ID:-}"; dsec="$${DIRECTORY_CLIENT_SECRET:-}"; \
	if [ -n "$$did" ] || [ -n "$$dsec" ]; then \
	  { [ -n "$$did" ] && [ -n "$$dsec" ]; } || { echo "DIRECTORY_CLIENT_ID và DIRECTORY_CLIENT_SECRET phải đặt cùng nhau (hoặc bỏ trống cả hai)."; exit 1; }; \
	  echo "$$did" | grep -q -E '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$$' || { echo "DIRECTORY_CLIENT_ID không hợp lệ (chữ, số, . _ -)."; exit 1; }; \
	  [ "$$did" != "$$aud" ] || { echo "DIRECTORY_CLIENT_ID không được trùng audience ($$aud)."; exit 1; }; \
	  [ "$$did" != "$$pid" ] || { echo "DIRECTORY_CLIENT_ID không được trùng PROVISIONER_CLIENT_ID: dùng client riêng chỉ có view-users."; exit 1; }; \
	  [ "$$dsec" != "$$psec" ] || { echo "DIRECTORY_CLIENT_SECRET không được trùng PROVISIONER_CLIENT_SECRET (hai client khác nhau, hai secret khác nhau)."; exit 1; }; \
	  mkdir -p deploy/dev-secrets; \
	  ( umask 077; printf '%s' "$$dsec" > deploy/dev-secrets/keycloak-directory.secret ); \
	fi; \
	mkdir -p deploy/.generated; \
	sed -e "s|^  issuer: .*|  issuer: \"$$KEYCLOAK_ISSUER\"|" \
	    -e "s|^cors_origins: \[\([^]]*\)\].*|cors_origins: [\1$$corsx]|" \
	    -e "s|^public_url: .*|public_url: \"$$puburl\"|" \
	    -e "s|^  audience: .*|  audience: \"$$aud\"|" \
	    -e "s|^admin_group: [^ #]*|admin_group: \"$$adm\"|" \
	    -e "s|^  group_prefix: .*|  group_prefix: \"$$pfx\"|" \
	    configs/ca.dev.yaml \
	  | awk -v pid="$$pid" -v did="$$did" '/^seed:/ { skip = 1; next } skip && /^[^ \t#]/ { skip = 0 } !skip { print } !skip && /^  audience:/ { if (pid != "") { print "  provisioner:"; print "    client_id: \"" pid "\""; print "    client_secret_file: /secrets/keycloak-provisioner.secret" } if (did != "") { print "  directory:"; print "    client_id: \"" did "\""; print "    client_secret_file: /secrets/keycloak-directory.secret" } }' \
	  > deploy/.generated/ca.yaml.tmp; \
	if grep -q -E '^[[:space:]]*(seed:|servers:|grants:|enabled: true)' deploy/.generated/ca.yaml.tmp; then \
	  echo "ca.yaml sinh ra vẫn còn mục seed dev; dừng (không ghi deploy/.generated/ca.yaml)."; exit 1; fi; \
	mv deploy/.generated/ca.yaml.tmp deploy/.generated/ca.yaml

# KEYCLOAK_ISSUER giả chỉ để compose phân giải được file khi .env thiếu/chưa điền (down không dùng giá trị đó).
down:
	KEYCLOAK_ISSUER="$${KEYCLOAK_ISSUER:-https://unset.invalid/realms/x}" $(if $(wildcard $(ENV_FILE)),docker compose --env-file $(abspath $(ENV_FILE)),docker compose) -f deploy/docker-compose.yml --profile tunnel --profile tunnel-quick --profile sshd down -v

clean:
	rm -rf $(BIN)

# Thử Cloudflare Tunnel của CA (cần `make up`); xem deploy/test-tunnel.sh.
test-tunnel:
	bash deploy/test-tunnel.sh
