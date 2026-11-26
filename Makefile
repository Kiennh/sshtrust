VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
BIN := bin

.PHONY: all build test lint clients dev-keys up up-real real-config migrate test-tunnel down clean

all: test build

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/ ./cmd/...

test:
	go test -race ./...

lint:
	go vet ./...
	test -z "$$(gofmt -l .)"

# Client CLI cho 5 mục tiêu desktop
clients:
	GOOS=linux   GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(BIN)/sshtrust-linux-amd64 ./cmd/sshtrust
	GOOS=linux   GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o $(BIN)/sshtrust-linux-arm64 ./cmd/sshtrust
	GOOS=darwin  GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o $(BIN)/sshtrust-darwin-arm64 ./cmd/sshtrust
	GOOS=darwin  GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(BIN)/sshtrust-darwin-amd64 ./cmd/sshtrust
	GOOS=windows GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(BIN)/sshtrust-windows-amd64.exe ./cmd/sshtrust

# Sinh khóa CA cho môi trường dev (prod dùng Vault)
dev-keys:
	mkdir -p deploy/dev-secrets
	test -f deploy/dev-secrets/user_ca || ssh-keygen -q -t ecdsa -b 256 -N '' -C sshtrust-dev-user-ca -f deploy/dev-secrets/user_ca
	test -f deploy/dev-secrets/host_ca || ssh-keygen -q -t ecdsa -b 256 -N '' -C sshtrust-dev-host-ca -f deploy/dev-secrets/host_ca

up: dev-keys
	docker compose -f deploy/docker-compose.yml up -d --build

# Dev với Keycloak THẬT (đọc .env) + tùy chọn Cloudflare Tunnel.
#   make up-real              # named tunnel nếu CLOUDFLARE_TUNNEL_TOKEN có giá trị
#   make up-real TUNNEL=quick # quick tunnel (URL trycloudflare đổi mỗi lần chạy)
REAL_COMPOSE := docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.real.yml
ENV_FILE ?= .env

# Nâng cấp DB dev đã có sẵn (không cần `make down`): áp migrations/*.sql chưa áp, ghi bảng
# schema_migrations (DB cũ chưa có bảng này được nhận diện qua bảng/index của 0001-0005). Idempotent.
# Chạy trong container postgres của compose (deploy/postgres/migrate.sh).
migrate:
	docker compose -f deploy/docker-compose.yml up -d --wait postgres
	docker compose -f deploy/docker-compose.yml exec -T postgres sshtrust-migrate

# Sinh deploy/.generated/ca.yaml từ configs/ca.dev.yaml + .env. Mục `seed` (server/grant dev, đòi
# seed.enabled: true) bị CẮT BỎ: với Keycloak thật không có dữ liệu mẫu dev; tạo server/grant qua API admin.
real-config:
	@set -e; \
	test -f $(ENV_FILE) || { echo "Thiếu file $(ENV_FILE): chạy 'cp .env.example .env' rồi điền giá trị."; exit 1; }; \
	set -a; . $(abspath $(ENV_FILE)); set +a; \
	[ -n "$$KEYCLOAK_ISSUER" ] || { echo "Thiếu KEYCLOAK_ISSUER trong .env (dạng https://<sso>/realms/<realm>)."; exit 1; }; \
	[ -n "$$IOS_CLIENT_ID" ] || { echo "Thiếu IOS_CLIENT_ID trong .env."; exit 1; }; \
	case "$$KEYCLOAK_ISSUER" in https://*) ;; *) echo "KEYCLOAK_ISSUER phải bắt đầu bằng https://"; exit 1;; esac; \
	aud="$${CA_AUDIENCE:-sshtrust-ca}"; adm="$${ADMIN_GROUP:-/sshtrust/admins}"; pfx="$${GROUP_PREFIX:-/ssh/}"; \
	for v in "$$KEYCLOAK_ISSUER" "$$aud" "$$adm" "$$pfx"; do \
	  case "$$v" in *'"'*|*'|'*|*'&'*|*'\'*) echo "Giá trị trong .env chứa ký tự không hợp lệ (dấu nháy kép, |, & hoặc \\)."; exit 1;; esac; done; \
	mkdir -p deploy/.generated; \
	sed -e "s|^  issuer: .*|  issuer: \"$$KEYCLOAK_ISSUER\"|" \
	    -e "s|^  audience: .*|  audience: \"$$aud\"|" \
	    -e "s|^admin_group: [^ #]*|admin_group: \"$$adm\"|" \
	    -e "s|^  group_prefix: .*|  group_prefix: \"$$pfx\"|" \
	    configs/ca.dev.yaml \
	  | awk '/^seed:/ { skip = 1; next } skip && /^[^ \t#]/ { skip = 0 } !skip' \
	  > deploy/.generated/ca.yaml.tmp; \
	if grep -q -E '^[[:space:]]*(seed:|servers:|grants:|enabled: true)' deploy/.generated/ca.yaml.tmp; then \
	  echo "ca.yaml sinh ra vẫn còn mục seed dev; dừng (không ghi deploy/.generated/ca.yaml)."; exit 1; fi; \
	mv deploy/.generated/ca.yaml.tmp deploy/.generated/ca.yaml

up-real: dev-keys real-config
	@set -e; \
	set -a; . $(abspath $(ENV_FILE)); set +a; \
	if [ "$(TUNNEL)" = "quick" ]; then \
	  $(REAL_COMPOSE) --profile tunnel-quick up -d --build postgres ca cloudflared-quick; \
	  echo "URL quick tunnel (đổi mỗi lần chạy): docker compose -f deploy/docker-compose.yml logs cloudflared-quick | grep trycloudflare"; \
	elif [ -n "$$CLOUDFLARE_TUNNEL_TOKEN" ]; then \
	  $(REAL_COMPOSE) --profile tunnel up -d --build postgres ca cloudflared; \
	else \
	  $(REAL_COMPOSE) up -d --build postgres ca; \
	fi

down:
	docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.real.yml --profile tunnel --profile tunnel-quick down -v

clean:
	rm -rf $(BIN)

# Thử Cloudflare Tunnel của CA (cần `make up-real`); xem deploy/test-tunnel.sh.
test-tunnel:
	bash deploy/test-tunnel.sh
