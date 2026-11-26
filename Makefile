VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
BIN := bin

.PHONY: all build test lint clients dev-keys up down clean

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

down:
	docker compose -f deploy/docker-compose.yml down -v

clean:
	rm -rf $(BIN)
