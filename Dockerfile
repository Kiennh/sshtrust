# syntax=docker/dockerfile:1
FROM golang:1.26-alpine AS build
WORKDIR /src
# Không COPY . . : chỉ các đường dẫn Go cần để build ./cmd/sshtrust-ca (đã kiểm bằng go list -deps: cmd/sshtrust-ca,
# internal/*, và package deploy ở deploy/embed.go, nhúng deploy/install-node.sh). api/, migrations/, web/, bin/, .env*,
# deploy/prod, deploy/dev-secrets không vào context: secret không nằm trong layer nào của builder.
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/sshtrust-ca ./cmd/sshtrust-ca
COPY internal ./internal
COPY deploy/embed.go ./deploy/embed.go
COPY deploy/install-node.sh ./deploy/install-node.sh
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/sshtrust-ca ./cmd/sshtrust-ca

# sshtrust-node (binary tĩnh cho server Linux) + SHA256SUMS: CA phục vụ ở /dl/ (node_dist_dir: /opt/sshtrust/dist trong ca.yaml).
# Build trên PLATFORM của builder ($BUILDPLATFORM), KHÔNG theo --platform của image đích: GOOS/GOARCH được đặt tường minh
# cho từng binary, CGO_ENABLED=0, nên build chéo không cần emulation và kết quả không phụ thuộc máy build.
# Cùng ldflags như `make node-dist` (main.version = VERSION). Định dạng SHA256SUMS là "<sha256>  <tên file>" (không đường dẫn),
# đúng thứ install-node.sh đọc (awk trên cột 2).
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS node-dist
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/sshtrust-node ./cmd/sshtrust-node
COPY internal ./internal
ARG VERSION=dev
RUN set -eu; \
    mkdir -p /out; \
    for arch in amd64 arm64; do \
      CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath \
        -ldflags "-s -w -X main.version=${VERSION}" \
        -o "/out/sshtrust-node-linux-$arch" ./cmd/sshtrust-node; \
    done; \
    cd /out && sha256sum sshtrust-node-linux-amd64 sshtrust-node-linux-arm64 > SHA256SUMS

FROM alpine:3.21
# openssh-keygen is required to build KRLs
RUN apk add --no-cache openssh-keygen ca-certificates && adduser -D -u 10001 sshtrust
COPY --from=build /out/sshtrust-ca /usr/local/bin/sshtrust-ca
# Thư mục dist của node: nằm trong image (không mount từ máy host), root sở hữu, mode 0555 (chỉ đọc và duyệt, không ghi)
# nên user sshtrust không ghi được. --chmod áp cho cả thư mục: 0444 sẽ làm thư mục không duyệt được (đã thử).
# Binary và checksum cùng một lần build với CA: không lệch phiên bản.
COPY --from=node-dist --chmod=0555 /out/ /opt/sshtrust/dist/
USER sshtrust
EXPOSE 8443
ENTRYPOINT ["sshtrust-ca"]
CMD ["-config", "/etc/sshtrust/ca.yaml"]
