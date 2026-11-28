# sshd thử nghiệm cho môi trường dev
FROM golang:1.26-alpine AS build
WORKDIR /src
# Allowlist như Dockerfile gốc (xem .dockerignore ở gốc repo): chỉ cmd/sshtrust-node và internal (node import
# internal/api, internal/node; đã kiểm bằng go list -deps). Không COPY . . để .env*, deploy/prod, khóa dev không vào context.
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/sshtrust-node ./cmd/sshtrust-node
COPY internal ./internal
RUN CGO_ENABLED=0 go build -o /out/sshtrust-node ./cmd/sshtrust-node

FROM ubuntu:24.04
# rsyslog: sshd ghi log qua /dev/log; node đọc /var/log/auth.log (cách đơn giản nhất trong
# container không có systemd/journald). Prod dùng journald.
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server ca-certificates rsyslog \
 && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd /etc/ssh/sshtrust/principals \
 && useradd -m -s /bin/bash ubuntu-dev || true \
 && touch /etc/ssh/sshtrust/revoked.krl /etc/ssh/sshtrust/user_ca.pub
# File principals KHÔNG viết tay ở đây: sshtrust-node sinh /etc/ssh/sshtrust/principals/ubuntu-dev
# (nội dung "sshd-1:ubuntu-dev") từ GET /v1/node/principals.
COPY deploy/sshd/sshtrust.conf /etc/ssh/sshd_config.d/sshtrust.conf
COPY deploy/sshd/rsyslog.conf /etc/rsyslog.conf
COPY --from=build /out/sshtrust-node /usr/local/bin/sshtrust-node
COPY deploy/sshd/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
