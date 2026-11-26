#!/bin/sh
set -e
# DEV ONLY: stack docker compose dùng http nội bộ nên cần -insecure-dev.
# Prod: URL https + (khuyến nghị) -user-ca-fingerprint SHA256:... — xem deploy/sshtrust-node.service.
until sshtrust-node -insecure-dev -ca "$SSHTRUST_CA_URL" -once; do sleep 2; done
sshtrust-node -insecure-dev -ca "$SSHTRUST_CA_URL" &
exec /usr/sbin/sshd -D -e
