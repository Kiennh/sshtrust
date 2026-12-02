#!/bin/bash
# Dựng build/sshtrust-se (binary phụ cho CLI Go, khóa Secure Enclave), ký ad-hoc.
# Luôn dựng release: bản debug có cờ test SSHTRUST_SE_POLICY=none (tắt xác thực) và không được phát hành.
# Dùng: apple/macos/build-helper.sh   -> build/sshtrust-se
set -euo pipefail
cd "$(dirname "$0")"
swift build -c release --product sshtrust-se
BIN="$(swift build -c release --show-bin-path)/sshtrust-se"
mkdir -p build
rm -f build/sshtrust-se
cp "$BIN" build/sshtrust-se
# Không cần bundle tài nguyên cạnh binary: helper có sẵn mọi chuỗi nó in (SEMessages), không gọi
# SSHTrustLocalization/errorDescription của Kit. Xem SEMessages.swift.
# Ad-hoc (-): không cần Developer account; Secure Enclave qua CryptoKit không cần entitlement.
codesign --force --sign - --identifier vn.evgcorp.sshtrust.se build/sshtrust-se
codesign --verify --strict build/sshtrust-se
# Chốt chặn: bản release không được chứa đường tắt xác thực.
if strings -a build/sshtrust-se | grep -q "SSHTRUST_SE_POLICY"; then
  echo "LỖI: binary chứa SSHTRUST_SE_POLICY (cờ debug); từ chối." >&2
  rm -f build/sshtrust-se
  exit 1
fi
echo "Đã dựng $PWD/build/sshtrust-se"
