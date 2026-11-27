#!/bin/bash
# Dựng build/SSHTrust.app (ký ad-hoc, không notarize) từ SPM executable.
# Dùng: apple/macos/build-app.sh [debug|release]   (mặc định release)
set -euo pipefail
cd "$(dirname "$0")"
CONF="${1:-release}"
swift build -c "$CONF"
BIN="$(swift build -c "$CONF" --show-bin-path)/SSHTrust"
APP="build/SSHTrust.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/SSHTrust"
# Binary phụ cho CLI Go: luôn bản release đã ký (kể cả khi app dựng debug) vì bản debug có cờ tắt xác thực.
./build-helper.sh >/dev/null
cp build/sshtrust-se "$APP/Contents/MacOS/sshtrust-se"
cp Info.plist "$APP/Contents/Info.plist"
plutil -lint "$APP/Contents/Info.plist" >/dev/null
# Ad-hoc (-): đủ để chạy nội bộ trên máy này. Chưa có Developer ID nên không có Secure Enclave/notarize.
codesign --force --sign - --identifier vn.evgcorp.sshtrust.mac "$APP"
codesign --verify --strict "$APP"
echo "Đã dựng $PWD/$APP"
echo "Chạy: open $PWD/$APP"
