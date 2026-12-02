#!/bin/bash
# Dựng build/SSHTrust.app (ký ad-hoc, không notarize) từ SPM executable.
# Dùng: apple/macos/build-app.sh [debug|release]   (mặc định release)
set -euo pipefail
cd "$(dirname "$0")"
CONF="${1:-release}"
swift build -c "$CONF"
BIN_DIR="$(swift build -c "$CONF" --show-bin-path)"
BIN="$BIN_DIR/SSHTrust"
APP="build/SSHTrust.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$APP/Contents/Helpers"
cp "$BIN" "$APP/Contents/MacOS/SSHTrust"
# SPM emits localized resource bundles next to the executable. Copy them into
# the hand-built app; without this step SwiftUI falls back to Vietnamese.
for bundle in "$BIN_DIR"/*.bundle; do
  [ -d "$bundle" ] || continue
  cp -R "$bundle" "$APP/Contents/Resources/"
  # SwiftUI looks up Localizable.strings in the application bundle, while
  # Bundle.module keeps the MacCore catalog in its package bundle.
  if [[ "$(basename "$bundle")" == *"_SSHTrust.bundle" ]]; then
    for lproj in "$bundle"/Contents/Resources/*.lproj; do
      [ -d "$lproj" ] || continue
      cp -R "$lproj" "$APP/Contents/Resources/"
    done
  fi
done
# Binary phụ cho CLI Go: luôn bản release đã ký (kể cả khi app dựng debug) vì bản debug có cờ tắt xác thực.
./build-helper.sh >/dev/null
# CLI Go: app chỉ là giao diện của sshtrust (cấu hình ~/.sshtrust dùng chung với dòng lệnh). Đặt ở Helpers/, KHÔNG ở MacOS/:
# macOS không phân biệt hoa/thường nên MacOS/sshtrust sẽ đè lên MacOS/SSHTrust. sshtrust-se nằm cạnh để CLI tìm thấy.
cp build/sshtrust-se "$APP/Contents/Helpers/sshtrust-se"
# Bundle tài nguyên của Kit phải nằm cạnh binary phụ (Bundle.module tìm theo thư mục của executable).
cp -R build/SSHTrustKit_SSHTrustKit.bundle "$APP/Contents/Helpers/"
codesign --force --sign - "$APP/Contents/Helpers/SSHTrustKit_SSHTrustKit.bundle"
(cd ../.. && CGO_ENABLED=0 go build -trimpath -o "apple/macos/$APP/Contents/Helpers/sshtrust" ./cmd/sshtrust)
cp Info.plist "$APP/Contents/Info.plist"
plutil -lint "$APP/Contents/Info.plist" >/dev/null
# Ad-hoc (-): đủ để chạy nội bộ trên máy này. Chưa có Developer ID nên không có Secure Enclave/notarize.
codesign --force --sign - --identifier vn.evgcorp.sshtrust.mac "$APP"
codesign --verify --strict "$APP"
echo "Đã dựng $PWD/$APP"
echo "Chạy: open $PWD/$APP"
