#!/bin/sh
# Sinh lại SSHTrust.xcodeproj từ project.yml rồi đặt Package.resolved đã commit vào đúng chỗ Xcode đọc,
# để mọi phụ thuộc từ xa (SwiftTerm, NIO, swift-crypto...) bị ghim theo commit. xcodegen xóa xcworkspace khi sinh lại,
# nên bước copy này bắt buộc sau mỗi lần `xcodegen generate`. Build bằng -onlyUsePackageVersionsFromResolvedFile
# (xem "Dựng" trong README.md). Sửa phụ thuộc: cập nhật project.yml/Package.swift, chạy lại, rồi cập nhật Package.resolved có chủ đích.
set -eu
cd "$(dirname "$0")"
xcodegen generate
dest=SSHTrust.xcodeproj/project.xcworkspace/xcshareddata/swiftpm
mkdir -p "$dest"
cp Package.resolved "$dest/Package.resolved"
