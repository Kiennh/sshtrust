#!/bin/sh
# image_dist_test.sh: kiểm TĨNH việc đóng gói sshtrust-node + SHA256SUMS vào image CA (POSIX sh, không cần Docker).
# Chạy qua `make lint` (check-install). Build thật và kiểm trong container: xem deploy/README-prod.md mục 8.
#  - Dockerfile: stage node-dist build đủ hai GOARCH tĩnh, ghi SHA256SUMS đúng định dạng, COPY vào /opt/sshtrust/dist.
#  - docker-compose.prod.yml: KHÔNG mount thư mục host vào /dist (binary phải đến từ image, cùng lần build với CA).
#  - deploy/prod/.env.example: không còn SSHTRUST_NODE_DIST.
#  - configs/ca.prod.example.yaml: node_dist_dir: /opt/sshtrust/dist (không đặt lại thành /dist).
set -u
dir="$(cd "$(dirname "$0")" && pwd)" || exit 1
root="$(cd "$dir/.." && pwd)" || exit 1
rc=0

need() { # need FILE PATTERN MÔ_TẢ
  grep -F -q -- "$2" "$1" || { echo "image_dist_test: thiếu $3 ($1)" >&2; rc=1; }
}
forbid() { # forbid FILE REGEX MÔ_TẢ
  if grep -E -q -- "$2" "$1"; then echo "image_dist_test: còn $3 ($1)" >&2; rc=1; fi
}

df="$root/Dockerfile"
need "$df" "AS node-dist" "stage node-dist"
need "$df" "--platform=\$BUILDPLATFORM" "stage node-dist chạy trên PLATFORM của builder"
need "$df" "for arch in amd64 arm64" "build đủ amd64 và arm64"
need "$df" "CGO_ENABLED=0 GOOS=linux GOARCH=" "build tĩnh, GOOS/GOARCH tường minh"
need "$df" "-trimpath" "-trimpath cho node"
need "$df" "-X main.version=" "version nhúng vào node"
need "$df" "sha256sum sshtrust-node-linux-amd64 sshtrust-node-linux-arm64 > SHA256SUMS" "SHA256SUMS không đường dẫn (định dạng install-node.sh đọc)"
need "$df" "COPY --from=node-dist --chmod=0555 /out/ /opt/sshtrust/dist/" "COPY node dist vào image (chỉ đọc)"
# Nguồn của COPY (không phải --from=stage): không được là bin/ hoặc .env*.
forbid "$df" '^(COPY|ADD) +[^ -]*(bin/|\.env)'"COPY/ADD nguồn bin/ hoặc .env (không đưa thư mục build/secret vào image)"

prod="$root/deploy/docker-compose.prod.yml"
forbid "$prod" ':/dist' "mount /dist từ host trong compose prod"
forbid "$prod" 'NODE_DIST' "biến SSHTRUST_NODE_DIST trong compose prod"

forbid "$root/deploy/prod/.env.example" '^SSHTRUST_NODE_DIST=' "SSHTRUST_NODE_DIST trong .env.example"

cfg="$root/configs/ca.prod.example.yaml"
grep -E -q '^node_dist_dir: /opt/sshtrust/dist$' "$cfg" || { echo "image_dist_test: $cfg thiếu 'node_dist_dir: /opt/sshtrust/dist'" >&2; rc=1; }

[ "$rc" = 0 ] && echo "image_dist_test: OK"
exit "$rc"
