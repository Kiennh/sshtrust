#!/bin/sh
# Test các hàm kiểm trong deploy/envcheck.sh (POSIX sh). Chạy qua `make lint` (check-install); không cần Docker.
set -u
cd "$(dirname "$0")" || exit 1
. ./envcheck.sh

rc=0
# expect KỲ_VỌNG TÊN_HÀM THAM_SỐ...: KỲ_VỌNG 0 = phải hợp lệ, 1 = phải bị từ chối.
expect() {
  want="$1"
  name="$2"
  shift 2
  "$name" "$@"
  got=$?
  if [ "$got" != "$want" ]; then
    echo "envcheck_test: $name [$*] trả $got, cần $want" >&2
    rc=1
  fi
}

expect 0 site_ok ':80'
expect 1 site_ok ':8080'
expect 1 site_ok ':443'
expect 1 site_ok ''
expect 0 site_ok 'trust.example.com'
expect 1 site_ok 'trust.example.com:443'
expect 1 site_ok 'a b'
expect 1 site_ok 'x;y'

expect 0 http_bind_ok ':80' '127.0.0.1'
expect 0 http_bind_ok ':80' 'localhost'
expect 0 http_bind_ok ':80' ''
expect 1 http_bind_ok ':80' '0.0.0.0'
expect 1 http_bind_ok ':80' '10.0.0.5'
expect 0 http_bind_ok 'trust.example.com' '0.0.0.0'
expect 0 http_bind_ok 'trust.example.com' '127.0.0.1'
expect 1 http_bind_ok 'trust.example.com' 'x;y'
expect 1 http_bind_ok 'trust.example.com' '0.0.0.0:80'

expect 0 prod_issuer_ok 'https://sso.example.com/realms/evg'
expect 1 prod_issuer_ok 'https://sso.example.com/realms/evg/'
expect 1 prod_issuer_ok 'http://sso.example.com/realms/evg'
expect 1 prod_issuer_ok ''

exit $rc
