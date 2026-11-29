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

# ca.yaml (R3-05): fixture trong thư mục tạm, xóa khi thoát.
tmp="$(mktemp -d)" || exit 1
trap 'rm -rf "$tmp"' EXIT
printf 'http:\n  trusted_proxies: ["198.18.250.2/32"]\n' >"$tmp/tp_ok.yaml"
printf 'http:\n  trusted_proxies: []\n' >"$tmp/tp_empty.yaml"
printf 'http:\n  trusted_proxies: [] # "198.18.250.2/32"\n' >"$tmp/tp_comment.yaml"
printf 'http:\n  trusted_proxies: ["10.0.0.1/32"]\n' >"$tmp/tp_other.yaml"
printf '# trusted_proxies: ["198.18.250.2/32"]\nhttp: {}\n' >"$tmp/tp_commented_line.yaml"
printf 'http:\n  rate_limits: {}\n' >"$tmp/tp_missing.yaml"
expect 0 ca_trusted_proxy_ok "$tmp/tp_ok.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_empty.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_comment.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_other.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_commented_line.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_missing.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_ok.yaml" ''
expect 1 ca_trusted_proxy_ok "$tmp/tp_ok.yaml" '198.18.250.2;x'

# R4-02: khối http: theo dõi đúng cấp (top-level), dạng flow một dòng, dạng block nhiều dòng, comment, sai tên khối.
printf 'http: { trusted_proxies: ["198.18.250.2/32"] }\n' >"$tmp/tp_flow_inline.yaml"
printf 'http:\n  trusted_proxies: ["10.0.0.1/32", "198.18.250.2/32"]\n' >"$tmp/tp_flow_multi_item.yaml"
printf 'http:\n  trusted_proxies:\n    - "198.18.250.2/32"\n' >"$tmp/tp_block.yaml"
printf 'http:\n  trusted_proxies:\n    - "10.0.0.1/32"\n    - "10.0.0.2/32"\n' >"$tmp/tp_block_other.yaml"
printf 'http:\n  trusted_proxies:\n    - "10.0.0.1/32"\n  rate_limits: {}\n    - "198.18.250.2/32"\n' >"$tmp/tp_block_ended.yaml"
printf 'http:\n  trusted_proxies:\n    # - "198.18.250.2/32"\n    - "10.0.0.1/32"\n' >"$tmp/tp_block_commented_item.yaml"
printf 'http: {}\ntrusted_proxies: ["198.18.250.2/32"]\n' >"$tmp/tp_outside_http.yaml"
printf 'http:\n  rate_limits: {}\ntrusted_proxies: ["198.18.250.2/32"]\n' >"$tmp/tp_col0_after_http.yaml"
printf 'htpp:\n  trusted_proxies: ["198.18.250.2/32"]\n' >"$tmp/tp_typo_block.yaml"
printf 'htpp: { trusted_proxies: ["198.18.250.2/32"] }\n' >"$tmp/tp_typo_flow.yaml"
printf '# http: { trusted_proxies: ["198.18.250.2/32"] }\nhttp: {}\n' >"$tmp/tp_comment_flow.yaml"
printf 'http:\n  # trusted_proxies: ["198.18.250.2/32"]\n  rate_limits: {}\n' >"$tmp/tp_comment_indented.yaml"
printf 'http:\n  trusted_proxies: ["198.18.250.2/320"]\n' >"$tmp/tp_suffix.yaml"
printf 'http:\n  trusted_proxies: [\n    "198.18.250.2/32"\n  ]\n' >"$tmp/tp_flow_multiline.yaml"
printf 'http:\n  trusted_proxies: [198.18.250.2/32]\n' >"$tmp/tp_unquoted.yaml"
printf 'http:\n  trusted_proxies:\n  - "198.18.250.2/32"\n' >"$tmp/tp_block_flush.yaml"
expect 0 ca_trusted_proxy_ok "$tmp/tp_flow_inline.yaml" 198.18.250.2
expect 0 ca_trusted_proxy_ok "$tmp/tp_flow_multi_item.yaml" 198.18.250.2
expect 0 ca_trusted_proxy_ok "$tmp/tp_block.yaml" 198.18.250.2
expect 0 ca_trusted_proxy_ok "$tmp/tp_unquoted.yaml" 198.18.250.2
expect 0 ca_trusted_proxy_ok "$tmp/tp_block_flush.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_block_other.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_block_ended.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_block_commented_item.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_outside_http.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_col0_after_http.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_typo_block.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_typo_flow.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_comment_flow.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_comment_indented.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_suffix.yaml" 198.18.250.2
# Giới hạn đã ghi trong envcheck.sh: flow nhiều dòng không được hỗ trợ, từ chối (fail closed) thay vì đoán.
expect 1 ca_trusted_proxy_ok "$tmp/tp_flow_multiline.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_missing.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "/nonexistent/ca.yaml" 198.18.250.2 2>/dev/null

# R5-02: CA đọc đúng một document, khóa trusted_proxies phải là con trực tiếp của http (mức thụt lề đầu tiên),
# không nằm trong chuỗi, block scalar hay khóa lạ. Fixture dùng heredoc để giữ nguyên nháy.
cat >"$tmp/tp_deep_flow.yaml" <<'EOF'
http:
  forwarded:
    trusted_proxies: ["198.18.250.2/32"]
EOF
cat >"$tmp/tp_deep_block.yaml" <<'EOF'
http:
  forwarded:
    trusted_proxies:
      - "198.18.250.2/32"
EOF
cat >"$tmp/tp_deep_inline_flow.yaml" <<'EOF'
http: { forwarded: { trusted_proxies: ["198.18.250.2/32"] } }
EOF
cat >"$tmp/tp_string_block.yaml" <<'EOF'
http:
  note: "x trusted_proxies: [\"198.18.250.2/32\"]"
EOF
cat >"$tmp/tp_string_flow_http.yaml" <<'EOF'
http: { note: "trusted_proxies: [\"198.18.250.2/32\"]" }
EOF
cat >"$tmp/tp_scalar_content.yaml" <<'EOF'
http:
  note: |
    trusted_proxies: ["198.18.250.2/32"]
    - "198.18.250.2/32"
EOF
cat >"$tmp/tp_scalar_then_list_other.yaml" <<'EOF'
http:
  trusted_proxies:
    - "10.0.0.1/32"
  note: |
    - "198.18.250.2/32"
EOF
cat >"$tmp/tp_scalar_then_ok.yaml" <<'EOF'
http:
  note: |
    hello
  trusted_proxies: ["198.18.250.2/32"]
EOF
cat >"$tmp/tp_folded_then_block_ok.yaml" <<'EOF'
http:
  note: >-
    x
  trusted_proxies:
    - "198.18.250.2/32"
EOF
cat >"$tmp/tp_other_key_items.yaml" <<'EOF'
http:
  rate_limits:
    - "198.18.250.2/32"
EOF
cat >"$tmp/tp_doc2_ip.yaml" <<'EOF'
---
http: {}
---
http:
  trusted_proxies: ["198.18.250.2/32"]
EOF
cat >"$tmp/tp_doc1_empty_doc2_ip.yaml" <<'EOF'
---
---
http:
  trusted_proxies: ["198.18.250.2/32"]
EOF
cat >"$tmp/tp_doc_end_then_ip.yaml" <<'EOF'
http:
  trusted_proxies: ["10.0.0.1/32"]
...
---
http:
  trusted_proxies: ["198.18.250.2/32"]
EOF
cat >"$tmp/tp_leading_marker_ok.yaml" <<'EOF'
---
http:
  trusted_proxies: ["198.18.250.2/32"]
EOF
cat >"$tmp/tp_doc1_ok_doc2.yaml" <<'EOF'
http:
  trusted_proxies: ["198.18.250.2/32"]
---
http: {}
EOF
cat >"$tmp/tp_flow_two_lists.yaml" <<'EOF'
http: { trusted_proxies: ["10.0.0.1/32"], rate_limits: ["198.18.250.2/32"] }
EOF
expect 1 ca_trusted_proxy_ok "$tmp/tp_deep_flow.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_deep_block.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_deep_inline_flow.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_string_block.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_string_flow_http.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_scalar_content.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_scalar_then_list_other.yaml" 198.18.250.2
expect 0 ca_trusted_proxy_ok "$tmp/tp_scalar_then_ok.yaml" 198.18.250.2
expect 0 ca_trusted_proxy_ok "$tmp/tp_folded_then_block_ok.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_other_key_items.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_doc2_ip.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_doc1_empty_doc2_ip.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_doc_end_then_ip.yaml" 198.18.250.2
expect 0 ca_trusted_proxy_ok "$tmp/tp_leading_marker_ok.yaml" 198.18.250.2
expect 0 ca_trusted_proxy_ok "$tmp/tp_doc1_ok_doc2.yaml" 198.18.250.2
expect 1 ca_trusted_proxy_ok "$tmp/tp_flow_two_lists.yaml" 198.18.250.2
expect 0 ca_trusted_proxy_ok "$tmp/tp_flow_two_lists.yaml" 10.0.0.1

printf 'cors_origins: []\n' >"$tmp/cors_empty.yaml"
printf 'cors_origins:\n\naudit:\n  retention_days: 365\n' >"$tmp/cors_novalue.yaml"
printf 'cors_origins: ["https://admin.example.com"]\n' >"$tmp/cors_inline.yaml"
printf 'cors_origins:\n  - "https://admin.example.com"\n' >"$tmp/cors_list.yaml"
printf 'cors_origins: [] # "https://x"\n' >"$tmp/cors_comment.yaml"
expect 0 ca_cors_empty_ok "$tmp/cors_empty.yaml"
expect 0 ca_cors_empty_ok "$tmp/cors_novalue.yaml"
expect 1 ca_cors_empty_ok "$tmp/cors_inline.yaml"
expect 1 ca_cors_empty_ok "$tmp/cors_list.yaml"
expect 0 ca_cors_empty_ok "$tmp/cors_comment.yaml"

printf 'public_url: "https://trust.example.com"\n' >"$tmp/pu_ok.yaml"
printf 'public_url: "https://other.example.com"\n' >"$tmp/pu_other.yaml"
printf '# public_url: "https://trust.example.com"\n' >"$tmp/pu_commented.yaml"
expect 0 ca_public_url_ok "$tmp/pu_ok.yaml" https://trust.example.com
expect 1 ca_public_url_ok "$tmp/pu_other.yaml" https://trust.example.com
expect 1 ca_public_url_ok "$tmp/pu_commented.yaml" https://trust.example.com

# R5-03/R6-04: Keycloak dev. Mật khẩu admin phải đặt và khác admin trong MỌI trường hợp (kể cả localhost).
expect 1 kc_public_ok '' ''
expect 1 kc_public_ok '' admin
expect 1 kc_public_ok 'http://localhost:8180' ''
expect 1 kc_public_ok 'http://127.0.0.1:8180' admin
expect 1 kc_public_ok 'http://localhost' admin
expect 1 kc_public_ok 'https://localhost:8443' admin
expect 1 kc_public_ok 'https://sso.example.com' ''
expect 1 kc_public_ok 'https://sso.example.com' admin
expect 0 kc_public_ok 'https://sso.example.com' 'Tr0ub4dor-ext'
expect 0 kc_public_ok 'http://localhost:8180' 'Tr0ub4dor-ext'
expect 0 kc_public_ok '' 'Admin'
expect 1 kc_public_ok 'http://localhost.evil.example' ''
expect 1 kc_public_ok 'http://localhost:8180.evil.example' admin
expect 1 kc_public_ok 'http://localhost:8180/x' admin
expect 1 kc_public_ok 'http://localhost:evil' admin
expect 1 kc_public_ok 'https://127.0.0.1.nip.io' admin

# R6-04 (CA reviewer): POSTGRES_PASSWORD đi thẳng vào DSN: chỉ A-Za-z0-9, >= 16 ký tự.
expect 0 pg_password_ok 'abcdefghijklmnop'
expect 0 pg_password_ok 'Pw0123456789abcdef0123456789abcdef'
expect 1 pg_password_ok ''
expect 1 pg_password_ok 'abcdefghijklmno'
expect 1 pg_password_ok 'abc/defghijklmnopq'
expect 1 pg_password_ok 'abc?defghijklmnopq'
expect 1 pg_password_ok 'abc#defghijklmnopq'
expect 1 pg_password_ok 'abc%defghijklmnopq'
expect 1 pg_password_ok 'abc@defghijklmnopq'
expect 1 pg_password_ok 'abc:defghijklmnopq'
expect 1 pg_password_ok 'abc defghijklmnopq'
expect 1 pg_password_ok 'abc"defghijklmnopq'

exit $rc
