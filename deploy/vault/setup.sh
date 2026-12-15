#!/usr/bin/env bash
# Cấu hình Vault SSH secrets engine cho SSHTrust (chạy bởi admin Vault; chạy lại an toàn).
# Khóa CA được Vault sinh và giữ — không bao giờ ra khỏi Vault.
#
# Idempotent (security review M3): mount đã có thì bỏ qua; config/ca CHỈ được ghi khi CA chưa có khóa, vì
# generate_signing_key=true trên Vault đang dùng sẽ THAY khóa CA. Role và policy được ghi lại mỗi lần chạy.
#
# Role được thu hẹp theo đúng những gì CA gửi (internal/ca/ca.go, vault.go; internal/server/server.go):
#   - user: extensions CA có thể gửi = DefaultUserExtensions (permit-pty, permit-agent-forwarding,
#     permit-port-forwarding). KHÔNG có X11 forwarding; CA không bao giờ gửi X11.
#   - user: CA đặt key_id = "<preferred_username>@<device-id>" nên allow_user_key_ids phải true; Vault không
#     giới hạn được key id theo mẫu (phần biến đổi là tên người dùng và device id), nên không ràng buộc ở đây.
#   - user: allowed_users "*" vẫn cần: principal gồm cả tên nhóm trần (vd "prod-admin" từ /ssh/prod-admin)
#     lẫn "<server>:<account>", nên không liệt kê được bằng mẫu đơn giản. Kiểm soát principal nằm ở CA (policy).
#   - user: allowed_critical_options = "source-address,force-command": chứng chỉ workload (plan agent-clients mục 3)
#     mang source-address và force-command (profil lệnh của sshtrust-node exec). KHÔNG xóa dòng này: theo tài liệu
#     Vault, giá trị rỗng nghĩa là cho phép MỌI critical option (cần kiểm trên phiên bản Vault đang dùng).
#   - user: default_extensions RỖNG (L8 của rà soát): Vault không tự thêm extension. Nếu có mặc định (vd permit-pty),
#     chứng chỉ ký ra sẽ khác tập extension CA đã yêu cầu và CA từ chối nó (internal/ca/vault.go so khớp extensions).
#   - user: max_ttl = 8h = policy.default_ttl của configs/ca.prod.example.yaml (TTL tối đa CA có thể xin).
#     Nâng policy.default_ttl thì phải nâng max_ttl cùng lúc: Vault giới hạn TTL yêu cầu theo max_ttl.
#   - host: max_ttl = 720h = policy.DefaultHostTTL. Nâng policy.host_ttl trên 720h thì nâng max_ttl cùng lúc.
#     allowed_domains/allow_subdomains là giới hạn tối thiểu cho miền nội bộ; thu hẹp tiếp bằng cách liệt
#     kê FQDN đúng và allow_subdomains=false (xem deploy/vault/README.md).
set -euo pipefail

if ! vault secrets list | awk '{print $1}' | grep -qx 'ssh-user/'; then
  vault secrets enable -path=ssh-user ssh
fi
if ! vault read -field=public_key ssh-user/config/ca >/dev/null 2>&1; then
  vault write ssh-user/config/ca generate_signing_key=true key_type=ec key_bits=256
fi
vault write ssh-user/roles/sshtrust-user - <<JSON
{
  "key_type": "ca",
  "allow_user_certificates": true,
  "allowed_users": "*",
  "allow_user_key_ids": true,
  "allowed_extensions": "permit-pty,permit-agent-forwarding,permit-port-forwarding",
  "allowed_critical_options": "source-address,force-command",
  "default_extensions": {},
  "ttl": "8h",
  "max_ttl": "8h",
  "algorithm_signer": "default"
}
JSON

if ! vault secrets list | awk '{print $1}' | grep -qx 'ssh-host/'; then
  vault secrets enable -path=ssh-host ssh
fi
if ! vault read -field=public_key ssh-host/config/ca >/dev/null 2>&1; then
  vault write ssh-host/config/ca generate_signing_key=true key_type=ec key_bits=256
fi
vault write ssh-host/roles/sshtrust-host \
  key_type=ca allow_host_certificates=true allowed_domains="evg.internal,evgcorp.net" \
  allow_subdomains=true ttl=720h max_ttl=720h

# Policy cho sshtrust-ca: chỉ được ký, không đọc/ghi khóa
vault policy write sshtrust-ca - <<HCL
path "ssh-user/sign/sshtrust-user" { capabilities = ["update"] }
path "ssh-host/sign/sshtrust-host" { capabilities = ["update"] }
path "ssh-user/public_key"         { capabilities = ["read"] }
path "ssh-host/public_key"         { capabilities = ["read"] }
HCL

echo "User CA: $(vault read -field=public_key ssh-user/config/ca)"
echo "Host CA: $(vault read -field=public_key ssh-host/config/ca)"
