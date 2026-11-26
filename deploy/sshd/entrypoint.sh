#!/bin/sh
set -e
# DEV ONLY. Cấu hình node đến từ biến môi trường trong deploy/docker-compose.yml
# (SSHTRUST_CA_URL, SSHTRUST_TOKEN_URL, SSHTRUST_CLIENT_ID, SSHTRUST_CLIENT_SECRET,
# SSHTRUST_SERVER, SSHTRUST_AUTH_LOG, SSHTRUST_INSECURE_DEV). Secret trên là secret dev của
# realm; prod dùng -client-secret-file (xem deploy/README-node.md).

# Log xác thực: sshd -> /dev/log -> rsyslog -> /var/log/auth.log (cho -ship-logins).
touch /var/log/auth.log
rsyslogd -n &
tail -n 0 -F /var/log/auth.log &   # để `docker logs` vẫn thấy log sshd

# Đồng bộ một lần trước khi sshd chạy: User CA, KRL và principals (ubuntu-dev) phải có sẵn.
# Lặp tới khi CA và Keycloak sẵn sàng.
until SSHTRUST_SHIP_LOGINS=0 sshtrust-node -once; do sleep 2; done

# Nền: đồng bộ định kỳ + gửi log đăng nhập (lỗi ở đây không ảnh hưởng sshd).
SSHTRUST_SHIP_LOGINS=1 sshtrust-node &
exec /usr/sbin/sshd -D
