#!/bin/sh
# Thiết lập máy "server" cho e2e: tài khoản deploy/ops qua setup-accounts.sh, principals, profil lệnh (exec.d,
# ghi tay theo đúng định dạng node đồng bộ từ CA), sshd cấu hình như deploy/sshd/sshtrust.conf, syslog.
set -eu

sh /opt/setup-accounts.sh deploy ops

mkdir -p /run/sshd /etc/ssh/sshtrust/principals /etc/sshtrust/exec.d
cp /opt/user_ca.pub /etc/ssh/sshtrust/user_ca.pub
chmod 0644 /etc/ssh/sshtrust/user_ca.pub
# Principal của cert: <server>:<account>, server sshd-1 (xem internal/node/principals.go).
printf 'sshd-1:deploy\n' > /etc/ssh/sshtrust/principals/deploy
printf 'sshd-1:ops\n' > /etc/ssh/sshtrust/principals/ops
ssh-keygen -A >/dev/null

# Profil lệnh. Root sở hữu, không ghi cho người khác (node từ chối nếu không).
cat > /etc/sshtrust/exec.d/deploy-web@1.json <<'JSON'
{"name":"deploy-web","version":1,"argv":["/bin/echo","{service}","{version}"],"params":{"service":{"enum":["web","api"]},"version":{"regex":"^v[0-9.]+$"}},"pty":false,"max_runtime_seconds":10}
JSON
cat > /etc/sshtrust/exec.d/sleeper@1.json <<'JSON'
{"name":"sleeper","version":1,"argv":["/bin/sleep","{secs}"],"params":{"secs":{"regex":"^[0-9]+$"}},"pty":false,"max_runtime_seconds":2}
JSON
cat > /etc/sshtrust/exec.d/ttysleep@1.json <<'JSON'
{"name":"ttysleep","version":1,"argv":["/bin/sleep","{secs}"],"params":{"secs":{"regex":"^[0-9]+$"}},"pty":true,"max_runtime_seconds":30}
JSON
cat > /etc/sshtrust/exec.d/ttyhead@1.json <<'JSON'
{"name":"ttyhead","version":1,"argv":["/usr/bin/head","-n","1"],"params":{},"pty":true,"max_runtime_seconds":20}
JSON
chmod 0644 /etc/sshtrust/exec.d/*.json

cat > /etc/ssh/sshd_config <<'CONF'
Port 22
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_ecdsa_key
TrustedUserCAKeys /etc/ssh/sshtrust/user_ca.pub
AuthorizedPrincipalsFile /etc/ssh/sshtrust/principals/%u
AuthorizedKeysFile none
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitUserRC no
LogLevel VERBOSE
Subsystem sftp internal-sftp
CONF

# Log như trên journald: sshd và sshtrust-node cùng ghi qua /dev/log (busybox syslogd, mọi facility vào một file).
# Không dùng sshd -e: khi đó log sshd không vào cùng kênh với dòng audit của exec.
touch /var/log/messages
syslogd -n -O /var/log/messages &
sleep 1
exec /usr/sbin/sshd -D
