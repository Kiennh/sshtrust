# Container của e2e (deploy/workload/e2e.sh): OpenSSH thật, busybox syslogd (đóng vai journald: /dev/log),
# sudo (visudo), shadow (useradd, như setup-accounts.sh cần) và sshtrust-node tĩnh. Chỉ dùng để thử, không phải image triển khai.
FROM alpine:3.20
RUN apk add --no-cache openssh-server openssh-client sudo shadow
COPY sshtrust-node /usr/local/bin/sshtrust-node
COPY setup-accounts.sh /opt/setup-accounts.sh
COPY user_ca.pub /opt/user_ca.pub
COPY entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
