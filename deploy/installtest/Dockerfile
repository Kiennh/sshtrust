# Test image for deploy/install-node.sh (see run.sh). Debian 12 + real OpenSSH; systemd is faked.
FROM debian:12
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server curl python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/* && ssh-keygen -A && mkdir -p /run/sshd /run/systemd/system
COPY fake_ca.py /opt/fake_ca.py
COPY stubs/ /opt/stubs/
RUN chmod +x /opt/stubs/*
