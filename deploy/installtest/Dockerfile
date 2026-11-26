# Test image for deploy/install-node.sh (see run.sh), Debian/Ubuntu family: real OpenSSH, faked
# systemd. BASE selects the distribution (debian:12, ubuntu:22.04, ...).
ARG BASE=debian:12
FROM ${BASE}
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server openssh-client curl python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/* && ssh-keygen -A && mkdir -p /run/sshd /run/systemd/system
COPY fake_ca.py /opt/fake_ca.py
COPY stubs/ /opt/stubs/
RUN chmod +x /opt/stubs/*
