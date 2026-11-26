#!/bin/sh
set -e
until sshtrust-node -ca "$SSHTRUST_CA_URL" -once; do sleep 2; done
sshtrust-node -ca "$SSHTRUST_CA_URL" &
exec /usr/sbin/sshd -D -e
