# sshd thử nghiệm cho môi trường dev
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -o /out/sshtrust-node ./cmd/sshtrust-node

FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server ca-certificates \
 && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd /etc/ssh/sshtrust/principals \
 && useradd -m -s /bin/bash ubuntu-dev || true \
 && echo "dev-team" > /etc/ssh/sshtrust/principals/ubuntu-dev \
 && touch /etc/ssh/sshtrust/revoked.krl /etc/ssh/sshtrust/user_ca.pub
COPY deploy/sshd/sshtrust.conf /etc/ssh/sshd_config.d/sshtrust.conf
COPY --from=build /out/sshtrust-node /usr/local/bin/sshtrust-node
COPY deploy/sshd/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
