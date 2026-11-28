FROM golang:1.26-alpine AS build
WORKDIR /src
# Không COPY . . : chỉ các đường dẫn Go cần để build ./cmd/sshtrust-ca (đã kiểm bằng go list -deps: cmd/sshtrust-ca,
# internal/*, và package deploy ở deploy/embed.go, nhúng deploy/install-node.sh). api/, migrations/, web/, bin/, .env*,
# deploy/prod, deploy/dev-secrets không vào context: secret không nằm trong layer nào của builder.
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/sshtrust-ca ./cmd/sshtrust-ca
COPY internal ./internal
COPY deploy/embed.go ./deploy/embed.go
COPY deploy/install-node.sh ./deploy/install-node.sh
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/sshtrust-ca ./cmd/sshtrust-ca

FROM alpine:3.21
# openssh-keygen is required to build KRLs
RUN apk add --no-cache openssh-keygen ca-certificates && adduser -D -u 10001 sshtrust
COPY --from=build /out/sshtrust-ca /usr/local/bin/sshtrust-ca
USER sshtrust
EXPOSE 8443
ENTRYPOINT ["sshtrust-ca"]
CMD ["-config", "/etc/sshtrust/ca.yaml"]
