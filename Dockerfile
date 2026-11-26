FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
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
