# Client configuration fetched from the CA (`/v1/client-config`)

Language: [Tiếng Việt](../../vi/dev/client-config.md) · English

The client has ONLY one thing to enter: `ca_url` (`sshtrust ca add <ca_url>`, or set `SSHTRUST_CA_URL`; each CA is a profile, see [multiple CAs](../user/multi-ca.md)). `issuer`, `client_id` and `host_pattern` can no longer be configured on the client: the client calls `GET <ca_url>/v1/client-config` (public; the CLI and the macOS app use `platform=desktop`, the iOS app uses `platform=ios`) and gets them from the CA.

## Fields

- `client_id`: the `keycloak.client_id` key of the CA (default `sshtrust-client`). The iOS app uses `keycloak.ios_client_id`; if empty it uses `keycloak.client_id`. Production should set a separate `keycloak.ios_client_id` (only the `sshtrust://callback` redirect, device grant disabled).
- `host_pattern`: the effective `host_allow` ∪ the hostnames of `policy.hosts`. The public endpoint should expose the exact names/IPs of those machines; set `expose_host_pattern: false` in ca.yaml to turn this off. In that case the client does not write `@cert-authority` and does not enforce host certs (hosts without a cert still use TOFU), and the iOS app cannot verify the host key. The client never uses `*` as a default.
- `required_acr` (API 0.15.0): the value of `policy.required_acr`, absent when it is `none`. The client sends it as `acr_values` at sign-in so that Keycloak performs step-up MFA; otherwise the token does not meet the acr and sensitive principals are denied.

## Cache and selection

- 12-hour cache at `~/.sshtrust/profiles/<name>/discovery.json`; `sshtrust login` always fetches fresh data; a stale cache is used only when the CA has a network error/5xx and for at most 7 days.
- Only `https` is used (`http` only for localhost).
- The sign-in token is bound to `issuer` + `client_id`: if the CA changes the issuer, the client deletes the local token and requires `sshtrust login` again, and does not send refresh/revoke to the new issuer.

## Trust model

Trusting the issuer now means trusting the TLS channel to the CA (no more client-side pinning; this is deliberate and was weighed carefully). Whoever controls the `/v1/client-config` response (the proxy/tunnel in front of the CA, the TLS certificate of the CA host) can choose the sign-in page for every client, so the layer in front of the CA must be protected carefully.

## Breaking changes from the previous version

- The `issuer`/`client_id`/`host_pattern` keys in `config.json` are ignored and disappear on the next write.
- `SSHTRUST_ISSUER`/`SSHTRUST_CLIENT_ID`/`SSHTRUST_HOST_PATTERN` are ignored (with a warning).
- Older CAs without `/v1/client-config` (API < 0.11.0; iOS needs ≥ 0.12.0) cannot be used: upgrade the CA first.
- Old tokens not yet bound to an issuer are deleted (sign in again once) unless a matching discovery cache already exists.
