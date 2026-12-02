# Getting started: sign in, enroll a device, connect

Documentation for end users (desktop). Language: [Tiếng Việt](../../vi/user/getting-started.md) · English

SSHTrust issues you a **short-lived OpenSSH certificate** after you sign in with your company account (Keycloak) on a **device that an administrator has approved**. There is no need to copy a public key onto the server.

## 1. Preparation

You need:

- The company CA address (`ca_url`, for example `https://trust.example.com`), provided by your administrator.
- Your Keycloak account.
- The `sshtrust` binary for your operating system (Windows, macOS, Linux), provided by your administrator or the release page. To build it yourself: `go build -o bin/sshtrust ./cmd/sshtrust`.
- Access to the servers that your administrator has granted to you in the CA.

The client needs only **one** piece of information, `ca_url`; everything else (issuer, client_id, host pattern) is fetched from the CA automatically.

```bash
sshtrust ca add https://trust.example.com
# or temporarily: export SSHTRUST_CA_URL=https://trust.example.com
```

## 2. Sign in

```bash
sshtrust login            # opens the browser, sign in to Keycloak
sshtrust login --device   # machine without a browser: use a device code
```

## 3. Enroll the device

```bash
sshtrust enroll
sshtrust status           # check the device status
```

A new device is in the `pending` state and **cannot request certificates yet**. Ask an administrator to approve the device in the admin portal (Devices screen). Once `status` shows the device as `active`, you can use it.

On macOS, the first enroll uses the **Secure Enclave** if available; details in [macOS](macos.md#keys-and-secure-enclave).

## 4. Request a certificate and connect

```bash
sshtrust cert             # request a certificate and load it into ssh-agent
sshtrust ssh sshd-1       # request a certificate when needed, then run ssh
```

To see the certificate's expiry and principals: `ssh-keygen -L -f ~/.sshtrust/profiles/<tên>/id_ecdsa-cert.pub`. The `KeyID` has the form `<username>@<device-id>`. Software keys have a limited TTL (default 1 hour); request a new certificate when it expires. Everyday commands: [cli.md](cli.md).

## 5. Troubleshooting

| Symptom | Common cause |
| --- | --- |
| The browser cannot open the sign-in page | The CA's Keycloak address is wrong or the browser cannot resolve it; tell your administrator |
| The CA returns 401 | The account/token lacks permission on the CA (Keycloak configuration); tell your administrator |
| `cert` is denied and `status` is still `pending` | The administrator has not approved the device yet |
| `cert` is missing the server's principal | You have not been granted access to that server/account, or the `prod` server requires a hardware-backed key and MFA |
| You must sign in again after the CA changes its configuration | The client automatically deletes the old token when the CA changes issuer; run `sshtrust login` |
