# macOS and Apple clients

Language: [Tiếng Việt](../../vi/user/macos.md) · English

On macOS you can use the `sshtrust` CLI (see [getting-started.md](getting-started.md)) or the menu bar app. The iOS app shares `SSHTrustKit`. Instructions for building and running the Apple apps: [`apple/README.md`](../../../apple/README.md) (Vietnamese), [`apple/ios/README.md`](../../../apple/ios/README.md) (Vietnamese).

## Token storage

The Keycloak token is stored in the **login Keychain** (item `sshtrust`, via `/usr/bin/security`, no cgo or code signing needed). If the Keychain is unavailable (locked, SSH session, CI), it automatically falls back to `~/.sshtrust/profiles/<tên>/token.json` (0600). `sshtrust logout` deletes both and ends the SSO session; the macOS/iOS apps sign out in a similar way.

## Device information

`enroll` sends the macOS version (`sw_vers`) and the hardware serial number (`ioreg`) to the CA so that administrators can cross-check them when approving.

## ssh-agent

The certificate is loaded into launchd's `ssh-agent` (`SSH_AUTH_SOCK`) with a lifetime equal to the certificate's validity; it also writes `~/.sshtrust/profiles/<tên>/id_ecdsa-cert.pub` for `ssh -i`. To check:

```bash
ssh-keygen -L -f ~/.sshtrust/profiles/<tên>/id_ecdsa-cert.pub    # KeyID, principal, expiry
```

## Keys and Secure Enclave

- On the first enroll, the CLI uses the **Secure Enclave** (`key_protection: secure_enclave`) if it finds the helper binary `sshtrust-se` next to `sshtrust` (built with `apple/macos/build-helper.sh`, no Developer ID needed). If the binary is missing or the machine has no Secure Enclave, it falls back to a **software** key (`software`, TTL limited by `policy.software_key_*`) and prints a notice line. Set `SSHTRUST_KEY_PROTECTION=software` to turn this off.
- An enrolled device keeps its key type; to change it, run `sshtrust unenroll` (revokes the device at the CA and also deletes the key in the chip) and then enroll again (the new device needs administrator approval).
- A key in the chip cannot be exported: `sshtrust ssh` runs `ssh` as a child process with a temporary ssh-agent, and **each connection shows a Touch ID prompt**. `ssh -i` and `sshtrust sync-config` cannot be used with this key type.
- The CA does not yet have an attestation verifier, so every device is treated as having a software key (it cannot yet access `prod` servers unless an administrator confirms the hardware manually). Details: [keys.md](../dev/keys.md).
