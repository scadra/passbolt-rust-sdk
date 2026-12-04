---
title: Network and server trust
sidebar_position: 3
---

# Network and server trust

See how the client reaches the server, how it proves the server is the one you pinned, and what
it checks at login.

## Network

- **TLS**: [rustls](https://github.com/rustls/rustls), no OpenSSL. Certificates are checked
  against the system's roots (also `SSL_CERT_FILE` / `SSL_CERT_DIR`) and Mozilla's.
- **HTTPS only**: the login refuses any other scheme, except `http` to `localhost` or a loopback
  address.
- **Redirects** are followed within the origin of the request only.
- **mTLS**: a client certificate and its key; one without the other is an error.
- **Proxy**: `--proxy` sends every request through an HTTP(S) proxy. TLS still runs end to end.
- **`--tls-skip-verify`** turns the certificate check off: for labs only. Pin the server key
  then.

See [TLS and proxies](../cli/tls.md).

## Pin the server's keys

`passbolt verify` (or `serverPublicKey` / `metadataKeyFingerprint` in the SDK) pins two keys:

- **The server key.** Its fingerprint is computed from the key, not taken from the server. At
  each login, before the user's key is used, a fresh token is encrypted for the pinned key and
  the server must send it back decrypted.
- **The active shared metadata key.** New shared metadata is only encrypted for it. It is pinned
  only when the account logs in without MFA.

A pinned key that changed is refused until `verify --force`.

:::caution
The first `verify` trusts the key the server serves then. Check its fingerprint with your
administrator (`--debug` prints it).
:::

What an attacker in the middle (a TLS certificate it controls, or `--tls-skip-verify`) can do:

| | Without pinning | With pinning |
|---|---|---|
| Answer the login in the server's place | Yes, with a token encrypted for the user's public key | No: it cannot decrypt the token encrypted for the pinned server key |
| Relay the login to the real server, then change its answers | Yes | Yes: the proof is not bound to the TLS connection |
| Use the user's key to decrypt its own messages | No: the client only sends back a GPGAuth token | No |
| Serve its own metadata key, and read new shared metadata | Yes | No: only the pinned key is used |
| Serve wrong public keys for the users a secret is shared with, and read what is shared | Yes | Yes, when it relays the real server |
| Read secrets already stored | No: they are encrypted for the users' keys | No |

A config file holding only `server_verify_token` and `server_verify_enc_token`, without
`server_public_key`, has the same encrypted token sent again at each login. Run `passbolt verify`
again to pin the key itself.

## Login checks

- Each GPGAuth answer must carry the `X-GPGAuth-*` headers of its step (version `1.3.0`,
  progress, authenticated flag), as the browser extension checks them.
- The challenge decrypted with the user's key is sent back only if it has the format of a
  GPGAuth token: the key does not decrypt arbitrary messages for the server.
- The server must set a CSRF token.
- After login, the server's copy of the user's public key must match the private key: a probe
  encrypted for the copy must decrypt with the private key.

## MFA

The server disables an account once its failed TOTP verifications since the last login exceed
`passbolt.security.mfa.maxAttempts` (4 by default), and logs it out. To stay below that limit:

- The client sends at most 3 codes per session, whatever `--mfa-retrys` says, and stops as soon
  as the server ends the session.
- A code computed from the TOTP secret is never sent twice.

Only TOTP is answered.

## Related

- [Authentication and MFA](../cli/authentication.md): the login and `passbolt verify`.
- [TLS and proxies](../cli/tls.md): certificates, mTLS and proxies.
- [Security](README.md): the threat model and the known limits.
