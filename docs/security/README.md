---
title: Security
sidebar_position: 1
---

# Security

Learn how the CLI and the SDK keep your secrets, what they trust, and where their protection
stops.

The words used here (metadata key, session key, pinning…) are explained in
[Concepts](../concepts.md).

## Sections

| Section | What it covers |
|---|---|
| [Secrets on disk and in memory](secrets.md) | The config file, exports, zeroized memory, the terminal UI |
| [Network and server trust](server-trust.md) | TLS, pinning the server's keys, login checks, MFA |
| [OpenPGP engines](openpgp-engines.md) | The engines the SDK runs on, and the engine of each package |

## Threat model

Secrets and v5 metadata are encrypted and decrypted on the client. The server stores and serves
ciphertext.

The client protects you against:

- **A passive observer of the network**: everything goes over TLS, HTTPS is required.
- **Another server answering at the server's address** (DNS, proxy, TLS interception), once the
  server key is pinned: it cannot prove it holds the server's private key. Pinning does not stop
  an attacker who breaks TLS and relays the traffic to the real server.
- **A shared metadata key swapped on the server**, once the metadata key is pinned: new shared
  metadata is not encrypted for it.
- **Other local users**: the config file and the exports are readable by their owner only
  (Unix).

The client trusts:

- **The server, for availability and for the public keys it serves.** The keys of the users a
  secret is shared with come from the server. A compromised server can serve wrong data or
  refuse to answer.
- **The machine it runs on**: a user who can read the process memory or the config file can read
  the secrets.
- **The OpenPGP engine**: GopenPGP in the released binaries and native packages, OpenPGP.js in
  JavaScript (see [OpenPGP engines](openpgp-engines.md)). What every engine writes is checked
  against OpenPGP.js, the library of the browser extension.

## Tests and CI

- **Interop with OpenPGP.js** (`tests/interop`, `openpgp` 6.1.1 from npm): what the SDK writes is
  decrypted by OpenPGP.js and its signatures checked, and what OpenPGP.js writes is read by the
  SDK. CI runs it on every push and pull request, and the WebAssembly tests import the same
  OpenPGP.js:

  ```bash
  cargo test -p passbolt-sdk --features interop --test it interop
  ```

- **Engine tests**: the same cases (expired and revoked keys, SEIPD v2, session keys…) run on
  every engine built in.
- **Secret scan**: [gitleaks](https://github.com/gitleaks/gitleaks) scans the whole Git history in
  CI, with `.gitleaks.toml` and `.gitleaksignore`.

## Known limits

- Signatures are written, not checked: a decrypted secret or metadata is not verified against its
  signer's key.
- The Sequoia engine does not read the GnuPG AEAD (OCB) container, which the server writes for
  keys that ask for it: Sequoia reads SEIPD v1 and v2 only.
- The public keys of the users a secret is shared with are taken from the server, not pinned.
- The server key proof is not bound to the TLS connection: an attacker who breaks TLS can relay
  it.
- Pinning trusts the keys seen at the first `verify`.
- Decrypted secrets pass through ordinary strings; memory can also be swapped to disk.
- The config file is restricted to its owner on Unix only, and holds a saved passphrase in clear.
- CSV exports are in clear.
- In clear on the server: v4 metadata, folder names, tags and comments.
- The shared metadata key is not pinned when `verify` runs with an account that needs MFA.

## Reporting a vulnerability

Do not open an issue: follow Passbolt's
[responsible disclosure process](https://www.passbolt.com/docs/contribute/security/vulnerability/).

## Related

- [Concepts](../concepts.md): keys, metadata keys, session keys and pinning.
- [Authentication and MFA](../cli/authentication.md): the login and `passbolt verify`.
- [TLS and proxies](../cli/tls.md): certificates, mTLS and proxies.
- [Configuration](../cli/configuration.md): every setting and where it is saved.
