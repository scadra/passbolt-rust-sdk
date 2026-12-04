---
title: Post-quantum cryptography
sidebar_position: 6
---

# Post-quantum cryptography

See where post-quantum OpenPGP stands, what each engine of the SDK and the Passbolt server
support, and what the client would need to read and write post-quantum keys.

:::note
State as of 2026-12-04. No engine of the SDK reads or writes post-quantum keys yet: none is built
with its post-quantum support.
:::

## Why it matters

A quantum computer able to run Shor's algorithm would break RSA and elliptic curves, the keys
Passbolt encrypts every secret with. Ciphertext stored today can be recorded now and decrypted
later ("harvest now, decrypt later"), so encryption has to move before signatures.

| Agency | What it asks | When |
|---|---|---|
| NSA (CNSA 2.0) | New national security systems quantum-resistant by default; an advisory of December 2026 asks to start the migration now | 2027-01-01 |
| US federal (EO 14412, OMB M-26-15) | Post-quantum key establishment, then signatures, for high-value systems | 2030-12-31, 2031-12-31 |
| ANSSI (France) | Post-quantum required for some products entering qualification; hybrid (classical + post-quantum) mandatory in the regulated scope | From 2027 |
| BSI (Germany) | Hybrid ML-KEM recommended (TR-02102-1) | Classical-only key agreement phased out around 2031 |

Current cryptography is not broken: these dates are for migrations measured in years.

## The OpenPGP standard: RFC 9980

[RFC 9980](https://datatracker.ietf.org/doc/draft-ietf-openpgp-pqc/) (June 2026) adds
post-quantum algorithms to OpenPGP, each combined with a classical one, so a message stays safe
as long as either holds.

| Id | Algorithm | Use | Requirement | Key version |
|---|---|---|---|---|
| 35 | ML-KEM-768 + X25519 | Encryption | MUST | v6, or a v4 encryption subkey |
| 36 | ML-KEM-1024 + X448 | Encryption | SHOULD | v6 |
| 30 | ML-DSA-65 + Ed25519 | Signature | MUST | v6 |
| 31 | ML-DSA-87 + Ed448 | Signature | SHOULD | v6 |
| 32, 33, 34 | SLH-DSA-SHAKE-128s, -128f, -256s | Signature | MAY | v6 |

What it means for Passbolt keys:

- **Encryption first**: an existing v4 key can gain an ML-KEM-768 + X25519 subkey, and keep its
  fingerprint.
- **Signatures need a new key**: ML-DSA works in v6 keys and v6 signatures only. A user moving to
  post-quantum signatures gets a new v6 key and fingerprint.
- **Bigger keys and messages**: an ML-KEM-768 public key is 1,184 bytes, an ML-DSA-65 signature
  3,309 bytes, against 32 and 64 bytes for X25519 and Ed25519.

## Engines

| Engine | Version in the SDK | Post-quantum support | What enabling it takes |
|---|---|---|---|
| rPGP | 0.21.0 | All of RFC 9980 (ids 30 to 36), since 0.21.0, on RustCrypto's `ml-kem`, `ml-dsa`, `slh-dsa` | The `pqc` feature of `pgp`. Pure Rust: builds on every target, WebAssembly included |
| GopenPGP | 3.5.2 (go-crypto 1.5.2) | ML-KEM, ML-DSA, SLH-DSA since go-crypto 1.5.0; `profile.PQC()` since GopenPGP 3.5.1, on Cloudflare CIRCL | Nothing to build: the profile for keys it generates; reading and encrypting work already |
| Sequoia | 2.4.2 on Nettle | All of RFC 9980 since 2.4.0, **but not on Nettle**: only on OpenSSL ≥ 3.5 or the RustCrypto backend | Another backend: OpenSSL (a C dependency the project avoids), or RustCrypto, marked experimental and not constant time |
| OpenPGP.js | 6.1.1 | **None in 6.x** (6.3.3 is the latest). The unreleased v7 has ML-KEM-768 + X25519 and ML-DSA-65 + Ed25519 | A v7 release, then an update of the browser extension and of the SDK |

The constraint is OpenPGP.js: the browser extension, the JavaScript package and Android run on
it, and every engine is checked against what it writes.

### GnuPG and the Passbolt server

The server runs OpenPGP through `php-gnupg`, a binding of GnuPG.

- **GnuPG's own post-quantum format is not RFC 9980.** GnuPG 2.5 encrypts with "Kyber" (id 8,
  v5 keys, LibrePGP): no other engine reads it.
- **RFC 9980 encryption is opt-in**: GnuPG 2.5.23 and later read and write ML-KEM (ids 35, 36)
  with `allow-9980` in `gpg.conf`. Its maintainers discourage it.
- **No ML-DSA**: GnuPG signs and checks no RFC 9980 signature. The server could neither sign nor
  verify with a post-quantum key, GPGAuth included.

The server's OpenPGP goes through one interface with one backend (`OpenPGPBackendInterface`,
backend `Gnupg`). A backend on an engine with RFC 9980 support, such as rPGP or Sequoia through a
PHP extension written in Rust, would fit behind it. No such extension exists yet.

### Authentication beyond OpenPGP

- **Passkeys**: [RFC 9964](https://datatracker.ietf.org/doc/rfc9964/) (May 2026) defines ML-DSA
  for COSE (algorithms -48, -49, -50). No authenticator or browser ships it for WebAuthn yet.
- **SSO**: no identity provider Passbolt integrates with (Microsoft Entra ID included) signs its
  tokens with ML-DSA yet. Their timelines are theirs.

## What the client needs

The SDK generates no key: it reads keys, encrypts, decrypts and signs. To work with post-quantum
keys:

1. Read v6 keys with ML-KEM and ML-DSA: the `pqc` feature of rPGP, GopenPGP as it is, a backend
   with post-quantum support for Sequoia, OpenPGP.js v7.
2. Encrypt for ML-KEM recipients, as SEIPD v2 (v6 keys ask for it). The SDK already writes and
   reads SEIPD v2 and v6 session keys on every engine.
3. Sign with ML-DSA keys, and check signatures (the SDK checks none yet: see
   [Known limits](README.md#known-limits)).
4. Add post-quantum test keys to `tests/fixtures/keys`, made by OpenPGP.js v7, and run them on
   every engine.
5. Check the [benchmark](benchmark.md) again: ML-KEM and ML-DSA are fast, but the keys and
   signatures are 35 to 50 times larger than X25519 and Ed25519 ones.

## Sources

- RFC 9980 drafts and status: [draft-ietf-openpgp-pqc](https://datatracker.ietf.org/doc/draft-ietf-openpgp-pqc/)
- rPGP: [CHANGELOG](https://github.com/rpgp/rpgp/blob/main/CHANGELOG.md), `pqc` feature of `pgp` 0.21
- Sequoia: [post-quantum cryptography](https://sequoia-pgp.org/blog/2025/11/15/202511-post-quantum-cryptography/)
- GopenPGP: [releases](https://github.com/ProtonMail/gopenpgp/releases), go-crypto [releases](https://github.com/ProtonMail/go-crypto/releases)
- OpenPGP.js: [releases](https://github.com/openpgpjs/openpgpjs/releases)
- GnuPG: [NEWS](https://github.com/gpg/gnupg/blob/master/NEWS)
- NSA: [press release, December 2026](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
- ANSSI: [FAQ PQC](https://cyber.gouv.fr/enjeux-technologiques/cryptographie-post-quantique/faq-pqc/)
- OMB: [M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf)

## Related

- [OpenPGP engines](openpgp-engines.md): what each engine builds on and guarantees.
- [Benchmark](benchmark.md): the speed of each engine today.
