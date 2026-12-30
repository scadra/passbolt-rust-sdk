---
title: Post-quantum cryptography
sidebar_position: 6
---

# Post-quantum cryptography

See where post-quantum OpenPGP stands, what each engine of the SDK and the Passbolt server
support, and how to turn it on in the client.

:::note
State as of 2026-12-30. With the `pqc` feature, rPGP reads and writes post-quantum keys, and
`--pqc` (`OpenPgp::rpgp_post_quantum()`) writes messages for their ML-KEM subkeys. Without
it, messages are written as Passbolt writes them today, readable by the browser extension.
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

| Engine | Version in the SDK | Post-quantum support | In the SDK, with the test keys |
|---|---|---|---|
| rPGP | 0.21.0 | All of RFC 9980 (ids 30 to 36), since 0.21.0, on RustCrypto's `ml-kem`, `ml-dsa`, `slh-dsa` | **On, with the `pqc` feature**: reads, writes, signs and checks both test keys; the post-quantum mode (`--pqc`). Pure Rust: builds on every target, WebAssembly included |
| GopenPGP | 3.5.2 (go-crypto 1.5.2) | ML-KEM, ML-DSA, SLH-DSA since go-crypto 1.5.0; `profile.PQC()` since GopenPGP 3.5.1, on Cloudflare CIRCL | Reads, writes, signs and checks both test keys, without a flag. Writes for the classical subkey of a key with both, as the other engines |
| Sequoia | 2.4.2 on Nettle | All of RFC 9980 since 2.4.0, **but not on Nettle**: only on OpenSSL ≥ 3.5 or the RustCrypto backend | Ignores the ML-KEM subkey of the v4 key. Reads the v6 key, but refuses it: it cannot check its ML-DSA signatures |
| OpenPGP.js | 6.1.1 | **None in 6.1.1.** ML-KEM-768 + X25519 and ML-DSA-65 + Ed25519 since 6.4.0 (2026-12-28), [measured](benchmark.md#openpgpjs-640) but not bundled yet | Ignores the ML-KEM subkey of the v4 key; does not read the v6 key |

The constraint is OpenPGP.js: the browser extension (6.3.2 in its version 5.19), the JavaScript
package and Android run on it, and every engine is checked against what it writes. A v4 key that
gains an ML-KEM subkey stays readable by it: OpenPGP.js before 6.4 and Sequoia on Nettle skip the
subkey, and by default every engine writes for the classical one.

### OpenPGP.js 6.4 writes for the ML-KEM subkey

:::warning
OpenPGP.js 6.4.0 encrypts for the ML-KEM subkey of a v4 key that has both, without being asked to
and without an option to choose: it takes the newest encryption subkey, then the highest algorithm
id. No other subkey gets the message.
:::

For a user with such a key, a secret shared by a client on OpenPGP.js 6.4 is read by:

| Reader | Reads it |
|---|---|
| OpenPGP.js 6.4.0, GopenPGP, rPGP with `pqc` | Yes |
| OpenPGP.js 6.1.1 (bundled in the SDK) and 6.3.2 (browser extension 5.19) | No: "No public key encrypted session key packet found" |

So no user should get an ML-KEM subkey before every client they use reads it, and one that moves to
6.4 has to choose the classical subkey itself, as GopenPGP does in the SDK. The keys of Passbolt
users today have no ML-KEM subkey: nothing changes for them.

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

## Turn it on

The SDK generates no key: it reads keys, encrypts, decrypts, signs and checks signatures.

| Mode | How | A message for a key with both subkeys | Who reads it |
|---|---|---|---|
| Classical (default) | Nothing to do | For its X25519 (or RSA) subkey | Every engine and the browser extension |
| Post-quantum | `--features pqc`, then `--pqc`, `PASSBOLT_PQC` or `OpenPgp::rpgp_post_quantum()` | For its ML-KEM-768 subkey | rPGP with `pqc`, GopenPGP, OpenPGP.js 6.4; not OpenPGP.js before 6.4 |

A v6 key (ML-DSA and ML-KEM only) gets the message for its ML-KEM subkey in either mode: there
is no other.

### Two ways to migrate a key

1. **Add an ML-KEM-768 subkey to the v4 key** (`frank` in the test keys). Its fingerprint stays,
   the browser extension still reads what is written in the classical mode, and the
   post-quantum mode protects secrets against "harvest now, decrypt later" at once. Signatures
   stay classical.
2. **A new v6 key** (`grace`): ML-DSA-65 signatures and ML-KEM-768 encryption, the target of
   RFC 9980. A new fingerprint, keys and signed secrets about 12 to 30 times larger, and no
   reader in the browser extension until it runs OpenPGP.js 6.4.

### Checking signatures

A post-quantum signature protects nothing if no one checks it. `crypto::decrypt_and_verify`
checks that a valid signature of the expected keys covers a message, on every engine, ML-DSA
included on rPGP and GopenPGP. See [OpenPGP engines](openpgp-engines.md#check-who-signed-a-message).

### What is left

- The CLI and the SDK reads of resources do not check signatures yet.
- The keys of the users come from the server: the server has to store, serve and check v6 keys,
  which GnuPG cannot do for ML-DSA.
- The browser extension needs OpenPGP.js 6.4 to read what the post-quantum mode writes.
- The SDK does not generate keys: the post-quantum test keys were generated once with rPGP.

## Measured

From the [benchmark](benchmark.md) (median, milliseconds, Linux aarch64), on rPGP:

| Operation | Ed25519/X25519 (today) | v4 + ML-KEM-768, post-quantum mode | v6 ML-DSA-65, ML-KEM-768 |
|---|---:|---:|---:|
| Encrypt | 0.075 | 0.135 | 0.151 |
| Decrypt | 0.073 | 0.143 | 0.148 |
| Sign and encrypt | 0.107 | 0.165 | 1.02 |
| Decrypt and verify | 0.117 | 0.188 | 0.335 |
| Read the private key | 0.113 | 0.184 | 0.782 |

| Size (bytes, armored) | Ed25519/X25519 | v4 + ML-KEM-768, post-quantum mode | v6 ML-DSA-65, ML-KEM-768 |
|---|---:|---:|---:|
| Public key | 628 | 2,464 | 18,548 |
| Secret | 374 | 1,837 | 1,906 |
| Signed secret | 557 | 2,020 | 6,655 |

Post-quantum costs time in fractions of a millisecond: about twice the time of X25519 to encrypt
and decrypt, and an ML-DSA signature near 1 ms. The cost is in size: each secret grows by about
1.5 KB per ML-KEM recipient, and an ML-DSA signature adds about 4.7 KB.

On OpenPGP.js 6.4.0 in V8, as a browser runs it, in another run
([details](benchmark.md#openpgpjs-640)):

| Operation | Ed25519/X25519 (today) | v4 + ML-KEM-768 | v6 ML-DSA-65, ML-KEM-768 |
|---|---:|---:|---:|
| Encrypt | 1.15 | 1.47 | 1.64 |
| Decrypt | 0.962 | 1.42 | 1.73 |
| Sign and encrypt | 1.87 | 2.08 | 9.97 |
| Decrypt and verify | 1.45 | 1.96 | 5.12 |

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
- [Benchmark](benchmark.md): the speed of each engine, post-quantum keys included.
