---
title: OpenPGP engines
sidebar_position: 4
---

# OpenPGP engines

Choose the OpenPGP implementation the SDK runs on, knowing where each one builds, what it costs
to maintain, and what it guarantees.

Every engine writes and reads messages as the browser extension does:

- Messages are written for the newest valid encryption subkey of each recipient (else its
  primary key), and as SEIPD v2 only when every recipient asks for it.
- Nothing is encrypted for a revoked or expired key.
- Secrets are signed with the user's key; shared metadata with the metadata key too.

## Compare the engines

| | GopenPGP | OpenPGP.js | Sequoia | rPGP |
|---|---|---|---|---|
| Version | [3.5.2](https://github.com/ProtonMail/gopenpgp) (go-crypto 1.5.2) | 6.1.1 | [2.4](https://sequoia-pgp.org/) (`sequoia-openpgp` 2.4.2) | [0.21.0](https://github.com/rpgp/rpgp) (`pgp`) |
| Language | Go, through cgo | JavaScript, in QuickJS | Rust, on Nettle and GMP (C) | Pure Rust |
| Maintainer | Proton | Proton | Sequoia PGP project | rPGP project (Delta Chat) |
| Feature | `gopenpgp` | `openpgpjs` (default) | `sequoia` | always built |
| Role | The default when built: the library of go-passbolt | The library of the browser extension; the default without `gopenpgp`, and always in JavaScript | Alternative, opt-in | Fallback; reads key fingerprints in WebAssembly |
| License | MIT (go-crypto: BSD-3-Clause) | LGPL-3.0-or-later | LGPL-2.0-or-later | MIT OR Apache-2.0 |
| Speed ([benchmark](benchmark.md)) | Fastest | Slowest natively | Close to GopenPGP | Close to GopenPGP |
| Post-quantum ([details](post-quantum.md)) | Yes, `profile.PQC()` | Not in 6.1.1; since 6.4.0 | Not on Nettle | Yes, `pqc` feature |

The default engines come from maintainers of trust: GopenPGP and OpenPGP.js are both maintained
by Proton.

## Check the engine of each package

| Package | Engine |
|---|---|
| CLI binaries of the releases, Python wheels, Java, .NET, Ruby, PHP, Swift, on Windows too | GopenPGP |
| Android AAR | OpenPGP.js: Go builds no C archive for Android |
| Static Linux CLI binary (`x86_64-unknown-linux-musl`) | OpenPGP.js: under musl, the Go runtime crashes at start ([golang/go#13492](https://github.com/golang/go/issues/13492)) |
| Go module | OpenPGP.js: a Go program cannot link a second Go runtime |
| JavaScript / TypeScript (npm) | OpenPGP.js |
| `cargo install` of the CLI, the `passbolt-sdk` crate | OpenPGP.js; GopenPGP with `--features gopenpgp` (needs Go) |

GopenPGP runs the Go runtime inside the host process. Do not call the SDK in a process forked
after its first use (Python `multiprocessing` with the `fork` start method): use `spawn`.

## Build for each architecture

✅ built and shipped · 🟡 builds, not shipped or not in CI · ❌ does not build

| Target | GopenPGP | OpenPGP.js | Sequoia | rPGP |
|---|---|---|---|---|
| Linux glibc, x86_64 and aarch64 | ✅ | ✅ | 🟡 CI tests x86_64 only | ✅ |
| Linux musl (static CLI) | ❌ Go runtime crashes at start | ✅ | 🟡 needs a musl Nettle and GMP | ✅ |
| macOS, x86_64 and arm64 | ✅ | ✅ | 🟡 needs Nettle and GMP from Homebrew | ✅ |
| Windows, MinGW | ✅ | ✅ | 🟡 needs a MinGW Nettle and GMP | ✅ |
| Windows, MSVC | ❌ MSVC does not link the Go archive | ✅ | 🟡 | ✅ |
| iOS | ✅ | ✅ needs libclang (bindgen) | 🟡 needs Nettle and GMP for iOS | ✅ |
| Android | ❌ Go builds no C archive for it | ✅ needs libclang (bindgen) | 🟡 needs Nettle and GMP for the NDK | ✅ |
| WebAssembly | ❌ | ✅ the OpenPGP.js of the page, else the bundled one | ❌ | ✅ |

What each engine needs at build time, besides Rust:

| Engine | Toolchain | Extra crates in the tree |
|---|---|---|
| rPGP | None | 0 (the base tree: 238 crates with `native`) |
| OpenPGP.js | A C compiler for QuickJS; libclang on Android and iOS | +8 |
| Sequoia | Nettle (≥ 3.10) and GMP headers (`nettle-dev`), libclang, a C compiler | +20 |
| GopenPGP | Go (`GO`, else `go`) and cgo, MinGW on Windows | +0, and 5 Go modules (`go.mod`), built into a 16 MB static archive |

## Maintenance toil

What keeping each engine up to date costs the project:

- **GopenPGP**
  - Every release job installs Go; Windows builds use MinGW only.
  - Two runtimes and two garbage collectors in one process, with the `fork` caveat above.
  - Two packages (Go module, Android) and the static CLI need a second engine anyway.
  - Upgrades go through `crates/passbolt-sdk/gopenpgp/go.mod` and the cgo glue, a C API the
    project maintains.
- **OpenPGP.js**
  - The unmodified `openpgp.min.js` is vendored. An upgrade replaces the files and their SHA-256
    in `crates/passbolt-sdk/vendor/openpgpjs/README.md`.
  - The project maintains the WebCrypto that OpenPGP.js runs on in QuickJS (digests, AES-GCM,
    CBC, CTR, HKDF, in Rust). A new OpenPGP.js that calls more WebCrypto needs more of it.
  - The version should follow the browser extension: 6.1.1 is behind it, which runs 6.3.2 in its
    version 5.19.
- **Sequoia**
  - Needs system C libraries on every build machine, and a Nettle and GMP per cross target.
    That is why no package ships it.
  - LGPL-2.0-or-later.
  - Post-quantum needs another backend: OpenSSL ≥ 3.5 (which the project otherwise avoids) or
    the RustCrypto backend, which Sequoia marks experimental and not constant time.
- **rPGP**
  - One Cargo dependency: `cargo update`, no toolchain.
  - Releases before 1.0 break the API often (0.14 to 0.21 in two years).
  - Its post-quantum crates (`ml-kem`, `ml-dsa`, `slh-dsa`) are pre-1.0 too.

### Upgrade OpenPGP.js to 6.4.0

With the files of 6.4.0 in `vendor/openpgpjs`, 663 of the 667 unit tests of the SDK pass. What the
other 4 need, and what they do not show:

- **Compressed messages** (3 tests): 6.4.0 reads them through `ReadableStream`, which QuickJS does
  not have. `webcrypto.js` has to provide it, or the secrets GnuPG compresses are no longer read.
- **Keys with both subkeys** (1 test): 6.4.0 writes for the ML-KEM one, which
  [the other clients do not read](post-quantum.md#openpgpjs-64-writes-for-the-ml-kem-subkey).
  `engine.js` has to choose the classical one.
- **Post-quantum v6 keys**: they stay locked natively, since OpenPGP.js runs Argon2 in WebAssembly.
  They work in a browser.
- **RSA**: about 30% slower natively ([benchmark](benchmark.md#openpgpjs-640)).

A JavaScript application can already pass its own OpenPGP.js 6.4.0 to `PassboltSession.login`. For
post-quantum keys, the SDK has to be built with the `pqc` feature too: rPGP reads every key first,
and without it refuses the private key of a user with an ML-KEM subkey.

## Security of each engine

| | GopenPGP | OpenPGP.js | Sequoia | rPGP |
|---|---|---|---|---|
| Memory safety | Go, cgo boundary | JavaScript in QuickJS, a C interpreter | Rust; Nettle and GMP in C | Rust |
| RSA side channels | Go's `crypto/rsa`, constant time | JavaScript `BigInt`, not constant time | Nettle's side-channel silent RSA when the session key length is known in advance, else its variable-time decryption | `rsa` crate, open to the Marvin attack ([RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071)) |
| Unlocked private key | Kept until the last handle is dropped | Kept until the last handle is dropped | Kept until the last handle is dropped, zeroized by Sequoia | Kept until the last handle is dropped, zeroized by rPGP |
| Zeroizing secrets | Not reliable: Go's garbage collector moves memory | Not reliable: JavaScript memory | Yes, Sequoia's `Protected` memory | Yes, `zeroize` |
| Public audits | Not found for GopenPGP 3 | Cure53, 2014 and 2018 (v3); none found for v6 | Not checked | Include Security, 2019; Radically Open Security, 2024 ([status](https://github.com/rpgp/rpgp/blob/main/docs/SECURITY_STATUS.md)) |
| Used by | Proton Mail, go-passbolt | Proton Mail, the Passbolt browser extension | Sequoia's `sq`, several Linux distributions | Delta Chat |

:::note
Without a JIT, OpenPGP.js in QuickJS keeps the same code as the browser extension, but runs 4 to
10 times slower than in a browser. Its RSA and curve arithmetic run on `BigInt`: no engine of
JavaScript promises constant time.
:::

### The Marvin attack on rPGP

rPGP decrypts RSA session keys with the `rsa` crate (0.9), whose arithmetic is not constant
time: [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071), the Marvin attack.
Whoever can have a victim decrypt many chosen RSA messages, and time each decryption precisely
enough, can learn to decrypt one message of the victim's, or to sign as the victim. The fix is
`rsa` 0.10.0 (November 2026), on `crypto-bigint`, which the advisory marks as patched; rPGP does
not use it yet: `pgp` 0.21, and 0.22 (December 2026), still depend on `rsa` 0.9.

What it takes against a desktop client of Passbolt, which runs rPGP alone:

- **Only RSA keys.** Curve25519 and NIST curve keys use no RSA decryption: nothing to attack.
- **Chosen messages, decrypted by the client.** Only the server, or whoever controls it, hands
  messages to the client: secrets, metadata, metadata keys. A malicious server is the threat end
  to end encryption is meant to stand against, so this one counts: it can serve crafted messages,
  and the client decrypts some of them without asking the user (metadata, at each sync).
- **Precise timing, many times.** The attack measures differences of microseconds, over a great
  many decryptions (hundreds of thousands in the published attacks). The client sends no timing
  back; the server can only time the requests that follow a decryption, through the jitter of
  the network and of the client's own work. Locally, a process that can time the client's threads
  can usually read its memory as well.

The exposure is the same as today's: the desktop app and the browser extension decrypt with
OpenPGP.js, whose RSA runs on JavaScript `BigInt`, not constant time either. GopenPGP alone has
constant-time RSA.

**Decision (December 2026):** accepted for the desktop app, for these reasons, with three
commitments:

- move to the first rPGP built on `rsa` 0.10 as soon as it is released;
- keep the decryption of RSA messages from the server off any path that answers the server
  before it ends, so that no reply times it;
- recommend Curve25519 keys to users who generate a new key.

### Keys in memory

Every engine unlocks a private key once per passphrase, and forgets it once its last handle is
dropped. Unlocking runs the S2K of the key: about 50 ms with the iterated S2K of the test keys,
paid at the first operation of a session instead of at each one.

- **rPGP and Sequoia** keep the passphrase as a SHA-256 digest, to tell whether the next one
  matches, and zeroize the unlocked secrets when they are dropped.
- **GopenPGP and OpenPGP.js** keep the unlocked key in Go or JavaScript memory, which their
  garbage collectors may copy before it is freed.

### Compressed messages

Passbolt clients write uncompressed messages. Every engine reads the ZIP, ZLIB and BZIP2 messages
GnuPG writes, as the Passbolt server may for a key that asks for compression: rPGP decompresses
BZIP2 with `libbz2-rs-sys`, a port of libbzip2 to Rust.

### Off the executor

rPGP runs the operations of a private key that take milliseconds, its S2K until it is unlocked
and RSA, on a pool of threads of the SDK, one per CPU, not on the thread that polls the future:
an executor does not lose a thread for the milliseconds of an RSA decryption. The pool needs no
runtime, tokio or other. Each of these operations gets a copy of its input; the passphrase and
the plaintext are copied into buffers zeroized when the operation ends. The others, a fraction of
a millisecond (an unlocked elliptic curve key, encryption for public keys), run on the calling
thread: going to the pool and back costs tens of microseconds, as much as they do. In
WebAssembly, where there are no threads, rPGP runs everything on the calling thread.

## Choose the engine

In Rust, enable the feature and set `SdkConfig.openpgp`:

```toml title="Cargo.toml"
passbolt-sdk = { version = "0.1", features = ["sequoia"] }
```

```rust
let sdk_config = SdkConfig {
    openpgp: OpenPgp::sequoia(), // or OpenPgp::gopenpgp(), OpenPgp::openpgpjs()?, OpenPgp::rpgp()
    // …the other fields
};
```

`OpenPgp::default()` is GopenPGP when the `gopenpgp` feature is built, else OpenPGP.js, else
rPGP. The engine that reads the private key at login runs every operation of the session.

In JavaScript, the `openpgp` option of `PassboltSession.login` takes the page's OpenPGP.js module
(`import * as openpgp from "openpgp"`), for example the one of a browser extension. Without it,
the SDK uses the OpenPGP.js it bundles. Either way, keys are read by rPGP, for their fingerprint;
OpenPGP.js reads and writes the messages.

### The post-quantum mode

With the `pqc` feature, `OpenPgp::rpgp_post_quantum()` is rPGP in the post-quantum mode: a
message is written for the ML-KEM subkey of each recipient that has one, which the browser
extension (OpenPGP.js before 6.4) cannot read. Without it, every engine writes for the classical subkey
of a key that has both, as Passbolt does today. Either way, a key with a single kind of
encryption subkey gets the message for it. In the CLI: `--pqc`. See
[Post-quantum cryptography](post-quantum.md).

```toml title="Cargo.toml"
passbolt-sdk = { version = "0.1", features = ["pqc"] }
```

### Where OpenPGP.js comes from

`crates/passbolt-sdk/vendor/openpgpjs/README.md` gives the SHA-256 of the embedded files and how
to check them against the npm registry.

Natively, OpenPGP.js runs the unmodified `openpgp.min.js` in a
[QuickJS](https://github.com/DelSkayn/rquickjs) runtime, with Rust digests, AES and HKDF as its
WebCrypto, one operation at a time. GopenPGP runs operations in parallel.

## Check who signed a message

`crypto::decrypt_and_verify` decrypts, and checks that a valid signature of one of the given
public keys covers the message: the key of the user who wrote a secret, the metadata key for
shared metadata. A signature from the primary key or a signing subkey counts. A message signed
by another key, or not signed, is refused with `CryptoError::Verify`. Every engine implements
it, and each checks what the others sign.

```rust
let plaintext = crypto::decrypt_and_verify(&message, &private_key, passphrase, &[&author]).await?;
```

## Related

- [Benchmark](benchmark.md): the speed of each engine.
- [Post-quantum cryptography](post-quantum.md): what each engine supports.
- [Dependencies](../contributing/dependencies.md): versions and licenses.
- [Bindings and CI](../contributing/bindings-and-ci.md): how each package is built.
