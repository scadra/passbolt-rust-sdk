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
  JavaScript (see [OpenPGP engines](#openpgp-engines)). What every engine writes is checked
  against OpenPGP.js, the library of the browser extension.

## OpenPGP engines

Every engine writes and reads messages as the browser extension does:

- Messages are written for the newest valid encryption subkey of each recipient (else its
  primary key), and as SEIPD v2 only when every recipient asks for it.
- Nothing is encrypted for a revoked or expired key.
- Secrets are signed with the user's key; shared metadata with the metadata key too.

The default engines come from maintainers of trust: [GopenPGP](https://github.com/ProtonMail/gopenpgp)
and [OpenPGP.js](https://github.com/openpgpjs/openpgpjs) are both maintained by Proton.

| Engine | Feature | What for | Where it runs |
|---|---|---|---|
| [GopenPGP](https://github.com/ProtonMail/gopenpgp) 3.5.2 | `gopenpgp` | The default when it is built: the library of go-passbolt, the fastest natively | Native only: built with Go (`GO`, else `go`) and cgo into a static archive, linked into the binary |
| OpenPGP.js 6.1.1 | `openpgpjs` (default) | The library and version of the browser extension; the default without `gopenpgp`, and always in JavaScript | Native: the unmodified `openpgp.min.js` embedded in a [QuickJS](https://github.com/DelSkayn/rquickjs) runtime, with Rust digests, AES and HKDF as its WebCrypto. WebAssembly: the OpenPGP.js module of the page, else the unmodified `openpgp.min.mjs` the SDK bundles |
| [Sequoia](https://sequoia-pgp.org/) 2.4 | `sequoia` | The Rust OpenPGP implementation of the Sequoia project, on [Nettle](https://www.lysator.liu.se/~nisse/nettle/) | Native only: needs Nettle and GMP (`nettle-dev`) and libclang to build |
| [rPGP](https://github.com/rpgp/rpgp) | always built | Pure Rust; the default without `gopenpgp` and `openpgpjs`. It also reads the keys of the OpenPGP.js engine in WebAssembly, for their fingerprint | Native and WebAssembly |

`crates/passbolt-sdk/vendor/openpgpjs/README.md` gives the SHA-256 of the embedded files and how
to check them against the npm registry.

Natively, OpenPGP.js runs without the JIT of a browser, one operation at a time: it is 4 to 10
times slower than in the browser extension. GopenPGP runs operations in parallel.

### Check the engine of each package

| Package | Engine |
|---|---|
| CLI binaries of the releases, Python wheels, Java, .NET, Ruby, Swift, on Windows too | GopenPGP |
| Android AAR | OpenPGP.js: Go builds no C archive for Android |
| Static Linux CLI binary (`x86_64-unknown-linux-musl`) | OpenPGP.js: under musl, the Go runtime crashes at start ([golang/go#13492](https://github.com/golang/go/issues/13492)) |
| Go module | OpenPGP.js: a Go program cannot link a second Go runtime |
| JavaScript / TypeScript (npm) | OpenPGP.js |
| `cargo install` of the CLI, the `passbolt-sdk` crate | OpenPGP.js; GopenPGP with `--features gopenpgp` (needs Go) |

GopenPGP runs the Go runtime inside the host process. Do not call the SDK in a process forked
after its first use (Python `multiprocessing` with the `fork` start method): use `spawn`.

### Choose the engine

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
