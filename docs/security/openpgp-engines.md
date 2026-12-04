---
title: OpenPGP engines
sidebar_position: 4
---

# OpenPGP engines

Choose the OpenPGP implementation the SDK runs on.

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

The default engines come from maintainers of trust: GopenPGP and OpenPGP.js are both maintained
by Proton.

## Check the engine of each package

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

### Where OpenPGP.js comes from

`crates/passbolt-sdk/vendor/openpgpjs/README.md` gives the SHA-256 of the embedded files and how
to check them against the npm registry.

Natively, OpenPGP.js runs the unmodified `openpgp.min.js` in a
[QuickJS](https://github.com/DelSkayn/rquickjs) runtime, with Rust digests, AES and HKDF as its
WebCrypto, one operation at a time. GopenPGP runs operations in parallel.

## Related

- [Dependencies](../contributing/dependencies.md): versions and licenses.
- [Bindings and CI](../contributing/bindings-and-ci.md): how each package is built.
