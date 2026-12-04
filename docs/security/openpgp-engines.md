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

## Related

- [Dependencies](../contributing/dependencies.md): versions and licenses.
- [Bindings and CI](../contributing/bindings-and-ci.md): how each package is built.
