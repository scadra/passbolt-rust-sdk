---
title: Tests and CI
sidebar_position: 7
---

# Tests and CI

See how the CI checks that every engine writes what the browser extension reads, and the other
way round.

- **Interop with OpenPGP.js** (`tests/interop`, `openpgp` 6.1.1 from npm): what the SDK writes is
  decrypted by OpenPGP.js and its signatures checked, and what OpenPGP.js writes is read by the
  SDK. CI runs it on every push and pull request, and the WebAssembly tests import the same
  OpenPGP.js:

  ```bash
  cargo test -p passbolt-sdk --features interop --test it interop
  ```

  With the `pqc` feature too, OpenPGP.js 6.4.0 (`openpgp-pqc` in `tests/interop`) and every engine
  that reads post-quantum keys read and check what the other writes for `frank` and `grace`:

  ```bash
  cargo test -p passbolt-sdk --features interop,pqc --test it interop
  ```

- **Engine tests**: the same cases (expired and revoked keys, keys without an encryption
  subkey, altered messages, SEIPD v2, compressed messages, session keys…) run on every engine
  built in. CI builds GopenPGP and Sequoia in the `OpenPGP engines` job of
  `.github/workflows/ci.yml`.
- **Interoperability corpus** (`tests/fixtures/corpus`): keys of every algorithm (RSA 3072 and
  4096, Curve25519, NIST P-256, P-384, P-521) and the messages OpenPGP.js and GnuPG write for
  them, read by every engine.
- **rPGP alone**: the `rPGP only` job of CI lints and tests the SDK without its default
  features, on rPGP without QuickJS nor reqwest, as the desktop app builds it:

  ```bash
  cargo test -p passbolt-sdk --no-default-features
  ```
- **Signatures and post-quantum keys**: every engine checks what every engine signs; the
  post-quantum test keys (`frank`, `grace`) run on rPGP in both modes, and every engine writes
  for the classical subkey of a key with both. The `pqc` job of CI runs the workspace with the
  `pqc` feature, and builds it for WebAssembly.
- **Benchmark**: `examples/engine_bench.rs` times each operation on every engine built in. It is
  not run in CI: shared runners are too noisy. `bench/openpgpjs` times OpenPGP.js in a JavaScript
  engine, by version. See [Benchmark](benchmark.md).
- **Secret scan**: [gitleaks](https://github.com/gitleaks/gitleaks) scans the whole Git history in
  CI, with `.gitleaks.toml` and `.gitleaksignore`.

## Related

- [OpenPGP engines](openpgp-engines.md): what each engine runs on.
- [Development](../contributing/development.md): run the tests locally.
