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

- **Engine tests**: the same cases (expired and revoked keys, SEIPD v2, session keys…) run on
  every engine built in. CI builds GopenPGP and Sequoia in the `OpenPGP engines` job of
  `.github/workflows/ci.yml`.
- **Signatures and post-quantum keys**: every engine checks what every engine signs; the
  post-quantum test keys (`frank`, `grace`) run on rPGP in both modes, and every engine writes
  for the classical subkey of a key with both. The `pqc` job of CI runs the workspace with the
  `pqc` feature, and builds it for WebAssembly.
- **Benchmark**: `examples/engine_bench.rs` times each operation on every engine built in. It is
  not run in CI: shared runners are too noisy. See [Benchmark](benchmark.md).
- **Secret scan**: [gitleaks](https://github.com/gitleaks/gitleaks) scans the whole Git history in
  CI, with `.gitleaks.toml` and `.gitleaksignore`.

## Related

- [OpenPGP engines](openpgp-engines.md): what each engine runs on.
- [Development](../contributing/development.md): run the tests locally.
