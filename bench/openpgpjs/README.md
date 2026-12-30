# OpenPGP.js benchmark

Times the OpenPGP.js engine of the SDK (`crates/passbolt-sdk/src/crypto/openpgpjs/engine.js`) in
V8, as a browser runs it, on several versions of OpenPGP.js: the one the SDK bundles, the one of
the browser extension and the latest.

```bash
npm ci
npm run bench
```

`BENCH_ITERATIONS` sets the runs per operation (default 50; the published results use 500: V8
compiles the code while the first runs execute). It prints the times, then the size of the messages.
A version that does not read the keys of a user skips them, and says so on stderr.

To compare another version, add it to `dependencies` in `package.json`:
`"openpgp-<version>": "npm:openpgp@<version>"`.

The results are in
[Benchmark](https://github.com/scadra/passbolt-rust-sdk/blob/master/docs/security/benchmark.md#openpgpjs-640).
