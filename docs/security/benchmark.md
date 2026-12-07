---
title: Benchmark
sidebar_position: 5
---

# Benchmark

Compare how fast each OpenPGP engine runs the operations of the SDK, and run the benchmark on
your own machine.

## At a glance

Median time of one operation, in milliseconds: lower is better. The fastest engine of each row
is in bold.

| Operation | GopenPGP | OpenPGP.js | Sequoia | rPGP |
|---|---:|---:|---:|---:|
| Decrypt a secret, Ed25519/X25519 key | **0.058** | 18.9 | 0.119 | 0.076 |
| Decrypt a secret, RSA-2048 key | **1.14** | 13.8 | 1.78 | 1.54 |
| Sign and encrypt a secret, Ed25519/X25519 key | 0.118 | 70.5 | 0.898 | **0.111** |
| Sign and encrypt a secret, RSA-2048 key | **1.16** | 36.8 | 2.70 | 1.62 |
| Share a secret with 5 users | **0.262** | 39.1 | 1.52 | 0.772 |
| Decrypt with the session key | **0.010** | 0.449 | 0.039 | 0.034 |
| Read a private key, Ed25519/X25519 | **0.018** | 0.495 | 0.048 | 0.118 |

What stands out:

- **GopenPGP is the fastest on almost every operation**, which is why it is the default of the
  native packages.
- **rPGP is a close second**: within 1.4 times GopenPGP on decryption and signing, and ahead of
  it on signing with an Ed25519 key. It is ahead of Sequoia on everything but reading keys.
- **Sequoia stays under 3 ms** on every operation. Encrypting costs it more than GopenPGP
  and rPGP.
- **OpenPGP.js is the slowest natively**: QuickJS has no JIT. Its X25519 runs on `BigInt`, which
  makes encrypting for an ECC key slower than for an RSA key.

## Decrypt a secret

What every `get resource` or copy in the terminal UI does.

```mermaid
---
config:
  xyChart:
    height: 280
  themeVariables:
    xyChart:
      plotColorPalette: "#d40101"
---
xychart-beta horizontal
  title "Decrypt, Ed25519/X25519 key (ms, lower is better)"
  x-axis ["GopenPGP · 0.058 ms", "OpenPGP.js · 18.9 ms", "Sequoia · 0.119 ms", "rPGP · 0.076 ms"]
  y-axis "Median (ms)" 0 --> 25
  bar [0.058, 18.9, 0.119, 0.076]
```

```mermaid
---
config:
  xyChart:
    height: 280
  themeVariables:
    xyChart:
      plotColorPalette: "#d40101"
---
xychart-beta horizontal
  title "Decrypt, RSA-2048 key (ms, lower is better)"
  x-axis ["GopenPGP · 1.14 ms", "OpenPGP.js · 13.8 ms", "Sequoia · 1.78 ms", "rPGP · 1.54 ms"]
  y-axis "Median (ms)" 0 --> 20
  bar [1.14, 13.8, 1.78, 1.54]
```

## Sign and encrypt a secret

What `create resource` and `update resource` do: sign with the user's key, encrypt for the user.

```mermaid
---
config:
  xyChart:
    height: 280
  themeVariables:
    xyChart:
      plotColorPalette: "#d40101"
---
xychart-beta horizontal
  title "Sign and encrypt, Ed25519/X25519 key (ms, lower is better)"
  x-axis ["GopenPGP · 0.118 ms", "OpenPGP.js · 70.5 ms", "Sequoia · 0.898 ms", "rPGP · 0.111 ms"]
  y-axis "Median (ms)" 0 --> 90
  bar [0.118, 70.5, 0.898, 0.111]
```

```mermaid
---
config:
  xyChart:
    height: 280
  themeVariables:
    xyChart:
      plotColorPalette: "#d40101"
---
xychart-beta horizontal
  title "Sign and encrypt, RSA-2048 key (ms, lower is better)"
  x-axis ["GopenPGP · 1.16 ms", "OpenPGP.js · 36.8 ms", "Sequoia · 2.70 ms", "rPGP · 1.62 ms"]
  y-axis "Median (ms)" 0 --> 50
  bar [1.16, 36.8, 2.7, 1.62]
```

## Share a secret

Encrypt one secret for 5 users (4 RSA-2048 keys, 1 Ed25519/X25519 key), as `share resource`
does. No private key is used.

```mermaid
---
config:
  xyChart:
    height: 280
  themeVariables:
    xyChart:
      plotColorPalette: "#d40101"
---
xychart-beta horizontal
  title "Encrypt for 5 users (ms, lower is better)"
  x-axis ["GopenPGP · 0.262 ms", "OpenPGP.js · 39.1 ms", "Sequoia · 1.52 ms", "rPGP · 0.772 ms"]
  y-axis "Median (ms)" 0 --> 50
  bar [0.262, 39.1, 1.52, 0.772]
```

## Decrypt 100 secrets

The decrypt median times 100, for an Ed25519/X25519 key: what a user waits for when a script
reads 100 secrets one by one.

```mermaid
---
config:
  xyChart:
    height: 280
  themeVariables:
    xyChart:
      plotColorPalette: "#d40101"
---
xychart-beta horizontal
  title "100 decryptions, Ed25519/X25519 key (ms, lower is better)"
  x-axis ["GopenPGP · 5.8 ms", "OpenPGP.js · 1.89 s", "Sequoia · 11.9 ms", "rPGP · 7.6 ms"]
  y-axis "Milliseconds" 0 --> 2500
  bar [5.8, 1890, 11.9, 7.6]
```

## Check a signature

`crypto::decrypt_and_verify` decrypts and checks that the expected key signed the secret: the
user's own key here, Ed25519/X25519.

```mermaid
---
config:
  xyChart:
    height: 280
  themeVariables:
    xyChart:
      plotColorPalette: "#d40101"
---
xychart-beta horizontal
  title "Decrypt and verify, Ed25519/X25519 key (ms, lower is better)"
  x-axis ["GopenPGP · 0.114 ms", "OpenPGP.js · 85.3 ms", "Sequoia · 0.144 ms", "rPGP · 0.121 ms"]
  y-axis "Median (ms)" 0 --> 100
  bar [0.114, 85.3, 0.144, 0.121]
```

| Ed25519/X25519 key | GopenPGP | OpenPGP.js | Sequoia | rPGP |
|---|---:|---:|---:|---:|
| Decrypt | 0.058 | 18.9 | 0.119 | 0.076 |
| Decrypt and verify | 0.114 | 85.3 | 0.144 | 0.121 |
| What the check adds | 0.056 | 66.3 | 0.025 | 0.045 |

Checking an Ed25519 signature costs the native engines a twentieth of a millisecond. OpenPGP.js
in QuickJS pays 66 ms for it: its Ed25519 runs on `BigInt`. With an RSA-2048 key, the check
adds less than 0.2 ms on every engine, OpenPGP.js 1.3 ms.

## rPGP keeps the unlocked key

In 0.1.1 and before, rPGP unlocked the private key again for every operation: about 50 ms of S2K each
time, with the keys of this benchmark. It now unlocks it once per passphrase, as the other
engines do (see [Keys in memory](openpgp-engines.md#keys-in-memory)).

```mermaid
---
config:
  xyChart:
    height: 280
  themeVariables:
    xyChart:
      plotColorPalette: "#d40101"
---
xychart-beta horizontal
  title "rPGP, decrypt, Ed25519/X25519 key (ms, lower is better)"
  x-axis ["Unlocked each time · 49.9 ms", "Unlocked once · 0.076 ms"]
  y-axis "Median (ms)" 0 --> 60
  bar [49.9, 0.076]
```

## Every result

Median and 95th percentile of 50 runs, after one warm-up run, in milliseconds.

| Engine | Operation | Median | p95 |
|---|---|---:|---:|
| GopenPGP | RSA-2048: read the private key | 0.032 | 0.035 |
| GopenPGP | RSA-2048: encrypt | 0.052 | 0.058 |
| GopenPGP | RSA-2048: sign and encrypt | 1.164 | 1.377 |
| GopenPGP | RSA-2048: decrypt | 1.136 | 1.274 |
| GopenPGP | RSA-2048: decrypt and verify | 1.085 | 1.335 |
| GopenPGP | RSA-2048: decrypt with the session key | 0.013 | 0.026 |
| GopenPGP | Ed25519/X25519: read the private key | 0.018 | 0.023 |
| GopenPGP | Ed25519/X25519: encrypt | 0.084 | 0.093 |
| GopenPGP | Ed25519/X25519: sign and encrypt | 0.118 | 0.129 |
| GopenPGP | Ed25519/X25519: decrypt | 0.058 | 0.119 |
| GopenPGP | Ed25519/X25519: decrypt and verify | 0.114 | 0.119 |
| GopenPGP | Ed25519/X25519: decrypt with the session key | 0.010 | 0.018 |
| GopenPGP | v4 Ed25519, X25519 + ML-KEM-768: read the private key | 0.058 | 0.084 |
| GopenPGP | v4 Ed25519, X25519 + ML-KEM-768: encrypt | 0.097 | 0.108 |
| GopenPGP | v4 Ed25519, X25519 + ML-KEM-768: sign and encrypt | 0.144 | 0.164 |
| GopenPGP | v4 Ed25519, X25519 + ML-KEM-768: decrypt | 0.085 | 0.108 |
| GopenPGP | v4 Ed25519, X25519 + ML-KEM-768: decrypt and verify | 0.144 | 0.164 |
| GopenPGP | v4 Ed25519, X25519 + ML-KEM-768: decrypt with the session key | 0.012 | 0.019 |
| GopenPGP | v6 ML-DSA-65, ML-KEM-768: read the private key | 0.285 | 0.477 |
| GopenPGP | v6 ML-DSA-65, ML-KEM-768: encrypt | 0.269 | 0.322 |
| GopenPGP | v6 ML-DSA-65, ML-KEM-768: sign and encrypt | 0.830 | 1.445 |
| GopenPGP | v6 ML-DSA-65, ML-KEM-768: decrypt | 0.228 | 0.243 |
| GopenPGP | v6 ML-DSA-65, ML-KEM-768: decrypt and verify | 0.568 | 0.910 |
| GopenPGP | v6 ML-DSA-65, ML-KEM-768: decrypt with the session key | 0.033 | 0.340 |
| GopenPGP | share: encrypt for 5 users | 0.262 | 0.290 |
| OpenPGP.js | RSA-2048: read the private key | 0.520 | 0.548 |
| OpenPGP.js | RSA-2048: encrypt | 0.695 | 0.776 |
| OpenPGP.js | RSA-2048: sign and encrypt | 36.764 | 38.939 |
| OpenPGP.js | RSA-2048: decrypt | 13.802 | 14.516 |
| OpenPGP.js | RSA-2048: decrypt and verify | 15.087 | 15.283 |
| OpenPGP.js | RSA-2048: decrypt with the session key | 0.496 | 0.526 |
| OpenPGP.js | Ed25519/X25519: read the private key | 0.495 | 0.522 |
| OpenPGP.js | Ed25519/X25519: encrypt | 36.778 | 37.908 |
| OpenPGP.js | Ed25519/X25519: sign and encrypt | 70.464 | 72.587 |
| OpenPGP.js | Ed25519/X25519: decrypt | 18.903 | 19.477 |
| OpenPGP.js | Ed25519/X25519: decrypt and verify | 85.251 | 89.876 |
| OpenPGP.js | Ed25519/X25519: decrypt with the session key | 0.449 | 0.488 |
| OpenPGP.js | v4 Ed25519, X25519 + ML-KEM-768: read the private key | 0.865 | 0.903 |
| OpenPGP.js | v4 Ed25519, X25519 + ML-KEM-768: encrypt | 36.986 | 40.804 |
| OpenPGP.js | v4 Ed25519, X25519 + ML-KEM-768: sign and encrypt | 70.919 | 79.885 |
| OpenPGP.js | v4 Ed25519, X25519 + ML-KEM-768: decrypt | 19.333 | 21.396 |
| OpenPGP.js | v4 Ed25519, X25519 + ML-KEM-768: decrypt and verify | 85.690 | 95.179 |
| OpenPGP.js | v4 Ed25519, X25519 + ML-KEM-768: decrypt with the session key | 0.621 | 0.808 |
| OpenPGP.js | share: encrypt for 5 users | 39.057 | 41.174 |
| Sequoia | RSA-2048: read the private key | 0.039 | 0.040 |
| Sequoia | RSA-2048: encrypt | 0.562 | 0.566 |
| Sequoia | RSA-2048: sign and encrypt | 2.703 | 2.749 |
| Sequoia | RSA-2048: decrypt | 1.775 | 1.792 |
| Sequoia | RSA-2048: decrypt and verify | 1.806 | 1.864 |
| Sequoia | RSA-2048: decrypt with the session key | 0.039 | 0.040 |
| Sequoia | Ed25519/X25519: read the private key | 0.048 | 0.049 |
| Sequoia | Ed25519/X25519: encrypt | 0.722 | 0.735 |
| Sequoia | Ed25519/X25519: sign and encrypt | 0.898 | 0.909 |
| Sequoia | Ed25519/X25519: decrypt | 0.119 | 0.121 |
| Sequoia | Ed25519/X25519: decrypt and verify | 0.144 | 0.146 |
| Sequoia | Ed25519/X25519: decrypt with the session key | 0.039 | 0.040 |
| Sequoia | v4 Ed25519, X25519 + ML-KEM-768: read the private key | 0.072 | 0.073 |
| Sequoia | v4 Ed25519, X25519 + ML-KEM-768: encrypt | 0.722 | 0.728 |
| Sequoia | v4 Ed25519, X25519 + ML-KEM-768: sign and encrypt | 0.899 | 0.905 |
| Sequoia | v4 Ed25519, X25519 + ML-KEM-768: decrypt | 0.119 | 0.120 |
| Sequoia | v4 Ed25519, X25519 + ML-KEM-768: decrypt and verify | 0.148 | 0.151 |
| Sequoia | v4 Ed25519, X25519 + ML-KEM-768: decrypt with the session key | 0.039 | 0.040 |
| Sequoia | share: encrypt for 5 users | 1.520 | 1.532 |
| rPGP | RSA-2048: read the private key | 0.202 | 0.209 |
| rPGP | RSA-2048: encrypt | 0.187 | 0.192 |
| rPGP | RSA-2048: sign and encrypt | 1.616 | 1.852 |
| rPGP | RSA-2048: decrypt | 1.541 | 1.754 |
| rPGP | RSA-2048: decrypt and verify | 1.628 | 2.332 |
| rPGP | RSA-2048: decrypt with the session key | 0.035 | 0.036 |
| rPGP | Ed25519/X25519: read the private key | 0.118 | 0.123 |
| rPGP | Ed25519/X25519: encrypt | 0.078 | 0.083 |
| rPGP | Ed25519/X25519: sign and encrypt | 0.111 | 0.113 |
| rPGP | Ed25519/X25519: decrypt | 0.076 | 0.080 |
| rPGP | Ed25519/X25519: decrypt and verify | 0.121 | 0.125 |
| rPGP | Ed25519/X25519: decrypt with the session key | 0.034 | 0.035 |
| rPGP | v4 Ed25519, X25519 + ML-KEM-768: read the private key | 0.186 | 0.193 |
| rPGP | v4 Ed25519, X25519 + ML-KEM-768: encrypt | 0.079 | 0.085 |
| rPGP | v4 Ed25519, X25519 + ML-KEM-768: sign and encrypt | 0.111 | 0.114 |
| rPGP | v4 Ed25519, X25519 + ML-KEM-768: decrypt | 0.077 | 0.078 |
| rPGP | v4 Ed25519, X25519 + ML-KEM-768: decrypt and verify | 0.121 | 0.125 |
| rPGP | v4 Ed25519, X25519 + ML-KEM-768: decrypt with the session key | 0.034 | 0.035 |
| rPGP | v6 ML-DSA-65, ML-KEM-768: read the private key | 0.819 | 0.873 |
| rPGP | v6 ML-DSA-65, ML-KEM-768: encrypt | 0.154 | 0.159 |
| rPGP | v6 ML-DSA-65, ML-KEM-768: sign and encrypt | 1.058 | 3.613 |
| rPGP | v6 ML-DSA-65, ML-KEM-768: decrypt | 0.155 | 0.161 |
| rPGP | v6 ML-DSA-65, ML-KEM-768: decrypt and verify | 0.354 | 0.360 |
| rPGP | v6 ML-DSA-65, ML-KEM-768: decrypt with the session key | 0.040 | 0.041 |
| rPGP | share: encrypt for 5 users | 0.772 | 0.792 |
| rPGP, post-quantum mode | RSA-2048: read the private key | 0.192 | 0.194 |
| rPGP, post-quantum mode | RSA-2048: encrypt | 0.179 | 0.180 |
| rPGP, post-quantum mode | RSA-2048: sign and encrypt | 1.541 | 1.562 |
| rPGP, post-quantum mode | RSA-2048: decrypt | 1.403 | 1.431 |
| rPGP, post-quantum mode | RSA-2048: decrypt and verify | 1.553 | 1.566 |
| rPGP, post-quantum mode | RSA-2048: decrypt with the session key | 0.033 | 0.033 |
| rPGP, post-quantum mode | Ed25519/X25519: read the private key | 0.113 | 0.117 |
| rPGP, post-quantum mode | Ed25519/X25519: encrypt | 0.075 | 0.079 |
| rPGP, post-quantum mode | Ed25519/X25519: sign and encrypt | 0.107 | 0.114 |
| rPGP, post-quantum mode | Ed25519/X25519: decrypt | 0.073 | 0.080 |
| rPGP, post-quantum mode | Ed25519/X25519: decrypt and verify | 0.117 | 0.122 |
| rPGP, post-quantum mode | Ed25519/X25519: decrypt with the session key | 0.033 | 0.034 |
| rPGP, post-quantum mode | v4 Ed25519, X25519 + ML-KEM-768: read the private key | 0.184 | 0.198 |
| rPGP, post-quantum mode | v4 Ed25519, X25519 + ML-KEM-768: encrypt | 0.135 | 0.149 |
| rPGP, post-quantum mode | v4 Ed25519, X25519 + ML-KEM-768: sign and encrypt | 0.165 | 0.180 |
| rPGP, post-quantum mode | v4 Ed25519, X25519 + ML-KEM-768: decrypt | 0.143 | 0.157 |
| rPGP, post-quantum mode | v4 Ed25519, X25519 + ML-KEM-768: decrypt and verify | 0.188 | 0.204 |
| rPGP, post-quantum mode | v4 Ed25519, X25519 + ML-KEM-768: decrypt with the session key | 0.038 | 0.038 |
| rPGP, post-quantum mode | v6 ML-DSA-65, ML-KEM-768: read the private key | 0.782 | 0.793 |
| rPGP, post-quantum mode | v6 ML-DSA-65, ML-KEM-768: encrypt | 0.151 | 0.153 |
| rPGP, post-quantum mode | v6 ML-DSA-65, ML-KEM-768: sign and encrypt | 1.020 | 2.452 |
| rPGP, post-quantum mode | v6 ML-DSA-65, ML-KEM-768: decrypt | 0.148 | 0.153 |
| rPGP, post-quantum mode | v6 ML-DSA-65, ML-KEM-768: decrypt and verify | 0.335 | 0.341 |
| rPGP, post-quantum mode | v6 ML-DSA-65, ML-KEM-768: decrypt with the session key | 0.037 | 0.037 |
| rPGP, post-quantum mode | share: encrypt for 5 users | 0.746 | 0.754 |

## How it was measured

- **What runs**: `crates/passbolt-sdk/examples/engine_bench.rs`, through the public API of the
  SDK (`crypto::decrypt_message`, `crypto::sign_and_encrypt`…), as the client calls it.
- **Data**: a JSON secret of 84 bytes, the keys of `tests/fixtures/keys` (`ada`: RSA-2048,
  `erin`: Ed25519 with an X25519 subkey). Their passphrases use the iterated and salted S2K of
  GnuPG (16,777,216 bytes hashed with SHA-256): each engine runs it once, in the warm-up run.
- **Runs**: one warm-up run, then 50 runs per operation, one at a time, on one thread. The
  GopenPGP rows of the v4 key with an ML-KEM subkey come from a second run, once GopenPGP wrote
  for its classical subkey as the other engines.
- **Machine**: 2026-12-07, a Linux aarch64 virtual machine on Apple silicon (10 cores, 11 GB),
  Rust 1.99.1, Go 1.25.4, release profile (`opt-level = 3`, LTO).
- **Versions**: GopenPGP 3.5.2, OpenPGP.js 6.1.1 in QuickJS, Sequoia 2.4.2 on Nettle 3.10,
  rPGP 0.21.0.

:::note
Times differ by machine and by key: compare engines within one run, not across machines. The
warm-up run hides two one-time costs: unlocking the private key (about 50 ms with these keys),
and starting the QuickJS runtime of OpenPGP.js.
:::

## Run it yourself

1. Install what the engines need: Go for GopenPGP, `nettle-dev` and `libclang-dev` for Sequoia
   (see [Build for each architecture](openpgp-engines.md#build-for-each-architecture)).

2. Run the benchmark in release mode, with every engine you want to compare:

   ```bash
   cargo run --release -p passbolt-sdk --example engine_bench --features gopenpgp,sequoia
   ```

   Without the features, it compares rPGP and OpenPGP.js only. Set `BENCH_ITERATIONS` to change
   the number of runs (default 50).

3. Read the Markdown table it prints:

   ```text
   50 runs per operation, on linux aarch64

   | Engine | Operation | Median (ms) | p95 (ms) |
   |---|---|---:|---:|
   | rpgp | RSA-2048: read the private key | 0.197 | 0.211 |
   ```

## Related

- [OpenPGP engines](openpgp-engines.md): what each engine builds on and guarantees.
- [Post-quantum cryptography](post-quantum.md): what the post-quantum keys will change.
