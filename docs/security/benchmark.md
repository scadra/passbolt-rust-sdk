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
| Decrypt a secret, Ed25519/X25519 key | **0.059** | 19.7 | 0.117 | 0.083 |
| Decrypt a secret, RSA-2048 key | **1.13** | 14.7 | 1.50 | 1.61 |
| Sign and encrypt a secret, Ed25519/X25519 key | **0.124** | 74.1 | 0.916 | 0.125 |
| Sign and encrypt a secret, RSA-2048 key | **1.22** | 39.7 | 2.27 | 1.61 |
| Share a secret with 5 users | **0.264** | 41.5 | 1.52 | 0.829 |
| Decrypt with the session key | **0.010** | 0.450 | 0.037 | 0.037 |
| Read a private key, Ed25519/X25519 | **0.017** | 0.482 | 0.052 | 0.134 |

What stands out:

- **GopenPGP is the fastest on every operation**, which is why it is the default of the native
  packages.
- **rPGP is a close second**: within 1.5 times GopenPGP on decryption and signing. It is ahead
  of Sequoia on encrypting, signing, decrypting with an ECC key and sharing; behind it on RSA
  decryption and on reading keys.
- **Sequoia stays under 2.5 ms** on every operation. Encrypting costs it more than GopenPGP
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
  x-axis ["GopenPGP · 0.059 ms", "OpenPGP.js · 19.7 ms", "Sequoia · 0.117 ms", "rPGP · 0.083 ms"]
  y-axis "Median (ms)" 0 --> 25
  bar [0.059, 19.7, 0.117, 0.083]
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
  x-axis ["GopenPGP · 1.13 ms", "OpenPGP.js · 14.7 ms", "Sequoia · 1.50 ms", "rPGP · 1.61 ms"]
  y-axis "Median (ms)" 0 --> 20
  bar [1.13, 14.7, 1.5, 1.61]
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
  x-axis ["GopenPGP · 0.124 ms", "OpenPGP.js · 74.1 ms", "Sequoia · 0.916 ms", "rPGP · 0.125 ms"]
  y-axis "Median (ms)" 0 --> 90
  bar [0.124, 74.1, 0.916, 0.125]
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
  x-axis ["GopenPGP · 1.22 ms", "OpenPGP.js · 39.7 ms", "Sequoia · 2.27 ms", "rPGP · 1.61 ms"]
  y-axis "Median (ms)" 0 --> 50
  bar [1.22, 39.7, 2.27, 1.61]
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
  x-axis ["GopenPGP · 0.264 ms", "OpenPGP.js · 41.5 ms", "Sequoia · 1.52 ms", "rPGP · 0.829 ms"]
  y-axis "Median (ms)" 0 --> 50
  bar [0.264, 41.5, 1.52, 0.829]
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
  x-axis ["GopenPGP · 5.9 ms", "OpenPGP.js · 1.97 s", "Sequoia · 11.7 ms", "rPGP · 8.3 ms"]
  y-axis "Milliseconds" 0 --> 2500
  bar [5.9, 1973, 11.7, 8.3]
```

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
  x-axis ["Unlocked each time · 49.9 ms", "Unlocked once · 0.083 ms"]
  y-axis "Median (ms)" 0 --> 60
  bar [49.9, 0.083]
```

## Every result

Median and 95th percentile of 50 runs, after one warm-up run, in milliseconds.

| Engine | Operation | Median | p95 |
|---|---|---:|---:|
| GopenPGP | RSA-2048: read the private key | 0.032 | 0.039 |
| GopenPGP | RSA-2048: encrypt | 0.053 | 0.065 |
| GopenPGP | RSA-2048: sign and encrypt | 1.216 | 1.474 |
| GopenPGP | RSA-2048: decrypt | 1.131 | 1.367 |
| GopenPGP | RSA-2048: decrypt with the session key | 0.012 | 0.022 |
| GopenPGP | Ed25519/X25519: read the private key | 0.017 | 0.020 |
| GopenPGP | Ed25519/X25519: encrypt | 0.081 | 0.089 |
| GopenPGP | Ed25519/X25519: sign and encrypt | 0.124 | 0.246 |
| GopenPGP | Ed25519/X25519: decrypt | 0.059 | 0.065 |
| GopenPGP | Ed25519/X25519: decrypt with the session key | 0.010 | 0.012 |
| GopenPGP | share: encrypt for 5 users | 0.264 | 0.375 |
| OpenPGP.js | RSA-2048: read the private key | 0.614 | 1.171 |
| OpenPGP.js | RSA-2048: encrypt | 0.789 | 1.060 |
| OpenPGP.js | RSA-2048: sign and encrypt | 39.657 | 52.366 |
| OpenPGP.js | RSA-2048: decrypt | 14.732 | 15.916 |
| OpenPGP.js | RSA-2048: decrypt with the session key | 0.535 | 0.743 |
| OpenPGP.js | Ed25519/X25519: read the private key | 0.482 | 0.672 |
| OpenPGP.js | Ed25519/X25519: encrypt | 38.809 | 52.340 |
| OpenPGP.js | Ed25519/X25519: sign and encrypt | 74.139 | 81.666 |
| OpenPGP.js | Ed25519/X25519: decrypt | 19.725 | 20.191 |
| OpenPGP.js | Ed25519/X25519: decrypt with the session key | 0.450 | 0.592 |
| OpenPGP.js | share: encrypt for 5 users | 41.458 | 46.205 |
| Sequoia | RSA-2048: read the private key | 0.038 | 0.044 |
| Sequoia | RSA-2048: encrypt | 0.578 | 0.714 |
| Sequoia | RSA-2048: sign and encrypt | 2.266 | 2.475 |
| Sequoia | RSA-2048: decrypt | 1.502 | 1.774 |
| Sequoia | RSA-2048: decrypt with the session key | 0.038 | 0.040 |
| Sequoia | Ed25519/X25519: read the private key | 0.052 | 0.116 |
| Sequoia | Ed25519/X25519: encrypt | 0.736 | 1.211 |
| Sequoia | Ed25519/X25519: sign and encrypt | 0.916 | 1.155 |
| Sequoia | Ed25519/X25519: decrypt | 0.117 | 0.154 |
| Sequoia | Ed25519/X25519: decrypt with the session key | 0.037 | 0.038 |
| Sequoia | share: encrypt for 5 users | 1.522 | 1.797 |
| rPGP | RSA-2048: read the private key | 0.197 | 0.211 |
| rPGP | RSA-2048: encrypt | 0.185 | 0.292 |
| rPGP | RSA-2048: sign and encrypt | 1.612 | 2.050 |
| rPGP | RSA-2048: decrypt | 1.614 | 2.599 |
| rPGP | RSA-2048: decrypt with the session key | 0.032 | 0.036 |
| rPGP | Ed25519/X25519: read the private key | 0.134 | 0.273 |
| rPGP | Ed25519/X25519: encrypt | 0.090 | 0.134 |
| rPGP | Ed25519/X25519: sign and encrypt | 0.125 | 0.199 |
| rPGP | Ed25519/X25519: decrypt | 0.083 | 0.126 |
| rPGP | Ed25519/X25519: decrypt with the session key | 0.037 | 0.118 |
| rPGP | share: encrypt for 5 users | 0.829 | 1.311 |

## How it was measured

- **What runs**: `crates/passbolt-sdk/examples/engine_bench.rs`, through the public API of the
  SDK (`crypto::decrypt_message`, `crypto::sign_and_encrypt`…), as the client calls it.
- **Data**: a JSON secret of 84 bytes, the keys of `tests/fixtures/keys` (`ada`: RSA-2048,
  `erin`: Ed25519 with an X25519 subkey). Their passphrases use the iterated and salted S2K of
  GnuPG (16,777,216 bytes hashed with SHA-256): each engine runs it once, in the warm-up run.
- **Runs**: one warm-up run, then 50 runs per operation, one at a time, on one thread.
- **Machine**: 2026-12-04, a Linux aarch64 virtual machine on Apple silicon (10 cores, 11 GB),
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
