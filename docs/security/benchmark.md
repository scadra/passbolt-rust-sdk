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

## Post-quantum keys

The keys of `tests/fixtures/keys`: `erin` (Ed25519/X25519, as Passbolt keys are today),
`frank` (the same v4 key with an ML-KEM-768 + X25519 subkey) and `grace` (v6,
ML-DSA-65 + Ed25519, ML-KEM-768 + X25519). On rPGP, in its classical and post-quantum modes:
the classical mode writes for frank's X25519 subkey, the post-quantum mode for its ML-KEM one.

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
  title "rPGP, decrypt a secret (ms, lower is better)"
  x-axis ["Ed25519/X25519 · 0.076 ms", "v4 + ML-KEM, classical mode · 0.077 ms", "v4 + ML-KEM, post-quantum mode · 0.143 ms", "v6 ML-DSA, ML-KEM · 0.148 ms"]
  y-axis "Median (ms)" 0 --> 0.2
  bar [0.076, 0.077, 0.143, 0.148]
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
  title "rPGP, sign and encrypt a secret (ms, lower is better)"
  x-axis ["Ed25519/X25519 · 0.111 ms", "v4 + ML-KEM, classical mode · 0.111 ms", "v4 + ML-KEM, post-quantum mode · 0.165 ms", "v6 ML-DSA, ML-KEM · 1.02 ms"]
  y-axis "Median (ms)" 0 --> 1.2
  bar [0.111, 0.111, 0.165, 1.02]
```

```mermaid
---
config:
  xyChart:
    height: 210
  themeVariables:
    xyChart:
      plotColorPalette: "#d40101"
---
xychart-beta horizontal
  title "Signed secret, armored (bytes, lower is better)"
  x-axis ["Ed25519/X25519 · 557 B", "v4 + ML-KEM, post-quantum mode · 2,020 B", "v6 ML-DSA, ML-KEM · 6,655 B"]
  y-axis "Bytes" 0 --> 7000
  bar [557, 2020, 6655]
```

```mermaid
---
config:
  xyChart:
    height: 210
  themeVariables:
    xyChart:
      plotColorPalette: "#d40101"
---
xychart-beta horizontal
  title "Public key, armored (bytes, lower is better)"
  x-axis ["Ed25519/X25519 · 628 B", "v4 + ML-KEM · 2,464 B", "v6 ML-DSA, ML-KEM · 18,548 B"]
  y-axis "Bytes" 0 --> 20000
  bar [628, 2464, 18548]
```

The v6 key on the two engines of the SDK that read it (the bundled OpenPGP.js 6.1.1 does not, see
[OpenPGP.js 6.4.0](#openpgpjs-640); Sequoia on Nettle cannot check its ML-DSA signatures):

| v6 ML-DSA-65, ML-KEM-768 | GopenPGP | rPGP |
|---|---:|---:|
| Read the private key | 0.365 | 0.819 |
| Encrypt | 0.319 | 0.154 |
| Sign and encrypt | 1.01 | 1.06 |
| Decrypt | 0.316 | 0.155 |
| Decrypt and verify | 0.683 | 0.354 |

- **ML-KEM costs about 0.07 ms more** than X25519 to encrypt or decrypt: twice the time, still
  well under a millisecond.
- **ML-DSA signs in about 1 ms** on both engines, ten times Ed25519, and checks in about 0.2 ms
  on rPGP.
- **Size is the real cost**: each ML-KEM recipient adds about 1.5 KB to a secret, an ML-DSA
  signature about 4.7 KB, and a v6 public key weighs 18.5 KB, 30 times an Ed25519 one. A secret
  shared with 100 users in the post-quantum mode weighs about 150 KB more.

See [Post-quantum cryptography](post-quantum.md) for what each mode writes and who reads it.

## OpenPGP.js 6.4.0

[OpenPGP.js 6.4.0](https://github.com/openpgpjs/openpgpjs/releases/tag/v6.4.0) (2026-12-28) is the
first 6.x to read and write post-quantum keys: ML-KEM-768 + X25519 and ML-DSA-65 + Ed25519. The SDK
still bundles 6.1.1: [what an upgrade needs](openpgp-engines.md#upgrade-openpgpjs-to-640).

### In the SDK, on QuickJS

Natively, where the SDK embeds OpenPGP.js. For the v4 key with an ML-KEM subkey, 6.1.1 writes for the
X25519 subkey and 6.4.0 for the ML-KEM one.

```mermaid
---
config:
  xyChart:
    height: 350
  themeVariables:
    xyChart:
      plotColorPalette: "#d40101"
---
xychart-beta horizontal
  title "OpenPGP.js in QuickJS, decrypt a secret (ms, lower is better)"
  x-axis ["RSA-2048, 6.1.1 · 11.9 ms", "RSA-2048, 6.4.0 · 15.6 ms", "Ed25519/X25519, 6.1.1 · 30.7 ms", "Ed25519/X25519, 6.4.0 · 32.8 ms", "v4 + ML-KEM, 6.1.1 · 31.2 ms", "v4 + ML-KEM, 6.4.0 · 80.8 ms"]
  y-axis "Median (ms)" 0 --> 100
  bar [11.9, 15.6, 30.7, 32.8, 31.2, 80.8]
```

| Operation | 6.1.1 | 6.4.0 | Change |
|---|---:|---:|---:|
| RSA-2048: read the private key | 0.861 | 0.908 | +5% |
| RSA-2048: encrypt | 0.990 | 1.21 | +22% |
| RSA-2048: sign and encrypt | 34.4 | 46.1 | +34% |
| RSA-2048: decrypt | 11.9 | 15.6 | +31% |
| RSA-2048: decrypt and verify | 13.4 | 17.2 | +28% |
| Ed25519/X25519: read the private key | 0.857 | 0.850 | -1% |
| Ed25519/X25519: encrypt | 59.8 | 62.5 | +4% |
| Ed25519/X25519: sign and encrypt | 113.0 | 119.4 | +6% |
| Ed25519/X25519: decrypt | 30.7 | 32.8 | +7% |
| Ed25519/X25519: decrypt and verify | 138.2 | 142.8 | +3% |
| v4 Ed25519, X25519 + ML-KEM-768: read the private key | 1.59 | 1.56 | -2% |
| v4 Ed25519, X25519 + ML-KEM-768: encrypt | 62.3 | 110.6 | +78% |
| v4 Ed25519, X25519 + ML-KEM-768: sign and encrypt | 112.1 | 168.3 | +50% |
| v4 Ed25519, X25519 + ML-KEM-768: decrypt | 31.2 | 80.8 | +159% |
| v4 Ed25519, X25519 + ML-KEM-768: decrypt and verify | 137.0 | 196.5 | +43% |
| Share: encrypt for 5 users | 63.1 | 65.9 | +4% |

- **RSA is about 30% slower** to decrypt and to sign. It is not the post-quantum code: 6.3.2, which
  has none, already decrypts more slowly in V8, below.
- **ML-KEM works**, in 81 ms to decrypt against 0.12 ms for rPGP in the post-quantum mode, in the
  same run: its arithmetic runs in QuickJS, without a JIT.
- **The v6 key is not usable natively.** OpenPGP.js 6.4.0 reads it, but unlocks it with Argon2, which
  it runs in WebAssembly: QuickJS has none.

### In a JavaScript engine, as the browser extension

The same engine code, on the browser build of OpenPGP.js in V8: what the SDK does in JavaScript, and close
to what the extension pays. 6.3.2 is the version of the browser extension 5.19.

```mermaid
---
config:
  xyChart:
    height: 420
  themeVariables:
    xyChart:
      plotColorPalette: "#d40101"
---
xychart-beta horizontal
  title "OpenPGP.js in V8, decrypt a secret (ms, lower is better)"
  x-axis ["RSA-2048, 6.1.1 · 5.14 ms", "RSA-2048, 6.3.2 · 6.38 ms", "RSA-2048, 6.4.0 · 6.52 ms", "Ed25519/X25519, 6.1.1 · 1.89 ms", "Ed25519/X25519, 6.3.2 · 1.00 ms", "Ed25519/X25519, 6.4.0 · 0.962 ms", "v4 + ML-KEM, 6.4.0 · 1.42 ms", "v6 ML-DSA, ML-KEM, 6.4.0 · 1.73 ms"]
  y-axis "Median (ms)" 0 --> 8
  bar [5.14, 6.38, 6.52, 1.89, 1.00, 0.962, 1.42, 1.73]
```

| Operation | 6.1.1 | 6.3.2 | 6.4.0 |
|---|---:|---:|---:|
| RSA-2048: read the private key | 0.295 | 0.291 | 0.269 |
| RSA-2048: encrypt | 0.587 | 0.694 | 0.620 |
| RSA-2048: sign and encrypt | 2.11 | 2.31 | 2.10 |
| RSA-2048: decrypt | 5.14 | 6.38 | 6.52 |
| RSA-2048: decrypt and verify | 5.52 | 7.22 | 7.30 |
| Ed25519/X25519: read the private key | 0.414 | 0.425 | 0.423 |
| Ed25519/X25519: encrypt | 2.35 | 1.04 | 1.15 |
| Ed25519/X25519: sign and encrypt | 3.21 | 1.71 | 1.87 |
| Ed25519/X25519: decrypt | 1.89 | 1.00 | 0.962 |
| Ed25519/X25519: decrypt and verify | 2.42 | 1.63 | 1.45 |
| v4 Ed25519, X25519 + ML-KEM-768: read the private key | 0.480 | 0.482 | 0.560 |
| v4 Ed25519, X25519 + ML-KEM-768: encrypt | 2.42 | 1.09 | 1.47 |
| v4 Ed25519, X25519 + ML-KEM-768: sign and encrypt | 3.39 | 1.72 | 2.08 |
| v4 Ed25519, X25519 + ML-KEM-768: decrypt | 1.64 | 0.959 | 1.42 |
| v4 Ed25519, X25519 + ML-KEM-768: decrypt and verify | 2.14 | 1.55 | 1.96 |
| v6 ML-DSA-65, ML-KEM-768: read the private key | not read | not read | 0.478 |
| v6 ML-DSA-65, ML-KEM-768: encrypt | not read | not read | 1.64 |
| v6 ML-DSA-65, ML-KEM-768: sign and encrypt | not read | not read | 9.97 |
| v6 ML-DSA-65, ML-KEM-768: decrypt | not read | not read | 1.73 |
| v6 ML-DSA-65, ML-KEM-768: decrypt and verify | not read | not read | 5.12 |
| Share: encrypt for 5 users | 3.19 | 1.83 | 1.85 |

- **X25519 is twice as fast** since 6.2, which runs it on WebCrypto. Sharing a secret with 5 users
  drops from 3.2 to 1.9 ms.
- **RSA decryption is about 25% slower** than in 6.1.1, in 6.3.2 as in 6.4.0.
- **ML-KEM adds 0.5 to 0.8 ms** to a decryption, depending on the post-quantum key.
- **ML-DSA is the slow part**: 10 ms to sign and encrypt, and about 3.4 ms more to check a signature.
  It is paid once per secret: a thousand secrets take seconds.

### Post-quantum, against the native engines

| v6 ML-DSA-65, ML-KEM-768 | GopenPGP | rPGP | OpenPGP.js 6.4.0 in V8 |
|---|---:|---:|---:|
| Read the private key | 0.254 | 0.586 | 0.478 |
| Encrypt | 0.239 | 0.137 | 1.64 |
| Sign and encrypt | 0.615 | 0.653 | 9.97 |
| Decrypt | 0.226 | 0.123 | 1.73 |
| Decrypt and verify | 0.568 | 0.280 | 5.12 |

The messages have the size the other engines give them: 1,902 bytes for a secret, 6,700 once signed.

### How it was measured

- **Machine**: 2026-12-30, Linux x86_64 (WSL 2) on an AMD Ryzen 9 3950X, 8 threads given to the
  benchmark, Rust 1.100.1, Go 1.25.14. Not the machine of the other sections: compare within this
  one only.
- **Runs**: the median of three passes. A pass is 50 runs per operation natively, 500 in V8, after a
  warm-up run; the versions take turns natively. The machine was in use: passes of one operation
  differ by up to 30% in V8, so read nothing into smaller gaps there.
- **Natively**: `examples/engine_bench.rs`, once with the bundled 6.1.1 and once with the
  `openpgp.min.js` of 6.4.0 in `crates/passbolt-sdk/vendor/openpgpjs`.
- **In V8**: Node.js 26.13.1, `bench/openpgpjs`, with `BENCH_ITERATIONS=500`.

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
  `erin`: Ed25519 with an X25519 subkey, `frank`: the same with an ML-KEM-768 subkey, `grace`:
  v6 ML-DSA-65 with an ML-KEM-768 subkey, its passphrase on Argon2). Their passphrases use the iterated and salted S2K of
  GnuPG (16,777,216 bytes hashed with SHA-256): each engine runs it once, in the warm-up run.
- **Runs**: one warm-up run, then 50 runs per operation, one at a time, on one thread. The
  GopenPGP rows of the v4 key with an ML-KEM subkey come from a second run, once GopenPGP wrote
  for its classical subkey as the other engines.
- **Machine**: 2026-12-07, a Linux aarch64 virtual machine on Apple silicon (10 cores, 11 GB),
  Rust 1.99.1, Go 1.25.4, release profile (`opt-level = 3`, LTO).
- **Versions**: GopenPGP 3.5.2, OpenPGP.js 6.1.1 in QuickJS, Sequoia 2.4.2 on Nettle 3.10,
  rPGP 0.21.0 with its `pqc` feature (RustCrypto `ml-kem` 0.2, `ml-dsa` 0.0.4).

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
   cargo run --release -p passbolt-sdk --example engine_bench --features gopenpgp,sequoia,pqc
   ```

   Without the features, it compares rPGP and OpenPGP.js only; `pqc` adds rPGP in the
   post-quantum mode (`rpgp-pqc`). An engine that cannot use the keys of a user skips them, and
   says so on stderr. Set `BENCH_ITERATIONS` to change
   the number of runs (default 50).

3. Read the Markdown tables it prints, times then sizes:

   ```text
   50 runs per operation, on linux aarch64

   | Engine | Operation | Median (ms) | p95 (ms) |
   |---|---|---:|---:|
   | rpgp | RSA-2048: read the private key | 0.197 | 0.211 |
   ```

To time OpenPGP.js in a JavaScript engine, on several of its versions, see
[`bench/openpgpjs`](https://github.com/scadra/passbolt-rust-sdk/blob/master/bench/openpgpjs/README.md).

## Related

- [OpenPGP engines](openpgp-engines.md): what each engine builds on and guarantees.
- [Post-quantum cryptography](post-quantum.md): what each mode writes, and who reads it.
