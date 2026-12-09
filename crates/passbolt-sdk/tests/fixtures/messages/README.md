# Test-only OpenPGP messages

Messages in the AEAD containers the client reads but does not write, encrypted for `erin`
(`keys/erin_public.asc`) by OpenPGP.js with `tests/interop/encrypt.mjs`. Each holds
`line one\nline two`.

| Message               | Container                                                  | Cipher, mode |
|-----------------------|------------------------------------------------------------|--------------|
| `erin_seipd_v2.asc`   | PKESK v6 + SEIPD v2 (RFC 9580)                             | AES-256, GCM |
| `erin_gnupg_aead.asc` | PKESK v3 + the encrypted data packet GnuPG writes (tag 20) | AES-128, OCB |

To write them again:

```sh
jq -n --rawfile key crates/passbolt-sdk/tests/fixtures/keys/erin_private.asc \
  '{text: "line one\nline two", container: "seipd_v2", private_key: $key, passphrase: "erin-passphrase"}' \
  | node tests/interop/encrypt.mjs | jq -j .message
```

## Compressed by GnuPG

Messages GnuPG 2.4.7 compressed, encrypted for `erin` (public key only, no signature). Each holds
`line one\nline two`. Passbolt clients write uncompressed messages (OpenPGP.js 6 by default, the
server does not ask for compression); GnuPG compresses with the first algorithm of the
recipient's preferences, ZLIB for the keys it generates, BZIP2 for a key that puts it first.

| Message                 | Compression |
|-------------------------|-------------|
| `erin_gnupg_zlib.asc`   | ZLIB (2)    |
| `erin_gnupg_bzip2.asc`  | BZIP2 (3)   |

To write them again, `zlib` or `bzip2`:

```sh
export GNUPGHOME=$(mktemp -d)
gpg --import crates/passbolt-sdk/tests/fixtures/keys/erin_public.asc
printf 'line one\nline two' \
  | gpg --batch --trust-model always --compress-algo bzip2 -r erin -a -e
```
