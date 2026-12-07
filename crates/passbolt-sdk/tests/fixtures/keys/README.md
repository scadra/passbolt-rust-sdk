# Test-only OpenPGP keys

Do not use these keys outside the test suite.

| Key      | Passphrase         | Used as                                |
|----------|--------------------|----------------------------------------|
| ada      | `ada-passphrase`   | logged-in user                         |
| betty    | `betty-passphrase` | second user                            |
| carol    | `carol-passphrase` | group member                           |
| erin     | `erin-passphrase`  | ECC user (Ed25519 + Curve25519 subkey) |
| frank    | `frank-passphrase` | v4 user with a post-quantum subkey     |
| grace    | `grace-passphrase` | v6 post-quantum user                   |
| server   | none               | server identity                        |
| metadata | none               | shared v5 metadata key                 |

All but `erin`, `frank` and `grace` are RSA-2048 keys whose primary key also encrypts.

The post-quantum keys ([RFC 9980](https://www.rfc-editor.org/rfc/rfc9980)) were generated with
rPGP 0.21 (`pqc` feature, `SecretKeyParamsBuilder`):

- `frank`: a v4 key as Passbolt keys are today, Ed25519 primary key with a Curve25519 subkey, and
  an ML-KEM-768+X25519 subkey (algorithm 35) next to it. Iterated and salted S2K (SHA-256,
  16,777,216 bytes), as `erin`.
- `grace`: a v6 key, ML-DSA-65+Ed25519 primary key (algorithm 30) and ML-KEM-768+X25519 subkey,
  asking for SEIPD v2 (AES-256 OCB). Argon2 S2K (t=3, p=4, 64 MiB), the default of v6 keys.

`erin_seipd_v2_public.asc` is `erin` with the preferences OpenPGP.js writes when it asks for SEIPD
v2 (features, AES-256/GCM first): the same key, rewritten with `openpgp.reformatKey` and
`config: { aeadProtect: true }` from `tests/interop`.

Copied from the Passbolt server test data (`passbolt_api`), to check that the client refuses
to encrypt for keys the browser extension refuses:

| Key                          | Server file                                                          | State                                         |
|------------------------------|----------------------------------------------------------------------|-----------------------------------------------|
| `expired_public.asc`         | `plugins/PassboltDev/TestData/config/gpg/lynne_public_expired.key`   | expired on 2018-05-02                         |
| `expired_primary_public.asc` | `tests/Fixture/OpenPGP/PublicKeys/expired_but_subkey_isnt_public.key` | primary key expired, subkey without expiry    |
| `revoked_public.asc`         | `tests/Fixture/OpenPGP/PublicKeys/rsa4096_revoked_public.key`        | revoked                                       |
| `revoked_subkey_public.asc`  | `tests/Fixture/OpenPGP/PublicKeys/revoked_subkey.key`                | its only encryption subkey revoked            |
