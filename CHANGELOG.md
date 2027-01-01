# Change Log
All notable changes to this project will be documented in this file.
This project adheres to [Semantic Versioning](http://semver.org/).

## [Unreleased]
### Security
- OpenPGP.js engine: `rquickjs` 0.15, for the use-after-free bugs of the QuickJS that 0.14 bundles
  (RUSTSEC-2026-0709)
- The CLI and the packages are built on dependencies without the known vulnerabilities of the ones
  before: `rustls`, `rustls-webpki`, `webpki-roots`, `h2`, `tokio`, `url`, `cookie`, `time`,
  `curve25519-dalek`, `serde_json`, `anyhow`
- gopenpgp: a message signed by its own recipient no longer passes `crypto::decrypt_and_verify`
  when another signer is expected
- PB-57582: every decryption refuses a login challenge of the server, of GPGAuth or JWT
  (`CryptoError::LoginChallenge`; `DECRYPTION_FAILED` in JavaScript and PHP). Stored by another
  user as a secret shared with the victim, it was decrypted as any secret, and sent back to the
  attacker by a share or a group update. Only the login asks for it, with
  `crypto::decrypt_message_with` and `LoginChallenge::Allow`: a program that answers GPGAuth
  itself with `decryptMessage` must use the login of the SDK. Reported by Daniel López Gala,
  KINETICS AG
- rPGP: the expiry, the key flags and the preferences of a key are read from the signatures the
  key made on itself only. The certification of another key on a user id, which anyone can add
  to a public key and which is not verified when the key is read, could make a key read as
  expired or change what it is used for (in 0.1.16)
- rPGP: a signature counts only if its key may sign: not revoked, not expired when it signed,
  flagged to sign (a subkey bound to encrypt does not sign), over a hash other than MD5, SHA-1
  and RIPEMD-160, as OpenPGP.js decides
- WebAssembly: a session key whose PKCS#1 padding does not read is replaced by a random one, and
  the private key operation is no longer made a second time by rPGP: the message fails on its
  integrity check whatever the padding (Bleichenbacher)
- JavaScript: `decrypt` and `decryptWithPassword` given an empty list of `verificationKeys`
  refuse the message (`SIGNATURE_INVALID`) instead of returning it unverified; only an omitted
  argument asks for no verification
- WebAssembly: the hexadecimal text of the RSA secrets handed to the BigInts is wiped

### Fixed
- rPGP: `crypto::verify_cleartext` gives the text with LF line endings, whichever engine signed it
- crates.io: `passbolt-keepass` is published with the SDK and the CLI, as
  `<prefix>-passbolt-keepass`, at the version of the release. The CLI depended on it by its path
  alone, which crates.io refuses: the CLI could not be published
- `PassboltSdk::resume` (`PassboltSession.resume`) checks the passphrase it is given: a wrong
  one is `WrongPassphrase` (`WRONG_PASSPHRASE`) at once, not at the first secret
- Account recovery: a backup whose JSON escapes characters (the `/` of the domain) is read
- A session cache imported twice holds its pending session keys once
- `generate_key` refuses a key with neither name nor email; `generateKey` an invalid `date`,
  which gave a key created in 1970
- What was being decrypted while the client was locked (the shared metadata keys, the session
  keys) is no longer kept by the locked client
- `ProtectedSecret`: the fields of a secret the SDK does not show, and the values of its custom
  fields, are no longer copied into buffers that were not wiped
- `PassboltServer::public_settings`: an error that is not JSON (a proxy) is told with its status

### Added
- OpenPGP.js, gopenpgp and Sequoia have the operations only rPGP had:
  `crypto::decrypt_with_signatures`, `sign_cleartext`, `verify_cleartext`, `sign_detached`,
  `verify_detached`, `check_passphrase`, `OpenPgp::key_info` and `OpenPgp::change_passphrase`,
  which answered `CryptoError::Unsupported`
- Benchmark: OpenPGP.js 6.4.0, the first 6.x with post-quantum keys, against the 6.1.1 the SDK
  bundles and the 6.3.2 of the browser extension, natively and in V8 (`bench/openpgpjs`)
- `decrypt_secret_revisions` (`decryptSecretRevisions` in JavaScript): a history of secrets
  decrypted reading each of its writers from the server once, rather than once per revision
- WebAssembly: the RSA encryption of a session key on the BigInts of the JavaScript engine too
- WebAssembly: the RSA public key operations too (the signatures of messages, detached and
  cleartext signatures, the bindings checked when a key is read) on the BigInts of the JavaScript
  engine. Reading an RSA-4096 private key: 8.3 -> 2.6 ms
- WebAssembly: the RSA private key operations (decrypting a session key, signing) on the BigInts
  of the JavaScript engine, as OpenPGP.js makes them: the Chinese remainder theorem, blinding,
  the result checked. The service-worker build appends `passboltModPow` to compute them in one
  call. Measured against the OpenPGP.js the browser extension ships, decrypting with an RSA key
  is now as fast or faster (RSA 4096: 31.6 against 36.3 ms), where it was several times slower
- JavaScript: a `service-worker/` build in the npm package, rPGP only and without ES module
  imports (`wasm-bindgen --target no-modules`), for MV3 service workers that load scripts with
  `importScripts`; the OpenPGP.js engine of the binding is the `openpgpjs` feature (on by
  default)
- JavaScript: what the Rust SDK already did, on the session: roles and RBAC, the trust and
  the sharing of shared metadata keys, v5 metadata and session keys, the upgrade of v4
  resources, the history of secrets, account recovery for administrators and the invitation
  of users, and the import of CSV files
- JavaScript: `PrivateKey` and `PublicKey`, keys read once and unlocked once as the browser
  extension uses OpenPGP.js, and on rPGP `signAndEncrypt`, `decrypt`, `decryptWithSignatures`,
  `decryptKeepingSessionKey`, `decryptWithSessionKey`, `signDetached`, `verifyDetached`,
  `signCleartext`, `verifyCleartext`, `encryptWithPassword`, `decryptWithPassword`,
  `generateKey`, `certifyKey`, `keyCertifications`; `key.info()`, `publicKey()`,
  `changePassphrase()`, `revoke()`
- JavaScript: `PassboltSession.resume`, a session on the one the browser holds (the browser
  extension's), without a second login; `request` and `requestRaw` for the endpoints the SDK
  does not model; `lock`, `unlock`, `isLocked` and `setPassphraseProvider`;
  `exportSessionCache` and `importSessionCache` across MV3 service worker restarts. New error
  codes `LOCKED` and `MFA_CHALLENGE`
- Rust: `PassboltSdk::resume`, a client on the session another component opened (the browser
  extension): no GPGAuth login, the user of the session checked to own the private key by its
  fingerprint, locked without a passphrase; `AuthError::SessionExpired` when the server no
  longer knows the session. `export_session_cache` and `import_session_cache` carry what a
  client decrypted (shared metadata keys, session keys, those not saved yet) to the next one,
  as an MV3 service worker restarts
- Rust: the keys and messages the browser extension writes with OpenPGP.js, on rPGP whatever
  the engine: `crypto::generate_key` (`KeyGeneration`: RSA 3072/4096 or Ed25519 + Curve25519,
  a creation date, a passphrase or none), `public_key_of`, `revoke_key`, `certify_key` and
  `key_certifications` (`signAllUsers`, `verifyAllUsers`), `encrypt_with_password` and
  `decrypt_with_password`, `decrypt_with_signatures` (`SignatureCheck`: each signature, its
  issuer and whether one of the keys verifies it). Tested against the data of the extension
- `passbolt-keepass`: the KDBX 3.1 and 4 reader and writer of the CLI, as a library the CLI and
  the desktop application share. `kdbx::read` and `import::read` turn a file into the resources
  and folders the SDK imports; `export::export` writes decrypted resource views to any writer
  (`ExportReport`: the views skipped, the custom fields renamed). Its errors are
  `KeepassError`. The CLI behaves as before
- Rust: account recovery (Passbolt Pro), as the browser extension runs it.
  `get_account_recovery_policy` (`AccountRecoveryPolicy`) and `account_recovery_key_issues`;
  `get_account_recovery_requests` and `get_account_recovery_request`;
  `organization_recovery_key` (`OrganizationRecoveryKey`: the key of the policy, unlocked);
  `approve_account_recovery_request`, which checks the secret of the backup (server, user,
  current key, type) before it encrypts it for the key of the request, signed by the
  organization and the administrator, and `reject_account_recovery_request`;
  `account_recovery_user_setting`, `account_recovery_invitation_due` and
  `postpone_account_recovery_invitation`. Tested against the data of the browser extension
- Rust: the history of secrets (Passbolt 5.7). `get_secret_revisions` reads the revisions of a
  secret (`SecretRevision`, with its author and the user's encrypted copy),
  `decrypt_secret_revision` decrypts one into a `ProtectedSecret` and names the writer whose key
  signed it (`DecryptedSecretRevision`); an altered copy is refused, a passkey's too.
  `get_secret_revisions_settings`, `save_secret_revisions_settings`,
  `delete_secret_revisions_settings` (`SecretRevisionsSettings`)
- Rust: roles and RBAC, read: `get_roles`, `get_my_rbacs`, `get_rbacs` (`rbac::Rbac` with its
  `UiAction` or `Action` and its `ControlFunction`), `rbac::ui_action_control`
- Rust: shared metadata keys. `metadata_key_trust` (`MetadataKeyTrust`: the active key, the
  fingerprint trusted, whether the user's share is signed by them) and `trust_metadata_key`,
  to trust a new active key mid-session as the browser extension does (the share signed by the
  user, the metadata keys read again, no new login); `trusted_metadata_key`.
  `users_missing_metadata_keys` and `share_missing_metadata_keys` share the keys a user misses,
  signed when the administrator trusts them
- Rust: `decrypt_resource_secret_protected` and `decrypt_resource_secret_text_protected`: the
  secret wiped from memory when it is dropped (`resource::protected::ProtectedSecret`, its
  fields `SecretString`s). The decrypted bytes stay in a zeroized buffer, the text is moved out
  of it without a copy, the JSON is read without the whole-secret `serde_json::Value` the plain
  read makes. `SecretData` and the plain reads are unchanged
- Rust: key and signature primitives on rPGP: `crypto::sign_cleartext` and `verify_cleartext`,
  `sign_detached` and `verify_detached`, `crypto::check_passphrase`,
  `OpenPgp::change_passphrase` (same key, same fingerprint), `OpenPgp::key_info` (`KeyInfo`:
  fingerprint, key id, algorithm and size or curve, dates, user ids, revocation) and
  `KeyInfo::passbolt_issues`, the rules of the Passbolt server (`KeyIssue`). New `Engine`
  methods with a default answer, `CryptoError::Unsupported` (new), for the other engines
- Rust: MFA the client verifies itself (Yubikey, Duo, WebAuthn). `PassboltServer::start_login`
  stops at the MFA challenge (`LoginStep::MfaRequired`) with the providers the server offers, a
  session to verify one of them through, and `finish`. `PassboltSdk::report_mfa_providers`
  reports the challenges the client does not answer as `AuthError::MfaChallenge { providers }`
  (new); off by default, `MfaRequired` and `MfaUnsupported` as before
- Rust: `PassboltSdk::lock`, `unlock` and `is_locked`: forget the passphrase, the unlocked
  private key and what was decrypted with them without logging out, then unlock with the
  passphrase, checked without the network. A locked client fails what decrypts or signs with
  `AuthError::Locked` (new), or asks the `PassphraseProvider` set with
  `set_passphrase_provider`
- Rust: `PassboltServer`, a server before login: its public settings, its key, the proof that it
  holds it, then `login` through the same transport
- Rust: `PassboltSdk::request`, `request_raw` and `request_paginated`, to call an endpoint the SDK
  does not model with the session of the client: its CSRF token, its MFA handling, its errors.
  JSON or bytes of their own type (a file, a multipart form); the answer unwrapped or as sent.
  A path that leaves the server (absolute URL, another host, `/../`) is refused before anything
  is sent
- rPGP reads BZIP2-compressed messages, as GnuPG writes them for a key that puts BZIP2 first
  in its preferences, as the other engines already did (`pgp/bzip2`, `libbz2-rs-sys` in Rust)
- rPGP runs the operations of a private key that take milliseconds, its S2K until it is unlocked
  and RSA, on a pool of threads of the SDK, one per CPU, instead of on the thread that polls their
  future: an async executor is no longer blocked for the milliseconds of an RSA decryption. The
  others (an unlocked elliptic curve key, encryption) still run at once. No runtime needed; in
  WebAssembly, unchanged
- Rust: the `runtime` feature, parallel batch decryption (`decrypt_secrets_batch`) on tokio
  without the reqwest client of `native`, for a client that brings its own `HttpClient`. `native`
  turns it on and brings the same dependencies as before
- Passkeys, the `v5-passkey` resources of Passbolt 5.19: `passkey::passkeys_available` (the
  server lists the type), `passkey::find_passkeys` (by relying party id and allowed credential
  ids), `ResourceView::passkey()` (relying party, credential id, user handle, PRF support). As in
  the browser extension, the secret of a passkey is never disclosed: reading it is refused, lists
  and views leave it out, exports skip passkeys (`exchange::export::skipped_passkeys_count`). A
  passkey keeps what its website registered: updates change its name, URIs, description and icon
  only, and it cannot be created by hand
- The passkey authenticator, without network, byte for byte as the browser extension builds
  it: `passkey::authenticator` (ES256 credentials, "none" attestation, backed up, counter at
  zero, the PRF extension), `passkey::rp_id` (the relying party id an origin may use, with the
  Public Suffix List), `passkey::webauthn` (the WebAuthn JSON options of a website checked, the
  client data, the JSON answer with its extension outputs); `PasskeyError`
- `passkey::register_passkey`: a new passkey for the `navigator.credentials.create()` options of
  a website, kept as a personal passkey resource before the website gets its answer, refused for
  an account the website excludes or a website requiring a verified user the caller did not
  verify; `passkey::find_passkeys_for_request` and `passkey::authenticate_with_passkey`: the
  answer to `navigator.credentials.get()`, signed with the passkey the user chose, once its secret
  matches its resource
- Passkeys in every binding: `passkeys_available`, `find_passkeys_for_request`, `register_passkey`
  and `authenticate_with_passkey` on both FFI clients (options and answers as WebAuthn JSON
  strings, `PasskeyRegistration`, `PasskeyAuthentication`), `ResourceView.passkey`
  (`PasskeyMetadata`), `PassboltError.Passkey` with its `PasskeyErrorKind` (`PasskeyError` in
  Python and Ruby); `passkeysAvailable`, `findPasskeysForRequest`, `registerPasskey`,
  `authenticateWithPasskey` in JavaScript and PHP, with the `PASSKEY_*` error codes
- CLI: `passbolt passkey list`, `passkey register` and `passkey sign-in`, from the WebAuthn JSON
  options of a website; `--verify-user` asks the passphrase again
- Docs: the passkeys guide, `passbolt passkey`, the passkey methods and records of the API
  reference, a passkeys section with an example on the page of each language
- The passkey settings of the organization and the verification preference of the user, as the
  browser extension reads them: `passkey::settings` (`passkey_settings`,
  `passkey_verification_preference`, `set_passkey_verification_preference`), in every binding
  (`PasskeySettings`, `UserVerificationPolicy`, `VerificationPreference`), in JavaScript and PHP
  (`passkeySettings`, `passkeyVerificationPreference`, `setPasskeyVerificationPreference`), and
  `passbolt passkey settings` and `passkey preference`. Passkeys are available only while the
  `passkeyResourceTypes` plugin is enabled; a website requiring user verification accepts the
  session of a user who chose `non_strict` when the organization lets users choose
- `skills/passbolt-sdk/SKILL.md`: an agent skill for every language, with the principles to
  follow (look names up, read the error, verify the work) and how Passbolt data works
- Python docs: "Mistakes to avoid", the wrong then the right form of the calls agents got
  wrong in the benchmark (usernames as ids, a secret read on a `Resource`, a list filtered
  twice, the client out of its block, `tls_skip_verify` as text)
- Python: `login(tls_skip_verify=...)` takes 0, 1 and the text of an environment variable
  (`"1"`, `"true"`, `"0"`, `"false"`, ...) as well as a bool
- `ApiError::field_errors()`: the invalid fields of a 400 as `(path, message)` pairs
- CI checks the examples of `docs/sdk/python.md` (names and signatures, against the wheel) and
  of `android.md`, `swift.md` and `ruby.md` (methods and named arguments, against the bindings)
- `MfaMode` and `SdkConfig::mfa()`: the MFA mode read from its spellings, an unknown one being
  a `Config` error
- Python: `Client.login` and `AsyncClient.login` take `private_key_file`, the path of the key,
  and the armored key as `bytes` too
- Python: `async with passbolt.AsyncClient.login(...)` works without `await`
- Python docs: which exception for which failure, and a script that exits with a status for each
- Java: `ResourceQuery`, `ResourceViewQuery` and `UserQuery` name the filters of the lists
- `WrongPassphrase`: a passphrase that does not unlock the private key is told apart, on every
  OpenPGP engine: `AuthError::WrongPassphrase` at login and `CryptoError::WrongPassphrase` for a
  key given to a crypto function in Rust, `PassboltError.WrongPassphrase` in the bindings
  (`WrongPassphraseError` in Python and Ruby), `WRONG_PASSPHRASE` in JavaScript
- `list_resource_views` takes `favorites_only` and `owned_by_me`, as `list_resources` does, in every
  binding (`FavoritesOnly` and `OwnedByMe` in Go, `favoritesOnly()` and `ownedByMe()` on Java's
  `ResourceViewQuery`, `favoritesOnly` and `ownedByMe` in JavaScript)
- Python: `login` refuses the path of a key file given as the armored key, and names
  `private_key_file`
- Post-quantum OpenPGP ([RFC 9980](https://www.rfc-editor.org/rfc/rfc9980)), `pqc` feature: rPGP
  reads and writes ML-KEM and ML-DSA keys, v4 subkeys and v6 keys. `OpenPgp::rpgp_post_quantum()`
  writes messages for the ML-KEM subkey of each recipient that has one; by default, messages
  are written as today, readable by the browser extension. In the CLI (`--features pqc`):
  `--pqc`, `PASSBOLT_PQC` or `pqc = true`
- Signature verification: `crypto::decrypt_and_verify` decrypts and checks that a valid
  signature of one of the given keys covers the message, on every engine, else
  `CryptoError::Verify` (`SIGNATURE_INVALID` in JavaScript)
- `examples/engine_bench.rs`: the time of each OpenPGP operation on every engine built in
  (`cargo run --release -p passbolt-sdk --example engine_bench --features gopenpgp,sequoia,pqc`),
  with the post-quantum keys and mode, and the size of keys and messages
- Security docs in sections (`docs/security/`): secrets, network and server trust, OpenPGP
  engines (builds per target, maintenance, security of each engine), benchmark, post-quantum
  cryptography, tests
- PHP: the Composer package `switch-case/passbolt-sdk` (PHP 8.1+, FFI extension), on `passbolt-php`,
  a native library of the SDK called in JSON. `Passbolt\Session` has the methods of the JavaScript
  session; `Passbolt\Passbolt` encrypts, decrypts and generates secrets without one; every error is
  a `Passbolt\PassboltException` with the error code of JavaScript. Published to Packagist through
  `scadra/passbolt-sdk-php` (`PUBLISH_PHP`)
- The Sequoia OpenPGP engine on Nettle (`sequoia` feature, `OpenPgp::sequoia()`)
- FFI bindings: `openpgp_engine()`, the name of the OpenPGP engine of the native library
- LICENSE (AGPL-3.0), SECURITY.md, CONTRIBUTING.md and GitHub issue / pull request templates
- Passbolt license header on every Rust source file, checked by `scripts/license-headers.sh`
- SDK integration tests against an in-memory Passbolt API (`crates/passbolt-sdk/tests/it`)
- CLI: `passbolt tui`, a terminal UI to browse the folders and resources, search, copy the
  password, username, URI or TOTP code (cleared from the clipboard after 30 seconds; through the
  terminal, OSC 52, over SSH), show the password, and create, edit or delete a resource
- Password generator of the browser extension in the SDK and every binding: passwords from its
  character sets, passphrases of its EFF word list, PIN codes, the password policies of the
  organization (`get_password_policies`, `save_password_policies`), and the entropy and strength
  it shows; in the CLI, `passbolt generate [password|passphrase|pin]` and `--generate` on
  `create resource` and `update resource`
- FFI bindings: `AsyncPassboltClient`, the methods of `PassboltClient` awaited in each
  language's own way: coroutines in Python (`passbolt.AsyncClient`, `async with`), `suspend` in
  Kotlin, `async` in Swift, `Task` in C#, `CompletableFuture` in Java; Go and Ruby keep the
  blocking client. The Android AAR now depends on kotlinx-coroutines

### Fixed
- Rust (rPGP): a key certified by other keys (a shared metadata key the users signed, a
  GnuPG key signed by others) is read; only its own signatures are checked as self-signatures

### Deprecated
- Rust: `PassboltSdk::passphrase_arc`: its copies outlive `lock`; empty once locked

### Changed
- A read by id of a resource, folder, user or group that does not exist, or that the user
  cannot see, gives `NotFound` (`NotFoundError` in Python and Ruby, `NOT_FOUND` in JavaScript)
  naming what is missing, instead of an API error with status 404. `NotFound` messages read
  `Not found: <what>`
- The message of an API error ends with each invalid field and the server's reason, in Rust,
  in the `reason` of the bindings and in JavaScript:
  `Could not validate folder data. name: The name should not be empty.`
- A wrong passphrase was an `Auth` error at login and a `Crypto` error elsewhere: it is now
  `WrongPassphrase`. A `switch` over every case of `PassboltError` in Swift or Kotlin needs the
  new case
- An unknown resource type names the slugs the server has, and, when a resource of an unknown
  type is shared, its type id and the resource
- The bindings no longer export the records `ResourceQuery`, `FolderQuery` and `UserQuery`, which
  no method took: in Java, `ResourceQuery` and `UserQuery` are the builders of the lists, whose
  classes the generated records replaced, and the sources jar failed on the duplicate
- Java: `listResourceViews` takes four arguments; `ResourceViewQuery` names them
- CLI: an unknown `mfa_mode` still answers no MFA challenge, as in go-passbolt-cli, but prints a
  warning with the accepted modes first
- `Rpgp` is a struct with a mode: `Rpgp::default()` is the engine as it was
- The rPGP engine unlocks a private key once per passphrase, until its last handle is dropped,
  instead of running its S2K again for each decryption and signature: about 600 times faster
  with the test keys
- OpenPGP engines: the default engine is GopenPGP when the `gopenpgp` feature is built, else
  OpenPGP.js (`openpgpjs`, now a default feature), else rPGP. The released CLI binaries and the
  Python, Java, .NET, Ruby and Swift packages are built with GopenPGP; the Go module,
  JavaScript, Android (Go builds no C archive for it) and the static Linux CLI (musl, where the
  Go runtime crashes) use OpenPGP.js. In JavaScript, without the `openpgp` option, the SDK
  uses the OpenPGP.js 6.1.1 it bundles. `passbolt-cli` and `passbolt-ffi` get a `gopenpgp`
  feature. The GopenPGP engine runs operations in parallel
- Windows binaries and packages are built with MinGW (`x86_64-pc-windows-gnu`), which links
  GopenPGP: the CLI archive is now `passbolt-cli-<version>-x86_64-pc-windows-gnu.zip`
- CI runs the tests of the SDK and the bindings with the engine of the packages on every system
  they are built for (Linux x64, arm64 and musl, macOS arm64, Windows), and the Python, Java and .NET
  smoke tests on Windows; every smoke test encrypts and decrypts, and checks the engine
- Crate license changed from MIT to AGPL-3.0-or-later
- README follows the Passbolt repositories layout (license, about, contributing, credits)
- JavaScript SDK: methods with optional arguments take an options object (`listResourceViews({ search,
  withSecrets })`, `createUser({ username, firstName, lastName })`, `shareResource(id, { userIds,
  permissionType })`…), parameters are camelCase, errors are `PassboltError`s with a `code`
  (`isPassboltError`), `checkPasswordPwned` returns a `number`, and each session has its own
  `csrfTokenProvider`
- FFI bindings (breaking): the types lose their `Ffi` prefix (`Resource`, `LoginOptions`,
  `PassboltError`, `PassboltException` in Kotlin, Java and .NET); resource views are
  `ResourceView` records and resources are written from `NewResource` and `ResourceChanges`
  records, no longer JSON text; optional arguments and record fields have defaults;
  `share_resource` and `share_folder` take the permission type before the users and groups;
  `login_with_options` is gone, `login_with_config` takes its options
- SDK and bindings (breaking): `logout` returns the error of the server instead of ignoring it;
  the CLI warns and goes on
- Go module (breaking): option structs for the calls with optional arguments (`ListResources(nil)`,
  `ShareResource(id, passbolt.Share{…})`), Go initialisms (`ID`, `URL`, `URIs`), the generated
  plumbing unexported, `Call` and `Run` to give up waiting on a `context.Context`, and `Close`
  returns the error of the logout
- Java jar: `NewResourceBuilder`, `ResourceChangesBuilder`, `LoginOptionsBuilder` and
  `TotpDataBuilder`, with the defaults of the records
- Go module: package `passbolt` (it was `passbolt_ffi`), formatted with gofmt, and
  `PassboltClient.Close` for a `defer client.Close()`
- NuGet package: its types are public (they were all `internal`), the native libraries sit under
  `runtimes/<rid>/native` once, with the XML documentation and a readme
- Java jar: records are Java records, automatic module name `com.passbolt.sdk`
- Swift package: module `PassboltSDK` over `PassboltSDKFFI`, macOS 12, `Codable` records and errors
  with the Rust messages; the release assets are `PassboltSDK-<version>.zip` and
  `PassboltSDKFFI.xcframework.zip`
- Android AAR: the system cleaner frees the native objects from API 34
- Python package: `import passbolt`, with `passbolt.Client` (keyword options, `with`, views as
  dicts) and error classes under `passbolt.PassboltError`
- Ruby gem: `require "passbolt"`, with `Passbolt::Client` (keyword options, a block that logs out)
  and `rescue Passbolt::Error`; `require "passbolt_sdk"` still works

### Fixed
- Sharing with a username, an email or a group name instead of an id is refused before the
  request, with what to pass; the server answered a 400 that named no field
- `create_resource`: an unknown type, or one of a version the settings refuse, names only
  the types the server can create; the list had the v5 types the settings refuse
- Python: `tls_skip_verify` given as a string raises a `TypeError` naming it, not a bare
  `struct.error`; `AsyncClient.login()` opened with `with` says to use `async with`; reading
  `password` (or another secret) on a `Resource` names `get_resource_view`
- Python: importing the package no longer prints a `SyntaxWarning` (an invalid escape in the
  generated docstring of `mask_char4`); CI compiles the installed package with warnings as errors
