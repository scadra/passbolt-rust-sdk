---
title: Rust
sidebar_position: 2
---

# Rust

Use the `passbolt-sdk` crate to log in to Passbolt and read, write and share secrets from async Rust.

## Installation

The crate is published on crates.io as `switch-case-passbolt-sdk` and imported as `passbolt_sdk`.
It needs Rust 1.88 or later.

```toml title="Cargo.toml"
[dependencies]
passbolt-sdk = { package = "switch-case-passbolt-sdk", version = "0.1", features = ["native", "totp"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
secrecy = "0.10"
```

| Feature | Default | Description |
|---|---|---|
| `native` | Yes | The reqwest HTTP client, `NativeHttpClient`; turns on `runtime`. |
| `runtime` | No | Batch decryption in parallel on tokio (`decrypt_secrets_batch`), without the HTTP client. Needs a tokio runtime. |
| `totp` | No | TOTP codes for MFA. |
| `full` | No | `native` and `totp`. |

:::note
Without `native`, implement the `HttpClient` trait over your own transport, as `passbolt-wasm`
does over `fetch`. Add `runtime` to keep parallel batch decryption; without it,
`decrypt_secret_texts_batch` decrypts one secret after the other.
:::

## Initialize

Build an `SdkConfig` and an HTTP client, then call `PassboltSdk::login`. `logout` ends the
session on the server.

```rust
use passbolt_sdk::{NativeHttpClient, NativeHttpConfig, OpenPgp, PassboltSdk, SdkConfig};
use secrecy::SecretString;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = SdkConfig {
        server_url: "https://passbolt.example.com".into(),
        private_key_armored: std::fs::read_to_string("private.asc")?,
        passphrase: SecretString::from(std::env::var("PASSBOLT_PASSPHRASE")?),
        mfa_mode: "none".into(),
        mfa_totp_token: String::new(),
        mfa_totp_offset: 0,
        mfa_retrys: 3,
        tls_skip_verify: false,
        tls_client_cert: String::new(),
        tls_client_private_key: String::new(),
        proxy: String::new(),
        // The armored key and fingerprint saved when pinning; empty for none.
        server_public_key: String::new(),
        metadata_key_fingerprint: String::new(),
        server_verify_enc_token: String::new(),
        server_verify_token: String::new(),
        openpgp: OpenPgp::default(),
    };
    let http = NativeHttpClient::new(&NativeHttpConfig {
        tls_skip_verify: false,
        client_cert_pem: None,
        client_key_pem: None,
        proxy_url: None,
        resolve: Vec::new(),
        timeout: Some(std::time::Duration::from_secs(60)),
    })?;
    let client = PassboltSdk::login(http, &config, None, 3).await?;

    // Use the client here.

    client.logout().await?;
    Ok(())
}
```

`SdkConfig` zeroizes the key and the passphrase when dropped.

## Login options

`PassboltSdk::login(http, &config, mfa_provider, max_attempts)` takes:

| Parameter | Type | Description |
|---|---|---|
| `http` | `impl HttpClient` | The transport: `NativeHttpClient`, or your own. |
| `config` | `&SdkConfig` | Server, key, passphrase, MFA, TLS and pinned keys. |
| `mfa_provider` | `Option<Box<dyn MfaProvider>>` | An `MfaProvider`, whose `get_totp_code` returns the code to send. |
| `max_attempts` | `u32` | The number of MFA attempts. |

The fields of `SdkConfig` beyond the credentials:

| Field | Description |
|---|---|
| `mfa_mode` | `"interactive-totp"`, `"noninteractive-totp"` (also spelt `"non-interactive-totp"`) or `"none"`. `config.mfa()` reads it as an `MfaMode`, and fails for any other value. |
| `mfa_totp_token`, `mfa_totp_offset`, `mfa_retrys` | The TOTP secret, its time offset and the number of retries. |
| `tls_skip_verify`, `tls_client_cert`, `tls_client_private_key`, `proxy` | TLS and proxy settings. |
| `server_public_key`, `metadata_key_fingerprint` | The keys pinned with `auth::fetch_server_key`; empty for none. |
| `openpgp` | The OpenPGP engine that reads keys and writes messages. |

`NativeHttpConfig` sets the transport: `tls_skip_verify`, `client_cert_pem` and `client_key_pem`
for mTLS, `proxy_url`, `resolve` (host names pinned to an address, like `curl --resolve`), and
`timeout` for the whole request (`None` waits forever).

## Before login

`PassboltServer` reads what a client needs before the user gives a passphrase, then logs in
through the same transport, its cookies included.

```rust
use passbolt_sdk::{OpenPgp, PassboltServer};

let server = PassboltServer::new(http, "https://passbolt.example.com")?;
let settings = server.public_settings().await?;
let (fingerprint, server_key) = server.server_key(&OpenPgp::default()).await?;
// Once pinned: the server proves it holds the private key of `server_key`.
let user_key = OpenPgp::default().parse_private_key(&armored_private_key)?;
server.verify(&user_key, &server_key).await?;

let client = server.login(&config, None, 3).await?;
```

## MFA the client verifies itself

The SDK answers TOTP with an `MfaProvider`, and nothing else: Yubikey, Duo and WebAuthn need the
user, which is the client's part. The SDK detects the challenge and tells which providers the
server offers; the client verifies one with the session of the SDK, then goes on.

At login, `PassboltServer::start_login` stops at the challenge instead of failing:

```rust
use passbolt_sdk::{LoginStep, RequestMethod};
use serde_json::{json, Value};

let client = match server.start_login(&config, None, 3).await? {
    LoginStep::LoggedIn(client) => client,
    LoginStep::MfaRequired(pending) => {
        // pending.providers(): ["totp", "yubikey", ...]: ask the user for one.
        let _: Value = pending
            .request(RequestMethod::Post, "/mfa/verify/yubikey.json", Some(&json!({"hotp": otp})))
            .await?;
        pending.finish().await?
    }
    _ => unreachable!(),
};
```

After login, once the MFA cookie expires, a client that does not answer the challenge fails with
`AuthError::MfaRequired`, or `AuthError::MfaUnsupported` when TOTP is not offered. With
`client.report_mfa_providers(true)` (on after `start_login`), both are
`AuthError::MfaChallenge { providers }` instead. Once the client verified MFA through the same
session (`client.request(RequestMethod::Post, "/mfa/verify/...", ...)`), the call that failed
succeeds when made again, without a new login. A TOTP `MfaProvider` still answers the challenges
it can.

## Lock and unlock

`lock` forgets the passphrase, the unlocked private key and what was decrypted with them (the
shared metadata keys, the session keys); the session on the server stays. Until `unlock`, an
operation that decrypts or signs fails with `AuthError::Locked`; reading what needs no decryption
goes on working. `unlock` checks the passphrase against the private key, without the network:
`CryptoError::WrongPassphrase` leaves the client locked.

```rust
client.lock();
assert!(client.is_locked());
client.unlock(SecretString::from(passphrase)).await?;
```

A `PassphraseProvider`, set with `set_passphrase_provider`, is asked for the passphrase when a
locked client needs it, as an interactive client asks the user; the passphrase it gives unlocks
the client. Operations already running when `lock` is called keep the copies they took until
they end. `passphrase_arc` is deprecated: its copies outlive `lock`, and it returns an empty
passphrase once the client is locked.

## Read resources

`resource::list::list_resources` returns the resource views, with the names of v5 resources
decrypted. Pass `Some(workers)` as the last argument to decrypt the secrets too.

`decrypt_resource_secret_protected` and `decrypt_resource_secret_text_protected` read a secret
as `decrypt_resource_secret` and `decrypt_resource_secret_text` do, its fields wiped from memory
when it is dropped (`ProtectedSecret`, fields of `secrecy::SecretString`): see
[Secrets in memory](../security/secrets.md#protected-secrets).

### Search your resources

```rust
use passbolt_sdk::resource::list::list_resources;
use passbolt_sdk::ResourceQuery;

let query = ResourceQuery {
    search: Some("github".into()),
    ..Default::default()
};
for view in list_resources(&client, query, &[], None).await? {
    println!("{}  {}  {}", view.id, view.name, view.username);
}
```

## Create and share resources

Use the functions of the `resource` modules:

- `resource::create::create_resource(&client, &NewResource)`
- `resource::update::update_resource(&client, id, &ResourceChanges)`
- `resource::share` to share a resource.

## Passkeys

Register a passkey with a website and sign in with it, from the WebAuthn options the website gives in their JSON form; the answer is the JSON `navigator.credentials` resolves to. The secret of a passkey never leaves the SDK. See [passkeys](../guides/passkeys.md).

### Register a passkey, then sign in

```rust
use passbolt_sdk::passkey::{authenticate_with_passkey, find_passkeys_for_request, register_passkey};
use passbolt_sdk::passkey::webauthn::{CreationOptions, RequestOptions};

let options: CreationOptions = serde_json::from_str(creation_options_json)?;
let registration = register_passkey(&client, origin, &options, None, true).await?;
send_to_website(&serde_json::to_string(&registration.response)?);

let options: RequestOptions = serde_json::from_str(request_options_json)?;
let choices = find_passkeys_for_request(&client, origin, &options).await?;
let authentication =
    authenticate_with_passkey(&client, origin, &options, Some(&choices[0].id), false).await?;
send_to_website(&serde_json::to_string(&authentication.response)?);
```

## Shared metadata keys

v5 shared metadata is encrypted for the active shared metadata key. A client trusts one key,
by its fingerprint (`SdkConfig.metadata_key_fingerprint` at login): when the server changes the
active key, writing shared metadata fails with `CryptoError::UntrustedMetadataKey` until the user
confirms the new key, as the browser extension asks them.

```rust
if let Some(trust) = client.metadata_key_trust().await? {
    if !trust.trusted {
        // Show trust.fingerprint (and trust.trusted_fingerprint, the one trusted so far);
        // once the user confirms it:
        client.trust_metadata_key(&trust.fingerprint).await?;
    }
}
```

`trust_metadata_key` signs the user's share of the key with their key, as the browser extension
does (`signed_by_you`: the user trusted it, in any client), writes shared metadata for it from now
on, and reads the metadata keys again; no new login. It refuses a fingerprint that is not the
active key's. `trusted_metadata_key` gives the fingerprint trusted now.

An administrator shares the keys a user misses: `users_missing_metadata_keys` lists them, and
`share_missing_metadata_keys(user_id)` decrypts each from the administrator's share, checks it,
encrypts it for the user, signed when the administrator trusts it.

## Keys and signatures

The `crypto` module holds the key and signature operations a client needs, so that it does not
depend on an OpenPGP crate itself. rPGP has them; another engine answers
`CryptoError::Unsupported`.

```rust
use passbolt_sdk::crypto::{self, OpenPgp, Signer};

let openpgp = OpenPgp::rpgp();
let key = openpgp.parse_private_key(&armored_private_key)?;
let signer = Signer { key: &key, passphrase: &passphrase };

// Signatures without encryption: in the clear, or apart from the data.
let signed = crypto::sign_cleartext("text", &signer).await?;
let text = crypto::verify_cleartext(&signed, &[&public_key]).await?;
let signature = crypto::sign_detached(&data, &signer).await?;
crypto::verify_detached(&data, &signature, &[&public_key]).await?;

// What a key is, and what Passbolt refuses in it (`true`: its strict rules).
let info = openpgp.key_info(&armored_key)?;
let issues = info.passbolt_issues(false); // [KeyIssue::Expired, ...], empty when accepted

// Its passphrase: checked without a session, or changed (same key, same fingerprint).
crypto::check_passphrase(&key, &passphrase).await?;
let relocked = openpgp.change_passphrase(&armored_private_key, &passphrase, &new_passphrase).await?;
```

`KeyInfo` gives the fingerprint, the key id, the algorithm with its size (RSA) or curve, the
creation and expiry dates, the user ids, whether the key is revoked, private, locked with a
passphrase, and whether a message can be written for it. `passbolt_issues` follows the rules of
the Passbolt server: an RSA key of 2048, 3072 or 4096 bits (3072 or 4096 with the strict rules,
which also refuse DSA and ElGamal), neither created in the future, expired, revoked nor expiring;
a private key locked; a key that can be encrypted for. A refused verification is
`CryptoError::Verify`, a wrong passphrase `CryptoError::WrongPassphrase`.

## Roles and RBAC

`get_roles` reads the roles; `get_my_rbacs` the rules of the role of the current user,
`get_rbacs` those of every role (an administrator's view), each with its action: an action of
the interface (`UiAction`, such as `Users.viewWorkspace`) or of the API (`Action`), and its
`ControlFunction` (`Allow`, `Deny`, `AllowIfGroupManagerInOneGroup`).
`rbac::ui_action_control(&rules, "Folders.use")` finds the control of an interface action;
`None` when no rule names it. What a client makes of the rules is its own.

## Secret history

On a server with the history of secrets (Passbolt 5.7), `get_secret_revisions(resource_id,
true)` reads the revisions of a secret, newest first, with their author and the user's
encrypted copy (the server logs it as an access to the secret). `decrypt_secret_revision`
decrypts a copy into a `ProtectedSecret`, wiped on drop, and names the user whose key signed it
among those who wrote it (`signed_by`; `None` when none of them did). A copy altered on the
server fails to decrypt, and the revision of a passkey is refused as its secret is.
`decrypt_secret_revisions` decrypts a whole history, reading each of its writers from the
server once, and gives a result per revision.
`get_secret_revisions_settings`, `save_secret_revisions_settings` and
`delete_secret_revisions_settings` handle how many revisions the server keeps.

```rust
for revision in client.get_secret_revisions(&resource.id, true).await? {
    if let Some(decrypted) = client.decrypt_secret_revision(&revision).await? {
        println!("{:?} by {:?}", revision.created, decrypted.signed_by);
    }
}
```

## Account recovery

On Passbolt Pro, `get_account_recovery_policy` reads the policy of the organization
(`AccountRecoveryPolicyKind`: `Disabled`, `OptIn`, `OptOut`, `Mandatory`) and its public key;
`account_recovery_key_issues` checks that key against the strict rules of the server (rPGP).

An administrator reviews the requests of users who lost their key
(`get_account_recovery_requests`, `get_account_recovery_request`) with the private key of the
organization: `organization_recovery_key` checks it is the key of the policy and that the
passphrase unlocks it. `approve_account_recovery_request` decrypts the secret of the user's
backup with it, checks it as the browser extension does (written for this server, for this
user, for their current key; a secret of another type is refused), and encrypts it for the key
of the request, signed by the organization and the administrator.
`reject_account_recovery_request` rejects one.

```rust
let policy = client.get_account_recovery_policy().await?;
let organization_key = client
    .organization_recovery_key(&policy, &armored_organization_key, passphrase)
    .await?;
client
    .approve_account_recovery_request(&request_id, &organization_key)
    .await?;
```

For the user, `account_recovery_invitation_due` tells whether to invite them to back up their
key (the policy asks for it, they have not answered, they have not put it off with
`postpone_account_recovery_invitation` in this session; the server keeps no trace of it), and
`account_recovery_user_setting` what they answered. Backing up the key is not in the SDK yet.

## Generate a password

The `generator` module generates passwords, passphrases and PIN codes as the extension does. It
also holds `PasswordPolicies` (from `client.get_password_policies()`), `secret_entropy` and
`Strength`.

## Call an endpoint the SDK does not model

`request`, `request_raw` and `request_paginated` call any endpoint of the server with the session
of the client: its CSRF token, its MFA provider when the server asks for MFA (else
`AuthError::MfaRequired`, as for the other calls), and the same errors.

```rust
use passbolt_sdk::{PaginationParams, RequestBody, RequestMethod};
use serde_json::{json, Value};

// The `body` of the answer, as any type serde reads (`Value` to take it as it is).
let rbacs: Value = client.request(RequestMethod::Get, "/rbacs/me.json", None).await?;
let saved: Value = client
    .request(RequestMethod::Post, "/account/settings/themes.json", Some(&json!({"value": "midgar"})))
    .await?;

// Bytes of another type, the answer as the server sent it (status, headers, body).
let response = client
    .request_raw(
        RequestMethod::Post,
        "/import.json",
        Some(RequestBody::Bytes { content_type: "text/csv", data: b"name,password\n" }),
    )
    .await?;

// Every page of a list, or the one `page` names.
let all: Vec<Value> = client
    .request_paginated("/comments/resource/7b2c.json", &[], &PaginationParams { page: None, limit: Some(100) })
    .await?;
```

The path is a path of the server, starting with a single `/`, with its query if any. An absolute
URL, another host, a path that leaves the path of the server (`/../`) or holds a backslash, a
space or a control character is refused with `InvalidArgument` before anything is sent.
`request` returns an `Api` error for an answer of 400 or more; `request_raw` returns any answer.

Use a dedicated function when there is one: it checks what it reads and writes, and decrypts and
encrypts what must be. These requests send and return the data as it is: never send a secret
through them in clear.

## Handle errors

Every call returns `PassboltError`. Its variants are `Transport`, `Auth`, `Crypto`, `Api` (an
`ApiError` with the HTTP `status`), `Json`, `NotFound`, `Config`, `InvalidArgument` and `Other`.
The enum is `#[non_exhaustive]`: end a `match` with a wildcard.

A passphrase that does not unlock the private key is `AuthError::WrongPassphrase` at login, and
`CryptoError::WrongPassphrase` when a crypto function is given the key.

`get_resource`, `get_folder`, `get_user` and `get_group` return `NotFound` for an id that does
not exist or that the user cannot see; other server failures are `Api` with their status.

The message of an `ApiError` names the invalid fields of a 400, and `field_errors()` gives them as
`(path, message)` pairs, such as `("secrets.0.data", "The message should be a valid OpenPGP
message.")`.

## Modules

| Module | Description |
|---|---|
| `resource::{list, get, create, update, share}` | Views, `create_resource(&client, &NewResource)`, `update_resource(&client, id, &ResourceChanges)`, sharing. |
| `folder::{create, list, share, tree}` | Folders and the folder tree. |
| `user`, `group` | Listing, creation, update. |
| `transfer` | What blocks deleting a user or a group, and the transfer of ownership that unblocks it. |
| `metadata` | v5 metadata keys and settings, `migrate-metadata`. |
| `exchange` | CSV import and export in the formats of other password managers; the resources a KDBX file holds, imported. |
| `crypto` | OpenPGP: parse keys, encrypt, decrypt, fingerprints. |
| `generator` | Passwords, passphrases and PIN codes as the extension generates them, `PasswordPolicies` (`client.get_password_policies()`), `secret_entropy`, `Strength`. |
| `auth` | GPGAuth, `fetch_server_key`. |
| `PassboltSdk` methods | The API calls themselves: `get_resource`, `delete_resource`, `get_folders`, `get_users`, `add_favorite`, `get_tags`… |

KeePass files are read and written by the `passbolt-keepass` crate, which the CLI uses
(`switch-case-passbolt-keepass` on crates.io, the code keeping `passbolt_keepass`):
`kdbx::read(&file, password, keyfile)` then `import::read(&root, v5)` give the resources and
folders to import; `export::export(&views, &folders, &credentials, KdbxVersion::V4,
TotpFormat::KeePass, &mut output)` writes decrypted views as a KDBX 3.1 or 4 database to any
writer.

Build the reference of every type and function:

```bash
cargo doc -p passbolt-sdk --open
```

## Related

- [Overview](README.md): the concepts shared by every language.
- [API reference](api.md): the API of the bindings, built on this crate.
- [JavaScript](javascript.md): the same crate compiled to WebAssembly.
