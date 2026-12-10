---
title: Passkeys
sidebar_position: 9
---

# Passkeys

Keep passkeys in Passbolt, register them with websites and sign in with them, as the browser
extension does, from any language of the SDK.

## How Passbolt keeps a passkey

A passkey is a `v5-passkey` resource (Passbolt 5.19, with the passkey resource types enabled by an
administrator):

- Its metadata names the **relying party** (`rp_id`, the domain it signs in to), the
  **credential id**, the **user handle** the website gave, and whether it has PRF secrets.
- Its secret holds the ES256 private key and the PRF secrets. It is **never disclosed**: reading
  it is refused, lists and views leave it out, exports skip passkeys. The SDK only signs with it.

A passkey resource can be renamed, given URIs, a description or an icon, shared and deleted.
Its user name and passkey fields stay as the website registered them. Deleting it in Passbolt does
not remove it from the website.

The passkeys are those of the browser extension, byte for byte: synced (backup eligible and backed
up), a counter always at zero, "none" attestation, the Passbolt AAGUID
`cfaab5f6-fc83-4d1c-a1da-007c1c9f2c27`. One created by the SDK signs in from the extension, and
the other way round.

### Passbolt is the keyring

Passbolt keeps passkeys as iCloud Keychain or Google Password Manager keep synced ones, for a team:

- The server holds the private key encrypted with OpenPGP for each user it is shared with, and
  never sees it in clear. Only this encrypted secret travels, which is what lets a passkey be
  shared and used from several devices.
- To sign, the client (the browser extension, the SDK, the CLI) decrypts it in memory with the key
  of the user, signs, and drops it. It is never shown, exported, or written to disk.
- Sharing, unsharing and deleting are those of any resource. Removing a share does not revoke a key
  someone could use: to revoke a passkey, delete it on the website and register a new one.

The SDK keeps no copy of a passkey in the keyring of the device (macOS Keychain, Windows Credential
Manager, Secret Service): it would be one more copy of a secret already kept, to clean up when a
share is removed. A passkey bound to one device (Secure Enclave, TPM) could not be kept in Passbolt,
nor shared.

## Answer a website

A website calls `navigator.credentials.create()` to register a passkey and
`navigator.credentials.get()` to sign in. Give the SDK:

- the **origin** of the website, `https://login.example.com`: https only, but on `localhost`;
- its **options** in their JSON form, `PublicKeyCredentialCreationOptionsJSON` or
  `PublicKeyCredentialRequestOptionsJSON`, bytes in base64url;
- whether you **verified the user** for this ceremony (passphrase typed again, biometrics).

Passkeys are available when the `passkeyResourceTypes` plugin of the server is enabled and an
administrator allows the `v5-passkey` type.

The SDK checks the options as the browser would: the relying party must be the host of the origin
or a parent domain of it that is not a public suffix (`co.uk`, `github.io`). It answers with the
JSON the website expects, `RegistrationResponseJSON` or `AuthenticationResponseJSON`, with the
outputs of the `credProps`, `prf` and `largeBlob` extensions.

| | Rust | Bindings | JavaScript |
|---|---|---|---|
| Does the server keep passkeys | `passkey::passkeys_available` | `passkeys_available` | `passkeysAvailable` |
| The passkey settings of the organization | `passkey::settings::passkey_settings` | `passkey_settings` | `passkeySettings` |
| The verification preference of the user | `passkey::settings::passkey_verification_preference` | `passkey_verification_preference` | `passkeyVerificationPreference` |
| Choose it | `passkey::settings::set_passkey_verification_preference` | `set_passkey_verification_preference` | `setPasskeyVerificationPreference` |
| Register | `passkey::register_passkey` | `register_passkey` | `registerPasskey` |
| The passkeys a sign in accepts | `passkey::find_passkeys_for_request` | `find_passkeys_for_request` | `findPasskeysForRequest` |
| Sign in | `passkey::authenticate_with_passkey` | `authenticate_with_passkey` | `authenticateWithPasskey` |

The CLI has [`passbolt passkey`](../cli/commands/passkey.md).

### Register a passkey

```python
registration = client.register_passkey(
    "https://login.example.com", creation_options_json, user_verified=True
)
send_to_website(registration.response_json)
```

The passkey is saved before the website gets its answer. When the save fails:

- an `ApiError` means the server refused it: nothing was saved;
- a `PasskeyError` of kind `NotRegistered` means it may be saved: check the passkeys of the site
  before registering again.

### Sign in

```python
choices = client.find_passkeys_for_request(origin, request_options_json)
chosen = ask_the_user(choices)  # each has .passkey.rp_id, .username, .name
authentication = client.authenticate_with_passkey(
    origin, request_options_json, user_verified=False, resource_id=chosen.id
)
send_to_website(authentication.response_json)
```

Without `resource_id`, the only passkey that answers signs; several give a `PasskeyError` of kind
`Ambiguous`.

## Verify the user

A website asks for user verification with `userVerification`: `required`, `preferred` (the
default) or `discouraged`. The SDK sets the UV flag of the answer from `user_verified`, as the
extension does from the passphrase prompt:

| The website asks | `user_verified` | The answer |
|---|---|---|
| `required` | true | verified |
| `required` | false | refused with `UserVerificationRequired`, unless the session verifies the user (below) |
| `preferred` | true or false | as given |
| `discouraged` | true or false | not verified |

The organization chooses how users are verified when a website requires it, with its
`userVerificationPolicy`:

- `strict`, the default: the passphrase every time. Verify the user yourself (type the passphrase
  again, biometrics) and give `user_verified`.
- `user_choice`: each user chooses their **verification preference**. `strict` is the passphrase
  every time; `non_strict` lets the logged-in session verify them, as an unlocked extension does,
  and the SDK then answers a website requiring verification without `user_verified`.

```python
settings = client.passkey_settings()
if settings.user_verification_policy == passbolt.UserVerificationPolicy.USER_CHOICE:
    client.set_passkey_verification_preference(passbolt.VerificationPreference.NON_STRICT)
```

The server refuses the preference (HTTP 403) when the organization does not let users choose.

## When the SDK does not answer

Every refusal is a `PasskeyError` (Rust `PassboltError::Passkey`, JavaScript and PHP codes
`PASSKEY_*`), whose kind says what to do:

| Kind | JavaScript and PHP code | What to do |
|---|---|---|
| `Unsupported` | `PASSKEY_UNSUPPORTED` | Let another authenticator answer: the website asks for an algorithm other than ES256, a roaming authenticator, a large blob, another relying party, or the server has no passkeys. |
| `UserVerificationRequired` | `PASSKEY_USER_VERIFICATION_REQUIRED` | Verify the user, then call again with `user_verified`. |
| `Excluded` | `PASSKEY_EXCLUDED` | The account already has a passkey there: the browser answers `InvalidStateError`. |
| `NoCredential` | `PASSKEY_NO_CREDENTIAL` | No passkey of the user answers. |
| `Ambiguous` | `PASSKEY_AMBIGUOUS` | Let the user choose, then give `resource_id`. |
| `Unavailable` | `PASSKEY_UNAVAILABLE` | The secret does not match its resource: the passkey cannot sign. |
| `NotRegistered` | `PASSKEY_NOT_REGISTERED` | The passkey may be saved, its website did not get it. |

## Related

- [Concepts](../concepts.md): the resource types.
- [API reference](../sdk/api.md#passkeys): the methods and records of the bindings.
- [`passbolt passkey`](../cli/commands/passkey.md): the commands.
