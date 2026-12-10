---
title: Python
sidebar_position: 4
---

# Python

Use the `passbolt` package to log in to Passbolt and read, write and share secrets from Python,
with blocking calls or asyncio.

## Installation

The package is on PyPI as `switch-case-passbolt-sdk`. It needs Python 3.9 or later, on Linux
(x86_64, aarch64), macOS or Windows.

```bash
pip install switch-case-passbolt-sdk
```

You import it as `passbolt`. It ships type hints (`py.typed`).

## Mistakes to avoid

The calls that look right and fail. Each has the wrong form, then the right one.

**Sharing takes ids, not usernames or group names.** An email in `user_ids` is refused.

```python
# Wrong
client.share_resource(resource_id, passbolt.PermissionType.READ, user_ids=["betty@example.com"])
```

```python
# Right: look the user up, then pass the id
betty = next(u for u in client.list_users(search="betty@example.com") if u.username == "betty@example.com")
ops = next(g for g in client.list_groups() if g.name == "Ops")
client.share_resource(resource_id, passbolt.PermissionType.READ, user_ids=[betty.id], group_ids=[ops.id])
```

**A `Resource` holds no secret.** `get_resource` and `list_resources` give the encrypted record;
the views decrypt it.

```python
# Wrong: a Resource has no password
password = client.get_resource(resource_id).password
```

```python
# Right
password = client.get_resource_view(resource_id).password
passwords = [view.password for view in client.list_resource_views(with_secrets=True)]
```

**The filters of a list are final.** `owned_by_me=True` and `favorites_only=True` return only
the matching resources; their `permissions` is empty, so filtering on it again drops them all.

```python
# Wrong: permissions is empty in a list
mine = [r for r in client.list_resources(owned_by_me=True) if r.permissions]
```

```python
# Right
mine = client.list_resources(owned_by_me=True)
```

**`Client` with `with`, `AsyncClient` with `async with`, and the client only inside the
block.** It is logged out at the end of the block.

```python
# Right
with passbolt.Client.login(url, private_key_file=key_path, passphrase=passphrase) as client:
    names = [view.name for view in client.list_resource_views()]
print(names)
```

**`tls_skip_verify` is a bool.** Compare the environment variable.

```python
# Right
skip = os.environ.get("PASSBOLT_TLS_SKIP_VERIFY") == "1"
```

## Initialize

Log in with `passbolt.Client.login`. Its calls block; for asyncio, see [Async calls](#async-calls).

```python
import os

import passbolt

with passbolt.Client.login(
    "https://passbolt.example.com",
    private_key_file="private.asc",
    passphrase=os.environ["PASSBOLT_PASSPHRASE"],
) as client:
    for view in client.list_resource_views("github"):
        print(view.id, view.name, view.username)
```

The key is either the path of its file, `private_key_file`, or its armored text, the second
argument, as `str` or `bytes`: `Client.login(url, private_key, passphrase)`.

The `with` block logs out at the end; without it, call `client.logout()`. A failed logout raises
its `PassboltError`, unless the block is already leaving on an exception.

## Login options

`login` takes these keywords after the URL, the key and the passphrase. Every keyword is optional.

| Keyword | Type | Description |
|---|---|---|
| `server_public_key` | `str` | The armored server key pinned with `passbolt.fetch_server_key`. |
| `metadata_key_fingerprint` | `str` | The pinned fingerprint of the shared metadata key. |
| `mfa_totp_token` | `str` | The base32 TOTP secret, for an account with TOTP. |
| `timeout_seconds` | `int` | Seconds a request may take. Default: 60; `0` waits forever. |
| `tls_skip_verify` | `bool` | Skip the certificate check; `"1"`, `"true"`, `"0"`, `"false"` read as bools. Default: `False`. |
| `proxy` | `str` | The proxy URL. |
| `client_certificate_pem`, `client_key_pem` | `str` | The PEM certificate and key, for mTLS. |

### Pin the server key

```python
server_key = passbolt.fetch_server_key("https://passbolt.example.com")
print("Check this fingerprint with your administrator:", server_key.fingerprint)

client = passbolt.Client.login(
    "https://passbolt.example.com",
    private_key,
    passphrase,
    server_public_key=server_key.armored_key,
    mfa_totp_token=None,          # the base32 TOTP secret, for an account with TOTP
    metadata_key_fingerprint=None,
    timeout_seconds=None,         # 60 by default, 0 waits forever
    tls_skip_verify=False,
    proxy=None,
    client_certificate_pem=None,  # and client_key_pem, for mTLS
)
```

## Read resources

The calls return typed objects: `passbolt.ResourceView`, `passbolt.Resource`, `passbolt.Folder`,
`passbolt.User`… A `ResourceView` holds the fields every resource type shares, decrypted; the
others, custom fields and icon among them, are the JSON objects `metadata_json` and
`secret_json`.

`get_resource_view` decrypts the secret. `list_resource_views` decrypts it only with
`with_secrets=True`: without it, `password` is `None`. A view has no favorite or owner field:
filter the list with `favorites_only=True` or `owned_by_me=True`, which `list_resources` takes
too. Each resource it returns passes the filter. Filter nothing more: the resources of
`list_resources` have no permissions (`permissions` is empty), `get_resource_permissions(id)`
gives those of one resource.

### Read a password

```python
view = client.get_resource_view(resource_id)
print(view.password)
```

### Read a password by name, and list your favorites

```python
for view in client.list_resource_views("Prod database", with_secrets=True):
    if view.name == "Prod database":
        print(view.password)

for view in client.list_resource_views(favorites_only=True):
    print(view.name)
```

## Create and share resources

`create_resource` takes a `passbolt.NewResource`, `update_resource` a `passbolt.ResourceChanges`.
The fields you leave out keep their default. Leave `resource_type` out too: the type then
follows the fields you give. A type the server does not have raises `InvalidArgumentError`,
whose message lists the ones it has. `passbolt.PermissionType` holds `READ`, `UPDATE`, `OWNER`
and `REVOKE`.

### Create, update, share and move a resource

```python
created = client.create_resource(
    passbolt.NewResource(name="GitHub", username="ada", password="…")
)
client.update_resource(created.id, passbolt.ResourceChanges(password="new"))
client.share_resource(created.id, passbolt.PermissionType.UPDATE, user_ids=[user_id])

folder = client.create_folder("Ops")
client.move_resource(created.id, folder.id)
```

## Passkeys

Register a passkey with a website and sign in with it, from the WebAuthn options the website gives in their JSON form; the answer is the JSON `navigator.credentials` resolves to. The secret of a passkey never leaves the SDK. See [passkeys](../guides/passkeys.md).

### Register a passkey, then sign in

```python
registration = client.register_passkey(origin, creation_options_json, user_verified=True)
send_to_website(registration.response_json)

try:
    authentication = client.authenticate_with_passkey(origin, request_options_json, False)
except passbolt.PasskeyError as error:
    if error.kind == passbolt.PasskeyErrorKind.AMBIGUOUS:
        choices = client.find_passkeys_for_request(origin, request_options_json)
        authentication = client.authenticate_with_passkey(
            origin, request_options_json, False, resource_id=choices[0].id
        )
    else:
        raise
send_to_website(authentication.response_json)
```

## Generate a password

Generate passwords from character sets, passphrases of words of the EFF list, and PIN codes, as
the browser extension does. Start from the password policies of the organization or from settings
of your own: a setting you leave out keeps the default of Passbolt.

### Generate secrets and rate them

```python
policies = client.get_password_policies()  # the organization's: generator and settings
secret = passbolt.generate_secret(policies)

password = passbolt.generate_password(passbolt.PasswordGeneratorSettings(length=24))
passphrase = passbolt.generate_passphrase(
    passbolt.PassphraseGeneratorSettings(words=6, word_case=passbolt.WordCase.CAMELCASE)
)
pin_code = passbolt.generate_pin_code(6)

print(passbolt.secret_strength(password))  # Strength.VERY_STRONG, as the extension shows it
print(passbolt.secret_entropy(password))   # in bits
```

Without arguments, `generate_password` and `generate_secret` use the defaults of Passbolt: 18
characters of every set but emoji. `generate_passphrase` gives 9 lowercase words joined by spaces.

## Handle errors

`passbolt.PassboltError` is the base of `TransportError`, `AuthError`, `CryptoError`, `ApiError`
(with the HTTP `status`), `NotFoundError`, `ConfigError`, `InvalidArgumentError` and
`WrongPassphraseError`.

`WrongPassphraseError` means the passphrase does not unlock the private key: at login, or when
a function such as `decrypt_message` is given the key.

`get_resource`, `get_resource_view`, `get_folder`, `get_user` and `get_group` raise
`NotFoundError` for an id that does not exist or that the user cannot see.

The message of an `ApiError` for a refused request (400) names each invalid field:
`Could not validate folder data. name: The name should not be empty. (HTTP 400)`.

### Catch a crypto error and an API error

```python
try:
    passbolt.get_key_fingerprint("not a key")
except passbolt.CryptoError as error:
    print("not a key:", error)
except passbolt.ApiError as error:
    print("the server answered", error.status, error.reason)
except passbolt.PassboltError as error:
    print("failed:", error)
```

### Which error for which failure

| Failure | Exception |
|---|---|
| The passphrase does not unlock the private key | `WrongPassphraseError` (not an `AuthError`) |
| The server refuses the login: unknown key, MFA, identity of the server | `AuthError` |
| An id that does not exist, or that the user cannot see | `NotFoundError` |
| A request the server refuses (400, 403…) | `ApiError`, with its `status` |
| The server cannot be reached, or does not answer in time | `TransportError` |
| A key or a message that does not parse, a decryption that fails | `CryptoError` |
| An argument the SDK refuses before any request | `InvalidArgumentError` |

Catch them on `passbolt.`, after `import passbolt`: `except passbolt.NotFoundError`.

### Exit with a status for each failure

A script that reads a password, exits with status 2 on a wrong passphrase, 3 on a missing
resource and 1 on any other failure:

```python
import os
import sys

import passbolt

try:
    with passbolt.Client.login(
        os.environ["PASSBOLT_SERVER_URL"],
        private_key_file=os.environ["PASSBOLT_PRIVATE_KEY_FILE"],
        passphrase=os.environ["PASSBOLT_PASSPHRASE"],
    ) as client:
        view = client.get_resource_view(os.environ["PASSBOLT_RESOURCE_ID"])
        print(view.password)
except passbolt.WrongPassphraseError:
    print("The passphrase does not unlock the private key", file=sys.stderr)
    sys.exit(2)
except passbolt.NotFoundError as error:
    print(error, file=sys.stderr)
    sys.exit(3)
except passbolt.PassboltError as error:
    print(error, file=sys.stderr)
    sys.exit(1)
```

## Async calls

`passbolt.AsyncClient` has the methods of `Client` as coroutines, and the same login keywords.
The requests run on the SDK's own threads: the event loop goes on meanwhile, and
`asyncio.gather` runs several at once. `async with` logs out at the end, as `with` does.

`AsyncClient.login(...)` is both awaitable and an async context manager:
`client = await AsyncClient.login(...)` gives the client, `async with AsyncClient.login(...) as
client:` logs in and out around the block, with or without `await` before `AsyncClient`.

### Run two requests at once

```python
import asyncio

import passbolt


async def names(private_key: str, passphrase: str) -> list[str]:
    async with passbolt.AsyncClient.login(
        "https://passbolt.example.com", private_key, passphrase
    ) as client:
        views, folders = await asyncio.gather(
            client.list_resource_views("github"), client.list_folders()
        )
        print(len(folders), "folders")
        return [view.name for view in views]
```

## Method names

The methods are those of the [overview](README.md#what-the-api-covers), in snake_case:
`list_folders`, `create_folder`, `delete_user_with_transfer`, `set_resource_tags`… The optional
arguments have defaults (`list_resources(favorites_only=True)`). The generated bindings stay
available as `passbolt._ffi`.

## Related

- [Overview](README.md): the concepts shared by every language.
- [API reference](api.md): every method, function and record.
- [Upgrading](upgrading.md): the breaking changes since the 0.1.1 packages.
