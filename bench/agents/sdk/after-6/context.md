# Passbolt SDK for Python: documentation

Four parts: the agent skill of the SDK, the Python guide of the SDK documentation, the Python quick start of the crate documentation, and the API reference of the installed module.

## Part 0: Agent skill (skills/passbolt-sdk/SKILL.md)

# Passbolt SDK

## Core principles

**1. The SDK is newer than your training data: look names up, do not guess them.**
Method names, arguments and fields come from the guide of your language and from the API
reference (`docs/sdk/api.md`), not from memory of another Passbolt client. In Python,
`help(passbolt.Client.share_resource)` prints a signature.

**2. Read the error before changing the code.**
The SDK's errors name the fix: the field the server refused, the resource types it can create,
the call that gives what you looked for. After two failed attempts with the same approach, stop:
read the section of the guide again and try another way.

**3. Verify your work.**
After a write, read back what you changed: the view of the resource you updated, the permissions
of the resource you shared, the folder of the resource you moved.

**4. Keep secrets out of logs.**
Print a password only where you were asked to. Diagnostics go to stderr, without secrets.

## How Passbolt data works

The same in every language:

- **Ids everywhere.** Sharing, moving and permissions take ids. Look a user up by username, a
  group or a folder by name, then pass its id.
- **A search is not an exact match.** Searching resources by name returns every resource whose
  name contains the text: compare the names yourself.
- **A resource record holds no secret.** Its secret is decrypted in a resource *view*; a list of
  views decrypts the secrets only when asked to.
- **Lists carry no permissions.** Ask for the permissions of one resource, or one folder, at a
  time.
- **A secret is encrypted for every user who has access.** Change a resource with an update,
  never by deleting and creating it again: the new one has another id, and it loses its
  permissions and favorites. An update encrypts the new secret for everyone who has access.
- **Permission levels:** read, update, owner; revoke removes a user's or a group's access. A
  resource keeps at least one owner.
- **Sharing a folder shares its content only when asked to** (`with_content`).
- **Errors have their own types:** a passphrase that does not unlock the key is not a refused
  login, and an id that does not exist is a not-found error, not an empty result.
- **TLS is checked by default.** Turn the check off only when the configuration says the server
  has a self-signed certificate.

## Guides by language

Each guide opens with its installation and, for Python, the mistakes to avoid.

| Language | Package | Guide |
|---|---|---|
| Python | `switch-case-passbolt-sdk` (`import passbolt`) | `docs/sdk/python.md` |
| JavaScript / TypeScript | `@switch-case/passbolt-sdk` | `docs/sdk/javascript.md` |
| .NET (C#) | `SwitchCase.Passbolt.Sdk` (`using Passbolt.Sdk;`) | `docs/sdk/dotnet.md` |
| Go | `github.com/scadra/passbolt-sdk-go` | `docs/sdk/go.md` |
| Java | `io.github.scadra:passbolt-sdk` | `docs/sdk/java.md` |
| Android (Kotlin) | `io.github.scadra:passbolt-sdk-android` | `docs/sdk/android.md` |
| Swift | `passbolt-sdk-swift` (`import PassboltSDK`) | `docs/sdk/swift.md` |
| Ruby | `switch-case-passbolt-sdk` | `docs/sdk/ruby.md` |
| Rust | `passbolt-sdk` | `docs/sdk/rust.md` |

The concepts shared by every language: `docs/sdk/README.md` and `docs/concepts.md`.

## Part 1: Python guide (docs/sdk/python.md)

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

## Part 2: Quick start (Python) of the crate documentation

```python
import passbolt

with passbolt.Client.login("https://passbolt.example.com", private_key, passphrase) as client:
    resources = client.list_resources()
```

## Part 3: API reference

## API reference of `passbolt`

Generated by introspection of the installed module (signatures and docstrings).

Passbolt SDK: the Rust SDK, with Python names.

    import passbolt

    with passbolt.Client.login(url, private_key, passphrase) as client:
        for view in client.list_resource_views("github"):
            print(view.name, view.username)

The calls block; ``passbolt.AsyncClient`` has the same methods to ``await``::

    async with passbolt.AsyncClient.login(url, private_key, passphrase) as client:
        views = await client.list_resource_views("github")

The generated UniFFI module is ``passbolt._ffi``; this package adds keyword login options,
context managers and Python names for its errors.

### Functions

- `decrypt_message(armored_message: str, private_key_armored: str, passphrase: str) -> bytes`
  Decrypt a PGP-armored message with a private key.
- `default_password_policies() -> PasswordPolicies`
  The policies of a server without settings: passwords of 18 characters by default.
- `encrypt_message(plaintext: bytes, public_keys_armored: List[str]) -> str`
  Encrypt a plaintext message for one or more PGP public keys.
  Returns the PGP-armored ciphertext.
- `fetch_server_key(server_url: str, tls_skip_verify: bool = False) -> ServerKey`
  The server public key, to pin in [`LoginOptions::server_public_key`] once the user
  confirmed its fingerprint.
- `generate_passphrase(settings: Optional[PassphraseGeneratorSettings] = None) -> str`
  A passphrase of words of the EFF list, from ``settings``: by default 9 lowercase words
  joined by spaces.
- `generate_password(settings: Optional[PasswordGeneratorSettings] = None) -> str`
  A password drawn as the browser extension draws it, from ``settings``: by default 18
  characters of every set but emoji. ``PasswordGeneratorSettings(length=24)`` keeps the other
  defaults.
- `generate_pin_code(length: int = 4) -> str`
  A PIN code of `length` digits, brought within 4 to 12.
- `generate_secret(policies: Optional[PasswordPolicies] = None) -> str`
  A secret from the default generator of ``policies``, those of
  ``client.get_password_policies()``; without them, the defaults of Passbolt.
- `get_key_fingerprint(private_key_armored: str) -> str`
  Parse a PGP private key and return its fingerprint (hex uppercase).
- `openpgp_engine() -> str`
  The name of the `OpenPGP` engine this library runs by default: `gopenpgp`, `openpgpjs` or
  `rpgp`.
- `secret_entropy(secret: str) -> float`
  The entropy of `secret` in bits, measured as the extension does: as a passphrase when it
  is words of the list joined by one separator.
- `secret_strength(secret: str) -> Strength`
  The strength the extension shows for `secret`.

### Exceptions

#### `PassboltError(Exception)`

FFI-safe error type exposed to all target languages.

##### `PassboltError.Transport(PassboltError)`

Constructor: `PassboltError.Transport(reason)`

##### `PassboltError.Auth(PassboltError)`

Constructor: `PassboltError.Auth(reason)`

##### `PassboltError.Crypto(PassboltError)`

Constructor: `PassboltError.Crypto(reason)`

##### `PassboltError.Api(PassboltError)`

Constructor: `PassboltError.Api(status, reason)`

##### `PassboltError.NotFound(PassboltError)`

Constructor: `PassboltError.NotFound(reason)`

##### `PassboltError.Config(PassboltError)`

Constructor: `PassboltError.Config(reason)`

##### `PassboltError.InvalidArgument(PassboltError)`

Constructor: `PassboltError.InvalidArgument(reason)`

##### `PassboltError.WrongPassphrase(PassboltError)`

The passphrase does not unlock the private key: at login, or when a key is used.

Constructor: `PassboltError.WrongPassphrase(reason)`

##### `PassboltError.Other(PassboltError)`

Constructor: `PassboltError.Other(reason)`

Aliases exported by the module:

- `ApiError` = `PassboltError.Api`
- `AuthError` = `PassboltError.Auth`
- `ConfigError` = `PassboltError.Config`
- `CryptoError` = `PassboltError.Crypto`
- `InvalidArgumentError` = `PassboltError.InvalidArgument`
- `NotFoundError` = `PassboltError.NotFound`
- `TransportError` = `PassboltError.Transport`
- `WrongPassphraseError` = `PassboltError.WrongPassphrase`

### Enums

#### `GeneratorType(Enum)`

What the generator makes by default.

- `PASSWORD = 0`
- `PASSPHRASE = 1`

#### `PermissionType(IntEnum)`

Passbolt's permission types, for ``share_resource`` and ``share_folder``.

- `READ = 1`
- `UPDATE = 7`
- `OWNER = 15`
- `REVOKE = -1`

#### `Strength(Enum)`

The strength the extension shows for a secret.

- `NOT_AVAILABLE = 0`
- `VERY_WEAK = 1`
- `WEAK = 2`
- `FAIR = 3`
- `STRONG = 4`
- `VERY_STRONG = 5`

#### `WordCase(Enum)`

The case of the words of a passphrase.

- `LOWERCASE = 0`
- `UPPERCASE = 1`
- `CAMELCASE = 2`

### Classes and records

#### `Aro`

Constructor: `Aro(*, id: str, aro_type: Optional[str], username: Optional[str], profile: Optional[UserProfile], name: Optional[str])`

#### `AsyncClient(AsyncPassboltClient)`

A logged-in session whose calls are awaited, for asyncio. Use it as an async context
manager to log out at the end::

    async with passbolt.AsyncClient.login(url, private_key, passphrase) as client:
        ...

The methods are those of ``Client``, as coroutines; the network calls run on the SDK's own
threads, the event loop goes on meanwhile.

Constructor: `AsyncClient(*args, **kwargs)`

- `add_favorite(resource_id: str) -> Favorite`
  Add a resource to favorites.
- `add_tag_to_resource(resource_id: str, slug: str) -> List[Tag]`
  Add a tag to a resource, keeping its other tags; returns the resource's tags.
- `base_url() -> str`
  Get the server base URL.
- `check_auth() -> bool`
  Check if the session is still valid.
- `check_password_pwned(password: str) -> int`
  Check if a password has been exposed in data breaches.
  Returns the number of times found (0 = not breached).
- `create_comment(resource_id: str, content: str, parent_id: Optional[str] = None) -> Comment`
  Create a comment on a resource.
- `create_folder(name: str, folder_parent_id: Optional[str] = None) -> Folder`
  Create a folder, at the root or in `folder_parent_id`; in a parent folder it gets the
  parent's permissions.
- `create_group(name: str, member_ids: List[str] = [], manager_ids: List[str] = []) -> Group`
  Create a group; a manager is also a member.
- `create_resource(resource: NewResource) -> Resource`
  Create a resource of any type. Returns the created resource.
- `create_user(username: str, first_name: str, last_name: str, role: str) -> User`
  Create a user with the role named `role` (`user` or `admin`).
- `decrypt_resource_secret(resource_id: str) -> SecretData`
  Decrypt a resource's secret. Pass the resource obtained from `get_resource`.
- `delete_comment(id: str) -> None`
  Delete a comment.
- `delete_folder(id: str) -> None`
  Delete a folder; its content moves to the root.
- `delete_folder_with_content(id: str) -> None`
  Delete a folder with its sub-folders and the resources the user may delete in them.
- `delete_group(id: str) -> None`
  Delete a group.
- `delete_group_dry_run(id: str) -> GroupDeleteDryRun`
  Preview the impact of deleting a group.
- `delete_group_with_transfer(id: str, successor_id: str) -> None`
  Delete a group, giving what it alone owns to `successor_id`, a user or a group that
  already has access to it.
- `delete_password_expiry_settings(id: str) -> None`
  Delete the password expiry settings (admin): the defaults apply again.
- `delete_resource(id: str) -> None`
  Delete a resource.
- `delete_resources(ids: List[str]) -> None`
  Bulk delete resources.
- `delete_tag(id: str) -> None`
  Delete a tag.
- `delete_user(id: str) -> None`
  Delete a user.
- `delete_user_dry_run(id: str) -> UserDeleteDryRun`
  Preview the impact of deleting a user.
- `delete_user_with_transfer(id: str, successor_id: str) -> None`
  Delete a user, giving what they alone own or manage to `successor_id`, a user or a
  group that already has access to it.
- `get_comments(resource_id: str) -> List[Comment]`
  Get comments for a resource.
- `get_folder(id: str) -> Folder`
  Get a single folder by ID.
- `get_folder_permissions(id: str) -> List[Permission]`
  Get permissions for a folder.
- `get_folder_tree() -> List[FolderTreeNode]`
  Build a folder tree from the flat folder list.
- `get_group(id: str) -> Group`
  Get a group by ID.
- `get_me() -> User`
  Get the currently logged-in user.
- `get_metadata_keys_settings() -> MetadataKeysSettings`
  How metadata keys are used in the organization.
- `get_metadata_types_settings() -> MetadataTypesSettings`
  Which metadata versions the organization creates and allows.
- `get_password_expiry_settings() -> PasswordExpirySettings`
  Get password expiry settings.
- `get_password_policies() -> PasswordPolicies`
  The password policies of the organization, for [`generate_secret`].
- `get_resource(id: str) -> Resource`
  Get a single resource by ID.
- `get_resource_permissions(id: str) -> List[Permission]`
  Get permissions for a resource.
- `get_resource_view(id: str) -> ResourceView`
  A resource with its v5 metadata and its secret decrypted, for every resource type.
- `get_resources_by_ids(ids: List[str]) -> List[Resource]`
  Get multiple resources by IDs.
- `get_tags() -> List[Tag]`
  List all tags.
- `get_user(id: str) -> User`
  Get a user by ID.
- `group_delete_blockers(id: str) -> DeleteBlockers`
  What blocks deleting the group: what it alone owns.
- `keep_alive() -> None`
  Keep the session alive, as the browser extension does every few minutes.
- `list_folders(search: Optional[str] = None) -> List[Folder]`
  List all folders.
- `list_groups() -> List[Group]`
  List all groups.
- `list_resource_types() -> List[ResourceType]`
  The resource types of the server.
- `list_resource_views(search: Optional[str] = None, with_secrets: bool = False, favorites_only: bool = False, owned_by_me: bool = False) -> List[ResourceView]`
  Resources with their v5 metadata decrypted, searched by their decrypted name; their
  secrets too with `with_secrets`, else their `password` is null. `favorites_only` and
  `owned_by_me` filter as in `list_resources`. One that does not decrypt has an `error`.
- `list_resources(search: Optional[str] = None, favorites_only: bool = False, owned_by_me: bool = False) -> List[Resource]`
  List resources with optional search and filters.
- `list_users(search: Optional[str] = None, group_id: Optional[str] = None, admin_only: bool = False) -> List[User]`
  List all users.
- classmethod `login(server_url: str, private_key_armored: Union[str, bytes, None] = None, passphrase: Optional[str] = None, *, private_key_file: Union[str, os.PathLike[str], None] = None, server_public_key: Optional[str] = None, metadata_key_fingerprint: Optional[str] = None, mfa_totp_token: Optional[str] = None, timeout_seconds: Optional[int] = None, tls_skip_verify: bool = False, proxy: Optional[str] = None, client_certificate_pem: Optional[str] = None, client_key_pem: Optional[str] = None) -> _AsyncLogin`
  Log in with GPGAuth; the options are those of ``Client.login``. Await it for the
  client, or open it with ``async with`` to log out at the end, ``await`` or not.
- classmethod `login_with_config(server_url: str, private_key_armored: str, passphrase: str, options: LoginOptions)`
  Authenticate with `options`, the pinned server and metadata keys among them.
- `logout() -> None`
  Terminate the server-side session.
- `metadata_key_fingerprint() -> Optional[str]`
  The fingerprint of the active shared metadata key, to pin in
  [`LoginOptions::metadata_key_fingerprint`]; `None` without one.
- `move_folder(id: str, folder_id: Optional[str] = None) -> None`
  Move a folder into another one, or to the root without one.
- `move_resource(id: str, folder_id: Optional[str] = None) -> None`
  Move a resource into a folder, or to the root without one.
- `remove_favorite(favorite_id: str) -> None`
  Remove a favorite.
- `rename_folder(id: str, name: str) -> Folder`
  Rename a folder.
- `rename_tag(id: str, slug: str) -> Tag`
  Rename a tag.
- `save_metadata_keys_settings(settings: MetadataKeysSettings) -> MetadataKeysSettings`
  Save the metadata keys settings (admin).
- `save_metadata_types_settings(settings: MetadataTypesSettings) -> MetadataTypesSettings`
  Save the metadata types settings (admin).
- `save_password_expiry_settings(settings: PasswordExpirySettings) -> PasswordExpirySettings`
  Create or update the password expiry settings (admin).
- `save_password_policies(policies: PasswordPolicies) -> PasswordPolicies`
  Save the password policies of the organization (administrator, Passbolt Pro).
- `search_aros(search: str) -> List[Aro]`
  Search for users and groups (AROs) for sharing.
- `set_resource_tags(resource_id: str, slugs: List[str]) -> List[Tag]`
  Replace all the tags of a resource; returns its tags.
- `share_folder(id: str, permission_type: int, user_ids: List[str] = [], group_ids: List[str] = [], with_content: bool = False) -> None`
  Share a folder, and with `with_content` the sub-folders and resources the user owns.
- `share_resource(id: str, permission_type: int, user_ids: List[str] = [], group_ids: List[str] = []) -> None`
  Share a resource with users and groups (`permission_type` 1, 7 or 15), or revoke with -1.
- `update_group(id: str, name: Optional[str] = None, add_member_ids: List[str] = [], add_manager_ids: List[str] = [], remove_member_ids: List[str] = []) -> Group`
  Rename a group and change its members: the removed ones first, then the added ones,
  who get the secrets of the group's resources. Giving a user the role they have, or
  removing a non-member, is an error.
- `update_resource(id: str, changes: ResourceChanges) -> Resource`
  Update a resource; the fields left out keep their value.
- `update_user(id: str, first_name: Optional[str] = None, last_name: Optional[str] = None, role: Optional[str] = None) -> User`
  Update a user's names or role; `None` keeps the value.
- `user_delete_blockers(id: str) -> DeleteBlockers`
  What blocks deleting the user: what they alone own or manage.
- `user_id() -> str`
  Get the current user's ID.

#### `Client(PassboltClient)`

A logged-in session. Use it as a context manager to log out at the end::

    with passbolt.Client.login(url, private_key, passphrase) as client:
        ...

The other methods are those of the generated ``PassboltClient``.

Constructor: `Client(*args, **kwargs)`

- `add_favorite(resource_id: str) -> Favorite`
  Add a resource to favorites.
- `add_tag_to_resource(resource_id: str, slug: str) -> List[Tag]`
  Add a tag to a resource, keeping its other tags; returns the resource's tags.
- `base_url() -> str`
  Get the server base URL.
- `check_auth() -> bool`
  Check if the session is still valid.
- `check_password_pwned(password: str) -> int`
  Check if a password has been exposed in data breaches.
  Returns the number of times found (0 = not breached).
- `create_comment(resource_id: str, content: str, parent_id: Optional[str] = None) -> Comment`
  Create a comment on a resource.
- `create_folder(name: str, folder_parent_id: Optional[str] = None) -> Folder`
  Create a folder, at the root or in `folder_parent_id`; in a parent folder it gets the
  parent's permissions.
- `create_group(name: str, member_ids: List[str] = [], manager_ids: List[str] = []) -> Group`
  Create a group; a manager is also a member.
- `create_resource(resource: NewResource) -> Resource`
  Create a resource of any type. Returns the created resource.
- `create_user(username: str, first_name: str, last_name: str, role: str) -> User`
  Create a user with the role named `role` (`user` or `admin`).
- `decrypt_resource_secret(resource_id: str) -> SecretData`
  Decrypt a resource's secret. Pass the resource obtained from `get_resource`.
- `delete_comment(id: str) -> None`
  Delete a comment.
- `delete_folder(id: str) -> None`
  Delete a folder; its content moves to the root.
- `delete_folder_with_content(id: str) -> None`
  Delete a folder with its sub-folders and the resources the user may delete in them.
- `delete_group(id: str) -> None`
  Delete a group.
- `delete_group_dry_run(id: str) -> GroupDeleteDryRun`
  Preview the impact of deleting a group.
- `delete_group_with_transfer(id: str, successor_id: str) -> None`
  Delete a group, giving what it alone owns to `successor_id`, a user or a group that
  already has access to it.
- `delete_password_expiry_settings(id: str) -> None`
  Delete the password expiry settings (admin): the defaults apply again.
- `delete_resource(id: str) -> None`
  Delete a resource.
- `delete_resources(ids: List[str]) -> None`
  Bulk delete resources.
- `delete_tag(id: str) -> None`
  Delete a tag.
- `delete_user(id: str) -> None`
  Delete a user.
- `delete_user_dry_run(id: str) -> UserDeleteDryRun`
  Preview the impact of deleting a user.
- `delete_user_with_transfer(id: str, successor_id: str) -> None`
  Delete a user, giving what they alone own or manage to `successor_id`, a user or a
  group that already has access to it.
- `get_comments(resource_id: str) -> List[Comment]`
  Get comments for a resource.
- `get_folder(id: str) -> Folder`
  Get a single folder by ID.
- `get_folder_permissions(id: str) -> List[Permission]`
  Get permissions for a folder.
- `get_folder_tree() -> List[FolderTreeNode]`
  Build a folder tree from the flat folder list.
- `get_group(id: str) -> Group`
  Get a group by ID.
- `get_me() -> User`
  Get the currently logged-in user.
- `get_metadata_keys_settings() -> MetadataKeysSettings`
  How metadata keys are used in the organization.
- `get_metadata_types_settings() -> MetadataTypesSettings`
  Which metadata versions the organization creates and allows.
- `get_password_expiry_settings() -> PasswordExpirySettings`
  Get password expiry settings.
- `get_password_policies() -> PasswordPolicies`
  The password policies of the organization, for [`generate_secret`].
- `get_resource(id: str) -> Resource`
  Get a single resource by ID.
- `get_resource_permissions(id: str) -> List[Permission]`
  Get permissions for a resource.
- `get_resource_view(id: str) -> ResourceView`
  A resource with its v5 metadata and its secret decrypted, for every resource type.
- `get_resources_by_ids(ids: List[str]) -> List[Resource]`
  Get multiple resources by IDs.
- `get_tags() -> List[Tag]`
  List all tags.
- `get_user(id: str) -> User`
  Get a user by ID.
- `group_delete_blockers(id: str) -> DeleteBlockers`
  What blocks deleting the group: what it alone owns.
- `keep_alive() -> None`
  Keep the session alive, as the browser extension does every few minutes.
- `list_folders(search: Optional[str] = None) -> List[Folder]`
  List all folders.
- `list_groups() -> List[Group]`
  List all groups.
- `list_resource_types() -> List[ResourceType]`
  The resource types of the server.
- `list_resource_views(search: Optional[str] = None, with_secrets: bool = False, favorites_only: bool = False, owned_by_me: bool = False) -> List[ResourceView]`
  Resources with their v5 metadata decrypted, searched by their decrypted name; their
  secrets too with `with_secrets`, else their `password` is null. `favorites_only` and
  `owned_by_me` filter as in `list_resources`. One that does not decrypt has an `error`.
- `list_resources(search: Optional[str] = None, favorites_only: bool = False, owned_by_me: bool = False) -> List[Resource]`
  List resources with optional search and filters.
- `list_users(search: Optional[str] = None, group_id: Optional[str] = None, admin_only: bool = False) -> List[User]`
  List all users.
- classmethod `login(server_url: str, private_key_armored: Union[str, bytes, None] = None, passphrase: Optional[str] = None, *, private_key_file: Union[str, os.PathLike[str], None] = None, server_public_key: Optional[str] = None, metadata_key_fingerprint: Optional[str] = None, mfa_totp_token: Optional[str] = None, timeout_seconds: Optional[int] = None, tls_skip_verify: bool = False, proxy: Optional[str] = None, client_certificate_pem: Optional[str] = None, client_key_pem: Optional[str] = None) -> Client`
  Log in with GPGAuth, with the armored private key or ``private_key_file``, the path
  of the file that holds it.

  ``server_public_key`` and ``metadata_key_fingerprint`` pin the keys saved earlier;
  ``mfa_totp_token`` is the base32 TOTP secret of an account with TOTP;
  ``timeout_seconds`` is 60 by default, 0 waits forever.
- classmethod `login_with_config(server_url: str, private_key_armored: str, passphrase: str, options: LoginOptions)`
  Authenticate with `options`, the pinned server and metadata keys among them.
- `logout() -> None`
  Terminate the server-side session.
- `metadata_key_fingerprint() -> Optional[str]`
  The fingerprint of the active shared metadata key, to pin in
  [`LoginOptions::metadata_key_fingerprint`]; `None` without one.
- `move_folder(id: str, folder_id: Optional[str] = None) -> None`
  Move a folder into another one, or to the root without one.
- `move_resource(id: str, folder_id: Optional[str] = None) -> None`
  Move a resource into a folder, or to the root without one.
- `remove_favorite(favorite_id: str) -> None`
  Remove a favorite.
- `rename_folder(id: str, name: str) -> Folder`
  Rename a folder.
- `rename_tag(id: str, slug: str) -> Tag`
  Rename a tag.
- `save_metadata_keys_settings(settings: MetadataKeysSettings) -> MetadataKeysSettings`
  Save the metadata keys settings (admin).
- `save_metadata_types_settings(settings: MetadataTypesSettings) -> MetadataTypesSettings`
  Save the metadata types settings (admin).
- `save_password_expiry_settings(settings: PasswordExpirySettings) -> PasswordExpirySettings`
  Create or update the password expiry settings (admin).
- `save_password_policies(policies: PasswordPolicies) -> PasswordPolicies`
  Save the password policies of the organization (administrator, Passbolt Pro).
- `search_aros(search: str) -> List[Aro]`
  Search for users and groups (AROs) for sharing.
- `set_resource_tags(resource_id: str, slugs: List[str]) -> List[Tag]`
  Replace all the tags of a resource; returns its tags.
- `share_folder(id: str, permission_type: int, user_ids: List[str] = [], group_ids: List[str] = [], with_content: bool = False) -> None`
  Share a folder, and with `with_content` the sub-folders and resources the user owns.
- `share_resource(id: str, permission_type: int, user_ids: List[str] = [], group_ids: List[str] = []) -> None`
  Share a resource with users and groups (`permission_type` 1, 7 or 15), or revoke with -1.
- `update_group(id: str, name: Optional[str] = None, add_member_ids: List[str] = [], add_manager_ids: List[str] = [], remove_member_ids: List[str] = []) -> Group`
  Rename a group and change its members: the removed ones first, then the added ones,
  who get the secrets of the group's resources. Giving a user the role they have, or
  removing a non-member, is an error.
- `update_resource(id: str, changes: ResourceChanges) -> Resource`
  Update a resource; the fields left out keep their value.
- `update_user(id: str, first_name: Optional[str] = None, last_name: Optional[str] = None, role: Optional[str] = None) -> User`
  Update a user's names or role; `None` keeps the value.
- `user_delete_blockers(id: str) -> DeleteBlockers`
  What blocks deleting the user: what they alone own or manage.
- `user_id() -> str`
  Get the current user's ID.

#### `Comment`

Constructor: `Comment(*, id: str, parent_id: Optional[str], foreign_key: Optional[str], foreign_model: Optional[str], content: str, created: Optional[str], modified: Optional[str], created_by: Optional[str], modified_by: Optional[str], creator: Optional[User])`

#### `DeleteBlockers`

What blocks deleting a user or a group: each item needs a new owner, each group a new
manager.

Constructor: `DeleteBlockers(*, resources: List[OwnedItem], folders: List[OwnedItem], groups: List[ManagedGroup], groups_to_delete: List[str])`

#### `Favorite`

Constructor: `Favorite(*, id: Optional[str], foreign_model: Optional[str], foreign_key: Optional[str], created: Optional[str])`

#### `Folder`

Constructor: `Folder(*, id: str, name: str, folder_parent_id: Optional[str], created: Optional[str], modified: Optional[str], created_by: Optional[str], modified_by: Optional[str], personal: Optional[bool], permissions: List[Permission])`

#### `FolderTreeNode`

Constructor: `FolderTreeNode(*, folder: Folder, children: List[FolderTreeNode])`

#### `GpgKey`

Constructor: `GpgKey(*, id: Optional[str], user_id: Optional[str], armored_key: Optional[str], bits: Optional[int], fingerprint: Optional[str], key_created: Optional[str])`

#### `Group`

Constructor: `Group(*, id: str, name: str, created: Optional[str], modified: Optional[str], created_by: Optional[str], modified_by: Optional[str], deleted: Optional[bool], groups_users: List[GroupUser])`

#### `GroupDeleteDryRun`

Constructor: `GroupDeleteDryRun(*, resources_sole_group_count: int, folders_sole_group_count: int)`

#### `GroupUser`

Constructor: `GroupUser(*, id: Optional[str], group_id: Optional[str], user_id: Optional[str], is_admin: Optional[bool], created: Optional[str])`

#### `LoginOptions`

How to log in, beyond the credentials.

Constructor: `LoginOptions(*, tls_skip_verify: bool = False, proxy: Optional[str] = None, mfa_totp_token: Optional[str] = None, server_public_key: Optional[str] = None, metadata_key_fingerprint: Optional[str] = None, timeout_seconds: Optional[int] = None, client_certificate_pem: Optional[str] = None, client_key_pem: Optional[str] = None)`

#### `ManagedGroup`

A group with other members that only the deleted user manages, with its memberships.

Constructor: `ManagedGroup(*, id: str, name: str, groups_users: List[GroupUser])`

#### `MetadataKeysSettings`

How metadata keys are used in the organization (admin settings).

Constructor: `MetadataKeysSettings(*, allow_usage_of_personal_keys: Optional[bool], zero_knowledge_key_share: Optional[bool])`

#### `MetadataTypesSettings`

Which metadata versions the organization creates and allows (admin settings).

Constructor: `MetadataTypesSettings(*, default_resource_types: Optional[str], default_folder_type: Optional[str], default_tag_type: Optional[str], default_comment_type: Optional[str], allow_creation_of_v5_resources: Optional[bool], allow_creation_of_v5_folders: Optional[bool], allow_creation_of_v5_tags: Optional[bool], allow_creation_of_v5_comments: Optional[bool], allow_creation_of_v4_resources: Optional[bool], allow_creation_of_v4_folders: Optional[bool], allow_creation_of_v4_tags: Optional[bool], allow_creation_of_v4_comments: Optional[bool])`

#### `NewResource`

A resource to create. Its type comes from the fields set and the server's default version,
unless `resource_type` names it; fields the type does not have are refused.

Constructor: `NewResource(*, name: str, resource_type: Optional[str] = None, username: Optional[str] = None, uris: List[str] = [], description: Optional[str] = None, note: Optional[str] = None, password: Optional[str] = None, totp: Optional[TotpData] = None, pin_code: Optional[str] = None, folder_parent_id: Optional[str] = None, expired: Optional[str] = None, metadata_fields_json: Optional[str] = None, secret_fields_json: Optional[str] = None)`

#### `OwnedItem`

A shared resource or folder only the deleted user or group owns, with its permissions.

Constructor: `OwnedItem(*, id: str, permissions: List[Permission])`

#### `PassphraseGeneratorSettings`

How passphrases are generated; the defaults are the server's and the extension's: 9
lowercase words of the EFF list joined by spaces.

Constructor: `PassphraseGeneratorSettings(*, words: int = 9, word_separator: str = " ", word_case: Optional[WordCase] = None, min_words: int = 4, max_words: int = 40)`

#### `PasswordExpirySettings`

Constructor: `PasswordExpirySettings(*, id: Optional[str], default_expiry_period_days: Optional[int], policy_override: Optional[bool], automatic_expiry: Optional[bool], automatic_update: Optional[bool])`

#### `PasswordGeneratorSettings`

How passwords are generated; the defaults are the server's and the extension's: 18
characters of every set but emoji, without look-alike characters.

Constructor: `PasswordGeneratorSettings(*, length: int = 18, min_length: int = 8, max_length: int = 128, mask_upper: bool = True, mask_lower: bool = True, mask_digit: bool = True, mask_parenthesis: bool = True, mask_emoji: bool = False, mask_char1: bool = True, mask_char2: bool = True, mask_char3: bool = True, mask_char4: bool = True, mask_char5: bool = True, exclude_look_alike_chars: bool = True)`

#### `PasswordPolicies`

The password policies of the organization: the generator to use and its settings.

Constructor: `PasswordPolicies(*, default_generator: GeneratorType, password_generator_settings: PasswordGeneratorSettings, passphrase_generator_settings: PassphraseGeneratorSettings, external_dictionary_check: bool = True, source: Optional[str] = None, id: Optional[str] = None)`

#### `Permission`

Constructor: `Permission(*, id: Optional[str], aco: Optional[str], aco_foreign_key: Optional[str], aro: Optional[str], aro_foreign_key: Optional[str], permission_type: Optional[int], created: Optional[str], modified: Optional[str], user: Optional[User], group: Optional[Group])`

#### `Resource`

Constructor: `Resource(*, id: str, name: str, username: Optional[str], uri: Optional[str], description: Optional[str], folder_parent_id: Optional[str], resource_type_id: Optional[str], created: Optional[str], modified: Optional[str], created_by: Optional[str], modified_by: Optional[str], personal: Optional[bool], favorite: Optional[Favorite], secrets: List[Secret], permissions: List[Permission], expired: Optional[str], metadata: Optional[str] = None, metadata_key_id: Optional[str] = None, metadata_key_type: Optional[str] = None)`

#### `ResourceChanges`

Changes to a resource; `None` keeps the current value.

Constructor: `ResourceChanges(*, name: Optional[str] = None, username: Optional[str] = None, uris: Optional[List[str]] = None, description: Optional[str] = None, note: Optional[str] = None, password: Optional[str] = None, pin_code: Optional[str] = None, totp: Optional[TotpData] = None, remove_totp: bool = False, expired: Optional[str] = None, clear_expiry: bool = False, metadata_fields_json: Optional[str] = None, secret_fields_json: Optional[str] = None)`

#### `ResourceType`

A resource type of the server; `definition` is its JSON Schema, as JSON.

Constructor: `ResourceType(*, id: str, slug: str, name: Optional[str], definition: Optional[str])`

#### `ResourceView`

A resource with its v5 metadata decrypted, and its secret when it was asked for.

Constructor: `ResourceView(*, id: str, name: str, username: str, uri: str, uris: List[str], description: str, folder_parent_id: Optional[str], resource_type: Optional[str], resource_type_id: Optional[str], personal: Optional[bool], metadata_key_type: Optional[str], created: Optional[str], modified: Optional[str], expired: Optional[str], password: Optional[str], totp: Optional[TotpData], metadata_json: str, secret_json: Optional[str], error: Optional[str])`

#### `Role`

Constructor: `Role(*, id: Optional[str], name: Optional[str])`

#### `Secret`

Constructor: `Secret(*, id: Optional[str], resource_id: Optional[str], user_id: Optional[str], data: Optional[str], created: Optional[str], modified: Optional[str])`

#### `SecretData`

Constructor: `SecretData(*, password: Optional[str], description: Optional[str], totp: Optional[TotpData], raw: Optional[str])`

#### `ServerKey`

The server public key, to pin.

Constructor: `ServerKey(*, fingerprint: str, armored_key: str)`

#### `Tag`

Constructor: `Tag(*, id: str, slug: str, is_shared: Optional[bool], created: Optional[str], modified: Optional[str])`

#### `TotpData`

Constructor: `TotpData(*, secret_key: Optional[str], algorithm: Optional[str], digits: Optional[int], period: Optional[int], issuer: Optional[str])`

#### `User`

Constructor: `User(*, id: str, username: Optional[str], role_id: Optional[str], created: Optional[str], modified: Optional[str], active: Optional[bool], deleted: Optional[bool], profile: Optional[UserProfile], role: Optional[Role], gpg_key: Optional[GpgKey])`

#### `UserDeleteDryRun`

Constructor: `UserDeleteDryRun(*, resources_sole_owner_count: int, folders_sole_owner_count: int, groups_sole_manager_count: int)`

#### `UserProfile`

Constructor: `UserProfile(*, first_name: Optional[str], last_name: Optional[str])`
