---
title: Secrets on disk and in memory
sidebar_position: 2
---

# Secrets on disk and in memory

See what the CLI writes to disk, what it keeps in memory, and for how long.

## Keep secrets off the disk

### The config file

The config file is `~/.config/passbolt/config.toml` on Linux, or the file you give with
`--config` (`.toml`, `.json` or `.yaml`).

- On Unix, writing it creates it with mode `0600` and its directory with `0700`. Reading it
  restricts it to `0600` again.
- On other systems, its permissions are left as they are.

[`configure`](../cli/configuration.md#saving-settings-configure) saves every setting in effect, and
[`verify`](../cli/authentication.md#pinning-the-server-verify) saves them with the pinned keys:

| Saved | Never saved |
|---|---|
| Server address, MFA mode, TLS options, proxy, timeouts | A secret set by a variable: private key, passphrase, TOTP secret, TLS client key |
| The private key and passphrase, when given on the command line or already in the file | The path of the key file: its content is saved instead |
| The TOTP secret and TLS client key, under the same condition | |
| `server_public_key`, `metadata_key_fingerprint`, `server_verify_token`, `server_verify_enc_token` (`verify` only) | |

:::caution
A saved passphrase is in clear in the file, protected by its permissions only. To keep it off
the disk, give it by variable (`PASSBOLT_USER_PASSWORD`) or let the CLI ask for it.
:::

Run `configure --debug` to print what was saved, with the secrets masked (`********`).

### Exports

[`export keepass`](../cli/commands/export-keepass.md) and [`export csv`](../cli/commands/export-csv.md)
write to a temporary file in the same directory, created with mode `0600` on Unix, then rename it
over the target.

- A KeePass file is encrypted with its password, its key file, or both. An empty answer to the
  password prompt writes a KDBX 3.1 file without password, as the browser extension does.
- A CSV file is in clear: every password is readable by whoever can read the file.

### Nothing else

The CLI keeps no cache on disk: no session, no decrypted resources. Metadata session keys are
saved to the server, encrypted for the user.

## Secrets in memory

- The passphrase is a `secrecy::SecretString`, never printed, even with `--debug`.
- The configuration (`SdkConfig`, the CLI config), the KeePass entries and the session keys are
  zeroized on drop with [`zeroize`](https://github.com/RustCrypto/utils/tree/master/zeroize).
- Every OpenPGP engine keeps a private key unlocked for its passphrase, and forgets it once its
  last handle is dropped: see [OpenPGP engines](openpgp-engines.md#keys-in-memory).
- `Debug` output of metadata keys and session keys shows ids only, never the keys.
- `--debug` prints the method, the URL without its query, and the status of each request: no
  body, no header.

The secret of a passkey never reaches the output: the SDK refuses to disclose it and only signs
with it. Its private key and PRF secret are zeroized once decoded; the decrypted JSON they come
from, and the JSON a new passkey is encrypted from, are plain strings.

Plain strings remain. A decrypted secret goes through ordinary `String`s and JSON values
(`ResourceView.password`, `secret`, the decrypted metadata) on its way to the output; those are
not zeroized. Once printed, or given to a child process by [`exec`](../cli/commands/exec.md), it
is out of the client's hands.

### Protected secrets

`decrypt_resource_secret_protected` and `decrypt_resource_secret_text_protected` return a secret
whose fields are wiped from memory when it is dropped: `ProtectedSecret` holds the secret as
written, the password, description, PIN code, TOTP key and custom field values as
`secrecy::SecretString`s.

What is wiped:

- the decrypted bytes, kept in a zeroized buffer from the engine on;
- the secret as written, moved out of that buffer into a `SecretString` without a copy;
- each field read from its JSON: read into a string, then moved into a `SecretString`; the
  fields the SDK does not show, and the marks of a passkey, are skipped without being allocated.

What is not:

- the scratch buffer `serde_json` uses for a string with escapes (`\n`, `\u00e9`);
- the copies the OpenPGP engine makes while it decrypts, which depend on the engine (see
  [OpenPGP engines](openpgp-engines.md#keys-in-memory));
- what the caller makes of an exposed field: `expose_secret()` gives a `&str`, and a copy of it
  is the caller's to wipe.

The plain reads (`decrypt_resource_secret`, `SecretData`, `ResourceView`) are unchanged.

### The terminal UI

The [terminal UI](../cli/tui.md) holds the decrypted names, usernames and URIs of the list. A
secret is decrypted only when it is copied or shown, kept in a zeroized buffer, and hidden when
another resource is selected.

A copied secret is cleared from the clipboard after 30 seconds, and on exit, unless something
else was copied meanwhile. Over SSH, the copy goes through the terminal's escape sequence
(OSC 52), and clearing it sends an empty one. A clipboard manager or the terminal may keep its
own copy.

## Related

- [Configuration](../cli/configuration.md): every setting and where it is saved.
- [Terminal UI](../cli/tui.md): browse and copy secrets.
- [Security](README.md): the threat model and the known limits.
