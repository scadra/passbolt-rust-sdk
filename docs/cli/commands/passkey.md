---
title: passkey
sidebar_position: 12
---

# passkey

List your passkeys, register a new one with a website, and sign in to a website with one, as the
browser extension does. The websites give their WebAuthn options in their JSON form; the commands
print the JSON answer to give back.

The secret of a passkey never leaves the SDK: no command prints it, and `get resource` shows a
passkey without its secret. See [passkeys](../../guides/passkeys.md) for how they work.

## passkey list

List the passkeys, without their secrets.

```bash
passbolt passkey list [--rp-id <domain>]
```

| Flag | Required | Description |
|---|---|---|
| `--rp-id` | No | Only the passkeys of this relying party: `example.com`. |

## passkey settings

Show the passkey settings of the organization (enabled, the user verification policy, the
interception of the browser extension) and your verification preference.

```bash
passbolt passkey settings [--json]
```

## passkey preference

Choose how you are verified when a website requires it, when the organization lets users choose
(`user_choice`): `strict` asks your passphrase every time, `non-strict` lets your logged-in session
verify you, so `--verify-user` is no longer needed.

```bash
passbolt passkey preference <strict|non-strict>
```

## passkey register

Register a new passkey with a website, from the `PublicKeyCredentialCreationOptionsJSON` it gave
`navigator.credentials.create()`. The passkey is saved as a personal resource at the root, then
the `RegistrationResponseJSON` to give the website is printed with the resource id.

```bash
passbolt passkey register --origin <origin> --options <file> [--name <name>] [--verify-user]
```

| Flag | Required | Description |
|---|---|---|
| `--origin` | Yes | Origin of the website: `https://login.example.com`. |
| `--options` | Yes | File of the options; `-` for stdin. |
| `--name` | No | Name of the resource; default: the site name. |
| `--verify-user` | No | Ask your passphrase again to verify you, as websites requiring user verification need, unless your preference is `non-strict`. |

## passkey sign-in

Sign in to a website with a passkey, from the `PublicKeyCredentialRequestOptionsJSON` it gave
`navigator.credentials.get()`. Prints the `AuthenticationResponseJSON` to give the website.
`authenticate` is another name for it.

```bash
passbolt passkey sign-in --origin <origin> --options <file> [--resource <id>] [--verify-user]
```

| Flag | Required | Description |
|---|---|---|
| `--origin` | Yes | Origin of the website. |
| `--options` | Yes | File of the options; `-` for stdin. |
| `--resource` | No | The passkey resource to sign with, when several answer. |
| `--verify-user` | No | Ask your passphrase again to verify you. |

## Examples

### Register, then sign in

```bash
passbolt passkey register --origin https://login.example.com --options create.json --verify-user
passbolt passkey sign-in --origin https://login.example.com --options get.json | jq .response
```

### Choose among several passkeys

```bash
passbolt passkey list --rp-id example.com
passbolt passkey sign-in --origin https://example.com --options get.json --resource <RESOURCE_UUID>
```
