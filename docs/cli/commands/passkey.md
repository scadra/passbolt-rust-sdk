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

## The CLI and the browser extension

The CLI does what the browser extension does with passkeys, and its passkeys are the extension's:
one registered with the CLI signs in from the extension, and the other way round.

| Browser extension | CLI |
|---|---|
| Creates a passkey when a website asks | `passbolt passkey register` |
| Signs in with a passkey | `passbolt passkey sign-in` |
| Lets you choose among the passkeys of a website | `passbolt passkey list --rp-id`, then `--resource` |
| Verifies you when a website requires it | `--verify-user`, or the `non-strict` preference |
| Follows the settings of the organization | `passbolt passkey settings`, `passbolt passkey preference` |

The extension answers `navigator.credentials` in the browser by itself; the CLI is not in the
browser, so you give it the options of the website and give the website its answer. That is for
scripts and automation: test a WebAuthn sign in, or sign in to a service protected by passkeys from
CI or a server.

Passkeys stay in Passbolt, encrypted for you: the CLI decrypts one in memory to sign, and keeps no
copy in the keyring of the device. Sharing a passkey is sharing its resource, as with the extension.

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

### Sign in from a script

The website gives its request options and takes the answer back; here an API with two endpoints:

```bash
curl -s https://login.example.com/webauthn/options > get.json
passbolt passkey sign-in --origin https://login.example.com --options get.json \
  | curl -s -H 'Content-Type: application/json' -d @- https://login.example.com/webauthn/verify
```

### Choose among several passkeys

```bash
passbolt passkey list --rp-id example.com
passbolt passkey sign-in --origin https://example.com --options get.json --resource <RESOURCE_UUID>
```
