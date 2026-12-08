---
name: passbolt-sdk
description: "Use when writing, running or fixing code that calls a Passbolt server through the Passbolt SDK, in any language: Python (import passbolt), JavaScript or TypeScript (@switch-case/passbolt-sdk), .NET (Passbolt.Sdk), Go, Java, Kotlin on Android, Swift, Ruby, PHP (switch-case/passbolt-sdk), Rust, or the passbolt CLI. Triggers: logging in with an OpenPGP private key and its passphrase; reading, creating, updating, rotating, moving or deleting passwords and other resources; folders; sharing with users or groups, changing or revoking a permission; favorites; TOTP and password generation; SDK errors (wrong passphrase, not found, HTTP 400, 403 or 404, self-signed certificates, TLS)."
metadata:
  author: passbolt-rust-sdk
  version: "0.1.0"
---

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
| PHP | `switch-case/passbolt-sdk` (`Passbolt\Session`) | `docs/sdk/php.md` |
| Rust | `passbolt-sdk` | `docs/sdk/rust.md` |

The concepts shared by every language: `docs/sdk/README.md` and `docs/concepts.md`.
