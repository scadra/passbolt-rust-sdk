---
title: PHP
sidebar_position: 9.5
---

# PHP

Use the `switch-case/passbolt-sdk` Composer package to log in to Passbolt and read, write and
share secrets from PHP.

## Installation

The package is on Packagist. It needs PHP 8.1 or later with the FFI extension, and holds the
native library of Linux (x86_64, aarch64), macOS (x86_64, arm64) and Windows (x86_64).

```bash
composer require switch-case/passbolt-sdk
```

The CLI allows FFI by default. Under PHP-FPM or Apache, set `ffi.enable=true` in `php.ini`, or
preload the package (`ffi.enable=preload` and `opcache.preload`).

The encryption runs in the Rust SDK, with GopenPGP: the package needs neither GnuPG nor
`ext-gnupg`.

## Initialize

Log in with `Passbolt\Session::login`. Its calls block until the server answers. The session is
released when the object is destroyed; `logout()` ends it on the server too.

```php
use Passbolt\Session;

$session = Session::login(
    'https://passbolt.example.com',
    file_get_contents('private.asc'),
    getenv('PASSBOLT_PASSPHRASE'),
);
try {
    foreach ($session->listResourceViews(['search' => 'github']) as $view) {
        echo $view['id'], ' ', $view['name'], PHP_EOL;
    }
} finally {
    $session->logout();
}
```

## Login options

`login` takes an array of options after the URL, the key and the passphrase. Every option is
optional.

| Option | Description |
|---|---|
| `serverPublicKey` | The armored server key pinned with `Passbolt::fetchServerKey`. |
| `metadataKeyFingerprint` | The pinned fingerprint of the shared metadata key. |
| `mfaTotpToken` | The base32 TOTP secret, for an account with TOTP. |
| `totpCode` | A TOTP code, answering the MFA challenge once. |
| `timeoutSeconds` | Seconds a request may take. Default: 60; `0` waits forever. |
| `tlsSkipVerify` | Skip the certificate check. Default: `false`. |
| `proxy` | The proxy URL. |
| `clientCertificatePem`, `clientKeyPem` | The PEM certificate and key, for mTLS. |

A misspelled option is refused with `INVALID_ARGUMENT`, rather than ignored.

### Pin the server key

```php
use Passbolt\Passbolt;
use Passbolt\Session;

$serverKey = Passbolt::fetchServerKey('https://passbolt.example.com');
echo 'Check this fingerprint with your administrator: ', $serverKey['fingerprint'], PHP_EOL;

$session = Session::login('https://passbolt.example.com', $privateKey, $passphrase, [
    'serverPublicKey' => $serverKey['armoredKey'],
]);
```

## Read resources

The calls return arrays in the shape of the [JavaScript](javascript.md) package: a resource view
has `name`, `username`, `uris`, `description`, `password`, and the decrypted `metadata` and
`secret` of every resource type.

### Read a password

```php
$view = $session->getResourceView($resourceId);
echo $view['password'];
```

## Create and share resources

`createResource` takes the fields of the resource, `updateResource` the fields to change. The
type follows the fields and the server's default version when you leave it out. The permission
types are 1 (read), 7 (update) and 15 (owner); -1 revokes.

### Create, update, share and move a resource

```php
$created = $session->createResource(['name' => 'GitHub', 'username' => 'ada', 'password' => '…']);
$session->updateResource($created['id'], ['password' => 'new']);
$session->shareResource($created['id'], ['userIds' => [$userId], 'permissionType' => 7]);

$folder = $session->createFolder('Ops');
$session->moveResource($created['id'], $folder['id']);
```

## Passkeys

Register a passkey with a website and sign in with it, from the WebAuthn options the website gives in their JSON form; the answer is the JSON `navigator.credentials` resolves to. The secret of a passkey never leaves the SDK. See [passkeys](../guides/passkeys.md).

### Register a passkey, then sign in

```php
$registration = $session->registerPasskey($origin, $creationOptions, userVerified: true);
sendToWebsite($registration['response']);

$choices = $session->findPasskeysForRequest($origin, $requestOptions);
$authentication = $session->authenticateWithPasskey(
    $origin,
    $requestOptions,
    userVerified: false,
    resourceId: $choices[0]['id'],
);
sendToWebsite($authentication['response']);
```

## Generate a password

Generate passwords, passphrases of the EFF word list and PIN codes as the browser extension does,
from the password policies of the organization or from settings of your own. The settings are
those of the API; those you leave out keep the defaults of Passbolt.

### Generate secrets and rate them

```php
use Passbolt\Passbolt;

$policies = $session->getPasswordPolicies(); // the organization's: generator and settings
$secret = Passbolt::generateSecret($policies);

$password = Passbolt::generatePassword(['length' => 24]);
$passphrase = Passbolt::generatePassphrase(['words' => 6, 'word_case' => 'camelcase']);
$pinCode = Passbolt::generatePinCode(6);

Passbolt::secretStrength($password); // 'very-strong', as the extension shows it
Passbolt::secretEntropy($password); // in bits
```

## Handle errors

Every error of the SDK is a `Passbolt\PassboltException`. Its `errorCode` says what failed, with
the codes of the JavaScript package (`NETWORK`, `LOGIN_FAILED`, `MFA_REQUIRED`, `INVALID_KEY`,
`DECRYPTION_FAILED`, `NOT_FOUND`, `API`, `INVALID_ARGUMENT`…); an API error has its HTTP
`status` and the `validationErrors` of the server.

### Catch a missing resource and an API error

```php
use Passbolt\PassboltException;

try {
    $session->getResourceView($resourceId);
} catch (PassboltException $error) {
    match ($error->errorCode) {
        'NOT_FOUND' => print("no such resource\n"),
        'API' => print("the server answered {$error->status}: {$error->getMessage()}\n"),
        default => throw $error,
    };
}
```

## Method names

The methods and their arguments are those of the JavaScript session, in the same camelCase:
`listResources`, `getResourceView`, `createResource`, `shareFolder`, `listUsers`, `updateGroup`,
`savePasswordPolicies`… Filters and options are arrays:

- `listResources(['search' => …, 'favoritesOnly' => true, 'ownedByMe' => true])`
- `listUsers(['search' => …, 'groupId' => …, 'adminOnly' => true])`
- `shareFolder($id, ['userIds' => […], 'groupIds' => […], 'permissionType' => 7, 'withContent' => true])`

Without a session, `Passbolt\Passbolt` gives `encryptMessage`, `decryptMessage` (binary safe),
`getKeyFingerprint`, `openpgpEngine`, the generator and `fetchServerKey`.

## How it works

The package loads `passbolt-php`, a native library of the Rust SDK, with PHP's FFI. Each call
sends one JSON request, `{"op", "session", "args"}`, and reads one JSON answer; the library
overwrites the answer, which may hold secrets, once PHP has read it. `PASSBOLT_PHP_LIBRARY`
loads another build of the library (`cargo build -p passbolt-php`).

## Related

- [Overview](README.md): the concepts shared by every language.
- [JavaScript](javascript.md): the same methods, and the shape of the records.
- [Upgrading](upgrading.md): the breaking changes since the 0.1.1 packages.
