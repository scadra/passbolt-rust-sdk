# Passbolt SDK for PHP

Log in to a Passbolt server, then read, write and share its resources, folders, users and groups
from PHP. The encryption runs in the Rust SDK, loaded through PHP's FFI extension: no GnuPG, no
`ext-gnupg`.

```bash
composer require switch-case/passbolt-sdk
```

PHP 8.1 or later with the FFI extension (`ext-ffi`), on Linux (x86_64, aarch64), macOS (x86_64,
arm64) or Windows (x86_64). The native library of each platform ships in the package.

## Use it

```php
use Passbolt\PassboltException;
use Passbolt\Session;

$session = Session::login('https://passbolt.example.com', file_get_contents('private.asc'), $passphrase);
try {
    foreach ($session->listResourceViews(['search' => 'github']) as $view) {
        echo $view['name'], ' ', $view['username'], PHP_EOL;
    }
    $view = $session->getResourceView($id);
    echo $view['password'];
} catch (PassboltException $error) {
    echo $error->errorCode, ': ', $error->getMessage(); // NOT_FOUND, DECRYPTION_FAILED…
} finally {
    $session->logout();
}
```

The methods and their arguments are those of the JavaScript package (`listResources`,
`createResource`, `shareResource`, `createFolder`, `listUsers`, `updateGroup`…); records come
back as arrays in the same shape. Without a session, `Passbolt\Passbolt` encrypts, decrypts,
reads fingerprints and generates secrets as the browser extension does.

## Enable FFI

The CLI allows FFI by default. Under PHP-FPM or Apache, set `ffi.enable=true` in `php.ini`, or
preload the package (`ffi.enable=preload` with `opcache.preload`).

`PASSBOLT_PHP_LIBRARY` loads another build of the native library (`cargo build -p passbolt-php`).

## License

AGPL-3.0-or-later. The name "Passbolt" is a registered trademark of Passbolt SA.
