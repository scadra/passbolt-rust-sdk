<?php

/**
 * Passbolt ~ Open source password manager for teams
 * Copyright (c) Passbolt SA (https://www.passbolt.com)
 *
 * Licensed under GNU Affero General Public License version 3 of the or any later version.
 * For full copyright and license information, please see the LICENSE
 * Redistributions of files must retain the above copyright notice.
 *
 * @copyright     Copyright (c) Passbolt SA (https://www.passbolt.com)
 * @license       https://opensource.org/licenses/AGPL-3.0 AGPL License
 * @link          https://www.passbolt.com Passbolt(tm)
 * @since         0.1.1
 */

// The installed Composer package loads its native library, maps Rust errors to
// PassboltException, and runs the generator and the OpenPGP engine of the platform.
// php packaging/smoke/smoke.php <path of the package's vendor/autoload.php>

declare(strict_types=1);

require $argv[1] ?? __DIR__ . '/vendor/autoload.php';

use Passbolt\Passbolt;
use Passbolt\PassboltException;

function fail(string $why): never
{
    fwrite(STDERR, "failed: $why\n");
    exit(1);
}

try {
    Passbolt::getKeyFingerprint('not a key');
    fail('expected an error');
} catch (PassboltException $error) {
    if ($error->errorCode !== 'INVALID_KEY') {
        fail("code {$error->errorCode}");
    }
    echo "ok: {$error->errorCode}: {$error->getMessage()}\n";
}

// The generator of the extension, without a session.
strlen(Passbolt::generatePassword(['length' => 24])) === 24 || fail('password');
$passphrase = Passbolt::generatePassphrase(['words' => 5, 'word_separator' => '-', 'word_case' => 'uppercase']);
$passphrase === strtoupper($passphrase) || fail("passphrase: $passphrase");
strlen(Passbolt::generatePinCode(6)) === 6 || fail('pin');
echo "ok: generator\n";

// The OpenPGP engine of the native library encrypts and decrypts in this host: a test key of the
// repository, CI checking the engine each package is built with.
$engine = Passbolt::openpgpEngine();
$expected = getenv('PASSBOLT_EXPECTED_ENGINE');
if (is_string($expected) && $expected !== '' && $engine !== $expected) {
    fail("engine $engine, expected $expected");
}
$keys = getenv('PASSBOLT_SMOKE_KEYS') ?: 'crates/passbolt-sdk/tests/fixtures/keys';
$armored = Passbolt::encryptMessage("smoke\0", [file_get_contents("$keys/erin_public.asc")]);
$plaintext = Passbolt::decryptMessage($armored, file_get_contents("$keys/erin_private.asc"), 'erin-passphrase');
$plaintext === "smoke\0" || fail('the message did not come back');
echo "ok: $engine encrypts and decrypts\n";
