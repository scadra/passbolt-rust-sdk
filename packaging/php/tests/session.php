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

// A session of the PHP package against the wiremock Passbolt of
// crates/passbolt-php/tests/php.rs, which runs it with PASSBOLT_URL, PASSBOLT_KEYS…

declare(strict_types=1);

foreach (['PassboltException', 'Native', 'Passbolt', 'Session'] as $class) {
    require __DIR__ . "/../src/$class.php";
}

use Passbolt\PassboltException;
use Passbolt\Session;

function check(bool $condition, string $what): void
{
    if (!$condition) {
        fwrite(STDERR, "failed: $what\n");
        exit(1);
    }
    echo "ok: $what\n";
}

$keys = getenv('PASSBOLT_KEYS');
$session = Session::login(
    getenv('PASSBOLT_URL'),
    file_get_contents("$keys/ada_private.asc"),
    'ada-passphrase',
    ['timeoutSeconds' => 10],
);
check($session->userId === getenv('PASSBOLT_USER_ID'), 'login gives the user');

$view = $session->getResourceView(getenv('PASSBOLT_RESOURCE_ID'));
check($view['name'] === 'GitHub' && $view['password'] === 's3cr3t', 'a resource view is decrypted');

$resources = $session->listResources(['search' => 'Git']);
check(count($resources) === 1 && $resources[0]['name'] === 'GitHub', 'resources are listed with a filter');
$secret = $session->decryptResourceSecret($resources[0]);
check($secret['password'] === 's3cr3t', 'the secret of a listed resource is decrypted');

check($session->listFolders() === [], 'an empty filter lists everything');

try {
    $session->getFolder('5f6e7d8c-0000-4000-8000-0000000000f9');
    check(false, 'a missing folder is refused');
} catch (PassboltException $error) {
    check($error->errorCode === 'NOT_FOUND' && $error->status === 404, 'a missing folder is NOT_FOUND, 404');
}

try {
    $session->createResource(['name' => 'GitHub', 'pasword' => 's3cr3t']);
    check(false, 'a misspelled field is refused');
} catch (PassboltException $error) {
    check($error->errorCode === 'INVALID_ARGUMENT', 'a misspelled field is INVALID_ARGUMENT');
}

$session->logout();
check(true, 'logout');
