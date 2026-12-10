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

declare(strict_types=1);

namespace Passbolt;

/**
 * Every error the SDK throws: `catch (PassboltException $e)`, then `$e->errorCode` says what
 * failed, with the codes of the JavaScript package: `NETWORK`, `TIMEOUT`, `LOGIN_FAILED`,
 * `WRONG_PASSPHRASE`, `MFA_REQUIRED`, `MFA_FAILED`, `SESSION_EXPIRED`,
 * `SERVER_IDENTITY_MISMATCH`, `INVALID_KEY`, `DECRYPTION_FAILED`, `ENCRYPTION_FAILED`,
 * `SIGNATURE_INVALID`, `UNTRUSTED_METADATA_KEY`, `NOT_FOUND`, `API`, `INVALID_RESPONSE`,
 * `CONFIG`, `INVALID_ARGUMENT`, `UNKNOWN`… The passkey ceremonies add `PASSKEY_UNSUPPORTED`
 * (let another authenticator answer), `PASSKEY_USER_VERIFICATION_REQUIRED`, `PASSKEY_EXCLUDED`,
 * `PASSKEY_NO_CREDENTIAL`, `PASSKEY_AMBIGUOUS`, `PASSKEY_UNAVAILABLE`, `PASSKEY_NOT_REGISTERED`.
 */
final class PassboltException extends \RuntimeException
{
    /**
     * @param string $errorCode What failed, as `PassboltErrorCode` in JavaScript.
     * @param int|null $status The HTTP status of an API error.
     * @param array<mixed>|null $validationErrors The validation errors of the server.
     */
    public function __construct(
        string $message,
        public readonly string $errorCode,
        public readonly ?int $status = null,
        public readonly ?array $validationErrors = null,
    ) {
        parent::__construct($message, $status ?? 0);
    }
}
