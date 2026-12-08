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
 * What the SDK does without a session: OpenPGP, the secret generator of the browser extension,
 * and the server key to pin before the first login.
 *
 *     $fingerprint = Passbolt::getKeyFingerprint(file_get_contents('private.asc'));
 *     $password = Passbolt::generatePassword(['length' => 24]);
 */
final class Passbolt
{
    /** The OpenPGP engine of the native library: `gopenpgp`, `openpgpjs` or `rpgp`. */
    public static function openpgpEngine(): string
    {
        return Native::call('openpgpEngine');
    }

    /** The fingerprint of an armored private key, in upper-case hexadecimal. */
    public static function getKeyFingerprint(string $privateKeyArmored): string
    {
        return Native::call('getKeyFingerprint', ['privateKeyArmored' => $privateKeyArmored]);
    }

    /**
     * The armored message of `$plaintext`, encrypted for every armored public key.
     *
     * @param list<string> $publicKeysArmored
     */
    public static function encryptMessage(string $plaintext, array $publicKeysArmored): string
    {
        return Native::call('encryptMessage', [
            'plaintext' => base64_encode($plaintext),
            'publicKeysArmored' => $publicKeysArmored,
        ]);
    }

    /** The plaintext of an armored message, decrypted with an armored private key. */
    public static function decryptMessage(
        string $armoredMessage,
        string $privateKeyArmored,
        string $passphrase,
    ): string {
        $plaintext = Native::call('decryptMessage', [
            'armoredMessage' => $armoredMessage,
            'privateKeyArmored' => $privateKeyArmored,
            'passphrase' => $passphrase,
        ]);
        return base64_decode($plaintext, true);
    }

    /**
     * A password drawn as the extension draws it: 18 characters of every set but emoji by
     * default. `$settings` in the shape of the API (`length`, `masks`…); those left out keep
     * their default.
     *
     * @param array<string, mixed> $settings
     */
    public static function generatePassword(array $settings = []): string
    {
        return Native::call('generatePassword', self::settings($settings));
    }

    /**
     * A passphrase of the EFF word list: 9 lowercase words joined by spaces by default
     * (`words`, `word_separator`, `word_case`).
     *
     * @param array<string, mixed> $settings
     */
    public static function generatePassphrase(array $settings = []): string
    {
        return Native::call('generatePassphrase', self::settings($settings));
    }

    /**
     * A secret from the default generator of `$policies`, those of
     * `Session::getPasswordPolicies()`.
     *
     * @param array<string, mixed> $policies
     */
    public static function generateSecret(array $policies): string
    {
        return Native::call('generateSecret', ['policies' => $policies]);
    }

    /** A PIN code of `$length` digits (4 by default), brought within 4 to 12. */
    public static function generatePinCode(?int $length = null): string
    {
        return Native::call('generatePinCode', $length === null ? [] : ['length' => $length]);
    }

    /** The entropy of `$secret` in bits, measured as the extension does. */
    public static function secretEntropy(string $secret): float
    {
        return (float) Native::call('secretEntropy', ['secret' => $secret]);
    }

    /** The strength the extension shows for `$secret`: `very-weak`… `very-strong`. */
    public static function secretStrength(string $secret): string
    {
        return Native::call('secretStrength', ['secret' => $secret]);
    }

    /**
     * The server key to pin, `['fingerprint' => …, 'armoredKey' => …]`, the fingerprint computed
     * from the key: show it to the user, then pass `armoredKey` as the `serverPublicKey` option
     * of `Session::login`. `$options`: `tlsSkipVerify`, `proxy`, `timeoutSeconds`,
     * `clientCertificatePem`, `clientKeyPem`.
     *
     * @param array<string, mixed> $options
     * @return array{fingerprint: string, armoredKey: string}
     */
    public static function fetchServerKey(string $serverUrl, array $options = []): array
    {
        return Native::call('fetchServerKey', ['serverUrl' => $serverUrl] + self::options($options));
    }

    /**
     * `['settings' => …]`, without the key when there are none.
     *
     * @param array<string, mixed> $settings
     * @return array<string, mixed>
     */
    private static function settings(array $settings): array
    {
        return $settings === [] ? [] : ['settings' => $settings];
    }

    /**
     * `['options' => …]`, without the key when there are none.
     *
     * @param array<string, mixed> $options
     * @return array<string, mixed>
     */
    private static function options(array $options): array
    {
        return $options === [] ? [] : ['options' => $options];
    }
}
