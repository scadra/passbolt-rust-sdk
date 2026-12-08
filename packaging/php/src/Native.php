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
 * The native library of the SDK, through PHP's FFI: one call per operation, in JSON.
 *
 * The library of this platform ships under `lib/native/<os>-<arch>/`; `PASSBOLT_PHP_LIBRARY`
 * gives another path.
 *
 * @internal
 */
final class Native
{
    private const HEADER = <<<'C'
        char *passbolt_php_call(const char *input, size_t length, size_t *output_length);
        void passbolt_php_free(char *output, size_t length);
        C;

    private static ?\FFI $ffi = null;

    /**
     * Run the operation `$op` with `$args`, on the session `$session` for the operations of a
     * session; its value, decoded as PHP arrays.
     *
     * @param array<string, mixed> $args
     * @throws PassboltException
     */
    public static function call(string $op, array $args = [], ?int $session = null): mixed
    {
        $request = ['op' => $op, 'args' => $args === [] ? new \stdClass() : $args];
        if ($session !== null) {
            $request['session'] = $session;
        }
        $input = json_encode($request, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $ffi = self::library();
        $length = $ffi->new('size_t');
        $output = $ffi->passbolt_php_call($input, strlen($input), \FFI::addr($length));
        try {
            $json = \FFI::string($output, $length->cdata);
        } finally {
            $ffi->passbolt_php_free($output, $length->cdata);
        }
        $response = json_decode($json, true, 512, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING);
        if (array_key_exists('error', $response)) {
            $error = $response['error'];
            throw new PassboltException(
                $error['message'],
                $error['code'],
                $error['status'] ?? null,
                $error['validationErrors'] ?? null,
            );
        }
        return $response['ok'];
    }

    /** The library, loaded once. */
    private static function library(): \FFI
    {
        if (self::$ffi === null) {
            if (!extension_loaded('ffi')) {
                throw new PassboltException('The Passbolt SDK needs the FFI extension of PHP', 'CONFIG');
            }
            self::$ffi = \FFI::cdef(self::HEADER, self::path());
        }
        return self::$ffi;
    }

    /** The library of this platform, or `PASSBOLT_PHP_LIBRARY`. */
    private static function path(): string
    {
        $given = getenv('PASSBOLT_PHP_LIBRARY');
        if (is_string($given) && $given !== '') {
            return $given;
        }
        $os = match (PHP_OS_FAMILY) {
            'Darwin' => 'darwin',
            'Windows' => 'windows',
            default => 'linux',
        };
        $arch = match (strtolower(php_uname('m'))) {
            'arm64', 'aarch64' => 'aarch64',
            default => 'x86_64',
        };
        $file = match ($os) {
            'darwin' => 'libpassbolt_php.dylib',
            'windows' => 'passbolt_php.dll',
            default => 'libpassbolt_php.so',
        };
        $path = dirname(__DIR__) . "/lib/native/$os-$arch/$file";
        if (!is_file($path)) {
            throw new PassboltException("No native library for $os-$arch: $path", 'CONFIG');
        }
        return $path;
    }
}
