<?php
// This file is part of Moodle - http://moodle.org/
//
// Moodle is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Moodle is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with Moodle.  If not, see <http://www.gnu.org/licenses/>.

namespace antivirus_phpscan\local;

/**
 * Encodes signature and pattern data at rest.
 *
 * Signature databases contain raw malware byte sequences, so desktop antivirus
 * products flag them when they sit on disk as plain text. Every data file this
 * plugin ships or downloads is stored compressed and AES-256-CBC encrypted, and
 * is only decoded in memory. This is obfuscation against false positives, not
 * a secrecy measure: the key ships with the plugin.
 *
 * File format: MAGIC (6 bytes) . IV (16 bytes) . ciphertext of gzdeflate(data).
 *
 * @package    antivirus_phpscan
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class crypto {
    /** File header identifying an encoded data file. */
    const MAGIC = 'PSCN01';

    /** Cipher used for the payload. */
    const CIPHER = 'aes-256-cbc';

    /** @var string|null Cached binary key. */
    private static ?string $key = null;

    /**
     * Return the binary key shipped in data/key.txt.
     *
     * @return string 32 raw bytes.
     */
    public static function get_key(): string {
        if (self::$key === null) {
            $hex = trim((string)@file_get_contents(dirname(__DIR__, 2) . '/data/key.txt'));
            $key = ($hex !== '' && ctype_xdigit($hex)) ? hex2bin($hex) : '';
            if (strlen($key) !== 32) {
                throw new \moodle_exception('error:missingkey', 'antivirus_phpscan');
            }
            self::$key = $key;
        }
        return self::$key;
    }

    /**
     * Compress and encrypt data.
     *
     * @param string $data Plain data.
     * @return string Encoded blob.
     */
    public static function encode(string $data): string {
        $iv = random_bytes(16);
        $cipher = openssl_encrypt(gzdeflate($data, 9), self::CIPHER, self::get_key(), OPENSSL_RAW_DATA, $iv);
        if ($cipher === false) {
            throw new \moodle_exception('error:encode', 'antivirus_phpscan');
        }
        return self::MAGIC . $iv . $cipher;
    }

    /**
     * Decrypt and decompress a blob produced by {@see encode()}.
     *
     * @param string $blob Encoded blob.
     * @return string Plain data.
     */
    public static function decode(string $blob): string {
        if (!self::is_encoded($blob)) {
            throw new \moodle_exception('error:decode', 'antivirus_phpscan');
        }
        $iv = substr($blob, strlen(self::MAGIC), 16);
        $cipher = substr($blob, strlen(self::MAGIC) + 16);
        $plain = openssl_decrypt($cipher, self::CIPHER, self::get_key(), OPENSSL_RAW_DATA, $iv);
        $data = ($plain === false) ? false : @gzinflate($plain);
        if ($data === false) {
            throw new \moodle_exception('error:decode', 'antivirus_phpscan');
        }
        return $data;
    }

    /**
     * Whether the blob carries the encoded-file header.
     *
     * @param string $blob
     * @return bool
     */
    public static function is_encoded(string $blob): bool {
        return strncmp($blob, self::MAGIC, strlen(self::MAGIC)) === 0 && strlen($blob) > strlen(self::MAGIC) + 16;
    }

    /**
     * Read and decode a file.
     *
     * @param string $path
     * @return string
     */
    public static function read_file(string $path): string {
        $blob = @file_get_contents($path);
        if ($blob === false) {
            throw new \moodle_exception('error:read', 'antivirus_phpscan', '', $path);
        }
        return self::decode($blob);
    }

    /**
     * Encode data and write it atomically to a file.
     *
     * @param string $path
     * @param string $data Plain data.
     */
    public static function write_file(string $path, string $data): void {
        $tmp = $path . '.tmp' . getmypid();
        if (@file_put_contents($tmp, self::encode($data)) === false || !@rename($tmp, $path)) {
            @unlink($tmp);
            throw new \moodle_exception('error:write', 'antivirus_phpscan', '', $path);
        }
    }
}
