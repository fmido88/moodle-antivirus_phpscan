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
 * Locates and reads encoded data files (phpMussel signatures and scr34m patterns).
 *
 * Two locations are searched for each set, newest first:
 *  - downloaded: $CFG->dataroot/antivirus_phpscan/<set> (written by the updater task);
 *  - bundled: <plugin>/data/<set> (shipped with the plugin, used until a download exists).
 *
 * Each location holds "<name>.enc" files and a plain manifest.json describing them.
 *
 * @package    antivirus_phpscan
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class signature_store {
    /** phpMussel signature files. */
    const SET_SIGNATURES = 'signatures';

    /** scr34m malware scanner pattern files. */
    const SET_PATTERNS = 'patterns';

    /** Bytes of plain header kept in the manifest (phpMussel reads 10 bytes to classify a file). */
    const HEADER_BYTES = 10;

    /** @var array Decoded data memo, keyed by set/name. */
    private static array $memo = [];

    /** @var array Manifest memo, keyed by directory. */
    private static array $manifests = [];

    /** @var string|null Test override for the downloaded directory root. */
    public static ?string $downloadroot = null;

    /**
     * Directory for files shipped with the plugin.
     *
     * @param string $set
     * @return string
     */
    public static function bundled_dir(string $set): string {
        return dirname(__DIR__, 2) . '/data/' . $set;
    }

    /**
     * Directory for files fetched by the updater.
     *
     * @param string $set
     * @return string
     */
    public static function downloaded_dir(string $set): string {
        global $CFG;
        $root = self::$downloadroot ?? ($CFG->dataroot . '/antivirus_phpscan');
        return $root . '/' . $set;
    }

    /**
     * Validate a data file name.
     *
     * @param string $name
     * @return bool
     */
    public static function valid_name(string $name): bool {
        return (bool)preg_match('~^[a-z0-9][a-z0-9_.\-]*$~i', $name) && strpos($name, '..') === false;
    }

    /**
     * Read the manifest of a directory.
     *
     * @param string $dir
     * @return array name => entry (header, size, sha256, version, timemodified)
     */
    public static function read_manifest(string $dir): array {
        if (!array_key_exists($dir, self::$manifests)) {
            $json = @file_get_contents($dir . '/manifest.json');
            $data = $json === false ? [] : json_decode($json, true);
            self::$manifests[$dir] = is_array($data) ? $data : [];
        }
        return self::$manifests[$dir];
    }

    /**
     * Write the manifest of a directory.
     *
     * @param string $dir
     * @param array $manifest
     */
    public static function write_manifest(string $dir, array $manifest): void {
        ksort($manifest);
        $json = json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
        $tmp = $dir . '/manifest.json.tmp' . getmypid();
        if (@file_put_contents($tmp, $json) === false || !@rename($tmp, $dir . '/manifest.json')) {
            @unlink($tmp);
            throw new \moodle_exception('error:write', 'antivirus_phpscan', '', $dir . '/manifest.json');
        }
        self::$manifests[$dir] = $manifest;
    }

    /**
     * Store plain data as an encoded file and record it in the manifest.
     *
     * @param string $dir Target directory (created if missing).
     * @param string $name Data file name, e.g. clamav.db.
     * @param string $data Plain data.
     * @param string $version Upstream version label.
     */
    public static function put(string $dir, string $name, string $data, string $version = ''): void {
        if (!self::valid_name($name)) {
            throw new \coding_exception('Invalid data file name: ' . $name);
        }
        if (!is_dir($dir) && !@mkdir($dir, 0777, true) && !is_dir($dir)) {
            throw new \moodle_exception('error:write', 'antivirus_phpscan', '', $dir);
        }
        crypto::write_file($dir . '/' . $name . '.enc', $data);
        $manifest = self::read_manifest($dir);
        $manifest[$name] = [
            'header' => base64_encode(substr($data, 0, self::HEADER_BYTES)),
            'size' => strlen($data),
            'sha256' => hash('sha256', $data),
            'version' => $version,
            'timemodified' => time(),
        ];
        self::write_manifest($dir, $manifest);
        self::reset_memo();
    }

    /**
     * Remove a data file from a directory.
     *
     * @param string $dir
     * @param string $name
     */
    public static function remove(string $dir, string $name): void {
        $manifest = self::read_manifest($dir);
        if (isset($manifest[$name])) {
            unset($manifest[$name]);
            self::write_manifest($dir, $manifest);
        }
        @unlink($dir . '/' . $name . '.enc');
        self::reset_memo();
    }

    /**
     * Find which directory currently provides a file.
     *
     * @param string $set
     * @param string $name
     * @return array|null [dir, manifest entry] or null when unavailable.
     */
    public static function locate(string $set, string $name): ?array {
        if (!self::valid_name($name)) {
            return null;
        }
        foreach ([self::downloaded_dir($set), self::bundled_dir($set)] as $dir) {
            $manifest = self::read_manifest($dir);
            if (isset($manifest[$name]) && is_readable($dir . '/' . $name . '.enc')) {
                return [$dir, $manifest[$name]];
            }
        }
        return null;
    }

    /**
     * List every available file of a set with its metadata and source.
     *
     * @param string $set
     * @return array name => entry + ['source' => 'downloaded'|'bundled']
     */
    public static function available(string $set): array {
        $list = [];
        foreach (['bundled' => self::bundled_dir($set), 'downloaded' => self::downloaded_dir($set)] as $source => $dir) {
            foreach (self::read_manifest($dir) as $name => $entry) {
                if (is_readable($dir . '/' . $name . '.enc')) {
                    $list[$name] = $entry + ['source' => $source];
                }
            }
        }
        ksort($list);
        return $list;
    }

    /**
     * Whether a file is available.
     *
     * @param string $set
     * @param string $name
     * @return bool
     */
    public static function has(string $set, string $name): bool {
        return self::locate($set, $name) !== null;
    }

    /**
     * Return the plain header bytes of a file without decoding it.
     *
     * @param string $set
     * @param string $name
     * @return string|null
     */
    public static function header(string $set, string $name): ?string {
        $found = self::locate($set, $name);
        return $found ? (string)base64_decode($found[1]['header']) : null;
    }

    /**
     * Return the plain size of a file without decoding it.
     *
     * @param string $set
     * @param string $name
     * @return int|null
     */
    public static function size(string $set, string $name): ?int {
        $found = self::locate($set, $name);
        return $found ? (int)$found[1]['size'] : null;
    }

    /**
     * Decode and return a file's content (memoised for the request).
     *
     * @param string $set
     * @param string $name
     * @return string|null Null when unavailable.
     */
    public static function read(string $set, string $name): ?string {
        $key = $set . '/' . $name;
        if (!array_key_exists($key, self::$memo)) {
            $found = self::locate($set, $name);
            self::$memo[$key] = $found ? crypto::read_file($found[0] . '/' . $name . '.enc') : null;
        }
        return self::$memo[$key];
    }

    /**
     * Drop cached manifests and decoded data.
     */
    public static function reset_memo(): void {
        self::$memo = [];
        self::$manifests = [];
    }
}
