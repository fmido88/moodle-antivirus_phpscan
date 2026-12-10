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

namespace antivirus_phpscan;

use antivirus_phpscan\local\scan_engine;
use antivirus_phpscan\local\signature_store;

/**
 * Shared helpers for the antivirus_phpscan tests.
 *
 * Only harmless marker strings are used: a custom phpMussel hash signature for an arbitrary
 * text, and a pattern file containing a made-up marker. No real malware is ever written.
 *
 * @package    antivirus_phpscan
 * @category   test
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
final class testing_helper {
    /** Harmless marker detected by the test pattern file. */
    public const MARKER = 'PHPSCAN_TEST_MARKER_7f3a';

    /** Name of the signature reported for the test content. */
    public const SIGNATURE_NAME = 'Test.PHPScan.Fixture';

    /** Name of the custom signature file. */
    public const SIGNATURE_FILE = 'phpscantest.hdb';

    /** Content whose hash is the custom signature. */
    public const FIXTURE_CONTENT = "antivirus_phpscan unit test fixture - harmless content\n";

    /**
     * Redirect the downloaded data directory to a temporary one and reset caches.
     */
    public static function setup_store(): void {
        signature_store::$downloadroot = make_request_directory();
        scan_engine::reset();
    }

    /**
     * Restore the real downloaded data directory.
     */
    public static function teardown_store(): void {
        signature_store::$downloadroot = null;
        scan_engine::reset();
    }

    /**
     * Install the custom hash signature and make it the only active signature file.
     *
     * @param string $content Content that should be detected.
     */
    public static function install_signature(string $content = self::FIXTURE_CONTENT): void {
        $dir = signature_store::downloaded_dir(signature_store::SET_SIGNATURES);
        $data = "phpMussel \n" . hash('sha256', $content) . ':' . strlen($content) . ':' . self::SIGNATURE_NAME . "\n";
        signature_store::put($dir, self::SIGNATURE_FILE, $data);
        set_config('activesignatures', self::SIGNATURE_FILE, 'antivirus_phpscan');
        scan_engine::reset();
    }

    /**
     * Install a pattern file that detects the harmless marker.
     */
    public static function install_marker_pattern(): void {
        $dir = signature_store::downloaded_dir(signature_store::SET_PATTERNS);
        signature_store::put($dir, 'patterns_raw.txt', "# Test marker\n" . self::MARKER . "\n");
        scan_engine::reset();
    }

    /**
     * Create a file in a request directory.
     *
     * @param string $name File name.
     * @param string $content File content.
     * @param string|null $dir Directory (a new request directory by default).
     * @return string Full path.
     */
    public static function make_file(string $name, string $content, ?string $dir = null): string {
        $dir = $dir ?? make_request_directory();
        $path = $dir . '/' . $name;
        file_put_contents($path, $content);
        return $path;
    }
}
