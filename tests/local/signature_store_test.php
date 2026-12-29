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

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * Tests for the signature store.
 *
 * @package    antivirus_phpscan
 * @category   test
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
#[CoversClass(signature_store::class)]
final class signature_store_test extends \advanced_testcase {
    /**
     * Use a temporary download root.
     */
    protected function setUp(): void {
        parent::setUp();
        $this->resetAfterTest();
        signature_store::$downloadroot = make_request_directory();
        signature_store::reset_memo();
    }

    /**
     * Restore the real download root.
     */
    protected function tearDown(): void {
        signature_store::$downloadroot = null;
        signature_store::reset_memo();
        parent::tearDown();
    }

    /**
     * Directory helpers.
     */
    public function test_directories(): void {
        global $CFG;
        $this->assertSame(
            dirname(__DIR__, 2) . '/data/signatures',
            signature_store::bundled_dir(signature_store::SET_SIGNATURES)
        );
        $this->assertSame(
            signature_store::$downloadroot . '/patterns',
            signature_store::downloaded_dir(signature_store::SET_PATTERNS)
        );
        signature_store::$downloadroot = null;
        $this->assertSame(
            $CFG->dataroot . '/antivirus_phpscan/signatures',
            signature_store::downloaded_dir(signature_store::SET_SIGNATURES)
        );
    }

    /**
     * Data provider for file names.
     *
     * @return array
     */
    public static function valid_name_provider(): array {
        return [
            'simple' => ['clamav.db', true],
            'underscore' => ['clamav_regex.htdb', true],
            'dash' => ['a-b.db', true],
            'digits first' => ['1abc', true],
            'empty' => ['', false],
            'parent' => ['../x', false],
            'embedded parent' => ['a..b', false],
            'slash' => ['a/b', false],
            'backslash' => ['a\\b', false],
            'leading dot' => ['.hidden', false],
            'space' => ['a b', false],
            'only dots' => ['..', false],
        ];
    }

    /**
     * Name validation.
     *
     * @param string $name
     * @param bool $expected
     */
    #[DataProvider('valid_name_provider')]
    public function test_valid_name(string $name, bool $expected): void {
        $this->assertSame($expected, signature_store::valid_name($name));
    }

    /**
     * Put, read, header and size.
     */
    public function test_put_and_read(): void {
        $dir = signature_store::downloaded_dir(signature_store::SET_SIGNATURES);
        $data = "phpMussel \nabcdef:12:Test.Name\n";
        signature_store::put($dir, 'unit.hdb', $data, '1.2.3');

        $this->assertFileExists($dir . '/unit.hdb.enc');
        $this->assertFileExists($dir . '/manifest.json');
        $this->assertTrue(signature_store::has(signature_store::SET_SIGNATURES, 'unit.hdb'));
        $this->assertSame($data, signature_store::read(signature_store::SET_SIGNATURES, 'unit.hdb'));
        $this->assertSame(
            substr($data, 0, signature_store::HEADER_BYTES),
            signature_store::header(signature_store::SET_SIGNATURES, 'unit.hdb')
        );
        $this->assertSame(strlen($data), signature_store::size(signature_store::SET_SIGNATURES, 'unit.hdb'));

        $manifest = signature_store::read_manifest($dir);
        $this->assertSame(strlen($data), $manifest['unit.hdb']['size']);
        $this->assertSame(hash('sha256', $data), $manifest['unit.hdb']['sha256']);
        $this->assertSame('1.2.3', $manifest['unit.hdb']['version']);
        $this->assertSame(base64_encode(substr($data, 0, 10)), $manifest['unit.hdb']['header']);
        $this->assertArrayHasKey('timemodified', $manifest['unit.hdb']);
    }

    /**
     * Unknown files are reported as unavailable.
     */
    public function test_unavailable_file(): void {
        $set = signature_store::SET_SIGNATURES;
        $this->assertFalse(signature_store::has($set, 'doesnotexist.db'));
        $this->assertNull(signature_store::locate($set, 'doesnotexist.db'));
        $this->assertNull(signature_store::header($set, 'doesnotexist.db'));
        $this->assertNull(signature_store::size($set, 'doesnotexist.db'));
        $this->assertNull(signature_store::read($set, 'doesnotexist.db'));
        $this->assertNull(signature_store::locate($set, '../x'));
    }

    /**
     * Invalid names cannot be stored.
     */
    public function test_put_invalid_name(): void {
        $this->expectException(\coding_exception::class);
        signature_store::put(signature_store::downloaded_dir(signature_store::SET_SIGNATURES), '../evil', 'data');
    }

    /**
     * A downloaded file is preferred over the bundled one with the same name.
     */
    public function test_locate_prefers_downloaded(): void {
        $set = signature_store::SET_PATTERNS;
        $name = 'patterns_raw.txt';
        $bundled = signature_store::bundled_dir($set);

        $found = signature_store::locate($set, $name);
        $this->assertNotNull($found);
        $this->assertSame($bundled, $found[0]);
        $bundledcontent = signature_store::read($set, $name);

        $downloaded = signature_store::downloaded_dir($set);
        signature_store::put($downloaded, $name, "# Override\nOVERRIDE_PATTERN\n", 'v2');
        $found = signature_store::locate($set, $name);
        $this->assertSame($downloaded, $found[0]);
        $this->assertSame('v2', $found[1]['version']);
        $this->assertSame("# Override\nOVERRIDE_PATTERN\n", signature_store::read($set, $name));

        // Removing the downloaded file falls back to the bundled one.
        signature_store::remove($downloaded, $name);
        $found = signature_store::locate($set, $name);
        $this->assertSame($bundled, $found[0]);
        $this->assertSame($bundledcontent, signature_store::read($set, $name));
    }

    /**
     * Available lists bundled and downloaded files with their source.
     */
    public function test_available(): void {
        $set = signature_store::SET_SIGNATURES;
        $before = signature_store::available($set);
        $this->assertNotEmpty($before);
        foreach ($before as $entry) {
            $this->assertSame('bundled', $entry['source']);
        }
        $names = array_keys($before);
        $sorted = $names;
        sort($sorted);
        $this->assertSame($sorted, $names);

        $dir = signature_store::downloaded_dir($set);
        signature_store::put($dir, 'zzunit.hdb', "phpMussel \nx\n");
        $first = $names[0];
        signature_store::put($dir, $first, "phpMussel \ny\n");

        $after = signature_store::available($set);
        $this->assertSame('downloaded', $after['zzunit.hdb']['source']);
        $this->assertSame('downloaded', $after[$first]['source']);
        $this->assertCount(count($before) + 1, $after);
    }

    /**
     * Removing a file deletes it and its manifest entry; removing a missing one is harmless.
     */
    public function test_remove(): void {
        $dir = signature_store::downloaded_dir(signature_store::SET_SIGNATURES);
        signature_store::put($dir, 'gone.hdb', "phpMussel \nx\n");
        $this->assertTrue(signature_store::has(signature_store::SET_SIGNATURES, 'gone.hdb'));

        signature_store::remove($dir, 'gone.hdb');
        $this->assertFileDoesNotExist($dir . '/gone.hdb.enc');
        $this->assertArrayNotHasKey('gone.hdb', signature_store::read_manifest($dir));
        $this->assertFalse(signature_store::has(signature_store::SET_SIGNATURES, 'gone.hdb'));

        signature_store::remove($dir, 'neverexisted.hdb');
        $this->assertFalse(signature_store::has(signature_store::SET_SIGNATURES, 'neverexisted.hdb'));
    }

    /**
     * Manifests round trip, sorted by name.
     */
    public function test_manifest_roundtrip(): void {
        $dir = signature_store::downloaded_dir(signature_store::SET_SIGNATURES);
        mkdir($dir, 0777, true);
        $this->assertSame([], signature_store::read_manifest($dir));

        $manifest = [
            'b.db' => ['header' => 'aGk=', 'size' => 2, 'sha256' => 'x', 'version' => '1', 'timemodified' => 5],
            'a.db' => ['header' => 'aGk=', 'size' => 3, 'sha256' => 'y', 'version' => '2', 'timemodified' => 6],
        ];
        signature_store::write_manifest($dir, $manifest);
        ksort($manifest);
        $this->assertSame($manifest, signature_store::read_manifest($dir));

        // Re-read from disk.
        signature_store::reset_memo();
        $this->assertSame($manifest, signature_store::read_manifest($dir));
        $this->assertSame(['a.db', 'b.db'], array_keys(json_decode(file_get_contents($dir . '/manifest.json'), true)));
    }

    /**
     * A corrupt manifest is treated as empty.
     */
    public function test_corrupt_manifest(): void {
        $dir = signature_store::downloaded_dir(signature_store::SET_SIGNATURES);
        mkdir($dir, 0777, true);
        file_put_contents($dir . '/manifest.json', 'this is not json');
        $this->assertSame([], signature_store::read_manifest($dir));
    }

    /**
     * Writing a manifest into a missing directory fails.
     */
    public function test_write_manifest_failure(): void {
        $this->expectException(\moodle_exception::class);
        signature_store::write_manifest(signature_store::$downloadroot . '/nodir', ['a.db' => []]);
    }

    /**
     * Resetting the memo drops cached manifests and data.
     */
    public function test_reset_memo(): void {
        $dir = signature_store::downloaded_dir(signature_store::SET_SIGNATURES);
        signature_store::put($dir, 'memo.hdb', "phpMussel \none\n");
        $this->assertSame("phpMussel \none\n", signature_store::read(signature_store::SET_SIGNATURES, 'memo.hdb'));

        // Replace the file behind the store's back; the memo still serves the old data.
        crypto::write_file($dir . '/memo.hdb.enc', "phpMussel \ntwo\n");
        $this->assertSame("phpMussel \none\n", signature_store::read(signature_store::SET_SIGNATURES, 'memo.hdb'));

        signature_store::reset_memo();
        $this->assertSame("phpMussel \ntwo\n", signature_store::read(signature_store::SET_SIGNATURES, 'memo.hdb'));
    }

    /**
     * The plugin ships a full set of signatures, none of them executable-only sets enabled by default.
     */
    public function test_bundled_signatures(): void {
        $manifest = signature_store::read_manifest(signature_store::bundled_dir(signature_store::SET_SIGNATURES));
        $this->assertGreaterThanOrEqual(40, count($manifest));
        foreach ($manifest as $name => $entry) {
            $this->assertFileExists(signature_store::bundled_dir(signature_store::SET_SIGNATURES) . '/' . $name . '.enc');
            $this->assertTrue(signature_store::valid_name($name));
            $this->assertNotEmpty($entry['size']);
            $this->assertNotEmpty($entry['sha256']);
        }
        $default = scan_engine::default_signatures();
        $this->assertNotEmpty($default);
        foreach (scan_engine::EXECUTABLE_SIGNATURES as $name) {
            $this->assertNotContains($name, $default);
        }
        // The shipped signature headers allow classification without decoding.
        $this->assertSame(10, strlen(signature_store::header(signature_store::SET_SIGNATURES, $default[0])));
    }

    /**
     * The plugin ships the five pattern files.
     */
    public function test_bundled_patterns(): void {
        $manifest = signature_store::read_manifest(signature_store::bundled_dir(signature_store::SET_PATTERNS));
        $expected = ['patterns_iraw.txt', 'patterns_raw.txt', 'patterns_re.txt', 'php_functions.txt', 'php_keywords.txt'];
        $names = array_keys($manifest);
        sort($names);
        $this->assertSame($expected, $names);
        foreach ($expected as $name) {
            $this->assertNotSame('', trim(signature_store::read(signature_store::SET_PATTERNS, $name)));
        }
    }
}
