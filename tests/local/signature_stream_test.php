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

/**
 * Tests for the read-only signature stream wrapper.
 *
 * @package    antivirus_phpscan
 * @category   test
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
#[CoversClass(signature_stream::class)]
final class signature_stream_test extends \advanced_testcase {
    /** @var string Content stored in the test signature file. */
    private const CONTENT = "phpMussel \nfirstline\nsecondline\nthirdline\n";

    /** @var string Wrapper prefix. */
    private string $prefix;

    /**
     * Store a test file in a temporary download root.
     */
    protected function setUp(): void {
        parent::setUp();
        $this->resetAfterTest();
        signature_store::$downloadroot = make_request_directory();
        signature_store::reset_memo();
        signature_store::put(
            signature_store::downloaded_dir(signature_store::SET_SIGNATURES),
            'stream.hdb',
            self::CONTENT
        );
        $this->prefix = signature_stream::register();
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
     * Registering is idempotent and returns the path prefix.
     */
    public function test_register(): void {
        $this->assertSame('phpscansig://', signature_stream::register());
        $this->assertSame('phpscansig://', signature_stream::register());
        $this->assertSame(1, count(array_keys(stream_get_wrappers(), 'phpscansig')));
        $this->assertSame('phpscansig://', $this->prefix);
    }

    /**
     * File checks used by phpMussel work.
     */
    public function test_file_checks(): void {
        $path = $this->prefix . 'stream.hdb';
        $this->assertTrue(is_file($path));
        $this->assertTrue(is_readable($path));
        $this->assertTrue(file_exists($path));
        $this->assertFalse(is_dir($path));
        $this->assertSame(strlen(self::CONTENT), filesize($path));
    }

    /**
     * Unknown files do not exist and cannot be opened.
     */
    public function test_unknown_file(): void {
        $path = $this->prefix . 'unknown.hdb';
        $this->assertFalse(file_exists($path));
        $this->assertFalse(is_file($path));
        $this->assertFalse(@filesize($path));
        $this->assertFalse(@fopen($path, 'r'));
        $this->assertFalse(@file_get_contents($path));
        $this->assertFalse(file_exists($this->prefix));
        $this->assertFalse(file_exists($this->prefix . '../stream.hdb'));
    }

    /**
     * The wrapper is read-only.
     */
    public function test_write_modes_fail(): void {
        $path = $this->prefix . 'stream.hdb';
        foreach (['w', 'a', 'x', 'c', 'r+', 'w+'] as $mode) {
            $this->assertFalse(@fopen($path, $mode), "Mode $mode must not open");
        }
        $this->assertFalse(@file_put_contents($path, 'overwrite'));
        $this->assertSame(self::CONTENT, signature_store::read(signature_store::SET_SIGNATURES, 'stream.hdb'));
    }

    /**
     * The first 10 bytes read through the wrapper equal the header kept in the manifest.
     */
    public function test_header_read(): void {
        $handle = fopen($this->prefix . 'stream.hdb', 'r');
        $this->assertNotFalse($handle);
        $header = fread($handle, 10);
        $this->assertSame(substr(self::CONTENT, 0, 10), $header);
        $this->assertSame(signature_store::header(signature_store::SET_SIGNATURES, 'stream.hdb'), $header);
        $this->assertSame(10, ftell($handle));
        fclose($handle);
    }

    /**
     * Full reads return the decoded content.
     */
    public function test_full_reads(): void {
        $path = $this->prefix . 'stream.hdb';
        $this->assertSame(self::CONTENT, file_get_contents($path));
        $this->assertSame(
            ["phpMussel ", 'firstline', 'secondline', 'thirdline'],
            file($path, FILE_IGNORE_NEW_LINES)
        );
        $this->assertSame(
            ["phpMussel \n", "firstline\n", "secondline\n", "thirdline\n"],
            file($path)
        );
    }

    /**
     * Header read then continued read is consistent.
     */
    public function test_header_then_rest(): void {
        $handle = fopen($this->prefix . 'stream.hdb', 'r');
        $this->assertSame(substr(self::CONTENT, 0, 10), fread($handle, 10));
        $this->assertFalse(feof($handle));
        $rest = stream_get_contents($handle);
        $this->assertSame(substr(self::CONTENT, 10), $rest);
        $this->assertTrue(feof($handle));
        fclose($handle);
    }

    /**
     * Seeking, telling and fstat.
     */
    public function test_seek_tell_stat(): void {
        $handle = fopen($this->prefix . 'stream.hdb', 'r');
        $stat = fstat($handle);
        $this->assertSame(strlen(self::CONTENT), $stat['size']);
        $this->assertSame(0100444, $stat['mode']);

        $this->assertSame(0, fseek($handle, 11));
        $this->assertSame(11, ftell($handle));
        $this->assertSame('firstline', fread($handle, 9));
        $this->assertSame(0, fseek($handle, -10, SEEK_END));
        $this->assertSame("thirdline\n", fread($handle, 100));
        $this->assertSame(0, fseek($handle, 2, SEEK_SET));
        $this->assertSame(0, fseek($handle, 3, SEEK_CUR));
        $this->assertSame(5, ftell($handle));
        $this->assertSame(-1, fseek($handle, -1, SEEK_SET));
        fclose($handle);
    }

    /**
     * Bundled signature files can be read through the wrapper and match the store.
     */
    public function test_bundled_file(): void {
        $names = scan_engine::default_signatures();
        $name = $names[0];
        $path = $this->prefix . $name;
        $this->assertTrue(is_file($path));
        $this->assertSame(signature_store::size(signature_store::SET_SIGNATURES, $name), filesize($path));
        $this->assertSame(
            signature_store::header(signature_store::SET_SIGNATURES, $name),
            file_get_contents($path, false, null, 0, 10)
        );
    }
}
