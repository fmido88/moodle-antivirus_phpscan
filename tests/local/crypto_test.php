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
 * Tests for the data file encoder.
 *
 * @package    antivirus_phpscan
 * @category   test
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
#[CoversClass(crypto::class)]
final class crypto_test extends \advanced_testcase {
    /**
     * The shipped key is 32 bytes.
     */
    public function test_get_key(): void {
        $key = crypto::get_key();
        $this->assertSame(32, strlen($key));
        $this->assertSame($key, crypto::get_key());
    }

    /**
     * Data provider for round trips.
     *
     * @return array
     */
    public static function roundtrip_provider(): array {
        return [
            'empty' => [''],
            'text' => ["Hello world\nsecond line\n"],
            'binary' => [implode('', array_map('chr', range(0, 255)))],
            'large' => [str_repeat("0123456789abcdef\x00\xff", 100000)],
        ];
    }

    /**
     * Encoding then decoding returns the original data.
     *
     * @param string $data
     */
    #[DataProvider('roundtrip_provider')]
    public function test_encode_decode_roundtrip(string $data): void {
        $blob = crypto::encode($data);
        $this->assertTrue(crypto::is_encoded($blob));
        $this->assertSame(crypto::MAGIC, substr($blob, 0, strlen(crypto::MAGIC)));
        $this->assertSame($data, crypto::decode($blob));
    }

    /**
     * Each encoding uses a fresh IV, so blobs differ, and the plain text is not visible.
     */
    public function test_encode_is_randomised_and_opaque(): void {
        $data = str_repeat('visible-plain-text-', 50);
        $one = crypto::encode($data);
        $two = crypto::encode($data);
        $this->assertNotSame($one, $two);
        $this->assertStringNotContainsString('visible-plain-text-', $one);
        $this->assertLessThan(strlen($data), strlen($one));
    }

    /**
     * Only blobs with the header and some payload count as encoded.
     */
    public function test_is_encoded(): void {
        $this->assertTrue(crypto::is_encoded(crypto::encode('x')));
        $this->assertFalse(crypto::is_encoded('plain data'));
        $this->assertFalse(crypto::is_encoded(''));
        // Header only, no IV or payload.
        $this->assertFalse(crypto::is_encoded(crypto::MAGIC));
        $this->assertFalse(crypto::is_encoded(crypto::MAGIC . str_repeat('a', 16)));
        $this->assertTrue(crypto::is_encoded(crypto::MAGIC . str_repeat('a', 17)));
    }

    /**
     * Plain data cannot be decoded.
     */
    public function test_decode_plain_data_throws(): void {
        $this->expectException(\moodle_exception::class);
        $this->expectExceptionMessage(get_string('error:decode', 'antivirus_phpscan'));
        crypto::decode('this is not an encoded blob at all');
    }

    /**
     * A blob with a corrupted payload cannot be decoded.
     */
    public function test_decode_tampered_data_throws(): void {
        $blob = crypto::encode(str_repeat('some payload ', 100));
        $header = strlen(crypto::MAGIC) + 16;
        // Corrupt the ciphertext bytes (AES-CBC then yields garbage that cannot be inflated).
        $tampered = substr($blob, 0, $header) . strrev(substr($blob, $header));
        $this->expectException(\moodle_exception::class);
        crypto::decode($tampered);
    }

    /**
     * A truncated blob cannot be decoded.
     */
    public function test_decode_truncated_data_throws(): void {
        $blob = crypto::encode(str_repeat('some payload ', 100));
        $this->expectException(\moodle_exception::class);
        crypto::decode(substr($blob, 0, strlen(crypto::MAGIC) + 16 + 5));
    }

    /**
     * Files are written encoded and read back.
     */
    public function test_write_file_read_file(): void {
        $path = make_request_directory() . '/data.enc';
        $data = "line one\nline two\n" . random_bytes(64);
        crypto::write_file($path, $data);

        $this->assertFileExists($path);
        $raw = file_get_contents($path);
        $this->assertTrue(crypto::is_encoded($raw));
        $this->assertStringNotContainsString('line one', $raw);
        $this->assertSame($data, crypto::read_file($path));
        // No temporary files are left behind.
        $this->assertSame(['data.enc'], array_values(array_diff(scandir(dirname($path)), ['.', '..'])));
    }

    /**
     * Reading a missing file fails.
     */
    public function test_read_file_missing_throws(): void {
        $this->expectException(\moodle_exception::class);
        crypto::read_file(make_request_directory() . '/missing.enc');
    }

    /**
     * Reading a file that is not encoded fails.
     */
    public function test_read_file_plain_throws(): void {
        $path = make_request_directory() . '/plain.enc';
        file_put_contents($path, 'plain text');
        $this->expectException(\moodle_exception::class);
        crypto::read_file($path);
    }

    /**
     * Writing into a missing directory fails and leaves nothing behind.
     */
    public function test_write_file_bad_directory_throws(): void {
        $path = make_request_directory() . '/nodir/data.enc';
        $this->expectException(\moodle_exception::class);
        crypto::write_file($path, 'data');
    }
}
