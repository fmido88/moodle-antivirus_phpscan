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

use antivirus_phpscan\testing_helper;
use PHPUnit\Framework\Attributes\CoversClass;

defined('MOODLE_INTERNAL') || die();

require_once(__DIR__ . '/../fixtures/testing_helper.php');

/**
 * Tests for the signature updater, using a fake fetcher (no network access).
 *
 * @package    antivirus_phpscan
 * @category   test
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
#[CoversClass(updater::class)]
final class updater_test extends \advanced_testcase {
    /** @var string Plain content of the gzipped test signature. */
    private const GZ_CONTENT = "phpMussel \nabc:3:Test.Gz\n";

    /** @var string Plain content of the uncompressed test signature. */
    private const PLAIN_CONTENT = "phpMussel \ndef:3:Test.Plain\n";

    /** @var string[] URLs requested through the fake fetcher. */
    private array $requested = [];

    /** @var array URL => body served by the fake fetcher. */
    private array $responses = [];

    /**
     * Use a temporary download root.
     */
    protected function setUp(): void {
        parent::setUp();
        $this->resetAfterTest();
        testing_helper::setup_store();
        $this->requested = [];
        $this->responses = [];
    }

    /**
     * Restore the real download root.
     */
    protected function tearDown(): void {
        testing_helper::teardown_store();
        parent::tearDown();
    }

    /**
     * Build the YAML catalogue entry for a file.
     *
     * @param string $name File name.
     * @param string $url Download URL.
     * @param string $to Target path.
     * @param string $version Version.
     * @param string $plain Plain content used for the checksum.
     * @return string
     */
    private function catalogue_entry(string $name, string $url, string $to, string $version, string $plain): string {
        return $name . ":\n"
            . " Name: \"Test " . $name . ".\"\n"
            . " Version: \"" . $version . "\"\n"
            . " Files:\n"
            . "  From:\n"
            . "   - \"" . $url . "\"\n"
            . "  To:\n"
            . "   - \"" . $to . "\"\n"
            . "  Checksum:\n"
            . "   - \"" . hash('sha256', $plain) . ':' . strlen($plain) . "\"\n";
    }

    /**
     * Serve a catalogue with two valid entries (gzipped and plain).
     *
     * @param string $version Version label of both entries.
     */
    private function serve_catalogue(string $version = '2026.1.1'): void {
        $yaml = "---\n"
            . $this->catalogue_entry('gz.hdb', 'https://example.invalid/gz.hdb.gz', 'signatures/gz.hdb', $version, self::GZ_CONTENT)
            . $this->catalogue_entry(
                'plain.hdb',
                'https://example.invalid/plain.hdb',
                'signatures/plain.hdb',
                $version,
                self::PLAIN_CONTENT
            );
        $this->responses[updater::SIGNATURES_METADATA_URL] = $yaml;
        $this->responses['https://example.invalid/gz.hdb.gz'] = gzencode(self::GZ_CONTENT);
        $this->responses['https://example.invalid/plain.hdb'] = self::PLAIN_CONTENT;
    }

    /**
     * Create an updater using the fake responses.
     *
     * @return updater
     */
    private function make_updater(): updater {
        $fetcher = function (string $url): string {
            $this->requested[] = $url;
            if (!array_key_exists($url, $this->responses)) {
                throw new \moodle_exception('error:download', 'antivirus_phpscan', '', $url);
            }
            return $this->responses[$url];
        };
        return new updater($fetcher, function (string $message) {
            $this->reports[] = $message;
        });
    }

    /** @var string[] Progress messages. */
    private array $reports = [];

    /**
     * The catalogue is parsed and invalid entries are ignored.
     */
    public function test_get_signature_catalogue(): void {
        $this->serve_catalogue();
        $yaml = $this->responses[updater::SIGNATURES_METADATA_URL];
        // Entries that must be ignored.
        $yaml .= $this->catalogue_entry('badto.hdb', 'https://example.invalid/badto.hdb', 'other/badto.hdb', '1', 'x');
        $yaml .= $this->catalogue_entry('mismatch.hdb', 'https://example.invalid/m.hdb', 'signatures/other.hdb', '1', 'x');
        $yaml .= $this->catalogue_entry('http.hdb', 'http://example.invalid/http.hdb', 'signatures/http.hdb', '1', 'x');
        $this->responses[updater::SIGNATURES_METADATA_URL] = $yaml;

        $catalogue = $this->make_updater()->get_signature_catalogue();
        $this->assertSame(['gz.hdb', 'plain.hdb'], array_keys($catalogue));
        $this->assertSame('https://example.invalid/gz.hdb.gz', $catalogue['gz.hdb']['url']);
        $this->assertSame(hash('sha256', self::GZ_CONTENT), $catalogue['gz.hdb']['sha256']);
        $this->assertSame(strlen(self::GZ_CONTENT), $catalogue['gz.hdb']['size']);
        $this->assertSame('2026.1.1', $catalogue['gz.hdb']['version']);
        $this->assertSame('Test gz.hdb.', $catalogue['gz.hdb']['description']);
        $this->assertSame('https://example.invalid/plain.hdb', $catalogue['plain.hdb']['url']);
    }

    /**
     * Signatures are downloaded, verified and stored encoded; a second run finds them current.
     */
    public function test_update_signatures(): void {
        $this->serve_catalogue();
        $updater = $this->make_updater();
        $dir = signature_store::downloaded_dir(signature_store::SET_SIGNATURES);

        $result = $updater->update_signatures(['gz.hdb', 'plain.hdb']);
        $this->assertSame(['gz.hdb', 'plain.hdb'], $result['updated']);
        $this->assertSame([], $result['current']);
        $this->assertSame([], $result['failed']);
        $this->assertNotEmpty($this->reports);

        foreach (['gz.hdb' => self::GZ_CONTENT, 'plain.hdb' => self::PLAIN_CONTENT] as $name => $content) {
            $this->assertFileExists($dir . '/' . $name . '.enc');
            $stored = file_get_contents($dir . '/' . $name . '.enc');
            $this->assertTrue(crypto::is_encoded($stored));
            $this->assertSame($content, signature_store::read(signature_store::SET_SIGNATURES, $name));
        }
        $manifest = signature_store::read_manifest($dir);
        $this->assertSame('2026.1.1', $manifest['gz.hdb']['version']);
        $this->assertSame(hash('sha256', self::GZ_CONTENT), $manifest['gz.hdb']['sha256']);
        $this->assertSame(strlen(self::PLAIN_CONTENT), $manifest['plain.hdb']['size']);

        // Second run: everything is current and nothing but the catalogue is downloaded.
        $this->requested = [];
        $result = $updater->update_signatures(['gz.hdb', 'plain.hdb']);
        $this->assertSame([], $result['updated']);
        $this->assertSame(['gz.hdb', 'plain.hdb'], $result['current']);
        $this->assertSame([], $result['failed']);
        $this->assertSame([updater::SIGNATURES_METADATA_URL], $this->requested);
    }

    /**
     * Forcing re-downloads current files.
     */
    public function test_update_signatures_force(): void {
        $this->serve_catalogue();
        $updater = $this->make_updater();
        $updater->update_signatures(['plain.hdb']);

        $this->requested = [];
        $result = $updater->update_signatures(['plain.hdb'], null, true);
        $this->assertSame(['plain.hdb'], $result['updated']);
        $this->assertContains('https://example.invalid/plain.hdb', $this->requested);
    }

    /**
     * A new upstream version triggers a new download.
     */
    public function test_update_signatures_new_version(): void {
        $this->serve_catalogue('2026.1.1');
        $updater = $this->make_updater();
        $updater->update_signatures(['plain.hdb']);

        $this->serve_catalogue('2026.2.2');
        $result = $updater->update_signatures(['plain.hdb']);
        $this->assertSame(['plain.hdb'], $result['updated']);
        $manifest = signature_store::read_manifest(signature_store::downloaded_dir(signature_store::SET_SIGNATURES));
        $this->assertSame('2026.2.2', $manifest['plain.hdb']['version']);
    }

    /**
     * Updating into an explicit directory leaves the default one alone.
     */
    public function test_update_signatures_custom_directory(): void {
        $this->serve_catalogue();
        $dir = make_request_directory() . '/custom';
        $result = $this->make_updater()->update_signatures(['plain.hdb'], $dir);
        $this->assertSame(['plain.hdb'], $result['updated']);
        $this->assertFileExists($dir . '/plain.hdb.enc');
        $this->assertFileDoesNotExist(
            signature_store::downloaded_dir(signature_store::SET_SIGNATURES) . '/plain.hdb.enc'
        );
    }

    /**
     * A checksum mismatch is a failure and nothing is stored.
     */
    public function test_update_signatures_checksum_mismatch(): void {
        $this->serve_catalogue();
        $this->responses['https://example.invalid/plain.hdb'] = self::PLAIN_CONTENT . 'tampered';
        $result = $this->make_updater()->update_signatures(['plain.hdb', 'gz.hdb']);
        $this->assertSame(['gz.hdb'], $result['updated']);
        $this->assertSame(['plain.hdb'], array_keys($result['failed']));
        $this->assertStringContainsString('plain.hdb', $result['failed']['plain.hdb']);
        $this->assertFalse(signature_store::has(signature_store::SET_SIGNATURES, 'plain.hdb'));
    }

    /**
     * A body that is not valid gzip data is a failure.
     */
    public function test_update_signatures_bad_gzip(): void {
        $this->serve_catalogue();
        $this->responses['https://example.invalid/gz.hdb.gz'] = 'not gzip data';
        $result = $this->make_updater()->update_signatures(['gz.hdb']);
        $this->assertSame([], $result['updated']);
        $this->assertSame(['gz.hdb'], array_keys($result['failed']));
    }

    /**
     * A download error is a failure for that file only.
     */
    public function test_update_signatures_download_error(): void {
        $this->serve_catalogue();
        unset($this->responses['https://example.invalid/gz.hdb.gz']);
        $result = $this->make_updater()->update_signatures(['gz.hdb', 'plain.hdb']);
        $this->assertSame(['plain.hdb'], $result['updated']);
        $this->assertSame(['gz.hdb'], array_keys($result['failed']));
    }

    /**
     * Unknown names are failures.
     */
    public function test_update_signatures_unknown_name(): void {
        $this->serve_catalogue();
        $result = $this->make_updater()->update_signatures(['nothere.hdb']);
        $this->assertSame([], $result['updated']);
        $this->assertSame(['nothere.hdb'], array_keys($result['failed']));
        $this->assertSame('not in upstream catalogue', $result['failed']['nothere.hdb']);
    }

    /**
     * Files with a bad target path are not in the catalogue, so they fail.
     */
    public function test_update_signatures_bad_target_ignored(): void {
        $yaml = "---\n"
            . $this->catalogue_entry('evil.hdb', 'https://example.invalid/evil.hdb', 'other/evil.hdb', '1', 'x');
        $this->responses[updater::SIGNATURES_METADATA_URL] = $yaml;
        $result = $this->make_updater()->update_signatures(['evil.hdb']);
        $this->assertSame(['evil.hdb'], array_keys($result['failed']));
        $this->assertNotContains('https://example.invalid/evil.hdb', $this->requested);
    }

    /**
     * Pattern files are stored, then found current when unchanged.
     */
    public function test_update_patterns(): void {
        $base = sprintf(updater::PATTERNS_BASE_URL, 'master');
        foreach (updater::PATTERN_FILES as $name => $path) {
            $this->responses[$base . $path] = "# Comment for {$name}\nPATTERN_{$name}\n";
        }
        $updater = $this->make_updater();
        $dir = signature_store::downloaded_dir(signature_store::SET_PATTERNS);

        $result = $updater->update_patterns();
        $this->assertSame(array_keys(updater::PATTERN_FILES), $result['updated']);
        $this->assertSame([], $result['current']);
        $this->assertSame([], $result['failed']);
        foreach (array_keys(updater::PATTERN_FILES) as $name) {
            $this->assertFileExists($dir . '/' . $name . '.enc');
            $this->assertSame(
                "# Comment for {$name}\nPATTERN_{$name}\n",
                signature_store::read(signature_store::SET_PATTERNS, $name)
            );
        }
        $manifest = signature_store::read_manifest($dir);
        $this->assertStringStartsWith('master@', $manifest['patterns_raw.txt']['version']);

        // Same content again: current.
        $result = $updater->update_patterns();
        $this->assertSame([], $result['updated']);
        $this->assertSame(array_keys(updater::PATTERN_FILES), $result['current']);

        // One file changes upstream.
        $this->responses[$base . 'definitions/patterns_re.txt'] = "# New\nNEW_PATTERN\n";
        $result = $updater->update_patterns();
        $this->assertSame(['patterns_re.txt'], $result['updated']);
        $this->assertCount(4, $result['current']);
    }

    /**
     * Pattern files can be fetched from another ref, and empty or failing downloads are failures.
     */
    public function test_update_patterns_failures(): void {
        $base = sprintf(updater::PATTERNS_BASE_URL, 'v1.0');
        foreach (updater::PATTERN_FILES as $name => $path) {
            $this->responses[$base . $path] = "PATTERN_{$name}\n";
        }
        $this->responses[$base . 'definitions/patterns_iraw.txt'] = "  \n";
        unset($this->responses[$base . 'definitions/patterns_re.txt']);

        $dir = make_request_directory() . '/patterns';
        $result = $this->make_updater()->update_patterns('v1.0', $dir);
        $this->assertSame(['patterns_iraw.txt', 'patterns_re.txt'], array_keys($result['failed']));
        $this->assertSame(['patterns_raw.txt', 'php_functions.txt', 'php_keywords.txt'], $result['updated']);
        $this->assertFileExists($dir . '/patterns_raw.txt.enc');
        $this->assertFileDoesNotExist($dir . '/patterns_iraw.txt.enc');
    }
}
