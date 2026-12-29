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
use PHPUnit\Framework\Attributes\DataProvider;

defined('MOODLE_INTERNAL') || die();

require_once(__DIR__ . '/../fixtures/testing_helper.php');

/**
 * Tests for the scan engine wrapper.
 *
 * Only harmless markers are used: a custom hash signature and a made-up pattern.
 *
 * @package    antivirus_phpscan
 * @category   test
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
#[CoversClass(scan_engine::class)]
final class scan_engine_test extends \advanced_testcase {
    /**
     * Use a temporary download root with the test signature and pattern installed.
     */
    protected function setUp(): void {
        parent::setUp();
        $this->resetAfterTest();
        testing_helper::setup_store();
        testing_helper::install_signature();
        testing_helper::install_marker_pattern();
    }

    /**
     * Restore the real download root.
     */
    protected function tearDown(): void {
        testing_helper::teardown_store();
        parent::tearDown();
    }

    /**
     * A clean file has no detections with either engine.
     */
    public function test_clean_file(): void {
        $path = testing_helper::make_file('clean.php', "<?php\necho 'hello';\n");
        $this->assertSame([], scan_engine::scan_file($path));
        $this->assertSame([], scan_engine::scan_file($path, 'clean.php', [scan_engine::ENGINE_MUSSEL]));
        $this->assertSame([], scan_engine::scan_file($path, 'clean.php', [scan_engine::ENGINE_PATTERNS]));
    }

    /**
     * The custom hash signature is detected by phpMussel.
     */
    public function test_mussel_detection(): void {
        $path = testing_helper::make_file('upload.tmp', testing_helper::FIXTURE_CONTENT);
        $detections = scan_engine::scan_file($path, 'report.txt', [scan_engine::ENGINE_MUSSEL]);
        $this->assertCount(1, $detections);
        $this->assertSame(scan_engine::ENGINE_MUSSEL, $detections[0]['engine']);
        $this->assertStringContainsString(testing_helper::SIGNATURE_NAME, $detections[0]['detail']);
        $this->assertSame(0, $detections[0]['line']);
        // The physical temporary path is not leaked into the detail.
        $this->assertStringNotContainsString($path, $detections[0]['detail']);

        // Different content with the same name is not detected.
        $other = testing_helper::make_file('upload.tmp', testing_helper::FIXTURE_CONTENT . 'changed');
        $this->assertSame([], scan_engine::scan_file($other, 'report.txt', [scan_engine::ENGINE_MUSSEL]));
    }

    /**
     * The default engines include phpMussel.
     */
    public function test_default_engines_detect_signature(): void {
        $path = testing_helper::make_file('sample.txt', testing_helper::FIXTURE_CONTENT);
        $detections = scan_engine::scan_file($path);
        $this->assertNotEmpty($detections);
        $this->assertSame(scan_engine::ENGINE_MUSSEL, $detections[0]['engine']);
    }

    /**
     * The pattern scanner finds the marker in a PHP file.
     */
    public function test_pattern_detection(): void {
        $path = testing_helper::make_file('shell.php', "<?php\n// x\n" . testing_helper::MARKER . "\n");
        $detections = scan_engine::scan_file($path, 'shell.php', [scan_engine::ENGINE_PATTERNS]);
        $this->assertNotEmpty($detections);
        $this->assertSame(scan_engine::ENGINE_PATTERNS, $detections[0]['engine']);
        $this->assertStringContainsString(testing_helper::MARKER, $detections[0]['detail']);
        $this->assertStringContainsString('Test marker', $detections[0]['detail']);
        $this->assertGreaterThan(0, $detections[0]['line']);
    }

    /**
     * Pattern scanning is based on the original file name, not on the temporary path.
     */
    public function test_pattern_extension_filter(): void {
        $content = "<?php\n" . testing_helper::MARKER . "\n";
        $path = testing_helper::make_file('upload.tmp', $content);

        // An image name is not checked by the pattern scanner.
        $this->assertSame([], scan_engine::scan_file($path, 'photo.jpg', [scan_engine::ENGINE_PATTERNS]));
        // A script name is.
        $this->assertNotEmpty(scan_engine::scan_file($path, 'page.php', [scan_engine::ENGINE_PATTERNS]));

        // Files without an extension are always checked.
        $noext = testing_helper::make_file('noextension', $content);
        $this->assertNotEmpty(scan_engine::scan_file($noext, 'noextension', [scan_engine::ENGINE_PATTERNS]));
    }

    /**
     * Enabled engines follow the settings.
     */
    public function test_enabled_engines(): void {
        $this->assertSame([scan_engine::ENGINE_MUSSEL, scan_engine::ENGINE_PATTERNS], scan_engine::enabled_engines());

        set_config('enablemussel', 0, 'antivirus_phpscan');
        $this->assertSame([scan_engine::ENGINE_PATTERNS], scan_engine::enabled_engines());

        set_config('enablepatterns', 0, 'antivirus_phpscan');
        $this->assertSame([], scan_engine::enabled_engines());

        set_config('enablemussel', 1, 'antivirus_phpscan');
        $this->assertSame([scan_engine::ENGINE_MUSSEL], scan_engine::enabled_engines());
    }

    /**
     * Disabled engines are not run.
     */
    public function test_scan_file_respects_enabled_engines(): void {
        $path = testing_helper::make_file('both.php', testing_helper::FIXTURE_CONTENT . testing_helper::MARKER . "\n");
        $content = testing_helper::FIXTURE_CONTENT;
        $musselpath = testing_helper::make_file('mussel.txt', $content);

        set_config('enablemussel', 0, 'antivirus_phpscan');
        $this->assertSame([], scan_engine::scan_file($musselpath));
        $detections = scan_engine::scan_file($path);
        $this->assertNotEmpty($detections);
        foreach ($detections as $detection) {
            $this->assertSame(scan_engine::ENGINE_PATTERNS, $detection['engine']);
        }

        set_config('enablemussel', 1, 'antivirus_phpscan');
        set_config('enablepatterns', 0, 'antivirus_phpscan');
        $this->assertNotEmpty(scan_engine::scan_file($musselpath));
        $this->assertSame([], scan_engine::scan_file($path));
    }

    /**
     * Files larger than the limit are not scanned.
     */
    public function test_maxfilesize(): void {
        $content = "<?php\n" . testing_helper::MARKER . "\n" . str_repeat(str_repeat('a', 1000) . "\n", 2100);
        $path = testing_helper::make_file('big.php', $content);
        $this->assertGreaterThan(2 * 1024 * 1024, filesize($path));

        set_config('maxfilesize', 1, 'antivirus_phpscan');
        $this->assertSame([], scan_engine::scan_file($path, 'big.php', [scan_engine::ENGINE_PATTERNS]));

        set_config('maxfilesize', 0, 'antivirus_phpscan');
        $this->assertNotEmpty(scan_engine::scan_file($path, 'big.php', [scan_engine::ENGINE_PATTERNS]));
    }

    /**
     * Missing files raise an exception.
     */
    public function test_scan_missing_file(): void {
        $this->expectException(\moodle_exception::class);
        scan_engine::scan_file(make_request_directory() . '/missing.php');
    }

    /**
     * Blocked extensions apply to the original file name.
     */
    public function test_blockedextensions(): void {
        $path = testing_helper::make_file('upload.tmp', "perfectly clean text\n");
        $this->assertSame([], scan_engine::scan_file($path, 'test.xyz', [scan_engine::ENGINE_MUSSEL]));

        set_config('blockedextensions', 'xyz', 'antivirus_phpscan');
        scan_engine::reset();
        $detections = scan_engine::scan_file($path, 'test.xyz', [scan_engine::ENGINE_MUSSEL]);
        $this->assertNotEmpty($detections);
        $this->assertSame(scan_engine::ENGINE_MUSSEL, $detections[0]['engine']);
    }

    /**
     * Data provider for extension list cleaning.
     *
     * @return array
     */
    public static function extension_list_provider(): array {
        return [
            'empty' => ['', ''],
            'simple' => ['php,exe', 'php,exe'],
            'case dots spaces' => [' .PHP , .Exe ', 'php,exe'],
            'duplicates' => ['php,PHP,php', 'php'],
            'invalid dropped' => ['bad ext,ok,a/b,<x>', 'ok'],
            'wildcard and dash' => ['*,a-b,c_d', '*,a-b,c_d'],
            'empty items' => [',,php,,', 'php'],
        ];
    }

    /**
     * Extension list cleaning.
     *
     * @param string $input
     * @param string $expected
     */
    #[DataProvider('extension_list_provider')]
    public function test_clean_extension_list(string $input, string $expected): void {
        $this->assertSame($expected, scan_engine::clean_extension_list($input));
    }

    /**
     * Default signatures exclude the executable-only sets.
     */
    public function test_default_signatures(): void {
        $bundled = array_keys(signature_store::read_manifest(signature_store::bundled_dir(signature_store::SET_SIGNATURES)));
        $default = scan_engine::default_signatures();
        $this->assertNotEmpty($default);
        foreach (scan_engine::EXECUTABLE_SIGNATURES as $name) {
            $this->assertNotContains($name, $default);
        }
        $this->assertEqualsCanonicalizing(array_diff($bundled, scan_engine::EXECUTABLE_SIGNATURES), $default);
        // The custom downloaded file is not a bundled default.
        $this->assertNotContains(testing_helper::SIGNATURE_FILE, $default);
        $this->assertContains(testing_helper::SIGNATURE_FILE, scan_engine::known_signatures());
    }

    /**
     * Active signatures come from the setting, or the defaults when unset.
     */
    public function test_active_signatures(): void {
        $this->assertSame([testing_helper::SIGNATURE_FILE], scan_engine::active_signatures());

        unset_config('activesignatures', 'antivirus_phpscan');
        $this->assertSame(scan_engine::default_signatures(), scan_engine::active_signatures());

        set_config('activesignatures', 'a.db, b.hdb ,,../evil,c/d', 'antivirus_phpscan');
        $this->assertSame(['a.db', 'b.hdb'], scan_engine::active_signatures());

        set_config('activesignatures', '', 'antivirus_phpscan');
        $this->assertSame([], scan_engine::active_signatures());
    }

    /**
     * The phpMussel scanner is cached until the active list changes or it is reset.
     */
    public function test_get_mussel_caching(): void {
        $first = scan_engine::get_mussel();
        $this->assertSame($first, scan_engine::get_mussel());

        set_config('activesignatures', 'other.hdb', 'antivirus_phpscan');
        $this->assertNotSame($first, scan_engine::get_mussel());

        $second = scan_engine::get_mussel();
        scan_engine::reset();
        $this->assertNotSame($second, scan_engine::get_mussel());
    }

    /**
     * The pattern scanner is cached until reset.
     */
    public function test_get_patterns_caching(): void {
        $first = scan_engine::get_patterns();
        $this->assertInstanceOf(\MalwareScanner::class, $first);
        $this->assertSame($first, scan_engine::get_patterns());
        scan_engine::reset();
        $this->assertNotSame($first, scan_engine::get_patterns());
    }

    /**
     * Pattern files map each pattern to the comment preceding it.
     */
    public function test_parse_patterns(): void {
        $dir = signature_store::downloaded_dir(signature_store::SET_PATTERNS);
        signature_store::put($dir, 'parse_test.txt', "first\n# Comment A\nfoo\n  bar  \n\n# Comment B\r\nbaz\r\n");
        $this->assertSame([
            'first' => '',
            'foo' => '# Comment A',
            'bar' => '# Comment A',
            'baz' => '# Comment B',
        ], scan_engine::parse_patterns('parse_test.txt'));

        // The installed marker file.
        $this->assertSame([testing_helper::MARKER => '# Test marker'], scan_engine::parse_patterns('patterns_raw.txt'));
        // Missing files give no patterns.
        $this->assertSame([], scan_engine::parse_patterns('no_such_patterns.txt'));
    }

    /**
     * Pattern extensions come from the setting or the defaults.
     */
    public function test_pattern_extensions(): void {
        $default = scan_engine::pattern_extensions();
        $this->assertContains('php', $default);
        $this->assertContains('htaccess', $default);
        $this->assertNotContains('jpg', $default);

        set_config('patternextensions', ' .PHP, Txt ,, ', 'antivirus_phpscan');
        $this->assertSame(['php', 'txt'], scan_engine::pattern_extensions());
    }

    /**
     * Data provider for file name checks.
     *
     * @return array
     */
    public static function wants_patterns_provider(): array {
        return [
            'php' => ['index.php', true],
            'upper case' => ['INDEX.PHP', true],
            'html' => ['page.html', true],
            'double extension' => ['evil.jpg.php', true],
            'image' => ['photo.jpg', false],
            'pdf' => ['doc.pdf', false],
            'no extension' => ['README', true],
            'dot file' => ['.htaccess', true],
            'trailing dot' => ['name.', true],
            'windows path' => ['dir\\photo.jpg', false],
            'unix path' => ['/a/b/shell.php', true],
        ];
    }

    /**
     * File names checked by the pattern scanner.
     *
     * @param string $filename
     * @param bool $expected
     */
    #[DataProvider('wants_patterns_provider')]
    public function test_wants_patterns(string $filename, bool $expected): void {
        $this->assertSame($expected, scan_engine::wants_patterns($filename));
    }

    /**
     * The detection description format.
     */
    public function test_describe(): void {
        $this->assertSame('', scan_engine::describe([]));
        $this->assertSame(
            "[patterns] foo (bar) @ line 3\n[phpmussel] Name.Sig",
            scan_engine::describe([
                ['engine' => 'patterns', 'detail' => 'foo (bar)', 'line' => 3],
                ['engine' => 'phpmussel', 'detail' => 'Name.Sig', 'line' => 0],
            ])
        );
    }

    /**
     * A pattern detection is kept when phpMussel cannot complete the scan.
     */
    public function test_pattern_detection_survives_mussel_failure(): void {
        testing_helper::install_marker_pattern();
        testing_helper::install_signature();
        $dir = signature_store::downloaded_dir(signature_store::SET_SIGNATURES);
        file_put_contents($dir . '/' . testing_helper::SIGNATURE_FILE . '.enc', 'damaged');
        scan_engine::reset();

        $path = testing_helper::make_file('marker.php', "<?php\n" . testing_helper::MARKER . "\n");
        $detections = scan_engine::scan_file($path);
        $this->assertSame([scan_engine::ENGINE_PATTERNS], array_unique(array_column($detections, 'engine')));
        $this->assertDebuggingNotCalled();
    }

    /**
     * Scanning with no usable signature files either reports no detection or fails with a clear error.
     *
     * The phpMussel library only reports "no signatures" when it needs a listed file that is missing;
     * an unknown file name is simply never loaded, so both outcomes are acceptable.
     */
    public function test_scan_mussel_without_signatures(): void {
        set_config('activesignatures', 'doesnotexist.db', 'antivirus_phpscan');
        scan_engine::reset();
        $path = testing_helper::make_file('clean.txt', "clean\n");
        try {
            $this->assertSame([], scan_engine::scan_mussel($path));
        } catch (\moodle_exception $e) {
            $this->assertSame('error:nosignatures', $e->errorcode);
        }
    }

    /**
     * Reset drops the cached engines.
     */
    public function test_reset(): void {
        $mussel = scan_engine::get_mussel();
        $patterns = scan_engine::get_patterns();
        scan_engine::reset();
        $this->assertNotSame($mussel, scan_engine::get_mussel());
        $this->assertNotSame($patterns, scan_engine::get_patterns());
    }
}
