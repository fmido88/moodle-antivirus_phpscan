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

use PHPUnit\Framework\Attributes\CoversClass;

defined('MOODLE_INTERNAL') || die();

require_once(__DIR__ . '/fixtures/testing_helper.php');

/**
 * Tests for the PHP Scan antivirus scanner class.
 *
 * @package    antivirus_phpscan
 * @category   test
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
#[CoversClass(scanner::class)]
final class scanner_test extends \advanced_testcase {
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
     * The scanner is configured when at least one engine is enabled.
     */
    public function test_is_configured(): void {
        $scanner = new scanner();
        $this->assertTrue($scanner->is_configured());

        set_config('enablemussel', 0, 'antivirus_phpscan');
        $this->assertTrue($scanner->is_configured());

        set_config('enablepatterns', 0, 'antivirus_phpscan');
        $this->assertFalse($scanner->is_configured());

        set_config('enablemussel', 1, 'antivirus_phpscan');
        $this->assertTrue($scanner->is_configured());
    }

    /**
     * Clean files are accepted.
     */
    public function test_scan_file_ok(): void {
        $scanner = new scanner();
        $path = testing_helper::make_file('clean.php', "<?php\necho 'hello';\n");
        $this->assertSame(scanner::SCAN_RESULT_OK, $scanner->scan_file($path, 'clean.php'));
        $this->assertSame('', $scanner->get_scanning_notice());
    }

    /**
     * Detections by the pattern scanner are reported.
     */
    public function test_scan_file_found_by_patterns(): void {
        $scanner = new scanner();
        $path = testing_helper::make_file('upload.tmp', "<?php\n" . testing_helper::MARKER . "\n");
        $this->assertSame(scanner::SCAN_RESULT_FOUND, $scanner->scan_file($path, 'shell.php'));
        $this->assertStringContainsString(testing_helper::MARKER, $scanner->get_scanning_notice());
        $this->assertStringContainsString('[patterns]', $scanner->get_scanning_notice());

        // The same content with an image name is not checked by the pattern scanner...
        set_config('enablemussel', 0, 'antivirus_phpscan');
        $this->assertSame(scanner::SCAN_RESULT_OK, $scanner->scan_file($path, 'photo.jpg'));

        // ...but phpMussel reports PHP code hidden in an image (chameleon attack).
        set_config('enablemussel', 1, 'antivirus_phpscan');
        $this->assertSame(scanner::SCAN_RESULT_FOUND, $scanner->scan_file($path, 'photo.jpg'));
        $this->assertStringContainsString('[phpmussel]', $scanner->get_scanning_notice());
    }

    /**
     * Detections by phpMussel are reported.
     */
    public function test_scan_file_found_by_mussel(): void {
        $scanner = new scanner();
        $path = testing_helper::make_file('upload.tmp', testing_helper::FIXTURE_CONTENT);
        $this->assertSame(scanner::SCAN_RESULT_FOUND, $scanner->scan_file($path, 'notes.txt'));
        $this->assertStringContainsString(testing_helper::SIGNATURE_NAME, $scanner->get_scanning_notice());
    }

    /**
     * Unreadable files produce an error result with a notice.
     */
    public function test_scan_file_error(): void {
        $scanner = new scanner();
        $path = make_request_directory() . '/missing.php';
        $this->assertSame(scanner::SCAN_RESULT_ERROR, $scanner->scan_file($path, 'missing.php'));
        $this->assertDebuggingCalled();
        $this->assertNotSame('', $scanner->get_scanning_notice());
    }

    /**
     * Data is scanned like a file.
     */
    public function test_scan_data(): void {
        $scanner = new scanner();
        $this->assertSame(scanner::SCAN_RESULT_OK, $scanner->scan_data("<?php\necho 'hello';\n"));
        $this->assertSame(
            scanner::SCAN_RESULT_FOUND,
            $scanner->scan_data("<?php\n" . testing_helper::MARKER . "\n")
        );
        $this->assertStringContainsString(testing_helper::MARKER, $scanner->get_scanning_notice());
        $this->assertSame(scanner::SCAN_RESULT_FOUND, $scanner->scan_data(testing_helper::FIXTURE_CONTENT));
    }

    /**
     * The core antivirus manager rejects and deletes infected files.
     */
    public function test_manager_scan_file_infected(): void {
        set_config('antiviruses', 'phpscan');
        set_config('enablequarantine', 0, 'antivirus');
        $this->setAdminUser();
        $sink = $this->redirectMessages();
        $eventsink = $this->redirectEvents();

        $path = testing_helper::make_file('upload.tmp', "<?php\n" . testing_helper::MARKER . "\n");
        try {
            \core\antivirus\manager::scan_file($path, 'x.php', true);
            $this->fail('A scanner_exception was expected');
        } catch (\core\antivirus\scanner_exception $e) {
            $this->assertStringContainsString('x.php', $e->getMessage());
            $this->assertSame('virusfound', $e->errorcode);
        }
        $this->assertFileDoesNotExist($path);

        $events = $eventsink->get_events();
        $classes = array_map('get_class', $events);
        $this->assertContains(\core\event\virus_infected_file_detected::class, $classes);
        $sink->close();
        $eventsink->close();
    }

    /**
     * The core antivirus manager keeps infected files when asked not to delete.
     */
    public function test_manager_scan_file_infected_keep(): void {
        set_config('antiviruses', 'phpscan');
        set_config('enablequarantine', 0, 'antivirus');
        $this->setAdminUser();
        $sink = $this->redirectMessages();

        $path = testing_helper::make_file('upload.tmp', testing_helper::FIXTURE_CONTENT);
        try {
            \core\antivirus\manager::scan_file($path, 'notes.txt', false);
            $this->fail('A scanner_exception was expected');
        } catch (\core\antivirus\scanner_exception $e) {
            $this->assertSame('virusfound', $e->errorcode);
        }
        $this->assertFileExists($path);
        $sink->close();
    }

    /**
     * The core antivirus manager accepts clean files.
     */
    public function test_manager_scan_file_clean(): void {
        set_config('antiviruses', 'phpscan');
        $this->setAdminUser();
        $path = testing_helper::make_file('upload.tmp', "<?php\necho 'hello';\n");
        \core\antivirus\manager::scan_file($path, 'clean.php', true);
        $this->assertFileExists($path);
    }

    /**
     * The core antivirus manager rejects infected data.
     */
    public function test_manager_scan_data_infected(): void {
        set_config('antiviruses', 'phpscan');
        set_config('enablequarantine', 0, 'antivirus');
        $this->setAdminUser();
        $sink = $this->redirectMessages();

        $this->expectException(\core\antivirus\scanner_exception::class);
        try {
            \core\antivirus\manager::scan_data("<?php\n" . testing_helper::MARKER . "\n");
        } finally {
            $sink->close();
        }
    }

    /**
     * The scanner is ignored by the manager when both engines are disabled.
     */
    public function test_manager_ignores_unconfigured(): void {
        set_config('antiviruses', 'phpscan');
        set_config('enablemussel', 0, 'antivirus_phpscan');
        set_config('enablepatterns', 0, 'antivirus_phpscan');
        $this->setAdminUser();
        $path = testing_helper::make_file('upload.tmp', "<?php\n" . testing_helper::MARKER . "\n");
        \core\antivirus\manager::scan_file($path, 'x.php', true);
        $this->assertFileExists($path);
    }
}
