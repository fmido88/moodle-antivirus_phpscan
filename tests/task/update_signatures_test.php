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

namespace antivirus_phpscan\task;

use antivirus_phpscan\local\signature_store;
use antivirus_phpscan\local\updater;
use antivirus_phpscan\testing_helper;
use PHPUnit\Framework\Attributes\CoversClass;

defined('MOODLE_INTERNAL') || die();

require_once(__DIR__ . '/../fixtures/testing_helper.php');

/**
 * Tests for the scheduled signature update task, using a fake fetcher (no network access).
 *
 * @package    antivirus_phpscan
 * @category   test
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
#[CoversClass(update_signatures::class)]
final class update_signatures_test extends \advanced_testcase {
    /** @var string Plain content of the test signature file. */
    private const CONTENT = "phpMussel \nabc:3:Test.Update\n";

    /** @var array URL => body served by the fake fetcher. */
    private array $responses = [];

    /**
     * Use a temporary download root and serve a catalogue with one file and all pattern files.
     */
    protected function setUp(): void {
        parent::setUp();
        $this->resetAfterTest();
        testing_helper::setup_store();

        $yaml = "---\n"
            . "taskupdate.hdb:\n"
            . " Name: \"Task test.\"\n"
            . " Version: \"2026.1.1\"\n"
            . " Files:\n"
            . "  From:\n"
            . "   - \"https://example.invalid/taskupdate.hdb\"\n"
            . "  To:\n"
            . "   - \"signatures/taskupdate.hdb\"\n"
            . "  Checksum:\n"
            . "   - \"" . hash('sha256', self::CONTENT) . ':' . strlen(self::CONTENT) . "\"\n";
        $this->responses = [
            updater::SIGNATURES_METADATA_URL => $yaml,
            'https://example.invalid/taskupdate.hdb' => self::CONTENT,
        ];
        $base = sprintf(updater::PATTERNS_BASE_URL, 'master');
        foreach (updater::PATTERN_FILES as $name => $path) {
            $this->responses[$base . $path] = "# {$name}\nPATTERN_{$name}\n";
        }
        set_config('activesignatures', 'taskupdate.hdb', 'antivirus_phpscan');
    }

    /**
     * Restore the real download root.
     */
    protected function tearDown(): void {
        testing_helper::teardown_store();
        parent::tearDown();
    }

    /**
     * Create the task with an updater using the fake responses.
     *
     * @return update_signatures
     */
    private function make_task(): update_signatures {
        $task = new update_signatures();
        $task->updater = new updater(function (string $url): string {
            if (!array_key_exists($url, $this->responses)) {
                throw new \moodle_exception('error:download', 'antivirus_phpscan', '', $url);
            }
            return $this->responses[$url];
        });
        return $task;
    }

    /**
     * Run a task and capture its output.
     *
     * @param update_signatures $task
     * @return string
     */
    private function run_task(update_signatures $task): string {
        ob_start();
        try {
            $task->execute();
        } finally {
            $output = ob_get_clean();
        }
        return $output;
    }

    /**
     * The task name is a language string.
     */
    public function test_get_name(): void {
        $this->assertSame(get_string('updatesignatures', 'antivirus_phpscan'), (new update_signatures())->get_name());
    }

    /**
     * Nothing is done when automatic updates are disabled.
     */
    public function test_autoupdate_disabled(): void {
        set_config('autoupdate', 0, 'antivirus_phpscan');
        $requested = [];
        $task = new update_signatures();
        $task->updater = new updater(function (string $url) use (&$requested): string {
            $requested[] = $url;
            return '';
        });
        $output = $this->run_task($task);
        $this->assertStringContainsString('Automatic signature updates are disabled.', $output);
        $this->assertSame([], $requested);
        $this->assertFalse(get_config('antivirus_phpscan', 'lastupdate'));
    }

    /**
     * Files are updated and the update time is stored.
     */
    public function test_update(): void {
        set_config('autoupdate', 1, 'antivirus_phpscan');
        $before = time();
        $output = $this->run_task($this->make_task());

        $this->assertStringContainsString('Signatures: 1 updated, 0 current, 0 failed.', $output);
        $this->assertStringContainsString('Patterns: 5 updated, 0 current, 0 failed.', $output);
        $this->assertGreaterThanOrEqual($before, (int)get_config('antivirus_phpscan', 'lastupdate'));
        $this->assertSame(self::CONTENT, signature_store::read(signature_store::SET_SIGNATURES, 'taskupdate.hdb'));
        $this->assertSame(
            "# patterns_raw.txt\nPATTERN_patterns_raw.txt\n",
            signature_store::read(signature_store::SET_PATTERNS, 'patterns_raw.txt')
        );

        // Running again finds everything current.
        $output = $this->run_task($this->make_task());
        $this->assertStringContainsString('Signatures: 0 updated, 1 current, 0 failed.', $output);
        $this->assertStringContainsString('Patterns: 0 updated, 5 current, 0 failed.', $output);
    }

    /**
     * Failures are reported with an exception, after everything else was processed.
     */
    public function test_update_failure_throws(): void {
        set_config('autoupdate', 1, 'antivirus_phpscan');
        set_config('activesignatures', 'taskupdate.hdb,unknown.hdb', 'antivirus_phpscan');
        $task = $this->make_task();
        try {
            $this->run_task($task);
            $this->fail('A moodle_exception was expected');
        } catch (\moodle_exception $e) {
            $this->assertSame('error:download', $e->errorcode);
            $this->assertStringContainsString('unknown.hdb', $e->getMessage());
        }
        // The files that could be updated were stored and the attempt is recorded.
        $this->assertSame(self::CONTENT, signature_store::read(signature_store::SET_SIGNATURES, 'taskupdate.hdb'));
        $this->assertNotFalse(get_config('antivirus_phpscan', 'lastupdate'));
    }

    /**
     * A failing pattern download makes the task fail.
     */
    public function test_pattern_failure_throws(): void {
        set_config('autoupdate', 1, 'antivirus_phpscan');
        unset($this->responses[sprintf(updater::PATTERNS_BASE_URL, 'master') . 'definitions/patterns_re.txt']);
        $this->expectException(\moodle_exception::class);
        $this->expectExceptionMessage('patterns_re.txt');
        $this->run_task($this->make_task());
    }
}
