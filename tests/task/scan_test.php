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

use antivirus_phpscan\local\file_walker;
use antivirus_phpscan\local\findings;
use antivirus_phpscan\testing_helper;
use PHPUnit\Framework\Attributes\CoversClass;

defined('MOODLE_INTERNAL') || die();

require_once(__DIR__ . '/../fixtures/testing_helper.php');

/**
 * Tests for the scheduled file system scan.
 *
 * @package    antivirus_phpscan
 * @category   test
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
#[CoversClass(scan::class)]
final class scan_test extends \advanced_testcase {
    /** @var string Normalised root directory that is scanned. */
    private string $root;

    /**
     * Build a tree and configure the scan.
     *
     * Tree: bad.php (marker), clean.php, notes.txt, skipped/bad2.php (marker, excluded).
     */
    protected function setUp(): void {
        parent::setUp();
        $this->resetAfterTest();
        testing_helper::setup_store();
        testing_helper::install_marker_pattern();
        // Moodle only delivers messages of enabled antivirus plugins.
        set_config('antiviruses', 'phpscan');

        $this->root = file_walker::normalise(make_request_directory()) . '/scanroot';
        mkdir($this->root . '/skipped', 0777, true);
        file_put_contents($this->root . '/bad.php', "<?php\n" . testing_helper::MARKER . "\n");
        file_put_contents($this->root . '/clean.php', "<?php\necho 'hello';\n");
        file_put_contents($this->root . '/notes.txt', testing_helper::FIXTURE_CONTENT);
        file_put_contents($this->root . '/skipped/bad2.php', "<?php\n" . testing_helper::MARKER . "\n");

        set_config('scanpaths', $this->root, 'antivirus_phpscan');
        set_config('scanexclude', 'skipped/*', 'antivirus_phpscan');
    }

    /**
     * Restore the real download root.
     */
    protected function tearDown(): void {
        testing_helper::teardown_store();
        parent::tearDown();
    }

    /**
     * Run the task and capture its output.
     *
     * @param int|null $now Time to use as the start of the pass.
     * @return string Output.
     */
    private function run_task(?int $now = null): string {
        $task = new scan();
        $task->now = $now;
        ob_start();
        try {
            $task->execute();
        } finally {
            $output = ob_get_clean();
        }
        return $output;
    }

    /**
     * Get the findings keyed by path.
     *
     * @return \stdClass[]
     */
    private function get_findings(): array {
        global $DB;
        return $DB->get_records(findings::TABLE, null, 'path ASC', '*');
    }

    /**
     * The task name is a language string.
     */
    public function test_get_name(): void {
        $this->assertSame(get_string('scansystem', 'antivirus_phpscan'), (new scan())->get_name());
    }

    /**
     * A full pass records findings, notifies admins and completes.
     */
    public function test_full_scan(): void {
        $sink = $this->redirectMessages();
        $now = time() + 3600;
        $output = $this->run_task($now);

        $this->assertStringContainsString('Starting a new scan pass.', $output);
        $this->assertMatchesRegularExpression('~Suspicious: .*bad\.php~', $output);
        $this->assertStringContainsString('Scan pass completed.', $output);
        $this->assertStringContainsString('Checked 2 file(s), 1 suspicious, 1 new, 0 error(s).', $output);
        $this->assertStringNotContainsString('bad2.php', $output);

        $found = $this->get_findings();
        $this->assertCount(1, $found);
        $row = reset($found);
        $this->assertSame($this->root . '/bad.php', $row->path);
        $this->assertSame('patterns', $row->engines);
        $this->assertStringContainsString(testing_helper::MARKER, $row->details);
        $this->assertEquals(findings::STATUS_NEW, $row->status);

        // The pass is complete: lastscan is set and the cursor state is cleared.
        $this->assertEquals($now, get_config('antivirus_phpscan', 'lastscan'));
        $this->assertFalse(get_config('antivirus_phpscan', 'scancursor'));
        $this->assertFalse(get_config('antivirus_phpscan', 'scanpassstart'));

        // Administrators were notified.
        $messages = $sink->get_messages();
        $this->assertCount(count(get_admins()), $messages);
        $message = reset($messages);
        $this->assertSame('antivirus_phpscan', $message->component);
        $this->assertSame('findings', $message->eventtype);
        $this->assertStringContainsString('1', $message->subject);
        $this->assertStringContainsString('/lib/antivirus/phpscan/report.php', $message->fullmessage);
        $sink->close();
    }

    /**
     * A pass without findings sends no notification.
     */
    public function test_scan_without_findings(): void {
        unlink($this->root . '/bad.php');
        $sink = $this->redirectMessages();
        $output = $this->run_task(time() + 3600);
        $this->assertStringContainsString('Checked 1 file(s), 0 suspicious, 0 new, 0 error(s).', $output);
        $this->assertSame([], $this->get_findings());
        $this->assertCount(0, $sink->get_messages());
        $sink->close();
    }

    /**
     * Later passes only check files changed since the previous pass started.
     */
    public function test_incremental_scan(): void {
        $sink = $this->redirectMessages();
        $first = time() + 3600;
        $this->run_task($first);
        $this->assertCount(1, $this->get_findings());
        $sink->clear();

        // Nothing changed: nothing is checked and no new finding is reported.
        $output = $this->run_task($first + 100);
        $this->assertStringContainsString('Checked 0 file(s), 0 suspicious, 0 new, 0 error(s).', $output);
        $this->assertCount(1, $this->get_findings());
        $this->assertCount(0, $sink->get_messages());
        $this->assertEquals($first + 100, get_config('antivirus_phpscan', 'lastscan'));

        // A new suspicious file and a modified clean file are checked; unchanged files are not.
        file_put_contents($this->root . '/new_bad.php', "<?php\n" . testing_helper::MARKER . "\n");
        touch($this->root . '/new_bad.php', $first + 7200);
        touch($this->root . '/clean.php', $first + 7200);
        $output = $this->run_task($first + 10000);
        $this->assertStringContainsString('Checked 2 file(s), 1 suspicious, 1 new, 0 error(s).', $output);
        $this->assertMatchesRegularExpression('~Suspicious: .*new_bad\.php~', $output);
        $this->assertStringNotContainsString('Suspicious: ' . $this->root . '/bad.php', $output);
        $this->assertCount(2, $this->get_findings());
        $this->assertCount(count(get_admins()), $sink->get_messages());
        $sink->close();
    }

    /**
     * A finding is resolved when the file is cleaned, and not reported again as new when unchanged.
     */
    public function test_finding_resolved_when_file_cleaned(): void {
        $sink = $this->redirectMessages();
        $first = time() + 3600;
        $this->run_task($first);

        file_put_contents($this->root . '/bad.php', "<?php\necho 'fixed';\n");
        touch($this->root . '/bad.php', $first + 7200);
        $output = $this->run_task($first + 10000);
        $this->assertStringContainsString('Checked 1 file(s), 0 suspicious, 0 new, 0 error(s).', $output);
        $found = $this->get_findings();
        $this->assertCount(1, $found);
        $this->assertEquals(findings::STATUS_RESOLVED, reset($found)->status);
        $sink->close();
    }

    /**
     * A finding is resolved when the file is deleted.
     */
    public function test_finding_resolved_when_file_deleted(): void {
        $sink = $this->redirectMessages();
        $first = time() + 3600;
        $this->run_task($first);

        unlink($this->root . '/bad.php');
        $this->run_task($first + 10000);
        $found = $this->get_findings();
        $this->assertCount(1, $found);
        $this->assertEquals(findings::STATUS_RESOLVED, reset($found)->status);
        $sink->close();
    }

    /**
     * A file that is now over the size limit keeps its finding.
     */
    public function test_large_file_keeps_finding(): void {
        $sink = $this->redirectMessages();
        set_config('maxfilesize', 1, 'antivirus_phpscan');
        $first = time() + 3600;
        $this->run_task($first);

        file_put_contents($this->root . '/bad.php', str_repeat(' ', 2 * 1024 * 1024), FILE_APPEND);
        touch($this->root . '/bad.php', $first + 7200);
        $this->run_task($first + 10000);
        $found = $this->get_findings();
        $this->assertEquals(findings::STATUS_NEW, reset($found)->status);
        $sink->close();
    }

    /**
     * Changing what is scanned checks older files again.
     */
    public function test_settings_change_rescans(): void {
        $sink = $this->redirectMessages();
        $first = time() + 3600;
        $this->run_task($first);

        set_config('scanexclude', '', 'antivirus_phpscan');
        $output = $this->run_task($first + 100);
        $this->assertStringContainsString('Scan settings changed', $output);
        $this->assertCount(2, $this->get_findings());
        $sink->close();
    }

    /**
     * An interrupted pass resumes after the saved cursor.
     */
    public function test_resume_from_cursor(): void {
        $sink = $this->redirectMessages();
        $started = time() + 1800;
        set_config('scancursor', '0|' . $this->root . '/bad.php', 'antivirus_phpscan');
        set_config('scanpassstart', $started, 'antivirus_phpscan');

        $output = $this->run_task($started + 500);
        $this->assertStringContainsString('Resuming scan pass started', $output);
        $this->assertStringNotContainsString('Starting a new scan pass.', $output);
        // Only clean.php comes after bad.php (notes.txt is not a pattern file).
        $this->assertStringContainsString('Checked 1 file(s), 0 suspicious, 0 new, 0 error(s).', $output);
        $this->assertSame([], $this->get_findings());
        $this->assertCount(0, $sink->get_messages());

        // The pass started earlier is the one that is recorded as complete.
        $this->assertEquals($started, get_config('antivirus_phpscan', 'lastscan'));
        $this->assertFalse(get_config('antivirus_phpscan', 'scancursor'));
        $this->assertFalse(get_config('antivirus_phpscan', 'scanpassstart'));
        $sink->close();
    }

    /**
     * A cursor without a pass start time starts a new pass.
     */
    public function test_cursor_without_passstart_restarts(): void {
        $sink = $this->redirectMessages();
        set_config('scancursor', '0|' . $this->root . '/bad.php', 'antivirus_phpscan');
        $output = $this->run_task(time() + 3600);
        $this->assertStringContainsString('Starting a new scan pass.', $output);
        $this->assertCount(1, $this->get_findings());
        $sink->close();
    }

    /**
     * Nothing happens when the scan is disabled.
     */
    public function test_scan_disabled(): void {
        set_config('scanenabled', 0, 'antivirus_phpscan');
        $sink = $this->redirectMessages();
        $output = $this->run_task(time() + 3600);
        $this->assertStringContainsString('Scheduled scan is disabled.', $output);
        $this->assertSame([], $this->get_findings());
        $this->assertFalse(get_config('antivirus_phpscan', 'lastscan'));
        $this->assertFalse(get_config('antivirus_phpscan', 'scanpassstart'));
        $this->assertCount(0, $sink->get_messages());
        $sink->close();
    }

    /**
     * phpMussel is only used when enabled for the scheduled scan.
     */
    public function test_scan_with_mussel(): void {
        testing_helper::install_signature();
        $sink = $this->redirectMessages();

        // Disabled by default: notes.txt is not a pattern file, so it is not checked.
        $output = $this->run_task(time() + 3600);
        $this->assertStringContainsString('Checked 2 file(s), 1 suspicious, 1 new, 0 error(s).', $output);
        $this->assertCount(1, $this->get_findings());

        set_config('scanusemussel', 1, 'antivirus_phpscan');
        unset_config('lastscan', 'antivirus_phpscan');
        $output = $this->run_task(time() + 3600);
        $this->assertStringContainsString('Checked 3 file(s), 2 suspicious, 1 new, 0 error(s).', $output);
        $this->assertMatchesRegularExpression('~Suspicious: .*notes\.txt~', $output);
        $this->assertStringContainsString(testing_helper::SIGNATURE_NAME, $output);

        $found = $this->get_findings();
        $this->assertCount(2, $found);
        $byname = [];
        foreach ($found as $row) {
            $byname[basename($row->path)] = $row;
        }
        $this->assertSame('phpmussel', $byname['notes.txt']->engines);
        $this->assertSame('patterns', $byname['bad.php']->engines);
        $sink->close();
    }

    /**
     * Notification content.
     */
    public function test_notify_admins(): void {
        $sink = $this->redirectMessages();
        scan::notify_admins(3);
        $messages = $sink->get_messages();
        $this->assertCount(count(get_admins()), $messages);
        $message = reset($messages);
        $this->assertSame(get_string('notification:findingssubject', 'antivirus_phpscan', 3), $message->subject);
        $this->assertStringContainsString('3', $message->fullmessage);
        $this->assertStringContainsString('report.php', $message->fullmessage);
        $sink->close();
    }
}
