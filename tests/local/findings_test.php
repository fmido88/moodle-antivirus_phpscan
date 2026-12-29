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
 * Tests for the findings store.
 *
 * @package    antivirus_phpscan
 * @category   test
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
#[CoversClass(findings::class)]
final class findings_test extends \advanced_testcase {
    /**
     * Reset the database after each test.
     */
    protected function setUp(): void {
        parent::setUp();
        $this->resetAfterTest();
    }

    /**
     * Sample detections.
     *
     * @param string $detail
     * @return array
     */
    private function detections(string $detail = 'eval pattern'): array {
        return [['engine' => 'patterns', 'detail' => $detail, 'line' => 4]];
    }

    /**
     * Create a file.
     *
     * @param string $content
     * @param string $name
     * @return string Path.
     */
    private function make_file(string $content, string $name = 'suspect.php'): string {
        $path = make_request_directory() . '/' . $name;
        file_put_contents($path, $content);
        return $path;
    }

    /**
     * Get the row for a path.
     *
     * @param string $path
     * @return \stdClass
     */
    private function get_row(string $path): \stdClass {
        global $DB;
        return $DB->get_record(findings::TABLE, ['pathhash' => sha1($path)], '*', MUST_EXIST);
    }

    /**
     * A new finding is recorded.
     */
    public function test_record_new(): void {
        global $DB;
        $path = $this->make_file('content one');
        $this->assertSame(0, findings::count());

        $this->assertTrue(findings::record($path, $this->detections()));

        $this->assertSame(1, $DB->count_records(findings::TABLE));
        $row = $this->get_row($path);
        $this->assertSame($path, $row->path);
        $this->assertSame(sha1($path), $row->pathhash);
        $this->assertSame(sha1_file($path), $row->contenthash);
        $this->assertSame('patterns', $row->engines);
        $this->assertSame('[patterns] eval pattern @ line 4', $row->details);
        $this->assertEquals(findings::STATUS_NEW, $row->status);
        $this->assertGreaterThan(0, (int)$row->timefound);
        $this->assertSame(1, findings::count());
    }

    /**
     * Engines are listed once each.
     */
    public function test_record_engines(): void {
        $path = $this->make_file('content one');
        findings::record($path, [
            ['engine' => 'patterns', 'detail' => 'a', 'line' => 1],
            ['engine' => 'patterns', 'detail' => 'b', 'line' => 2],
            ['engine' => 'phpmussel', 'detail' => 'c', 'line' => 0],
        ]);
        $row = $this->get_row($path);
        $this->assertSame('patterns,phpmussel', $row->engines);
        $this->assertSame("[patterns] a @ line 1\n[patterns] b @ line 2\n[phpmussel] c", $row->details);
    }

    /**
     * A file that cannot be read is recorded with an empty content hash.
     */
    public function test_record_unreadable_file(): void {
        $path = make_request_directory() . '/gone.php';
        $this->assertTrue(findings::record($path, $this->detections()));
        $this->assertSame('', $this->get_row($path)->contenthash);
    }

    /**
     * The same content is not a new finding, but the details are refreshed.
     */
    public function test_record_same_content(): void {
        global $DB;
        $path = $this->make_file('content one');
        $this->assertTrue(findings::record($path, $this->detections()));
        $first = $this->get_row($path);
        // Make timestamps comparable.
        $DB->set_field(findings::TABLE, 'timefound', 1000, ['id' => $first->id]);
        $DB->set_field(findings::TABLE, 'timemodified', 1000, ['id' => $first->id]);

        $this->assertFalse(findings::record($path, $this->detections('updated detail')));

        $this->assertSame(1, $DB->count_records(findings::TABLE));
        $row = $this->get_row($path);
        $this->assertSame($first->id, $row->id);
        $this->assertStringContainsString('updated detail', $row->details);
        $this->assertEquals(1000, $row->timefound);
        $this->assertGreaterThan(1000, (int)$row->timemodified);
        $this->assertEquals(findings::STATUS_NEW, $row->status);
    }

    /**
     * A dismissed finding stays dismissed while the content is unchanged.
     */
    public function test_record_dismissed_same_content(): void {
        $path = $this->make_file('content one');
        findings::record($path, $this->detections());
        findings::dismiss((int)$this->get_row($path)->id);
        $this->assertEquals(findings::STATUS_DISMISSED, $this->get_row($path)->status);

        $this->assertFalse(findings::record($path, $this->detections()));
        $this->assertEquals(findings::STATUS_DISMISSED, $this->get_row($path)->status);
        $this->assertSame(0, findings::count());
        $this->assertSame(1, findings::count(findings::STATUS_DISMISSED));
    }

    /**
     * Changed content is a new finding, even after dismissal.
     */
    public function test_record_changed_content(): void {
        $path = $this->make_file('content one');
        findings::record($path, $this->detections());
        $row = $this->get_row($path);
        findings::dismiss((int)$row->id);

        file_put_contents($path, 'content two, changed');
        $this->assertTrue(findings::record($path, $this->detections('other')));
        $new = $this->get_row($path);
        $this->assertSame($row->id, $new->id);
        $this->assertEquals(findings::STATUS_NEW, $new->status);
        $this->assertSame(sha1_file($path), $new->contenthash);
        $this->assertStringContainsString('other', $new->details);
        $this->assertSame(1, findings::count());
    }

    /**
     * Clearing marks new findings as resolved only.
     */
    public function test_clear(): void {
        $path = $this->make_file('content one');
        $other = $this->make_file('content two', 'other.php');
        $dismissed = $this->make_file('content three', 'dismissed.php');
        findings::record($path, $this->detections());
        findings::record($other, $this->detections());
        findings::record($dismissed, $this->detections());
        findings::dismiss((int)$this->get_row($dismissed)->id);

        findings::clear($path);
        $this->assertEquals(findings::STATUS_RESOLVED, $this->get_row($path)->status);
        $this->assertEquals(findings::STATUS_NEW, $this->get_row($other)->status);

        findings::clear($dismissed);
        $this->assertEquals(findings::STATUS_DISMISSED, $this->get_row($dismissed)->status);

        // Clearing an unknown path does nothing.
        findings::clear('/no/such/file.php');
        $this->assertSame(1, findings::count());
        $this->assertSame(1, findings::count(findings::STATUS_RESOLVED));
    }

    /**
     * A resolved finding that comes back is new again, even with the same content.
     */
    public function test_record_resolved_same_content(): void {
        $path = $this->make_file('content one');
        findings::record($path, $this->detections());
        findings::clear($path);
        $this->assertEquals(findings::STATUS_RESOLVED, $this->get_row($path)->status);
        $this->assertSame(0, findings::count());

        $this->assertTrue(findings::record($path, $this->detections()));
        $row = $this->get_row($path);
        $this->assertEquals(findings::STATUS_NEW, $row->status);
        $this->assertSame(1, findings::count());
    }

    /**
     * Dismiss one finding, then all new ones.
     */
    public function test_dismiss(): void {
        $paths = [];
        foreach (['a', 'b', 'c', 'd'] as $letter) {
            $paths[$letter] = $this->make_file('content ' . $letter, $letter . '.php');
            findings::record($paths[$letter], $this->detections());
        }
        findings::clear($paths['d']);
        $this->assertSame(3, findings::count());

        findings::dismiss((int)$this->get_row($paths['a'])->id);
        $this->assertSame(2, findings::count());
        $this->assertSame(1, findings::count(findings::STATUS_DISMISSED));
        $this->assertEquals(findings::STATUS_DISMISSED, $this->get_row($paths['a'])->status);

        // Dismissing an id that is not new (resolved) does nothing.
        findings::dismiss((int)$this->get_row($paths['d'])->id);
        $this->assertEquals(findings::STATUS_RESOLVED, $this->get_row($paths['d'])->status);

        findings::dismiss(null);
        $this->assertSame(0, findings::count());
        $this->assertSame(3, findings::count(findings::STATUS_DISMISSED));
        $this->assertSame(1, findings::count(findings::STATUS_RESOLVED));
    }

    /**
     * New findings of deleted files are resolved, others are left alone.
     */
    public function test_resolve_missing(): void {
        $kept = $this->make_file('content kept', 'kept.php');
        $gone = $this->make_file('content gone', 'gone.php');
        $dismissed = $this->make_file('content dismissed', 'dismissed.php');
        foreach ([$kept, $gone, $dismissed] as $path) {
            findings::record($path, $this->detections());
        }
        findings::dismiss((int)$this->get_row($dismissed)->id);
        unlink($gone);
        unlink($dismissed);

        findings::resolve_missing();
        $this->assertEquals(findings::STATUS_NEW, $this->get_row($kept)->status);
        $this->assertEquals(findings::STATUS_RESOLVED, $this->get_row($gone)->status);
        $this->assertEquals(findings::STATUS_DISMISSED, $this->get_row($dismissed)->status);
    }

    /**
     * Counting by status.
     */
    public function test_count(): void {
        $this->assertSame(0, findings::count());
        $this->assertSame(0, findings::count(findings::STATUS_DISMISSED));
        $this->assertSame(0, findings::count(findings::STATUS_RESOLVED));
        findings::record($this->make_file('one', 'one.php'), $this->detections());
        findings::record($this->make_file('two', 'two.php'), $this->detections());
        $this->assertSame(2, findings::count());
        $this->assertSame(2, findings::count(findings::STATUS_NEW));
    }
}
