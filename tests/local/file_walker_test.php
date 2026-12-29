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
 * Tests for the resumable file walker.
 *
 * @package    antivirus_phpscan
 * @category   test
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
#[CoversClass(file_walker::class)]
final class file_walker_test extends \advanced_testcase {
    /** @var string Root of the temporary tree. */
    private string $root;

    /**
     * Build a temporary tree.
     *
     * Walk order: a.php, b.txt, sub/a1.txt, sub/deep/d1.txt, sub/deep/d2.txt, sub/z.txt, z.txt.
     * Excluded by the test patterns: c.log, skip/x.php.
     */
    protected function setUp(): void {
        parent::setUp();
        $this->resetAfterTest();
        $this->root = file_walker::normalise(make_request_directory()) . '/tree';
        $files = [
            'a.php', 'b.txt', 'c.log', 'z.txt', 'skip/x.php', 'skip/y.txt',
            'sub/a1.txt', 'sub/z.txt', 'sub/deep/d1.txt', 'sub/deep/d2.txt', 'sub/deep/e.log',
        ];
        foreach ($files as $file) {
            $path = $this->root . '/' . $file;
            if (!is_dir(dirname($path))) {
                mkdir(dirname($path), 0777, true);
            }
            file_put_contents($path, 'content of ' . $file);
        }
    }

    /**
     * Expected walk result with the test excludes.
     *
     * @return string[]
     */
    private function expected(): array {
        return array_map(fn($f) => $this->root . '/' . $f, [
            'a.php', 'b.txt', 'sub/a1.txt', 'sub/deep/d1.txt', 'sub/deep/d2.txt', 'sub/z.txt', 'z.txt',
        ]);
    }

    /**
     * Create the walker used by most tests.
     *
     * @return file_walker
     */
    private function walker(): file_walker {
        return new file_walker([$this->root], ['skip/*', '*.log']);
    }

    /**
     * Data provider for path normalisation.
     *
     * @return array
     */
    public static function normalise_provider(): array {
        return [
            'windows' => ['C:\\a\\b\\', 'C:/a/b'],
            'unix' => ['/var/www/', '/var/www'],
            'root' => ['/', '/'],
            'single' => ['a', 'a'],
            'multiple slashes' => ['/a/b///', '/a/b'],
        ];
    }

    /**
     * Path normalisation.
     *
     * @param string $path
     * @param string $expected
     */
    #[DataProvider('normalise_provider')]
    public function test_normalise(string $path, string $expected): void {
        $this->assertSame($expected, file_walker::normalise($path));
    }

    /**
     * Roots are normalised and de-duplicated.
     */
    public function test_get_roots(): void {
        $walker = new file_walker([$this->root . '/', $this->root, $this->root . '/sub']);
        $this->assertSame([$this->root, $this->root . '/sub'], $walker->get_roots());
    }

    /**
     * Files are yielded sorted, depth first, without excluded ones.
     */
    public function test_files(): void {
        $files = iterator_to_array($this->walker()->files(), true);
        $this->assertSame($this->expected(), array_values($files));
        foreach ($files as $key => $path) {
            $this->assertSame('0|' . $path, $key);
        }
    }

    /**
     * Without excludes every file is returned.
     */
    public function test_files_without_excludes(): void {
        $files = array_values(iterator_to_array((new file_walker([$this->root]))->files(), true));
        $this->assertCount(11, $files);
        $sorted = $files;
        sort($sorted, SORT_STRING);
        // Directory order is sorted per directory, so the whole list is not globally sorted but contains everything.
        $this->assertContains($this->root . '/c.log', $files);
        $this->assertContains($this->root . '/skip/x.php', $files);
        $this->assertSame(11, count(array_unique($sorted)));
    }

    /**
     * Excluded directories and files.
     */
    public function test_excludes(): void {
        $walker = new file_walker([$this->root], ['skip/*', '*.log', '']);
        $files = array_values(iterator_to_array($walker->files(), true));
        $this->assertNotContains($this->root . '/c.log', $files);
        $this->assertNotContains($this->root . '/sub/deep/e.log', $files);
        $this->assertNotContains($this->root . '/skip/x.php', $files);
        $this->assertNotContains($this->root . '/skip/y.txt', $files);
        $this->assertContains($this->root . '/a.php', $files);

        // A pattern on a nested directory.
        $walker = new file_walker([$this->root], ['sub/deep/*']);
        $files = array_values(iterator_to_array($walker->files(), true));
        $this->assertNotContains($this->root . '/sub/deep/d1.txt', $files);
        $this->assertContains($this->root . '/sub/z.txt', $files);
    }

    /**
     * Exclude matching.
     */
    public function test_is_excluded(): void {
        $walker = new file_walker([$this->root], ['skip/*', '*.log', 'node_modules/*']);
        $this->assertTrue($walker->is_excluded('skip', true));
        $this->assertTrue($walker->is_excluded('skip/x.php', false));
        $this->assertTrue($walker->is_excluded('a/b.log', false));
        $this->assertTrue($walker->is_excluded('node_modules', true));
        $this->assertFalse($walker->is_excluded('skipper', true));
        $this->assertFalse($walker->is_excluded('sub/a1.txt', false));
        $this->assertFalse((new file_walker([$this->root]))->is_excluded('anything.log', false));
    }

    /**
     * Resuming after any file yields exactly the remaining files.
     */
    public function test_cursor_resume(): void {
        $expected = $this->expected();
        $total = count($expected);
        for ($stopafter = 1; $stopafter < $total; $stopafter++) {
            $seen = [];
            $cursor = null;
            foreach ($this->walker()->files() as $key => $path) {
                $seen[] = $path;
                $cursor = $key;
                if (count($seen) === $stopafter) {
                    break;
                }
            }
            $resumed = [];
            foreach ($this->walker()->files($cursor) as $path) {
                $resumed[] = $path;
            }
            $this->assertSame(array_slice($expected, $stopafter), $resumed, "Resuming after file $stopafter");
            $all = array_merge($seen, $resumed);
            $this->assertSame($expected, $all);
            $this->assertSame(count($all), count(array_unique($all)), 'No duplicates');
        }
    }

    /**
     * Resuming after the last file yields nothing.
     */
    public function test_cursor_after_last(): void {
        $expected = $this->expected();
        $last = '0|' . end($expected);
        $this->assertSame([], iterator_to_array($this->walker()->files($last), false));
    }

    /**
     * A cursor inside nested directories resumes inside them.
     */
    public function test_cursor_inside_nested_directory(): void {
        $cursor = '0|' . $this->root . '/sub/deep/d1.txt';
        $files = array_values(iterator_to_array($this->walker()->files($cursor), true));
        $this->assertSame([
            $this->root . '/sub/deep/d2.txt',
            $this->root . '/sub/z.txt',
            $this->root . '/z.txt',
        ], $files);
    }

    /**
     * A cursor pointing at a file that has since been deleted still resumes at the next file.
     */
    public function test_cursor_with_deleted_file(): void {
        $cursor = '0|' . $this->root . '/sub/deep/d1.txt';
        unlink($this->root . '/sub/deep/d1.txt');
        $files = array_values(iterator_to_array($this->walker()->files($cursor), true));
        $this->assertSame($this->root . '/sub/deep/d2.txt', $files[0]);
        $this->assertCount(3, $files);
    }

    /**
     * Invalid cursors start from the beginning.
     */
    public function test_invalid_cursor(): void {
        $this->assertSame($this->expected(), array_values(iterator_to_array($this->walker()->files('garbage'), true)));
        $this->assertSame($this->expected(), array_values(iterator_to_array($this->walker()->files(''), true)));
        $this->assertSame($this->expected(), array_values(iterator_to_array($this->walker()->files(null), true)));
    }

    /**
     * Several roots are walked in order and the cursor carries the root index.
     */
    public function test_multiple_roots_and_single_file_root(): void {
        $single = $this->root . '/z.txt';
        $walker = new file_walker([$this->root . '/sub/deep', $single], ['*.log']);
        $files = iterator_to_array($walker->files(), true);
        $this->assertSame([
            '0|' . $this->root . '/sub/deep/d1.txt' => $this->root . '/sub/deep/d1.txt',
            '0|' . $this->root . '/sub/deep/d2.txt' => $this->root . '/sub/deep/d2.txt',
            '1|' . $single => $single,
        ], $files);

        // Resume in the second root.
        $this->assertSame([$single], array_values(iterator_to_array($walker->files('0|' . $this->root . '/sub/deep/d2.txt'))));
        // Resume after the single file root.
        $this->assertSame([], iterator_to_array($walker->files('1|' . $single)));
    }

    /**
     * Symbolic links are not followed.
     */
    public function test_symlinks_skipped(): void {
        $target = make_request_directory();
        file_put_contents($target . '/linked.txt', 'linked');
        if (!@symlink($target, $this->root . '/linkdir') || !@symlink($this->root . '/a.php', $this->root . '/linkfile.php')) {
            $this->markTestSkipped('Symbolic links are not available on this system.');
        }
        $files = array_values(iterator_to_array($this->walker()->files(), true));
        $this->assertSame($this->expected(), $files);
    }

    /**
     * The walker is built from the configuration, with placeholders and missing paths ignored.
     */
    public function test_from_config(): void {
        global $CFG;
        $dir = $CFG->dataroot . '/phpscanwalktest';
        @mkdir($dir . '/inner', 0777, true);
        file_put_contents($dir . '/one.txt', '1');
        file_put_contents($dir . '/inner/two.txt', '2');
        file_put_contents($dir . '/inner/skipme.log', '3');
        $this->assertDirectoryExists($dir);

        $paths = "[dataroot]/phpscanwalktest\n\n  \n[dataroot]/does-not-exist\n/no/such/absolute/path";
        set_config('scanpaths', $paths, 'antivirus_phpscan');
        set_config('scanexclude', "*.log\ninner/nothing/*", 'antivirus_phpscan');
        try {
            $walker = file_walker::from_config();
            $this->assertSame([file_walker::normalise($dir)], $walker->get_roots());
            $files = array_values(iterator_to_array($walker->files(), true));
            $this->assertSame([
                file_walker::normalise($dir) . '/inner/two.txt',
                file_walker::normalise($dir) . '/one.txt',
            ], $files);
        } finally {
            @unlink($dir . '/inner/skipme.log');
            @unlink($dir . '/inner/two.txt');
            @unlink($dir . '/one.txt');
            @rmdir($dir . '/inner');
            @rmdir($dir);
        }
    }

    /**
     * Defaults: the code directory with the default excludes.
     */
    public function test_from_config_defaults(): void {
        global $CFG;
        unset_config('scanpaths', 'antivirus_phpscan');
        unset_config('scanexclude', 'antivirus_phpscan');
        $walker = file_walker::from_config();
        $this->assertSame([file_walker::normalise($CFG->dirroot)], $walker->get_roots());
        $this->assertTrue($walker->is_excluded('.git', true));
        $this->assertTrue($walker->is_excluded('lib/.git', true));
        $this->assertTrue($walker->is_excluded('node_modules', true));
        $this->assertTrue($walker->is_excluded('lib/node_modules', true));
        $this->assertTrue($walker->is_excluded('lib/antivirus/phpscan/data', true));
        $this->assertTrue($walker->is_excluded('public/lib/antivirus/phpscan/data/key.txt', false));
        $this->assertFalse($walker->is_excluded('lib/weblib.php', false));
    }

    /**
     * A sibling sorting after a directory is still visited when the cursor's directory was deleted.
     */
    public function test_cursor_directory_deleted(): void {
        $root = $this->root . '/order';
        mkdir($root, 0777, true);
        file_put_contents($root . '/dir-after.txt', 'x');
        $walker = new file_walker([$root]);
        $files = array_values(iterator_to_array($walker->files('0|' . $root . '/dir/gone.txt'), true));
        $this->assertSame([$root . '/dir-after.txt'], $files);
    }

    /**
     * Absolute skip folders are not entered, folders with the same name elsewhere are.
     */
    public function test_skip_dirs(): void {
        $walker = new file_walker([$this->root], [], [$this->root . '/sub']);
        $files = array_values(iterator_to_array($walker->files(), true));
        $this->assertNotContains($this->root . '/sub/z.txt', $files);
        $this->assertContains($this->root . '/skip/x.php', $files);
    }

    /**
     * The default excludes are one pattern per line.
     */
    public function test_default_excludes(): void {
        $lines = explode("\n", file_walker::default_excludes());
        $this->assertContains('.git/*', $lines);
        $this->assertNotContains('cache/*', $lines);
        $this->assertSame($lines, array_filter($lines));
    }
}
