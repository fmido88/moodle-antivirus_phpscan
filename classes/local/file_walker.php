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

/**
 * Walks scan roots in a stable order so a scan can stop and resume.
 *
 * Files are yielded one at a time (no full file list in memory). Symbolic links
 * are not followed and unreadable directories are skipped.
 *
 * @package    antivirus_phpscan
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class file_walker {
    /** @var string[] Absolute root directories (or files). */
    private array $roots;

    /** @var string[] fnmatch patterns relative to the root. */
    private array $excludes;

    /** @var string[] Absolute directories that are never entered. */
    private array $skipdirs;

    /** Folders of moodledata that only hold temporary or generated data. */
    const DATAROOT_SKIP = ['cache', 'localcache', 'sessions', 'trashdir', 'lock', 'antivirus_phpscan'];

    /**
     * Constructor.
     *
     * @param string[] $roots
     * @param string[] $excludes
     * @param string[] $skipdirs
     */
    public function __construct(array $roots, array $excludes = [], array $skipdirs = []) {
        $this->skipdirs = array_map([self::class, 'normalise'], $skipdirs);
        $this->roots = array_values(array_unique(array_map([self::class, 'normalise'], $roots)));
        $this->excludes = array_values(array_filter(array_map('trim', $excludes)));
    }

    /**
     * Build the walker from plugin settings.
     *
     * @return self
     */
    public static function from_config(): self {
        global $CFG;
        $paths = get_config('antivirus_phpscan', 'scanpaths');
        $paths = ($paths === false || $paths === null) ? '[dirroot]' : $paths;
        $roots = [];
        foreach (preg_split('~\R~', $paths) as $line) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }
            $line = str_replace(['[dirroot]', '[dataroot]'], [$CFG->dirroot, $CFG->dataroot], $line);
            if (file_exists($line)) {
                $roots[] = $line;
            }
        }
        $excludes = get_config('antivirus_phpscan', 'scanexclude');
        $excludes = ($excludes === false || $excludes === null) ? self::default_excludes() : $excludes;
        $skipdirs = array_map(fn($dir) => $CFG->dataroot . '/' . $dir, self::DATAROOT_SKIP);
        return new self($roots, preg_split('~\R~', $excludes), $skipdirs);
    }

    /**
     * Default exclusion patterns.
     *
     * @return string
     */
    public static function default_excludes(): string {
        return implode("\n", ['.git/*', '*/.git/*', 'node_modules/*', '*/node_modules/*',
            'lib/antivirus/phpscan/data/*', 'public/lib/antivirus/phpscan/data/*']);
    }

    /**
     * Normalise a path to forward slashes without a trailing slash.
     *
     * @param string $path
     * @return string
     */
    public static function normalise(string $path): string {
        $path = str_replace('\\', '/', $path);
        return strlen($path) > 1 ? rtrim($path, '/') : $path;
    }

    /**
     * The roots being walked.
     *
     * @return string[]
     */
    public function get_roots(): array {
        return $this->roots;
    }

    /**
     * Whether a path relative to its root is excluded.
     *
     * @param string $relative
     * @param bool $isdir
     * @return bool
     */
    public function is_excluded(string $relative, bool $isdir): bool {
        $candidate = $isdir ? $relative . '/' : $relative;
        foreach ($this->excludes as $pattern) {
            if (fnmatch($pattern, $candidate, FNM_NOESCAPE) || fnmatch($pattern, $relative, FNM_NOESCAPE)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Yield files, optionally starting after a cursor.
     *
     * The cursor is "<root index>|<path>" of the last file processed.
     *
     * @param string|null $cursor
     * @return \Generator cursor => absolute path
     */
    public function files(?string $cursor = null): \Generator {
        [$startroot, $after] = $this->parse_cursor($cursor);
        foreach ($this->roots as $index => $root) {
            if ($index < $startroot) {
                continue;
            }
            $resumeafter = ($index === $startroot) ? $after : null;
            if (is_file($root)) {
                if ($resumeafter === null) {
                    yield $index . '|' . $root => $root;
                }
                continue;
            }
            foreach ($this->walk($root, '', $resumeafter) as $path) {
                yield $index . '|' . $path => $path;
            }
        }
    }

    /**
     * Parse a cursor.
     *
     * @param string|null $cursor
     * @return array [root index, path or null]
     */
    private function parse_cursor(?string $cursor): array {
        if ($cursor === null || strpos($cursor, '|') === false) {
            return [0, null];
        }
        [$index, $path] = explode('|', $cursor, 2);
        return [(int)$index, $path];
    }

    /**
     * Recursive, sorted directory walk.
     *
     * @param string $root
     * @param string $relative Relative directory ('' for the root).
     * @param string|null $after Skip everything up to and including this absolute path.
     * @return \Generator absolute paths
     */
    private function walk(string $root, string $relative, ?string $after): \Generator {
        $dir = $relative === '' ? $root : $root . '/' . $relative;
        $entries = @scandir($dir);
        if ($entries === false) {
            return;
        }
        sort($entries, SORT_STRING);
        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            $rel = $relative === '' ? $entry : $relative . '/' . $entry;
            $path = $root . '/' . $rel;
            if (is_link($path)) {
                continue;
            }
            $isdir = is_dir($path);
            if ($after !== null) {
                // Skip entries that sort before the cursor; descend into the directory containing it.
                if ($isdir && strncmp($after, $path . '/', strlen($path) + 1) === 0) {
                    if (!$this->is_excluded($rel, true) && !in_array($path, $this->skipdirs, true)) {
                        yield from $this->walk($root, $rel, $after);
                    }
                    $after = null;
                    continue;
                }
                // Separators sort first, matching the per-directory walk order even if the cursor's directory is gone.
                if (strcmp(str_replace('/', "\0", $path), str_replace('/', "\0", $after)) <= 0) {
                    continue;
                }
                $after = null;
            }
            if ($this->is_excluded($rel, $isdir) || ($isdir && in_array($path, $this->skipdirs, true))) {
                continue;
            }
            if ($isdir) {
                yield from $this->walk($root, $rel, null);
            } else if (is_file($path)) {
                yield $path;
            }
        }
    }
}
