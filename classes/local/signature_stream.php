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
 * Read-only stream wrapper exposing encoded phpMussel signature files as plain files.
 *
 * phpMussel opens signature files with is_file(), fopen(), file() and
 * file_get_contents(). Pointing its SignaturesPath at "phpscansig://" lets it read
 * decoded signatures straight from memory, so no plain signature data is ever
 * written to disk. The 10-byte header phpMussel uses to classify each file is
 * served from the manifest, so classifying does not decode every file.
 *
 * @package    antivirus_phpscan
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class signature_stream {
    /** Wrapper protocol. */
    const PROTOCOL = 'phpscansig';

    /** @var resource|null Stream context (set by PHP). */
    public $context;

    /** @var string File name being read. */
    private string $name = '';

    /** @var string|null Decoded data, loaded lazily. */
    private ?string $data = null;

    /** @var string Header bytes from the manifest. */
    private string $header = '';

    /** @var int Plain size from the manifest. */
    private int $size = 0;

    /** @var int Read position. */
    private int $position = 0;

    /**
     * Register the wrapper once per request.
     *
     * @return string The path prefix to use, e.g. "phpscansig://".
     */
    public static function register(): string {
        if (!in_array(self::PROTOCOL, stream_get_wrappers(), true)) {
            stream_wrapper_register(self::PROTOCOL, self::class);
        }
        return self::PROTOCOL . '://';
    }

    /**
     * Extract the file name from a wrapper URL.
     *
     * @param string $path
     * @return string
     */
    private static function name_from_path(string $path): string {
        $prefix = self::PROTOCOL . '://';
        return strncmp($path, $prefix, strlen($prefix)) === 0 ? substr($path, strlen($prefix)) : '';
    }

    /**
     * Build a stat array for a read-only regular file.
     *
     * @param int $size
     * @return array
     */
    private static function make_stat(int $size): array {
        $stat = ['dev' => 0, 'ino' => 0, 'mode' => 0100444, 'nlink' => 1, 'uid' => 0, 'gid' => 0, 'rdev' => 0,
            'size' => $size, 'atime' => 0, 'mtime' => 0, 'ctime' => 0, 'blksize' => -1, 'blocks' => -1];
        return array_merge(array_values($stat), $stat);
    }

    /**
     * Open a signature file (read-only).
     *
     * @param string $path
     * @param string $mode
     * @param int $options
     * @param string|null $openedpath
     * @return bool
     */
    public function stream_open($path, $mode, $options, &$openedpath): bool {
        $name = self::name_from_path($path);
        if (strpbrk($mode, 'waxc+') !== false || $name === '') {
            return false;
        }
        $header = signature_store::header(signature_store::SET_SIGNATURES, $name);
        if ($header === null) {
            return false;
        }
        $this->name = $name;
        $this->header = $header;
        $this->size = (int)signature_store::size(signature_store::SET_SIGNATURES, $name);
        $this->position = 0;
        return true;
    }

    /**
     * Read bytes, decoding the file only when more than the header is needed.
     *
     * @param int $count
     * @return string
     */
    public function stream_read($count): string {
        if ($this->data === null && $this->position < strlen($this->header)) {
            // PHP asks user streams for 8 KB chunks; a short read of the header lets phpMussel
            // classify the file (it reads 10 bytes) without decoding it. Further reads decode.
            $chunk = substr($this->header, $this->position, $count);
        } else {
            if ($this->data === null) {
                $this->data = (string)signature_store::read(signature_store::SET_SIGNATURES, $this->name);
                $this->size = strlen($this->data);
            }
            $chunk = (string)substr($this->data, $this->position, $count);
        }
        $this->position += strlen($chunk);
        return $chunk;
    }

    /**
     * End of file?
     *
     * @return bool
     */
    public function stream_eof(): bool {
        return $this->position >= $this->size;
    }

    /**
     * Current position.
     *
     * @return int
     */
    public function stream_tell(): int {
        return $this->position;
    }

    /**
     * Seek within the file.
     *
     * @param int $offset
     * @param int $whence
     * @return bool
     */
    public function stream_seek($offset, $whence = SEEK_SET): bool {
        $target = match ($whence) {
            SEEK_CUR => $this->position + $offset,
            SEEK_END => $this->size + $offset,
            default => $offset,
        };
        if ($target < 0) {
            return false;
        }
        $this->position = $target;
        return true;
    }

    /**
     * Stat an open stream.
     *
     * @return array
     */
    public function stream_stat(): array {
        return self::make_stat($this->size);
    }

    /**
     * Stat a path.
     *
     * @param string $path
     * @param int $flags
     * @return array|false
     */
    public function url_stat($path, $flags) {
        $name = self::name_from_path($path);
        $size = $name === '' ? null : signature_store::size(signature_store::SET_SIGNATURES, $name);
        return $size === null ? false : self::make_stat($size);
    }

    /**
     * Close the stream.
     */
    public function stream_close(): void {
        $this->data = null;
    }

    /**
     * Accept stream_set_option calls (no-op).
     *
     * @param int $option
     * @param int $arg1
     * @param int|null $arg2
     * @return bool
     */
    public function stream_set_option($option, $arg1, $arg2): bool {
        return false;
    }
}
