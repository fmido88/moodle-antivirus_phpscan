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
 * Downloads signature and pattern data from upstream and stores it encoded.
 *
 * Downloads are held in memory, verified, then encoded before they touch the
 * disk, so plain malware signatures never land in the file system.
 *
 * @package    antivirus_phpscan
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class updater {
    /** phpMussel signature metadata (YAML, lists every file with its URL, version and checksum). */
    const SIGNATURES_METADATA_URL = 'https://raw.githubusercontent.com/phpMussel/Signatures/master/signatures.dat';

    /** Base URL of scr34m pattern files; %s is the git ref. */
    const PATTERNS_BASE_URL = 'https://raw.githubusercontent.com/scr34m/php-malware-scanner/%s/';

    /** scr34m pattern files: stored name => path in the upstream repository. */
    const PATTERN_FILES = [
        'patterns_raw.txt' => 'definitions/patterns_raw.txt',
        'patterns_iraw.txt' => 'definitions/patterns_iraw.txt',
        'patterns_re.txt' => 'definitions/patterns_re.txt',
        'php_functions.txt' => 'base64_patterns/php_functions.txt',
        'php_keywords.txt' => 'base64_patterns/php_keywords.txt',
    ];

    /** @var callable Fetches a URL and returns its body as a string, or throws. */
    private $fetcher;

    /** @var callable|null Progress reporter, receives a message string. */
    private $reporter;

    /**
     * Constructor.
     *
     * @param callable|null $fetcher function(string $url): string. Defaults to Moodle's curl.
     * @param callable|null $reporter function(string $message): void.
     */
    public function __construct(?callable $fetcher = null, ?callable $reporter = null) {
        $this->fetcher = $fetcher ?? [self::class, 'fetch'];
        $this->reporter = $reporter;
    }

    /**
     * Fetch a URL with Moodle's curl (honours proxy settings and the curl security helper).
     *
     * @param string $url
     * @return string
     */
    public static function fetch(string $url): string {
        global $CFG;
        require_once($CFG->libdir . '/filelib.php');
        $curl = new \curl();
        $body = $curl->get($url, [], ['CURLOPT_TIMEOUT' => 300, 'CURLOPT_CONNECTTIMEOUT' => 20]);
        $info = $curl->get_info();
        if ($curl->get_errno() || empty($info['http_code']) || $info['http_code'] != 200 || !is_string($body)) {
            $reason = $curl->error ?: ($info['http_code'] ?? '?');
            throw new \moodle_exception('error:download', 'antivirus_phpscan', '', $url . ' (' . $reason . ')');
        }
        return $body;
    }

    /**
     * Report progress.
     *
     * @param string $message
     */
    private function report(string $message): void {
        if ($this->reporter) {
            ($this->reporter)($message);
        }
    }

    /**
     * Download and parse the phpMussel signature metadata.
     *
     * @return array name => ['url' => string, 'sha256' => string, 'size' => int, 'version' => string, 'description' => string]
     */
    public function get_signature_catalogue(): array {
        scan_engine::load_libraries();
        $raw = ($this->fetcher)(self::SIGNATURES_METADATA_URL);
        $data = [];
        (new \Maikuolan\Common\YAML())->process($raw, $data);
        $catalogue = [];
        foreach ($data as $name => $entry) {
            $from = $entry['Files']['From'][0] ?? '';
            $to = $entry['Files']['To'][0] ?? '';
            $checksum = $entry['Files']['Checksum'][0] ?? '';
            if (
                !is_string($name) || $to !== 'signatures/' . $name
                    || !signature_store::valid_name($name) || strpos($from, 'https://') !== 0
            ) {
                continue;
            }
            [$sha256, $size] = array_pad(explode(':', $checksum, 2), 2, '');
            $catalogue[$name] = [
                'url' => $from,
                'sha256' => strtolower($sha256),
                'size' => (int)$size,
                'version' => (string)($entry['Version'] ?? ''),
                'description' => (string)($entry['Name'] ?? ''),
            ];
        }
        return $catalogue;
    }

    /**
     * Update phpMussel signature files.
     *
     * @param string[] $names Files to update; files not in the catalogue are skipped.
     * @param string|null $dir Target directory, defaults to the downloaded location.
     * @param bool $force Re-download even when the stored version matches.
     * @return array ['updated' => string[], 'current' => string[], 'failed' => string[] name => reason]
     */
    public function update_signatures(array $names, ?string $dir = null, bool $force = false): array {
        $dir = $dir ?? signature_store::downloaded_dir(signature_store::SET_SIGNATURES);
        $catalogue = $this->get_signature_catalogue();
        $manifest = signature_store::read_manifest($dir);
        $result = ['updated' => [], 'current' => [], 'failed' => []];
        foreach ($names as $name) {
            if (!isset($catalogue[$name])) {
                $result['failed'][$name] = 'not in upstream catalogue';
                continue;
            }
            $meta = $catalogue[$name];
            if (
                !$force && isset($manifest[$name]) && $manifest[$name]['version'] === $meta['version']
                    && $manifest[$name]['sha256'] === $meta['sha256'] && is_readable($dir . '/' . $name . '.enc')
            ) {
                $result['current'][] = $name;
                continue;
            }
            try {
                $this->report("Downloading {$name} ({$meta['version']})");
                $data = ($this->fetcher)($meta['url']);
                if (substr($meta['url'], -3) === '.gz') {
                    $data = @gzdecode($data);
                    if ($data === false) {
                        throw new \moodle_exception('error:checksum', 'antivirus_phpscan', '', $name);
                    }
                }
                if (hash('sha256', $data) !== $meta['sha256'] || strlen($data) !== $meta['size']) {
                    throw new \moodle_exception('error:checksum', 'antivirus_phpscan', '', $name);
                }
                signature_store::put($dir, $name, $data, $meta['version']);
                $result['updated'][] = $name;
            } catch (\Throwable $e) {
                $result['failed'][$name] = $e->getMessage();
                $this->report("Failed {$name}: " . $e->getMessage());
            }
            unset($data);
        }
        return $result;
    }

    /**
     * Update scr34m pattern files.
     *
     * @param string $ref Git ref (branch, tag or commit) of scr34m/php-malware-scanner.
     * @param string|null $dir Target directory, defaults to the downloaded location.
     * @return array ['updated' => string[], 'current' => string[], 'failed' => string[] name => reason]
     */
    public function update_patterns(string $ref = 'master', ?string $dir = null): array {
        $dir = $dir ?? signature_store::downloaded_dir(signature_store::SET_PATTERNS);
        $manifest = signature_store::read_manifest($dir);
        $result = ['updated' => [], 'current' => [], 'failed' => []];
        foreach (self::PATTERN_FILES as $name => $path) {
            try {
                $data = ($this->fetcher)(sprintf(self::PATTERNS_BASE_URL, rawurlencode($ref)) . $path);
                if (trim($data) === '') {
                    throw new \moodle_exception('error:checksum', 'antivirus_phpscan', '', $name);
                }
                $sha = hash('sha256', $data);
                if (isset($manifest[$name]) && $manifest[$name]['sha256'] === $sha && is_readable($dir . '/' . $name . '.enc')) {
                    $result['current'][] = $name;
                    continue;
                }
                $this->report("Storing pattern file {$name}");
                signature_store::put($dir, $name, $data, $ref . '@' . substr($sha, 0, 12));
                $result['updated'][] = $name;
            } catch (\Throwable $e) {
                $result['failed'][$name] = $e->getMessage();
                $this->report("Failed {$name}: " . $e->getMessage());
            }
        }
        return $result;
    }
}
