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
 * Runs the two bundled engines against files.
 *
 *  - phpMussel: signature based (ClamAV and phpMussel signatures), any file type.
 *  - scr34m php-malware-scanner ("patterns"): PHP/web-shell patterns, for script-like files.
 *
 * @package    antivirus_phpscan
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class scan_engine {
    /** Engine id: phpMussel. */
    const ENGINE_MUSSEL = 'phpmussel';

    /** Engine id: scr34m pattern scanner. */
    const ENGINE_PATTERNS = 'patterns';

    /** Signature files that only target executables (Windows PE / macOS Mach-O); off by default. */
    const EXECUTABLE_SIGNATURES = [
        'clamav.mdb', 'clamav_exe.db', 'clamav_exe_regex.db', 'clamav_macho.db', 'clamav_macho_regex.db',
        'phpmussel.mdb', 'phpmussel_exe.db', 'phpmussel_exe_regex.db',
    ];

    /** Default extensions checked by the pattern scanner. */
    const DEFAULT_PATTERN_EXTENSIONS = 'php,phtml,php3,php4,php5,php7,php8,phps,phar,inc,module,htaccess,'
        . 'html,htm,shtml,svg,js,mustache,twig,tpl';

    /** Separator used to parse pattern scanner output. */
    private const FIELD = "\x1F";

    /** @var mussel_loader|null */
    private static $loader = null;

    /** @var \phpMussel\Core\Scanner|null */
    private static $mussel = null;

    /** @var \MalwareScanner|null */
    private static $patterns = null;

    /** @var string|null Active signature list the loader was built with. */
    private static ?string $loaderactive = null;

    /**
     * Load the bundled libraries.
     */
    public static function load_libraries(): void {
        $base = dirname(__DIR__, 2);
        require_once($base . '/phpmussel/autoload.php');
        require_once($base . '/scr34m/php-malware-scanner/scan.php');
    }

    /**
     * Names of every signature file known to the plugin (bundled or downloaded).
     *
     * @return string[]
     */
    public static function known_signatures(): array {
        return array_keys(signature_store::available(signature_store::SET_SIGNATURES));
    }

    /**
     * Default active signature files: everything shipped except executable-only sets.
     *
     * @return string[]
     */
    public static function default_signatures(): array {
        $names = array_keys(signature_store::read_manifest(signature_store::bundled_dir(signature_store::SET_SIGNATURES)));
        return array_values(array_diff($names, self::EXECUTABLE_SIGNATURES));
    }

    /**
     * Active signature files from settings.
     *
     * @return string[]
     */
    public static function active_signatures(): array {
        $config = get_config('antivirus_phpscan', 'activesignatures');
        if ($config === false || $config === null) {
            return self::default_signatures();
        }
        $names = array_filter(array_map('trim', explode(',', (string)$config)));
        return array_values(array_filter($names, [signature_store::class, 'valid_name']));
    }

    /**
     * Build (or reuse) the phpMussel scanner.
     *
     * @return \phpMussel\Core\Scanner
     */
    public static function get_mussel(): \phpMussel\Core\Scanner {
        $active = implode(',', self::active_signatures());
        if (self::$mussel !== null && self::$loaderactive === $active) {
            return self::$mussel;
        }
        self::load_libraries();
        $cachedir = make_localcache_directory('antivirus_phpscan/phpmussel');
        $quarantinedir = make_localcache_directory('antivirus_phpscan/quarantine');
        $vendordir = dirname(__DIR__, 2) . '/phpmussel';

        // Point SignaturesPath at a real directory for construction (the loader builds paths),
        // then swap it for the decoding stream wrapper.
        $loader = new mussel_loader(
            dirname(__DIR__, 2) . '/data/phpmussel.yml',
            $cachedir,
            $quarantinedir,
            $cachedir,
            $vendordir
        );
        // The loader installs a request-wide error handler that swallows every PHP error; undo that.
        // Scans install their own handler in scan_mussel().
        restore_error_handler();
        // Disable phpMussel's file hash cache: it is written on shutdown into localcache, which may be
        // purged meanwhile, and repeated scans of identical files are rare.
        if (isset($loader->Cache)) {
            $loader->Cache->FFDefault = '';
        }
        $loader->SignaturesPath = signature_stream::register();
        $loader->Configuration['signatures']['active'] = $active;
        $loader->Configuration['core']['lang'] = 'en';
        $loader->Configuration['core']['scan_log'] = '';
        $loader->Configuration['core']['scan_log_serialized'] = '';
        $loader->Configuration['core']['error_log'] = '';
        $loader->Configuration['core']['delete_on_sight'] = false;
        $loader->Configuration['quarantine']['quarantine_key'] = '';
        // Size limits are enforced by the plugin; never block a file only because it is large.
        $loader->Configuration['files']['filesize_limit'] = 0;
        $loader->Configuration['files']['filesize_response'] = false;
        // The phpMussel default blacklist blocks common course files (js, ico, sql, php ...). Moodle already
        // restricts upload types per context, so only block what the admin lists.
        $loader->Configuration['files']['filetype_blacklist'] = self::clean_extension_list(
            (string)get_config('antivirus_phpscan', 'blockedextensions')
        );
        $loader->Configuration['files']['filetype_greylist'] = '';

        self::$loader = $loader;
        self::$mussel = new \phpMussel\Core\Scanner($loader);
        self::$loaderactive = $active;
        return self::$mussel;
    }

    /**
     * Build (or reuse) the pattern scanner with patterns decoded in memory.
     *
     * @return \MalwareScanner
     */
    public static function get_patterns(): \MalwareScanner {
        if (self::$patterns !== null) {
            return self::$patterns;
        }
        self::load_libraries();
        $scanner = new \MalwareScanner(false);
        $scanner->setFlagNoStop(true);
        $scanner->setFlagHideOk(true);
        $scanner->setFlagHideWhitelist(true);
        $scanner->setFlagHideErr(false);
        $scanner->setFlagLineNumber(true);
        $scanner->setFlagPattern(true);
        $scanner->setFlagComments(true);
        $scanner->setOutputFormat(['%S' . self::FIELD . '%P' . self::FIELD . '%C' . self::FIELD . '%L']);
        $scanner->loadWhitelists();
        if (class_exists(\PhpParser\ParserFactory::class)) {
            $scanner->setFlagAst((bool)get_config('antivirus_phpscan', 'patternast'));
        }

        $patterns = [
            'patterns_raw' => self::parse_patterns('patterns_raw.txt'),
            'patterns_iraw' => self::parse_patterns('patterns_iraw.txt'),
            'patterns_re' => self::parse_patterns('patterns_re.txt'),
            'patterns_b64functions' => self::parse_patterns('php_functions.txt'),
            'patterns_b64keywords' => self::parse_patterns('php_keywords.txt'),
        ];
        // Same extra checks as MalwareScanner::initializePatterns() with the extra-check flag.
        $patterns['patterns_raw']['googleBot'] = '# ';
        $patterns['patterns_raw']['htaccess'] = '# ';

        // The library only loads patterns from plain files next to its source; inject the decoded ones.
        $inject = function (array $patterns): void {
            foreach ($patterns as $property => $list) {
                $this->$property = $list; // phpcs:ignore Squiz.Scope.StaticThisUsage.Found
            }
        };
        \Closure::bind($inject, $scanner, \MalwareScanner::class)($patterns);

        self::$patterns = $scanner;
        return $scanner;
    }

    /**
     * Decode a pattern file into the library's pattern => comment format.
     *
     * Mirrors MalwareScanner::loadPatterns().
     *
     * @param string $name
     * @return array
     */
    public static function parse_patterns(string $name): array {
        $data = signature_store::read(signature_store::SET_PATTERNS, $name);
        $list = [];
        $lastcomment = '';
        foreach (preg_split('~\R~', (string)$data) as $line) {
            if (trim($line) === '') {
                continue;
            }
            if ($line[0] === '#') {
                $lastcomment = $line;
                continue;
            }
            $list[trim($line)] = trim($lastcomment);
        }
        return $list;
    }

    /**
     * Extensions handled by the pattern scanner.
     *
     * @return string[]
     */
    public static function pattern_extensions(): array {
        $config = get_config('antivirus_phpscan', 'patternextensions');
        $config = ($config === false || $config === null) ? self::DEFAULT_PATTERN_EXTENSIONS : $config;
        return array_values(array_filter(array_map(fn($e) => strtolower(trim($e, " .\t\n\r")), explode(',', $config))));
    }

    /**
     * Normalise a comma separated extension list (phpMussel accepts "*" wildcards).
     *
     * @param string $list
     * @return string
     */
    public static function clean_extension_list(string $list): string {
        $items = array_map(fn($e) => strtolower(trim($e, " .\t\n\r")), explode(',', $list));
        $items = array_filter($items, fn($e) => $e !== '' && preg_match('~^[a-z0-9_*\-]+$~', $e));
        return implode(',', array_unique($items));
    }

    /**
     * Whether the pattern scanner should check a file name.
     *
     * Files without an extension (or named like ".htaccess") are always checked.
     *
     * @param string $filename
     * @return bool
     */
    public static function wants_patterns(string $filename): bool {
        $base = basename(str_replace('\\', '/', $filename));
        $pos = strrpos($base, '.');
        if ($pos === false) {
            return true;
        }
        $extension = strtolower(substr($base, $pos + 1));
        return $extension === '' || in_array($extension, self::pattern_extensions(), true);
    }

    /**
     * Scan one file with the enabled engines.
     *
     * @param string $path Physical path.
     * @param string|null $filename Original file name (defaults to the path's base name).
     * @param array|null $engines Engines to run (defaults to the enabled ones).
     * @return array List of detections: ['engine' => string, 'detail' => string, 'line' => int].
     */
    public static function scan_file(string $path, ?string $filename = null, ?array $engines = null): array {
        $filename = $filename ?? basename($path);
        $engines = $engines ?? self::enabled_engines();
        if (!is_file($path) || !is_readable($path)) {
            throw new \moodle_exception('error:read', 'antivirus_phpscan', '', $filename);
        }
        if (self::too_large($path)) {
            return [];
        }

        $detections = [];
        if (in_array(self::ENGINE_PATTERNS, $engines, true) && self::wants_patterns($filename)) {
            $detections = array_merge($detections, self::scan_patterns($path));
        }
        if (in_array(self::ENGINE_MUSSEL, $engines, true)) {
            try {
                $detections = array_merge($detections, self::scan_mussel(self::with_filename($path, $filename), $filename));
            } catch (\Throwable $e) {
                // A detection already made counts for more than the second engine failing.
                if (!$detections) {
                    throw $e;
                }
            }
        }
        return $detections;
    }

    /**
     * Whether a file is above the configured size limit and so is not scanned.
     *
     * @param string $path
     * @return bool
     */
    public static function too_large(string $path): bool {
        $maxsize = (int)get_config('antivirus_phpscan', 'maxfilesize');
        return $maxsize > 0 && filesize($path) > $maxsize * 1024 * 1024;
    }

    /**
     * Give phpMussel a path that carries the original file name.
     *
     * Upload temp files have meaningless names, while phpMussel's filename signatures, extension
     * blacklist and chameleon checks work on the name. A hard link (or a copy) is made in a request
     * directory when the names differ.
     *
     * @param string $path
     * @param string $filename
     * @return string
     */
    private static function with_filename(string $path, string $filename): string {
        $clean = clean_param(basename(str_replace('\\', '/', $filename)), PARAM_FILE);
        if ($clean === '' || $clean === basename($path)) {
            return $path;
        }
        $target = make_request_directory() . '/' . $clean;
        if (@link($path, $target) || @copy($path, $target)) {
            return $target;
        }
        return $path;
    }

    /**
     * Engines enabled in settings.
     *
     * @return string[]
     */
    public static function enabled_engines(): array {
        $engines = [];
        if (get_config('antivirus_phpscan', 'enablemussel') !== '0') {
            $engines[] = self::ENGINE_MUSSEL;
        }
        if (get_config('antivirus_phpscan', 'enablepatterns') !== '0') {
            $engines[] = self::ENGINE_PATTERNS;
        }
        return $engines;
    }

    /**
     * Run the pattern scanner (plain and base64 pattern sets).
     *
     * @param string $path
     * @return array
     */
    public static function scan_patterns(string $path): array {
        $scanner = self::get_patterns();
        $detections = [];
        // MalwareScanner::scan() checks one pattern family per call, chosen by the base64 flag.
        foreach ([false, true] as $base64) {
            $scanner->setFlagBase64($base64);
            ob_start();
            try {
                $scanner->scan($path);
            } finally {
                $output = (string)ob_get_clean();
            }
            foreach (preg_split('~\R~', $output) as $line) {
                $fields = explode(self::FIELD, $line);
                if (count($fields) !== 4 || $fields[0] !== 'ER') {
                    continue;
                }
                $comment = trim(ltrim(trim($fields[2]), '#'));
                $detections[] = [
                    'engine' => self::ENGINE_PATTERNS,
                    'detail' => ($base64 ? '[base64] ' : '') . trim($fields[1]) . ($comment !== '' ? ' (' . $comment . ')' : ''),
                    'line' => (int)$fields[3],
                ];
            }
        }
        $scanner->setFlagBase64(false);
        return $detections;
    }

    /**
     * Run phpMussel.
     *
     * @param string $path
     * @param string|null $filename Name shown in the detection text instead of the physical path.
     * @return array
     */
    public static function scan_mussel(string $path, ?string $filename = null): array {
        $scanner = self::get_mussel();
        // The phpMussel library expects PHP warnings raised while parsing hostile files to be collected, not reported.
        $errors = &self::$loader->Errors;
        set_error_handler(function ($errno, $errstr, $errfile, $errline) use (&$errors) {
            $errors[] = [$errno, $errstr, $errfile, $errline];
            return true;
        });
        try {
            $text = $scanner->scan($path, 4);
        } finally {
            restore_error_handler();
        }
        $results = self::$loader->ScanResultsIntegers;
        $worst = 1;
        foreach ($results as $value) {
            $worst = ($value === 2 || $worst === 2) ? 2 : min($worst, (int)$value);
        }
        if ($worst === 2) {
            $text = str_replace([$path, str_replace('/', '\\', $path)], $filename ?? basename($path), (string)$text);
            return [[
                'engine' => self::ENGINE_MUSSEL,
                'detail' => trim(strip_tags($text)) ?: 'phpMussel detection',
                'line' => 0,
            ]];
        }
        if (in_array(-3, $results, true)) {
            throw new \moodle_exception('error:nosignatures', 'antivirus_phpscan');
        }
        // Other "could not scan" results must not count as clean. Encrypted content (-4) cannot be scanned at all.
        if (array_intersect([0, -1, -2, -5], $results)) {
            throw new \moodle_exception('error:read', 'antivirus_phpscan', '', $filename ?? basename($path));
        }
        return [];
    }

    /**
     * Format detections as a short human readable string.
     *
     * @param array $detections
     * @return string
     */
    public static function describe(array $detections): string {
        return implode("\n", array_map(function ($d) {
            return '[' . $d['engine'] . '] ' . $d['detail'] . ($d['line'] ? ' @ line ' . $d['line'] : '');
        }, $detections));
    }

    /**
     * Drop cached scanner instances (after settings or data change).
     */
    public static function reset(): void {
        self::$loader = null;
        self::$mussel = null;
        self::$patterns = null;
        self::$loaderactive = null;
        signature_store::reset_memo();
    }
}
