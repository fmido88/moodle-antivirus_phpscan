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

use antivirus_phpscan\local\scan_engine;

/**
 * Antivirus scanner using the bundled pure PHP engines (phpMussel and the scr34m pattern scanner).
 *
 * @package    antivirus_phpscan
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class scanner extends \core\antivirus\scanner {
    /**
     * Are the antivirus settings configured?
     *
     * The engines run in PHP; at least one engine must be enabled.
     *
     * @return bool
     */
    public function is_configured() {
        return !empty(scan_engine::enabled_engines());
    }

    /**
     * Scan a file.
     *
     * @param string $file Full path to the file.
     * @param string $filename Name of the file (could be different from physical file if temp file is used).
     * @return int Scanning result constants.
     */
    public function scan_file($file, $filename) {
        return $this->run(fn() => scan_engine::scan_file($file, $filename), $filename);
    }

    /**
     * Run a scan callback and convert its detections to a result constant.
     *
     * @param callable $scan Returns a list of detections.
     * @param string $filename Name used in debugging output.
     * @return int Scanning result constants.
     */
    private function run(callable $scan, string $filename): int {
        try {
            $detections = $scan();
        } catch (\Throwable $e) {
            $this->set_scanning_notice($e->getMessage());
            debugging('antivirus_phpscan: error scanning ' . $filename . ': ' . $e->getMessage(), DEBUG_DEVELOPER);
            return self::SCAN_RESULT_ERROR;
        }
        if (empty($detections)) {
            return self::SCAN_RESULT_OK;
        }
        $this->set_scanning_notice(scan_engine::describe($detections));
        return self::SCAN_RESULT_FOUND;
    }

    /**
     * Scan data (for example text submitted in an editor).
     *
     * @param string $data
     * @return int Scanning result constants.
     */
    public function scan_data($data) {
        // Text may legitimately contain code samples: phpMussel gets a .txt name so it does not treat
        // them as PHP hidden in a file type that should not contain it. The pattern scanner always
        // checks submitted text, whatever its type.
        $file = make_request_directory() . '/data.txt';
        file_put_contents($file, $data);
        return $this->run(function () use ($file) {
            $engines = scan_engine::enabled_engines();
            $detections = [];
            if (in_array(scan_engine::ENGINE_PATTERNS, $engines, true)) {
                $detections = scan_engine::scan_patterns($file);
            }
            if (in_array(scan_engine::ENGINE_MUSSEL, $engines, true)) {
                try {
                    $detections = array_merge(
                        $detections,
                        scan_engine::scan_file($file, 'data.txt', [scan_engine::ENGINE_MUSSEL])
                    );
                } catch (\Throwable $e) {
                    // A detection already made counts for more than the second engine failing.
                    if (!$detections) {
                        throw $e;
                    }
                }
            }
            return $detections;
        }, 'data');
    }
}
