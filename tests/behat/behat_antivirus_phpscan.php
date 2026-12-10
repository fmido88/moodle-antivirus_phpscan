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

// NOTE: no MOODLE_INTERNAL test here, this file may be required by behat before including /config.php.

require_once(__DIR__ . '/../../../../behat/behat_base.php');

use antivirus_phpscan\local\findings;
use antivirus_phpscan\local\scan_engine;
use antivirus_phpscan\local\signature_store;

/**
 * Behat step definitions for antivirus_phpscan.
 *
 * Only harmless content is used: the fixture text file is detected through a custom hash signature
 * installed by the first step, never through real malware.
 *
 * @package    antivirus_phpscan
 * @category   test
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class behat_antivirus_phpscan extends behat_base {
    /**
     * Installs a custom signature for the fixture file, activates it and enables the PHP Scan antivirus.
     *
     * @Given /^the phpscan test signature is installed$/
     */
    public function the_phpscan_test_signature_is_installed(): void {
        $content = file_get_contents(__DIR__ . '/../fixtures/phpscan_fixture.txt');
        if ($content === false) {
            throw new \Behat\Mink\Exception\ExpectationException(
                'The phpscan fixture file is missing.',
                $this->getSession()
            );
        }
        $dir = signature_store::downloaded_dir(signature_store::SET_SIGNATURES);
        $signature = "phpMussel \n" . hash('sha256', $content) . ':' . strlen($content) . ":Test.PHPScan.Fixture\n";
        signature_store::put($dir, 'phpscantest.hdb', $signature);

        // Only the test signature is loaded, which keeps uploads fast.
        set_config('activesignatures', 'phpscantest.hdb', 'antivirus_phpscan');
        set_config('enablemussel', 1, 'antivirus_phpscan');
        set_config('enablepatterns', 1, 'antivirus_phpscan');
        set_config('enablequarantine', 0, 'antivirus');
        set_config('antiviruses', 'phpscan');
        scan_engine::reset();
    }

    /**
     * Creates a new (undismissed) finding for a path.
     *
     * @Given /^the phpscan finding for "(?P<path>[^"]*)" exists$/
     * @param string $path The path of the flagged file.
     */
    public function the_phpscan_finding_for_exists(string $path): void {
        global $DB;
        $now = time();
        $DB->insert_record(findings::TABLE, (object)[
            'path' => $path,
            'pathhash' => sha1($path),
            'contenthash' => sha1('behat content of ' . $path),
            'engines' => 'patterns',
            'details' => '[patterns] PHPSCAN_BEHAT_MARKER (Behat marker) @ line 1',
            'status' => findings::STATUS_NEW,
            'timefound' => $now,
            'timemodified' => $now,
        ]);
    }
}
