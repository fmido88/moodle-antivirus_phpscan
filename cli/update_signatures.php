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

/**
 * Download signature and pattern data from upstream and store it encoded.
 *
 * @package    antivirus_phpscan
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

use antivirus_phpscan\local\scan_engine;
use antivirus_phpscan\local\signature_store;
use antivirus_phpscan\local\updater;

define('CLI_SCRIPT', true);

require(__DIR__ . '/../../../../config.php');
require_once($CFG->libdir . '/clilib.php');

[$options, $unrecognised] = cli_get_params([
    'help' => false,
    'all' => false,
    'bundled' => false,
    'force' => false,
    'patternsref' => 'master',
], ['h' => 'help', 'a' => 'all', 'b' => 'bundled', 'f' => 'force']);

if ($unrecognised) {
    cli_error(get_string('cliunknowoption', 'admin', implode("\n  ", $unrecognised)));
}

if ($options['help']) {
    echo "Download phpMussel signatures and scr34m patterns, verify them and store them encoded.

By default the active signature files are updated into moodledata.

Options:
 -a, --all          Update every upstream signature file (not only the active ones).
 -b, --bundled      Developer option: write into the plugin's data/ folder (the files shipped
                    with the plugin). Without --all this writes the default (non-executable) set.
 -f, --force        Re-download files even when the stored version is current.
     --patternsref  Git ref of scr34m/php-malware-scanner to take patterns from (default master).
 -h, --help         Print this help.

Example:
\$ php lib/antivirus/phpscan/cli/update_signatures.php --bundled --patternsref=1.1.0
";
    exit(0);
}

$updater = new updater(null, function (string $message) {
    mtrace($message);
});

$catalogue = $updater->get_signature_catalogue();
if ($options['all']) {
    $names = array_keys($catalogue);
} else if ($options['bundled']) {
    $names = array_values(array_diff(array_keys($catalogue), scan_engine::EXECUTABLE_SIGNATURES));
} else {
    $names = scan_engine::active_signatures();
}

$sigdir = $options['bundled'] ? signature_store::bundled_dir(signature_store::SET_SIGNATURES) : null;
$patdir = $options['bundled'] ? signature_store::bundled_dir(signature_store::SET_PATTERNS) : null;

$signatures = $updater->update_signatures($names, $sigdir, (bool)$options['force']);
$patterns = $updater->update_patterns($options['patternsref'], $patdir);

foreach (['signatures' => $signatures, 'patterns' => $patterns] as $label => $result) {
    mtrace(sprintf(
        '%s: %d updated, %d current, %d failed',
        $label,
        count($result['updated']),
        count($result['current']),
        count($result['failed'])
    ));
    foreach ($result['failed'] as $name => $reason) {
        mtrace("  failed {$name}: {$reason}");
    }
}
if (!$options['bundled']) {
    set_config('lastupdate', time(), 'antivirus_phpscan');
}
exit(($signatures['failed'] || $patterns['failed']) ? 1 : 0);
