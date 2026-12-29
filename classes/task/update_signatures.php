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

use antivirus_phpscan\local\scan_engine;
use antivirus_phpscan\local\updater;

/**
 * Downloads updated signature and pattern data from upstream.
 *
 * @package    antivirus_phpscan
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class update_signatures extends \core\task\scheduled_task {
    /** @var updater|null Test override. */
    public ?updater $updater = null;

    /**
     * Return the task name.
     *
     * @return string
     */
    public function get_name() {
        return get_string('updatesignatures', 'antivirus_phpscan');
    }

    /**
     * Update the active signature files and the pattern files.
     */
    public function execute() {
        if (!get_config('antivirus_phpscan', 'autoupdate')) {
            mtrace('Automatic signature updates are disabled.');
            return;
        }
        \core_php_time_limit::raise();
        raise_memory_limit(MEMORY_EXTRA);
        $updater = $this->updater ?? new updater(null, fn($message) => mtrace($message));

        $failed = [];
        $signatures = $updater->update_signatures(scan_engine::active_signatures());
        $patterns = $updater->update_patterns();
        foreach (['Signatures' => $signatures, 'Patterns' => $patterns] as $label => $result) {
            mtrace(sprintf(
                '%s: %d updated, %d current, %d failed.',
                $label,
                count($result['updated']),
                count($result['current']),
                count($result['failed'])
            ));
            $failed += $result['failed'];
        }
        scan_engine::reset();
        set_config('lastupdate', time(), 'antivirus_phpscan');
        if ($failed) {
            throw new \moodle_exception('error:download', 'antivirus_phpscan', '', implode(', ', array_keys($failed)));
        }
    }
}
