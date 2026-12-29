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

use antivirus_phpscan\local\file_walker;
use antivirus_phpscan\local\findings;
use antivirus_phpscan\local\scan_engine;

/**
 * Scheduled scan of the Moodle code (and optionally moodledata folders) for malware.
 *
 * A pass walks every configured root. The first pass checks every file; later passes only
 * check files changed since the previous pass started. Each run stops after the configured
 * time limit and the next run continues from where it stopped.
 *
 * @package    antivirus_phpscan
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class scan extends \core\task\scheduled_task {
    /** Plugin config component. */
    const COMPONENT = 'antivirus_phpscan';

    /** @var int|null Test override of the current time. */
    public ?int $now = null;

    /**
     * Return the task name.
     *
     * @return string
     */
    public function get_name() {
        return get_string('scansystem', 'antivirus_phpscan');
    }

    /**
     * Run one batch of the scan.
     */
    public function execute() {
        if (get_config(self::COMPONENT, 'scanenabled') === '0') {
            mtrace('Scheduled scan is disabled.');
            return;
        }
        \core_php_time_limit::raise();
        raise_memory_limit(MEMORY_EXTRA);

        $now = $this->now ?? time();
        $limit = (int)(get_config(self::COMPONENT, 'scanbatchlimit') ?: 600);
        $deadline = microtime(true) + max(1, $limit);

        $cursor = get_config(self::COMPONENT, 'scancursor') ?: null;
        $passstart = (int)get_config(self::COMPONENT, 'scanpassstart');
        if (!$cursor || !$passstart) {
            $cursor = null;
            $passstart = $now;
            set_config('scanpassstart', $passstart, self::COMPONENT);
            mtrace('Starting a new scan pass.');
        } else {
            mtrace('Resuming scan pass started ' . userdate($passstart));
        }
        $engines = [scan_engine::ENGINE_PATTERNS];
        if (get_config(self::COMPONENT, 'scanusemussel')) {
            $engines[] = scan_engine::ENGINE_MUSSEL;
        }

        // A change of what gets scanned means older files have to be checked again.
        $fingerprint = self::config_fingerprint();
        $previous = get_config(self::COMPONENT, 'scanfingerprint');
        // No stored hash after an earlier pass means that pass may have used other defaults.
        $changed = $previous === false ? (bool)get_config(self::COMPONENT, 'lastscan') : $previous !== $fingerprint;
        if ($changed) {
            unset_config('lastscan', self::COMPONENT);
            $cursor = null;
            $passstart = $now;
            set_config('scanpassstart', $passstart, self::COMPONENT);
            mtrace('Scan settings changed: checking every file again.');
        }
        set_config('scanfingerprint', $fingerprint, self::COMPONENT);
        // Files changed before the previous pass started were already checked.
        $since = (int)get_config(self::COMPONENT, 'lastscan');

        $walker = file_walker::from_config();
        $stats = ['checked' => 0, 'found' => 0, 'new' => 0, 'errors' => 0];
        $completed = true;
        foreach ($walker->files($cursor) as $position => $path) {
            if (microtime(true) > $deadline) {
                $completed = false;
                break;
            }
            $cursor = $position;
            if ($since && max((int)@filemtime($path), (int)@filectime($path)) < $since) {
                continue;
            }
            if (!in_array(scan_engine::ENGINE_MUSSEL, $engines, true) && !scan_engine::wants_patterns($path)) {
                continue;
            }
            if (is_file($path) && scan_engine::too_large($path)) {
                // Not scanned, so an earlier finding stays as it is.
                continue;
            }
            $stats['checked']++;
            try {
                $detections = scan_engine::scan_file($path, basename($path), $engines);
            } catch (\Throwable $e) {
                $stats['errors']++;
                mtrace('Error scanning ' . $path . ': ' . $e->getMessage());
                continue;
            }
            if ($detections) {
                $stats['found']++;
                if (findings::record($path, $detections)) {
                    $stats['new']++;
                    mtrace('Suspicious: ' . $path . "\n  " . str_replace("\n", "\n  ", scan_engine::describe($detections)));
                }
            } else {
                findings::clear($path);
            }
        }

        if ($completed) {
            // Deleted files are never visited by the walker.
            findings::resolve_missing();
            set_config('lastscan', $passstart, self::COMPONENT);
            unset_config('scancursor', self::COMPONENT);
            unset_config('scanpassstart', self::COMPONENT);
            mtrace('Scan pass completed.');
        } else {
            set_config('scancursor', $cursor, self::COMPONENT);
            mtrace('Time limit reached; the next run continues after ' . $cursor);
        }
        mtrace(sprintf(
            'Checked %d file(s), %d suspicious, %d new, %d error(s).',
            $stats['checked'],
            $stats['found'],
            $stats['new'],
            $stats['errors']
        ));

        if ($stats['new']) {
            self::notify_admins(findings::count());
        }
    }

    /**
     * Hash of the settings that decide which files are checked and how.
     *
     * @return string
     */
    private static function config_fingerprint(): string {
        $names = ['scanpaths', 'scanexclude', 'scanusemussel', 'patternextensions', 'maxfilesize'];
        return sha1(json_encode(array_map(fn($name) => (string)get_config(self::COMPONENT, $name), $names)));
    }

    /**
     * Send the findings notification to site administrators.
     *
     * @param int $count Findings waiting for review.
     */
    public static function notify_admins(int $count): void {
        global $SITE;
        $url = new \moodle_url('/lib/antivirus/phpscan/report.php');
        $a = (object)['count' => $count, 'site' => format_string($SITE->fullname), 'url' => $url->out(false)];
        foreach (get_admins() as $admin) {
            $message = new \core\message\message();
            $message->component = self::COMPONENT;
            $message->name = 'findings';
            $message->userfrom = \core_user::get_noreply_user();
            $message->userto = $admin;
            $message->subject = get_string('notification:findingssubject', self::COMPONENT, $count);
            $message->fullmessage = get_string('notification:findings', self::COMPONENT, $a);
            $message->fullmessageformat = FORMAT_PLAIN;
            $message->fullmessagehtml = '';
            $message->smallmessage = $message->subject;
            $message->notification = 1;
            $message->contexturl = $url->out(false);
            $message->contexturlname = get_string('report', self::COMPONENT);
            message_send($message);
        }
    }
}
