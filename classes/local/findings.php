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
 * Stores results of the scheduled file system scan.
 *
 * @package    antivirus_phpscan
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class findings {
    /** Table name. */
    const TABLE = 'antivirus_phpscan_findings';

    /** Finding needs review. */
    const STATUS_NEW = 0;

    /** Admin dismissed the finding (same content is not reported again). */
    const STATUS_DISMISSED = 1;

    /** File was cleaned or removed. */
    const STATUS_RESOLVED = 2;

    /**
     * Record detections for a file.
     *
     * @param string $path
     * @param array $detections From scan_engine::scan_file().
     * @return bool True when this is a new finding (not seen or dismissed with the same content).
     */
    public static function record(string $path, array $detections): bool {
        global $DB;
        $contenthash = is_readable($path) ? sha1_file($path) : '';
        $pathhash = sha1($path);
        $now = time();
        $existing = $DB->get_record(self::TABLE, ['pathhash' => $pathhash]);
        $engines = implode(',', array_unique(array_column($detections, 'engine')));
        $details = scan_engine::describe($detections);

        if ($existing) {
            $samecontent = $existing->contenthash === $contenthash;
            if ($samecontent && $existing->status != self::STATUS_RESOLVED) {
                $existing->details = $details;
                $existing->engines = $engines;
                $existing->timemodified = $now;
                $DB->update_record(self::TABLE, $existing);
                return false;
            }
            $existing->contenthash = $contenthash;
            $existing->details = $details;
            $existing->engines = $engines;
            $existing->status = self::STATUS_NEW;
            $existing->timefound = $now;
            $existing->timemodified = $now;
            $DB->update_record(self::TABLE, $existing);
            return true;
        }

        $DB->insert_record(self::TABLE, (object)[
            'path' => $path,
            'pathhash' => $pathhash,
            'contenthash' => $contenthash,
            'engines' => $engines,
            'details' => $details,
            'status' => self::STATUS_NEW,
            'timefound' => $now,
            'timemodified' => $now,
        ]);
        return true;
    }

    /**
     * Mark a previously flagged file as clean (it was scanned again without detections).
     *
     * @param string $path
     */
    public static function clear(string $path): void {
        global $DB;
        $DB->set_field_select(
            self::TABLE,
            'status',
            self::STATUS_RESOLVED,
            'pathhash = :pathhash AND status = :status',
            ['pathhash' => sha1($path), 'status' => self::STATUS_NEW]
        );
    }

    /**
     * Resolve new findings whose file no longer exists.
     */
    public static function resolve_missing(): void {
        global $DB;
        $records = $DB->get_recordset(self::TABLE, ['status' => self::STATUS_NEW], '', 'id, path');
        $missing = [];
        foreach ($records as $record) {
            clearstatcache(true, $record->path);
            if (!file_exists($record->path)) {
                $missing[] = $record->id;
            }
        }
        $records->close();
        foreach ($missing as $id) {
            $DB->set_field(self::TABLE, 'status', self::STATUS_RESOLVED, ['id' => $id]);
        }
    }

    /**
     * Dismiss findings.
     *
     * @param int|null $id Finding id, or null for every new finding.
     */
    public static function dismiss(?int $id = null): void {
        global $DB;
        $conditions = ['status' => self::STATUS_NEW];
        if ($id !== null) {
            $conditions['id'] = $id;
        }
        $DB->set_field(self::TABLE, 'status', self::STATUS_DISMISSED, $conditions);
    }

    /**
     * Count findings with a status.
     *
     * @param int $status
     * @return int
     */
    public static function count(int $status = self::STATUS_NEW): int {
        global $DB;
        return $DB->count_records(self::TABLE, ['status' => $status]);
    }
}
