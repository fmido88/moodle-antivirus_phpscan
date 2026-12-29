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
 * Report of the files flagged by the scheduled scan.
 *
 * @package    antivirus_phpscan
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

use antivirus_phpscan\local\findings;

require_once(__DIR__ . '/../../../config.php');
require_once($CFG->libdir . '/adminlib.php');

admin_externalpage_setup('antivirus_phpscan_report');

$statuses = [
    findings::STATUS_NEW => 'statusnew',
    findings::STATUS_DISMISSED => 'statusdismissed',
    findings::STATUS_RESOLVED => 'statusresolved',
];

$action = optional_param('action', '', PARAM_ALPHA);
$id = optional_param('id', 0, PARAM_INT);
$status = optional_param('status', 'new', PARAM_ALPHA);
$page = optional_param('page', 0, PARAM_INT);
$perpage = 50;

$filters = ['new' => findings::STATUS_NEW, 'dismissed' => findings::STATUS_DISMISSED,
    'resolved' => findings::STATUS_RESOLVED, 'all' => null];
if (!array_key_exists($status, $filters)) {
    $status = 'new';
}

$baseurl = new moodle_url('/lib/antivirus/phpscan/report.php', ['status' => $status]);
$PAGE->set_url($baseurl);

if ($action === 'dismiss' || $action === 'dismissall') {
    require_sesskey();
    findings::dismiss($action === 'dismiss' ? $id : null);
    redirect($baseurl);
}

if ($filters[$status] === null) {
    $select = '1 = 1';
    $params = [];
} else {
    $select = 'status = :status';
    $params = ['status' => $filters[$status]];
}
$total = $DB->count_records_select(findings::TABLE, $select, $params);
$records = $DB->get_records_select(
    findings::TABLE,
    $select,
    $params,
    'timefound DESC, id DESC',
    '*',
    $page * $perpage,
    $perpage
);

echo $OUTPUT->header();
echo $OUTPUT->heading(get_string('findings', 'antivirus_phpscan'));

// Status filter links.
$links = [];
foreach (array_keys($filters) as $key) {
    $label = get_string('status' . $key, 'antivirus_phpscan');
    if ($key === $status) {
        $links[] = html_writer::tag('strong', $label);
    } else {
        $links[] = html_writer::link(new moodle_url('/lib/antivirus/phpscan/report.php', ['status' => $key]), $label);
    }
}
echo html_writer::div(implode(' | ', $links), 'mb-3');

if (!$records) {
    echo $OUTPUT->notification(get_string('findingsnone', 'antivirus_phpscan'), \core\output\notification::NOTIFY_INFO);
} else {
    $table = new html_table();
    $table->attributes['class'] = 'generaltable table-sm';
    $table->head = [
        get_string('path', 'antivirus_phpscan'),
        get_string('engine', 'antivirus_phpscan'),
        get_string('finding', 'antivirus_phpscan'),
        get_string('timefound', 'antivirus_phpscan'),
        get_string('status', 'antivirus_phpscan'),
        '',
    ];
    foreach ($records as $record) {
        $button = '';
        if ((int)$record->status === findings::STATUS_NEW) {
            $button = $OUTPUT->single_button(new moodle_url($baseurl, [
                'action' => 'dismiss', 'id' => $record->id, 'sesskey' => sesskey(), 'page' => $page,
            ]), get_string('dismiss', 'antivirus_phpscan'));
        }
        $statuskey = $statuses[(int)$record->status] ?? 'statusnew';
        $table->data[] = [
            s($record->path),
            s($record->engines),
            html_writer::tag('pre', s((string)$record->details), ['class' => 'mb-0']),
            userdate($record->timefound),
            get_string($statuskey, 'antivirus_phpscan'),
            $button,
        ];
    }
    echo html_writer::table($table);
    echo $OUTPUT->paging_bar($total, $page, $perpage, $baseurl);

    if (findings::count() > 0) {
        echo $OUTPUT->single_button(
            new moodle_url($baseurl, ['action' => 'dismissall', 'sesskey' => sesskey()]),
            get_string('dismissall', 'antivirus_phpscan')
        );
    }
}

echo $OUTPUT->footer();
