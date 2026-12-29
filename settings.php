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
 * Admin settings for antivirus_phpscan.
 *
 * @package    antivirus_phpscan
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

use antivirus_phpscan\local\file_walker;
use antivirus_phpscan\local\scan_engine;
use antivirus_phpscan\local\signature_store;

defined('MOODLE_INTERNAL') || die();

// The findings report is an external page placed next to the plugin settings.
// This file is included once per admin tree load by core_plugin_manager (plugininfo\antivirus::load_settings()).
$ADMIN->add('antivirussettings', new admin_externalpage(
    'antivirus_phpscan_report',
    get_string('report', 'antivirus_phpscan'),
    new moodle_url('/lib/antivirus/phpscan/report.php'),
    'moodle/site:config'
));

if ($ADMIN->fulltree) {
    // Upload scanning.
    $settings->add(new admin_setting_heading(
        'antivirus_phpscan/uploadsettings',
        get_string('uploadsettings', 'antivirus_phpscan'),
        ''
    ));

    $settings->add(new admin_setting_configcheckbox(
        'antivirus_phpscan/enablemussel',
        get_string('enablemussel', 'antivirus_phpscan'),
        get_string('enablemussel_desc', 'antivirus_phpscan'),
        1
    ));

    $settings->add(new admin_setting_configcheckbox(
        'antivirus_phpscan/enablepatterns',
        get_string('enablepatterns', 'antivirus_phpscan'),
        get_string('enablepatterns_desc', 'antivirus_phpscan'),
        1
    ));

    $settings->add(new admin_setting_configtext(
        'antivirus_phpscan/maxfilesize',
        get_string('maxfilesize', 'antivirus_phpscan'),
        get_string('maxfilesize_desc', 'antivirus_phpscan'),
        50,
        PARAM_INT
    ));

    $settings->add(new admin_setting_configtext(
        'antivirus_phpscan/patternextensions',
        get_string('patternextensions', 'antivirus_phpscan'),
        get_string('patternextensions_desc', 'antivirus_phpscan'),
        scan_engine::DEFAULT_PATTERN_EXTENSIONS
    ));

    $settings->add(new admin_setting_configcheckbox(
        'antivirus_phpscan/patternast',
        get_string('patternast', 'antivirus_phpscan'),
        get_string('patternast_desc', 'antivirus_phpscan'),
        0
    ));

    $settings->add(new admin_setting_configtext(
        'antivirus_phpscan/blockedextensions',
        get_string('blockedextensions', 'antivirus_phpscan'),
        get_string('blockedextensions_desc', 'antivirus_phpscan'),
        ''
    ));

    // Signatures.
    $bundled = signature_store::read_manifest(signature_store::bundled_dir(signature_store::SET_SIGNATURES));
    $downloaded = signature_store::read_manifest(signature_store::downloaded_dir(signature_store::SET_SIGNATURES));
    $lastupdate = (int)get_config('antivirus_phpscan', 'lastupdate');
    $settings->add(new admin_setting_heading(
        'antivirus_phpscan/signatures',
        get_string('signatures', 'antivirus_phpscan'),
        get_string('signaturesheading_desc', 'antivirus_phpscan', [
            'bundled' => count($bundled),
            'downloaded' => count($downloaded),
            'lastupdate' => $lastupdate ? userdate($lastupdate) : get_string('never'),
        ])
    ));

    $available = signature_store::available(signature_store::SET_SIGNATURES);
    $names = array_unique(array_merge(array_keys($available), scan_engine::EXECUTABLE_SIGNATURES));
    sort($names);
    $choices = [];
    foreach ($names as $name) {
        $source = isset($available[$name]) ? $available[$name]['source'] : get_string('notdownloaded', 'antivirus_phpscan');
        $choices[$name] = $name . ' (' . $source . ')';
    }
    $defaults = array_fill_keys(scan_engine::default_signatures(), 1);
    $settings->add(new admin_setting_configmulticheckbox(
        'antivirus_phpscan/activesignatures',
        get_string('activesignatures', 'antivirus_phpscan'),
        get_string('activesignatures_desc', 'antivirus_phpscan'),
        $defaults,
        $choices
    ));

    $settings->add(new admin_setting_configcheckbox(
        'antivirus_phpscan/autoupdate',
        get_string('autoupdate', 'antivirus_phpscan'),
        get_string('autoupdate_desc', 'antivirus_phpscan'),
        1
    ));

    // Scheduled scan.
    $settings->add(new admin_setting_heading(
        'antivirus_phpscan/scansettings',
        get_string('scansettings', 'antivirus_phpscan'),
        ''
    ));

    $settings->add(new admin_setting_configcheckbox(
        'antivirus_phpscan/scanenabled',
        get_string('scanenabled', 'antivirus_phpscan'),
        get_string('scanenabled_desc', 'antivirus_phpscan'),
        1
    ));

    $settings->add(new admin_setting_configtextarea(
        'antivirus_phpscan/scanpaths',
        get_string('scanpaths', 'antivirus_phpscan'),
        get_string('scanpaths_desc', 'antivirus_phpscan'),
        '[dirroot]'
    ));

    $settings->add(new admin_setting_configtextarea(
        'antivirus_phpscan/scanexclude',
        get_string('scanexclude', 'antivirus_phpscan'),
        get_string('scanexclude_desc', 'antivirus_phpscan'),
        file_walker::default_excludes()
    ));

    $settings->add(new admin_setting_configtext(
        'antivirus_phpscan/scanbatchlimit',
        get_string('scanbatchlimit', 'antivirus_phpscan'),
        get_string('scanbatchlimit_desc', 'antivirus_phpscan'),
        600,
        PARAM_INT
    ));

    $settings->add(new admin_setting_configcheckbox(
        'antivirus_phpscan/scanusemussel',
        get_string('scanusemussel', 'antivirus_phpscan'),
        get_string('scanusemussel_desc', 'antivirus_phpscan'),
        0
    ));
}
