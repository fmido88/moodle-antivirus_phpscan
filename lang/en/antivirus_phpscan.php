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
 * English language pack for antivirus_phpscan
 *
 * @package    antivirus_phpscan
 * @category   string
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

defined('MOODLE_INTERNAL') || die();

$string['activesignatures'] = 'Active signature files';
$string['activesignatures_desc'] = 'Signature files phpMussel loads for each scan. Fewer files means faster scans and less memory. Executable-only sets (Windows PE, macOS Mach-O) are off by default because a Moodle site rarely needs to scan program files.';
$string['autoupdate'] = 'Update signatures automatically';
$string['autoupdate_desc'] = 'Download the latest signature and pattern files from upstream (GitHub) with a scheduled task. Downloads are stored encoded in moodledata. Needs outbound HTTPS access.';
$string['blockedextensions'] = 'Blocked file extensions';
$string['blockedextensions_desc'] = 'Comma separated list of file extensions that phpMussel blocks outright, whatever their content (for example exe,scr,php*). Wildcards such as php* are allowed. Leave empty to block nothing by extension.';
$string['dismiss'] = 'Dismiss';
$string['dismissall'] = 'Dismiss all';
$string['dismissed'] = 'Dismissed';
$string['enablemussel'] = 'Use phpMussel on uploads';
$string['enablemussel_desc'] = 'Signature-based scanning (ClamAV and phpMussel signatures) of every uploaded file.';
$string['enablepatterns'] = 'Use the PHP malware pattern scanner on uploads';
$string['enablepatterns_desc'] = 'Pattern-based detection of PHP web shells and obfuscated code, for uploaded files with the extensions below.';
$string['engine'] = 'Engine';
$string['error:checksum'] = 'Checksum mismatch for {$a}.';
$string['error:decode'] = 'Unable to decode a signature data file. The file may be corrupt; run the signature update again.';
$string['error:download'] = 'Download failed: {$a}';
$string['error:encode'] = 'Unable to encode signature data.';
$string['error:missingkey'] = 'The signature data key (data/key.txt) is missing or invalid.';
$string['error:nosignatures'] = 'phpMussel could not scan the file because no active signature files are available.';
$string['error:read'] = 'Unable to read {$a}.';
$string['error:write'] = 'Unable to write {$a}.';
$string['finding'] = 'Detection';
$string['findings'] = 'Findings';
$string['findingsnone'] = 'No suspicious files have been found.';
$string['maxfilesize'] = 'Maximum file size (MB)';
$string['maxfilesize_desc'] = 'Larger files are not scanned (and not blocked). 0 means no limit.';
$string['messageprovider:findings'] = 'Suspicious files found by the PHP Scan scheduled scan';
$string['notdownloaded'] = 'not downloaded';
$string['notification:findings'] = 'The PHP Scan scheduled scan found {$a->count} suspicious file(s) on {$a->site}. Review them at {$a->url}';
$string['notification:findingssubject'] = 'PHP Scan: {$a} suspicious file(s) found';
$string['path'] = 'Path';
$string['patternast'] = 'AST analysis';
$string['patternast_desc'] = 'Also parse PHP files to detect dynamic eval, create_function and assert calls (uses nikic/php-parser shipped with Moodle). Slower.';
$string['patternextensions'] = 'Pattern scanner extensions';
$string['patternextensions_desc'] = 'Comma separated list of file extensions checked by the pattern scanner. Files without an extension are always checked.';
$string['pluginname'] = 'PHP Scan';
$string['privacy:metadata'] = 'The PHP Scan antivirus plugin does not store any personal data.';
$string['report'] = 'PHP Scan findings';
$string['scanbatchlimit'] = 'Scheduled scan time limit (seconds)';
$string['scanbatchlimit_desc'] = 'Each run of the scheduled scan stops after this many seconds and continues where it stopped on the next run.';
$string['scanenabled'] = 'Enable the scheduled file system scan';
$string['scanenabled_desc'] = 'Periodically scan the Moodle code and selected moodledata folders for web shells and malware with the pattern scanner, and notify site administrators of findings. Findings are always listed on the findings report; notifications are only delivered while PHP Scan is enabled under Manage antivirus plugins.';
$string['scanexclude'] = 'Excluded paths';
$string['scanexclude_desc'] = 'One pattern per line, relative to the scanned root, matched with fnmatch (for example node_modules/* or */tests/fixtures/*).';
$string['scanpaths'] = 'Paths to scan';
$string['scanpaths_desc'] = 'One per line. Use [dirroot] for the Moodle code and [dataroot] for moodledata, for example [dataroot]/temp. Absolute paths are also accepted.';
$string['scansettings'] = 'Scheduled scan';
$string['scansystem'] = 'Scan system files';
$string['scanusemussel'] = 'Use phpMussel in the scheduled scan';
$string['scanusemussel_desc'] = 'Also run phpMussel on every file of the scheduled scan. Much slower; the pattern scanner is usually enough for code folders.';
$string['signatures'] = 'Signatures';
$string['signaturesheading_desc'] = 'Bundled: {$a->bundled} file(s). Downloaded: {$a->downloaded} file(s). Last update: {$a->lastupdate}.';
$string['status'] = 'Status';
$string['statusall'] = 'All';
$string['statusdismissed'] = 'Dismissed';
$string['statusnew'] = 'New';
$string['statusresolved'] = 'Resolved';
$string['timefound'] = 'Found';
$string['updatesignatures'] = 'Update signatures';
$string['uploadsettings'] = 'Upload scanning';
