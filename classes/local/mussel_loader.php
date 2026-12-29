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
 * phpMussel loader that leaves PHP's error handler stack alone.
 *
 * The upstream loader installs an error handler in its constructor and restores
 * "the previous one" in its destructor. Inside Moodle that swallows every PHP error
 * for the rest of the request, and the destructor pops a handler that is not its own.
 * The constructor's handler is removed straight after construction by
 * {@see scan_engine::get_mussel()}; this destructor therefore must not restore again.
 *
 * Load the phpMussel library ({@see scan_engine::load_libraries()}) before using this class.
 *
 * @package    antivirus_phpscan
 * @copyright  2025 Mohammad Farouk <phun.for.physics@gmail.com>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class mussel_loader extends \phpMussel\Core\Loader {
    /**
     * Fire the final event without touching the error handler stack.
     */
    public function __destruct() {
        if ($this->Events->assigned('final')) {
            $this->Events->fireEvent('final');
        }
        // The cache directory (localcache) may have been purged meanwhile; skip writing the cache then.
        if (
            isset($this->Cache) && is_string($this->Cache->FFDefault) && $this->Cache->FFDefault !== ''
                && !is_dir(dirname($this->Cache->FFDefault))
        ) {
            $this->Cache->FFDefault = '';
        }
    }
}
