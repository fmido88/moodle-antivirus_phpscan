# PHP Scan antivirus plugin for Moodle (antivirus_phpscan)

A pure PHP antivirus plugin for Moodle. It needs no external scanner daemon and no `exec()`, so it works on shared hosting and Windows servers.

## Features

- **Upload scanning** with two bundled engines:
  - [phpMussel](https://github.com/phpMussel/phpMussel) signature scanning (ClamAV and phpMussel signatures) for any file type.
  - [scr34m/php-malware-scanner](https://github.com/scr34m/php-malware-scanner) pattern scanning for PHP web shells and obfuscated code (optional AST analysis).
- **Scheduled code scan** of the Moodle code and selected moodledata folders. Results are stored in a findings table, shown in an admin report (Site administration > Plugins > Antivirus plugins > PHP Scan findings), and site administrators are notified (popup and email) when new suspicious files appear. Findings can be dismissed; a file that was changed is reported again.
- **Automatic signature updates** with a daily scheduled task. Signatures and patterns are stored **encrypted** (`.enc` files, see `classes/local/crypto.php`) so desktop antivirus products do not flag the plugin folder.

## Requirements

- Moodle 4.4 or later (tested on 5.2)
- PHP 8.2 or later with the `openssl` and `zlib` extensions
- Outbound HTTPS access (GitHub) only for automatic signature updates

## Installation

1. Copy the plugin to `lib/antivirus/phpscan` (`public/lib/antivirus/phpscan` on Moodle 5.1 and later).
2. Visit Site administration > Notifications to install it.
3. Enable it in Site administration > Plugins > Antivirus plugins > Manage antivirus plugins.

## Settings

Site administration > Plugins > Antivirus plugins > PHP Scan.

- **Upload scanning:** enable phpMussel and the pattern scanner, maximum file size, extensions checked by the pattern scanner, AST analysis, blocked extensions.
- **Signatures:** choose the active signature files (fewer files scan faster and use less memory) and enable automatic updates.
- **Scheduled scan:** enable the scan, paths to scan (`[dirroot]`, `[dataroot]`), excluded patterns, time limit per run, and whether to also run phpMussel on every file.

## Command line

```
php lib/antivirus/phpscan/cli/update_signatures.php --help
```

Downloads the latest signature and pattern files. `--bundled` is a developer option that rewrites the files shipped with the plugin (see `readme_moodle.txt`).

## License

GPL-3.0-or-later. Bundled third party libraries and their licenses are listed in `thirdpartylibs.xml`.
