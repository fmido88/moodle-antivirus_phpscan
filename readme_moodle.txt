Bundled third party libraries of antivirus_phpscan
==================================================

The plugin bundles three things, listed in thirdpartylibs.xml:

* phpMussel core + maikuolan/common + the Composer autoloader (phpmussel/)
* scr34m/php-malware-scanner (scr34m/php-malware-scanner/)
* Signature and pattern data, stored ENCRYPTED (data/signatures/*.enc, data/patterns/*.enc)

Why the data is encrypted
-------------------------
Signature and pattern files contain malware indicators, so desktop antivirus
products flag them as malware. They are therefore stored encoded with
classes/local/crypto.php (key in data/key.txt, files end in .enc, and
.gitattributes marks *.enc as binary). They are decoded in memory only
(classes/local/signature_stream.php). PLAIN upstream pattern or signature
files must NEVER be committed to this repository or copied into the plugin.

Upgrading phpMussel core and maikuolan/common
---------------------------------------------
1. cd into the plugin root (lib/antivirus/phpscan).
2. Run: composer update --no-dev
   (composer.json sets vendor-dir to "phpmussel", so the libraries land there.)
3. Update the versions in thirdpartylibs.xml (see phpmussel/composer/installed.json).
4. Check data/phpmussel.yml still matches the new core's configuration keys.

Upgrading scr34m/php-malware-scanner
------------------------------------
1. Download the upstream release.
2. Replace ONLY these files in scr34m/php-malware-scanner/:
   scan.php, ast_visitor.php, LICENSE.txt, README.md, composer.json, whitelist.txt
   Never copy the plain pattern .txt files (patterns_raw.txt, patterns_re.txt,
   php_functions.txt, ...) into the plugin.
3. Update the version in thirdpartylibs.xml.

Rebuilding the encoded data
---------------------------
Run, from the Moodle root:

  php lib/antivirus/phpscan/cli/update_signatures.php --bundled --patternsref=<tag>

where <tag> is the upstream scr34m release tag (or master). This downloads the
upstream signatures and patterns and writes the encoded bundled copies into
data/signatures and data/patterns (with their manifest.json). Commit the
resulting .enc files and manifests only.
