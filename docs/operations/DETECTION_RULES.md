# Detection rules included with iMVScan

iMVScan installs a selection of the YARA rules of [signature-base](https://github.com/Neo23x0/signature-base)
(Florian Roth and contributors). They are compiled on the machine after installation; nothing is downloaded.
You can scan immediately with the bundled rules or add rules of your own.

| | |
|---|---|
| Installed files | `/usr/share/imvscan/signatures/signature-base/` |
| Content | web shells, and malware and backdoors for Linux: 35 unmodified files, 875 rules |
| Revision, file list, digests | `bundle.toml` and `manifest.json` in the same directory |
| Licence | Detection Rule License 1.1 (`LICENSE` in the same directory); two files: BSD 2-Clause, in their headers |
| Author | every match shows the author of the rule (`author` in JSON) |

## Use

- Package installation compiles and activates the rules. With the portable archive the first scan does it.
- `imvscan signatures status` shows the active generation; `imvscan feeds list` shows the providers.
- Update: the rules change only with the iMVScan package. A package with other rules activates them at installation,
  also after a rollback. Each file is checked against its SHA-256 before use; an altered file is refused and the previous
  generation stays active.
- Turn off: put `[feed]` and `enabled = false` in `/etc/imvscan/feeds.d/signature-base.toml`, then run
  `imvscan signatures compile` (it needs another rule source, for example `/etc/imvscan/rules.d`).
- Own rules: `/etc/imvscan/rules.d`, then `imvscan signatures compile`.

## Limits

- Report only: a match is a reason to look at the file. iMVScan never changes or deletes it.
- No match does not mean that a file is clean. Files larger than the size limit and the members of archives are
  not inspected; the report counts both.
- One rule is suppressed (`WEBSHELL_PHP_Generic_Callback`): it matches legitimate administration code of
  common WordPress plugins.
- The rule files contain the text that they search for. iMVScan recognises its own rule files by their exact
  content and lists them as `own_rule_file`, not as detections. Another scanner may report them.

Known false positives at this revision, found in official downloads (164 packages, 165,360 files, 2026-12-22):

| File | Rule |
|---|---|
| Google for WooCommerce: `UnaryGoogleAdsResponseMetadataCallable.php` | `WEBSHELL_PHP_Dynamic_Big` |
| W3 Total Cache: `BrowserCache_Page_View_QuickReference.php` | `WEBSHELL_PHP_Dynamic_Big` |
| WP File Manager: `elFinderConnector.class.php` | `EXT_WEBSHELL_PHP_Generic` |
