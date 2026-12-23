# Detection rules included with iMVScan

iMVScan installs selections of five public YARA rule sets: 906 rules in 66 unmodified files. They are compiled
on the machine after installation; nothing is downloaded. A subscription or an own rule set is optional.

| Source | Content | Rules | Licence |
|---|---|---:|---|
| [signature-base](https://github.com/Neo23x0/signature-base), Florian Roth and contributors | web shells, and malware and backdoors for Linux | 875 | Detection Rule License 1.1; two files BSD 2-Clause, in their headers |
| [reversinglabs-yara](https://github.com/reversinglabs/reversinglabs-yara-rules), ReversingLabs | Linux backdoors, ransomware, wipers and a rootkit, by their program code | 21 | MIT |
| [stratosphere-yara](https://github.com/stratosphereips/yara-rules), Lisandro Ubiedo, Stratosphere | Linux backdoors, bots and miners | 5 | CC BY-SA 4.0 |
| [eset-malware-ioc](https://github.com/eset/malware-ioc), ESET Research | Mumblehard, Rakos, Onimiki (malware for Linux servers) | 3 | BSD 2-Clause |
| [bartblaze-yara](https://github.com/bartblaze/Yara-rules), @bartblaze | web shells in image files, trojanised Monero programs | 2 | MIT |

| | |
|---|---|
| Installed files | `/usr/share/imvscan/signatures/`, one directory per source with its licence text (`LICENSE`) |
| Revision, file list, digests | `bundle.toml` and `manifest.json` in the directory of the source |
| Author and source | the report shows both for each rule that it lists (`author` and `provider` in JSON). Text lists up to 10 rules for each file, JSON lists all. [All authors](https://github.com/itcmsgr/imvscan/blob/main/FREE_RULE_CREDITS.md) |

## Use

- Package installation compiles and activates the rules. With the portable archive the first scan does it.
- `imvscan signatures status` shows the active generation; `imvscan feeds list` shows the providers.
- Update: the rules change only with the iMVScan package. A package with other rules activates them at installation,
  also after a rollback. Each file is checked against its SHA-256 before use; an altered file is refused and the previous
  generation stays active.
- Another version of iMVScan compiles the same rules again, at installation or at the first scan, because it can execute
  other rules. Your own rules stay as you last compiled them: changes in `/etc/imvscan/rules.d` since then are not
  activated, and iMVScan says so. Only `imvscan signatures compile` activates them. Without an active generation, the
  rules in that directory are compiled as well. A generation that you chose with `signatures rollback` or
  `signatures activate` stays; `report feeds` then names the version that counted its rules.
- Turn off one source: put `[feed]` and `enabled = false` in `/etc/imvscan/feeds.d/SOURCE.toml`, for example
  `reversinglabs-yara.toml`, then run `imvscan signatures compile`. The other sources stay on. With all of them off,
  `compile` needs other rules, for example in `/etc/imvscan/rules.d`.
- Own rules: `/etc/imvscan/rules.d`, then `imvscan signatures compile`.

## Rules for normalised text and HTML

ClamAV body rules (`.ndb`) with target type 7 (text) or 3 (HTML) are written for normalised content, not for the bytes of
the file. iMVScan builds these views in memory and matches these rules there, never on the raw bytes.

- Text view: `A`-`Z` in lower case, every run of white space as one space, other control characters removed.
- HTML views, one with the tags and one without: as the text view; also comments are removed and references such as
  `&#102;` (below 128) are decoded. Script and style content is only converted like text.
- A view is built only when active rules need it, for whole files up to the size limit that look like text (at most 1 control
  character in 16 bytes of the first 4 KiB) or like a script: it starts with `#!`, `<?`, `<%`, `<script`, `<html` or
  `<!doctype html`, or contains `<?php` anywhere. Bytes that look like an archive or a PDF do not switch the view off. The
  HTML views also need a usual HTML tag in the file. An HTML page is also text: both kinds of rules apply to it.
- Other files with more control characters than that count as binary and get no view, for example a `.js` file without
  such a start. These rules then do not see it. YARA, hash and other body rules still run on it.
- The work on a file is limited. A file that reaches the limit, or a scan that is stopped in the middle of a file, is
  reported as not fully checked (`match_budget`, `content_incomplete`), never as clean.
- Such a match has `content_view` in the JSON report (`normalized_text` or `normalized_html`) and "(in normalized text)" or
  "(in normalized html)" in the human report. The matched text need not occur in the file byte for byte.
- Not executed, and counted as unsupported: rules with an offset (`normalized_offset`), rules with bytes that the
  view never contains, such as capitals or line ends (`normalized_unmatchable`), and HTML rules for ClamAV's script
  normaliser (`normalized_script`). An HTML rule can need that normaliser without showing it; it then does not match.
- The view follows the public ClamAV documentation, which leaves details open. The same matches as ClamAV are not promised.
  UTF-16 text, encoded scripts (JScript.encode) and named references such as `&lt;` are not decoded. YARA and hash rules always use the bytes of the file.

## Limits

- Report only: a match is a reason to look at the file. iMVScan never changes or deletes it.
- No match does not mean that a file is clean. Files larger than the size limit and the members of archives are
  not inspected; the report counts both.
- One rule is suppressed (`WEBSHELL_PHP_Generic_Callback`): it matches legitimate administration code of
  common WordPress plugins.
- The rule files contain the text that they search for. iMVScan recognises its own rule files by their exact
  content and lists them as `own_rule_file`, not as detections. Another scanner may report them.

Known false positives of signature-base at this revision, found in official downloads (164 packages, 165,360 files, 2026-12-22):

| File | Rule |
|---|---|
| Google for WooCommerce: `UnaryGoogleAdsResponseMetadataCallable.php` | `WEBSHELL_PHP_Dynamic_Big` |
| W3 Total Cache: `BrowserCache_Page_View_QuickReference.php` | `WEBSHELL_PHP_Dynamic_Big` |
| WP File Manager: `elFinderConnector.class.php` | `EXT_WEBSHELL_PHP_Generic` |

The rules of the other four sources matched no file in a smaller check on the same day: WordPress, Joomla, Drupal,
phpMyAdmin, 30 plugins and 10 themes from their official sites (92,211 files), and the system files of one Ubuntu server
(170,262 files read). This is no promise for other files.

## Examined and not included

- Tenable yara-rules (BSD 3-Clause): most of its rules name no author, and each match must show one. Of the two that do,
  one is for Windows and the other (Venom rootkit) looks for the same text as a rule of signature-base.
  One rule matches a PDF library that phpMyAdmin contains (`chr_obfuscation`, for text built with `chr()`).
- Rules that need the `elf`, `pe`, `dotnet` or `hash` module of YARA-X, which iMVScan does not include. Among them are the
  ESET rules for Ebury and for malicious Apache modules.
- Rules for Windows, macOS, Android and routers, rules that signature-base already has, and rules for programs or network
  protocols that are also in legitimate use. The `bundle.toml` of each source names them.
