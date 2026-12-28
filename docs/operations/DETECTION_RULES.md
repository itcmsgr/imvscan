# Detection rules included with iMVScan

iMVScan installs selections of five public YARA rule sets: 920 rules in 73 unmodified files. They are compiled
on the machine after installation; nothing is downloaded. A subscription or an own rule set is optional.

| Source | Content | Rules | Licence |
|---|---|---:|---|
| [signature-base](https://github.com/Neo23x0/signature-base), Florian Roth and contributors | web shells, malware and backdoors for Linux, exploits for Linux, traces of attacks on hosting servers, changed npm and PyPI packages | 889 | Detection Rule License 1.1; two files BSD 2-Clause, in their headers |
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
- Update: the rules change with the iMVScan package. A package with other rules
  activates them at installation, also after a rollback. Each file is checked against its SHA-256 before use; an altered file is refused and the previous
  generation stays active.
- Another version of iMVScan compiles the same rules again, at installation or at the first scan, because it can execute
  other rules. Your own rules stay as you last compiled them: changes in `/etc/imvscan/rules.d` since then are not
  activated, and iMVScan says so. Only `imvscan signatures compile` activates them. Without an active generation, the
  rules in that directory are compiled as well. A generation that you chose with `signatures rollback` or
  `signatures activate` stays; `report feeds` then names the version that counted its rules.
- Turn off one source: put `[feed]` and `enabled = false` in `/etc/imvscan/feeds.d/SOURCE.toml`, for example
  `reversinglabs-yara.toml`, then run `imvscan signatures compile`. The other sources stay on. With all of them off,
  `compile` needs other rules, for example in `/etc/imvscan/rules.d`.
- Turn off one rule, for example after a false positive:
  1. Write its name, exactly as the report shows it, on a line of its own in `/etc/imvscan/rules.d/exclusions.ign2`. The file must
     have no empty line; a line that starts with `#` is a comment.
  2. Put `[exclusions]` and `scope = "global"` in `/etc/imvscan/feeds.d/local.toml`. Without this setting the list applies only
     to your own rules.
  3. Run `imvscan signatures compile`. In its output, `applied` counts the rules that are off and `unmatched_entries` the names
     that fit no rule.

  The rule is then off for every file, also for real malware. `imvscan report feeds` names each rule that is off, and the
  file and line that did it. To turn it on again, remove the line and compile.
- Own rules: `/etc/imvscan/rules.d`, then `imvscan signatures compile`.
- A generation with rules of a provider that may not be used any more cannot be activated, also not by `signatures rollback`,
  which passes over it and says so. See [Signature providers](https://github.com/itcmsgr/imvscan/blob/main/docs/feeds/PROVIDERS.md).
- A detection names the rule file as it is called now. After a rename the files are read again.

## Newer rules between two versions of iMVScan

**Signed rule updates are not available in this version.** New rules come with a new package of iMVScan, and the package has everything that a
scan needs.

- The program can check signed rule sets, but it contains no key for that. So `imvscan-update rules` ends with exit code 3 and changes
  nothing. It opens no connection.
- A rule set from elsewhere, for example a package `imvscan-rules`, is never used without a valid signature. The active rules stay, and
  `status` and `signatures status` show a warning.
- `imvscan signatures status` shows version, age and origin of the rules in use.
- `imvscan status` and `imvscan signatures status` also show each free source: number of rules, day of the content, revision, and the day
  on which iMVScan last compared the source with the rules in the package. An old content with a recent check is normal: the source has
  not changed since. These values come with the package. Your server does not ask the sources.
- When that comparison is more than 90 days old, `status` and `doctor` show a warning with the names of the sources and the advice to look
  for a newer version of iMVScan. It does not mean that a newer version exists, or that the rules are wrong. No exit code changes. The
  90 days are chosen, not measured.
- A source that is not used any more stays in the list with the reason, and its rules go with the next compile.

## Duplicate rules

`rules_duplicate` counts active rules with the same content as an earlier active rule, in the same file, in another file or from
another provider. Each one keeps its name, provider, author and licence, and each one is
reported; only a YARA copy with the same name in the same file cannot be told apart and is reported once.

| Rules | Equal if |
|---|---|
| Hash and body rules | the checksum and size, or the pattern, offset and target are the same |
| Logical rules | `Target`, `Engine`, `FileSize`, the expression and all subsignatures in their order are the same |
| YARA rules | the strings, the condition, `private` and `global` are the same; for a reference to another rule, that rule too; and the `global` rules of the file |

- The name, and in YARA also tags, metadata, comments and layout, do not matter.
- A suppressed rule, or one that cannot run, is never the original of a duplicate.
- YARA allows a name once per file. A copy under the same name counts as active and duplicate, because nothing is lost. A
  second rule of that name with other content is invalid (`yara_compile_error`).
- YARA rules that differ only in the names or the order of their strings are not recognised as equal. In a file that iMVScan
  cannot read as a list of YARA rules, no duplicates are counted.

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

## Logical rules (`.ldb`)

Supported from version 0.3.0. ClamAV logical signatures join up to 64 body patterns (subsignatures) in one expression, for example "0 and 1, but not 2".
iMVScan runs a record only if it supports every part of it. Otherwise the whole record is counted as unsupported, with the reason.

| Part | Runs |
|---|---|
| Expression | `&`, `\|`, parentheses; `=X`, `>X`, `<X`, each also with `,Y`, on one subsignature or on a group `(0\|1\|2)` |
| Subsignature | the patterns and offsets that also work in `.ndb` rules |
| Modifiers | `i` (either case), `w` (a NUL after each byte), `a` (with `w`: both forms), `f` (full word); not `w` with `f` |
| `Target` | 0 (any file), 7 (normalised text), 3 (normalised HTML), on the same views as `.ndb` rules |
| `Engine` | ranges that start at 240 or lower and end at 255 |
| `FileSize`, `Container` | a size range for target 0; `CL_TYPE_ANY` |

- Not executed: regular expressions (`subsig_pcre`), byte comparisons (`subsig_byte_compare`), macros (`subsig_macro`), image
  hashes (`subsig_fuzzy_image`), icon groups (`icon_group`), other containers and file types, and unknown keywords.
- Not executed because the documentation leaves the meaning open: `&` beside `|` without parentheses
  (`expression_mixed_operators`), a count of an `&` group (`count_and_block`), a rule that is true for a file with no match at
  all (`expression_without_match`).
- Not counted: patterns of variable length (`count_variable_length`), the two forms of `wa` (`count_wide_ascii`), "exactly"
  and "fewer" in HTML, which has two views (`count_html`). Whether such a pattern occurs at all is known, so `=0` and `>0` work.
- Occurrences that overlap: a comparison is true only if it is true with and without them.
- If a file exceeds the search limit, the report marks it as incomplete (`match_budget`). `=` and `<` are then never true.
- The rules follow the public ClamAV documentation. The same matches as ClamAV are not promised.
- `imvscan signatures compile` shows the numbers under `by_format`; `imvscan rules coverage DIR` also shows the reasons for each
  file of a directory.

## Limits

- Report only: a match is a reason to look at the file. iMVScan never changes or deletes it.
- No match does not mean that a file is clean. Files larger than the size limit and the members of archives are
  not inspected; the report counts both.
- Documents are read as plain bytes. New Office files (docx, xlsx, pptx, odt) are ZIP archives. They, PDF files, old Office files
  (doc, xls, ppt) and compressed web fonts (woff, woff2) are counted as not unpacked. Compressed or encoded parts of PHP archives (phar), RTF files and
  unusual PDF files are not looked into either, but the report **does not count them**: such a file has the coverage `COMPLETE`, because every
  stored byte was compared with the rules.
- Two rules are suppressed. `WEBSHELL_PHP_Generic_Callback` matches legitimate administration code of common WordPress plugins.
  For `SUSP_JS_Dropper_Mar26`, five common words in one JavaScript file are enough.
- Rules with `EXPL`, `HKTL`, `ForensicArtifacts`, `ForensicArtefacts` or `Traces` in their name look for exploits and for what an attack leaves behind. They also
  match a log, a command history, an article or a copy of the public example that contains the same text. Such a match is a trace:
  look at the file before you call the server infected.
- The rules for changed npm and PyPI packages find three known attacks of March 2026, not every changed package.
- The rule files contain the text that they search for. iMVScan recognises its own rule files by their exact
  content and lists them as `own_rule_file`, not as detections. Another scanner may report them.

**Not measured:** how much the rules find that look for something else than web shells, such as Linux programs, miners, rootkits and scripts in shell, Python
and Perl. Our own measurements used PHP malware only. For JavaScript there is one rule, for changed npm packages.

Known false positives of signature-base, found with 35 of its 42 files on 2026-12-22 (the other seven were added later), in official downloads (164 packages with 165,360 files, and
17 more packages with 81,560 files):

| File | Rule |
|---|---|
| Google for WooCommerce: `UnaryGoogleAdsResponseMetadataCallable.php` | `WEBSHELL_PHP_Dynamic_Big` |
| W3 Total Cache: `BrowserCache_Page_View_QuickReference.php` | `WEBSHELL_PHP_Dynamic_Big` |
| WP File Manager and Advanced File Manager: `elFinderConnector.class.php` | `EXT_WEBSHELL_PHP_Generic` |
| Matomo device-detector: `README.md`, a text with a list of device brands; other software contains this library too | `EXT_WEBSHELL_PHP_Generic` |

Later measurements found more, with 35 of the 42 files of signature-base. With release candidate 1 of 0.3.0, 53 of 542,704 files of another set
of official downloads were reported wrongly. With release candidate 2, 35 of 206,519 files below `/usr` and `/opt` of one Ubuntu server with
Plesk were reported, all below `/opt/psa` and all by `WEBSHELL_PHP_Dynamic_Big`. 17 of these 35 files are equal to the package list of Plesk;
for the other 18 there was no list to compare with, so it is not proven that they are original.

Two more, measured on 2026-12-27. Compare the SHA-256 of your file with `sha256sum FILE`:

| Official file | Rule | SHA-256 |
|---|---|---|
| PrestaShop 9.2.2 (classic): `modules/ps_mcp_server/vendor/symfony/cache/Marshaller/DeflateMarshaller.php`, 869 bytes | `WEBSHELL_PHP_OBFUSC_3` | `2282750d59d54f082899f3f4d58a0d56d28ddb2665d8e2431b5ae61d5e5e2c06` |
| PrestaShop 1.4, in its source code only: `install-dev/xml/checkConfig.php` | `WEBSHELL_PHP_Writer` | `6c7dfa27218905f0093c78725298ae947cccdaf4ae8088af65096ad6fe71a341` |

So a scan of an unchanged PrestaShop 9.2.2 says `DETECTED`, exit code 1.

Compare such a file with the official download before you treat it as harmless. An attacker can use the same file name.
To turn off a rule, see "Use" above.

The rules of the other four sources matched no file in a smaller check on the same day: WordPress, Joomla, Drupal,
phpMyAdmin, 30 plugins and 10 themes from their official sites (92,211 files), and the system files of one Ubuntu server
(170,262 files read). This is no promise for other files.

## Legitimate software that is reported as SUSPICIOUS

Some administration programs run commands on the server, and they build these commands from data of the web request. That is
also what a web shell does. iMVScan reads the code, not the intention behind it, so it reports such a file as `SUSPICIOUS`.
**This does not mean that the file is malware or that the program is unsafe.** It means: look once, and check that the file is original.

**A data flow that cannot happen** can be reported too. The analysis does not compare the conditions of different `if` blocks, and it cannot know a
condition that is set outside the file. Known example: in control panels of the Vesta family (Vesta, myVesta, HestiaCP), the page for the
server settings (`edit/server/index.php`) is reported although the posted value cannot reach the command. Such a file is reported in every scan, with
exit code 1. Compare it with the official file of the same version, as described below. Do not exclude its directory from the scan: then nobody
would see a changed file there.

Other programs can have such files too. A page that is made to run any command can also be reported as `DETECTED`.

### What you see

- The file is listed under SUSPICIOUS with the line number and the reason "Data from the web request is run as PHP code or as a command".
- The scan ends with exit code 1, every time, as long as the file is there. iMVScan does not hide the file and has no list of
  accepted programs: an attacker could change exactly such a file.
- `imvscan report compare` shows which suspicious files are new since the previous scan and which were there before.

### How to check the file

1. Find the exact version of the program that is installed.
2. Download the same version from the official site of the program, over https. Do not take a copy from another server.
3. Unpack it in an empty directory outside the web root, and compare the two files:

```text
sha256sum /path/of/the/site/admin/page.php /path/of/the/release/admin/page.php
```

   If the program came as a package of the system, `dpkg --verify PACKAGE` or `rpm --verify PACKAGE` lists the files that were changed.

| Result | Meaning |
|---|---|
| The two values are equal | The file is the original one. The report is expected. Note the program, the version and the value, and check again after an update |
| The values differ | First make sure that the versions are the same and that nobody of your team changed the file. If you cannot explain the difference, treat the file as an incident |
| The release has no such file | Treat the file as an incident |

An original file can still have a weakness. Keep the program up to date, let only administrators reach its administration pages, and
delete tools that you do not need on the server, for example files that are only for installation or development.

## Examined and not included

- Tenable yara-rules (BSD 3-Clause): most of its rules name no author, and each match must show one. Of the two that do,
  one is for Windows and the other (Venom rootkit) looks for the same text as a rule of signature-base.
  One rule matches a PDF library that phpMyAdmin contains (`chr_obfuscation`, for text built with `chr()`).
- Rules that need the `elf`, `pe`, `dotnet` or `hash` module of YARA-X, which iMVScan does not include. Among them are the
  ESET rules for Ebury and for malicious Apache modules.
- Rules for Windows, macOS, Android and routers, rules that signature-base already has, and rules for programs or network
  protocols that are also in legitimate use. The `bundle.toml` of each source names them.
