<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# Reading the scan report

iMVScan only reports. It never changes, moves or deletes a scanned file.

| Command | Shows |
|---|---|
| `imvscan scan --format human PATH` | the report of this scan as text |
| `imvscan scan --format json PATH` | the complete report of this scan (JSON) |
| `imvscan report latest` | plain summary of the latest completed scan, compared with the one before |
| `imvscan report detections [SCAN_ID] [--limit N]` | detected files, suspicious files, then files with other findings, one block per file |
| `imvscan report compare [SCAN_ID]` | detected and suspicious files, and files with other findings, that are new, still present, gone or not verified |
| `imvscan report coverage [SCAN_ID]` | every file that was not fully checked |
| `imvscan report html [SCAN_ID] [--output FILE]` | one static page, to open in a browser or to print |
| `imvscan report show SCAN_ID` | the complete report (JSON) |

Without `--format` a scan writes text when its output is a terminal, and JSON when it goes to a pipe or a file or when
`--output` is given. Name the format in every script, so that the result does not depend on where it runs.

## The summary

- **Every file**: the detection status of every file, each file once. DETECTED: a malware rule matched. SUSPICIOUS: a strong finding
  of the PHP analysis and no malware match. NO DETECTION: checked to the end, nothing found; this does not prove that the file is
  harmless. NOT FULLY CHECKED: left out by the rules of the scan, or not checked to its end (a limit, a container that was not
  unpacked). ERROR: not readable. The JSON has the numbers in `counts.detection_status`; the machine values `DETECTED`, `SUSPICIOUS`,
  `NO_MATCH` and `NOT_EVALUATED` of `verdict` stay. The comparison with an official CMS release is another matter: it never changes
  this status, and a file that equals the release is still detected or suspicious if a rule or the analysis says so.
- **Detected**, **Suspicious**, **Files to review**: three numbers that are never mixed. Detected: a malware rule matched.
  Suspicious: no malware rule matched, but the PHP analysis has a strong finding. A file counts once; with both it is detected.
- **Other findings**: only if there are any. Files in which a rule for something else than malware matched, see [below](#other-findings).
  They are not in the three numbers above.
- **Result**: in words, then the result name and the exit code of the scan (see EXIT STATUS in `man imvscan`). With other findings
  and nothing else it says: "No malware match. N files with other findings, please review."
- **Statements**: five separate ones, always all of them (and a sixth, the baseline integrity, if you use a [baseline](#local-baseline)): whether the scan reached every file, what the rules and the PHP
  analysis found, how complete the detection was, the CMS integrity, and whether every provider that is switched on was used. Read
  all five: a scan that is complete and found nothing can still lack the rules of a provider. The detection result is *detected* (a
  malware rule matched), *suspicious* (no malware rule matched, but the PHP analysis has a strong finding) or *no match*. Detection coverage is
  *limited* if archives were not unpacked, rules cannot be used by this version or a provider gave no rules (no effect on the exit
  code), and *incomplete* if a file was not fully checked or an expected provider was not used. The CMS integrity has the numbers of
  `cms_integrity` and is the first of these that is true: *not requested*, *modified* (an application, plugin or theme is MODIFIED),
  *incomplete* (something could not be compared or has no reference), *no application*, *verified* (every one is equal to the
  reference that `cms_integrity` names). It says nothing about what a file does: that is the detection result.
- **Needs attention**: detected and suspicious files, FUSE file systems that were scanned and can lie on another machine, files with other findings, files not fully checked, applications, plugins and themes that differ from their reference or could not be compared with it, an interrupted scan or one that reached its time limit, an unusable state database,
  a provider whose rules were not used or were used with a warning.
- **Not checked**: what was left out, and why. Files that were not fully checked make the scan incomplete.
  Files over the size limit are named, at most five of them; the next step names the setting that includes them. All are in `files` of the JSON.
  Things left out by policy (symbolic links, other file systems, devices), archives that were not unpacked and
  rules that this version cannot use do not, but they are always named. "Not unpacked" are archives, compressed files, PDF files, older
  Office files and web fonts. The last line is in every report: parts that iMVScan does not recognise, as in PHP archives and RTF files, are not looked into and not counted ([Limits](DETECTION_RULES.md#limits)). The JSON does not have this line.
  Kernel file systems such as /proc and /sys hold no stored files: below a scanned path they are left out and
  counted; a scan of such a path itself is refused with exit code 3, so there is no report.
  Rules of a provider that may not be used any more make the scan incomplete ([details](https://github.com/itcmsgr/imvscan/blob/main/docs/feeds/PROVIDERS.md)).
- **Duplicates**: only with `scan --duplicates`, see below.
- **Next step**: what to do about it.

A match is not proof. Compare the file with the original of the software, or with a backup, before you remove it.

## Detected files

| Field | JSON | Meaning |
|---|---|---|
| Size | `size` | bytes |
| Owner | `owner.uid`, `owner.gid`, `owner.user` | the name comes from `/etc/passwd` of this host only; an account of a directory service has no name here |
| Modified | `modified_at` | modification time, UTC. It can be forged by whoever wrote the file |
| SHA-256 | `sha256` | null when it was not computed: a file over the size limit, or a result reused from the cache without a stored digest (`--full` reads the file again) |
| Rule | `findings[]` | rule, provider, engine and, if the rule names one, its author |
| "in normalized text", "in normalized html" | `findings[].content_view` | the rule matched the text in a normalised form, not byte for byte; absent for all other matches ([details](DETECTION_RULES.md)) |
| Severity, confidence, score | `findings[].rule_metadata` | only what the rule itself declares, as written. Rule authors use different scales. No value means that the rule declares none |

Files that are neither detected nor suspicious and have no other findings have none of the owner, time and SHA-256 fields.

## Suspicious files

A file is `SUSPICIOUS` when no malware rule matched and the [PHP analysis](#php-analysis) found a strong structure: request data,
decoded data or remote content **is run as code**, or the code that runs is kept out of sight, inside a ZIP archive or behind an
encoded path. No rule knows such a file, so nobody has confirmed that it is malware;
legitimate software can do the same. Look at the named lines and compare the file with the original of the software.

| Field | JSON | Meaning |
|---|---|---|
| Code | `suspicious[]` | `structure`, `reason`, `line`, and `source_line` where the data comes from |
| in brackets | `suspicious[].evidence` | kind of evidence: `php_data_flow` |
| Size, owner, modified, SHA-256 | as for a detected file | |

- The result is `SUSPICIOUS` and the exit code 1 when there is such a file and no malware rule matched anywhere. With a detection the
  result is `DETECTED`; the suspicious files are still listed and counted on their own (`counts.files_suspicious`).
- A detected file can have `suspicious` too: further evidence for the same file. It is counted as detected only.
- `summary.files_to_review` is the sum. It is the only place where the two numbers are added.
- **Rule: a number that is not known is never 0.** Without the analysis, and in records of earlier versions,
  `files_suspicious` is null, and text shows "not known" or "-".

## Other findings

Some providers also have rules that are not for malware: for possibly unwanted programs (PUA), for vulnerable versions of
known programs, and for spam in mail. Their matches are listed in a section of their own and do not make a file detected.

| File has | Status | Exit code of a complete scan |
|---|---|---|
| a malware match, with or without other findings | DETECTED | 1 |
| a strong finding of the PHP analysis and other findings | SUSPICIOUS | 1 |
| the EICAR test file and other findings | TEST FILE, also listed under "Other findings" | 1 |
| only other findings | NO DETECTION, listed under "Other findings" | 0 (2 if the scan is incomplete) |

**Look at these files too.** A harmful file can be known only to such a rule. A script that acts on the exit code alone does not
see them: read `counts.other_findings.files`, or `summary.files_other_findings`.

- In the JSON, `findings` of a file has only malware matches; the others are in `other_findings`, each with its `class`: `pua`,
  `vulnerability`, `pua_or_vulnerability` (one database with both) or `spam`. `counts.other_findings` has files and matches in total
  and per class. A file with two classes counts in both, but once in `files`.
- The class comes from the database of the rule, and for SecuriteInfo also from its word `Vulnerable` in the name of a rule, as the
  definition of the provider states it
  ([list](https://github.com/itcmsgr/imvscan/blob/main/docs/feeds/PROVIDERS.md#choose-the-files)). **A database without a known class, and every
  rule of your own, counts as malware**, so a gap in the list hides nothing.
- Rules for spam are off by default. If you select them, a match counts only in mail: the file starts with the header lines of a
  message, or is a mailbox file. The name does not matter. All other rules run on mail as on every other file.
- The same pattern can be in a malware database and in another one. Then both are reported, and the file is DETECTED.
- `imvscan status`, `report list` (column OTHER), `report health` (check `other_findings`, level `info`) and the metrics have the number
  of these files too. For a scan recorded by an older version it is not known: null or "-", and no metric, never 0.

With detections in several places, a table by site or directory comes first (`detection_groups`). A site is
recognised from the path only: a directory named `public_html`, `httpdocs`, `httpsdocs`, `htdocs` or `wwwroot`, or a
directory below `/var/www` or `/srv/www`. Any other file is grouped by its directory.

Text is bounded: 50 files, 10 rules per file, 20 sites. HTML is bounded: 1000 files, 100 rules per file. The report says how
much it left out and names every provider and every rule author of the rules it does not show. `files` in the JSON
report always has every detected file; `detection_groups` has up to 100 groups and counts the rest.

## The EICAR test file

[EICAR](https://www.eicar.org/) is a harmless file of 68 characters that exists to test scanners. Put it into a directory that you
scan if you want to see that your alarms work. iMVScan shows it as `TEST FILE - EICAR`:

- The scan ends with the result `TEST_FILE` and exit code 1, like a detection, so that cron, mail and monitoring react. If a rule
  matched anything else in the same scan, the result is `DETECTED`.
- It has its own number (`files_test`). It is not counted as detected, not as a finding and not for a rule provider. A provider rule that
  recognises it is listed at the file (`test_file.recognised_by`).
- Only the official file counts: the 68 characters at the start, at most 128 bytes, and after them only spaces, tabs, line ends or
  Ctrl-Z. Every other file with this text is checked as usual, and a rule that matches it is a detection.

Remove the file when your test is finished.

## Identical files

`imvscan scan --duplicates --format human PATH` also compares files of equal size and reports groups with the same SHA-256
(`duplicates`). It is information, not a detection: identical files alone keep exit code 0, and nothing is deleted.
The number of recoverable bytes is stated only when it is certain; hardlinks are one file.

Each group names its sites: `sites_total` and up to 20 `sites` with the number of copies. The site of a file is the innermost WordPress,
Joomla, Drupal or PrestaShop (8.1 and later) around it (`rule: application`), otherwise the first directory below the scanned path (`rule: directory`), which fits
`/var/www/SITE` and `/home/USER`. If you scan one site without one of these applications, its
subdirectories are therefore listed as `directory`: to compare several sites, scan the directory above them. The same file in many sites is normal, for example with the same version of WordPress.
`copies_detected` and `copies_suspicious` count the copies that this scan detects or finds suspicious. Such a group comes first
(`groups_to_review`): look at every site in it. If only some of its copies are detected, the files were not checked in the same way, for
example because one was not read to its end. A detection is never passed on to another file.

The lists are bounded: up to 1,000 groups, 1,000 files that could not be compared and 1,000 hardlink sets, up to 100
paths each and 10,000 paths per list, groups to review first, then those with the most recoverable space. The totals always count
everything (`groups_total`, `hardlinks_total`, `redundant_copies`), and every list says how much it leaves out
(`groups_omitted`, `copies_omitted`, `paths_omitted` and similar).

If some files could not be compared, the scan is INCOMPLETE (exit code 2), even when every file was checked by the
rules. The summary says which of the two it is; `file_coverage` is then still COMPLETE.

## Comparison with an official WordPress, Joomla, Drupal or PrestaShop release

`imvscan scan --cms-reference REFERENCE --format human PATH` also compares the program files of WordPress, Joomla, Drupal and PrestaShop
with a reference that you already have on this machine (`cms_integrity`), and WordPress plugins and themes with the copy in it. With
`--cms-integrity` instead, there is no reference: the report lists the applications, plugins and themes, each `UNVERIFIABLE`.
`--cms-store DIRECTORY` adds references for plugins and themes. The three options can be used together. iMVScan downloads nothing and never runs PHP: it
reads the version as text. A difference is not a detection: it changes neither the result nor the exit code. Updates,
translations and local changes also cause differences.

Repeat the option for more versions. REFERENCE is one of these:

- **A directory** into which you unpacked the official download. One application is in it, in a directory below it,
  or in `web` of that directory (Drupal). SHA-256 is used.
- **A checksum list** as `md5sum` or `sha256sum` writes it, with two more lines that name the release:

  ```text
  # application: wordpress
  # version: 6.5.2
  0123456789abcdef0123456789abcdef  wp-admin/about.php
  ```

  `application` is `wordpress`, `joomla`, `drupal` or `prestashop`. Paths are relative to the directory of the application. Every line has the
  same kind of checksum, and the file that states the version must be in the list. At most 200,000 files and 32 MiB.
- **The checksum list of PrestaShop**, unchanged as PrestaShop publishes it for each version (XML, MD5). A document type, an
  entity, a comment or any element that such a list does not have is refused; so are more than 64 directories inside each other.

The commands to get them from the publishers are [below](#commands-to-get-official-references). WordPress also publishes an MD5 list
for each version and language. On a machine with network access and `jq`:

```sh
v=6.5.2
{ printf '# application: wordpress\n# version: %s\n' "$v"
  curl -fsS "https://api.wordpress.org/core/checksums/1.0/?version=$v&locale=en_US" |
    jq -r '.checksums | to_entries[] | "\(.value)  \(.key)"'
} > "wordpress-$v.md5"
```

| Application | Version from | Never compared, because it belongs to the user or always changes |
|---|---|---|
| WordPress | `wp-includes/version.php` | `wp-content`, `wp-config.php`, `.htaccess` |
| Joomla | `administrator/manifests/files/joomla.xml` | `configuration.php`, `images`, `files`, `tmp`, `cache`, `logs` (also below `administrator`), `installation`, `.htaccess`, `robots.txt` |
| Drupal 8 and later | `core/lib/Drupal.php` | `sites`, `modules`, `themes`, `profiles`, `recipes`, `vendor`, `composer.json`, `composer.lock`, `.htaccess`, `robots.txt`, `web.config` |
| Drupal 7 | `includes/bootstrap.inc` | `sites`, `.htaccess`, `robots.txt`, `web.config` |
| PrestaShop 8.1 and later | `src/Core/Version.php` | `modules`, `install`, `img`, `upload`, `download`, `var`, `cache`, `override`, `translations`, `mails`, `config/themes`, `config/xml`, `.htaccess`, `robots.txt`, and `autoupgrade`, `backups`, `export` and `import` of the administration directory |

The report makes two separate statements about a file:

| Statement | Values |
|---|---|
| `integrity` | `VERIFIED`: equal to the reference that the report names. `MODIFIED`: different from it. `UNEXPECTED`: the reference does not have the file. `MISSING`: only the reference has it. `UNVERIFIABLE`: there is no reference for it, or it could not be compared (`reason`) |
| `detection` | `DETECTED`: a rule matched. `SUSPICIOUS`: no rule matched, and the PHP analysis has a strong finding. `TEST_FILE`: the harmless EICAR test file. `NO_DETECTION`: scanned, and none of them. `NOT_SCANNED`: not or not completely scanned. `ERROR`: could not be read. A missing file has no value |

Neither depends on the other. VERIFIED says nothing about what a file does: such a file is scanned like any other, and
`verified_to_review` lists those that are detected or suspicious. A file that is not VERIFIED is not a detection.

- `integrity` of an application is about its program files only: `VERIFIED` (all are equal to `reference`, none is missing or unexpected),
  `MODIFIED` (at least one is modified, missing or unexpected) or `UNVERIFIABLE`. Then `integrity_gap` says why: `incomplete` (no difference
  found, but some files could not be compared), `no_reference` (no usable reference for this version, so no statement) or `not_compared` (`reason` says why).
- `complete` is false if the scan did not reach every file, or if an application, a plugin or a theme was not compared completely.
- **Count your sites.** iMVScan knows a site by the file that states its version: `wp-includes/version.php`, `administrator/manifests/files/joomla.xml`,
  `core/lib/Drupal.php`, for Drupal 7 `includes/bootstrap.inc` together with `cron.php` and `misc/drupal.js`, for PrestaShop `src/Core/Version.php`
  together with `classes/Configuration.php`. If one of these is gone, the site is not in the list, and nothing says so. So look for a site that
  you expect and that is missing in the list. Compare the number with `applications_found`. The malware rules check its files all the same.
- **Use a complete reference.** iMVScan does not notice that files are missing in your copy of the release, for example after an unpacking that was
  broken off. A file that is missing there is not compared.
- **Drupal modules and themes:** changed or new files that end in `.module`, `.inc`, `.install` or `.theme` outside `core` are not named, although they contain PHP code.
  The malware rules check them.
- The totals of all sites are in the text report and in `cms_integrity` of the JSON report. The HTML page shows the numbers of each site only.
- `unexpected` files are looked for only where the program alone has files: `wp-admin` and `wp-includes`; `core` of Drupal;
  `includes`, `misc` and `scripts` of Drupal 7; the `includes` directories of Joomla; `classes`, `controllers`, `src`, `vendor`, `js`, `tools`,
  `webservice` and the administration directory of PrestaShop; and inside the components, modules,
  plugins, libraries and themes that the reference has. In the templates that Joomla brings and the themes that PrestaShop brings, only additional PHP files are named;
  overrides that you made there are among them. PHP files in other places are in `unassigned_php`, see below.
- A symbolic link is not followed; the file is then listed under `unverifiable`. The whole directory of the application must be scanned.
- Every reference is checked before the scan starts. One that does not exist, cannot be read completely or is damaged is an
  error: exit code 3, a message on stderr, no scan and no scan record. A valid reference for another application or version is no
  error: the scan runs, and the application has the gap `no_reference` if no other reference matches. `unusable` in `references` means
  that a reference changed during the scan or that the scan was stopped.
- MD5 finds accidental changes, but it is no proof of security: another file with the same MD5 can be made on purpose. Prefer
  the unpacked release or a SHA-256 list. Keep the reference where the website cannot write.
- Use the release in the language of the installation. If WordPress names another language than the reference, `probable_cause`
  says so. The changed files stay in the list, and the text says whether `wp-includes/version.php` differs only in the
  line with the language. In the Greek releases 6.0 and 7.2, `wp-config-sample.php` differs too. With references in several
  languages, each site is compared with the one in its language. A checksum list names its language by the file `wp-content/languages/LANGUAGE.mo` in it.
- PrestaShop asks every administrator to rename the directory `admin`. It is found by its files: the directory in the web root that has at least half of
  those that the release has in `admin`. The report uses its real name. If there are two such directories, for example an old copy, the shop has the gap `not_compared`, and
  `reason` names two of them: only one is in use, and iMVScan does not guess which. If there is none, its files are `MISSING`. The directory `install`
  has to be deleted after the installation, so it is never missing.
- Modules of PrestaShop are updated apart from the shop, so they are not part of the comparison. A PHP file in `modules` that differs from the release or that the release
  does not have is in `unassigned_php`. Other files there, such as JavaScript, are not compared: after an attack, compare them with the package of the module.
- One version of PrestaShop can have several releases (editions such as `classic` and `open_source`, or a newer build of an edition), each with its own list. If
  `app/metadata.json` differs, `probable_cause` says so and names the edition of the shop. 
- Joomla 3 can be compared too: tried with the official packages 3.6.5 and 3.8.6.
- The lowest version of PrestaShop is 8.1. An older shop is never `VERIFIED`: it has the gap `not_compared`, and `reason` says that its version is not recognised. The same
  holds for a shop in which `src/Core/Version.php` was deleted. The published list of an older version is refused before the scan (exit code 3).
- The Composer packages of Drupal (`vendor`) are not part of the comparison; their PHP files are in `unassigned_php`.
- A version has 1 to 64 letters, digits, `.`, `-`, `+` and `_`, and does not start with `.` or `-`. Any other text is no version:
  the application then has the gap `not_compared`, and a list with it is refused. The same rule holds for a language.
- The program files are read again after the scan, also those in the incremental cache (`files_read`, `bytes_read`). The time
  limit of the scan applies: a comparison that did not finish says so.
- The report lists 100 applications, those with differences first, and 100 paths of each kind; the totals count all. Text shows 20 paths.

### PHP files outside the comparison

For an application that was compared, `unassigned_php` names the PHP files that are not among the program files. Such a file is not a
detection: many websites have own files there. Look at those you do not know. They change neither `integrity` of the application nor
the result, so its program files can be VERIFIED and there are still such files. Each has its own status: `UNEXPECTED`, or `MODIFIED` if
the release has other content in this place. A PHP file equal to the release in this place is only counted (`php_verified`).

| List | Text | What is in it |
|---|---|---|
| `web_root` | `WEB ROOT` | PHP files next to `index.php`, one line each |
| `directories` | `DIRECTORY` | all other places, one line per directory: number of files outside the comparison (`files`), of PHP files with code (`php_files`), of those with a detection (`detected`) and the first 3 |
| `wp_content` | `WP-CONTENT` | PHP files directly in `wp-content` |
| `must_use_plugins` | `MU-PLUGIN` | PHP files directly in `wp-content/mu-plugins`. WordPress loads them without an activation. `title` and `version` are what the file says about itself |

- The directory of a line is the topmost one that the release does not have, for example `cgi-bin` or `media/com_example`. For a file next to
  files of the release it is the directory of the file. Directories with one directory per package have one line in all, with the number of
  packages and the first file of each of the first 10: components, modules, plugins, libraries, layouts and templates of Joomla; `modules`, `themes`,
  `profiles`, `recipes` and `vendor` of Drupal, `modules`, `themes` and `libraries` in `sites/all` of Drupal 7, and `modules` and `themes` of PrestaShop.
- Normal reasons for such lines: the settings file; translations of WordPress with the name `*.l10n.php` in `wp-content/languages`; data of a
  firewall or cache plugin in `wp-content`; a language pack, an extension or an own template of Joomla; contributed modules and Composer packages of Drupal;
  modules, own themes and overrides of PrestaShop.
- A PHP file is a file whose name ends in `.php`, `.php3` to `.php5`, `.php7`, `.php8`, `.pht`, `.phtml` or `.phar`. A file with
  another name is not examined here, also if the web server is set up to run it.
- The settings file (`wp-config.php`, `configuration.php`, `sites/default/settings.php`, `app/config/parameters.php`) is `UNVERIFIABLE` with the remark `settings_file`: it is
  different on every site, so no publisher has a reference for it. This holds only for the file from which the application itself reads its
  settings. `wp-config-old.php`, or `wp-config.php` in another directory, is `UNEXPECTED`.
- No name is left out. The remark `drop_in` marks a file that WordPress loads from `wp-content` by its name. Anyone can use such a name, so
  a remark says nothing about the content.
- A PHP file without any code, such as an empty `index.php`, is only counted (`php_without_code`). A file with nothing but a fixed
  header, for example a redirect, counts as such a file. A PHP file over 1 MiB is not examined and counts as code.
- PHP files in directories for uploads, images and cache are only counted (`php_in_observed_places`), because `--observations` names
  those with code. Use both options together. The directories `cache`, `files`, `logs` and `tmp` of Joomla are not among them: they are listed here.
- PHP files in plugins and themes of WordPress are counted in `php_in_packages`; `packages` says more about them, see below.
- Another application below this one is left out here (`other_applications`) and has its own entry in `applications`.
- An application that was not compared has `php_not_compared` instead (text: `NOT COMPARED`): the number of its PHP files, those with a detection and the
  first 10. `typical_files_found` says how many of a few files that every complete installation has are there. With less than half of them
  (`few_typical_files`) it is a part of an application, or a directory that only looks like one.
- `not_examined` counts symbolic links, closed directories and PHP files in these places that were not entered or read. Then
  `complete` is false, here and for the whole block.
- Every total is exact. The JSON report lists 100 single files and 50 directories per application, and 5,000 paths of these lists in all;
  the longest list is cut first. Text shows 20 lines per list.

### WordPress plugins and themes

`packages` of an application counts its plugins and themes (`found`, `verified`, `modified`, `unverifiable`) and lists up to 100, those with
differences first. Text has one line for each with a difference or a detection, and one line together for the others.

- A package is a directory in `wp-content/plugins` or `wp-content/themes`, or a PHP file with a plugin header in `wp-content/plugins`. Its name is
  the directory. `title` and `version` are read as text from the first 8 KiB of a PHP file with `Plugin Name:`, or of `style.css`. They are what the
  package says about itself, and anyone can write them.
- The version only selects a reference. A package is `VERIFIED` if all its files are equal to `reference` and no other file is in it. A package with
  another version than the reference has the gap `no_reference`, and one without one certain version has the gap `not_compared`. Neither says anything about its files.
- The reference with the `source` `application_release` is the copy in the release of WordPress, such as Akismet and the standard themes. A
  checksum list does not say which version of a plugin it has, so the main file of the package must be equal to the one in the list; with an unpacked release the version is compared.
- With `--cms-store` a reference in the store comes first. Its `source` is `publisher_list` (a list of WordPress.org) or `own_copy` (an unpacked
  package that you put there; nobody checked where it came from). A reference that is damaged, for another version or not safe to use is not used: the
  package has the gap `not_compared`, and `reason` says why.
- A site that nobody changed can show a difference too. The Akismet 5.3.7 in WordPress 6.8 and 6.8.1 is not equal to the list that WordPress.org publishes for Akismet 5.3.7:
  one line of `readme.txt` differs (the tested WordPress version). With `--cms-store` this plugin is then `MODIFIED`.
- Every file in a package counts, not only PHP. A plugin that writes files into its own directory is therefore `MODIFIED`. The lists have 20 paths of each kind, PHP files first.
- Must-use plugins and drop-ins are not packages: `must_use_plugins` and `wp_content` name each of them, see above.
- `hello.php` that comes with WordPress differs from that of the plugin `hello-dolly`; only the release of WordPress is a reference for it.
- Extensions of Joomla and modules of Drupal and PrestaShop are not compared as packages. They are counted in `unassigned_php`.

### A store with references for plugins and themes

A store is one directory. Its paths select the reference, so no option is needed for each plugin:

| Path in the store | Content |
|---|---|
| `plugins/NAME/VERSION.json` | the checksum list as WordPress.org publishes it, unchanged. It can permit several contents for one file. At most 8 MiB and 200,000 files |
| `plugins/NAME/VERSION/` | the unpacked package, with or without the directory NAME of the archive. Use it for a commercial plugin |
| `themes/NAME/VERSION/` | the same for a theme. WordPress.org publishes no lists for themes |
| `names/plugins.txt`, `names/themes.txt` | all names that WordPress.org has, see below |
| `plugins/NAME/VERSION.none` | one line with a date, `YYYY-MM-DD`: the publisher had no list on that day. The report repeats the date |

NAME is the directory of the plugin or theme, VERSION is what its header states. On a machine with network access:

```sh
install -d -m 0755 store/names store/plugins/akismet store/themes/twentytwentyfour/1.6
curl -fsS -o store/plugins/akismet/5.3.json https://downloads.wordpress.org/plugin-checksums/akismet/5.3.json
curl -fsS -O https://downloads.wordpress.org/theme/twentytwentyfour.1.6.zip
unzip -q twentytwentyfour.1.6.zip -d store/themes/twentytwentyfour/1.6
```

#### All names of WordPress.org

With a list of names the report says which plugins and themes have a name that WordPress.org does not have (`name_in_publisher_list`; text: `NAMES`).
**This is no sign of malware**: commercial, own and renamed packages are not in the list either. A name in the list is no proof of origin: anyone
can give a directory any name. It changes no status. A plugin that consists of one file has no such statement.

```sh
for kind in plugins themes; do
  curl -fsS -o page "https://$kind.svn.wordpress.org/" || break
  sed -n 's|.*<li><a href="\([^"/]*\)/">.*|\1|p' page | LC_ALL=C sort -u > names
  { printf '# publisher: wordpress.org\n# kind: %s\n# date: %s\n# names: %s\n' "$kind" "$(date -u +%F)" "$(wc -l < names)"
    cat names; } > "store/names/$kind.txt"
done
```

The first lines are required, and the names are sorted by bytes. A list that is empty, cut off (the number is not right), not sorted, larger than
16 MiB or dated in the future stops the scan with exit code 3. The report shows the date (`publisher_names`) and says so if the list is older than 90 days.

### Commands to get official references

iMVScan has no network access for this: you get the references yourself, on any machine with `curl`, `jq`, `tar` and `unzip`, and copy them to the server
(see [who may write them](#who-may-write-a-reference-or-the-store)). Rules for all commands:

- Only https, and never `curl -k` or `--insecure`: whoever can change the download decides what is called VERIFIED.
- The checksums below come from the same publisher over https. They find a broken download, but they are no signature.
- Unpack every release into an own new directory, and never run anything from it.
- One request after the other. Stop if a server answers with an error, and do not repeat it in a loop.

**A request for a plugin or theme sends its name and version to the publisher.** The name of a private plugin can say for whom it was written. Ask only for names
that the publisher already has in its public list. The command for all plugins below does this.

The program files, each with the version that the report names:

```sh
mkdir -p references

# WordPress in English (US). In another language: .../release/LANGUAGE/wordpress-VERSION.zip, for example release/el/wordpress-7.2.zip
v=7.2 f=wordpress-$v.zip
curl -fsSO --proto '=https' "https://downloads.wordpress.org/release/$f"
echo "$(curl -fsS --proto '=https' "https://downloads.wordpress.org/release/$f.sha1")  $f" | sha1sum -c &&
  unzip -q "$f" -d "references/wordpress-$v"

# Joomla
v=6.2.2 f=Joomla_$v-Stable-Full_Package.tar.gz
curl -fsSLO --proto '=https' "https://github.com/joomla/joomla-cms/releases/download/$v/$f"
curl -fsS --proto '=https' "https://api.github.com/repos/joomla/joomla-cms/releases/tags/$v" |
  jq -r --arg f "$f" '.assets[] | select(.name == $f) | (.digest | ltrimstr("sha256:")) + "  " + $f' | sha256sum -c &&
  mkdir "references/joomla-$v" && tar -xzf "$f" --no-same-owner -C "references/joomla-$v"

# For old releases (3.6.5 and 3.8.6, for example) GitHub has no digest, and the check fails for them.
# GitHub answers 60 such questions an hour for one address. With "error: 403" the check fails and nothing is unpacked: repeat it an hour later

# Drupal. For Drupal 7 the last part of the second address is 7.x instead of current
v=12.0.1 f=drupal-$v.tar.gz
curl -fsSO --proto '=https' "https://ftp.drupal.org/files/projects/$f"
curl -fsS --proto '=https' https://updates.drupal.org/release-history/drupal/current |
  grep -o "$f</url><archive_type>tar.gz</archive_type><md5>[0-9a-f]*" | sed "s|.*>\(.*\)|\1  $f|" | md5sum -c &&
  mkdir "references/drupal-$v" && tar -xzf "$f" --no-same-owner -C "references/drupal-$v"

# PrestaShop: the list is enough. This shows the edition and the address of every list for the version
v=9.2.2
curl -fsS --proto '=https' https://api.prestashop-project.org/prestashop |
  jq -r --arg v "$v" '.[] | select(.version == $v) | [.distribution, .distribution_version, .xml_download_url] | @tsv'
# Take the address for the edition in app/metadata.json of the shop
curl -fsS --proto '=https' -o "references/prestashop-$v.xml" \
  https://api.prestashop-project.org/assets/prestashop-classic/9.2.2-7.0/prestashop.xml
```

Then give them to root, see [who may write a reference](#who-may-write-a-reference-or-the-store); without this step the scan can be refused with exit code 3.
After that, for example, `--cms-reference references/wordpress-7.2 --cms-reference references/prestashop-9.2.2.xml`.

The lists for all WordPress plugins that a scan has found and whose names are public. First get `store/names/plugins.txt`, as shown
[above](#all-names-of-wordpressorg). The report names up to 100 packages of each application:

```sh
imvscan scan --cms-integrity --format json /var/www > report.json
jq -r '.cms_integrity.applications[].packages.listed[]? | select(.kind == "plugin" and .version != null)
       | [(.path | split("/") | last), .version] | @tsv' report.json | LC_ALL=C sort -u |
while IFS="$(printf '\t')" read -r name version; do
  grep -qxF -e "$name" store/names/plugins.txt || continue
  list="store/plugins/$name/$version.json"
  [ -e "$list" ] && continue
  mkdir -p "store/plugins/$name"
  curl -fsS --proto '=https' -o "$list" "https://downloads.wordpress.org/plugin-checksums/$name/$version.json" || echo "no list: $name $version"
  sleep 1
done
```

For a plugin without a list, a theme or a commercial package put the unpacked package into the store, see [above](#a-store-with-references-for-plugins-and-themes).

### Who may write a reference or the store

Whoever can write a reference decides what is called VERIFIED. So the same rules hold for every `--cms-reference`, directory or list, and for
the store. Copy them to a directory of root, for example with `chown -R root:root` and `chmod -R go-w`.
This preparation needs root once, also with the portable archive and for an ordinary user who scans an own site; the scan itself does not
need root for it. The scan is refused with exit code 3,
before it starts, if

- group or others can write it, anything in it, or a directory above it (a directory above it with the sticky bit, such as `/tmp`, is accepted);
- something in it, or a directory above it, belongs to another user than root and the owner of the reference or store;
- there is a symbolic link in it, or in the path that you give. The message names the path without links;
- its owner, unless that is root, also owns a scanned path. So a user cannot compare an own site with an own reference. If only a site below the
  scanned path has this owner, the scan runs and this site, or its packages for a store, has the gap `not_compared`.

The lists of WordPress.org come over https and are not signed.

## Observations

`imvscan scan --observations --format human PATH` also names files that are unusual by their place or name
(`observations`). An observation is not a detection: it changes neither the result nor the exit code, and the file can be legitimate. Compare
it with the original of the software.

| Code | Observed |
|---|---|
| `code_with_image_extension` | the name is that of an image, the content starts as PHP code, a script or a Linux program |
| `php_tag_in_image_file` | the name is that of an image, and there is the PHP opening tag `<?php` inside, followed by white space. The short form `<?=` counts only at the start of the file: inside an image these three bytes also occur by chance |
| `php_in_upload_directory` | PHP code in a directory for uploaded files (`uploads`, `sites/*/files`) |
| `php_in_image_directory` | PHP code in a directory for images (`images`, `img`) |
| `php_in_cache_directory` | PHP code in `wp-content/cache` or `administrator/cache`; some applications write such files themselves |

- PHP files that do nothing, such as the empty `index.php` of many directories, are not observed. The templates that Drupal
  compiles are counted (`compiled_templates`), not listed.
- `detected`: a rule matched this file too. `detected_in_same_directory`: a rule matched another file next to it.
- `same_content`: observed files with the same SHA-256 in two or more sites. A site is recognised as for the table above.
- Nothing more is read than for the scan. Files reused from the incremental cache are therefore not examined
  (`files_reused_from_cache`); `--full` includes them. `complete` is false if any file was not examined or not compared.
- The report lists 1000 files, 100 contents and 20 sites per content, and counts the rest. Text shows 20 files.

## PHP analysis

Every scan also reads the code of PHP files, without executing it, and names a few structures (`php_analysis`). The `level` of
a structure decides what it does. Legitimate software can contain each of them, and a file without one is not proven harmless.

| Structure | Observed | Level |
|---|---|---|
| `request_data_reaches_execution` | data from the web request is run as PHP code or as a command | suspicious |
| `decoded_data_reaches_execution` | data is decoded (`base64_decode`, `gzinflate` and similar) and then run | suspicious |
| `remote_content_reaches_execution` | content from another server is run | suspicious |
| `zip_content_reaches_execution` | code from inside a ZIP archive (`zip://`) that the file names is included or run | suspicious |
| `variable_zip_content_reaches_execution` | the same, but the file does not name the archive, as in an installer that looks into a package | informational |
| `encoded_path_reaches_include` | the path of an included file is a constant in encoded form (`\x2f`, `base64_decode`, `chr` and similar) | suspicious |
| `phar_content_reaches_execution` | code from inside a PHP archive (`phar://`) is included or run; many PHP tools do this | informational |
| `unusual_file_reaches_include` | a hidden file, or a file that is a picture, font, sound, film, document or archive by its name, is included | informational |
| `request_data_reaches_include` | data from the web request decides which file is included | informational |
| `request_value_called_as_function` | a value from the web request is called as a function | informational |
| `function_name_built_from_pieces` | the name of a function that decodes or runs code is put together or hidden, and then called | informational |

An informational structure changes neither the result nor the exit code.

`--no-php-analysis` switches the analysis off. The report then says under "Not checked" that it did not run, `options.php_analysis`
is false, `php_analysis` is absent, and the number of suspicious files is null, not 0.

- Data is followed within one expression and through simple variables of one function. Object properties, array elements,
  parameters, results of the file's own functions and included files are not followed.
- The conditions of different `if` blocks are not compared, and a condition that is set outside the file is not known. So a data flow can be reported that
  cannot happen: [a known example and what to do](DETECTION_RULES.md#legitimate-software-that-is-reported-as-suspicious).
- The path of an included file is judged as written in the code, also when it is put together from pieces. The file or archive
  itself is not opened. One include can have several structures, for example `zip://` in encoded form.
- `line` is the place of the structure, `source_line` the line where the data comes from.
- Every file has fixed limits: 4 MiB, 1,000,000 tokens, 100 levels of nesting, 4,096 variables, 8 MiB of text put
  together. A file that reaches a limit, or in which a string or comment does not end, is named in `incomplete_files`, and `complete` is
  false. The file is then not fully checked (reason `php_analysis_incomplete`), and without a finding the scan is INCOMPLETE (exit
  code 2): otherwise code behind enough padding would count as "nothing found".
- Other texts, such as a `README.md`, can quote PHP code in which a string or comment does not end. They are only counted
  (`documents_unterminated`) and leave `complete` as it is. This holds only if neither the file name nor the start of the content is PHP.
- Known example: `wp-admin/update.php` of WordPress is listed with `request_data_reaches_include`. The request names
  the theme or plugin, and the name becomes part of the included path. This is the normal code of WordPress.
- With `limits.memory_budget_mib`, the analysis counts as 4 MiB for each worker, on top of the other memory of a scan
  (`docs/operations/MONITORING.md`, "Memory limit of a scan"). If the budget is too small, the scan is refused (exit
  code 3) and the message names the ways out, also `--no-php-analysis`. The analysis is never left out silently.
- Nothing more is read than for the scan, but the scan takes longer. The result is stored in the incremental cache with the
  version of the analysis. A stored result without it, or of another version, is not used: the file is read again.
- The report lists 1000 files, 16 structures per file and 100 incomplete files, and counts the rest. Text shows 20 files.

## Comparison with the previous scan

The report is compared with that of the previous completed scan of the same paths with the same settings
(size limit, time limits, other file systems). Nothing is scanned again.

| List | Meaning |
|---|---|
| `new` | detected now and not before. `previously_checked: false`: the place was not checked before, so the file may be older. Absent: not known |
| `still_present` | detected in both. `content_changed: true`: the SHA-256 is different |
| `gone` | detected before and not now, and the place was checked: removed, cleaned, or no longer matched |
| `now_suspicious` | detected before; no rule matches now, but the file is suspicious. Not gone |
| `class_changed` | detected before; the same rule still matches, but it no longer counts as a rule for malware. The file is under "Other findings" now. **Not** removed or cleaned. Expected once after an upgrade from 0.2.0 |
| `other_findings` | the same lists for files with other findings, and `now_detected`: only a malware rule matches now. Null if one of the two reports does not tell them from detections (made before 0.3.0) |
| `suspicious` | the lists `new`, `still_present`, `gone` and `not_verified` for suspicious files, and `now_detected`: suspicious before, and a rule matches now (then also in the `new` detections). Null if one of the two scans did not look for suspicious files |
| `not_verified` | detected before, but not checked in the same way this time. **Not** a sign that it is gone. `reason` says why |

Reasons of `not_verified`: `not_checked` (the file or a directory above it was not checked), `container_not_unpacked`
(it is now an archive, document or font that is not unpacked), `normalized_view_missing` (a rule for normalised content matched before and
the file has no such view now), `provider_not_used` (the rules of the provider that detected it were not used this time), `not_known` (the report lists only some of the paths it left out, or the previous report was made by a
version that did not record it).

`signatures_changed: true` means that the rules changed between the two scans, `engine_version_changed: true` that
another version of iMVScan made the previous report. In both cases a file can be new or gone without having changed.
Paths are compared byte for byte. A path that is not valid UTF-8 has its exact bytes in `path_hex`. `content_views` names the normalised forms in which a rule matched the file. `baseline` is `NO_BASELINE` when there is no such earlier scan, and `PREVIOUS_REPORT_UNAVAILABLE` when
its report was removed (`state.max_reports`, `state.retention_days`); then `changes` is null.

## JSON

The schemas are in [docs/schemas](https://github.com/itcmsgr/imvscan/tree/main/docs/schemas): `scan-report`, `report-latest`, `report-detections`,
`report-compare`. `schema_version` of the scan report is 0.7. It adds fields to 0.6 and removes none: `resources`,
`signatures.not_used` (providers whose rules were not used: `state`, `reasons`, `rules_not_used`), `signatures.warnings`,
`signatures.provider_states` (known end of the licence, age of the data and availability of each provider),
`fuse_entered` (FUSE file systems below the scanned directories that were scanned: their number and at most ten paths), `signatures.excluded_providers` (left out when the generation was compiled), `overview.statements`, `detection_coverage.providers_not_used`,
`interrupted.reason` (`cancelled`, `deadline`, `pause_bound`, `memory_abort` or `disk_floor`), `observations` (only with `--observations`), `baseline_integrity` (only with `baseline create` and `--baseline`),
`other_findings` of a file, `class` of a finding, `counts.other_findings` and `summary.files_other_findings`,
`php_analysis` and `options.php_analysis`, `suspicious` of a file, `files_suspicious`, `files_to_review`, `cms_integrity` (only with `--cms-reference`, `--cms-integrity` or `--cms-store`) and the reasons
`deadline_reached`, `stalled_timeout`, `adapter_budget`, `php_analysis_incomplete` and `network_filesystem` (a network file system that was left out). `result` and `verdict` have the new value
`SUSPICIOUS`, and exit code 1 now means `DETECTED` or `SUSPICIOUS`: read `result` or `counts.files_detected` to tell them apart. 0.6 added to 0.5 and removed none:
`overview`, `detection_groups`, `duplicates` (only with `--duplicates`), the file and rule fields above, `version` and
`version_date` of a provider, `path_hex`, `previous_detections` (what became of the detections of the previous comparable
scan), the incomplete reason `content_incomplete`, and the reason `pseudo_filesystem` for a kernel file system that was left out.
One value changed: `exit_code` is now always the exit code of the process, so it is 4 when there is no file to review and
the result could not be recorded; `result` still says what the scan found. In `overview`, use the `code` values in
scripts; the texts can change.

## Local baseline

A baseline records what one directory is like now: every file, directory and link with its permissions and owner, the SHA-256 of files
and the target of links. Later you can ask what is new, missing or different. It works for any software, without an official release.

```sh
sudo imvscan baseline create shop /var/www/shop
sudo imvscan scan --format human --baseline shop
```

Both commands are normal scans of that directory. A baseline is only made when you ask for it and is never replaced or trusted
automatically. **It can contain malware from before.** Files that were detected or suspicious then are named in every comparison, and
a file that is equal to the baseline is scanned like any other. A difference is no detection: updates and normal work cause them.

| Word | Meaning |
|---|---|
| VERIFIED | equal to the baseline. It does not mean harmless |
| MODIFIED | the kind, content, link target, permissions, owner or group is different; `changed` says which. A new time alone is no difference |
| UNEXPECTED | not in the baseline. `same_content_as` names a missing file with exactly this content: perhaps it was renamed |
| MISSING | in the baseline and not there now. Said only after a scan that was not stopped, and only if the directory could be listed |
| UNVERIFIABLE | cannot be compared; `reason` says why: not readable now or then, changed during the scan, or on another mount than before |

- Differences do not change the exit code. With `--fail-on-change` the exit code is 5 instead of 0; 1, 2, 3 and 4 have precedence.
- If something is UNVERIFIABLE, or the scan was stopped, the comparison is not complete: exit code 2 unless there are files to review. If a
  mount is missing, everything below it is UNVERIFIABLE, not MISSING. Use `--cross-mounts` for both commands or for none.
- After an update, look at the differences, make a new baseline with another name and delete the old one:
  `imvscan baseline list`, `show NAME`, `delete NAME`.
- Each baseline is one file in `/var/lib/imvscan/baselines` that only root can read. Its name contains its SHA-256, the seal. It is checked
  before every comparison; a changed file is refused with exit code 3. The seal shows damage. It does not protect against somebody
  who is root: note the seal in another place if you need that.
- Every file is read, also files over the size limit, so such a scan takes longer than one that uses the cache. The report lists 100
  objects of each kind, those with a detection first, and counts the rest. Memory does not grow with the number of files.
- A directory that contains the files of iMVScan itself, such as `/`, is refused: they change with every scan.

## Time limit and other scans

| Setting | Effect |
|---|---|
| `scan.max_duration_s`, `--max-duration SECONDS` | the scan stops this long after its start. A file in progress is cut off and reported as not fully checked; a YARA scan that has started may still run up to its own time limit. The result is DETECTED, SUSPICIOUS or INCOMPLETE, never COMPLETE_NO_MATCH. One exception: when all files are scanned and the limit comes during the comparison with a CMS reference, the result and the exit code of the scan stay, also 0; the CMS INTEGRITY part then says `incomplete` (`cms_integrity.complete` is false). The same holds for the other stops below. The next scan reuses the files that were fully checked, never one that was cut off. Default 0: no limit |
| `limits.coordination` | `"exclusive"`, the default: one scan at a time. Another scan is DEFERRED: exit code 2, the running scan and the reason on stderr (`slot`, or `scope_overlap` if the paths overlap), no report. `imvscan status` and the next report name it until a later scan has covered the same directories. Two cases leave no such record and are said on stderr only: a waiting scan that you stop yourself, and `baseline create` that is deferred because of the disk: make the baseline again when there is space. `"none"`: scans run side by side |
| `--wait-admission SECONDS` | wait up to this long (at most one hour) for the running scan to end, and under `auto` until the server is not too loaded, then start or be deferred |
| `limits.disk_warn_percent` | a scan, compile or import warns when less than this part of the disk with `/var/lib/imvscan` is free. Default 10, 0: never |
| `limits.disk_defer_percent` | an import of signatures and a new baseline do not start below this part: exit code 2. Default 5, 0: never. Scans and compiles do not wait for it |
| `limits.disk_warn_mib`, `limits.disk_defer_mib` | bounds of these two levels. At least this much must be free, but not more than 20 % (warning) or 10 % (waiting) of the disk, and never more than ten times this much. Default 4096 and 2048, so between 4 and 40 GiB and between 2 and 20 GiB. 0: the percentage alone |

A nearly full disk does not stop a scan. Only when the report and the record of the scan do not fit (usually a few MiB) is
it DEFERRED with the reason `disk`, exit code 2. Free some space, or scan without a record: `state.enabled = false`. Then iMVScan keeps no history:
postponed, failed and missing scans are not named later, no metrics are written for scans, and `maintenance run` cannot watch your scans. Switch
it on again when there is space. `imvscan doctor` and `imvscan status` do not look at the free space, also when they say `READY`. A compile
that does not fit is refused with exit code 3, and the active rules stay.

With `governor.preset = "auto"` a scan does not start (DEFERRED, reason `pressure`, exit code 2) while the server is in a state in which a
running scan would pause: over the last 60 seconds all programs stood still for 30 % of the time because of the disks, or for 5 % because of
memory, or very little memory is free. On a server that is only busy it starts and is slow. Servers without pressure values look at the
free memory alone.

A scan that ends or is killed never blocks the next one. System mode and user mode do not see each other's scans.

User mode (`--user`, and every user who is not root on a machine without `/etc/imvscan`) reads its settings from `~/.config/imvscan`
(or `$XDG_CONFIG_HOME/imvscan`), never from `/etc/imvscan`. The directories, limits and providers that are set there do not count then.

`governor.preset = "auto"` starts a scan with low CPU priority (nice 10), so that other programs go first; the kernel then also gives its disk
reads a lower priority, where the disk scheduler supports that. A scan that was started with an even lower priority keeps it. iMVScan sets no
idle class for the disk. For that, start it with `ionice -c 3`, or with `IOSchedulingClass=idle` in an own systemd service; on a disk without a
scheduler (`none` in `/sys/block/DISK/queue/scheduler`) the class has probably no effect.

`resources` in the report names the preset, the CPU priority, the workers, the time limit, the coordination and separate times: `elapsed_ms` (the
scan job until its last file), `processing_ms` (added up over files, so it can be larger), `governor_wait_ms`,
`admission_wait_ms` and `cpu_ms` (null if unknown). Duration, data read, CPU time, memory and slow-downs are taken when the last file is scanned, before a CMS comparison begins, and leave it out. `yara_repeats` counts files that got a second try with more time,
because the server was too busy at the first one; a file that also fails then has the reason `stalled_timeout`. `server` (preset `auto` only, otherwise null) has the highest values of one
sample per second: the pressure of CPU, disk and memory in hundredths of a percent, and what other programs used. `missing` names values
that the kernel did not give. `small_neighbours_not_seen`: the disk requests of the scan are not counted here, which is usual for a service or a session; then
only bytes show that others use the disks, from 256 KiB per second on instead of 1 MiB, and a small database below that is not noticed. `others_disk_not_seen`: on this storage, for example
network storage, the use of others cannot be seen at all; if programs wait for it, the scan reads for at most half of the time and goes no lower. When programs have to wait for CPU or disk while others use them, or when memory is short, three seconds in a row, the scan goes on with
half of its workers, and for disk and memory it reads files for at most half of the time, until the server was calm for 30 seconds: `slowed` (how often), `slowed_ms`, `slowed_for`. Work of others for one or two seconds every ten seconds, such as monitoring, does not keep it slow; work for three seconds in a row does. When all programs stand still for 30 % of the time because of the disks, or for 5 % because of
memory, the scan pauses (`paused`, `paused_ms`) and then starts again with one worker (at a terminal one line says when a pause begins and why, and one when it is over); `needless_pauses` counts pauses that showed that the scan
itself had caused the pressure. After a pause of 15 minutes, or when pauses take more than half of the time, the scan ends as INCOMPLETE with
`interrupted.reason` = `pause_bound`. With `auto` a scan also ends as INCOMPLETE before it runs out of
memory (`memory_abort`: 95 % of the limit of its cgroup). With every preset it ends when the disk with `/var/lib/imvscan` fills up while it runs (`disk_floor`: less than 2 % free,
at least 256 MiB, at most 2.5 GiB). What it found until then is kept. `pressure_source` = `fallback`: this kernel does not
tell how long programs wait (RHEL, AlmaLinux and Rocky Linux switch it off; the kernel option `psi=1` switches it on). The scan then never uses
more than half of its workers, reads for at most half of the time and goes by how busy CPUs and disks are. `lowest_read_share` is the lowest
part of the time in percent in which the scan was allowed to read; as long as the disks stay short it goes from 50 down to 25, 10 and 5.
`own_disk_bytes_per_s` is what the scan really got from the disks on average, and `own_disk_bytes_per_s_bound` the same while its reading was bound:
divide by 1048576 for MiB per second. `governor.max_read_mib_per_second` is your own limit for what a scan reads from the disks, with every preset; when a scan waited for it,
`wait_reasons` has `ADMIN_LIMIT_REACHED` and `read_limit_wait_ms` the time. Load on the CPUs and disks that only the scan causes does not slow it down. Resource settings change the duration of a scan, not what it
finds, as long as it reaches its end.
With `auto` a scan starts with 2 workers (fewer if `scan.workers` is 1) and adds one at a time: only while files wait for a worker, the server was calm for 30 seconds,
programs hardly wait for the disks (also if only the scan makes them wait), one CPU is free, and the server keeps a reserve of memory (a tenth of it, at least 512 MiB)
besides what all workers can need. For that each worker counts with twice `scan.max_body_size` and the size of the rules. Twice in a row, for 30 seconds each, the scan has to be faster by at least half of
what one more worker can bring; otherwise the worker goes again and the next try comes later. When other programs need the server, half of the workers stay, but not fewer than at the start, and each further one has
to prove itself again, more and more seldom. `scan.workers` is the highest number; if you do not set it, it is 8, and never more than there are CPUs or than
`limits.memory_budget_mib` allows. `most_workers` is how many there were, `workers_set` the setting, `cpus` how many CPUs the scan may use (also in a container or a systemd unit with a limit), and `workers_without_gain` how many were taken back. On servers without pressure values (RHEL and its relatives by default)
half of `scan.workers` run, rounded up, and none is added. A scan of storage where the use of others cannot be seen adds none either.
The HTML page shows them under "Resources and limits", with the number of files whose results were reused.
`coordination` with `"mode": "exclusive"` means one scan at a time. It has the `cause` `administrator_exclusive` if you set
`limits.coordination` yourself, and no `cause` by default.

## A scan that ended early

What a scan found counts also if it was stopped, reached its time limit, was killed or failed. Until a later complete scan has looked at these files
again, `status`, `doctor`, `report health` and `stats` show an `ALERT` with the command that lists the files, and so do
`report latest`, `detections`, `coverage`, `performance`, `compare` and `html` if you name no scan. In JSON, `security_status` is `findings`.

How the message ends:

- A complete scan of the same directory, or of one above it. The message names the command.
- Files or directories that are gone: a complete scan of the nearest directory that still exists.
- Files that cannot be read any more: run the scan as a user that can read them, for example with `sudo`. If nobody can, the message
  stays until the record of the scan is removed, by default after 90 days (`state.retention_days`) or 1000 later scans (`state.max_reports`).
- Suspicious PHP code: a scan with `--no-php-analysis` does not look for it, so it does not end the message.

## A scan that was killed

A scan with a state database saves the findings of detected and suspicious files while it runs. If it is killed, if the machine loses power, or if
the scan fails before it has a report, they are not lost:

- The next scan names the scan that ended (`ALERT` on stderr), and `imvscan report health` lists it until its record is removed
  (`state.retention_days`, `state.max_reports`). The metric `imvscan_interrupted_detections_total` counts the files.
- `imvscan report detections SCAN_ID` shows them. It says that not every file was checked, and with `--json` the block `saved_findings` names the
  status of the scan. The files that are not in the list were not necessarily checked.
- Such a scan never becomes a completed one, and no comparison uses it.
- The next scan reuses the files that were fully checked and at rest, and scans all others: see [Repeated scans](HOSTING_GUIDE.md#repeated-scans).

What can still be lost: findings of about the last second, longer if the database is locked by another program or the disk is slow; a file
that was still being read; all counts, observations and the comparison with an official release. If the disk is full, the scan goes on, its findings are
in the report on stdout only, and stderr says so. Without a state database (`scan --rules`, `state.enabled = false`, or a damaged database)
nothing is saved while the scan runs.

Memory: a scan does not keep the results of files without a finding, so memory does not grow with their number. It keeps every
file that the report names. A scan with tens of thousands of detected files therefore still needs more memory, and
`--all`, `--duplicates` and the `--cms-…` options need a record of every file.

## Who can read it

Reports hold paths and SHA-256 values of detected and suspicious files and of files with other findings. They are written with mode 0640 to the reports directory.
An HTML page or a file written with `--output` is a copy: keep it as private as the report. To save the page of the last scan:

```sh
sudo imvscan report html --output /root/imvscan-report.html
```

Do not write it into a directory that the web server publishes. A new file has mode 0640. An existing file is replaced and gets no
more permissions than it had. A symbolic link, a directory or a device is refused with exit code 3 and stays as it is. A
redirection (`report html > FILE`) uses the default permissions of your shell, which often let every user read the file.
