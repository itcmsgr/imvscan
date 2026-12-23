<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# Reading the scan report

iMVScan only reports. It never changes, moves or deletes a scanned file.

| Command | Shows |
|---|---|
| `imvscan scan --format human PATH` | the report of this scan as text |
| `imvscan scan --format json PATH` | the complete report of this scan (JSON) |
| `imvscan report latest` | plain summary of the latest completed scan, compared with the one before |
| `imvscan report detections [SCAN_ID] [--limit N]` | detected files, one block per file |
| `imvscan report compare [SCAN_ID]` | detections that are new, still present, gone or not verified |
| `imvscan report coverage [SCAN_ID]` | every file that was not fully checked |
| `imvscan report html [SCAN_ID] [--output FILE]` | one static page, to open in a browser or to print |
| `imvscan report show SCAN_ID` | the complete report (JSON) |

Without `--format` a scan writes text when its output is a terminal, and JSON when it goes to a pipe or a file or when
`--output` is given. Name the format in every script, so that the result does not depend on where it runs.

## The summary

- **Result**: in words, then the result name and the exit code of the scan (see EXIT STATUS in `man imvscan`).
- **Needs attention**: detected files, files not fully checked, an interrupted scan, an unusable state database.
- **Not checked**: what was left out, and why. Files that were not fully checked make the scan incomplete.
  Things left out by policy (symbolic links, other file systems, devices), archives that were not unpacked and
  rules that this version cannot use do not, but they are always named.
  Kernel file systems such as /proc and /sys hold no stored files: below a scanned path they are left out and
  counted; a scan of such a path itself is refused with exit code 3, so there is no report.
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

Files without a detection have none of the owner, time and SHA-256 fields.

With detections in several places, a table by site or directory comes first (`detection_groups`). A site is
recognised from the path only: a directory named `public_html`, `httpdocs`, `httpsdocs`, `htdocs` or `wwwroot`, or a
directory below `/var/www` or `/srv/www`. Any other file is grouped by its directory.

Text is bounded: 50 files, 10 rules per file, 20 sites. The report says how much it left out. `files` in the JSON
report always has every detected file; `detection_groups` has up to 100 groups and counts the rest.

## Identical files

`imvscan scan --duplicates --format human PATH` also compares files of equal size and reports groups with the same SHA-256
(`duplicates`). It is information, not a detection: identical files alone keep exit code 0, and nothing is deleted.
The number of recoverable bytes is stated only when it is certain; hardlinks are one file.

The lists are bounded: up to 1,000 groups, 1,000 files that could not be compared and 1,000 hardlink sets, up to 100
paths each and 10,000 paths per list, the groups with the most recoverable space first. The totals always count
everything (`groups_total`, `hardlinks_total`, `redundant_copies`), and every list says how much it leaves out
(`groups_omitted`, `copies_omitted`, `paths_omitted` and similar).

If some files could not be compared, the scan is INCOMPLETE (exit code 2), even when every file was checked by the
rules. The summary says which of the two it is; `file_coverage` is then still COMPLETE.

## Comparison with the previous scan

The report is compared with that of the previous completed scan of the same paths with the same settings
(size limit, time limits, other file systems). Nothing is scanned again.

| List | Meaning |
|---|---|
| `new` | detected now and not before. `previously_checked: false`: the place was not checked before, so the file may be older. Absent: not known |
| `still_present` | detected in both. `content_changed: true`: the SHA-256 is different |
| `gone` | detected before and not now, and the place was checked: removed, cleaned, or no longer matched |
| `not_verified` | detected before, but not checked in the same way this time. **Not** a sign that it is gone. `reason` says why |

Reasons of `not_verified`: `not_checked` (the file or a directory above it was not checked), `container_not_unpacked`
(it is now an archive that is not unpacked), `normalized_view_missing` (a rule for normalised content matched before and
the file has no such view now), `not_known` (the report lists only some of the paths it left out, or the previous report was made by a
version that did not record it).

`signatures_changed: true` means that the rules changed between the two scans, `engine_version_changed: true` that
another version of iMVScan made the previous report. In both cases a file can be new or gone without having changed.
Paths are compared byte for byte. A path that is not valid UTF-8 has its exact bytes in `path_hex`. `content_views` names the normalised forms in which a rule matched the file. `baseline` is `NO_BASELINE` when there is no such earlier scan, and `PREVIOUS_REPORT_UNAVAILABLE` when
its report was removed (`state.max_reports`, `state.retention_days`); then `changes` is null.

## JSON

The schemas are in [docs/schemas](https://github.com/itcmsgr/imvscan/tree/main/docs/schemas): `scan-report`, `report-latest`, `report-detections`,
`report-compare`. `schema_version` of the scan report is 0.6. It adds fields to 0.5 and removes none:
`overview`, `detection_groups`, `duplicates` (only with `--duplicates`), the file and rule fields above, `version` and
`version_date` of a provider, `path_hex`, `previous_detections` (what became of the detections of the previous comparable
scan), the incomplete reason `content_incomplete`, and the reason `pseudo_filesystem` for a kernel file system that was left out.
One value changed: `exit_code` is now always the exit code of the process, so it is 4 when nothing was detected and
the result could not be recorded; `result` still says what the scan found. In `overview`, use the `code` values in
scripts; the texts can change.

## Who can read it

Reports hold paths and SHA-256 values of detected files. They are written with mode 0640 to the reports directory.
An HTML page or a file written with `--output` is a copy: keep it as private as the report.
