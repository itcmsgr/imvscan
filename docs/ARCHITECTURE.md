<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# Architecture overview

iMVScan is a command-line scanner for Linux. It has no daemon, reads the files it scans, and reports what it finds. It
does not change, move or delete a scanned file.

## How a scan works

1. **Rules.** Detection rules come from the package, from the administrator's own directory, or from a provider that the
   administrator has enabled.
2. **Compilation.** `imvscan signatures compile` checks the rules and builds one immutable set, called a generation.
   Activation is atomic and can be rolled back.
3. **Scan.** The scanner walks the given paths, reads each file within fixed limits, computes its hashes and compares it
   with the active generation. A file that did not change since the last scan with the same rules can be skipped.
4. **Result.** One result feeds the text report, the JSON report, the statistics and the metrics.

## Principles

- **Standalone.** iMVScan is a malware scanning engine of its own, with optional support for signatures of third parties. It does
  not need ClamAV, FreshClam or another security program, and it does not start them or change their settings. It is written in Rust and uses
  open-source libraries, for example YARA-X for YARA rules; [the notices](../THIRD_PARTY_NOTICES.md) list them.
- **No network and no other programs during a scan.** Scanning works offline.
- **Coverage is separate from the verdict.** The report says what was found and, separately, what was not examined. An
  incomplete scan is never shown as clean.
- **Unsupported rules.** If the engine cannot evaluate every condition in a rule, it skips the rule and reports it as unsupported.
- **Fixed limits.** The size of a file that is read and the time for its rules are bounded, and a reached limit is visible in the report.

## Limits of the design

Archives are not unpacked. There is no real-time protection and no cleaning of infected files.

## More

- [Exit codes](reference/exit-codes.md), [commands](reference/cli.md), [configuration](reference/config.md)
- [Compatibility matrix](compat/COMPATIBILITY_MATRIX.md)
- [Signature providers](feeds/PROVIDERS.md) and [bring your own license](feeds/byol/README.md)
