<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# Security policy

## Report a vulnerability

Please report it privately by e-mail to contact@itcms.gr. Do not open a public issue for it.

Useful in a report: the version (`imvscan --version`), the distribution, what happens, and the smallest harmless
example that shows it. Do not send live malware, customer files or passwords.

We confirm the report, tell you what we found, and name you in the release notes if you wish. This is a small project,
so we do not promise a fixed response time.

## Supported versions

iMVScan is a Preview. Only the latest published version receives security fixes.

## What counts as a vulnerability

- A scanned file or a file name makes the scanner run code, change a file, crash or hang.
- An incomplete scan is reported as complete, or a file is silently skipped.
- Installation, reports or the state database expose data to other users or give them more rights.
- A signature file from a provider can do more than describe a match.

A missed malicious file or a false alarm of a detection rule is not a vulnerability. Report it as a normal issue, with
the rule name and without the file itself. The known false alarms are listed in
[docs/operations/DETECTION_RULES.md](docs/operations/DETECTION_RULES.md).
