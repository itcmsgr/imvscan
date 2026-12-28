<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# Security policy

## Report a vulnerability

Please report it privately. Do not open a public issue for it.

- Preferred: [private GitHub report](https://github.com/itcmsgr/imvscan/security/advisories/new).
- Fallback: contact@itcms.gr.

Useful in a report: the version (`imvscan --version`), the distribution, what happens, and the smallest harmless
example that shows it. Do not send live malware, customer files or passwords.

We will acknowledge your report, investigate it and share our findings with you. If you would like public credit, tell us how you prefer to be named. Response times vary.

## Supported versions

iMVScan is a Preview. Only the latest published version receives security fixes.

## What counts as a vulnerability

- A scanned file or a file name makes the scanner run code, change a file, crash or hang.
- An incomplete scan is reported as complete, or a file is silently skipped.
- Installation, reports or the state database expose data to other users or give them more rights.
- A signature file from a provider can do more than describe a match.

For routine false positives or missed detections, open an issue with the scanner version and rule name if available. Omit samples, private paths and host details. If you suspect a flaw in the scanner itself, use the private channel above. The known false alarms are listed in
[docs/operations/DETECTION_RULES.md](docs/operations/DETECTION_RULES.md).

## Signatures

Version 0.3.0 is not signed: neither the packages nor `SHA256SUMS`. The checksum shows that a file is complete, not who made it. Download
only from the [release page](https://github.com/itcmsgr/imvscan/releases/latest).

The program contains no key of the project. So it accepts no signed rule set, and it never uses such a set without a valid signature. New
rules come with a new package. If somebody offers you a key or signed files of iMVScan, do not use them, and tell us in private.
