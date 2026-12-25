<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# Technical collaboration

This page is for people who write detection rules, publish signatures or study malware on web servers. It says how
iMVScan uses the work of others, and how to work with the project. It describes version 0.3.0.

This page announces no partnership. A name in the documentation of iMVScan does not mean endorsement.

## Who we are

iMVScan is a free, open source scanner for Linux web servers under the Mozilla Public License 2.0. Antonios Voulvoulis /
ITCMS leads the project and decides about releases. The project is a public Preview. The scanner only reports: it
does not change, delete or upload the files that it scans.

## Two ways to use rules

| | Included free rules | Rules of a provider (bring your own licence, BYOL) |
|---|---|---|
| Who gets the files | They are part of the iMVScan package | The administrator, from the provider |
| What iMVScan contains | The unmodified rule files with their licence | At most a description of the provider, never the data |
| At first start | On | Off |
| Before use | Nothing to do | The administrator records in the configuration that the terms of the provider allow this use |
| Update | With a new package | The administrator gets new files. `imvscan-update` takes them over, or the administrator imports them |

More: [Detection rules](../operations/DETECTION_RULES.md) for the included rules, [Signature providers](../feeds/PROVIDERS.md) for BYOL, and
the [compatibility matrix](../compat/COMPATIBILITY_MATRIX.md).

## Who owns the rules

- Rules stay the property of their authors. Using them in iMVScan does not change their owner or their licence.
- Included rule files are not modified. Each collection has its own directory with its licence text.
- iMVScan takes the name of the author from the `author` field of a YARA rule and shows it next to the match. The [author page](../../FREE_RULE_CREDITS.md)
  names all authors of included rules and explains where a report shows them.
- Hash lists and ClamAV signatures have no field for an author. For these a report shows the name of the rule and the provider.

## How data of a provider is protected

This is what version 0.3.0 does with files that an administrator imports:

- **Local only.** Import, compilation and scan happen on the server of the administrator. iMVScan sends nothing: no files, no
  results, no telemetry.
- **Permission first.** Import is refused until the administrator has enabled the provider and recorded the permission.
- **Closed directory.** The copies are below `/var/lib/imvscan`. The DEB and RPM packages create this directory with owner and group root and mode
  0750, so other users cannot enter it. A directory that already exists keeps its permissions. In the portable archive the mode is the
  same, and the owner is the user who unpacked it. Root can always read the files.
- **Reports.** A match shows the name of the rule and of the rule file, the provider and, if the rule has them, author, severity, confidence and score. It does
  not show the search patterns of the rule.
- **No own copy protection.** iMVScan has no licence server and no lock. The administrator is responsible for keeping to the
  terms of the provider.

The end of a subscription:

- **End date.** If the administrator recorded one, every scan checks it. After that day the rules of the provider are not used, also not from an older
  rule set. [Details](../feeds/PROVIDERS.md#when-an-authorization-ends).
- **Deletion.** iMVScan does not delete imported files by itself when a subscription ends. If the terms ask for this, the administrator removes
  all copies with `imvscan-update disable PROVIDER --delete-data`.
- **Download.** Only the separate program `imvscan-update` has network code. A download from a provider is blocked until that provider permits it.

## Suggest a rule collection

Use the [idea form](https://github.com/itcmsgr/imvscan/issues/new?template=feature_request.yml) and add the link and the licence. We look at these points:

1. The licence allows us to pass the files on, unmodified, in a package that is also used for commercial work.
2. Each rule names its author.
3. The rules look for malware that is found on Linux servers or websites.
4. The rules work with the YARA-X modules in iMVScan. The modules `elf`, `pe`, `dotnet` and `hash` are not included.
5. We test the rules against the official files of common web software. We leave out or switch off rules with false positives that we
   cannot accept. The [known false positives](../operations/DETECTION_RULES.md) of the included rules are listed.

iMVScan has no rule collection of its own. If you wrote a rule, publish it in your own repository or give it to an existing
collection. So the rule keeps its author and its history, and other scanners can use it too.

For changes to the program, see [Contributing](../../CONTRIBUTING.md).

## False positives

A rule can match a legitimate file. Please use the [false positive form](https://github.com/itcmsgr/imvscan/issues/new?template=false_positive.yml). The
name of the rule, the SHA-256 of the file and a link to the official download are enough.

- If the match is confirmed, we add it to the [known false positives](../operations/DETECTION_RULES.md), or we switch off the single rule. The
  file of the author stays unmodified.
- The author decides about the rule itself. Please report the problem to the collection as well.
- For rules of a commercial provider, ask that provider first. Do not post its rules in public.

## Measurements and comparisons

- We do not publish a ranking of rule authors or providers.
- We do not publish results that were made with data of a provider unless the provider and the project owner agree.
- If we publish a measurement, we state the version of iMVScan, the revision of the rules, the kind and number of files, the command and the limits. Matches,
  missed files and false positives are given separately.
- A result for one set of files says nothing certain about other files.

## Contact

| Subject | Where |
|---|---|
| Question, first contact, correction of a name | [Discussions](https://github.com/itcmsgr/imvscan/discussions) |
| Private question, for example about the terms of a provider | contact@itcms.gr |
| Rule collection, provider description or feature | [Idea form](https://github.com/itcmsgr/imvscan/issues/new?template=feature_request.yml) |
| False positive | [False positive form](https://github.com/itcmsgr/imvscan/issues/new?template=false_positive.yml) |
| Vulnerability in iMVScan | [Private report](https://github.com/itcmsgr/imvscan/security/advisories/new) |

Discussions and issues are public. Do not post malware, commercial signatures, access keys, contract details or data of customers. A SHA-256
digest is enough to name a file.
