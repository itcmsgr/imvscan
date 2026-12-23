<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# Signature providers

iMVScan includes a selection of free rules, described in [Detection rules](../operations/DETECTION_RULES.md). This page
is about all other providers.

- **Switched off by default.** iMVScan contains descriptions of some providers, never their data. The administrator
  enables a provider and records that its terms allow this use.
- **Bring your own license (BYOL).** Each installation using a paid feed needs a subscription that covers that use.
  [Licence and guide](BYOL.md) shows the steps.
- **No download by the scanner.** Get the files in the way the provider allows, for example with the provider's own
  tool, and import them with `imvscan feeds import`.
- **No redistribution.** iMVScan does not pass provider data on. Keep to the provider's terms, also after a
  subscription ends.
- **Technical support is not permission.** That iMVScan can read a format does not mean that the provider allows it.
- **Exclusion lists of a provider are respected.**
- **No licence server.** iMVScan itself has no activation and no limit on the number of machines.

`imvscan feeds list` shows each provider, its supported formats and whether it may be used.

## Signature formats

Support in version 0.2.0, for your own files in `/etc/imvscan/rules.d` and for imported files:

| Format | File | Support |
|---|---|---|
| YARA rules | `.yar`, `.yara` | yes. Rules that need a YARA module other than `math` do not run. Start each rule on its own line: version 0.2.0 ignores a rule on the same line as `import`, without a message |
| Hash lists | `.hdb`, `.hsb` | yes |
| Body signatures | `.ndb` | yes, with limits for [normalised text and HTML](../operations/DETECTION_RULES.md#rules-for-normalised-text-and-html) |
| Exclusion lists | `.ign`, `.ign2` | yes. A list in `rules.d` applies to your own rules only, not to the included rules |
| Logical signatures | `.ldb` | no. The report counts the rules that were not used |
| Other ClamAV text formats | for example `.mdb`, `.cdb`, `.fp` | no |
| ClamAV databases | `.cvd`, `.cld` | no, they are not unpacked. The report counts each file as one rule that was not used |

`imvscan signatures compile` prints how many rules of each format were received and how many are active.

iMVScan is not affiliated with or endorsed by any signature provider. Send questions about the rules or the terms of a
provider to that provider.
