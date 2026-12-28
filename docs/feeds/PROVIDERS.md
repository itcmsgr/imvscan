<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# Signature providers

iMVScan includes a selection of free rules, described in [Detection rules](../operations/DETECTION_RULES.md). This page
is about all other providers.

This page describes version 0.3.0.

- **Switched off by default.** iMVScan contains descriptions of some providers, never their data. The administrator
  enables a provider and records that its terms allow this use.
- **Bring your own license (BYOL).** Each installation using a paid feed needs a subscription that covers that use.
  [Licence and guide](byol/README.md) shows the steps.
- **No download by the scanner.** `imvscan` has no network code. `imvscan-update` reads the files that the provider's own tool
  has stored, and downloads only where the provider permits it. Files can also be
  imported by hand with `imvscan feeds import`.
- **No redistribution.** iMVScan does not pass provider data on. Keep to the provider's terms, also after a
  subscription ends.
- **Technical support is not permission.** That iMVScan can read a format does not mean that the provider allows it.
- **Exclusion lists of a provider are respected.**
- **No licence server.** iMVScan itself has no activation and no limit on the number of machines.

## Switch a provider on

`imvscan-update setup PROVIDER` does this with questions. By hand: write `/etc/imvscan/feeds.d/PROVIDER.toml`:

```toml
[feed]
enabled = true

[authorization]
status = "authorized"
reference = "order 2027-114"
local_compilation = true
```

With this record you state that you may use the data here and compile it. Keeping to the terms of the provider is your
responsibility; iMVScan does not manage subscriptions. `reference` is the name or number of a document and appears in reports.
Never write a key or a password there.

`expires = "YYYY-MM-DD"`, the last valid day, is optional. A date that is recorded is respected: see below. Without a date
iMVScan says nothing about the licence. Settings of 0.2.0 stay valid.

## Choose the files

Some providers have many files for different purposes. `imvscan feeds list --json` names the known files of a provider with their class
(`category`), the content they are made for (`applies_to`), a line of explanation, and whether iMVScan supports and uses them.
To choose files, add to `/etc/imvscan/feeds.d/PROVIDER.toml`, for example:

```toml
[databases]
enabled = ["malware.expert.ndb", "malware.expert.hdb"]
```

Then run `imvscan signatures compile`. A file that is not selected is not compiled; reports do not count it as missing. Without
this setting all imported files are used except those with `"default": false` in the list: rules for mail, very large files, and files
that iMVScan cannot use. Setup, compile and `imvscan feeds status` follow the same value, and the compile names the files that it left out.
To use such a file, name it under `enabled` together with all others that you want. Files that the list does not name are used too.

The class decides what a match means:

| Class | A match |
|---|---|
| `malware`, `phishing`, and every file that the list does not name | makes the file DETECTED |
| `pua`, `vulnerability`, `pua_or_vulnerability` | is listed under [other findings](https://github.com/itcmsgr/imvscan/blob/main/docs/operations/REPORTS.md#other-findings): no detection, no effect on the exit code |
| `spam` | the same, and it counts only in mail. Mail is recognised by its content (header lines), not by the file name |

The class belongs to a whole file, with one exception: a provider can use a word of its own in the names of single rules. The definition
of the provider then has the word and its class:

```toml
[[rule_names]]
part = "Vulnerable"
category = "vulnerability"
```

A rule of this provider, in a file for malware, with that word as a whole part of its name between dots is not for malware: its match
is an other finding. Upper and lower case count. The word is never used for another provider, for included rules or for your own rules. In this version only
SecuriteInfo has one, the word above. A rule for a vulnerable version whose name does not say so stays a malware rule.

Your own rules in `rules.d` always count as malware rules. All rules that are not for spam run on every file, mail included.

## New files that lose rules

A damaged file, for example a web page with an error message instead of rules, must not replace rules that work. If a provider
that may be used has active rules now and would have none after a compile, the compile publishes the new generation but does not
activate it, and ends with exit code 3. The message names the provider and the numbers before and after. The compile during a
package update keeps the rules in use and ends with exit code 0, so that the package update does not fail. The refused files are
not taken again. Import good files and compile; or use `imvscan signatures activate ID` if you want the new state.

This does not apply to a provider that you switch off, or to files that you no longer select.

**Age of the data.** If iMVScan downloaded the files, their age counts from the date that the provider's server gave for them. Otherwise that
date is not known, because a copied file can have the time of the copy: then the age counts from the day on which the content was first
imported. Importing the same files again does not make them newer.

## Old copies

After each activation iMVScan removes old copies of signatures. These stay: the active generation, the two before it for a rollback,
the two newest ones after it, and the imports they were made from. A generation that a scan is loading is not removed.
The command says in one line what it removed.
Reports and the history of scans are not touched.

## Separate states

`imvscan feeds list --json`, `imvscan report feeds --json` and the scan report (`signatures.provider_states`) show them. None is
derived from another: rules can be new and work, and still be past a recorded end date.

| State | Values |
|---|---|
| `licence` | `null` without a recorded date, otherwise `valid` or `expired` |
| `database` | `no_data`, `not_judged`, `fresh`, `stale` |
| `availability` | `settings_invalid`, `disabled`, `not_supported`, `no_data`, `not_compiled`, `no_active_rules`, `available` |

## Renewal notices

If `expires` is recorded, there is a notice 30, 14, 7 and 1 days before that day. Each scan, `doctor`,
`status`, `feeds list` and `report feeds` works out the current one, so a notice is not lost when no scan ran on that day.
iMVScan sends nothing.

| Days left | 31 or more | 30 to 15 | 14 to 8 | 7 to 2 | 1 and 0 |
|---|---|---|---|---|---|
| Notice | none | 30 | 14 | 7 | 1 |

The last valid day counts to its end, 24:00 UTC.

## When an authorization ends

Old rules and rules that may not be used are two different things.

- **Old rules** of an authorized provider stay in use. There is a warning if the definition of the provider has
  `max_age_days` under `[retention]` and the [data](#new-files-that-lose-rules) is older.
- **Rules that may not be used** are not used: not in a scan, not from the cache of earlier results, not by
  `signatures activate` or `signatures rollback`. This holds as soon as one of these is true:

| `state` | Cause |
|---|---|
| `expired` | `expires` in `[authorization]` has passed (the day itself still counts) |
| `withdrawal_required` | the same, and the terms demand that the data is deleted (`expiry_policy = "delete-on-expiry"`) |
| `revoked` | `status = "revoked"` |
| `unauthorized` | another status, no `reference`, no `local_compilation`, or an `expires` that is not a date (YYYY-MM-DD) |
| `withdrawn_by_admin` | the provider is switched off, or its definition does not exist any more |
| `not_supported` | iMVScan can read none of its formats |
| `settings_invalid` | its settings cannot be read |
| `not_recorded` | an old generation that does not say whose rules it has |

**What a scan does.** It runs with all other rules, also offline: the free rules, your own rules and your exclusions stay. A
rule that a second provider also supplies stays with that provider. The scan uses exactly the rules that a compile without the
provider would give. It names the provider and the reason in every report, on stderr and in `doctor`, and it is never
clean: exit code 2 (INCOMPLETE), or 1 if something was detected. If no rule remains, it is refused with exit code 3.

**What to do.** Record the renewed authorization in `/etc/imvscan/feeds.d/PROVIDER.toml`; the next scan uses the rules again. If a
compile has already left them out, run `imvscan signatures compile` first; the message says so. To go on without the provider,
set `enabled = false` there and compile: results are regular again.

**A commercial provider that is switched on is expected.** If it may not be used, scans stay INCOMPLETE also after a compile
without it. Otherwise the compile that runs with a package update would hide that its rules are missing.

**Settings without a definition.** The settings of one provider never stop the others. If `/etc/imvscan/feeds.d/PROVIDER.toml` is there and the
packaged definition of that provider is gone, iMVScan leaves this one provider out: the included rules, the other providers, compiles and
updates go on. The provider counts as expected unless the file says `enabled = false`, so scans stay INCOMPLETE and `doctor`, `status` and every
report name the file. To go on without it, run `imvscan-update disable PROVIDER` or delete the file; if its rules are in the active generation,
run `imvscan signatures compile` too. A file that is damaged is another case: a compile is refused until you correct it.

**Exit codes.**

| Situation | No detection | Detection |
|---|---|---|
| A provider may not be used: in the active generation, or commercial and switched on, or switched on without a definition | 2 | 1 |
| No usable rule remains | 3, no report | 3, no report |
| The licence ends soon | 0, with a warning | 1 |
| The rules are only old | 0, with a warning | 1 |
| A commercial provider is switched on, but nothing is imported or compiled yet | 0, with a warning | 1 |

**When it is decided.** When a scan loads its rules, and before a generation is activated. A scan that has started keeps its
rules to its end, however long it runs; the next one decides again. A scan that was killed is not resumed.

**The clock.** If the clock is behind a time that iMVScan has already recorded (creation of a generation, start of the last
scan), the later time counts for the end of an authorization. `doctor` warns when it is more than a day behind. After a time in
the future was recorded by mistake, correct the clock and compile again; if the wrong time is that of a generation or of the
state database, remove that generation or database.

**Continued use.** Rules stay in use after the end, with a warning, only if the definition has
`expiry_policy = "continued-use-permitted"` and you record under `[authorization]` where the provider permits it
(`continued_use_reference`, and `continued_use_until` if it ends). New files cannot be imported then.

**Deletion.** iMVScan removes only [old copies](#old-copies). The end of an authorization removes nothing. If the terms demand that the
data is deleted, `doctor` names the directories until they are gone. Generations made before the end also contain the data.

`imvscan feeds status` shows what arrived and what is in use. `imvscan feeds list` shows each provider and whether it is in use, with `--json` also its supported formats.

## Signature formats

Support for your own files in `/etc/imvscan/rules.d` and for imported files:

| Format | File | Support |
|---|---|---|
| YARA rules | `.yar`, `.yara` | yes. Rules that need a YARA module other than `math` do not run |
| Hash lists | `.hdb`, `.hsb` | yes |
| Body signatures | `.ndb` | yes, with limits for [normalised text and HTML](../operations/DETECTION_RULES.md#rules-for-normalised-text-and-html) |
| Exclusion lists | `.ign`, `.ign2` | yes. A list in `rules.d` applies to your own rules only, unless you [let it apply to all rules](../operations/DETECTION_RULES.md#use) |
| Logical signatures | `.ldb` | yes, if every part of the rule is supported: [logical rules](../operations/DETECTION_RULES.md#logical-rules-ldb). The report counts the others |
| Other ClamAV text formats | for example `.mdb`, `.cdb`, `.fp` | no |
| ClamAV databases | `.cvd`, `.cld` | no, they are not unpacked. The report counts each file as one rule that was not used |

`imvscan signatures compile` prints how many rules of each format were received and how many are active.

iMVScan is not affiliated with or endorsed by any signature provider. Send questions about the rules or the terms of a
provider to that provider.
