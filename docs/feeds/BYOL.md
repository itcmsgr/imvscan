<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# Bring your own license (BYOL): licence and guide

iMVScan works without any paid subscription: free rules are included. If you have a subscription for a paid signature
provider, you can add its rules. This page says who is responsible for what, and shows the steps for iMVScan 0.2.0.

The steps were tested with the portable archive of 0.2.0 and invented test files, for the providers `malwareexpert` and
`securiteinfo`. They were not tested on an installation from a DEB or RPM package.

## Licence

| Part | Licence | Who gives it |
|---|---|---|
| The program iMVScan | MPL-2.0, free of charge, also for companies | ITCMS |
| The included rules | the licence of each source, see [Detection rules](../operations/DETECTION_RULES.md) | the authors of the rules |
| The rules of a paid provider | your contract with the provider | the provider |

- **iMVScan does not sell, include or pass on paid rules.** It has no licence server and does not check your subscription.
- **You are responsible for the terms of the provider.** Before you start, check that your subscription covers this server,
  this kind of use, and local processing by a scanner that is not ClamAV. Ask the provider if you are not sure.
- **Do not give the files to others.** This includes the copies that iMVScan makes, and backups of them.
- **When the subscription ends,** follow the terms of the provider for the copies that you still have.
- **No partnership is implied.** A provider in the list of iMVScan is a technical description, not a recommendation by or of that
  provider.

## What you need

- iMVScan 0.2.0. It needs no ClamAV and no FreshClam, and it does not download the files of a provider.
- The files of the provider, received in the way that the provider allows. Some providers allow only their own tool or FreshClam.
- The name of the provider in iMVScan: `malwareexpert`, `securiteinfo` or another `id` from `imvscan feeds list`.

Keep your subscription key out of iMVScan: version 0.2.0 does not need it. Never put it in a report or a support question.

The examples use `malwareexpert`. For another provider, change the name in each command and in the file name. With the portable archive,
use `./usr/bin/imvscan --root "$PWD"` instead of `sudo imvscan`, and put the settings file below `etc/imvscan` in the archive directory.

## 1. Put the files in a private directory

```sh
sudo install -d -m 0700 /root/provider-files
```

Copy only the files of one provider into it. Never use a directory of a website.

| File | In version 0.2.0 |
|---|---|
| `.hdb`, `.hsb`, `.ndb`, `.yara` | used. Single rules can be unsupported; they are counted |
| `.ign2` | used, for the rules of the same provider |
| `.ldb`, `.fp`, `.mdb`, `.pdb`, `.wdb` | not used, but counted |

**Leave out what does not fit your files.** Version 0.2.0 reports each match as `DETECTED`. It does not tell malware apart from spam,
unwanted programs or old versions. A database for spam in e-mail can match normal website files.

## 2. Switch the provider on

Create the file `/etc/imvscan/feeds.d/malwareexpert.toml`:

```toml
[feed]
enabled = true

[authorization]
status = "authorized"
reference = "Subscription of our company, order of 2026"
local_compilation = true
```

| Line | Meaning |
|---|---|
| `status` | `authorized` for a subscription, `evaluation` for a trial |
| `reference` | a note for yourself: where the proof of your subscription is. Do not write the key here |
| `local_compilation` | you state that the provider allows local processing. iMVScan does not check this |
| `expires = "YYYY-MM-DD"` | optional last day. After it, a new import and a new compilation leave the provider out |

Check it:

```sh
sudo imvscan feeds list
```

The provider must have `"eligible": true`. If not, `blocked_by` gives the reason. `"credential": "missing"` is normal in this version.

## 3. Import and activate

```sh
sudo imvscan feeds import malwareexpert /root/provider-files
sudo imvscan signatures compile
```

The second command builds a new set of rules from all sources and activates it. To check the numbers before you activate, use
`signatures compile --no-activate`, and then `signatures activate` with the number of the new set.

## 4. Check that the rules are used

```sh
sudo imvscan scan --format human /path/to/website
sudo imvscan report feeds
```

`report feeds` belongs to the latest scan. The line of the provider shows how many of its rules were active:

```text
  malwareexpert    active 2  suppressed 0  unsupported 2  invalid 0
```

In the report, each match names the provider, for example `[malwareexpert pattern]`. A scan without a match can still have used the rules.

## Update

Get the new files in the way that the provider allows, and repeat step 3. An update is not automatic in version 0.2.0. Keep to the
limits of the provider for downloads.

## Switch off, or end of the subscription

1. Set `enabled = false` in the settings file.
2. Run `sudo imvscan signatures compile`. **This step is necessary:** without it, version 0.2.0 still uses the rules that are already compiled.
   This is also true after the date in `expires`.
3. If the provider wants the copies deleted, delete your own directory, `/var/lib/imvscan/feeds/malwareexpert`, and the older sets in
   `/var/lib/imvscan/signatures/generations`. Do not delete the set that `imvscan signatures status` shows as `current`. After this you
   cannot return to the older sets. Think of your backups too.

## If something is wrong

| Message or result | Reason | What to do |
|---|---|---|
| `not enabled by administrator` | no settings file, or `enabled = false` | step 2 |
| `authorization has no evidence reference` | `reference` is empty | write your note |
| `local compilation not permitted by recorded provider policy` | `local_compilation` is missing | set it only if the provider allows it |
| `no provider definition` | the file name is not a provider id | use an `id` from `feeds list` |
| `unsupported` is high | formats or rules that this version cannot use | see [Signature formats](PROVIDERS.md#signature-formats) |

## Planned for 0.3.0

Not part of a published version, and it can change: a guided setup, a choice of single databases, and an update program of our own for
providers that allow it. If FreshClam already keeps the files of a provider on the server, iMVScan will be able to read them there. It will not
start FreshClam or change its settings.
