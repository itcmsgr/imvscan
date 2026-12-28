<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# Your own signature subscription (BYOL)

iMVScan works without any subscription: free rules are part of the package. If you have a subscription for commercial
signatures, iMVScan can use them too. This is called "bring your own licence" (BYOL).

- You buy the subscription from the provider. iMVScan sells none, checks none and has no licence server.
- You decide whether your terms permit the use on this server, and you record that. iMVScan cannot verify it.
- iMVScan needs no ClamAV and no FreshClam. If they are installed, their files can be read ([FreshClam](FRESHCLAM.md)).
- The scanner `imvscan` has no network code. Files are fetched and put into use by a second program,
  `imvscan-update`. Nothing starts it unless you do, or switch its timer on.

This guide describes version 0.3.0.

## Licence

| Part | Licence | Who gives it |
|---|---|---|
| The program iMVScan | MPL-2.0, free of charge, also for companies | ITCMS |
| The included rules | the licence of each source, see [Detection rules](../../operations/DETECTION_RULES.md) | the authors of the rules |
| The rules of a paid provider | your contract with the provider | the provider |

- **iMVScan does not sell, include or pass on paid rules.** It does not check your subscription.
- **You are responsible for the terms of the provider.** Before you start, check that your subscription covers this server,
  this kind of use, and local processing by a scanner that is not ClamAV. Ask the provider if you are not sure.
- **Do not give the files to others.** This includes the copies that iMVScan makes, and backups of them.
- **When the subscription ends,** follow the terms of the provider for the copies that you still have. Think of your backups too.
- **No partnership is implied.** A provider in the list of iMVScan is a technical description, not a recommendation by or of that
  provider.

## State of the providers in this version

| Provider | Download by iMVScan | Files that are already on this server |
|---|---|---|
| [SecuriteInfo](SECURITEINFO.md) | no, not in this version: set up FreshClam | yes |
| [Malware.Expert](MALWARE_EXPERT.md) | no, not in this version: set up FreshClam | yes |

The download is built and tested with a test server, not with the servers of these providers. It is
blocked for every provider in this version. `imvscan-update` says so if you ask for it.

## Set up a provider

```sh
sudo imvscan-update setup                         # shows what is on this server, and asks for the provider
sudo imvscan-update setup PROVIDER                # finds files of FreshClam, and asks
sudo imvscan-update setup PROVIDER --from DIR     # files in another directory
imvscan feeds status                              # what arrived and what is in use
```

The setup asks which files to use, asks whether your terms permit the use, and shows what the files need. Nothing changes before the last question. Then it
takes the files into use. A scan uses the new rules from its next start.

**FreshClam is on this server.** Every file in its directory is shown: with the provider that it belongs to, or with the reason why it is not used. The
files are only read, and no key is asked for.

**FreshClam is not there, or you want other files.** The setup shows two ways: a download by iMVScan with your key, and a directory of this server. A
way that is not open says why, before any key is asked for. In this version that is the download, for both providers.

**If a later version downloads from a provider,** you type the key and it is not shown. If the provider has named a file for it, the key is tested with one request
before it is stored; a key that the provider refuses is not stored. That a file came does not show how long a subscription runs. After the download the
setup shows what the files need and asks again. With "no" the files are removed and the rules in use stay.

"PROVIDER is set up" appears only if files of the provider are in the rules in use. Otherwise the setup says what is stored and what did not happen.
At the end it asks about the daily update and shows the command; it starts no other program.

| Exit code of the setup | Meaning |
|---|---|
| 0 | done, or what you chose |
| 2 | something failed. Before the last question nothing is stored; after it the settings are stored and the rules in use stay |
| 3 | refused or stopped: nothing was changed |

What the setup shows for each selected file, and for all of them together:

- **Signatures**, and how many of them iMVScan can use; for a list of exclusions, the number of its entries.
- **Size** of the file.
- **Memory** while the file is loaded: an upper limit. The rules that are in use already are not in this number, so a scan needs more.
- **Load time** on this server. A scan loads the rules each time it starts.

These numbers are measured at that moment on your files, by loading them; nothing is stored or activated by it, and with large files it takes a moment. A file that
is not there yet is `not measured`, with the reason: before the first download nobody can know its numbers. Files that you did not select, and
files that iMVScan does not support, are listed too. That is no error.

Without questions, for example from a configuration tool. With `--yes` you confirm the terms yourself:

```sh
sudo imvscan-update setup PROVIDER --from DIR --databases FILE,FILE --yes
```

The service of the daily update sees no `/tmp`, `/var/tmp`, `/home` and `/root`, and it has no right to pass over file permissions. If it cannot use DIR,
the setup says so and names the closed place: updates by hand work, the timer cannot use it. For the timer, take a directory such as
`/srv/provider-files` that the group root or everybody can read. iMVScan changes no permission.

| Task | Command |
|---|---|
| Update now | `imvscan-update update [PROVIDER]` |
| Update every day | `systemctl enable --now imvscan-update.timer` |
| Check the settings, without sending anything | `imvscan-update test PROVIDER` |
| Enter, check or remove a key | `imvscan-update key set\|status\|remove PROVIDER` |
| Switch off, and on again | `imvscan-update disable PROVIDER`, `imvscan-update enable PROVIDER` |
| Switch off and remove its files here | `imvscan-update disable PROVIDER --delete-data` |

## By hand

You can also import files without `imvscan-update`. Get them in the way that the provider allows.

1. Put the files of one provider into a private directory, never below a website: `sudo install -d -m 0700 /root/provider-files`.
2. Switch the provider on with a [settings file](../PROVIDERS.md#switch-a-provider-on). `imvscan feeds list` then shows `"eligible": true` for it, or
   the reason in `blocked_by`.
3. Import the files and activate the rules:

```sh
sudo imvscan feeds import PROVIDER /root/provider-files
sudo imvscan signatures compile
```

4. After the next scan, `imvscan report feeds` shows how many rules of the provider were active.

An update is the same again. To switch the provider off, set `enabled = false` and run `imvscan signatures compile`.

| `blocked_by` | What to do |
|---|---|
| `not enabled by administrator: there is no settings file FILE` | set the provider up, or restore the file |
| `not enabled by administrator` | set `enabled = true` |
| `authorization has no evidence reference` | write a note in `reference`: where the proof of your subscription is |
| `local compilation not permitted by recorded provider policy` | set `local_compilation = true`, only if the provider allows it |

Daily work, failures and all limits: [Operations](OPERATIONS.md). Settings file, states and the end of an authorization:
[Signature providers](../PROVIDERS.md).

iMVScan is not affiliated with these providers. Names belong to their owners.
