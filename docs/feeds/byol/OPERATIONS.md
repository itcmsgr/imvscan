<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# Updates of signature files: operations

## The state

`imvscan feeds status` has one line for each provider. `imvscan feeds status PROVIDER` shows every file, the number of
rules, and whether the last scan used rules of this provider. A terminal gets text, a pipe or a file gets JSON; `--format` names one of them.

| Update | Meaning |
|---|---|
| `OK` | the last update worked, also if nothing was new |
| `FAILED` | it failed, wholly or in part; the line below says why and what to do |
| `NEVER` | no update has run yet, and no files are here |
| `BY HAND` | no update has run; the files came with `imvscan feeds import` |
| `WAITING` | downloaded, not yet in use |
| `RUNNING` | an update is running |
| `OFF` | the provider is switched off |

Three dates have their own places, because each says something else:

- `File date`: when the provider made the newest file, from the provider's server. `not known` if the files were imported or read from a
  directory: a copy can carry the time of the copy, so iMVScan does not guess.
- `Imported`: when this content came into iMVScan for the first time. It says nothing about the age of the rules.
- `Last update run`: when `imvscan-update` last worked for this provider. `none` after an import by hand.

`Key` says what is known of the key: `not needed`, `none`, `stored, not used yet`, that the provider sent files with it, or what the last request
brought. It never says that a key or a subscription is valid. A user who may not see the key file reads `not known`. `Daily update` says whether the
timer is on.

**What a file costs.** The view of one provider shows the active rules and the size of each file, and the memory that all rules together
needed when they were compiled. The memory of a single file is not shown: the rules of all files are joined into one structure. To see the
difference, select fewer files and run `imvscan signatures compile`.

A file that you did not select is no failure. A file with `unsupported` has a format that iMVScan cannot use; it is never active, also if you
name it in your settings. `Active` means that the rules in use contain the file; it is not concluded from a successful download.

Below the table are the files whose matches are not malware (possibly unwanted programs, vulnerable versions, spam). Scans list them as
[other findings](https://github.com/itcmsgr/imvscan/blob/main/docs/operations/REPORTS.md#other-findings). In the JSON every file has its `class`. The setup names them too, before
you confirm.

**After a failure the rules in use stay.** Scans go on with them. After 7 days without a successful update, `imvscan feeds status`
and `imvscan report health` warn. If the date of the files is known, it counts instead: the warning then also comes when the updates
work and the provider has published nothing new for 7 days, and it says so. The number is a choice of this project.

## What an update does

1. Fetch the selected files, or read them from the local directory. A server is asked only for what has changed.
2. Close the connection and erase the key from memory. Only then is a file read.
3. Compile the rules in a separate place and compare them with the rules in use.
4. Put them into use in one step, and remove old copies ([Old copies](../PROVIDERS.md#old-copies)).

New files are refused, and the old rules stay, if

- no rule in them can be used,
- a selected file has lost all its rules,
- more than half of the provider's rules are gone. If that is right: `imvscan-update update PROVIDER --accept-fewer`. It counts once and is
  recorded. The half is a choice of this project, not a measured value.

If some files of a download fail, the others are used and the update is shown as `FAILED` with the names of the missing ones.
With less than 5 % free disk space (`limits.disk_defer_percent`) an update takes no new files: it is postponed with exit code 2, and the rules
in use stay. What was already downloaded is still checked and used if it fits.
Rules are compiled only when no scan runs. An update waits up to 10 minutes for a running scan and then ends with exit code 2. The
downloaded files stay, and the next update uses them before it downloads anything else. Until then `imvscan status`,
`imvscan feeds status` and `imvscan report health` say since when files wait and why; from the second time in a row it is a warning.
If you chose a generation yourself (`signatures activate` or `rollback`), an update prepares the new rules and leaves your choice.

## Messages of a download

| Message | What to do |
|---|---|
| `HTTP 401`, `HTTP 403` - Access denied | check the subscription and the key |
| `HTTP 404` | check the selected files and what your subscription contains |
| `HTTP 429` - Too many requests | wait; check whether other servers use the same key |
| `HTTP 5xx` | the provider has a problem; the next run tries again |
| A web page came instead of signatures | often a login or error page: check the subscription |
| The certificate is not valid | check the clock and the package `ca-certificates`. There is no option to skip this check |
| This system has no certificates | install `ca-certificates` |
| An address without encryption | nothing was sent there. Replace the key and tell the provider |
| No connection, host name not known, no answer in time | check DNS, the firewall and the proxy |

**Time between downloads.** iMVScan asks a provider again one hour after a download at the earliest, and later if the server asks
for more time. This hour is a value of iMVScan, not a rule of the provider: the terms of your provider can demand longer pauses. No option
shortens it. The status shows the time from which the next download is possible.

## The key

A key is entered at a prompt that does not show it, from standard input (`--key-stdin`), or from a file that you name (`--key-file`; the file
is not changed). It is never an argument, so it is not in the process list or the shell history.

It is stored in `/etc/imvscan/secrets.d/PROVIDER`, readable by root only. It is not in reports, logs, the state database or error messages. The program
switches core dumps off for itself. `key status` says only whether a key is stored, not whether a subscription is valid.

`imvscan-update key remove PROVIDER` removes it. The files that were downloaded with it stay in use until you remove them with
`imvscan-update disable PROVIDER --delete-data`.

The settings file `/etc/imvscan/feeds.d/PROVIDER.toml` holds no key. Each time `imvscan-update` changes it, it writes a new file that every
user can read (mode 0644); a link in its place becomes a plain file.

## Certificates

The certificate of every server is checked with the certificates of this system. If the environment has `SSL_CERT_FILE` or `SSL_CERT_DIR`,
those certificates are used **instead**, as with many other programs. This matters when you start `imvscan-update` by hand: whoever sets
these variables decides which servers are trusted with your key. To be sure, start it with `env -u SSL_CERT_FILE -u SSL_CERT_DIR`. The
systemd units do not set them.

## Every day

```sh
sudo systemctl enable --now imvscan-update.timer
systemctl list-timers imvscan-update.timer
journalctl -u imvscan-update -u imvscan-update-apply
```

The timer is part of the DEB and RPM packages and is off. It runs once a day with a random delay of up to six hours. There are two steps:
the first downloads and never reads a file, the second checks and compiles and has no network. Without systemd, run
`imvscan-update update` from cron at a minute of your choice.

The line `multiple trigger source candidates` in the journal comes from systemd and is harmless.

The service does not see the `/tmp`, `/var/tmp`, `/home` and `/root` of the system, and it runs as root without the right to pass over file
permissions. A local directory (`setup --from DIR`) must be somewhere else and readable for the group root or for all.
`imvscan-update test PROVIDER` says whether the timer can use it. If the timer is on for more than two days and no update of a provider that you
set up is recorded, `imvscan doctor` says so.

The timer is only for the providers that you have set up. The free rules are not part of it: newer ones come with a new package of
iMVScan.

| Exit code | Meaning |
|---|---|
| 0 | done; also when nothing was new or it is too early |
| 2 | an update failed, wholly or in part; the rules in use are kept |
| 3 | refused, or the settings cannot be used; nothing changed |
| 4 | internal error |

## Proxy

Proxy variables of the environment (`HTTPS_PROXY` and others) are ignored: an address can contain your key, and a proxy that somebody
set for another purpose should not see where it goes. A server that reaches the internet only through a proxy needs this in
`/etc/imvscan/imvscan.toml`:

```toml
[update]
proxy = "http://proxy.example.net:3128"
```

The proxy passes the encrypted connection on. A proxy that opens it is refused, unless its certificate is among those of this system.
A name and a password for the proxy are not supported.

## Several servers

Whether one subscription may be used on several servers is decided by your terms. Each server that downloads sends its own requests.

## Go back

`imvscan signatures rollback` activates the generation before. It stays active until you run `imvscan signatures compile`. Two earlier generations
are kept. After `--delete-data` the generations with rules of that provider are gone, and a rollback to them is not possible.
