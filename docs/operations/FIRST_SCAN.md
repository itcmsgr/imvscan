<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# First scan

Five steps from the download to a saved report, for iMVScan 0.2.0. iMVScan only reads and reports: it changes no file of your website.

You need a Linux server with x86_64 and the path of one website directory. The examples use `/path/to/website`: replace it with your own
directory. [Hosting guide](HOSTING_GUIDE.md) shows where common control panels keep websites.

The outputs on this page are real. They come from the portable archive of version 0.2.0 in `/var/tmp/imvscan`, run by an ordinary user. The scanned
directory `/var/tmp/example` has two small harmless files. `...` marks lines that are left out. After an installation from a package,
paths and some lines are different.

| | DEB or RPM | Portable archive |
|---|---|---|
| Needs root | yes | no |
| Order of the steps | 1, 2, 3, 4, 5 | 1, 3, 2, 4, 5: the first scan prepares the rules |
| Start of each command | `sudo imvscan` | `./usr/bin/imvscan --root "$PWD"`, in the directory of the archive |

## 1. Install

The commands for [each distribution](https://github.com/itcmsgr/imvscan#install-on-debian-ubuntu-rhel-rocky-linux-almalinux-and-suse) are in the README.
Check the download with `SHA256SUMS` first, as described there. To see if the program starts:

```sh
sudo imvscan version                             # DEB or RPM
./usr/bin/imvscan --root "$PWD" version          # portable archive
```

- **Meaning:** the packages also prepare the detection rules on your server. The portable archive does this in the first scan.
- **It is a problem when** the package manager ends with an error, or when the installation prints a warning that the rules were not activated.
- **Next:** for a warning about the rules, run `sudo imvscan signatures compile`. For other errors, see
  [If it fails](INSTALLATION.md#if-it-fails). With the portable archive, go to step 3 now.

## 2. Check the installation

```sh
sudo imvscan doctor                              # DEB or RPM
./usr/bin/imvscan --root "$PWD" doctor           # portable archive, after the first scan
```

Output, after the first scan:

```text
...
[WARN ] memory_budget            limits.memory_budget_mib = 0 (no budget enforced)
...
[OK   ] signature_generation     000001: manifest and 67 source(s) present with their recorded sizes (1169321 bytes not read); digests NOT verified in this run (--full-verify)
...
Doctor     : WARN
```

- **Meaning:** `doctor` checks the program, its directories and its rules. It does not look for malware. The last line is the result.
- **`WARN` is normal on a new installation.** The exit code is then 0.
- **`FAIL` is a problem** (exit code 3), except in the portable archive before the first scan.

| Line | Reason | What to do |
|---|---|---|
| `WARN` `memory_budget` | no memory limit is set | nothing |
| `WARN` `state_database`, `metrics_snapshot` | there was no scan yet | nothing; run the first scan |
| `WARN` `privilege` | you are not root | nothing, if your user can read the website |
| `FAIL` `signature_generation` | the rules are not prepared | portable: run the first scan. DEB or RPM: `sudo imvscan signatures compile` |
| any other `FAIL` | the line names it | correct it before you scan |

## 3. Scan one website

```sh
sudo imvscan scan --format human /path/to/website                       # DEB or RPM
./usr/bin/imvscan --root "$PWD" scan --format human /path/to/website    # portable archive
```

Start of the output:

```text
iMVScan 0.2.0 (x86_64, musl, yara=pulley)  — REPORT ONLY

SUMMARY
  Scanned         : /var/tmp/example  (2 files checked)
  Time            : 2026-12-23T18:23:21.951Z to 2026-12-23T18:23:25.829Z
  Result          : No rule matched in the 2 files checked.  [COMPLETE_NO_MATCH, exit 0]
  Needs attention : nothing
  Not checked     : nothing was left out
  Next step       : Nothing to do for the files that were checked
...
```

- **Meaning:** `SUMMARY` answers the main questions. `DETAILS` below it is for later.
- **It is a problem when** `Scanned` shows 0 files, or far fewer files than the website has. The path is then probably wrong.
- **Next:** read the result in step 4.

## 4. Read the result

Look at `Result`, then at `Not checked`.

| Result | Meaning | Next |
|---|---|---|
| `COMPLETE_NO_MATCH`, exit 0 | no rule matched in the checked files. This does not prove that the website is clean | read `Not checked`, then step 5 |
| `DETECTED`, exit 1 | at least one rule matched. It can be a false positive | [After a detection](HOSTING_GUIDE.md#after-a-detection). Do not delete the file yet |
| `INCOMPLETE`, exit 2 | no rule matched, but some files were not fully checked | [After an incomplete scan](HOSTING_GUIDE.md#after-an-incomplete-scan) |

This is the summary of a scan with a match. The file is a harmless text file, and the rule is a test rule that we wrote for it:

```text
SUMMARY
  Scanned         : /var/tmp/example/site1, /var/tmp/example/site2  (5 files checked)
  Time            : 2026-12-23T18:24:12.657Z to 2026-12-23T18:24:14.294Z
  Result          : Suspicious content found: 1 file matched at least one rule.  [DETECTED, exit 1]
  Needs attention : 1 file to review (1 rule match)
  Not checked     : nothing was left out
  Next step       : Review each detected file. iMVScan only reports; it changed nothing. A match is not proof: compare the file with the original of the software or with a backup before you remove it
...
```

A scan with exit code 1 can also have files that were not fully checked. All fields are explained in [Reports](REPORTS.md). [Sample reports](../samples/README.md) show each result as a page and as JSON.

## 5. Save the report as a page

```sh
sudo imvscan report html --output /root/imvscan-report.html                      # DEB or RPM
./usr/bin/imvscan --root "$PWD" report html --output "$PWD/imvscan-report.html"    # portable archive
```

The command prints nothing when it succeeds. The page shows the latest completed scan. Open it in a browser on your own computer.

- **Keep it private.** The page holds paths and digests of detected files. Never save it inside a website directory.
- **Use `--output`.** The file then gets mode 0640: other users cannot read it. With `umask 077` it gets 0600: only its owner can read it.
- **Avoid `report html > file`.** The shell then sets the permissions, and with the usual `umask 022` every user can read the file.
- **It is a problem when** the command ends with `cannot write report`. The directory must exist, and you must be allowed to write in it.

## Then

| Question | Command (DEB or RPM) |
|---|---|
| Which files were not fully checked? | `sudo imvscan report coverage` |
| What changed since the scan before? | `sudo imvscan report compare` |
| Which rule sources are active? | `sudo imvscan report feeds` |
| Which set of compiled rules is active? | `sudo imvscan signatures status` |
| Which providers can be added? | `sudo imvscan feeds list` |

`signatures status` and `feeds list` print JSON in this version. `report compare` needs two scans of the same paths with the same settings.

## Messages that can surprise you

| You see | Explanation |
|---|---|
| A path that does not exist gives "1 file was not fully checked", exit code 2 | Version 0.2.0 counts the missing path as one file. `Not checked` says "1 path missing or not readable". Correct the path and scan again |
| A scan of `/usr` or another system directory is `INCOMPLETE` | Such directories usually have programs above the size limit of 8 MiB. Scan the website directories |
| `report latest`, `report coverage` or `report compare` print `CLEAN` | It means only: no rule matched and no file was incomplete. It is no proof that the files are clean |
| The EICAR test file is not detected | The included rules have no rule for it. It cannot show whether iMVScan works; use `doctor` |
| An RPM upgrade from 0.1.0 warns that `imvscan.toml` was saved as `imvscan.toml.rpmsave` | The upgrade puts your file back at its place. Check that `/etc/imvscan/imvscan.toml` is there. If not, see [Installation](INSTALLATION.md) |
| `Permission denied` for `/etc/imvscan/imvscan.toml` | You started the installed program without `sudo` |
| You cannot delete the directory of the portable archive | iMVScan makes its compiled rules read-only. Run `chmod -R u+w imvscan`, then delete the directory. This also deletes the saved reports |
