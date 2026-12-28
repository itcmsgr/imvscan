<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# First scan

Five steps from the download to a saved report, for iMVScan 0.3.0. iMVScan only reads and reports: it changes no file of your website.

You need a Linux server with x86_64 and the path of one website directory. The examples use `/path/to/website`: replace it with your own
directory. [Hosting guide](HOSTING_GUIDE.md) shows where common control panels keep websites.

The outputs on this page are real. They come from a pre-release build of 0.3.0 in the directory of the portable archive, `/var/tmp/imvscan`, run by an ordinary user. The scanned
directory `/var/tmp/example` has two small harmless files. `...` marks lines that are left out. After an installation from a package,
paths and some lines are different.

| | DEB or RPM | Portable archive |
|---|---|---|
| Needs root | yes | no |
| Order of the steps | 1, 2, 3, 4, 5 | 1, 3, 2, 4, 5: the first scan prepares the rules |
| Start of each command | `sudo imvscan` | `./usr/bin/imvscan --root "$PWD"`, in the directory of the archive |

## 1. Install

The commands for [each distribution](https://github.com/itcmsgr/imvscan#install-on-debian-ubuntu-rhel-rocky-linux-almalinux-and-suse) are in the README.
Check the [checksum](https://github.com/itcmsgr/imvscan#download-deb-rpm-portable) of the download first. To see if the program starts:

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
[INFO ] memory_budget            active generation needs ~53 MiB, a scan with 2 worker(s), files of up to 8388608 bytes and the PHP analysis up to 108 MiB; no memory limit is set (limits.memory_budget_mib = 0)
...
[INFO ] signature_generation     000001: 74 files present with their recorded sizes (rule files and lists of exclusions); their content was not checked
...
Doctor     : READY
...
```

- **74 files:** 73 files with rules and the list of the rules that are switched off.
- **Meaning:** `doctor` checks the program, its directories and its rules. It does not look for malware. The last lines are the result and the next step.
- **`INITIALIZATION REQUIRED` is normal on a new installation.** Nothing is broken: no scan has run yet. The exit code is 0.
- **`WARN` is no failure,** but the line needs attention. The exit code is 0.
- **`FAIL` is a problem** (exit code 3).

| Line | Reason | What to do |
|---|---|---|
| `INFO` `memory_budget` | no memory limit is set | nothing |
| `INFO` `state_database`, `signature_generation`: the content was not checked | `doctor` does only quick checks | nothing; full check: `sudo imvscan report health --full-verify` |
| `INFO` `state_database`, `metrics_snapshot` | there was no scan yet | nothing; run the first scan |
| `INFO` `privilege` | you are not root | nothing, if your user can read the website |
| `INFO` `signature_generation` | portable archive: the rules are not prepared yet | run the first scan |
| `FAIL` `signature_generation` | the rules are missing or damaged | `sudo imvscan signatures compile` |
| any other `FAIL` | the line names it | correct it before you scan |

To test the scanner itself with harmless files of its own: `sudo imvscan selftest`. It reads none of your files, and the last line but one must say
`Selftest   : PASSED`.

## 3. Scan one website

```sh
sudo imvscan scan --format human /path/to/website                       # DEB or RPM
./usr/bin/imvscan --root "$PWD" scan --format human /path/to/website    # portable archive
```

End of the output:

```text
SUMMARY
  Scanned         : /var/tmp/example
  Files           : 2 files checked
  Time            : 2026-12-27 17:59 UTC, took 1 second
  Detected        : 0 files
  Suspicious      : 0 files  (1 file with PHP code analysed)
  Files to review : 0 files
...
  Needs attention : nothing
  Not checked     : compressed or encoded parts that iMVScan does not recognise, for example in PHP archives (phar) and RTF files: not looked into, not counted
  Saved as        : SCAN-1798394344588-4037698; as a page: imvscan report html --output FILE
  Result          : No rule matched in the 2 files checked.  [NO MATCH, exit 0]
  Next step       : Nothing to do for the files that were checked

In these commands imvscan stands for: ./usr/bin/imvscan --root /var/tmp/imvscan
```

- **On a terminal** the first lines say what the scan does. If it takes longer than two seconds, one line shows how many files are checked so far.
- **Meaning:** `SUMMARY` at the end answers the main questions. `DETAILS` above it is for later.
- **It is a problem when** `Files` shows 0 files, or far fewer files than the website has. The path is then probably wrong.
- **Next:** read the result in step 4.

## 4. Read the result

Look at `Result`, then at `Not checked`.

| Result | Meaning | Next |
|---|---|---|
| `NO MATCH`, exit 0 | no malware rule matched in the checked files. Other findings, for example a vulnerable version, have their own part in the report. This does not prove that the website is clean | read `Not checked`, then step 5 |
| `DETECTED`, exit 1 | at least one rule matched. It can be a false positive | [After a detection](HOSTING_GUIDE.md#after-a-detection). Do not delete the file yet |
| `SUSPICIOUS`, exit 1 | no rule matched, but a PHP file runs data from outside or hidden data. Legitimate software can do that too | look at the lines that the report names, then as after a detection |
| `INCOMPLETE`, exit 2 | nothing was found, but some files were not fully checked | [After an incomplete scan](HOSTING_GUIDE.md#after-an-incomplete-scan) |

This is the summary of a scan with a match. The file is a harmless text file, and the rule is a test rule that we wrote for it:

```text
SUMMARY
  Scanned         : /var/tmp/example/site1, /var/tmp/example/site2
  Files           : 5 files checked
  Time            : 2026-12-27 17:59 UTC, took 1 second
  Detected        : 1 file  (1 rule match)
  Suspicious      : 0 files  (2 files with PHP code analysed)
  Files to review : 1 file
...
  Needs attention : 1 file detected (1 rule match)
  Not checked     : compressed or encoded parts that iMVScan does not recognise, for example in PHP archives (phar) and RTF files: not looked into, not counted
  Saved as        : SCAN-1798394346772-4037798; as a page: imvscan report html --output FILE
  Result          : Rules matched in 1 file.  [DETECTED, exit 1]
  Next step       : Review each detected file. iMVScan only reports; it changed nothing. A match is not proof: compare the file with the original of the software or with a backup before you remove it

In these commands imvscan stands for: ./usr/bin/imvscan --root /var/tmp/imvscan
```

A scan with exit code 1 can also have files that were not fully checked. All fields are explained in [Reports](REPORTS.md). [Sample reports](https://github.com/itcmsgr/imvscan/blob/main/docs/samples/README.md) show each result as a page and as JSON.

## 5. Save the report as a page

```sh
sudo imvscan report html --output /root/imvscan-report.html                      # DEB or RPM
./usr/bin/imvscan --root "$PWD" report html --output "$PWD/imvscan-report.html"    # portable archive
```

On a terminal the command says where the page is, for example `Report written to /root/imvscan-report.html (result of the scan: NO MATCH)`. The page shows the latest completed scan. Open it in a browser on your own computer.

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
| The state at a glance | `sudo imvscan status` |

`report compare` needs two scans of the same paths with the same settings.

## Messages that can surprise you

| You see | Explanation |
|---|---|
| `this path does not exist`, exit code 3 | No scan ran. Correct the path. If only one of several paths is missing, the others are scanned and the result is `INCOMPLETE`, exit code 2 |
| A scan of `/usr` or another system directory is `INCOMPLETE` | Such directories usually have programs above the size limit of 8 MiB. Scan the website directories |
| `NO MATCH` in `report latest`, `report coverage` or `report compare` | No rule matched and no file was incomplete. It is no proof that the files are clean |
| `TEST FILE`, exit code 1 | The scan found the harmless EICAR test file and nothing else. It is not counted as malware |
| An RPM upgrade from 0.1.0 warns that `imvscan.toml` was saved as `imvscan.toml.rpmsave` | The upgrade puts your file back at its place and says so. Check that `/etc/imvscan/imvscan.toml` is there. If not, see [Installation](INSTALLATION.md) |
| `Permission denied` for `/etc/imvscan/imvscan.toml` | You started the installed program without `sudo` |
| You cannot delete the directory of the portable archive | iMVScan makes its compiled rules read-only. Run `chmod -R u+w imvscan`, then delete the directory. This also deletes the saved reports |
