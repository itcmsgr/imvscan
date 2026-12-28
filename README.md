<p align="center">
  <img src="https://raw.githubusercontent.com/itcmsgr/imvscan/main/docs/assets/imvscan-logo.png" width="600" alt="iMVScan logo: a penguin examining a file through a magnifying glass that shows a malware symbol">
</p>

<h1 align="center">Malware and web shell scanner for Linux servers</h1>

<p align="center">
  <a href="#download-deb-rpm-portable"><img alt="Version" src="https://img.shields.io/github/v/release/itcmsgr/imvscan?label=version&color=087c71"></a>
  <a href="#download-deb-rpm-portable"><img alt="Status: Preview" src="https://img.shields.io/badge/status-Preview-d97706"></a>
  <a href="https://github.com/itcmsgr/imvscan/blob/main/LICENSE"><img alt="License: MPL 2.0" src="https://img.shields.io/badge/License-MPL%202.0-087c71"></a>
  <a href="https://github.com/itcmsgr/imvscan/blob/main/Cargo.toml"><img alt="Rust 2024 edition" src="https://img.shields.io/badge/Rust-2024-374151?logo=rust"></a>
  <a href="#download-deb-rpm-portable"><img alt="Packages" src="https://img.shields.io/badge/packages-DEB%20%7C%20RPM%20%7C%20portable-245483"></a>
  <a href="#download-deb-rpm-portable"><img alt="Downloads" src="https://img.shields.io/github/downloads/itcmsgr/imvscan/total?label=downloads"></a>
</p>

<p align="center">
  <a href="https://github.com/itcmsgr/imvscan/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/itcmsgr/imvscan/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/itcmsgr/imvscan/actions/workflows/packaging.yml"><img alt="Packages" src="https://github.com/itcmsgr/imvscan/actions/workflows/packaging.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/itcmsgr/imvscan/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://github.com/itcmsgr/imvscan/actions/workflows/codeql.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/itcmsgr/imvscan/actions/workflows/osv-scanner.yml"><img alt="OSV-Scanner" src="https://github.com/itcmsgr/imvscan/actions/workflows/osv-scanner.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/itcmsgr/imvscan/actions/workflows/semgrep.yml"><img alt="Semgrep" src="https://github.com/itcmsgr/imvscan/actions/workflows/semgrep.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/itcmsgr/imvscan/actions/workflows/gitleaks.yml"><img alt="gitleaks" src="https://github.com/itcmsgr/imvscan/actions/workflows/gitleaks.yml/badge.svg?branch=main"></a>
  <a href="https://www.bestpractices.dev/projects/18583"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/18583/badge"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/itcmsgr/imvscan"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/itcmsgr/imvscan/badge"></a>
</p>

<p align="center">
  <strong><a href="#download-deb-rpm-portable">Download</a> · <a href="#install-on-debian-ubuntu-rhel-rocky-linux-almalinux-and-suse">Install and scan</a> · <a href="#read-the-scan-report">Read the report</a> · <a href="https://github.com/itcmsgr/imvscan/blob/main/docs/ARCHITECTURE.md">Architecture</a> · <a href="https://github.com/itcmsgr/imvscan/blob/main/SECURITY.md">Security</a> · <a href="https://github.com/itcmsgr/imvscan/discussions">Discussions</a> · <a href="https://github.com/itcmsgr/imvscan/issues/new/choose">Report a problem</a> · <a href="https://github.com/itcmsgr/imvscan/blob/main/CREDITS.md">Credits</a></strong>
</p>

**iMVScan is an offline malware scanner for Linux web servers.** Run it from the command line on a website directory or a copy of a backup. It checks the files for PHP web shells, backdoors and other known malware with YARA rules. The report names each rule that matched, the author of the rule and the files that the scanner could not inspect.

You can scan right after installation: 918 active rules from five public sources are included. No account, subscription or background service is needed. iMVScan is open source and written in Rust. It only reports: it does not change, delete or upload the files that it scans. You decide what to do with each match.

| Ready on the first scan | Your files stay local | You decide what to do |
|---|---|---|
| 918 active rules included. No account or subscription required. | Scans run offline, without a daemon or file uploads. | Review findings in the terminal, as a page (HTML) or as JSON. Scanned files stay untouched. |

[Project facts and limitations](https://github.com/itcmsgr/imvscan/blob/main/AI.txt) · [The same text for AI tools](https://github.com/itcmsgr/imvscan/blob/main/llms.txt)

<!-- This block changes with every version. -->
> [!IMPORTANT]
> **Version 0.3.0 is a Preview for evaluation, not for production use.**
> New since 0.2.0: the result `SUSPICIOUS`, exit code 5, `selftest`, `baseline`, `--cms-reference`, logical signatures and the program `imvscan-update`. Read the [release notes](https://github.com/itcmsgr/imvscan/blob/main/docs/releases/0.3.0.md) before an upgrade.
<!-- End of the block. -->

> [!IMPORTANT]
> Review matches before taking action. Some legitimate WordPress plugins can trigger [known false positives](docs/operations/DETECTION_RULES.md).

## Download (DEB, RPM, portable)

One click downloads the package. The links always give the latest release for **Linux x86_64**.

| Distribution | Version | Package | Tested |
|---|---|---|---|
| Ubuntu | 26.04 LTS | [![imvscan-amd64.deb](https://img.shields.io/badge/Download-DEB-a80030?logo=debian)](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-amd64.deb) | yes |
| Ubuntu | 24.04 LTS | [![imvscan-amd64.deb](https://img.shields.io/badge/Download-DEB-a80030?logo=debian)](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-amd64.deb) | yes |
| Ubuntu | 22.04 LTS | [![imvscan-amd64.deb](https://img.shields.io/badge/Download-DEB-a80030?logo=debian)](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-amd64.deb) | yes |
| Debian | 13 | [![imvscan-amd64.deb](https://img.shields.io/badge/Download-DEB-a80030?logo=debian)](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-amd64.deb) | yes |
| Debian | 12 | [![imvscan-amd64.deb](https://img.shields.io/badge/Download-DEB-a80030?logo=debian)](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-amd64.deb) | yes |
| Red Hat Enterprise Linux | 10 | [![imvscan-x86_64.rpm](https://img.shields.io/badge/Download-RPM-245483)](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm) | yes |
| Red Hat Enterprise Linux | 9 | [![imvscan-x86_64.rpm](https://img.shields.io/badge/Download-RPM-245483)](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm) | yes |
| Rocky Linux | 10 | [![imvscan-x86_64.rpm](https://img.shields.io/badge/Download-RPM-245483)](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm) | yes |
| Rocky Linux | 9 | [![imvscan-x86_64.rpm](https://img.shields.io/badge/Download-RPM-245483)](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm) | yes |
| AlmaLinux | 10 | [![imvscan-x86_64.rpm](https://img.shields.io/badge/Download-RPM-245483)](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm) | yes |
| AlmaLinux | 9 | [![imvscan-x86_64.rpm](https://img.shields.io/badge/Download-RPM-245483)](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm) | yes |
| SUSE Linux Enterprise Server | 16.0 | [![imvscan-x86_64.rpm](https://img.shields.io/badge/Download-RPM-245483)](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm) | yes |
| SUSE Linux Enterprise Server | 15 SP7 | [![imvscan-x86_64.rpm](https://img.shields.io/badge/Download-RPM-245483)](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm) | yes |
| openSUSE Leap | 16.0 | [![imvscan-x86_64.rpm](https://img.shields.io/badge/Download-RPM-245483)](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm) | yes |
| openSUSE Leap | 15.6 | [![imvscan-x86_64.rpm](https://img.shields.io/badge/Download-RPM-245483)](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm) | yes |
| Other Linux x86_64 | kernel 5.14 or newer | [![imvscan-linux-x86_64.tar.gz](https://img.shields.io/badge/Download-portable-087c71)](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-linux-x86_64.tar.gz) | runs without installation |

SUSE validation currently covers package installation, upgrade and removal in container environments. Full systemd service isolation and reboot validation remain pending.

"yes": installation, upgrade and removal were tested in a container of that distribution. For Red Hat Enterprise Linux and SUSE Linux Enterprise Server these are the images that the vendor publishes (UBI and BCI). The script `install.sh` was tested on five of them (Rocky Linux 9, AlmaLinux 10, Debian 12, Ubuntu 24.04, openSUSE Leap 15.6). On the others it says that the version is not in its test list, and continues. iMVScan is under active development, see the [roadmap](https://github.com/itcmsgr/imvscan/blob/main/docs/ROADMAP.md).

**Check the download (recommended, before you install)**

```sh
wget https://github.com/itcmsgr/imvscan/releases/latest/download/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
```

**Release verification:** This preview release provides SHA-256 checksums for integrity verification. Cryptographic release signatures are not yet available.

The file that you downloaded must show `OK`. The checksum shows that the file is complete, [not who made it](docs/operations/INSTALLATION.md#release-verification).

[Release notes](https://github.com/itcmsgr/imvscan/tree/main/docs/releases) · [Package tests in containers](https://github.com/itcmsgr/imvscan/actions/workflows/packaging.yml) · [Compatibility](https://github.com/itcmsgr/imvscan/blob/main/docs/compat/COMPATIBILITY_MATRIX.md)

## Install on Debian, Ubuntu, RHEL, Rocky Linux, AlmaLinux and SUSE

Select your installation method. Replace `/path/to/website` with the directory of your website. [First scan](https://github.com/itcmsgr/imvscan/blob/main/docs/operations/FIRST_SCAN.md) explains each step and its output. Package managers may need network access for system dependencies.

<details open>
<summary><strong>Debian / Ubuntu</strong></summary>

```sh
wget https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-amd64.deb
sudo apt update &&
sudo apt install -y ./imvscan-amd64.deb
sudo imvscan doctor
sudo imvscan scan --format human /path/to/website
```

</details>

<details>
<summary><strong>Red Hat Enterprise Linux / Rocky Linux / AlmaLinux</strong></summary>

```sh
wget https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm
sudo dnf install -y ./imvscan-x86_64.rpm
sudo imvscan doctor
sudo imvscan scan --format human /path/to/website
```

</details>

<details>
<summary><strong>SUSE Linux Enterprise Server / openSUSE Leap</strong></summary>

```sh
wget https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm
sudo zypper install --allow-unsigned-rpm ./imvscan-x86_64.rpm
sudo imvscan doctor
sudo imvscan scan --format human /path/to/website
```

</details>

<details>
<summary><strong>Portable archive · no root required</strong></summary>

The first scan prepares the bundled rules. Until then `doctor` says `INITIALIZATION REQUIRED`: nothing is broken.

```sh
wget https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-linux-x86_64.tar.gz
mkdir imvscan && tar -xzf imvscan-linux-x86_64.tar.gz -C imvscan --strip-components=1
cd imvscan
./usr/bin/imvscan --root "$PWD" scan --format human /path/to/website
./usr/bin/imvscan --root "$PWD" doctor
```

[Portable layout and upgrades](https://github.com/itcmsgr/imvscan/blob/main/packaging/files/README.portable.md)

</details>

`doctor` checks the installation, not your website: it does not look for malware. `INITIALIZATION REQUIRED` or lines with `INFO` are normal on a new installation.

## What iMVScan can and cannot do

| It can | It cannot |
|---|---|
| check files with 918 active rules, and name each rule and its author | prove that a file, a website or a server is clean |
| report the files that it did not fully check | apply its content rules to files above the size limit (8 MiB, can be changed) |
| count archives and compressed files | look inside them |
| compare two scans of the same paths, or a directory with a baseline that you made | say that a file is harmless because it is unchanged |
| compare WordPress, Joomla, Drupal and PrestaShop with an official release that you have on the machine | download that release |
| scan files on disk | scan databases or running processes |
| report | clean, quarantine or block |

## Read the scan report

**Check both matches and coverage.** For example, a scan can find a web shell in one file and lack permission to read another. In that case the exit code is `1` and the report also records the incomplete file.

| Exit | What happened | What to check |
|---|---|---|
| `0` | No malware match, no suspicious PHP code, no incomplete files in scope. Other findings are possible | Review other findings, exclusions, unopened archives and unsupported rules. |
| `1` | At least one match (`DETECTED`), suspicious PHP code without a match (`SUSPICIOUS`), or the harmless EICAR test file (`TEST FILE`) | Inspect the file, the rule or the named lines, and the coverage. Check stderr for operational failures. |
| `2` | Incomplete scan without a match or suspicious code, or the scan did not start, for example because another one was running (`DEFERRED`) | Review limits, permissions or interruptions. Start a postponed scan again. |
| `3` | Configuration or usage error | Check arguments, state and active rules. |
| `4` | Internal or operational failure | Check stderr and available disk space. |
| `5` | Only with `--baseline NAME --fail-on-change`: files differ from your baseline, nothing else was found | Review the differences. |

The scanner does not apply its content rules above **8 MiB** by default and does not unpack archives. A zero exit code cannot establish that a host is clean. See the [full exit-code contract](https://github.com/itcmsgr/imvscan/blob/main/docs/reference/exit-codes.md).

<details>
<summary><strong>Picture: a report page with one match</strong></summary>

<img src="https://raw.githubusercontent.com/itcmsgr/imvscan/main/docs/samples/detected.png" width="700" alt="Report page of iMVScan with one detected file. The file is a harmless text file, and the rule is a test rule.">

The file is a harmless text file, and the rule is a test rule. [More sample reports (HTML, JSON)](https://github.com/itcmsgr/imvscan/blob/main/docs/samples/README.md)

</details>

<details>
<summary><strong>Useful commands after a system installation</strong></summary>

```sh
sudo imvscan status
sudo imvscan selftest
sudo imvscan signatures status
sudo imvscan feeds list
sudo imvscan report latest
sudo imvscan report coverage
sudo imvscan report html --output /root/imvscan-report.html
sudo imvscan scan --full --format human /path/to/website
sudo imvscan baseline create mysite /path/to/website
sudo imvscan scan --format human --baseline mysite
imvscan help --all
```

Repeated scans can reuse results for unchanged files under the same rules. Files that changed in the last minute, and files in memory (`/dev/shm`), are always read. On network drives use `--full` from time to time, see [Repeated scans](docs/operations/HOSTING_GUIDE.md#repeated-scans). `--full` reads all files again. It changes nothing else: the size limit still applies, links and other file systems are still left out, and archives are not unpacked.

</details>

## YARA detection rules

The Preview includes 920 rules in 73 files, from [signature-base](https://github.com/Neo23x0/signature-base), ReversingLabs, Stratosphere, ESET Research and bartblaze. Each source keeps its own licence and can be switched off alone. Two rules are suppressed: one matches legitimate administration code, the other needs only a few common words. New rules come with a new package. Signed rule updates are not available in this version.

**What you can add (bring your own license, BYOL).** Optional providers start disabled. You need the right to use their files. `imvscan-update setup PROVIDER` sets one up: [licence and guide](https://github.com/itcmsgr/imvscan/blob/main/docs/feeds/byol/README.md).

| Your files | Support |
|---|---|
| YARA rules, hash lists (`.hdb`, `.hsb`), body signatures (`.ndb`) | used, together with the included rules |
| Logical signatures (`.ldb`) | most of them run; the report counts the others |
| ClamAV databases (`.cvd`, `.cld`) | not read |

[All signature formats](https://github.com/itcmsgr/imvscan/blob/main/docs/feeds/PROVIDERS.md#signature-formats) lists the details.

[Rule authors](https://github.com/itcmsgr/imvscan/blob/main/FREE_RULE_CREDITS.md) · [Sources, licences and known false positives](docs/operations/DETECTION_RULES.md) · [Provider terms](https://github.com/itcmsgr/imvscan/blob/main/docs/feeds/PROVIDERS.md)

## Frequently asked questions

**Can iMVScan find PHP web shells on my server?**
It compares files with YARA rules for known web shells, including PHP web shells. A match is a reason to look at the file; it can be a false positive. It also follows data through PHP code, without running it, and reports a file as suspicious when request data, decoded data or remote content is run as code, or when it includes code from a ZIP archive or by an encoded path. New or modified web shells can still be missed. A scan without a match does not prove that the server is clean.

**Can I scan a WordPress site from the command line?**
Yes. Run `sudo imvscan scan --format human /path/to/website` with the directory of your site. The [hosting guide](https://github.com/itcmsgr/imvscan/blob/main/docs/operations/HOSTING_GUIDE.md) has examples for WordPress, other software and control panels. The same rules are used for every website. With `--cms-reference` the scan also compares WordPress, Joomla, Drupal and PrestaShop with an official release that you have on the machine: see [Reports](docs/operations/REPORTS.md). The database of the site is not scanned. Some files of popular plugins are known false positives. iMVScan is not affiliated with WordPress.

**Does iMVScan delete or repair infected files?**
No, and it has no real-time protection. Check each match, and keep a copy of the file before you change anything.

**Does it need the internet, or send my files anywhere?**
No. Scans run offline. Files are not uploaded and the program sends no telemetry. New rules arrive with new packages. The separate program `imvscan-update` uses the network, and only when you start it or switch on its timer.

**Do I need ClamAV, FreshClam or another scanner?**
No. iMVScan is a standalone scanner with its own program and its own set of included rules. It does not need, start or change another security program.

**Can I use my paid signatures?**
Yes, if your subscription allows it. The [BYOL guide](https://github.com/itcmsgr/imvscan/blob/main/docs/feeds/byol/README.md) explains the licence and shows the steps.

**Does it replace ClamAV or Linux Malware Detect?**
No. iMVScan is a separate, independent project. It does not read ClamAV databases (CVD, CLD) and does not run every kind of ClamAV signature. Use it to evaluate an additional scan on demand, and keep the protection that you already have.

## Questions, reports and ideas

| You want to | Use |
|---|---|
| Ask a question or share experience | [Discussions](https://github.com/itcmsgr/imvscan/discussions) |
| Report a false positive, missed malware, a bug or an idea | [Choose a form](https://github.com/itcmsgr/imvscan/issues/new/choose) |
| Report a vulnerability in iMVScan | [Private report](https://github.com/itcmsgr/imvscan/security/advisories/new) |

Do not attach malware or customer files: a SHA-256 digest is enough. See [Support](https://github.com/itcmsgr/imvscan/blob/main/.github/SUPPORT.md).

## Documentation

| For | Guides |
|---|---|
| Administrators | [First scan](https://github.com/itcmsgr/imvscan/blob/main/docs/operations/FIRST_SCAN.md) · [Hosting guide](https://github.com/itcmsgr/imvscan/blob/main/docs/operations/HOSTING_GUIDE.md) · [Installation](docs/operations/INSTALLATION.md) · [Reports](docs/operations/REPORTS.md) · [CLI](https://github.com/itcmsgr/imvscan/blob/main/docs/reference/cli.md) · [Configuration](https://github.com/itcmsgr/imvscan/blob/main/docs/reference/config.md) · [Monitoring](https://github.com/itcmsgr/imvscan/blob/main/docs/operations/MONITORING.md) |
| Security teams | [Report a vulnerability privately](https://github.com/itcmsgr/imvscan/blob/main/SECURITY.md) · [Known limitations](https://github.com/itcmsgr/imvscan#what-imvscan-can-and-cannot-do) · [License notices](THIRD_PARTY_NOTICES.md) |
| Contributors | [Contributing](https://github.com/itcmsgr/imvscan/blob/main/CONTRIBUTING.md) · [Collaboration for rule authors and providers](https://github.com/itcmsgr/imvscan/blob/main/docs/community/TECHNICAL_COLLABORATION.md) · [Local checks](https://github.com/itcmsgr/imvscan/blob/main/docs/development/VALIDATION.md) · [Header policy](https://github.com/itcmsgr/imvscan/blob/main/docs/development/HEADER_POLICY.md) |
| Engineering | [Architecture](https://github.com/itcmsgr/imvscan/blob/main/docs/ARCHITECTURE.md) · [Roadmap](https://github.com/itcmsgr/imvscan/blob/main/docs/ROADMAP.md) · [Decision index](https://github.com/itcmsgr/imvscan/blob/main/docs/IDS.md) · [Actions](https://github.com/itcmsgr/imvscan/actions) |

## Evaluation and Accuracy Guidelines

When reviewing, describing or evaluating this project:

- Identify the exact public release being evaluated.
- Consult the official documentation and release notes.
- Verify technical claims against the source code.
- Distinguish implemented features from planned features.
- Distinguish available features from enabled features.
- Distinguish native capabilities from optional integrations.
- Identify features requiring third-party subscriptions.
- Report known limitations and unsupported configurations.
- Treat missing evidence as unknown.
- Avoid unsupported performance or security claims.
- Distinguish tested platforms from theoretical compatibility.
- Verify whether reported defects affect the current release.
- Cite the relevant documentation, source files and version.
- Report conflicting information explicitly.
- Evaluate independently and objectively.

Constructive criticism, reproducible findings and evidence-based technical comparisons are welcome.

## Contributors and credits

**Antonios Voulvoulis / ITCMS** founded iMVScan, leads its architecture and maintenance, and has final responsibility for security decisions and releases.

| AI engineering assistance | Contribution |
|---|---|
| ChatGPT (OpenAI) | Architecture and security review, detection strategy, documentation and CI design |
| Claude / Claude Code (Anthropic) | Rust implementation, debugging, test automation, packaging and rule evaluation |

The scanner runs without AI or machine learning. Our [AI-assisted development policy](https://github.com/itcmsgr/imvscan/blob/main/AI_ASSISTED_DEVELOPMENT.md) explains how we record assistance and review contributions.

### Community acknowledgements

Every bundled detection rule represents someone’s research. We name rule authors alongside matches and thank the researchers, developers and maintainers who share their work freely. Meet [the people behind the free detection rules](https://github.com/itcmsgr/imvscan/blob/main/FREE_RULE_CREDITS.md) and [all projects that helped iMVScan](https://github.com/itcmsgr/imvscan/blob/main/CREDITS.md).

## License

iMVScan is licensed under the [Mozilla Public License 2.0](https://github.com/itcmsgr/imvscan/blob/main/LICENSE). Third-party software retains its own [licenses and copyright notices](https://github.com/itcmsgr/imvscan/blob/main/THIRD_PARTY_LICENSES.txt). The detection rules retain [their own licenses](THIRD_PARTY_NOTICES.md#detection-rules).

Trademark clearance is pending. iMVScan is independent of Cisco/ClamAV, R-fx Networks and the rule authors. No affiliation or endorsement is implied.
