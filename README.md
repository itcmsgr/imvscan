# iMVScan — Intelligent Malware & Virus Scanner

[![Version](https://img.shields.io/github/v/release/itcmsgr/imvscan?include_prereleases&label=version&color=blue)](https://github.com/itcmsgr/imvscan/releases)
[![License: MPL 2.0](https://img.shields.io/badge/License-MPL%202.0-brightgreen.svg)](https://github.com/itcmsgr/imvscan/blob/main/LICENSE)
[![Build: Rust](https://img.shields.io/badge/Build-Rust%202024-b7410e?logo=rust)](https://github.com/itcmsgr/imvscan/blob/main/Cargo.toml)
[![Packages](https://img.shields.io/badge/packages-DEB%20%7C%20RPM%20%7C%20portable-blue)](#download)
[![Status: Preview](https://img.shields.io/badge/status-Preview-d97706)](https://github.com/itcmsgr/imvscan/blob/main/docs/releases/0.1.0.md)
[![Downloads](https://img.shields.io/github/downloads/itcmsgr/imvscan/total?label=downloads)](https://github.com/itcmsgr/imvscan/releases)

### CI/CD Status

[![CI](https://github.com/itcmsgr/imvscan/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/itcmsgr/imvscan/actions/workflows/ci.yml)
[![Packages](https://github.com/itcmsgr/imvscan/actions/workflows/packaging.yml/badge.svg?branch=main)](https://github.com/itcmsgr/imvscan/actions/workflows/packaging.yml)

### Security & Supply Chain

[![CodeQL](https://github.com/itcmsgr/imvscan/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/itcmsgr/imvscan/actions/workflows/codeql.yml)
[![OSV-Scanner](https://github.com/itcmsgr/imvscan/actions/workflows/osv-scanner.yml/badge.svg?branch=main)](https://github.com/itcmsgr/imvscan/actions/workflows/osv-scanner.yml)
[![Semgrep](https://github.com/itcmsgr/imvscan/actions/workflows/semgrep.yml/badge.svg?branch=main)](https://github.com/itcmsgr/imvscan/actions/workflows/semgrep.yml)
[![gitleaks](https://github.com/itcmsgr/imvscan/actions/workflows/gitleaks.yml/badge.svg?branch=main)](https://github.com/itcmsgr/imvscan/actions/workflows/gitleaks.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18583/badge)](https://www.bestpractices.dev/projects/18583)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/itcmsgr/imvscan/badge)](https://scorecard.dev/viewer/?uri=github.com/itcmsgr/imvscan)
[![Security policy](https://img.shields.io/badge/Security-Report%20privately-334155)](https://github.com/itcmsgr/imvscan/security/policy)

---

**An offline malware scanner for Linux web servers.** Run iMVScan against a site directory to find files that match known web shell, backdoor and malware rules. Each report tells you which rules matched, who wrote them and which files the scanner could not inspect.

Use the bundled rules for your first scan. No account, subscription or background service is required. iMVScan is written in Rust and leaves scanned files untouched.

> **Preview for evaluation only.** Review detections before taking action. Known false positives include files from popular WordPress plugins. iMVScan does not quarantine files, block requests or monitor changes in real time.

[Download](#download) · [Known limitations](https://github.com/itcmsgr/imvscan/blob/main/docs/releases/0.1.0.md) · [Report a bug or suggest an idea](https://github.com/itcmsgr/imvscan/issues) · [Report a vulnerability](https://github.com/itcmsgr/imvscan/blob/main/SECURITY.md) · [Community credits](https://github.com/itcmsgr/imvscan/blob/main/CREDITS.md)

## Download

These links always give the latest release. Pick your distribution:

| Distribution | Version | Package | Tested |
|---|---|---|---|
| Ubuntu | 26.04 LTS | [imvscan-amd64.deb](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-amd64.deb) | runs, package test in progress |
| Ubuntu | 24.04 LTS | [imvscan-amd64.deb](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-amd64.deb) | yes |
| Ubuntu | 22.04 LTS | [imvscan-amd64.deb](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-amd64.deb) | runs, package test in progress |
| Debian | 13 | [imvscan-amd64.deb](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-amd64.deb) | runs, package test in progress |
| Debian | 12 | [imvscan-amd64.deb](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-amd64.deb) | yes |
| Red Hat Enterprise Linux | 10 | [imvscan-x86_64.rpm](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm) | runs, package test in progress |
| Red Hat Enterprise Linux | 9 | [imvscan-x86_64.rpm](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm) | runs, package test in progress |
| Rocky Linux | 10 | [imvscan-x86_64.rpm](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm) | runs, package test in progress |
| Rocky Linux | 9 | [imvscan-x86_64.rpm](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm) | yes |
| AlmaLinux | 10 | [imvscan-x86_64.rpm](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm) | yes |
| AlmaLinux | 9 | [imvscan-x86_64.rpm](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm) | runs, package test in progress |
| SUSE Linux Enterprise Server | 16.0 | [imvscan-x86_64.rpm](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm) | runs, package test in progress |
| SUSE Linux Enterprise Server | 15 SP7 | [imvscan-x86_64.rpm](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm) | runs, package test in progress |
| openSUSE Leap | 16.0 | [imvscan-x86_64.rpm](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm) | runs, package test in progress |
| openSUSE Leap | 15.6 | [imvscan-x86_64.rpm](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm) | yes |
| Other Linux x86_64 | kernel 5.14 or newer | [imvscan-linux-x86_64.tar.gz](https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-linux-x86_64.tar.gz) | runs without installation |

"yes" means that installation, upgrade and removal were tested in a container of that distribution. "runs, package test
in progress" means that the packaged program starts and scans with the system libraries of that version; the automatic
installation tests are being added. iMVScan is under active development, see the [roadmap](https://github.com/itcmsgr/imvscan/blob/main/docs/ROADMAP.md).

## Install

**Debian, Ubuntu**

```sh
curl -fLO https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-amd64.deb
sudo apt install ./imvscan-amd64.deb
```

**Red Hat Enterprise Linux, Rocky Linux, AlmaLinux**

```sh
curl -fLO https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm
sudo dnf install ./imvscan-x86_64.rpm
```

**SUSE Linux Enterprise Server, openSUSE Leap**

```sh
curl -fLO https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-x86_64.rpm
sudo zypper install --allow-unsigned-rpm ./imvscan-x86_64.rpm
```

**Check the download (recommended, before you install)**

```sh
curl -fLO https://github.com/itcmsgr/imvscan/releases/latest/download/SHA256SUMS-latest
sha256sum --check --ignore-missing SHA256SUMS-latest
```

The file that you downloaded must show `OK`. The packages and the checksum list are not signed yet: the comparison finds
a damaged download, but it does not prove who published it.

## First scan

The installer prepares the bundled rules. Replace `/var/www` with the directory you want to inspect.

```sh
sudo imvscan doctor
sudo imvscan signatures status
sudo imvscan scan --format human /var/www
```

### Portable first scan

Replace `/var/www` with a directory that you can read. The first scan prepares the rules, so run `doctor` after it.

```sh
curl -fLO https://github.com/itcmsgr/imvscan/releases/latest/download/imvscan-linux-x86_64.tar.gz
mkdir imvscan && tar -xzf imvscan-linux-x86_64.tar.gz -C imvscan --strip-components=1
cd imvscan
./usr/bin/imvscan --root "$PWD" scan --format human /var/www
./usr/bin/imvscan --root "$PWD" doctor
```

## Read the result

Check both the findings and the coverage. A detection can coexist with skipped files. A scan with no matches cannot establish that the system is clean.

| Exit | Meaning | Next step |
|---|---|---|
| 0 | Scan complete, no matches | Check the active rules and scope before drawing conclusions. |
| 1 | Detection | Review the file, rule, author and coverage. Check [known false positives](https://github.com/itcmsgr/imvscan/blob/main/docs/operations/DETECTION_RULES.md). |
| 2 | Incomplete scan without a detection | Investigate skipped or unreadable files and limits. |
| 3 | Configuration or usage error | Check the command and configuration. |
| 4 | Internal failure | Preserve diagnostics and review [reporting guidance](https://github.com/itcmsgr/imvscan/blob/main/SECURITY.md). |

The scanner does not unpack archives. Rules skip files larger than 8 MiB by default. Repeated scans can reuse results for unchanged files. Use `--full` for a full rescan.

## Detection rules and updates

The Preview ships 35 files from [signature-base](https://github.com/Neo23x0/signature-base), with 875 rules and 874 active by default. One rule is suppressed because it matches legitimate software. Updates arrive with new iMVScan packages. The scanner does not download signatures or upload your files.

You can supply local YARA rules or import supported files you are authorized to use. Optional providers are disabled by default. This Preview cannot read ClamAV CVD or CLD databases or execute LDB logical signatures.

```sh
sudo imvscan feeds list
sudo imvscan report latest
sudo imvscan report coverage
imvscan help --all
```

## Engineering and security

The [CI workflow](https://github.com/itcmsgr/imvscan/blob/main/.github/workflows/ci.yml) checks quality, tests and security policy. The [packaging workflow](https://github.com/itcmsgr/imvscan/blob/main/.github/workflows/packaging.yml) exercises installation, upgrade, removal, disk-full handling and reproducible builds. See [local validation](https://github.com/itcmsgr/imvscan/blob/main/docs/development/VALIDATION.md) before contributing.

## Contributors and credits

**Antonios Voulvoulis / ITCMS** founded iMVScan and leads its architecture and maintenance. He reviews changes and makes the final security and release decisions.

| AI engineering assistance | Contribution |
|---|---|
| ChatGPT (OpenAI) | Architecture and security review, detection strategy, documentation, CI design and release checks |
| Claude / Claude Code (Anthropic) | Rust implementation, debugging, test automation, packaging and rule evaluation |

The scanner runs locally without AI or machine learning. Our [development policy](https://github.com/itcmsgr/imvscan/blob/main/AI_ASSISTED_DEVELOPMENT.md) explains how we record assistance and review contributions.

### Community acknowledgements

The people who publish detection rules, maintain libraries and share research make the first offline scan possible. We thank them for their work and name the rule author alongside each match. [Meet the projects and contributors](https://github.com/itcmsgr/imvscan/blob/main/CREDITS.md).

## Documentation

| I want to… | Start here |
|---|---|
| Understand a finding | [Detection rules and false positives](https://github.com/itcmsgr/imvscan/blob/main/docs/operations/DETECTION_RULES.md) · [Exit codes](https://github.com/itcmsgr/imvscan/blob/main/docs/reference/exit-codes.md) |
| Configure a scan | [Commands](https://github.com/itcmsgr/imvscan/blob/main/docs/reference/cli.md) · [Configuration](https://github.com/itcmsgr/imvscan/blob/main/docs/reference/config.md) · [Providers](https://github.com/itcmsgr/imvscan/blob/main/docs/feeds/PROVIDERS.md) |
| Evaluate deployment | [Architecture](https://github.com/itcmsgr/imvscan/blob/main/docs/ARCHITECTURE.md) · [Compatibility](https://github.com/itcmsgr/imvscan/blob/main/docs/compat/COMPATIBILITY_MATRIX.md) · [Monitoring](https://github.com/itcmsgr/imvscan/blob/main/docs/operations/MONITORING.md) |
| Follow development | [Roadmap](https://github.com/itcmsgr/imvscan/blob/main/docs/ROADMAP.md) · [Contributing](https://github.com/itcmsgr/imvscan/blob/main/CONTRIBUTING.md) · [Engineering decisions](https://github.com/itcmsgr/imvscan/blob/main/docs/IDS.md) |
| Review attribution | [Community credits](https://github.com/itcmsgr/imvscan/blob/main/CREDITS.md) · [Third-party licenses](https://github.com/itcmsgr/imvscan/blob/main/THIRD_PARTY_LICENSES.txt) |

## License

iMVScan is released under the [Mozilla Public License 2.0](https://github.com/itcmsgr/imvscan/blob/main/LICENSE). Third-party libraries and rules retain their own licenses. See [detection rule terms](https://github.com/itcmsgr/imvscan/blob/main/docs/operations/DETECTION_RULES.md) and [third-party notices](https://github.com/itcmsgr/imvscan/blob/main/THIRD_PARTY_NOTICES.md).

Trademark clearance is pending. iMVScan is independent of Cisco/ClamAV, R-fx Networks and the rule authors. No endorsement is implied.
