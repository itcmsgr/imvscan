<!-- SPDX-License-Identifier: MPL-2.0 -->
# Credits

When others freely share their work and knowledge, we have a responsibility to recognize their
contribution, respect their authorship and give back whenever we can.

This page names the free projects and people whose work helped iMVScan. The order is alphabetical, not by size
or importance. A name here does not mean that the project endorses iMVScan, is affiliated with it or has
certified it.

All authors of the included detection rules are named on their own page:
<https://github.com/itcmsgr/imvscan/blob/main/FREE_RULE_CREDITS.md>.

| Usage | Meaning |
|---|---|
| IN THE PRODUCT | Part of what we distribute |
| FORMAT SUPPORT | We read or write the format; we do not distribute the data |
| EXTERNAL DATA SOURCE | Free data that the administrator can obtain; we do not distribute it |
| BUILD AND TEST | Helps us build, test or compare |
| RESEARCH | We studied or evaluated it; it is not part of the product |

## Malware detection and signature research

| Project | Authors and maintainers | What it gave us | Usage | Licence | Link |
|---|---|---|---|---|---|
| bartblaze Yara-rules | @bartblaze | YARA rules for web shells in image files and trojanised Monero programs, included unmodified in our packages | IN THE PRODUCT | MIT | <https://github.com/bartblaze/Yara-rules> |
| ClamAV | Cisco Talos and contributors | Published signature formats that we read; reference program for our lab tests | FORMAT SUPPORT, BUILD AND TEST | Program: GPL-2.0. Databases: see the provider | <https://www.clamav.net> |
| Detection Rule License | SigmaHQ | The licence text that keeps rule authors visible | IN THE PRODUCT | See the project | <https://github.com/SigmaHQ/Detection-Rule-License> |
| EICAR test file | EICAR | Harmless standard file for testing scanners | BUILD AND TEST | See the project | <https://www.eicar.org> |
| ESET malware-ioc | ESET Research; authors of the included rules: Marc-Etienne M.Léveillé, Olivier Bilodeau and Peter Kálnai | YARA rules for the Linux server malware Mumblehard, Rakos and Onimiki, included unmodified in our packages | IN THE PRODUCT | BSD-2-Clause | <https://github.com/eset/malware-ioc> |
| Linux Malware Detect | Ryan MacDonald, R-fx Networks and contributors | Signature formats for Linux hosting malware | FORMAT SUPPORT | Program: GPL-2.0. Signature data: see the provider | <https://github.com/rfxn/linux-malware-detect> |
| MalwareBazaar | abuse.ch and Spamhaus | Community malware hashes. We ship only a provider description, switched off | EXTERNAL DATA SOURCE | See the provider | <https://bazaar.abuse.ch> |
| Mitigating Web Shells | NSA Cybersecurity and the Australian Signals Directorate. The rule files also contain rules by others, among them FireEye, Tenable and php-malware-finder | Public guidance on finding web shells | RESEARCH | CC0-1.0 for the work of US Government employees. Rules by others: see their sources | <https://github.com/nsacyber/Mitigating-Web-Shells> |
| MITRE ATT&CK | The MITRE Corporation | Common description of web shell techniques | RESEARCH | MITRE ATT&CK terms of use | <https://attack.mitre.org> |
| php-malware-finder | NBS System, Julien Voisin and contributors | Published ideas for recognising obfuscated PHP | RESEARCH | LGPL-3.0 | <https://github.com/jvoisin/php-malware-finder> |
| ReversingLabs YARA rules | ReversingLabs | YARA rules for Linux backdoors, ransomware, wipers and a rootkit, included unmodified in our packages | IN THE PRODUCT | MIT | <https://github.com/reversinglabs/reversinglabs-yara-rules> |
| Sanesecurity | Sanesecurity and its signature authors | Free extra signatures. We ship only a provider description, switched off | EXTERNAL DATA SOURCE | See the provider | <https://sanesecurity.com> |
| signature-base | Florian Roth and the rule authors, among them Arnim Rupp, Jeff Beley, Jonathan Peters, Mandiant, Marius Benthin, Max Altgelt, Nils Kuhnert, RussianPanda and Stefan Molls | YARA rules for web shells and Linux malware, included unmodified in our packages | IN THE PRODUCT | DRL 1.1, except rules that name another licence | <https://github.com/Neo23x0/signature-base> |
| Stratosphere yara-rules | Lisandro Ubiedo (@_lubiedo), Stratosphere | YARA rules for Linux backdoors, bots and miners, included unmodified in our packages, in a directory of their own | IN THE PRODUCT | CC BY-SA 4.0 | <https://github.com/stratosphereips/yara-rules> |
| YARA | Victor M. Alvarez, VirusTotal and contributors | The rule language of the detection community | FORMAT SUPPORT | BSD-3-Clause | <https://github.com/VirusTotal/yara> |
| YARA Forge | YARAHQ | Overview of public YARA rule collections and their licences. We ship only a provider description, switched off | RESEARCH, EXTERNAL DATA SOURCE | GPL-3.0; each rule set keeps its own | <https://github.com/YARAHQ/yara-forge> |

## In the product

| Project | Authors and maintainers | What it gave us | Usage | Licence | Link |
|---|---|---|---|---|---|
| aho-corasick | Andrew Gallant and contributors | Fast search for many patterns at once | IN THE PRODUCT | Unlicense OR MIT | <https://github.com/BurntSushi/aho-corasick> |
| clap, clap_complete, clap_mangen | The clap maintainers and contributors | Command line, shell completion, man pages | IN THE PRODUCT | MIT OR Apache-2.0 | <https://github.com/clap-rs/clap> |
| musl libc | Rich Felker and contributors | C library of the portable build | IN THE PRODUCT | MIT | <https://musl.libc.org> |
| rusqlite | The rusqlite developers | SQLite access from Rust | IN THE PRODUCT | MIT | <https://github.com/rusqlite/rusqlite> |
| Rust | The Rust Project and contributors | Language, compiler and standard library | IN THE PRODUCT, BUILD AND TEST | MIT OR Apache-2.0 | <https://www.rust-lang.org> |
| RustCrypto hashes (md-5, sha1, sha2) | The RustCrypto developers | File hashing | IN THE PRODUCT | MIT OR Apache-2.0 | <https://github.com/RustCrypto/hashes> |
| rustix | Dan Gohman, Jakub Konka and the Bytecode Alliance | Safe access to Linux system calls | IN THE PRODUCT | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | <https://github.com/bytecodealliance/rustix> |
| serde, serde_json | Erick Tryzelaar, David Tolnay and contributors | Structured data and JSON | IN THE PRODUCT | MIT OR Apache-2.0 | <https://github.com/serde-rs> |
| signal-hook | Michal Vaner, Masaki Hara, Thomas Himmelstoss and contributors | Clean stop of a running scan | IN THE PRODUCT | MIT OR Apache-2.0 | <https://github.com/vorner/signal-hook> |
| SQLite | D. Richard Hipp and the SQLite team | Embedded database | IN THE PRODUCT | Public domain | <https://www.sqlite.org> |
| toml | The toml-rs contributors | Configuration files | IN THE PRODUCT | MIT OR Apache-2.0 | <https://github.com/toml-rs/toml> |
| Wasmtime, Cranelift, Pulley | The Bytecode Alliance and contributors | Runs compiled YARA-X rules | IN THE PRODUCT | Apache-2.0 WITH LLVM-exception | <https://github.com/bytecodealliance/wasmtime> |
| YARA-X | Victor M. Alvarez, VirusTotal and contributors | The YARA rule engine | IN THE PRODUCT | BSD-3-Clause | <https://github.com/VirusTotal/yara-x> |

These projects depend on many more. We thank every author of the libraries listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Formats and monitoring

| Project | Authors and maintainers | What it gave us | Usage | Licence | Link |
|---|---|---|---|---|---|
| CycloneDX | OWASP Foundation and contributors | Format of our component list | FORMAT SUPPORT | Apache-2.0 | <https://cyclonedx.org> |
| Grafana | Grafana Labs and contributors | Example dashboard | FORMAT SUPPORT | AGPL-3.0 | <https://grafana.com/oss/grafana> |
| OpenMetrics, Prometheus | The Prometheus authors and contributors | Format of our metrics | FORMAT SUPPORT | Apache-2.0 | <https://prometheus.io> |

## Integrity and file analysis

| Project | Authors and maintainers | What it gave us | Usage | Licence | Link |
|---|---|---|---|---|---|
| Czkawka | Rafał Mikrut and contributors | Ideas for duplicate and storage reports | RESEARCH | See the project | <https://github.com/qarmin/czkawka> |
| Drupal | The Drupal community | Published release checksums, studied for integrity checking | RESEARCH | GPL-2.0-or-later | <https://www.drupal.org> |
| fclones | Piotr Kołaczkowski and contributors | The staged method for finding duplicate files | RESEARCH | MIT | <https://github.com/pkolaczk/fclones> |
| Joomla | Open Source Matters and the Joomla community | Published release checksums, studied for integrity checking | RESEARCH | GPL-2.0-or-later | <https://www.joomla.org> |
| MediaWiki | Wikimedia Foundation and contributors | Signed releases, studied for integrity checking | RESEARCH | GPL-2.0-or-later | <https://www.mediawiki.org> |
| Moodle | Moodle and its community | Published release checksums, studied for integrity checking | RESEARCH | See the project | <https://moodle.org> |
| PrestaShop | The PrestaShop project and community | Published file checksums, studied for integrity checking | RESEARCH | See the project | <https://prestashop-project.org> |
| rmlint | Chris Pahl and contributors | Correct counting of hard links | RESEARCH | GPL-3.0 | <https://github.com/sahib/rmlint> |
| TYPO3 | TYPO3 Association and community | Signed releases, studied for integrity checking | RESEARCH | GPL-2.0-or-later | <https://typo3.org> |
| WordPress.org | The WordPress community | Published checksums of core and plugins, studied for integrity checking | RESEARCH | Software: GPL-2.0-or-later. Checksum service: see the provider | <https://wordpress.org> |

## Build and test

| Project | Authors and maintainers | What it gave us | Usage | Licence | Link |
|---|---|---|---|---|---|
| cargo-audit, RustSec database | The RustSec project | Known vulnerabilities in dependencies | BUILD AND TEST | MIT OR Apache-2.0 | <https://github.com/rustsec/rustsec> |
| cargo-deny | Embark Studios and contributors | Licence and dependency policy | BUILD AND TEST | MIT OR Apache-2.0 | <https://github.com/EmbarkStudios/cargo-deny> |
| cargo-fuzz, libfuzzer-sys | The rust-fuzz contributors | Tests with unexpected input | BUILD AND TEST | MIT OR Apache-2.0 | <https://github.com/rust-fuzz> |
| cargo-llvm-cov | Taiki Endo and contributors | Test coverage | BUILD AND TEST | MIT OR Apache-2.0 | <https://github.com/taiki-e/cargo-llvm-cov> |
| cargo-machete | Benjamin Bouvier and contributors | Finds unused dependencies | BUILD AND TEST | MIT | <https://github.com/bnjbvr/cargo-machete> |
| cargo-zigbuild | The rust-cross contributors | Portable Linux builds | BUILD AND TEST | MIT | <https://github.com/rust-cross/cargo-zigbuild> |
| checkout, upload-artifact, download-artifact | GitHub and contributors | Steps of our automated checks | BUILD AND TEST | MIT | <https://github.com/actions> |
| Debian, Ubuntu, Rocky Linux, AlmaLinux, openSUSE | Their communities and sponsors | Systems on which the packages are tested | BUILD AND TEST | Per component | <https://www.debian.org>, <https://ubuntu.com>, <https://rockylinux.org>, <https://almalinux.org>, <https://www.opensuse.org> |
| Lintian | The Debian Lintian maintainers | Checks our Debian package | BUILD AND TEST | GPL-2.0-or-later | <https://lintian.debian.org> |
| Python | Python Software Foundation and contributors | Build and test scripts | BUILD AND TEST | PSF-2.0 | <https://www.python.org> |
| RPM | The RPM community | Builds our RPM package | BUILD AND TEST | See the project | <https://rpm.org> |
| ShellCheck | Vidar Holen and contributors | Checks our shell scripts | BUILD AND TEST | GPL-3.0 | <https://github.com/koalaman/shellcheck> |
| strace | The strace developers | Shows that the scanner only reads | BUILD AND TEST | See the project | <https://strace.io> |
| Zig | Andrew Kelley, Zig Software Foundation and contributors | Linker for portable builds | BUILD AND TEST | MIT | <https://ziglang.org> |

## Project team and AI engineering assistance

Antonios Voulvoulis / ITCMS leads the project and has final responsibility for each release.
ChatGPT (OpenAI) assisted with architecture, technical review, documentation and CI design.
Claude / Claude Code (Anthropic) assisted with implementation, testing and packaging.
See the [development policy](AI_ASSISTED_DEVELOPMENT.md) for the full contribution record.

## Logo

The iMVScan logo (`docs/assets/imvscan-logo.png`) and the social preview picture (`docs/assets/imvscan-social-preview.png`)
are artwork of ITCMS. The penguin comes from the logo of ISEDRAF, another ITCMS project.

## Something missing or wrong?

If your work helped iMVScan and is not here, or an entry is wrong, please write in
[Discussions](https://github.com/itcmsgr/imvscan/discussions). We will correct it.

Licence information for the libraries in the program is in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
Thank you.
