<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# Roadmap

All versions so far are Previews and focus on offline scanning. Planned features may change.

| Version | State | Theme |
|---|---|---|
| 0.1.0 | published | First Preview: offline scan with included rules, packages for DEB and RPM systems, basic report |
| 0.2.0 | published | Readable report on the terminal, comparison of two scans, duplicate files, guided installation, detection in normalised text, additional free rule sources |
| 0.3.0 | published | Logical signatures, limits for the resources that a scan uses, file context and relations between files, experimental static analysis of PHP, offline integrity check for WordPress, Joomla, Drupal and PrestaShop, local baselines, guided setup of paid signature providers with a separate program that reads the files that FreshClam has stored |

Package tests cover fifteen distribution versions; the README lists them.

Not planned: a permanent background service, automatic deletion of files, or uploading files to a third party.
