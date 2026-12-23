<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr> -->
# Roadmap

All versions so far are Previews and focus on offline scanning. The next version is 0.3.0. Planned features may change.

| Version | State | Theme |
|---|---|---|
| 0.1.0 | published | First Preview: offline scan with included rules, packages for DEB and RPM systems, basic report |
| 0.2.0 | published | Readable report on the terminal, comparison of two scans, duplicate files, guided installation, detection in normalised text, additional free rule sources |
| 0.3.0 | next | In development: logical signatures, limits for the resources that a scan uses, file context and relations between files. Planned: experimental static analysis of PHP, offline integrity check for WordPress, Joomla and Drupal, guided setup of paid signature providers with an update program of our own where the provider allows it |

"In development" means that code exists and is being tested; it is not part of a published package. Package tests cover
fifteen distribution versions; the README lists them.

Not planned: a permanent background service, automatic deletion of files, or uploading files to a third party.
