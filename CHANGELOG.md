# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.14.2] - 2026-10-23

### Added

- Ubuntu packages (`.deb` and `.tar.gz`) built by `packaging/linux/build.sh`,
  with an installer for the archive (`packaging/linux/install.sh`).
- Ubuntu package checked with lintian; man page.
- The app icon in the README header.
- `scripts/install.sh` and complete install, first-run and update instructions
  in the README (`./scripts/install.sh --uninstall` removes the app but never
  your configuration or data).

### Fixed

- Opening a site no longer rewrites the .htaccess blocks on the server; an
  older form is reported and updated only from the IP Scanner, after
  confirmation. The scheduled scan only prints a warning.

## [1.14.1] - 2026-10-23

First public release, under the MIT licence. Runs on Ubuntu 24.04; audits Magento 2.4.6 over SSH.
