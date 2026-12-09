# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.15.1] - 2026-12-09

### Changed

- Author identity and contact details (name Mihai-Călin SIMION, smcstylus@gmail.com, www.smcstylus.com); single author.

## [1.15.0] - 2026-10-23

### Changed

- Technical name smcstylus-m2-scaner everywhere (package, menu entry, icons,
  config and data folders, scheduled scan, man page); existing data is moved
  automatically on first start (if the move fails, it is copied and the old
  folder is kept).
- The `.deb` replaces the package of earlier versions; `install.sh` removes
  their menu entry, icons and alias.
- A scheduled scan set up by an earlier version keeps running; Settings →
  General shows it and moves it to the new name with one click.
- The `.htaccess` sections and the server-side copies use the new name;
  sections written by earlier versions are still recognised and updated from
  the IP Scanner, after confirmation.
- The ready-to-install packages of the current version are in `dist/`.

### Added

- `--version`.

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
