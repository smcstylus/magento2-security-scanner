#!/bin/bash
# SMCstylus M2 Scaner – build the Ubuntu packages (.deb and .tar.gz) into dist/.
#
# @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
# @copyright Copyright (c) 2026 Mihai Calin Simion
# @license   MIT, see the LICENSE file
# @link      https://github.com/smcstylus/magento2-security-scanner
#
# Usage: packaging/linux/build.sh
#        UPSTREAM_CHANGELOG=<public copy>/CHANGELOG.md packaging/linux/build.sh
#        (the English changelog shipped as /usr/share/doc/<pkg>/changelog.gz;
#        default: CHANGELOG.md of this tree)
# Output: dist/smcstylus-m2-scaner_<v>_amd64.deb, dist/smcstylus-m2-scaner-<v>-linux-x86_64.tar.gz, dist/SHA256SUMS
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$ROOT"
export PATH="$HOME/.cargo/bin:$PATH"

BIN=SMCstylus-m2-scaner
PKG=smcstylus-m2-scaner
VER=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
SIZES="32 64 192 512"
DIST="$ROOT/dist"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

command -v dpkg-deb >/dev/null || { echo "dpkg-deb is required (Debian/Ubuntu)." >&2; exit 1; }

CHANGELOG_SRC=${UPSTREAM_CHANGELOG:-CHANGELOG.md}
[ -f "$CHANGELOG_SRC" ] || { echo "changelog not found: $CHANGELOG_SRC" >&2; exit 1; }

# Paths of the build machine (home, checkout) must not end up in the binary
# (panic locations of the dependencies); a separate target dir keeps these
# flags from invalidating the normal build cache.
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$HOME/.cargo=/cargo --remap-path-prefix=$ROOT=/build"
nice -n 19 cargo build --release --target-dir target/package
strip --remove-section=.comment --remove-section=.note -o "$WORK/$BIN" "target/package/release/$BIN"

rm -rf "$DIST"; mkdir -p "$DIST"

# ---- .deb ----
D="$WORK/deb"
install -Dm 755 "$WORK/$BIN" "$D/usr/bin/$BIN"
ln -s "$BIN" "$D/usr/bin/$PKG"
install -Dm 644 "assets/$PKG.desktop" "$D/usr/share/applications/$PKG.desktop"
for s in $SIZES; do
    install -Dm 644 "assets/appicon_$s.png" "$D/usr/share/icons/hicolor/${s}x${s}/apps/$PKG.png"
done
DOC="$D/usr/share/doc/$PKG"
mkdir -p "$DOC"
{
    echo "Upstream-Name: SMCstylus M2 Scaner"
    echo "Source: https://github.com/smcstylus/magento2-security-scanner"
    echo
    cat LICENSE
    echo
    cat NOTICE
} > "$DOC/copyright"
gzip -9n -c "$CHANGELOG_SRC" > "$DOC/changelog.gz"
# Debian changelog of the package itself (the upstream one is changelog.gz)
MAINT="Mihai Calin Simion <simion.mihai.calin@gmail.com>"
{
    echo "$PKG ($VER-1) noble; urgency=medium"
    echo
    echo "  * Package of upstream release $VER."
    echo
    echo " -- $MAINT  $(LC_ALL=C date -R)"
} | gzip -9n > "$DOC/changelog.Debian.gz"
chmod 644 "$DOC/copyright" "$DOC/changelog.gz" "$DOC/changelog.Debian.gz"

# man page (+ symlink for the long binary name)
install -d "$D/usr/share/man/man1"
gzip -9n -c "packaging/linux/$PKG.1" > "$D/usr/share/man/man1/$PKG.1.gz"
chmod 644 "$D/usr/share/man/man1/$PKG.1.gz"
ln -s "$PKG.1.gz" "$D/usr/share/man/man1/$BIN.1.gz"

# lintian overrides: Romanian UI strings trip the spelling check; Rust has no
# _FORTIFY_SOURCE fortified libc calls
install -d "$D/usr/share/lintian/overrides"
cat > "$D/usr/share/lintian/overrides/$PKG" <<OVR
# The binary embeds Romanian translation strings; the English spelling check
# flags words such as "complet", "acces", "autor", "comand" (false positives).
$PKG: spelling-error-in-binary * [usr/bin/$BIN]
# Rust binary: memory safety comes from the language, it does not use the
# fortified C libc functions that this check looks for.
$PKG: hardening-no-fortify-functions [usr/bin/$BIN]
# Packaged for direct download, not for the Debian archive: no ITP bug exists.
$PKG: initial-upload-closes-no-bugs [usr/share/doc/$PKG/changelog.Debian.gz:*]
OVR
chmod 644 "$D/usr/share/lintian/overrides/$PKG"

# libc minimum from the symbol versions the binary actually needs
GLIBC=$(objdump -T "$WORK/$BIN" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -V | tail -1 || true)
GLIBC=${GLIBC:-2.35}
SIZE_KB=$(du -sk "$D" | cut -f1)

mkdir -p "$D/DEBIAN"
# Before 1.15.0 the package was named smc-m2-scanner: installing this one removes it.
cat > "$D/DEBIAN/control" <<CTL
Package: $PKG
Version: $VER-1
Architecture: amd64
Maintainer: Mihai Calin Simion <simion.mihai.calin@gmail.com>
Installed-Size: $SIZE_KB
Depends: libc6 (>= $GLIBC), openssh-client
Conflicts: smc-m2-scanner
Replaces: smc-m2-scanner
Recommends: libgl1, libegl1, libxkbcommon0, libwayland-client0, libx11-6
Section: utils
Priority: optional
Homepage: https://github.com/smcstylus/magento2-security-scanner
Description: Magento 2 security audit over SSH, with an AI assistant
 Desktop app that audits Magento 2 shops over SSH: security scans, AI-text
 and review clean-up, and a guarded AI assistant. Scans only read; anything
 that writes asks for confirmation first.
CTL
for h in postinst postrm; do
    cat > "$D/DEBIAN/$h" <<'HOOK'
#!/bin/sh
set -e
# refresh menu and icon caches when the tools exist; never fail
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q /usr/share/applications || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
exit 0
HOOK
    chmod 755 "$D/DEBIAN/$h"
done
find "$D" -type d -exec chmod 755 {} +
(cd "$D" && find usr -type f -print0 | sort -z | xargs -0 md5sum > DEBIAN/md5sums)
chmod 644 "$D/DEBIAN/md5sums"
nice -n 19 dpkg-deb --root-owner-group --build "$D" "$DIST/${PKG}_${VER}_amd64.deb" >/dev/null

if command -v lintian >/dev/null; then
    LOUT=$(lintian --info --pedantic "$DIST/${PKG}_${VER}_amd64.deb" || true)
    echo "$LOUT"
    if grep -q '^E:' <<<"$LOUT"; then echo "lintian reported errors." >&2; exit 1; fi
else
    echo "lintian not installed; skipping the package check (sudo apt install lintian)."
fi

# ---- .tar.gz ----
NAME="$PKG-$VER-linux-x86_64"
T="$WORK/$NAME"
mkdir -p "$T/icons"
install -m 755 "$WORK/$BIN" "$T/$BIN"
install -m 644 "assets/$PKG.desktop" "$T/"
for s in $SIZES; do install -m 644 "assets/appicon_$s.png" "$T/icons/"; done
install -m 644 LICENSE NOTICE "$T/"
install -m 755 packaging/linux/install.sh "$T/install.sh"
{
    echo "SMCstylus M2 Scaner $VER"
    echo "Magento 2 security audit over SSH, with a guarded AI assistant."
    echo
    echo "Install for your user: ./install.sh   (./install.sh --uninstall to remove)."
    echo "Needs the OpenSSH client. Your configuration and data are never removed."
    echo "Documentation: https://github.com/smcstylus/magento2-security-scanner"
} > "$T/README.txt"
tar --owner=0 --group=0 --numeric-owner -C "$WORK" -czf "$DIST/$NAME.tar.gz" "$NAME"

(cd "$DIST" && sha256sum "${PKG}_${VER}_amd64.deb" "$NAME.tar.gz" > SHA256SUMS)
ls -l "$DIST"
