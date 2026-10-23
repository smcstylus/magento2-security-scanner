#!/bin/sh
# SMCstylus M2 Scaner – install the prebuilt binary for the current user (no Rust needed).
#
# @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
# @copyright Copyright (c) 2026 Mihai Calin Simion
# @license   MIT, see the LICENSE file
# @link      https://github.com/smcstylus/magento2-security-scanner
#
# Shipped inside the .tar.gz release; run it from the extracted folder.
# Usage: ./install.sh              install into ~/.local
#        ./install.sh --uninstall  remove the binary, the menu entry and the icons
#
# Never touches your configuration or data (~/.config/smcstylus-m2-scaner,
# ~/.local/share/smcstylus-m2-scaner), not even with --uninstall. Also removes
# the menu entry, icons and alias of versions before 1.15.0 (old name
# smc-m2-scanner); the app itself moves the old data folders at its first start.
set -eu

BIN_NAME=SMCstylus-m2-scaner
APP_ID=smcstylus-m2-scaner
OLD_ID=smc-m2-scanner
BIN_DIR="$HOME/.local/bin"
APP_DIR="$HOME/.local/share/applications"
ICON_DIR="$HOME/.local/share/icons/hicolor"
DESKTOP="$APP_DIR/$APP_ID.desktop"
SIZES="32 64 192 512"
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

refresh_menu() {
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database "$APP_DIR" || true
    fi
}

# An alias symlink is ours only when it points at this binary.
remove_alias() {
    if [ -L "$BIN_DIR/$1" ] && [ "$(readlink "$BIN_DIR/$1")" = "$BIN_NAME" ]; then
        rm -f "$BIN_DIR/$1"
    fi
}

# What versions before 1.15.0 installed under the old name (only our files).
remove_legacy() {
    remove_alias "$OLD_ID"
    if [ -f "$APP_DIR/$OLD_ID.desktop" ] && grep -q '^Name=SMCstylus M2 Scaner$' "$APP_DIR/$OLD_ID.desktop"; then
        rm -f "$APP_DIR/$OLD_ID.desktop"
    fi
    for s in $SIZES; do
        rm -f "$ICON_DIR/${s}x${s}/apps/$OLD_ID.png"
    done
}

if [ "${1:-}" = "--uninstall" ]; then
    remove_alias "$APP_ID"
    rm -f "$BIN_DIR/$BIN_NAME" "$DESKTOP"
    for s in $SIZES; do
        rm -f "$ICON_DIR/${s}x${s}/apps/$APP_ID.png"
    done
    remove_legacy
    refresh_menu
    echo "Removed the binary, the menu entry and the icons."
    echo "Kept your configuration (~/.config/smcstylus-m2-scaner) and data (~/.local/share/smcstylus-m2-scaner)."
    exit 0
elif [ $# -gt 0 ]; then
    echo "Usage: $0 [--uninstall]" >&2
    exit 2
fi

if [ ! -f "$HERE/$BIN_NAME" ]; then
    echo "$BIN_NAME not found next to this script; run it from the extracted archive." >&2
    exit 1
fi

mkdir -p "$BIN_DIR" "$APP_DIR"
# Copy next to the target, then rename: a running instance keeps its old file.
install -m 755 "$HERE/$BIN_NAME" "$BIN_DIR/.$BIN_NAME.new"
mv -f "$BIN_DIR/.$BIN_NAME.new" "$BIN_DIR/$BIN_NAME"
# Absolute Exec path: the menu works even when ~/.local/bin is not on the session PATH.
sed "s|^Exec=.*|Exec=$BIN_DIR/$BIN_NAME|" "$HERE/$APP_ID.desktop" > "$DESKTOP"
chmod 644 "$DESKTOP"
for s in $SIZES; do
    install -Dm 644 "$HERE/icons/appicon_$s.png" "$ICON_DIR/${s}x${s}/apps/$APP_ID.png"
done
# the command alias, like the .deb (never over an existing file or link)
if [ ! -e "$BIN_DIR/$APP_ID" ] && [ ! -L "$BIN_DIR/$APP_ID" ]; then
    ln -s "$BIN_NAME" "$BIN_DIR/$APP_ID"
fi
remove_legacy
refresh_menu

echo "Installed $BIN_DIR/$BIN_NAME."
case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *) echo "Warning: $BIN_DIR is not on your PATH; the menu entry works, but to run '$BIN_NAME' from a terminal add it (log out and back in after creating ~/.local/bin usually does it on Ubuntu)." ;;
esac
if command -v pgrep >/dev/null 2>&1 && pgrep -i -x 'smcstylus-m2-sc' >/dev/null 2>&1; then
    echo "Note: SMCstylus M2 Scaner is running; restart it to use the new version."
fi
