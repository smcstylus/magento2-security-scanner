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
# Never touches your configuration or data (~/.config/smc-m2-scanner,
# ~/.local/share/smc-m2-scanner), not even with --uninstall.
set -eu

BIN_NAME=SMCstylus-m2-scaner
BIN_DIR="$HOME/.local/bin"
APP_DIR="$HOME/.local/share/applications"
ICON_DIR="$HOME/.local/share/icons/hicolor"
DESKTOP="$APP_DIR/smc-m2-scanner.desktop"
SIZES="32 64 192 512"
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

refresh_menu() {
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database "$APP_DIR" || true
    fi
}

if [ "${1:-}" = "--uninstall" ]; then
    if [ -L "$BIN_DIR/smc-m2-scanner" ] && [ "$(readlink "$BIN_DIR/smc-m2-scanner")" = "$BIN_NAME" ]; then
        rm -f "$BIN_DIR/smc-m2-scanner"
    fi
    rm -f "$BIN_DIR/$BIN_NAME" "$DESKTOP"
    for s in $SIZES; do
        rm -f "$ICON_DIR/${s}x${s}/apps/smc-m2-scanner.png"
    done
    refresh_menu
    echo "Removed the binary, the menu entry and the icons."
    echo "Kept your configuration (~/.config/smc-m2-scanner) and data (~/.local/share/smc-m2-scanner)."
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
sed "s|^Exec=.*|Exec=$BIN_DIR/$BIN_NAME|" "$HERE/smc-m2-scanner.desktop" > "$DESKTOP"
chmod 644 "$DESKTOP"
for s in $SIZES; do
    install -Dm 644 "$HERE/icons/appicon_$s.png" "$ICON_DIR/${s}x${s}/apps/smc-m2-scanner.png"
done
refresh_menu

echo "Installed $BIN_DIR/$BIN_NAME."
case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *) echo "Warning: $BIN_DIR is not on your PATH; the menu entry works, but to run '$BIN_NAME' from a terminal add it (log out and back in after creating ~/.local/bin usually does it on Ubuntu)." ;;
esac
if command -v pgrep >/dev/null 2>&1 && pgrep -x 'SMCstylus-m2-sc|smc-m2-scanner' >/dev/null 2>&1; then
    echo "Note: SMCstylus M2 Scaner is running; restart it to use the new version."
fi
