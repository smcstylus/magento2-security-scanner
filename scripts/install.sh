#!/bin/sh
# SMCstylus M2 Scaner – build and install for the current user.
#
# @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
# @copyright Copyright (c) 2026 Mihai Calin Simion
# @license   MIT, see the LICENSE file
# @link      https://github.com/smcstylus/magento2-security-scanner
#
# Usage: ./scripts/install.sh              build (release) and install into ~/.local
#        ./scripts/install.sh --uninstall  remove the binary, the menu entry and the icons
#
# Installs ~/.local/bin/SMCstylus-m2-scaner, the applications-menu entry and the
# icons. Never touches your configuration or data (~/.config/smcstylus-m2-scaner,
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
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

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

running_note() {
    # process names are cut to 15 characters (binary and alias alike)
    if command -v pgrep >/dev/null 2>&1 && pgrep -i -x 'smcstylus-m2-sc' >/dev/null 2>&1; then
        echo "Note: SMCstylus M2 Scaner is running; restart it to use the new version."
    fi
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
    echo "Kept your configuration (~/.config/smcstylus-m2-scaner) and data (~/.local/share/smcstylus-m2-scaner:"
    echo "reports, logs, backups, change journal). See README → Uninstall before deleting them."
    exit 0
elif [ $# -gt 0 ]; then
    echo "Usage: $0 [--uninstall]" >&2
    exit 2
fi

if ! command -v cargo >/dev/null 2>&1; then
    if [ -x "$HOME/.cargo/bin/cargo" ]; then
        PATH="$HOME/.cargo/bin:$PATH"
    else
        echo "Rust (cargo) is not installed. Install it with:" >&2
        echo "  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh" >&2
        echo "  . \"\$HOME/.cargo/env\"" >&2
        echo "then run this script again." >&2
        exit 1
    fi
fi
if ! command -v cc >/dev/null 2>&1 || ! command -v pkg-config >/dev/null 2>&1; then
    echo "A C toolchain and pkg-config are needed. Install them with:" >&2
    echo "  sudo apt install build-essential pkg-config" >&2
    exit 1
fi

cd "$ROOT"
cargo build --release

mkdir -p "$BIN_DIR"
# Copy next to the target, then rename: a running instance keeps its old file.
install -m 755 "target/release/$BIN_NAME" "$BIN_DIR/.$BIN_NAME.new"
mv -f "$BIN_DIR/.$BIN_NAME.new" "$BIN_DIR/$BIN_NAME"

mkdir -p "$APP_DIR"
# Absolute Exec path: the menu works even when ~/.local/bin is not on the session PATH.
sed "s|^Exec=.*|Exec=$BIN_DIR/$BIN_NAME|" "assets/$APP_ID.desktop" > "$DESKTOP"
chmod 644 "$DESKTOP"
for s in $SIZES; do
    install -Dm 644 "assets/appicon_$s.png" "$ICON_DIR/${s}x${s}/apps/$APP_ID.png"
done
# the command alias, like the .deb (never over an existing file or link)
if [ ! -e "$BIN_DIR/$APP_ID" ] && [ ! -L "$BIN_DIR/$APP_ID" ]; then
    ln -s "$BIN_NAME" "$BIN_DIR/$APP_ID"
fi
remove_legacy
refresh_menu

echo "Installed $BIN_DIR/$BIN_NAME ($(grep -m1 '^version' Cargo.toml | cut -d'"' -f2))."
case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *) echo "Warning: $BIN_DIR is not on your PATH; the menu entry works, but to run '$BIN_NAME' from a terminal add it (log out and back in after creating ~/.local/bin usually does it on Ubuntu)." ;;
esac
running_note
