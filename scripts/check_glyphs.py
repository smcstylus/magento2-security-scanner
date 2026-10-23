#!/usr/bin/env python3
# SMCstylus M2 Scaner – glyph coverage check.
#
# @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
# @copyright Copyright (c) 2026 Mihai Calin Simion
# @license   MIT, see the LICENSE file
# @link      https://github.com/smcstylus/magento2-security-scanner
"""Check that every non-ASCII character in the code (src/), modules (modules/) and locales (locales/)
exists in one of the application fonts: the egui defaults + Remix Icon.
A missing character shows up in the app as a little square.

Usage: python3 scripts/check_glyphs.py   (exit 1 if something is missing)
"""
import glob
import re
import struct
import sys
from pathlib import Path


def cmap(path):
    data = Path(path).read_bytes()
    cps = set()
    n = struct.unpack(">H", data[4:6])[0]
    tabs = {data[12 + 16 * i:16 + 16 * i].decode("latin1"): struct.unpack(">II", data[20 + 16 * i:28 + 16 * i]) for i in range(n)}
    off, _ = tabs["cmap"]
    for i in range(struct.unpack(">H", data[off + 2:off + 4])[0]):
        _, _, so = struct.unpack(">HHI", data[off + 4 + 8 * i:off + 12 + 8 * i])
        t = off + so
        fmt = struct.unpack(">H", data[t:t + 2])[0]
        if fmt == 4:
            segx2 = struct.unpack(">H", data[t + 6:t + 8])[0]
            sc = segx2 // 2
            ends = struct.unpack(">%dH" % sc, data[t + 14:t + 14 + segx2])
            starts = struct.unpack(">%dH" % sc, data[t + 16 + segx2:t + 16 + 2 * segx2])
            for s, e in zip(starts, ends):
                if e != 0xFFFF:
                    cps.update(range(s, e + 1))
        elif fmt == 12:
            for g in range(struct.unpack(">I", data[t + 12:t + 16])[0]):
                s, e, _ = struct.unpack(">III", data[t + 16 + 12 * g:t + 28 + 12 * g])
                cps.update(range(s, e + 1))
    return cps


def main():
    dirs = sorted(glob.glob(str(Path.home() / ".cargo/registry/src/*/epaint_default_fonts-*/fonts")))
    if not dirs:
        sys.exit("egui fonts not found in ~/.cargo/registry (run cargo build first)")
    have = set()
    for f in ("Ubuntu-Light", "NotoEmoji-Regular", "emoji-icon-font", "Hack-Regular"):
        have |= cmap(f"{dirs[-1]}/{f}.ttf")
    # Remix Icon only counts in the Private Use area (its icons); it has entries
    # for a few ordinary characters (arrows) too, but draws them as a square.
    have |= {c for c in cmap("assets/fonts/remixicon.ttf") if 0xE000 <= c <= 0xF8FF or c >= 0xF0000}
    # Confirmed on screen as a little square even though they appear in the font
    # tables (arrows and triangles): we treat them as missing anyway.
    broken = set("→←↑↓↳↲▾▴▸◂►▼▲")
    have -= {ord(c) for c in broken}
    missing = {}
    for p in glob.glob("src/**/*.rs", recursive=True) + glob.glob("modules/*.toml") + glob.glob("locales/*.toml"):
        text = Path(p).read_text()
        if p.endswith(".rs"):
            cut = text.find("#[cfg(test)]")
            text = text if cut < 0 else text[:cut]
            text = "\n".join(l for l in text.split("\n") if not l.strip().startswith("//"))
            text = re.sub(r"\\u\{([0-9a-fA-F]+)\}", lambda m: chr(int(m.group(1), 16)), text)
        for c in text:
            if ord(c) > 127 and ord(c) not in have and ord(c) != 0xFE0F:
                missing.setdefault(c, set()).add(p)
    for c, files in sorted(missing.items()):
        print(f"MISSING {c} (U+{ord(c):04X}) in {', '.join(sorted(files))}")
    print(f"{len(missing)} missing characters")
    sys.exit(1 if missing else 0)


if __name__ == "__main__":
    main()
