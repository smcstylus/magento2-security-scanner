#!/usr/bin/env python3
# SMCstylus M2 Scaner – module translation check.
#
# @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
# @copyright Copyright (c) 2026 Mihai Calin Simion
# @license   MIT, see the LICENSE file
# @link      https://github.com/smcstylus/magento2-security-scanner
"""Verify <id>.ro.toml against the English base <id>.toml for every module in modules/.

Checks:
 1. <id>.ro.toml exists and is valid TOML
 2. name / description / help non-empty in the translation (when non-empty in base)
 3. same number of [[rule]]; per position i: pattern equal; title/remediation
    non-empty (when non-empty in base)
 4. {{site_name}} appears in the same fields, same count, as in base
 5. uppercase markers from base remediation/help/title (TOKEN: or ALL_CAPS_WITH_UNDERSCORE)
    also appear in the translated field — as is, or as their Romanian form from [output]
 6. no Romanian diacritics anywhere in the base file (the source is English)

Exit 1 when any problem is found. Usage: check_translations.py [modules_dir]
"""
import re
import sys
import tomllib
from pathlib import Path

DIACRITICS = re.compile(r"[ăâîșțĂÂÎȘȚşţŞŢ]")
# [A-Z][A-Z_]{3,}:  -> e.g. "ALERT_SESSION_LONG:", "VERSION:", "NOTE:"
MARK_COLON = re.compile(r"(?<![A-Za-z0-9_])[A-Z][A-Z_]{3,}:")
# ALL_CAPS words containing an underscore -> e.g. "IOC_CMS", "WORLD_READABLE"
MARK_CAPS = re.compile(r"(?<![A-Za-z0-9_])[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+(?![A-Za-z0-9_])")
SITE = "{{site_name}}"


def markers(text: str) -> set[str]:
    return set(MARK_COLON.findall(text)) | set(MARK_CAPS.findall(text))


def check_text(field: str, base: str, tr: str, script: str, renames: dict[str, str], problems: list[str], notes: list[str]) -> None:
    if base and not tr:
        problems.append(f"{field}: empty in translation")
        return
    if base.count(SITE) != tr.count(SITE):
        problems.append(f"{field}: {SITE} count base={base.count(SITE)} tr={tr.count(SITE)}")
    have = markers(tr)

    def present(m: str) -> bool:
        ro = renames.get(m.rstrip(":"), "")
        return m in have or bool(ro and re.search(r"(?<![A-Za-z0-9_])" + re.escape(ro) + r"(?![A-Za-z0-9_])", tr))

    missing = {m for m in markers(base) if not present(m)}
    # A colon-only token with no underscore (MARKER:, WARNING:) is an identifier only if
    # the module's own script emits it; otherwise it is prose that is legitimately translated.
    prose = {m for m in missing if "_" not in m and m not in script}
    if prose:
        notes.append(f"{field}: prose token translated, not an identifier: {sorted(prose)}")
    if missing - prose:
        problems.append(f"{field}: markers missing in translation: {sorted(missing - prose)}")


def check_module(base_path: Path) -> tuple[list[str], list[str]]:
    problems: list[str] = []
    notes: list[str] = []
    raw = base_path.read_text(encoding="utf-8")
    for i, line in enumerate(raw.split("\n"), 1):
        bad = sorted(set(DIACRITICS.findall(line)))
        if bad:
            problems.append(f"line {i}: romanian diacritics in the English base: {''.join(bad)}")
    tr_path = base_path.with_name(base_path.stem + ".ro.toml")
    if not tr_path.exists():
        return problems + [f"missing {tr_path.name}"], notes
    base = tomllib.loads(raw)
    try:
        tr = tomllib.loads(tr_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as e:
        return problems + [f"invalid TOML: {e}"], notes
    script = (base.get("script") or {}).get("shell", "") + (base.get("sql") or "")
    # English marker -> Romanian marker, from the single-word [output] entries
    renames: dict[str, str] = {}
    for k, v in tr.get("output", {}).items():
        renames[k.strip(" :|")] = v.strip(" :|")
        tk, tv = re.match(r"[A-Za-z0-9_]*", k.strip(" |")).group(), re.match(r"[A-Za-z0-9_]*", v.strip(" |")).group()
        if tk and tv:
            renames.setdefault(tk, tv)

    for f in ("name", "description", "help"):
        check_text(f, base.get(f, ""), tr.get(f, ""), script, renames, problems, notes)

    brules, trules = base.get("rule", []), tr.get("rule", [])
    if len(brules) != len(trules):
        problems.append(f"rule count base={len(brules)} tr={len(trules)}")
    for i, (b, t) in enumerate(zip(brules, trules)):
        bp, tp = b.get("pattern", ""), t.get("pattern", "")
        if bp != tp:
            problems.append(f"rule[{i}].pattern: base={bp!r} tr={tp!r}")
        if not t.get("title", ""):
            problems.append(f"rule[{i}].title: empty in translation")
        for f in ("title", "remediation"):
            check_text(f"rule[{i}].{f}", b.get(f, ""), t.get(f, ""), script, renames, problems, notes)
    return problems, notes


def main() -> int:
    mdir = Path(sys.argv[1] if len(sys.argv) > 1 else "modules")
    bases = sorted(p for p in mdir.glob("*.toml") if not re.search(r"\.[a-z]{2}\.toml$", p.name))
    total = 0
    for b in bases:
        probs, notes = check_module(b)
        total += len(probs)
        print(f"{'OK  ' if not probs else 'FAIL'} {b.stem}")
        for p in probs:
            print(f"      - {p}")
        for n in notes:
            print(f"      note: {n}")
    print(f"\n{len(bases)} base modules, {total} problems")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
