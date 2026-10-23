// SMCstylus M2 Scaner – translation coverage checks over the source code.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! Test-only: scans `src/**/*.rs` for the English source texts passed to
//! `tr("…")`, `tr_in(lang, "…")` and `both("…")` and checks that each one has a
//! Romanian entry in `locales/ro.toml` (and that the file has no orphans), and
//! that no Rust string literal outside the tests contains Romanian text.

use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// A string literal: (line, value) — escapes decoded, raw strings as they are.
type Lit = (usize, String);

struct Scanned {
    lits: Vec<Lit>,
        /// (function, line, literal text argument — None when it is not a literal)
    calls: Vec<(String, usize, Option<String>)>,
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Lines (1-based, inclusive) of the `#[cfg(test)]` items: from the attribute to the
/// closing brace with the same indentation (the code is rustfmt-shaped).
fn test_ranges(src: &str) -> Vec<(usize, usize)> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim() == "#[cfg(test)]" {
            let indent = &lines[i][..lines[i].len() - lines[i].trim_start().len()];
            let close = format!("{indent}}}");
            let mut j = i + 1;
            if !lines.get(j).is_some_and(|l| l.trim_end().ends_with(';')) {
                while j < lines.len() && lines[j].trim_end() != close {
                    j += 1;
                }
            }
            out.push((i + 1, j + 1));
            i = j;
        }
        i += 1;
    }
    out
}

/// Decodes a normal (non-raw) string literal body.
fn unescape(body: &str) -> String {
    let mut out = String::new();
    let mut it = body.chars().peekable();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('0') => out.push('\0'),
            Some('\\') => out.push('\\'),
            Some('"') => out.push('"'),
            Some('\'') => out.push('\''),
            Some('x') => {
                let h: String = [it.next().unwrap(), it.next().unwrap()].iter().collect();
                out.push(u8::from_str_radix(&h, 16).unwrap() as char);
            }
            Some('u') => {
                let h: String = it.by_ref().skip(1).take_while(|c| *c != '}').collect();
                out.push(char::from_u32(u32::from_str_radix(&h, 16).unwrap()).unwrap());
            }
            Some('\n') => {
                while it.peek().is_some_and(|c| c.is_whitespace()) {
                    it.next();
                }
            }
            other => panic!("unknown escape \\{other:?}"),
        }
    }
    out
}

/// A small Rust lexer: string literals, and the calls `tr(`, `tr_in(`, `both(`,
/// `both_with(` with their literal text argument (None = not a literal).
fn scan(src: &str) -> Scanned {
    let b = src.as_bytes();
    let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let line_at = |i: usize| src[..i].matches('\n').count() + 1;
    let mut lits: Vec<(usize, usize, String)> = Vec::new(); // (start, end, value)
    let mut code_idents: Vec<(usize, usize)> = Vec::new(); // identifier spans
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if src[i..].starts_with("//") {
            i = src[i..].find('\n').map_or(b.len(), |n| i + n);
        } else if src[i..].starts_with("/*") {
            i += src[i..].find("*/").unwrap() + 2;
        } else if c == b'\'' {
                        // char literal ('x', '\n', '\u{..}') or a lifetime
            if b.get(i + 1) == Some(&b'\\') {
                i += 2 + src[i + 2..].find('\'').unwrap() + 1;
            } else {
                let ch = src[i + 1..].chars().next().unwrap();
                let after = i + 1 + ch.len_utf8();
                i = if b.get(after) == Some(&b'\'') { after + 1 } else { i + 1 };
            }
        } else if (c == b'r' || c == b'b') && (i == 0 || !ident(b[i - 1])) && {
            let rest = &src[i..];
            rest.starts_with("r\"") || rest.starts_with("r#") || rest.starts_with("br\"") || rest.starts_with("br#") || rest.starts_with("b\"")
        } {
            let mut j = i + if c == b'b' { 1 } else { 0 };
            if b[j] == b'"' {
                                // b"…": a normal string
                let (end, v) = normal_string(src, j);
                lits.push((i, end, v));
                i = end;
                continue;
            }
            j += 1; // 'r'
            let hashes = src[j..].bytes().take_while(|&h| h == b'#').count();
            if b.get(j + hashes) != Some(&b'"') {
                i += 1;
                continue;
            }
            let close = format!("\"{}", "#".repeat(hashes));
            let start = j + hashes + 1;
            let end = start + src[start..].find(&close).unwrap();
            lits.push((i, end + close.len(), src[start..end].to_string()));
            i = end + close.len();
        } else if c == b'"' {
            let (end, v) = normal_string(src, i);
            lits.push((i, end, v));
            i = end;
        } else if ident(c) && (i == 0 || !ident(b[i - 1])) {
            let end = i + src[i..].bytes().take_while(|&x| ident(x)).count();
            code_idents.push((i, end));
            i = end;
        } else {
            i += 1;
        }
    }
    let lit_at = |pos: usize| lits.iter().find(|(s, _, _)| *s == pos).map(|(_, _, v)| v.clone());
    let skip_ws = |mut p: usize| {
        while p < b.len() && (b[p] as char).is_whitespace() {
            p += 1;
        }
        p
    };
    let mut calls = Vec::new();
    for &(s, e) in &code_idents {
        let name = &src[s..e];
        if !["tr", "tr_in", "both", "both_with"].contains(&name) {
            continue;
        }
        let before = src[..s].trim_end();
        if before.ends_with('.') || before.ends_with("fn") || b.get(e) != Some(&b'(') {
            continue;
        }
        let mut p = e + 1;
        if name == "tr_in" {
                        // skip the language expression: to the first comma at depth 0
            let mut depth = 0;
            while p < b.len() {
                match b[p] {
                    b'(' | b'[' => depth += 1,
                    b')' | b']' => depth -= 1,
                    b',' if depth == 0 => break,
                    _ => {}
                }
                p += 1;
            }
            p += 1;
        }
        calls.push((name.to_string(), line_at(s), lit_at(skip_ws(p))));
    }
    Scanned { lits: lits.into_iter().map(|(s, _, v)| (line_at(s), v)).collect(), calls }
}

fn normal_string(src: &str, start: usize) -> (usize, String) {
    let b = src.as_bytes();
    let mut j = start + 1;
    while b[j] != b'"' {
        j += if b[j] == b'\\' { 2 } else { 1 };
    }
    (j + 1, unescape(&src[start + 1..j]))
}

fn sources() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rs_files(&root.join("src"), &mut files);
    files.sort();
    files
        .into_iter()
        .filter(|p| !p.ends_with("i18n/source_check.rs"))
        .map(|p| (p.strip_prefix(root).unwrap().display().to_string(), std::fs::read_to_string(&p).unwrap()))
        .collect()
}

/// English texts that reach `tr`/`tr_in` through a variable, not a literal.
fn dynamic_texts() -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for a in crate::quick_actions::all() {
        v.extend([a.title, a.desc, a.prompt].map(String::from));
    }
    v.extend(crate::app::MODULE_FIELDS.iter().map(|(_, en)| en.to_string()));
    v.extend(crate::app::CACHE_TYPES_HELP.iter().map(|(_, en)| en.to_string()));
    v.push(crate::app::MODULE_EXAMPLE.into());
    v.push(crate::app::SYSTEM_PROMPT.into());
    for s in crate::scan::registry().iter().filter(|s| ["vendor-integrity", "config-integrity"].contains(&s.id())) {
        v.extend([s.name(), s.description(), s.help()].map(String::from));
    }
        // Severity::label, category_label, the provider catalog, the AI pattern providers
    for s in ["low", "medium", "high", "critical", "database", "integrity", "filesystem", "invisible"] {
        v.push(s.into());
    }
    for s in ["Anthropic (Claude CLI — local login)", "OpenAI (Codex CLI — local login)", "OpenAI-compatible endpoint"] {
        v.push(s.into());
    }
    v
}

/// Non-literal calls, reviewed one by one: (file, how many).
const DYNAMIC_CALLS: &[(&str, usize)] = &[
    ("src/app.rs", 10), // tables, example, system prompt, quick actions, catalog names
    ("src/aitext/page_ui.rs", 1), // the pattern's provider
    ("src/i18n.rs", 2), // tr → tr_in, category_label
    ("src/reviews/verdict.rs", 2), // both → tr_in, both_with → both
    ("src/scan/config_files.rs", 3), // name/description/help
    ("src/scan/mod.rs", 1), // Severity::label
    ("src/scan/vendor.rs", 3), // name/description/help
];

fn placeholders(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find('{') {
        let tail = &rest[i..];
        match tail.find('}') {
            Some(j) if !tail[1..j].contains(['{', ' ', '\n']) => {
                out.push(tail[..=j].to_string());
                rest = &tail[j + 1..];
            }
            _ => rest = &tail[1..],
        }
    }
    out.sort();
    out
}

#[test]
fn every_source_text_has_a_romanian_translation() {
    let cat = ro();
    assert!(!cat.keys.is_empty() && !cat.texts.is_empty(), "locales/ro.toml did not load");
        // [keys] ⇔ STRINGS
    let keys: BTreeSet<&str> = STRINGS.iter().map(|(k, _)| *k).collect();
    assert_eq!(keys.len(), STRINGS.len(), "duplicate key in STRINGS");
    let missing: Vec<_> = keys.iter().filter(|k| !cat.keys.contains_key(**k)).collect();
    assert!(missing.is_empty(), "keys without a Romanian text: {missing:?}");
    let orphans: Vec<_> = cat.keys.keys().filter(|k| !keys.contains(k.as_str())).collect();
    assert!(orphans.is_empty(), "[keys] not in STRINGS: {orphans:?}");
        // [texts] ⇔ the texts used in the code
    let mut used: BTreeSet<String> = dynamic_texts().into_iter().collect();
    let mut dynamic: BTreeMap<String, usize> = BTreeMap::new();
    let mut test_used: BTreeSet<String> = BTreeSet::new();
    for (file, src) in sources() {
        let tests = test_ranges(&src);
        for (_, line, lit) in scan(&src).calls {
            if tests.iter().any(|(a, b)| (*a..=*b).contains(&line)) {
                                // tests may look a text up; it only keeps the entry from being an orphan
                test_used.extend(lit);
                continue;
            }
            match lit {
                Some(v) => {
                    used.insert(v);
                }
                None => *dynamic.entry(file.clone()).or_default() += 1,
            }
        }
    }
    let expected: BTreeMap<String, usize> = DYNAMIC_CALLS.iter().map(|(f, n)| (f.to_string(), *n)).collect();
    assert_eq!(dynamic, expected, "non-literal tr/tr_in/both calls changed: add their texts to dynamic_texts()");
    let missing: Vec<_> = used.iter().filter(|en| !en.is_empty() && !cat.texts.contains_key(*en)).collect();
    assert!(missing.is_empty(), "texts without a Romanian translation: {missing:#?}");
    let orphans: Vec<_> = cat.texts.keys().filter(|en| !used.contains(*en) && !test_used.contains(*en)).collect();
    assert!(orphans.is_empty(), "[texts] not used in the code: {orphans:#?}");
        // the placeholders stay identical
    let mut pairs: Vec<(&str, &str)> = cat.texts.iter().map(|(en, ro)| (en.as_str(), ro.as_str())).collect();
    pairs.extend(STRINGS.iter().filter_map(|(k, en)| Some((*en, cat.keys.get(*k)?.as_str()))));
    for (en, ro) in pairs {
        assert_eq!(placeholders(en), placeholders(ro), "placeholders differ:\n  en: {en}\n  ro: {ro}");
    }
}

/// Romanian text allowed in non-test string literals: (file, fragment).
const ALLOWED_RO: &[(&str, &str)] = &[
    ("src/app.rs", "Română"),             // the language's own name in the language selector
    ("src/app.rs", "Mihai Călin Simion"), // the author's name in the assistant's prompt
];

#[test]
fn no_romanian_in_rust_string_literals() {
    let ro_chars = |s: &str| s.chars().any(|c| "ăâîșțşţĂÂÎȘȚŞŢ".contains(c));
    let mut bad = Vec::new();
    for (file, src) in sources() {
        let tests = test_ranges(&src);
        for (line, v) in scan(&src).lits {
            if tests.iter().any(|(a, b)| (*a..=*b).contains(&line)) || !ro_chars(&v) {
                continue;
            }
            let mut rest = v.clone();
            for (f, frag) in ALLOWED_RO {
                if *f == file {
                    rest = rest.replace(frag, "");
                }
            }
            if ro_chars(&rest) {
                bad.push(format!("{file}:{line}: {}", v.chars().take(80).collect::<String>()));
            }
        }
    }
    assert!(bad.is_empty(), "Romanian text in Rust sources (move it to locales/ro.toml):\n{}", bad.join("\n"));
}

#[test]
fn lexer_sees_literals_and_calls() {
    let s = scan("let a = tr(\"x\\n y\"); // tr(\"no\")\nlet c = 'q'; fn tr(e: &str) {}\nself.tr(k); tr_in(f(a, b), r#\"raw \"q\"\"#); tr(v);");
    let got: Vec<_> = s.calls.iter().map(|(n, _, l)| (n.as_str(), l.clone())).collect();
    assert_eq!(got, vec![("tr", Some("x\n y".to_string())), ("tr_in", Some("raw \"q\"".to_string())), ("tr", None)]);
    assert_eq!(s.lits.len(), 2);
    assert_eq!(unescape("a\\\n    b\\u{e9}"), "ab\u{e9}");
    assert_eq!(placeholders("{n} of {} {{x}} {a b}"), vec!["{n}", "{x}", "{}"]);
}
