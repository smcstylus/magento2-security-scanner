// SMCstylus M2 Scaner – AI leftover cleaning.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! Detection and cleaning of AI leftovers (spec §3.4). The result of `clean` is written to the
//! shop database after approval, so we remove exactly the leftover and nothing else.

use super::patterns::{Catalog, CleanKind, Tier};

#[derive(Clone, Debug)]
pub struct Hit {
    pub pattern_id: String,
    pub provider: String,
    pub tier: Tier,
    pub clean: CleanKind,
        /// Bytes in the text, on character boundaries.
    pub start: usize,
    pub end: usize,
}

/// Span of a raw match. `utm-ai-source` includes the terminator in the match; the hit takes
/// only the separator + the parameter (the `param` group). `markdown-heading` includes in the regex also the
/// first character of the heading (and possibly `>`); the hit takes only the `#`s + the spaces.
fn refine(kind: CleanKind, text: &str, m: (usize, usize)) -> (usize, usize) {
    if kind != CleanKind::MarkdownHeading {
        return m;
    }
    let s = &text[m.0..m.1];
    let Some(h) = s.find('#') else { return m };
    let hashes = s[h..].bytes().take_while(|&b| b == b'#').count();
    let rest = &s[h + hashes..];
    let ws = rest.bytes().take_while(|&b| b == b' ' || b == b'\t').count();
    (m.0 + h, m.0 + h + hashes + ws)
}

pub fn find(text: &str, lang: &str, cat: &Catalog) -> Vec<Hit> {
    let mut cand: Vec<Hit> = Vec::new();
    for p in cat.patterns.iter().filter(|p| p.applies_to(lang)) {
        let mut spans: Vec<(usize, usize)> = Vec::new();
        let has_param = p.regex.capture_names().flatten().any(|n| n == "param");
        if p.clean == CleanKind::StripUtmParam && !has_param {
                        // Without the `param` group the terminator would be part of the hit; `load` rejects such a thing,
                        // and a hand-built catalog is ignored here.
            continue;
        }
        if has_param {
                        // The terminator consumed by the match must not block the next parameter
                        // (`&utm_source=a&utm_source=b`): we resume the search from the end of the parameter.
            let mut pos = 0;
            while pos <= text.len() {
                let Some(c) = p.regex.captures_at(text, pos) else { break };
                let Some(m) = c.get(0) else { break };
                match c.name("param") {
                    Some(par) if par.end() > par.start() => {
                        spans.push((m.start(), par.end()));
                        pos = par.end().max(m.start() + 1);
                    }
                                        // `param` missing or empty: the match is skipped, we always advance at least one character.
                    _ => pos = m.start() + text[m.start()..].chars().next().map_or(1, char::len_utf8),
                }
                while pos < text.len() && !text.is_char_boundary(pos) {
                    pos += 1;
                }
            }
        } else {
            spans.extend(p.regex.find_iter(text).map(|m| (m.start(), m.end())));
        }
        for s in spans {
            let (start, end) = refine(p.clean, text, s);
            if start < end {
                cand.push(Hit {
                    pattern_id: p.id.clone(),
                    provider: p.provider.clone(),
                    tier: p.tier,
                    clean: p.clean,
                    start,
                    end,
                });
            }
        }
    }
        // Overlaps: more severe tier, then the longer match, then the leftmost one.
    cand.sort_by(|a, b| {
        a.tier
            .cmp(&b.tier)
            .then((b.end - b.start).cmp(&(a.end - a.start)))
            .then(a.start.cmp(&b.start))
    });
    let mut kept: Vec<Hit> = Vec::new();
    for h in cand {
        if !kept.iter().any(|k| h.start < k.end && k.start < h.end) {
            kept.push(h);
        }
    }
    kept.sort_by_key(|h| h.start);
    kept
}

/// Does the text contain HTML tags (`<p`, `</`) or the escaped variant (`&lt;p`, `&lt;/`)?
pub fn is_html(text: &str) -> bool {
    let b = text.as_bytes();
    let tag = |i: usize| b.get(i).is_some_and(|c| c.is_ascii_alphabetic() || *c == b'/');
    (0..b.len()).any(|i| {
        (b[i] == b'<' && tag(i + 1))
            || (b[i] == b'&' && b.len() >= i + 4 && b[i + 1..i + 4].eq_ignore_ascii_case(b"lt;") && tag(i + 4))
    })
}

fn is_sentence_end(c: char) -> bool {
    matches!(c, '.' | '!' | '?' | '…')
}

fn is_closer(c: char) -> bool {
    matches!(c, '"' | '\'' | '”' | '’' | '»' | ')' | ']')
}

fn starts_ci(s: &str, pat: &str) -> bool {
    s.len() >= pat.len() && s.as_bytes()[..pat.len()].eq_ignore_ascii_case(pat.as_bytes())
}

fn ends_ci(s: &str, pat: &str) -> bool {
    s.len() >= pat.len() && s.as_bytes()[s.len() - pat.len()..].eq_ignore_ascii_case(pat.as_bytes())
}

/// Boundaries that are never crossed: tags (literal or escaped) and newline.
fn hard_boundary_fwd(s: &str) -> bool {
    s.starts_with(['<', '>', '\n']) || starts_ci(s, "&lt;") || starts_ci(s, "&gt;")
}

/// Is `pos` inside a tag (`<a title="…">`, or the escaped form `&lt;…&gt;`)?
fn inside_tag(t: &str, pos: usize) -> bool {
    let lc = t.to_ascii_lowercase();
    let head = &lc[..pos];
    let check = |open: &str, close: &str| {
        let Some(o) = head.rfind(open) else { return false };
        if head.rfind(close).is_some_and(|c| c > o) {
            return false;
        }
        lc[o + open.len()..].chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '/' || c == '!')
    };
    check("<", ">") || check("&lt;", "&gt;")
}

/// The sentence containing `[hs, he)`: from the end of the previous sentence (or a tag /
/// newline boundary / the start of the text) to its end, including the spaces that
/// follow. `None` = the sentence is inside a tag (attribute): it is not cleaned.
fn sentence_span(t: &str, hs: usize, he: usize) -> Option<(usize, usize)> {
    if inside_tag(t, hs) {
        return None;
    }
    let mut start = hs;
    while let Some(prev) = t[..start].chars().next_back() {
        let head = &t[..start];
        if matches!(prev, '<' | '>' | '\n') || ends_ci(head, "&lt;") || ends_ci(head, "&gt;") {
            break;
        }
        if prev.is_whitespace() || ends_ci(head, "&nbsp;") {
                        // What precedes the spaces: if it is a sentence end (with optional quotes), the sentence starts here.
            let mut q = head;
            loop {
                let tq = q.trim_end_matches(char::is_whitespace);
                if tq.len() < q.len() {
                    q = tq;
                } else if ends_ci(q, "&nbsp;") {
                    q = &q[..q.len() - 6];
                } else {
                    break;
                }
            }
            if strip_closers_end(q).chars().next_back().is_some_and(is_sentence_end) {
                break;
            }
        }
        start -= prev.len_utf8();
    }
    let mut i = he;
    while i < t.len() {
        let rest = &t[i..];
        if hard_boundary_fwd(rest) {
            return Some((start, i));
        }
        let c = rest.chars().next()?;
        i += c.len_utf8();
        if is_sentence_end(c) {
            let mut j = i;
            loop {
                let n = closer_len_at(&t[j..]);
                if n == 0 {
                    break;
                }
                j += n;
            }
            let r = &t[j..];
            if r.is_empty() || r.starts_with(char::is_whitespace) || hard_boundary_fwd(r) || entity_len(r) > 0 {
                let mut e = j;
                loop {
                    let r = &t[e..];
                    if r.starts_with([' ', '\t']) {
                        e += 1;
                    } else if starts_ci(r, "&nbsp;") {
                        e += 6;
                    } else {
                        break;
                    }
                }
                return Some((start, e));
            }
        }
    }
    Some((start, t.len()))
}

/// Length of the `&`/`&amp;`/`&#38;`/`&#038;` separator at the start of `s` (0 = none).
fn amp_len(s: &str) -> usize {
    let b = s.as_bytes();
    for pat in ["&amp;", "&#038;", "&#38;"] {
        if b.len() >= pat.len() && b[..pat.len()].eq_ignore_ascii_case(pat.as_bytes()) {
            return pat.len();
        }
    }
        // A plain `&` is a separator only if it does not start an entity (`&quot;`, `&#039;`…): that one is a terminator.
    usize::from(b.first() == Some(&b'&') && entity_len(s) == 0)
}

/// Length of the HTML entity (`&name;`, `&#123;`, `&#x1F;`) at the start of `s`, 0 if there is none.
fn entity_len(s: &str) -> usize {
    let b = s.as_bytes();
    if b.first() != Some(&b'&') {
        return 0;
    }
    let mut i = 1;
    if b.get(i) == Some(&b'#') {
        i += 1;
        let hex = matches!(b.get(i), Some(b'x' | b'X'));
        if hex {
            i += 1;
        }
        let st = i;
        while b.get(i).is_some_and(|c| if hex { c.is_ascii_hexdigit() } else { c.is_ascii_digit() }) {
            i += 1;
        }
        if i == st {
            return 0;
        }
    } else {
        let st = i;
        while b.get(i).is_some_and(u8::is_ascii_alphanumeric) {
            i += 1;
        }
        if i == st || !b[st].is_ascii_alphabetic() {
            return 0;
        }
    }
    if b.get(i) == Some(&b';') {
        i + 1
    } else {
        0
    }
}

/// Entity that closes a quotation/parenthesis (`&quot;`, `&rdquo;`, `&#8221;`, `&#039;`, `&raquo;`…).
fn is_closer_entity(e: &str) -> bool {
    let inner = e[1..e.len() - 1].to_ascii_lowercase();
    if let Some(n) = inner.strip_prefix('#') {
        let v = match n.strip_prefix('x') {
            Some(h) => u32::from_str_radix(h, 16),
            None => n.parse(),
        };
        return v.is_ok_and(|v| matches!(v, 34 | 39 | 0xBB | 0x2019 | 0x201D));
    }
    matches!(inner.as_str(), "quot" | "apos" | "rdquo" | "rsquo" | "raquo")
}

/// Length of a closer (character or entity) at the start of `s`, 0 if none.
fn closer_len_at(s: &str) -> usize {
    match s.chars().next() {
        Some(c) if is_closer(c) => c.len_utf8(),
        Some('&') => {
            let n = entity_len(s);
            if n > 0 && is_closer_entity(&s[..n]) {
                n
            } else {
                0
            }
        }
        _ => 0,
    }
}

/// Strips the closers (characters or entities) from the end of `q`.
fn strip_closers_end(mut q: &str) -> &str {
    loop {
        if let Some(c) = q.chars().next_back().filter(|&c| is_closer(c)) {
            q = &q[..q.len() - c.len_utf8()];
        } else if q.ends_with(';') {
                        // Byte search: `&` is ASCII, so the position found is always a character boundary.
            let from = q.len().saturating_sub(12);
            let Some(a) = q.as_bytes()[from..]
                .iter()
                .rposition(|&b| b == b'&')
                .map(|a| a + from)
                .filter(|&a| entity_len(&q[a..]) == q.len() - a)
            else {
                return q;
            };
            if is_closer_entity(&q[a..]) {
                q = &q[..a];
            } else {
                return q;
            }
        } else {
            return q;
        }
    }
}

/// `s` starts with a query parameter: `name=` or a name without a value followed by a terminator
/// (not by `;`: `quot;` from `&amp;quot;` is not a parameter).
fn param_follows(s: &str) -> bool {
    let n = s
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'[' | b']' | b'%'))
        .count();
    n > 0
        && s[n..]
            .chars()
            .next()
            .is_none_or(|c| c.is_whitespace() || matches!(c, '=' | '&' | '#' | '"' | '\'' | '<' | '>'))
}

/// `s` starts with what ends a URL: end of text, space, `" ' # < >` or their entity
/// (quote/apostrophe, `&lt;`, `&gt;`, `&nbsp;`). Another entity (`&flag;`) is not a terminator.
fn terminator_follows(s: &str) -> bool {
    match entity_len(s) {
        0 => s.chars().next().is_none_or(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '#' | '<' | '>')),
        n => {
            is_closer_entity(&s[..n])
                || matches!(s[1..n - 1].to_ascii_lowercase().as_str(), "lt" | "gt" | "nbsp" | "#60" | "#62" | "#160")
        }
    }
}

/// Removes the `utm_source` parameter (hit = separator + parameter) keeping the URL valid.
fn strip_utm(w: &mut String, h: &Hit) {
    if w.get(h.start..h.end).is_none() {
        return;
    }
    if w[h.start..].starts_with('?') {
                // `?` + parameter + separators (`&&` included). If another parameter follows them,
                // the `?` stays; otherwise everything goes (`?utm…&"` -> `"`), so the separator does not get in the way.
        let mut k = h.end;
        loop {
            let s = amp_len(&w[k..]);
            if s == 0 {
                break;
            }
            k += s;
        }
        let rest = &w[k..];
        if param_follows(rest) {
            w.replace_range(h.start + 1..k, "");
        } else if terminator_follows(rest) {
            w.replace_range(h.start..k, "");
        }
                // Otherwise what follows is neither a parameter nor a terminator (`&amp;quot;`, `&amp;amp;b=1`,
                // `&flag;`): the URL's shape is ambiguous, so the text stays unchanged. A wrong rewrite
                // would change the meaning of the link on the live shop.
    } else {
        w.replace_range(h.start..h.end, "");
    }
}

pub fn clean(text: &str, hits: &[Hit], max_tier: Tier) -> String {
    let mut todo: Vec<&Hit> = hits
        .iter()
        .filter(|h| h.tier <= max_tier && h.clean != CleanKind::None)
        .filter(|h| h.start < h.end && h.end <= text.len())
        .filter(|h| text.is_char_boundary(h.start) && text.is_char_boundary(h.end))
        .collect();
        // From the last hit to the first: the earlier indices stay valid.
    todo.sort_by_key(|h| std::cmp::Reverse(h.start));
    let mut w = text.to_string();
        // The leftmost position touched; a hit that exceeds it was already swallowed
        // (sentence removed) and is skipped.
    let mut limit = usize::MAX;
    for h in todo {
        if h.end > limit {
            continue;
        }
        match h.clean {
            CleanKind::Remove => {
                w.replace_range(h.start..h.end, "");
                limit = h.start;
            }
            CleanKind::RemoveWithSpace => {
                                // The space before is removed only if no word follows the marker
                                // (otherwise "Prima. [cite_start]A doua." would get glued together).
                let glue = w[h.end..].chars().next().is_none_or(|c| !c.is_alphanumeric());
                let s = if glue && h.start > 0 && w.as_bytes()[h.start - 1] == b' ' { h.start - 1 } else { h.start };
                w.replace_range(s..h.end, "");
                limit = s;
            }
            CleanKind::StripUtmParam => {
                strip_utm(&mut w, h);
                limit = h.start;
            }
            CleanKind::MarkdownBold => {
                let s = &w[h.start..h.end];
                let inner = s.strip_prefix("**").and_then(|s| s.strip_suffix("**"));
                let Some(inner) = inner else { continue };
                let rep = if is_html(text) { format!("<strong>{inner}</strong>") } else { inner.to_string() };
                w.replace_range(h.start..h.end, &rep);
                limit = h.start;
            }
            CleanKind::MarkdownHeading => {
                w.replace_range(h.start..h.end, "");
                limit = h.start;
            }
            CleanKind::RemoveSentence => {
                let Some((s, e)) = sentence_span(&w, h.start, h.end) else { continue };
                w.replace_range(s..e, "");
                limit = s;
            }
            CleanKind::None => {}
        }
    }
    w
}

/// Numeric codes, not literals: the glyph check (`check_glyphs.py`) would otherwise require
/// in fonts characters that are never drawn.
pub fn is_invisible(c: char) -> bool {
    matches!(c as u32, 0x200B | 0x200C | 0x200D | 0x2060 | 0xFEFF | 0x00AD | 0x202F)
}

/// (before, match, after), ±`radius` characters; invisibles in the match appear as `⟦ZW⟧`.
pub fn fragment(text: &str, hit: &Hit, radius: usize) -> (String, String, String) {
    let mut s = hit.start.min(text.len());
    while !text.is_char_boundary(s) {
        s -= 1;
    }
    let mut e = hit.end.clamp(s, text.len());
    while !text.is_char_boundary(e) {
        e += 1;
    }
    let before: Vec<char> = text[..s].chars().rev().take(radius).collect();
    let before: String = before.into_iter().rev().collect();
    let after: String = text[e..].chars().take(radius).collect();
    let mid: String = text[s..e]
        .chars()
        .map(|c| if is_invisible(c) { "⟦ZW⟧".to_string() } else { c.to_string() })
        .collect();
    (before, mid, after)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aitext::patterns::load_from;

    fn cat() -> Catalog {
        load_from(include_str!("../../assets/ai-patterns.toml"), None).unwrap()
    }
    fn run(text: &str, lang: &str, tier: Tier) -> String {
        let c = cat();
        clean(text, &find(text, lang, &c), tier)
    }

    #[test]
    fn removes_oaicite_and_one_space() {
        let t = "durabilității în timp. :contentReference[oaicite:0]{index=0} &lt;/p&gt;";
        assert_eq!(run(t, "ro", Tier::Sure), "durabilității în timp. &lt;/p&gt;");
        let t2 = "a :contentReference[oaicite:0]{index=0} b :contentReference[oaicite:1]{index=1} c";
        assert_eq!(run(t2, "ro", Tier::Sure), "a b c");
    }

    #[test]
    fn remove_with_space_takes_only_one_ascii_space() {
                // Of two spaces only one is removed; tab and &nbsp; stay.
        assert_eq!(run("a  [cite: 1] b", "en", Tier::Sure), "a  b");
        assert_eq!(run("a\t[cite: 1] b", "en", Tier::Sure), "a\t b");
        assert_eq!(run("a&nbsp;[cite: 1] b", "en", Tier::Sure), "a&nbsp; b");
        assert_eq!(run("[cite: 1]x", "en", Tier::Sure), "x");
    }

    #[test]
    fn strips_only_utm_param() {
        let t = "<a href=\"https://x.ro/a?utm_source=chatgpt.com&b=1\">";
        assert_eq!(run(t, "ro", Tier::Sure), "<a href=\"https://x.ro/a?b=1\">");
        assert_eq!(run("https://x.ro/a?utm_source=chatgpt.com\"", "ro", Tier::Sure), "https://x.ro/a\"");
    }

    #[test]
    fn utm_quoted_href_keeps_closing_quote() {
        let t = "<a href=\"https://x.ro/a?utm_source=chatgpt.com\">text</a>";
        assert_eq!(run(t, "ro", Tier::Sure), "<a href=\"https://x.ro/a\">text</a>");
        let t = "<a href='https://x.ro/a?b=1&utm_source=openai'>t</a>";
        assert_eq!(run(t, "ro", Tier::Sure), "<a href='https://x.ro/a?b=1'>t</a>");
    }

    #[test]
    fn utm_separator_variants() {
        let l = "ro";
        assert_eq!(run("x.ro/a?b=1&utm_source=chatgpt.com&c=2", l, Tier::Sure), "x.ro/a?b=1&c=2");
        assert_eq!(run("x.ro/a?b=1&utm_source=chatgpt.com", l, Tier::Sure), "x.ro/a?b=1");
        assert_eq!(run("x.ro/a?b=1&amp;utm_source=chatgpt.com&amp;c=2", l, Tier::Sure), "x.ro/a?b=1&amp;c=2");
        assert_eq!(run("x.ro/a?b=1&amp;utm_source=chatgpt.com\"", l, Tier::Sure), "x.ro/a?b=1\"");
        assert_eq!(run("x.ro/a?utm_source=chatgpt.com&amp;b=1", l, Tier::Sure), "x.ro/a?b=1");
        assert_eq!(run("x.ro/a?utm_source=chatgpt.com#top", l, Tier::Sure), "x.ro/a#top");
        assert_eq!(run("x.ro/a?utm_source=chatgpt.com", l, Tier::Sure), "x.ro/a");
                // Another utm_source (not AI) stays.
        assert_eq!(run("x.ro/a?utm_source=newsletter&b=1", l, Tier::Sure), "x.ro/a?utm_source=newsletter&b=1");
    }

    #[test]
    fn utm_first_param_with_separator_but_no_next_param() {
        let l = "ro";
        assert_eq!(run("/a?utm_source=chatgpt.com&\"", l, Tier::Sure), "/a\"");
        assert_eq!(run("/a?utm_source=chatgpt.com&amp;\"", l, Tier::Sure), "/a\"");
        assert_eq!(run("/a?utm_source=chatgpt.com&&b=1", l, Tier::Sure), "/a?b=1");
        assert_eq!(run("/a?utm_source=chatgpt.com&#top", l, Tier::Sure), "/a#top");
        assert_eq!(run("/a?utm_source=chatgpt.com&", l, Tier::Sure), "/a");
    }

    #[test]
    fn utm_entity_terminators_are_never_consumed() {
        let l = "ro";
        for e in ["&#039;", "&#39;", "&#34;", "&quot;", "&gt;", "&lt;", "&nbsp;"] {
            assert_eq!(run(&format!("x.ro/a?utm_source=chatgpt.com{e}"), l, Tier::Sure), format!("x.ro/a{e}"));
            assert_eq!(run(&format!("x.ro/a?x=1&utm_source=chatgpt.com{e}"), l, Tier::Sure), format!("x.ro/a?x=1{e}"));
        }
        assert_eq!(
            run("&lt;a href=&quot;https://x.ro/?utm_source=chatgpt.com&quot;&gt;", l, Tier::Sure),
            "&lt;a href=&quot;https://x.ro/&quot;&gt;"
        );
        assert_eq!(run("/a?utm_source=chatgpt.com&amp;b=1&quot;", l, Tier::Sure), "/a?b=1&quot;");
        assert_eq!(run("/a?x=1&amp;utm_source=chatgpt.com&quot;", l, Tier::Sure), "/a?x=1&quot;");
        assert_eq!(run("/a?utm_source=chatgpt.com&amp;&quot;", l, Tier::Sure), "/a&quot;");
                // A parameter without a value = still a parameter (the URL's meaning stays).
        assert_eq!(run("/a?utm_source=chatgpt.com&flag", l, Tier::Sure), "/a?flag");
        assert_eq!(run("/a?utm_source=chatgpt.com&flag&b=1", l, Tier::Sure), "/a?flag&b=1");
    }

    #[test]
    fn utm_ambiguous_shape_is_left_unchanged() {
                // After `?utm…` + separator neither a parameter nor a terminator follows: ambiguous URL,
                // the text stays identical (the hit is still reported).
        for t in [
            "/a?utm_source=chatgpt.com&flag;",
            "/a?utm_source=chatgpt.com&amp;&flag;",
            "/a?utm_source=chatgpt.com&amp;amp;b=1",
            "/?utm_source=chatgpt.com&amp;quot;&amp;gt;",
            "<a href=\"/a?utm_source=chatgpt.com&amp;/b\">x</a>",
        ] {
            assert_eq!(find(t, "ro", &cat()).len(), 1, "{t}");
            assert_eq!(run(t, "ro", Tier::Sure), t);
        }
    }

    #[test]
    fn strip_closers_end_is_multibyte_safe() {
        assert_eq!(strip_closers_end("xăăăăăă;"), "xăăăăăă;");
        assert_eq!(strip_closers_end("Ok.ăă&quot;"), "Ok.ăă");
        let c = cat();
        let t = "…ăăăăăă; Iată o descriere. Final.";
        assert_eq!(clean(t, &find(t, "ro", &c), Tier::Review), "Final.");
    }

    #[test]
    fn robustness_combined_fragments_never_panic() {
        let c = cat();
        let frag: &[&str] = &[
            "ă", "ș", "ț", "î", "â", "😀", "漢字", "\u{E200}", "\u{E201}", "\u{E202}", "\u{200B}", "\u{202F}",
            "&amp;", "&quot;", "&#039;", "&lt;", "&gt;", "&nbsp;", "&", ";", ". ", "! ", ".", "\n", " ", "<p>",
            "</p>", "&lt;p&gt;", "<a href=\"", "\"", "'", "?", "#", "=", "**", "## ", "- ",
            "https://x.ro/a?utm_source=chatgpt.com", "&utm_source=openai", "&amp;utm_source=gemini&amp;b=1",
            ":contentReference[oaicite:0]{index=0}", "[oaicite:3]", "[cite: 1]", "[cite_start]", "[citation:2]",
            "[web:1]", "[^1^]", "\u{E200}cite\u{E202}turn0search0\u{E201}", "\u{3010}4\u{2020}source\u{3011}",
            "<grok:render a=\"1\">x</grok:render>", "oaicite", "Cuvânt[1]", "[Nume produs]",
            "Sigur! Iată o descriere.", "Certainly! Here is it.", "I hope this helps", "Bien sûr ! Voici",
            "lorem ipsum", "Helen Smith, 3 days ago",
        ];
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move |m: usize| {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            ((x >> 33) as usize) % m
        };
        for _ in 0..1000 {
            let n = 1 + next(8);
            let t: String = (0..n).map(|_| frag[next(frag.len())]).collect();
            for lang in ["ro", "fr", "de"] {
                let hits = find(&t, lang, &c);
                assert!(hits.windows(2).all(|w| w[0].end <= w[1].start), "{t:?}");
                let sure = clean(&t, &hits, Tier::Sure);
                let _ = clean(&t, &hits, Tier::Review);
                for h in &hits {
                    let _ = fragment(&t, h, 5);
                }
                if !hits.iter().any(|h| h.tier == Tier::Sure && h.clean != CleanKind::None) {
                    assert_eq!(sure, t, "Sure without a sure hit modified the text: {t:?}");
                }
            }
        }
    }

    #[test]
    fn sentence_entity_closers_and_boundaries() {
        for c in ["&rdquo;", "&quot;", "&#8221;", "&#39;", "&#039;", "&raquo;", "&#x201D;"] {
            assert_eq!(
                run(&format!("Ok. Iată o descriere.{c} Final."), "ro", Tier::Review),
                "Ok. Final.",
                "{c}"
            );
            assert_eq!(
                run(&format!("Ok.{c} Iată o descriere. Final."), "ro", Tier::Review),
                format!("Ok.{c} Final."),
                "{c}"
            );
        }
                // Another entity after a sentence end = boundary, not crossed.
        assert_eq!(run("Ok. Iată o descriere.&hellip;Final.", "ro", Tier::Review), "Ok. &hellip;Final.");
                // Entity inside the sentence (accented letters) does not stop it.
        assert_eq!(run("Ok. Iată o descriere &icirc;n timp. Final.", "ro", Tier::Review), "Ok. Final.");
    }

    #[test]
    fn remove_with_space_keeps_space_before_a_word() {
        assert_eq!(run("Prima. [cite_start]A doua.", "en", Tier::Sure), "Prima. A doua.");
        assert_eq!(run("Prima [cite: 1]. A doua.", "en", Tier::Sure), "Prima. A doua.");
        assert_eq!(run("Prima [cite: 1]<br>A", "en", Tier::Sure), "Prima<br>A");
        assert_eq!(run("Prima [cite: 1]&nbsp;A", "en", Tier::Sure), "Prima&nbsp;A");
        assert_eq!(run("Prima [cite: 1]", "en", Tier::Sure), "Prima");
    }

    #[test]
    fn sentence_inside_a_tag_is_left_alone() {
        for t in [
            "<a title=\"Iată o descriere a produsului\">x</a>",
            "<img alt=\"Sper că te ajută. Foto\">",
            "&lt;a title=\"Iată o descriere\"&gt;x&lt;/a&gt;",
        ] {
            assert_eq!(run(t, "ro", Tier::Review), t);
            assert!(!find(t, "ro", &cat()).is_empty(), "still reported");
        }
    }

    #[test]
    fn sentence_boundaries_escaped_html_nbsp_quotes_newline() {
        assert_eq!(
            run("&lt;p&gt;Iată o descriere bună.&lt;/p&gt;&lt;p&gt;Alt.&lt;/p&gt;", "ro", Tier::Review),
            "&lt;p&gt;&lt;/p&gt;&lt;p&gt;Alt.&lt;/p&gt;"
        );
        assert_eq!(run("Ok.&nbsp;Iată o descriere.&nbsp;Final.", "ro", Tier::Review), "Ok.&nbsp;Final.");
        assert_eq!(run("Ok. Iată o descriere.” Final.", "ro", Tier::Review), "Ok. Final.");
        assert_eq!(run("Ok.” Iată o descriere. Final.", "ro", Tier::Review), "Ok.” Final.");
        assert_eq!(run("Ok. Iată o descriere (bună.) Final.", "ro", Tier::Review), "Ok. Final.");
        assert_eq!(
            run("Linia 1\nIată o descriere fără punct\nLinia 3.", "ro", Tier::Review),
            "Linia 1\n\nLinia 3."
        );
        assert_eq!(run("Ok. Iată o descriere.\nFinal.", "ro", Tier::Review), "Ok. \nFinal.");
    }

    #[test]
    fn empty_or_missing_param_cannot_hang_find() {
        let toml = |re: &str| {
            format!(
                "[[pattern]]\nid = \"e\"\nprovider = \"p\"\ntier = \"sure\"\nregex = '''{re}'''\n\
                 clean = \"strip_utm_param\"\nprefilter = [\"?\"]\nlabel = \"l\"\nlabel_ro = \"l\"\n"
            )
        };
                // `param` may be empty: the match is skipped, the search advances.
        let c = load_from(&toml(r"\?(?P<param>a*)"), None).unwrap();
        assert!(find("x?b?ă?", "ro", &c).is_empty());
                // A hand-built catalog without `param` is ignored (does not delete the terminator).
        let mut c = load_from(&toml(r"\?(?P<param>a)"), None).unwrap();
        c.patterns[0].regex = regex::Regex::new(r#"\?utm_source=x""#).unwrap();
        assert!(find("?utm_source=x\"", "ro", &c).is_empty());
    }

    #[test]
    fn utm_two_in_a_row() {
        let t = "x.ro/a?utm_source=chatgpt.com&utm_source=gemini&b=1";
        assert_eq!(run(t, "ro", Tier::Sure), "x.ro/a?b=1");
        assert_eq!(run("x.ro/a?utm_source=chatgpt.com&utm_source=gemini\"", "ro", Tier::Sure), "x.ro/a\"");
    }

    #[test]
    fn zero_width_removed_but_fr_narrow_nbsp_kept() {
        assert_eq!(run("Ziegel\u{200B}\u{200B}steine", "de", Tier::Review), "Ziegelsteine");
        let c = cat();
        let t = "Prix\u{202F}:";
        assert!(find(t, "fr", &c).is_empty());
        assert_eq!(run(t, "fr", Tier::Review), t);
                // On other languages U+202F is reported.
        assert_eq!(find(t, "ro", &c).len(), 1);
    }

    #[test]
    fn markdown_bold_html_and_text() {
        assert_eq!(run("<p>**Rezistent**</p>", "ro", Tier::Review), "<p><strong>Rezistent</strong></p>");
        assert_eq!(run("**Rezistent**", "ro", Tier::Review), "Rezistent");
        assert_eq!(run("a &lt;b&gt; **x**", "ro", Tier::Review), "a &lt;b&gt; <strong>x</strong>");
        assert_eq!(run("2 < 3 **x**", "ro", Tier::Review), "2 < 3 x");
        assert!(!is_html("a &lt; b"));
        assert!(is_html("<br/>") && is_html("&lt;/p&gt;") && is_html("</p>"));
    }

    #[test]
    fn markdown_heading_drops_hashes_only() {
        assert_eq!(run("## Titlu", "ro", Tier::Review), "Titlu");
        assert_eq!(run("<p>## Titlu</p>", "ro", Tier::Review), "<p>Titlu</p>");
        assert_eq!(run("intro\n### Titlu\ncorp", "ro", Tier::Review), "intro\nTitlu\ncorp");
        assert_eq!(run("## **Titlu**", "ro", Tier::Review), "Titlu");
        assert_eq!(run("<p>## **T**</p>", "ro", Tier::Review), "<p><strong>T</strong></p>");
    }

    #[test]
    fn chatbot_sentence_removed_only_at_review_tier() {
        let t = "Sigur! Iată o descriere. Piatra e rezistentă.";
        assert_eq!(run(t, "ro", Tier::Sure), t);
        assert_eq!(run(t, "ro", Tier::Review), "Piatra e rezistentă.");
    }

    #[test]
    fn sentence_never_crosses_a_tag() {
        assert_eq!(
            run("<p>Piatră. Sper că te ajută.</p><p>Alt text.</p>", "ro", Tier::Review),
            "<p>Piatră. </p><p>Alt text.</p>"
        );
        assert_eq!(
            run("<p>Sigur! Iată o descriere</p><p>Alt text.</p>", "ro", Tier::Review),
            "<p></p><p>Alt text.</p>"
        );
                // A dot in the middle of a number does not end the sentence.
        assert_eq!(run("Are 3.5 mm. I hope this helps you. Final.", "en", Tier::Review), "Are 3.5 mm. Final.");
    }

    #[test]
    fn sentence_removal_swallows_inner_sure_hit_without_corruption() {
        let t = "Ok. Iată o descriere [cite: 1] bună. Final.";
        assert_eq!(run(t, "ro", Tier::Review), "Ok. Final.");
        let t = "Ok. [cite: 1] Iată o descriere bună. Final.";
        assert_eq!(run(t, "ro", Tier::Review), "Ok. Final.");
    }

    #[test]
    fn clean_only_sure_keeps_review_hits() {
        let c = cat();
        let t = "a :contentReference[oaicite:0]{index=0} b\u{200B}c";
        let out = clean(t, &find(t, "ro", &c), Tier::Sure);
        assert_eq!(out, "a b\u{200B}c");
        let hits = find(&out, "ro", &c);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].tier, Tier::Review);
    }

        /// An icon-font glyph (private use area) does not disappear on "Clean all" (Sure only).
    #[test]
    fn stray_pua_icon_survives_clean_all() {
        let t = "<i class=\"porto-icon\">\u{E250}</i> Livrare";
        assert_eq!(run(t, "ro", Tier::Sure), t);
        assert_eq!(run(t, "ro", Tier::Review), "<i class=\"porto-icon\"></i> Livrare");
    }

    #[test]
    fn placeholder_never_cleaned() {
        assert_eq!(run("[Nume produs] e frumos", "ro", Tier::Info), "[Nume produs] e frumos");
        assert_eq!(run("[Nume produs] e frumos", "ro", Tier::Review), "[Nume produs] e frumos");
    }

    #[test]
    fn find_is_sorted_and_non_overlapping_more_severe_wins() {
        let c = cat();
        let t = "x [cite: 1] y\u{200B}z [^1^]";
        let h = find(t, "ro", &c);
        assert!(h.windows(2).all(|w| w[0].end <= w[1].start));
        assert_eq!(h.len(), 3);
                // PUA inside a new citation: the citation wins (Sure, longer).
        let t = "a \u{E200}cite\u{E202}turn0search0\u{E201} b";
        let h = find(t, "ro", &c);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].pattern_id, "chatgpt-cite-pua");
        assert_eq!(clean(t, &h, Tier::Sure), "a b");
    }

    #[test]
    fn fragment_marks_invisible() {
        let c = cat();
        let t = "Ziegel\u{200B}steine";
        let h = &find(t, "de", &c)[0];
        let (b, m, a) = fragment(t, h, 3);
        assert_eq!((b.as_str(), m.as_str(), a.as_str()), ("gel", "⟦ZW⟧", "ste"));
                // Radius in characters, not bytes; the text edge does not panic.
        let t = "ăîâ[cite: 1]șț";
        let h = &find(t, "ro", &c)[0];
        let (b, m, a) = fragment(t, h, 2);
        assert_eq!((b.as_str(), m.as_str(), a.as_str()), ("îâ", "[cite: 1]", "șț"));
        let (b, _, a) = fragment(t, h, 50);
        assert_eq!((b.as_str(), a.as_str()), ("ăîâ", "șț"));
    }

    #[test]
    fn multibyte_text_is_cut_on_char_boundaries() {
        assert_eq!(run("ăă [cite: 1] țț", "ro", Tier::Sure), "ăă țț");
    }
}
