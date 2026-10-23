// SMCstylus M2 Scaner – review verdicts.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! The reviews verdict (spec §4.3): rules in order, the first verdict wins.
use super::Review;
use crate::i18n::tr;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Attack,
    Bot,
    Question,
    Ok,
}

#[derive(Clone, Debug, PartialEq)]
pub struct VerdictResult {
    pub verdict: Verdict,
    pub reason_ro: String,
    pub reason_en: String,
    pub manual: bool,
    pub duplicate_of: Option<u64>,
}

/// The heuristics thresholds (the `[settings]` section); all mandatory in the embedded file.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub gibberish_min_title_len: usize,
    pub gibberish_max_vowel_ratio: f64,
    pub gibberish_min_consonant_run: usize,
    pub gibberish_max_detail_chars: usize,
    pub burst_min_reviews: usize,
    pub burst_window_secs: i64,
    pub burst_import_min: usize,
    pub duplicate_min_chars: usize,
    pub foreign_script_langs: Vec<String>,
    pub foreign_script_min_chars: usize,
    pub random_nick_min_len: usize,
    pub random_nick_max_len: usize,
}

pub struct Rule {
        // the identifier from the rules file (used only by the merge, on RawRule)
    #[allow(dead_code)]
    pub id: String,
    pub verdict: Verdict,
    pub regex: regex::Regex,
    pub nickname: bool,
    pub needs_qmark: bool,
    pub show_match: bool,
    pub support: bool,
    pub own_host_ok: bool,
    pub label_ro: String,
    pub label_en: String,
}

pub struct Rules {
    pub rules: Vec<Rule>,
    pub settings: Settings,
}

#[derive(Deserialize)]
struct RawRule {
    id: String,
    verdict: Verdict,
    regex: String,
    #[serde(default)]
    nickname: bool,
    #[serde(default)]
    needs_qmark: bool,
    #[serde(default)]
    show_match: bool,
    #[serde(default)]
    support: bool,
    #[serde(default)]
    own_host_ok: bool,
        /// English label (the source text) and its Romanian translation (empty = the English one).
    label: String,
    #[serde(default)]
    label_ro: String,
}

#[derive(Deserialize)]
struct File {
    #[serde(default)]
    settings: toml::Table,
    #[serde(default)]
    rule: Vec<RawRule>,
}

impl RawRule {
    fn compile(self) -> Result<Rule> {
        let id = self.id;
        if self.verdict == Verdict::Ok {
            bail!("{}", tr("rule '{id}': the „ok” verdict is not given by rules").replace("{id}", &id));
        }
        if self.support && self.verdict != Verdict::Bot {
            bail!("{}", tr("rule '{id}': `support` exists only for „bot”").replace("{id}", &id));
        }
        let regex = regex::Regex::new(&self.regex).with_context(|| tr("rule '{id}': invalid regex").replace("{id}", &id))?;
        Ok(Rule {
            id,
            verdict: self.verdict,
            regex,
            nickname: self.nickname,
            needs_qmark: self.needs_qmark,
            show_match: self.show_match,
            support: self.support,
            own_host_ok: self.own_host_ok,
            label_ro: if self.label_ro.is_empty() { self.label.clone() } else { self.label_ro },
            label_en: self.label,
        })
    }
}

pub(super) const BUNDLED: &str = include_str!("../../assets/review-rules.toml");

/// The embedded rules, overridden/extended from `config_dir()/review-rules.toml`.
pub fn load_rules() -> Result<Rules> {
    load_rules_from(BUNDLED, Some(&crate::config::config_dir().join("review-rules.toml")))
}

/// The same `id` replaces the rule in its position, a new `id` is appended at the end;
/// the user's `[settings]` keys replace the thresholds one by one.
pub fn load_rules_from(bundled: &str, user: Option<&Path>) -> Result<Rules> {
    let base = toml::from_str::<File>(bundled).context(tr("invalid embedded rules"))?;
    let (mut settings, mut raws) = (base.settings, base.rule);
    if let Some(p) = user.filter(|p| p.exists()) {
        let txt = std::fs::read_to_string(p).with_context(|| format!("{} {}", tr("reading"), p.display()))?;
        let extra = toml::from_str::<File>(&txt).with_context(|| format!("{} invalid", p.display()))?;
        settings.extend(extra.settings);
        for r in extra.rule {
            match raws.iter_mut().find(|x| x.id == r.id) {
                Some(slot) => *slot = r,
                None => raws.push(r),
            }
        }
    }
    let settings: Settings = toml::Value::Table(settings).try_into().context("[settings] invalid")?;
    Ok(Rules { rules: raws.into_iter().map(RawRule::compile).collect::<Result<_>>()?, settings })
}

/// Lowercase, no diacritics, ASCII apostrophes/quotes, collapsed spaces.
pub(crate) fn norm(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut space = false;
    for ch in s.chars().flat_map(char::to_lowercase) {
        if ch.is_whitespace() {
            space = !out.is_empty();
            continue;
        }
        if space {
            out.push(' ');
            space = false;
        }
        match fold(ch) {
            Some(f) => out.push_str(f),
            None => out.push(ch),
        }
    }
    out
}

fn fold(c: char) -> Option<&'static str> {
    Some(match c {
        'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' => "a",
        'ç' | 'ć' | 'č' => "c",
        'ď' | 'đ' => "d",
        'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ę' | 'ě' => "e",
        'ì' | 'í' | 'î' | 'ï' | 'ī' => "i",
        'ł' => "l",
        'ñ' | 'ń' | 'ň' => "n",
        'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ő' => "o",
        'ř' => "r",
        'ś' | 'š' | 'ș' | 'ş' => "s",
        'ț' | 'ţ' | 'ť' => "t",
        'ù' | 'ú' | 'û' | 'ü' | 'ů' | 'ū' | 'ű' => "u",
        'ý' | 'ÿ' => "y",
        'ź' | 'ż' | 'ž' => "z",
        'ß' => "ss",
        'œ' => "oe",
        'æ' => "ae",
        '\u{2018}' | '\u{2019}' | '\u{201B}' | '\u{2032}' | '`' | '´' => "'",
        '\u{201C}' | '\u{201D}' | '\u{201E}' | '«' | '»' => "\"",
        '\u{FF1F}' => "?",
        _ => return None,
    })
}

const VOWELS: &str = "aeiouy";

/// A title made of a single long word with few vowels and a long run of consonants,
/// with a very short detail (spec: "text without meaning").
fn gibberish(title: &str, detail: &str, s: &Settings) -> bool {
    if title.contains(' ') || detail.chars().count() >= s.gibberish_max_detail_chars {
        return false;
    }
    let (mut letters, mut vowels, mut run, mut best) = (0usize, 0usize, 0usize, 0usize);
    for c in title.chars() {
        if !c.is_ascii_alphabetic() {
            run = 0;
            continue;
        }
        letters += 1;
        if VOWELS.contains(c) {
            vowels += 1;
            run = 0;
        } else {
            run += 1;
            best = best.max(run);
        }
    }
    letters >= s.gibberish_min_title_len
        && (vowels as f64) <= s.gibberish_max_vowel_ratio * letters as f64
        && best >= s.gibberish_min_consonant_run
}

/// A name like `Nx6uci6d`: only letters and digits, with a digit followed by a letter
/// (`marie75` is not random). It is only added to the reason of an already given "bot" verdict.
fn random_nick(nick: &str, s: &Settings) -> bool {
    let n = nick.trim();
    (s.random_nick_min_len..=s.random_nick_max_len).contains(&n.chars().count())
        && n.chars().all(|c| c.is_ascii_alphanumeric())
        && n.as_bytes().windows(2).any(|w| w[0].is_ascii_digit() && w[1].is_ascii_alphabetic())
}

/// Cyrillic / CJK (kana, ideographs, hangul) on a shop whose language is in the list.
fn foreign_script(r: &Review, s: &Settings) -> bool {
    let lang = r.lang.split(['_', '-']).next().unwrap_or("");
    if !s.foreign_script_langs.iter().any(|l| l.eq_ignore_ascii_case(lang)) {
        return false;
    }
    let foreign = |c: &char| {
        matches!(*c as u32, 0x0400..=0x04FF | 0x3040..=0x30FF | 0x4E00..=0x9FFF | 0xAC00..=0xD7AF)
    };
    r.title.chars().chain(r.detail.chars()).filter(foreign).count() >= s.foreign_script_min_chars
}

/// The matched piece, short (only for code/keyword rules).
fn token(m: &str) -> String {
    let t: String = m.trim().chars().take(24).collect();
    if m.trim().chars().count() > 24 { format!("{t}…") } else { t }
}

struct Prep {
        /// The shop's host (from the product URL), without `www.`.
    shop_host: Option<String>,
    nick: String,
    title: String,
    detail: String,
        /// title + "\n" + detail (normalized).
    text: String,
        /// title + "\n" + detail in lowercase only (no folding): for the
        /// `own_host_ok` rules, so the host is seen exactly (homographs like "tést" do not become "test").
    lower: String,
}

/// The host from an absolute URL (`https://Host:443/x` → `host`).
fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let host = rest.split(['/', ':', '?', '#']).next()?.to_lowercase();
    (!host.is_empty()).then_some(host)
}

fn bare_host(h: &str) -> &str {
    let h = h.trim_end_matches('.');
    h.strip_prefix("www.").unwrap_or(h)
}

/// The authority of a link in the text belongs to the shop: the same host or a subdomain.
/// Only a clean authority (`[a-z0-9.-]` + optional digit-only `:port`) can be
/// exempted: with `@`, `\`, `%`, unicode etc. the browser may see a different host than we do
/// (`https://shop@other/`, `https://other\.shop/`).
fn is_shop_host(authority: &str, shop: &str) -> bool {
    let a = authority.trim_end_matches(['.', ',', ';', ':', '!', ')', ']', '\'', '"']);
    let (host, port) = a.split_once(':').unwrap_or((a, "0"));
    let clean = !host.is_empty()
        && host.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
        && !port.is_empty()
        && port.chars().all(|c| c.is_ascii_digit());
    let h = bare_host(host);
    clean && (h == shop || h.strip_suffix(shop).is_some_and(|pre| pre.ends_with('.')))
}

fn rule_hit(rule: &Rule, p: &Prep) -> Option<(String, String)> {
    let hay = match (rule.own_host_ok, rule.nickname) {
        (true, _) => p.lower.clone(),
        (false, true) => format!("{}\n{}", p.nick, p.text),
        (false, false) => p.text.clone(),
    };
    if rule.needs_qmark && !hay.contains('?') {
        return None;
    }
        // with `own_host_ok`, the first link that is NOT to the shop counts
    let m = rule
        .regex
        .captures_iter(&hay)
        .find(|c| {
            let host = c.iter().skip(1).flatten().next().map(|g| g.as_str());
            !(rule.own_host_ok && matches!((host, &p.shop_host), (Some(h), Some(shop)) if is_shop_host(h, shop)))
        })?
        .get(0)?;
    Some(if rule.show_match {
        let t = token(m.as_str());
        (format!("{}: {t}", rule.label_ro), format!("{}: {t}", rule.label_en))
    } else {
        (rule.label_ro.clone(), rule.label_en.clone())
    })
}

/// The signals that need the whole list: (burst, text copied under another name: id,
/// duplicate from the same name: the first id), by index.
struct Cross {
    burst: Vec<bool>,
    copied: Vec<Option<u64>>,
    duplicate_of: Vec<Option<u64>>,
}

fn cross_signals(reviews: &[Review], prep: &[Prep], s: &Settings) -> Cross {
    let n = reviews.len();
    let mut c = Cross { burst: vec![false; n], copied: vec![None; n], duplicate_of: vec![None; n] };

        // burst: two time pointers + a name counter; invalid dates (epoch) are not
        // included. The qualifying windows are marked through a difference array (O(n)).
        // Mass import = at least `burst_import_min` rows with exactly the same second;
        // they are not part of the burst. A wave spread over time stays a burst however large.
    let mut per_second: HashMap<chrono::NaiveDateTime, usize> = HashMap::new();
    for r in reviews {
        *per_second.entry(r.created_at).or_default() += 1;
    }
    let mut order: Vec<usize> = (0..n)
        .filter(|&i| {
            let t = reviews[i].created_at;
            t != chrono::NaiveDateTime::default() && per_second[&t] < s.burst_import_min
        })
        .collect();
    order.sort_by_key(|&i| (reviews[i].created_at, reviews[i].id));
    let mut names: HashMap<&str, usize> = HashMap::new();
    let mut diff = vec![0i32; order.len() + 1];
    let mut start = 0;
    for end in 0..order.len() {
        *names.entry(prep[order[end]].nick.as_str()).or_default() += 1;
        while (reviews[order[end]].created_at - reviews[order[start]].created_at).num_seconds() > s.burst_window_secs {
            let k = prep[order[start]].nick.as_str();
            let left = names.get_mut(k).map(|c| {
                *c -= 1;
                *c
            });
            if left == Some(0) {
                names.remove(k);
            }
            start += 1;
        }
        if names.len() >= s.burst_min_reviews {
            diff[start] += 1;
            diff[end + 1] -= 1;
        }
    }
    let mut acc = 0;
    for (k, &i) in order.iter().enumerate() {
        acc += diff[k];
        c.burst[i] = acc > 0;
    }

        // the same detail: under different names = copied, under the same name = double submission
    let mut groups: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, p) in prep.iter().enumerate() {
        if p.detail.chars().count() >= s.duplicate_min_chars {
            groups.entry(p.detail.as_str()).or_default().push(i);
        }
    }
    for mut g in groups.into_values().filter(|g| g.len() > 1) {
        g.sort_by_key(|&i| (reviews[i].created_at, reviews[i].id));
        for (k, &i) in g.iter().enumerate() {
            c.copied[i] = g.iter().find(|&&j| prep[j].nick != prep[i].nick).map(|&j| reviews[j].id);
            c.duplicate_of[i] = g[..k].iter().find(|&&j| prep[j].nick == prep[i].nick).map(|&j| reviews[j].id);
        }
    }
    c
}

/// (Romanian, English) of an English source text — the reasons are kept in both languages.
fn both(en: &str) -> (String, String) {
    (crate::i18n::tr_in(crate::i18n::Lang::Ro, en).to_string(), en.to_string())
}

/// [`both`] with the `{name}` placeholders replaced by values.
fn both_with(en: &str, vals: &[(&str, String)]) -> (String, String) {
    let (mut ro, mut en) = both(en);
    for (k, v) in vals {
        ro = ro.replace(k, v);
        en = en.replace(k, v);
    }
    (ro, en)
}

fn bot_builtin(r: &Review, p: &Prep, i: usize, cross: &Cross, s: &Settings) -> Option<(String, String)> {
    if gibberish(&p.title, &p.detail, s) {
        return Some(both("gibberish text"));
    }
    if let Some(other) = cross.copied[i] {
        return Some(both_with("same text under another name (#{other})", &[("{other}", other.to_string())]));
    }
    if cross.burst[i] {
        let (k, w) = (s.burst_min_reviews, s.burst_window_secs);
        return Some(both_with("burst: ≥{k} reviews from different names within {w} s", &[("{k}", k.to_string()), ("{w}", w.to_string())]));
    }
    if foreign_script(r, s) {
        return Some(both("script foreign to the store language"));
    }
    None
}

/// The verdict for each review (pure, deterministic). The manual one has priority.
pub fn classify_all(reviews: &[Review], rules: &Rules, manual: &HashMap<u64, Verdict>) -> HashMap<u64, VerdictResult> {
    let s = &rules.settings;
    let prep: Vec<Prep> = reviews
        .iter()
        .map(|r| {
            let (title, detail) = (norm(&r.title), norm(&r.detail));
            let shop_host = r.product_url.as_deref().and_then(url_host).map(|h| bare_host(&h).to_string());
            let lower = format!("{}\n{}", r.title, r.detail).to_lowercase();
            Prep { shop_host, nick: norm(&r.nickname), text: format!("{title}\n{detail}"), lower, title, detail }
        })
        .collect();
    let cross = cross_signals(reviews, &prep, s);
    let by = |v: Verdict| rules.rules.iter().filter(move |x| x.verdict == v);
    let mut out = HashMap::with_capacity(reviews.len());
    for (i, (r, p)) in reviews.iter().zip(&prep).enumerate() {
        let (verdict, (mut ro, mut en), is_manual) = if let Some(&m) = manual.get(&r.id) {
            (m, both("manual verdict"), true)
        } else if let Some(x) = by(Verdict::Attack).find_map(|x| rule_hit(x, p)) {
            (Verdict::Attack, x, false)
        } else if let Some((mut ro, mut en)) =
            by(Verdict::Bot).filter(|x| !x.support).find_map(|x| rule_hit(x, p)).or_else(|| bot_builtin(r, p, i, &cross, s))
        {
                        // supporting signals (random name, e-mail, phone) only reinforce a
                        // strong signal; alone — even several together — they do not give "bot"
            if random_nick(&r.nickname, s) {
                let (r, e) = both(" + random name");
                ro.push_str(&r);
                en.push_str(&e);
            }
            for x in by(Verdict::Bot).filter(|x| x.support && rule_hit(x, p).is_some()) {
                ro.push_str(&format!(" + {}", x.label_ro));
                en.push_str(&format!(" + {}", x.label_en));
            }
            (Verdict::Bot, (ro, en), false)
        } else if let Some(x) = by(Verdict::Question).find_map(|x| rule_hit(x, p)) {
            (Verdict::Question, x, false)
        } else {
            (Verdict::Ok, both("no signals"), false)
        };
        let duplicate_of = cross.duplicate_of[i];
        if let Some(d) = duplicate_of {
            let (r, e) = both_with(" · duplicate of #{d}", &[("{d}", d.to_string())]);
            ro.push_str(&r);
            en.push_str(&e);
        }
        out.insert(r.id, VerdictResult { verdict, reason_ro: ro, reason_en: en, manual: is_manual, duplicate_of });
    }
    out
}

fn manual_dir() -> PathBuf {
    crate::config::data_dir().join("review-verdicts")
}

fn manual_file(dir: &Path, site: &str) -> PathBuf {
    dir.join(format!("{}.json", crate::journal::slug(site)))
}

/// The site's manual verdicts; missing or unreadable file = none.
pub fn load_manual(site: &str) -> HashMap<u64, Verdict> {
    load_manual_in(&manual_dir(), site)
}

pub fn save_manual(site: &str, m: &HashMap<u64, Verdict>) -> Result<()> {
    save_manual_in(&manual_dir(), site, m)
}

fn load_manual_in(dir: &Path, site: &str) -> HashMap<u64, Verdict> {
    std::fs::read_to_string(manual_file(dir, site)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn save_manual_in(dir: &Path, site: &str, m: &HashMap<u64, Verdict>) -> Result<()> {
    let sorted: std::collections::BTreeMap<_, _> = m.iter().collect();
    let f = manual_file(dir, site);
    crate::report::private_write_atomic(&f, &serde_json::to_vec_pretty(&sorted)?).with_context(|| format!("{} {}", tr("writing"), f.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reviews::ReviewStatus;

    const BUNDLED: &str = include_str!("../../assets/review-rules.toml");

    fn rules() -> Rules {
        load_rules_from(BUNDLED, None).unwrap()
    }

        /// Synthetic review: `created` = seconds after a fixed moment.
    fn r(id: u64, nick: &str, title: &str, detail: &str, stars: u8, created: i64) -> Review {
        let base = chrono::NaiveDate::from_ymd_opt(2026, 1, 1).unwrap().and_hms_opt(10, 0, 0).unwrap();
        Review {
            id,
            created_at: base + chrono::Duration::seconds(created),
            status: ReviewStatus::Pending,
            status_id: 2,
            store_id: 1,
            store_label: "Boutique".into(),
            lang: "fr_FR".into(),
            nickname: nick.into(),
            title: title.into(),
            detail: detail.into(),
            customer_id: None,
            product_id: Some(1),
            product_name: String::new(),
            product_url: None,
            ratings: if stars == 0 { vec![] } else { vec![("quality".into(), stars)] },
            ip: None,
            visible_in: vec![1],
        }
    }

    fn one(rv: Review) -> VerdictResult {
        let id = rv.id;
        classify_all(&[rv], &rules(), &HashMap::new()).remove(&id).expect("result")
    }

    fn v(rv: Review) -> Verdict {
        one(rv).verdict
    }

    #[test]
    fn template_probe_is_attack() {
        let x = one(r(1, "Paul", "Super", "{{block class=\"X\"}}", 5, 0));
        assert_eq!(x.verdict, Verdict::Attack);
        assert!(x.reason_ro.contains("șablon"), "{}", x.reason_ro);
        assert!(x.reason_en.contains("template"), "{}", x.reason_en);
        assert!(!x.manual);
    }

    #[test]
    fn script_tag_is_attack() {
        assert_eq!(v(r(1, "Paul", "Top", "bien <SCRIPT>alert(1)</script>", 5, 0)), Verdict::Attack);
        assert_eq!(v(r(1, "Paul", "Top", "<img src=x onerror=alert(1)>", 5, 0)), Verdict::Attack);
                // the attack in the name counts too
        assert_eq!(v(r(1, "<svg/onload=x>", "Top", "Très bien", 5, 0)), Verdict::Attack);
    }

    #[test]
    fn sql_injection_is_attack() {
        assert_eq!(v(r(1, "Paul", "x", "1 UNION  SELECT password FROM admin_user", 0, 0)), Verdict::Attack);
        assert_eq!(v(r(1, "Paul", "x", "a’ OR 1=1 --", 0, 0)), Verdict::Attack);
        assert_eq!(v(r(1, "Paul", "x", "1 AND SLEEP(5)", 0, 0)), Verdict::Attack);
    }

    #[test]
    fn gibberish_is_bot() {
        assert_eq!(v(r(1, "Paul", "Qwrtzpsdfgh", "xz", 0, 0)), Verdict::Bot);
                // long real words with short text are not meaningless
        assert_eq!(v(r(1, "Hans", "Prachtstück", "Super!", 5, 0)), Verdict::Ok);
        assert_eq!(v(r(1, "Hans", "Wunderschön", "Danke", 5, 0)), Verdict::Ok);
    }

    #[test]
    fn link_is_bot() {
        let x = one(r(1, "Paul", "Top", "voir https://exemple.test/promo", 5, 0));
        assert_eq!(x.verdict, Verdict::Bot);
        assert_eq!(v(r(1, "Paul", "Top", "best casino bonus", 5, 0)), Verdict::Bot);
    }

    #[test]
    fn burst_is_bot() {
        let rs = [
            r(1, "Anna", "Bien", "Bon produit", 5, 0),
            r(2, "Bruno", "Top", "Très bien", 5, 20),
            r(3, "Carla", "Ok", "Parfait", 5, 40),
            r(4, "Dora", "Bien", "Bon produit merci", 5, 4000),
        ];
        let out = classify_all(&rs, &rules(), &HashMap::new());
        for id in 1..=3 {
            assert_eq!(out[&id].verdict, Verdict::Bot, "#{id}");
            assert!(out[&id].reason_en.contains("burst"), "{}", out[&id].reason_en);
        }
        assert_eq!(out[&4].verdict, Verdict::Ok);
                // the same customer rating three products from one order is not a burst
        let same = [
            r(1, "Anna", "Bien", "Bon produit", 5, 0),
            r(2, "Anna", "Top", "Très bien", 5, 20),
            r(3, "Anna", "Ok", "Parfait", 5, 40),
        ];
        let out = classify_all(&same, &rules(), &HashMap::new());
        assert!(out.values().all(|x| x.verdict == Verdict::Ok));
    }

    #[test]
    fn burst_is_linear_on_bulk_imports() {
        let rs: Vec<Review> = (0..20_000).map(|i| r(i, &format!("Client {i}"), "Bien", "Bon produit", 5, 0)).collect();
        let t = std::time::Instant::now();
        let out = classify_all(&rs, &rules(), &HashMap::new());
        assert_eq!(out.len(), 20_000);
        assert!(t.elapsed() < std::time::Duration::from_secs(5), "{:?}", t.elapsed());
    }

    #[test]
    fn random_name_alone_is_not_bot() {
        let x = r(1, "Ab3x9kq2", "Très bon produit", "Livré rapidement, conforme à la description.", 5, 0);
        assert_eq!(v(x), Verdict::Ok);
                // nor without a rating and with short text (shops without ratings)
        assert_eq!(v(r(1, "Ab3x9kq2", "Bien", "Conforme", 0, 0)), Verdict::Ok);
                // next to another signal, it appears in the reason
        let x = one(r(1, "Nx6uci6d", "Qwrtzpsdfgh", "xz", 0, 0));
        assert_eq!(x.verdict, Verdict::Bot);
        assert!(x.reason_en.contains("random name"), "{}", x.reason_en);
        assert!(!one(r(1, "Paul", "Qwrtzpsdfgh", "xz", 0, 0)).reason_en.contains("random name"));
    }

    #[test]
    fn question_mark_with_question_form() {
        assert_eq!(
            v(r(1, "Paul", "Table", "Bonjour, est-il possible de l'avoir en 180 cm ?", 0, 0)),
            Verdict::Question
        );
                // "?" without a question form is not enough
        assert_eq!(v(r(1, "Paul", "Top", "Super produit !?", 5, 0)), Verdict::Ok);
    }

    #[test]
    fn explicit_request_without_question_mark() {
        let x = one(r(
            1,
            "Hans",
            "Tisch",
            "Dies ist keine Bewertung, sondern eine Anfrage. Ich würde gerne wissen ob kann man noch bestellen",
            0,
            0,
        ));
        assert_eq!(x.verdict, Verdict::Question);
        assert_eq!(v(r(1, "Paul", "Couleur", "J’aimerais savoir les délais de livraison.", 0, 0)), Verdict::Question);
    }

    #[test]
    fn question_opener_without_question_mark() {
        let x = r(1, "Paul", "Colle", "Bonjour, est-il possible de l'utiliser en extérieur. Merci", 4, 0);
        assert_eq!(v(x), Verdict::Question);
        assert_eq!(v(r(1, "Hans", "Lack", "Können Sie mir sagen, wie lange es trocknet.", 0, 0)), Verdict::Question);
                // the same words as a statement are not a question
        assert_eq!(v(r(1, "Ion", "Super", "Nu se poate mai bine. Recomand", 5, 0)), Verdict::Ok);
        assert_eq!(v(r(1, "Luca", "Ottimo", "È possibile montarlo da soli. Bello", 5, 0)), Verdict::Ok);
        assert_eq!(v(r(1, "Hans", "Top", "Kann man nur empfehlen", 5, 0)), Verdict::Ok);
        assert_eq!(v(r(1, "Paul", "Top", "Je ne sais pas comment ils font, parfait", 5, 0)), Verdict::Ok);
    }

    #[test]
    fn complaint_as_question_is_question() {
        let x = r(1, "Paul", "Déçu", "Toujours rien reçu après 3 semaines, où est ma commande ?", 1, 0);
        assert_eq!(v(x), Verdict::Question);
    }

    #[test]
    fn negative_review_is_ok() {
        assert_eq!(v(r(1, "Paul", "Déçu", "Mauvaise qualité, tout est cassé", 1, 0)), Verdict::Ok);
        assert_eq!(v(r(1, "Hans", "Schlecht", "Leider kaputt angekommen, nie wieder.", 1, 0)), Verdict::Ok);
                // the order number is not a phone
        assert_eq!(v(r(1, "Paul", "Nul", "Commande 000012345 arrivée abîmée", 1, 0)), Verdict::Ok);
    }

    #[test]
    fn short_real_review_is_ok() {
        assert_eq!(v(r(1, "Ion", "Faina", "Imi place", 5, 0)), Verdict::Ok);
        assert_eq!(v(r(1, "Ion", "Top", "Super", 5, 0)), Verdict::Ok);
    }

    #[test]
    fn hope_reply_is_not_question() {
        let x = r(1, "Paul", "Moyen", "Produit correct mais livraison longue, j'espère que vous me répondrez sur la suite.", 3, 0);
        assert_eq!(v(x), Verdict::Ok);
    }

    #[test]
    fn same_nick_duplicate_not_bot() {
        let t = "Bonjour, est-il possible de commander la version en chêne ?";
        let rs = [r(7, "Paul", "Question", t, 0, 0), r(9, "Paul", "Question", t, 0, 300)];
        let out = classify_all(&rs, &rules(), &HashMap::new());
        assert_eq!(out[&7].verdict, Verdict::Question);
        assert_eq!(out[&9].verdict, Verdict::Question);
        assert_eq!(out[&7].duplicate_of, None);
        assert_eq!(out[&9].duplicate_of, Some(7));
    }

    #[test]
    fn cross_nick_duplicate_is_bot() {
        let t = "Produit vraiment excellent, je recommande à tout le monde.";
        let rs = [r(7, "Paul", "Top", t, 5, 0), r(9, "Marie", "Top", t, 5, 90_000)];
        let out = classify_all(&rs, &rules(), &HashMap::new());
        assert_eq!(out[&7].verdict, Verdict::Bot);
        assert_eq!(out[&9].verdict, Verdict::Bot);
                // identical short texts ("Super") from different customers are normal
        let rs = [r(1, "Paul", "Top", "Super", 5, 0), r(2, "Marie", "Top", "Super", 5, 90_000)];
        let out = classify_all(&rs, &rules(), &HashMap::new());
        assert!(out.values().all(|x| x.verdict == Verdict::Ok));
                // nor a banal phrase written by several real customers
        let t = "Très bon produit, je recommande vivement";
        let rs = [r(1, "Paul", "Top", t, 5, 0), r(2, "Marie", "Top", t, 5, 90_000), r(3, "Luc", "Top", t, 4, 190_000)];
        let out = classify_all(&rs, &rules(), &HashMap::new());
        assert!(out.values().all(|x| x.verdict == Verdict::Ok));
    }

    #[test]
    fn foreign_script_is_bot() {
        assert_eq!(v(r(1, "Paul", "Отлично", "Хороший товар, рекомендую", 5, 0)), Verdict::Bot);
    }

    #[test]
    fn contact_data_alone_is_not_bot() {
                // the phone/e-mail only reinforce a bot signal, they do not decide alone
        let q = r(1, "Paul", "Rappel", "Pouvez-vous me rappeler au 06 12 34 56 78 ?", 0, 0);
        assert_eq!(v(q), Verdict::Question);
        let neg = r(1, "Paul", "Déçu", "Produit cassé, écrivez-moi à jean.dupont@exemple.test", 1, 0);
        assert_eq!(v(neg), Verdict::Ok);
                // not even together with a random name
        assert_eq!(v(r(1, "Ab3x9kq2", "Déçu", "Cassé, contact jean.dupont@exemple.test", 1, 0)), Verdict::Ok);
                // next to a strong signal they appear in the reason
        let x = one(r(1, "Paul", "Top", "best casino, jean.dupont@exemple.test", 5, 0));
        assert_eq!(x.verdict, Verdict::Bot);
        assert!(x.reason_en.contains("e-mail"), "{}", x.reason_en);
    }

    #[test]
    fn attack_rules_ignore_prose() {
        for t in [
            "Abonnement online = 120 € par an",
            "prix < 100 € online = moins cher",
            "Les onze = parfait",
            "Bof.../livraison lente",
            "Bof../livraison lente",
            "prix < base de gamme, < style correct, < link",
            "benchmark (voir le test du magazine)",
            "I sleep (8 hours) better now",
        ] {
            assert_eq!(v(r(1, "Paul", "Avis", t, 2, 0)), Verdict::Ok, "{t}");
        }
        for t in [
            "<img src=x onerror=alert(1)>",
            "<body onload=alert(1)>",
            "x\" onmouseover=\"alert(1)",
            "<img src=x\nonerror=alert(1)>",
            "<svg\n  foo=1\n  onbegin=alert(1)>",
            "<div class=a\n data-x=1\n onfoobar = x>",
            "../../etc/passwd",
            "..\\..\\windows\\win.ini",
            "../etc/passwd",
            "<base href=//evil.test/>",
            "<style>@import x</style>",
            "1 AND benchmark(5000000,md5(1))",
            "1 AND SLEEP(5)",
        ] {
            assert_eq!(v(r(1, "Paul", "Avis", t, 0, 0)), Verdict::Attack, "{t}");
        }
                // tag padded with over 500 characters of attributes before the handler
        let pad = format!("<img {} onfoobar=alert(1)>", "data-x=\"a\" ".repeat(80));
        assert!(pad.len() > 800);
        assert_eq!(v(r(1, "Paul", "Avis", &pad, 0, 0)), Verdict::Attack);
        for ev in ["onauxclick", "oncontextmenu", "onplaying", "ontransitionend", "onresize", "onpopstate", "ontimeupdate"] {
            let t = format!("x {ev}=alert(1)");
            assert_eq!(v(r(1, "Paul", "Avis", &t, 0, 0)), Verdict::Attack, "{t}");
        }
                // tag opened in the title, the attribute in the detail (the separator is a "\n")
        assert_eq!(v(r(1, "Paul", "<div class=a", "b=1 onfoobar=alert(1)>", 0, 0)), Verdict::Attack);
    }

    #[test]
    fn cryptogram_is_not_spam() {
        assert_eq!(v(r(1, "Paul", "Paiement", "le cryptogramme n'était pas accepté", 2, 0)), Verdict::Ok);
        assert_eq!(v(r(1, "Paul", "Top", "achetez des cryptomonnaies ici", 5, 0)), Verdict::Bot);
        assert_eq!(v(r(1, "Paul", "Top", "best crypto deals", 5, 0)), Verdict::Bot);
    }

    #[test]
    fn link_to_own_shop_is_not_bot() {
        let mut x = r(1, "Paul", "Déçu", "commandé sur www.boutique-test.fr, arrivé cassé", 1, 0);
        x.product_url = Some("https://www.boutique-test.fr/table.html".into());
        assert_eq!(v(x.clone()), Verdict::Ok);
        x.detail = "voir https://boutique-test.fr/aide. Arrivé cassé".into();
        assert_eq!(v(x.clone()), Verdict::Ok);
                // another domain, or also a foreign link -> bot
        x.detail = "commandé sur www.boutique-test.fr, voir www.promo-ailleurs.test".into();
        assert_eq!(v(x.clone()), Verdict::Bot);
        x.detail = "voir www.boutique-test.fr.evil.test".into();
        assert_eq!(v(x.clone()), Verdict::Bot);
                // userinfo: the real host is after "@" -> no exemption (also with user:password@shop)
        x.detail = "voir https://boutique-test.fr@evil.test/promo".into();
        assert_eq!(v(x.clone()), Verdict::Bot);
        x.detail = "voir https://user:pw@boutique-test.fr/promo".into();
        assert_eq!(v(x.clone()), Verdict::Bot);
        x.detail = "voir www.boutique-test.fr@evil.test".into();
        assert_eq!(v(x.clone()), Verdict::Bot);
                // parsing differences from the browser ("\\" = "/", %-encoding): no exemption
        x.detail = "voir https://evil.test\\.boutique-test.fr/promo".into();
        assert_eq!(v(x.clone()), Verdict::Bot);
        x.detail = "voir https://evil.test%2F.boutique-test.fr/promo".into();
        assert_eq!(v(x.clone()), Verdict::Bot);
                // homograph: normalization would turn "é" into "e"; the host must be seen unfolded
        x.detail = "voir https://boutique-tést.fr/promo".into();
        assert_eq!(v(x.clone()), Verdict::Bot);
        x.detail = "voir www.boutique-tést.fr".into();
        assert_eq!(v(x.clone()), Verdict::Bot);
        x.detail = "voir https://sub.boutique-test.fr/x. Arrivé cassé".into();
        assert_eq!(v(x.clone()), Verdict::Ok);
                // the port does not change the host; the punctuation after the link is not part of it
        x.detail = "voir https://boutique-test.fr:443/x. Arrivé cassé".into();
        assert_eq!(v(x.clone()), Verdict::Ok);
        x.detail = "commandé sur www.boutique-test.fr. Arrivé cassé".into();
        assert_eq!(v(x.clone()), Verdict::Ok);
                // without a product URL we have nothing to compare with
        x.product_url = None;
        x.detail = "commandé sur www.boutique-test.fr, arrivé cassé".into();
        assert_eq!(v(x), Verdict::Bot);
    }

    #[test]
    fn bulk_import_is_not_burst() {
        let rs: Vec<Review> = (0..100).map(|i| r(i, &format!("Client {i}"), "Bien", "Bon produit", 5, 0)).collect();
        let out = classify_all(&rs, &rules(), &HashMap::new());
        assert!(out.values().all(|x| x.verdict != Verdict::Bot));
        let rs = [
            r(1, "Anna", "Bien", "Bon produit", 5, 0),
            r(2, "Bruno", "Top", "Très bien", 5, 10),
            r(3, "Carla", "Ok", "Parfait", 5, 20),
        ];
        let out = classify_all(&rs, &rules(), &HashMap::new());
        assert!(out.values().all(|x| x.verdict == Verdict::Bot));
                // a wave of 25 reviews 2 s apart (50 s) is a burst, however large
        let flood: Vec<Review> = (0..25).map(|i| r(i, &format!("Bot {i}"), "Top", "Super", 5, i as i64 * 2)).collect();
        let out = classify_all(&flood, &rules(), &HashMap::new());
        assert!(out.values().all(|x| x.verdict == Verdict::Bot));
                // an import (the same second) does not hide a distinct wave next to it
        let mut mix: Vec<Review> = (0..100).map(|i| r(i, &format!("Client {i}"), "Bien", "Bon produit", 5, 0)).collect();
        mix.extend((0..3).map(|i| r(1000 + i, &format!("Bot {i}"), "Top", "Super", 5, 30 + i as i64 * 5)));
        let out = classify_all(&mix, &rules(), &HashMap::new());
        assert!((0..100).all(|i| out[&i].verdict != Verdict::Bot));
        assert!((1000..1003).all(|i| out[&i].verdict == Verdict::Bot));
    }

    #[test]
    fn manual_override_wins() {
        let rs = [r(1, "Paul", "Top", "{{block class=\"X\"}}", 0, 0), r(2, "Paul", "Déçu", "Mauvais", 1, 900)];
        let manual = HashMap::from([(1, Verdict::Ok), (2, Verdict::Bot)]);
        let out = classify_all(&rs, &rules(), &manual);
        assert_eq!((out[&1].verdict, out[&1].manual), (Verdict::Ok, true));
        assert_eq!((out[&2].verdict, out[&2].manual), (Verdict::Bot, true));
    }

    #[test]
    fn reasons_never_carry_contact_data() {
        let x = one(r(1, "Paul", "Top", "casino: écrivez à jean.dupont@exemple.test ou 06 12 34 56 78", 5, 0));
        assert_eq!(x.verdict, Verdict::Bot);
        assert!(x.reason_en.contains("phone"), "{}", x.reason_en);
        assert!(!x.reason_ro.contains("dupont") && !x.reason_en.contains("dupont"));
        assert!(!x.reason_ro.contains("56 78"));
    }

    #[test]
    fn user_rules_override_by_id_and_settings() {
        let dir = std::env::temp_dir().join(format!("revrules-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("review-rules.toml");
        std::fs::write(
            &f,
            "[settings]\nburst_min_reviews = 2\n\
             [[rule]]\nid = \"bot-spam-words\"\nverdict = \"bot\"\nregex = '\\bzzzspam\\b'\nlabel = \"S\"\nlabel_ro = \"S\"\n",
        )
        .unwrap();
        let rs = load_rules_from(BUNDLED, Some(&f)).unwrap();
        assert_eq!(v_with(&rs, r(1, "Paul", "Top", "zzzspam", 5, 0)), Verdict::Bot);
        assert_eq!(v_with(&rs, r(1, "Paul", "Top", "best casino", 5, 0)), Verdict::Ok);
        let pair = [r(1, "Anna", "Bien", "Bon", 5, 0), r(2, "Bruno", "Top", "Bien", 5, 10)];
        assert_eq!(classify_all(&pair, &rs, &HashMap::new())[&1].verdict, Verdict::Bot);
                // invalid regex -> error with the id; unknown threshold key -> error
        std::fs::write(&f, "[[rule]]\nid = \"rau\"\nverdict = \"bot\"\nregex = '('\nlabel = \"x\"\nlabel_ro = \"x\"\n").unwrap();
        let e = load_rules_from(BUNDLED, Some(&f)).err().expect("expected Err");
        assert!(format!("{e:#}").contains("rau"));
        std::fs::write(&f, "[settings]\nburst_typo = 3\n").unwrap();
        assert!(load_rules_from(BUNDLED, Some(&f)).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn v_with(rules: &Rules, rv: Review) -> Verdict {
        let id = rv.id;
        classify_all(&[rv], rules, &HashMap::new())[&id].verdict
    }


    #[test]
    fn manual_roundtrip() {
        let dir = std::env::temp_dir().join(format!("revman-{}", std::process::id()));
        let m = HashMap::from([(5, Verdict::Bot), (26041, Verdict::Ok)]);
        save_manual_in(&dir, "Site Test/1", &m).unwrap();
        assert_eq!(load_manual_in(&dir, "Site Test/1"), m);
        assert!(load_manual_in(&dir, "altul").is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
