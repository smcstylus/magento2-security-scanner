// SMCstylus M2 Scaner – AI text screen logic.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! The "AI texts" screen (spec §3.1, §3.4): page state, worker threads and the logic without
//! egui. Drawing is in `page_ui.rs`. Nothing is written to the shop without an explicitly
//! approved preview: `plan_*` only compute, writing starts from the "Approve" buttons.

use super::clean::{self, Hit};
use super::patterns::{self, Catalog, Tier};
use super::sources::{self, Found, Selection, Source};
use crate::config::SiteProfile;
use crate::dbtext::{self, ApplyOutcome, CellChange};
use crate::i18n::{t, Lang};
use crate::journal;
use crate::scan::ScanCtx;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};

/// `kind` in the journal and in the backup copies' names.
pub const KIND: &str = "aitext";
/// Context characters in the preview, around each change.
pub(super) const RADIUS: usize = 120;

// ---------- pure logic ----------

/// The filters above the table.
#[derive(Clone, Default)]
pub struct RowFilter {
        /// Searches in element, fragment and provider; case-insensitive.
    pub text: String,
    pub tier: Option<Tier>,
}

/// "What to look for": the pattern groups in the left panel.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Group {
    Citations,
    Phrases,
    Markdown,
    Invisible,
    Placeholders,
    Demo,
}

impl Group {
    pub const ALL: [Group; 6] =
        [Group::Citations, Group::Phrases, Group::Markdown, Group::Invisible, Group::Placeholders, Group::Demo];

        /// User patterns with a new provider go under "Citation markers" (or "Demo" if they are Info).
    pub fn of(provider: &str, tier: Tier) -> Group {
        match (tier, provider) {
            (Tier::Info, _) => Group::Demo,
            (_, "chatbot") => Group::Phrases,
            (_, "Markdown") => Group::Markdown,
            (_, "invisible") => Group::Invisible,
            (_, "placeholder") => Group::Placeholders,
            _ => Group::Citations,
        }
    }
}

/// The row's tier = its most severe hit.
pub fn row_tier(f: &Found) -> Tier {
    f.hits.iter().map(|h| h.tier).min().unwrap_or(Tier::Info)
}

/// The hit shown in the fragment: the first one of the row's tier.
fn shown_hit(f: &Found) -> Option<&Hit> {
    let tier = row_tier(f);
    f.hits.iter().find(|h| h.tier == tier)
}

pub fn has_placeholder(f: &Found) -> bool {
    f.hits.iter().any(|h| Group::of(&h.provider, h.tier) == Group::Placeholders)
}

/// The text to display: invisibles and private-use-area characters (new ChatGPT citations;
/// the icon font would draw them as icons) become visible. For the screen only — what is
/// written to the shop comes from `clean`, never from here.
pub fn show(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c as u32 {
            0xE000..=0xF8FF => out.push_str("⟦PUA⟧"),
            _ if clean::is_invisible(c) => out.push_str("⟦ZW⟧"),
            _ => out.push(c),
        }
    }
    out
}

fn flat(s: &str) -> String {
    show(s).replace(['\n', '\r', '\t'], " ")
}

/// (before, match, after) for the "Fragment" column, ±60 characters.
pub fn row_fragment(f: &Found) -> Option<(String, String, String)> {
    let text = std::str::from_utf8(&f.value).ok()?;
    let h = shown_hit(f)?;
    let (b, m, a) = clean::fragment(text, h, 60);
    let lead = if b.len() < h.start { "…" } else { "" };
    let tail = if h.end + a.len() < text.len() { "…" } else { "" };
    Some((format!("{lead}{}", flat(&b)), flat(&m), format!("{}{tail}", flat(&a))))
}

pub fn visible(found: &[Found], filter: &RowFilter) -> Vec<usize> {
    let needle = filter.text.trim().to_lowercase();
    let matches = |f: &Found| {
        if needle.is_empty() {
            return true;
        }
        let (b, m, a) = row_fragment(f).unwrap_or_default();
        let providers: Vec<&str> = f.hits.iter().map(|h| h.provider.as_str()).collect();
        format!("{} {} {b}{m}{a}", f.element, providers.join(" ")).to_lowercase().contains(&needle)
    };
    (0..found.len())
        .filter(|&i| filter.tier.is_none_or(|t| row_tier(&found[i]) == t) && matches(&found[i]))
        .collect()
}

pub fn source_label(f: &Found, lang: Lang) -> String {
    let key = match f.source {
        Source::ProductDescription => "aitext.src.product_desc",
        Source::ProductShortDescription => "aitext.src.product_short",
        Source::ProductMeta => "aitext.src.product_meta",
        Source::ProductName => "aitext.src.product_name",
        Source::Category => "aitext.src.category",
        Source::CmsPage => "aitext.src.cms_page",
        Source::CmsBlock => "aitext.src.cms_block",
        Source::Widget => "aitext.src.widget",
        Source::BlogPost => "aitext.src.blog",
        Source::Review => "aitext.src.review",
    };
        // EAV always has the `value` column; for the rest the column matters (title, content…).
    if f.cell.col == "value" {
        t(lang, key).to_string()
    } else {
        format!("{} · {}", t(lang, key), f.cell.col)
    }
}

/// The journal label: "source · element · store" (the store is last, see `split_label`).
fn row_label(f: &Found) -> String {
    format!("{} · {} · {}", source_label(f, crate::i18n::current()), f.element, f.store_label)
}

/// (element, store) from the label saved by `row_label`.
pub fn split_label(label: &str) -> (&str, &str) {
    label.rsplit_once(" · ").unwrap_or((label, ""))
}

fn plan(f: &Found, max: Tier) -> Option<CellChange> {
    let text = std::str::from_utf8(&f.value).ok()?;
    let new = clean::clean(text, &f.hits, max);
        // An identical change would come out as "modified in the meantime"; it is never sent.
    (new != text).then(|| CellChange {
        cell: f.cell.clone(),
        old: f.value.clone(),
        old_md5: f.md5.clone(),
        new: new.into_bytes(),
        label: row_label(f),
    })
}

/// Cleaning a row (after the preview): "Sure AI" + "To review".
pub fn plan_clean_one(f: &Found) -> Option<CellChange> {
    plan(f, Tier::Review)
}

/// "Clean all": only the visible rows and only the "Sure AI" markers in them;
/// what is "To review" stays in the value.
pub fn plan_clean_all(found: &[Found], filter: &RowFilter) -> Vec<CellChange> {
    visible(found, filter).into_iter().filter_map(|i| plan(&found[i], Tier::Sure)).collect()
}

/// The cache tags to invalidate: rows written or possibly written, without duplicates and
/// only those accepted by the PHP helper (a strange block identifier does not block the rest).
pub fn tags_to_clean(tags: &[Vec<String>], outcomes: &[ApplyOutcome]) -> Vec<String> {
    let mut out: Vec<String> = tags
        .iter()
        .zip(outcomes)
        .filter(|(_, o)| matches!(o, ApplyOutcome::Applied { .. } | ApplyOutcome::Unknown(_)))
        .flat_map(|(t, _)| t.iter().cloned())
        .filter(|t| crate::phphelper::valid_tag(t))
        .collect();
    out.sort();
    out.dedup();
    out
}

// ---------- the preview ----------

#[derive(Clone, Debug, PartialEq)]
pub enum Seg {
    Same(String),
    Gone(String),
    Added(String),
        /// Unchanged text omitted ("…").
    Gap,
}

#[derive(Clone, Debug, PartialEq)]
struct Edit {
    start: usize,
    end: usize,
    with: String,
}

/// A single modified zone: the common suffix and prefix stay in place. The suffix is taken
/// first, so that an ambiguous deletion ("a ␣X␣b" → "a ␣b") falls on the left: the space
/// before the marker, exactly what `RemoveWithSpace` removes.
fn edit_of(old: &str, new: &str) -> Option<Edit> {
    if old == new {
        return None;
    }
    let mut s = old.bytes().rev().zip(new.bytes().rev()).take_while(|(a, b)| a == b).count();
    while !old.is_char_boundary(old.len() - s) || !new.is_char_boundary(new.len() - s) {
        s -= 1;
    }
    let room = (old.len() - s).min(new.len() - s);
    let mut p = old.bytes().zip(new.bytes()).take(room).take_while(|(a, b)| a == b).count();
    while !old.is_char_boundary(p) || !new.is_char_boundary(p) {
        p -= 1;
    }
    Some(Edit { start: p, end: old.len() - s, with: new[p..new.len() - s].to_string() })
}

/// The touched zones, one per applied hit (the hit cleaned alone). A zone contained in another
/// (marker inside a removed sentence) disappears, as in `clean`.
fn edits_for(text: &str, hits: &[Hit], max: Tier) -> Vec<Edit> {
    let mut all: Vec<Edit> =
        hits.iter().filter_map(|h| edit_of(text, &clean::clean(text, std::slice::from_ref(h), max))).collect();
    all.sort_by_key(|e| std::cmp::Reverse(e.end - e.start));
    let mut kept: Vec<Edit> = Vec::new();
    for e in all {
        if !kept.iter().any(|k| e.start < k.end && k.start < e.end) {
            kept.push(e);
        }
    }
    kept.sort_by_key(|e| e.start);
    kept
}

/// The unchanged text between changes, shortened to ±`radius` characters.
fn push_same(now: &mut Vec<Seg>, after: &mut Vec<Seg>, s: &str, first: bool, last: bool, radius: usize) {
    if s.is_empty() {
        return;
    }
    let n = s.chars().count();
    let keep_head = if first { 0 } else { radius };
    let keep_tail = if last { 0 } else { radius };
    let segs: Vec<Seg> = if n <= keep_head + keep_tail + 3 {
        vec![Seg::Same(s.to_string())]
    } else {
        let head: String = s.chars().take(keep_head).collect();
        let tail: String = s.chars().skip(n - keep_tail).collect();
        [Seg::Same(head), Seg::Gap, Seg::Same(tail)]
            .into_iter()
            .filter(|x| !matches!(x, Seg::Same(t) if t.is_empty()))
            .collect()
    };
    now.extend(segs.iter().cloned());
    after.extend(segs);
}

fn segments(text: &str, edits: &[Edit], radius: usize) -> (Vec<Seg>, Vec<Seg>) {
    let (mut now, mut after) = (Vec::new(), Vec::new());
    let mut cur = 0;
    for e in edits {
        push_same(&mut now, &mut after, &text[cur..e.start], cur == 0, false, radius);
        if e.end > e.start {
            now.push(Seg::Gone(text[e.start..e.end].to_string()));
        }
        if !e.with.is_empty() {
            after.push(Seg::Added(e.with.clone()));
        }
        cur = e.end;
    }
    push_same(&mut now, &mut after, &text[cur..], cur == 0, true, radius);
    (now, after)
}

/// (Now, After cleaning) for a row, computed from the hits that apply at `max`.
/// `None` = nothing to clean automatically.
pub fn preview_for(f: &Found, max: Tier) -> Option<(Vec<Seg>, Vec<Seg>)> {
    let text = std::str::from_utf8(&f.value).ok()?;
    let ch = plan(f, max)?;
    let edits = edits_for(text, &f.hits, max);
    let (now, after) = segments(text, &edits, RADIUS);
        // The zones computed per hit must give exactly the value that is written; otherwise we show
        // the whole new value, without markings — never a preview that lies.
    let mut rebuilt = String::new();
    let mut cur = 0;
    for e in &edits {
        rebuilt.push_str(&text[cur..e.start]);
        rebuilt.push_str(&e.with);
        cur = e.end;
    }
    rebuilt.push_str(&text[cur..]);
    if rebuilt.as_bytes() == ch.new.as_slice() {
        Some((now, after))
    } else {
        Some((vec![Seg::Same(text.to_string())], vec![Seg::Same(String::from_utf8_lossy(&ch.new).into_owned())]))
    }
}

/// Restore: the value we wrote (now in the shop) → the old value.
pub fn preview_restore(e: &journal::Entry) -> Option<(Vec<Seg>, Vec<Seg>)> {
    let cur = String::from_utf8(crate::dbtext::hex_decode(&e.new_hex)?).ok()?;
    let old = String::from_utf8(crate::dbtext::hex_decode(&e.old_hex)?).ok()?;
    let edits: Vec<Edit> = edit_of(&cur, &old).into_iter().collect();
    Some(segments(&cur, &edits, RADIUS))
}

// ---------- page state and worker threads ----------

/// The number of values per source + the stores (id, "name (language)").
type Counted = Result<(HashMap<Source, u64>, Vec<(u32, String)>), String>;

pub(super) enum Msg {
    Counts { site: String, res: Counted },
    Scan { site: String, res: Result<Vec<Found>, String>, cat: Catalog, cat_err: Option<String> },
    Applied(Report),
    Restored { site: String, label: String, res: Result<bool, String> },
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Busy {
    Scan,
    Apply,
    Restore,
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Tab {
    Results,
    Cleaned,
}

/// The summary of an apply (a row or "Clean all").
pub(super) struct Report {
    pub site: String,
    pub applied: usize,
    pub stale: Vec<String>,
    pub failed: Vec<(String, String)>,
    pub unknown: Vec<(String, String)>,
    pub backup: Option<PathBuf>,
        /// `None` = nothing to invalidate.
    pub cache: Option<Result<(), String>>,
}

/// The confirmation for "Clean all": exactly the changes that will be sent.
pub(super) struct Bulk {
    pub rows: Vec<usize>,
    pub changes: Vec<CellChange>,
    pub step: usize,
}

pub struct AiTextPage {
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    pub(super) site: String,
    pub(super) tab: Tab,
    pub(super) counts: Option<Result<HashMap<Source, u64>, String>>,
    pub(super) counts_loading: bool,
    pub(super) stores: Vec<(u32, String)>,
    pub(super) sources: HashSet<Source>,
    pub(super) groups: HashSet<Group>,
    pub(super) store: Option<u32>,
    pub(super) found: Vec<Found>,
        /// The catalog of the last scan (the patterns' labels).
    pub(super) cat: Option<Catalog>,
    pub(super) cat_err: Option<String>,
    pub(super) scan_err: Option<String>,
    pub(super) scanned_at: Option<std::time::Instant>,
    pub(super) filter: RowFilter,
    pub(super) sel: Option<usize>,
    pub(super) scroll_to_preview: bool,
    pub(super) bulk: Option<Bulk>,
    pub(super) busy: Option<Busy>,
    pub(super) report: Option<Report>,
    pub(super) journal: Vec<journal::Entry>,
    pub(super) restore_ask: Option<journal::Entry>,
    pub(super) restore_msg: Option<(bool, String)>,
}

impl Default for AiTextPage {
    fn default() -> Self {
        let (tx, rx) = channel();
        Self {
            tx,
            rx,
            site: String::new(),
            tab: Tab::Results,
            counts: None,
            counts_loading: false,
            stores: Vec::new(),
                        // Default: everything, except product names and reviews (spec §3.1).
            sources: [
                Source::ProductDescription,
                Source::ProductShortDescription,
                Source::ProductMeta,
                Source::Category,
                Source::CmsPage,
                Source::CmsBlock,
                Source::Widget,
                Source::BlogPost,
            ]
            .into(),
            groups: Group::ALL.into_iter().filter(|g| *g != Group::Demo).collect(),
            store: None,
            found: Vec::new(),
            cat: None,
            cat_err: None,
            scan_err: None,
            scanned_at: None,
            filter: RowFilter::default(),
            sel: None,
            scroll_to_preview: false,
            bulk: None,
            busy: None,
            report: None,
            journal: Vec::new(),
            restore_ask: None,
            restore_msg: None,
        }
    }
}

fn err(e: anyhow::Error) -> String {
    format!("{e:#}")
}

impl AiTextPage {
    fn spawn(&self, ctx: &egui::Context, job: impl FnOnce() -> Msg + Send + 'static) {
        let (tx, ctx) = (self.tx.clone(), ctx.clone());
        std::thread::spawn(move || {
            let _ = tx.send(job());
            ctx.request_repaint();
        });
    }

    pub(super) fn reload_journal(&mut self) {
        self.journal = journal::load(&self.site);
        self.journal.retain(|e| e.kind == KIND);
        self.journal.sort_by(|a, b| b.at.cmp(&a.at));
    }

        /// New site: the old results no longer make sense (their indices would point at another shop).
    pub(super) fn sync_site(&mut self, ctx: &egui::Context, site: Option<&SiteProfile>) {
        let name = site.map(|s| s.name.clone()).unwrap_or_default();
        if name == self.site {
            return;
        }
        self.site = name;
        self.counts = None;
        self.stores.clear();
        self.store = None;
        self.clear_results();
        self.scanned_at = None;
        self.scan_err = None;
        self.restore_ask = None;
        self.restore_msg = None;
        self.reload_journal();
        if let Some(s) = site {
            self.start_counts(ctx, s);
        }
    }

    fn clear_results(&mut self) {
        self.found.clear();
        self.sel = None;
        self.bulk = None;
    }

    pub(super) fn start_counts(&mut self, ctx: &egui::Context, site: &SiteProfile) {
        self.counts_loading = true;
        let site = site.clone();
        self.spawn(ctx, move || {
            let sc = ScanCtx::new(site.clone());
            let res = sources::counts(&sc).and_then(|c| {
                let mut st: Vec<(u32, String)> =
                    sources::store_langs(&sc)?.into_iter().map(|(id, (name, lang))| (id, format!("{name} ({lang})"))).collect();
                st.sort();
                Ok((c, st))
            });
            Msg::Counts { site: site.name, res: res.map_err(err) }
        });
    }

    pub(super) fn start_scan(&mut self, ctx: &egui::Context, site: &SiteProfile) {
        self.busy = Some(Busy::Scan);
        self.scan_err = None;
        let sel = Selection {
            sources: self.sources.clone(),
            store: self.store,
            tiers: [Tier::Sure, Tier::Review, Tier::Info].into(),
            include_info: self.groups.contains(&Group::Demo),
        };
        let groups = self.groups.clone();
        let site = site.clone();
        self.spawn(ctx, move || {
            let (mut cat, cat_err) = match patterns::load() {
                Ok(c) => (c, None),
                Err(e) => (patterns::load_bundled(), Some(err(e))),
            };
            cat.patterns.retain(|p| groups.contains(&Group::of(&p.provider, p.tier)));
            let res = sources::scan(&ScanCtx::new(site.clone()), &sel, &cat).map_err(err);
            Msg::Scan { site: site.name, res, cat, cat_err }
        });
    }

        /// Writes the approved changes; `tags[i]` = the cache tags of `changes[i]`.
    pub(super) fn start_apply(&mut self, ctx: &egui::Context, site: &SiteProfile, changes: Vec<CellChange>, tags: Vec<Vec<String>>) {
        if changes.is_empty() {
            return;
        }
        self.busy = Some(Busy::Apply);
        self.report = None;
        self.sel = None;
        self.bulk = None;
        let site = site.clone();
        self.spawn(ctx, move || {
            let (outcomes, backup) = dbtext::apply(&ScanCtx::new(site.clone()), KIND, &changes);
            let tags = tags_to_clean(&tags, &outcomes);
            let cache = (!tags.is_empty()).then(|| {
                crate::phphelper::call(&site, "cache.clean_tags", &serde_json::json!({ "tags": tags }), 120).map(|_| ()).map_err(err)
            });
            let mut r = Report { site: site.name, applied: 0, stale: vec![], failed: vec![], unknown: vec![], backup, cache };
            for (ch, o) in changes.into_iter().zip(outcomes) {
                match o {
                    ApplyOutcome::Applied { .. } => r.applied += 1,
                    ApplyOutcome::Stale => r.stale.push(ch.label),
                    ApplyOutcome::Failed(m) => r.failed.push((ch.label, m)),
                    ApplyOutcome::Unknown(m) => r.unknown.push((ch.label, m)),
                }
            }
            Msg::Applied(r)
        });
    }

    pub(super) fn start_restore(&mut self, ctx: &egui::Context, site: &SiteProfile, entry: journal::Entry) {
        self.busy = Some(Busy::Restore);
        self.restore_msg = None;
        let site = site.clone();
        self.spawn(ctx, move || {
            let res = dbtext::restore(&ScanCtx::new(site.clone()), &entry).map_err(err);
            Msg::Restored { site: site.name, label: entry.label, res }
        });
    }

        /// Thread messages; those for another site (changed in the meantime) are ignored, except for
        /// the result of a write or a restore, which is always shown (with the site).
    pub(super) fn drain(&mut self, ctx: &egui::Context, site: Option<&SiteProfile>, lang: Lang) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                Msg::Counts { site: s, res } => {
                    if s == self.site {
                        self.counts_loading = false;
                        match res {
                            Ok((c, st)) => {
                                self.counts = Some(Ok(c));
                                self.stores = st;
                            }
                            Err(e) => self.counts = Some(Err(e)),
                        }
                    }
                }
                Msg::Scan { site: s, res, cat, cat_err } => {
                    self.busy = None;
                    if s != self.site {
                        continue;
                    }
                    self.clear_results();
                    self.cat_err = cat_err;
                    match res {
                        Ok(f) => {
                            self.found = f;
                            self.cat = Some(cat);
                            self.scanned_at = Some(std::time::Instant::now());
                        }
                        Err(e) => self.scan_err = Some(e),
                    }
                }
                Msg::Applied(r) => {
                    self.busy = None;
                    let same = r.site == self.site;
                    self.report = Some(r);
                    if same {
                        self.reload_journal();
                                                // the values changed: the old results (with the old md5) are no longer good
                        if let Some(s) = site {
                            self.start_scan(ctx, s);
                        }
                    }
                }
                Msg::Restored { site: s, label, res } => {
                    self.busy = None;
                                        // shown even if the site changed in the meantime, with the site's name
                    self.restore_msg = Some(match res {
                        Ok(true) => (true, format!("{s} · {} {label}. {}", t(lang, "aitext.restored_ok"), t(lang, "aitext.restored_cache"))),
                        Ok(false) => (false, format!("{s} · {label}: {}", t(lang, "aitext.restore_changed"))),
                        Err(e) => (false, format!("{s} · {label}: {e}")),
                    });
                    if s == self.site {
                        self.reload_journal();
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aitext::patterns::load_from;
    use crate::dbtext::CellRef;

    fn found(key: u64, element: &str, text: &str) -> Found {
        let cat = load_from(include_str!("../../assets/ai-patterns.toml"), None).unwrap();
        Found {
            source: Source::ProductDescription,
            cell: CellRef { table: "catalog_product_entity_text".into(), key_col: "value_id".into(), key, col: "value".into() },
            element: element.into(),
            entity_id: key,
            store_id: 1,
            store_label: "RO".into(),
            lang: "ro".into(),
            value: text.as_bytes().to_vec(),
            md5: "0123456789abcdef0123456789abcdef".into(),
            hits: clean::find(text, "ro", &cat),
            cache_tags: vec![format!("cat_p_{key}")],
        }
    }

        /// The result of a restore started on another site (changed in the meantime) is not lost.
    #[test]
    fn late_restore_result_for_another_site_is_shown() {
        let mut p = AiTextPage { site: "Shop B".into(), busy: Some(Busy::Restore), ..Default::default() };
        p.tx.send(Msg::Restored { site: "Shop A".into(), label: "L".into(), res: Ok(false) }).unwrap();
        p.drain(&egui::Context::default(), None, Lang::Ro);
        let (ok, m) = p.restore_msg.clone().expect("message shown");
        assert!(!ok && m.starts_with("Shop A · L: "), "{m}");
        assert!(p.busy.is_none());
    }

    #[test]
    fn clean_all_only_sure_and_visible() {
        let rows = vec![
            found(1, "#1 · KEEP-a", "Text bun. :contentReference[oaicite:0]{index=0}"),
            found(2, "#2 · ascuns", "Alt text. :contentReference[oaicite:1]{index=1}"),
            found(3, "#3 · keep-b", "Ceva\u{200B}text"),
        ];
        let f = RowFilter { text: "keep".into(), tier: None };
        assert_eq!(visible(&rows, &f), vec![0, 2]);
        let plan = plan_clean_all(&rows, &f);
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].cell.key, 1);
        assert_eq!(plan[0].new, b"Text bun.".to_vec());
        assert_eq!(plan[0].old_md5, rows[0].md5);
    }

    #[test]
    fn clean_one_none_for_placeholder_only() {
        let f = found(4, "#4", "Descriere [Insert product name] aici.");
        assert!(!f.hits.is_empty());
        assert!(plan_clean_one(&f).is_none());
    }

    #[test]
    fn clean_all_value_with_mixed_tiers_keeps_review() {
        let rows = vec![found(5, "#5", "Bun\u{200B}ă ziua. :contentReference[oaicite:0]{index=0}")];
        let plan = plan_clean_all(&rows, &RowFilter::default());
        assert_eq!(plan.len(), 1);
        let new = String::from_utf8(plan[0].new.clone()).unwrap();
        assert!(new.contains('\u{200B}'));
        assert!(!new.contains("oaicite"));
                // per-row cleaning also removes the invisible
        let one = plan_clean_one(&rows[0]).unwrap();
        assert_eq!(one.new, "Bună ziua.".as_bytes().to_vec());
    }

    #[test]
    fn tier_filter_and_provider_text() {
        let rows = vec![found(1, "#1", "A. :contentReference[oaicite:0]{index=0}"), found(2, "#2", "B\u{200B}c")];
        assert_eq!(visible(&rows, &RowFilter { text: String::new(), tier: Some(Tier::Review) }), vec![1]);
        assert_eq!(visible(&rows, &RowFilter { text: "CHATGPT".into(), tier: None }), vec![0]);
        assert!(plan_clean_all(&rows, &RowFilter { text: String::new(), tier: Some(Tier::Review) }).is_empty());
    }

        /// The preview cuts exactly the marker (with its space) and shows the invisibles/PUA.
    #[test]
    fn preview_marks_removed_parts_and_shows_hidden_chars() {
        let f = found(1, "#1", "Text bun. :contentReference[oaicite:0]{index=0} Final\u{200B}.");
        let (now, after) = preview_for(&f, Tier::Sure).unwrap();
        assert_eq!(
            now,
            vec![
                Seg::Same("Text bun.".into()),
                Seg::Gone(" :contentReference[oaicite:0]{index=0}".into()),
                Seg::Same(" Final\u{200B}.".into())
            ]
        );
        assert_eq!(after, vec![Seg::Same("Text bun.".into()), Seg::Same(" Final\u{200B}.".into())]);
        assert_eq!(show("a\u{200B}b\u{E200}c"), "a⟦ZW⟧b⟦PUA⟧c");
                // long context: only ±RADIUS around the change
        let long = format!("{} :contentReference[oaicite:0]{{index=0}}", "x".repeat(500));
        let (now, _) = preview_for(&found(2, "#2", &long), Tier::Sure).unwrap();
        assert_eq!(now[0], Seg::Gap);
        assert!(matches!(&now[1], Seg::Same(s) if s.chars().count() == RADIUS));
    }

    #[test]
    fn cache_tags_only_for_written_rows() {
        let tags = vec![vec!["cat_p_1".into()], vec!["cat_p_2".into()], vec!["cms_b_3".into(), "cms_b_bad tag".into()]];
        let out = [ApplyOutcome::Applied { journal_id: "x".into() }, ApplyOutcome::Stale, ApplyOutcome::Unknown("?".into())];
        assert_eq!(tags_to_clean(&tags, &out), vec!["cat_p_1".to_string(), "cms_b_3".to_string()]);
    }

    #[test]
    fn label_round_trip() {
        let f = found(7, "#7 · SKU-1", "x");
        let l = row_label(&f);
        assert_eq!(split_label(&l).1, "RO");
        assert!(split_label(&l).0.ends_with("#7 · SKU-1"));
    }


}
