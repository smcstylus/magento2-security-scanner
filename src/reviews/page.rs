// SMCstylus M2 Scaner – reviews screen logic.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! The "Reviews" screen (spec §4.1): page state, worker threads and the logic without egui.
//! Drawing is in `page_ui.rs`. Nothing changes in the shop without a confirmation that says
//! how many reviews and what happens: the buttons only prepare `Confirm`, execution starts
//! from the confirmation window.

use super::actions::{self, ActionReport, ReviewAction, ReviewEdit};
use super::verdict::{self, norm, Verdict, VerdictResult};
use super::{Review, ReviewStatus};
use crate::config::SiteProfile;
use crate::i18n::{t, Lang};
use crate::journal;
use crate::scan::ScanCtx;
use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;

/// `kind` in the journal.
pub const KIND: &str = "review";

// ---------- pure logic ----------

/// The filters above the table.
#[derive(Clone, Default, PartialEq, Debug)]
pub struct ReviewFilter {
    pub year: Option<i32>,
    pub month: Option<u32>,
    pub day: Option<u32>,
    pub status: Option<ReviewStatus>,
    pub verdict: Option<Verdict>,
    pub store: Option<u32>,
        /// Who left the review: contains, case- and diacritic-insensitive.
    pub name: String,
        /// In title and text, likewise.
    pub text: String,
}

/// The order of the cards and of the verdict sort: the most severe first.
pub const VERDICTS: [Verdict; 4] = [Verdict::Attack, Verdict::Bot, Verdict::Question, Verdict::Ok];

pub fn verdict_idx(v: Verdict) -> usize {
    VERDICTS.iter().position(|&x| x == v).unwrap_or(3)
}

fn date_ok(r: &Review, f: &ReviewFilter, month: bool, day: bool) -> bool {
    use chrono::Datelike;
    let d = r.created_at.date();
    f.year.is_none_or(|y| d.year() == y) && (!month || f.month.is_none_or(|m| d.month() == m)) && (!day || f.day.is_none_or(|x| d.day() == x))
}

/// The indices of the rows that pass the filter, in `rows` order. Name and text are
/// normalized only when the respective filter is filled in (matters at ~30k reviews).
// ponytail: the text search normalizes every review again on every keystroke (≤2 KB × N);
// if it gets slow at ~30k, keep the normalized texts once at load time.
pub fn apply_filter(rows: &[Review], v: &HashMap<u64, VerdictResult>, f: &ReviewFilter) -> Vec<usize> {
    let name = norm(f.name.trim());
    let text = norm(f.text.trim());
    (0..rows.len())
        .filter(|&i| {
            let r = &rows[i];
            date_ok(r, f, true, true)
                && f.status.is_none_or(|s| r.status == s)
                && f.store.is_none_or(|s| r.store_id == s)
                && f.verdict.is_none_or(|x| v.get(&r.id).is_some_and(|y| y.verdict == x))
                && (name.is_empty() || norm(&r.nickname).contains(&name))
                && (text.is_empty() || norm(&r.title).contains(&text) || norm(&r.detail).contains(&text))
        })
        .collect()
}

/// The existing years, months and days, newest first, in cascade: the months take the chosen
/// year into account, the days year + month. The other filters do not narrow the lists.
pub fn date_options(rows: &[Review], f: &ReviewFilter) -> (Vec<i32>, Vec<u32>, Vec<u32>) {
    use chrono::Datelike;
    let (mut years, mut months, mut days) = (Vec::new(), Vec::new(), Vec::new());
    for r in rows {
        let d = r.created_at.date();
        years.push(d.year());
        if date_ok(r, f, false, false) {
            months.push(d.month());
            if date_ok(r, f, true, false) {
                days.push(d.day());
            }
        }
    }
    for v in [&mut months, &mut days] {
        v.sort_unstable_by(|a, b| b.cmp(a));
        v.dedup();
    }
    years.sort_unstable_by(|a, b| b.cmp(a));
    years.dedup();
    (years, months, days)
}

/// The number of reviews per verdict, in `VERDICTS` order.
pub fn verdict_counts(rows: &[Review], v: &HashMap<u64, VerdictResult>) -> [usize; 4] {
    let mut out = [0; 4];
    for r in rows {
        if let Some(x) = v.get(&r.id) {
            out[verdict_idx(x.verdict)] += 1;
        }
    }
    out
}

/// "Delete everything that is «Attack / malware»": only the Attack rows of the current view. The manual
/// verdict has priority here too, even before the (asynchronous) reclassification reaches `v`.
pub fn attack_ids(rows: &[Review], v: &HashMap<u64, VerdictResult>, manual: &HashMap<u64, Verdict>, view: &[usize]) -> Vec<u64> {
    let mut ids: Vec<u64> = view
        .iter()
        .map(|&i| rows[i].id)
        .filter(|id| manual.get(id).copied().or_else(|| v.get(id).map(|x| x.verdict)) == Some(Verdict::Attack))
        .collect();
    ids.sort_unstable();
    ids
}

/// On confirmation: from the IDs captured for "Delete all Attack", those marked
/// manually with another verdict in the meantime drop out.
pub fn recheck_attack(ids: &[u64], manual: &HashMap<u64, Verdict>) -> Vec<u64> {
    ids.iter().copied().filter(|id| manual.get(id).is_none_or(|&m| m == Verdict::Attack)).collect()
}

/// The column and direction (true = ascending); `None` = default, newest first.
pub type Sort = Option<(SortCol, bool)>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SortCol {
    Id,
    Date,
    Status,
    Verdict,
    Name,
    Review,
    Rating,
    Product,
    Store,
    Ip,
}

/// The average of the ratings, rounded to whole stars (`None` = no votes).
pub fn stars(r: &Review) -> Option<u8> {
    let n = r.ratings.len() as u32;
    (n > 0).then(|| ((r.ratings.iter().map(|&(_, v)| u32::from(v)).sum::<u32>() * 2 + n) / (2 * n)) as u8)
}

/// Sorts the view. `None` = default: newest first.
pub fn sort_view(rows: &[Review], v: &HashMap<u64, VerdictResult>, view: &mut [usize], sort: Sort) {
    let Some((col, asc)) = sort else {
        view.sort_by_key(|&i| std::cmp::Reverse((rows[i].created_at, rows[i].id)));
        return;
    };
    let r = |i: usize| &rows[i];
    match col {
        SortCol::Id => view.sort_by_key(|&i| r(i).id),
        SortCol::Date => view.sort_by_key(|&i| (r(i).created_at, r(i).id)),
        SortCol::Status => view.sort_by_key(|&i| r(i).status_id),
        SortCol::Verdict => view.sort_by_key(|&i| v.get(&r(i).id).map_or(4, |x| verdict_idx(x.verdict))),
        SortCol::Rating => view.sort_by_key(|&i| {
            let x = r(i);
            (!x.ratings.is_empty()).then(|| x.ratings.iter().map(|&(_, s)| u32::from(s)).sum::<u32>() * 100 / x.ratings.len() as u32)
        }),
        SortCol::Name => view.sort_by_cached_key(|&i| norm(&r(i).nickname)),
        SortCol::Review => view.sort_by_cached_key(|&i| norm(&r(i).title)),
        SortCol::Product => view.sort_by_cached_key(|&i| norm(&r(i).product_name)),
        SortCol::Store => view.sort_by_cached_key(|&i| norm(&r(i).store_label)),
        SortCol::Ip => view.sort_by_cached_key(|&i| r(i).ip.clone()),
    }
    if !asc {
        view.reverse();
    }
}

fn noun(lang: Lang, n: usize) -> &'static str {
    t(lang, if n == 1 { "reviews.noun_one" } else { "reviews.noun_many" })
}

/// The phrase in the confirmation: how many reviews and what happens.
pub fn effect_text(lang: Lang, action: &ReviewAction, ids: &[u64]) -> String {
    let n = ids.len();
    let key = match action {
        ReviewAction::SetStatus(ReviewStatus::Approved) => "reviews.effect.approve",
        ReviewAction::SetStatus(ReviewStatus::Pending) => "reviews.effect.pending",
        ReviewAction::SetStatus(_) => "reviews.effect.reject",
        ReviewAction::Delete => "reviews.effect.delete",
        ReviewAction::Save(_) => "reviews.effect.save",
    };
    t(lang, key)
        .replace("{n}", &n.to_string())
        .replace("{noun}", noun(lang, n))
        .replace("{id}", &ids.first().map(u64::to_string).unwrap_or_default())
}

/// The "Edit" form: starts from the row in the list; the full text and the active ratings
/// are fetched from the shop before "Save" is allowed.
#[derive(Clone, Debug)]
pub struct EditForm {
    pub id: u64,
    pub title: String,
    pub detail: String,
    pub nickname: String,
    pub status: ReviewStatus,
        /// (store_id, label, checked)
    pub stores: Vec<(u32, String, bool)>,
        /// (rating_id, code, grade; 0 = not voted)
    pub ratings: Vec<(u32, String, u8)>,
        /// The existing votes (code, grade) from the list, for the initial values.
    pub votes: Vec<(String, u8)>,
    pub loading: bool,
    pub err: Option<String>,
}

impl EditForm {
    pub fn new(r: &Review, stores: &[(u32, String)]) -> Self {
        let mut list: Vec<(u32, String, bool)> = stores.iter().map(|(id, l)| (*id, l.clone(), r.visible_in.contains(id))).collect();
                // visibility on an unknown store: stays checked, so it is not lost on save
        for s in &r.visible_in {
            if !stores.iter().any(|(id, _)| id == s) {
                list.push((*s, format!("#{s}"), true));
            }
        }
        Self {
            id: r.id,
            title: r.title.clone(),
            detail: r.detail.clone(),
            nickname: r.nickname.clone(),
            status: r.status,
            stores: list,
            ratings: Vec::new(),
            votes: r.ratings.clone(),
            loading: true,
            err: None,
        }
    }

        /// The full text and the active ratings have arrived.
    pub fn fill(&mut self, detail: String, ratings: Vec<(u32, String)>) {
        self.detail = detail;
        self.ratings = ratings
            .into_iter()
            .map(|(id, code)| {
                let v = self.votes.iter().find(|(c, _)| *c == code).map_or(0, |&(_, v)| v);
                (id, code, v)
            })
            .collect();
        self.loading = false;
    }

        /// What is sent on "Save"; `None` while the form is not complete.
    pub fn to_edit(&self) -> Option<ReviewEdit> {
        let stores: Vec<u32> = self.stores.iter().filter(|s| s.2).map(|s| s.0).collect();
        if self.loading || self.err.is_some() || self.status == ReviewStatus::Unknown || stores.is_empty() {
            return None;
        }
        Some(ReviewEdit {
            title: self.title.clone(),
            detail: self.detail.clone(),
            nickname: self.nickname.clone(),
            status: self.status,
            stores,
            ratings: self.ratings.iter().filter(|r| (1..=5).contains(&r.2)).map(|r| (r.0, r.2)).collect(),
        })
    }
}

// ---------- page state and worker threads ----------

pub(super) struct Loaded {
    pub reviews: Vec<Review>,
    pub stores: Vec<(u32, String)>,
    pub verdicts: HashMap<u64, VerdictResult>,
    pub rules_err: Option<String>,
}

pub(super) enum Msg {
    Progress { token: u64, n: usize },
    Loaded { token: u64, res: Result<Loaded, String> },
    Classified { token: u64, verdicts: HashMap<u64, VerdictResult>, rules_err: Option<String> },
    EditData { token: u64, id: u64, res: Result<(String, Vec<(u32, String)>), String> },
    Ran(Outcome),
        /// `Ok(Some(..))` = restored, but the cache cleaning failed.
    Restored { site: String, label: String, res: Result<Option<String>, String> },
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Busy {
    Run,
    Restore,
}

/// What is running: the load (read-only, of the current site) and at most one action that
/// changes a shop (on any site). Separate: a load, a site change or a late
/// result cannot clear the guard of an action in progress, so two actions never
/// overlap (the journal and the backups have no locking).
#[derive(Default, Debug, PartialEq)]
pub(super) struct Activity {
    pub loading: bool,
        /// (what, on which site)
    pub job: Option<(Busy, String)>,
}

impl Activity {
        /// The buttons that change something: no action in progress anywhere and the data is not reloading.
    pub fn can_mutate(&self) -> bool {
        self.job.is_none() && !self.loading
    }

        /// `false` = an action is already running; nothing is started.
    pub fn begin_job(&mut self, kind: Busy, site: &str) -> bool {
        if self.job.is_some() {
            return false;
        }
        self.job = Some((kind, site.to_string()));
        true
    }

    pub fn end_job(&mut self) {
        self.job = None;
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Tab {
    List,
    History,
}

/// The result of an action (always shown, even if the site changed in the meantime).
pub(super) struct Outcome {
    pub site: String,
    pub label: String,
        /// The review saved from the edit form (closed only on its success).
    pub saved: Option<u64>,
    pub res: Result<ActionReport, String>,
}

/// An action waiting for confirmation.
pub(super) struct Confirm {
    pub ids: Vec<u64>,
    pub action: ReviewAction,
        /// "Delete all Attack": the IDs are re-checked against the manual verdicts on confirmation.
    pub attack: bool,
}

pub struct ReviewsPage {
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    pub(super) site: String,
        /// Increases on every load: messages from an old load (another site) are ignored.
    token: u64,
    pub(super) tab: Tab,
    pub(super) reviews: Arc<Vec<Review>>,
    pub(super) verdicts: HashMap<u64, VerdictResult>,
    pub(super) manual: HashMap<u64, Verdict>,
    pub(super) stores: Vec<(u32, String)>,
    pub(super) loaded: bool,
    pub(super) progress: usize,
    pub(super) load_err: Option<String>,
    pub(super) rules_err: Option<String>,
    pub(super) filter: ReviewFilter,
    pub(super) sort: Sort,
    pub(super) view: Vec<usize>,
    pub(super) counts: [usize; 4],
    pub(super) dates: (Vec<i32>, Vec<u32>, Vec<u32>),
    view_key: Option<(ReviewFilter, Sort, u64)>,
        /// Increases when the reviews or the verdicts change (invalidates the view).
    data_gen: u64,
    pub(super) selected: HashSet<u64>,
    pub(super) act: Activity,
    pub(super) confirm: Option<Confirm>,
    pub(super) outcome: Option<Outcome>,
    pub(super) edit: Option<EditForm>,
    pub(super) journal: Vec<journal::Entry>,
    pub(super) restore_ask: Option<journal::Entry>,
    pub(super) restore_msg: Option<(bool, String)>,
}

impl Default for ReviewsPage {
    fn default() -> Self {
        let (tx, rx) = channel();
        Self {
            tx,
            rx,
            site: String::new(),
            token: 0,
            tab: Tab::List,
            reviews: Arc::new(Vec::new()),
            verdicts: HashMap::new(),
            manual: HashMap::new(),
            stores: Vec::new(),
            loaded: false,
            progress: 0,
            load_err: None,
            rules_err: None,
            filter: ReviewFilter::default(),
            sort: None,
            view: Vec::new(),
            counts: [0; 4],
            dates: Default::default(),
            view_key: None,
            data_gen: 0,
            selected: HashSet::new(),
            act: Activity::default(),
            confirm: None,
            outcome: None,
            edit: None,
            journal: Vec::new(),
            restore_ask: None,
            restore_msg: None,
        }
    }
}

fn err(e: anyhow::Error) -> String {
    format!("{e:#}")
}

/// The verdicts with the current rules (the user's file over the embedded one).
fn classify(reviews: &[Review], manual: &HashMap<u64, Verdict>) -> (HashMap<u64, VerdictResult>, Option<String>) {
    match verdict::load_rules() {
        Ok(rules) => (verdict::classify_all(reviews, &rules, manual), None),
        Err(e) => {
            let bundled = verdict::load_rules_from(verdict::BUNDLED, None).expect("embedded rules");
            (verdict::classify_all(reviews, &bundled, manual), Some(err(e)))
        }
    }
}

/// The full load (the same functions as the stage probe): reviews, stores, verdicts.
pub(super) fn load_all(sc: &ScanCtx, progress: &mut dyn FnMut(usize)) -> anyhow::Result<Loaded> {
    let reviews = super::fetch_with_progress(sc, progress)?;
    let mut stores: Vec<(u32, String)> = crate::aitext::sources::store_langs(sc)?
        .into_iter()
        .map(|(id, (name, lang))| (id, if lang.is_empty() { name } else { format!("{name} ({lang})") }))
        .collect();
    stores.sort();
    let (verdicts, rules_err) = classify(&reviews, &verdict::load_manual(&sc.site.name));
    Ok(Loaded { reviews, stores, verdicts, rules_err })
}

impl ReviewsPage {
    fn spawn(&self, ctx: &egui::Context, job: impl FnOnce(&Sender<Msg>) -> Msg + Send + 'static) {
        let (tx, ctx) = (self.tx.clone(), ctx.clone());
        std::thread::spawn(move || {
            let msg = job(&tx);
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
    }

    pub(super) fn reload_journal(&mut self) {
        self.journal = journal::load(&self.site);
        self.journal.retain(|e| e.kind == KIND);
        self.journal.sort_by(|a, b| b.at.cmp(&a.at));
    }

        /// New site: nothing from the old one makes sense anymore (the IDs would point at another shop).
    pub(super) fn sync_site(&mut self, ctx: &egui::Context, site: Option<&SiteProfile>) {
        let name = site.map(|s| s.name.clone()).unwrap_or_default();
        if name == self.site {
            return;
        }
        self.site = name;
        self.reviews = Arc::new(Vec::new());
        self.verdicts.clear();
        self.stores.clear();
        self.loaded = false;
        self.load_err = None;
        self.rules_err = None;
        self.filter = ReviewFilter::default();
        self.selected.clear();
        self.confirm = None;
        self.edit = None;
        self.restore_ask = None;
        self.restore_msg = None;
        self.data_gen += 1;
        self.manual = verdict::load_manual(&self.site);
        self.reload_journal();
        match site {
            Some(s) => self.start_load(ctx, s),
            None => {
                self.token += 1;
                self.act.loading = false;
            }
        }
    }

        /// Reading is implicit (spec §5): on opening, on site change and after actions.
    pub(super) fn start_load(&mut self, ctx: &egui::Context, site: &SiteProfile) {
        self.token += 1;
        let token = self.token;
        self.act.loading = true;
        self.progress = 0;
        self.load_err = None;
        let site = site.clone();
        self.spawn(ctx, move |tx| {
            let ptx = tx.clone();
            let res = load_all(&ScanCtx::new(site), &mut |n| {
                let _ = ptx.send(Msg::Progress { token, n });
            });
            Msg::Loaded { token, res: res.map_err(err) }
        });
    }

        /// Manual verdict (or `None` = back to automatic): saved locally, then reclassification.
    pub(super) fn set_manual(&mut self, ctx: &egui::Context, id: u64, v: Option<Verdict>) {
        match v {
            Some(v) => self.manual.insert(id, v),
            None => self.manual.remove(&id),
        };
        if let Err(e) = verdict::save_manual(&self.site, &self.manual) {
            self.rules_err = Some(err(e));
        }
        let (token, reviews, manual) = (self.token, self.reviews.clone(), self.manual.clone());
        self.spawn(ctx, move |_| {
            let (verdicts, rules_err) = classify(&reviews, &manual);
            Msg::Classified { token, verdicts, rules_err }
        });
    }

    pub(super) fn open_edit(&mut self, ctx: &egui::Context, site: &SiteProfile, r: &Review) {
        self.edit = Some(EditForm::new(r, &self.stores));
        let (token, id, store, site) = (self.token, r.id, r.store_id, site.clone());
        self.spawn(ctx, move |_| {
            let sc = ScanCtx::new(site);
            let res = super::fetch_full_detail(&sc, id).and_then(|d| Ok((d, super::ratings_for(&sc, store)?)));
            Msg::EditData { token, id, res: res.map_err(err) }
        });
    }

        /// Runs the confirmed action, off the UI thread.
    pub(super) fn start_run(&mut self, ctx: &egui::Context, site: &SiteProfile, c: Confirm) {
        if c.ids.is_empty() || !self.act.begin_job(Busy::Run, &site.name) {
            return;
        }
        self.outcome = None;
        let site = site.clone();
        self.spawn(ctx, move |_| {
            let label = effect_text(crate::i18n::current(), &c.action, &c.ids);
            let saved = matches!(c.action, ReviewAction::Save(_)).then(|| c.ids[0]);
            let res = actions::run(&ScanCtx::new(site.clone()), &c.ids, &c.action).map_err(err);
            Msg::Ran(Outcome { site: site.name, label, saved, res })
        });
    }

    pub(super) fn start_restore(&mut self, ctx: &egui::Context, site: &SiteProfile, entry: journal::Entry) {
        if !self.act.begin_job(Busy::Restore, &site.name) {
            return;
        }
        self.restore_msg = None;
        let site = site.clone();
        self.spawn(ctx, move |_| {
            let res = actions::restore(&ScanCtx::new(site.clone()), &entry).map_err(err);
            Msg::Restored { site: site.name, label: entry.label, res }
        });
    }

        /// The current view (indices into `reviews`), the cards and the data lists, recomputed
        /// only when the filter, the sort or the data change.
    pub(super) fn refresh(&mut self) {
        let key = (self.filter.clone(), self.sort, self.data_gen);
        if self.view_key.as_ref() == Some(&key) {
            return;
        }
        if self.view_key.as_ref().is_none_or(|k| k.2 != self.data_gen) {
            self.counts = verdict_counts(&self.reviews, &self.verdicts);
        }
        let mut v = apply_filter(&self.reviews, &self.verdicts, &self.filter);
        sort_view(&self.reviews, &self.verdicts, &mut v, self.sort);
        self.view = v;
        self.dates = date_options(&self.reviews, &self.filter);
        self.view_key = Some(key);
    }

    pub(super) fn drain(&mut self, ctx: &egui::Context, site: Option<&SiteProfile>) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                Msg::Progress { token, n } => {
                    if token == self.token {
                        self.progress = n;
                    }
                }
                Msg::Loaded { token, res } => {
                    if token != self.token {
                        continue;
                    }
                    self.act.loading = false;
                    match res {
                        Ok(l) => {
                            let ids: HashSet<u64> = l.reviews.iter().map(|r| r.id).collect();
                            self.selected.retain(|id| ids.contains(id));
                            self.reviews = Arc::new(l.reviews);
                            self.verdicts = l.verdicts;
                            self.stores = l.stores;
                            self.rules_err = l.rules_err;
                            self.loaded = true;
                        }
                        Err(e) => self.load_err = Some(e),
                    }
                    self.data_gen += 1;
                }
                Msg::Classified { token, verdicts, rules_err } => {
                    if token == self.token {
                        self.verdicts = verdicts;
                        self.rules_err = rules_err;
                        self.data_gen += 1;
                    }
                }
                Msg::EditData { token, id, res } => {
                    if let Some(e) = self.edit.as_mut().filter(|e| e.id == id && token == self.token) {
                        match res {
                            Ok((detail, ratings)) => e.fill(detail, ratings),
                            Err(m) => {
                                e.loading = false;
                                e.err = Some(m);
                            }
                        }
                    }
                }
                Msg::Ran(o) => {
                    self.act.end_job();
                    let same = o.site == self.site;
                                        // the form closes only on the success of its save; on failure the changes
                                        // stay, and the result of another site does not touch the form from here
                    let ok = o.res.as_ref().is_ok_and(|r| r.failed.is_empty());
                    if same && ok && o.saved.is_some() && self.edit.as_ref().map(|e| e.id) == o.saved {
                        self.edit = None;
                    }
                    self.outcome = Some(o);
                    if same {
                        self.selected.clear();
                        self.reload_journal();
                        if let Some(s) = site {
                            self.start_load(ctx, s);
                        }
                    }
                }
                Msg::Restored { site: s, label, res } => {
                    self.act.end_job();
                                        // shown even if the site changed in the meantime, with the site's name
                    self.restore_msg = Some(match res {
                        Ok(None) => (true, format!("{s} · {} {label}", t(crate::i18n::current(), "reviews.restored_ok"))),
                        Ok(Some(c)) => (
                            true,
                            format!("{s} · {} {label} — {}: {c}", t(crate::i18n::current(), "reviews.restored_ok"), t(crate::i18n::current(), "reviews.cache_err")),
                        ),
                        Err(e) => (false, format!("{s} · {label}: {e}")),
                    });
                    if s != self.site {
                        continue;
                    }
                    self.reload_journal();
                    if let Some(s) = site {
                        self.start_load(ctx, s);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rev(id: u64, at: &str, status: ReviewStatus, nick: &str, title: &str, detail: &str) -> Review {
        Review {
            id,
            created_at: chrono::NaiveDateTime::parse_from_str(at, "%Y-%m-%d %H:%M:%S").unwrap(),
            status,
            status_id: status as u8,
            store_id: 1,
            store_label: "FR".into(),
            lang: "fr".into(),
            nickname: nick.into(),
            title: title.into(),
            detail: detail.into(),
            customer_id: None,
            product_id: Some(7),
            product_name: "Produs".into(),
            product_url: None,
            ratings: vec![],
            ip: None,
            visible_in: vec![1],
        }
    }

    fn verdicts(pairs: &[(u64, Verdict)]) -> HashMap<u64, VerdictResult> {
        pairs
            .iter()
            .map(|&(id, verdict)| {
                (id, VerdictResult { verdict, reason_ro: String::new(), reason_en: String::new(), manual: false, duplicate_of: None })
            })
            .collect()
    }

    fn sample() -> Vec<Review> {
        vec![
            rev(1, "2024-04-22 15:44:00", ReviewStatus::Approved, "Cécile D.", "Joli", "Bonne qualité"),
            rev(2, "2025-06-09 14:51:00", ReviewStatus::Pending, "Qx", "Qddwssq", "sw"),
            rev(3, "2026-09-08 20:22:00", ReviewStatus::Pending, "Nx6uci6d", "Review test", "{{block class=\"X\"}}"),
            rev(4, "2026-09-08 21:00:00", ReviewStatus::NotApproved, "Ana", "Întrebare", "Se poate monta pe beton?"),
            rev(5, "2026-02-23 18:55:00", ReviewStatus::Approved, "ANDREI", "Frumos", "Arată foarte bine în living"),
        ]
    }

    #[test]
    fn filter_by_year_month_day() {
        let rows = sample();
        let v = verdicts(&[]);
        let all = apply_filter(&rows, &v, &ReviewFilter::default());
        assert_eq!(all.len(), 5);
        let f = ReviewFilter { year: Some(2026), ..Default::default() };
        assert_eq!(apply_filter(&rows, &v, &f), vec![2, 3, 4]);
        let f = ReviewFilter { year: Some(2026), month: Some(9), ..Default::default() };
        assert_eq!(apply_filter(&rows, &v, &f), vec![2, 3]);
        let f = ReviewFilter { year: Some(2026), month: Some(9), day: Some(8), status: Some(ReviewStatus::Pending), ..Default::default() };
        assert_eq!(apply_filter(&rows, &v, &f), vec![2]);
        let f = ReviewFilter { year: Some(2026), month: Some(2), day: Some(8), ..Default::default() };
        assert!(apply_filter(&rows, &v, &f).is_empty());
    }

    #[test]
    fn filter_name_ignores_case_and_diacritics() {
        let rows = sample();
        let v = verdicts(&[]);
        let f = ReviewFilter { name: "cecile".into(), ..Default::default() };
        assert_eq!(apply_filter(&rows, &v, &f), vec![0]);
        let f = ReviewFilter { name: "  Andrei ".into(), ..Default::default() };
        assert_eq!(apply_filter(&rows, &v, &f), vec![4]);
                // the name does not search in the text
        let f = ReviewFilter { name: "joli".into(), ..Default::default() };
        assert!(apply_filter(&rows, &v, &f).is_empty());
    }

    #[test]
    fn filter_text_searches_title_and_detail() {
        let rows = sample();
        let v = verdicts(&[]);
                // in the title, without diacritics
        let f = ReviewFilter { text: "intrebare".into(), ..Default::default() };
        assert_eq!(apply_filter(&rows, &v, &f), vec![3]);
                // in the detail, with diacritics and uppercase
        let f = ReviewFilter { text: "ARATĂ".into(), ..Default::default() };
        assert_eq!(apply_filter(&rows, &v, &f), vec![4]);
                // the text does not search in the name
        let f = ReviewFilter { text: "cecile".into(), ..Default::default() };
        assert!(apply_filter(&rows, &v, &f).is_empty());
                // verdict + store combine with the rest
        let v = verdicts(&[(3, Verdict::Attack), (2, Verdict::Bot)]);
        let f = ReviewFilter { verdict: Some(Verdict::Attack), store: Some(1), ..Default::default() };
        assert_eq!(apply_filter(&rows, &v, &f), vec![2]);
        let f = ReviewFilter { verdict: Some(Verdict::Attack), store: Some(2), ..Default::default() };
        assert!(apply_filter(&rows, &v, &f).is_empty());
    }

    #[test]
    fn date_options_cascade() {
        let rows = sample();
        let (years, months, days) = date_options(&rows, &ReviewFilter::default());
        assert_eq!(years, vec![2026, 2025, 2024]);
        assert_eq!(months, vec![9, 6, 4, 2]);
        assert_eq!(days, vec![23, 22, 9, 8]);
                // choosing the year narrows the months and days
        let (years, months, days) = date_options(&rows, &ReviewFilter { year: Some(2026), ..Default::default() });
        assert_eq!(years, vec![2026, 2025, 2024]);
        assert_eq!(months, vec![9, 2]);
        assert_eq!(days, vec![23, 8]);
        let (_, months, days) = date_options(&rows, &ReviewFilter { year: Some(2026), month: Some(9), ..Default::default() });
        assert_eq!(months, vec![9, 2]);
        assert_eq!(days, vec![8]);
                // the other filters do not narrow the data lists
        let (years, _, _) = date_options(&rows, &ReviewFilter { status: Some(ReviewStatus::Approved), ..Default::default() });
        assert_eq!(years, vec![2026, 2025, 2024]);
    }

    #[test]
    fn attack_bulk_selects_only_attack() {
        let rows = sample();
        let v = verdicts(&[(1, Verdict::Ok), (2, Verdict::Bot), (3, Verdict::Attack), (4, Verdict::Attack), (5, Verdict::Question)]);
        let none = HashMap::new();
        let all = apply_filter(&rows, &v, &ReviewFilter::default());
        assert_eq!(attack_ids(&rows, &v, &none, &all), vec![3, 4]);
                // only from the current view
        let f = ReviewFilter { status: Some(ReviewStatus::Pending), ..Default::default() };
        let view = apply_filter(&rows, &v, &f);
        assert_eq!(attack_ids(&rows, &v, &none, &view), vec![3]);
        assert_eq!(verdict_counts(&rows, &v), [2, 1, 1, 1]);
    }

        /// The manual verdict beats the (possibly old) verdict from `v`: Ok removes, Attack adds.
    #[test]
    fn attack_bulk_follows_manual_overrides() {
        let rows = sample();
        let v = verdicts(&[(1, Verdict::Ok), (2, Verdict::Bot), (3, Verdict::Attack), (4, Verdict::Attack), (5, Verdict::Question)]);
        let all = apply_filter(&rows, &v, &ReviewFilter::default());
        let manual: HashMap<u64, Verdict> = [(3, Verdict::Ok), (1, Verdict::Attack)].into();
        assert_eq!(attack_ids(&rows, &v, &manual, &all), vec![1, 4]);
                // confirmation open with [3, 4], then #4 marked Ok: only #3 remains
        let captured = vec![3, 4];
        let later: HashMap<u64, Verdict> = [(4, Verdict::Ok), (3, Verdict::Attack)].into();
        assert_eq!(recheck_attack(&captured, &later), vec![3]);
        assert_eq!(recheck_attack(&captured, &HashMap::new()), vec![3, 4]);
    }

        /// The action guard: loads (site changes A→B→A) do not clear it and do not start
        /// a second action over the first.
    #[test]
    fn job_guard_survives_site_switches_and_loads() {
        let mut a = Activity::default();
        assert!(a.can_mutate());
        assert!(a.begin_job(Busy::Run, "A"));
        for _ in 0..2 {
                        // site change: new load, then finished
            a.loading = true;
            assert!(!a.can_mutate());
            a.loading = false;
            assert!(!a.can_mutate(), "the action on A is still running");
            assert_eq!(a.job, Some((Busy::Run, "A".to_string())));
        }
        assert!(!a.begin_job(Busy::Restore, "B"), "the second action does not start");
        assert_eq!(a.job, Some((Busy::Run, "A".to_string())));
        a.end_job();
        assert!(a.can_mutate());
                // during a reload we do not act on old data
        a.loading = true;
        assert!(!a.can_mutate());
    }

    #[test]
    fn default_sort_newest_first_and_columns() {
        let mut rows = sample();
        rows[0].ratings = vec![("q".into(), 2), ("v".into(), 3)];
        rows[4].ratings = vec![("q".into(), 5)];
        let v = verdicts(&[(1, Verdict::Ok), (3, Verdict::Attack)]);
        let mut view = apply_filter(&rows, &v, &ReviewFilter::default());
        sort_view(&rows, &v, &mut view, None);
        assert_eq!(view, vec![3, 2, 4, 1, 0]);
        sort_view(&rows, &v, &mut view, Some((SortCol::Name, true)));
        assert_eq!(rows[view[0]].nickname, "Ana");
        assert_eq!(rows[view[1]].nickname, "ANDREI");
        sort_view(&rows, &v, &mut view, Some((SortCol::Rating, false)));
        assert_eq!(&view[..2], &[4, 0]);
        sort_view(&rows, &v, &mut view, Some((SortCol::Verdict, true)));
        assert_eq!(view[0], 2);
        assert_eq!(stars(&rows[0]), Some(3));
        assert_eq!(stars(&rows[1]), None);
    }

    #[test]
    fn confirmation_says_count_and_effect() {
        let s = effect_text(Lang::Ro, &ReviewAction::Delete, &[1, 2, 3, 4, 5, 6]);
        assert!(s.contains("6 recenzii") && s.contains("definitiv") && s.contains("Istoric"), "{s}");
        let s = effect_text(Lang::En, &ReviewAction::SetStatus(ReviewStatus::Approved), &[9]);
        assert!(s.contains("1 review ") && s.contains("History"), "{s}");
    }

    #[test]
    fn edit_form_keeps_unknown_stores_and_skips_unvoted_ratings() {
        let mut r = rev(9, "2026-01-01 00:00:00", ReviewStatus::Unknown, "n", "t", "scurt");
        r.visible_in = vec![0, 1, 42];
        r.ratings = vec![("Quality".into(), 4)];
        let mut f = EditForm::new(&r, &[(0, "Implicit".into()), (1, "FR (fr)".into()), (2, "DE (de)".into())]);
        assert!(f.to_edit().is_none(), "still loading");
        f.fill("scurt și complet".into(), vec![(1, "Quality".into()), (2, "Price".into())]);
        assert!(f.to_edit().is_none(), "unknown status is not saved");
        f.status = ReviewStatus::Approved;
        let e = f.to_edit().unwrap();
        assert_eq!(e.stores, vec![0, 1, 42]);
        assert_eq!(e.ratings, vec![(1, 4)]);
        assert_eq!(e.detail, "scurt și complet");
        for s in &mut f.stores {
            s.2 = false;
        }
        assert!(f.to_edit().is_none(), "without any store it is not saved");
    }

}
