// SMCstylus M2 Scaner – AI text screen drawing.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! Drawing the "AI texts" screen (mockup `docs/design/ai-text-v1.html`). State and
//! logic are in `page.rs`; here only widgets and buttons.

use super::page::*;
use super::patterns::Tier;
use super::sources::{Found, Source};
use crate::config::SiteProfile;
use crate::i18n::{t, Lang};
use crate::siteinfo::SiteInfo;
use egui::text::LayoutJob;
use egui::{Color32, FontId, RichText, Stroke, TextFormat};

pub(crate) const INK: Color32 = Color32::from_rgb(10, 10, 10);
pub(crate) const GREEN: Color32 = Color32::from_rgb(127, 176, 105);
pub(crate) const WARN: Color32 = Color32::from_rgb(211, 160, 74);
pub(crate) const RED: Color32 = Color32::from_rgb(224, 105, 127);

fn tier_color(t: Tier) -> Color32 {
    match t {
        Tier::Sure => Color32::from_rgb(224, 105, 127),
        Tier::Review => Color32::from_rgb(216, 194, 74),
        Tier::Info => Color32::from_rgb(122, 147, 192),
    }
}

fn tier_label(lang: Lang, tier: Tier) -> &'static str {
    match tier {
        Tier::Sure => t(lang, "aitext.tier.sure"),
        Tier::Review => t(lang, "aitext.tier.review"),
        Tier::Info => t(lang, "aitext.tier.info"),
    }
}

/// The colored label: black text on the tier's background.
pub(crate) fn chip(ui: &mut egui::Ui, text: &str, col: Color32) {
    ui.label(RichText::new(format!(" {text} ")).color(INK).background_color(col).small().strong());
}

pub(crate) fn pill(ui: &mut egui::Ui, text: &str) {
    let bg = ui.visuals().faint_bg_color;
    ui.label(RichText::new(format!(" {text} ")).small().background_color(bg).color(ui.visuals().weak_text_color()));
}

pub(crate) fn green_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_string()).color(INK).strong()).fill(GREEN)
}

/// 8910 → "8.910" (RO) / "8,910" (EN).
pub(crate) fn thousands(n: u64, lang: Lang) -> String {
    let sep = if lang == Lang::Ro { '.' } else { ',' };
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(sep);
        }
        out.push(c);
    }
    out
}

fn group_key(g: Group) -> (&'static str, &'static str, Tier) {
    match g {
        Group::Citations => ("aitext.grp.citations", "AI", Tier::Sure),
        Group::Phrases => ("aitext.grp.phrases", "?", Tier::Review),
        Group::Markdown => ("aitext.grp.markdown", "?", Tier::Review),
        Group::Invisible => ("aitext.grp.invisible", "?", Tier::Review),
        Group::Placeholders => ("aitext.grp.placeholders", "?", Tier::Review),
        Group::Demo => ("aitext.grp.demo", "i", Tier::Info),
    }
}

/// The preview segments: the removed part struck through in red, the added part on green.
fn seg_job(ui: &egui::Ui, segs: &[Seg]) -> LayoutJob {
    let font = FontId::monospace(12.0);
    let normal = TextFormat { font_id: font.clone(), color: ui.visuals().text_color(), ..Default::default() };
    let gone_fg = Color32::from_rgb(255, 179, 193);
    let gone = TextFormat {
        font_id: font.clone(),
        color: gone_fg,
        background: Color32::from_rgb(90, 35, 48),
        strikethrough: Stroke::new(1.0_f32, gone_fg),
        ..Default::default()
    };
    let added = TextFormat {
        font_id: font.clone(),
        color: Color32::from_rgb(200, 240, 190),
        background: Color32::from_rgb(40, 70, 35),
        ..Default::default()
    };
    let gap = TextFormat { font_id: font, color: ui.visuals().weak_text_color(), ..Default::default() };
    let mut job = LayoutJob::default();
    for s in segs {
        match s {
            Seg::Same(x) => job.append(&show(x), 0.0, normal.clone()),
            Seg::Gone(x) => job.append(&show(x), 0.0, gone.clone()),
            Seg::Added(x) => job.append(&show(x), 0.0, added.clone()),
            Seg::Gap => job.append(" … ", 0.0, gap.clone()),
        }
    }
    job
}

/// The maximum height of a confirmation window: the rest scrolls inside it.
pub(crate) fn window_max_height(ctx: &egui::Context) -> f32 {
    (ctx.screen_rect().height() * 0.85).max(320.0)
}

/// The two columns "Now" / "After …".
fn diff_columns(ui: &mut egui::Ui, now: &[Seg], after: &[Seg], left: &str, right: &str) {
    ui.columns(2, |cols| {
        for (c, title, segs) in [(0, left, now), (1, right, after)] {
            let ui = &mut cols[c];
            ui.label(RichText::new(title).small().strong().color(ui.visuals().weak_text_color()));
            egui::ScrollArea::vertical().id_salt(("aitext-diff", c, title)).max_height(260.0).show(ui, |ui| {
                ui.add(egui::Label::new(seg_job(ui, segs)).wrap());
            });
        }
    });
}

/// "What I found": provider · pattern ×n, grouped by pattern.
fn found_text(f: &Found, cat: Option<&super::patterns::Catalog>, lang: Lang) -> String {
    let mut groups: Vec<(&str, usize)> = Vec::new();
    for h in &f.hits {
        match groups.iter_mut().find(|(id, _)| *id == h.pattern_id) {
            Some(g) => g.1 += 1,
            None => groups.push((&h.pattern_id, 1)),
        }
    }
    groups
        .iter()
        .map(|(id, n)| {
            let p = cat.and_then(|c| c.patterns.iter().find(|p| p.id == *id));
            let label = p.map(|p| if lang == Lang::Ro { p.label_ro.as_str() } else { p.label_en.as_str() }).unwrap_or(id);
            let provider = crate::i18n::tr_in(lang, f.hits.iter().find(|h| h.pattern_id == *id).map(|h| h.provider.as_str()).unwrap_or(""));
            format!("{provider} · {label} ×{n}")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

impl AiTextPage {
    pub fn ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, site: Option<&SiteProfile>, info: Option<&SiteInfo>, lang: Lang) {
        self.sync_site(ctx, site);
        self.drain(ctx, site, lang);
        let Some(site) = site else {
            ui.label(t(lang, "aitext.no_site"));
            return;
        };

        ui.horizontal_wrapped(|ui| {
            ui.heading(t(lang, "aitext.title"));
            let ver = info.map(|i| i.magento.as_str()).filter(|v| !v.is_empty());
            pill(ui, &match ver {
                Some(v) => format!("{} · Magento {v}", site.name),
                None => site.name.clone(),
            });
            if let Some(at) = self.scanned_at {
                let min = at.elapsed().as_secs() / 60;
                let ago = if min == 0 { t(lang, "aitext.just_now").to_string() } else { t(lang, "aitext.ago").replace("{n}", &min.to_string()) };
                pill(ui, &format!("{} {ago}", t(lang, "aitext.last_scan")));
            }
        });
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.tab, Tab::Results, t(lang, "aitext.tab_results"));
            let cleaned = format!("{} ({})", t(lang, "aitext.tab_cleaned"), self.journal.iter().filter(|e| !e.restored).count());
            if ui.selectable_value(&mut self.tab, Tab::Cleaned, cleaned).clicked() {
                self.reload_journal();
            }
        });
        ui.separator();

        match self.tab {
            Tab::Results => {
                egui::SidePanel::left("aitext-where")
                    .resizable(false)
                    .exact_width(250.0)
                    .show_inside(ui, |ui| self.ui_filters(ui, ctx, site, lang));
                egui::CentralPanel::default().show_inside(ui, |ui| self.ui_results(ui, ctx, site, info, lang));
            }
            Tab::Cleaned => self.ui_cleaned(ui, lang),
        }
        self.ui_bulk_window(ctx, site, lang);
        self.ui_restore_window(ctx, site, lang);
    }

    fn ui_filters(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, site: &SiteProfile, lang: Lang) {
        let head = |ui: &mut egui::Ui, key: &str| {
            ui.add_space(6.0);
            ui.label(RichText::new(t(lang, key)).small().strong().color(ui.visuals().weak_text_color()));
        };
        let counts = match &self.counts {
            Some(Ok(c)) => Some(c.clone()),
            _ => None,
        };
        let count_of = |srcs: &[Source]| counts.as_ref().map(|c| srcs.iter().filter_map(|s| c.get(s)).sum::<u64>());
        let row = |ui: &mut egui::Ui, on: &mut bool, label: &str, n: Option<String>| -> bool {
            let mut changed = false;
            ui.horizontal(|ui| {
                changed = ui.checkbox(on, label).changed();
                if let Some(n) = n {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new(n).small().color(ui.visuals().weak_text_color()));
                    });
                }
            });
            changed
        };

        egui::ScrollArea::vertical().id_salt("aitext-filters").show(ui, |ui| {
            head(ui, "aitext.where");
            const PRODUCT: [Source; 4] =
                [Source::ProductDescription, Source::ProductShortDescription, Source::ProductMeta, Source::ProductName];
            let mut any = PRODUCT.iter().any(|s| self.sources.contains(s));
            if row(ui, &mut any, t(lang, "aitext.src.products"), count_of(&PRODUCT).map(|n| thousands(n, lang))) {
                for s in PRODUCT {
                    self.sources.remove(&s);
                }
                if any {
                    self.sources.extend(&PRODUCT[..3]);
                }
            }
            ui.indent("aitext-products", |ui| {
                for (s, key) in [
                    (Source::ProductDescription, "aitext.sub.desc"),
                    (Source::ProductShortDescription, "aitext.sub.short"),
                    (Source::ProductMeta, "aitext.sub.meta"),
                    (Source::ProductName, "aitext.sub.name"),
                ] {
                    let mut on = self.sources.contains(&s);
                    if ui.checkbox(&mut on, t(lang, key)).changed() {
                        if on {
                            self.sources.insert(s);
                        } else {
                            self.sources.remove(&s);
                        }
                    }
                }
            });
            for (s, key) in [
                (Source::Category, "aitext.src.categories"),
                (Source::CmsPage, "aitext.src.cms_pages"),
                (Source::CmsBlock, "aitext.src.cms_blocks"),
                (Source::Widget, "aitext.src.widgets"),
                (Source::BlogPost, "aitext.src.blog_posts"),
                (Source::Review, "aitext.src.reviews"),
            ] {
                                // The blog appears only if the table exists (the count finds it).
                if s == Source::BlogPost && !counts.as_ref().is_some_and(|c| c.contains_key(&s)) {
                    continue;
                }
                let mut on = self.sources.contains(&s);
                if row(ui, &mut on, t(lang, key), count_of(&[s]).map(|n| thousands(n, lang))) {
                    if on {
                        self.sources.insert(s);
                    } else {
                        self.sources.remove(&s);
                    }
                }
            }
            if self.counts_loading {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new(t(lang, "aitext.counting")).small().weak());
                });
            } else if let Some(Err(e)) = &self.counts {
                ui.colored_label(RED, RichText::new(format!("{}: {e}", t(lang, "aitext.counts_err"))).small());
            }

            head(ui, "aitext.store");
            let label = |s: Option<u32>| -> String {
                match s {
                    None => t(lang, "aitext.store_all").to_string(),
                    Some(id) => self.stores.iter().find(|(i, _)| *i == id).map(|(_, l)| l.clone()).unwrap_or_else(|| format!("#{id}")),
                }
            };
            let mut store = self.store;
            egui::ComboBox::from_id_salt("aitext-store").width(ui.available_width()).selected_text(label(store)).show_ui(ui, |ui| {
                ui.selectable_value(&mut store, None, label(None));
                for (id, _) in &self.stores {
                    ui.selectable_value(&mut store, Some(*id), label(Some(*id)));
                }
            });
            self.store = store;

            head(ui, "aitext.what");
            for g in Group::ALL {
                let (key, tag, tier) = group_key(g);
                let n = self.cat.as_ref().map(|_| {
                    self.found.iter().filter(|f| f.hits.iter().any(|h| Group::of(&h.provider, h.tier) == g)).count().to_string()
                });
                let mut on = self.groups.contains(&g);
                ui.horizontal(|ui| {
                    let changed = ui.checkbox(&mut on, "").changed();
                    chip(ui, tag, tier_color(tier));
                    ui.label(t(lang, key));
                    if let Some(n) = n {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(RichText::new(n).small().color(ui.visuals().weak_text_color()));
                        });
                    }
                    if changed {
                        if on {
                            self.groups.insert(g);
                        } else {
                            self.groups.remove(&g);
                        }
                    }
                });
                if g == Group::Citations {
                    ui.indent("aitext-providers", |ui| {
                        ui.label(RichText::new(t(lang, "aitext.providers")).small().weak());
                    });
                }
            }
            if let Some(e) = &self.cat_err {
                ui.colored_label(WARN, RichText::new(format!("{}: {e}", t(lang, "aitext.cat_err"))).small());
            }

            ui.add_space(12.0);
            let can = self.busy.is_none() && !self.sources.is_empty() && !self.groups.is_empty();
            let btn = egui::Button::new(RichText::new(t(lang, "aitext.scan")).strong()).min_size(egui::vec2(ui.available_width(), 28.0));
            if ui.add_enabled(can, btn).clicked() {
                self.start_scan(ctx, site);
            }
            if self.busy == Some(Busy::Scan) {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new(t(lang, "aitext.scanning")).small().weak());
                });
            }
        });
    }

    fn ui_results(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, site: &SiteProfile, info: Option<&SiteInfo>, lang: Lang) {
                // the address comes from the shop database: http(s) only, otherwise the button does not appear
        let admin = info.and_then(|i| crate::siteinfo::safe_web_url(&i.admin_url));
        let idle = self.busy.is_none();
        let n_bulk = plan_clean_all(&self.found, &self.filter).len();

        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.filter.text).hint_text(t(lang, "aitext.filter_hint")).desired_width(300.0));
            let tl = |x: Option<Tier>| match x {
                None => t(lang, "aitext.lvl_all").to_string(),
                Some(tier) => format!("{} «{}»", t(lang, "aitext.lvl_only"), tier_label(lang, tier)),
            };
            egui::ComboBox::from_id_salt("aitext-tier").selected_text(tl(self.filter.tier)).show_ui(ui, |ui| {
                for x in [None, Some(Tier::Sure), Some(Tier::Review), Some(Tier::Info)] {
                    ui.selectable_value(&mut self.filter.tier, x, tl(x));
                }
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let label = t(lang, "aitext.clean_all").replace("{n}", &n_bulk.to_string());
                let btn = egui::Button::new(RichText::new(label).color(INK).strong()).fill(WARN);
                if ui.add_enabled(idle && n_bulk > 0, btn).clicked() {
                    let changes = plan_clean_all(&self.found, &self.filter);
                    let rows = changes.iter().filter_map(|c| self.found.iter().position(|f| f.cell == c.cell)).collect();
                    self.bulk = Some(Bulk { rows, changes, step: 0 });
                }
            });
        });
        ui.add_space(4.0);

        egui::ScrollArea::vertical().id_salt("aitext-results").auto_shrink([false, false]).show(ui, |ui| {
            self.ui_report(ui, lang);
            if let Some(e) = &self.scan_err {
                ui.colored_label(RED, format!("{}: {e}", t(lang, "aitext.scan_err")));
            }
            if self.busy == Some(Busy::Apply) {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(t(lang, "aitext.applying"));
                });
            }
            let vis = visible(&self.found, &self.filter);
            if self.scanned_at.is_none() {
                ui.label(RichText::new(t(lang, "aitext.hint_start")).weak());
            } else if self.found.is_empty() {
                ui.label(RichText::new(t(lang, "aitext.nothing")).weak());
            }

            let mut select: Option<Option<usize>> = None;
            if !vis.is_empty() {
                egui::Grid::new("aitext-grid").striped(true).num_columns(8).spacing([12.0, 8.0]).show(ui, |ui| {
                    ui.label("");
                    for k in ["aitext.col_source", "aitext.col_element", "aitext.col_store", "aitext.col_found", "aitext.col_tier", "aitext.col_fragment"] {
                        ui.label(RichText::new(t(lang, k)).small().color(ui.visuals().weak_text_color()));
                    }
                    ui.label("");
                    ui.end_row();
                    for &i in &vis {
                        let f = &self.found[i];
                        let mut on = self.sel == Some(i);
                        if ui.checkbox(&mut on, "").on_hover_text(t(lang, "aitext.check_tip")).changed() {
                            select = Some(on.then_some(i));
                        }
                        ui.label(source_label(f, lang));
                        let (id, rest) = f.element.split_once(" · ").unwrap_or((f.element.as_str(), ""));
                        ui.vertical(|ui| {
                            ui.label(RichText::new(id).strong());
                            if !rest.is_empty() {
                                ui.label(RichText::new(show(rest)).small().weak());
                            }
                        });
                        ui.label(&f.store_label);
                        ui.label(RichText::new(found_text(f, self.cat.as_ref(), lang)).small());
                        let tier = row_tier(f);
                        chip(ui, tier_label(lang, tier), tier_color(tier));
                        ui.vertical(|ui| {
                            ui.set_max_width(380.0);
                            if let Some((b, m, a)) = row_fragment(f) {
                                let font = FontId::monospace(11.5);
                                let base = TextFormat { font_id: font.clone(), color: ui.visuals().text_color(), ..Default::default() };
                                let hl = TextFormat { font_id: font, color: INK, background: tier_color(tier), ..Default::default() };
                                let mut job = LayoutJob::default();
                                job.append(&b, 0.0, base.clone());
                                job.append(&m, 0.0, hl);
                                job.append(&a, 0.0, base);
                                ui.add(egui::Label::new(job).wrap());
                            }
                        });
                        if plan_clean_one(f).is_some() {
                            if ui.add_enabled(idle, egui::Button::new(t(lang, "aitext.clean"))).clicked() {
                                select = Some(Some(i));
                            }
                        } else if let (true, Some(url)) = (has_placeholder(f), admin) {
                            if ui.button(t(lang, "aitext.open_admin")).on_hover_text(url).clicked() {
                                ui.ctx().open_url(egui::OpenUrl::new_tab(url));
                            }
                        } else {
                            ui.label(RichText::new(t(lang, "aitext.report_only")).small().weak());
                        }
                        ui.end_row();
                    }
                });
                let hidden = self.found.len() - vis.len();
                if hidden > 0 {
                    ui.label(RichText::new(t(lang, "aitext.hidden").replace("{n}", &hidden.to_string())).small().weak());
                }
            }
            if let Some(s) = select {
                self.sel = s;
                self.scroll_to_preview = s.is_some();
            }

            self.ui_preview(ui, ctx, site, lang);

            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                for (tier, key) in [(Tier::Sure, "aitext.legend_sure"), (Tier::Review, "aitext.legend_review"), (Tier::Info, "aitext.legend_info")] {
                    chip(ui, tier_label(lang, tier), tier_color(tier));
                    ui.label(RichText::new(t(lang, key)).small().weak());
                    ui.add_space(10.0);
                }
            });
            ui.label(RichText::new(t(lang, "aitext.backup_note")).small().weak());
        });
    }

    fn ui_preview(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, site: &SiteProfile, lang: Lang) {
        let Some(i) = self.sel else { return };
        let Some(f) = self.found.get(i) else {
            self.sel = None;
            return;
        };
        let mut cancel = false;
        let mut approve = false;
        let preview = preview_for(f, Tier::Review);
        ui.add_space(10.0);
        let frame = egui::Frame::group(ui.style()).inner_margin(egui::Margin::same(10)).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("{} · {} · {} · {}", t(lang, "aitext.preview"), source_label(f, lang), show(&f.element), f.store_label)).strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if preview.is_some() && ui.add_enabled(self.busy.is_none(), green_button(t(lang, "aitext.approve"))).clicked() {
                        approve = true;
                    }
                    cancel = ui.button(t(lang, "aitext.cancel")).clicked();
                });
            });
            ui.separator();
            match &preview {
                Some((now, after)) => {
                    diff_columns(ui, now, after, t(lang, "aitext.now"), t(lang, "aitext.after"));
                    if row_tier(f) == Tier::Review {
                        ui.label(RichText::new(t(lang, "aitext.review_note")).small().color(WARN));
                    }
                }
                None => {
                    ui.label(RichText::new(t(lang, "aitext.nothing_to_clean")).weak());
                }
            }
        });
        if self.scroll_to_preview {
            frame.response.scroll_to_me(Some(egui::Align::Center));
            self.scroll_to_preview = false;
        }
        if cancel {
            self.sel = None;
        } else if approve {
                        // The change is computed again from the same row: exactly what was previewed.
            if let Some(ch) = plan_clean_one(f) {
                let tags = vec![f.cache_tags.clone()];
                self.start_apply(ctx, site, vec![ch], tags);
            }
        }
    }

    fn ui_report(&mut self, ui: &mut egui::Ui, lang: Lang) {
        let Some(r) = &self.report else { return };
        let mut close = false;
        egui::Frame::group(ui.style()).inner_margin(egui::Margin::same(10)).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("{} · {}", t(lang, "aitext.result"), r.site)).strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    close = ui.button(t(lang, "aitext.close")).clicked();
                });
            });
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(GREEN, format!("{}: {}", t(lang, "aitext.r_applied"), r.applied));
                ui.label(format!("· {}: {}", t(lang, "aitext.r_stale"), r.stale.len()));
                ui.colored_label(if r.failed.is_empty() { ui.visuals().text_color() } else { RED }, format!("· {}: {}", t(lang, "aitext.r_failed"), r.failed.len()));
                ui.colored_label(if r.unknown.is_empty() { ui.visuals().text_color() } else { WARN }, format!("· {}: {}", t(lang, "aitext.r_unknown"), r.unknown.len()));
            });
            for l in &r.stale {
                ui.label(RichText::new(format!("• {}: {}", show(l), t(lang, "aitext.stale_note"))).small());
            }
            for (l, m) in &r.failed {
                ui.colored_label(RED, RichText::new(format!("• {}: {m}", show(l))).small());
            }
            for (l, m) in &r.unknown {
                ui.colored_label(WARN, RichText::new(format!("• {}: {} ({m})", show(l), t(lang, "aitext.unknown_note"))).small());
            }
            match &r.cache {
                Some(Ok(())) => {
                    ui.label(RichText::new(t(lang, "aitext.cache_ok")).small());
                }
                Some(Err(e)) => {
                    ui.colored_label(WARN, RichText::new(format!("{}: {e}", t(lang, "aitext.cache_err"))).small());
                }
                None => {}
            }
            if r.applied + r.unknown.len() > 0 {
                ui.label(RichText::new(t(lang, "aitext.search_note")).small().weak());
            }
            if let Some(p) = &r.backup {
                ui.label(RichText::new(format!("{}: {}", t(lang, "aitext.backup"), p.display())).small().weak());
            }
        });
        if close {
            self.report = None;
        }
    }

    fn ui_bulk_window(&mut self, ctx: &egui::Context, site: &SiteProfile, lang: Lang) {
        let Some(b) = &mut self.bulk else { return };
        let (mut cancel, mut approve) = (false, false);
        let n = b.changes.len();
        let found = &self.found;
        let max_h = window_max_height(ctx);
        egui::Window::new(t(lang, "aitext.bulk_title"))
            .collapsible(false)
            .resizable(true)
            .default_width(980.0)
            .max_height(max_h)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(t(lang, "aitext.bulk_intro").replace("{n}", &n.to_string()));
                ui.add_space(6.0);
                                // the content has its own scroll, so the bottom buttons stay visible
                egui::ScrollArea::vertical().id_salt("aitext-bulk-body").max_height(max_h - 120.0).show(ui, |ui| {
                ui.horizontal_top(|ui| {
                    ui.vertical(|ui| {
                        ui.set_width(300.0);
                        egui::ScrollArea::vertical().id_salt("aitext-bulk-list").max_height(320.0).show(ui, |ui| {
                            for (k, ch) in b.changes.iter().enumerate() {
                                if ui.selectable_label(b.step == k, show(&ch.label)).clicked() {
                                    b.step = k;
                                }
                            }
                        });
                    });
                                        // space, not ui.separator(): in a horizontal row the separator
                                        // stretches over the whole available height and lengthens the window
                    ui.add_space(12.0);
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            if ui.add_enabled(b.step > 0, egui::Button::new(format!("‹ {}", t(lang, "aitext.prev")))).clicked() {
                                b.step -= 1;
                            }
                            ui.label(format!("{} / {n}", b.step + 1));
                            if ui.add_enabled(b.step + 1 < n, egui::Button::new(format!("{} ›", t(lang, "aitext.next")))).clicked() {
                                b.step += 1;
                            }
                        });
                        match b.rows.get(b.step).and_then(|&i| found.get(i)).and_then(|f| preview_for(f, Tier::Sure)) {
                            Some((now, after)) => diff_columns(ui, &now, &after, t(lang, "aitext.now"), t(lang, "aitext.after")),
                            None => {
                                ui.label(RichText::new(t(lang, "aitext.nothing_to_clean")).weak());
                            }
                        }
                    });
                });
                });
                ui.separator();
                ui.horizontal(|ui| {
                    cancel = ui.button(t(lang, "aitext.cancel")).clicked();
                    let label = t(lang, "aitext.approve_all").replace("{n}", &n.to_string());
                    approve = ui.add_enabled(self.busy.is_none(), green_button(&label)).clicked();
                });
            });
        if cancel {
            self.bulk = None;
        } else if approve {
            if let Some(b) = self.bulk.take() {
                                // Exactly the changes from the confirmation, in the same order as their tags.
                let tags = b.rows.iter().map(|&i| self.found.get(i).map(|f| f.cache_tags.clone()).unwrap_or_default()).collect();
                self.start_apply(ctx, site, b.changes, tags);
            }
        }
    }

    fn ui_cleaned(&mut self, ui: &mut egui::Ui, lang: Lang) {
        ui.horizontal(|ui| {
            ui.label(RichText::new(t(lang, "aitext.cleaned_intro")).weak());
            if ui.button(t(lang, "aitext.reload")).clicked() {
                self.reload_journal();
            }
            if self.busy == Some(Busy::Restore) {
                ui.spinner();
            }
        });
        if let Some((ok, m)) = &self.restore_msg {
            ui.colored_label(if *ok { GREEN } else { WARN }, show(m));
        }
        ui.add_space(4.0);
        if self.journal.is_empty() {
            ui.label(RichText::new(t(lang, "aitext.cleaned_empty")).weak());
            return;
        }
        let mut ask: Option<crate::journal::Entry> = None;
        let idle = self.busy.is_none();
        egui::ScrollArea::vertical().id_salt("aitext-cleaned").auto_shrink([false, false]).show(ui, |ui| {
            egui::Grid::new("aitext-cleaned-grid").striped(true).num_columns(5).spacing([14.0, 7.0]).show(ui, |ui| {
                for k in ["aitext.col_when", "aitext.col_element", "aitext.col_store", "aitext.col_state"] {
                    ui.label(RichText::new(t(lang, k)).small().color(ui.visuals().weak_text_color()));
                }
                ui.label("");
                ui.end_row();
                for e in &self.journal {
                    let when = chrono::DateTime::parse_from_rfc3339(&e.at)
                        .map(|d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string())
                        .unwrap_or_else(|_| e.at.clone());
                    let (element, store) = split_label(&e.label);
                    ui.label(when);
                    ui.label(show(element));
                    ui.label(show(store));
                    if e.restored {
                        let weak = ui.visuals().weak_text_color();
                        chip(ui, t(lang, "aitext.st_restored"), weak);
                        ui.label("");
                    } else {
                        chip(ui, t(lang, "aitext.st_active"), GREEN);
                        if ui.add_enabled(idle && e.cell.is_some(), egui::Button::new(t(lang, "aitext.restore"))).clicked() {
                            ask = Some(e.clone());
                        }
                    }
                    ui.end_row();
                }
            });
        });
        if ask.is_some() {
            self.restore_ask = ask;
        }
    }

    fn ui_restore_window(&mut self, ctx: &egui::Context, site: &SiteProfile, lang: Lang) {
        let Some(e) = &self.restore_ask else { return };
        let (mut cancel, mut go) = (false, false);
        egui::Window::new(t(lang, "aitext.restore_title"))
            .collapsible(false)
            .resizable(true)
            .default_width(900.0)
            .max_height(window_max_height(ctx))
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(RichText::new(show(&e.label)).strong());
                ui.label(RichText::new(t(lang, "aitext.restore_note")).small().weak());
                ui.separator();
                let preview = preview_restore(e);
                match &preview {
                    Some((now, after)) => diff_columns(ui, now, after, t(lang, "aitext.now"), t(lang, "aitext.after_restore")),
                    None => {
                        ui.colored_label(RED, t(lang, "aitext.restore_bad"));
                    }
                }
                ui.separator();
                ui.horizontal(|ui| {
                    cancel = ui.button(t(lang, "aitext.cancel")).clicked();
                                        // without a preview nothing is written
                    let can = self.busy.is_none() && preview.is_some();
                    go = ui.add_enabled(can, green_button(t(lang, "aitext.restore"))).clicked();
                });
            });
        if cancel {
            self.restore_ask = None;
        } else if go {
            if let Some(e) = self.restore_ask.take() {
                self.start_restore(ctx, site, e);
            }
        }
    }
}
