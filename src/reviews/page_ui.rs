// SMCstylus M2 Scaner – reviews screen drawing.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! Drawing the "Reviews" screen (mockup `docs/design/reviews-v1.html`). State and
//! logic are in `page.rs`; here only widgets. Buttons that change something in the shop
//! run nothing: they prepare a confirmation (`Confirm`), and execution starts from there.

use super::actions::ReviewAction;
use super::page::*;
use super::verdict::Verdict;
use super::{Review, ReviewStatus};
use crate::aitext::page::show;
use crate::aitext::page_ui::{chip, green_button, pill, thousands, GREEN, INK, RED, WARN};
use crate::config::SiteProfile;
use crate::i18n::{ri, t, Lang};
use crate::siteinfo::SiteInfo;
use egui::{Color32, RichText};
use egui_extras::{Column, TableBuilder};

const STAR_FULL: &str = "\u{f186}";
const STAR_EMPTY: &str = "\u{f18b}";

pub(crate) fn verdict_color(v: Verdict) -> Color32 {
    match v {
        Verdict::Attack => Color32::from_rgb(224, 105, 127),
        Verdict::Bot => Color32::from_rgb(216, 194, 74),
        Verdict::Question => Color32::from_rgb(122, 147, 192),
        Verdict::Ok => Color32::from_rgb(127, 176, 105),
    }
}

/// `long` = the card's label ("Question, not a review").
fn verdict_label(lang: Lang, v: Verdict, long: bool) -> &'static str {
    match v {
        Verdict::Attack => t(lang, "reviews.v.attack"),
        Verdict::Bot => t(lang, "reviews.v.bot"),
        Verdict::Question if long => t(lang, "reviews.v.question_long"),
        Verdict::Question => t(lang, "reviews.v.question"),
        Verdict::Ok => t(lang, "reviews.v.ok"),
    }
}

fn status_label(lang: Lang, r: &Review) -> String {
    match r.status {
        ReviewStatus::Approved => t(lang, "reviews.st.approved").into(),
        ReviewStatus::Pending => t(lang, "reviews.st.pending").into(),
        ReviewStatus::NotApproved => t(lang, "reviews.st.not_approved").into(),
        ReviewStatus::Unknown => t(lang, "reviews.st.unknown").replace("{n}", &r.status_id.to_string()),
    }
}

fn status_name(lang: Lang, s: ReviewStatus) -> &'static str {
    match s {
        ReviewStatus::Approved => t(lang, "reviews.st.approved"),
        ReviewStatus::Pending => t(lang, "reviews.st.pending"),
        ReviewStatus::NotApproved => t(lang, "reviews.st.not_approved"),
        ReviewStatus::Unknown => t(lang, "reviews.st.unknown_short"),
    }
}

const SETTABLE: [ReviewStatus; 3] = [ReviewStatus::Approved, ReviewStatus::Pending, ReviewStatus::NotApproved];

fn one_line(s: &str) -> String {
    show(s).replace(['\n', '\r', '\t'], " ")
}

fn when(at: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(at)
        .map(|d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|_| at.to_string())
}

/// What was chosen from a row menu; applied after the table is drawn.
enum RowAct {
    Status(u64, ReviewStatus),
    Delete(u64),
    Edit(usize),
    Manual(u64, Option<Verdict>),
    Open(String),
}

impl ReviewsPage {
    pub fn ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, site: Option<&SiteProfile>, info: Option<&SiteInfo>, lang: Lang) {
        self.sync_site(ctx, site);
        self.drain(ctx, site);
        let Some(site) = site else {
            ui.label(t(lang, "reviews.no_site"));
            return;
        };
        self.refresh();

        ui.horizontal_wrapped(|ui| {
            ui.heading(t(lang, "reviews.title"));
            let n = thousands(self.reviews.len() as u64, lang);
            pill(ui, &format!("{} · {n} {}", site.name, t(lang, "reviews.noun_many")));
            if ui.add_enabled(!self.act.loading, egui::Button::new(format!("{} {}", ri::REFRESH, t(lang, "reviews.reload")))).clicked() {
                self.start_load(ctx, site);
            }
            if self.act.loading {
                ui.spinner();
                ui.label(RichText::new(t(lang, "reviews.loading").replace("{n}", &thousands(self.progress as u64, lang))).weak());
            }
        });
                // the action in progress (on any site) blocks all buttons that change something
        if let Some((kind, on)) = &self.act.job {
            ui.horizontal(|ui| {
                ui.spinner();
                let key = if *kind == Busy::Run { "reviews.running" } else { "reviews.restoring" };
                ui.label(RichText::new(t(lang, key).replace("{site}", on)).color(WARN));
            });
        }
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.tab, Tab::List, t(lang, "reviews.tab_list"));
            let open = self.journal.iter().filter(|e| !e.restored).count();
            if ui.selectable_value(&mut self.tab, Tab::History, format!("{} ({open})", t(lang, "reviews.tab_history"))).clicked() {
                self.reload_journal();
            }
        });
        ui.separator();

        match self.tab {
            Tab::List => self.ui_list(ui, ctx, site, info, lang),
            Tab::History => self.ui_history(ui, lang),
        }
        self.ui_edit_window(ctx, lang);
        self.ui_confirm_window(ctx, site, lang);
        self.ui_restore_window(ctx, site, lang);
    }

    fn ui_list(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, site: &SiteProfile, info: Option<&SiteInfo>, lang: Lang) {
        self.ui_outcome(ui, lang);
        if let Some(e) = &self.load_err {
            ui.colored_label(RED, format!("{}: {e}", t(lang, "reviews.load_err")));
        }
        if let Some(e) = &self.rules_err {
            ui.colored_label(WARN, RichText::new(format!("{}: {e}", t(lang, "reviews.rules_err"))).small());
        }
        if !self.loaded {
            return;
        }

        self.ui_cards(ui, lang);
        ui.add_space(6.0);
        self.ui_filters(ui, lang);
        ui.add_space(4.0);
        self.ui_bulk(ui, lang);
        ui.add_space(4.0);
        self.ui_table(ui, ctx, site, info, lang);
    }

        /// The cards per verdict (all the site's reviews); click = the verdict filter.
    fn ui_cards(&mut self, ui: &mut egui::Ui, lang: Lang) {
        ui.horizontal_wrapped(|ui| {
            for (k, v) in VERDICTS.into_iter().enumerate() {
                let on = self.filter.verdict == Some(v);
                let col = verdict_color(v);
                let stroke = if on { egui::Stroke::new(2.0_f32, col) } else { ui.visuals().widgets.noninteractive.bg_stroke };
                let r = egui::Frame::group(ui.style())
                    .stroke(stroke)
                    .inner_margin(egui::Margin::symmetric(12, 6))
                    .show(ui, |ui| {
                        ui.set_min_width(130.0);
                        ui.vertical(|ui| {
                            ui.label(RichText::new(thousands(self.counts[k] as u64, lang)).size(20.0).strong().color(col));
                            ui.label(RichText::new(verdict_label(lang, v, true)).small().color(ui.visuals().weak_text_color()));
                        });
                    })
                    .response
                    .interact(egui::Sense::click())
                    .on_hover_text(t(lang, "reviews.card_tip"));
                if r.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                if r.clicked() {
                    self.filter.verdict = if on { None } else { Some(v) };
                }
            }
        });
    }

    fn ui_filters(&mut self, ui: &mut egui::Ui, lang: Lang) {
        let all = t(lang, "reviews.f_all");
        let (years, months, days) = self.dates.clone();
        let f = &mut self.filter;
        ui.horizontal_wrapped(|ui| {
            let num = |x: Option<u32>| x.map_or(all.to_string(), |n| format!("{n:02}"));
            let before = (f.year, f.month);
            egui::ComboBox::from_id_salt("rv-year")
                .selected_text(format!("{}: {}", t(lang, "reviews.f_year"), f.year.map_or(all.to_string(), |y| y.to_string())))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut f.year, None, all);
                    for y in &years {
                        ui.selectable_value(&mut f.year, Some(*y), y.to_string());
                    }
                });
            if f.year != before.0 {
                f.month = None;
                f.day = None;
            }
            egui::ComboBox::from_id_salt("rv-month").selected_text(format!("{}: {}", t(lang, "reviews.f_month"), num(f.month))).show_ui(ui, |ui| {
                ui.selectable_value(&mut f.month, None, all);
                for m in &months {
                    ui.selectable_value(&mut f.month, Some(*m), format!("{m:02}"));
                }
            });
            if f.month != before.1 {
                f.day = None;
            }
            egui::ComboBox::from_id_salt("rv-day").selected_text(format!("{}: {}", t(lang, "reviews.f_day"), num(f.day))).show_ui(ui, |ui| {
                ui.selectable_value(&mut f.day, None, all);
                for d in &days {
                    ui.selectable_value(&mut f.day, Some(*d), format!("{d:02}"));
                }
            });
            egui::ComboBox::from_id_salt("rv-status")
                .selected_text(format!("{}: {}", t(lang, "reviews.f_status"), f.status.map_or(all, |s| status_name(lang, s))))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut f.status, None, all);
                    for s in SETTABLE {
                        ui.selectable_value(&mut f.status, Some(s), status_name(lang, s));
                    }
                });
            egui::ComboBox::from_id_salt("rv-verdict")
                .selected_text(format!("{}: {}", t(lang, "reviews.f_verdict"), f.verdict.map_or(all, |v| verdict_label(lang, v, false))))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut f.verdict, None, all);
                    for v in VERDICTS {
                        ui.selectable_value(&mut f.verdict, Some(v), verdict_label(lang, v, false));
                    }
                });
            let store_label = |s: Option<u32>| match s {
                None => all.to_string(),
                Some(id) => self.stores.iter().find(|x| x.0 == id).map_or(format!("#{id}"), |x| x.1.clone()),
            };
            egui::ComboBox::from_id_salt("rv-store")
                .selected_text(format!("{}: {}", t(lang, "reviews.f_store"), store_label(f.store)))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut f.store, None, all);
                    for (id, l) in &self.stores {
                        ui.selectable_value(&mut f.store, Some(*id), l);
                    }
                });
            ui.add(egui::TextEdit::singleline(&mut f.name).hint_text(t(lang, "reviews.f_name")).desired_width(140.0));
            ui.add(egui::TextEdit::singleline(&mut f.text).hint_text(t(lang, "reviews.f_text")).desired_width(220.0));
            if *f != ReviewFilter::default() && ui.button(t(lang, "reviews.f_reset")).clicked() {
                *f = ReviewFilter::default();
            }
            let shown = t(lang, "reviews.shown")
                .replace("{n}", &thousands(self.view.len() as u64, lang))
                .replace("{m}", &thousands(self.reviews.len() as u64, lang));
            ui.label(RichText::new(shown).small().weak());
        });
    }

        /// The checked IDs that are in the current view (what the filter hides is not touched).
    fn selected_in_view(&self) -> Vec<u64> {
        let mut ids: Vec<u64> = self.view.iter().map(|&i| self.reviews[i].id).filter(|id| self.selected.contains(id)).collect();
        ids.sort_unstable();
        ids
    }

    fn ui_bulk(&mut self, ui: &mut egui::Ui, lang: Lang) {
        let ids = self.selected_in_view();
        let attack = attack_ids(&self.reviews, &self.verdicts, &self.manual, &self.view);
        let idle = self.act.can_mutate();
        let mut ask: Option<Confirm> = None;
        ui.horizontal_wrapped(|ui| {
            let n = ids.len();
            ui.label(RichText::new(t(lang, "reviews.selected").replace("{n}", &n.to_string())).strong());
            let can = idle && n > 0;
            for (s, key) in [(ReviewStatus::Approved, "reviews.a.approve"), (ReviewStatus::Pending, "reviews.a.pending"), (ReviewStatus::NotApproved, "reviews.a.reject")] {
                if ui.add_enabled(can, egui::Button::new(t(lang, key))).clicked() {
                    ask = Some(Confirm { ids: ids.clone(), action: ReviewAction::SetStatus(s), attack: false });
                }
            }
            let del = egui::Button::new(RichText::new(t(lang, "reviews.a.delete_n").replace("{n}", &n.to_string())).color(INK).strong()).fill(RED);
            if ui.add_enabled(can, del).clicked() {
                ask = Some(Confirm { ids: ids.clone(), action: ReviewAction::Delete, attack: false });
            }
            if n > 0 && ui.button(t(lang, "reviews.unselect")).clicked() {
                self.selected.clear();
            }
            ui.separator();
            let label = t(lang, "reviews.a.delete_attack").replace("{n}", &attack.len().to_string());
            let b = egui::Button::new(RichText::new(label).color(INK).strong()).fill(verdict_color(Verdict::Attack));
            if ui.add_enabled(idle && !attack.is_empty(), b).on_hover_text(t(lang, "reviews.delete_attack_tip")).clicked() {
                ask = Some(Confirm { ids: attack.clone(), action: ReviewAction::Delete, attack: true });
            }
        });
        if ask.is_some() {
            self.confirm = ask;
        }
    }

    fn ui_table(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, site: &SiteProfile, info: Option<&SiteInfo>, lang: Lang) {
        if self.view.is_empty() {
            ui.label(RichText::new(t(lang, if self.reviews.is_empty() { "reviews.none" } else { "reviews.none_filtered" })).weak());
            return;
        }
                // the admin address comes from the shop database: http(s) only, otherwise the option is missing
        let admin = info.map(|i| i.admin_url.trim_end_matches('/').to_string()).filter(|a| crate::siteinfo::safe_web_url(a).is_some());
        let idle = self.act.can_mutate();
        let reviews = self.reviews.clone();
        let view = self.view.clone();
        let mut act: Option<RowAct> = None;
        let mut sort = self.sort;
        let all_on = view.iter().all(|&i| self.selected.contains(&reviews[i].id));
        let mut toggle_all = false;
        let weak = ui.visuals().weak_text_color();

        let head = |ui: &mut egui::Ui, sort: &mut Sort, key: &str, col: SortCol| {
            let mark = match *sort {
                Some((c, true)) if c == col => format!(" {}", ri::UP),
                Some((c, false)) if c == col => format!(" {}", ri::DOWN),
                None if col == SortCol::Date => format!(" {}", ri::DOWN),
                _ => String::new(),
            };
            let r = ui
                .add(egui::Label::new(RichText::new(format!("{}{mark}", t(lang, key))).small().strong().color(weak)).sense(egui::Sense::click()))
                .on_hover_text(t(lang, "table.sort"));
            if r.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            if r.clicked() {
                *sort = match *sort {
                    Some((c, true)) if c == col => Some((col, false)),
                    Some((c, false)) if c == col => None,
                    _ => Some((col, true)),
                };
            }
        };

        egui::ScrollArea::horizontal().id_salt("rv-h").auto_shrink([false, false]).show(ui, |ui| {
            TableBuilder::new(ui)
                .id_salt("rv-table")
                .striped(true)
                .resizable(true)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(Column::exact(24.0))
                .column(Column::initial(56.0).at_least(40.0))
                .column(Column::initial(112.0).at_least(80.0))
                .column(Column::initial(96.0).at_least(60.0))
                .column(Column::initial(200.0).at_least(110.0).clip(true))
                .column(Column::initial(110.0).at_least(60.0).clip(true))
                .column(Column::remainder().at_least(240.0).clip(true))
                .column(Column::initial(78.0).at_least(60.0))
                .column(Column::initial(160.0).at_least(70.0).clip(true))
                .column(Column::initial(90.0).at_least(50.0).clip(true))
                .column(Column::initial(110.0).at_least(60.0).clip(true))
                .column(Column::exact(96.0))
                .min_scrolled_height(200.0)
                .header(22.0, |mut h| {
                    h.col(|ui| {
                        let mut on = all_on;
                        if ui.checkbox(&mut on, "").on_hover_text(t(lang, "reviews.select_all")).changed() {
                            toggle_all = true;
                        }
                    });
                    for (key, col) in [
                        ("reviews.c.id", SortCol::Id),
                        ("reviews.c.date", SortCol::Date),
                        ("reviews.c.status", SortCol::Status),
                        ("reviews.c.verdict", SortCol::Verdict),
                        ("reviews.c.name", SortCol::Name),
                        ("reviews.c.review", SortCol::Review),
                        ("reviews.c.rating", SortCol::Rating),
                        ("reviews.c.product", SortCol::Product),
                        ("reviews.c.store", SortCol::Store),
                        ("reviews.c.ip", SortCol::Ip),
                    ] {
                        h.col(|ui| head(ui, &mut sort, key, col));
                    }
                    h.col(|_| {});
                })
                .body(|body| {
                    body.rows(46.0, view.len(), |mut row| {
                        let i = view[row.index()];
                        let r = &reviews[i];
                        let v = self.verdicts.get(&r.id);
                        row.col(|ui| {
                            let mut on = self.selected.contains(&r.id);
                            if ui.checkbox(&mut on, "").changed() {
                                if on {
                                    self.selected.insert(r.id);
                                } else {
                                    self.selected.remove(&r.id);
                                }
                            }
                        });
                        row.col(|ui| {
                            ui.label(r.id.to_string());
                        });
                        row.col(|ui| {
                            ui.label(r.created_at.format("%Y-%m-%d %H:%M").to_string());
                        });
                        row.col(|ui| {
                            let col = match r.status {
                                ReviewStatus::Approved => GREEN,
                                ReviewStatus::Pending => WARN,
                                _ => weak,
                            };
                            ui.label(RichText::new(status_label(lang, r)).small().color(col));
                        });
                        row.col(|ui| {
                            ui.vertical(|ui| {
                                if let Some(v) = v {
                                    ui.horizontal(|ui| {
                                        chip(ui, verdict_label(lang, v.verdict, false), verdict_color(v.verdict));
                                        if v.manual {
                                            pill(ui, t(lang, "reviews.manual"));
                                        }
                                    });
                                    let why = if lang == Lang::Ro { &v.reason_ro } else { &v.reason_en };
                                    ui.add(egui::Label::new(RichText::new(one_line(why)).small().color(weak)).truncate());
                                }
                            });
                        });
                        row.col(|ui| {
                            let who = match r.customer_id {
                                Some(c) => t(lang, "reviews.customer").replace("{n}", &c.to_string()),
                                None => t(lang, "reviews.guest").to_string(),
                            };
                            ui.add(egui::Label::new(one_line(&r.nickname)).truncate()).on_hover_text(who);
                        });
                        row.col(|ui| {
                            let resp = ui
                                .vertical(|ui| {
                                    ui.add(egui::Label::new(RichText::new(one_line(&r.title)).strong()).truncate());
                                    ui.add(egui::Label::new(RichText::new(one_line(&r.detail)).small()).truncate());
                                })
                                .response;
                            resp.on_hover_ui(|ui| {
                                ui.set_max_width(520.0);
                                ui.label(RichText::new(show(&r.title)).strong());
                                ui.label(show(&r.detail));
                            });
                        });
                        row.col(|ui| match stars(r) {
                            Some(s) => {
                                let txt = format!("{}{}", STAR_FULL.repeat(s.into()), STAR_EMPTY.repeat(5usize.saturating_sub(s.into())));
                                let tip = r.ratings.iter().map(|(c, v)| format!("{} {v}/5", show(c))).collect::<Vec<_>>().join("\n");
                                ui.label(RichText::new(txt).color(WARN)).on_hover_text(tip);
                            }
                            None => {
                                ui.label(RichText::new("–").color(weak));
                            }
                        });
                        row.col(|ui| {
                            let name = one_line(&r.product_name);
                            let tip = r.product_id.map_or(name.clone(), |p| format!("{name} (#{p})"));
                            ui.add(egui::Label::new(&name).truncate()).on_hover_text(tip);
                        });
                        row.col(|ui| {
                            ui.label(&r.store_label);
                        });
                        row.col(|ui| {
                            ui.label(r.ip.as_deref().unwrap_or("–"));
                        });
                        row.col(|ui| {
                            ui.menu_button(RichText::new(format!("{} {}", t(lang, "reviews.actions"), ri::DOWN)).color(WARN).strong(), |ui| {
                                for (s, key) in [(ReviewStatus::Approved, "reviews.a.approve"), (ReviewStatus::Pending, "reviews.a.pend"), (ReviewStatus::NotApproved, "reviews.a.reject")] {
                                    if ui.add_enabled(idle, egui::Button::new(t(lang, key))).clicked() {
                                        act = Some(RowAct::Status(r.id, s));
                                        ui.close_menu();
                                    }
                                }
                                if ui.add_enabled(idle, egui::Button::new(t(lang, "reviews.a.edit"))).clicked() {
                                    act = Some(RowAct::Edit(i));
                                    ui.close_menu();
                                }
                                ui.menu_button(t(lang, "reviews.a.mark"), |ui| {
                                    for v in VERDICTS {
                                        if ui.button(verdict_label(lang, v, false)).clicked() {
                                            act = Some(RowAct::Manual(r.id, Some(v)));
                                            ui.close_menu();
                                        }
                                    }
                                    if ui.button(t(lang, "reviews.a.auto")).clicked() {
                                        act = Some(RowAct::Manual(r.id, None));
                                        ui.close_menu();
                                    }
                                });
                                ui.separator();
                                if let Some(url) = r.product_url.as_deref().and_then(crate::siteinfo::safe_web_url) {
                                    if ui.button(t(lang, "reviews.a.open_product")).on_hover_text(url).clicked() {
                                        act = Some(RowAct::Open(url.to_string()));
                                        ui.close_menu();
                                    }
                                }
                                if let Some(url) = admin.as_ref().map(|a| format!("{a}/review/product/edit/id/{}/", r.id)) {
                                    if crate::siteinfo::safe_web_url(&url).is_some() && ui.button(t(lang, "reviews.a.open_admin")).on_hover_text(&url).clicked() {
                                        act = Some(RowAct::Open(url));
                                        ui.close_menu();
                                    }
                                }
                                ui.separator();
                                if ui.add_enabled(idle, egui::Button::new(RichText::new(t(lang, "reviews.a.delete")).color(RED))).clicked() {
                                    act = Some(RowAct::Delete(r.id));
                                    ui.close_menu();
                                }
                            });
                        });
                    });
                });
        });

        if toggle_all {
            if all_on {
                for &i in &view {
                    self.selected.remove(&reviews[i].id);
                }
            } else {
                self.selected.extend(view.iter().map(|&i| reviews[i].id));
            }
        }
        self.sort = sort;
        match act {
            Some(RowAct::Status(id, s)) => self.confirm = Some(Confirm { ids: vec![id], action: ReviewAction::SetStatus(s), attack: false }),
            Some(RowAct::Delete(id)) => self.confirm = Some(Confirm { ids: vec![id], action: ReviewAction::Delete, attack: false }),
            Some(RowAct::Edit(i)) => self.open_edit(ctx, site, &reviews[i]),
            Some(RowAct::Manual(id, v)) => self.set_manual(ctx, id, v),
            Some(RowAct::Open(url)) => ui.ctx().open_url(egui::OpenUrl::new_tab(url)),
            None => {}
        }
    }

    fn ui_outcome(&mut self, ui: &mut egui::Ui, lang: Lang) {
        let Some(o) = &self.outcome else { return };
        let mut close = false;
        egui::Frame::group(ui.style()).inner_margin(egui::Margin::same(10)).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("{} · {}", t(lang, "reviews.result"), o.site)).strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    close = ui.button(t(lang, "reviews.close")).clicked();
                });
            });
            ui.label(RichText::new(&o.label).small().weak());
            match &o.res {
                Ok(rep) => {
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(GREEN, format!("{}: {}", t(lang, "reviews.r_done"), rep.done.len()));
                        let col = if rep.failed.is_empty() { ui.visuals().text_color() } else { RED };
                        ui.colored_label(col, format!("· {}: {}", t(lang, "reviews.r_failed"), rep.failed.len()));
                    });
                    for (id, m) in &rep.failed {
                        ui.colored_label(RED, RichText::new(format!("• #{id}: {m}")).small());
                    }
                    if let Some(e) = &rep.cache_error {
                        ui.colored_label(WARN, RichText::new(format!("{}: {e}", t(lang, "reviews.cache_err"))).small());
                    }
                    ui.label(RichText::new(t(lang, "reviews.r_restore_hint")).small());
                    ui.label(RichText::new(format!("{}: {} · {}: {}", t(lang, "reviews.backup"), rep.backup.display(), t(lang, "reviews.journal_id"), rep.journal_id)).small().weak());
                }
                Err(e) => {
                    ui.colored_label(RED, e);
                }
            }
        });
        ui.add_space(6.0);
        if close {
            self.outcome = None;
        }
    }

        /// Modal: nothing behind (table, menus, "Mark manually") can be pressed while it is open.
    fn ui_confirm_window(&mut self, ctx: &egui::Context, site: &SiteProfile, lang: Lang) {
        let can = self.act.can_mutate();
        let Some(c) = &mut self.confirm else { return };
        if c.attack {
                        // a row marked differently by hand in the meantime is no longer deleted
            c.ids = recheck_attack(&c.ids, &self.manual);
        }
        let c = &*c;
        let (mut cancel, mut go) = (false, false);
        let delete = matches!(c.action, ReviewAction::Delete);
        let modal = egui::Modal::new(egui::Id::new("rv-confirm")).show(ctx, |ui| {
            ui.set_width(540.0);
            ui.heading(t(lang, "reviews.confirm_title"));
            ui.label(RichText::new(effect_text(lang, &c.action, &c.ids)).strong().color(if delete { RED } else { ui.visuals().text_color() }));
            let mut ids: Vec<String> = c.ids.iter().take(30).map(|i| format!("#{i}")).collect();
            if c.ids.len() > 30 {
                ids.push("…".into());
            }
            ui.label(RichText::new(ids.join(", ")).small().weak());
            ui.add_space(4.0);
            ui.label(RichText::new(t(lang, "reviews.confirm_note")).small());
            ui.separator();
            ui.horizontal(|ui| {
                cancel = ui.button(t(lang, "reviews.cancel")).clicked();
                let label = t(lang, "reviews.confirm").replace("{n}", &c.ids.len().to_string());
                let btn = if delete { egui::Button::new(RichText::new(label).color(INK).strong()).fill(RED) } else { green_button(&label) };
                go = ui.add_enabled(can && !c.ids.is_empty(), btn).clicked();
            });
        });
        if cancel || modal.should_close() {
            self.confirm = None;
        } else if go {
            if let Some(c) = self.confirm.take() {
                self.start_run(ctx, site, c);
            }
        }
    }

    fn ui_edit_window(&mut self, ctx: &egui::Context, lang: Lang) {
        let Some(f) = &mut self.edit else { return };
        let (mut cancel, mut save) = (false, false);
        let mut open = true;
        egui::Window::new(format!("{} #{}", t(lang, "reviews.edit_title"), f.id))
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_width(640.0)
            .max_height(crate::aitext::page_ui::window_max_height(ctx))
            .show(ctx, |ui| {
                if f.loading {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(RichText::new(t(lang, "reviews.edit_loading")).weak());
                    });
                }
                if let Some(e) = &f.err {
                    ui.colored_label(RED, format!("{}: {e}", t(lang, "reviews.edit_err")));
                }
                let ready = !f.loading && f.err.is_none();
                                // the fields have their own scroll, so the bottom buttons stay visible
                let body_h = crate::aitext::page_ui::window_max_height(ctx) - 110.0;
                egui::ScrollArea::vertical().id_salt("rv-edit-body").max_height(body_h).show(ui, |ui| {
                egui::Grid::new("rv-edit").num_columns(2).spacing([10.0, 8.0]).show(ui, |ui| {
                    ui.label(t(lang, "reviews.e_title"));
                    ui.add_enabled(ready, egui::TextEdit::singleline(&mut f.title).desired_width(f32::INFINITY));
                    ui.end_row();
                    ui.label(t(lang, "reviews.e_detail"));
                    egui::ScrollArea::vertical().id_salt("rv-edit-detail").max_height(260.0).show(ui, |ui| {
                        ui.add_enabled(ready, egui::TextEdit::multiline(&mut f.detail).desired_rows(8).desired_width(f32::INFINITY));
                    });
                    ui.end_row();
                    ui.label(t(lang, "reviews.e_nickname"));
                    ui.add_enabled(ready, egui::TextEdit::singleline(&mut f.nickname).desired_width(260.0));
                    ui.end_row();
                    ui.label(t(lang, "reviews.e_status"));
                    let cur = if f.status == ReviewStatus::Unknown { t(lang, "reviews.st.unknown_short") } else { status_name(lang, f.status) };
                    egui::ComboBox::from_id_salt("rv-edit-status").selected_text(cur).show_ui(ui, |ui| {
                        for s in SETTABLE {
                            ui.selectable_value(&mut f.status, s, status_name(lang, s));
                        }
                    });
                    ui.end_row();
                    ui.label(t(lang, "reviews.e_stores"));
                    ui.horizontal_wrapped(|ui| {
                        for (_, label, on) in &mut f.stores {
                            ui.checkbox(on, label.as_str());
                        }
                    });
                    ui.end_row();
                    for (_, code, v) in &mut f.ratings {
                        ui.label(show(code));
                        ui.horizontal(|ui| {
                            ui.selectable_value(v, 0, "–").on_hover_text(t(lang, "reviews.e_unvoted"));
                            for k in 1..=5u8 {
                                ui.selectable_value(v, k, k.to_string());
                            }
                        });
                        ui.end_row();
                    }
                });
                });
                if ready && f.ratings.is_empty() {
                    ui.label(RichText::new(t(lang, "reviews.e_no_ratings")).small().weak());
                }
                ui.separator();
                ui.horizontal(|ui| {
                    cancel = ui.button(t(lang, "reviews.cancel")).clicked();
                    save = ui.add_enabled(f.to_edit().is_some(), green_button(t(lang, "reviews.e_save"))).clicked();
                });
            });
        if cancel || !open {
            self.edit = None;
        } else if save {
            if let Some(e) = self.edit.as_ref().and_then(|f| f.to_edit().map(|e| (f.id, e))) {
                self.confirm = Some(Confirm { ids: vec![e.0], action: ReviewAction::Save(e.1), attack: false });
            }
        }
    }

    fn ui_history(&mut self, ui: &mut egui::Ui, lang: Lang) {
        ui.horizontal(|ui| {
            ui.label(RichText::new(t(lang, "reviews.history_intro")).weak());
            if ui.button(t(lang, "reviews.reload_journal")).clicked() {
                self.reload_journal();
            }
        });
        if let Some((ok, m)) = &self.restore_msg {
            ui.colored_label(if *ok { GREEN } else { WARN }, m);
        }
        ui.add_space(4.0);
        if self.journal.is_empty() {
            ui.label(RichText::new(t(lang, "reviews.history_empty")).weak());
            return;
        }
        let mut ask = None;
        let idle = self.act.can_mutate();
        egui::ScrollArea::vertical().id_salt("rv-history").auto_shrink([false, false]).show(ui, |ui| {
            egui::Grid::new("rv-history-grid").striped(true).num_columns(5).spacing([14.0, 7.0]).show(ui, |ui| {
                for k in ["reviews.h_when", "reviews.h_action", "reviews.h_ids", "reviews.h_state"] {
                    ui.label(RichText::new(t(lang, k)).small().color(ui.visuals().weak_text_color()));
                }
                ui.label("");
                ui.end_row();
                for e in &self.journal {
                    ui.label(when(&e.at));
                    ui.horizontal(|ui| {
                        if e.undoes.is_some() {
                            pill(ui, t(lang, "reviews.h_undo"));
                        }
                        ui.label(&e.label);
                    });
                    let ids: Vec<String> = e.review_ids.iter().take(8).map(|i| format!("#{i}")).collect();
                    let more = if e.review_ids.len() > 8 { " …" } else { "" };
                    ui.label(e.review_ids.len().to_string()).on_hover_text(format!("{}{more}", ids.join(", ")));
                    if e.restored {
                        let weak = ui.visuals().weak_text_color();
                        chip(ui, t(lang, "reviews.h_restored"), weak);
                        ui.label("");
                    } else {
                        chip(ui, t(lang, "reviews.h_active"), GREEN);
                        let key = if e.undoes.is_some() { "reviews.redo" } else { "reviews.restore" };
                        if ui.add_enabled(idle, egui::Button::new(t(lang, key))).clicked() {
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
        let modal = egui::Modal::new(egui::Id::new("rv-restore")).show(ctx, |ui| {
            ui.set_width(540.0);
            ui.heading(t(lang, "reviews.restore_title"));
            ui.label(RichText::new(&e.label).strong());
            let n = e.review_ids.len();
            ui.label(t(lang, "reviews.restore_count").replace("{n}", &n.to_string()).replace("{noun}", t(lang, if n == 1 { "reviews.noun_one" } else { "reviews.noun_many" })));
            ui.label(RichText::new(t(lang, "reviews.restore_note")).small());
            ui.separator();
            ui.horizontal(|ui| {
                cancel = ui.button(t(lang, "reviews.cancel")).clicked();
                go = ui.add_enabled(self.act.can_mutate(), green_button(t(lang, "reviews.restore"))).clicked();
            });
        });
        if cancel || modal.should_close() {
            self.restore_ask = None;
        } else if go {
            if let Some(e) = self.restore_ask.take() {
                self.start_restore(ctx, site, e);
            }
        }
    }
}
