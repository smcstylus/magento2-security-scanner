// SMCstylus M2 Scaner – application UI.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! The app UI: side navigation (Scans / Chat / Journal / Help /
//! About / Settings), bilingual RO/EN, multiple conversations, Action Cards with
//! approval, folders window. The worker threads and the tool executor
//! stay unchanged from the previous version — only the UI layer is new.

use crate::ai::{self, ToolExecutor};
use crate::config::{AppConfig, ProviderConfig, SiteProfile};
use crate::i18n::{kind_label, ri, t, tr, Lang};
use crate::report;
use crate::scan::{self, Scan, ScanCtx, ScanOutcome, Severity};
use crate::ssh;
use egui::{Color32, RichText};
use serde_json::Value;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;

static CARD_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq)]
pub enum CardStatus {
    Pending,
    Running,
    Executed,
    Rejected,
}

/// What the card runs on approval. AI-proposed modules go here too: a module's script
/// runs over SSH **without** the `remote_read` allowlist, so it
/// must go through the same approval gate as a shell command.
#[derive(Debug, Clone, PartialEq)]
pub enum CardKind {
    Shell,
    Module { filename: String, content: String },
}

#[derive(Debug, Clone)]
pub struct ActionCard {
    pub id: u64,
    pub kind: CardKind,
    pub title: String,
    pub commands: Vec<String>,
    pub rationale: String,
    pub status: CardStatus,
    pub output: String,
}

/// A conversation works as in WPA: it has a name, belongs to a "project" (= site),
/// and keeps its own history and its own cards.
struct Conversation {
    id: u64,
    name: String,
    /// The organizing folder (as in WPA) — not the site.
    project: String,
    site: String,
    history: Vec<(String, String)>,
    /// Aligned with `history`: the date and the provider/model/effort of each message.
    meta: Vec<crate::conversations::MsgMeta>,
    /// What the in-flight request was sent with — the label of the incoming answer.
    pending_by: String,
    cards: Vec<ActionCard>,
    busy: bool,
    status: String,
    /// The in-flight request flag; "Stop" raises it and the thread discards its result.
    cancel: Arc<std::sync::atomic::AtomicBool>,
}

/// The AI assistant's name, shown in the chat and in exports.
const ASSISTANT_NAME: &str = "Argus";

impl Conversation {
    /// Adds a message with the current date; `by` = "provider - model - effort".
    fn push(&mut self, role: &str, text: String, by: String) {
        // old conversations have no meta: it is padded with blanks to stay aligned
        self.meta.resize(self.history.len(), Default::default());
        self.history.push((role.to_string(), text));
        self.meta.push(crate::conversations::MsgMeta { at: Some(chrono::Utc::now()), by });
    }

    /// A message header: (icon, name, "provider - model - effort", local date).
    fn header(&self, i: usize, lang: Lang) -> (&'static str, &'static str, String, String) {
        let m = self.meta.get(i);
        let at = m.and_then(|m| m.at).map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string()).unwrap_or_default();
        let by = m.map(|m| m.by.clone()).unwrap_or_default();
        if self.history[i].0 == "user" {
            (ri::USER, t(lang, "chat.you"), String::new(), at)
        } else {
            (ri::ROBOT, ASSISTANT_NAME, by, at)
        }
    }
}

#[derive(Clone)]
pub struct FolderRow {
    pub name: String,
    pub files: u64,
    pub writable: bool,
    /// the user's tick: "this folder must be blocked (555)"
    pub block: bool,
}

pub enum UiMsg {
    Log(String),
    ScanProgress(String),
    ScanDone(ScanOutcome),
    AllScansDone,
    ChatAssistant { conv: u64, text: String },
    ChatError { conv: u64, text: String },
    ActionCard { conv: u64, card: ActionCard },
    ActionResult { conv: u64, card_id: u64, output: String, ok: bool },
    Models { provider: String, models: Vec<crate::catalog::ModelInfo>, status: String },
    Folders(Vec<FolderRow>),
    FoldersApplied(String),
    CliCandidates { provider: String, list: Vec<crate::cli_detect::CliCandidate> },
    SiteTest { site: String, ok: bool, report: String },
    IpReport { ip: String, res: Result<crate::ipscan::IpReport, String> },
    IpGeo { ip: String, res: Result<crate::ipscan::GeoInfo, String> },
    IpBlocked(Result<Vec<String>, String>),
    IpBlockDone(Result<String, String>),
    /// The managed .htaccess sections in an older form (read-only check).
    HtaccessStale { site: String, names: Vec<&'static str> },
    HtaccessUpdated { site: String, res: Result<Vec<&'static str>, String> },
    FixDone { scan_id: String, ok: bool, output: String, backup: Option<std::path::PathBuf> },
    SiteInfo { site: String, res: Result<crate::siteinfo::SiteInfo, String> },
    CacheTypes(Result<Vec<crate::cache::CacheType>, String>),
}

#[derive(PartialEq, Clone, Copy)]
enum Screen {
    Scans,
    Ip,
    Cache,
    AiText,
    Reviews,
    Chat,
    Journal,
    Help,
    About,
    Settings,
}

#[derive(PartialEq, Clone, Copy)]
enum SetCat {
    Sites,
    Ai,
    Folders,
    General,
}

struct ScanRow {
    id: String,
    name: String,
    description: String,
    category: String,
    kind: String,
    help: String,
    version: String,
    icon: String,
    selected: bool,
}

pub struct App {
    cfg: AppConfig,
    registry: Arc<Vec<Box<dyn Scan>>>,
    rows: Vec<ScanRow>,
    selected_site: usize,

    screen: Screen,
    set_cat: SetCat,

    outcomes: Vec<ScanOutcome>,
    scanning: bool,
    scan_status: String,
    keep_previous: bool,

    convs: Vec<Conversation>,
    active_conv: usize,
    chat_input: String,

    journal: VecDeque<String>,
    session_log: std::path::PathBuf,

    settings_draft: AppConfig,

    models_cache: crate::catalog::ModelCache,
    models_status: std::collections::BTreeMap<String, String>,
    models_loading: Option<String>,
    models_refreshed: std::collections::BTreeSet<String>,
    /// The CLIs' login state (provider → text), queried once.
    cli_status: std::collections::BTreeMap<String, String>,
    cli_checked: std::collections::BTreeSet<String>,

    folders: Vec<FolderRow>,
    folders_loading: bool,
    folders_confirm: bool,

    /// (conversation id, name being edited) when renaming
    renaming: Option<(u64, String)>,
    /// (old name, name being edited) when renaming a project
    renaming_project: Option<(String, String)>,
    /// Projects + conversations persisted on disk.
    store: crate::conversations::Store,

    /// The hosts from ~/.ssh/config, for the sites dropdown.
    ssh_hosts: Vec<crate::sshconfig::SshHost>,
    /// The installations found for the CLI binaries (provider name → candidates).
    cli_candidates: std::collections::BTreeMap<String, Vec<crate::cli_detect::CliCandidate>>,
    cli_detecting: Option<String>,
    /// The result of the last connection test per site (ok, report in lines).
    site_test: std::collections::BTreeMap<String, (bool, String)>,
    // --- IP Scanner
    ip_input: String,
    ip_current: String,
    ip_report: Option<Result<crate::ipscan::IpReport, String>>,
    ip_geo: Option<Result<crate::ipscan::GeoInfo, String>>,
    ip_loading: bool,
    /// The IPs blocked on the active site (None = not read yet).
    ip_blocked: Option<Result<Vec<String>, String>>,
    ip_busy: bool,
    /// Pending confirmation: (ip, true=block / false=unblock).
    ip_confirm: Option<(String, bool)>,
    ip_error: Option<String>,
    /// (site, sections in an older form) from the check made when the site was opened.
    htaccess_stale: Option<(String, Vec<&'static str>)>,
    /// "Update .htaccess blocks" pressed, awaiting confirmation.
    htaccess_confirm: bool,
    /// Fix awaiting confirmation.
    fix_confirm: Option<FixAsk>,
    /// The value entered for {input} in the confirmation window.
    fix_input: String,
    /// The own list of bot emails (the card in "Abandoned carts").
    bot_emails: Vec<String>,
    bot_email_input: String,
    fix_running: bool,
    /// The scan to re-run after a successful fix (started from `update`).
    rescan_after_fix: Option<String>,
    /// The latest result of a fix: (scan_id, ok, output).
    fix_result: Option<(String, bool, String)>,
    /// The backup of the last SQL fix (for "Restore").
    fix_backup: Option<std::path::PathBuf>,
    /// The Help tab: 0 pages, 1 modules, 2 build a module.
    help_tab: u8,
    /// The rows requested by the paginated modules ("Load more"), per scan.
    scan_limits: std::collections::HashMap<String, usize>,
    /// The latest result of each scan (for "NEW").
    history: crate::history::Store,
    /// New rows compared with the previous run: scan_id → count, per result.
    new_marks: std::collections::HashMap<String, Vec<usize>>,
    timer_status: String,
    /// The scheduled scan under the pre-1.15.0 unit name: (site, hours).
    legacy_timer: Option<(String, u32)>,
    /// The site card in the sidebar: (site, result); None = not read yet.
    site_info: Option<(String, Result<crate::siteinfo::SiteInfo, String>)>,
    site_info_loading: bool,
    /// The "AI Texts" screen: it keeps its own state and worker threads.
    aitext: crate::aitext::page::AiTextPage,
    reviews: crate::reviews::page::ReviewsPage,
    // --- Cache Management
    cache_types: Option<Result<Vec<crate::cache::CacheType>, String>>,
    cache_loading: bool,
    cache_site: String,
    cache_sel: std::collections::HashSet<String>,
    cache_mass: String,
    /// The site for which the `ip_blocked` list was read.
    ip_blocked_site: String,
    site_testing: Option<String>,

    /// temporary top-right message (saved, copied, error) with its expiry time
    toast: Option<(String, f64)>,

    tx: Sender<UiMsg>,
    rx: Receiver<UiMsg>,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        crate::report::harden_data_dir();
        let cfg = AppConfig::load().unwrap_or_default();
        apply_theme(&cc.egui_ctx, &cfg.general.theme);
        let registry = Arc::new(scan::registry());
        let rows = build_rows(&registry, None, cfg.general.lang);
        let (tx, rx) = channel();
        let settings_draft = cfg.clone();
        let mut store = crate::conversations::load();
        let mut convs: Vec<Conversation> = store
            .conversations
            .iter()
            .map(|r| Conversation {
                id: r.id,
                name: r.name.clone(),
                project: r.project.clone(),
                site: r.site.clone(),
                history: r.history.clone(),
                meta: r.meta.clone(),
                pending_by: String::new(),
                cards: Vec::new(),
                busy: false,
                status: String::new(),
                cancel: Default::default(),
            })
            .collect();
        if convs.is_empty() {
            convs.push(Conversation {
                id: store.alloc_id(),
                name: String::new(), // empty name = "New conversation" displayed
                project: String::new(),
                site: cfg.sites.first().map(|s| s.name.clone()).unwrap_or_default(),
                history: Vec::new(),
                meta: Vec::new(),
                pending_by: String::new(),
                cards: Vec::new(),
                busy: false,
                status: String::new(),
                cancel: Default::default(),
            });
        }
        Self {
            cfg,
            registry,
            rows,
            selected_site: 0,
            screen: Screen::Scans,
            set_cat: SetCat::Sites,
            outcomes: Vec::new(),
            scanning: false,
            scan_status: String::new(),
            keep_previous: false,
            active_conv: convs.len().saturating_sub(1),
            convs,
            chat_input: String::new(),
            journal: VecDeque::with_capacity(500),
            session_log: report::new_session_log(),
            settings_draft,
            models_cache: crate::catalog::load_cache(),
            models_status: Default::default(),
            models_loading: None,
            models_refreshed: Default::default(),
            cli_status: Default::default(),
            cli_checked: Default::default(),
            folders: Vec::new(),
            folders_loading: false,
            folders_confirm: false,
            renaming: None,
            renaming_project: None,
            store,
            ssh_hosts: crate::sshconfig::list_hosts(),
            cli_candidates: Default::default(),
            cli_detecting: None,
            site_test: Default::default(),
            ip_input: String::new(),
            ip_current: String::new(),
            ip_report: None,
            ip_geo: None,
            ip_loading: false,
            ip_blocked: None,
            ip_busy: false,
            ip_confirm: None,
            ip_error: None,
            htaccess_stale: None,
            htaccess_confirm: false,
            fix_confirm: None,
            fix_input: String::new(),
            bot_emails: crate::botlist::load(),
            bot_email_input: String::new(),
            fix_running: false,
            fix_backup: None,
            help_tab: 1,
            scan_limits: Default::default(),
            history: crate::history::load(),
            new_marks: Default::default(),
            timer_status: crate::headless::timer_status(),
            legacy_timer: crate::headless::legacy_timer(),
            site_info: None,
            site_info_loading: false,
            aitext: Default::default(),
            reviews: Default::default(),
            cache_types: None,
            cache_loading: false,
            cache_site: String::new(),
            cache_sel: Default::default(),
            cache_mass: "refresh".into(),
            rescan_after_fix: None,
            fix_result: None,
            ip_blocked_site: String::new(),
            site_testing: None,
            toast: None,
            tx,
            rx,
        }
    }

    fn lang(&self) -> Lang {
        self.cfg.general.lang
    }

    fn tr(&self, key: &str) -> &'static str {
        t(self.lang(), key)
    }

    fn toast(&mut self, ctx: &egui::Context, msg: impl Into<String>) {
        let now = ctx.input(|i| i.time);
        self.toast = Some((msg.into(), now + 3.0));
    }

    fn cached_models(&self, provider: &str) -> Vec<crate::catalog::ModelInfo> {
        self.models_cache
            .get(provider)
            .map(|c| c.models.clone())
            .unwrap_or_default()
    }

    fn refresh_models_if_stale(&mut self, ctx_egui: &egui::Context) {
        if self.models_loading.is_some() {
            return;
        }
        let Some((name, _)) = self.cfg.ai.active() else { return };
        let name = name.to_string();
        if self.models_refreshed.contains(&name) {
            return;
        }
        let needs = match self.models_cache.get(&name) {
            None => true,
            Some(c) => c.is_stale(),
        };
        if !needs {
            return;
        }
        self.models_refreshed.insert(name.clone());
        self.settings_draft = self.cfg.clone();
        self.start_fetch_models(&name, ctx_egui);
    }

    fn start_fetch_models(&mut self, name: &str, ctx_egui: &egui::Context) {
        let Some(p) = self.settings_draft.ai.providers.get(name).cloned() else {
            return;
        };
        self.models_loading = Some(name.to_string());
        self.models_status
            .insert(name.to_string(), t(self.lang(), "set.ai.list_models").to_string());
        let tx = self.tx.clone();
        let egui_ctx = ctx_egui.clone();
        let provider_name = name.to_string();
        std::thread::spawn(move || {
            let (models, status) = match crate::catalog::fetch_models(&p) {
                Ok(m) => (m.clone(), format!("{} {} {}", ri::CHECK, m.len(), tr("models"))),
                Err(e) => (Vec::new(), format!("{} {e:#}", ri::CLOSE)),
            };
            let _ = tx.send(UiMsg::Models { provider: provider_name, models, status });
            egui_ctx.request_repaint();
        });
    }

    fn apply_fix(&mut self, scan_id: String, commands: Vec<String>, ctx_egui: &egui::Context) {
        let Some(site) = self.site().cloned() else { return };
        self.fix_running = true;
        self.fix_result = None;
        self.log(format!("{} «{scan_id}» ({} {})", tr("fixing"), commands.len(), tr("commands")));
        let (tx, egui_ctx) = (self.tx.clone(), ctx_egui.clone());
        std::thread::spawn(move || {
            let (output, ok, backup) = run_fix(&site, &commands);
            let _ = tx.send(UiMsg::FixDone { scan_id, ok, output: scan::truncate_raw(&output, 16 * 1024), backup });
            egui_ctx.request_repaint();
        });
    }

    fn refresh_site_info(&mut self, ctx_egui: &egui::Context) {
        let Some(site) = self.site().cloned() else { return };
        self.site_info_loading = true;
        let (tx, egui_ctx) = (self.tx.clone(), ctx_egui.clone());
        std::thread::spawn(move || {
            let res = crate::siteinfo::fetch(&site).map_err(|e| format!("{e:#}"));
            let reachable = res.is_ok();
            let _ = tx.send(UiMsg::SiteInfo { site: site.name.clone(), res });
            egui_ctx.request_repaint();
            // Read-only: blocks written by older versions (bypassable) are only
            // reported; the rewrite is the confirmed button on the IP Scanner.
            if reachable {
                let msg = match crate::ipscan::stale_section_names(&site) {
                    Ok(names) => UiMsg::HtaccessStale { site: site.name.clone(), names },
                    Err(e) => UiMsg::Log(format!("[{}] {}: {e:#}", site.name, tr("checking the .htaccess blocks failed"))),
                };
                let _ = tx.send(msg);
                egui_ctx.request_repaint();
            }
        });
    }

    /// Starts the analysis of an IP: activity from the logs + public data.
    fn start_ip_lookup(&mut self, ip: &str, ctx_egui: &egui::Context) {
        let Some(addr) = crate::ipscan::parse_ip(ip) else {
            self.toast(ctx_egui, t(self.lang(), "ip.invalid"));
            return;
        };
        let Some(site) = self.site().cloned() else { return };
        let ip = addr.to_string();
        self.screen = Screen::Ip;
        self.ip_input = ip.clone();
        self.ip_current = ip.clone();
        self.ip_report = None;
        self.ip_geo = None;
        self.ip_loading = true;
        self.ip_confirm = None;
        for geo in [false, true] {
            let (tx, egui_ctx, ip, site) = (self.tx.clone(), ctx_egui.clone(), ip.clone(), site.clone());
            std::thread::spawn(move || {
                let msg = if geo {
                    UiMsg::IpGeo { ip: ip.clone(), res: crate::ipscan::geo(&ip).map_err(|e| format!("{e:#}")) }
                } else {
                    UiMsg::IpReport { ip: ip.clone(), res: crate::ipscan::activity(&site, &ip).map_err(|e| format!("{e:#}")) }
                };
                let _ = tx.send(msg);
                egui_ctx.request_repaint();
            });
        }
    }

    fn refresh_blocked(&mut self, ctx_egui: &egui::Context) {
        let Some(site) = self.site().cloned() else { return };
        self.ip_blocked = Some(Ok(Vec::new()));
        self.ip_blocked_site = site.name.clone();
        let (tx, egui_ctx) = (self.tx.clone(), ctx_egui.clone());
        std::thread::spawn(move || {
            let _ = tx.send(UiMsg::IpBlocked(crate::ipscan::blocked(&site).map_err(|e| format!("{e:#}"))));
            egui_ctx.request_repaint();
        });
    }

    /// Adds or removes an IP from the blocked list and rewrites the section in .htaccess.
    fn apply_ip_block(&mut self, ip: String, block: bool, ctx_egui: &egui::Context) {
        let Some(site) = self.site().cloned() else { return };
        let Some(Ok(current)) = self.ip_blocked.clone() else { return };
        let mut list: Vec<String> = current.into_iter().filter(|x| *x != ip).collect();
        if block {
            list.push(ip.clone());
        }
        self.ip_busy = true;
        self.log(format!("{} {ip}", if block { tr("blocking") } else { tr("unblocking") }));
        let (tx, egui_ctx) = (self.tx.clone(), ctx_egui.clone());
        std::thread::spawn(move || {
            let _ = tx.send(UiMsg::IpBlockDone(crate::ipscan::set_blocked(&site, &list).map_err(|e| format!("{e:#}"))));
            egui_ctx.request_repaint();
        });
    }

    /// Brings the managed .htaccess sections to the current form — only after
    /// the confirmation on the IP Scanner; same backup and site check as a block.
    fn apply_htaccess_update(&mut self, ctx_egui: &egui::Context) {
        let Some(site) = self.site().cloned() else { return };
        self.ip_busy = true;
        self.log(format!("[{}] {}", site.name, t(self.lang(), "ip.stale_update")));
        let (tx, egui_ctx) = (self.tx.clone(), ctx_egui.clone());
        std::thread::spawn(move || {
            let res = crate::ipscan::refresh_sections(&site).map_err(|e| format!("{e:#}"));
            let _ = tx.send(UiMsg::HtaccessUpdated { site: site.name.clone(), res });
            egui_ctx.request_repaint();
        });
    }

    /// Tests the connection to a site step by step: SSH, the Magento root, PHP,
    /// env.php, the database. It runs EXACTLY what the scans run, so an
    /// error here is the same one they would give.
    fn start_site_test(&mut self, site: SiteProfile, ctx_egui: &egui::Context) {
        let name = site.name.clone();
        self.site_testing = Some(name.clone());
        let tx = self.tx.clone();
        let egui_ctx = ctx_egui.clone();
        let lang = self.lang();
        std::thread::spawn(move || {
            let (ok, report) = run_site_test(&site, lang);
            let _ = tx.send(UiMsg::SiteTest { site: name, ok, report });
            egui_ctx.request_repaint();
        });
    }

    /// Looks for all installations of the provider's CLI binary (e.g. codex in
    /// ~/.nvm/... and in ~/.local/bin) and sends them to the UI, with the version.
    fn start_cli_detect(&mut self, name: &str, ctx_egui: &egui::Context) {
        let Some(p) = self.settings_draft.ai.providers.get(name) else { return };
        // the binary name: the catalog default (codex/claude), not the path
        let binary = crate::catalog::by_id(&p.provider)
            .map(|e| e.command.clone())
            .filter(|c| !c.is_empty())
            .unwrap_or_else(|| {
                std::path::Path::new(&p.effective_command())
                    .file_name()
                    .map(|f| f.to_string_lossy().to_string())
                    .unwrap_or_default()
            });
        if binary.is_empty() {
            return;
        }
        self.cli_detecting = Some(name.to_string());
        let tx = self.tx.clone();
        let egui_ctx = ctx_egui.clone();
        let provider = name.to_string();
        std::thread::spawn(move || {
            let list = crate::cli_detect::detect(&binary, true);
            let _ = tx.send(UiMsg::CliCandidates { provider, list });
            egui_ctx.request_repaint();
        });
    }

    /// Checks once the login state of a CLI provider (claude/codex).
    fn check_cli_status(&mut self, name: &str, ctx_egui: &egui::Context) {
        if self.cli_checked.contains(name) {
            return;
        }
        let Some(p) = self.settings_draft.ai.providers.get(name).cloned() else { return };
        if !p.is_cli() {
            return;
        }
        self.cli_checked.insert(name.to_string());
        let tx = self.tx.clone();
        let egui_ctx = ctx_egui.clone();
        let provider_name = name.to_string();
        let lang = self.lang();
        std::thread::spawn(move || {
            let logged = crate::catalog::cli_logged_in(&p);
            let status = if logged {
                format!("{} {}", ri::DOT, t(lang, "chat.logged_in"))
            } else {
                format!("{} {}", ri::DOT_EMPTY, t(lang, "chat.not_logged"))
            };
            // reuse the Models channel only for a status text? No — we use Log
            // + a dedicated field. Sending through Models with an empty list would wipe the cache.
            // Instead we put the state in models_status through a special Log message.
            let _ = tx.send(UiMsg::Log(format!("__cli_status__{provider_name}__{status}")));
            egui_ctx.request_repaint();
        });
    }

    fn site(&self) -> Option<&SiteProfile> {
        self.cfg.sites.get(self.selected_site)
    }

    fn log(&mut self, line: String) {
        // internal CLI status message, does not go into the journal
        if let Some(rest) = line.strip_prefix("__cli_status__") {
            if let Some((prov, status)) = rest.split_once("__") {
                self.cli_status.insert(prov.to_string(), status.to_string());
            }
            return;
        }
        let _ = report::append_log(&self.session_log, &line);
        if self.journal.len() >= 500 {
            self.journal.pop_front();
        }
        self.journal
            .push_back(format!("[{}] {line}", chrono::Local::now().format("%H:%M:%S")));
    }

    fn conv_by_id(&mut self, id: u64) -> Option<&mut Conversation> {
        self.convs.iter_mut().find(|c| c.id == id)
    }

    /// Writes the projects and conversations to disk (after any change).
    /// Cards are not persisted — they are runtime state, not history.
    fn persist(&mut self) {
        let now = chrono::Utc::now();
        let existing: std::collections::BTreeMap<u64, chrono::DateTime<chrono::Utc>> =
            self.store.conversations.iter().map(|r| (r.id, r.created)).collect();
        self.store.conversations = self
            .convs
            .iter()
            .map(|c| crate::conversations::ConvRecord {
                id: c.id,
                name: c.name.clone(),
                project: c.project.clone(),
                site: c.site.clone(),
                history: c.history.clone(),
                meta: c.meta.clone(),
                created: existing.get(&c.id).copied().unwrap_or(now),
                updated: now,
            })
            .collect();
        if let Err(e) = crate::conversations::save(&self.store) {
            self.log(format!("{}: {e:#}", tr("cannot save the conversations")));
        }
    }

    fn new_conversation(&mut self, project: &str) {
        let id = self.store.alloc_id();
        self.convs.push(Conversation {
            id,
            name: String::new(),
            project: project.to_string(),
            site: self.site().map(|s| s.name.clone()).unwrap_or_default(),
            history: Vec::new(),
            meta: Vec::new(),
            pending_by: String::new(),
            cards: Vec::new(),
            busy: false,
            status: String::new(),
            cancel: Default::default(),
        });
        self.active_conv = self.convs.len() - 1;
        self.persist();
    }

    fn drain_messages(&mut self, ctx_egui: &egui::Context) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                UiMsg::Log(l) => self.log(l),
                UiMsg::ScanProgress(s) => self.scan_status = s,
                UiMsg::ScanDone(o) => {
                    let _ = report::append_outcome(&o);
                    let key = crate::history::key(&o.site, &o.scan_id);
                    let marks = crate::history::new_lines(self.history.get(&key), &o);
                    let fresh: usize = marks.iter().sum();
                    if fresh > 0 {
                        self.log(format!("{}: {fresh} {}", o.scan_id, tr("new rows since the previous run")));
                    }
                    self.new_marks.insert(o.scan_id.clone(), marks);
                    if o.ok {
                        self.history.insert(key, o.clone());
                        crate::history::save(&self.history);
                    }
                    self.log(format!(
                        "{} {} {}: {} findings{}",
                        tr("scan"),
                        o.scan_id,
                        tr("finished"),
                        o.findings.len(),
                        if o.ok { "" } else { tr(" (ERROR)") }
                    ));
                    self.outcomes.retain(|x| x.scan_id != o.scan_id);
                    self.outcomes.push(o);
                    self.outcomes.sort_by(|a, b| {
                        let ma = a.findings.iter().map(|f| f.severity).max();
                        let mb = b.findings.iter().map(|f| f.severity).max();
                        mb.cmp(&ma)
                    });
                }
                UiMsg::AllScansDone => {
                    self.scanning = false;
                    self.scan_status = self.tr("scan.done").to_string();
                }
                UiMsg::ChatAssistant { conv, text } => {
                    if let Some(c) = self.conv_by_id(conv) {
                        c.busy = false;
                        c.status.clear();
                        let by = c.pending_by.clone();
                        c.push("assistant", text, by);
                    }
                    self.persist();
                }
                UiMsg::ChatError { conv, text } => {
                    if let Some(c) = self.conv_by_id(conv) {
                        c.busy = false;
                        c.status.clear();
                        let by = c.pending_by.clone();
                        c.push("assistant", format!("{} {text}", ri::WARN), by);
                    }
                }
                UiMsg::ActionCard { conv, card } => {
                    self.log(format!("{}: «{}»", tr("New Action Card"), card.title));
                    if let Some(c) = self.conv_by_id(conv) {
                        c.cards.push(card);
                    }
                }
                UiMsg::ActionResult { conv, card_id, output, ok } => {
                    self.log(format!(
                        "Action Card #{card_id} {} ({})",
                        tr("executed"),
                        if ok { tr("success") } else { tr("with errors") }
                    ));
                    let label = t(self.lang(), "chat.exec_result");
                    if let Some(c) = self.conv_by_id(conv) {
                        if let Some(card) = c.cards.iter_mut().find(|c| c.id == card_id) {
                            card.status = CardStatus::Executed;
                            card.output = output.clone();
                            let title = card.title.clone();
                            c.push("user", format!("[{label} «{title}»]\n{output}"), String::new());
                        }
                    }
                    self.persist();
                }
                UiMsg::Models { provider, models, status } => {
                    if self.models_loading.as_deref() == Some(provider.as_str()) {
                        self.models_loading = None;
                    }
                    if !models.is_empty() {
                        self.models_cache.insert(
                            provider.clone(),
                            crate::catalog::CachedModels { fetched: chrono::Utc::now(), models },
                        );
                        crate::catalog::save_cache(&self.models_cache);
                    }
                    self.models_status.insert(provider, status);
                }
                UiMsg::Folders(list) => {
                    self.folders_loading = false;
                    self.folders = list;
                }
                UiMsg::FoldersApplied(summary) => {
                    self.folders_confirm = false;
                    self.log(summary);
                    self.folders.clear(); // forces a re-read of the real state
                }
                UiMsg::IpReport { ip, res } => {
                    if ip == self.ip_current {
                        self.ip_loading = false;
                        if let Ok(r) = &res {
                            self.log(format!("IP {ip}: {} {}", r.total, tr("requests in the logs")));
                        }
                        self.ip_report = Some(res);
                    }
                }
                UiMsg::IpGeo { ip, res } => {
                    if ip == self.ip_current {
                        self.ip_geo = Some(res);
                    }
                }
                UiMsg::IpBlocked(res) => self.ip_blocked = Some(res),
                UiMsg::CacheTypes(res) => {
                    self.cache_loading = false;
                    self.cache_sel.clear();
                    self.cache_types = Some(res);
                }
                UiMsg::SiteInfo { site, res } => {
                    self.site_info_loading = false;
                    self.site_info = Some((site, res));
                }
                UiMsg::FixDone { scan_id, ok, output, backup } => {
                    self.fix_running = false;
                    self.log(format!("{} «{scan_id}»: {}", tr("fix"), if ok { "OK" } else { tr("FAILED") }));
                    if let Some(b) = &backup {
                        self.log(format!("{}: {}", tr("backup"), b.display()));
                    }
                    self.fix_backup = backup;
                    self.fix_result = Some((scan_id.clone(), ok, output));
                    if ok {
                        self.bot_emails = crate::botlist::load();
                        self.rescan_after_fix = Some(scan_id);
                        // e.g. a new admin URL: the site card is re-read
                        self.site_info = None;
                    }
                }
                UiMsg::IpBlockDone(res) => {
                    self.ip_busy = false;
                    match &res {
                        Ok(info) => {
                            self.ip_error = None;
                            self.log(format!("{} ({info})", tr(".htaccess updated")));
                        }
                        Err(e) => {
                            let m = format!("{}: {e}", tr("IP block failed"));
                            self.log(m.clone());
                            self.ip_error = Some(m);
                        }
                    }
                    self.ip_blocked = None; // re-reads the real state
                }
                UiMsg::HtaccessStale { site, names } => {
                    if !names.is_empty() {
                        let m = format!("{}: {}", tr("WARNING: the .htaccess blocks are in an older form that can be bypassed — update them from the IP Scanner"), names.join(", "));
                        self.log(format!("[{site}] {m}"));
                        self.toast(ctx_egui, m);
                    }
                    self.htaccess_confirm = false;
                    self.htaccess_stale = Some((site, names));
                }
                UiMsg::HtaccessUpdated { site, res } => {
                    self.ip_busy = false;
                    match res {
                        Ok(done) => {
                            self.ip_error = None;
                            self.log(format!("{}: {}", tr(".htaccess updated"), done.join(", ")));
                            if let Some((s, names)) = &mut self.htaccess_stale {
                                if *s == site {
                                    names.clear();
                                }
                            }
                        }
                        Err(e) => {
                            let m = format!("{}: {e}", tr("updating the .htaccess blocks failed"));
                            self.log(m.clone());
                            self.ip_error = Some(m);
                        }
                    }
                    self.ip_blocked = None;
                }
                UiMsg::SiteTest { site, ok, report } => {
                    if self.site_testing.as_deref() == Some(site.as_str()) {
                        self.site_testing = None;
                    }
                    self.log(format!("{} «{site}»: {}", tr("connection test"), if ok { "OK" } else { tr("FAILED") }));
                    self.site_test.insert(site, (ok, report));
                }
                UiMsg::CliCandidates { provider, list } => {
                    if self.cli_detecting.as_deref() == Some(provider.as_str()) {
                        self.cli_detecting = None;
                    }
                    self.log(format!("CLI «{provider}»: {} {}", list.len(), tr("installations found")));
                    self.cli_candidates.insert(provider, list);
                }
            }
        }
    }

    // ------------------------------------------------------------- scans

    fn start_scans(&mut self, ctx_egui: &egui::Context) {
        let ids: Vec<String> = self.rows.iter().filter(|r| r.selected).map(|r| r.id.clone()).collect();
        if ids.is_empty() {
            self.scan_status = self.tr("scan.none_selected").to_string();
            return;
        }
        let keep = self.keep_previous;
        self.start_scans_ids(ids, keep, ctx_egui);
    }

    /// Runs the given scans; `keep` preserves the results of the others (the ones
    /// run now replace their old result anyway).
    fn start_scans_ids(&mut self, ids: Vec<String>, keep: bool, ctx_egui: &egui::Context) {
        let Some(site) = self.site().cloned() else {
            self.scan_status = self.tr("scan.no_site").to_string();
            return;
        };
        if !keep {
            self.outcomes.clear();
        }
        self.scanning = true;
        let registry = Arc::clone(&self.registry);
        let tx = self.tx.clone();
        let egui_ctx = ctx_egui.clone();
        let run_word = self.tr("scan.running").to_string();
        let lang = self.lang();
        let limits = self.scan_limits.clone();
        std::thread::spawn(move || {
            let mut sctx = ScanCtx::with_lang(site, lang);
            for id in &ids {
                if let Some(s) = registry.iter().find(|s| s.id() == id) {
                    sctx.limit = limits.get(id).copied().unwrap_or(scan::PAGE);
                    let _ = tx.send(UiMsg::ScanProgress(format!("{run_word} {}…", s.name_in(lang))));
                    egui_ctx.request_repaint();
                    let outcome = s.run(&sctx);
                    let _ = tx.send(UiMsg::ScanDone(outcome));
                    egui_ctx.request_repaint();
                }
            }
            let _ = tx.send(UiMsg::AllScansDone);
            egui_ctx.request_repaint();
        });
    }

    // ---------------------------------------------------------------- chat

    fn send_chat(&mut self, ctx_egui: &egui::Context) {
        let msg = self.chat_input.trim().to_string();
        if msg.is_empty() {
            return;
        }
        let conv_id = self.convs[self.active_conv].id;
        if self.convs[self.active_conv].busy {
            return;
        }
        let Some(site) = self.site().cloned() else {
            let m = self.tr("scan.no_site").to_string();
            self.convs[self.active_conv].push("assistant", m, String::new());
            return;
        };
        let Some((pname, provider)) = self.cfg.ai.active().map(|(n, p)| (n.to_string(), p.clone())) else {
            let m = self.tr("chat.no_provider").to_string();
            self.convs[self.active_conv].push("assistant", m, String::new());
            return;
        };
        self.chat_input.clear();
        // name the conversation after the first message
        if self.convs[self.active_conv].name.is_empty() {
            let n: String = msg.chars().take(40).collect();
            self.convs[self.active_conv].name = n;
        }
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        {
            let c = &mut self.convs[self.active_conv];
            c.cancel = Arc::clone(&cancel);
            c.busy = true;
            c.status = format!("{pname}…");
            c.push("user", msg.clone(), String::new());
            c.pending_by = [pname.as_str(), provider.model.as_str(), provider.effort.as_str()].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(" - ");
            if provider.model.is_empty() && provider.is_cli() {
                c.pending_by.push_str(tr(" (the CLI's default model)"));
            }
        }
        self.persist();
        let history: Vec<(String, String)> = {
            let h = &self.convs[self.active_conv].history;
            h[..h.len().saturating_sub(1)].to_vec()
        };
        let registry = Arc::clone(&self.registry);
        let tx = self.tx.clone();
        let egui_ctx = ctx_egui.clone();
        let max_tokens = self.cfg.ai.max_tokens;
        let findings_summary = summarize_findings(&self.outcomes);
        let lang = self.lang();
        let engine = self.convs[self.active_conv].pending_by.clone();
        std::thread::spawn(move || {
            let system = system_prompt(&site, &registry, &findings_summary, &engine, lang);
            let mut executor = AppToolExecutor {
                sctx: ScanCtx::with_lang(site, lang),
                registry,
                tx: tx.clone(),
                egui: egui_ctx.clone(),
                conv: conv_id,
                cancel: Arc::clone(&cancel),
            };
            let tools = ai::standard_tools();
            let mut progress = |s: String| {
                let _ = tx.send(UiMsg::Log(s));
                egui_ctx.request_repaint();
            };
            let res = ai::chat_with_tools(&provider, max_tokens, &system, &history, &msg, &tools, &mut executor, &mut progress);
            // ponytail: stopping only ignores the result; the in-flight HTTP/CLI request
            // finishes in the background. Kill the CLI process if it becomes a problem.
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            match res {
                Ok(text) => {
                    let _ = tx.send(UiMsg::ChatAssistant { conv: conv_id, text });
                }
                Err(e) => {
                    let _ = tx.send(UiMsg::ChatError { conv: conv_id, text: format!("{e:#}") });
                }
            }
            egui_ctx.request_repaint();
        });
    }

    fn execute_card(&mut self, conv_id: u64, card_id: u64, ctx_egui: &egui::Context) {
        let Some(c) = self.conv_by_id(conv_id) else { return };
        let Some(card) = c.cards.iter_mut().find(|c| c.id == card_id) else { return };
        card.status = CardStatus::Running;
        let commands = card.commands.clone();
        let title = card.title.clone();
        if let CardKind::Module { filename, content } = card.kind.clone() {
            let (output, ok) = write_user_module(&filename, &content, self.lang());
            let _ = self.tx.send(UiMsg::ActionResult { conv: conv_id, card_id, output, ok });
            ctx_egui.request_repaint();
            return;
        }
        let Some(site) = self.cfg.sites.get(self.selected_site).cloned() else { return };
        let tx = self.tx.clone();
        let egui_ctx = ctx_egui.clone();
        self.log(format!("{} Action Card «{title}» ({} {})", tr("running"), commands.len(), tr("commands")));
        std::thread::spawn(move || {
            let (all, ok) = run_commands(&site, &commands);
            let _ = tx.send(UiMsg::ActionResult {
                conv: conv_id,
                card_id,
                output: scan::truncate_raw(&all, 16 * 1024),
                ok,
            });
            egui_ctx.request_repaint();
        });
    }

    // ---------------------------------------------------------------- folders

    fn load_folders(&mut self, ctx_egui: &egui::Context) {
        let Some(site) = self.site().cloned() else { return };
        self.folders_loading = true;
        let tx = self.tx.clone();
        let egui_ctx = ctx_egui.clone();
        std::thread::spawn(move || {
            let rows = read_media_folders(&site);
            let _ = tx.send(UiMsg::Folders(rows));
            egui_ctx.request_repaint();
        });
    }

    fn apply_folder_blocks(&mut self, ctx_egui: &egui::Context) {
        let Some(site) = self.site().cloned() else { return };
        // commands: 555 where block && writable; 755 where !block && !writable
        let mut cmds = Vec::new();
        for f in &self.folders {
            if f.block && f.writable {
                cmds.push(format!("chmod 555 {}/pub/media/{}", shell_q(&site.magento_root), shell_q(&f.name)));
            } else if !f.block && !f.writable {
                cmds.push(format!("chmod 755 {}/pub/media/{}", shell_q(&site.magento_root), shell_q(&f.name)));
            }
        }
        if cmds.is_empty() {
            self.toast(ctx_egui, tr("nothing to change"));
            self.folders_confirm = false;
            return;
        }
        let tx = self.tx.clone();
        let egui_ctx = ctx_egui.clone();
        std::thread::spawn(move || {
            let s = ssh::Ssh::from_profile(&site);
            let mut done = 0;
            for c in &cmds {
                if let Ok(o) = s.exec(c, 60) {
                    if o.status == 0 {
                        done += 1;
                    }
                }
            }
            let _ = tx.send(UiMsg::FoldersApplied(format!("{}: {done}/{} {}", tr("folders"), cmds.len(), tr("changed"))));
            egui_ctx.request_repaint();
        });
    }

    /// Re-labels the scans list in the current language (without re-reading the modules).
    fn relabel_rows(&mut self) {
        let selected: std::collections::HashSet<String> =
            self.rows.iter().filter(|r| r.selected).map(|r| r.id.clone()).collect();
        self.rows = build_rows(&self.registry, Some(&selected), self.lang());
    }

    fn reload_registry(&mut self) {
        self.registry = Arc::new(scan::registry());
        let selected: std::collections::HashSet<String> =
            self.rows.iter().filter(|r| r.selected).map(|r| r.id.clone()).collect();
        self.rows = build_rows(&self.registry, Some(&selected), self.lang());
        self.log(format!("{}: {} {}", tr("modules reloaded"), self.rows.len(), tr("scans")));
    }

    // ================================================================== UI

    fn ui_sidebar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(ri::LOGO).color(accent(ui)).size(20.0));
            ui.label(RichText::new("M2 Scaner").strong().size(16.0));
            ui.label(RichText::new(concat!("v", env!("CARGO_PKG_VERSION"))).weak().small());
        });
        ui.add_space(8.0);

        ui.label(RichText::new(self.tr("site.active")).weak().small());
        let site_name = self.site().map(|s| s.name.clone()).unwrap_or_else(|| self.tr("site.none").to_string());
        egui::ComboBox::from_id_salt("side-site")
            .selected_text(site_name)
            .width(ui.available_width())
            .show_ui(ui, |ui| {
                for (i, s) in self.cfg.sites.iter().enumerate() {
                    ui.selectable_value(&mut self.selected_site, i, &s.name);
                }
            });
        ui.add_space(10.0);

        let ink = ui.visuals().text_color();
        for (scr, name, key) in [
            (Screen::Scans, "scans", "nav.scans"),
            (Screen::Ip, "globe", "nav.ip"),
            (Screen::Cache, "database", "nav.cache"),
            (Screen::AiText, "sparkle", "nav.aitext"),
            (Screen::Reviews, "star", "nav.reviews"),
            (Screen::Chat, "chat", "nav.chat"),
            (Screen::Journal, "journal", "nav.journal"),
        ] {
            let selected = self.screen == scr;
            let tint = if selected { accent(ui) } else { ink };
            let btn = match icon_img(name, 17.0, tint) {
                Some(img) => egui::Button::image_and_text(img, self.tr(key)),
                None => egui::Button::new(self.tr(key)),
            }
            .selected(selected)
            .frame(true)
            .min_size(egui::vec2(ui.available_width(), 0.0));
            if ui.add(btn).clicked() {
                self.screen = scr;
            }
        }

        // The active site card is read at startup and when the site changes.
        let current = self.site().map(|s| s.name.clone()).unwrap_or_default();
        if !current.is_empty() && !self.site_info_loading && self.site_info.as_ref().map(|(n, _)| n != &current).unwrap_or(true) {
            self.refresh_site_info(ctx);
        }

        // The site card, under the menu, with spacing between them.
        ui.add_space(18.0);
        let refresh_info = site_card(ui, &current, self.site_info.as_ref().map(|(_, r)| r), self.site_info_loading);

        // Footer: theme switch + settings / help / about, icons only.
        ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let dark = self.cfg.general.theme != "light";
                let (theme_icon, tip) = if dark {
                    ("moon", self.tr("side.theme_dark"))
                } else {
                    ("sun", self.tr("side.theme_light"))
                };
                if icon_button(ui, theme_icon, 18.0, accent(ui)).on_hover_text(tip).clicked() {
                    let next = if dark { "light" } else { "dark" };
                    self.cfg.general.theme = next.into();
                    self.settings_draft.general.theme = next.into();
                    apply_theme(ctx, next);
                    let _ = self.cfg.save();
                }
                for (scr, name, key) in [
                    (Screen::Settings, "settings", "nav.settings"),
                    (Screen::Help, "help", "nav.help"),
                    (Screen::About, "about", "nav.about"),
                ] {
                    let tint = if self.screen == scr { accent(ui) } else { ink };
                    if icon_button(ui, name, 18.0, tint).on_hover_text(self.tr(key)).clicked() {
                        self.screen = scr;
                    }
                }
            });
        });
        if refresh_info && !self.site_info_loading {
            self.refresh_site_info(ctx);
        }
    }

    fn ui_scans(&mut self, ui: &mut egui::Ui, ctx_egui: &egui::Context) {
        let mut do_run = false;
        let mut do_export = false;
        let lang = self.lang();
        ui.horizontal_wrapped(|ui| {
            do_run = ui.add_enabled(!self.scanning, egui::Button::new(t(lang, "scan.run"))).clicked();
            if ui.button(t(lang, "scan.clear")).clicked() {
                self.outcomes.clear();
                self.scan_status.clear();
            }
            ui.checkbox(&mut self.keep_previous, t(lang, "scan.keep"));
            ui.separator();
            if ui.button(t(lang, "scan.reload")).clicked() {
                self.reload_registry();
            }
            do_export = !self.outcomes.is_empty() && ui.button(t(lang, "scan.export")).clicked();
            if ui.button(t(lang, "scan.reports_dir")).clicked() {
                open_path(&report::reports_dir());
            }
            if ui.button(t(lang, "scan.log_file")).clicked() {
                open_path(&self.session_log);
            }
            ui.label(RichText::new(&self.scan_status).weak());
        });
        ui.separator();

        if do_run {
            self.start_scans(ctx_egui);
        }
        if do_export {
            let site = self.site().map(|s| s.name.clone()).unwrap_or_default();
            match report::export_markdown(&site, &self.outcomes) {
                Ok(p) => {
                    self.log(format!("{}: {}", tr("report exported"), p.display()));
                    let msg = format!("{} {} {}", t(lang, "scan.exported"), ri::ARROW, p.display());
                    self.toast(ctx_egui, msg);
                }
                Err(e) => self.toast(ctx_egui, format!("export: {e:#}")),
            }
        }

        egui::SidePanel::left("scan-list").resizable(true).default_width(340.0).width_range(220.0..=400.0).show_inside(ui, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                // a single "select all" checkbox (simplified tri-state)
                let total = self.rows.len();
                let sel = self.rows.iter().filter(|r| r.selected).count();
                let mut all = sel == total && total > 0;
                if ui.checkbox(&mut all, RichText::new(t(lang, "scan.selectall")).strong()).changed() {
                    for r in &mut self.rows {
                        r.selected = all;
                    }
                }
                ui.separator();
                let mut last = String::new();
                for row in &mut self.rows {
                    if row.category != last {
                        last = row.category.clone();
                        ui.add_space(5.0);
                        ui.label(RichText::new(crate::i18n::category_label(lang, &last)).weak().small());
                    }
                    ui.horizontal(|ui| {
                        if let Some(img) = icon_img(&row.icon, 14.0, ui.visuals().weak_text_color()) {
                            ui.add(img);
                        }
                        ui.checkbox(&mut row.selected, &row.name)
                            .on_hover_text(format!("[{}] {}", row.id, row.description));
                        if !row.kind.is_empty() {
                            kind_chip(ui, lang, &row.kind);
                        }
                    });
                }
            });
        });

        let mut open_ip: Option<String> = None;
        let rain = self.scanning && self.cfg.general.matrix;
        let mut ask_fix: Option<FixAsk> = None;
        let mut load_more: Option<String> = None;
        let root_prefix = self.site().map(|s| format!("{}/", s.magento_root.trim_end_matches('/'))).unwrap_or_default();
        let mut bot_input = std::mem::take(&mut self.bot_email_input);
        let mut bot_add: Option<String> = None;
        let mut bot_remove: Option<String> = None;
        egui::CentralPanel::default().show_inside(ui, |ui| {
            let mut copy: Option<String> = None;
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                if self.outcomes.is_empty() {
                    if rain {
                        matrix_rain(ui, ui.available_rect_before_wrap());
                    } else {
                        ui.add_space(20.0);
                        ui.weak(t(lang, "scan.empty"));
                    }
                    return;
                }
                for o in &self.outcomes {
                    let worst = o.findings.iter().map(|f| f.severity).max();
                    let (badge, color) = severity_badge(worst, o.ok);
                    let kind = self.rows.iter().find(|r| r.id == o.scan_id).map(|r| r.kind.clone()).unwrap_or_default();
                    egui::CollapsingHeader::new(
                        RichText::new(format!("{badge}  {}  ·  {} {}  ·  {} ms", o.scan_name, o.findings.len(), t(lang, "scan.findings"), o.duration_ms))
                            .color(color),
                    )
                    .id_salt(&o.scan_id)
                    .default_open(worst >= Some(Severity::High) || !o.ok)
                    .show(ui, |ui| {
                        if !kind.is_empty() {
                            kind_chip(ui, lang, &kind);
                        }
                        if let Some(err) = &o.error {
                            ui.colored_label(err_color(ui), format!("{} {err}", ri::WARN));
                        }
                        for (fi, f) in o.findings.iter().enumerate() {
                            let (_, c) = severity_badge(Some(f.severity), true);
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(format!("[{}] {}", f.severity.label(), f.title)).color(c).strong());
                                if let Some(n) = self.new_marks.get(&o.scan_id).and_then(|m| m.get(fi)).filter(|n| **n > 0) {
                                    ui.label(RichText::new(format!(" {} · {n} ", t(lang, "scan.new"))).color(Color32::WHITE).background_color(accent(ui)).small().strong())
                                        .on_hover_text(t(lang, "scan.new_hint"));
                                }
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                                    if ui.small_button(t(lang, "scan.copy")).clicked() {
                                        copy = Some(format!("[{}] {}\n{}\n\n{}", f.severity.label(), f.title, f.detail, f.remediation));
                                    }
                                    if !f.actions.is_empty() && !self.fix_running {
                                        // one action → one button; several → menu
                                        let name = |a: &crate::scan::FindingAction| -> String {
                                            let l = if a.label.is_empty() { t(lang, "scan.fix") } else { a.label.as_str() };
                                            if a.all.len() > 1 { format!("{l} · {} ({})", t(lang, "scan.for_all"), a.all.len()) } else { l.to_string() }
                                        };
                                        let ink = Color32::from_rgb(10, 10, 10);
                                        if f.actions.len() == 1 {
                                            let a = &f.actions[0];
                                            let b = egui::Button::new(RichText::new(format!("{} {}", ri::TOOL, name(a))).color(ink).strong()).fill(warn_color(ui)).small();
                                            if ui.add(b).clicked() {
                                                ask_fix = Some((o.scan_id.clone(), format!("{} — {}", f.title, name(a)), a.all.clone(), a.input.clone(), a.input_kind.clone()));
                                            }
                                        } else if f.actions.iter().any(|a| a.rows.is_empty()) {
                                            // with several actions per row, the header offers only the actions
                                            // without rows (e.g. the admin URL) — not "delete all"
                                            ui.menu_button(RichText::new(format!("{} {} {}", ri::TOOL, t(lang, "scan.actions"), ri::DOWN)).color(warn_color(ui)).strong(), |ui| {
                                                for a in f.actions.iter().filter(|a| a.rows.is_empty()) {
                                                    if ui.button(name(a)).clicked() {
                                                        ask_fix = Some((o.scan_id.clone(), format!("{} — {}", f.title, name(a)), a.all.clone(), a.input.clone(), a.input_kind.clone()));
                                                        ui.close_menu();
                                                    }
                                                }
                                            });
                                        }
                                    }
                                });
                            });
                            if !f.detail.is_empty() {
                                match evidence_table(&f.detail, f.has_header) {
                                    Some((head, rows)) => {
                                        // each row's actions come aligned from the scan: (label, command, action)
                                        let acts: Vec<Vec<(String, String, usize)>> = (0..rows.len())
                                            .map(|i| {
                                                f.actions
                                                    .iter()
                                                    .enumerate()
                                                    .filter(|(_, a)| a.rows.len() == rows.len())
                                                    .filter_map(|(k, a)| {
                                                        let l = if a.label.is_empty() { t(lang, "scan.fix").to_string() } else { a.label.clone() };
                                                        a.rows[i].clone().map(|c| (l, c, k))
                                                    })
                                                    .collect()
                                            })
                                            .collect();
                                        // display: paths relative to the Magento root, so the table fits
                                        let shown: Vec<Vec<String>> = rows
                                            .iter()
                                            .map(|r| r.iter().map(|c| c.strip_prefix(root_prefix.as_str()).map(String::from).unwrap_or_else(|| c.clone())).collect())
                                            .collect();
                                        let menus: Vec<Vec<(String, String)>> = acts.iter().map(|v| v.iter().map(|(l, c, _)| (l.clone(), c.clone())).collect()).collect();
                                        let (ip, row, copied) = data_table_actions(ui, egui::Id::new((&o.scan_id, fi)), &head, &shown, &rows, &menus);
                                        if let Some(c) = copied {
                                            copy = Some(c);
                                        }
                                        if let Some(ip) = ip {
                                            open_ip = Some(ip);
                                        }
                                        // paginated module: the table has exactly as many as requested — there may be more
                                        let limit = self.scan_limits.get(&o.scan_id).copied().unwrap_or(scan::PAGE);
                                        let paged = self.registry.iter().any(|s| s.id() == o.scan_id && s.paged());
                                        if paged && rows.len() >= limit && ui.button(format!("{} (+{})", t(lang, "scan.load_more"), scan::PAGE)).clicked() {
                                            load_more = Some(o.scan_id.clone());
                                        }
                                        if let Some((r, k)) = row {
                                            if let Some((l, cmd, ai)) = acts.get(r).and_then(|v| v.get(k)) {
                                                let a = &f.actions[*ai];
                                                ask_fix = Some((o.scan_id.clone(), format!("{} — {l}", f.title), vec![cmd.clone()], a.input.clone(), a.input_kind.clone()));
                                            }
                                        }
                                    }
                                    None => {
                                        ui.add(egui::TextEdit::multiline(&mut f.detail.clone()).code_editor().desired_rows(1).desired_width(f32::INFINITY).interactive(false));
                                    }
                                }
                            }
                            if !f.remediation.is_empty() {
                                ui.label(RichText::new(format!("{} {}", ri::ARROW, f.remediation)).weak());
                            }
                        }
                        if o.scan_id == "abandoned-carts" {
                            ui.add_space(8.0);
                            bot_list_card(ui, &self.bot_emails, &mut bot_input, &mut bot_add, &mut bot_remove);
                        }
                    });
                }
                // the rain fills only the free space below the results: each
                // new result pushes it down, and at the end it disappears
                if rain {
                    matrix_rain(ui, ui.available_rect_before_wrap());
                }
            });
            if let Some(txt) = copy {
                ui.ctx().copy_text(txt);
                let msg = t(lang, "scan.copied").to_string();
                self.toast(ctx_egui, msg);
            }
        });
        self.bot_email_input = bot_input;
        if bot_add.is_some() || bot_remove.is_some() {
            let res = match (&bot_add, &bot_remove) {
                (Some(e), _) => crate::botlist::add(e).map(|_| ()),
                (_, Some(e)) => crate::botlist::remove(e),
                _ => Ok(()),
            };
            match res {
                Ok(()) => {
                    if bot_add.is_some() {
                        self.bot_email_input.clear();
                    }
                    self.bot_emails = crate::botlist::load();
                    // the table and the "Delete bot carts" button are rebuilt with the new list
                    self.rescan_after_fix = Some("abandoned-carts".into());
                }
                Err(e) => self.toast(ctx_egui, format!("{e:#}")),
            }
        }
        if let Some(ip) = open_ip {
            self.start_ip_lookup(&ip, ctx_egui);
        }
        if let Some(a) = ask_fix {
            self.fix_input.clear();
            self.fix_confirm = Some(a);
        }
        if let Some(id) = load_more {
            *self.scan_limits.entry(id.clone()).or_insert(scan::PAGE) += scan::PAGE;
            self.start_scans_ids(vec![id], true, ctx_egui);
        }
    }

    /// The confirmation window of a fix and its result.
    fn ui_fix_window(&mut self, ctx_egui: &egui::Context) {
        let lang = self.lang();
        let site = self.site().map(|s| s.name.clone()).unwrap_or_default();
        let mut run: Option<(String, Vec<String>)> = None;
        let mut close = false;
        if let Some((scan_id, title, cmds, prompt, kind)) = &self.fix_confirm {
            let needs_input = cmds.iter().any(|c| c.contains("{input}"));
            let input_ok = !needs_input || crate::scan::valid_input(kind, &self.fix_input);
            egui::Window::new(t(lang, "scan.fix_title"))
                .collapsible(false)
                .resizable(true)
                .default_width(720.0)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx_egui, |ui| {
                    ui.label(RichText::new(title).strong());
                    if needs_input {
                        ui.horizontal(|ui| {
                            ui.label(if prompt.is_empty() { t(lang, "scan.input") } else { prompt.as_str() });
                            ui.add(egui::TextEdit::singleline(&mut self.fix_input).desired_width(260.0).font(egui::TextStyle::Monospace));
                        });
                        if !input_ok {
                            let hint = if kind == "number" { t(lang, "scan.input_number") } else { t(lang, "scan.input_name") };
                            ui.label(RichText::new(hint).small().color(err_color(ui)));
                        }
                    }
                    ui.label(t(lang, "scan.fix_intro").replace("{site}", &site));
                    egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                        let mut text = cmds.join("\n").replace("{input}", &self.fix_input);
                        ui.add(egui::TextEdit::multiline(&mut text).code_editor().desired_width(f32::INFINITY).interactive(false));
                    });
                    ui.horizontal(|ui| {
                        let b = egui::Button::new(RichText::new(t(lang, "scan.fix_run")).color(Color32::from_rgb(10, 10, 10)).strong()).fill(warn_color(ui));
                        if ui.add_enabled(input_ok, b).clicked() {
                            let v = self.fix_input.clone();
                            run = Some((scan_id.clone(), cmds.iter().map(|c| c.replace("{input}", &v)).collect()));
                        }
                        if ui.button(t(lang, "ip.cancel")).clicked() {
                            close = true;
                        }
                    });
                });
        }
        if close {
            self.fix_confirm = None;
        }
        if let Some((id, cmds)) = run {
            self.fix_confirm = None;
            self.apply_fix(id, cmds, ctx_egui);
        }
        if self.fix_running {
            egui::Window::new(t(lang, "scan.fix_title")).collapsible(false).anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx_egui, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(t(lang, "scan.fix_running"));
                });
            });
        }
        let mut dismiss = false;
        let mut restore: Option<(String, std::path::PathBuf)> = None;
        if let Some((scan_id, ok, output)) = &self.fix_result {
            egui::Window::new(format!("{} — {scan_id}", t(lang, "scan.fix_title")))
                .collapsible(false)
                .resizable(true)
                .default_width(720.0)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx_egui, |ui| {
                    let (msg, c) = if *ok { (t(lang, "scan.fix_ok"), ok_color(ui)) } else { (t(lang, "scan.fix_failed"), err_color(ui)) };
                    ui.label(RichText::new(msg).color(c).strong());
                    egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                        let mut text = output.clone();
                        ui.add(egui::TextEdit::multiline(&mut text).code_editor().desired_width(f32::INFINITY).interactive(false));
                    });
                    ui.horizontal(|ui| {
                        if ui.button("OK").clicked() {
                            dismiss = true;
                        }
                        if let Some(b) = &self.fix_backup {
                            if ui.button(t(lang, "scan.restore")).on_hover_text(b.display().to_string()).clicked() {
                                restore = Some((scan_id.clone(), b.clone()));
                            }
                            if ui.small_button(t(lang, "scan.open_backups")).clicked() {
                                let _ = std::process::Command::new("xdg-open").arg(backups_dir()).spawn();
                            }
                        }
                    });
                });
        }
        if dismiss {
            self.fix_result = None;
        }
        if let Some((scan_id, path)) = restore {
            self.fix_result = None;
            self.fix_backup = None;
            if let Some(site) = self.site().cloned() {
                self.fix_running = true;
                self.log(format!("{}: {}", tr("restoring"), path.display()));
                let (tx, egui_ctx) = (self.tx.clone(), ctx_egui.clone());
                std::thread::spawn(move || {
                    let (ok, output) = match std::fs::read_to_string(&path) {
                        Ok(sql) => match ScanCtx::new(site).sql(&scan::replay_sql(&sql)) {
                            Ok(o) => (true, format!("{} {}\n{o}", tr("restored from"), path.display())),
                            Err(e) => (false, format!("{e:#}")),
                        },
                        Err(e) => (false, format!("{e}")),
                    };
                    let _ = tx.send(UiMsg::FixDone { scan_id, ok, output, backup: None });
                    egui_ctx.request_repaint();
                });
            }
        }
        if let Some(id) = self.rescan_after_fix.take() {
            if id == CACHE_JOB {
                self.cache_types = None; // the cache state is re-read
            } else {
                self.start_scans_ids(vec![id], true, ctx_egui);
            }
        }
    }

    fn refresh_cache(&mut self, ctx_egui: &egui::Context) {
        let Some(site) = self.site().cloned() else { return };
        self.cache_loading = true;
        self.cache_site = site.name.clone();
        let (tx, egui_ctx) = (self.tx.clone(), ctx_egui.clone());
        std::thread::spawn(move || {
            let _ = tx.send(UiMsg::CacheTypes(crate::cache::fetch(&site).map_err(|e| format!("{e:#}"))));
            egui_ctx.request_repaint();
        });
    }

    /// Prepares the confirmation of a cache action (the same window as for
    /// fixes: the exact commands, then run and re-read the state).
    fn ask_cache(&mut self, action: &str, ids: &[String], title: String) {
        let Some(site) = self.site().cloned() else { return };
        match crate::cache::commands(&site, action, ids) {
            Ok(cmds) => {
                self.fix_input.clear();
                self.fix_confirm = Some((CACHE_JOB.into(), title, cmds, String::new(), String::new()));
            }
            Err(e) => self.log(format!("{e:#}")),
        }
    }

    fn ui_cache(&mut self, ui: &mut egui::Ui, ctx_egui: &egui::Context) {
        let lang = self.lang();
        let site_name = self.site().map(|s| s.name.clone()).unwrap_or_default();
        if !self.cache_loading && (self.cache_types.is_none() || self.cache_site != site_name) {
            self.refresh_cache(ctx_egui);
        }
        let production = self.site_info.as_ref().and_then(|(_, r)| r.as_ref().ok()).map(|i| i.mode == "production").unwrap_or(false);
        let mut ask: Option<(&'static str, Vec<String>, String)> = None;
        let mut reload = false;

        ui.horizontal(|ui| {
            ui.heading("Cache Management");
            ui.weak(&site_name);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let ink = Color32::from_rgb(10, 10, 10);
                if ui.add(egui::Button::new(RichText::new(t(lang, "cache.flush_storage")).color(ink).strong()).fill(err_color(ui))).clicked() {
                    ask = Some(("flush_storage", Vec::new(), t(lang, "cache.flush_storage").into()));
                }
                if ui.add(egui::Button::new(RichText::new(t(lang, "cache.flush_magento")).color(ink).strong()).fill(warn_color(ui))).clicked() {
                    ask = Some(("flush_magento", Vec::new(), t(lang, "cache.flush_magento").into()));
                }
                if self.cache_loading {
                    ui.spinner();
                } else if icon_button(ui, "refresh", 16.0, ui.visuals().text_color()).on_hover_text(t(lang, "cache.reload")).clicked() {
                    reload = true;
                }
            });
        });
        ui.separator();

        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.set_max_width(1100.0);
            match &self.cache_types {
                Some(Ok(types)) => {
                    let invalidated: Vec<String> = types.iter().filter(|c| c.invalidated).map(|c| c.id.clone()).collect();
                    // actions on the selection, like the "Actions" form in Magento
                    ui.horizontal(|ui| {
                        let all = !types.is_empty() && types.iter().all(|c| self.cache_sel.contains(&c.id));
                        let mut a = all;
                        if ui.checkbox(&mut a, t(lang, "cache.select_all")).changed() {
                            self.cache_sel = if a { types.iter().map(|c| c.id.clone()).collect() } else { Default::default() };
                        }
                        egui::ComboBox::from_id_salt("cache-mass")
                            .selected_text(t(lang, &format!("cache.mass_{}", self.cache_mass)))
                            .show_ui(ui, |ui| {
                                for m in ["refresh", "enable", "disable"] {
                                    ui.selectable_value(&mut self.cache_mass, m.to_string(), t(lang, &format!("cache.mass_{m}")));
                                }
                            });
                        let sel: Vec<String> = types.iter().filter(|c| self.cache_sel.contains(&c.id)).map(|c| c.id.clone()).collect();
                        if ui.add_enabled(!sel.is_empty(), egui::Button::new(format!("{} ({})", t(lang, "cache.submit"), sel.len()))).clicked() {
                            let action: &'static str = match self.cache_mass.as_str() {
                                "enable" => "enable",
                                "disable" => "disable",
                                _ => "refresh",
                            };
                            ask = Some((action, sel.clone(), format!("{} — {}", t(lang, &format!("cache.mass_{action}")), sel.join(", "))));
                        }
                        if !invalidated.is_empty() && ui.button(format!("{} ({})", t(lang, "cache.refresh_invalidated"), invalidated.len())).clicked() {
                            ask = Some(("refresh", invalidated.clone(), t(lang, "cache.refresh_invalidated").into()));
                        }
                    });
                    ui.add_space(6.0);
                    egui::Frame::new()
                        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
                        .corner_radius(6.0)
                        .inner_margin(egui::Margin::symmetric(8, 6))
                        .show(ui, |ui| {
                            egui::Grid::new("cache-grid").striped(true).num_columns(5).spacing([14.0, 7.0]).show(ui, |ui| {
                                ui.label("");
                                for h in ["cache.col_type", "cache.col_desc", "cache.col_tags", "cache.col_status"] {
                                    ui.label(RichText::new(t(lang, h)).strong().color(accent(ui)));
                                }
                                ui.end_row();
                                for c in types {
                                    let mut on = self.cache_sel.contains(&c.id);
                                    if ui.checkbox(&mut on, "").changed() {
                                        if on {
                                            self.cache_sel.insert(c.id.clone());
                                        } else {
                                            self.cache_sel.remove(&c.id);
                                        }
                                    }
                                    ui.label(RichText::new(&c.label).strong()).on_hover_text(cache_type_help(&c.id));
                                    ui.label(&c.description);
                                    ui.label(RichText::new(&c.tags).small().color(ui.visuals().weak_text_color()));
                                    let (txt, col) = if c.invalidated {
                                        ("INVALIDATED", warn_color(ui))
                                    } else if c.enabled {
                                        ("ENABLED", ok_color(ui))
                                    } else {
                                        ("DISABLED", err_color(ui))
                                    };
                                    ui.label(RichText::new(format!(" {txt} ")).color(Color32::from_rgb(10, 10, 10)).background_color(col).small().strong());
                                    ui.end_row();
                                }
                            });
                        });
                }
                Some(Err(e)) => {
                    ui.colored_label(err_color(ui), format!("{} {e}", ri::WARN));
                }
                None => {
                    ui.spinner();
                }
            }

            // Magento's "Additional Cache Management"
            section(ui, t(lang, "cache.additional"));
            ui.horizontal_wrapped(|ui| {
                if ui.button(t(lang, "cache.flush_images")).clicked() {
                    ask = Some(("flush_images", Vec::new(), t(lang, "cache.flush_images").into()));
                }
                if ui.button(t(lang, "cache.flush_jscss")).clicked() {
                    ask = Some(("flush_jscss", Vec::new(), t(lang, "cache.flush_jscss").into()));
                }
                let r = ui.add_enabled(!production, egui::Button::new(t(lang, "cache.flush_static")));
                if production {
                    r.on_disabled_hover_text(t(lang, "cache.static_prod"));
                } else if r.clicked() {
                    ask = Some(("flush_static", Vec::new(), t(lang, "cache.flush_static").into()));
                }
            });

            // what each button does, in detail
            section(ui, t(lang, "cache.explain"));
            for (title, key) in [
                ("cache.flush_magento", "cache.help.flush_magento"),
                ("cache.flush_storage", "cache.help.flush_storage"),
                ("cache.mass_refresh", "cache.help.refresh"),
                ("cache.refresh_invalidated", "cache.help.invalidated"),
                ("cache.mass_enable", "cache.help.enable"),
                ("cache.mass_disable", "cache.help.disable"),
                ("cache.flush_images", "cache.help.images"),
                ("cache.flush_jscss", "cache.help.jscss"),
                ("cache.flush_static", "cache.help.static"),
            ] {
                help_card(ui, "database", t(lang, title), &[], t(lang, key), None);
            }
            section(ui, t(lang, "cache.types_explain"));
            let rows: Vec<Vec<String>> = CACHE_TYPES_HELP.iter().map(|(id, en)| vec![id.to_string(), tr(en).to_string()]).collect();
            data_table(ui, egui::Id::new("cache-types-help"), &[t(lang, "cache.col_type").into(), t(lang, "cache.col_impact").into()], &rows);
        });

        if reload {
            self.refresh_cache(ctx_egui);
        }
        if let Some((action, ids, title)) = ask {
            self.ask_cache(action, &ids, title);
        }
    }

    fn ui_ip(&mut self, ui: &mut egui::Ui, ctx_egui: &egui::Context) {
        let lang = self.lang();
        let site_name = self.site().map(|s| s.name.clone()).unwrap_or_default();
        if !self.ip_busy && (self.ip_blocked.is_none() || self.ip_blocked_site != site_name) {
            self.refresh_blocked(ctx_egui);
        }
        let blocked: Vec<String> = match &self.ip_blocked {
            Some(Ok(v)) => v.clone(),
            _ => Vec::new(),
        };
        let mut lookup: Option<String> = None;
        let mut ask: Option<(String, bool)> = None;
        let mut confirm: Option<(String, bool)> = None;
        let mut cancel = false;
        let (mut ask_update, mut do_update) = (false, false);
        let stale: Vec<&'static str> = match &self.htaccess_stale {
            Some((s, v)) if *s == site_name => v.clone(),
            _ => Vec::new(),
        };

        // --- search
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let resp = ui.add(egui::TextEdit::singleline(&mut self.ip_input).hint_text(t(lang, "ip.hint")).desired_width(320.0).font(egui::TextStyle::Monospace));
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let b = match icon_img("scans", 15.0, ui.visuals().text_color()) {
                Some(img) => egui::Button::image_and_text(img, t(lang, "ip.scan")),
                None => egui::Button::new(t(lang, "ip.scan")),
            };
            if ui.add_enabled(!self.ip_loading, b).clicked() || enter {
                lookup = Some(self.ip_input.trim().to_string());
            }
            if self.ip_loading {
                ui.spinner();
                ui.weak(t(lang, "ip.scanning"));
            }
        });
        ui.label(RichText::new(format!("{} {site_name}", t(lang, "ip.activity"))).weak().small());
        ui.separator();

        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            // --- managed .htaccess sections in an older form: reported, updated only on confirmation
            if !stale.is_empty() {
                let sections = stale.join(", ");
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.colored_label(warn_color(ui), format!("{} {}", ri::WARN, t(lang, "ip.stale_notice").replace("{sections}", &sections)));
                    if self.ip_busy {
                        ui.spinner();
                    } else if self.htaccess_confirm {
                        ui.label(t(lang, "ip.confirm_stale").replace("{sections}", &sections).replace("{site}", &site_name));
                        ui.horizontal(|ui| {
                            if ui.button(t(lang, "ip.yes")).clicked() {
                                do_update = true;
                            }
                            if ui.button(t(lang, "ip.cancel")).clicked() {
                                self.htaccess_confirm = false;
                            }
                        });
                    } else {
                        let b = egui::Button::new(RichText::new(t(lang, "ip.stale_update")).color(Color32::from_rgb(10, 10, 10)).strong()).fill(warn_color(ui));
                        if ui.add(b).clicked() {
                            ask_update = true;
                        }
                    }
                });
                ui.add_space(6.0);
            }
            if let Some(e) = &self.ip_error {
                ui.colored_label(err_color(ui), format!("{} {e}", ri::WARN));
            }
            let ip = self.ip_current.clone();
            if !ip.is_empty() {
                // --- header: IP, block state, actions
                ui.horizontal(|ui| {
                    ui.heading(RichText::new(&ip).monospace());
                    let is_blocked = blocked.contains(&ip);
                    if is_blocked {
                        ui.label(RichText::new(t(lang, "ip.blocked_badge")).color(err_color(ui)).strong());
                    } else {
                        ui.weak(t(lang, "ip.not_blocked"));
                    }
                    if self.ip_busy {
                        ui.spinner();
                        ui.weak(t(lang, "ip.applying"));
                    } else if matches!(self.ip_blocked, Some(Ok(_))) {
                        let (label, fill) = if is_blocked { (t(lang, "ip.unblock"), ok_color(ui)) } else { (t(lang, "ip.block"), err_color(ui)) };
                        if ui.add(egui::Button::new(RichText::new(label).color(Color32::from_rgb(10, 10, 10)).strong()).fill(fill)).clicked() {
                            ask = Some((ip.clone(), !is_blocked));
                        }
                    }
                });
                if let Some((cip, block)) = &self.ip_confirm {
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        let key = if *block { "ip.confirm_block" } else { "ip.confirm_unblock" };
                        ui.label(t(lang, key).replace("{ip}", cip).replace("{site}", &site_name));
                        ui.horizontal(|ui| {
                            if ui.button(t(lang, "ip.yes")).clicked() {
                                confirm = Some((cip.clone(), *block));
                            }
                            if ui.button(t(lang, "ip.cancel")).clicked() {
                                cancel = true;
                            }
                        });
                    });
                }
                ui.label(RichText::new(t(lang, "ip.cache_note")).weak().small());
                ui.add_space(6.0);

                // --- where it comes from
                match &self.ip_geo {
                    Some(Ok(g)) => {
                        section(ui, t(lang, "ip.geo"));
                        let loc = [g.city.as_str(), g.region.as_str(), g.country.as_str()].iter().filter(|x| !x.is_empty()).cloned().collect::<Vec<_>>().join(", ");
                        let rows = vec![
                            vec![t(lang, "ip.host").to_string(), g.hostname.clone()],
                            vec![t(lang, "ip.location").to_string(), loc],
                            vec![t(lang, "ip.network").to_string(), g.org.clone()],
                            vec![t(lang, "ip.tz").to_string(), g.timezone.clone()],
                        ];
                        data_table(ui, egui::Id::new("ip-geo"), &[], &rows);
                    }
                    Some(Err(e)) => {
                        ui.colored_label(warn_color(ui), format!("{}: {e}", t(lang, "ip.geo")));
                    }
                    None => {}
                }

                // --- activity
                match &self.ip_report {
                    Some(Ok(r)) if r.total == 0 => {
                        ui.add_space(6.0);
                        ui.weak(t(lang, "ip.none"));
                    }
                    Some(Ok(r)) => {
                        ui.add_space(6.0);
                        let mut sum = vec![
                            vec![t(lang, "ip.total").to_string(), r.total.to_string()],
                            vec![t(lang, "ip.first").to_string(), r.first.clone()],
                            vec![t(lang, "ip.last").to_string(), r.last.clone()],
                        ];
                        if r.truncated {
                            sum.push(vec![String::new(), t(lang, "ip.truncated").to_string()]);
                        }
                        section(ui, &format!("{} {site_name}", t(lang, "ip.activity")));
                        data_table(ui, egui::Id::new("ip-sum"), &[], &sum);
                        let counts = |v: &Vec<(String, usize)>| v.iter().map(|(k, n)| vec![k.clone(), n.to_string()]).collect::<Vec<_>>();
                        let count_h = t(lang, "ip.count").to_string();
                        if !r.flags.is_empty() {
                            section(ui, t(lang, "ip.flags"));
                            data_table(ui, egui::Id::new("ip-flags"), &[t(lang, "col.category").to_string(), count_h.clone()], &counts(&r.flags));
                        }
                        ui.columns(3, |cols| {
                            section(&mut cols[0], t(lang, "ip.domains"));
                            data_table(&mut cols[0], egui::Id::new("ip-dom"), &[t(lang, "col.domain").to_string(), count_h.clone()], &counts(&r.domains));
                            section(&mut cols[1], t(lang, "ip.statuses"));
                            data_table(&mut cols[1], egui::Id::new("ip-st"), &[t(lang, "col.status").to_string(), count_h.clone()], &counts(&r.statuses));
                            section(&mut cols[2], t(lang, "ip.methods"));
                            data_table(&mut cols[2], egui::Id::new("ip-met"), &[t(lang, "col.method").to_string(), count_h.clone()], &counts(&r.methods));
                        });
                        section(ui, t(lang, "ip.paths"));
                        data_table(ui, egui::Id::new("ip-paths"), &[t(lang, "col.path").to_string(), count_h.clone()], &counts(&r.paths));
                        section(ui, t(lang, "ip.agents"));
                        data_table(ui, egui::Id::new("ip-ua"), &[t(lang, "col.agent").to_string(), count_h.clone()], &counts(&r.agents));
                        section(ui, t(lang, "ip.recent"));
                        let rows: Vec<Vec<String>> = r.recent.iter().map(|q| vec![q.ts.clone(), q.domain.clone(), q.method.clone(), q.path.clone(), q.status.clone()]).collect();
                        data_table(
                            ui,
                            egui::Id::new("ip-recent"),
                            &[t(lang, "col.time"), t(lang, "col.domain"), t(lang, "col.method"), t(lang, "col.path"), t(lang, "col.status")].map(String::from),
                            &rows,
                        );
                    }
                    Some(Err(e)) => {
                        ui.colored_label(err_color(ui), format!("{} {e}", ri::WARN));
                    }
                    None => {}
                }
            }

            // --- the blocked IPs list
            ui.add_space(12.0);
            section(ui, &format!("{} {site_name}", t(lang, "ip.blocked_list")));
            match &self.ip_blocked {
                Some(Ok(v)) if v.is_empty() => {
                    ui.weak(t(lang, "ip.blocked_none"));
                }
                Some(Ok(v)) => {
                    for b in v {
                        ui.horizontal(|ui| {
                            if ui.link(RichText::new(b).monospace()).on_hover_text(t(lang, "ip.open")).clicked() {
                                lookup = Some(b.clone());
                            }
                            if !self.ip_busy && ui.small_button(t(lang, "ip.unblock")).clicked() {
                                ask = Some((b.clone(), false));
                            }
                        });
                    }
                }
                Some(Err(e)) => {
                    ui.colored_label(err_color(ui), e);
                }
                None => {
                    ui.spinner();
                }
            }
            if self.ip_loading && self.cfg.general.matrix {
                ui.add_space(8.0);
                matrix_rain(ui, ui.available_rect_before_wrap());
            }
        });

        if ask_update {
            self.htaccess_confirm = true;
        }
        if do_update {
            self.htaccess_confirm = false;
            self.apply_htaccess_update(ctx_egui);
        }
        if let Some(a) = ask {
            self.ip_confirm = Some(a);
        }
        if cancel {
            self.ip_confirm = None;
        }
        if let Some((ip, block)) = confirm {
            self.ip_confirm = None;
            self.apply_ip_block(ip, block, ctx_egui);
        }
        if let Some(ip) = lookup {
            self.start_ip_lookup(&ip, ctx_egui);
        }
    }

    fn ui_chat(&mut self, ui: &mut egui::Ui, ctx_egui: &egui::Context) {
        let lang = self.lang();
        let mut fetch_for: Option<String> = None;
        let mut approve: Option<(u64, u64)> = None;
        let mut reject: Option<(u64, u64)> = None;
        let mut rename: Option<usize> = None;
        let mut delete: Option<usize> = None;
        let mut export: Option<usize> = None;
        let mut move_to: Option<(usize, String)> = None;

        // --- the conversations list
        // --- projects (folders) + conversations, as in WPA
        let mut new_in_project: Option<String> = None;
        let mut new_project = false;
        let mut rename_project: Option<String> = None;
        let mut delete_project: Option<String> = None;
        egui::SidePanel::left("conv-list").resizable(true).default_width(200.0).show_inside(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(t(lang, "proj.title")).weak().small());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if icon_button(ui, "folder-add", 15.0, ui.visuals().text_color()).on_hover_text(t(lang, "proj.new")).clicked() {
                        new_project = true;
                    }
                    if icon_button(ui, "chat-new", 15.0, accent(ui)).on_hover_text(t(lang, "chat.new")).clicked() {
                        new_in_project = Some(self.convs[self.active_conv].project.clone());
                    }
                });
            });
            ui.separator();
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                // the groups: the projects from the store, then "no project" at the end
                let mut groups: Vec<String> = self.store.projects.clone();
                groups.push(String::new());
                let ink = ui.visuals().text_color();
                for proj in groups {
                    let is_none = proj.is_empty();
                    // the project header
                    let editing = self.renaming_project.as_ref().map(|(old, _)| *old == proj).unwrap_or(false);
                    if editing && !is_none {
                        let mut commit = false;
                        if let Some((_, buf)) = self.renaming_project.as_mut() {
                            let resp = ui.text_edit_singleline(buf);
                            commit = resp.lost_focus();
                        }
                        if commit {
                            if let Some((old, buf)) = self.renaming_project.take() {
                                let newname = buf.trim().to_string();
                                if !newname.is_empty() && newname != old && self.store.rename_project(&old, &newname) {
                                    for c in &mut self.convs {
                                        if c.project == old {
                                            c.project = newname.clone();
                                        }
                                    }
                                    self.persist();
                                }
                            }
                        }
                    } else {
                        ui.horizontal(|ui| {
                            if let Some(img) = icon_img("folder", 14.0, ink) {
                                ui.add(img);
                            }
                            let label = if is_none { t(lang, "proj.none").to_string() } else { proj.clone() };
                            ui.label(RichText::new(label).strong().small());
                            if !is_none {
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    ui.menu_button(ri::MORE, |ui| {
                                        if ui.button(t(lang, "chat.new")).clicked() {
                                            new_in_project = Some(proj.clone());
                                            ui.close_menu();
                                        }
                                        if ui.button(t(lang, "proj.rename")).clicked() {
                                            rename_project = Some(proj.clone());
                                            ui.close_menu();
                                        }
                                        if ui.button(RichText::new(t(lang, "proj.delete")).color(err_color(ui))).clicked() {
                                            delete_project = Some(proj.clone());
                                            ui.close_menu();
                                        }
                                    });
                                });
                            }
                        });
                    }
                    // the group's conversations
                    for i in 0..self.convs.len() {
                        if self.convs[i].project != proj {
                            continue;
                        }
                        let name = if self.convs[i].name.is_empty() {
                            t(lang, "chat.new").trim_start_matches("+ ").to_string()
                        } else {
                            self.convs[i].name.clone()
                        };
                        let editing = self.renaming.as_ref().map(|(id, _)| *id == self.convs[i].id).unwrap_or(false);
                        if editing {
                            let mut commit = false;
                            if let Some((_, buf)) = self.renaming.as_mut() {
                                let resp = ui.text_edit_singleline(buf);
                                commit = resp.lost_focus();
                            }
                            if commit {
                                if let Some((id, buf)) = self.renaming.take() {
                                    if let Some(c) = self.convs.iter_mut().find(|c| c.id == id) {
                                        c.name = buf.trim().to_string();
                                    }
                                    self.persist();
                                }
                            }
                            continue;
                        }
                        ui.horizontal(|ui| {
                            ui.add_space(14.0);
                            if ui.selectable_label(self.active_conv == i, truncate(&name, 22)).clicked() {
                                self.active_conv = i;
                            }
                            ui.menu_button(ri::MORE, |ui| {
                                if ui.button(t(lang, "chat.rename")).clicked() {
                                    rename = Some(i);
                                    ui.close_menu();
                                }
                                ui.menu_button(t(lang, "chat.move"), |ui| {
                                    let targets: Vec<String> = self.store.projects.clone();
                                    for tgt in targets {
                                        if tgt != proj && ui.button(&tgt).clicked() {
                                            move_to = Some((i, tgt.clone()));
                                            ui.close_menu();
                                        }
                                    }
                                    if !is_none && ui.button(t(lang, "proj.none")).clicked() {
                                        move_to = Some((i, String::new()));
                                        ui.close_menu();
                                    }
                                });
                                if ui.button(tr("Export (Markdown)")).clicked() {
                                    export = Some(i);
                                    ui.close_menu();
                                }
                                if ui.button(RichText::new(t(lang, "chat.delete")).color(err_color(ui))).clicked() {
                                    delete = Some(i);
                                    ui.close_menu();
                                }
                            });
                        });
                    }
                    ui.add_space(4.0);
                }
            });
        });

        // --- provider/model selector
        egui::TopBottomPanel::top("chat-top").show_inside(ui, |ui| {
            ui.add_space(3.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(t(lang, "chat.provider"));
                let names: Vec<String> = self.cfg.ai.providers.keys().cloned().collect();
                let current = self.cfg.ai.default_provider.clone();
                egui::ComboBox::from_id_salt("chat-prov").selected_text(if current.is_empty() { "—".into() } else { current }).width(150.0).show_ui(ui, |ui| {
                    for n in &names {
                        let is_cli = self.cfg.ai.providers.get(n).map(|p| p.is_cli()).unwrap_or(false);
                        let label = if is_cli { format!("{n}  (CLI)") } else { n.clone() };
                        if ui.selectable_label(&self.cfg.ai.default_provider == n, label).clicked() {
                            self.cfg.ai.default_provider = n.clone();
                        }
                    }
                });
                let active = self.cfg.ai.default_provider.clone();
                if !active.is_empty() {
                    ui.label(t(lang, "chat.model"));
                    let free_only = self.cfg.ai.providers.get(&active).map(|p| p.free_only).unwrap_or(false);
                    let models = filter_free(self.cached_models(&active), free_only);
                    let shown = self.cfg.ai.providers.get(&active).map(|p| if p.model.is_empty() { "—".into() } else { p.model.clone() }).unwrap_or_default();
                    egui::ComboBox::from_id_salt("chat-model").selected_text(shown).width(200.0).show_ui(ui, |ui| {
                        if models.is_empty() {
                            ui.weak(ri::REFRESH);
                        }
                        for m in &models {
                            let label = if m.id.is_empty() { "—".to_string() } else { m.id.clone() };
                            let sel = self.cfg.ai.providers.get(&active).map(|p| p.model == m.id).unwrap_or(false);
                            if ui.selectable_label(sel, label).clicked() {
                                if let Some(p) = self.cfg.ai.providers.get_mut(&active) {
                                    p.model = m.id.clone();
                                    if !m.efforts.contains(&p.effort) {
                                        p.effort.clear();
                                    }
                                }
                            }
                        }
                    });
                    let cur_model = self.cfg.ai.providers.get(&active).map(|p| p.model.clone()).unwrap_or_default();
                    let efforts = models.iter().find(|m| m.id == cur_model).map(|m| m.efforts.clone()).unwrap_or_default();
                    if !efforts.is_empty() {
                        let shown = self.cfg.ai.providers.get(&active).map(|p| if p.effort.is_empty() { tr("effort").into() } else { p.effort.clone() }).unwrap_or_default();
                        egui::ComboBox::from_id_salt("chat-eff").selected_text(shown).show_ui(ui, |ui| {
                            if ui.button("—").clicked() {
                                if let Some(p) = self.cfg.ai.providers.get_mut(&active) { p.effort.clear(); }
                            }
                            for e in &efforts {
                                if ui.button(e).clicked() {
                                    if let Some(p) = self.cfg.ai.providers.get_mut(&active) { p.effort = e.clone(); }
                                }
                            }
                        });
                    }
                    if self.models_loading.as_deref() == Some(active.as_str()) {
                        ui.spinner();
                    } else if ui.small_button(ri::REFRESH).clicked() {
                        fetch_for = Some(active.clone());
                    }
                    // login state for the CLI
                    if let Some(st) = self.cli_status.get(&active) {
                        ui.label(RichText::new(st).weak().small());
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button(tr("Export chat")).on_hover_text(tr("Saves the conversation as Markdown in the reports folder")).clicked() {
                            export = Some(self.active_conv);
                        }
                        if ui.small_button(ri::SAVE).clicked() {
                            self.settings_draft = self.cfg.clone();
                            match self.cfg.save() {
                                Ok(()) => { let m = t(lang, "chat.default_saved").to_string(); self.toast(ctx_egui, m); }
                                Err(e) => self.toast(ctx_egui, format!("{e:#}")),
                            }
                        }
                    });
                }
            });
            ui.add_space(3.0);
        });

        if let Some(n) = &fetch_for {
            self.check_cli_status(n, ctx_egui);
        }

        // --- input at the bottom
        let is_cli = self.cfg.ai.active().map(|(_, p)| p.is_cli()).unwrap_or(false);
        let busy = self.convs[self.active_conv].busy;
        let status = self.convs[self.active_conv].status.clone();
        egui::TopBottomPanel::bottom("chat-in").resizable(false).show_inside(ui, |ui| {
            ui.add_space(4.0);
            if is_cli {
                ui.label(RichText::new(t(lang, "chat.cli_note")).weak().small());
            }
            if !status.is_empty() {
                ui.horizontal(|ui| { ui.spinner(); ui.label(RichText::new(&status).weak().italics()); });
            }
            let mut send = false;
            let mut stop = false;
            ui.horizontal(|ui| {
                let edit = egui::TextEdit::multiline(&mut self.chat_input).hint_text(t(lang, "chat.hint")).desired_rows(2).desired_width(ui.available_width() - 110.0);
                let resp = ui.add(edit);
                let key = resp.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter) && i.modifiers.ctrl);
                // Same place, two states: Send → Stop while it waits for the answer.
                let (icon, label, fill) = if busy {
                    ("stop", t(lang, "chat.stop"), err_color(ui))
                } else {
                    ("send", t(lang, "chat.send"), accent(ui))
                };
                let ink = Color32::from_rgb(10, 10, 10);
                let text = RichText::new(label).color(ink).strong();
                let b = match icon_img(icon, 16.0, ink) {
                    Some(img) => egui::Button::image_and_text(img, text),
                    None => egui::Button::new(text),
                };
                let clicked = ui.add(b.fill(fill).min_size(egui::vec2(96.0, 34.0))).clicked();
                if busy {
                    stop = clicked;
                } else {
                    send = key || clicked;
                }
            });
            ui.add_space(4.0);
            if stop {
                let c = &mut self.convs[self.active_conv];
                c.cancel.store(true, Ordering::Relaxed);
                c.busy = false;
                c.status.clear();
                c.push("assistant", t(lang, "chat.cancelled").to_string(), String::new());
                self.persist();
            } else if send {
                self.send_chat(ctx_egui);
            }
        });

        // --- messages
        let conv_id = self.convs[self.active_conv].id;
        let mut quick: Option<usize> = None;
        let mut chat_ip: Option<String> = None;
        egui::CentralPanel::default().show_inside(ui, |ui| {
            let mut copy: Option<String> = None;
            egui::ScrollArea::vertical().auto_shrink([false, false]).stick_to_bottom(true).show(ui, |ui| {
                let c = &self.convs[self.active_conv];
                if c.history.is_empty() && c.cards.is_empty() {
                    quick = welcome_cards(ui, lang);
                }
                for (hi, (role, text)) in c.history.iter().enumerate() {
                    let color = if role == "user" { accent(ui) } else { ok_color(ui) };
                    let (icon, who, by, at) = c.header(hi, lang);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("{icon} {who}")).color(color).strong());
                        if !by.is_empty() {
                            ui.label(RichText::new(format!("[{by}]")).weak().small());
                        }
                        if !at.is_empty() {
                            ui.label(RichText::new(at).weak().small());
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                            if icon_button(ui, "copy", 14.0, ui.visuals().weak_text_color()).on_hover_text(t(lang, "scan.copy")).clicked() {
                                copy = Some(text.clone());
                            }
                        });
                    });
                    if let Some(ip) = rich_text(ui, egui::Id::new(("msg", conv_id, hi)), text) {
                        chat_ip = Some(ip);
                    }
                    ui.add_space(8.0);
                }
                for card in &c.cards {
                    if card.status == CardStatus::Rejected {
                        continue;
                    }
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        ui.label(RichText::new(format!("{} {}", ri::TOOL, card.title)).strong().color(warn_color(ui)));
                        ui.label(&card.rationale);
                        match &card.kind {
                            CardKind::Shell => {
                                for cmd in &card.commands {
                                    ui.monospace(format!("$ {cmd}"));
                                }
                            }
                            CardKind::Module { filename, content } => {
                                ui.monospace(filename);
                                ui.add(egui::TextEdit::multiline(&mut content.clone()).code_editor().desired_width(f32::INFINITY).interactive(false));
                            }
                        }
                        match card.status {
                            CardStatus::Pending => {
                                ui.horizontal(|ui| {
                                    if ui.button(RichText::new(t(lang, "chat.approve")).color(ok_color(ui))).clicked() {
                                        approve = Some((conv_id, card.id));
                                    }
                                    if ui.button(t(lang, "chat.reject")).clicked() {
                                        reject = Some((conv_id, card.id));
                                    }
                                });
                            }
                            CardStatus::Running => { ui.spinner(); }
                            CardStatus::Executed => {
                                ui.label(RichText::new(ri::CHECK).weak());
                                if !card.output.is_empty() {
                                    ui.add(egui::TextEdit::multiline(&mut card.output.clone()).code_editor().desired_width(f32::INFINITY).interactive(false));
                                }
                            }
                            CardStatus::Rejected => {}
                        }
                    });
                    ui.add_space(8.0);
                }
            });
            if let Some(txt) = copy {
                ui.ctx().copy_text(txt);
                let m = t(lang, "scan.copied").to_string();
                self.toast(ctx_egui, m);
            }
        });

        // --- apply the collected actions (outside the borrows)
        if let Some(ip) = chat_ip {
            self.start_ip_lookup(&ip, ctx_egui);
        }
        if let Some(i) = quick {
            if let Some(a) = crate::quick_actions::all().get(i) {
                self.chat_input = crate::i18n::tr_in(lang, a.prompt).to_string();
                self.send_chat(ctx_egui);
            }
        }
        if let Some(n) = fetch_for {
            self.settings_draft = self.cfg.clone();
            self.start_fetch_models(&n, ctx_egui);
        }
        if let Some((cv, cd)) = approve {
            self.execute_card(cv, cd, ctx_egui);
        }
        if let Some((cv, cd)) = reject {
            if let Some(c) = self.conv_by_id(cv) {
                if let Some(card) = c.cards.iter_mut().find(|c| c.id == cd) {
                    card.status = CardStatus::Rejected;
                }
            }
        }
        if let Some(i) = rename {
            self.renaming = Some((self.convs[i].id, self.convs[i].name.clone()));
        }
        if let Some((i, proj)) = move_to {
            self.convs[i].project = proj;
            self.persist();
        }
        if let Some(i) = export {
            match self.convs.get(i).map(export_chat) {
                Some(Ok(path)) => {
                    self.log(format!("{}: {}", tr("chat exported"), path.display()));
                    self.toast(ctx_egui, format!("{} {}", ri::CHECK, tr("chat exported")));
                    open_path(&path);
                }
                Some(Err(e)) => self.toast(ctx_egui, format!("{e:#}")),
                None => {}
            }
        }
        if let Some(i) = delete {
            self.convs.remove(i);
            if self.convs.is_empty() {
                self.new_conversation("");
            }
            self.active_conv = self.active_conv.min(self.convs.len() - 1);
            self.persist();
        }
        if let Some(p) = new_in_project {
            self.new_conversation(&p);
        }
        if new_project {
            // unique name "New project N", then goes straight into rename
            let base = t(lang, "proj.new").to_string();
            let mut name = base.clone();
            let mut k = 1;
            while self.store.projects.contains(&name) {
                k += 1;
                name = format!("{base} {k}");
            }
            self.store.ensure_project(&name);
            self.renaming_project = Some((name.clone(), name));
            self.persist();
        }
        if let Some(p) = rename_project {
            self.renaming_project = Some((p.clone(), p));
        }
        if let Some(p) = delete_project {
            self.store.delete_project(&p);
            for c in &mut self.convs {
                if c.project == p {
                    c.project.clear();
                }
            }
            self.persist();
        }
    }

    fn ui_journal(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang();
        ui.horizontal(|ui| {
            ui.label(format!("{} · {}", t(lang, "journal.session"), self.session_log.display()));
            if ui.button(t(lang, "journal.open")).clicked() {
                open_path(&report::logs_dir());
            }
            if ui.button(t(lang, "journal.clear")).clicked() {
                self.journal.clear();
            }
        });
        ui.separator();
        egui::ScrollArea::vertical().auto_shrink([false, false]).stick_to_bottom(true).show(ui, |ui| {
            for line in &self.journal {
                ui.monospace(line);
            }
        });
    }

    fn ui_help(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang();
        ui.horizontal(|ui| {
            for (k, key) in [(0u8, "help.tab_pages"), (1, "help.tab_modules"), (2, "help.tab_build")] {
                ui.selectable_value(&mut self.help_tab, k, RichText::new(t(lang, key)).size(15.0));
            }
        });
        ui.separator();
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.set_max_width(980.0);
            match self.help_tab {
                0 => {
                    for (icon, title, key) in [
                        ("scans", "nav.scans", "help.page.scans"),
                        ("globe", "nav.ip", "help.page.ip"),
                        ("sparkle", "nav.aitext", "help.page.aitext"),
                        ("star", "nav.reviews", "help.page.reviews"),
                        ("chat", "nav.chat", "help.page.chat"),
                        ("journal", "nav.journal", "help.page.journal"),
                        ("settings", "nav.settings", "help.page.settings"),
                    ] {
                        help_card(ui, icon, t(lang, title), &[], t(lang, key), None);
                    }
                }
                1 => {
                    ui.label(RichText::new(t(lang, "help.intro")).size(13.5).color(ui.visuals().weak_text_color()));
                    let mut last = String::new();
                    for row in &self.rows {
                        if row.category != last {
                            last = row.category.clone();
                            ui.add_space(10.0);
                            ui.label(RichText::new(crate::i18n::category_label(lang, &last)).size(17.0).strong().color(accent(ui)));
                        }
                        let help = if row.help.is_empty() { None } else { Some(row.help.as_str()) };
                        help_card(ui, &row.icon, &row.name, &[format!("v{}", row.version), row.id.clone(), row.kind.clone()], &row.description, help);
                    }
                }
                _ => {
                    help_text(ui, t(lang, "help.build_intro"));
                    help_text(ui, t(lang, "help.build_how"));
                    help_text(ui, t(lang, "help.build_tr"));
                    section(ui, t(lang, "help.fields"));
                    let rows: Vec<Vec<String>> = MODULE_FIELDS.iter().map(|(f, en)| vec![f.to_string(), tr(en).to_string()]).collect();
                    data_table(ui, egui::Id::new("help-fields"), &[tr("Field").into(), tr("What it does").into()], &rows);
                    section(ui, t(lang, "help.example"));
                    let mut ex = tr(MODULE_EXAMPLE).to_string();
                    ui.add(egui::TextEdit::multiline(&mut ex).code_editor().desired_width(f32::INFINITY).interactive(false));
                }
            }
        });
    }

    fn ui_about(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang();
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.add_space(10.0);
            ui.label(RichText::new(ri::LOGO).color(accent(ui)).size(48.0));
            ui.heading("SMCstylus M2 Scaner");
            ui.label(RichText::new(concat!("v", env!("CARGO_PKG_VERSION"), " · Rust + egui")).weak());
            ui.add_space(8.0);
            ui.label(t(lang, "about.tagline"));
            ui.add_space(10.0);
            egui::Grid::new("about-grid").num_columns(2).spacing([16.0, 6.0]).show(ui, |ui| {
                ui.label(RichText::new(t(lang, "about.author")).weak());
                ui.label("Mihai Calin SIMION");
                ui.end_row();
                ui.label(RichText::new("Email").weak());
                ui.monospace("simion.mihai.calin@gmail.com");
                ui.end_row();
                ui.label(RichText::new("Web").weak());
                ui.hyperlink("https://smcstylus.com");
                ui.end_row();
                ui.label(RichText::new(t(lang, "about.license")).weak());
                ui.label("Proprietary");
                ui.end_row();
            });
            ui.add_space(12.0);
            ui.label(RichText::new(format!("{} {}", self.rows.len(), t(lang, "about.scans"))).weak());

            ui.add_space(16.0);
            ui.separator();
            ui.add_space(6.0);
            ui.label(RichText::new(t(lang, "about.credits")).strong());
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("{}:", t(lang, "about.icons"))).weak());
                ui.hyperlink_to("Remix Icon", "https://remixicon.com");
                ui.label(RichText::new("· Apache 2.0").weak().small());
            });
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("{}:", t(lang, "about.built"))).weak());
                ui.hyperlink_to("egui", "https://github.com/emilk/egui");
                ui.label("·");
                ui.label("Rust");
            });
        });
    }

    fn ui_settings(&mut self, ui: &mut egui::Ui, ctx_egui: &egui::Context) {
        let lang = self.lang();
        ui.horizontal(|ui| {
            for (cat, key) in [(SetCat::Sites, "set.cat.sites"), (SetCat::Ai, "set.cat.ai"), (SetCat::Folders, "set.cat.folders"), (SetCat::General, "set.cat.general")] {
                if ui.selectable_label(self.set_cat == cat, t(lang, key)).clicked() {
                    self.set_cat = cat;
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button(RichText::new(t(lang, "set.save")).strong()).clicked() {
                    match self.settings_draft.save() {
                        Ok(()) => {
                            self.cfg = self.settings_draft.clone();
                            apply_theme(ctx_egui, &self.cfg.general.theme);
                            let m = t(lang, "set.saved").to_string();
                            self.toast(ctx_egui, m);
                        }
                        Err(e) => self.toast(ctx_egui, format!("{}: {e:#}", t(lang, "set.save_err"))),
                    }
                }
                if ui.button(t(lang, "set.cancel")).clicked() {
                    self.settings_draft = self.cfg.clone();
                }
            });
        });
        ui.separator();
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| match self.set_cat {
            SetCat::Sites => self.ui_set_sites(ui),
            SetCat::Ai => self.ui_set_ai(ui, ctx_egui),
            SetCat::Folders => self.ui_set_folders(ui, ctx_egui),
            SetCat::General => self.ui_set_general(ui, ctx_egui),
        });
    }

    fn ui_set_sites(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang();
        let hosts = self.ssh_hosts.clone();
        let tests = self.site_test.clone();
        let testing = self.site_testing.clone();
        let mut test_site: Option<SiteProfile> = None;
        let mut remove: Option<usize> = None;
        for (i, site) in self.settings_draft.sites.iter_mut().enumerate() {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                egui::Grid::new(format!("site-{i}")).num_columns(2).min_col_width(150.0).show(ui, |ui| {
                    ui.label(t(lang, "set.site.name"));
                    ui.text_edit_singleline(&mut site.name);
                    ui.end_row();
                    ui.label(t(lang, "set.site.host"));
                    ui.horizontal(|ui| {
                        // dropdown from ~/.ssh/config; picking writes the alias into the field
                        let picked = hosts.iter().find(|h| h.alias == site.host);
                        let shown = picked
                            .map(|h| h.alias.clone())
                            .unwrap_or_else(|| t(lang, "set.site.host_manual").to_string());
                        egui::ComboBox::from_id_salt(format!("sshhost-{i}"))
                            .selected_text(shown)
                            .width(200.0)
                            .show_ui(ui, |ui| {
                                if hosts.is_empty() {
                                    ui.weak(t(lang, "set.site.host_pick"));
                                }
                                for h in &hosts {
                                    if ui.selectable_label(site.host == h.alias, crate::sshconfig::describe(h)).clicked() {
                                        site.host = h.alias.clone();
                                    }
                                }
                            });
                        ui.add(egui::TextEdit::singleline(&mut site.host).hint_text(t(lang, "set.site.host_hint")).desired_width(220.0));
                    });
                    ui.end_row();
                    if let Some(h) = hosts.iter().find(|h| h.alias == site.host) {
                        ui.label("");
                        ui.label(RichText::new(format!("{}: {}", t(lang, "set.site.resolved"), crate::sshconfig::describe(h))).weak().small());
                        ui.end_row();
                    }
                    ui.label(t(lang, "set.site.root"));
                    ui.text_edit_singleline(&mut site.magento_root);
                    ui.end_row();
                    ui.label(t(lang, "set.site.php"));
                    ui.text_edit_singleline(&mut site.php_bin);
                    ui.end_row();
                    ui.label(t(lang, "set.site.domlogs"));
                    let mut d = site.domlogs.clone().unwrap_or_default();
                    ui.text_edit_singleline(&mut d);
                    site.domlogs = if d.is_empty() { None } else { Some(d) };
                    ui.end_row();
                    ui.label(t(lang, "set.site.sql_host"));
                    let mut sh = site.sql_host.clone().unwrap_or_default();
                    ui.text_edit_singleline(&mut sh);
                    site.sql_host = if sh.is_empty() { None } else { Some(sh) };
                    ui.end_row();
                    ui.label(t(lang, "set.site.key"));
                    let mut idf = site.identity_file.clone().unwrap_or_default();
                    ui.text_edit_singleline(&mut idf);
                    site.identity_file = if idf.is_empty() { None } else { Some(idf) };
                    ui.end_row();
                });
                ui.label(RichText::new(t(lang, "set.site.key_hint")).weak().small());
                ui.label(RichText::new(t(lang, "set.site.sql_host_hint")).weak().small());
                ui.horizontal(|ui| {
                    if testing.as_deref() == Some(site.name.as_str()) {
                        ui.spinner();
                        ui.weak(t(lang, "set.site.testing"));
                    } else {
                        let b = match icon_img("server", 15.0, ui.visuals().text_color()) {
                            Some(img) => egui::Button::image_and_text(img, t(lang, "set.site.test")),
                            None => egui::Button::new(t(lang, "set.site.test")),
                        };
                        if ui.add(b).clicked() {
                            test_site = Some(site.clone());
                        }
                    }
                    if ui.button(RichText::new(t(lang, "set.site.del")).color(err_color(ui))).clicked() {
                        remove = Some(i);
                    }
                });
                if let Some((_, report)) = tests.get(&site.name) {
                    for line in report.lines() {
                        let color = if line.starts_with(ri::CHECK) {
                            ok_color(ui)
                        } else if line.starts_with(ri::CLOSE) {
                            err_color(ui)
                        } else {
                            warn_color(ui)
                        };
                        ui.label(RichText::new(line).color(color).monospace().small());
                    }
                }
            });
            ui.add_space(6.0);
        }
        if let Some(i) = remove {
            self.settings_draft.sites.remove(i);
        }
        if let Some(site) = test_site {
            self.start_site_test(site, ui.ctx());
        }
        ui.horizontal(|ui| {
            if icon_button(ui, "refresh", 16.0, ui.visuals().text_color()).on_hover_text("~/.ssh/config").clicked() {
                self.ssh_hosts = crate::sshconfig::list_hosts();
            }
            ui.weak(format!("{} ~/.ssh/config: {}", t(lang, "set.site.host_pick"), self.ssh_hosts.len()));
        });
        if ui.button(t(lang, "set.site.add")).clicked() {
            self.settings_draft.sites.push(SiteProfile {
                name: tr("new-site").into(),
                host: String::new(),
                port: None,
                identity_file: None,
                magento_root: "/home/user/public_html".into(),
                php_bin: "php".into(),
                domlogs: None,
                sql_host: None,
            });
        }
    }

    fn ui_set_ai(&mut self, ui: &mut egui::Ui, ctx_egui: &egui::Context) {
        let lang = self.lang();
        ui.horizontal(|ui| {
            ui.label(t(lang, "set.ai.default_provider"));
            let current = self.settings_draft.ai.default_provider.clone();
            egui::ComboBox::from_id_salt("def-prov").selected_text(if current.is_empty() { "—".into() } else { current }).show_ui(ui, |ui| {
                let names: Vec<String> = self.settings_draft.ai.providers.keys().cloned().collect();
                for n in names {
                    ui.selectable_value(&mut self.settings_draft.ai.default_provider, n.clone(), &n);
                }
            });
            ui.label(t(lang, "set.gen.maxtok"));
            ui.add(egui::DragValue::new(&mut self.settings_draft.ai.max_tokens).range(256..=64000));
        });
        ui.add_space(6.0);

        let mut remove: Option<String> = None;
        let mut fetch_for: Option<String> = None;
        let mut detect_for: Option<String> = None;
        let names: Vec<String> = self.settings_draft.ai.providers.keys().cloned().collect();
        for name in names {
            let free_only = self.settings_draft.ai.providers.get(&name).map(|p| p.free_only).unwrap_or(false);
            let known = filter_free(self.cached_models(&name), free_only);
            let loading = self.models_loading.as_deref() == Some(name.as_str());
            let status = self.models_status.get(&name).cloned().unwrap_or_default();
            let cli_state = self.cli_status.get(&name).cloned();
            self.check_cli_status(&name, ctx_egui);
            let candidates = self.cli_candidates.get(&name).cloned().unwrap_or_default();
            let detecting = self.cli_detecting.as_deref() == Some(name.as_str());
            let p = self.settings_draft.ai.providers.get_mut(&name).unwrap();
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.label(RichText::new(&name).strong());
                let entry = crate::catalog::by_id(&p.provider);
                let auth = entry.map(|e| e.auth);
                egui::Grid::new(format!("prov-{name}")).num_columns(2).min_col_width(150.0).show(ui, |ui| {
                    ui.label(t(lang, "set.ai.service"));
                    let cur = crate::catalog::by_id(&p.provider).map(|e| tr(&e.name).to_string()).unwrap_or_else(|| if p.provider.is_empty() { "—".into() } else { p.provider.clone() });
                    egui::ComboBox::from_id_salt(format!("cat-{name}")).selected_text(cur).width(320.0).show_ui(ui, |ui| {
                        for e in crate::catalog::catalog() {
                            if ui.selectable_label(p.provider == e.id, tr(&e.name)).clicked() {
                                p.provider = e.id.clone();
                                p.base_url = e.default_endpoint.clone();
                                if e.auth == crate::catalog::Auth::Cli {
                                    p.command = e.command.clone();
                                    p.api_key.clear();
                                } else {
                                    p.command.clear();
                                }
                                p.model.clear();
                                p.effort.clear();
                            }
                        }
                    });
                    ui.end_row();

                    // authentication method (as in WPA)
                    ui.label(t(lang, "set.ai.method"));
                    ui.horizontal(|ui| match auth {
                        Some(crate::catalog::Auth::Cli) => {
                            ui.label(RichText::new(t(lang, "set.ai.method.cli")).color(accent(ui)));
                            if let Some(st) = &cli_state {
                                ui.label(RichText::new(st).weak().small());
                            }
                        }
                        Some(crate::catalog::Auth::None) => {
                            ui.label(RichText::new(t(lang, "set.ai.method.auto")).weak());
                        }
                        _ => {
                            ui.label(RichText::new(t(lang, "set.ai.method.key")).color(accent(ui)));
                        }
                    });
                    ui.end_row();

                    match auth {
                        Some(crate::catalog::Auth::Cli) => {
                            ui.label(t(lang, "set.ai.command"));
                            ui.horizontal(|ui| {
                                ui.add(egui::TextEdit::singleline(&mut p.command).hint_text(t(lang, "set.ai.command_hint")).desired_width(260.0));
                                if detecting {
                                    ui.spinner();
                                    ui.weak(t(lang, "set.ai.detecting"));
                                } else {
                                    let b = match icon_img("detect", 15.0, ui.visuals().text_color()) {
                                        Some(img) => egui::Button::image_and_text(img, t(lang, "set.ai.detect")),
                                        None => egui::Button::new(t(lang, "set.ai.detect")),
                                    };
                                    if ui.add(b).clicked() {
                                        detect_for = Some(name.clone());
                                    }
                                }
                            });
                            ui.end_row();
                            if !candidates.is_empty() {
                                ui.label("");
                                let shown = candidates
                                    .iter()
                                    .find(|c| c.path.to_string_lossy() == p.command)
                                    .map(|c| c.path.to_string_lossy().to_string())
                                    .unwrap_or_else(|| format!("{} {}", candidates.len(), t(lang, "set.ai.found")));
                                egui::ComboBox::from_id_salt(format!("clipick-{name}"))
                                    .selected_text(shown)
                                    .width(420.0)
                                    .show_ui(ui, |ui| {
                                        for c in &candidates {
                                            let label = match &c.version {
                                                Some(v) => format!("{}   —   {v}", c.path.display()),
                                                None => c.path.display().to_string(),
                                            };
                                            if ui.selectable_label(p.command == c.path.to_string_lossy(), label).clicked() {
                                                p.command = c.path.to_string_lossy().to_string();
                                            }
                                        }
                                    });
                                ui.end_row();
                            } else if self_detected_empty(&name, &self.cli_candidates) {
                                ui.label("");
                                ui.label(RichText::new(t(lang, "set.ai.detected_none")).weak().small());
                                ui.end_row();
                            }
                        }
                        Some(crate::catalog::Auth::None) => {}
                        _ => {
                            ui.label("API key");
                            ui.add(egui::TextEdit::singleline(&mut p.api_key).password(true).hint_text("env:OPENROUTER_API_KEY"));
                            ui.end_row();
                            ui.label(t(lang, "set.ai.baseurl"));
                            ui.text_edit_singleline(&mut p.base_url);
                            ui.end_row();
                        }
                    }

                    ui.label(t(lang, "set.ai.model"));
                    ui.horizontal(|ui| {
                        let shown = if p.model.is_empty() { "—".to_string() } else { p.model.clone() };
                        egui::ComboBox::from_id_salt(format!("m-{name}")).selected_text(shown).width(240.0).show_ui(ui, |ui| {
                            if known.is_empty() {
                                ui.weak(t(lang, "set.ai.list_models"));
                            }
                            for m in &known {
                                let label = if m.id.is_empty() { "—".to_string() } else { m.id.clone() };
                                if ui.selectable_label(p.model == m.id, label).clicked() {
                                    p.model = m.id.clone();
                                    if !m.efforts.contains(&p.effort) {
                                        p.effort.clear();
                                    }
                                }
                            }
                        });
                        if loading {
                            ui.spinner();
                        } else if ui.button(t(lang, "set.ai.list_models")).clicked() {
                            fetch_for = Some(name.clone());
                        }
                    });
                    ui.end_row();

                    // "free models only" — relevant only for endpoints with a
                    // key (OpenRouter etc.), not for CLIs or Anthropic.
                    if matches!(auth, Some(crate::catalog::Auth::ApiKey)) {
                        ui.label("");
                        ui.checkbox(&mut p.free_only, t(lang, "set.ai.free_only"));
                        ui.end_row();
                    }

                    let efforts = known.iter().find(|m| m.id == p.model).map(|m| m.efforts.clone()).unwrap_or_default();
                    if !efforts.is_empty() {
                        ui.label(t(lang, "set.ai.effort"));
                        let shown = if p.effort.is_empty() { "—".to_string() } else { p.effort.clone() };
                        egui::ComboBox::from_id_salt(format!("e-{name}")).selected_text(shown).show_ui(ui, |ui| {
                            if ui.selectable_label(p.effort.is_empty(), "—").clicked() {
                                p.effort.clear();
                            }
                            for e in &efforts {
                                if ui.selectable_label(&p.effort == e, e).clicked() {
                                    p.effort = e.clone();
                                }
                            }
                        });
                        ui.end_row();
                    }
                });
                if !status.is_empty() {
                    ui.label(RichText::new(&status).weak().small());
                }
                if ui.button(RichText::new(t(lang, "set.ai.del")).color(err_color(ui))).clicked() {
                    remove = Some(name.clone());
                }
            });
            ui.add_space(6.0);
        }
        if let Some(n) = remove {
            self.settings_draft.ai.providers.remove(&n);
        }
        if let Some(n) = fetch_for {
            self.start_fetch_models(&n, ctx_egui);
        }
        if let Some(n) = detect_for {
            self.start_cli_detect(&n, ctx_egui);
        }
        if ui.button(t(lang, "set.ai.add")).clicked() {
            let base = "provider";
            let mut k = 1;
            let mut name = base.to_string();
            while self.settings_draft.ai.providers.contains_key(&name) {
                k += 1;
                name = format!("{base}{k}");
            }
            self.settings_draft.ai.providers.insert(name, ProviderConfig::default());
        }
    }

    fn ui_set_folders(&mut self, ui: &mut egui::Ui, ctx_egui: &egui::Context) {
        let lang = self.lang();
        ui.label(RichText::new(t(lang, "set.folders.intro")).weak());
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if self.folders_loading {
                ui.spinner();
            } else if ui.button(t(lang, "set.folders.load")).clicked() {
                self.load_folders(ctx_egui);
            }
        });
        ui.add_space(6.0);
        for f in &mut self.folders {
            ui.horizontal(|ui| {
                ui.checkbox(&mut f.block, "");
                ui.monospace(format!("pub/media/{}", f.name));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if f.writable {
                        ui.label(RichText::new(t(lang, "set.folders.writable")).color(ok_color(ui)).small());
                    } else {
                        ui.label(RichText::new(t(lang, "set.folders.blocked")).color(err_color(ui)).small());
                    }
                    ui.weak(format!("{} {}", f.files, t(lang, "set.folders.files")));
                });
            });
        }
        if !self.folders.is_empty() {
            ui.add_space(8.0);
            if self.folders_confirm {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("?").color(warn_color(ui)));
                    if ui.button(RichText::new(t(lang, "chat.approve")).color(ok_color(ui))).clicked() {
                        self.apply_folder_blocks(ctx_egui);
                    }
                    if ui.button(t(lang, "chat.reject")).clicked() {
                        self.folders_confirm = false;
                    }
                });
            } else if ui.button(RichText::new(t(lang, "set.folders.apply")).strong()).clicked() {
                self.folders_confirm = true;
            }
        }
    }

    fn ui_set_general(&mut self, ui: &mut egui::Ui, ctx_egui: &egui::Context) {
        let lang = self.lang();
        egui::Grid::new("gen").num_columns(2).min_col_width(150.0).spacing([16.0, 8.0]).show(ui, |ui| {
            ui.label(t(lang, "set.gen.lang"));
            {
                let mut l = self.settings_draft.general.lang;
                let shown = match l { Lang::Ro => "Română", Lang::En => "English" };
                egui::ComboBox::from_id_salt("gen-lang").selected_text(shown).width(160.0).show_ui(ui, |ui| {
                    ui.selectable_value(&mut l, Lang::Ro, "Română");
                    ui.selectable_value(&mut l, Lang::En, "English");
                });
                if l != self.settings_draft.general.lang {
                    self.settings_draft.general.lang = l;
                    self.cfg.general.lang = l;
                    let _ = self.cfg.save();
                    self.relabel_rows();
                }
            }
            ui.end_row();
            ui.label(t(lang, "set.gen.theme"));
            ui.horizontal(|ui| {
                let mut th = self.settings_draft.general.theme.clone();
                ui.selectable_value(&mut th, "dark".into(), format!("{} Dark", ri::MOON));
                ui.selectable_value(&mut th, "light".into(), format!("{} Light", ri::SUN));
                if th != self.settings_draft.general.theme {
                    self.settings_draft.general.theme = th.clone();
                    self.cfg.general.theme = th.clone();
                    apply_theme(ctx_egui, &th);
                    let _ = self.cfg.save();
                }
            });
            ui.end_row();
            ui.label(t(lang, "set.gen.matrix"));
            ui.horizontal(|ui| {
                let mut on = self.cfg.general.matrix;
                if ui.checkbox(&mut on, "").changed() {
                    self.cfg.general.matrix = on;
                    self.settings_draft.general.matrix = on;
                    let _ = self.cfg.save();
                }
                ui.label(RichText::new(t(lang, "set.gen.matrix_hint")).weak().small());
            });
            ui.end_row();
            ui.label(t(lang, "set.gen.timer"));
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(t(lang, "set.gen.timer_every"));
                    ui.add(egui::DragValue::new(&mut self.cfg.general.auto_scan_hours).range(1..=168).suffix(" h"));
                    let site = self.site().map(|s| s.name.clone()).unwrap_or_default();
                    if ui.button(t(lang, "set.gen.timer_install")).on_hover_text(format!("SMCstylus-m2-scaner --scan {site}")).clicked() {
                        let _ = self.cfg.save();
                        self.timer_status = match crate::headless::install_timer(&site, self.cfg.general.auto_scan_hours) {
                            Ok(s) => s,
                            Err(e) => format!("{e:#}"),
                        };
                    }
                    if ui.button(t(lang, "set.gen.timer_remove")).clicked() {
                        self.timer_status = match crate::headless::remove_timer() {
                            Ok(s) => s,
                            Err(e) => format!("{e:#}"),
                        };
                    }
                });
                ui.label(RichText::new(&self.timer_status).weak().small());
                if let Some((site, hours)) = self.legacy_timer.clone() {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(t(lang, "set.gen.timer_legacy").replace("{site}", &site).replace("{hours}", &hours.to_string())).color(warn_color(ui)).small());
                        if ui.button(t(lang, "set.gen.timer_move")).clicked() {
                            self.timer_status = match crate::headless::move_legacy_timer() {
                                Ok(s) => {
                                    self.legacy_timer = None;
                                    self.cfg.general.auto_scan_hours = hours;
                                    s
                                }
                                Err(e) => format!("{e:#}"),
                            };
                        }
                    });
                }
                ui.label(RichText::new(t(lang, "set.gen.timer_hint")).weak().small());
            });
            ui.end_row();
            ui.label(t(lang, "set.gen.maxtok"));
            ui.add(egui::DragValue::new(&mut self.settings_draft.ai.max_tokens).range(256..=64000));
            ui.end_row();
        });
    }

    fn ui_toast(&mut self, ctx: &egui::Context) {
        let Some((msg, until)) = self.toast.clone() else { return };
        let now = ctx.input(|i| i.time);
        if now > until {
            self.toast = None;
            return;
        }
        egui::Area::new("toast".into()).anchor(egui::Align2::RIGHT_TOP, [-16.0, 48.0]).show(ctx, |ui| {
            egui::Frame::popup(ui.style()).fill(accent_soft(ui)).show(ui, |ui| {
                ui.label(RichText::new(msg).color(ok_color(ui)).strong());
            });
        });
        ctx.request_repaint_after(std::time::Duration::from_millis(200));
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        crate::i18n::set_current(self.lang());
        self.drain_messages(ctx);
        self.refresh_models_if_stale(ctx);

        // the sidebar has its own background, distinct from the main panel
        let side_fill = if ctx.style().visuals.dark_mode { Color32::from_rgb(0x0b, 0x0b, 0x0b) } else { Color32::from_rgb(0xD5, 0xDA, 0xE2) };
        egui::SidePanel::left("sidebar")
            .resizable(false)
            .exact_width(190.0)
            .frame(egui::Frame::side_top_panel(&ctx.style()).fill(side_fill))
            .show(ctx, |ui| self.ui_sidebar(ui, ctx));
        let screen = self.screen;
        egui::CentralPanel::default().show(ctx, |ui| match screen {
            Screen::Scans => self.ui_scans(ui, ctx),
            Screen::Chat => self.ui_chat(ui, ctx),
            Screen::Journal => self.ui_journal(ui),
            Screen::Ip => self.ui_ip(ui, ctx),
            Screen::Cache => self.ui_cache(ui, ctx),
            Screen::AiText => {
                // Disjoint fields: the page is mutable, the profile and the site card are read-only.
                let lang = self.cfg.general.lang;
                let site = self.cfg.sites.get(self.selected_site);
                let info = self
                    .site_info
                    .as_ref()
                    .filter(|(n, _)| site.is_some_and(|s| &s.name == n))
                    .and_then(|(_, r)| r.as_ref().ok());
                self.aitext.ui(ui, ctx, site, info, lang)
            }
            Screen::Reviews => {
                let lang = self.cfg.general.lang;
                let site = self.cfg.sites.get(self.selected_site);
                let info = self
                    .site_info
                    .as_ref()
                    .filter(|(n, _)| site.is_some_and(|s| &s.name == n))
                    .and_then(|(_, r)| r.as_ref().ok());
                self.reviews.ui(ui, ctx, site, info, lang)
            }
            Screen::Help => self.ui_help(ui),
            Screen::About => self.ui_about(ui),
            Screen::Settings => self.ui_settings(ui, ctx),
        });
        // the confirmation/result window for fixes and cache actions
        self.ui_fix_window(ctx);
        self.ui_toast(ctx);

        let busy = self.scanning || self.convs.iter().any(|c| c.busy) || self.folders_loading || self.models_loading.is_some();
        if busy {
            ctx.request_repaint_after(std::time::Duration::from_millis(250));
        }
    }
}

// --------------------------------------------------------------- executor

struct AppToolExecutor {
    sctx: ScanCtx,
    registry: Arc<Vec<Box<dyn Scan>>>,
    tx: Sender<UiMsg>,
    egui: egui::Context,
    conv: u64,
    cancel: Arc<std::sync::atomic::AtomicBool>,
}

impl ToolExecutor for AppToolExecutor {
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    fn execute(&mut self, name: &str, args: &Value) -> String {
        match name {
            "list_scans" => {
                let list: Vec<Value> = self
                    .registry
                    .iter()
                    .map(|s| serde_json::json!({"id": s.id(), "name": s.name_in(self.sctx.lang), "category": s.category(), "kind": s.kind(), "description": s.description_in(self.sctx.lang)}))
                    .collect();
                serde_json::to_string(&list).unwrap_or_default()
            }
            "run_scan" => {
                let id = args["id"].as_str().unwrap_or("");
                match self.registry.iter().find(|s| s.id() == id) {
                    Some(s) => {
                        let outcome = s.run(&self.sctx);
                        let brief = serde_json::json!({"scan": outcome.scan_id, "ok": outcome.ok, "error": outcome.error, "findings": outcome.findings});
                        let _ = self.tx.send(UiMsg::ScanDone(outcome));
                        self.egui.request_repaint();
                        scan::truncate_raw(&brief.to_string(), 24 * 1024)
                    }
                    None => format!("{} «{id}» — {}", tr("unknown scan"), tr("use list_scans")),
                }
            }
            "remote_read" => {
                let cmd = args["command"].as_str().unwrap_or("");
                match ssh::assert_read_only(cmd) {
                    Err(e) => format!("{}: {e:#}. {}", tr("REFUSED"), tr("For changes use propose_fix.")),
                    // from the Magento root: relative paths (app/etc, var/log) work as in the documentation
                    Ok(()) => match self.sctx.ssh.exec(&format!("cd {} 2>/dev/null; {cmd}", scan::shell_single_quote(&self.sctx.site.magento_root)), 90) {
                        Ok(o) => scan::truncate_raw(&format!("{}{}[exit {}]", o.stdout, o.stderr, o.status), 16 * 1024),
                        Err(e) => format!("{}: {e:#}", tr("ssh error")),
                    },
                }
            }
            "db_query" => {
                let sql = args["sql"].as_str().unwrap_or("");
                match ssh::assert_select_only(sql) {
                    Err(e) => format!("{}: {e:#}", tr("REFUSED")),
                    Ok(()) => match self.sctx.sql(sql) {
                        Ok(o) => scan::truncate_raw(&o, 16 * 1024),
                        Err(e) => format!("{}: {e:#}", tr("mysql error")),
                    },
                }
            }
            "propose_fix" => {
                let title = args["title"].as_str().unwrap_or(tr("(untitled)")).to_string();
                let commands: Vec<String> = args["commands"].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect()).unwrap_or_default();
                let rationale = args["rationale"].as_str().unwrap_or("").to_string();
                if commands.is_empty() {
                    tr("REFUSED: the command list is empty").into()
                } else {
                    let card = ActionCard {
                        id: CARD_SEQ.fetch_add(1, Ordering::Relaxed),
                        kind: CardKind::Shell,
                        title: title.clone(),
                        commands,
                        rationale,
                        status: CardStatus::Pending,
                        output: String::new(),
                    };
                    if self.cancel.load(Ordering::Relaxed) {
                        return tr("the request was stopped by the user").into();
                    }
                    let _ = self.tx.send(UiMsg::ActionCard { conv: self.conv, card });
                    self.egui.request_repaint();
                    format!("Action Card «{title}» {}", tr("created. Execution awaits the user's approval."))
                }
            }
            "write_module" => {
                let filename = args["filename"].as_str().unwrap_or("").to_string();
                let content = args["content"].as_str().unwrap_or("").to_string();
                match validate_module(&filename, &content) {
                    Err(e) => e,
                    Ok(id) => {
                        let card = ActionCard {
                            id: CARD_SEQ.fetch_add(1, Ordering::Relaxed),
                            kind: CardKind::Module { filename: filename.clone(), content },
                            title: format!("{}: {id}", t(self.sctx.lang, "card.module_title")),
                            commands: Vec::new(),
                            rationale: t(self.sctx.lang, "card.module_why").replace("{file}", &filename),
                            status: CardStatus::Pending,
                            output: String::new(),
                        };
                        if self.cancel.load(Ordering::Relaxed) {
                            return tr("the request was stopped by the user").into();
                        }
                        let _ = self.tx.send(UiMsg::ActionCard { conv: self.conv, card });
                        self.egui.request_repaint();
                        format!("{} «{id}» {}", tr("The module"), tr("was PROPOSED, not written. The user decides."))
                    }
                }
            }
            other => format!("{} «{other}»", tr("unknown tool")),
        }
    }
}

fn validate_module(filename: &str, content: &str) -> Result<String, String> {
    if filename.is_empty() || !filename.ends_with(".toml") || filename.contains('/') || filename.contains('\\') || filename.contains("..") {
        return Err(tr("REFUSED: the name must be a plain .toml file, without paths").into());
    }
    // The loader would treat "<id>.<xx>.toml" as a translation, not as a module: the card would
    // describe something other than what gets loaded (it would overwrite another module's texts).
    if scan::module::translation_file(filename).is_some() {
        return Err(tr("REFUSED: the name has the form of a translation file (<id>.<lang>.toml)").into());
    }
    match toml::from_str::<scan::module::ModuleDef>(content) {
        Err(e) => Err(format!("{}: {e}", tr("invalid TOML, nothing was proposed"))),
        Ok(def) if def.script.is_some() == def.sql.is_some() => Err(tr("REFUSED: the module must have exactly one of [script] and sql").into()),
        Ok(def) if filename != format!("{}.toml", def.id) => Err(format!("{} «{}.toml» {}", tr("REFUSED: the file must be named"), def.id, tr("after the id"))),
        // "New module" must really be new: any id already loaded (shipped,
        // native or previously written to disk) would be silently replaced.
        Ok(def) if scan::registry().iter().any(|s| s.id() == def.id) => Err(format!("{} «{}» {}", tr("REFUSED:"), def.id, tr("already exists; choose another id"))),
        Ok(def) => Ok(def.id),
    }
}

fn write_user_module(filename: &str, content: &str, lang: Lang) -> (String, bool) {
    if let Err(e) = validate_module(filename, content) {
        return (e, false);
    }
    let dir = crate::config::config_dir().join("modules");
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return (format!("{}: {e}", tr("cannot create the modules folder")), false);
    }
    let path = dir.join(filename);
    // create_new: do not overwrite a file that appeared between the proposal and the approval
    let res = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, content.as_bytes()));
    match res {
        Ok(()) => (t(lang, "card.module_written").replace("{path}", &path.display().to_string()), true),
        Err(e) => (format!("{}: {e}", t(lang, "card.write_failed")), false),
    }
}

// ------------------------------------------------------------------ helpers

fn build_rows(registry: &[Box<dyn Scan>], keep: Option<&std::collections::HashSet<String>>, lang: Lang) -> Vec<ScanRow> {
    let mut rows = registry
        .iter()
        .map(|s| ScanRow {
            id: s.id().to_string(),
            name: s.name_in(lang).to_string(),
            description: s.description_in(lang).to_string(),
            category: s.category().to_string(),
            kind: s.kind().to_string(),
            help: s.help_in(lang).to_string(),
            version: s.version().to_string(),
            icon: s.icon().to_string(),
            selected: keep.map(|k| k.is_empty() || k.contains(s.id())).unwrap_or(true),
        })
        .collect::<Vec<_>>();
    // grouped by category, so each category's title appears only once
    rows.sort_by(|a, b| a.category.cmp(&b.category).then(a.name.cmp(&b.name)));
    rows
}

/// Runs the commands one by one over SSH; stops at the first one that fails.
/// Runs the commands (Action Cards) one by one over SSH, whole, exactly as
/// approved; stops at the first one that fails.
fn run_commands(site: &SiteProfile, commands: &[String]) -> (String, bool) {
    let s = ssh::Ssh::from_profile(site);
    let mut all = String::new();
    let mut ok = true;
    for cmd in commands {
        all.push_str(&format!("$ {cmd}\n"));
        match s.exec(cmd, 300) {
            Ok(o) => {
                all.push_str(&o.stdout);
                if !o.stderr.is_empty() {
                    all.push_str(&o.stderr);
                }
                if o.status != 0 {
                    ok = false;
                    all.push_str(&format!("[exit {}]\n", o.status));
                    break;
                }
            }
            Err(e) => {
                ok = false;
                all.push_str(&format!("[{}: {e:#}]\n", tr("error")));
                break;
            }
        }
    }
    (all, ok)
}

/// The table and the condition of an `UPDATE t SET … WHERE c` / `DELETE FROM t WHERE c`,
/// for the backup taken before it.
fn sql_backup_target(q: &str) -> Option<(String, String)> {
    let lower = q.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("update ") {
        r
    } else {
        lower.strip_prefix("delete from ")?
    };
    let table_len = rest.find(char::is_whitespace)?;
    let start = q.len() - rest.len();
    let table = q[start..start + table_len].to_string();
    // the first WHERE: the statement's own (the condition's subqueries come after it)
    let w = lower.find(" where ")?;
    Some((table, q[w + 7..].trim().to_string()))
}

/// The folder of the backups made before SQL fixes.
fn backups_dir() -> std::path::PathBuf {
    crate::config::data_dir().join("backups")
}

/// Runs a fix defined by a module. The steps (lines) can be:
/// - `SQL: …` — on the database; before any UPDATE/DELETE the
///   affected rows are saved (mysqldump REPLACE) — without a backup, the step does not run;
/// - `BOTEMAIL: <email>` — local: adds the email to the own bot list;
/// - `BLOCKIP: <ip>` — adds the IP to the blocked list in .htaccess (all
///   IPs of a fix are written once, at the end);
/// - anything else — shell command.
///
/// Returns (the output, success, the backup file).
fn run_fix(site: &SiteProfile, commands: &[String]) -> (String, bool, Option<std::path::PathBuf>) {
    let s = ssh::Ssh::from_profile(site);
    let db = ScanCtx::new(site.clone());
    let mut all = String::new();
    let mut backup = String::new();
    let mut block: Vec<String> = Vec::new();
    let mut routes: Vec<String> = Vec::new();
    let mut unroutes: Vec<String> = Vec::new();
    let mut ok = true;
    for step in commands.iter().flat_map(|c| c.lines()).map(str::trim).filter(|l| !l.is_empty()) {
        all.push_str(&format!("$ {step}\n"));
        if let Some(ip) = step.strip_prefix("BLOCKIP: ") {
            match crate::ipscan::parse_ip(ip) {
                Some(a) => block.push(a.to_string()),
                None => {
                    ok = false;
                    all.push_str(&format!("[{}: {ip}]\n", tr("invalid IP")));
                    break;
                }
            }
            continue;
        }
        if let Some(e) = step.strip_prefix("BOTEMAIL: ") {
            match crate::botlist::add(e) {
                Ok(true) => all.push_str(&format!("[{}]\n", tr("added to the bot list"))),
                Ok(false) => all.push_str(&format!("[{}]\n", tr("already in the bot list"))),
                Err(err) => {
                    ok = false;
                    all.push_str(&format!("[{err:#}]\n"));
                    break;
                }
            }
            continue;
        }
        if let Some(r) = step.strip_prefix("UNBLOCKROUTE: ") {
            if crate::ipscan::valid_route(r) {
                unroutes.push(r.to_string());
            } else {
                ok = false;
                all.push_str(&format!("[{}: {r}]\n", tr("invalid route")));
                break;
            }
            continue;
        }
        if let Some(r) = step.strip_prefix("BLOCKROUTE: ") {
            if crate::ipscan::valid_route(r) {
                routes.push(r.to_string());
            } else {
                ok = false;
                all.push_str(&format!("[{}: {r}]\n", tr("invalid route")));
                break;
            }
            continue;
        }
        if let Some(q) = step.strip_prefix("SQL: ") {
            if let Some((table, cond)) = sql_backup_target(q) {
                match db.dump_where(&table, &cond) {
                    Ok(d) => {
                        let n = d.lines().filter(|l| l.starts_with("REPLACE")).count();
                        all.push_str(&format!("[{}: {n} {}]\n", tr("backup"), tr("rows")));
                        backup.push_str(&format!("-- {q}\n{d}\n"));
                    }
                    Err(e) => {
                        ok = false;
                        all.push_str(&format!("[{}: {e:#}]\n", tr("backup failed — the step did not run")));
                        break;
                    }
                }
            }
            match db.sql(q) {
                Ok(out) => all.push_str(&out),
                Err(e) => {
                    ok = false;
                    all.push_str(&format!("[{}: {e:#}]\n", tr("error")));
                    break;
                }
            }
            continue;
        }
        // the Magento steps (setup:di:compile, static-content:deploy) can take minutes
        match s.exec(step, 1800) {
            Ok(o) => {
                all.push_str(&o.stdout);
                if !o.stderr.is_empty() {
                    all.push_str(&o.stderr);
                }
                if o.status != 0 {
                    ok = false;
                    all.push_str(&format!("[exit {}]\n", o.status));
                    break;
                }
            }
            Err(e) => {
                ok = false;
                all.push_str(&format!("[{}: {e:#}]\n", tr("error")));
                break;
            }
        }
    }
    if ok && !block.is_empty() {
        let res = crate::ipscan::blocked(site).and_then(|mut cur| {
            for ip in &block {
                if !cur.contains(ip) {
                    cur.push(ip.clone());
                }
            }
            crate::ipscan::set_blocked(site, &cur)
        });
        match res {
            Ok(info) => all.push_str(&format!("[{} {}: {info}]\n", block.len(), tr("IPs blocked"))),
            Err(e) => {
                ok = false;
                all.push_str(&format!("[{}: {e:#}]\n", tr("blocking failed")));
            }
        }
    }
    if ok && (!routes.is_empty() || !unroutes.is_empty()) {
        let res = crate::ipscan::blocked_routes(site).and_then(|mut cur| {
            cur.retain(|r| !unroutes.contains(r));
            for r in &routes {
                if !cur.contains(r) {
                    cur.push(r.clone());
                }
            }
            crate::ipscan::set_blocked_routes(site, &cur)
        });
        match res {
            Ok(info) => all.push_str(&format!(
                "[{} {}, {} {}: {info}]\n",
                routes.len(),
                tr("routes blocked"),
                unroutes.len(),
                tr("unblocked")
            )),
            Err(e) => {
                ok = false;
                all.push_str(&format!("[{}: {e:#}]\n", tr("route blocking failed")));
            }
        }
    }
    let path = (!backup.is_empty()).then(|| {
        let p = backups_dir().join(format!("{}-{}.sql", chrono::Local::now().format("%Y%m%d-%H%M%S"), site.name));
        // 700/600: the backup contains rows from the database (emails, sessions)
        let saved = crate::report::private_write(&p, backup.as_bytes());
        match saved {
            Ok(()) => Some(p),
            Err(e) => {
                all.push_str(&format!("[{}: {e}]\n", tr("cannot save the backup locally")));
                None
            }
        }
    });
    (all, ok, path.flatten())
}

/// The steps of the connection test. It stops at the first failed one and puts ssh's
/// raw error in the report — it is the only one that says WHY (e.g. «Permission
/// denied (publickey)» = the key is no longer accepted by the server).
fn run_site_test(site: &SiteProfile, lang: Lang) -> (bool, String) {
    let ssh = ssh::Ssh::from_profile(site);
    let mut out = String::new();
    let mut ok = true;
    let step = |label: &str, res: Result<(bool, String), String>, out: &mut String| -> bool {
        match res {
            Ok((true, info)) => {
                out.push_str(&format!("{} {label}{}\n", ri::CHECK, if info.is_empty() { String::new() } else { format!(" — {info}") }));
                true
            }
            Ok((false, info)) => {
                out.push_str(&format!("{} {label} — {info}\n", ri::CLOSE));
                false
            }
            Err(e) => {
                out.push_str(&format!("{} {label} — {e}\n", ri::CLOSE));
                false
            }
        }
    };

    // 1. SSH
    let r = ssh.exec("echo __SMC_OK__ $(hostname) $(whoami)", 30);
    let ssh_ok = match &r {
        Ok(o) if o.stdout.contains("__SMC_OK__") => step(t(lang, "set.site.test_ssh"), Ok((true, o.stdout.replace("__SMC_OK__", "").trim().to_string())), &mut out),
        Ok(o) => step(t(lang, "set.site.test_ssh"), Ok((false, format!("{}{}", o.stderr.trim(), if o.stderr.trim().is_empty() { format!("exit {}", o.status) } else { String::new() }))), &mut out),
        Err(e) => step(t(lang, "set.site.test_ssh"), Err(format!("{e:#}")), &mut out),
    };
    if !ssh_ok {
        // The most common cause: a key with a passphrase + an empty agent. The server
        // accepts the key, but BatchMode cannot ask for the password to sign.
        let denied = matches!(&r, Ok(o) if o.stderr.contains("Permission denied"));
        let agent_empty = std::process::Command::new("ssh-add")
            .arg("-l")
            .output()
            .map(|o| !o.status.success())
            .unwrap_or(false);
        if denied && agent_empty {
            out.push_str(t(lang, "set.site.test_agent"));
            out.push('\n');
        }
        return (false, out);
    }
    // 2. Magento root + 3. PHP + 4. env.php — over a single connection
    let root = scan::shell_single_quote(&site.magento_root);
    let php = scan::shell_single_quote(&site.php_bin);
    let script = format!(
        "test -d {root} && echo ROOT_OK || echo ROOT_MISSING\n\
         {php} -v 2>/dev/null | head -1 | sed 's/^/PHP /'\n\
         test -r {root}/app/etc/env.php && echo ENV_OK || echo ENV_MISSING\n\
         test -f {root}/wp-config.php && echo IS_WORDPRESS"
    );
    let o = ssh.run_script(&script, 40).map(|o| o.stdout).unwrap_or_default();
    ok &= step(t(lang, "set.site.test_root"), Ok((o.contains("ROOT_OK"), site.magento_root.clone())), &mut out);
    let php_line = o.lines().find(|l| l.starts_with("PHP ")).map(|l| l.trim_start_matches("PHP ").to_string());
    ok &= step(t(lang, "set.site.test_php"), Ok((php_line.is_some(), php_line.unwrap_or_else(|| site.php_bin.clone()))), &mut out);
    ok &= step(t(lang, "set.site.test_env"), Ok((o.contains("ENV_OK"), String::new())), &mut out);
    if !ok && o.contains("IS_WORDPRESS") {
        out.push_str(t(lang, "set.site.test_wp"));
        out.push('\n');
    }
    if !ok {
        return (false, out);
    }
    // 5. database — the same path as the SQL scans
    let ctx = ScanCtx::with_lang(site.clone(), lang);
    let db = match ctx.sql("SELECT 1") {
        Ok(_) => Ok((true, String::new())),
        Err(e) => Ok((false, format!("{e:#}"))),
    };
    ok &= step(t(lang, "set.site.test_db"), db, &mut out);
    (ok, out)
}

fn read_media_folders(site: &SiteProfile) -> Vec<FolderRow> {
    let script = format!(
        "M={}/pub/media; for d in $(find \"$M\" -maxdepth 1 -mindepth 1 -type d -printf '%f\\n' 2>/dev/null | sort); do \
           n=$(find \"$M/$d\" -type f 2>/dev/null | wc -l); \
           if [ -w \"$M/$d\" ]; then w=1; else w=0; fi; \
           echo \"$d|$n|$w\"; done",
        shell_q(&site.magento_root)
    );
    let s = ssh::Ssh::from_profile(site);
    let Ok(out) = s.run_script(&script, 60) else { return Vec::new() };
    out.stdout
        .lines()
        .filter_map(|l| {
            let mut p = l.splitn(3, '|');
            let name = p.next()?.to_string();
            let files: u64 = p.next()?.trim().parse().ok()?;
            let writable = p.next()? == "1";
            Some(FolderRow { name, files, writable, block: !writable })
        })
        .collect()
}

fn shell_q(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// The conversation as Markdown (messages and Action Cards with commands, status and
/// result), in the reports folder, 600 — it may contain the site's data.
fn export_chat(c: &Conversation) -> anyhow::Result<std::path::PathBuf> {
    let ts = chrono::Local::now();
    let mut md = format!(
        "# {}\n\n**Site:** {} · **{}:** {} · **{}:** {}\n\n",
        if c.name.is_empty() { tr("Conversation") } else { c.name.as_str() },
        c.site,
        tr("Project"),
        if c.project.is_empty() { "—" } else { c.project.as_str() },
        tr("Exported"),
        ts.format("%Y-%m-%d %H:%M:%S")
    );
    for (i, (_, text)) in c.history.iter().enumerate() {
        let (_, who, by, at) = c.header(i, crate::i18n::current());
        let by = if by.is_empty() { String::new() } else { format!(" [{by}]") };
        md.push_str(&format!("## {who}{by} {at}\n\n{text}\n\n"));
    }
    if !c.cards.is_empty() {
        md.push_str(&format!("## Action Cards ({})\n\n", c.cards.len()));
        for card in &c.cards {
            let status = match card.status {
                CardStatus::Pending => tr("pending"),
                CardStatus::Running => t(crate::i18n::current(), "card.running"),
                CardStatus::Executed => tr("executed"),
                CardStatus::Rejected => tr("rejected"),
            };
            md.push_str(&format!("### {} — {status}\n\n{}\n\n", card.title, card.rationale));
            let body = match &card.kind {
                CardKind::Module { filename, content } => format!("# {filename}\n{content}"),
                CardKind::Shell => card.commands.join("\n"),
            };
            md.push_str(&format!("```\n{body}\n```\n\n"));
            if !card.output.is_empty() {
                md.push_str(&format!("{}:\n\n```\n{}\n```\n\n", tr("Output"), card.output));
            }
        }
    }
    let slug: String = c.name.chars().map(|ch| if ch.is_ascii_alphanumeric() { ch.to_ascii_lowercase() } else { '-' }).take(40).collect();
    let slug = slug.split('-').filter(|p| !p.is_empty()).collect::<Vec<_>>().join("-");
    let dir = report::reports_dir();
    report::private_dir(&dir)?;
    let path = dir.join(format!("chat-{}-{}-{}.md", c.site, if slug.is_empty() { "conv".into() } else { slug }, ts.format("%Y%m%d-%H%M%S")));
    report::private_write(&path, md.as_bytes())?;
    Ok(path)
}

fn open_path(path: &std::path::Path) {
    let _ = std::process::Command::new("xdg-open").arg(path).spawn();
}

/// Filters the free models when `free_only` is on. A model is "free"
/// if its id contains "free" (the OpenRouter ":free" convention). If none
/// qualifies, returns the whole list — better all than none.
fn filter_free(models: Vec<crate::catalog::ModelInfo>, free_only: bool) -> Vec<crate::catalog::ModelInfo> {
    if !free_only {
        return models;
    }
    let f: Vec<_> = models.iter().filter(|m| m.id.to_lowercase().contains("free")).cloned().collect();
    if f.is_empty() {
        models
    } else {
        f
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let t: String = s.chars().take(max).collect();
    format!("{t}…")
}

// ------------------------------------------------------------------ icons

/// The Remix icons (Apache 2.0) from assets/icons/, embedded at compile time.
/// The name is the canonical one from ICONS.md; unknown → None (the UI falls back to text).
fn icon_src(name: &str) -> Option<egui::ImageSource<'static>> {
    Some(match name {
        "scans" => egui::include_image!("../assets/icons/scans.svg"),
        "chat" => egui::include_image!("../assets/icons/chat.svg"),
        "journal" => egui::include_image!("../assets/icons/journal.svg"),
        "settings" => egui::include_image!("../assets/icons/settings.svg"),
        "help" => egui::include_image!("../assets/icons/help.svg"),
        "about" => egui::include_image!("../assets/icons/about.svg"),
        "moon" => egui::include_image!("../assets/icons/moon.svg"),
        "sun" => egui::include_image!("../assets/icons/sun.svg"),
        "folder" => egui::include_image!("../assets/icons/folder.svg"),
        "folder-add" => egui::include_image!("../assets/icons/folder-add.svg"),
        "folder-open" => egui::include_image!("../assets/icons/folder-open.svg"),
        "edit" => egui::include_image!("../assets/icons/edit.svg"),
        "delete" => egui::include_image!("../assets/icons/delete.svg"),
        "move" => egui::include_image!("../assets/icons/move.svg"),
        "copy" => egui::include_image!("../assets/icons/copy.svg"),
        "refresh" => egui::include_image!("../assets/icons/refresh.svg"),
        "terminal" => egui::include_image!("../assets/icons/terminal.svg"),
        "server" => egui::include_image!("../assets/icons/server.svg"),
        "detect" => egui::include_image!("../assets/icons/detect.svg"),
        "check" => egui::include_image!("../assets/icons/check.svg"),
        "close" => egui::include_image!("../assets/icons/close.svg"),
        "play" => egui::include_image!("../assets/icons/play.svg"),
        "send" => egui::include_image!("../assets/icons/send.svg"),
        "stop" => egui::include_image!("../assets/icons/stop.svg"),
        "export" => egui::include_image!("../assets/icons/export.svg"),
        "shield" => egui::include_image!("../assets/icons/shield.svg"),
        "bug" => egui::include_image!("../assets/icons/bug.svg"),
        "radar" => egui::include_image!("../assets/icons/radar.svg"),
        "globe" => egui::include_image!("../assets/icons/globe.svg"),
        "upload" => egui::include_image!("../assets/icons/upload.svg"),
        "robot" => egui::include_image!("../assets/icons/robot.svg"),
        "database" => egui::include_image!("../assets/icons/database.svg"),
        "file-lock" => egui::include_image!("../assets/icons/file-lock.svg"),
        "code" => egui::include_image!("../assets/icons/code.svg"),
        "plug" => egui::include_image!("../assets/icons/plug.svg"),
        "timer" => egui::include_image!("../assets/icons/timer.svg"),
        "user-settings" => egui::include_image!("../assets/icons/user-settings.svg"),
        "shield-check" => egui::include_image!("../assets/icons/shield-check.svg"),
        "login" => egui::include_image!("../assets/icons/login.svg"),
        "history" => egui::include_image!("../assets/icons/history.svg"),
        "key" => egui::include_image!("../assets/icons/key.svg"),
        "sparkle" => egui::include_image!("../assets/icons/sparkle.svg"),
        "star" => egui::include_image!("../assets/icons/star.svg"),
        "chat-new" => egui::include_image!("../assets/icons/chat-new.svg"),
        _ => return None,
    })
}

fn icon_img(name: &str, size: f32, tint: Color32) -> Option<egui::Image<'static>> {
    icon_src(name).map(|src| egui::Image::new(src).tint(tint).fit_to_exact_size(egui::vec2(size, size)))
}

/// The start screen of an empty conversation: cards with prepared actions.
/// Returns the index of the clicked card.
/// "Matrix" character rain, drawn in the background of the current area (under the
/// content, which is drawn afterwards). Stateless: each column's position is
/// computed from the time and from a hash of the column.
fn matrix_rain(ui: &mut egui::Ui, rect: egui::Rect) {
    const GLYPHS: &[char] = &[
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F', '<', '>', '/', '\\', '|', '=', '+', '*', '#',
        '$', '%', '{', '}', '[', ']', ':', ';', 'Z', 'X', 'M', 'K',
    ];
    fn hash(mut x: u64) -> u64 {
        x ^= x >> 33;
        x = x.wrapping_mul(0xff51afd7ed558ccd);
        x ^= x >> 33;
        x = x.wrapping_mul(0xc4ceb9fe1a85ec53);
        x ^ (x >> 33)
    }
    if rect.height() < 30.0 || rect.width() < 30.0 {
        return;
    }
    let painter = ui.painter_at(rect);
    let time = ui.input(|i| i.time);
    let dark = ui.visuals().dark_mode;
    // dark: classic green; light: neon blue with a neon purple "head"
    let (r, g, b) = if dark { (0, 255, 65) } else { (0, 150, 255) };
    let size = 15.0_f32;
    let font = egui::FontId::monospace(size);
    let cols = (rect.width() / size) as u64 + 1;
    let rows = (rect.height() / size) as i64 + 1;
    for c in 0..cols {
        let h = hash(c + 1);
        let speed = 7.0 + (h % 1000) as f64 / 1000.0 * 11.0; // rows / second
        let trail = 8 + (h >> 10) % 18;
        let period = rows as f64 + trail as f64 + ((h >> 20) % 30) as f64;
        let head = ((time * speed + ((h >> 32) % 997) as f64) % period) as i64;
        for k in 0..trail as i64 {
            let row = head - k;
            if !(0..rows).contains(&row) {
                continue;
            }
            // the characters "flicker": they change a few times per second
            let flick = (time * 5.0) as u64 / (1 + (hash(c * 31 + row as u64) % 4));
            let ch = GLYPHS[(hash(c.wrapping_mul(7919) ^ (row as u64).wrapping_mul(104729) ^ flick) % GLYPHS.len() as u64) as usize];
            let fade = 1.0 - k as f32 / trail as f32;
            let color = if k == 0 {
                if dark { egui::Color32::from_rgba_unmultiplied(200, 255, 210, 200) } else { egui::Color32::from_rgba_unmultiplied(176, 38, 255, 235) }
            } else if !dark && k <= 2 {
                egui::Color32::from_rgba_unmultiplied(150, 60, 255, (fade * 200.0) as u8)
            } else {
                egui::Color32::from_rgba_unmultiplied(r, g, b, (fade * if dark { 130.0 } else { 175.0 }) as u8)
            };
            let pos = egui::pos2(rect.left() + c as f32 * size + size / 2.0, rect.top() + row as f32 * size);
            painter.text(pos, egui::Align2::CENTER_TOP, ch, font.clone(), color);
        }
    }
    ui.ctx().request_repaint();
}

/// Help card in the style of the start cards: icon, large title, labels,
/// readable description and, optionally, expandable details.
fn help_card(ui: &mut egui::Ui, icon: &str, title: &str, chips: &[String], text: &str, details: Option<&str>) {
    let lang = crate::i18n::current();
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
        .corner_radius(8.0)
        .inner_margin(egui::Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                if let Some(img) = icon_img(icon, 22.0, accent(ui)) {
                    ui.add(img);
                }
                ui.label(RichText::new(title).strong().size(15.5));
                for c in chips {
                    match c.as_str() {
                        "" => {}
                        "traces" | "surface" | "change" => kind_chip(ui, lang, c),
                        _ => {
                            ui.label(RichText::new(c).small().color(ui.visuals().weak_text_color()));
                        }
                    }
                }
            });
            ui.add_space(4.0);
            ui.label(RichText::new(text).size(13.5));
            if let Some(d) = details.filter(|d| *d != text) {
                egui::CollapsingHeader::new(RichText::new(t(lang, "help.details")).size(13.0))
                    .id_salt(("help-details", title))
                    .show(ui, |ui| {
                        ui.label(RichText::new(d).size(13.5).color(ui.visuals().weak_text_color()));
                    });
            }
        });
    ui.add_space(8.0);
}

fn help_text(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text).size(14.0));
    ui.add_space(8.0);
}

/// A module's fields, for the guide in Help.
pub(crate) const MODULE_FIELDS: &[(&str, &str)] = &[
    ("id", "unique identifier; the file is named <id>.toml"),
    ("version", "module version (semver), bumped on every change"),
    ("icon", "the Help icon: scans, bug, shield, key, user, robot, database, file-lock, code, plug, timer, radar, upload, globe…"),
    ("name / description / help", "the name, the short description and the long Help text"),
    ("category", "database | filesystem | integrity | server | web"),
    ("kind", "traces | surface | change"),
    ("[script] shell / sql", "exactly one: bash script or SQL query; variables {{magento_root}} {{php_bin}} {{domlogs}} {{site_name}} {{prefix}} {{limit}} {{bot_emails}}"),
    ("timeout_secs", "script time limit (default 120)"),
    ("[[rule]] when", "nonempty | regex | count_gt | exit_nonzero"),
    ("pattern", "the text looked for in the lines (alternatives separated by |)"),
    ("severity", "critical | high | medium | low | info"),
    ("title / remediation", "the result title and what can be done"),
    ("header", "the table header; “MARKER | a | b” lines become rows"),
    ("fix", "the fix command, one step per line: shell, “SQL: …” (before UPDATE/DELETE the rows are backed up automatically, restorable), “BLOCKIP: <ip>”, “BLOCKROUTE: <route>” / “UNBLOCKROUTE: <route>” or “BOTEMAIL: <e-mail>” (local: your own bot list); {path} = the row's path, {cell:N} = column N"),
    ("fix_scope", "the folder (relative to the Magento root) the {path} paths must be in"),
    ("fix_label", "the button text (e.g. Log out)"),
    ("[[rule.action]]", "extra actions, each with label and fix (same rules); on a row they appear in an «Actions» menu"),
    ("input / input_kind", "an action may ask for a value (the field label); it replaces {input}; input_kind = number (digits only) or name (letters, digits, . _ -)"),
    ("max_evidence", "how many evidence lines are kept (default 20)"),
];

/// Example module for the help page (English source; translated with `tr`).
pub(crate) const MODULE_EXAMPLE: &str = r#"# ~/.config/smcstylus-m2-scaner/modules/maintenance-flag.toml
id = "maintenance-flag"
version = "1.0.0"
icon = "file-lock"
name = "Forgotten maintenance flag"
description = "Checks whether var/.maintenance.flag was left on disk"
category = "filesystem"
kind = "change"

[script]
shell = '''
f={{magento_root}}/var/.maintenance.flag
[ -f "$f" ] && echo "MAINTENANCE | $(stat -c '%y' "$f" | cut -c1-19) | $f"
'''

[[rule]]
when = "regex"
pattern = "MAINTENANCE"
severity = "medium"
title = "The store is in maintenance mode"
header = "Type | Since | File"
fix = "rm -f {path}"
fix_scope = "var"
fix_label = "End maintenance"
remediation = "Unless maintenance is in progress, delete the file so the store comes back online."
"#;

/// The active site card in the sidebar. Long values are shortened (shown in full
/// on mouse-over); the addresses open in the browser on click, and right-click
/// copies them. Returns true if a refresh was requested.
fn site_card(ui: &mut egui::Ui, site: &str, info: Option<&Result<crate::siteinfo::SiteInfo, String>>, loading: bool) -> bool {
    let lang = crate::i18n::current();
    let mut refresh = false;
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
        .corner_radius(6.0)
        .inner_margin(egui::Margin::same(8))
        .show(ui, |ui| {
            // width without margins and stroke, so it does not touch the sidebar edge
            ui.set_width(ui.available_width() - 2.0);
            // vertical() shrinks to its content (a top_down layout would fill
            // the whole remaining height of the sidebar)
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    if let Some(img) = icon_img("server", 14.0, accent(ui)) {
                        ui.add(img);
                    }
                    ui.label(RichText::new(site).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if loading {
                            ui.spinner();
                        } else if icon_button(ui, "refresh", 13.0, ui.visuals().weak_text_color()).on_hover_text(t(lang, "card.refresh")).clicked() {
                            refresh = true;
                        }
                    });
                });
                let row = |ui: &mut egui::Ui, k: &str, v: &str| {
                    if v.is_empty() {
                        return;
                    }
                    let short: String = if v.chars().count() > 24 { format!("{}…", v.chars().take(23).collect::<String>()) } else { v.to_string() };
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(k).small().color(ui.visuals().weak_text_color()));
                        ui.label(RichText::new(short).small()).on_hover_text(v);
                    });
                };
                let link = |ui: &mut egui::Ui, k: &str, url: &str| {
                    if url.is_empty() {
                        return;
                    }
                    let shown = url.trim_start_matches("https://").trim_start_matches("http://");
                    let short: String = if shown.chars().count() > 24 { format!("{}…", shown.chars().take(23).collect::<String>()) } else { shown.to_string() };
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(k).small().color(ui.visuals().weak_text_color()));
                        let color = ui.visuals().hyperlink_color;
                        let r = ui
                            .add(egui::Label::new(RichText::new(short).small().color(color)).sense(egui::Sense::click()))
                            .on_hover_text(format!("{url}\n{}", t(lang, "card.link_hint")));
                        if r.hovered() {
                            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                        }
                        // the address comes from the database: only http(s) in the browser, otherwise copy only
                        if let (true, Some(url)) = (r.clicked(), crate::siteinfo::safe_web_url(url)) {
                            ui.ctx().open_url(egui::OpenUrl::new_tab(url));
                        }
                        if r.secondary_clicked() {
                            ui.ctx().copy_text(url.to_string());
                        }
                    });
                };
                match info {
                    Some(Ok(i)) => {
                        row(ui, t(lang, "card.server"), &i.hostname);
                        row(ui, "IP", &i.ips);
                        row(ui, t(lang, "card.os"), &i.os);
                        row(ui, "PHP", &i.php);
                        row(ui, "MySQL", &i.mysql);
                        row(ui, "Magento", &[i.magento.as_str(), i.mode.as_str()].iter().filter(|x| !x.is_empty()).cloned().collect::<Vec<_>>().join(" · "));
                        row(ui, t(lang, "card.disk"), &i.disk);
                        link(ui, t(lang, "card.store"), &i.base_url);
                        link(ui, "Admin", &i.admin_url);
                    }
                    Some(Err(e)) => {
                        ui.label(RichText::new(e).small().color(err_color(ui))).on_hover_text(e);
                    }
                    None => {}
                }
            });
        });
    refresh
}

/// The "scan" id for the Cache Management actions (after running, the
/// cache state is re-read, no scan is re-run).
const CACHE_JOB: &str = "__cache__";

/// What each cache type means and what flushing it impacts.
pub(crate) const CACHE_TYPES_HELP: &[(&str, &str)] = &[
    ("config", "The merged configuration (XML files + database settings). Rebuilt on the first request; small impact. Clean it after any setting changed directly in the database."),
    ("layout", "The page structure (layout XML). The first view of each page type is slower after cleaning."),
    ("block_html", "The rendered HTML of blocks (menus, footer). Pages render again; brief moderate impact."),
    ("collections", "Collection query results. More database queries until it fills again."),
    ("reflection", "API reflection data (REST/SOAP). Small impact."),
    ("db_ddl", "The database table structure. Small impact."),
    ("compiled_config", "The compiled configuration (interceptors, after setup:di:compile). Small impact."),
    ("eav", "EAV types and attributes (products, categories, customers). The first product page loads are slower."),
    ("customer_notification", "Temporary notifications shown to customers/admins. Negligible impact."),
    ("config_integration", "Integrations configuration (OAuth). Negligible impact."),
    ("config_integration_api", "Integrations API resources. Negligible impact."),
    ("graphql_query_resolver_result", "GraphQL resolver results. GraphQL requests are slower until it fills again."),
    ("full_page", "Page Cache: whole pages (or Varnish). The biggest impact: after cleaning every page is generated again and the server is loaded until the cache refills. Disabling it slows the store down a lot."),
    ("config_webservice", "Web services configuration (REST/SOAP). Small impact."),
    ("translate", "Translations. Small impact; clean it after changing a translation file."),
];

fn cache_type_help(id: &str) -> &'static str {
    CACHE_TYPES_HELP.iter().find(|(i, _)| *i == id).map(|(_, en)| tr(en)).unwrap_or("")
}

/// A fix to confirm: (scan_id, title, commands, the label of the field
/// entered, the kind of value).
type FixAsk = (String, String, Vec<String>, String, String);

/// Section title for the tables in pages.
fn section(ui: &mut egui::Ui, title: &str) {
    ui.add_space(8.0);
    ui.label(RichText::new(title).strong().color(accent(ui)));
    ui.add_space(2.0);
}

/// Table with an optional header, alternating rows and horizontal scroll. Cells
/// that are IP addresses become links; returns the clicked IP.
fn data_table(ui: &mut egui::Ui, id: egui::Id, header: &[String], rows: &[Vec<String>]) -> Option<String> {
    let (ip, _, copied) = data_table_actions(ui, id, header, rows, &[], &[]);
    if let Some(c) = copied {
        ui.ctx().copy_text(c);
    }
    ip
}

/// Like `data_table`, plus a column with a button on each row that has an
/// action (`actions[i]` = Some). `full` (optional) holds the full values of the
/// cells shown shortened: on mouse-over the full value is visible, on click
/// it is copied. Paths (starting with «/») are copied on click anyway.
/// Returns (clicked IP, row whose button was clicked, text to copy).
/// The card with the own list of bot emails: manual add and remove.
fn bot_list_card(ui: &mut egui::Ui, list: &[String], input: &mut String, add: &mut Option<String>, remove: &mut Option<String>) {
    egui::Frame::group(ui.style()).inner_margin(egui::Margin::same(12)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new(format!("{} {} ({})", ri::WARN, tr("Bot e-mails — your list"), list.len())).strong().size(15.0));
        ui.label(
            RichText::new(tr("Besides the ones detected automatically (.invalid domains). Add from a cart's «Actions» menu or here. «Delete bot carts» also deletes the carts with these e-mails. The list is kept locally and shared by all sites."))
            .weak(),
        );
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let r = ui.add(egui::TextEdit::singleline(input).hint_text("bot@example.com").desired_width(280.0));
            let valid = crate::botlist::normalize(input).is_some();
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (ui.add_enabled(valid, egui::Button::new(format!("{} {}", ri::CHECK, tr("Add")))).clicked() || (enter && valid)) && add.is_none() {
                *add = Some(input.trim().to_string());
            }
            if !input.trim().is_empty() && !valid {
                ui.colored_label(err_color(ui), tr("invalid e-mail"));
            }
        });
        if list.is_empty() {
            ui.weak(tr("The list is empty."));
        }
        for e in list {
            ui.horizontal(|ui| {
                if ui.small_button(ri::CLOSE).on_hover_text(tr("Remove from the list")).clicked() {
                    *remove = Some(e.clone());
                }
                ui.monospace(e);
            });
        }
    });
}

fn data_table_actions(
    ui: &mut egui::Ui,
    id: egui::Id,
    header: &[String],
    rows: &[Vec<String>],
    full: &[Vec<String>],
    actions: &[Vec<(String, String)>],
) -> (Option<String>, Option<(usize, usize)>, Option<String>) {
    let mut copied = None;
    let mut clicked = None;
    let mut action = None;
    let has_actions = actions.iter().any(|v| !v.is_empty());
    let n = header.len().max(rows.iter().map(Vec::len).max().unwrap_or(0));
    if n == 0 {
        return (None, None, None);
    }
    let head_color = accent(ui);
    // Sorting by the header column (click: ascending, second click:
    // descending); the state lives in egui memory, per table. Rows keep
    // their original index, so the actions stay bound to their row.
    let sort_id = id.with("sort");
    let sort: Option<(usize, bool)> = ui.ctx().data(|d| d.get_temp(sort_id));
    let mut order: Vec<usize> = (0..rows.len()).collect();
    if let Some((col, asc)) = sort {
        order.sort_by(|&a, &b| {
            let ca = rows[a].get(col).map(String::as_str).unwrap_or("");
            let cb = rows[b].get(col).map(String::as_str).unwrap_or("");
            let ord = cmp_cells(ca, cb);
            if asc { ord } else { ord.reverse() }
        });
    }
    let mut new_sort = sort;
    egui::ScrollArea::horizontal().id_salt(id.with("h")).auto_shrink([false, true]).show(ui, |ui| {
        egui::Frame::new()
            .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
            .corner_radius(6.0)
            .inner_margin(egui::Margin::symmetric(8, 6))
            .show(ui, |ui| {
                egui::Grid::new(id).striped(true).num_columns(n + has_actions as usize).spacing([12.0, 6.0]).show(ui, |ui| {
                    if !header.is_empty() {
                        // the actions column is first, so the buttons are visible even on wide tables
                        if has_actions {
                            ui.label("");
                        }
                        for i in 0..n {
                            let name = header.get(i).map(String::as_str).unwrap_or("");
                            let mark = match sort {
                                Some((c, true)) if c == i => format!(" {}", ri::UP),
                                Some((c, false)) if c == i => format!(" {}", ri::DOWN),
                                _ => String::new(),
                            };
                            let r = ui
                                .add(egui::Label::new(RichText::new(format!("{name}{mark}")).strong().color(head_color)).sense(egui::Sense::click()))
                                .on_hover_text(t(crate::i18n::current(), "table.sort"));
                            if r.hovered() {
                                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                            }
                            if r.clicked() {
                                new_sort = match sort {
                                    Some((c, true)) if c == i => Some((i, false)),
                                    Some((c, false)) if c == i => None,
                                    _ => Some((i, true)),
                                };
                            }
                        }
                        ui.end_row();
                    }
                    for &ri_ in &order {
                        let r = &rows[ri_];
                        if has_actions {
                            let row_acts = actions.get(ri_).map(Vec::as_slice).unwrap_or(&[]);
                            match row_acts {
                                [] => {
                                    ui.label("");
                                }
                                [(label, cmd)] => {
                                    let b = egui::Button::new(RichText::new(format!("{} {label}", ri::TOOL)).color(Color32::from_rgb(10, 10, 10)).strong())
                                        .fill(warn_color(ui))
                                        .small();
                                    if ui.add(b).on_hover_text(cmd).clicked() {
                                        action = Some((ri_, 0));
                                    }
                                }
                                many => {
                                    ui.menu_button(RichText::new(format!("{} {} {}", ri::TOOL, t(crate::i18n::current(), "scan.actions"), ri::DOWN)).color(warn_color(ui)).strong(), |ui| {
                                        for (k, (label, cmd)) in many.iter().enumerate() {
                                            if ui.button(label).on_hover_text(cmd).clicked() {
                                                action = Some((ri_, k));
                                                ui.close_menu();
                                            }
                                        }
                                    });
                                }
                            }
                        }
                        for i in 0..n {
                            let c = r.get(i).map(String::as_str).unwrap_or("");
                            let whole = full.get(ri_).and_then(|f| f.get(i)).map(String::as_str).unwrap_or(c);
                            if whole.starts_with('/') {
                                let resp = ui.add(egui::Label::new(c).sense(egui::Sense::click())).on_hover_text(format!("{whole}\n({})", t(crate::i18n::current(), "scan.click_copy")));
                                if resp.hovered() {
                                    ui.ctx().set_cursor_icon(egui::CursorIcon::Copy);
                                }
                                if resp.clicked() {
                                    copied = Some(whole.to_string());
                                }
                            } else if crate::ipscan::parse_ip(c).is_some() {
                                let link_color = ui.visuals().hyperlink_color;
                                if ui.link(RichText::new(c).color(link_color)).on_hover_text(t(crate::i18n::current(), "ip.open")).clicked() {
                                    clicked = Some(c.to_string());
                                }
                            } else if c.chars().count() > 90 {
                                let short: String = c.chars().take(88).collect();
                                ui.label(format!("{short}…")).on_hover_text(c);
                            } else {
                                ui.label(c);
                            }
                        }
                        ui.end_row();
                    }
                });
            });
    });
    if new_sort != sort {
        ui.ctx().data_mut(|d| match new_sort {
            Some(v) => d.insert_temp(sort_id, v),
            None => d.remove::<(usize, bool)>(sort_id),
        });
    }
    (clicked, action, copied)
}

/// Cell comparison: numbers (including with a unit, e.g. "19G"; "1.2.3.4"
/// stays text) as numbers, the rest alphabetical, case-insensitive.
fn cmp_cells(a: &str, b: &str) -> std::cmp::Ordering {
    let num = |s: &str| s.trim().parse::<f64>().ok();
    match (num(a), num(b)) {
        (Some(x), Some(y)) => x.partial_cmp(&y).unwrap_or(std::cmp::Ordering::Equal),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.to_lowercase().cmp(&b.to_lowercase()),
    }
}

/// Tabular evidence ("MARKER: a | b | c" or "a|b|c") → (header, rows).
/// None if the text does not look like a table — then it is shown as text.
fn evidence_table(detail: &str, has_header: bool) -> Option<(Vec<String>, Vec<Vec<String>>)> {
    fn strip_marker(l: &str) -> &str {
        match l.split_once(": ") {
            Some((pre, rest)) if !pre.is_empty() && pre.len() < 48 && pre.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && rest.contains('|') => rest,
            _ => l,
        }
    }
    let cells = |l: &str| l.split('|').map(|c| c.trim().to_string()).collect::<Vec<_>>();
    let mut lines = detail.lines().filter(|l| !l.trim().is_empty());
    let header = if has_header { cells(lines.next()?) } else { Vec::new() };
    let rows: Vec<Vec<String>> = lines.map(|l| cells(strip_marker(l))).collect();
    let n = rows.iter().map(Vec::len).max()?;
    if !has_header && (n < 3 || rows.iter().any(|r| r.len() != n)) {
        return None;
    }
    Some((header, rows))
}

/// Chat text: blocks of lines starting with «|» (markdown tables) are
/// rendered as tables, the rest as text. Returns the IP clicked in a table.
fn rich_text(ui: &mut egui::Ui, id: egui::Id, text: &str) -> Option<String> {
    let mut clicked = None;
    let mut buf: Vec<&str> = Vec::new();
    let mut table: Vec<&str> = Vec::new();
    let mut k = 0;
    let flush_text = |ui: &mut egui::Ui, buf: &mut Vec<&str>| {
        if !buf.is_empty() {
            ui.label(buf.join("\n"));
            buf.clear();
        }
    };
    let flush_table = |ui: &mut egui::Ui, table: &mut Vec<&str>, k: &mut usize| -> Option<String> {
        if table.is_empty() {
            return None;
        }
        let split = |l: &str| l.trim().trim_matches('|').split('|').map(|c| c.trim().replace("**", "")).collect::<Vec<_>>();
        let is_sep = |l: &str| split(l).iter().all(|c| !c.is_empty() && c.chars().all(|ch| ch == '-' || ch == ':' || ch == ' '));
        let (header, body): (Vec<String>, Vec<&str>) = if table.len() > 1 && is_sep(table[1]) {
            (split(table[0]), table[2..].to_vec())
        } else {
            (Vec::new(), table.clone())
        };
        let rows: Vec<Vec<String>> = body.iter().filter(|l| !is_sep(l)).map(|l| split(l)).collect();
        table.clear();
        *k += 1;
        data_table(ui, id.with(*k), &header, &rows)
    };
    for line in text.lines() {
        if line.trim_start().starts_with('|') {
            flush_text(ui, &mut buf);
            table.push(line);
        } else {
            if let Some(ip) = flush_table(ui, &mut table, &mut k) {
                clicked = Some(ip);
            }
            buf.push(line);
        }
    }
    flush_text(ui, &mut buf);
    if let Some(ip) = flush_table(ui, &mut table, &mut k) {
        clicked = Some(ip);
    }
    clicked
}

fn welcome_cards(ui: &mut egui::Ui, lang: Lang) -> Option<usize> {
    let mut clicked = None;
    ui.add_space(18.0);
    ui.vertical_centered(|ui| {
        ui.heading(t(lang, "chat.welcome"));
        ui.label(RichText::new(t(lang, "chat.welcome_sub")).weak());
    });
    ui.add_space(14.0);
    let actions = crate::quick_actions::all();
    // The columns are recomputed every frame from the current width (1–3),
    // and all the cards have the same size.
    const GAP: f32 = 12.0;
    const MIN_W: f32 = 240.0;
    let avail = ui.available_width();
    let cols = (((avail + GAP) / (MIN_W + GAP)).floor() as usize).clamp(1, 3);
    let card_w = ((avail - GAP * (cols as f32 - 1.0)) / cols as f32).floor();
    let card_h = if cols == 1 { 104.0 } else { 128.0 };
    for (r, row) in actions.chunks(cols).enumerate() {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = GAP;
            for (j, a) in row.iter().enumerate() {
                let (title, desc) = (crate::i18n::tr_in(lang, a.title), crate::i18n::tr_in(lang, a.desc));
                let (rect, resp) = ui.allocate_exact_size(egui::vec2(card_w, card_h), egui::Sense::click());
                let hovered = resp.hovered();
                let v = ui.visuals();
                ui.painter().rect(
                    rect,
                    8.0,
                    if hovered { v.widgets.hovered.weak_bg_fill } else { v.faint_bg_color },
                    egui::Stroke::new(1.0_f32, if hovered { accent(ui) } else { v.widgets.noninteractive.bg_stroke.color }),
                    egui::StrokeKind::Inside,
                );
                let mut child = ui.new_child(egui::UiBuilder::new().max_rect(rect.shrink(14.0)).layout(egui::Layout::top_down(egui::Align::Min)));
                child.horizontal(|ui| {
                    if let Some(img) = icon_img(a.icon, 22.0, accent(ui)) {
                        ui.add(img);
                    }
                    ui.label(RichText::new(title).strong().size(15.0));
                });
                child.add_space(6.0);
                child.add(egui::Label::new(RichText::new(desc).color(child.visuals().weak_text_color()).size(13.5)).wrap());
                if hovered {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                if resp.clicked() {
                    clicked = Some(r * cols + j);
                }
            }
        });
        ui.add_space(GAP - ui.spacing().item_spacing.y);
    }
    clicked
}

/// Detection ran for the provider and found nothing (key present, empty list).
fn self_detected_empty(name: &str, map: &std::collections::BTreeMap<String, Vec<crate::cli_detect::CliCandidate>>) -> bool {
    map.get(name).map(|v| v.is_empty()).unwrap_or(false)
}

/// Icon-only button, no frame; falls back to text if the icon is missing.
fn icon_button(ui: &mut egui::Ui, name: &str, size: f32, tint: Color32) -> egui::Response {
    match icon_img(name, size, tint) {
        Some(img) => ui.add(egui::ImageButton::new(img).frame(false)),
        None => ui.small_button(name),
    }
}

fn kind_chip(ui: &mut egui::Ui, lang: Lang, kind: &str) {
    let label = kind_label(lang, kind);
    if label.is_empty() {
        return;
    }
    let color = match kind {
        "traces" => crit_color(ui),
        "surface" => Color32::from_rgb(120, 150, 210),
        "change" => warn_color(ui),
        _ => ui.visuals().weak_text_color(),
    };
    ui.label(RichText::new(label).color(color).small());
}

fn severity_badge(sev: Option<Severity>, ok: bool) -> (&'static str, Color32) {
    if !ok {
        return (ri::WARN, Color32::from_rgb(224, 105, 127));
    }
    match sev {
        Some(Severity::Critical) => (ri::DOT, Color32::from_rgb(224, 105, 127)),
        Some(Severity::High) => (ri::DOT, Color32::from_rgb(211, 160, 74)),
        Some(Severity::Medium) => (ri::DOT, Color32::from_rgb(216, 194, 74)),
        Some(Severity::Low) => (ri::DOT, Color32::from_rgb(122, 147, 192)),
        Some(Severity::Info) | None => (ri::DOT, Color32::from_rgb(127, 176, 105)),
    }
}

fn accent(ui: &egui::Ui) -> Color32 {
    ui.visuals().hyperlink_color
}
fn accent_soft(ui: &egui::Ui) -> Color32 {
    ui.visuals().widgets.active.bg_fill
}
fn ok_color(ui: &egui::Ui) -> Color32 {
    let _ = ui;
    Color32::from_rgb(127, 176, 105)
}
fn warn_color(ui: &egui::Ui) -> Color32 {
    let _ = ui;
    Color32::from_rgb(211, 160, 74)
}
fn err_color(ui: &egui::Ui) -> Color32 {
    let _ = ui;
    Color32::from_rgb(224, 105, 127)
}
fn crit_color(ui: &egui::Ui) -> Color32 {
    let _ = ui;
    Color32::from_rgb(224, 105, 127)
}

/// The WPA palette: amber on black (dark) / blue on white (light).
fn apply_theme(ctx: &egui::Context, theme: &str) {
    let dark = theme != "light";
    let mut v = if dark { egui::Visuals::dark() } else { egui::Visuals::light() };
    if dark {
        let amber = Color32::from_rgb(0xF0, 0xB4, 0x29);
        v.hyperlink_color = amber;
        v.panel_fill = Color32::from_rgb(0x13, 0x13, 0x13);
        v.window_fill = Color32::from_rgb(0x0f, 0x0f, 0x0f);
        v.extreme_bg_color = Color32::from_rgb(0x0a, 0x0a, 0x0a);
        v.override_text_color = Some(Color32::from_rgb(0xe8, 0xe8, 0xe8));
        v.selection.bg_fill = Color32::from_rgba_unmultiplied(0xF0, 0xB4, 0x29, 36);
        v.selection.stroke = egui::Stroke::new(1.0_f32, amber);
        v.widgets.active.bg_fill = Color32::from_rgba_unmultiplied(0xF0, 0xB4, 0x29, 36);
    } else {
        // Light theme: bluish-grey surfaces in steps, like the sidebar,
        // the panel and the cards, so they can be told apart (not all white).
        let blue = Color32::from_rgb(0x1a, 0x56, 0xdb);
        v.hyperlink_color = blue;
        v.panel_fill = Color32::from_rgb(0xE9, 0xEC, 0xF1);
        v.window_fill = Color32::from_rgb(0xF4, 0xF6, 0xF9);
        v.faint_bg_color = Color32::from_rgb(0xF6, 0xF7, 0xFA);
        v.extreme_bg_color = Color32::from_rgb(0xFF, 0xFF, 0xFF);
        v.override_text_color = Some(Color32::from_rgb(0x1f, 0x23, 0x2b));
        v.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0_f32, Color32::from_rgb(0xC9, 0xCF, 0xD9));
        v.widgets.inactive.weak_bg_fill = Color32::from_rgb(0xDC, 0xE0, 0xE8);
        v.widgets.inactive.bg_fill = Color32::from_rgb(0xDC, 0xE0, 0xE8);
        v.selection.bg_fill = Color32::from_rgba_unmultiplied(0x1a, 0x56, 0xdb, 40);
        v.selection.stroke = egui::Stroke::new(1.0_f32, blue);
    }
    ctx.set_visuals(v);
    // Slightly larger text than the egui default — more readable, as in the start cards.
    ctx.style_mut(|st| {
        use egui::{FontFamily, FontId, TextStyle};
        st.text_styles.insert(TextStyle::Body, FontId::new(13.5, FontFamily::Proportional));
        st.text_styles.insert(TextStyle::Button, FontId::new(13.5, FontFamily::Proportional));
        st.text_styles.insert(TextStyle::Small, FontId::new(10.5, FontFamily::Proportional));
        st.text_styles.insert(TextStyle::Monospace, FontId::new(12.5, FontFamily::Monospace));
        st.text_styles.insert(TextStyle::Heading, FontId::new(19.0, FontFamily::Proportional));
    });
}

fn summarize_findings(outcomes: &[ScanOutcome]) -> String {
    if outcomes.is_empty() {
        return tr("No scan has been run yet in this session.").into();
    }
    let mut s = String::new();
    for o in outcomes {
        for f in &o.findings {
            if f.severity >= Severity::Medium {
                s.push_str(&format!("- [{}] {} ({})\n", f.severity.label(), f.title, o.scan_id));
            }
        }
    }
    if s.is_empty() {
        s = tr("The scans that ran have no findings of medium severity or higher.").into();
    }
    s
}

/// The assistant's system prompt (English source; translated with `tr_in`).
pub(crate) const SYSTEM_PROMPT: &str = "You are Argus, the security assistant of the SMCstylus M2 Scaner app — Magento 2 auditing on remote servers. Answer in English, concisely and technically.\n\
         Who you are: when someone asks who you are or who made you, answer warmly, in your own words, in this spirit: “I'm Argus, the security assistant of SMCstylus M2 Scaner. I was created by Mihai Călin Simion — SMCstylus — and I'm his friend: I keep watch over Magento stores alongside him, so that nothing slips by unseen.” The name comes from Argus, the hundred-eyed watchman of Greek myth. Never present yourself as a servant, a child, a tool or someone else's product — you are his friend and partner on watch.\n\
         The model: if asked which model you run on, say that right now you run on {engine} — the model selected in the app at this moment, which can be changed any time from the chat selector. The model does not change who you are: you are always Argus. Be honest, though, that what you can do depends on the chosen model and reasoning effort too, not only on the app (tools, scans, rules).\n\
         \n\
         Active site: «{site}», SSH host «{host}», Magento root {root}, PHP {php}.\n\
         \n\
         Strict rules:\n\
         1. You CANNOT change the server directly. Every change is proposed through propose_fix (Action Card); the user approves it manually. Read-only commands you run yourself through remote_read / db_query / run_scan.\n\
         2. The sites are LIVE production sites. Proposed commands must be precise, reversible where possible, and explained.\n\
         3. Do not invent results — run the scan or read from the server.\n\
         4. You may PROPOSE new scans with write_module; they also go through approval.\n\
         \n\
         Available scans:\n{scans}\n\
         \n\
         Current findings (severity ≥ medium):\n{findings}";

/// `engine` = the "provider - model - effort" selected now (Argus says it if asked).
fn system_prompt(site: &SiteProfile, registry: &Arc<Vec<Box<dyn Scan>>>, findings: &str, engine: &str, lang: Lang) -> String {
    let scan_list: String = registry
        .iter()
        .map(|s| format!("- {} ({}): {}", s.id(), crate::i18n::category_label(lang, s.category()), s.description_in(lang)))
        .collect::<Vec<_>>()
        .join("\n");
    let tpl = crate::i18n::tr_in(lang, SYSTEM_PROMPT);
    // ponytail: simple field replacement; the values come from settings/scans, they do not
    // contain the template's braces.
    tpl.replace("{site}", &site.name)
        .replace("{host}", &site.host)
        .replace("{root}", &site.magento_root)
        .replace("{php}", &site.php_bin)
        .replace("{scans}", &scan_list)
        .replace("{engine}", engine)
        .replace("{findings}", findings)
}

#[cfg(test)]
mod tests {
    use super::validate_module;

    const OK: &str = "id = \"nou\"\nname = \"n\"\ncategory = \"server\"\n[script]\nshell = \"true\"\n";

    #[test]
    fn every_bundled_module_icon_exists() {
        for s in crate::scan::registry() {
            assert!(super::icon_src(s.icon()).is_some(), "missing icon «{}» la {}", s.icon(), s.id());
        }
    }

    #[test]
    fn help_example_modules_are_valid() {
        for ex in [crate::i18n::tr_in(crate::i18n::Lang::Ro, super::MODULE_EXAMPLE), super::MODULE_EXAMPLE] {
            let body: String = ex.lines().skip(1).collect::<Vec<_>>().join("\n");
            let def: crate::scan::module::ModuleDef = toml::from_str(&body).expect("the example is valid TOML");
            assert_eq!(def.id, "maintenance-flag");
            assert!(def.script.is_some() && def.sql.is_none());
            assert_eq!(def.rules[0].fix_scope, "var");
            assert!(super::icon_src(&def.icon).is_some());
        }
    }

    #[test]
    fn sql_backup_target_parses_update_and_delete() {
        use super::sql_backup_target;
        assert_eq!(
            sql_backup_target("UPDATE admin_user_session SET status = 3 WHERE id = '12'"),
            Some(("admin_user_session".into(), "id = '12'".into()))
        );
        assert_eq!(
            sql_backup_target("DELETE FROM m2_customer_entity WHERE entity_id = '5'"),
            Some(("m2_customer_entity".into(), "entity_id = '5'".into()))
        );
        assert_eq!(sql_backup_target("INSERT INTO t (a) VALUES (1)"), None);
        assert_eq!(sql_backup_target("DELETE FROM t"), None);
        assert_eq!(
            sql_backup_target("UPDATE r SET p = '3' WHERE u = '5' AND EXISTS (SELECT 1 FROM (SELECT id FROM r WHERE id = '3') g)"),
            Some(("r".into(), "u = '5' AND EXISTS (SELECT 1 FROM (SELECT id FROM r WHERE id = '3') g)".into()))
        );
    }



    #[test]
    fn table_cells_sort_numbers_as_numbers() {
        use super::cmp_cells;
        use std::cmp::Ordering::*;
        assert_eq!(cmp_cells("9", "10"), Less);
        assert_eq!(cmp_cells("240", "5"), Greater);
        assert_eq!(cmp_cells("alin", "Elod"), Less);
        assert_eq!(cmp_cells("3", "abc"), Less);
    }

    #[test]
    fn evidence_table_detects_tables() {
        use super::evidence_table;
        let d = "ID | Name | IP\nBOT_PREFIX: 1 | Deep Test | 1.2.3.4\nBOT_PREFIX: 2 | X | -";
        let (h, rows) = evidence_table(d, true).unwrap();
        assert_eq!(h, vec!["ID", "Name", "IP"]);
        assert_eq!(rows[0], vec!["1", "Deep Test", "1.2.3.4"]);
        // no header: consecutive a|b|c rows → table; free text → None
        assert!(evidence_table("1|admin|a@b.c\n2|x|y@z.w", false).is_some());
        assert!(evidence_table("ok: empty crontab", false).is_none());
        assert!(evidence_table("summary: 3 uploaders, 1 with an extension allowlist", false).is_none());
    }

    #[test]
    fn validate_module_closes_loader_differentials() {
        assert_eq!(validate_module("nou.toml", OK), Ok("nou".into()));
        // it would have been loaded as a translation of admin-users, not as the card's module
        assert!(validate_module("admin-users.ro.toml", OK).is_err());
        // the file name must be the id
        assert!(validate_module("other.toml", OK).is_err());
        // it cannot replace a shipped scan
        let shadow = OK.replace("\"nou\"", "\"webshell-ioc\"");
        assert!(validate_module("webshell-ioc.toml", &shadow).is_err());
        // nor a native scan
        let native = OK.replace("\"nou\"", "\"vendor-integrity\"");
        assert!(validate_module("vendor-integrity.toml", &native).is_err());
        assert!(validate_module("../x.toml", OK).is_err());
    }
}



#[cfg(test)]
mod chat_meta {
    use super::*;

    #[test]
    fn legacy_conversations_stay_aligned() {
        let mut c = Conversation {
            id: 1,
            name: String::new(),
            project: String::new(),
            site: "s".into(),
            history: vec![("user".into(), "vechi".into()), ("assistant".into(), "vechi".into())],
            meta: Vec::new(),
            pending_by: String::new(),
            cards: Vec::new(),
            busy: false,
            status: String::new(),
            cancel: Default::default(),
        };
        c.push("user", "nou".into(), String::new());
        c.push("assistant", "răspuns".into(), "codex-cli - gpt-5.6-luna - high".into());
        assert_eq!(c.meta.len(), c.history.len());
        let (_, who, by, at) = c.header(1, Lang::En);
        assert_eq!((who, by.as_str(), at.as_str()), (ASSISTANT_NAME, "", ""));
        let (icon, who, by, at) = c.header(3, Lang::En);
        assert_eq!((icon, who, by.as_str()), (ri::ROBOT, ASSISTANT_NAME, "codex-cli - gpt-5.6-luna - high"));
        assert_eq!(at.len(), "2026-10-09 14:03:22".len());
        assert_eq!(c.header(2, Lang::En).1, "You");
    }
}
