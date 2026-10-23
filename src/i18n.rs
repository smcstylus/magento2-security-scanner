// SMCstylus M2 Scaner – RO/EN translations.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! UI texts and their translations. The language is switchable from Settings → General.
//!
//! The source texts are English and live in the code: `t(lang, "key")` for the
//! texts in [`STRINGS`] and `tr("English text")` (gettext style) for the rest.
//! The Romanian translation lives in `locales/ro.toml`, embedded at compile time:
//! `[keys]` (key → text) and `[texts]` (English text → text). A missing translation
//! falls back to English; a missing key is returned as is, so that a forgotten
//! text shows up in the interface instead of crashing the app.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    #[default]
    Ro,
    En,
}

impl Lang {
        /// The code used in translation file names (`<id>.<code>.toml`).
    pub fn code(&self) -> &'static str {
        match self {
            Lang::Ro => "ro",
            Lang::En => "en",
        }
    }
}

/// (key, English text)
const STRINGS: &[(&str, &str)] = &[
        // navigation
    ("nav.scans", "Scans"),
    ("nav.chat", "Chat"),
    ("nav.journal", "Journal"),
    ("nav.help", "Help"),
    ("nav.about", "About"),
    ("nav.settings", "Settings"),
    ("site.active", "Active site"),
    ("site.none", "— no site —"),
        // scans
    ("scan.run", "\u{f00a} Run selected"),
    ("scan.clear", "\u{eb99} Clear all"),
    ("scan.keep", "Keep previous results"),
    ("scan.selectall", "Select all"),
    ("scan.export", "\u{ed0f} Export report"),
    ("scan.reports_dir", "\u{ed70} Reports folder"),
    ("scan.log_file", "\u{ed0f} Log file"),
    ("scan.reload", "\u{f064} Reload modules"),
    ("scan.empty", "No results yet. Select scans and press Run."),
    ("scan.running", "running"),
    ("scan.done", "done"),
    ("scan.findings", "findings"),
    ("scan.copy", "\u{ecd5} Copy"),
    ("scan.copied", "\u{eb7b} copied"),
    ("scan.no_site", "configure a site first in Settings"),
    ("scan.none_selected", "no scan selected"),
    ("scan.remediation", "What to do:"),
    ("scan.exported", "\u{eb7b} report exported"),
        // kinds
    ("kind.traces", "traces"),
    ("kind.surface", "surface"),
    ("kind.change", "change"),
        // chat
    ("chat.new", "+ New chat"),
    ("chat.send", "Send"),
    ("chat.stop", "Stop"),
    ("chat.cancelled", "\u{f19f} Stopped by you — the reply to this request was discarded."),
    ("chat.hint", "Ask or request an action… (Ctrl+Enter sends)"),
    ("chat.rename", "Rename"),
    ("chat.move", "Move to another project"),
    ("chat.delete", "Delete"),
    ("chat.provider", "Provider:"),
    ("chat.model", "Model:"),
    ("chat.default_saved", "default saved"),
    ("chat.cli_note", "local CLI provider: tools work, but every tool round is a new CLI run — slower than an API provider"),
    ("chat.you", "You"),
    ("chat.assistant", "Assistant"),
    ("chat.approve", "\u{eb81} Approve and run"),
    ("chat.reject", "\u{eb97} Reject"),
    ("chat.no_provider", "No AI provider configured — go to Settings > AI."),
    ("chat.logged_in", "logged in"),
    ("chat.not_logged", "not logged in"),
        // journal
    ("journal.open", "\u{ed0f} Open folder"),
    ("journal.clear", "clear display"),
    ("journal.session", "current session"),
        // settings
    ("set.cat.sites", "Sites"),
    ("set.cat.ai", "AI"),
    ("set.cat.folders", "Folders"),
    ("set.cat.general", "General"),
    ("set.save", "\u{f0b1} Save settings"),
    ("set.saved", "\u{eb7b} saved"),
    ("set.save_err", "save error"),
    ("set.cancel", "discard changes"),
    ("set.site.name", "Name"),
    ("set.site.host", "SSH host"),
    ("set.site.root", "Magento root"),
    ("set.site.php", "PHP binary"),
    ("set.site.domlogs", "Access logs (optional)"),
    ("set.site.sql_host", "SQL host (optional)"),
    ("set.site.sql_host_hint", "SQL host: empty = mysql/mysqldump run on the SSH host; otherwise an SSH alias or user@host. Both hosts also accept docker:[user@]container (local docker exec, no SSH), e.g. docker:shop_db. PHP always runs on the SSH host."),
    ("set.site.key", "Private key (optional)"),
    ("set.site.key_hint", "Empty = ~/.ssh/config is used for this host. Fill only to force a specific key."),
    ("set.site.add", "+ add site"),
    ("set.site.del", "🗑 delete site"),
    ("set.ai.method", "Method"),
    ("set.ai.method.cli", "Logged in"),
    ("set.ai.method.auto", "Auto-detect"),
    ("set.ai.method.key", "API key"),
    ("set.ai.service", "Service"),
    ("set.ai.command", "CLI binary"),
    ("set.ai.baseurl", "Base URL"),
    ("set.ai.model", "Model"),
    ("set.ai.effort", "Effort"),
    ("set.ai.list_models", "\u{f064} list models"),
    ("set.ai.default_provider", "Default provider:"),
    ("set.ai.add", "+ add provider"),
    ("set.ai.del", "🗑 delete provider"),
    ("set.ai.no_key", "uses local login — no API key"),
    ("set.ai.free_only", "Only free models"),
    ("set.gen.lang", "Language"),
    ("set.gen.theme", "Theme"),
    ("set.gen.maxtok", "Max tokens"),
    ("set.folders.intro", "Block writes to media folders the customer doesn't use. A «blocked» folder becomes 555 — nothing can write there. Lift it when you enable a real upload feature."),
    ("set.folders.blocked", "blocked"),
    ("set.folders.writable", "writable"),
    ("set.folders.apply", "Apply blocks"),
    ("set.folders.load", "\u{f064} Read folders"),
    ("set.folders.files", "files"),
        // help / about
    ("help.intro", "Each scan has a kind: traces (already attacked), surface (where one can get in), change (something changed since last check)."),
    ("about.author", "Author"),
    ("about.license", "License"),
    ("about.tagline", "Security audit for Magento 2 on remote servers, with an AI assistant."),
        // sidebar (footer) + projects + detection
    ("side.theme_dark", "Dark theme (click for light)"),
    ("side.theme_light", "Light theme (click for dark)"),
    ("proj.title", "Projects"),
    ("proj.new", "New project"),
    ("proj.none", "no project"),
    ("proj.rename", "Rename project"),
    ("proj.delete", "Delete project (keeps chats)"),
    ("chat.welcome", "Where do we start?"),
    ("chat.welcome_sub", "Pick a ready-made action or type below."),
    ("set.ai.detect", "Detect"),
    ("set.ai.detecting", "looking for installs…"),
    ("set.ai.detected_none", "no install found — type the path manually"),
    ("set.ai.found", "found"),
    ("set.ai.command_hint", "manual path or pick a detected one"),
    ("set.site.host_pick", "pick from ~/.ssh/config"),
    ("set.site.host_manual", "— manual —"),
    ("set.site.host_hint", "type an alias from ~/.ssh/config or user@host"),
    ("set.site.resolved", "resolved from ~/.ssh/config"),
    ("set.site.test", "Test connection"),
    ("set.site.testing", "testing…"),
    ("set.site.test_ssh", "SSH connection"),
    ("set.site.test_root", "Magento root"),
    ("set.site.test_php", "PHP binary"),
    ("set.site.test_env", "app/etc/env.php readable"),
    ("set.site.test_db", "database connection"),
    ("about.scans", "scans"),
    ("help.tab_pages", "App pages"),
    ("help.tab_modules", "Modules"),
    ("help.tab_build", "Build a module"),
    ("help.details", "Details"),
    ("help.page.scans", "Tick the scans and press Run. Results are grouped by severity, with the exact evidence (tables where possible), the “what can be done” text and, where a safe fix exists, the Fix button — which shows you the exact commands before running them and reruns the scan afterwards; before any SQL change the affected rows are saved, with a Restore button. Results with rows that appeared since the previous run carry a NEW tag. Export report writes a Markdown file; Log file opens the session log."),
    ("help.page.ip", "Type an IP or click one in any table. You see where it comes from (hostname, country, network) and everything it requested on the site, from the access logs and archives: suspicious signals, HTTP codes, paths, user agents, recent requests. You can block or unblock it in .htaccess, with a backup and a site check after writing."),
    ("help.page.chat", "The AI assistant runs scans, reads from the server (read-only commands) and queries the database on its own. Every change is proposed as an Action Card: you see the commands and you decide. Conversations are organised into projects; the provider and model are chosen at the top of the page."),
    ("help.page.journal", "Everything that happened in the session: scans, fixes, blocks, error messages. Every session has its own log file."),
    ("help.page.settings", "Sites (SSH host from ~/.ssh/config or manual, Magento root, PHP, with Test connection), AI providers (CLI or API key, CLI detection, models), media folders (555 lock) and general (language, theme, Matrix effect, scheduled scan with notification, max tokens)."),
    ("help.build_intro", "A module is a TOML file: a shell script or an SQL query that runs on the server, plus rules that turn the output into results. Your modules go in ~/.config/smcstylus-m2-scaner/modules/ and load at start-up or with Reload modules — no recompiling. The AI assistant can propose modules (with your approval)."),
    ("help.build_how", "The script prints lines with a marker (e.g. ALERT_X: …) or table rows “MARKER | a | b | c”; each rule looks for its marker and creates a result with the matching lines as evidence. The logic lives in the script (where grep -E is real regex); the rule only looks for the text (alternatives separated by |). With header, the evidence becomes a table; with fix, every row gets a button that runs the command after confirmation."),
    ("help.build_tr", "Translation: next to <id>.toml (English) put <id>.ro.toml with name, description, help and one [[rule]] per rule (matched by pattern) with title, remediation, header, fix_label; in [output] put pairs “phrase from the script” = “translation”. Missing fields fall back to the base text. Bump version on every change."),
    ("help.fields", "Fields"),
    ("help.example", "Full example"),
    ("scan.fix", "Fix"),
    ("scan.fix_all", "Fix all"),
    ("scan.load_more", "Load more"),
    ("nav.cache", "Cache Management"),
    ("cache.flush_magento", "Flush Magento Cache"),
    ("cache.flush_storage", "Flush Cache Storage"),
    ("cache.reload", "Reload the status"),
    ("cache.select_all", "Select all"),
    ("cache.mass_refresh", "Refresh"),
    ("cache.mass_enable", "Enable"),
    ("cache.mass_disable", "Disable"),
    ("cache.submit", "Apply to selected"),
    ("cache.refresh_invalidated", "Refresh invalidated"),
    ("cache.col_type", "Cache type"),
    ("cache.col_desc", "Description"),
    ("cache.col_tags", "Tags"),
    ("cache.col_status", "Status"),
    ("cache.col_impact", "What it holds and the impact of cleaning it"),
    ("cache.additional", "Additional Cache Management"),
    ("cache.flush_images", "Flush Catalog Images Cache"),
    ("cache.flush_jscss", "Flush JavaScript/CSS Cache"),
    ("cache.flush_static", "Flush Static Files Cache"),
    ("cache.static_prod", "Unavailable in production mode (as in Magento): the store would have no CSS/JS until setup:static-content:deploy."),
    ("cache.explain", "What every button does"),
    ("cache.types_explain", "The cache types"),
    ("cache.help.flush_magento", "bin/magento cache:clean — removes only Magento's entries (by tag) from the enabled cache types. Safe and routine: after configuration, layout or content changes that don't show on the site. Pages are generated again on the first visit, so for a few minutes the site is a bit slower. It doesn't touch other data in the same Redis."),
    ("cache.help.flush_storage", "bin/magento cache:flush — empties the whole cache storage (var/cache, var/page_cache or the Redis database used), including whatever other applications or other stores sharing the same Redis database wrote there. More drastic than Flush Magento Cache: the server has to rebuild everything and other applications lose their cache too. Use it when Flush Magento Cache is not enough (corrupt cache, changes that still don't show)."),
    ("cache.help.refresh", "bin/magento cache:clean <types> — cleans only the ticked types. The most targeted: e.g. only Configuration after a changed setting, without touching the Page Cache."),
    ("cache.help.invalidated", "Cleans only the types marked INVALIDATED — the ones Magento flagged as out of date after a change (e.g. a saved product). It is exactly what the yellow message in the admin suggests."),
    ("cache.help.enable", "bin/magento cache:enable <types> — turns the ticked types back on. In production every type should be enabled."),
    ("cache.help.disable", "bin/magento cache:disable <types> — turns the ticked types off: Magento stops using them altogether. Useful only for debugging; disabling the Page Cache or Configuration slows the store down a lot and raises the server load. Don't leave them off."),
    ("cache.help.images", "Deletes pub/media/catalog/product/cache — the resized product images. They are regenerated on the first display of each image: heavy CPU use and slow pages until all are rebuilt, and on large catalogs it can take hours. Use it after changing the theme's image sizes or after replacing original images."),
    ("cache.help.jscss", "Deletes pub/static/_cache/merged — the merged JS/CSS files (when merging is on). They are rebuilt on the first request; small impact. Use it after changing the merge/minify settings."),
    ("cache.help.static", "Deletes pub/static and var/view_preprocessed — all of the theme's static files. In developer mode they regenerate on their own; in production mode the store has no CSS/JS until you run setup:static-content:deploy, which is why the button is disabled in production (as in Magento)."),
    ("table.sort", "click: sort by this column (click again: reverse, a third time: original order)"),
    ("scan.actions", "Actions"),
    ("scan.for_all", "all"),
    ("scan.input", "Value"),
    ("scan.input_number", "digits only (1–10)"),
    ("scan.input_name", "letters, digits and . _ - only (max 64)"),
    ("card.refresh", "Reload the server information"),
    ("card.server", "Server"),
    ("card.os", "System"),
    ("card.disk", "Free disk"),
    ("card.store", "Store"),
    ("card.link_hint", "click: open in the browser · right-click: copy"),
    ("scan.new", "NEW"),
    ("scan.new_hint", "rows that were not there in the previous run of this scan"),
    ("set.gen.timer", "Scheduled scan"),
    ("set.gen.timer_every", "every"),
    ("set.gen.timer_install", "Install / update"),
    ("set.gen.timer_remove", "Stop"),
    ("set.gen.timer_legacy", "A scheduled scan from an older version is still installed under the old name (site {site}, every {hours} h). It keeps running; move it to the new name to manage it from here."),
    ("set.gen.timer_move", "Move the scheduled scan"),
    ("set.gen.timer_hint", "A systemd user timer: runs every scan for the active site and sends a desktop notification when new critical or high findings appear — even with the app closed."),
    ("scan.restore", "Restore (undo the fix)"),
    ("scan.open_backups", "Backups folder"),
    ("scan.click_copy", "click to copy"),
    ("scan.fix_title", "Confirm the fix"),
    ("scan.fix_intro", "The commands below run on {site} over SSH, exactly as written, then the scan runs again:"),
    ("scan.fix_run", "Run"),
    ("scan.fix_running", "applying the fix…"),
    ("scan.fix_ok", "fix applied — rescanning"),
    ("scan.fix_failed", "the fix failed"),
    ("set.gen.matrix", "Matrix effect while searching"),
    ("set.gen.matrix_hint", "falling characters in the results panel while a scan or IP search runs"),
    ("nav.ip", "IP Scanner"),
    ("ip.hint", "IP address (IPv4 or IPv6)"),
    ("ip.scan", "Scan"),
    ("ip.scanning", "searching access logs and archives…"),
    ("ip.invalid", "Invalid IP address."),
    ("ip.open", "Open in IP Scanner"),
    ("ip.geo", "Where it comes from"),
    ("ip.host", "Hostname"),
    ("ip.location", "Location"),
    ("ip.network", "Network"),
    ("ip.tz", "Time zone"),
    ("ip.activity", "Activity on"),
    ("ip.total", "Requests"),
    ("ip.first", "First"),
    ("ip.last", "Last"),
    ("ip.truncated", "analysing the first 20,000 lines"),
    ("ip.none", "No request from this IP in the site's logs."),
    ("ip.flags", "Suspicious signals"),
    ("ip.domains", "Domains"),
    ("ip.statuses", "HTTP codes"),
    ("ip.methods", "Methods"),
    ("ip.paths", "Most requested paths"),
    ("ip.agents", "User agents"),
    ("ip.recent", "Recent requests"),
    ("ip.block", "Block IP"),
    ("ip.unblock", "Unblock"),
    ("ip.blocked_badge", "BLOCKED in .htaccess"),
    ("ip.not_blocked", "not blocked"),
    ("ip.confirm_block", "Block {ip} on {site}? It is added to .htaccess, with a backup and a site check."),
    ("ip.confirm_unblock", "Unblock {ip} on {site}?"),
    ("ip.yes", "Yes"),
    ("ip.cancel", "Cancel"),
    ("ip.blocked_list", "IPs blocked on"),
    ("ip.blocked_none", "No IP blocked from the app."),
    ("ip.applying", "applying to .htaccess…"),
    ("ip.cache_note", "The block applies to requests that reach the server (POST, API, PHP, uncached pages). Pages already in the Varnish cache may still be served."),
    ("ip.count", "Count"),
    ("ip.stale_notice", "The .htaccess blocks are in an older form that can be bypassed: {sections}. Updating rewrites only their conditions; what is blocked stays the same."),
    ("ip.stale_update", "Update .htaccess blocks"),
    ("ip.confirm_stale", "Update the .htaccess blocks ({sections}) on {site}? .htaccess and pub/.htaccess are rewritten, with a backup and a site check."),
    ("col.time", "Time"),
    ("col.domain", "Domain"),
    ("col.method", "Method"),
    ("col.path", "Path"),
    ("col.status", "Status"),
    ("col.agent", "User agent"),
    ("col.category", "Category"),
    ("chat.exec_result", "Execution result"),
    ("card.module_title", "New scan module"),
    ("card.module_why", "Writes {file}. The script runs on the server without remote_read's restrictions — read it before approving."),
    ("card.module_written", "Module written to {path}. Press «Reload modules»."),
    ("card.write_failed", "write failed"),
    ("set.site.test_wp", "\u{f309} this folder holds WordPress (wp-config.php), not Magento — the scanner has nothing to check here."),
    ("set.site.test_agent", "\u{f309} the SSH agent is empty: the key has a passphrase and is not loaded (e.g. after a reboot). Run in a terminal: ssh-add <key> — then test again."),
    ("about.credits", "Credits"),
    ("about.icons", "Icons"),
    ("about.built", "Built with"),
        // AI texts
    ("nav.aitext", "AI texts"),
    ("help.page.aitext", "Searches the shop texts for leftovers of chatbots: citation markers (ChatGPT, Gemini, Perplexity…), chatbot phrases, leftover Markdown, invisible characters, placeholders and forgotten demo content. Pick the sources and the store view, press Scan; each row shows what was found, how sure it is and the snippet. Nothing is written without a preview (Now / After cleaning) and an approval; \"Clean all\" takes only the visible \"Sure AI\" rows. The old value is saved first, and every cleaned row can be restored from the \"Cleaned\" tab."),
    ("aitext.title", "AI leftovers in texts"),
    ("aitext.no_site", "Pick a site in the sidebar."),
    ("aitext.last_scan", "last scan:"),
    ("aitext.just_now", "just now"),
    ("aitext.ago", "{n} min ago"),
    ("aitext.tab_results", "Results"),
    ("aitext.tab_cleaned", "Cleaned"),
    ("aitext.where", "WHERE TO LOOK"),
    ("aitext.what", "WHAT TO LOOK FOR"),
    ("aitext.store", "STORE VIEW"),
    ("aitext.store_all", "All (including default)"),
    ("aitext.src.products", "Products"),
    ("aitext.sub.desc", "Description"),
    ("aitext.sub.short", "Short description"),
    ("aitext.sub.meta", "Meta (title, description)"),
    ("aitext.sub.name", "Product name"),
    ("aitext.src.categories", "Categories"),
    ("aitext.src.cms_pages", "CMS pages"),
    ("aitext.src.cms_blocks", "CMS blocks"),
    ("aitext.src.widgets", "Widgets"),
    ("aitext.src.blog_posts", "Blog posts"),
    ("aitext.src.reviews", "Reviews"),
    ("aitext.src.product_desc", "Product · description"),
    ("aitext.src.product_short", "Product · short description"),
    ("aitext.src.product_meta", "Product · meta"),
    ("aitext.src.product_name", "Product · name"),
    ("aitext.src.category", "Category"),
    ("aitext.src.cms_page", "CMS page"),
    ("aitext.src.cms_block", "CMS block"),
    ("aitext.src.widget", "Widget"),
    ("aitext.src.blog", "Blog post"),
    ("aitext.src.review", "Review"),
    ("aitext.counting", "Counting the values in each source…"),
    ("aitext.counts_err", "Counting failed"),
    ("aitext.grp.citations", "Citation markers"),
    ("aitext.grp.phrases", "Chatbot phrases"),
    ("aitext.grp.markdown", "Leftover Markdown"),
    ("aitext.grp.invisible", "Invisible characters"),
    ("aitext.grp.placeholders", "Placeholders [..]"),
    ("aitext.grp.demo", "Forgotten demo content"),
    ("aitext.providers", "ChatGPT, Gemini, Perplexity, Copilot, Claude, Grok, DeepSeek"),
    ("aitext.cat_err", "Your ai-patterns.toml has an error — using only the built-in catalog"),
    ("aitext.scan", "Scan"),
    ("aitext.scanning", "Scanning the shop texts…"),
    ("aitext.scan_err", "The scan failed"),
    ("aitext.filter_hint", "Filter the results (SKU, title, text)…"),
    ("aitext.lvl_all", "All levels"),
    ("aitext.lvl_only", "Only"),
    ("aitext.clean_all", "Clean everything \"Sure AI\" ({n})"),
    ("aitext.tier.sure", "Sure AI"),
    ("aitext.tier.review", "To review"),
    ("aitext.tier.info", "Info"),
    ("aitext.col_source", "Source"),
    ("aitext.col_element", "Item"),
    ("aitext.col_store", "Store"),
    ("aitext.col_found", "What was found"),
    ("aitext.col_tier", "Certainty"),
    ("aitext.col_fragment", "Snippet"),
    ("aitext.col_when", "When"),
    ("aitext.col_state", "State"),
    ("aitext.check_tip", "Show this row's preview"),
    ("aitext.clean", "Clean"),
    ("aitext.report_only", "report only"),
    ("aitext.open_admin", "Open in admin"),
    ("aitext.hint_start", "Pick where and what to look for, then press Scan. Scanning only reads."),
    ("aitext.nothing", "Nothing found with the current choices."),
    ("aitext.hidden", "{n} rows hidden by the filters"),
    ("aitext.preview", "Preview"),
    ("aitext.now", "NOW"),
    ("aitext.after", "AFTER CLEANING"),
    ("aitext.after_restore", "AFTER RESTORING"),
    ("aitext.approve", "Approve and clean"),
    ("aitext.cancel", "Cancel"),
    ("aitext.review_note", "\"To review\" row: read the preview — it may be text written by a person."),
    ("aitext.nothing_to_clean", "Nothing to clean automatically in this row — report only."),
    ("aitext.legend_sure", "a marker that cannot appear otherwise — safe to clean"),
    ("aitext.legend_review", "may be AI, may be copy-paste/translation"),
    ("aitext.legend_info", "not AI, but worth knowing (report only)"),
    ("aitext.backup_note", "Before any cleaning the old value is saved; every cleaned row has \"Restore\" in the \"Cleaned\" tab."),
    ("aitext.applying", "Writing to the shop (backup, then guarded write)…"),
    ("aitext.result", "Cleaning result"),
    ("aitext.close", "Close"),
    ("aitext.r_applied", "Applied"),
    ("aitext.r_stale", "Changed meanwhile"),
    ("aitext.r_failed", "Failed"),
    ("aitext.r_unknown", "Unknown"),
    ("aitext.stale_note", "the value changed after the scan — nothing was written; rescan"),
    ("aitext.unknown_note", "a write may have happened; check it. It can be restored from \"Cleaned\""),
    ("aitext.cache_ok", "The cache of the touched pages was invalidated."),
    ("aitext.cache_err", "Cache invalidation failed (the text is written; flush the cache from Cache Management)"),
    ("aitext.search_note", "The shop search shows the old text until the next catalog reindex."),
    ("aitext.backup", "Backup"),
    ("aitext.bulk_title", "Clean everything \"Sure AI\""),
    ("aitext.bulk_intro", "{n} rows will be cleaned. Only the \"Sure AI\" markers are removed; anything \"To review\" stays untouched. Go through the previews before approving."),
    ("aitext.prev", "Previous"),
    ("aitext.next", "Next"),
    ("aitext.approve_all", "Approve and clean all ({n})"),
    ("aitext.cleaned_intro", "The rows cleaned on this site, newest first."),
    ("aitext.cleaned_empty", "No row cleaned on this site yet."),
    ("aitext.reload", "Reload"),
    ("aitext.st_active", "active"),
    ("aitext.st_restored", "restored"),
    ("aitext.restore", "Restore"),
    ("aitext.restore_title", "Restore the old value"),
    ("aitext.restore_note", "It is written only if the shop value is still the one written when cleaning; otherwise nothing is touched. A backup is made first."),
    ("aitext.restore_bad", "The journal entry cannot be read — not restoring."),
    ("aitext.restored_ok", "Restored:"),
    ("aitext.restored_cache", "Cached pages may show the cleaned text until the cache is flushed."),
    ("aitext.restore_changed", "the value changed after cleaning — not restoring"),
        // Reviews
    ("nav.reviews", "Reviews"),
    ("help.page.reviews", "The site's native Magento reviews, with a coloured verdict on every row: \"Attack / malware\" (code in the review), \"Bot / spam\" (links, spam, gibberish, bursts, copied texts), \"Question\" (the customer expects an answer) and \"Not suspect\" (including genuine negative reviews); the short reason sits under the label. The cards at the top filter by verdict; above the table you filter by year / month / day, status, verdict, store, name and text. The actions (approve, pending, not approved, edit, delete) go through Magento, which recomputes the review count and the average per product; each asks for a confirmation with the number of reviews, makes a local backup first and can be restored from the \"History\" tab. The verdict can be corrected by hand (kept locally, per site). Review data never goes to the chat assistant."),
    ("reviews.title", "Reviews"),
    ("reviews.no_site", "Pick a site in the sidebar."),
    ("reviews.noun_one", "review"),
    ("reviews.noun_many", "reviews"),
    ("reviews.reload", "Reload"),
    ("reviews.loading", "Loading… {n} reviews"),
    ("reviews.tab_list", "Reviews"),
    ("reviews.tab_history", "History"),
    ("reviews.load_err", "Cannot read the reviews"),
    ("reviews.rules_err", "Your verdict rules have an error, using only the bundled rules"),
    ("reviews.running", "Running an action through Magento on {site}… (other actions wait)"),
    ("reviews.restoring", "Restoring reviews on {site}… (other actions wait)"),
    ("reviews.card_tip", "Click: show only this verdict (click again: all)"),
    ("reviews.v.attack", "Attack / malware"),
    ("reviews.v.bot", "Bot / spam"),
    ("reviews.v.question", "Question"),
    ("reviews.v.question_long", "Question, not a review"),
    ("reviews.v.ok", "Not suspect"),
    ("reviews.manual", "manual"),
    ("reviews.st.approved", "Approved"),
    ("reviews.st.pending", "Pending"),
    ("reviews.st.not_approved", "Not approved"),
    ("reviews.st.unknown", "unknown (id {n})"),
    ("reviews.st.unknown_short", "unknown"),
    ("reviews.f_all", "all"),
    ("reviews.f_year", "Year"),
    ("reviews.f_month", "Month"),
    ("reviews.f_day", "Day"),
    ("reviews.f_status", "Status"),
    ("reviews.f_verdict", "Verdict"),
    ("reviews.f_store", "Store"),
    ("reviews.f_name", "Name"),
    ("reviews.f_text", "Search title and text"),
    ("reviews.f_reset", "Reset filters"),
    ("reviews.shown", "{n} of {m}"),
    ("reviews.selected", "{n} selected:"),
    ("reviews.unselect", "Clear selection"),
    ("reviews.select_all", "Check / uncheck everything shown"),
    ("reviews.delete_attack_tip", "Only the \"Attack / malware\" rows shown now (after the filters)"),
    ("reviews.none", "The site has no reviews."),
    ("reviews.none_filtered", "No review matches the filters."),
    ("reviews.c.id", "ID"),
    ("reviews.c.date", "Date"),
    ("reviews.c.status", "Status"),
    ("reviews.c.verdict", "Verdict"),
    ("reviews.c.name", "Name"),
    ("reviews.c.review", "Review"),
    ("reviews.c.rating", "Rating"),
    ("reviews.c.product", "Product"),
    ("reviews.c.store", "Store"),
    ("reviews.c.ip", "IP"),
    ("reviews.actions", "Actions"),
    ("reviews.a.approve", "Approve"),
    ("reviews.a.pending", "Pending"),
    ("reviews.a.pend", "Set pending"),
    ("reviews.a.reject", "Not approve"),
    ("reviews.a.delete", "Delete"),
    ("reviews.a.delete_n", "Delete ({n})"),
    ("reviews.a.delete_attack", "Delete everything \"Attack / malware\" ({n})"),
    ("reviews.a.edit", "Edit"),
    ("reviews.a.mark", "Mark manually"),
    ("reviews.a.auto", "Automatic"),
    ("reviews.a.open_product", "Open the product"),
    ("reviews.a.open_admin", "Open in the Magento admin"),
    ("reviews.effect.approve", "Approves {n} {noun} (they appear on the product page); can be restored from History."),
    ("reviews.effect.pending", "Sets {n} {noun} to pending (they disappear from the product page); can be restored from History."),
    ("reviews.effect.reject", "Marks {n} {noun} as not approved (they disappear from the product page); can be restored from History."),
    ("reviews.effect.delete", "{n} {noun} will be deleted permanently, with their rating votes; can be restored from History."),
    ("reviews.effect.save", "Review #{id} is saved through Magento with the values in the form; can be restored from History."),
    ("reviews.confirm_title", "Confirm the action"),
    ("reviews.confirm_note", "A local backup of the review rows (details, stores, votes) is made first. The action goes through Magento, which recomputes the review count and the average per product and clears the product page cache."),
    ("reviews.confirm", "Confirm ({n})"),
    ("reviews.cancel", "Cancel"),
    ("reviews.result", "Result"),
    ("reviews.close", "Close"),
    ("reviews.r_done", "Done"),
    ("reviews.r_failed", "Failed"),
    ("reviews.r_restore_hint", "The action can be restored from the \"History\" tab."),
    ("reviews.backup", "Backup"),
    ("reviews.journal_id", "journal entry"),
    ("reviews.customer", "registered customer #{n}"),
    ("reviews.guest", "guest (no account)"),
    ("reviews.edit_title", "Edit review"),
    ("reviews.edit_loading", "Fetching the full text and the ratings…"),
    ("reviews.edit_err", "Cannot read the review"),
    ("reviews.e_title", "Title"),
    ("reviews.e_detail", "Text"),
    ("reviews.e_nickname", "Name"),
    ("reviews.e_status", "Status"),
    ("reviews.e_stores", "Visible in"),
    ("reviews.e_unvoted", "no rating (an existing vote stays unchanged)"),
    ("reviews.e_no_ratings", "No active rating on the review's store."),
    ("reviews.e_save", "Save"),
    ("reviews.history_intro", "The review actions on this site, newest first."),
    ("reviews.history_empty", "No review action on this site yet."),
    ("reviews.reload_journal", "Reload"),
    ("reviews.h_when", "When"),
    ("reviews.h_action", "Action"),
    ("reviews.h_ids", "Reviews"),
    ("reviews.h_state", "State"),
    ("reviews.h_undo", "undo"),
    ("reviews.h_active", "active"),
    ("reviews.h_restored", "restored"),
    ("reviews.restore", "Restore"),
    ("reviews.redo", "Redo the action"),
    ("reviews.restore_title", "Restore the reviews"),
    ("reviews.restore_count", "{n} {noun} are put back as they were before this action."),
    ("reviews.restore_note", "A copy of the current state is made first; then the rows come back from the action's backup and Magento recomputes the affected products. The restore also shows up in History and can be undone. If a newer action exists on the same reviews, it must be restored first."),
    ("reviews.restored_ok", "Restored:"),
    ("reviews.cache_err", "The write is done, but cache invalidation failed (flush the cache from Cache Management)"),
        // same English word as a `tr` text, different Romanian
    ("card.running", "running"),
    ("report.failed", "failed"),
];

/// UI language, for texts generated far from the UI (SSH errors, catalog,
/// AI, reports) where it makes no sense to carry `Lang` through every function.
/// Updated on every frame from `App::update`.
static CURRENT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

pub fn set_current(lang: Lang) {
    CURRENT.store(lang as u8, std::sync::atomic::Ordering::Relaxed);
}

pub fn current() -> Lang {
    if CURRENT.load(std::sync::atomic::Ordering::Relaxed) == Lang::En as u8 { Lang::En } else { Lang::Ro }
}

/// A translation file: `[keys]` (key → text) and `[texts]` (English text → text).
#[derive(Debug, Default, Deserialize)]
struct Catalog {
    #[serde(default)]
    keys: HashMap<String, String>,
    #[serde(default)]
    texts: HashMap<String, String>,
}

const RO_TOML: &str = include_str!("../locales/ro.toml");

fn ro() -> &'static Catalog {
    static RO: OnceLock<Catalog> = OnceLock::new();
        // the file is embedded and checked by the tests; a broken one only loses the translation
    RO.get_or_init(|| toml::from_str(RO_TOML).unwrap_or_else(|e| {
        eprintln!("locales/ro.toml: {e}");
        Catalog::default()
    }))
}

/// Translates an English source text into `lang` (English when it has no translation).
pub fn tr_in(lang: Lang, en: &str) -> &str {
    match lang {
        Lang::En => en,
        Lang::Ro => ro().texts.get(en).map(String::as_str).unwrap_or(en),
    }
}

/// Translates an English source text into the interface's current language.
pub fn tr(en: &str) -> &str {
    tr_in(current(), en)
}

pub fn t(lang: Lang, key: &str) -> &'static str {
    let Some((_, en)) = STRINGS.iter().find(|(k, _)| *k == key) else {
            // Missing key: returns the key, visible in the UI.
        return leak_key(key);
    };
    match lang {
        Lang::En => en,
        Lang::Ro => ro().keys.get(key).map(String::as_str).unwrap_or(en),
    }
}

/// Translation of a scan `kind`.
pub fn kind_label(lang: Lang, kind: &str) -> &'static str {
    match kind {
        "traces" => t(lang, "kind.traces"),
        "surface" => t(lang, "kind.surface"),
        "change" => t(lang, "kind.change"),
        _ => "",
    }
}

/// Module categories are identifiers in TOML ("database");
/// when displaying we translate them. An unknown one (a user-written module) stays
/// as it is.
pub fn category_label(lang: Lang, cat: &str) -> String {
    let en = match cat {
        "database" => "database",
        "integrity" => "integrity",
        "filesystem" => "filesystem",
        "server" => "server",
        "web" => "web",
        other => return other.to_string(),
    };
    tr_in(lang, en).to_string()
}

/// Missing keys are rare (development errors); we "leak" them once so
/// we can return `&'static str` without complicating the signature of `t`.
fn leak_key(key: &str) -> &'static str {
    Box::leak(key.to_string().into_boxed_str())
}

#[cfg(test)]
mod source_check;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn known_and_missing() {
        assert_eq!(t(Lang::Ro, "nav.scans"), "Scanări");
        assert_eq!(t(Lang::En, "nav.scans"), "Scans");
        assert_eq!(t(Lang::Ro, "missing.key"), "missing.key");
        assert_eq!(tr_in(Lang::Ro, "Not translated"), "Not translated");
        assert_eq!(tr_in(Lang::Ro, "low"), "scăzut");
        assert_eq!(tr_in(Lang::En, "low"), "low");
        assert_eq!(kind_label(Lang::En, "traces"), "traces");
    }
}

/// Glyphs from the Remix Icon font (embedded as a fallback font in main.rs),
/// for icons in text. The codes come from remixicon.css.
pub mod ri {
    pub const CLOSE: &str = "\u{eb99}";
    pub const REFRESH: &str = "\u{f064}";
    pub const CHECK: &str = "\u{eb7b}";
    pub const DOT: &str = "\u{eb7c}";
    pub const DOT_EMPTY: &str = "\u{eb7d}";
    pub const WARN: &str = "\u{eca1}";
    pub const MORE: &str = "\u{ef78}";
    pub const TOOL: &str = "\u{f21b}";
    pub const MOON: &str = "\u{ef75}";
    pub const SUN: &str = "\u{f1bf}";
    pub const SAVE: &str = "\u{f0b1}";
    pub const ARROW: &str = "\u{ea6c}";
    pub const DOWN: &str = "\u{ea4e}";
    pub const UP: &str = "\u{ea78}";
    pub const LOGO: &str = "\u{f0cf}";
    pub const ROBOT: &str = "\u{f419}";
    pub const USER: &str = "\u{f264}";
}
