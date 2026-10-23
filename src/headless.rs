// SMCstylus M2 Scaner – headless scan.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! Headless scan (`SMCstylus-m2-scaner --scan [site]`), for scheduled runs
//! with a systemd user timer: runs all scans,
//! compares with the previous run and sends a desktop notification when new
//! critical/high results appear.

use crate::config::AppConfig;
use crate::i18n::tr;
use crate::scan::ScanCtx;
use anyhow::{bail, Context, Result};
use std::path::PathBuf;

const UNIT: &str = "smc-m2-scanner-scan";

/// Runs the scans for the site (the first one in the config by default). Returns the
/// exit code: 0 = nothing new and serious, 2 = new critical/high results.
pub fn run(site_name: Option<&str>) -> Result<i32> {
    let cfg = AppConfig::load()?;
    crate::i18n::set_current(cfg.general.lang);
    crate::report::harden_data_dir();
    let site = match site_name {
        Some(n) => cfg.sites.iter().find(|s| s.name == n).cloned().with_context(|| format!("{}: {n}", tr("unknown site")))?,
        None => cfg.sites.first().cloned().context(tr("no site in the configuration"))?,
    };
    // Read-only: an older form is reported, never rewritten from here.
    match crate::ipscan::stale_section_names(&site) {
        Ok(stale) if !stale.is_empty() => println!("{}: {}", tr("WARNING: the .htaccess blocks are in an older form that can be bypassed — update them from the IP Scanner"), stale.join(", ")),
        Ok(_) => {}
        Err(e) => eprintln!("{}: {e:#}", tr("checking the .htaccess blocks failed")),
    }
    let ctx = ScanCtx::with_lang(site.clone(), cfg.general.lang);
    let mut history = crate::history::load();
    let mut serious: Vec<(String, String, usize)> = Vec::new();
    for scan in crate::scan::registry() {
        let o = scan.run(&ctx);
        let _ = crate::report::append_outcome(&o);
        let key = crate::history::key(&site.name, scan.id());
        for (title, n) in crate::history::new_serious(history.get(&key), &o) {
            serious.push((scan.name_in(cfg.general.lang).to_string(), title, n));
        }
        println!(
            "{:<28} {:>3} {}{}",
            scan.id(),
            o.findings.len(),
            tr("findings"),
            o.error.as_deref().map(|e| format!("  [{e}]")).unwrap_or_default()
        );
        if o.ok {
            history.insert(key, o);
        }
    }
    crate::history::save(&history);
    if serious.is_empty() {
        println!("{}", tr("nothing new critical or high"));
        return Ok(0);
    }
    let body: Vec<String> = serious.iter().map(|(s, t, n)| format!("{s}: {t} (+{n})")).collect();
    println!("{}", body.join("\n"));
    let title = format!("SMCstylus M2 Scaner — {}: {} {}", site.name, serious.len(), tr("new serious findings"));
    let _ = std::process::Command::new("notify-send")
        .args(["--urgency=critical", "--app-name=SMCstylus M2 Scaner", "--icon=smc-m2-scanner", &title, &body.join("\n")])
        .status();
    Ok(2)
}

fn units_dir() -> PathBuf {
    dirs::config_dir().unwrap_or_else(|| PathBuf::from("~/.config")).join("systemd/user")
}

/// Installs and starts the timer: one scan every `hours` hours (the first one
/// 10 minutes after the session starts).
pub fn install_timer(site: &str, hours: u32) -> Result<String> {
    if hours == 0 {
        bail!("{}", tr("the interval must be at least one hour"));
    }
    if site.is_empty() || !site.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
        bail!("{}: {site}", tr("site name not usable for the timer"));
    }
    let exe = std::env::current_exe()?;
    let dir = units_dir();
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        dir.join(format!("{UNIT}.service")),
        format!(
            "[Unit]\nDescription=SMCstylus M2 Scaner — scheduled scan ({site})\n\n[Service]\nType=oneshot\nExecStart={} --scan {site}\nSuccessExitStatus=2\n",
            exe.display()
        ),
    )?;
    std::fs::write(
        dir.join(format!("{UNIT}.timer")),
        format!("[Unit]\nDescription=SMCstylus M2 Scaner — every {hours} hours\n\n[Timer]\nOnStartupSec=10min\nOnUnitActiveSec={hours}h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"),
    )?;
    systemctl(&["daemon-reload"])?;
    systemctl(&["enable", "--now", &format!("{UNIT}.timer")])?;
    Ok(timer_status())
}

pub fn remove_timer() -> Result<String> {
    let _ = systemctl(&["disable", "--now", &format!("{UNIT}.timer")]);
    for ext in ["service", "timer"] {
        let _ = std::fs::remove_file(units_dir().join(format!("{UNIT}.{ext}")));
    }
    systemctl(&["daemon-reload"])?;
    Ok(timer_status())
}

/// Timer status on one line (active + next run).
pub fn timer_status() -> String {
    let out = std::process::Command::new("systemctl")
        .args(["--user", "list-timers", &format!("{UNIT}.timer"), "--no-pager", "--no-legend"])
        .output();
    match out {
        Ok(o) if !String::from_utf8_lossy(&o.stdout).trim().is_empty() => {
            let line = String::from_utf8_lossy(&o.stdout).trim().to_string();
            format!("{} — {}", tr("active"), line.split_whitespace().take(4).collect::<Vec<_>>().join(" "))
        }
        _ => tr("not installed").to_string(),
    }
}

fn systemctl(args: &[&str]) -> Result<()> {
    let st = std::process::Command::new("systemctl").arg("--user").args(args).status()?;
    if !st.success() {
        bail!("systemctl --user {} -> {st}", args.join(" "));
    }
    Ok(())
}
