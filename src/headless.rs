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

const UNIT: &str = "smcstylus-m2-scaner-scan";
/// The unit name before 1.15.0 (moved from Settings → General).
const LEGACY_UNIT: &str = "smc-m2-scanner-scan";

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
        .args(["--urgency=critical", "--app-name=SMCstylus M2 Scaner", "--icon=smcstylus-m2-scaner", &title, &body.join("\n")])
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
    write_units(site, hours)?;
    systemctl(&["daemon-reload"])?;
    systemctl(&["enable", "--now", &format!("{UNIT}.timer")])?;
    Ok(timer_status())
}

fn write_units(site: &str, hours: u32) -> Result<()> {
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
    Ok(())
}

/// The scheduled scan installed before 1.15.0 under the old unit name, as
/// (site, hours). It keeps working (same binary); Settings → General offers
/// to move it with one click instead of touching systemd at every start.
pub fn legacy_timer() -> Option<(String, u32)> {
    let read = |ext: &str| std::fs::read_to_string(units_dir().join(format!("{LEGACY_UNIT}.{ext}"))).ok();
    parse_legacy(&read("service")?, &read("timer")?)
}

fn parse_legacy(service: &str, timer: &str) -> Option<(String, u32)> {
    let site = service.lines().find_map(|l| l.strip_prefix("ExecStart="))?.rsplit_once(" --scan ")?.1.trim().to_string();
    let hours = timer.lines().find_map(|l| l.strip_prefix("OnUnitActiveSec="))?.trim().strip_suffix('h')?.parse().ok()?;
    Some((site, hours))
}

/// Moves the old scheduled scan to the new unit name: same site and interval,
/// the new timer enabled only if the old one was; the old units are removed
/// only after the new ones are written.
pub fn move_legacy_timer() -> Result<String> {
    let (site, hours) = legacy_timer().context(tr("no scheduled scan under the old name"))?;
    let was_enabled = std::process::Command::new("systemctl")
        .args(["--user", "is-enabled", "--quiet", &format!("{LEGACY_UNIT}.timer")])
        .status()
        .is_ok_and(|s| s.success());
    write_units(&site, hours)?;
    systemctl(&["daemon-reload"])?;
    if was_enabled {
        systemctl(&["enable", "--now", &format!("{UNIT}.timer")])?;
    }
    let _ = systemctl(&["disable", "--now", &format!("{LEGACY_UNIT}.timer")]);
    for ext in ["service", "timer"] {
        let _ = std::fs::remove_file(units_dir().join(format!("{LEGACY_UNIT}.{ext}")));
    }
    systemctl(&["daemon-reload"])?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_old_units() {
        let service = "[Unit]\nDescription=x\n\n[Service]\nType=oneshot\nExecStart=/home/u/.local/bin/SMCstylus-m2-scaner --scan shop-live\nSuccessExitStatus=2\n";
        let timer = "[Timer]\nOnStartupSec=10min\nOnUnitActiveSec=6h\nPersistent=true\n";
        assert_eq!(parse_legacy(service, timer), Some(("shop-live".to_string(), 6)));
        assert_eq!(parse_legacy("ExecStart=/x/SMCstylus-m2-scaner\n", timer), None);
        assert_eq!(parse_legacy(service, "OnUnitActiveSec=10min\n"), None);
    }
}
