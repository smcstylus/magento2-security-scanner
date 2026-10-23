// SMCstylus M2 Scaner – IP scanner.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! IP Scanner: an IP's activity in the site's access logs, data about
//! it (country, network) and blocking/unblocking it in `.htaccess`.

use crate::config::SiteProfile;
use crate::i18n::tr;
use crate::scan::{shell_single_quote, ScanCtx};
use crate::ssh::Ssh;
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// How many log lines we fetch from the server for an IP (the rest are only counted).
const MAX_LINES: usize = 20_000;
const BLOCK_BEGIN: &str = "# BEGIN SMCSTYLUS-M2-SCANER IP BLOCK";
const BLOCK_END: &str = "# END SMCSTYLUS-M2-SCANER IP BLOCK";
/// The section marker written before 1.15.0: still recognised, so existing
/// sections are listed and reported as stale; the confirmed update rewrites
/// them with the new marker (nothing changes on the server automatically).
const LEGACY_MARK: &str = "SMC-M2-SCANNER";

/// A line with the pre-1.15.0 marker → the same line with the current one.
fn current_marker(l: &str) -> std::borrow::Cow<'_, str> {
    for kw in ["# BEGIN ", "# END "] {
        if let Some(rest) = l.strip_prefix(kw).and_then(|r| r.strip_prefix(LEGACY_MARK)) {
            return format!("{kw}SMCSTYLUS-M2-SCANER{rest}").into();
        }
    }
    l.into()
}

/// Strict validation: everything that ends up in commands and in `.htaccess` passes through here.
pub fn parse_ip(s: &str) -> Option<IpAddr> {
    s.trim().parse::<IpAddr>().ok()
}

#[derive(Clone, Debug, Default)]
pub struct Request {
    pub ts: String,
    pub domain: String,
    pub method: String,
    pub path: String,
    pub status: String,
    pub agent: String,
}

#[derive(Clone, Debug, Default)]
pub struct IpReport {
    pub total: usize,
    pub truncated: bool,
    pub first: String,
    pub last: String,
    pub domains: Vec<(String, usize)>,
    pub statuses: Vec<(String, usize)>,
    pub methods: Vec<(String, usize)>,
    pub paths: Vec<(String, usize)>,
    pub agents: Vec<(String, usize)>,
        /// Suspicious categories → request count.
    pub flags: Vec<(String, usize)>,
        /// Most recent requests, newest first.
    pub recent: Vec<Request>,
}

#[derive(Clone, Debug, Default)]
pub struct GeoInfo {
    pub hostname: String,
    pub city: String,
    pub region: String,
    pub country: String,
    pub org: String,
    pub timezone: String,
}

/// All log lines of the IP, from the current logs and from archives.
pub fn activity(site: &SiteProfile, ip: &str) -> Result<IpReport> {
    let ip = parse_ip(ip).context(tr("invalid IP address"))?.to_string();
    let script = format!(
        r#"IP={ip}
N=0
for f in "$HOME"/access-logs/* "$HOME"/logs/*; do
  [ -f "$f" ] || continue
  d=$(basename "$f" | sed -e 's/\.gz$//' -e 's/-ssl_log.*//' -e 's/-[A-Z][a-z][a-z]-[0-9]\{{4\}}$//')
  case "$f" in *.gz) zcat "$f" 2>/dev/null ;; *) cat "$f" 2>/dev/null ;; esac \
    | awk -v ip="$IP" -v d="$d" '$1 == ip {{ print d "\t" $0 }}'
done | awk -v max={MAX_LINES} '{{ n++; if (n <= max) print }} END {{ print "__TOTAL__ " n+0 }}'
"#,
        ip = shell_single_quote(&ip)
    );
    let out = Ssh::from_profile(site).run_script(&script, 240)?;
    if out.status != 0 && out.stdout.is_empty() {
        bail!("{}", out.stderr.trim());
    }
    Ok(build_report(&out.stdout))
}

fn build_report(raw: &str) -> IpReport {
    let mut r = IpReport::default();
    let mut domains = BTreeMap::new();
    let mut statuses = BTreeMap::new();
    let mut methods = BTreeMap::new();
    let mut paths = BTreeMap::new();
    let mut agents = BTreeMap::new();
    let mut flags: BTreeMap<String, usize> = BTreeMap::new();
    let mut reqs: Vec<(chrono::DateTime<chrono::FixedOffset>, Request)> = Vec::new();
    for line in raw.lines() {
        if let Some(n) = line.strip_prefix("__TOTAL__ ") {
            r.total = n.trim().parse().unwrap_or(0);
            continue;
        }
        let Some(req) = parse_line(line) else { continue };
        *domains.entry(req.domain.clone()).or_insert(0) += 1;
        *statuses.entry(req.status.clone()).or_insert(0) += 1;
        *methods.entry(req.method.clone()).or_insert(0) += 1;
        let p = req.path.split('?').next().unwrap_or("").to_string();
        *paths.entry(p).or_insert(0) += 1;
        *agents.entry(req.agent.clone()).or_insert(0) += 1;
        for f in flags_for(&req.path) {
            *flags.entry(f.to_string()).or_insert(0) += 1;
        }
        if let Ok(t) = chrono::DateTime::parse_from_str(&req.ts, "%d/%b/%Y:%H:%M:%S %z") {
            reqs.push((t, req));
        }
    }
    r.truncated = r.total > MAX_LINES;
    reqs.sort_by_key(|x| std::cmp::Reverse(x.0));
    r.last = reqs.first().map(|x| x.1.ts.clone()).unwrap_or_default();
    r.first = reqs.last().map(|x| x.1.ts.clone()).unwrap_or_default();
    r.recent = reqs.into_iter().take(200).map(|x| x.1).collect();
    let top = |m: BTreeMap<String, usize>, n: usize| {
        let mut v: Vec<_> = m.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v.truncate(n);
        v
    };
    r.domains = top(domains, 20);
    r.statuses = top(statuses, 20);
    r.methods = top(methods, 10);
    r.paths = top(paths, 25);
    r.agents = top(agents, 10);
    r.flags = top(flags, 20);
    r
}

/// `domain\tIP - - [ts] "METHOD path HTTP/x" status size "ref" "agent"`
fn parse_line(line: &str) -> Option<Request> {
    let (domain, rest) = line.split_once('\t')?;
    let ts = rest.split_once('[')?.1.split_once(']')?.0.to_string();
    let q: Vec<&str> = rest.split('"').collect();
    let mut req = q.get(1)?.split_whitespace();
    let method = req.next().unwrap_or("").to_string();
    let path = req.next().unwrap_or("").to_string();
    let status = q.get(2).and_then(|s| s.split_whitespace().next()).unwrap_or("").to_string();
    let agent = q.get(5).unwrap_or(&"").to_string();
    Some(Request { ts, domain: domain.to_string(), method, path, status, agent })
}

fn flags_for(path: &str) -> Vec<&'static str> {
    let p = path.to_ascii_lowercase();
    let mut v = Vec::new();
    let has_php = p.split('?').next().unwrap_or("").contains(".php") || p.contains(".phtml") || p.contains(".phar");
    if has_php && (p.contains("/media/") || p.contains("/static/")) {
        v.push(tr("PHP in media/static (webshell)"));
    }
    if p.contains("/rest/") {
        v.push("REST API");
    }
    if p.contains("/graphql") {
        v.push("GraphQL");
    }
    if p.contains("/customer/account") || p.contains("/v1/customers") {
        v.push(tr("Customer accounts"));
    }
    if p.contains("admin") {
        v.push("Admin");
    }
    if ["/.env", "/.git", "wp-", "phpinfo", "/app/etc", "/vendor/", "xmlrpc"].iter().any(|x| p.contains(x)) {
        v.push(tr("Sensitive files / probes"));
    }
    if ["template_styles", "%7b%7b", "{{", "/etc/passwd", "base64", "union%20select", "union+select"].iter().any(|x| p.contains(x)) {
        v.push(tr("Injections (RCE/SQL/templates)"));
    }
    if p.contains("upload") {
        v.push("Upload");
    }
    v
}

/// Public data about the IP (ipinfo.io: network, country, city, hostname).
pub fn geo(ip: &str) -> Result<GeoInfo> {
    let ip = parse_ip(ip).context(tr("invalid IP address"))?;
    let v: serde_json::Value = ureq::get(&format!("https://ipinfo.io/{ip}/json"))
        .timeout(std::time::Duration::from_secs(15))
        .call()
        .map_err(|e| anyhow::anyhow!("ipinfo.io: {e}"))?
        .into_json()?;
    let f = |k: &str| v[k].as_str().unwrap_or("").to_string();
    Ok(GeoInfo {
        hostname: f("hostname"),
        city: f("city"),
        region: f("region"),
        country: f("country"),
        org: f("org"),
        timezone: f("timezone"),
    })
}

fn htaccess(site: &SiteProfile) -> String {
    format!("{}/.htaccess", site.magento_root.trim_end_matches('/'))
}

/// The IPs from the app-managed section in `.htaccess`.
pub fn blocked(site: &SiteProfile) -> Result<Vec<String>> {
    let out = Ssh::from_profile(site).exec(&format!("cat {}", shell_single_quote(&htaccess(site))), 30)?;
    if out.status != 0 {
        bail!("{}: {}", tr("cannot read .htaccess"), out.stderr.trim());
    }
    Ok(parse_block(&out.stdout))
}

fn parse_block(htaccess: &str) -> Vec<String> {
    let mut inside = false;
    let mut ips = Vec::new();
    for l in htaccess.lines() {
        let l = current_marker(l.trim());
        if l.starts_with(BLOCK_BEGIN) {
            inside = true;
        } else if l.starts_with(BLOCK_END) {
            inside = false;
        } else if inside && l.starts_with("RewriteCond %{REMOTE_ADDR}") {
            // ^1\.2\.3\.4$  →  1.2.3.4
            if let Some(pat) = l.split_whitespace().nth(2) {
                let ip = pat.trim_start_matches('^').trim_end_matches('$').replace('\\', "");
                if parse_ip(&ip).is_some() {
                    ips.push(ip);
                }
            }
        }
    }
    ips
}

/// The managed section for the given list (empty → no section).
fn render_block(ips: &[String]) -> String {
    if ips.is_empty() {
        return String::new();
    }
    let mut s = format!("{BLOCK_BEGIN} — managed by SMCstylus M2 Scaner\n");
        // On servers with Varnish/nginx in front, Apache sees the proxy's IP in
        // REMOTE_ADDR; the real IP comes in X-Forwarded-For. We check both
        // (a forged XFF only blocks the one who sent it).
    for (i, ip) in ips.iter().enumerate() {
        let esc = regex_escape(ip);
        let or = if i + 1 < ips.len() { " [OR]" } else { "" };
        s.push_str(&format!("RewriteCond %{{REMOTE_ADDR}} ^{esc}$ [OR]\n"));
        s.push_str(&format!("RewriteCond %{{HTTP:X-Forwarded-For}} (^|[\\s,]){esc}($|[\\s,]){or}\n"));
    }
    s.push_str("RewriteRule .* - [F,L]\n");
    s.push_str(BLOCK_END);
    s.push('\n');
    s
}

fn regex_escape(ip: &str) -> String {
    ip.replace('.', "\\.")
}

/// Rewrites the section in `.htaccess` with the new list. Copies beforehand to
/// `~/.smcstylus-m2-scaner/htaccess.prev` (outside the site), then checks
/// the main page; if it answers 500 (bad syntax), it restores.
pub fn set_blocked(site: &SiteProfile, ips: &[String]) -> Result<String> {
    for ip in ips {
        if parse_ip(ip).is_none() {
            bail!("{}: {ip}", tr("invalid IP address"));
        }
    }
    let block = render_block(ips);
        // Guard: don't block the server itself (cron, internal requests) nor the IP you
        // are working from (you would cut your own access to the site).
    let list = ips.iter().map(|i| shell_single_quote(i)).collect::<Vec<_>>().join(" ");
    let guard = format!(
        r#"SELF=" $(hostname -I 2>/dev/null) $(ip -o addr show 2>/dev/null | awk '{{print $4}}' | cut -d/ -f1 | tr '\n' ' ') ${{SSH_CLIENT%% *}} "
for ip in {list}; do case "$SELF" in *" $ip "*) echo "SELF_IP $ip"; exit 0;; esac; done
echo FREE"#
    );
    let g = Ssh::from_profile(site).run_script(&guard, 30)?;
    if let Some(ip) = g.stdout.lines().find_map(|l| l.strip_prefix("SELF_IP ")) {
        bail!("{} {ip}", tr("refused: it is the server's IP or your own connection's —"));
    }
    if !g.stdout.contains("FREE") {
        bail!("{}", g.stderr.trim());
    }
    write_section(site, "IP BLOCK", &block)
}

fn pub_htaccess(site: &SiteProfile) -> String {
    format!("{}/pub/.htaccess", site.magento_root.trim_end_matches('/'))
}

/// Rewrites the managed section "# BEGIN SMCSTYLUS-M2-SCANER <name>" in
/// `.htaccess` and in `pub/.htaccess`: `pub/.htaccess` has its own
/// «RewriteEngine on», which cancels the root rules for
/// `/pub/index.php/…` (and it is the only one read when DocumentRoot is `pub/`).
/// Copies in `~/.smcstylus-m2-scaner/`, then the main page check; on 500
/// (bad syntax) it restores the copies.
fn write_section(site: &SiteProfile, name: &str, block: &str) -> Result<String> {
    let (file, pub_file) = (htaccess(site), pub_htaccess(site));
        // PHP on the server does the replacement: the old section goes out, the new one goes in
        // right after the first «RewriteEngine on». The root is mandatory;
        // pub/.htaccess only if it exists and has RewriteEngine on.
    let script = format!(
        r#"set -e
F={file}
P={pub_file}
mkdir -p "$HOME/.smcstylus-m2-scaner"
cp -p "$F" "$HOME/.smcstylus-m2-scaner/htaccess.prev"
if [ -f "$P" ]; then cp -p "$P" "$HOME/.smcstylus-m2-scaner/pub.htaccess.prev"; else rm -f "$HOME/.smcstylus-m2-scaner/pub.htaccess.prev"; fi
{php} -r '
$block = $argv[3]; $name = preg_quote($argv[4], "/");
foreach ([$argv[1] => true, $argv[2] => false] as $f => $required) {{
  if (!$required && !is_file($f)) continue;
  $s = file_get_contents($f);
  $s = preg_replace("/^# BEGIN (?:SMCSTYLUS-M2-SCANER|SMC-M2-SCANNER) $name.*?^# END (?:SMCSTYLUS-M2-SCANER|SMC-M2-SCANNER) $name\n?/ms", "", $s);
  if ($block !== "") {{
    if (!preg_match("/^[ \t]*RewriteEngine\s+on[ \t]*$/mi", $s, $m, PREG_OFFSET_CAPTURE)) {{
      if ($required) {{ fwrite(STDERR, "fara RewriteEngine on\n"); exit(1); }}
      continue;
    }}
    $pos = $m[0][1] + strlen($m[0][0]);
    $s = substr($s, 0, $pos) . "\n" . $block . substr($s, $pos);
  }}
  file_put_contents($f, $s);
}}
' -- "$F" "$P" {block} {name}
echo OK
"#,
        file = shell_single_quote(&file),
        pub_file = shell_single_quote(&pub_file),
        php = shell_single_quote(&site.php_bin),
        block = shell_single_quote(block),
        name = shell_single_quote(name),
    );
    let ssh = Ssh::from_profile(site);
    let out = ssh.run_script(&script, 60)?;
    if !out.stdout.contains("OK") {
        bail!("{}: {}", tr("writing .htaccess failed"), out.stderr.trim());
    }
        // Check: a syntax error in .htaccess gives 500 on the whole site.
    if let Some(url) = base_url(site) {
        let code = match ureq::get(&url).timeout(std::time::Duration::from_secs(20)).call() {
            Ok(r) => r.status(),
            Err(ureq::Error::Status(c, _)) => c,
            Err(_) => 0,
        };
        if code >= 500 {
            let _ = ssh.run_script(
                &format!(
                    "cp -p \"$HOME/.smcstylus-m2-scaner/htaccess.prev\" {}; if [ -f \"$HOME/.smcstylus-m2-scaner/pub.htaccess.prev\" ]; then cp -p \"$HOME/.smcstylus-m2-scaner/pub.htaccess.prev\" {}; fi",
                    shell_single_quote(&file),
                    shell_single_quote(&pub_file)
                ),
                30,
            );
            bail!("{} {url} -> {code}; {}", tr("check failed:"), tr(".htaccess restored"));
        }
        return Ok(format!("{url} -> {code}"));
    }
    Ok(String::new())
}

const ROUTE_BEGIN: &str = "# BEGIN SMCSTYLUS-M2-SCANER ROUTE BLOCK";
const ROUTE_END: &str = "# END SMCSTYLUS-M2-SCANER ROUTE BLOCK";

/// A blockable item: either a fragment (3–100 characters from letters, digits,
/// / _ . -) searched anywhere in the request line, or an exact REST route
/// "METHOD /V1/path" (`:name` parameters accept any value).
pub fn valid_route(item: &str) -> bool {
    match rest_parts(item) {
        Some(_) => true,
        None => (3..=100).contains(&item.len()) && item.chars().all(|c| c.is_ascii_alphanumeric() || "/_.-".contains(c)),
    }
}

/// "POST /V1/customers" → ("POST", "/V1/customers"), only if well formed.
fn rest_parts(item: &str) -> Option<(&str, &str)> {
    let (m, path) = item.split_once(' ')?;
    let method_ok = ["GET", "POST", "PUT", "DELETE", "PATCH"].contains(&m);
    let path_ok = path.starts_with("/V1/")
        && path.len() <= 200
        && path.chars().all(|c| c.is_ascii_alphanumeric() || "/_.-:".contains(c))
        && !path.contains("//");
    (method_ok && path_ok).then_some((m, path))
}

/// A literal as a regex that also accepts the encoded form of each character
/// ("c" or "%63"): otherwise `/rest/V1/%63ustomers` would bypass the rule, if the
/// app decodes the path. [NC] makes the hex case-insensitive too.
fn enc(lit: &str) -> String {
    lit.chars()
        .map(|c| {
            let plain = if c == '.' { "\\.".to_string() } else { c.to_string() };
            format!("(?:{plain}|%{:02X})", c as u32)
        })
        .collect()
}

/// The .htaccess condition of an item (without flags). For REST routes
/// it also accepts the prefixes through which Magento answers the same route
/// (`/index.php/rest/…`, `/pub/…`), repeated slashes and store code.
fn route_cond(item: &str) -> String {
    match rest_parts(item) {
        Some((m, path)) => {
            let segs: Vec<String> = path
                .trim_start_matches('/')
                .split('/')
                .map(|seg| if seg.starts_with(':') { "[^/?\\s]+".to_string() } else { enc(seg) })
                .collect();
            format!(
                "^{m}\\s/+(?:{}/+)?(?:{}/+)?{}/+(?:[A-Za-z0-9_]+/+)?{}/*(?:\\?\\S*)?\\s",
                enc("pub"),
                enc("index.php"),
                enc("rest"),
                segs.join("/+")
            )
        }
        None => item.split('/').map(enc).collect::<Vec<_>>().join("/+"),
    }
}

/// The blocked items from the app's route section.
pub fn blocked_routes(site: &SiteProfile) -> Result<Vec<String>> {
    let out = Ssh::from_profile(site).exec(&format!("cat {}", shell_single_quote(&htaccess(site))), 30)?;
    if out.status != 0 {
        bail!("{}: {}", tr("cannot read .htaccess"), out.stderr.trim());
    }
    Ok(parse_routes(&out.stdout))
}

/// Each condition is preceded by a comment "# route: <element>" (the source
/// of truth); older lines without a comment are read from the condition.
fn parse_routes(htaccess: &str) -> Vec<String> {
    let mut inside = false;
    let mut pending: Option<String> = None;
    let mut out = Vec::new();
    for l in htaccess.lines().map(|l| current_marker(l.trim())) {
        if l.starts_with(ROUTE_BEGIN) {
            inside = true;
        } else if l.starts_with(ROUTE_END) {
            inside = false;
        } else if inside {
            if let Some(item) = l.strip_prefix("# route: ") {
                pending = valid_route(item).then(|| item.to_string());
            } else if l.starts_with("RewriteCond %{THE_REQUEST}") {
                match pending.take() {
                    Some(item) => out.push(item),
                    None => {
                        if let Some(t) = l.split_whitespace().nth(2) {
                            let t = t.replace('\\', "");
                            if valid_route(&t) {
                                out.push(t);
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

fn render_routes(items: &[String]) -> String {
    if items.is_empty() {
        return String::new();
    }
    let mut s = format!("{ROUTE_BEGIN} — managed by SMCstylus M2 Scaner\n");
    for (i, it) in items.iter().enumerate() {
        let flags = if i + 1 < items.len() { "[NC,OR]" } else { "[NC]" };
        s.push_str(&format!("# route: {it}\nRewriteCond %{{THE_REQUEST}} {} {flags}\n", route_cond(it)));
    }
    s.push_str("RewriteRule .* - [F,L]\n");
    s.push_str(ROUTE_END);
    s.push('\n');
    s
}

/// Rewrites the list of blocked fragments: any request whose line (method,
/// path, query) contains one of them gets 403.
pub fn set_blocked_routes(site: &SiteProfile, tokens: &[String]) -> Result<String> {
    for t in tokens {
        if !valid_route(t) {
            bail!("{}: {t}", tr("invalid route"));
        }
    }
    write_section(site, "ROUTE BLOCK", &render_routes(tokens))
}

/// The lines of the section `begin`…`end` (inclusive), without indentation.
fn section_text(htaccess: &str, begin: &str, end: &str) -> String {
    let mut inside = false;
    let mut out = String::new();
    for l in htaccess.lines().map(str::trim) {
        // an old marker counts as the section, but its text differs → stale
        if current_marker(l).starts_with(begin) {
            inside = true;
        }
        if inside {
            out.push_str(l);
            out.push('\n');
        }
        if current_marker(l).starts_with(end) {
            inside = false;
        }
    }
    out
}

fn has_rewrite_engine(htaccess: &str) -> bool {
    htaccess.lines().any(|l| {
        let w: Vec<&str> = l.split_whitespace().collect();
        w.len() == 2 && w[0].eq_ignore_ascii_case("RewriteEngine") && w[1].eq_ignore_ascii_case("on")
    })
}

/// Which sections must be rewritten to match the current version: the list
/// in `.htaccess` stays the same, only the conditions are regenerated (rules
/// written by older versions, bypassable) and copied into `pub/.htaccess`.
fn stale_sections(root: &str, pub_ht: Option<&str>) -> Vec<(&'static str, String)> {
    let pub_ht = pub_ht.filter(|p| has_rewrite_engine(p));
    let mut out = Vec::new();
    for (name, begin, end, want) in [
        ("IP BLOCK", BLOCK_BEGIN, BLOCK_END, render_block(&parse_block(root))),
        ("ROUTE BLOCK", ROUTE_BEGIN, ROUTE_END, render_routes(&parse_routes(root))),
    ] {
        let stale = section_text(root, begin, end) != want || pub_ht.is_some_and(|p| section_text(p, begin, end) != want);
        if stale {
            out.push((name, want));
        }
    }
    out
}

/// The command that prints `.htaccess` and, if it exists, `pub/.htaccess`
/// after a marker. Reading only: `cat`, `echo`, `[ -f ]`.
fn read_both_cmd(site: &SiteProfile) -> String {
    format!(
        "cat {}; if [ -f {p} ]; then echo '{PUB_MARK}'; cat {p}; fi",
        shell_single_quote(&htaccess(site)),
        p = shell_single_quote(&pub_htaccess(site))
    )
}

fn read_both(site: &SiteProfile) -> Result<String> {
    let out = Ssh::from_profile(site).exec(&read_both_cmd(site), 30)?;
    if out.status != 0 {
        bail!("{}: {}", tr("cannot read .htaccess"), out.stderr.trim());
    }
    Ok(out.stdout)
}

/// The output of [`read_both_cmd`] → (root `.htaccess`, `pub/.htaccess`).
fn split_both(raw: &str) -> (&str, Option<&str>) {
    match raw.split_once(&format!("{PUB_MARK}\n")) {
        Some((r, p)) => (r, Some(p)),
        None => (raw, None),
    }
}

/// The names of the stale sections in the output of [`read_both_cmd`]. Pure:
/// it decides, it never writes.
fn stale_names(raw: &str) -> Vec<&'static str> {
    let (root, pub_ht) = split_both(raw);
    stale_sections(root, pub_ht).into_iter().map(|(n, _)| n).collect()
}

/// Which managed sections are in an older (bypassable) form. READ-ONLY: this
/// is what opening a site and the scheduled run use — they only report it.
pub fn stale_section_names(site: &SiteProfile) -> Result<Vec<&'static str>> {
    Ok(stale_names(&read_both(site)?))
}

/// Brings the managed sections to the current form (without changing what is
/// blocked). Writes on the server: only from an explicit, confirmed user action
/// (IP Scanner → "Update .htaccess blocks"). Each write goes through
/// [`write_section`] (copy in `~/.smcstylus-m2-scaner/`, site check, restore on 500).
/// Returns the names of the rewritten sections; nothing to do → empty list.
pub fn refresh_sections(site: &SiteProfile) -> Result<Vec<&'static str>> {
    let raw = read_both(site)?;
    let (root, pub_ht) = split_both(&raw);
    let mut done = Vec::new();
    for (name, block) in stale_sections(root, pub_ht) {
        write_section(site, name, &block)?;
        done.push(name);
    }
    Ok(done)
}

const PUB_MARK: &str = "__SMC_PUB_HTACCESS__";

fn base_url(site: &SiteProfile) -> Option<String> {
    let ctx = ScanCtx::new(site.clone());
    let out = ctx
        .sql("SELECT value FROM core_config_data WHERE path='web/secure/base_url' AND scope='default' LIMIT 1")
        .ok()?;
    let url = out.lines().next()?.trim().to_string();
    public_https(&url).then_some(url)
}

/// The address comes from the site's database (so it can be modified by an
/// attacker); we request it from your computer only if it is https and all the
/// addresses the host resolves to are public — no localhost, private
/// or link-local networks (SSRF toward your network).
fn public_https(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else { return false };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = authority.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map(|(h, _)| h).unwrap_or(authority);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() || host.eq_ignore_ascii_case("localhost") {
        return false;
    }
    use std::net::ToSocketAddrs;
    let Ok(addrs) = (host, 443).to_socket_addrs() else { return false };
    let addrs: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
    !addrs.is_empty() && addrs.iter().all(is_public)
}

fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => !(v.is_private() || v.is_loopback() || v.is_link_local() || v.is_unspecified() || v.is_broadcast() || v.is_documentation() || v.octets()[0] == 100 && (v.octets()[1] & 0xC0) == 64),
        IpAddr::V6(v) => {
            let seg = v.segments()[0];
            !(v.is_loopback() || v.is_unspecified() || (seg & 0xfe00) == 0xfc00 || (seg & 0xffc0) == 0xfe80 || v.to_ipv4_mapped().is_some_and(|m| !is_public(&IpAddr::V4(m))))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_sections_are_regenerated() {
        let fresh_routes = render_routes(&["POST /V1/customers".into(), "magento_version".into()]);
        let fresh_ips = render_block(&["9.9.9.9".into()]);
        let root = format!("RewriteEngine on\n{fresh_ips}{fresh_routes}");
        let pub_ok = format!("<IfModule mod_rewrite.c>\n    RewriteEngine on\n{fresh_ips}{fresh_routes}</IfModule>\n");
                // up to date everywhere → nothing to rewrite
        assert!(stale_sections(&root, Some(&pub_ok)).is_empty());
        assert!(stale_sections("RewriteEngine on\n", None).is_empty());
                // missing from pub/.htaccess → both are rewritten
        let names: Vec<_> = stale_sections(&root, Some("  RewriteEngine On\n")).into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, ["IP BLOCK", "ROUTE BLOCK"]);
                // pub/.htaccess without RewriteEngine on doesn't matter
        assert!(stale_sections(&root, Some("Options -Indexes\n")).is_empty());
                // old (bypassable) condition in the root → regenerated, same list
        let old = format!(
            "RewriteEngine on\n{fresh_ips}{ROUTE_BEGIN} — managed by SMCstylus M2 Scaner\n# route: POST /V1/customers\nRewriteCond %{{THE_REQUEST}} ^POST\\s/+rest/V1/customers [NC]\nRewriteRule .* - [F,L]\n{ROUTE_END}\n"
        );
        let stale = stale_sections(&old, None);
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].0, "ROUTE BLOCK");
        assert_eq!(stale[0].1, render_routes(&["POST /V1/customers".into()]));
    }

    /// Sections written before 1.15.0 (old marker): still listed, reported
    /// stale, and the rewrite uses the new marker.
    #[test]
    fn legacy_marker_sections_are_read_and_reported() {
        let ips = vec!["9.9.9.9".to_string()];
        let routes = vec!["POST /V1/customers".to_string()];
        let to_legacy = |b: String| b.replace("SMCSTYLUS-M2-SCANER", LEGACY_MARK);
        let (ip_old, rt_old) = (to_legacy(render_block(&ips)), to_legacy(render_routes(&routes)));
        assert!(ip_old.starts_with("# BEGIN SMC-M2-SCANNER IP BLOCK"));
        let root = format!("RewriteEngine on\n{ip_old}{rt_old}");
        assert_eq!(parse_block(&root), ips);
        assert_eq!(parse_routes(&root), routes);
        let stale = stale_sections(&root, None);
        assert_eq!(stale.iter().map(|(n, _)| *n).collect::<Vec<_>>(), ["IP BLOCK", "ROUTE BLOCK"]);
        assert_eq!(stale[0].1, render_block(&ips));
        assert!(stale[1].1.starts_with(ROUTE_BEGIN));
        assert_eq!(current_marker("# END SMC-M2-SCANNER ROUTE BLOCK"), ROUTE_END);
        assert_eq!(current_marker("RewriteEngine on"), "RewriteEngine on");
    }

    /// The PHP replacement removes old- and new-marker sections alike (runs
    /// the same `preg_replace` with the local PHP CLI; skipped without one).
    #[test]
    fn php_rewrite_replaces_legacy_sections() {
        let src = include_str!("ipscan.rs");
        let re = src.lines().find(|l| l.contains("$s = preg_replace(\"/^# BEGIN")).expect("preg_replace").trim();
        let old = render_block(&["9.9.9.9".into()]).replace("SMCSTYLUS-M2-SCANER", LEGACY_MARK);
        let input = format!("RewriteEngine on\n{old}{}Options -Indexes\n", render_block(&["8.8.8.8".into()]));
        let code = format!("$name = preg_quote($argv[1], \"/\"); $s = $argv[2]; {re} echo $s;");
        let Ok(out) = std::process::Command::new("php").args(["-r", &code, "--", "IP BLOCK", &input]).output() else { return };
        assert_eq!(String::from_utf8_lossy(&out.stdout), "RewriteEngine on\nOptions -Indexes\n", "{}", String::from_utf8_lossy(&out.stderr));
    }

    #[test]
    fn stale_check_is_read_only() {
        let fresh_ips = render_block(&["9.9.9.9".into()]);
        let old_routes = format!(
            "{ROUTE_BEGIN} — managed by SMCstylus M2 Scaner\n# route: POST /V1/customers\nRewriteCond %{{THE_REQUEST}} ^POST\\s/+rest/V1/customers [NC]\nRewriteRule .* - [F,L]\n{ROUTE_END}\n"
        );
        // root only, old route section → only ROUTE BLOCK is reported
        assert_eq!(stale_names(&format!("RewriteEngine on\n{fresh_ips}{old_routes}")), ["ROUTE BLOCK"]);
        // up to date in root, missing from pub/.htaccess → reported
        let root = format!("RewriteEngine on\n{fresh_ips}");
        assert_eq!(stale_names(&format!("{root}{PUB_MARK}\n  RewriteEngine On\n")), ["IP BLOCK"]);
        assert!(stale_names(&format!("{root}{PUB_MARK}\nRewriteEngine on\n{fresh_ips}")).is_empty());
        assert!(stale_names("RewriteEngine on\n").is_empty());
        // the remote command of the check only reads: no copy, redirect, php, removal
        let site = crate::journal::profile("t", "h", "/home/u/public_html");
        let cmd = read_both_cmd(&site);
        assert!(cmd.starts_with("cat '/home/u/public_html/.htaccess'"));
        for w in ["cp ", "mv ", "rm ", ">", "php", "tee", "sed", "chmod", "file_put_contents"] {
            assert!(!cmd.contains(w), "write token {w:?} in {cmd}");
        }
    }

    /// Opening a site and the scheduled run only check; the write
    /// (`refresh_sections`) belongs to the confirmed button on the IP Scanner.
    #[test]
    fn site_open_and_headless_never_write_htaccess() {
        let body = |src: &'static str, start: &str| -> &'static str {
            let from = src.find(start).expect(start);
            let rest = &src[from..];
            &rest[..rest[1..].find("\n    fn ").or_else(|| rest[1..].find("\nfn ")).map_or(rest.len(), |i| i + 1)]
        };
        for (name, f) in [
            ("app.rs refresh_site_info", body(include_str!("app.rs"), "fn refresh_site_info")),
            ("headless.rs run", body(include_str!("headless.rs"), "pub fn run(")),
        ] {
            assert!(f.contains("stale_section_names"), "{name} must check the .htaccess blocks");
            for w in ["refresh_sections", "set_blocked", "write_section"] {
                assert!(!f.contains(w), "{name} calls {w}");
            }
        }
    }

    #[test]
    fn parses_log_lines_and_flags() {
        let raw = "fr.example.com\t1.2.3.4 - - [06/Oct/2026:20:29:19 +0100] \"POST /rest/V1/customers HTTP/1.1\" 200 225 \"-\" \"UA x\"\n\
                   example.com\t1.2.3.4 - - [06/Oct/2026:20:29:15 +0100] \"GET /pub/media/custom_options/quote/a/v/x.php?k=1 HTTP/1.1\" 403 - \"-\" \"UA y\"\n\
                   __TOTAL__ 2\n";
        let r = build_report(raw);
        assert_eq!(r.total, 2);
        assert_eq!(r.last, "06/Oct/2026:20:29:19 +0100");
        assert_eq!(r.first, "06/Oct/2026:20:29:15 +0100");
        assert_eq!(r.recent[0].method, "POST");
        assert!(r.flags.iter().any(|(f, _)| f.contains("webshell")));
        assert!(r.flags.iter().any(|(f, _)| f == "REST API"));
    }

    #[test]
    fn route_block_roundtrip_and_validation() {
        let t = vec!["customer/address_file/upload".to_string(), "magento_version".to_string()];
        let b = render_routes(&t);
        assert!(b.contains("# route: customer/address_file/upload\nRewriteCond %{THE_REQUEST} (?:c|%63)"));
        assert!(b.contains("(?:n|%6E) [NC]\nRewriteRule .* - [F,L]"));
        assert_eq!(parse_routes(&format!("RewriteEngine on\n{b}")), t);
                // exact REST routes, with parameters
        let r = vec!["POST /V1/customers".to_string(), "POST /V1/guest-carts/:cartId/items".to_string()];
        let b = render_routes(&r);
        assert!(b.contains("^POST\\s/+(?:(?:p|%70)(?:u|%75)(?:b|%62)/+)?(?:(?:i|%69)"));
        assert!(b.contains("/+[^/?\\s]+/+(?:i|%69)(?:t|%74)(?:e|%65)(?:m|%6D)(?:s|%73)/*(?:\\?\\S*)?\\s [NC]"));
        assert_eq!(parse_routes(&b), r);
        assert!(!valid_route("POST /V1/x y"));
        assert!(!valid_route("HACK /V1/x"));
        assert!(!valid_route("POST /etc/passwd"));
                // the old format (without a comment) is still read
        assert_eq!(parse_routes("# BEGIN SMC-M2-SCANNER ROUTE BLOCK\nRewriteCond %{THE_REQUEST} magento_version [NC]\n# END SMC-M2-SCANNER ROUTE BLOCK"), vec!["magento_version".to_string()]);
        assert!(!valid_route("a b"));
        assert!(!valid_route("x$(id)"));
        assert!(!valid_route("ab"));
        assert!(valid_route("template_styles"));
        assert_eq!(render_routes(&["a.b/c".into()]).lines().nth(2), Some("RewriteCond %{THE_REQUEST} (?:a|%61)(?:\\.|%2E)(?:b|%62)/+(?:c|%63) [NC]"));
    }

    #[test]
    fn health_check_url_must_be_public_https() {
        assert!(!public_https("http://fr.example.com/"));
        assert!(!public_https("https://localhost/"));
        assert!(!public_https("https://127.0.0.1:8443/"));
        assert!(!public_https("https://192.168.1.1/"));
        assert!(!public_https("https://[::1]/"));
        assert!(!public_https("https://user@evil.example/"));
        assert!(!public_https("https://169.254.169.254/latest/meta-data/"));
        assert!(public_https("https://1.1.1.1/"));
    }

    #[test]
    fn block_roundtrip_and_validation() {
        let ips = vec!["203.0.113.10".to_string(), "2001:db8::1".to_string()];
        let b = render_block(&ips);
        assert!(b.contains("^203\\.0\\.113\\.10$ [OR]"));
        assert!(b.contains("%{HTTP:X-Forwarded-For} (^|[\\s,])2001:db8::1($|[\\s,])\nRewriteRule"));
        assert!(b.contains("RewriteRule .* - [F,L]"));
        assert_eq!(parse_block(&format!("RewriteEngine on\n{b}")), ips);
        assert_eq!(render_block(&[]), "");
        assert!(parse_ip("1.2.3.4; rm -rf /").is_none());
        assert!(parse_ip("1.2.3.4").is_some());
    }
}






