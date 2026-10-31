<div align="center">

<img src="assets/appicon_192.png" alt="SMCstylus M2 Scaner" width="96">

# SMCstylus M2 Scaner

**A desktop app that audits Magento 2 shops over SSH: security scans, AI-text and review clean-up, and a guarded AI assistant.**

[![Magento](https://img.shields.io/badge/Magento-2.4.6_tested-f26322?logo=magento&logoColor=white)](#requirements)
[![Rust](https://img.shields.io/badge/Rust-1.88%2B_(built_with_1.99)-dea584?logo=rust&logoColor=white)](#requirements)
[![egui](https://img.shields.io/badge/egui%2Feframe-0.31-4c8bf5)](#built-with)
[![Ubuntu](https://img.shields.io/badge/Ubuntu-24.04-e95420?logo=ubuntu&logoColor=white)](#requirements)
[![i18n](https://img.shields.io/badge/i18n-EN_%C2%B7_RO-blue)](#translations)
[![License: MIT](https://img.shields.io/badge/License-MIT-2ea44f)](LICENSE)

[What it does](#what-it-does) · [Requirements](#requirements) · [Install](#install) · [Features](#features) · [Configuration](#configuration)

</div>

---

<a href="media/readme/scans.png"><img src="media/readme/scans.png" alt="Scans screen with findings grouped by severity" width="900"></a>

<sub>Scan results grouped by severity, with the evidence and a "what can be done" text for each finding.</sub>

## What it does

| | |
| --- | --- |
| 🔍 **Security scans**<br>25 read-only scans: webshells, file integrity, uploaders, admin users, cron, config. | 🤖 **AI assistant**<br>Runs scans and reads from the server, but only proposes changes as Action Cards you approve. |
| 🧹 **AI texts**<br>Finds and cleans chatbot leftovers in products, categories, CMS and blog, with backup and restore. | ⭐ **Reviews**<br>Puts a verdict on each customer review (attack, bot, question, ok) and moderates through Magento. |
| 🌐 **IP Scanner**<br>Follows one IP through the access logs and blocks it in `.htaccess` with automatic restore. | ⏱ **Scheduled scan**<br>A user systemd timer runs the scans in the background and notifies on new critical findings. |

## Requirements

- **Desktop:** Ubuntu 24.04 LTS (X11 or Wayland session), OpenSSH client (`ssh`).
- **Server (the audited shop):** SSH access, bash, `timeout`, `mysql` and `mysqldump`, PHP CLI 8.1–8.2, MySQL 5.7/8.0 or MariaDB. Magento **2.4.6** tested; other 2.4.x expected to work.
- **To build from source:** Rust 1.88 or newer (built and tested with rustc 1.99, edition 2021) and a C toolchain, on Ubuntu: `sudo apt install build-essential pkg-config`. The windowing and OpenGL libraries (`libxkbcommon`, `libGL`/`libEGL`, `libwayland-client`, `libX11`) are loaded at run time, so no `-dev` packages are needed to build; a normal Ubuntu desktop already has them.

### Built with

- **Rust**, 2021 edition.
- **egui / eframe 0.31**: immediate-mode GUI, rendered with glow (OpenGL); `egui_extras` for SVG icons.
- **serde, serde_json, toml**: configuration, modules and rule files.
- **ureq**: HTTP for the AI providers. **chrono**, **regex**, **dirs**, **anyhow**, **image** (PNG icon).
- **include_dir**: the scan modules are bundled into the binary.
- **Remix Icon**: icons and icon font.
- **On the server:** plain OpenSSH (the system `ssh`), bash, the server's `mysql` / `mysqldump` clients and PHP CLI (a temporary PHP helper bootstraps Magento).

## Install

### Download (Ubuntu)

Get the ready-to-install files of the current version from [`dist/`](dist/) in this repository, or from the [Releases page](https://github.com/smcstylus/magento2-security-scanner/releases) (`<v>` is the version, e.g. `1.15.0`). Both need only the OpenSSH client; no Rust.

**`.deb` package** (system-wide, shows up in the applications menu):

```bash
sudo apt install ./smcstylus-m2-scaner_<v>_amd64.deb
sudo apt remove smcstylus-m2-scaner      # uninstall
```

**`.tar.gz` archive** (your user only, no root):

```bash
tar xzf smcstylus-m2-scaner-<v>-linux-x86_64.tar.gz
cd smcstylus-m2-scaner-<v>-linux-x86_64
./install.sh                        # ./install.sh --uninstall to remove
```

It installs the binary in `~/.local/bin`, the menu entry and the icons in `~/.local/share`. Check the downloads against [`SHA256SUMS`](dist/SHA256SUMS) with `sha256sum -c SHA256SUMS --ignore-missing`.

### Build from source

#### Prerequisites

On a fresh Ubuntu 24.04 desktop:

```bash
sudo apt install build-essential pkg-config git openssh-client
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source ~/.cargo/env
```

The second line installs Rust through rustup (accept the default installation). Skip it if `cargo --version` already works.

#### Install

```bash
git clone https://github.com/smcstylus/magento2-security-scanner.git
cd magento2-security-scanner
./scripts/install.sh
```

The script builds the release binary and installs, for your user only:

- the binary in `~/.local/bin/SMCstylus-m2-scaner`;
- the applications-menu entry `~/.local/share/applications/smcstylus-m2-scaner.desktop`;
- the icons in `~/.local/share/icons/hicolor/<size>/apps/`.

If something is missing (Rust, the C toolchain) it prints the command to install it and stops. It warns when `~/.local/bin` is not on your `PATH` (the menu entry works either way). Start the app from the applications menu (**SMCstylus M2 Scaner**) or with `SMCstylus-m2-scaner`. Run `cargo test` for the unit tests.

<details>
<summary>Manual install</summary>

```bash
cargo build --release
install -m 755 target/release/SMCstylus-m2-scaner ~/.local/bin/

# applications-menu entry and icons
mkdir -p ~/.local/share/applications
sed "s|^Exec=.*|Exec=$HOME/.local/bin/SMCstylus-m2-scaner|" assets/smcstylus-m2-scaner.desktop \
  > ~/.local/share/applications/smcstylus-m2-scaner.desktop
for s in 32 64 192 512; do
  install -Dm 644 assets/appicon_$s.png ~/.local/share/icons/hicolor/${s}x${s}/apps/smcstylus-m2-scaner.png
done
update-desktop-database ~/.local/share/applications
```

</details>

### Build the packages

```bash
packaging/linux/build.sh
```

Builds the release binary and writes to `dist/`: `smcstylus-m2-scaner_<v>_amd64.deb`, `smcstylus-m2-scaner-<v>-linux-x86_64.tar.gz` and `SHA256SUMS`. Needs the build prerequisites above and `dpkg-deb` (Debian/Ubuntu). If `lintian` is installed (optional, `sudo apt install lintian`) the build checks the `.deb` with it and fails on errors.

### First run

1. Open **Settings** (gear icon in the sidebar footer) → **Sites** → **+ add site**.
2. **SSH host**: pick an alias from `~/.ssh/config`, or choose *manual* and type `user@host`.
3. **Magento root**: the folder that holds `app/etc/env.php`, e.g. `/home/user/public_html`.
4. **PHP binary**: `php`, or the full path when the server has several versions (on cPanel: `/opt/cpanel/ea-php82/root/usr/bin/php`).
5. Optional: **SQL host** when the database runs on another server or in a container (see *Site profiles* below), **Access logs** for the IP Scanner, a **private key** to force a specific one.
6. Press **Test connection**: it checks SSH, the Magento root, PHP, `env.php` and the database, and shows where it stops.

The SSH access the server needs: a shell account that owns (or can read) the Magento files and logs in **with a key, without a password prompt** (the app runs `ssh` in batch mode). A key with a passphrase must be loaded in your SSH agent (`ssh-add <key>`, again after every reboot). The account must be able to run PHP CLI, `mysql` and `mysqldump`. The scans only read; anything that writes asks for your confirmation first.

AI providers are optional: everything except the chat works without them. To use the assistant, set one up in **Settings → AI** (see *AI providers* below).

### Update

Installed from a package: download the newer `.deb` and run `sudo apt install ./smcstylus-m2-scaner_<v>_amd64.deb` again, or extract the newer `.tar.gz` and run its `./install.sh`. Built from source:

```bash
cd magento2-security-scanner
git pull && ./scripts/install.sh
```

Upgrading from a version before 1.15.0 (when the technical name changed to `smcstylus-m2-scaner`): at the first start the app moves your configuration and data folders to the new names, keeping everything (backups and the change journal included). The installers replace the old menu entry and icons, and the `.deb` replaces the old package. A scheduled scan installed by an older version keeps running; **Settings → General** shows it and moves it to the new name with one click. `.htaccess` sections written by older versions are still recognised and are updated from the IP Scanner, after confirmation.

Your configuration and data are kept. If the app is running, restart it to use the new version.

## Features

### Panels

- **Scans**: tick what you want and press *Run*. Results are grouped by severity, with the exact evidence and a "what can be done" text. *Export report* writes a Markdown file to `~/.local/share/smcstylus-m2-scaner/reports/`.
- **Chat**: the assistant can run scans, read from the server and query the database by itself. For any **change** it creates an *Action Card*: you see the exact commands and press *Approve* or *Reject*. Nothing runs without a click.

<a href="media/readme/chat.png"><img src="media/readme/chat.png" alt="Chat panel with an Action Card awaiting approval" width="900"></a>

<sub>An Action Card: the exact commands, and nothing runs until you press Approve.</sub>

- **IP Scanner**: the activity of an IP in the site's access logs (and archives), where it comes from, suspicious signals and recent requests; blocking/unblocking in `.htaccess` with a copy, verification and automatic restore. Any IP in a table links to this page. When a site is opened the app only checks whether the blocks it manages are in an older form that can be bypassed; if so it warns and shows **Update .htaccess blocks** here, which rewrites them only after you confirm.
- **Cache Management**: the same page as in the Magento admin: the cache types with their state (ENABLED / DISABLED / INVALIDATED), Refresh / Enable / Disable on the ticked ones, Flush Magento Cache, Flush Cache Storage and the additional flushes (images, JS/CSS, static files), with an explanation of each button and its impact.
- **AI texts** and **Reviews**: see below.
- **Journal**: what happened in the session; the full file is in `~/.local/share/smcstylus-m2-scaner/logs/`.
- **Settings**: sites (SSH), AI providers, folders, general. They open from the icon in the sidebar footer, next to Help, About and the theme switch. For each site, *Test connection* checks SSH, Magento root, PHP, `env.php` and the database, and shows where it stops.

<a href="media/readme/settings-sites.png"><img src="media/readme/settings-sites.png" alt="Settings: site profile with Test connection result" width="900"></a>

<sub>A site profile and the step-by-step connection test.</sub>

### Site profiles: SSH, SQL and Docker hosts

Each site has an **SSH host** (`host`: an alias from `~/.ssh/config` or
`user@host`) where PHP and the Magento commands run, and optionally an
**SQL host** (`sql_host`) for `mysql`/`mysqldump`, when the database is on
another server; empty = SQL also runs on the SSH host. Both also accept
`docker:[user@]container`, which runs the command locally with `docker exec`,
without SSH — useful for a stage copy in Docker:

```toml
[[sites]]
name = "shop-stage"
host = "docker:www-data@shop_app"
sql_host = "docker:shop_db"
magento_root = "/var/www/html"
```

### The included scans (25)

| category | modules |
| --- | --- |
| filesystem | media-php · env-perms · recent-php |
| server | ssh-keys · cron-audit |
| web | htaccess-guard · upload-probes · magento-version · upload-validators · rest-anonymous-write · csrf-formkey · admin-hardening · real-ip |
| database | admin-users · api-tokens · admin-sessions · cms-injection · config-flags · cron-health · eav-html-content · bot-customers · abandoned-carts |
| integrity | webshell-ioc · vendor-integrity · config-integrity |

The scans come in two kinds, and the difference matters. Some look for
**traces** — files that landed on disk, signatures, cron entries: they tell you
that you have already been attacked. Others look for **structural properties**
— where an attacker could get in: they answer before anyone does. The second
kind includes `upload-validators`, `rest-anonymous-write`, `csrf-formkey` and
`eav-html-content`.

`upload-validators` inventories every uploader in the installation and says
which one uses an extension allow-list, which a deny-list and which neither —
plus whether the file name comes from the client. Out of the dozens of
uploaders in a typical installation, it brings forward the few reachable from
the frontend without an allow-list — exactly the paths an attacker looks for.

`config-integrity` keeps a baseline of the configuration files and shows, on
every run, which lines disappeared from an `.htaccess`. It exists because a
`composer update` can rewrite these files on upgrade and delete the protection
rules without anyone noticing — until foreign files show up in `pub/media`.
For `env.php` and `config.php` only the fingerprint is kept, never the
content: the first contains the database password and the encryption key.

`vendor-integrity` makes a sha256 baseline of the files in `vendor/magento` on
the first run and then reports any difference. It is the only method that
catches files modified with a **forged mtime** — a technique often used for
infected core files.

### AI texts

**AI Texts results with the three levels**

<a href="media/readme/ai-texts.png"><img src="media/readme/ai-texts.png" alt="AI Texts results with the three levels" width="900"></a>

<sub>Rows with their level (Sure AI, To review, Info) and the snippet found.</sub>

The **AI Texts** screen searches the shop's database for the traces left by
ChatGPT and other chatbots: citation markers (`:contentReference[oaicite:0]`,
`oai_citation`, the citation markers of Gemini, DeepSeek, Grok, Perplexity),
`utm_source=chatgpt.com` parameters, chatbot phrases ("As an AI…"), stray
Markdown in HTML, invisible characters and template texts left unfilled. You
pick the sources (products, categories, CMS, widgets, blog, reviews), the
pattern groups and the store, then press *Scan*. Reading changes nothing.

Each row has a level, with its colour:

- **Sure AI** (red) — a marker that does not appear in human-written text;
- **To review** (yellow) — probably AI, but may be legitimate;
- **Info** (blue) — only flagged, e.g. demo texts; not cleaned automatically.

Cleaning always goes through **preview → approval**: you see "Now" and "After
cleaning" with the removed part marked, then *Approve and clean* on that row.
*Clean all* applies only to the visible rows (after filters) and only to the
"Sure AI" markers; what is "To review" stays in the text, and a confirmation
shows the exact changes before writing. Template texts are not cleaned
automatically; they are fixed by hand.

Before any write a local backup of the rows is made
(`~/.local/share/smcstylus-m2-scaner/backups/`, permissions 600), and every change
goes into the journal in `~/.local/share/smcstylus-m2-scaner/journal/`. The write is
guarded: if the value changed between the scan and the approval (different
`MD5`), nothing is written. The affected Magento cache is invalidated
automatically after the write (products, categories, CMS pages and blocks,
reviews); widgets have no cache tag in Magento 2.4.6, so after cleaning a
widget flush the Blocks HTML output and Page Cache types from *Cache
Management*.

The **Cleaned** tab lists what was cleaned on the site, with *Restore*: it
brings back the old value, but only if the shop still holds exactly the value
the application wrote; if it was edited in the meantime (e.g. from the admin),
the restore refuses with a message and touches nothing.

The pattern catalog is built into the application and is extended from
`~/.config/smcstylus-m2-scaner/ai-patterns.toml` (the same `id` replaces a pattern,
a new `id` is added). Example:

```toml
[[pattern]]
id = "my-footer-ai"
provider = "chatbot"
tier = "review"
regex = '''Generated with AI\.?'''
clean = "remove_with_space"
prefilter = ["Generated with AI"]
label = "AI footer note"
label_ro = "Notă AI în subsol"
```

`prefilter` picks the candidates in SQL and must be a necessary condition for
the regex. The Chat assistant has **no** access to this screen's data.

**Clean all, with confirmation**

<a href="media/readme/ai-texts-clean-all.png"><img src="media/readme/ai-texts-clean-all.png" alt="AI Texts preview before cleaning" width="900"></a>

<sub>The preview shows "Now" and "After cleaning" with the removed part marked.</sub>

### Reviews

**Reviews with verdict cards and filters**

<a href="media/readme/reviews.png"><img src="media/readme/reviews.png" alt="Reviews with verdict cards and filters" width="900"></a>

<sub>Each review carries a verdict and the reason for it.</sub>

The **Reviews** screen lists the product reviews from Magento (title, text,
name, stars, product, store, date, status) and puts a **verdict** on each,
computed locally from the text and from the pattern of the reviews. Reading
changes nothing.

Filters: year / month / day, status (approved, pending, not approved), name,
text search, verdict and store.

The four verdicts, with their colour:

- **Attack / malware** (red) — HTML/JavaScript code, SQL or template
  injections, PHP code, path traversal;
- **Bot / spam** (yellow) — links to other domains, spam words, nonsense text,
  bursts of reviews, the same text under different names, a foreign alphabet;
  e-mail, phone and a random name are only supporting signals, alone they do
  not give "bot";
- **Question** (blue) — the customer is waiting for an answer, they did not
  write a review; do not delete it, answer it;
- **Not suspicious** (green) — including negative reviews: a bad opinion is
  not spam.

Each verdict shows the **reason** (which rule matched and, for keywords, the
matched piece; never contact data). You can put a **manual verdict** on a row,
which beats the computed verdict.

Actions, per row or in bulk: *Approve*, *Pending*, *Not approve*, *Edit*,
*Delete*. All of them go through Magento (not direct SQL), so the review count
and the star averages of the products stay correct. Deleting, editing and bulk
actions ask for confirmation with the exact number of affected reviews;
"Delete everything that is Attack" applies only to the Attack rows of the
current view, without the ones manually marked ok. Only one write job runs at a
time; the site can change in the meantime (the job stays on its own site, and
the result appears with the site name), but a new job starts only after the
current one finishes. A bulk action is sent in chunks of at most 1000 reviews,
with one backup and one History entry; if a chunk fails, the others continue.
If the write succeeds but flushing the cache (Redis, Varnish) fails, the
action stays done and a warning appears.

Before any change a local backup is made (the review and its rows from the
Magento tables). The **History** tab lists the actions, newest first;
*Restore* brings the review back, with *undo / redo* step by step. If the
reviews have dependent tables deeper than the known ones, the application
**refuses** the action instead of risking an incomplete restore.

The rules are extended from `~/.config/smcstylus-m2-scaner/review-rules.toml` (the
same `id` replaces the rule, a new `id` is added; the thresholds in
`[settings]` are overridden individually). The regex applies to the text in
lowercase, without diacritics. Example:

```toml
[settings]
burst_min_reviews = 5

[[rule]]
id = "bot-my-spam"
verdict = "bot"          # attack | bot | question
regex = '''\bpromo-xyz\b'''
show_match = true
label = "custom spam word"
label_ro = "cuvânt de spam propriu"
```

Optional fields: `nickname` (also searches the name), `needs_qmark`,
`support`, `own_host_ok`. The default rules are in `assets/review-rules.toml`.

The actions on this screen do not put the review text in the journal (only
IDs; the text is in the backup). Exception: reviews cleaned from **AI Texts**
go into that screen's journal with the old and the new value (hex), like any
cleaned text. The Chat assistant has **no** access to this screen's data.

**History**

<a href="media/readme/reviews-history.png"><img src="media/readme/reviews-history.png" alt="Reviews history tab with restore" width="900"></a>

<sub>Every action is listed, newest first, with Restore and undo / redo.</sub>

### Scheduled scan and restore

Settings → General → **Scheduled scan** installs a user systemd timer that
runs all the scans for the active site every N hours, even with the
application closed (`SMCstylus-m2-scaner --scan <site>`). New critical or high
results compared with the previous run send a desktop notification; in the
application, the rows that appeared since the previous run carry the **NEW**
label.

Before any SQL remediation (UPDATE/DELETE) the touched rows are saved in
`~/.local/share/smcstylus-m2-scaner/backups/` as `REPLACE INTO`, and the result
window has a **Restore** button.

### New modules without recompiling

A module = one TOML file. The shipped ones are built into the binary; yours go
in `~/.config/smcstylus-m2-scaner/modules/` and are loaded at startup or with the
*Reload modules* button. The AI assistant can write new modules there by
itself (the `write_module` tool).

```toml
id = "example"
name = "Display name"
category = "filesystem"   # database | filesystem | integrity | server | web
kind = "surface"          # traces | surface | change

[script]
shell = '''
test -f {{magento_root}}/app/etc/env.php || echo "ALERT_MISSING: env.php"
'''

[[rule]]
when = "regex"           # nonempty | regex | count_gt | exit_nonzero
pattern = "ALERT_MISSING" # substring, NOT regex
severity = "high"
title = "env.php is missing"
remediation = "Check the installation."
```

Each module has a `version` (semver, raised at every change) and an `icon`
(the name of an icon from `assets/icons/`). Rules can have:

- `header` — the header of a table; lines `MARKER | a | b | c` become rows;
- `fix` — the remediation command: shell or `SQL: …`, several steps on
  separate lines; `{path}` = the path from the row (only in `fix_scope`,
  relative to the Magento root), `{cell:N}` = column N (simple values only);
- `fix_label` — the button text (e.g. "Log out").

Each row gets a button; the application shows the exact commands and runs them
only after confirmation, then rescans. The complete guide, with an example, is
in the application: Help → Build a module.

Variables: `{{magento_root}}`, `{{php_bin}}`, `{{domlogs}}`, `{{site_name}}`,
and in `sql =` also `{{prefix}}`. The logic lives in the script (where
`grep -E` is a real regex), and the rule looks for the marker it emits.

#### Translations

The base module text (`<id>.toml`) is in English. Next to it there is an
`<id>.ro.toml` file with the Romanian translation: `name`, `description`, `help`
and one `[[rule]]` for each rule (identified by `pattern`; those without a
pattern, by position). The active language chooses what is displayed and what
is written in the findings; a missing field falls back to the English base
text. All 23 TOML modules ship with a Romanian translation.

What the script writes (markers like `RECENT_NO_ORDER:`, `summary:` or
`ok: …` lines) is translated through an `[output]` section in the same file —
pairs "original phrase" = "translation", applied to the evidence at display
time and to the marker names in help/remediation. The rules match on the
original output, so the script stays untouched:

```toml
[output]
"RECENT_NO_ORDER:" = "RECENT_FARA_COMANDA:"
"summary: " = "rezumat: "
```

Interface texts of the application itself live in `locales/ro.toml` (English
source text or key = Romanian text). Another language needs a `Lang` variant in
`src/i18n.rs`, a `locales/<code>.toml` and `<id>.<code>.toml` files (any
two-letter lowercase code is accepted as a module translation file name).
`python3 scripts/check_translations.py modules` checks the module pairs.

### AI providers

In *Settings → AI* you pick the service from a list (14 entries in the
catalog), press **⟳ list models**, and pick the model — plus the **effort
level**, where the provider publishes one. A successful listing confirms that
the provider is configured correctly (valid key, good endpoint, active CLI
login). For CLIs, **Detect** finds all installations of the binary (e.g.
`codex` in `~/.nvm/…` and in `~/.local/bin`), with the version of each, and you
pick from the list — or type the path manually.

The same three selectors are also in the header of the **Chat** panel, so you
can change the provider or the model without going into Settings; the 💾
button saves the choice as the default.

| type | what it needs | tools |
| --- | --- | --- |
| `claude-cli`, `codex-cli` | nothing — they use the existing login | ✓ through ```` ```tool ```` blocks in the text; each round = a new run of the CLI |
| `anthropic` | API key | ✓ |
| `openrouter`, `openai-compatible`, `ollama`, … | API key (not Ollama) | ✓ |

Keys written as `env:NAME` are looked up in the environment, then in
`~/.config/smcstylus-m2-scaner/env`, then in **`~/.wpa/env`** — so the ones already
configured for wpa work directly.

#### How fresh the lists are

The **models** are downloaded from the provider and kept in
`~/.local/share/smcstylus-m2-scaner/models-cache.json` with the download date. At
startup they are shown from the cache (instantly), and if the list is older
than **24 hours** it refreshes itself in the background, for the active
provider. The ⟳ button forces a new download at any time.

The **service catalog** (the 14 endpoints) is in the binary, because there is
no official feed to download it from. So you do not depend on a new release
when a service appears or an address changes, you can add or replace entries in
`~/.config/smcstylus-m2-scaner/providers.toml` (a commented template is in
`assets/providers.example.toml`):

```toml
[[provider]]
id = "internal-gateway"
name = "Internal gateway"
default_endpoint = "https://ai.example.com/v1"
auth = "api_key"        # api_key | cli | none
```

An existing `id` replaces the built-in one; a new one is added.

### Safety

The sites are production, so:

- the assistant cannot execute anything that modifies the server — only
  propose;
- `remote_read` accepts only commands from an allow-list, without redirections
  or substitutions; `db_query` only `SELECT`/`SHOW`/`DESCRIBE`/`EXPLAIN`;
- all the shipped scans are strictly read-only, and opening a site or the scheduled scan never writes to the server;
- the configuration is written with `600` permissions (it contains keys).


## Configuration

| What | Where |
| --- | --- |
| Main settings and site profiles | `~/.config/smcstylus-m2-scaner/config.toml` (written with `600` permissions) |
| API keys (`env:NAME` references) | environment, then `~/.config/smcstylus-m2-scaner/env`, then `~/.wpa/env` |
| AI provider catalog additions | `~/.config/smcstylus-m2-scaner/providers.toml` (template: `assets/providers.example.toml`) |
| AI-text patterns (override/extend) | `~/.config/smcstylus-m2-scaner/ai-patterns.toml` |
| Review rules (override/extend) | `~/.config/smcstylus-m2-scaner/review-rules.toml` |
| Your own scan modules | `~/.config/smcstylus-m2-scaner/modules/` |

Site profiles (hosts, `sql_host`, `docker:` hosts) are described under *Site profiles* above. In the pattern and rule files `label` is the English text and `label_ro` its Romanian translation. The shipped defaults are `assets/ai-patterns.toml` and `assets/review-rules.toml`.

## Uninstall

`.deb`: `sudo apt remove smcstylus-m2-scaner`. `.tar.gz` or source install:

```bash
./install.sh --uninstall            # or ./scripts/install.sh --uninstall from a source checkout
```

It removes the binary, the menu entry and the icons only — never your configuration or data. To remove those too:

```bash
rm -rf ~/.config/smcstylus-m2-scaner
```

- `~/.local/share/smcstylus-m2-scaner/` holds reports, logs, **backups and the change journal**: the restore points for cleaned texts, reviews and SQL fixes. Delete it only when you no longer need to restore anything.
- If you enabled the scheduled scan, turn it off first in Settings → General, or run `systemctl --user disable --now smcstylus-m2-scaner-scan.timer` and remove the `smcstylus-m2-scaner-scan.*` units from `~/.config/systemd/user/`.
- On the audited servers the IP Scanner keeps `.htaccess` copies in `~/.smcstylus-m2-scaner/` (copies made before 1.15.0 stay in the folder with the app's previous name, next to it); remove them if you no longer need them.

## Where things are

| What | Path |
| --- | --- |
| Binary | `~/.local/bin/SMCstylus-m2-scaner` |
| Configuration | `~/.config/smcstylus-m2-scaner/` |
| Reports, logs, backups, journal, model cache | `~/.local/share/smcstylus-m2-scaner/` |
| Server-side `.htaccess` copies | `~/.smcstylus-m2-scaner/` on the server |

Command line: `SMCstylus-m2-scaner --scan <site>` (or `smcstylus-m2-scaner --scan <site>`) runs all scans for a configured site without opening the window (this is what the scheduled scan calls); `--version` prints the version.

## Links

- Repository: <https://github.com/smcstylus/magento2-security-scanner>
- Changelog: [CHANGELOG.md](CHANGELOG.md)
- Issues: <https://github.com/smcstylus/magento2-security-scanner/issues>

## License

MIT. See [LICENSE](LICENSE), and [NOTICE](NOTICE) for the parts that come from others.

© Mihai Calin Simion · [simion.mihai.calin@gmail.com](mailto:simion.mihai.calin@gmail.com) · [smcstylus.com](https://smcstylus.com) · [github.com/smcstylus](https://github.com/smcstylus)
