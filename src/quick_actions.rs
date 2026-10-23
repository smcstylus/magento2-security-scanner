// SMCstylus M2 Scaner – quick action cards.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! The quick action cards shown in the empty chat.
//!
//! Clicking a card = its `prompt` (translated) is sent to the AI as a user message. The icon is
//! the file name from `assets/icons/` (without extension).

#[derive(Debug, Clone, Copy)]
pub struct QuickAction {
    /// Used only by tests (uniqueness, error messages).
    #[allow(dead_code)]
    pub id: &'static str,
    pub icon: &'static str,
        /// English source texts; translated with `i18n::tr_in`.
    pub title: &'static str,
    pub desc: &'static str,
    pub prompt: &'static str,
}

pub fn all() -> &'static [QuickAction] {
    &ACTIONS
}

// run_scan takes a single id, so the prompts ask to run them "one by one".
static ACTIONS: [QuickAction; 6] = [
    QuickAction {
        id: "full-audit",
        icon: "shield",
        title: "Full audit",
        desc: "Runs every scan and gives you a severity summary with the top 5 things to do.",
        prompt: "List the available scans with list_scans, then run all of them, one by one, with the run_scan tool. \
            When done, give me: (1) a summary by severity (critical / high / medium / low) with the number of findings in each; \
            (2) the top 5 things to do, in order of urgency, each with a one-sentence justification.",
    },
    QuickAction {
        id: "webshell",
        icon: "bug",
        title: "Hunt webshells",
        desc: "Looks for suspicious PHP files and signs of compromise on the server.",
        prompt: "Run the scans (webshell-ioc, media-php, recent-php) one by one with the run_scan tool. \
            Tell me clearly whether there are signs of compromise: YES / NO / UNSURE. \
            Then list each suspicious file with its full path, why it is suspicious, and what to do about it.",
    },
    QuickAction {
        id: "attack-surface",
        icon: "radar",
        title: "Attack surface",
        desc: "Checks where someone could get in: uploads, anonymous REST, CSRF, .htaccess.",
        prompt: "Run the scans (upload-validators, rest-anonymous-write, csrf-formkey, htaccess-guard) one by one with the run_scan tool. \
            Explain where someone could get in: for each entry point found, say what it lets an attacker do, \
            how serious it is, and how I close it. Order them from most to least serious.",
    },
    QuickAction {
        id: "changes",
        icon: "history",
        title: "What changed",
        desc: "Compares vendor, config and the Magento version against the last check.",
        prompt: "Run the scans (vendor-integrity, config-integrity, magento-version) one by one with the run_scan tool. \
            Tell me what changed since the last check: files modified or added under vendor, changed config settings, \
            the current version and whether patches are missing. Separate what looks legitimate from what looks suspicious.",
    },
    QuickAction {
        id: "access",
        icon: "key",
        title: "Who has access",
        desc: "Reviews admins, API tokens, sessions, SSH keys and bot accounts.",
        prompt: "Run the scans (admin-users, api-tokens, admin-sessions, ssh-keys, bot-customers) one by one with the run_scan tool. \
            Assess who has access: list every account, token, session and key, say whether it is expected or suspicious, \
            and what I should revoke or verify first.",
    },
    QuickAction {
        id: "explain",
        icon: "sparkle",
        title: "Explain it simply",
        desc: "Translates the current session's findings into plain language, with priorities.",
        prompt: "Do not run any new scan (no run_scan). Take the findings already present in this session and explain them \
            to someone without a technical background: what each one means, what real risk it carries, and what I should do first. \
            Give me a prioritized list, from most to least urgent.",
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    const ICONS: [&str; 6] = ["shield", "bug", "radar", "history", "key", "sparkle"];

    #[test]
    fn six_actions_unique_ids_known_icons_no_empty_fields() {
        let actions = all();
        assert_eq!(actions.len(), 6);

        let mut ids: Vec<&str> = actions.iter().map(|a| a.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 6, "duplicate ids");

        for a in actions {
            assert!(ICONS.contains(&a.icon), "unknown icon «{}» on {}", a.icon, a.id);
            for (field, value) in [
                ("id", a.id),
                ("icon", a.icon),
                ("title", a.title),
                ("desc", a.desc),
                ("prompt", a.prompt),
            ] {
                assert!(!value.trim().is_empty(), "{field} empty on {}", a.id);
            }
        }
    }

    #[test]
    fn icons_exist_in_assets() {
        for a in all() {
            let path = format!("{}/assets/icons/{}.svg", env!("CARGO_MANIFEST_DIR"), a.icon);
            assert!(std::path::Path::new(&path).exists(), "missing {path}");
        }
    }
}
