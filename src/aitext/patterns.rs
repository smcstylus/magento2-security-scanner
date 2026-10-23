// SMCstylus M2 Scaner – AI pattern catalog.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! Extensible catalog of AI patterns (spec §3.2): TOML embedded in the binary,
//! overridden/extended by `id` from `config_dir()/ai-patterns.toml`.

use crate::i18n::tr;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Sure,
    Review,
    Info,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanKind {
    Remove,
    RemoveWithSpace,
    StripUtmParam,
    MarkdownBold,
    MarkdownHeading,
    RemoveSentence,
    None,
}

#[derive(Clone)]
pub struct Pattern {
    pub id: String,
    pub provider: String,
    pub tier: Tier,
    pub regex: regex::Regex,
    pub clean: CleanKind,
    pub prefilter: Vec<Vec<u8>>,
    pub only_langs: Vec<String>,
    pub except_langs: Vec<String>,
    pub label_ro: String,
    pub label_en: String,
}

impl Pattern {
    /// Does it apply to the shop language (`fr`, `fr_FR`, `fr-FR` → `fr`)?
    pub fn applies_to(&self, lang: &str) -> bool {
        let l = lang.split(['_', '-']).next().unwrap_or("").to_lowercase();
        let has = |v: &[String]| v.iter().any(|x| x.eq_ignore_ascii_case(&l));
        (self.only_langs.is_empty() || has(&self.only_langs)) && !has(&self.except_langs)
    }
}

pub struct Catalog {
    pub patterns: Vec<Pattern>,
}

/// TOML shape, before the regex is compiled.
#[derive(Deserialize)]
struct Raw {
    id: String,
    provider: String,
    tier: Tier,
    regex: String,
    clean: CleanKind,
    #[serde(default)]
    prefilter: Vec<String>,
    #[serde(default)]
    prefilter_hex: Vec<String>,
    #[serde(default)]
    only_langs: Vec<String>,
    #[serde(default)]
    except_langs: Vec<String>,
        /// English label (the source text) and its Romanian translation (empty = the English one).
    label: String,
    #[serde(default)]
    label_ro: String,
}

#[derive(Deserialize)]
struct File {
    #[serde(default)]
    pattern: Vec<Raw>,
}

impl Raw {
    fn compile(self) -> Result<Pattern> {
        let id = self.id;
        let regex = regex::Regex::new(&self.regex)
            .with_context(|| format!("tipar '{id}': regex invalid"))?;
        let mut prefilter: Vec<Vec<u8>> = self.prefilter.iter().map(|s| s.as_bytes().to_vec()).collect();
        for h in &self.prefilter_hex {
            prefilter.push(
                crate::dbtext::hex_decode(h)
                    .with_context(|| tr("pattern '{id}': invalid prefilter_hex '{h}'").replace("{id}", &id).replace("{h}", h))?,
            );
        }
        if prefilter.iter().any(|p| p.is_empty()) || prefilter.is_empty() {
            bail!("{}", tr("pattern '{id}': the prefilter is missing or empty").replace("{id}", &id));
        }
        // Without the `param` group, the terminator (e.g. the closing quote) would be deleted along with the parameter.
        if self.clean == CleanKind::StripUtmParam && !regex.capture_names().flatten().any(|n| n == "param") {
            bail!("{}", tr("pattern '{id}': strip_utm_param needs a named group (?P<param>…)").replace("{id}", &id));
        }
        Ok(Pattern {
            id,
            provider: self.provider,
            tier: self.tier,
            regex,
            clean: self.clean,
            prefilter,
            only_langs: self.only_langs,
            except_langs: self.except_langs,
            label_ro: if self.label_ro.is_empty() { self.label.clone() } else { self.label_ro },
            label_en: self.label,
        })
    }
}

/// The embedded catalog, overridden/extended from `config_dir()/ai-patterns.toml`.
pub fn load() -> Result<Catalog> {
    let user = crate::config::config_dir().join("ai-patterns.toml");
    load_from(BUNDLED, Some(&user))
}

const BUNDLED: &str = include_str!("../../assets/ai-patterns.toml");

/// Embedded catalog only: the fallback when the user's file is invalid.
pub fn load_bundled() -> Catalog {
    load_from(BUNDLED, None).expect("the embedded catalog is validated by tests")
}

/// `bundled` = base TOML text; `user` = optional file (absent = ignored).
/// The same `id` replaces the pattern (in its position), a new `id` is appended at the end.
pub fn load_from(bundled: &str, user: Option<&Path>) -> Result<Catalog> {
    let mut raws = toml::from_str::<File>(bundled).context(tr("invalid embedded catalog"))?.pattern;
    if let Some(p) = user.filter(|p| p.exists()) {
        let txt = std::fs::read_to_string(p).with_context(|| format!("{} {}", tr("reading"), p.display()))?;
        let extra = toml::from_str::<File>(&txt)
            .with_context(|| format!("{} invalid", p.display()))?
            .pattern;
        for r in extra {
            match raws.iter_mut().find(|x| x.id == r.id) {
                Some(slot) => *slot = r,
                None => raws.push(r),
            }
        }
    }
    Ok(Catalog { patterns: raws.into_iter().map(Raw::compile).collect::<Result<_>>()? })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cat() -> Catalog {
        load_from(include_str!("../../assets/ai-patterns.toml"), None).unwrap()
    }

    fn sure(c: &Catalog, text: &str, lang: &str) -> Vec<String> {
        c.patterns
            .iter()
            .filter(|p| p.tier == Tier::Sure && p.applies_to(lang) && p.regex.is_match(text))
            .map(|p| p.provider.clone())
            .collect()
    }

    #[test]
    fn strip_utm_param_requires_param_group() {
        let toml = |re: &str| {
            format!(
                "[[pattern]]\nid = \"x-utm\"\nprovider = \"p\"\ntier = \"sure\"\nregex = '''{re}'''\n\
                 clean = \"strip_utm_param\"\nprefilter = [\"utm\"]\nlabel = \"l\"\nlabel_ro = \"l\"\n"
            )
        };
        let e = load_from(&toml(r"[?&]utm_source=x[\x22]"), None).err().expect("expected Err");
        assert!(format!("{e:#}").contains("x-utm"));
        assert!(load_from(&toml(r"[?&](?P<param>utm_source=x)"), None).is_ok());
    }

    #[test]
    fn bundled_catalog_loads() {
        let c = cat();
        assert!(c.patterns.len() >= 15);
        assert!(c.patterns.iter().all(|p| !p.prefilter.is_empty()));
        let mut ids: Vec<_> = c.patterns.iter().map(|p| p.id.as_str()).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), c.patterns.len(), "duplicate id");
    }

        /// Single table: tier, provider and cleaning for EVERY pattern (nothing can
        /// slip unnoticed from Review to Sure or from remove_sentence to remove).
    fn pinned() -> Vec<(&'static str, Tier, &'static str, CleanKind)> {
        use CleanKind::*;
        use Tier::*;
        vec![
            ("chatgpt-contentreference", Sure, "ChatGPT", RemoveWithSpace),
            ("chatgpt-oai-citation", Sure, "ChatGPT", RemoveWithSpace),
            ("chatgpt-cite-pua", Sure, "ChatGPT", RemoveWithSpace),
            ("chatgpt-pua-stray", Review, "ChatGPT", Remove),
            ("chatgpt-dagger", Sure, "ChatGPT", RemoveWithSpace),
            ("utm-ai-source", Sure, "ChatGPT", StripUtmParam),
            ("gemini-cite", Sure, "Gemini", RemoveWithSpace),
            ("gemini-cite-marker", Sure, "Gemini", RemoveWithSpace),
            ("deepseek-citation", Sure, "DeepSeek", RemoveWithSpace),
            ("grok-render", Sure, "Grok", RemoveWithSpace),
            ("grok-ref", Sure, "Grok", RemoveWithSpace),
            ("perplexity-caret", Sure, "Perplexity", RemoveWithSpace),
            ("chatgpt-oaicite-bare", Review, "ChatGPT", None),
            ("numeric-ref", Review, "Perplexity", None),
            ("phrase-en", Review, "chatbot", RemoveSentence),
            ("phrase-ro", Review, "chatbot", RemoveSentence),
            ("phrase-fr", Review, "chatbot", RemoveSentence),
            ("phrase-de", Review, "chatbot", RemoveSentence),
            ("phrase-it", Review, "chatbot", RemoveSentence),
            ("markdown-bold", Review, "Markdown", MarkdownBold),
            ("markdown-heading", Review, "Markdown", MarkdownHeading),
            ("markdown-list", Review, "Markdown", None),
            ("invisible-chars", Review, "invisible", Remove),
            ("soft-hyphen", Review, "invisible", Remove),
            ("narrow-nbsp", Review, "invisible", Remove),
            ("placeholder", Review, "placeholder", None),
            ("lorem-ipsum", Info, "demo", None),
            ("demo-porto", Info, "demo", None),
        ]
    }

    #[test]
    fn every_pattern_pinned_exactly() {
        let c = cat();
        let pins = pinned();
        assert_eq!(pins.len(), c.patterns.len(), "table incomplete or has extras");
        for (id, tier, provider, clean) in pins {
            let p = c.patterns.iter().find(|p| p.id == id).unwrap_or_else(|| panic!("{id} is missing"));
            assert_eq!((p.tier, p.provider.as_str(), p.clean), (tier, provider, clean), "{id}");
        }
                // the exact set of "Sure" patterns
        let mut sure_ids: Vec<_> =
            c.patterns.iter().filter(|p| p.tier == Tier::Sure).map(|p| p.id.as_str()).collect();
        sure_ids.sort();
        let mut want = vec![
            "chatgpt-contentreference", "chatgpt-oai-citation", "chatgpt-cite-pua",
            "chatgpt-dagger", "utm-ai-source", "gemini-cite",
            "gemini-cite-marker", "deepseek-citation", "grok-render", "grok-ref",
            "perplexity-caret",
        ];
        want.sort();
        assert_eq!(sure_ids, want);
    }

        /// Each example is caught exactly by the expected "Sure" patterns (ids), not just by "one
        /// with that provider".
    #[test]
    fn sure_markers_match() {
        let c = cat();
        let cases: &[(&str, &[&str])] = &[
            (":contentReference[oaicite:0]{index=0}", &["chatgpt-contentreference"]),
            ("[oaicite:3]", &["chatgpt-contentreference"]),
            ("[oai_citation:1\u{2021}wikipedia.org](https://x)", &["chatgpt-oai-citation"]),
            ("oai_citation_attribution", &["chatgpt-oai-citation"]),
            ("\u{E200}cite\u{E202}turn0search3\u{E201}", &["chatgpt-cite-pua"]),
            ("\u{3010}4:0\u{2020}source\u{3011}", &["chatgpt-dagger"]),
            ("https://a.ro/p?utm_source=chatgpt.com", &["utm-ai-source"]),
            ("/p?a=1&utm_source=openai&b=2", &["utm-ai-source"]),
            ("/p?a=1&amp;utm_source=perplexity.ai&amp;b=2", &["utm-ai-source"]),
            ("/p?a=1&#38;utm_source=copilot.com\"", &["utm-ai-source"]),
            ("/p?utm_source=gemini#x", &["utm-ai-source"]),
            ("/p?utm_source=claude.ai", &["utm-ai-source"]),
            ("[cite: 1, 2]", &["gemini-cite"]),
            ("[cite_start]", &["gemini-cite-marker"]),
            ("[cite_end]", &["gemini-cite-marker"]),
            ("[citation:3]", &["deepseek-citation"]),
            ("<grok:render type=\"x\">y</grok:render>", &["grok-render"]),
            ("text [web:2]", &["grok-ref"]),
            ("text [post:14]", &["grok-ref"]),
            ("text[^1^]", &["perplexity-caret"]),
        ];
        for (text, ids) in cases {
            let mut hit: Vec<&str> = c
                .patterns
                .iter()
                .filter(|p| p.tier == Tier::Sure && p.regex.is_match(text))
                .map(|p| p.id.as_str())
                .collect();
            hit.sort();
            let mut want = ids.to_vec();
            want.sort();
            assert_eq!(hit, want, "{text:?}");
        }
    }

    #[test]
    fn utm_param_span_and_boundaries() {
        let c = cat();
        let p = c.patterns.iter().find(|p| p.id == "utm-ai-source").unwrap();
        let param =
            |t: &str| p.regex.captures(t).map(|c| c.name("param").unwrap().as_str().to_string());
        assert_eq!(param("/p?utm_source=openai").as_deref(), Some("utm_source=openai"));
        assert_eq!(
            param("/p?a=1&amp;utm_source=gemini&amp;b=2").as_deref(),
            Some("utm_source=gemini")
        );
                // the value does not end properly -> no match
        for bad in [
            "/p?utm_source=geminiweekly",
            "/p?utm_source=openai_newsletter",
            "/p?utm_source=chatgpt.com.example",
            "/p?utm_source=newsletter&utm_medium=email",
            "/p?a=1;utm_source=openai",
            "utm_source=openai",
        ] {
            assert!(!p.regex.is_match(bad), "{bad}");
        }
    }

    #[test]
    fn cite_pua_and_dagger_do_not_swallow_text() {
        let c = cat();
        let get = |id: &str| c.patterns.iter().find(|p| p.id == id).unwrap();
        let t = "\u{E200}cite\u{E202}turn0 INTRE\n\nparagraf\n\n\u{E200}cite\u{E202}turn1\u{E201} sfarsit";
        let m = get("chatgpt-cite-pua").regex.find(t).unwrap().as_str();
        assert_eq!(m, "\u{E200}cite\u{E202}turn1\u{E201}");
        let t = "\u{3010}4:0 text lung\n\n\u{3010}4:1\u{2020}source\u{3011} rest";
        let m = get("chatgpt-dagger").regex.find(t).unwrap().as_str();
        assert_eq!(m, "\u{3010}4:1\u{2020}source\u{3011}");
                // limited in length
        let long = format!("\u{E200}{}\u{E201}", "x".repeat(300));
        assert!(!get("chatgpt-cite-pua").regex.is_match(&long));
    }

    #[test]
    fn numeric_ref_vs_lists() {
        let c = cat();
        let n = c.patterns.iter().find(|p| p.id == "numeric-ref").unwrap();
        assert!(!n.regex.is_match("1. Pose [1]"));
        assert!(n.regex.is_match("Pose[1]"));
    }

        /// Legitimate texts (RO/FR/DE), normal utm URLs, prices, lists, HTML:
        /// no "Sure" pattern may fire.
    #[test]
    fn realistic_negative_corpus_has_no_sure() {
        let c = cat();
        let corpus = [
            "<p>Masă din lemn masiv, culoare nuc. Dimensiuni: 120 x 60 cm. Livrare în 3\u{2013}5 zile.</p>",
            "<p>Prix : 12,50 \u{20AC} TTC \u{2014} livraison offerte d\u{e8}s 50 \u{20AC}. N\u{2019}h\u{e9}sitez pas \u{e0} nous contacter.</p>",
            "<p>Preis: 12,50 \u{20AC} inkl. MwSt. Versand kostenlos \u{fc}ber 50 \u{20AC}.</p>",
            "Prix\u{202F}: 10 \u{20AC}",
            "<cite><span>H</span></cite>",
            "<ol><li>Pose [1]</li><li>Voir note [2]</li></ol>",
            "1. Pose [1]\n2. Fixation [2]",
            "<a href=\"https://shop.example/p?utm_source=newsletter&amp;utm_medium=email\">oferta</a>",
            "https://shop.example/p?utm_source=geminiweekly",
            "https://shop.example/p?utm_source=openai_newsletter",
            "https://shop.example/p?utm_source=chatgpt.com.example",
            "<a href=\"/p?a=1&amp;utm_source=geminiweekly&amp;b=2\">x</a>",
            "<div class=\"row\"><div class=\"col-md-6\"><img src=\"{{media url=\"wysiwyg/a.jpg\"}}\" alt=\"\"></div></div>",
            "array[0] = x; $a['b'][1]; f(x)[2]",
            "Se poate comanda in 2 variante: a) simpla; b) dubla. Detalii pe web.",
                        // icon-font glyph from the private use area, with no citation around it
            "<i class=\"porto-icon\">\u{E250}</i> Livrare gratuit\u{103}",
        ];
        for t in corpus {
            let hits: Vec<_> = c
                .patterns
                .iter()
                .filter(|p| p.tier == Tier::Sure && p.applies_to("fr") && p.regex.is_match(t))
                .map(|p| p.id.as_str())
                .collect();
            assert!(hits.is_empty(), "{t:?} -> {hits:?}");
        }
    }

    #[test]
    fn known_false_alarms_not_sure() {
        let c = cat();
        assert!(sure(&c, "<cite><span>H</span></cite>", "en").is_empty());
        assert!(sure(&c, "Prix\u{202F}: 10 \u{20AC}", "fr").is_empty());
                // on other languages U+202F is flagged (but not as "Sure"), on FR it is not
        let any = |lang: &str| {
            c.patterns.iter().any(|p| p.applies_to(lang) && p.regex.is_match("a\u{202F}b"))
        };
        assert!(any("en") && !any("fr") && !any("fr_FR"));
    }

        /// Each pattern has a positive example; the SQL prefilter must be a
        /// necessary condition (otherwise the row would be lost before the regex).
    #[test]
    fn prefilter_is_necessary_condition() {
        let samples: &[(&str, &str)] = &[
            ("chatgpt-contentreference", ":contentReference[oaicite:0]{index=0}"),
            ("chatgpt-oai-citation", "[oai_citation:1\u{2021}a.org](https://x)"),
            ("chatgpt-cite-pua", "\u{E200}cite\u{E202}turn0search3\u{E201}"),
            ("chatgpt-pua-stray", "a\u{E2FF}b"),
            ("chatgpt-dagger", "\u{3010}4:0\u{2020}source\u{3011}"),
            ("utm-ai-source", "https://a.ro/p?x=1&utm_source=openai"),
            ("gemini-cite", "[cite: 1, 2]"),
            ("gemini-cite-marker", "[cite_end]"),
            ("deepseek-citation", "[citation:3]"),
            ("grok-render", "<grok:render type=\"x\">y</grok:render>"),
            ("grok-ref", "text [web:2]"),
            ("perplexity-caret", "text[^1^]"),
            ("numeric-ref", "word[12][3]"),
            ("phrase-en", "AS AN AI LANGUAGE MODEL, I"),
            ("phrase-ro", "Sigur! Iat\u{103} descrierea"),
            ("phrase-fr", "Bien s\u{fb}r\u{202F}! Voici"),
            ("phrase-de", "Gerne! Hier ist"),
            ("phrase-it", "Certo! Ecco"),
            ("markdown-bold", "un **text** gros"),
            ("markdown-heading", "<p>## Titlu</p>"),
            ("markdown-list", "intro\n- punct"),
            ("invisible-chars", "a\u{200B}b"),
            ("soft-hyphen", "a\u{00AD}b"),
            ("narrow-nbsp", "a\u{202F}b"),
            ("placeholder", "[Insert product name]"),
            ("lorem-ipsum", "Lorem ipsum dolor"),
            ("demo-porto", "Helen Smith, 25 minutes ago"),
            ("chatgpt-oaicite-bare", "marcaj mutilat oaicite aici"),
            ("utm-ai-source", "https://a.ro/p?utm_source=chatgpt.com"),
            ("utm-ai-source", "<a href=\"/p?a=1&amp;utm_source=gemini&amp;b=2\">"),
            ("utm-ai-source", "/p?a=1&#38;utm_source=copilot.com#top"),
            ("utm-ai-source", "/p?a=1&#038;utm_source=claude.ai\""),
            ("chatgpt-oai-citation", "a oai_citation_attribution b"),
            ("grok-ref", "text [post:7]"),
        ];
        let c = cat();
        for p in &c.patterns {
            let mine: Vec<_> = samples.iter().filter(|(id, _)| *id == p.id).collect();
            assert!(!mine.is_empty(), "no example: {}", p.id);
            for (_, s) in mine {
                assert!(p.regex.is_match(s), "{} does not match the example {s:?}", p.id);
                                // LIKE is case-insensitive on *_ci collations: we compare the same way
                let hay = s.to_lowercase().into_bytes();
                let ok = p.prefilter.iter().any(|pf| {
                    let pf = pf.to_ascii_lowercase();
                    hay.windows(pf.len()).any(|w| w == pf.as_slice())
                });
                assert!(ok, "{}: the prefilter is not found in the example {s:?}", p.id);
            }
        }
        for (id, _) in samples {
            assert!(c.patterns.iter().any(|p| p.id == *id), "orphan example {id}");
        }
    }

    #[test]
    fn user_override_replaces_by_id() {
        let bundled = include_str!("../../assets/ai-patterns.toml");
        let dir = std::env::temp_dir().join(format!("aipat-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("ai-patterns.toml");
        std::fs::write(
            &f,
            "[[pattern]]\nid = \"deepseek-citation\"\nprovider = \"X\"\ntier = \"review\"\n\
             regex = 'zzz'\nclean = \"none\"\nprefilter = [\"zzz\"]\nlabel = \"New\"\nlabel_ro = \"Nou\"\n\
             [[pattern]]\nid = \"custom-one\"\nprovider = \"Y\"\ntier = \"info\"\n\
             regex = 'qqq'\nclean = \"none\"\nprefilter = [\"qqq\"]\nlabel = \"C\"\nlabel_ro = \"C\"\n",
        )
        .unwrap();
        let base = load_from(bundled, None).unwrap();
        let c = load_from(bundled, Some(&f)).unwrap();
        assert_eq!(c.patterns.len(), base.patterns.len() + 1);
        let p = c.patterns.iter().find(|p| p.id == "deepseek-citation").unwrap();
        assert_eq!(p.label_ro, "Nou");
        assert_eq!(p.tier, Tier::Review);
        assert_eq!(c.patterns.last().unwrap().id, "custom-one");
                // invalid regex -> Err with the id
        std::fs::write(&f, "[[pattern]]\nid = \"rau\"\nprovider = \"Y\"\ntier = \"info\"\nregex = '('\nclean = \"none\"\nprefilter = [\"a\"]\nlabel = \"C\"\nlabel_ro = \"C\"\n").unwrap();
        let e = load_from(bundled, Some(&f)).err().expect("expected Err");
        assert!(format!("{e:#}").contains("rau"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
