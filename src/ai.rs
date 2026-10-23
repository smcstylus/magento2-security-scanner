// SMCstylus M2 Scaner – AI client.
//
// @author    Mihai Calin Simion <simion.mihai.calin@gmail.com> | https://smcstylus.com
// @copyright Copyright (c) 2026 Mihai Calin Simion
// @license   MIT, see the LICENSE file
// @link      https://github.com/smcstylus/magento2-security-scanner
//! The AI client: native Anthropic + the OpenAI dialect (OpenRouter, Ollama,
//! OpenAI, compatible gateways) — same coverage as wpa.
//!
//! A single public entry point: [chat_with_tools] — the tool-calling loop.
//! Mutating tools don't exist here: the only "mutation" the model
//! can request is `propose_fix`, which creates an Action Card; execution is
//! decided by the human, in the UI.

use crate::config::ProviderConfig;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

/// Description of a tool, in JSON Schema format (common to both dialects).
pub struct ToolSpec {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
}

/// The tool executor — implemented by the app (it has the SSH and the scan
/// registry). Returns the result text for the model.
pub trait ToolExecutor: Send {
    fn execute(&mut self, name: &str, args: &Value) -> String;
        /// The user pressed Stop: the loop starts no further rounds.
    fn cancelled(&self) -> bool {
        false
    }
}

const MAX_TOOL_ROUNDS: usize = 12;

/// One complete exchange: sends the message, runs tools until the model gives a
/// final answer, returns the final text. `progress` receives short
/// notifications for the UI ("running scan X…").
#[allow(clippy::too_many_arguments)]
pub fn chat_with_tools(
    provider: &ProviderConfig,
    max_tokens: u32,
    system: &str,
    history: &[(String, String)],
    user_msg: &str,
    tools: &[ToolSpec],
    exec: &mut dyn ToolExecutor,
    progress: &mut dyn FnMut(String),
) -> Result<String> {
    if provider.is_cli() {
        cli_loop(provider, system, history, user_msg, tools, exec, progress)
    } else if provider.is_anthropic() {
        anthropic_loop(provider, max_tokens, system, history, user_msg, tools, exec, progress)
    } else {
        openai_loop(provider, max_tokens, system, history, user_msg, tools, exec, progress)
    }
}

// --------------------------------------------------- local CLIs (as in wpa)

/// Turns the conversation into a single prompt for the local CLIs.
fn flatten_prompt(system: &str, history: &[(String, String)], user_msg: &str) -> String {
    use crate::i18n::tr;
    let (sys, user, asst, last) = (tr("system instructions"), tr("User"), tr("Assistant"), tr("Answer the last message."));
    let mut p = format!("[{sys}]\n{system}\n\n");
    for (role, text) in history {
        let who = if role == "user" { user } else { asst };
        p.push_str(&format!("[{who}]\n{text}\n\n"));
    }
    p.push_str(&format!("[{user}]\n{user_msg}\n\n{last}"));
    p
}

/// Tools described in the prompt, for the CLIs that have no tool-calling through
/// the API: the model requests them with ```tool blocks, the app runs them.
fn cli_tool_instructions(tools: &[ToolSpec]) -> String {
    let list: Vec<Value> = tools.iter().map(|t| json!({"name": t.name, "description": t.description, "parameters": t.input_schema})).collect();
    let intro = crate::i18n::tr("TOOLS. The server and the database are reachable ONLY through the app's tools below — do not use your own tools (shell, files, web), they have no access to the server. \
         The app's tools do NOT appear in your native tool list and that is expected: you call them by writing text blocks, and the app running you executes them. \
         They are always available — never say you do not have them. \
         To use a tool, write a block exactly like this (you may put several blocks in one reply; run them all at once when they do not depend on each other):\n\
         ```tool\n{\"name\": \"run_scan\", \"arguments\": {\"id\": \"media-php\"}}\n```\n\
         The app runs the blocks and sends you the results in the next message. Do not invent results: wait for them. \
         When you have everything you need, give the final answer WITHOUT any ```tool block. Available tools (JSON Schema):");
    format!("{intro}\n{}", serde_json::to_string_pretty(&list).unwrap_or_default())
}

/// The ```tool blocks of a response: (name, arguments) or the parse
/// error, so the model can fix its block in the next round.
fn parse_tool_calls(reply: &str) -> Vec<Result<(String, Value), String>> {
    let mut out = Vec::new();
    let mut rest = reply;
    while let Some(start) = rest.find("```tool") {
        let body = &rest[start + 7..];
        let Some(end) = body.find("```") else {
            out.push(Err(crate::i18n::tr("unclosed ```tool block").into()));
            break;
        };
        let raw = body[..end].trim();
        out.push(match serde_json::from_str::<Value>(raw) {
            Ok(v) => match v["name"].as_str() {
                Some(name) => {
                    let args = ["arguments", "args", "input"].iter().map(|k| &v[*k]).find(|a| a.is_object()).cloned().unwrap_or(json!({}));
                    Ok((name.to_string(), args))
                }
                None => Err(format!("{}: {raw}", crate::i18n::tr("the block has no „name\""))),
            },
            Err(e) => Err(format!("{} ({e}): {raw}", crate::i18n::tr("invalid JSON"))),
        });
        rest = &body[end + 3..];
    }
    out
}

/// The text of all agent messages from the `codex exec --json` events.
fn codex_messages(jsonl: &str) -> String {
    jsonl
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v["type"] == "item.completed" && v["item"]["type"] == "agent_message")
        .filter_map(|v| v["item"]["text"].as_str().map(str::to_string))
        .collect::<Vec<_>>()
        .join("\n\n")
        .trim()
        .to_string()
}

/// The tool loop for CLIs: each round is a new invocation of the CLI
/// with the whole conversation, plus the results of the tools requested in the previous round.
#[allow(clippy::too_many_arguments)]
fn cli_loop(
    p: &ProviderConfig,
    system: &str,
    history: &[(String, String)],
    user_msg: &str,
    tools: &[ToolSpec],
    exec: &mut dyn ToolExecutor,
    progress: &mut dyn FnMut(String),
) -> Result<String> {
    let system = format!("{system}\n\n{}", cli_tool_instructions(tools));
    let mut convo: Vec<(String, String)> = history.to_vec();
    let mut turn = user_msg.to_string();
    for _round in 0..MAX_TOOL_ROUNDS {
        if exec.cancelled() {
            bail!("{}", crate::i18n::tr("stopped by the user"));
        }
                // reminder at the end: CLIs give more weight to the last lines
        let reminder = crate::i18n::tr("(For the server and the database use ```tool blocks with the app's tools, described in the system instructions.)");
        let reply = run_cli(p, &format!("{}\n\n{reminder}", flatten_prompt(&system, &convo, &turn)), progress)?;
        let calls = parse_tool_calls(&reply);
        if calls.is_empty() {
            return Ok(reply);
        }
        let mut results = String::from(crate::i18n::tr("Results of the requested tools:\n\n"));
        for call in calls {
            match call {
                Ok((name, args)) => {
                    if exec.cancelled() {
                        bail!("{}", crate::i18n::tr("stopped by the user"));
                    }
                    progress(format!("{} «{name}»", crate::i18n::tr("AI is using the tool")));
                    let r = exec.execute(&name, &args);
                    results.push_str(&format!("### {name} {args}\n{r}\n\n"));
                }
                Err(e) => results.push_str(&format!("### {}: {e}\n\n", crate::i18n::tr("bad block"))),
            }
        }
        results.push_str(crate::i18n::tr("Continue: request more tools if you still need them, otherwise give the final answer without ```tool blocks."));
        convo.push(("user".into(), std::mem::replace(&mut turn, results)));
        convo.push(("assistant".into(), reply));
    }
    bail!("{} ({MAX_TOOL_ROUNDS})", crate::i18n::tr("too many tool rounds, limit"))
}

/// `claude -p --output-format json` / `codex exec --output-last-message` —
/// the same invocations verified in wpa.
fn run_cli(p: &ProviderConfig, prompt: &str, progress: &mut dyn FnMut(String)) -> Result<String> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let bin = p.effective_command();
    progress(crate::i18n::tr("running {bin} (local CLI)…").replace("{bin}", &bin.to_string()));

    let workdir = std::env::temp_dir().join(format!("smcstylus-m2-scaner-cli-{}", std::process::id()));
    std::fs::create_dir_all(&workdir).ok();

    let mut cmd = Command::new(&bin);
    match p.provider.as_str() {
        "claude-cli" => {
                        // without the CLI's own tools: the server is seen only through ours
            cmd.arg("-p").arg("--output-format").arg("json").arg("--tools").arg("");
            if !p.model.is_empty() {
                cmd.arg("--model").arg(&p.model);
            }
            if !p.effort.is_empty() {
                cmd.arg("--effort").arg(&p.effort);
            }
        }
        "codex-cli" => {
            cmd.arg("exec");
            if !p.model.is_empty() {
                cmd.arg("--model").arg(&p.model);
            }
                        // --ignore-rules + --ephemeral: without them codex scans/persists
                        // sessions and may hang (validated: with them it answers, without
                        // them it timed out at 120s).
            cmd.arg("--ignore-rules")
                .arg("-C")
                .arg(&workdir)
                .arg("--sandbox")
                .arg("read-only")
                .arg("--skip-git-repo-check")
                .arg("--ephemeral");
            if !p.effort.is_empty() {
                cmd.arg("--config")
                    .arg(format!("model_reasoning_effort=\"{}\"", p.effort));
            }
                        // --json: all agent messages, not just the last — codex sometimes writes
                        // the ```tool blocks in one message and "waiting for the results" in the next
            cmd.arg("--color").arg("never").arg("--json").arg("-");
        }
        other => bail!("{} «{other}»", crate::i18n::tr("unknown CLI provider")),
    }
    cmd.current_dir(&workdir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("{} «{bin}» — {}", crate::i18n::tr("cannot start"), crate::i18n::tr("is it installed and logged in?")))?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(prompt.as_bytes())
        .context(crate::i18n::tr("cannot write the prompt to stdin"))?;
    let out = child.wait_with_output().context(crate::i18n::tr("error while waiting for the CLI"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if !out.status.success() {
        bail!(
            "«{bin}» {} {}: {}",
            crate::i18n::tr("exited with"),
            out.status.code().unwrap_or(-1),
            crate::scan::truncate_raw(&format!("{stdout}{stderr}"), 2000)
        );
    }

    let text = match p.provider.as_str() {
        "claude-cli" => {
            // {"type":"result","result":"...",...}
            let v: Value = serde_json::from_str(stdout.trim())
                .context(crate::i18n::tr("claude -p did not return the expected JSON"))?;
            v["result"].as_str().unwrap_or("").to_string()
        }
        _ => codex_messages(&stdout),
    };
    let _ = std::fs::remove_dir_all(&workdir);
    if text.is_empty() {
        let tail: String = stderr.lines().rev().take(12).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n");
        bail!("{}: {}", crate::i18n::tr("the CLI returned no text"), crate::scan::truncate_raw(&tail, 2000));
    }
    Ok(text)
}

fn post_json(url: &str, headers: &[(&str, String)], body: &Value) -> Result<Value> {
    let mut req = ureq::post(url).timeout(std::time::Duration::from_secs(300));
    for (k, v) in headers {
        req = req.set(k, v);
    }
    match req.send_json(body.clone()) {
        Ok(resp) => resp.into_json().context(crate::i18n::tr("non-JSON response from the API")),
        Err(ureq::Error::Status(code, resp)) => {
            let body = resp.into_string().unwrap_or_default();
            bail!("{} {code}: {}", crate::i18n::tr("API responded"), crate::scan::truncate_raw(&body, 2000));
        }
        Err(e) => bail!("{}: {e}", crate::i18n::tr("connection to the API failed")),
    }
}

// ---------------------------------------------------------------- Anthropic

#[allow(clippy::too_many_arguments)]
fn anthropic_loop(
    p: &ProviderConfig,
    max_tokens: u32,
    system: &str,
    history: &[(String, String)],
    user_msg: &str,
    tools: &[ToolSpec],
    exec: &mut dyn ToolExecutor,
    progress: &mut dyn FnMut(String),
) -> Result<String> {
    let url = format!("{}/messages", p.effective_base_url());
    let key = p.resolve_api_key()?;
    let tool_defs: Vec<Value> = tools
        .iter()
        .map(|t| {
            json!({
                "name": t.name,
                "description": t.description,
                "input_schema": t.input_schema,
            })
        })
        .collect();

    let mut messages: Vec<Value> = history
        .iter()
        .map(|(role, text)| json!({"role": role, "content": text}))
        .collect();
    messages.push(json!({"role": "user", "content": user_msg}));

    let mut final_text = String::new();
    for _round in 0..MAX_TOOL_ROUNDS {
        let body = json!({
            "model": p.model,
            "max_tokens": max_tokens,
            "system": system,
            "messages": messages,
            "tools": tool_defs,
        });
        let resp = post_json(
            &url,
            &[
                ("x-api-key", key.clone()),
                ("anthropic-version", "2023-06-01".into()),
                ("content-type", "application/json".into()),
            ],
            &body,
        )?;

        let content = resp["content"].as_array().cloned().unwrap_or_default();
        let stop_reason = resp["stop_reason"].as_str().unwrap_or("");

        let mut tool_results: Vec<Value> = Vec::new();
        final_text.clear();
        for block in &content {
            match block["type"].as_str().unwrap_or("") {
                "text" => {
                    final_text.push_str(block["text"].as_str().unwrap_or(""));
                }
                "tool_use" => {
                    let name = block["name"].as_str().unwrap_or("");
                    let id = block["id"].as_str().unwrap_or("");
                    let args = &block["input"];
                    progress(format!("{} «{name}»", crate::i18n::tr("AI is using the tool")));
                    let result = exec.execute(name, args);
                    tool_results.push(json!({
                        "type": "tool_result",
                        "tool_use_id": id,
                        "content": result,
                    }));
                }
                _ => {}
            }
        }

        if stop_reason == "tool_use" && !tool_results.is_empty() {
            messages.push(json!({"role": "assistant", "content": content}));
            messages.push(json!({"role": "user", "content": tool_results}));
            continue;
        }
        return Ok(final_text);
    }
    bail!("{} ({MAX_TOOL_ROUNDS})", crate::i18n::tr("too many tool rounds, limit"));
}

// ----------------------------------------------------- OpenAI-compatible

#[allow(clippy::too_many_arguments)]
fn openai_loop(
    p: &ProviderConfig,
    max_tokens: u32,
    system: &str,
    history: &[(String, String)],
    user_msg: &str,
    tools: &[ToolSpec],
    exec: &mut dyn ToolExecutor,
    progress: &mut dyn FnMut(String),
) -> Result<String> {
    let url = format!("{}/chat/completions", p.effective_base_url());
    let key = p.resolve_api_key()?;
    let tool_defs: Vec<Value> = tools
        .iter()
        .map(|t| {
            json!({
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.input_schema,
                }
            })
        })
        .collect();

    let mut messages: Vec<Value> = vec![json!({"role": "system", "content": system})];
    for (role, text) in history {
        messages.push(json!({"role": role, "content": text}));
    }
    messages.push(json!({"role": "user", "content": user_msg}));

    let mut headers: Vec<(&str, String)> = vec![("content-type", "application/json".into())];
    if !key.is_empty() {
        headers.push(("authorization", format!("Bearer {key}")));
    }

    for _round in 0..MAX_TOOL_ROUNDS {
        let body = json!({
            "model": p.model,
            "max_tokens": max_tokens,
            "messages": messages,
            "tools": tool_defs,
        });
        let resp = post_json(&url, &headers, &body)?;
        let msg = &resp["choices"][0]["message"];

        let tool_calls = msg["tool_calls"].as_array().cloned().unwrap_or_default();
        if tool_calls.is_empty() {
            return Ok(msg["content"].as_str().unwrap_or("").to_string());
        }

        messages.push(msg.clone());
        for call in &tool_calls {
            let id = call["id"].as_str().unwrap_or("");
            let name = call["function"]["name"].as_str().unwrap_or("");
            let args_raw = call["function"]["arguments"].as_str().unwrap_or("{}");
            let args: Value = serde_json::from_str(args_raw).unwrap_or(json!({}));
            progress(format!("{} «{name}»", crate::i18n::tr("AI is using the tool")));
            let result = exec.execute(name, &args);
            messages.push(json!({
                "role": "tool",
                "tool_call_id": id,
                "content": result,
            }));
        }
    }
    bail!("{}", crate::i18n::tr("too many tool rounds (limit {n})").replace("{n}", &MAX_TOOL_ROUNDS.to_string()));
}

// ------------------------------------------------------------- tools

/// The standard set of tools offered to the model.
pub fn standard_tools() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: "list_scans",
            description: crate::i18n::tr("Lists the available scans (id, name, description, category)."),
            input_schema: json!({"type": "object", "properties": {}}),
        },
        ToolSpec {
            name: "run_scan",
            description: crate::i18n::tr("Runs a scan by id and returns its findings."),
            input_schema: json!({
                "type": "object",
                "properties": {"id": {"type": "string", "description": crate::i18n::tr("the scan id")}},
                "required": ["id"]
            }),
        },
        ToolSpec {
            name: "remote_read",
            description: crate::i18n::tr("Runs a READ-ONLY command on the site's server over SSH, from the Magento root \
                (grep/find/cat/ls/stat/zgrep…). Commands that change anything are refused — \
                use propose_fix for those."),
            input_schema: json!({
                "type": "object",
                "properties": {"command": {"type": "string"}},
                "required": ["command"]
            }),
        },
        ToolSpec {
            name: "db_query",
            description: crate::i18n::tr("Read-only SQL query (SELECT/SHOW/DESCRIBE/EXPLAIN) on the site's Magento \
                database. TSV result."),
            input_schema: json!({
                "type": "object",
                "properties": {"sql": {"type": "string"}},
                "required": ["sql"]
            }),
        },
        ToolSpec {
            name: "propose_fix",
            description: crate::i18n::tr("Proposes a fix: creates an Action Card with the exact commands. \
                NOTHING is executed — the user sees the card in the app and decides. \
                Use it for ANY operation that changes the server."),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "title": {"type": "string", "description": crate::i18n::tr("short title of the fix")},
                    "commands": {"type": "array", "items": {"type": "string"},
                                 "description": crate::i18n::tr("the shell commands, in order")},
                    "rationale": {"type": "string", "description": crate::i18n::tr("why, and what effect they have")}
                },
                "required": ["title", "commands", "rationale"]
            }),
        },
        ToolSpec {
            name: "write_module",
            description: crate::i18n::tr("PROPOSES a new scan module (TOML file). It writes nothing directly: \
                it creates an Action Card that the user reads and approves, because \
                a module's script runs on the server without remote_read's restrictions."),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "filename": {"type": "string", "description": crate::i18n::tr("<id>.toml — exactly the id from the content (e.g. check-admin-2fa.toml); ids of bundled scans and names of the form <id>.<lang>.toml are refused")},
                    "content": {"type": "string", "description": crate::i18n::tr("the complete TOML content")}
                },
                "required": ["filename", "content"]
            }),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_blocks_are_parsed_and_bad_ones_reported() {
        let r = "Rulez:\n```tool\n{\"name\": \"run_scan\", \"arguments\": {\"id\": \"media-php\"}}\n```\n\
                 ```tool\n{\"name\": \"list_scans\"}\n```\n```tool\n{oops}\n```";
        let c = parse_tool_calls(r);
        assert_eq!(c.len(), 3);
        assert_eq!(c[0].as_ref().unwrap(), &("run_scan".to_string(), json!({"id": "media-php"})));
        assert_eq!(c[1].as_ref().unwrap(), &("list_scans".to_string(), json!({})));
        assert!(c[2].is_err());
        assert!(parse_tool_calls("Răspuns final, fără unelte. ```json\n{}\n```").is_empty());
    }

    #[test]
    fn codex_json_keeps_every_agent_message() {
        let out = "{\"type\":\"item.completed\",\"item\":{\"type\":\"error\",\"message\":\"w\"}}\n\
                   {\"type\":\"item.completed\",\"item\":{\"type\":\"agent_message\",\"text\":\"```tool\\n{}\\n```\"}}\n\
                   {\"type\":\"item.completed\",\"item\":{\"type\":\"agent_message\",\"text\":\"Aștept.\"}}\n";
        assert_eq!(codex_messages(out), "```tool\n{}\n```\n\nAștept.");
    }
}
