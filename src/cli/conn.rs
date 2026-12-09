use std::io::Write;

use anyhow::{Context, Result, bail};
use serde_json::Value;

use crate::cli::args::{ArgSpec, GlobalCliOpts, parse_flags_with_spec, resolve_id_arg};
use crate::cli::display::{fit_terminal_cell, sanitize_terminal_text};
use crate::cli::http_client::{SilentExitError, api_request_strict, ensure_api_ok};

pub(super) async fn cmd_conn(opts: &GlobalCliOpts) -> Result<()> {
    if opts.offline {
        bail!("`flowx conn` requires a running FlowX daemon and cannot be used with --offline");
    }
    let sub = opts.rest.get(1).map(|s| s.as_str()).unwrap_or("list");
    let tail = if opts.rest.len() > 2 {
        &opts.rest[2..]
    } else {
        &[]
    };

    match sub {
        "list" | "ls" => {
            let (_, flags) = parse_flags_with_spec(
                tail,
                ArgSpec {
                    cmd_label: "flowx conn list",
                    value_flags: &["filter", "search"],
                    bool_flags: &[],
                    min_pos: 0,
                    max_pos: 0,
                },
            )?;
            let action_filter = match flags.get("filter") {
                Some(raw) => {
                    let upper = raw.trim().to_ascii_uppercase();
                    if !matches!(upper.as_str(), "ALL" | "PROXY" | "DIRECT" | "BLOCK") {
                        bail!(
                            "Invalid --filter '{}'; expected ALL, PROXY, DIRECT, or BLOCK",
                            raw
                        );
                    }
                    upper
                }
                None => "ALL".to_string(),
            };
            let search_lower = flags
                .get("search")
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty());

            let (st, val) =
                api_request_strict(&opts.api_addr, opts.locale, "GET", "/api/connections", None)
                    .await?;
            let v = ensure_api_ok(st, val)?;
            let filtered: Vec<Value> = v
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter(|c| conn_matches_filter(c, &action_filter, search_lower.as_deref()))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            if opts.json_output {
                println!("{}", serde_json::to_string_pretty(&filtered)?);
            } else if filtered.is_empty() {
                if action_filter != "ALL" || search_lower.is_some() {
                    println!("No matching active connections.");
                } else {
                    println!("No active connections.");
                }
            } else {
                for c in &filtered {
                    println!("{}", format_conn_list_row(c));
                }
            }
            Ok(())
        }
        "kill" => {
            let (pos, flags) = parse_flags_with_spec(
                tail,
                ArgSpec {
                    cmd_label: "flowx conn kill",
                    value_flags: &["id"],
                    bool_flags: &[],
                    min_pos: 0,
                    max_pos: 1,
                },
            )?;
            let id_str = resolve_id_arg(
                &pos,
                &flags,
                "Missing connection <ID> for `flowx conn kill`",
            )?;
            let id: u64 = id_str.parse().context("Invalid connection ID")?;
            let (st, val) = api_request_strict(
                &opts.api_addr,
                opts.locale,
                "POST",
                &format!("/api/connections/kill?id={}", id),
                None,
            )
            .await?;
            let v = ensure_api_ok(st, val)?;
            let killed = v["killed"].as_bool().unwrap_or(false);
            if opts.json_output {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                println!("Connection #{} kill signal sent (killed={})", id, killed);
            }
            let _ = std::io::stdout().flush();
            if !killed {
                return Err(anyhow::Error::new(SilentExitError { code: 1 }));
            }
            Ok(())
        }
        other => bail!("Unknown `flowx conn` subcommand '{}'", other),
    }
}

pub(super) fn conn_matches_filter(
    conn: &Value,
    action_filter: &str,
    search_lower: Option<&str>,
) -> bool {
    let act = conn["action_type"]
        .as_str()
        .or_else(|| conn["action"].as_str())
        .unwrap_or("");
    let action_ok = match action_filter {
        "ALL" => true,
        "PROXY" => act.contains("Proxy") || act.contains("Chain"),
        "DIRECT" => act.contains("Direct"),
        "BLOCK" => act.contains("Block"),
        _ => true,
    };
    if !action_ok {
        return false;
    }
    if let Some(kw) = search_lower {
        let hay = format!(
            "{} {} {} {} {}",
            conn["process_name"].as_str().unwrap_or(""),
            conn["process_path"].as_str().unwrap_or(""),
            conn["target"].as_str().unwrap_or(""),
            conn["rule_name"].as_str().unwrap_or(""),
            conn["action"].as_str().unwrap_or(""),
        )
        .to_lowercase();
        if !hay.contains(kw) {
            return false;
        }
    }
    true
}

fn format_conn_list_row(c: &Value) -> String {
    let proc_clean = sanitize_terminal_text(c["process_name"].as_str().unwrap_or("-"));
    let proc_display = if proc_clean.is_empty() {
        "-"
    } else {
        proc_clean.as_str()
    };
    let target_clean = sanitize_terminal_text(c["target"].as_str().unwrap_or("-"));
    let target_display = if target_clean.is_empty() {
        "-"
    } else {
        target_clean.as_str()
    };
    format!(
        "#{:<5} {} (pid={:<6}) -> {} [{}] {}",
        c["id"].as_u64().unwrap_or(0),
        fit_terminal_cell(proc_display, 18),
        c["pid"].as_u64().unwrap_or(0),
        fit_terminal_cell(target_display, 26),
        sanitize_terminal_text(c["rule_name"].as_str().unwrap_or("-")),
        sanitize_terminal_text(c["action"].as_str().unwrap_or("-")),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_conn_list_row_sanitizes_control_bidi_and_bounds_widths() {
        let row = format_conn_list_row(&json!({
            "id": 42,
            "process_name": "\x1b[31m#\u{FE0F}\u{20E3}super_long_evil\u{202E}proc.exe",
            "pid": 1234,
            "target": "sub.very-long-domain.example.com:443\r\n",
            "rule_name": "\u{202E}Rule\x07",
            "action": "Proxy(#101)\x1b[0m"
        }));
        assert_eq!(
            row,
            "#42    [31m#\u{FE0F}\u{20E3}super_lon... (pid=1234  ) -> sub.very-long-domain.ex... [Rule] Proxy(#101)[0m"
        );
    }
}
