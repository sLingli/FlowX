use std::io::Write;

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};

use crate::cli::args::{ArgSpec, GlobalCliOpts, parse_flags_with_spec, resolve_id_arg};
use crate::cli::bridge::{
    DEFAULT_SELF_PORTS, control_err_to_cli, load_offline_nodes_readonly_optional,
    load_offline_runtime_readonly, mutate_offline_runtime,
};
use crate::cli::http_client::{
    API_SCAN_IO_TIMEOUT, ApiTransportError, SilentExitError, api_request_or_offline,
    api_request_or_offline_with_io_timeout, api_request_raw, ensure_api_ok,
};
use crate::control::discover::discover_local_proxies;
use crate::control::node::{add_node, delete_node, list_nodes, patch_node, ping_address};
use crate::control::{
    AddNodeRequest, ControlError, DiscoverProxiesResponse, PatchNodeRequest, PingResponse,
    ProxyNodeView,
};

pub(super) async fn cmd_node(opts: &GlobalCliOpts) -> Result<()> {
    let sub = opts.rest.get(1).map(|s| s.as_str()).unwrap_or("list");
    let tail = if opts.rest.len() > 2 {
        &opts.rest[2..]
    } else {
        &[]
    };

    match sub {
        "list" | "ls" => {
            let _ = parse_flags_with_spec(
                tail,
                ArgSpec {
                    cmd_label: "flowx node list",
                    value_flags: &[],
                    bool_flags: &[],
                    min_pos: 0,
                    max_pos: 0,
                },
            )?;
            let list: Vec<ProxyNodeView> = if let Some((st, val)) =
                api_request_or_offline(opts, "GET", "/api/nodes", None).await?
            {
                let v = ensure_api_ok(st, val)?;
                serde_json::from_value(v)?
            } else {
                let rt = load_offline_runtime_readonly(&opts.config_path)?;
                list_nodes(&rt.nodes)
            };

            if opts.json_output {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else if list.is_empty() {
                println!("No proxy nodes configured.");
            } else {
                for n in list {
                    let auth = if n.auth_configured {
                        "auth=yes"
                    } else {
                        "auth=no"
                    };
                    println!(
                        "#{:<4} {:<18} {:<8} {:<22} ({})",
                        n.id, n.name, n.protocol, n.server_addr, auth
                    );
                }
            }
            Ok(())
        }
        "add" => {
            let (_, flags) = parse_flags_with_spec(
                tail,
                ArgSpec {
                    cmd_label: "flowx node add",
                    value_flags: &[
                        "name", "addr", "server", "protocol", "proto", "user", "username", "pass",
                        "password",
                    ],
                    bool_flags: &[],
                    min_pos: 0,
                    max_pos: 0,
                },
            )?;
            let name = flags
                .get("name")
                .cloned()
                .ok_or_else(|| anyhow!("Missing --name <NAME>"))?;
            let server_addr = flags
                .get("addr")
                .or_else(|| flags.get("server"))
                .cloned()
                .ok_or_else(|| anyhow!("Missing --addr <HOST:PORT>"))?;
            let protocol = flags
                .get("protocol")
                .or_else(|| flags.get("proto"))
                .cloned()
                .unwrap_or_else(|| "SOCKS5".to_string());
            let username = flags.get("user").or_else(|| flags.get("username")).cloned();
            let password = flags.get("pass").or_else(|| flags.get("password")).cloned();

            let payload = json!({
                "name": name,
                "protocol": protocol,
                "server_addr": server_addr,
                "username": username,
                "password": password,
            });

            let res_val = if let Some((st, val)) =
                api_request_or_offline(opts, "POST", "/api/nodes", Some(&payload)).await?
            {
                ensure_api_ok(st, val)?
            } else {
                let req: AddNodeRequest = serde_json::from_value(payload)?;
                let locale = opts.locale;
                let new_id = mutate_offline_runtime(&opts.config_path, |rt| {
                    let id = add_node(req.clone(), &rt.nodes, &DEFAULT_SELF_PORTS)
                        .map_err(|e| control_err_to_cli(e, locale))?;
                    Ok((id, true))
                })?;
                json!({ "ok": true, "id": new_id })
            };

            if opts.json_output {
                println!("{}", serde_json::to_string_pretty(&res_val)?);
            } else {
                println!(
                    "Added proxy node #{} ({})",
                    res_val["id"].as_u64().unwrap_or(0),
                    name
                );
            }
            Ok(())
        }
        "update" | "edit" => {
            let (pos, flags) = parse_flags_with_spec(
                tail,
                ArgSpec {
                    cmd_label: "flowx node update",
                    value_flags: &[
                        "id", "name", "addr", "server", "protocol", "proto", "user", "username",
                        "pass", "password",
                    ],
                    bool_flags: &["clear-user", "clear-password"],
                    min_pos: 0,
                    max_pos: 1,
                },
            )?;
            let id_str = resolve_id_arg(&pos, &flags, "Missing node <ID> for `flowx node update`")?;
            let id: u32 = id_str.parse().context("Invalid node ID")?;

            let clear_password_flag = flags.contains_key("clear-password");
            let pass_flag = flags.get("pass").or_else(|| flags.get("password")).cloned();
            if clear_password_flag && pass_flag.is_some() {
                bail!("Cannot specify both --pass and --clear-password");
            }

            let name = flags.get("name").cloned();
            let server_addr = flags.get("addr").or_else(|| flags.get("server")).cloned();
            let protocol = flags
                .get("protocol")
                .or_else(|| flags.get("proto"))
                .cloned();
            let (username, clear_username) = if flags.contains_key("clear-user") {
                (None, Some(true))
            } else {
                match flags.get("user").or_else(|| flags.get("username")) {
                    Some(u) if u.trim().is_empty() => (None, Some(true)),
                    Some(u) => (Some(u.clone()), None),
                    None => (None, None),
                }
            };
            let clear_password = clear_password_flag.then_some(true);
            let keep_password = if clear_password_flag {
                Some(false)
            } else {
                None
            };

            let payload = json!({
                "id": id,
                "name": name,
                "protocol": protocol,
                "server_addr": server_addr,
                "username": username,
                "password": pass_flag,
                "keep_password": keep_password,
                "clear_password": clear_password,
                "clear_username": clear_username,
            });

            let res_val = if let Some((st, val)) =
                api_request_or_offline(opts, "PATCH", "/api/nodes", Some(&payload)).await?
            {
                ensure_api_ok(st, val)?
            } else {
                let req: PatchNodeRequest = serde_json::from_value(payload)?;
                let locale = opts.locale;
                let updated_id = mutate_offline_runtime(&opts.config_path, |rt| {
                    let uid = patch_node(req.clone(), &rt.nodes, &DEFAULT_SELF_PORTS)
                        .map_err(|e| control_err_to_cli(e, locale))?;
                    Ok((uid, true))
                })?;
                json!({ "ok": true, "id": updated_id })
            };

            if opts.json_output {
                println!("{}", serde_json::to_string_pretty(&res_val)?);
            } else if let Some(ref n) = name {
                println!("Updated proxy node #{} ({})", id, n);
            } else {
                println!("Updated proxy node #{}", id);
            }
            Ok(())
        }
        "remove" | "delete" | "rm" => {
            let (pos, flags) = parse_flags_with_spec(
                tail,
                ArgSpec {
                    cmd_label: "flowx node remove",
                    value_flags: &["id"],
                    bool_flags: &[],
                    min_pos: 0,
                    max_pos: 1,
                },
            )?;
            let id_str = resolve_id_arg(&pos, &flags, "Missing node <ID> for `flowx node remove`")?;
            let id: u32 = id_str.parse().context("Invalid node ID")?;

            let res_val = if let Some((st, val)) =
                api_request_or_offline(opts, "DELETE", &format!("/api/nodes?id={}", id), None)
                    .await?
            {
                ensure_api_ok(st, val)?
            } else {
                let locale = opts.locale;
                mutate_offline_runtime(&opts.config_path, |rt| {
                    delete_node(id, &rt.nodes, &rt.engine)
                        .map_err(|e| control_err_to_cli(e, locale))?;
                    Ok(((), true))
                })?;
                json!({ "ok": true })
            };

            if opts.json_output {
                println!("{}", serde_json::to_string_pretty(&res_val)?);
            } else {
                println!("Removed proxy node #{}", id);
            }
            Ok(())
        }
        "ping" => {
            let (pos, flags) = parse_flags_with_spec(
                tail,
                ArgSpec {
                    cmd_label: "flowx node ping",
                    value_flags: &["id"],
                    bool_flags: &["all"],
                    min_pos: 0,
                    max_pos: 1,
                },
            )?;
            if flags.contains_key("all") {
                if !pos.is_empty() || flags.contains_key("id") {
                    bail!("Cannot specify both --all and a node <ID> for `flowx node ping`");
                }
                return ping_all_nodes(opts).await;
            }
            let id_str = resolve_id_arg(
                &pos,
                &flags,
                "Missing node <ID> or --all for `flowx node ping`",
            )?;
            let id: u32 = id_str.parse().context("Invalid node ID")?;

            let res_val = if let Some((st, val)) =
                api_request_or_offline(opts, "POST", "/api/nodes/ping", Some(&json!({ "id": id })))
                    .await?
            {
                ensure_api_ok(st, val)?
            } else {
                let rt = load_offline_runtime_readonly(&opts.config_path)?;
                let addr = {
                    let guard = rt.nodes.read().unwrap_or_else(|e| e.into_inner());
                    guard
                        .get(&id)
                        .map(|n| n.server_addr.clone())
                        .ok_or_else(|| {
                            control_err_to_cli(
                                ControlError::not_found(
                                    "ERR_NODE_NOT_FOUND",
                                    "error.node_not_found",
                                ),
                                opts.locale,
                            )
                        })?
                };
                let (ok, latency_ms, message, detail) =
                    ping_address(&addr, &DEFAULT_SELF_PORTS, opts.locale).await;
                serde_json::to_value(PingResponse {
                    ok,
                    latency_ms,
                    message,
                    detail,
                })?
            };

            if opts.json_output {
                println!("{}", serde_json::to_string_pretty(&res_val)?);
            } else if res_val["ok"].as_bool().unwrap_or(false) {
                println!(
                    "Node #{} reachable: {} ms",
                    id,
                    res_val["latency_ms"].as_u64().unwrap_or(0)
                );
            } else {
                println!(
                    "Node #{} unreachable: {}",
                    id,
                    res_val["message"].as_str().unwrap_or("failed")
                );
            }
            let _ = std::io::stdout().flush();
            if !res_val["ok"].as_bool().unwrap_or(false) {
                return Err(anyhow::Error::new(SilentExitError { code: 1 }));
            }
            Ok(())
        }
        "scan" | "discover" => {
            let _ = parse_flags_with_spec(
                tail,
                ArgSpec {
                    cmd_label: "flowx node scan",
                    value_flags: &[],
                    bool_flags: &[],
                    min_pos: 0,
                    max_pos: 0,
                },
            )?;
            let res: DiscoverProxiesResponse = if let Some((st, val)) =
                api_request_or_offline_with_io_timeout(
                    opts,
                    "GET",
                    "/api/nodes/discover",
                    None,
                    API_SCAN_IO_TIMEOUT,
                )
                .await?
            {
                let v = ensure_api_ok(st, val)?;
                serde_json::from_value(v)?
            } else {
                let nodes = load_offline_nodes_readonly_optional(&opts.config_path)?;
                discover_local_proxies(&nodes, &DEFAULT_SELF_PORTS, None, opts.locale)
                    .await
                    .map_err(|e| control_err_to_cli(e, opts.locale))?
            };

            if opts.json_output {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                if let Some(ref warn) = res.warning {
                    eprintln!("Warning: {}", sanitize_terminal_text(warn));
                }
                if res.proxies.is_empty() {
                    println!(
                        "No local proxy ports detected (scanned {} candidates in {} ms).",
                        res.scanned_candidates, res.elapsed_ms
                    );
                } else {
                    println!(
                        "{} {} {} {} {} {} {} STATUS",
                        fit_terminal_cell("PORT", 6),
                        fit_terminal_cell("ADDRESS", 21),
                        fit_terminal_cell("PROTOCOL", 16),
                        fit_terminal_cell("AUTH", 5),
                        fit_terminal_cell("LATENCY", 8),
                        fit_terminal_cell("PROCESS", 20),
                        fit_terminal_cell("SUGGESTED NAME", 24),
                    );
                    for p in &res.proxies {
                        println!("{}", format_discover_table_row(p));
                    }
                    println!(
                        "Found {} local proxy port(s) (scanned {} candidates in {} ms).",
                        res.proxies.len(),
                        res.scanned_candidates,
                        res.elapsed_ms
                    );
                }
            }
            Ok(())
        }
        other => bail!("Unknown `flowx node` subcommand '{}'", other),
    }
}

async fn ping_all_nodes(opts: &GlobalCliOpts) -> Result<()> {
    let (online, nodes): (bool, Vec<(u32, String, String, String)>) =
        if let Some((st, val)) = api_request_or_offline(opts, "GET", "/api/nodes", None).await? {
            let list: Vec<ProxyNodeView> = serde_json::from_value(ensure_api_ok(st, val)?)?;
            (
                true,
                list.into_iter()
                    .map(|n| (n.id, n.name, n.protocol, n.server_addr))
                    .collect(),
            )
        } else {
            let rt = load_offline_runtime_readonly(&opts.config_path)?;
            let guard = rt.nodes.read().unwrap_or_else(|e| e.into_inner());
            let mut list: Vec<_> = guard
                .values()
                .map(|n| {
                    (
                        n.id,
                        n.name.clone(),
                        n.protocol.clone(),
                        n.server_addr.clone(),
                    )
                })
                .collect();
            list.sort_by_key(|(id, _, _, _)| *id);
            (false, list)
        };

    let mut handles = Vec::with_capacity(nodes.len());
    for (id, name, protocol, server_addr) in nodes {
        let api_addr = opts.api_addr.clone();
        let locale = opts.locale;
        handles.push(tokio::spawn(async move {
            let ping_val = if online {
                match api_request_raw(
                    &api_addr,
                    locale,
                    "POST",
                    "/api/nodes/ping",
                    Some(&json!({ "id": id })),
                )
                .await
                {
                    Ok((st, val)) if (200..300).contains(&st) => val,
                    Ok((st, val)) => json!({
                        "ok": false,
                        "latency_ms": 0,
                        "message": val["error"]
                            .as_str()
                            .unwrap_or(&format!("HTTP {}", st))
                            .to_string(),
                        "detail": val.get("code").cloned().unwrap_or(Value::Null),
                    }),
                    Err(ApiTransportError::ConnectionRefused(msg)) => {
                        return Err(anyhow!("{}", msg));
                    }
                    Err(ApiTransportError::Other(e)) => {
                        return Err(e);
                    }
                }
            } else {
                let (ok, latency_ms, message, detail) =
                    ping_address(&server_addr, &DEFAULT_SELF_PORTS, locale).await;
                serde_json::to_value(PingResponse {
                    ok,
                    latency_ms,
                    message,
                    detail,
                })?
            };
            let mut entry = json!({
                "id": id,
                "name": name,
                "protocol": protocol,
                "server_addr": server_addr,
                "ok": ping_val["ok"].as_bool().unwrap_or(false),
                "latency_ms": ping_val["latency_ms"].as_u64().unwrap_or(0),
                "message": ping_val["message"].as_str().unwrap_or("").to_string(),
            });
            if let Some(detail) = ping_val.get("detail").filter(|d| !d.is_null())
                && let Some(obj) = entry.as_object_mut()
            {
                obj.insert("detail".to_string(), detail.clone());
            }
            Ok(entry)
        }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        let item = h.await.context("Ping task failed")??;
        results.push(item);
    }

    let total = results.len();
    let reachable = results
        .iter()
        .filter(|r| r["ok"].as_bool().unwrap_or(false))
        .count();
    let unreachable = total.saturating_sub(reachable);
    let summary = json!({
        "ok": unreachable == 0,
        "total": total,
        "reachable": reachable,
        "unreachable": unreachable,
        "results": results,
    });

    if opts.json_output {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else if total == 0 {
        println!("No proxy nodes configured.");
    } else {
        for r in summary["results"].as_array().into_iter().flatten() {
            let id = r["id"].as_u64().unwrap_or(0);
            let name = r["name"].as_str().unwrap_or("-");
            if r["ok"].as_bool().unwrap_or(false) {
                println!(
                    "Node #{:<4} {:<18} reachable: {} ms",
                    id,
                    name,
                    r["latency_ms"].as_u64().unwrap_or(0)
                );
            } else {
                println!(
                    "Node #{:<4} {:<18} unreachable: {}",
                    id,
                    name,
                    r["message"].as_str().unwrap_or("failed")
                );
            }
        }
        println!("Ping all complete: {}/{} reachable.", reachable, total);
    }

    let _ = std::io::stdout().flush();
    if unreachable > 0 {
        return Err(anyhow::Error::new(SilentExitError { code: 1 }));
    }
    Ok(())
}

/// 过滤终端控制字符（C0/C1/DEL）、零宽格式字符以及 Unicode 双向排版控制符与行分隔符，
/// 防止恶意进程名触发终端转义、文本欺骗或列宽错位。
fn sanitize_terminal_text(input: &str) -> String {
    input
        .chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{00AD}'
                        | '\u{061C}'
                        | '\u{200B}'..='\u{200F}'
                        | '\u{2028}'..='\u{202E}'
                        | '\u{2060}'..='\u{2069}'
                        | '\u{FEFF}'
                )
        })
        .collect()
}

fn is_zero_width_combining(c: char) -> bool {
    let cp = c as u32;
    matches!(
        cp,
        0x0300..=0x036F
            | 0x0483..=0x0489
            | 0x0591..=0x05BD
            | 0x05BF
            | 0x05C1..=0x05C2
            | 0x05C4..=0x05C5
            | 0x05C7
            | 0x0610..=0x061A
            | 0x064B..=0x065F
            | 0x0670
            | 0x06D6..=0x06DC
            | 0x06DF..=0x06E4
            | 0x06E7..=0x06E8
            | 0x06EA..=0x06ED
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x20D0..=0x20FF
            | 0x302A..=0x302D
            | 0x3099..=0x309A
            | 0xFE00..=0xFE0F
            | 0xFE20..=0xFE2F
            | 0x1F3FB..=0x1F3FF
            | 0xE0100..=0xE01EF
    )
}

fn is_regional_indicator(c: char) -> bool {
    matches!(c as u32, 0x1F1E6..=0x1F1FF)
}

fn is_bmp_emoji_presentation(cp: u32) -> bool {
    matches!(
        cp,
        0x231A..=0x231B
            | 0x23E9..=0x23EC
            | 0x23F0
            | 0x23F3
            | 0x25FD..=0x25FE
            | 0x2614..=0x2615
            | 0x2648..=0x2653
            | 0x267F
            | 0x2693
            | 0x26A1
            | 0x26AA..=0x26AB
            | 0x26BD..=0x26BE
            | 0x26C4..=0x26C5
            | 0x26CE
            | 0x26D4
            | 0x26EA
            | 0x26F2..=0x26F3
            | 0x26F5
            | 0x26FA
            | 0x26FD
            | 0x2705
            | 0x270A..=0x270B
            | 0x2728
            | 0x274C
            | 0x274E
            | 0x2753..=0x2755
            | 0x2757
            | 0x2795..=0x2797
            | 0x27B0
            | 0x27BF
            | 0x2B1B..=0x2B1C
            | 0x2B50
            | 0x2B55
    )
}

fn is_vs16_emoji_promotable(cp: u32) -> bool {
    matches!(
        cp,
        0x00A9 | 0x00AE | 0x2000..=0x2BFF | 0x3030 | 0x303D | 0x3297 | 0x3299 | 0x1F000..=0x1FAFF
    )
}

fn char_display_width(c: char) -> usize {
    if is_zero_width_combining(c) {
        return 0;
    }
    let cp = c as u32;
    if is_bmp_emoji_presentation(cp)
        || matches!(
            cp,
            0x1100..=0x115F
                | 0x2E80..=0xA4CF
                | 0xAC00..=0xD7A3
                | 0xF900..=0xFAFF
                | 0xFE10..=0xFE19
                | 0xFE30..=0xFE6F
                | 0xFF00..=0xFF60
                | 0xFFE0..=0xFFE6
                | 0x1F004
                | 0x1F0CF
                | 0x1F18E
                | 0x1F191..=0x1F19A
                | 0x1F1E6..=0x1F1FF
                | 0x1F201..=0x1F202
                | 0x1F21A
                | 0x1F22F
                | 0x1F232..=0x1F23A
                | 0x1F250..=0x1F251
                | 0x1F300..=0x1FAFF
                | 0x20000..=0x2FFFD
                | 0x30000..=0x3FFFD
        )
    {
        2
    } else {
        1
    }
}

/// 按显示簇切分字符串并计算每簇终端列宽：
/// - 区域指示符国旗对（如 `🇺🇸`）合并为单个 2 宽簇，截断时不拆半；
/// - 基字符与后续组合变音符、日文浊音符（`U+3099..=U+309A`）、Emoji 肤色修饰符（`U+1F3FB..=U+1F3FF`）
///   及变体选择符（`VS15`/`VS16`）合为一簇，且 `VS16` 会把可升格文本符号提升为 2 宽 Emoji。
fn split_display_clusters(s: &str) -> Vec<(&str, usize)> {
    let mut clusters = Vec::new();
    let mut iter = s.char_indices().peekable();
    while let Some((start, first)) = iter.next() {
        let mut end = start + first.len_utf8();
        let mut width = char_display_width(first);

        if is_regional_indicator(first)
            && let Some(&(_, next_c)) = iter.peek()
            && is_regional_indicator(next_c)
        {
            let (ni, nc) = iter.next().unwrap();
            end = ni + nc.len_utf8();
            width = 2;
        }

        let mut has_vs16 = false;
        let mut has_vs15 = false;
        while let Some(&(_, next_c)) = iter.peek() {
            if !is_zero_width_combining(next_c) {
                break;
            }
            let (ni, nc) = iter.next().unwrap();
            end = ni + nc.len_utf8();
            if nc == '\u{FE0F}' {
                has_vs16 = true;
            } else if nc == '\u{FE0E}' {
                has_vs15 = true;
            }
        }

        if has_vs16 && is_vs16_emoji_promotable(first as u32) {
            width = 2;
        } else if has_vs15 && is_bmp_emoji_presentation(first as u32) {
            width = 1;
        }

        clusters.push((&s[start..end], width));
    }
    clusters
}

#[cfg(test)]
fn str_display_width(s: &str) -> usize {
    split_display_clusters(s).into_iter().map(|(_, w)| w).sum()
}

/// 清洗并按固定终端显示列宽截断/填充单元格，超宽时追加 `...` 且绝不突破列宽边界或拆断多码点簇。
fn fit_terminal_cell(input: &str, col_width: usize) -> String {
    let clean = sanitize_terminal_text(input);
    let clusters = split_display_clusters(&clean);
    let total_w: usize = clusters.iter().map(|(_, w)| *w).sum();
    if total_w <= col_width {
        let mut out = clean;
        for _ in 0..(col_width - total_w) {
            out.push(' ');
        }
        return out;
    }

    let suffix = if col_width >= 3 { "..." } else { "" };
    let budget = col_width.saturating_sub(suffix.len());
    let mut out = String::new();
    let mut used = 0usize;
    for (cluster, cw) in clusters {
        if cw > 0 && used + cw > budget {
            break;
        }
        if cw == 0 && out.is_empty() {
            continue;
        }
        out.push_str(cluster);
        used += cw;
    }
    out.push_str(suffix);
    used += suffix.len();
    for _ in 0..col_width.saturating_sub(used) {
        out.push(' ');
    }
    out
}

fn format_discover_table_row(p: &crate::control::DiscoveredProxy) -> String {
    let proto = if p.is_mixed {
        format!("{} (Mixed)", p.protocol)
    } else {
        p.protocol.clone()
    };
    let auth = if p.auth_required { "yes" } else { "no" };
    let proc_raw = p.process_name.as_deref().unwrap_or("-");
    let proc_clean = sanitize_terminal_text(proc_raw);
    let proc_display = if proc_clean.is_empty() {
        "-"
    } else {
        proc_clean.as_str()
    };
    let status = match p.existing_node_id {
        Some(id) => format!("configured (#{id})"),
        None => "new".to_string(),
    };
    format!(
        "{} {} {} {} {} {} {} {}",
        fit_terminal_cell(&p.port.to_string(), 6),
        fit_terminal_cell(&p.server_addr, 21),
        fit_terminal_cell(&proto, 16),
        fit_terminal_cell(auth, 5),
        fit_terminal_cell(&format!("{}ms", p.latency_ms), 8),
        fit_terminal_cell(proc_display, 20),
        fit_terminal_cell(&p.suggested_name, 24),
        status
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::DiscoveredProxy;

    #[test]
    fn test_discover_table_sanitizes_control_bidi_and_bounds_column_widths() {
        let malicious = "\x1b[31mclash\u{202E}exe.txt\r\n\u{0085}\x7f_very_long_process_name.exe";
        let clean = sanitize_terminal_text(malicious);
        assert_eq!(clean, "[31mclashexe.txt_very_long_process_name.exe");
        assert_eq!(fit_terminal_cell(malicious, 20), "[31mclashexe.txt_...");

        // 内置较长建议名与常见代理进程名精确输出断言
        assert_eq!(
            fit_terminal_cell("Fiddler / Charles (8888)", 24),
            "Fiddler / Charles (8888)"
        );
        assert_eq!(
            fit_terminal_cell("clash-nyanpasu.exe", 20),
            "clash-nyanpasu.exe  "
        );

        // CJK 双宽字符（8*2=16 + "..."(3) + 1 补齐空格 = 20 列）
        assert_eq!(
            fit_terminal_cell("超级代理客户端测试程序名称.exe", 20),
            "超级代理客户端测... "
        );

        // 零宽格式字符（ZWSP/ZWJ/BOM）必须剔除；组合变音符、日文浊音符(U+3099)、肤色修饰符计 0 宽
        let zw_and_emoji = "\u{FEFF}pro\u{200B}xy\u{200D}e\u{0301}\u{1F680}.exe";
        assert_eq!(sanitize_terminal_text(zw_and_emoji), "proxye\u{0301}🚀.exe");
        assert_eq!(str_display_width("proxye\u{0301}🚀.exe"), 12);

        // BMP 宽 Emoji `⚡` (U+26A1) 与增补平面 Emoji 均计 2 宽：5*2=10 + "proxy-u"(7) + "..."(3) = 20 列
        assert_eq!(
            fit_terminal_cell("🚀🔥🧩🌐⚡proxy-ultra-long-client.exe", 20),
            "🚀🔥🧩🌐⚡proxy-u..."
        );
        // BMP `✅` (U+2705) 计 2 宽
        assert_eq!(fit_terminal_cell("✅ok", 6), "✅ok  ");

        // 日文组合浊音符 U+3099 与声调符 U+302A 计 0 宽（不得被 0x2E80..=0xA4CF 误算为 2 宽）
        assert_eq!(
            fit_terminal_cell("か\u{3099}proxy", 10),
            "か\u{3099}proxy   "
        );
        assert_eq!(fit_terminal_cell("a\u{302A}b", 5), "a\u{302A}b   ");

        // 肤色修饰符 U+1F3FD 合并到基 Emoji 计 0 宽；国旗双区域指示符合为 2 宽且截断不拆半；VS16 升格为 2 宽
        assert_eq!(fit_terminal_cell("👍🏽proxy", 10), "👍🏽proxy   ");
        assert_eq!(fit_terminal_cell("🇺🇸proxy", 10), "🇺🇸proxy   ");
        assert_eq!(fit_terminal_cell("🇺🇸🇺🇸🇺🇸🇺🇸🇺🇸🇺🇸", 10), "🇺🇸🇺🇸🇺🇸... ");
        assert_eq!(fit_terminal_cell("❤\u{FE0F}proxy", 10), "❤\u{FE0F}proxy   ");

        let row = format_discover_table_row(&DiscoveredProxy {
            server_addr: "[::1]:8888".to_string(),
            port: 8888,
            protocol: "SOCKS5".to_string(),
            supported_protocols: vec!["SOCKS5".to_string(), "HTTP".to_string()],
            is_mixed: true,
            auth_required: false,
            suggested_name: "Fiddler / Charles (8888) VeryLongSuffix".to_string(),
            app_hint: Some("Fiddler / Charles".to_string()),
            process_name: Some("\x1b[2J\u{202E}\u{200B}evil\nproxy\u{1F680}.exe".to_string()),
            pid: Some(4242),
            source: "both".to_string(),
            latency_ms: 12,
            existing_node_id: Some(7),
            existing_node_name: Some("Existing".to_string()),
        });
        assert_eq!(
            row,
            "8888   [::1]:8888            SOCKS5 (Mixed)   no    12ms     [2Jevilproxy🚀.exe   Fiddler / Charles (88... configured (#7)"
        );
    }
}
