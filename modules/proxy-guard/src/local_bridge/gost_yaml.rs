//! Pure Gost (`gost.yaml`) Config Parser & Loopback Bind Hardener.
//!
//! Parses `gost -C gost.yaml` service listener ports (default `127.0.0.1:1080`) and upstream
//! hop/node endpoints (e.g. 6 Windscribe HAR nodes), rewriting wildcard `:1080` / `0.0.0.0:1080`
//! service binds to `127.0.0.1:<port>` so local bridges are never exposed publicly without auth.

use super::{GostConfigSummary, DEFAULT_GOST_PORT};

fn strip_yaml_quotes(s: &str) -> &str {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

fn parse_port_from_addr(addr: &str) -> Option<u16> {
    let clean = strip_yaml_quotes(addr);
    let (_, port_str) = clean.rsplit_once(':')?;
    port_str.trim().parse::<u16>().ok().filter(|&p| p > 0)
}

/// Parses `gost.yaml`, enforces loopback `127.0.0.1:<port>` on the primary `services:` listener,
/// and summarizes discovered upstream `nodes:` endpoints.
pub fn parse_and_harden_gost_yaml(
    raw_yaml: &str,
    override_port: Option<u16>,
) -> Result<(String, GostConfigSummary), String> {
    if raw_yaml.trim().is_empty() {
        return Err("Gost config YAML cannot be empty".to_string());
    }

    let mut section = "";
    let mut in_nodes = false;
    let mut service_port: Option<u16> = None;
    let mut rewrote_first_service_addr = false;
    let mut upstream_endpoints: Vec<String> = Vec::new();
    let mut out_lines: Vec<String> = Vec::with_capacity(raw_yaml.lines().count() + 2);

    for raw_line in raw_yaml.lines() {
        let trimmed = raw_line.trim();
        let indent = raw_line.len() - raw_line.trim_start().len();

        if indent == 0 && !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Some((k, _)) = trimmed.split_once(':') {
                let key = strip_yaml_quotes(k);
                section = match key {
                    "services" => "services",
                    "chains" | "hops" => "chains",
                    _ => "other",
                };
                in_nodes = false;
            }
        }

        if trimmed == "nodes:" || trimmed == "\"nodes\":" {
            in_nodes = true;
            out_lines.push(raw_line.to_string());
            continue;
        }

        if let Some((raw_k, raw_v)) = trimmed
            .strip_prefix("- ")
            .unwrap_or(trimmed)
            .split_once(':')
        {
            let key = strip_yaml_quotes(raw_k);
            let val = strip_yaml_quotes(raw_v);
            if key == "addr" && !val.is_empty() {
                if section == "services" && !in_nodes && !rewrote_first_service_addr {
                    let port = override_port
                        .filter(|&p| p > 0)
                        .or_else(|| parse_port_from_addr(val))
                        .unwrap_or(DEFAULT_GOST_PORT);
                    service_port = Some(port);
                    rewrote_first_service_addr = true;
                    let pad = " ".repeat(indent);
                    let dash_prefix = if trimmed.starts_with("- ") { "- " } else { "" };
                    out_lines.push(format!("{pad}{dash_prefix}addr: \"127.0.0.1:{port}\""));
                    continue;
                } else if in_nodes || section == "chains" {
                    upstream_endpoints.push(val.to_string());
                }
            }
        }

        out_lines.push(raw_line.to_string());
    }

    let listen_port = override_port
        .filter(|&p| p > 0)
        .or(service_port)
        .unwrap_or(DEFAULT_GOST_PORT);

    let mut hardened = out_lines.join("\n");
    hardened.push('\n');

    Ok((
        hardened,
        GostConfigSummary {
            listen_port,
            upstream_nodes_count: upstream_endpoints.len(),
            upstream_endpoints,
        },
    ))
}
