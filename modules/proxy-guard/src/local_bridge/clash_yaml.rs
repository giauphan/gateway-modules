//! Pure Mihomo / Clash Meta YAML Parser, Country & Residential (`家宽`/`RESI`) Detector,
//! Duplicate-IP Deduplicator, and Per-Node Local Listener Generator.
//!
//! Zero external YAML crate dependency, zero hardcoded node names. Supports quoted block YAML
//! (`"name": "..."`), unquoted block YAML (`name: ...`), and single-line flow maps
//! (`- { name: ..., type: hysteria2, server: ..., port: 443 }`).

use super::{MihomoNodeInfo, MihomoOptimizeReport, DEFAULT_MIHOMO_MIXED_PORT};
use std::collections::{HashMap, HashSet};

const LISTENERS_BEGIN_MARKER: &str = "# BEGIN PROXY_GUARD_LISTENERS";
const LISTENERS_END_MARKER: &str = "# END PROXY_GUARD_LISTENERS";

#[derive(Debug, Clone)]
pub struct MihomoYamlOptions {
    pub mixed_port: u16,
    pub deduplicate_by_ip: bool,
    pub round_robin_group: bool,
    pub exclude_resi_from_rotating_group: bool,
    pub target_group_name: Option<String>,
    pub per_node_base_port: Option<u16>,
    pub reserved_ports: HashSet<u16>,
}

impl Default for MihomoYamlOptions {
    fn default() -> Self {
        Self {
            mixed_port: DEFAULT_MIHOMO_MIXED_PORT,
            deduplicate_by_ip: true,
            round_robin_group: true,
            exclude_resi_from_rotating_group: true,
            target_group_name: None,
            per_node_base_port: None,
            reserved_ports: HashSet::new(),
        }
    }
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        return trimmed[1..trimmed.len() - 1].replace("\\\"", "\"");
    }
    if let Some((before_comment, _)) = trimmed.split_once(" #") {
        return before_comment.trim().to_string();
    }
    trimmed.to_string()
}

fn quote_yaml_double(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn parse_yaml_kv(line: &str) -> Option<(String, String)> {
    let (raw_k, raw_v) = line.split_once(':')?;
    let key = unquote_yaml_scalar(raw_k);
    if key.is_empty() {
        return None;
    }
    let val = unquote_yaml_scalar(raw_v);
    Some((key, val))
}

fn split_flow_map_entries(inner: &str) -> Vec<(String, String)> {
    let mut entries = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut bracket_depth = 0i32;
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'\\' && in_double {
            i += 2;
            continue;
        }
        match ch {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'[' | b'{' if !in_single && !in_double => bracket_depth += 1,
            b']' | b'}' if !in_single && !in_double => bracket_depth -= 1,
            b',' if !in_single && !in_double && bracket_depth == 0 => {
                if let Some(kv) = parse_yaml_kv(&inner[start..i]) {
                    entries.push(kv);
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if start < inner.len() {
        if let Some(kv) = parse_yaml_kv(&inner[start..]) {
            entries.push(kv);
        }
    }
    entries
}

/// Detects residential / home-broadband (`家宽`, `家庭宽带`, `住宅`, `RESI`, `Residential`)
/// nodes from multilingual Clash/Mihomo node labels without hardcoding provider node IDs.
#[must_use]
pub fn infer_residential_from_node_label(name: &str) -> bool {
    const RESI_SUBSTRINGS: &[&str] = &[
        "家宽",
        "家庭宽带",
        "家寬",
        "家庭寬頻",
        "住宅",
        "商宽家宽",
        "residential",
        "home broadband",
        "home-broadband",
        "home_broadband",
        "homebroadband",
        "home-isp",
        "home_isp",
    ];
    let lower = name.to_lowercase();
    if RESI_SUBSTRINGS.iter().any(|kw| lower.contains(kw)) {
        return true;
    }
    name.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| matches!(tok.to_ascii_lowercase().as_str(), "resi" | "residential"))
}

/// Parses an optional subscription traffic multiplier tag such as `[3x]`, `[1.5x]`, `(2x)`, or `倍率3`
/// from a Clash/Mihomo node name.
#[must_use]
pub fn parse_traffic_multiplier_from_node_label(name: &str) -> Option<f32> {
    let lower = name.to_lowercase();
    for seg in lower.split([
        '[', ']', '(', ')', '【', '】', '|', ' ', '\t', '-', '_', '/',
    ]) {
        let s = seg.trim();
        if s.is_empty() {
            continue;
        }
        let num_part = s
            .strip_suffix('x')
            .or_else(|| s.strip_suffix('×'))
            .or_else(|| s.strip_prefix('x'))
            .or_else(|| s.strip_prefix('×'))
            .or_else(|| s.strip_prefix("倍率"));
        if let Some(raw_num) = num_part {
            if let Ok(val) = raw_num.trim().parse::<f32>() {
                if val.is_finite() && (0.01..=100.0).contains(&val) {
                    return Some(val);
                }
            }
        }
    }
    None
}

/// Infers a 2-letter ISO country code from a Clash/Mihomo node name or hostname without hardcoding
/// provider-specific node IDs.
#[must_use]
pub fn infer_country_from_node_label(name: &str, server: &str) -> Option<String> {
    const MULTILINGUAL_KEYWORDS: &[(&[&str], &str)] = &[
        (
            &[
                "美国",
                "洛杉矶",
                "硅谷",
                "圣何塞",
                "西雅图",
                "纽约",
                "芝加哥",
                "达拉斯",
                "凤凰城",
                "亚特兰大",
                "迈阿密",
                "波特兰",
                "弗吉尼亚",
                "🇺🇸",
                "united states",
                "usa",
                "los angeles",
                "san jose",
                "seattle",
                "new york",
                "dallas",
                "chicago",
            ],
            "US",
        ),
        (
            &[
                "加拿大",
                "多伦多",
                "温哥华",
                "蒙特利尔",
                "🇨🇦",
                "canada",
                "toronto",
                "vancouver",
            ],
            "CA",
        ),
        (
            &[
                "日本",
                "东京",
                "大阪",
                "名古屋",
                "🇯🇵",
                "japan",
                "tokyo",
                "osaka",
            ],
            "JP",
        ),
        (&["韩国", "首尔", "春川", "🇰🇷", "korea", "seoul"], "KR"),
        (&["新加坡", "狮城", "🇸🇬", "singapore"], "SG"),
        (
            &[
                "英国",
                "伦敦",
                "曼彻斯特",
                "🇬🇧",
                "united kingdom",
                "britain",
                "london",
            ],
            "GB",
        ),
        (
            &["德国", "法兰克福", "慕尼黑", "🇩🇪", "germany", "frankfurt"],
            "DE",
        ),
        (&["法国", "巴黎", "马赛", "🇫🇷", "france", "paris"], "FR"),
        (&["香港", "🇭🇰", "hong kong", "hongkong"], "HK"),
        (&["台湾", "台北", "高雄", "🇹🇼", "taiwan", "taipei"], "TW"),
        (
            &["越南", "河内", "胡志明", "🇻🇳", "vietnam", "hanoi", "saigon"],
            "VN",
        ),
        (
            &[
                "澳大利亚",
                "澳洲",
                "悉尼",
                "墨尔本",
                "🇦🇺",
                "australia",
                "sydney",
            ],
            "AU",
        ),
        (
            &["荷兰", "阿姆斯特丹", "🇳🇱", "netherlands", "amsterdam"],
            "NL",
        ),
        (&["印度", "孟买", "新德里", "🇮🇳", "india", "mumbai"], "IN"),
        (&["马来西亚", "吉隆坡", "🇲🇾", "malaysia"], "MY"),
        (&["泰国", "曼谷", "🇹🇭", "thailand", "bangkok"], "TH"),
        (&["菲律宾", "马尼拉", "🇵🇭", "philippines", "manila"], "PH"),
        (
            &["印度尼西亚", "印尼", "雅加达", "🇮🇩", "indonesia", "jakarta"],
            "ID",
        ),
        (&["巴西", "圣保罗", "🇧🇷", "brazil"], "BR"),
        (&["土耳其", "伊斯坦布尔", "🇹🇷", "turkey", "istanbul"], "TR"),
        (&["俄罗斯", "莫斯科", "🇷🇺", "russia", "moscow"], "RU"),
        (&["瑞士", "苏黎世", "🇨🇭", "switzerland", "zurich"], "CH"),
        (&["瑞典", "斯德哥尔摩", "🇸🇪", "sweden", "stockholm"], "SE"),
        (&["意大利", "米兰", "🇮🇹", "italy", "milan"], "IT"),
        (&["西班牙", "马德里", "🇪🇸", "spain", "madrid"], "ES"),
        (&["波兰", "华沙", "🇵🇱", "poland", "warsaw"], "PL"),
    ];

    let lower = format!("{} {}", name.to_lowercase(), server.to_ascii_lowercase());
    for (keywords, iso) in MULTILINGUAL_KEYWORDS {
        if keywords.iter().any(|kw| lower.contains(kw)) {
            return Some((*iso).to_string());
        }
    }

    for tok in name.split(|c: char| !c.is_ascii_alphabetic()) {
        let up = tok.to_ascii_uppercase();
        if matches!(
            up.as_str(),
            "US" | "CA"
                | "JP"
                | "KR"
                | "SG"
                | "GB"
                | "UK"
                | "DE"
                | "FR"
                | "HK"
                | "TW"
                | "VN"
                | "AU"
                | "NL"
        ) {
            return Some(if up == "UK" { "GB".to_string() } else { up });
        }
    }
    None
}

fn finalize_proxy_map(
    fields: &HashMap<String, String>,
    seen_endpoints: &mut HashSet<(String, u16)>,
    out: &mut Vec<MihomoNodeInfo>,
) {
    let Some(name) = fields
        .get("name")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
    else {
        return;
    };
    let Some(server) = fields
        .get("server")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
    else {
        return;
    };
    let port = fields
        .get("port")
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(443);
    if port == 0 {
        return;
    }
    let proxy_type = fields
        .get("type")
        .cloned()
        .unwrap_or_else(|| "unknown".to_string());
    let ep_key = (server.to_ascii_lowercase(), port);
    let is_duplicate_ip = !seen_endpoints.insert(ep_key);
    let country = infer_country_from_node_label(name, server);
    let is_residential = infer_residential_from_node_label(name);
    let traffic_multiplier = parse_traffic_multiplier_from_node_label(name);
    out.push(MihomoNodeInfo {
        name: name.to_string(),
        proxy_type,
        server: server.to_string(),
        port,
        country,
        is_residential,
        traffic_multiplier,
        is_duplicate_ip,
        local_listener_port: None,
    });
}

/// Parses all proxy nodes under the top-level `proxies:` section of a Mihomo / Clash YAML document.
#[must_use]
pub fn parse_mihomo_proxies(yaml: &str) -> Vec<MihomoNodeInfo> {
    let mut out = Vec::new();
    let mut seen_endpoints = HashSet::new();
    let mut in_proxies = false;
    let mut current: HashMap<String, String> = HashMap::new();

    for raw_line in yaml.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start().len();
        if indent == 0 {
            if in_proxies && !current.is_empty() {
                finalize_proxy_map(&current, &mut seen_endpoints, &mut out);
                current.clear();
            }
            in_proxies = matches!(trimmed, "proxies:" | "\"proxies\":" | "'proxies':");
            continue;
        }
        if !in_proxies {
            continue;
        }
        if trimmed == "-" || trimmed.starts_with("- ") {
            if !current.is_empty() {
                finalize_proxy_map(&current, &mut seen_endpoints, &mut out);
                current.clear();
            }
            let after_dash = trimmed.strip_prefix('-').unwrap_or("").trim();
            if let Some(flow) = after_dash
                .strip_prefix('{')
                .and_then(|s| s.strip_suffix('}'))
            {
                for (k, v) in split_flow_map_entries(flow) {
                    current.insert(k, v);
                }
                finalize_proxy_map(&current, &mut seen_endpoints, &mut out);
                current.clear();
            } else if !after_dash.is_empty() {
                if let Some((k, v)) = parse_yaml_kv(after_dash) {
                    current.insert(k, v);
                }
            }
        } else if let Some((k, v)) = parse_yaml_kv(trimmed) {
            current.insert(k, v);
        }
    }
    if in_proxies && !current.is_empty() {
        finalize_proxy_map(&current, &mut seen_endpoints, &mut out);
    }
    out
}

fn strip_managed_listeners_block(yaml: &str) -> String {
    let mut out = String::with_capacity(yaml.len());
    let mut skipping = false;
    for line in yaml.lines() {
        let t = line.trim();
        if t == LISTENERS_BEGIN_MARKER {
            skipping = true;
            continue;
        }
        if t == LISTENERS_END_MARKER {
            skipping = false;
            continue;
        }
        if !skipping {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn is_primary_group_match(name: &str, explicit_target: Option<&str>) -> bool {
    if let Some(target) = explicit_target.map(str::trim).filter(|s| !s.is_empty()) {
        return name == target;
    }
    matches!(
        name,
        "节点选择" | "PROXY" | "Proxy" | "proxy" | "自动选择" | "Auto" | "GLOBAL"
    )
}

#[allow(clippy::too_many_lines)]
pub fn optimize_mihomo_yaml(
    raw_yaml: &str,
    opts: &MihomoYamlOptions,
) -> Result<MihomoOptimizeReport, String> {
    let cleaned = strip_managed_listeners_block(raw_yaml);
    let mut nodes = parse_mihomo_proxies(&cleaned);
    if nodes.is_empty() {
        return Err(
            "No valid proxy nodes found under 'proxies:' in Clash/Mihomo YAML config".to_string(),
        );
    }
    let total_nodes_parsed = nodes.len();
    let duplicate_names: HashSet<String> = if opts.deduplicate_by_ip {
        nodes
            .iter()
            .filter(|n| n.is_duplicate_ip)
            .map(|n| n.name.clone())
            .collect()
    } else {
        HashSet::new()
    };
    let mut duplicate_nodes_removed: Vec<String> = duplicate_names.iter().cloned().collect();
    duplicate_nodes_removed.sort();

    if let Some(base_port) = opts.per_node_base_port {
        let mut candidate_port = base_port;
        for node in &mut nodes {
            if opts.deduplicate_by_ip && node.is_duplicate_ip {
                continue;
            }
            while candidate_port == opts.mixed_port || opts.reserved_ports.contains(&candidate_port)
            {
                candidate_port = candidate_port
                    .checked_add(1)
                    .ok_or_else(|| "Exhausted TCP port range for per-node listeners".to_string())?;
            }
            node.local_listener_port = Some(candidate_port);
            candidate_port = candidate_port
                .checked_add(1)
                .ok_or_else(|| "Exhausted TCP port range for per-node listeners".to_string())?;
        }
    }

    let unique_nodes: Vec<&MihomoNodeInfo> = nodes
        .iter()
        .filter(|n| !(opts.deduplicate_by_ip && n.is_duplicate_ip))
        .collect();
    let unique_nodes_count = unique_nodes.len();
    let residential_nodes_count = unique_nodes.iter().filter(|n| n.is_residential).count();
    let has_non_resi_unique = unique_nodes_count > residential_nodes_count;
    let resi_names_for_rot_exclusion: HashSet<String> =
        if opts.exclude_resi_from_rotating_group && has_non_resi_unique {
            unique_nodes
                .iter()
                .filter(|n| n.is_residential)
                .map(|n| n.name.clone())
                .collect()
        } else {
            HashSet::new()
        };

    let mut out_lines: Vec<String> = Vec::new();
    let mut saw_mixed_port = false;
    let mut saw_allow_lan = false;
    let mut saw_bind_addr = false;
    let mut section = "";
    let mut current_group_name: Option<String> = None;
    let mut in_primary_rotating_group = false;
    let mut primary_group_converted: Option<String> = None;
    let mut converted_any_group = false;
    let mut resi_excluded_vec: Vec<String> = Vec::new();

    for raw_line in cleaned.lines() {
        let trimmed = raw_line.trim();
        let indent = raw_line.len() - raw_line.trim_start().len();

        if indent == 0 && !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Some((k, _)) = parse_yaml_kv(trimmed) {
                section = match k.as_str() {
                    "dns" => "dns",
                    "proxy-groups" => "proxy-groups",
                    "proxies" => "proxies",
                    _ => "other",
                };
                current_group_name = None;
                in_primary_rotating_group = false;
                match k.as_str() {
                    "mixed-port" => {
                        saw_mixed_port = true;
                        out_lines.push(format!("\"mixed-port\": {}", opts.mixed_port));
                        continue;
                    }
                    "allow-lan" => {
                        saw_allow_lan = true;
                        out_lines.push("\"allow-lan\": false".to_string());
                        continue;
                    }
                    "bind-address" => {
                        saw_bind_addr = true;
                        out_lines.push("\"bind-address\": \"127.0.0.1\"".to_string());
                        continue;
                    }
                    _ => {}
                }
            }
        }

        if section == "dns" && indent > 0 {
            if let Some((k, v)) = parse_yaml_kv(trimmed) {
                if k == "listen" && v.ends_with(":53") {
                    let pad = " ".repeat(indent);
                    out_lines.push(format!("{pad}\"listen\": \"127.0.0.1:1053\""));
                    continue;
                }
            }
        }

        if section == "proxy-groups" && indent > 0 {
            if trimmed == "-" || trimmed.starts_with("- ") {
                let after = trimmed.strip_prefix('-').unwrap_or("").trim();
                if after.is_empty() {
                    current_group_name = None;
                    in_primary_rotating_group = false;
                    out_lines.push(raw_line.to_string());
                    continue;
                }
                if let Some((k, v)) = parse_yaml_kv(after) {
                    if k == "name" {
                        in_primary_rotating_group = opts.round_robin_group
                            && is_primary_group_match(&v, opts.target_group_name.as_deref());
                        current_group_name = Some(v);
                    }
                    out_lines.push(raw_line.to_string());
                    continue;
                }
                let member = unquote_yaml_scalar(after);
                if opts.deduplicate_by_ip && duplicate_names.contains(&member) {
                    continue;
                }
                if in_primary_rotating_group && resi_names_for_rot_exclusion.contains(&member) {
                    if !resi_excluded_vec.contains(&member) {
                        resi_excluded_vec.push(member);
                    }
                    continue;
                }
                out_lines.push(raw_line.to_string());
                continue;
            }
            if let Some((k, v)) = parse_yaml_kv(trimmed) {
                if k == "name" {
                    in_primary_rotating_group = opts.round_robin_group
                        && is_primary_group_match(&v, opts.target_group_name.as_deref());
                    current_group_name = Some(v);
                    out_lines.push(raw_line.to_string());
                    continue;
                }
                if k == "type"
                    && matches!(v.as_str(), "select" | "load-balance")
                    && opts.round_robin_group
                    && !converted_any_group
                    && current_group_name.as_deref().is_some_and(|g| {
                        is_primary_group_match(g, opts.target_group_name.as_deref())
                    })
                {
                    converted_any_group = true;
                    in_primary_rotating_group = true;
                    primary_group_converted.clone_from(&current_group_name);
                    if v == "select" {
                        let pad = " ".repeat(indent);
                        let quoted_key = trimmed.starts_with('"');
                        if quoted_key {
                            out_lines.push(format!("{pad}\"type\": \"load-balance\""));
                            out_lines.push(format!("{pad}\"strategy\": \"round-robin\""));
                            out_lines.push(format!(
                                "{pad}\"url\": \"https://www.gstatic.com/generate_204\""
                            ));
                            out_lines.push(format!("{pad}\"interval\": 300"));
                        } else {
                            out_lines.push(format!("{pad}type: load-balance"));
                            out_lines.push(format!("{pad}strategy: round-robin"));
                            out_lines
                                .push(format!("{pad}url: https://www.gstatic.com/generate_204"));
                            out_lines.push(format!("{pad}interval: 300"));
                        }
                        continue;
                    }
                }
            }
        }

        out_lines.push(raw_line.to_string());
    }

    let mut header_inject = Vec::new();
    if !saw_mixed_port {
        header_inject.push(format!("\"mixed-port\": {}", opts.mixed_port));
    }
    if !saw_allow_lan {
        header_inject.push("\"allow-lan\": false".to_string());
    }
    if !saw_bind_addr {
        header_inject.push("\"bind-address\": \"127.0.0.1\"".to_string());
    }
    if !header_inject.is_empty() {
        header_inject.extend(out_lines);
        out_lines = header_inject;
    }

    let active_listeners: Vec<&MihomoNodeInfo> = nodes
        .iter()
        .filter(|n| n.local_listener_port.is_some())
        .collect();
    if !active_listeners.is_empty() {
        out_lines.push(String::new());
        out_lines.push(LISTENERS_BEGIN_MARKER.to_string());
        out_lines.push("listeners:".to_string());
        for (idx, node) in active_listeners.iter().enumerate() {
            if let Some(lport) = node.local_listener_port {
                out_lines.push(format!("  - name: \"pg-node-{:02}\"", idx + 1));
                out_lines.push("    type: mixed".to_string());
                out_lines.push(format!("    port: {lport}"));
                out_lines.push("    listen: \"127.0.0.1\"".to_string());
                out_lines.push(format!("    proxy: {}", quote_yaml_double(&node.name)));
            }
        }
        out_lines.push(LISTENERS_END_MARKER.to_string());
    }

    let mut optimized_yaml = out_lines.join("\n");
    optimized_yaml.push('\n');

    Ok(MihomoOptimizeReport {
        optimized_yaml,
        mixed_port: opts.mixed_port,
        total_nodes_parsed,
        unique_nodes_count,
        residential_nodes_count,
        duplicate_nodes_removed,
        resi_nodes_excluded_from_rotating_group: resi_excluded_vec,
        primary_group_converted,
        nodes,
    })
}
