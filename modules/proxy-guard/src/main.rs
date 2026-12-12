//! Standalone Native Rust stdio-stream entrypoint for Proxy Guard.
//!
//! Frameworks & Drivers layer: Composition root and stdio-stream event loop.
//! Reads JSON requests from stdin, dispatches to interface adapter handlers,
//! and writes JSON responses to stdout.

use proxy_guard::domain::{
    normalize_resi_allowed_providers, parse_country_input, parse_provider_entry, DefaultRoute,
    ProxyRotationStrategy, StickySessionConfig, UpstreamProxy,
};
use proxy_guard::handlers::handle_request;
use proxy_guard::ports::{
    MetricsStoragePort, ProxyPoolManagementPort, ProxyPoolStoragePort, RuleManagementPort,
    RuleRepositoryPort,
};
use proxy_guard::proxy_pool::ProxyPool;
use proxy_guard::proxy_server::utils::parse_and_validate_ip_allowlist_entry;
use proxy_guard::proxy_server::ProxyServer;
use proxy_guard::rpc::make_json_resp;
use proxy_guard::service::ProxyGuardService;
use proxy_guard::storage::{
    resolve_gateway_db_path, DebugLogFileCache, FileStorageAdapter, GatewaySqliteStorage,
};
use serde_json::{json, Value};
use std::io::{self, BufRead, Read};
use std::path::PathBuf;
use std::sync::Arc;

struct CliConfig {
    proxy_port: Option<u16>,
    raw_upstream_inputs: Vec<String>,
    configured_strategy: Option<String>,
    round_robin: bool,
    resi_allowed_providers: Option<Vec<String>>,
}

fn parse_provider_list_str(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for token in raw.split([',', '\n', ';']) {
        if let Ok(Some(norm)) = parse_provider_entry(token) {
            out.push(norm);
        }
    }
    normalize_resi_allowed_providers(out)
}

fn parse_cli_and_env(args: &[String]) -> Result<Option<CliConfig>, ()> {
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("proxy-guard {}", env!("CARGO_PKG_VERSION"));
        return Ok(None);
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "Proxy Guard & Traffic Optimizer v{}",
            env!("CARGO_PKG_VERSION")
        );
        println!("Usage: proxy-guard [options]");
        println!("Options:");
        println!("  -V, --version               Print version information");
        println!("  -h, --help                  Print help information");
        println!(
            "  --proxy-port <PORT>         Run background HTTP/CONNECT intercepting proxy on port"
        );
        println!("  --upstream <URL>            Forward allowed traffic to upstream paid proxy");
        println!(
            "  --strategy <STRATEGY>       Set rotation strategy (round_robin, sticky_session, lowest_failures, random, dynamic_clean)"
        );
        println!(
            "  --round-robin               Force round-robin proxy rotation instead of keeping a sticky/leased proxy (alias: --round-robin-proxy)"
        );
        println!(
            "  --resi-allowed-providers <LIST>  Comma-separated fixed providers allowed to use RESI proxies"
        );
        return Ok(None);
    }

    let mut proxy_port: Option<u16> = std::env::var("PROXY_GUARD_PROXY_PORT")
        .ok()
        .and_then(|p| p.parse().ok());

    let mut raw_upstream_inputs: Vec<String> = Vec::new();
    if let Ok(pool_env) = std::env::var("PROXY_GUARD_UPSTREAM_POOL") {
        raw_upstream_inputs.push(pool_env);
    }
    if let Ok(up_env) = std::env::var("PROXY_GUARD_UPSTREAM") {
        raw_upstream_inputs.push(up_env);
    }

    let mut configured_strategy = std::env::var("PROXY_GUARD_ROTATION_STRATEGY").ok();
    let mut round_robin = std::env::var("PROXY_GUARD_ROUND_ROBIN")
        .ok()
        .is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        });
    let mut resi_allowed_providers: Option<Vec<String>> =
        std::env::var("PROXY_GUARD_RESI_ALLOWED_PROVIDERS")
            .ok()
            .map(|raw| parse_provider_list_str(&raw));

    let mut i = 1;
    while i < args.len() {
        if args[i] == "--proxy-port" && i + 1 < args.len() {
            proxy_port = args[i + 1].parse().ok();
            i += 2;
        } else if (args[i] == "--upstream" || args[i] == "--upstream-pool") && i + 1 < args.len() {
            raw_upstream_inputs.push(args[i + 1].clone());
            i += 2;
        } else if (args[i] == "--strategy" || args[i] == "--rotation-strategy")
            && i + 1 < args.len()
        {
            configured_strategy = Some(args[i + 1].clone());
            i += 2;
        } else if args[i] == "--round-robin" || args[i] == "--round-robin-proxy" {
            round_robin = true;
            i += 1;
        } else if args[i] == "--resi-allowed-providers" && i + 1 < args.len() {
            resi_allowed_providers = Some(parse_provider_list_str(&args[i + 1]));
            i += 2;
        } else {
            i += 1;
        }
    }

    if round_robin {
        configured_strategy = Some("round_robin".to_string());
    }

    Ok(Some(CliConfig {
        proxy_port,
        raw_upstream_inputs,
        configured_strategy,
        round_robin,
        resi_allowed_providers,
    }))
}

fn resolve_base_dir() -> PathBuf {
    std::env::var("PROXY_GUARD_BASE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let cur = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            if cur.join("modules").join("proxy-guard").is_dir() {
                cur.join("modules").join("proxy-guard")
            } else {
                cur
            }
        })
}

fn init_proxies(
    service: &ProxyGuardService,
    raw_inputs: Vec<String>,
    strategy: Option<String>,
    round_robin: bool,
    proxy_port: Option<u16>,
    resi_allowed_providers: Option<Vec<String>>,
    base_dir: &std::path::Path,
) -> Option<u16> {
    let mut effective_strategy = strategy;
    let mut effective_port = proxy_port;
    let env_country = std::env::var("PROXY_GUARD_COUNTRY")
        .ok()
        .and_then(|s| parse_country_input(&s));
    let mut default_country = env_country.as_ref().map(|(cc, _)| cc.clone());
    let mut force_cc_username = env_country.as_ref().map(|(_, f)| *f).unwrap_or(false);

    let config_candidates = [
        base_dir.join("config.json"),
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join("config.json"),
    ];

    for cfg_path in &config_candidates {
        if cfg_path.is_file() {
            if let Ok(content) = std::fs::read_to_string(cfg_path) {
                if let Ok(val) = serde_json::from_str::<Value>(&content) {
                    if !force_cc_username
                        && val.get("append_cc_to_username").and_then(|v| v.as_bool()) == Some(true)
                    {
                        force_cc_username = true;
                    }
                    if default_country.is_none() {
                        if let Some((cc, from_prefix)) = val
                            .get("default_country")
                            .and_then(|v| v.as_str())
                            .and_then(parse_country_input)
                        {
                            default_country = Some(cc);
                            if from_prefix {
                                force_cc_username = true;
                            }
                        }
                    }
                    if effective_port.is_none() {
                        if let Some(port_num) =
                            val.get("proxy_listener_port").and_then(|v| v.as_u64())
                        {
                            if port_num <= 65535 {
                                effective_port = Some(port_num as u16);
                            }
                        }
                    }
                    if effective_strategy.is_none() {
                        if let Some(strat_str) =
                            val.get("rotation_strategy").and_then(|v| v.as_str())
                        {
                            let trimmed = strat_str.trim();
                            if !trimmed.is_empty() {
                                effective_strategy = Some(trimmed.to_string());
                            }
                        }
                    }
                    if !service.has_proxies() {
                        if let Some(pool_raw) =
                            val.get("upstream_proxy_pool").and_then(|v| v.as_str())
                        {
                            for line in pool_raw.split(['\n', ',', ';']) {
                                let trimmed = line.trim();
                                if !trimmed.is_empty() {
                                    if let Ok(mut parsed) =
                                        UpstreamProxy::parse(trimmed, None, None, None)
                                    {
                                        if force_cc_username && parsed.supports_cc_username_suffix()
                                        {
                                            if let Some(cc) = default_country
                                                .as_deref()
                                                .or(parsed.country.as_deref())
                                            {
                                                parsed = parsed.with_cc_username(cc);
                                            }
                                        } else if parsed.country.is_none() {
                                            parsed.country.clone_from(&default_country);
                                        }
                                        let _ = service.add_proxy(parsed);
                                    }
                                }
                            }
                        }
                        if let Some(single_url) =
                            val.get("upstream_proxy_url").and_then(|v| v.as_str())
                        {
                            let trimmed = single_url.trim();
                            if !trimmed.is_empty() {
                                if let Ok(mut parsed) =
                                    UpstreamProxy::parse(trimmed, None, None, None)
                                {
                                    if parsed.country.is_none() {
                                        parsed.country.clone_from(&default_country);
                                    }
                                    let _ = service.add_proxy(parsed);
                                }
                            }
                        }
                    }
                    // Structured upstream_proxies with pool_name & sticky_session support
                    if !service.has_proxies() {
                        if let Some(arr) = val.get("upstream_proxies").and_then(|v| v.as_array()) {
                            for item in arr {
                                if let Some(url) = item.get("url").and_then(|v| v.as_str()) {
                                    let name = item.get("name").and_then(|v| v.as_str());
                                    let country = item.get("country").and_then(|v| v.as_str());
                                    let tags =
                                        item.get("tags").and_then(|v| v.as_array()).map(|t| {
                                            t.iter()
                                                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                                                .collect()
                                        });
                                    let pool_name = item
                                        .get("pool_name")
                                        .or_else(|| item.get("pool"))
                                        .and_then(|v| v.as_str())
                                        .map(|s| s.to_string());
                                    let sticky = match StickySessionConfig::parse_optional_from_json(
                                        item,
                                    ) {
                                        Ok(cfg) => cfg,
                                        Err(e) => {
                                            eprintln!("[proxy-guard] Warning: Skipping proxy with invalid sticky_session in config.json: {e}");
                                            continue;
                                        }
                                    };
                                    let explicit_auth = UpstreamProxy::extract_auth_from_json(item);
                                    if let Ok(parsed) =
                                        UpstreamProxy::parse(url, name, country, tags).map(|p| {
                                            p.with_auth(explicit_auth)
                                                .with_pool_and_sticky(pool_name, sticky)
                                        })
                                    {
                                        let _ = service.add_proxy(parsed);
                                    }
                                }
                            }
                        }
                    }
                    // Domain split-routing rules (`pool` / `direct` / `reject`)
                    if let Some(arr) = val.get("routing_rules").and_then(|v| v.as_array()) {
                        for item in arr {
                            let domain = item.get("domain").and_then(|v| v.as_str()).unwrap_or("");
                            let action = item.get("action").and_then(|v| v.as_str()).unwrap_or("");
                            let name = item.get("name").and_then(|v| v.as_str());
                            if domain.is_empty() {
                                continue;
                            }
                            match action.to_ascii_lowercase().as_str() {
                                "reject" | "block" => {
                                    let _ = service.add_blocked_domain(domain, name);
                                }
                                "direct" | "bypass_direct" => {
                                    let _ = service.add_direct_bypass_domain(domain, name);
                                }
                                "pool" | "route_pool" => {
                                    if let Some(pool) = item.get("pool").and_then(|v| v.as_str()) {
                                        let _ = service.add_pool_route_domain(domain, pool, name);
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    if let Some(dr_val) = val.get("default_route") {
                        match DefaultRoute::from_json_value(dr_val) {
                            Ok(route) => {
                                if let Err(e) = service.set_default_route(route) {
                                    eprintln!("[proxy-guard] Warning: Failed to apply default_route from config.json: {e}");
                                }
                            }
                            Err(e) => {
                                eprintln!("[proxy-guard] Warning: Ignoring invalid default_route in config.json: {e}");
                            }
                        }
                    }
                    if let Some(cache_val) = val.get("cache") {
                        if let Ok(merged) = service.http_cache().config().merge_from_json(cache_val)
                        {
                            service.configure_cache(merged);
                        }
                    }
                    if let Some(allow_val) = val.get("client_ip_allowlist") {
                        let mut entries = Vec::new();
                        if let Some(arr) = allow_val.as_array() {
                            for item in arr {
                                if let Some(raw) = item.as_str() {
                                    let trimmed = raw.trim();
                                    if !trimmed.is_empty() {
                                        match parse_and_validate_ip_allowlist_entry(trimmed) {
                                            Ok(norm) => entries.push(norm),
                                            Err(e) => eprintln!(
                                                "[proxy-guard] Warning: Ignoring invalid client_ip_allowlist entry in config.json: {e}"
                                            ),
                                        }
                                    }
                                }
                            }
                        } else if let Some(raw_str) = allow_val.as_str() {
                            for token in raw_str.split([',', '\n', ';']) {
                                let trimmed = token.trim();
                                if !trimmed.is_empty() {
                                    match parse_and_validate_ip_allowlist_entry(trimmed) {
                                        Ok(norm) => entries.push(norm),
                                        Err(e) => eprintln!(
                                            "[proxy-guard] Warning: Ignoring invalid client_ip_allowlist entry in config.json: {e}"
                                        ),
                                    }
                                }
                            }
                        }
                        service.set_runtime_client_ip_allowlist(entries);
                    }
                    if let Some(max_conc) =
                        val.get("max_concurrent_per_proxy").and_then(|v| v.as_u64())
                    {
                        if max_conc <= 1024 {
                            service.set_runtime_max_concurrent_per_proxy(max_conc as usize);
                        }
                    }
                    if let Some(resi_val) = val.get("resi_allowed_providers") {
                        let mut providers = Vec::new();
                        if let Some(arr) = resi_val.as_array() {
                            for item in arr {
                                if let Some(raw) = item.as_str() {
                                    if let Ok(Some(norm)) = parse_provider_entry(raw) {
                                        providers.push(norm);
                                    }
                                }
                            }
                        } else if let Some(raw_str) = resi_val.as_str() {
                            providers = parse_provider_list_str(raw_str);
                        }
                        let normalized = normalize_resi_allowed_providers(providers);
                        service.set_runtime_resi_allowed_providers(normalized);
                    }
                    break;
                }
            }
        }
    }

    if round_robin {
        effective_strategy = Some("round_robin".to_string());
    }
    if let Some(strat_str) = effective_strategy {
        let strat =
            ProxyRotationStrategy::parse(&strat_str).unwrap_or(ProxyRotationStrategy::RoundRobin);
        let _ = service.set_strategy(strat);
    }

    for raw in raw_inputs {
        for line in raw.split(['\n', ',', ';']) {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                if let Ok(mut parsed) = UpstreamProxy::parse(trimmed, None, None, None) {
                    if parsed.country.is_none() {
                        parsed.country.clone_from(&default_country);
                    }
                    let _ = service.add_proxy(parsed);
                }
            }
        }
    }

    if effective_port.is_none() && resolve_gateway_db_path(base_dir).is_some() {
        let persisted_port = service.get_proxy_listener_port();
        if persisted_port > 0 {
            effective_port = Some(persisted_port);
        }
    }

    if let Ok(env_pw) = std::env::var("PROXY_GUARD_PROXY_PASSWORD") {
        let trimmed = env_pw.trim();
        if !trimmed.is_empty() && !trimmed.chars().any(char::is_control) {
            service.set_runtime_proxy_auth_password(Some(trimmed.to_string()));
        }
    }

    if let Ok(env_allow) = std::env::var("PROXY_GUARD_CLIENT_IP_ALLOWLIST") {
        let mut entries = Vec::new();
        for token in env_allow.split([',', '\n', ';']) {
            let trimmed = token.trim();
            if !trimmed.is_empty() {
                match parse_and_validate_ip_allowlist_entry(trimmed) {
                    Ok(norm) => entries.push(norm),
                    Err(e) => eprintln!(
                        "[proxy-guard] Warning: Ignoring invalid PROXY_GUARD_CLIENT_IP_ALLOWLIST entry: {e}"
                    ),
                }
            }
        }
        if !entries.is_empty() {
            service.set_runtime_client_ip_allowlist(entries);
        }
    }

    if let Ok(env_max_conc) = std::env::var("PROXY_GUARD_MAX_CONCURRENT_PER_PROXY") {
        if let Ok(limit) = env_max_conc.trim().parse::<usize>() {
            if limit <= 1024 {
                service.set_runtime_max_concurrent_per_proxy(limit);
            }
        }
    }

    if let Some(cli_resi_providers) = resi_allowed_providers {
        service.set_runtime_resi_allowed_providers(cli_resi_providers);
    }

    if let Some(port) = effective_port {
        service.set_runtime_proxy_listener_port(port);
    }

    effective_port
}

fn start_optional_proxy_server(proxy_port: Option<u16>, service: Arc<ProxyGuardService>) {
    if let Some(port) = proxy_port {
        if port > 0 {
            service.enable_daemon_batching();
            let svc_ip = Arc::clone(&service);
            let default_upstream = service.list_proxies().first().map(|p| p.url.clone());
            let server = ProxyServer::new(port, default_upstream, service);
            match server.start_background() {
                Ok((_handle, bound_port)) => {
                    eprintln!(
                        "[proxy-guard] Intercepting traffic optimizer proxy listening on 0.0.0.0:{bound_port}"
                    );
                    std::thread::spawn(move || {
                        if let Some(ip) = proxy_guard::proxy_server::probe::detect_public_ipv4() {
                            svc_ip.set_detected_public_ip(ip);
                        }
                    });
                }
                Err(e) => {
                    eprintln!("[proxy-guard] Warning: Failed to start proxy server: {e}");
                }
            }
        }
    }
}

const MAX_STDIN_FRAME_BYTES: usize = 4 * 1024 * 1024;

fn run_stdio_loop(service: &ProxyGuardService) {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut buf = Vec::with_capacity(4096);

    loop {
        buf.clear();
        let read_res = reader
            .by_ref()
            .take((MAX_STDIN_FRAME_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf);
        let n = match read_res {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if n > MAX_STDIN_FRAME_BYTES && !buf.ends_with(b"\n") {
            loop {
                match reader.fill_buf() {
                    Ok([]) | Err(_) => break,
                    Ok(chunk) => {
                        if let Some(nl) = chunk.iter().position(|&b| b == b'\n') {
                            reader.consume(nl + 1);
                            break;
                        }
                        let consume_len = chunk.len();
                        reader.consume(consume_len);
                    }
                }
            }
            let err_resp = make_json_resp(
                413,
                json!({ "error": "Request frame exceeds 4 MiB maximum size" }),
            );
            println!("{}", serde_json::to_string(&err_resp).unwrap_or_default());
            continue;
        }

        let Ok(line) = std::str::from_utf8(&buf) else {
            let err_resp =
                make_json_resp(400, json!({ "error": "Invalid UTF-8 in request frame" }));
            println!("{}", serde_json::to_string(&err_resp).unwrap_or_default());
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp =
                    make_json_resp(400, json!({ "error": format!("Invalid JSON: {e}") }));
                println!("{}", serde_json::to_string(&err_resp).unwrap_or_default());
                continue;
            }
        };

        let resp = handle_request(req, service);
        println!("{}", serde_json::to_string(&resp).unwrap_or_default());
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let config = match parse_cli_and_env(&args) {
        Ok(Some(cfg)) => cfg,
        _ => return,
    };

    let base_dir = resolve_base_dir();
    let (rule_repo, metrics_repo, proxy_storage): (
        Arc<dyn RuleRepositoryPort>,
        Arc<dyn MetricsStoragePort>,
        Arc<dyn ProxyPoolStoragePort>,
    ) = if let Some(db_path) = resolve_gateway_db_path(&base_dir) {
        match GatewaySqliteStorage::open(&db_path, &base_dir) {
            Ok(sqlite_storage) => {
                let shared = Arc::new(sqlite_storage);
                (
                    Arc::clone(&shared) as Arc<dyn RuleRepositoryPort>,
                    Arc::clone(&shared) as Arc<dyn MetricsStoragePort>,
                    shared as Arc<dyn ProxyPoolStoragePort>,
                )
            }
            Err(e) => {
                eprintln!(
                    "[proxy-guard] Warning: Falling back to file storage (SQLite open {db_path:?} failed: {e})"
                );
                let file_storage = Arc::new(FileStorageAdapter::new(&base_dir));
                (
                    Arc::clone(&file_storage) as Arc<dyn RuleRepositoryPort>,
                    Arc::clone(&file_storage) as Arc<dyn MetricsStoragePort>,
                    file_storage as Arc<dyn ProxyPoolStoragePort>,
                )
            }
        }
    } else {
        let file_storage = Arc::new(FileStorageAdapter::new(&base_dir));
        (
            Arc::clone(&file_storage) as Arc<dyn RuleRepositoryPort>,
            Arc::clone(&file_storage) as Arc<dyn MetricsStoragePort>,
            file_storage as Arc<dyn ProxyPoolStoragePort>,
        )
    };

    let cost_usd = std::env::var("PROXY_GUARD_COST_PER_GB")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(3.5);

    let proxy_pool = Arc::new(ProxyPool::new(
        proxy_storage,
        ProxyRotationStrategy::RoundRobin,
    ));

    let debug_log_cache = Arc::new(DebugLogFileCache::from_base_dir(&base_dir));
    let service = Arc::new(
        ProxyGuardService::new(rule_repo, metrics_repo, proxy_pool, cost_usd)
            .with_debug_log_archive(debug_log_cache),
    );

    let effective_port = init_proxies(
        &service,
        config.raw_upstream_inputs,
        config.configured_strategy,
        config.round_robin,
        config.proxy_port,
        config.resi_allowed_providers,
        &base_dir,
    );
    start_optional_proxy_server(effective_port, Arc::clone(&service));
    run_stdio_loop(&service);
    if let Err(e) = service.flush_dirty_state() {
        eprintln!("[proxy-guard] Warning: Failed to flush metrics on exit: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxy_guard::storage::FileStorageAdapter;

    #[test]
    fn test_cli_round_robin_flag_forces_round_robin_over_config() {
        let args = vec![
            "proxy-guard".to_string(),
            "--strategy".to_string(),
            "sticky_session".to_string(),
            "--round-robin".to_string(),
        ];
        let cfg = parse_cli_and_env(&args)
            .expect("parse args")
            .expect("config");
        assert!(cfg.round_robin);
        assert_eq!(cfg.configured_strategy.as_deref(), Some("round_robin"));

        let args_alias = vec!["proxy-guard".to_string(), "--round-robin-proxy".to_string()];
        let cfg_alias = parse_cli_and_env(&args_alias)
            .expect("parse alias args")
            .expect("config alias");
        assert!(cfg_alias.round_robin);
        assert_eq!(
            cfg_alias.configured_strategy.as_deref(),
            Some("round_robin")
        );

        let temp_dir = std::env::temp_dir().join(format!(
            "pg_cli_round_robin_override_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).expect("mkdir");
        std::fs::write(
            temp_dir.join("config.json"),
            r#"{"rotation_strategy":"sticky_session"}"#,
        )
        .expect("write config.json");

        let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
        let pool = Arc::new(ProxyPool::new(
            Arc::clone(&storage) as Arc<_>,
            ProxyRotationStrategy::StickySession,
        ));
        let svc = ProxyGuardService::new(
            Arc::clone(&storage) as Arc<_>,
            Arc::clone(&storage) as Arc<_>,
            pool,
            3.5,
        );
        let _ = init_proxies(
            &svc,
            Vec::new(),
            cfg.configured_strategy,
            cfg.round_robin,
            None,
            None,
            &temp_dir,
        );
        assert_eq!(svc.get_strategy(), ProxyRotationStrategy::RoundRobin);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_cli_and_config_resi_allowed_providers_override() {
        let args = vec![
            "proxy-guard".to_string(),
            "--resi-allowed-providers".to_string(),
            " Meta, domain ,META ".to_string(),
        ];
        let cfg = parse_cli_and_env(&args)
            .expect("parse args")
            .expect("config");
        assert_eq!(
            cfg.resi_allowed_providers,
            Some(vec!["meta".to_string(), "domain".to_string()])
        );

        let temp_dir =
            std::env::temp_dir().join(format!("pg_cli_resi_providers_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).expect("mkdir");
        std::fs::write(
            temp_dir.join("config.json"),
            r#"{"resi_allowed_providers":["Muse","domain"]}"#,
        )
        .expect("write config.json");

        let storage = Arc::new(FileStorageAdapter::new(&temp_dir));
        let pool = Arc::new(ProxyPool::new(
            Arc::clone(&storage) as Arc<_>,
            ProxyRotationStrategy::RoundRobin,
        ));
        let svc = ProxyGuardService::new(
            Arc::clone(&storage) as Arc<_>,
            Arc::clone(&storage) as Arc<_>,
            pool,
            3.5,
        );
        let _ = init_proxies(&svc, Vec::new(), None, false, None, None, &temp_dir);
        assert_eq!(
            svc.get_resi_allowed_providers(),
            vec!["muse".to_string(), "domain".to_string()]
        );

        let _ = init_proxies(
            &svc,
            Vec::new(),
            None,
            false,
            None,
            cfg.resi_allowed_providers,
            &temp_dir,
        );
        assert_eq!(
            svc.get_resi_allowed_providers(),
            vec!["meta".to_string(), "domain".to_string()]
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
