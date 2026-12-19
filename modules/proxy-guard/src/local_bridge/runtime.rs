//! High-Level Application Use-Cases for Mihomo (Clash Meta) & Gost Local Rotating Bridges.
//!
//! Clean Architecture: Application + Infrastructure Controller (`local_bridge::runtime`).

use super::clash_yaml::{optimize_mihomo_yaml, parse_mihomo_proxies, MihomoYamlOptions};
use super::gost_yaml::parse_and_harden_gost_yaml;
use super::pool_sync::{
    ensure_not_self_loop_port, normalize_bridge_protocol, normalize_pool_name,
    normalize_resi_pool_name, remove_managed_bridge_proxies, sync_gost_proxy_to_pool,
    sync_mihomo_proxies_to_pool, verify_mihomo_node_countries, verify_port_rotation,
    MihomoPoolSyncRequest,
};
use super::process::{
    is_loopback_port_listening, is_pid_alive_matching, load_persisted_settings, read_log_tail,
    resolve_gost_paths, resolve_mihomo_bin, resolve_mihomo_work_dir, save_persisted_settings,
    spawn_and_wait_port, state_dir_for, stop_managed_daemon, validate_executable_binary,
    write_secret_file_0600, DaemonSpawnSpec,
};
use super::sub_fetcher::{
    base64_decode_flexible, extract_mihomo_zip_archive, fetch_clash_subscription_yaml,
};
use super::{
    mask_subscription_url, BridgeRegisterMode, PersistedBridgeSettings, GOST_BRIDGE_TAG,
    MIHOMO_BRIDGE_TAG,
};
use crate::ports::ProxyPoolManagementPort;
use crate::service::ProxyGuardService;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

fn load_mihomo_raw_yaml(
    body: &Value,
    work_dir: &Path,
    config_path: &Path,
    settings: &mut PersistedBridgeSettings,
) -> Result<String, String> {
    let user_agent = body
        .get("user_agent")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| settings.mihomo_user_agent.clone());

    if let Some(zip_b64) = body
        .get("zip_base64")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let zip_bytes = base64_decode_flexible(zip_b64)?;
        return extract_mihomo_zip_archive(&zip_bytes, work_dir)?.ok_or_else(|| {
            "Uploaded ZIP archive did not contain config.yaml or mihomo/config.yaml".to_string()
        });
    }
    if let Some(inline_yaml) = body
        .get("config_yaml")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(inline_yaml.to_string());
    }
    if let Some(sub_url) = body
        .get("subscription_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let fetched = fetch_clash_subscription_yaml(sub_url, user_agent.as_deref(), 15)?;
        settings.mihomo_subscription_url = Some(sub_url.to_string());
        return Ok(fetched);
    }
    if config_path.is_file() {
        return fs::read_to_string(config_path)
            .map_err(|e| format!("Failed reading '{}': {e}", config_path.display()));
    }
    if let Some(ref saved_sub) = settings.mihomo_subscription_url {
        return fetch_clash_subscription_yaml(saved_sub, user_agent.as_deref(), 15);
    }
    Err(
        "Provide subscription_url, zip_base64, config_yaml, an existing config.yaml in work_dir, or external_only=true".to_string(),
    )
}

#[allow(clippy::too_many_lines)]
pub fn apply_mihomo_bridge(service: &ProxyGuardService, body: &Value) -> Result<Value, String> {
    let mut settings = load_persisted_settings(service);
    let work_dir = resolve_mihomo_work_dir(
        service,
        &settings,
        body.get("work_dir").and_then(Value::as_str),
    )?;
    let bin_path = resolve_mihomo_bin(
        &work_dir,
        &settings,
        body.get("bin_path").and_then(Value::as_str),
    )?;
    let mixed_port = body
        .get("mixed_port")
        .or_else(|| body.get("port"))
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
        .filter(|&p| p > 0)
        .unwrap_or(settings.mihomo_mixed_port);
    let per_node_base_port = body
        .get("per_node_base_port")
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
        .filter(|&p| p > 1024)
        .unwrap_or(settings.mihomo_per_node_base_port);

    let listener_port = service.get_proxy_listener_port();
    ensure_not_self_loop_port(mixed_port, listener_port)?;

    let external_only = body
        .get("external_only")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let default_mode = if external_only {
        BridgeRegisterMode::RotatingPort
    } else {
        BridgeRegisterMode::parse(Some(&settings.mihomo_register_mode))
    };
    let register_mode = body
        .get("register_mode")
        .and_then(Value::as_str)
        .map(|s| BridgeRegisterMode::parse(Some(s)))
        .unwrap_or(default_mode);
    let pool_name = normalize_pool_name(
        body.get("pool_name")
            .and_then(Value::as_str)
            .or(Some(&settings.mihomo_pool_name)),
    );
    let resi_pool_name = normalize_resi_pool_name(
        body.get("resi_pool_name")
            .and_then(Value::as_str)
            .or(Some(&settings.mihomo_resi_pool_name)),
    );
    let protocol = normalize_bridge_protocol(
        body.get("protocol")
            .and_then(Value::as_str)
            .or(Some(&settings.mihomo_protocol)),
    )?;
    let deduplicate_by_ip = body
        .get("deduplicate_by_ip")
        .and_then(Value::as_bool)
        .unwrap_or(settings.mihomo_deduplicate_by_ip);
    let round_robin_group = body
        .get("round_robin_group")
        .and_then(Value::as_bool)
        .unwrap_or(settings.mihomo_round_robin_group);
    let exclude_resi_from_rotating_group = body
        .get("exclude_resi_from_rotating_group")
        .and_then(Value::as_bool)
        .unwrap_or(settings.mihomo_exclude_resi_from_rotating_group);
    let switch_to_round_robin = body
        .get("switch_to_round_robin")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    fs::create_dir_all(&work_dir).map_err(|e| {
        format!(
            "Failed creating Mihomo directory '{}': {e}",
            work_dir.display()
        )
    })?;
    let config_path = work_dir.join("config.yaml");

    let mut optimize_report = if external_only {
        None
    } else {
        let raw_yaml = load_mihomo_raw_yaml(body, &work_dir, &config_path, &mut settings)?;
        let mut reserved_ports = HashSet::new();
        if listener_port > 0 {
            reserved_ports.insert(listener_port);
        }
        reserved_ports.insert(settings.gost_port);
        let opts = MihomoYamlOptions {
            mixed_port,
            deduplicate_by_ip,
            round_robin_group,
            exclude_resi_from_rotating_group,
            target_group_name: body
                .get("target_group_name")
                .and_then(Value::as_str)
                .map(str::to_string),
            per_node_base_port: register_mode
                .uses_per_node_listeners()
                .then_some(per_node_base_port),
            reserved_ports,
        };
        let report = optimize_mihomo_yaml(&raw_yaml, &opts)?;
        write_secret_file_0600(&config_path, report.optimized_yaml.as_bytes())?;
        Some(report)
    };

    let start_daemon = body
        .get("start_daemon")
        .and_then(Value::as_bool)
        .unwrap_or(!external_only);
    let state_dir = state_dir_for(service);
    let pid_file = state_dir.join("mihomo.pid");
    let log_file = state_dir.join("mihomo.log");
    let bin_keyword = bin_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("mihomo");

    let daemon_pid = if start_daemon {
        stop_managed_daemon(&pid_file, bin_keyword, Some(&config_path));
        let work_str = work_dir.to_string_lossy().to_string();
        let cfg_str = config_path.to_string_lossy().to_string();
        Some(spawn_and_wait_port(&DaemonSpawnSpec {
            bin_path: &bin_path,
            args: &["-d", &work_str, "-f", &cfg_str],
            work_dir: &work_dir,
            pid_file: &pid_file,
            log_file: &log_file,
            keyword: bin_keyword,
            expect_port: mixed_port,
            timeout_ms: body
                .get("startup_timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(5_000),
        })?)
    } else {
        None
    };

    let verified_country_updates = if body
        .get("verify_node_countries")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        optimize_report.as_mut().map_or(0, |rep| {
            verify_mihomo_node_countries(
                &mut rep.nodes,
                protocol,
                body.get("verify_country_url").and_then(Value::as_str),
                body.get("verify_country_timeout_secs")
                    .and_then(Value::as_u64)
                    .unwrap_or(4),
            )
        })
    } else {
        0
    };

    let empty_nodes = Vec::new();
    let pool_sync = sync_mihomo_proxies_to_pool(
        service,
        &MihomoPoolSyncRequest {
            mode: register_mode,
            mixed_port,
            nodes: optimize_report
                .as_ref()
                .map_or(empty_nodes.as_slice(), |r| r.nodes.as_slice()),
            pool_name: &pool_name,
            resi_pool_name: &resi_pool_name,
            protocol,
            switch_to_round_robin,
        },
    )?;

    settings.mihomo_work_dir = Some(work_dir.to_string_lossy().to_string());
    settings.mihomo_bin_path = Some(bin_path.to_string_lossy().to_string());
    settings.mihomo_mixed_port = mixed_port;
    settings.mihomo_per_node_base_port = per_node_base_port;
    settings.mihomo_register_mode = register_mode.as_str().to_string();
    settings.mihomo_pool_name = pool_name;
    settings.mihomo_resi_pool_name = resi_pool_name;
    settings.mihomo_protocol = protocol.to_string();
    settings.mihomo_deduplicate_by_ip = deduplicate_by_ip;
    settings.mihomo_round_robin_group = round_robin_group;
    settings.mihomo_exclude_resi_from_rotating_group = exclude_resi_from_rotating_group;
    settings.mihomo_autostart = start_daemon;
    if let Some(ua) = body
        .get("user_agent")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        settings.mihomo_user_agent = Some(ua.to_string());
    }
    save_persisted_settings(service, &settings)?;

    let rotation_report = if body
        .get("verify_rotation")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let samples = body
            .get("verify_samples")
            .and_then(Value::as_u64)
            .map_or(3, |n| n as usize);
        let probe_url = format!("{protocol}://127.0.0.1:{mixed_port}");
        Some(verify_port_rotation(
            &probe_url,
            body.get("verify_target_url").and_then(Value::as_str),
            samples,
            8,
        )?)
    } else {
        None
    };

    Ok(json!({
        "status": "ok",
        "bridge": "mihomo",
        "work_dir": work_dir,
        "config_path": config_path,
        "mixed_port": mixed_port,
        "daemon_started": start_daemon,
        "daemon_pid": daemon_pid,
        "port_listening": is_loopback_port_listening(mixed_port),
        "verified_country_updates": verified_country_updates,
        "yaml_optimization": optimize_report.as_ref().map(|r| json!({
            "total_nodes_parsed": r.total_nodes_parsed,
            "unique_nodes_count": r.unique_nodes_count,
            "residential_nodes_count": r.residential_nodes_count,
            "duplicate_nodes_removed": r.duplicate_nodes_removed,
            "resi_nodes_excluded_from_rotating_group": r.resi_nodes_excluded_from_rotating_group,
            "primary_group_converted": r.primary_group_converted,
            "nodes": r.nodes,
        })),
        "pool_sync": pool_sync,
        "rotation_verification": rotation_report,
    }))
}

pub fn stop_mihomo_bridge(service: &ProxyGuardService, body: &Value) -> Result<Value, String> {
    let mut settings = load_persisted_settings(service);
    if settings.mihomo_autostart {
        settings.mihomo_autostart = false;
        let _ = save_persisted_settings(service, &settings);
    }
    let work_dir = resolve_mihomo_work_dir(service, &settings, None)?;
    let bin_path = resolve_mihomo_bin(&work_dir, &settings, None)?;
    let bin_kw = bin_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("mihomo");
    let stopped = stop_managed_daemon(
        &state_dir_for(service).join("mihomo.pid"),
        bin_kw,
        Some(&work_dir.join("config.yaml")),
    );
    let removed_ids = if body
        .get("remove_from_pool")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let out = remove_managed_bridge_proxies(service, MIHOMO_BRIDGE_TAG, &HashSet::new());
        service.flush_pool_state();
        out
    } else {
        Vec::new()
    };
    Ok(json!({
        "status": "ok",
        "bridge": "mihomo",
        "daemon_stopped": stopped,
        "removed_proxy_ids": removed_ids,
    }))
}

pub fn apply_gost_bridge(service: &ProxyGuardService, body: &Value) -> Result<Value, String> {
    let mut settings = load_persisted_settings(service);
    let (work_dir, bin_path, cfg_path) = resolve_gost_paths(
        service,
        &settings,
        body.get("work_dir").and_then(Value::as_str),
        body.get("bin_path").and_then(Value::as_str),
        body.get("config_path").and_then(Value::as_str),
    )?;
    let override_port = body
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
        .filter(|&p| p > 0);
    let external_only = body
        .get("external_only")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let pool_name = normalize_pool_name(
        body.get("pool_name")
            .and_then(Value::as_str)
            .or(Some(&settings.gost_pool_name)),
    );
    let protocol = normalize_bridge_protocol(
        body.get("protocol")
            .and_then(Value::as_str)
            .or(Some(&settings.gost_protocol)),
    )?;
    let switch_to_round_robin = body
        .get("switch_to_round_robin")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let (listen_port, gost_summary) = if external_only {
        let port = override_port.unwrap_or(settings.gost_port);
        ensure_not_self_loop_port(port, service.get_proxy_listener_port())?;
        (port, None)
    } else {
        let raw_yaml = if let Some(inline) = body
            .get("config_yaml")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            inline.to_string()
        } else if cfg_path.is_file() {
            fs::read_to_string(&cfg_path)
                .map_err(|e| format!("Failed reading '{}': {e}", cfg_path.display()))?
        } else {
            return Err(
                "Provide config_yaml, an existing gost.yaml path, or external_only=true"
                    .to_string(),
            );
        };
        let (hardened_yaml, summary) = parse_and_harden_gost_yaml(&raw_yaml, override_port)?;
        ensure_not_self_loop_port(summary.listen_port, service.get_proxy_listener_port())?;
        write_secret_file_0600(&cfg_path, hardened_yaml.as_bytes())?;
        (summary.listen_port, Some(summary))
    };

    let start_daemon = body
        .get("start_daemon")
        .and_then(Value::as_bool)
        .unwrap_or(!external_only);
    let state_dir = state_dir_for(service);
    let pid_file = state_dir.join("gost.pid");
    let log_file = state_dir.join("gost.log");
    let bin_kw = bin_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("gost");

    let daemon_pid = if start_daemon {
        stop_managed_daemon(&pid_file, bin_kw, Some(&cfg_path));
        let cfg_str = cfg_path.to_string_lossy().to_string();
        Some(spawn_and_wait_port(&DaemonSpawnSpec {
            bin_path: &bin_path,
            args: &["-C", &cfg_str],
            work_dir: &work_dir,
            pid_file: &pid_file,
            log_file: &log_file,
            keyword: bin_kw,
            expect_port: listen_port,
            timeout_ms: body
                .get("startup_timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(5_000),
        })?)
    } else {
        None
    };

    let pool_sync = if body
        .get("register_in_pool")
        .and_then(Value::as_bool)
        .unwrap_or(true)
    {
        Some(sync_gost_proxy_to_pool(
            service,
            listen_port,
            &pool_name,
            protocol,
            switch_to_round_robin,
        )?)
    } else {
        None
    };

    settings.gost_work_dir = Some(work_dir.to_string_lossy().to_string());
    settings.gost_bin_path = Some(bin_path.to_string_lossy().to_string());
    settings.gost_config_path = Some(cfg_path.to_string_lossy().to_string());
    settings.gost_port = listen_port;
    settings.gost_pool_name = pool_name;
    settings.gost_protocol = protocol.to_string();
    settings.gost_autostart = start_daemon;
    save_persisted_settings(service, &settings)?;

    let rotation_report = if body
        .get("verify_rotation")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let samples = body
            .get("verify_samples")
            .and_then(Value::as_u64)
            .map_or(3, |n| n as usize);
        let probe_url = format!("{protocol}://127.0.0.1:{listen_port}");
        Some(verify_port_rotation(
            &probe_url,
            body.get("verify_target_url").and_then(Value::as_str),
            samples,
            8,
        )?)
    } else {
        None
    };

    Ok(json!({
        "status": "ok",
        "bridge": "gost",
        "config_path": cfg_path,
        "listen_port": listen_port,
        "daemon_started": start_daemon,
        "daemon_pid": daemon_pid,
        "port_listening": is_loopback_port_listening(listen_port),
        "gost_summary": gost_summary,
        "pool_sync": pool_sync,
        "rotation_verification": rotation_report,
    }))
}

pub fn stop_gost_bridge(service: &ProxyGuardService, body: &Value) -> Result<Value, String> {
    let mut settings = load_persisted_settings(service);
    if settings.gost_autostart {
        settings.gost_autostart = false;
        let _ = save_persisted_settings(service, &settings);
    }
    let (_, bin_path, cfg_path) = resolve_gost_paths(service, &settings, None, None, None)?;
    let bin_kw = bin_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("gost");
    let stopped = stop_managed_daemon(
        &state_dir_for(service).join("gost.pid"),
        bin_kw,
        Some(&cfg_path),
    );
    let removed_ids = if body
        .get("remove_from_pool")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let out = remove_managed_bridge_proxies(service, GOST_BRIDGE_TAG, &HashSet::new());
        service.flush_pool_state();
        out
    } else {
        Vec::new()
    };
    Ok(json!({
        "status": "ok",
        "bridge": "gost",
        "daemon_stopped": stopped,
        "removed_proxy_ids": removed_ids,
    }))
}

pub fn test_bridge_rotation(service: &ProxyGuardService, body: &Value) -> Result<Value, String> {
    let settings = load_persisted_settings(service);
    let proxy_url = if let Some(u) = body
        .get("proxy_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        u.to_string()
    } else {
        let bridge = body
            .get("bridge")
            .and_then(Value::as_str)
            .unwrap_or("mihomo");
        let port = body
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok())
            .unwrap_or_else(|| {
                if bridge.eq_ignore_ascii_case("gost") {
                    settings.gost_port
                } else {
                    settings.mihomo_mixed_port
                }
            });
        let proto = normalize_bridge_protocol(body.get("protocol").and_then(Value::as_str))?;
        format!("{proto}://127.0.0.1:{port}")
    };
    let samples = body
        .get("samples")
        .and_then(Value::as_u64)
        .map_or(3, |n| n as usize);
    let timeout_secs = body
        .get("timeout_secs")
        .and_then(Value::as_u64)
        .unwrap_or(8);
    let report = verify_port_rotation(
        &proxy_url,
        body.get("target_url").and_then(Value::as_str),
        samples,
        timeout_secs,
    )?;
    Ok(json!({ "status": "ok", "report": report }))
}

pub fn get_bridges_status(service: &ProxyGuardService) -> Value {
    let settings = load_persisted_settings(service);
    let state_dir = state_dir_for(service);
    let mihomo_dir = resolve_mihomo_work_dir(service, &settings, None)
        .unwrap_or_else(|_| service.bridge_state_dir().join("bridges").join("mihomo"));
    let mihomo_bin = resolve_mihomo_bin(&mihomo_dir, &settings, None)
        .unwrap_or_else(|_| mihomo_dir.join("mihomo"));
    let mihomo_cfg = mihomo_dir.join("config.yaml");
    let mihomo_kw = mihomo_bin
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("mihomo");
    let mihomo_pid = fs::read_to_string(state_dir.join("mihomo.pid"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&pid| is_pid_alive_matching(pid, mihomo_kw));
    let mihomo_nodes = fs::read_to_string(&mihomo_cfg)
        .ok()
        .map(|y| parse_mihomo_proxies(&y))
        .unwrap_or_default();
    let unique_mihomo_nodes = mihomo_nodes.iter().filter(|n| !n.is_duplicate_ip).count();
    let resi_mihomo_nodes = mihomo_nodes
        .iter()
        .filter(|n| !n.is_duplicate_ip && n.is_residential)
        .count();

    let (_, gost_bin, gost_cfg) = resolve_gost_paths(service, &settings, None, None, None)
        .unwrap_or_else(|_| {
            let d = service.bridge_state_dir().join("bridges").join("gost");
            (
                d.clone(),
                PathBuf::from("/usr/local/bin/gost"),
                d.join("gost.yaml"),
            )
        });
    let gost_kw = gost_bin
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("gost");
    let gost_pid = fs::read_to_string(state_dir.join("gost.pid"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&pid| is_pid_alive_matching(pid, gost_kw));

    let proxies = service.list_proxies();
    let mihomo_pool_count = proxies
        .iter()
        .filter(|p| p.tags.iter().any(|t| t == MIHOMO_BRIDGE_TAG))
        .count();
    let mihomo_resi_pool_count = proxies
        .iter()
        .filter(|p| p.tags.iter().any(|t| t == MIHOMO_BRIDGE_TAG) && p.is_residential_product())
        .count();
    let gost_pool_count = proxies
        .iter()
        .filter(|p| p.tags.iter().any(|t| t == GOST_BRIDGE_TAG))
        .count();

    json!({
        "status": "ok",
        "host_arch": std::env::consts::ARCH,
        "mihomo": {
            "running": mihomo_pid.is_some() || is_loopback_port_listening(settings.mihomo_mixed_port),
            "pid": mihomo_pid,
            "port_listening": is_loopback_port_listening(settings.mihomo_mixed_port),
            "mixed_port": settings.mihomo_mixed_port,
            "per_node_base_port": settings.mihomo_per_node_base_port,
            "register_mode": settings.mihomo_register_mode,
            "pool_name": settings.mihomo_pool_name,
            "resi_pool_name": settings.mihomo_resi_pool_name,
            "protocol": settings.mihomo_protocol,
            "deduplicate_by_ip": settings.mihomo_deduplicate_by_ip,
            "round_robin_group": settings.mihomo_round_robin_group,
            "exclude_resi_from_rotating_group": settings.mihomo_exclude_resi_from_rotating_group,
            "subscription_url_masked": settings.mihomo_subscription_url.as_deref().map(mask_subscription_url),
            "has_saved_subscription": settings.mihomo_subscription_url.is_some(),
            "work_dir": mihomo_dir,
            "bin_path": mihomo_bin,
            "bin_ready": validate_executable_binary(&mihomo_bin).is_ok(),
            "bin_check_error": validate_executable_binary(&mihomo_bin).err(),
            "config_exists": mihomo_cfg.is_file(),
            "total_nodes_in_config": mihomo_nodes.len(),
            "unique_nodes_in_config": unique_mihomo_nodes,
            "residential_nodes_in_config": resi_mihomo_nodes,
            "registered_in_pool_count": mihomo_pool_count,
            "registered_residential_in_pool_count": mihomo_resi_pool_count,
            "log_tail": read_log_tail(&state_dir.join("mihomo.log"), 15),
        },
        "gost": {
            "running": gost_pid.is_some() || is_loopback_port_listening(settings.gost_port),
            "pid": gost_pid,
            "port_listening": is_loopback_port_listening(settings.gost_port),
            "port": settings.gost_port,
            "pool_name": settings.gost_pool_name,
            "protocol": settings.gost_protocol,
            "bin_path": gost_bin,
            "bin_ready": validate_executable_binary(&gost_bin).is_ok(),
            "config_path": gost_cfg,
            "config_exists": gost_cfg.is_file(),
            "registered_in_pool_count": gost_pool_count,
            "log_tail": read_log_tail(&state_dir.join("gost.log"), 15),
        }
    })
}
