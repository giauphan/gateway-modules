//! MCP Tool JSON Schema Catalog for `/tools/list`.
//!
//! Clean Architecture: Interface Adapters Layer.

use serde_json::{json, Value};

#[allow(clippy::too_many_lines)]
pub(super) fn get_mcp_tools_list() -> Value {
    Value::Array(vec![
        json!({
            "name": "proxy-guard__evaluate_url",
            "description": "Evaluates a target URL and determines if Proxy Guard will block, mock, or forward it.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "The URL to inspect" },
                    "method": { "type": "string", "description": "HTTP method", "default": "GET" },
                    "resource_type": { "type": "string", "description": "Resource type hint" }
                },
                "required": ["url"]
            }
        }),
        json!({
            "name": "proxy-guard__optimize_flow",
            "description": "Analyzes a batch flow, removes wasteful analytics/media, and calculates bandwidth savings.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "requests": {
                        "type": "array",
                        "description": "List of HTTP request objects",
                        "items": {
                            "type": "object",
                            "properties": {
                                "url": { "type": "string" },
                                "method": { "type": "string" },
                                "resource_type": { "type": "string" },
                                "size_bytes": { "type": "number" }
                            },
                            "required": ["url"]
                        }
                    }
                },
                "required": ["requests"]
            }
        }),
        json!({
            "name": "proxy-guard__generate_script",
            "description": "Generates browser automation interceptor scripts (Playwright, Puppeteer, mitmproxy).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "enum": ["playwright_ts", "playwright_py", "camoufox_py", "camoufox_hybrid_py", "camoufox_tiered_py", "puppeteer_ts", "mitmproxy_py"],
                        "description": "Target framework"
                    }
                },
                "required": ["target"]
            }
        }),
        json!({
            "name": "proxy-guard__get_metrics",
            "description": "Returns cumulative & RESI-scoped bandwidth/cost savings, plus optional non-destructive window checkpointing and since_checkpoint delta telemetry.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "checkpoint": {
                        "type": "boolean",
                        "description": "When true, snapshots a new non-destructive baseline checkpoint without resetting cumulative counters"
                    },
                    "clear_checkpoint": {
                        "type": "boolean",
                        "description": "When true, clears the active baseline checkpoint"
                    },
                    "label": {
                        "type": "string",
                        "description": "Optional label attached when checkpoint=true (e.g. 'post-deploy-v1.70.2')"
                    }
                }
            }
        }),
        json!({
            "name": "proxy-guard__provider_analytics",
            "description": "Returns per-provider proxy classification (clean_static, probation_static, quarantined_static, residential_fallback), static-vs-RESI offload percentage, clean static inventory by country, and recent dispatch decision logs.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "provider": {
                        "type": "string",
                        "description": "Optional target provider filter (e.g. 'muse', 'metaaivm', 'asus')"
                    },
                    "country": {
                        "type": "string",
                        "description": "Optional single or comma-separated country filter (e.g. 'US,CA')"
                    },
                    "limit": {
                        "type": "number",
                        "description": "Max recent dispatch decision entries to return (default: 50, max: 200)"
                    }
                }
            }
        }),
        json!({
            "name": "proxy-guard__get_request_logs",
            "description": "Returns live intercepted request logs and traffic reduction statistics.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "number", "description": "Max number of recent logs to return (default: 50, max: 100)" }
                }
            }
        }),
        json!({
            "name": "proxy-guard__configure_rules",
            "description": "Configures filtering options, domain split-routes, RESI provider permissions, provider-scoped HTTPS pre-lease clean probes, and wildcard-country preferred country priorities.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "block_analytics": { "type": "boolean" },
                    "block_ads": { "type": "boolean" },
                    "block_telemetry": { "type": "boolean" },
                    "block_media": { "type": "boolean" },
                    "block_fonts": { "type": "boolean" },
                    "cost_per_gb_usd": { "type": "number" },
                    "add_whitelist_domains": {
                        "type": "array",
                        "items": { "type": "string" }
                    },
                    "add_blocked_domains": {
                        "type": "array",
                        "items": { "type": "string" }
                    },
                    "add_direct_bypass_domains": {
                        "type": "array",
                        "items": { "type": "string" }
                    },
                    "add_pool_routes": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "domain": { "type": "string" },
                                "pool": { "type": "string" },
                                "name": { "type": "string" }
                            },
                            "required": ["domain", "pool"]
                        }
                    },
                    "resi_allowed_providers": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Fixed list of client providers allowed to use RESI (residential) proxies (empty array allows all)"
                    },
                    "verify_clean_providers": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Providers that automatically run pre-lease clean/latency probes on /proxies/next (e.g. [\"sheerid\"])"
                    },
                    "verify_clean_max_latency_ms": {
                        "type": "integer",
                        "description": "Default maximum pre-lease probe latency in milliseconds (300..=15000, default: 3500)"
                    },
                    "verify_clean_probe_urls": {
                        "type": "object",
                        "description": "Map of explicit provider key to SSRF-validated https:// pre-lease probe URL (e.g. {\"sheerid\": \"https://services.sheerid.com/\"})"
                    },
                    "client_preferred_countries": {
                        "type": "object",
                        "description": "Map of client IP or CIDR to preferred ISO country priority list when country is omitted (e.g. {\"171.243.48.66\": \"CA\"})"
                    },
                    "provider_preferred_countries": {
                        "type": "object",
                        "description": "Map of provider key to preferred ISO country priority list when country is omitted (e.g. {\"muse\": \"CA\"})"
                    }
                }
            }
        }),
        json!({
            "name": "proxy-guard__add_upstream_proxy",
            "description": "Registers one or multiple upstream proxies (including auto-detected regional gateways such as na1/eu1 and raw-IP HTTPS proxies with explicit DNS tls_sni / ?sni= overrides) into the multi-proxy pool.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "Proxy URL or pasted curl -x snippet (e.g. https://user:pass@198.54.131.211:443?sni=us-west-084.totallyacdn.com)" },
                    "name": { "type": "string", "description": "Optional friendly name" },
                    "tls_sni": { "type": "string", "description": "Optional DNS hostname for TLS SNI and X.509 certificate verification on raw-IP https:// proxies (e.g. 'us-west-084.totallyacdn.com')" },
                    "country": { "type": "string", "description": "Optional ISO country code (e.g. US, VN, SG). Leave unset for region-only proxies." },
                    "region": { "type": "string", "description": "Optional macro-region code (NA, EU, AS, SA, OC, AF, ME, na1, eu1, or 'auto' for live GeoIP auto-region). Marks proxy region-only so it serves only requests without a country filter." },
                    "region_only": { "type": "boolean", "description": "When true, restricts this proxy exclusively to requests that do not select a fixed country" },
                    "auto_region": { "type": "boolean", "description": "When true, auto-detects the proxy's macro-region from its hostname or live GeoIP probe without pinning a country" },
                    "tags": { "type": "array", "items": { "type": "string" } },
                    "allow_duplicates": { "type": "boolean", "description": "When true, disables automatic host:port duplicate removal/skipping for non-residential proxies (default: false)" },
                    "proxies": {
                        "type": "array",
                        "description": "Batch list of proxies to add at once"
                    }
                }
            }
        }),
        json!({
            "name": "proxy-guard__list_upstream_proxies",
            "description": "Lists all registered upstream proxies in the pool with their health and failure status.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
        json!({
            "name": "proxy-guard__get_next_proxy",
            "description": "Selects the next upstream proxy from the pool according to rotation strategy. Supports single or comma-separated country filters (e.g. 'US,CA') and pre-selection exclude_countries (e.g. ['VN']).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "strategy": { "type": "string", "description": "Optional rotation strategy override: round_robin, sticky_session (10m auto-rotate), sticky_10m, lowest_failures, random, dynamic_clean, cost_bandit, or p2c_peak_ewma" },
                    "round_robin": { "type": "boolean", "description": "When true, forces strict round-robin proxy rotation on every request instead of keeping a sticky/leased/dynamic_clean proxy" },
                    "dynamic_clean": { "type": "boolean", "description": "When true, activates dynamic_clean tiered load balancing: prefers clean static_ip band with strict LRU round-robin first, then overflows to residential proxies" },
                    "client_ip": { "type": "string", "description": "Optional client IP address for session-aware load balancing and audit logging" },
                    "provider": { "type": "string", "description": "Optional target provider/service scope (e.g. 'muse', 'domain', 'meta') for per-(client_ip, provider) failure isolation" },
                    "session_id": { "type": "string", "description": "Optional session key for sticky routing" },
                    "country": { "type": "string", "description": "Optional ISO country filter or comma-separated list (e.g. 'US' or 'US,CA'). When set, region-only proxies are strictly excluded." },
                    "exclude_countries": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional ISO country codes to exclude before round_robin / strategy selection (e.g. ['VN'])"
                    },
                    "region": { "type": "string", "description": "Optional macro-region filter (NA, EU, AS, SA, OC, AF, ME, na1, eu1) for requests that do not require a fixed country" },
                    "pool": { "type": "string", "description": "Optional named pool filter (e.g. static_ip, residential, static_isp)" },
                    "tag": { "type": "string", "description": "Optional tag filter" },
                    "preferred_id": { "type": "string", "description": "Optional preferred proxy ID" },
                    "exclude_ids": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional proxy IDs to exclude (e.g. proxies that returned HTTP 407, 429/403, or failed)"
                    },
                    "mode": { "type": "string", "enum": ["direct", "intercept"], "description": "Optional routing mode: 'intercept' returns Module Proxy interceptor_server & module_proxy on port 3128" },
                    "protocol": { "type": "string", "enum": ["http", "socks5", "socks5h"], "description": "Optional Module Proxy protocol when mode='intercept' (default: http)" },
                    "mask_credentials": { "type": "boolean", "description": "When true, masks upstream passwords in the returned proxy payload (default: false for client execution)" }
                }
            }
        }),
        json!({
            "name": "proxy-guard__remove_upstream_proxy",
            "description": "Removes one proxy by 'id' or multiple selected proxies by 'ids' array from the multi-proxy pool.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "Single proxy ID to remove" },
                    "ids": { "type": "array", "items": { "type": "string" }, "description": "Batch list of proxy IDs to remove at once" }
                }
            }
        }),
        json!({
            "name": "proxy-guard__deduplicate_proxies",
            "description": "Validates the upstream proxy pool for duplicates (exact ID, same non-residential host:port endpoint, and optional live exit IP probe) and automatically removes duplicate entries while keeping the healthiest record.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "check_exit_ip": { "type": "boolean", "description": "When true, probes enabled non-residential proxies to detect and remove duplicate exit IPs" },
                    "dry_run": { "type": "boolean", "description": "When true, reports duplicates without removing them (default: false)" },
                    "force_resi_probe": { "type": "boolean", "description": "When true, includes metered residential proxies during exit IP probing (default: false)" },
                    "target_url": { "type": "string", "description": "Optional SSRF-validated probe URL for exit IP detection" },
                    "timeout_secs": { "type": "integer", "description": "Optional probe timeout in seconds" }
                }
            }
        }),
        json!({
            "name": "proxy-guard__update_upstream_proxy",
            "description": "Edits an existing registered upstream proxy record (name, pool, protocol, host/server_address, port, tls_sni, account, password, country, region, region_only, tags, enabled, reset_health) while preserving health counters.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "Existing registered proxy ID to edit" },
                    "name": { "type": "string", "description": "Updated display name" },
                    "url": { "type": "string", "description": "Optional replacement proxy URL" },
                    "protocol": { "type": "string", "description": "Updated protocol (http, https, socks5)" },
                    "server_address": { "type": "string", "description": "Updated server hostname or IP" },
                    "port": { "type": "integer", "description": "Updated port (1-65535)" },
                    "tls_sni": { "type": "string", "description": "Updated DNS hostname for TLS SNI / X.509 verification on raw-IP https:// proxies (empty clears)" },
                    "account": { "type": "string", "description": "Updated proxy account/username" },
                    "password": { "type": "string", "description": "Updated password (omit to keep current password)" },
                    "country": { "type": "string", "description": "Updated 2-letter ISO country code (empty clears)" },
                    "region": { "type": "string", "description": "Updated macro-region code (NA, EU, AS, SA, OC, AF, ME; empty clears)" },
                    "region_only": { "type": "boolean", "description": "When true, restricts proxy to requests without a country filter (clears fixed country)" },
                    "pool_name": { "type": "string", "description": "Updated pool name (empty or 'default' clears)" },
                    "tags": { "type": "array", "items": { "type": "string" }, "description": "Updated tags list" },
                    "enabled": { "type": "boolean", "description": "Enable or disable proxy without removing it" },
                    "reset_health": { "type": "boolean", "description": "Reset failure_count and clear 407/TLS quarantine" }
                },
                "required": ["id"]
            }
        }),
        json!({
            "name": "proxy-guard__batch_update_proxies",
            "description": "Batch-updates shared fields (ids + fields) or per-record updates across multiple registered upstream proxy records atomically.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ids": { "type": "array", "items": { "type": "string" }, "description": "List of registered proxy IDs to update" },
                    "updates": { "type": "array", "items": { "type": "object" }, "description": "Optional per-record update objects" },
                    "protocol": { "type": "string" },
                    "port": { "type": "integer" },
                    "password": { "type": "string" },
                    "account": { "type": "string" },
                    "country": { "type": "string" },
                    "region": { "type": "string" },
                    "region_only": { "type": "boolean" },
                    "pool_name": { "type": "string" },
                    "tags": { "type": "array", "items": { "type": "string" } },
                    "weight": { "type": "integer" },
                    "enabled": { "type": "boolean" },
                    "reset_health": { "type": "boolean" }
                }
            }
        }),
        json!({
            "name": "proxy-guard__set_rotation_strategy",
            "description": "Configures proxy rotation strategy (round_robin, random, sticky_session [10m auto-rotate], lowest_failures, dynamic_clean, clean_strict, cost_bandit, p2c_peak_ewma).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "strategy": {
                        "type": "string",
                        "enum": ["round_robin", "random", "sticky_session", "sticky_10m", "lowest_failures", "dynamic_clean", "clean_strict", "cost_bandit", "p2c_peak_ewma"],
                        "description": "Rotation strategy (sticky_session / sticky_10m holds 1 IP per 10m window then switches to a different IP)"
                    }
                },
                "required": ["strategy"]
            }
        }),
        json!({
            "name": "proxy-guard__test_proxy",
            "description": "Sends a live SSRF-protected test request through a specific proxy ID, ad-hoc proxy URL, or the next pool proxy (Round-Robin) to verify connectivity, HTTP status, latency, exit IP, and exit region.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "Optional registered proxy ID to test" },
                    "url": { "type": "string", "description": "Optional ad-hoc proxy URL (or curl -x snippet) to test before adding" },
                    "tls_sni": { "type": "string", "description": "Optional DNS TLS SNI hostname when testing an ad-hoc raw-IP https:// proxy URL" },
                    "country": { "type": "string", "description": "Optional country filter when testing next pool proxy" },
                    "exclude_countries": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional ISO country codes to exclude when selecting next pool proxy to test"
                    },
                    "region": { "type": "string", "description": "Optional region filter (NA, EU, AS, SA, OC, AF, ME) when testing next pool proxy" },
                    "target_url": { "type": "string", "description": "Optional public HTTP/HTTPS target URL (default: http://api.ipify.org?format=json)" },
                    "timeout_secs": { "type": "integer", "description": "Optional timeout in seconds (1..=20, default: 8)" },
                    "record_health": { "type": "boolean", "description": "Record test success/failure/407/TLS quarantine to pool health and live logs (default: true)" }
                }
            }
        }),
        json!({
            "name": "proxy-guard__range_check_proxies",
            "description": "Expands a host/IP range expression, concurrently checks reachability/exit IP, and optionally registers healthy hosts with automatic round_robin.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "Range proxy URL (e.g. https://user:pass@na[1-2].px.enzonic.com:21403)" },
                    "protocol": { "type": "string", "description": "Optional scheme: http, https, or socks5" },
                    "server_address": { "type": "string", "description": "Host/IP range pattern (e.g. na[1-2].px.enzonic.com:21403)" },
                    "port": { "type": "integer", "description": "Proxy port (1-65535)" },
                    "account": { "type": "string", "description": "Optional proxy username" },
                    "password": { "type": "string", "description": "Optional proxy password" },
                    "country": { "type": "string", "description": "Optional ISO country code (e.g. JP, US)" },
                    "region": { "type": "string", "description": "Optional macro-region code (NA, EU, AS, SA, OC, AF, ME) for region-only proxies" },
                    "region_only": { "type": "boolean", "description": "When true, marks registered range proxies as region-only (excluded when country is requested)" },
                    "pool_name": { "type": "string", "description": "Optional named pool" },
                    "tags": { "type": "array", "items": { "type": "string" } },
                    "add_healthy": { "type": "boolean", "description": "Register all healthy expanded hosts into the pool" },
                    "round_robin": { "type": "boolean", "description": "Automatically switch pool strategy to round_robin when adding (default: true)" },
                    "timeout_secs": { "type": "integer", "description": "Per-host timeout in seconds (1..=10, default: 5)" }
                }
            }
        }),
        json!({
            "name": "proxy-guard__manage_local_bridge",
            "description": "Configures, optimizes, starts/stops, syncs into the upstream pool, and tests multi-IP rotation for local Mihomo (Clash Meta / Hysteria2 on 127.0.0.1:7890) and Gost (gost.yaml on 127.0.0.1:1080) bridges without hardcoding.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["status", "apply_mihomo", "stop_mihomo", "apply_gost", "stop_gost", "test_rotation"],
                        "description": "Bridge action to execute"
                    },
                    "subscription_url": { "type": "string", "description": "Clash/Mihomo subscription URL (fetched with User-Agent: Clash/1.18.0)" },
                    "config_yaml": { "type": "string", "description": "Inline Mihomo config.yaml or Gost gost.yaml content" },
                    "zip_base64": { "type": "string", "description": "Base64-encoded Mihomo backup .zip containing config.yaml and clash-rules/*" },
                    "external_only": { "type": "boolean", "description": "When true, attaches to an already-running local bridge port without modifying config or spawning a daemon" },
                    "work_dir": { "type": "string", "description": "Optional bridge working directory (e.g. ~/mihomo)" },
                    "bin_path": { "type": "string", "description": "Optional path to mihomo or gost binary" },
                    "mixed_port": { "type": "integer", "description": "Mihomo rotating mixed-port on 127.0.0.1 (default: 7890)" },
                    "per_node_base_port": { "type": "integer", "description": "Base loopback port for per-node country-tagged listeners (default: 27901)" },
                    "port": { "type": "integer", "description": "Gost listener port (default: 1080) or target test port" },
                    "register_mode": {
                        "type": "string",
                        "enum": ["per_node", "rotating_port", "both", "none"],
                        "description": "How Mihomo nodes sync into Proxy Guard's pool (per_node registers country-tagged ports; rotating_port registers :7890)"
                    },
                    "pool_name": { "type": "string", "description": "Target pool name for non-residential nodes (default: static_ip)" },
                    "resi_pool_name": { "type": "string", "description": "Target pool name for auto-detected residential (家宽/RESI) nodes (default: residential)" },
                    "exclude_resi_from_rotating_group": { "type": "boolean", "description": "Exclude residential/high-multiplier (家宽 [3x]) nodes from the :7890 rotating load-balance group (default: true)" },
                    "verify_node_countries": { "type": "boolean", "description": "Probe per-node local listeners against GeoIP to verify live exit countries (default: false)" },
                    "protocol": { "type": "string", "enum": ["socks5", "http"], "description": "Local bridge upstream protocol (default: socks5)" },
                    "deduplicate_by_ip": { "type": "boolean", "description": "Strip duplicate (server, port) alias nodes from proxy-groups (default: true)" },
                    "round_robin_group": { "type": "boolean", "description": "Convert primary selector group (节点选择 / PROXY) to load-balance round-robin (default: true)" },
                    "start_daemon": { "type": "boolean", "description": "Start or restart the local bridge daemon (default: true unless external_only)" },
                    "verify_rotation": { "type": "boolean", "description": "Run sequential multi-sample exit-IP rotation probes after applying" },
                    "samples": { "type": "integer", "description": "Number of sequential rotation probes for test_rotation (1..=10, default: 3)" },
                    "target_url": { "type": "string", "description": "Public IP echo URL for rotation checks (default: https://checkip.windscribe.com/)" },
                    "remove_from_pool": { "type": "boolean", "description": "Remove managed bridge proxies from pool when stopping" }
                },
                "required": ["action"]
            }
        }),
        json!({
            "name": "proxy-guard__chat",
            "description": "Send a chat completion prompt, status query, or URL evaluation question to Proxy Guard.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "messages": {
                        "type": "array",
                        "description": "OpenAI-compatible messages array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "role": { "type": "string" },
                                "content": { "type": "string" }
                            },
                            "required": ["role", "content"]
                        }
                    },
                    "prompt": { "type": "string", "description": "Optional direct question or URL to evaluate" }
                }
            }
        }),
        json!({
            "name": "proxy-guard__list_models",
            "description": "Lists OpenAI-compatible models supported by this module.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
    ])
}
