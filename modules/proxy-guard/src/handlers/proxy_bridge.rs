//! Shared `:3128` Local Interceptor & Protocol Bridge Resolution for HTTP and MCP Lease Adapters.
//!
//! Clean Architecture: Interface Adapters Submodule (`handlers::proxy_bridge`).
//! Eliminates duplicated SOCKS5 / custom-SNI `https://` / remote-loopback -> `:3128` HTTP bridge
//! resolution across `GET /proxies/next` (`handlers::proxy_pool`) and MCP `get_next_proxy` (`mcp::proxy_tools`).

use super::proxy_lease::force_http_bridge_scheme;
use super::proxy_pool::{is_interceptor_reachable, is_remote_client_ip};
use crate::domain::{PlaywrightProxyConfig, ProxyProtocol, UpstreamProxy};
use serde_json::Value;

pub(crate) struct ProxyBridgeResolution {
    pub playwright_config: PlaywrightProxyConfig,
    pub use_interceptor: bool,
    pub auto_https_sni_http_bridge: bool,
    pub loopback_bridged: bool,
    pub playwright_socks5_bridged: bool,
    pub playwright_tls_sni_bridged: bool,
    pub mode_label: &'static str,
}

impl ProxyBridgeResolution {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn resolve(
        proxy: &UpstreamProxy,
        output_proxy: &UpstreamProxy,
        request_params: &Value,
        explicit_interceptor: Option<bool>,
        listener_port: u16,
        client_ip: Option<&str>,
        interceptor_server: &str,
        module_username: &str,
        module_password: &str,
        honor_explicit_socks5_scheme: bool,
    ) -> Self {
        let mut playwright_config = output_proxy.to_playwright_config();
        let interceptor_reachable =
            is_interceptor_reachable(listener_port, client_ip, interceptor_server);
        let use_interceptor = explicit_interceptor
            .unwrap_or_else(|| proxy.is_residential_product() && interceptor_reachable);

        let auto_socks5_http_bridge = !use_interceptor
            && explicit_interceptor != Some(false)
            && proxy.protocol == ProxyProtocol::Socks5
            && proxy.auth.is_some()
            && interceptor_reachable;

        let auto_https_sni_http_bridge = !use_interceptor
            && explicit_interceptor != Some(false)
            && proxy.protocol == ProxyProtocol::Https
            && proxy.has_custom_tls_sni()
            && interceptor_reachable;

        let loopback_bridged = !use_interceptor
            && explicit_interceptor != Some(false)
            && proxy.is_loopback_host()
            && is_remote_client_ip(client_ip)
            && interceptor_reachable;

        let explicit_socks5_client = honor_explicit_socks5_scheme
            && request_params
                .get("protocol")
                .and_then(Value::as_str)
                .is_some_and(|p| {
                    let t = p.trim();
                    t.eq_ignore_ascii_case("socks5") || t.eq_ignore_ascii_case("socks5h")
                });

        if use_interceptor
            || auto_socks5_http_bridge
            || auto_https_sni_http_bridge
            || loopback_bridged
        {
            playwright_config.server =
                if (use_interceptor || loopback_bridged) && explicit_socks5_client {
                    interceptor_server.to_string()
                } else {
                    force_http_bridge_scheme(interceptor_server)
                };
            playwright_config.username = Some(module_username.to_string());
            playwright_config.password = Some(module_password.to_string());
        }

        let is_http_server = playwright_config.server.starts_with("http://");
        let playwright_socks5_bridged = auto_socks5_http_bridge
            || (use_interceptor
                && proxy.protocol == ProxyProtocol::Socks5
                && proxy.auth.is_some()
                && is_http_server);
        let playwright_tls_sni_bridged = auto_https_sni_http_bridge
            || (use_interceptor
                && proxy.protocol == ProxyProtocol::Https
                && proxy.has_custom_tls_sni()
                && is_http_server);

        let mode_label = if use_interceptor {
            "intercept"
        } else if auto_socks5_http_bridge {
            "socks5-http-bridge"
        } else if auto_https_sni_http_bridge {
            "https-sni-http-bridge"
        } else if loopback_bridged {
            "loopback-remote-bridge"
        } else {
            "direct-proxy"
        };

        Self {
            playwright_config,
            use_interceptor,
            auto_https_sni_http_bridge,
            loopback_bridged,
            playwright_socks5_bridged,
            playwright_tls_sni_bridged,
            mode_label,
        }
    }

    pub(crate) fn resolve_curl_arg(&self, module_proxy: &Value, direct_url: &str) -> String {
        let target =
            if self.use_interceptor || self.auto_https_sni_http_bridge || self.loopback_bridged {
                module_proxy
                    .get("http_proxy")
                    .and_then(Value::as_str)
                    .or_else(|| module_proxy.get("url").and_then(Value::as_str))
                    .unwrap_or(direct_url)
            } else {
                direct_url
            };
        format!("-x {target}")
    }
}
