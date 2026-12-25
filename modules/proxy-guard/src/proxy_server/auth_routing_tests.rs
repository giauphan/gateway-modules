//! Unit tests for inbound proxy authentication & routing syntax (`auth_routing.rs`).

use super::{extract_proxy_query_from_headers, extract_proxy_query_from_socks5_username};
use crate::proxy_server::utils::base64_encode;

#[test]
fn test_case_insensitive_prefixes_and_tag_routing() {
    let q_cc = extract_proxy_query_from_socks5_username("CC-US");
    assert_eq!(q_cc.country.as_deref(), Some("US"));
    assert_eq!(q_cc.session_id, None);

    let q_country = extract_proxy_query_from_socks5_username("COUNTRY-jp-Meta");
    assert_eq!(q_country.country.as_deref(), Some("JP"));
    assert_eq!(q_country.provider.as_deref(), Some("meta"));

    let q_rr = extract_proxy_query_from_socks5_username("RR-DE");
    assert!(q_rr.round_robin);
    assert_eq!(q_rr.country.as_deref(), Some("DE"));

    let q_reg = extract_proxy_query_from_socks5_username("region-na1");
    assert_eq!(q_reg.region.as_deref(), Some("NA"));
    assert_eq!(q_reg.country, None);

    let q_rr_reg = extract_proxy_query_from_socks5_username("rr-region-eu1-muse");
    assert!(q_rr_reg.round_robin);
    assert_eq!(q_rr_reg.region.as_deref(), Some("EU"));
    assert_eq!(q_rr_reg.country, None);
    assert_eq!(q_rr_reg.provider.as_deref(), Some("muse"));

    let q_clean_reg = extract_proxy_query_from_socks5_username("clean-region-NA");
    assert!(q_clean_reg.dynamic_clean);
    assert_eq!(q_clean_reg.region.as_deref(), Some("NA"));
    assert_eq!(q_clean_reg.country, None);

    let q_tilde_reg =
        extract_proxy_query_from_socks5_username("residential~region-EU~worker1~muse~rr");
    assert_eq!(q_tilde_reg.pool.as_deref(), Some("residential"));
    assert_eq!(q_tilde_reg.region.as_deref(), Some("EU"));
    assert_eq!(q_tilde_reg.country, None);
    assert_eq!(q_tilde_reg.session_id.as_deref(), Some("worker1"));
    assert_eq!(q_tilde_reg.provider.as_deref(), Some("muse"));
    assert!(q_tilde_reg.round_robin);

    let q_tilde_bare_reg = extract_proxy_query_from_socks5_username("~region-NA~~rr");
    assert_eq!(q_tilde_bare_reg.pool, None);
    assert_eq!(q_tilde_bare_reg.country, None);
    assert_eq!(q_tilde_bare_reg.region.as_deref(), Some("NA"));
    assert_eq!(q_tilde_bare_reg.session_id, None);
    assert!(q_tilde_bare_reg.round_robin);

    let q_prov = extract_proxy_query_from_socks5_username("PROVIDER-Domain");
    assert_eq!(q_prov.provider.as_deref(), Some("domain"));

    let q_sess = extract_proxy_query_from_socks5_username("SESSION-Worker42");
    assert_eq!(q_sess.session_id.as_deref(), Some("Worker42"));

    let q_id = extract_proxy_query_from_socks5_username("ID-proxy.example:443:u1");
    assert_eq!(q_id.preferred_id.as_deref(), Some("proxy.example:443:u1"));

    let q_tag = extract_proxy_query_from_socks5_username("TAG-allow_heavy");
    assert_eq!(q_tag.tag.as_deref(), Some("allow_heavy"));
    assert_eq!(q_tag.session_id, None);

    let q_tilde_heavy =
        extract_proxy_query_from_socks5_username("residential~US~sess1~allow_heavy");
    assert_eq!(q_tilde_heavy.pool.as_deref(), Some("residential"));
    assert_eq!(q_tilde_heavy.country.as_deref(), Some("US"));
    assert_eq!(q_tilde_heavy.session_id.as_deref(), Some("sess1"));
    assert_eq!(q_tilde_heavy.tag.as_deref(), Some("allow_heavy"));

    let b64_unmetered = base64_encode(b"residential~US~sess2~clean~unmetered:pw");
    let q_http = extract_proxy_query_from_headers(&format!(
        "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic {b64_unmetered}\r\n\r\n"
    ));
    assert_eq!(q_http.pool.as_deref(), Some("residential"));
    assert_eq!(q_http.country.as_deref(), Some("US"));
    assert_eq!(q_http.session_id.as_deref(), Some("sess2"));
    assert!(q_http.dynamic_clean);
    assert_eq!(q_http.tag.as_deref(), Some("unmetered"));

    let b64_id_upper = base64_encode(b"ID-host.example:443:u1:secret");
    let q_http_id = extract_proxy_query_from_headers(&format!(
        "CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: Basic {b64_id_upper}\r\n\r\n"
    ));
    assert_eq!(
        q_http_id.preferred_id.as_deref(),
        Some("host.example:443:u1")
    );
}
