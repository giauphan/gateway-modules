//! 128-Bit IPv6 SSRF Matrix, 4 KB PQ TLS 1.3 `ClientHello` SNI & SQLite WAL `Immediate` Suite (`v1.74.0`).
//!
//! Covers:
//! - `T3`: 25-vector 128-bit IPv6/IPv4 SSRF matrix (`64:ff9b:1::/48` Local-Use NAT64, `2002::/16` 6to4,
//!   `2001:0000::/32` Teredo server & inverted-client IPv4, SIIT `::ffff:0:a.b.c.d`, AWS/GCP IMDS).
//! - `T4`: 4 KB 4-record Post-Quantum TLS 1.3 `ClientHello` SNI defragmentation without MITM.
//! - `T6`: 6-connection × 25-op concurrent SQLite WAL `TransactionBehavior::Immediate` stress test
//!   across `save_proxies`, `save_proxy_health`, `save_rules`, and `save_request_logs` with
//!   `PRAGMA integrity_check = ok`.

use proxy_guard::domain::{
    PatternType, RequestLogEntry, Rule, RuleAction, RuleCategory, UpstreamProxy,
};
use proxy_guard::ports::{MetricsStoragePort, ProxyPoolStoragePort, RuleRepositoryPort};
use proxy_guard::proxy_server::utils::{extract_tls_client_hello_sni, is_private_or_restricted};
use proxy_guard::storage::GatewaySqliteStorage;
use rusqlite::Connection;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::thread;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path =
            std::env::temp_dir().join(format!("pg_v1740_{tag}_{}_{nanos}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(path.join(".state")).expect("mkdir temp");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn test_v1740_t3_t4_25_vector_128bit_ssrf_matrix_and_4kb_pq_tls_sni_peek() {
    let blocked_vectors = [
        "127.0.0.1",
        "0.0.0.0",
        "10.0.0.1",
        "100.64.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.168.1.1",
        "198.18.0.1",
        "240.0.0.1",
        "::1",
        "::",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:0:127.0.0.1",
        "::ffff:0:10.0.0.1",
        "64:ff9b::127.0.0.1",
        "64:ff9b::169.254.169.254",
        "64:ff9b:1::93.184.216.34",
        "64:ff9b:1:ffff::1.1.1.1",
        "2002:7f00:0001::1",
        "2002:a9fe:a9fe::1",
        "2001:0000:7f00:0001:0000:0000:ffff:ffff",
        "2001:0000:0808:0808:0000:0000:80ff:fffe",
        "2001:0000:0101:0101:0000:0000:5601:5601",
        "fd00:ec2::254",
    ];
    for raw in blocked_vectors {
        let ip: IpAddr = raw.parse().unwrap_or_else(|e| panic!("parse {raw}: {e}"));
        assert!(
            is_private_or_restricted(&ip),
            "SSRF vector {raw} MUST be restricted"
        );
    }

    for public_raw in [
        "93.184.216.34",
        "1.1.1.1",
        "2606:4700:4700::1111",
        "64:ff9b::93.184.216.34",
        "2002:5db8:d822::1",
        "2001:0000:0808:0808:0000:0000:a247:27dd",
    ] {
        let ip: IpAddr = public_raw.parse().unwrap();
        assert!(
            !is_private_or_restricted(&ip),
            "Public IP {public_raw} MUST be allowed"
        );
    }

    let sni = b"api.muse.ai";
    let pq_key_share = vec![0x42u8; 4_100];
    let mut exts = Vec::with_capacity(4_150);
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&(pq_key_share.len() as u16).to_be_bytes());
    exts.extend_from_slice(&pq_key_share);
    let sni_ext_len = (5 + sni.len()) as u16;
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&sni_ext_len.to_be_bytes());
    exts.extend_from_slice(&((3 + sni.len()) as u16).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni);

    let mut ch_body = Vec::with_capacity(44 + exts.len());
    ch_body.extend_from_slice(&[0x03, 0x03]);
    ch_body.extend_from_slice(&[0xAA; 32]);
    ch_body.push(0x00);
    ch_body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    ch_body.extend_from_slice(&[0x01, 0x00]);
    ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(&exts);

    let mut handshake = Vec::with_capacity(4 + ch_body.len());
    handshake.push(0x01);
    let hlen = ch_body.len() as u32;
    handshake.extend_from_slice(&[(hlen >> 16) as u8, (hlen >> 8) as u8, hlen as u8]);
    handshake.extend_from_slice(&ch_body);

    let mut fragmented = Vec::new();
    for chunk in handshake.chunks(1_050) {
        fragmented.extend_from_slice(&[0x16, 0x03, 0x01]);
        fragmented.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        fragmented.extend_from_slice(chunk);
    }
    assert!(fragmented.len() > 4_000);
    assert_eq!(
        extract_tls_client_hello_sni(&fragmented).as_deref(),
        Some("api.muse.ai")
    );
}

#[test]
fn test_v1740_t6_concurrent_6_connection_sqlite_wal_immediate_stress_zero_busy_and_integrity_ok() {
    let dir = TempDirGuard::new("t6_wal_immediate");
    let db_path = dir.path.join("gateway.db");
    let _seed = GatewaySqliteStorage::open(&db_path, &dir.path).expect("init gateway.db");

    let barrier = Arc::new(Barrier::new(6));
    let mut handles = Vec::with_capacity(6);
    for worker in 0..6usize {
        let db_cl = db_path.clone();
        let base_cl = dir.path.clone();
        let bar_cl = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let store = GatewaySqliteStorage::open(&db_cl, &base_cl).expect("open worker sqlite");
            bar_cl.wait();
            for step in 0..25usize {
                let px = UpstreamProxy::parse(
                    &format!(
                        "http://u{worker}:pw@127.0.0.1:{}",
                        20_000 + worker * 30 + step
                    ),
                    Some(&format!("w{worker}-s{step}")),
                    Some("US"),
                    Some(vec!["static_ip".to_string()]),
                )
                .expect("parse proxy");
                store
                    .save_proxies(std::slice::from_ref(&px))
                    .expect("save_proxies Immediate");
                store
                    .save_proxy_health(&[px])
                    .expect("save_proxy_health Immediate");

                let rule = Rule::new(
                    format!("custom_w{worker}_s{step}"),
                    format!("Rule {worker}-{step}"),
                    RuleCategory::Custom,
                    PatternType::DomainSuffix,
                    format!("ads-{worker}-{step}.example.com"),
                    RuleAction::Block403,
                    100,
                    "WAL Immediate stress rule",
                );
                store.save_rules(&[rule]).expect("save_rules Immediate");

                let log = RequestLogEntry {
                    id: format!("log-{worker}-{step}"),
                    timestamp: "2026-12-19T11:30:00Z".to_string(),
                    method: "CONNECT".to_string(),
                    url: format!("https://ads-{worker}-{step}.example.com:443/"),
                    host: format!("ads-{worker}-{step}.example.com"),
                    action: "Block403".to_string(),
                    category: "Custom".to_string(),
                    reason: "wal_stress".to_string(),
                    bytes_saved: 4096,
                    client_ip: Some("127.0.0.1".to_string()),
                    upstream_proxy: None,
                };
                store
                    .save_request_logs(&[log])
                    .expect("save_request_logs Immediate");
            }
        }));
    }
    for h in handles {
        h.join().expect(
            "SQLite WAL Immediate worker thread must complete with zero SQLITE_BUSY errors",
        );
    }

    let verify_conn = Connection::open(&db_path).expect("open verify conn");
    let integrity: String = verify_conn
        .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
        .expect("run PRAGMA integrity_check");
    assert_eq!(integrity, "ok");
}
