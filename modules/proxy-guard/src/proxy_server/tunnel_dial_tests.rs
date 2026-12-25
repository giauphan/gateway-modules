use super::{
    perform_connect_handshake, record_connect_failure, ConnectError, ProxyGuardService,
    ProxyPoolManagementPort, ProxyRotationStrategy, ProxySelectionQuery, UpstreamProxy,
    UpstreamStream,
};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

fn run_mock_connect_handshake(raw_response: &'static [u8]) -> Result<Vec<u8>, ConnectError> {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        let mut req = [0u8; 512];
        let _ = sock.read(&mut req);
        sock.write_all(raw_response).expect("write");
        sock.flush().expect("flush");
    });
    let client = TcpStream::connect(addr).expect("connect");
    let res = perform_connect_handshake(UpstreamStream::Plain(client), "example.com:443", None)
        .map(|(_, leftover)| leftover);
    let _ = handle.join();
    res
}

#[test]
fn test_connect_handshake_consumes_1xx_and_accepts_any_2xx() {
    let leftover = run_mock_connect_handshake(
        b"HTTP/1.1 103 Early Hints\r\nLink: </a.js>\r\n\r\nHTTP/1.1 200 Connection Established\r\n\r\nTLSBYTES",
    )
    .expect("103 then 200 must succeed");
    assert_eq!(leftover, b"TLSBYTES");

    let leftover_204 =
        run_mock_connect_handshake(b"HTTP/1.1 204 No Content\r\n\r\nNEXT").expect("204 ok");
    assert_eq!(leftover_204, b"NEXT");

    let err_407 = run_mock_connect_handshake(
        b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(err_407, Err(ConnectError::Auth407));
}

#[test]
fn test_group_proxy_single_host_failure_quarantines_only_bad_host_and_keeps_group_alive() {
    let tmp = std::env::temp_dir().join(format!(
        "pg_group_failover_test_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let storage = std::sync::Arc::new(crate::storage::FileStorageAdapter::new(&tmp));
    let pool = std::sync::Arc::new(crate::proxy_pool::ProxyPool::new(
        std::sync::Arc::clone(&storage) as std::sync::Arc<_>,
        ProxyRotationStrategy::RoundRobin,
    ));
    let service = ProxyGuardService::new(
        std::sync::Arc::clone(&storage) as std::sync::Arc<_>,
        std::sync::Arc::clone(&storage) as std::sync::Arc<_>,
        pool,
        3.5,
    );
    let group = UpstreamProxy::parse(
        "https://user1:pass1@ch-[001-002].totallyacdn.com:443",
        None,
        None,
        Some(vec!["static_ip".to_string()]),
    )
    .expect("parse totallyacdn range group proxy");
    assert_eq!(group.country.as_deref(), Some("CH"));
    assert_eq!(group.group_size(), 2);
    service
        .add_proxy(group.clone())
        .expect("register group proxy");

    let query = ProxySelectionQuery {
        pool: Some("static_ip".to_string()),
        client_ip: Some("203.0.113.10".to_string()),
        provider: Some("muse".to_string()),
        ..Default::default()
    };
    let failed_host_proxy = group.materialize_host("ch-001.totallyacdn.com");
    assert!(failed_host_proxy.is_group_proxy_member());
    record_connect_failure(&service, &failed_host_proxy, ConnectError::Other, &query);

    let selected = service
        .select_proxy(&query)
        .expect("group proxy must not be blacklisted on single-host failure");
    assert_eq!(selected.host, "ch-002.totallyacdn.com");

    let fallback = service
        .select_fallback(&group.id, &query)
        .expect("same-group failover must pick healthy sibling host");
    assert_eq!(fallback.host, "ch-002.totallyacdn.com");
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn test_totallyacdn_host_country_inference() {
    let cases = [
        ("https://u:p@jp-010.totallyacdn.com:443", Some("JP")),
        ("https://u:p@fr-032.totallyacdn.com:443", Some("FR")),
        ("https://u:p@uk-029.totallyacdn.com:443", Some("GB")),
        ("https://u:p@us-central-160.totallyacdn.com:443", Some("US")),
    ];
    for (url, expected) in cases {
        let p = UpstreamProxy::parse(url, Some("static_ip"), None, None).expect("parse");
        assert_eq!(p.country.as_deref(), expected, "url={url}");
    }
}
