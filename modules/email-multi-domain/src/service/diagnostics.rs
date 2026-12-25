//! Domain Diagnostics: Pure-Rust RFC 1035 DNS (`MX` / `A`) Verifier & Loopback ESMTP/OTP Self-Test.

use crate::domain::{
    now_epoch_ms, DnsRecordGuide, DomainError, DomainName, EmailAddress, MailHubConfig,
    MAX_STDIO_WAIT_SECS,
};
use crate::ports::{DeleteTarget, OtpLookupQuery};
use crate::service::EmailMultiDomainService;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

const QTYPE_A: u16 = 1;
const QTYPE_MX: u16 = 15;
const PUBLIC_RESOLVERS: &[([u8; 4], u16)] = &[([1, 1, 1, 1], 53), ([8, 8, 8, 8], 53)];

#[derive(Debug, Clone)]
struct ResolvedMx {
    priority: u16,
    exchange: String,
    ipv4: Vec<String>,
}

/// Runs a 3-stage diagnostic (`allowlist`, `dns`, `smtp_otp_roundtrip`) for `raw_domain`.
///
/// # Errors
/// Returns `DomainError` if `raw_domain` is invalid or underlying storage access fails.
pub fn run_domain_self_test(
    service: &EmailMultiDomainService,
    raw_domain: &str,
    cleanup: bool,
    resolver_override: Option<SocketAddr>,
) -> Result<Value, DomainError> {
    let dom = DomainName::parse(raw_domain)?;
    let cfg = service.get_config()?;
    let reg_state = service.domain_registration_state(&dom)?;
    let accepted = service.is_rcpt_domain_accepted(&dom)?;
    let guide = DnsRecordGuide::for_domain(dom.as_str(), &cfg.smtp_hostname, &cfg.public_server_ip);

    let allow_step = build_allowlist_step(reg_state, accepted, cfg.strict_domain_allowlist);
    let (dns_ok, dns_step) = evaluate_dns_step(dom.as_str(), &cfg, &guide, resolver_override);
    let (rt_ok, rt_step) = execute_otp_roundtrip(service, &dom, &cfg, accepted, cleanup)?;

    Ok(json!({
        "ok": accepted && rt_ok,
        "ready_for_internet_mail": accepted && rt_ok && dns_ok,
        "domain": dom.as_str(),
        "dns_ok": dns_ok,
        "pipeline_ok": rt_ok,
        "allowlist_ok": accepted,
        "dns": guide,
        "steps": [allow_step, dns_step, rt_step],
        "timestamp": now_epoch_ms(),
    }))
}

fn build_allowlist_step(reg_state: Option<bool>, accepted: bool, strict: bool) -> Value {
    let detail = match (reg_state, strict) {
        (Some(true), _) => "Domain is registered and enabled in gateway.db".to_string(),
        (Some(false), _) => {
            "Domain is explicitly disabled; enable it via POST /domains".to_string()
        }
        (None, true) => {
            "Domain is not registered and strict_domain_allowlist=true will reject RCPT TO"
                .to_string()
        }
        (None, false) => {
            "Domain not pre-registered, but accepted because strict_domain_allowlist=false"
                .to_string()
        }
    };
    json!({
        "step": "allowlist_check",
        "label": "1. Allowlist & Database Registration",
        "ok": accepted,
        "status": if accepted { "pass" } else { "fail" },
        "registered": reg_state.is_some(),
        "enabled": reg_state == Some(true),
        "strict_domain_allowlist": strict,
        "detail": detail,
    })
}

fn make_dns_step_json(
    ok: bool,
    status: &str,
    expected_mx: &str,
    expected_ip: &str,
    mx_records: &[Value],
    detail: &str,
) -> Value {
    json!({
        "step": "dns_check",
        "label": "2. Public DNS MX & A Records",
        "ok": ok,
        "status": status,
        "expected_mx_host": expected_mx,
        "expected_ip": expected_ip,
        "mx_records": mx_records,
        "detail": detail,
    })
}

fn evaluate_dns_step(
    domain: &str,
    cfg: &MailHubConfig,
    guide: &DnsRecordGuide,
    resolver_override: Option<SocketAddr>,
) -> (bool, Value) {
    let resolvers = build_resolver_list(resolver_override);
    let mx_pairs = match query_dns_mx_any(domain, &resolvers) {
        Ok(list) => list,
        Err(err) => {
            return (
                false,
                make_dns_step_json(
                    false,
                    "warn",
                    &guide.mx_host,
                    &cfg.public_server_ip,
                    &[],
                    &format!("DNS lookup skipped/unreachable: {err}"),
                ),
            );
        }
    };

    if mx_pairs.is_empty() {
        return (
            false,
            make_dns_step_json(
                false,
                "fail",
                &guide.mx_host,
                &cfg.public_server_ip,
                &[],
                &format!(
                    "No MX record found for '{domain}' (expected MX -> {})",
                    guide.mx_host
                ),
            ),
        );
    }

    let resolved: Vec<ResolvedMx> = mx_pairs
        .into_iter()
        .take(4)
        .map(|(prio, exch)| {
            let ips = query_dns_a_any(&exch, &resolvers).unwrap_or_default();
            ResolvedMx {
                priority: prio,
                exchange: exch,
                ipv4: ips,
            }
        })
        .collect();

    score_resolved_mx(domain, cfg, guide, &resolved)
}

fn score_resolved_mx(
    domain: &str,
    cfg: &MailHubConfig,
    guide: &DnsRecordGuide,
    resolved: &[ResolvedMx],
) -> (bool, Value) {
    let expected_ip = cfg.public_server_ip.trim();
    let expected_mx = guide.mx_host.trim_end_matches('.').to_ascii_lowercase();
    let dedicated_mx = format!("mail.{domain}");

    let ip_matched = !expected_ip.is_empty()
        && resolved
            .iter()
            .any(|m| m.ipv4.iter().any(|ip| ip == expected_ip));
    let host_matched = resolved.iter().any(|m| {
        let h = m.exchange.trim_end_matches('.').to_ascii_lowercase();
        h == expected_mx || h == dedicated_mx
    });
    let any_ip_present = resolved.iter().any(|m| !m.ipv4.is_empty());
    let dns_ok = if expected_ip.is_empty() {
        host_matched && any_ip_present
    } else {
        ip_matched
    };

    let summary_items: Vec<String> = resolved
        .iter()
        .map(|m| {
            let ips = if m.ipv4.is_empty() {
                "no A record".to_string()
            } else {
                m.ipv4.join(", ")
            };
            format!("{} {} ({ips})", m.priority, m.exchange)
        })
        .collect();
    let detail = if dns_ok {
        format!("MX verified -> {}", summary_items.join("; "))
    } else if !expected_ip.is_empty() {
        format!(
            "Found MX [{}], but resolved IP does not match configured server IP {expected_ip}",
            summary_items.join("; ")
        )
    } else {
        format!(
            "Found MX [{}]; set Public Server IPv4 in Settings to verify exact IP match",
            summary_items.join("; ")
        )
    };

    let records_json: Vec<Value> = resolved
        .iter()
        .map(|m| {
            json!({
                "priority": m.priority,
                "exchange": m.exchange,
                "ipv4": m.ipv4,
            })
        })
        .collect();

    (
        dns_ok,
        make_dns_step_json(
            dns_ok,
            if dns_ok { "pass" } else { "warn" },
            &guide.mx_host,
            expected_ip,
            &records_json,
            &detail,
        ),
    )
}

fn execute_otp_roundtrip(
    service: &EmailMultiDomainService,
    dom: &DomainName,
    cfg: &MailHubConfig,
    accepted: bool,
    cleanup: bool,
) -> Result<(bool, Value), DomainError> {
    if !accepted {
        return Ok((
            false,
            json!({
                "step": "smtp_otp_roundtrip",
                "label": "3. Live ESMTP & OTP Extraction Self-Test",
                "ok": false,
                "status": "fail",
                "detail": "Skipped OTP probe because domain is rejected by allowlist",
            }),
        ));
    }

    let uuid_bytes = *uuid::Uuid::new_v4().as_bytes();
    let probe_hex = format!(
        "{:02x}{:02x}{:02x}",
        uuid_bytes[0], uuid_bytes[1], uuid_bytes[2]
    );
    let raw_code =
        (u32::from(uuid_bytes[3]) << 16 | u32::from(uuid_bytes[4]) << 8 | u32::from(uuid_bytes[5]))
            % 900_000
            + 100_000;
    let expected_otp = raw_code.to_string();
    let probe_addr = EmailAddress::parse(&format!("_selftest_{probe_hex}@{}", dom.as_str()))?;
    let expected_link = format!("https://{}/verify?selftest={probe_hex}", dom.as_str());
    let raw_mime = format!(
        "From: SelfTest <probe@selftest.local>\r\n\
         To: <{}>\r\n\
         Subject: Self-Test Verification Code\r\n\
         Content-Type: text/plain; charset=UTF-8\r\n\r\n\
         Your verification code is {expected_otp}.\r\n\
         Confirm link: {expected_link}\r\n",
        probe_addr.as_str()
    );

    let t0 = Instant::now();
    let target_port = if service.active_smtp_port() > 0 {
        service.active_smtp_port()
    } else {
        cfg.smtp_port
    };
    let transport = if target_port > 0
        && try_local_esmtp_probe(target_port, probe_addr.as_str(), raw_mime.as_bytes()).is_ok()
    {
        format!("esmtp_tcp:{target_port}")
    } else {
        service.ingest_raw_mime(
            std::slice::from_ref(&probe_addr),
            "probe@selftest.local",
            raw_mime.as_bytes(),
            "selftest",
        )?;
        "internal_mime_pipeline".to_string()
    };

    let found = service.wait_for_otp(
        &OtpLookupQuery {
            recipient: Some(probe_addr.clone()),
            domain: None,
            unread_only: true,
            consume: true,
            since_ms: 0,
            sender_filter: None,
            wait_secs: 2,
        },
        MAX_STDIO_WAIT_SECS,
    )?;
    let elapsed_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(0);

    let cleaned = if cleanup {
        service.delete_emails(&DeleteTarget::ByRecipient(probe_addr.clone()))?
    } else {
        0
    };

    let matched = found.as_ref().is_some_and(|m| {
        m.otp.as_deref() == Some(expected_otp.as_str())
            && m.verify_link.as_deref() == Some(expected_link.as_str())
    });
    let detail = if matched {
        format!(
            "Delivered via {transport} in {elapsed_ms} ms — OTP {expected_otp} & verify_link extracted (cleaned={cleaned})"
        )
    } else {
        format!(
            "Probe sent via {transport}, but OTP extraction did not match expected {expected_otp}"
        )
    };

    Ok((
        matched,
        json!({
            "step": "smtp_otp_roundtrip",
            "label": "3. Live ESMTP & OTP Extraction Self-Test",
            "ok": matched,
            "status": if matched { "pass" } else { "fail" },
            "transport": transport,
            "probe_recipient": probe_addr.as_str(),
            "expected_otp": expected_otp,
            "extracted_otp": found.as_ref().and_then(|m| m.otp.clone()),
            "extracted_verify_link": found.as_ref().and_then(|m| m.verify_link.clone()),
            "latency_ms": elapsed_ms,
            "cleaned": cleaned,
            "detail": detail,
        }),
    ))
}

fn try_local_esmtp_probe(port: u16, recipient: &str, raw_mime: &[u8]) -> Result<(), String> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(800))
        .map_err(|e| format!("connect 127.0.0.1:{port} failed: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_millis(1500)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_millis(1500)))
        .map_err(|e| e.to_string())?;

    let cloned = stream.try_clone().map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(cloned);
    expect_smtp_code(&mut reader, "220")?;

    send_smtp_cmd(&mut stream, &mut reader, "EHLO selftest.local\r\n", "250")?;
    send_smtp_cmd(
        &mut stream,
        &mut reader,
        "MAIL FROM:<probe@selftest.local>\r\n",
        "250",
    )?;
    send_smtp_cmd(
        &mut stream,
        &mut reader,
        &format!("RCPT TO:<{recipient}>\r\n"),
        "250",
    )?;
    send_smtp_cmd(&mut stream, &mut reader, "DATA\r\n", "354")?;
    stream.write_all(raw_mime).map_err(|e| e.to_string())?;
    send_smtp_cmd(&mut stream, &mut reader, "\r\n.\r\n", "250")?;
    if let Err(e) = stream.write_all(b"QUIT\r\n") {
        eprintln!("[email-multi-domain] probe QUIT warning: {e}");
    }
    Ok(())
}

fn send_smtp_cmd(
    writer: &mut TcpStream,
    reader: &mut BufReader<TcpStream>,
    cmd: &str,
    expected_prefix: &str,
) -> Result<(), String> {
    writer
        .write_all(cmd.as_bytes())
        .and_then(|()| writer.flush())
        .map_err(|e| e.to_string())?;
    expect_smtp_code(reader, expected_prefix)
}

fn expect_smtp_code(reader: &mut BufReader<TcpStream>, prefix: &str) -> Result<(), String> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("unexpected EOF from local SMTP listener".to_string());
        }
        if !line.starts_with(prefix) {
            return Err(format!("expected {prefix}, got {}", line.trim()));
        }
        if line.as_bytes().get(3) != Some(&b'-') {
            return Ok(());
        }
    }
}

fn build_resolver_list(override_addr: Option<SocketAddr>) -> Vec<SocketAddr> {
    if let Some(addr) = override_addr {
        vec![addr]
    } else {
        PUBLIC_RESOLVERS
            .iter()
            .map(|&(ip, port)| SocketAddr::from((Ipv4Addr::from(ip), port)))
            .collect()
    }
}

fn query_dns_mx_any(domain: &str, resolvers: &[SocketAddr]) -> Result<Vec<(u16, String)>, String> {
    let mut last_err = "no DNS resolvers configured".to_string();
    for &server in resolvers {
        match send_dns_query(domain, QTYPE_MX, server) {
            Ok(pkt) => {
                let mut pairs = parse_dns_mx_answers(&pkt)?;
                pairs.sort_by_key(|&(prio, _)| prio);
                return Ok(pairs);
            }
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn query_dns_a_any(host: &str, resolvers: &[SocketAddr]) -> Result<Vec<String>, String> {
    let clean = host.trim().trim_end_matches('.');
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    let mut last_err = "no DNS resolvers configured".to_string();
    for &server in resolvers {
        match send_dns_query(clean, QTYPE_A, server) {
            Ok(pkt) => return parse_dns_a_answers(&pkt),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn send_dns_query(name: &str, qtype: u16, server: SocketAddr) -> Result<Vec<u8>, String> {
    let tx_id = u16::from_be_bytes([
        uuid::Uuid::new_v4().as_bytes()[0],
        uuid::Uuid::new_v4().as_bytes()[1],
    ]);
    let packet = encode_dns_query(tx_id, name, qtype)?;
    let bind_addr = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind_addr).map_err(|e| format!("udp bind failed: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_millis(1800)))
        .map_err(|e| e.to_string())?;
    sock.set_write_timeout(Some(Duration::from_millis(1800)))
        .map_err(|e| e.to_string())?;
    sock.send_to(&packet, server)
        .map_err(|e| format!("udp send {server} failed: {e}"))?;

    let mut buf = [0_u8; 1500];
    let (len, _) = sock
        .recv_from(&mut buf)
        .map_err(|e| format!("udp recv {server} failed: {e}"))?;
    if len < 12 || u16::from_be_bytes([buf[0], buf[1]]) != tx_id {
        return Err("DNS response header/txid mismatch".to_string());
    }
    Ok(buf[..len].to_vec())
}

fn encode_dns_query(tx_id: u16, domain: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100_u16.to_be_bytes()); // RD = 1
    pkt.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0_u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0_u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&0_u16.to_be_bytes()); // ARCOUNT

    for label in domain.trim().trim_end_matches('.').split('.') {
        let len = u8::try_from(label.len()).map_err(|_| "DNS label > 255".to_string())?;
        if len == 0 || len > 63 {
            return Err("invalid DNS label length".to_string());
        }
        pkt.push(len);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1_u16.to_be_bytes()); // QCLASS = IN
    Ok(pkt)
}

fn skip_questions(pkt: &[u8], qdcount: u16) -> Result<usize, String> {
    let mut pos = 12_usize;
    for _ in 0..qdcount {
        let (_, next) = decode_dns_name(pkt, pos, 0)?;
        pos = next.saturating_add(4);
        if pos > pkt.len() {
            return Err("truncated DNS question".to_string());
        }
    }
    Ok(pos)
}

fn for_each_dns_answer<F>(pkt: &[u8], mut visit: F) -> Result<(), String>
where
    F: FnMut(u16, usize, usize),
{
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]);
    let an = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut pos = skip_questions(pkt, qd)?;

    for _ in 0..an {
        let (_, after_name) = decode_dns_name(pkt, pos, 0)?;
        if after_name + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[after_name], pkt[after_name + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([
            pkt[after_name + 8],
            pkt[after_name + 9],
        ]));
        let rdata_start = after_name + 10;
        let rdata_end = rdata_start.saturating_add(rdlen);
        if rdata_end > pkt.len() {
            break;
        }
        visit(rtype, rdata_start, rdlen);
        pos = rdata_end;
    }
    Ok(())
}

fn parse_dns_mx_answers(pkt: &[u8]) -> Result<Vec<(u16, String)>, String> {
    let mut out = Vec::new();
    for_each_dns_answer(pkt, |rtype, rdata_start, rdlen| {
        if rtype == QTYPE_MX && rdlen >= 3 {
            let pref = u16::from_be_bytes([pkt[rdata_start], pkt[rdata_start + 1]]);
            if let Ok((exch, _)) = decode_dns_name(pkt, rdata_start + 2, 0) {
                if !exch.is_empty() {
                    out.push((pref, format!("{exch}.")));
                }
            }
        }
    })?;
    Ok(out)
}

fn parse_dns_a_answers(pkt: &[u8]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for_each_dns_answer(pkt, |rtype, rdata_start, rdlen| {
        if rtype == QTYPE_A && rdlen == 4 {
            let ip = Ipv4Addr::new(
                pkt[rdata_start],
                pkt[rdata_start + 1],
                pkt[rdata_start + 2],
                pkt[rdata_start + 3],
            )
            .to_string();
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    })?;
    Ok(out)
}

fn decode_dns_name(pkt: &[u8], start: usize, depth: u8) -> Result<(String, usize), String> {
    if depth > 16 {
        return Err("DNS compression pointer loop".to_string());
    }
    let mut labels = Vec::new();
    let mut pos = start;
    while let Some(&len_byte) = pkt.get(pos) {
        if len_byte == 0 {
            return Ok((labels.join("."), pos + 1));
        }
        if (len_byte & 0xC0) == 0xC0 {
            let Some(&low_byte) = pkt.get(pos + 1) else {
                return Err("truncated DNS pointer".to_string());
            };
            let target = (usize::from(len_byte & 0x3F) << 8) | usize::from(low_byte);
            let (rest, _) = decode_dns_name(pkt, target, depth + 1)?;
            if !rest.is_empty() {
                labels.push(rest);
            }
            return Ok((labels.join("."), pos + 2));
        }
        let seg_len = usize::from(len_byte);
        let seg_end = pos + 1 + seg_len;
        let Some(slice) = pkt.get(pos + 1..seg_end) else {
            return Err("truncated DNS label".to_string());
        };
        labels.push(String::from_utf8_lossy(slice).to_ascii_lowercase());
        pos = seg_end;
    }
    Err("unterminated DNS name".to_string())
}
