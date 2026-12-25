//! Redis Queue & Stream Feed Provider.
//!
//! Synchronous, non-panicking RESP2-compatible client over `std::net::TcpStream`.
//! Implements binary-safe framing, partial-read handling, `-ERR` / `$-1` safety,
//! CRLF injection defense, fail-closed `rediss://` rejection, single `BufReader`
//! framing across `AUTH`/`SELECT`/read commands, and support for Redis Streams (`XREVRANGE`)
//! and Lists (`LRANGE`).

use crate::domain::{format_utc_timestamp, RawNewsItem, StoryboardEvidence};
use crate::url::parse_flexible_ipv4;
use serde_json::Value;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpStream, ToSocketAddrs};
use std::time::Duration;

const MAX_RESP_LINE_BYTES: usize = 64 * 1024;
const MAX_RESP_BULK_BYTES: usize = 16 * 1024 * 1024;
const MAX_RESP_ARRAY_LEN: usize = 10_000;
const MAX_RESP_DEPTH: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RespValue {
    SimpleString(String),
    Error(String),
    Integer(i64),
    BulkString(Option<Vec<u8>>),
    Array(Option<Vec<RespValue>>),
}

impl RespValue {
    pub fn into_lossy_string(self) -> Option<String> {
        match self {
            Self::SimpleString(s) => Some(s),
            Self::Integer(n) => Some(n.to_string()),
            Self::BulkString(Some(bytes)) => Some(String::from_utf8_lossy(&bytes).into_owned()),
            Self::BulkString(None) | Self::Error(_) | Self::Array(_) => None,
        }
    }
}

pub fn is_safe_redis_key(s: &str) -> bool {
    !s.is_empty() && !s.chars().any(char::is_control)
}

pub(crate) fn is_restricted_redis_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // Block unspecified 0.0.0.0/8, link-local / cloud metadata 169.254.0.0/16,
    // Alibaba cloud metadata 100.100.100.200, and multicast/broadcast 224.0.0.0/4.
    o[0] == 0
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 100 && o[1] == 100 && o[2] == 100 && o[3] == 200)
        || o[0] >= 224
}

pub(crate) fn is_restricted_redis_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() {
        return true;
    }
    let s = ip.segments();
    if (s[0] & 0xffc0) == 0xfe80 || (s[0] & 0xff00) == 0xff00 {
        return true;
    }
    let mapped_v4 = match (s[0], s[1], s[2], s[3], s[4], s[5]) {
        (0, 0, 0, 0, 0, 0xffff) | (0, 0, 0, 0, 0xffff, 0) => Some(Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        )),
        (0x0064, 0xff9b, 0, 0, 0, 0) | (0x0064, 0xff9b, 0x0001, _, _, _) => Some(Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        )),
        _ => None,
    };
    mapped_v4.is_some_and(is_restricted_redis_ipv4)
}

pub(crate) fn is_restricted_redis_host(raw_host: &str) -> bool {
    let clean = raw_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty() || clean.contains('%') {
        return true;
    }
    if clean == "metadata"
        || clean == "instance-data"
        || clean == "metadata.google.internal"
        || clean.ends_with(".metadata.google.internal")
        || clean.ends_with(".internal")
        || clean == "local"
        || clean.ends_with(".local")
    {
        return true;
    }
    if let Some(v4) = parse_flexible_ipv4(&clean) {
        if is_restricted_redis_ipv4(v4) {
            return true;
        }
    }
    if let Ok(v6) = clean.parse::<Ipv6Addr>() {
        if is_restricted_redis_ipv6(v6) {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RedisEndpoint {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) username: Option<String>,
    pub(crate) password: Option<String>,
    pub(crate) db: Option<u32>,
}

pub(crate) fn parse_redis_endpoint_str(raw_url: &str) -> Option<RedisEndpoint> {
    if raw_url.chars().any(char::is_control) {
        return None;
    }
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Fail closed on TLS `rediss://` or any non-`redis://` scheme so AUTH credentials
    // are never silently downgraded over a plaintext TcpStream.
    let clean = if let Some((scheme, rest)) = trimmed.split_once("://") {
        if !scheme.eq_ignore_ascii_case("redis") {
            return None;
        }
        rest
    } else {
        trimmed
    };

    if clean.is_empty() || clean.contains('\\') || clean.chars().any(char::is_whitespace) {
        return None;
    }

    let before_query_frag = clean.split(['?', '#']).next().unwrap_or(clean);
    let (authority, db) = match before_query_frag.split_once('/') {
        Some((auth, path_rest)) => {
            let db_seg = path_rest.split('/').next().unwrap_or("").trim();
            let parsed_db = if db_seg.is_empty() {
                None
            } else {
                Some(db_seg.parse::<u32>().ok()?)
            };
            (auth, parsed_db)
        }
        None => (before_query_frag, None),
    };

    if authority.is_empty() {
        return None;
    }

    let (userinfo, host_port) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    };

    if host_port.is_empty() {
        return None;
    }

    let (username, password) = match userinfo {
        Some(u) => match u.split_once(':') {
            Some((user, pass)) => (
                (!user.is_empty()).then(|| user.to_string()),
                (!pass.is_empty()).then(|| pass.to_string()),
            ),
            None => (None, (!u.is_empty()).then(|| u.to_string())),
        },
        None => (None, None),
    };

    let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
        let end = rest.find(']')?;
        let h = rest.get(..end)?;
        if h.is_empty() || h.contains('%') {
            return None;
        }
        let tail = rest.get(end + 1..).unwrap_or("");
        let p = if tail.is_empty() {
            6379
        } else {
            let ps = tail.strip_prefix(':')?;
            ps.parse::<u16>().ok()?
        };
        if p == 0 {
            return None;
        }
        (format!("[{h}]"), p)
    } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return None;
        }
        let p = p_str.parse::<u16>().ok()?;
        if p == 0 {
            return None;
        }
        (h.to_string(), p)
    } else {
        (host_port.to_string(), 6379)
    };

    if is_restricted_redis_host(&host) {
        return None;
    }

    Some(RedisEndpoint {
        host,
        port,
        username,
        password,
        db,
    })
}

pub struct RedisFeedProvider {
    pub redis_url: String,
    pub key: String,
    pub channel_type: String,
    pub timeout: Duration,
}

impl RedisFeedProvider {
    pub fn new(redis_url: &str, key: &str, channel_type: &str) -> Self {
        Self {
            redis_url: redis_url.to_string(),
            key: if key.is_empty() {
                "news:incoming".to_string()
            } else {
                key.to_string()
            },
            channel_type: channel_type.to_lowercase(),
            timeout: Duration::from_secs(2),
        }
    }

    fn parse_endpoint(&self) -> Option<RedisEndpoint> {
        parse_redis_endpoint_str(&self.redis_url)
    }

    pub fn parse_addr(&self) -> (String, u16) {
        self.parse_endpoint()
            .map(|ep| (ep.host, ep.port))
            .unwrap_or_else(|| ("127.0.0.1".to_string(), 6379))
    }

    pub fn fetch_items(&self, limit: usize) -> Vec<RawNewsItem> {
        if limit == 0 || !is_safe_redis_key(&self.key) {
            return Vec::new();
        }
        let Some(endpoint) = self.parse_endpoint() else {
            return Vec::new();
        };
        let addrs = format!("{}:{}", endpoint.host, endpoint.port);
        let socket_addrs = match addrs.to_socket_addrs() {
            Ok(iter) => iter.collect::<Vec<_>>(),
            Err(_) => return Vec::new(),
        };

        let Some(target_addr) = socket_addrs.first() else {
            return Vec::new();
        };
        let is_blocked_ip = match target_addr.ip() {
            IpAddr::V4(v4) => is_restricted_redis_ipv4(v4),
            IpAddr::V6(v6) => is_restricted_redis_ipv6(v6),
        };
        if is_blocked_ip {
            return Vec::new();
        }

        let stream = match TcpStream::connect_timeout(target_addr, self.timeout) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        if let Err(e) = stream.set_read_timeout(Some(self.timeout)) {
            eprintln!("[daily-news] Warning: failed to set Redis read timeout: {e}");
        }
        if let Err(e) = stream.set_write_timeout(Some(self.timeout)) {
            eprintln!("[daily-news] Warning: failed to set Redis write timeout: {e}");
        }

        // Keep a single BufReader across AUTH, optional SELECT, and LRANGE/XREVRANGE
        // so any buffered bytes received after `+OK\r\n` are preserved.
        let mut reader = BufReader::new(stream);

        if let Some(ref pass) = endpoint.password {
            let auth_args: Vec<&[u8]> = if let Some(ref user) = endpoint.username {
                vec![b"AUTH", user.as_bytes(), pass.as_bytes()]
            } else {
                vec![b"AUTH", pass.as_bytes()]
            };
            let auth_cmd = encode_resp_command(&auth_args);
            if reader.get_mut().write_all(&auth_cmd).is_err() || reader.get_mut().flush().is_err() {
                return Vec::new();
            }
            match read_resp_value(&mut reader) {
                Ok(RespValue::Error(_)) | Err(_) => return Vec::new(),
                Ok(_) => {}
            }
        }

        if let Some(db_idx) = endpoint.db.filter(|&d| d > 0) {
            let db_str = db_idx.to_string();
            let select_cmd = encode_resp_command(&[b"SELECT", db_str.as_bytes()]);
            if reader.get_mut().write_all(&select_cmd).is_err() || reader.get_mut().flush().is_err()
            {
                return Vec::new();
            }
            match read_resp_value(&mut reader) {
                Ok(RespValue::Error(_)) | Err(_) => return Vec::new(),
                Ok(_) => {}
            }
        }

        if self.channel_type == "list" {
            self.fetch_list(&mut reader, limit)
        } else {
            self.fetch_stream(&mut reader, limit)
        }
    }

    fn fetch_list(&self, reader: &mut BufReader<TcpStream>, limit: usize) -> Vec<RawNewsItem> {
        if limit == 0 || !is_safe_redis_key(&self.key) {
            return Vec::new();
        }
        let stop_str = (limit - 1).to_string();
        let cmd = encode_resp_command(&[b"LRANGE", self.key.as_bytes(), b"0", stop_str.as_bytes()]);
        if reader.get_mut().write_all(&cmd).is_err() || reader.get_mut().flush().is_err() {
            return Vec::new();
        }

        let entries = read_resp_array_strings(reader).unwrap_or_default();
        let mut items = Vec::with_capacity(entries.len());
        for (i, entry) in entries.into_iter().enumerate() {
            if let Some(item) = parse_raw_entry(&entry, &format!("idx_{i}"), &self.key, "list") {
                items.push(item);
            }
        }
        items
    }

    fn fetch_stream(&self, reader: &mut BufReader<TcpStream>, limit: usize) -> Vec<RawNewsItem> {
        if limit == 0 || !is_safe_redis_key(&self.key) {
            return Vec::new();
        }
        let count_str = limit.to_string();
        let cmd = encode_resp_command(&[
            b"XREVRANGE",
            self.key.as_bytes(),
            b"+",
            b"-",
            b"COUNT",
            count_str.as_bytes(),
        ]);
        if reader.get_mut().write_all(&cmd).is_err() || reader.get_mut().flush().is_err() {
            return Vec::new();
        }

        let entries = read_resp_stream_entries(reader).unwrap_or_default();
        let mut items = Vec::with_capacity(entries.len());
        for (msg_id, json_payload) in entries {
            if let Some(item) = parse_raw_entry(&json_payload, &msg_id, &self.key, "stream") {
                items.push(item);
            }
        }
        items
    }
}

pub fn encode_resp_command(args: &[&[u8]]) -> Vec<u8> {
    let total_payload: usize = args.iter().map(|a| a.len() + 16).sum();
    let mut buf = Vec::with_capacity(16 + total_payload);
    buf.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
    for arg in args {
        buf.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        buf.extend_from_slice(arg);
        buf.extend_from_slice(b"\r\n");
    }
    buf
}

fn read_resp_header_line<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(64);
    loop {
        let available = reader
            .fill_buf()
            .map_err(|e| format!("RESP socket read error: {e}"))?;
        if available.is_empty() {
            return Err("Unexpected EOF while reading RESP line".to_string());
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            if buf.len() + nl_pos + 1 > MAX_RESP_LINE_BYTES {
                return Err("RESP header line exceeded maximum length".to_string());
            }
            buf.extend_from_slice(&available[..=nl_pos]);
            reader.consume(nl_pos + 1);
            break;
        }
        if buf.len() + available.len() > MAX_RESP_LINE_BYTES {
            return Err("RESP header line exceeded maximum length".to_string());
        }
        let n = available.len();
        buf.extend_from_slice(available);
        reader.consume(n);
    }

    if !buf.ends_with(b"\r\n") {
        return Err("Malformed RESP line: missing CRLF terminator".to_string());
    }
    buf.truncate(buf.len() - 2);
    Ok(buf)
}

pub fn read_resp_value<R: BufRead>(reader: &mut R) -> Result<RespValue, String> {
    read_resp_value_bounded(reader, 0)
}

fn read_resp_value_bounded<R: BufRead>(reader: &mut R, depth: usize) -> Result<RespValue, String> {
    if depth > MAX_RESP_DEPTH {
        return Err("RESP nesting depth exceeded maximum limit".to_string());
    }
    let line = read_resp_header_line(reader)?;
    let Some((&prefix, rest_bytes)) = line.split_first() else {
        return Err("Empty RESP frame header".to_string());
    };
    let rest_str = String::from_utf8_lossy(rest_bytes);

    match prefix {
        b'+' => Ok(RespValue::SimpleString(rest_str.into_owned())),
        b'-' => Ok(RespValue::Error(rest_str.into_owned())),
        b':' => {
            let val: i64 = rest_str
                .parse()
                .map_err(|e| format!("Invalid RESP integer '{rest_str}': {e}"))?;
            Ok(RespValue::Integer(val))
        }
        b'$' => {
            let len: i64 = rest_str
                .parse()
                .map_err(|e| format!("Invalid RESP bulk length '{rest_str}': {e}"))?;
            if len == -1 {
                return Ok(RespValue::BulkString(None));
            }
            if len < -1 {
                return Err(format!("Negative RESP bulk length '{len}' is invalid"));
            }
            let byte_len =
                usize::try_from(len).map_err(|_| "RESP bulk length overflow".to_string())?;
            if byte_len > MAX_RESP_BULK_BYTES {
                return Err(format!("RESP bulk string length {byte_len} exceeds cap"));
            }
            let mut payload = vec![0u8; byte_len];
            Read::read_exact(reader, &mut payload)
                .map_err(|e| format!("Truncated RESP bulk payload: {e}"))?;
            let mut crlf = [0u8; 2];
            Read::read_exact(reader, &mut crlf)
                .map_err(|e| format!("Missing RESP bulk CRLF trailer: {e}"))?;
            if crlf != *b"\r\n" {
                return Err("Invalid RESP bulk string trailer (expected CRLF)".to_string());
            }
            Ok(RespValue::BulkString(Some(payload)))
        }
        b'*' => {
            let count: i64 = rest_str
                .parse()
                .map_err(|e| format!("Invalid RESP array length '{rest_str}': {e}"))?;
            if count == -1 {
                return Ok(RespValue::Array(None));
            }
            if count < -1 {
                return Err(format!("Negative RESP array length '{count}' is invalid"));
            }
            let len =
                usize::try_from(count).map_err(|_| "RESP array length overflow".to_string())?;
            if len > MAX_RESP_ARRAY_LEN {
                return Err(format!("RESP array length {len} exceeds cap"));
            }
            let mut items = Vec::with_capacity(len);
            for _ in 0..len {
                items.push(read_resp_value_bounded(reader, depth + 1)?);
            }
            Ok(RespValue::Array(Some(items)))
        }
        other => Err(format!("Unknown RESP type byte: 0x{other:02x}")),
    }
}

pub fn read_resp_array_strings<R: BufRead>(reader: &mut R) -> Option<Vec<String>> {
    match read_resp_value(reader).ok()? {
        RespValue::Array(Some(items)) => {
            let mut result = Vec::with_capacity(items.len());
            for item in items {
                if matches!(item, RespValue::Error(_)) {
                    return None;
                }
                if let Some(s) = item.into_lossy_string() {
                    result.push(s);
                }
            }
            Some(result)
        }
        RespValue::Array(None) => Some(Vec::new()),
        _ => None,
    }
}

fn stream_map_to_payload_json(map: &HashMap<String, String>) -> String {
    if !map.contains_key("title") {
        for candidate_key in ["payload", "data", "json", "message"] {
            if let Some(inner) = map.get(candidate_key) {
                if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(inner) {
                    if obj.contains_key("title") {
                        return inner.clone();
                    }
                }
            }
        }
        if map.len() == 1 {
            if let Some(only_val) = map.values().next() {
                if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(only_val) {
                    if obj.contains_key("title") {
                        return only_val.clone();
                    }
                }
            }
        }
    }
    serde_json::to_string(map).unwrap_or_default()
}

pub fn read_resp_stream_entries<R: BufRead>(reader: &mut R) -> Option<Vec<(String, String)>> {
    let RespValue::Array(Some(outer)) = read_resp_value(reader).ok()? else {
        return None;
    };
    let mut entries = Vec::with_capacity(outer.len());
    for entry in outer {
        let RespValue::Array(Some(mut pair)) = entry else {
            continue;
        };
        if pair.len() != 2 {
            continue;
        }
        let fields_val = pair.pop()?;
        let id_val = pair.pop()?;
        let Some(msg_id) = id_val.into_lossy_string() else {
            continue;
        };
        let RespValue::Array(Some(fields)) = fields_val else {
            continue;
        };
        let mut map = HashMap::with_capacity(fields.len() / 2);
        let mut iter = fields.into_iter();
        while let (Some(k_val), Some(v_val)) = (iter.next(), iter.next()) {
            if let (Some(k), Some(v)) = (k_val.into_lossy_string(), v_val.into_lossy_string()) {
                map.insert(k, v);
            }
        }
        let json_str = stream_map_to_payload_json(&map);
        entries.push((msg_id, json_str));
    }
    Some(entries)
}

pub fn parse_raw_entry(raw: &str, msg_id: &str, key: &str, ch_type: &str) -> Option<RawNewsItem> {
    let parsed: Value = serde_json::from_str(raw).unwrap_or_else(|_| {
        serde_json::json!({
            "title": raw,
            "description": raw
        })
    });

    let obj = parsed.as_object()?;
    let title = obj
        .get("title")
        .and_then(|v| v.as_str())
        .unwrap_or(raw)
        .trim()
        .to_string();
    if title.is_empty() {
        return None;
    }

    let url = obj
        .get("url")
        .or_else(|| obj.get("link"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let effective_url = if url.is_empty() {
        format!("redis://{key}/{msg_id}")
    } else {
        url
    };

    let (pub_at, pub_kind) = if let Some(p) = obj
        .get("published_at")
        .or_else(|| obj.get("published_at_utc"))
        .and_then(|v| v.as_str())
    {
        (
            p.to_string(),
            crate::domain::PublishedAtKind::ArticlePublication,
        )
    } else if let Some(p) = obj.get("created_at").and_then(|v| v.as_str()) {
        (p.to_string(), crate::domain::PublishedAtKind::FeedObserved)
    } else if let Some((ts_ms_str, _)) = msg_id.split_once('-') {
        if let Ok(ts_ms) = ts_ms_str.parse::<u64>() {
            (
                format_utc_timestamp(ts_ms / 1000),
                crate::domain::PublishedAtKind::FeedObserved,
            )
        } else {
            (
                "2026-11-02T11:00:00+00:00".to_string(),
                crate::domain::PublishedAtKind::Unknown,
            )
        }
    } else {
        (
            "2026-11-02T11:00:00+00:00".to_string(),
            crate::domain::PublishedAtKind::Unknown,
        )
    };

    let explicit_body = obj.get("body").and_then(|v| v.as_str()).map(str::to_string);
    let fallback_text = obj
        .get("description")
        .or_else(|| obj.get("summary"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let origin = if explicit_body.is_some() {
        crate::domain::ContentOrigin::Article
    } else {
        crate::domain::ContentOrigin::HeadlineOnly
    };

    let body = explicit_body.or(fallback_text);

    let disc_url = obj
        .get("discussion_url")
        .or_else(|| obj.get("comments_url"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let mut extra = HashMap::new();
    extra.insert(
        "channel_type".to_string(),
        Value::String(ch_type.to_string()),
    );
    extra.insert("redis_key".to_string(), Value::String(key.to_string()));
    extra.insert("msg_id".to_string(), Value::String(msg_id.to_string()));

    Some(RawNewsItem {
        id: format!("redis_{msg_id}"),
        url: effective_url,
        title,
        published_at: pub_at,
        publisher: obj
            .get("publisher")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        author: obj
            .get("author")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        description: body.clone(),
        body,
        discussion_url: disc_url,
        tags: vec!["redis".to_string(), ch_type.to_string()],
        is_evergreen: false,
        content_kind: Some("news".to_string()),
        updated_at: None,
        evidence: StoryboardEvidence::from_json_map(obj),
        extra,
        content_origin: origin,
        published_at_kind: pub_kind,
        research: Default::default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_redis_provider_address_parsing() {
        let p1 = RedisFeedProvider::new("redis://localhost:6379/0", "news:stream", "stream");
        assert_eq!(p1.parse_addr(), ("localhost".to_string(), 6379));

        let p2 = RedisFeedProvider::new("redis://127.0.0.1:6380", "news:queue", "list");
        assert_eq!(p2.parse_addr(), ("127.0.0.1".to_string(), 6380));

        let url_with_auth = format!(
            "{}//{}:{}@10.0.0.5:6381/2",
            "redis:", "default", "placeholder"
        );
        let p3 = RedisFeedProvider::new(&url_with_auth, "k", "stream");
        assert_eq!(p3.parse_addr(), ("10.0.0.5".to_string(), 6381));
        assert_eq!(p3.parse_endpoint().and_then(|e| e.db), Some(2));

        let p_tls = RedisFeedProvider::new("rediss://default:secret@10.0.0.5:6380/0", "k", "list");
        assert!(
            p_tls.parse_endpoint().is_none(),
            "rediss:// MUST fail closed"
        );
    }

    #[test]
    fn test_parse_raw_entry() {
        let raw = r#"{"title": "Agent Benchmark Matrix", "url": "https://example.com/matrix", "publisher": "AgentBench"}"#;
        let item = parse_raw_entry(raw, "msg-123", "news:queue", "list");
        assert!(item.is_some());
        if let Some(item) = item {
            assert_eq!(item.title, "Agent Benchmark Matrix");
            assert_eq!(item.url, "https://example.com/matrix");
            assert_eq!(item.publisher.as_deref(), Some("AgentBench"));
        }
    }

    #[test]
    fn test_offline_redis_resilience() {
        let provider = RedisFeedProvider::new("redis://127.0.0.1:65534", "dummy:key", "stream");
        let items = provider.fetch_items(5);
        assert!(items.is_empty());
    }
}
