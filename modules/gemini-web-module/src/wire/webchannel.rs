//! WebChannel framing, `batchexecute` (`wrb.fr`) parsing, and `StreamGenerate` decoding.

use crate::domain::ChatReply;
use serde_json::Value;
use std::io::{BufRead, Read};

pub fn for_each_json_array(raw: &str, mut on_array: impl FnMut(&[Value])) {
    let mut idx = 0usize;
    while idx < raw.len() {
        let Some(rel) = raw[idx..].find('[') else {
            break;
        };
        let start = idx + rel;
        let mut stream = serde_json::Deserializer::from_str(&raw[start..]).into_iter::<Value>();
        if let Some(Ok(Value::Array(arr))) = stream.next() {
            on_array(&arr);
            idx = start + stream.byte_offset().max(1);
        } else {
            idx = start + 1;
        }
    }
}

/// Iterates over every `["wrb.fr", "<rpcid>", "<inner_json>", ...]` packet in a `batchexecute` body.
pub fn for_each_wrb_packet(raw: &str, mut on_packet: impl FnMut(&str, Value)) {
    for_each_json_array(raw, |packets| {
        for pkt in packets {
            if pkt.get(0).and_then(Value::as_str) != Some("wrb.fr") {
                continue;
            }
            let Some(rpcid) = pkt.get(1).and_then(Value::as_str) else {
                continue;
            };
            let Some(inner_str) = pkt.get(2).and_then(Value::as_str) else {
                continue;
            };
            if let Ok(parsed) = serde_json::from_str::<Value>(inner_str) {
                on_packet(rpcid, parsed);
            }
        }
    });
}

/// Extracts the first parsed `wrb.fr` inner payload matching `expected_rpcid`.
pub fn extract_wrb_json(raw: &str, expected_rpcid: &str) -> Option<Value> {
    let mut found = None;
    for_each_wrb_packet(raw, |rpcid, inner| {
        if found.is_none() && rpcid == expected_rpcid {
            found = Some(inner);
        }
    });
    found
}

/// Decodes a `BardFrontendService/StreamGenerate` response (`[["wrb.fr", null, "<inner_json>", ...]]`).
pub fn decode_stream_generate_response(raw: &str, model: &str) -> ChatReply {
    let mut conversation_id: Option<String> = None;
    let mut response_id: Option<String> = None;
    let mut candidate_id: Option<String> = None;
    let mut best_text = String::new();

    for_each_json_array(raw, |packets| {
        for pkt in packets {
            if pkt.get(0).and_then(Value::as_str) != Some("wrb.fr") {
                continue;
            }
            let Some(inner_str) = pkt.get(2).and_then(Value::as_str) else {
                continue;
            };
            let Ok(inner) = serde_json::from_str::<Value>(inner_str) else {
                continue;
            };
            if let Some(ids) = inner.get(1).and_then(Value::as_array) {
                if let Some(cid) = ids
                    .first()
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    conversation_id = Some(cid.to_string());
                }
                if let Some(rid) = ids.get(1).and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    response_id = Some(rid.to_string());
                }
            }
            if let Some(cand) = inner
                .get(4)
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_array)
            {
                if let Some(rcid) = cand
                    .first()
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    candidate_id = Some(rcid.to_string());
                }
                if let Some(text) = cand
                    .get(1)
                    .and_then(Value::as_array)
                    .and_then(|parts| parts.first())
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                {
                    best_text = text.to_string();
                }
            }
        }
    });

    ChatReply {
        text: best_text,
        model: model.to_string(),
        conversation_id,
        response_id,
        candidate_id,
    }
}

/// Extracts the WebChannel session `SID` from a `processSession` handshake body (`[[0,["c","<sid>",...]]]`).
pub fn parse_webchannel_sid(body: &str) -> Option<String> {
    let mut found = None;
    for_each_json_array(body, |packets| {
        for pkt in packets {
            if found.is_some() {
                return;
            }
            let Some(payload) = pkt.get(1).and_then(Value::as_array) else {
                continue;
            };
            if payload.first().and_then(Value::as_str) == Some("c") {
                if let Some(sid) = payload
                    .get(1)
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    found = Some(sid.to_string());
                }
            }
        }
    });
    found
}

/// Returns `true` if a decoded WebChannel chunk contains a terminal `["close"]` packet.
pub fn webchannel_chunk_has_close(chunk: &str) -> bool {
    let mut closed = false;
    for_each_json_array(chunk, |packets| {
        for pkt in packets {
            if pkt
                .get(1)
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
                == Some("close")
            {
                closed = true;
            }
        }
    });
    closed
}

/// Reads a length-prefixed Google WebChannel (`TYPE=xmlhttp`) HTTP stream until a `["close"]`
/// packet arrives, EOF is reached, or `max_bytes` is consumed.
pub fn read_webchannel_stream<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<String, String> {
    let mut out = String::new();
    let mut total_bytes = 0usize;
    let mut line_buf = Vec::with_capacity(64);
    let mut chunk_buf = Vec::with_capacity(4096);

    while total_bytes < max_bytes {
        let remaining = max_bytes.saturating_sub(total_bytes);
        let read_n = read_bounded_line_bytes(reader, &mut line_buf, remaining)?;
        if read_n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(read_n);
        let line_str = String::from_utf8_lossy(&line_buf);
        let trimmed = line_str.trim();
        if trimmed.is_empty() {
            out.push('\n');
            continue;
        }
        if let Ok(declared_len) = trimmed.parse::<usize>() {
            if declared_len > 0 {
                out.push_str(&line_str);
                if !line_str.ends_with('\n') {
                    out.push('\n');
                }
                let rem_after_hdr = max_bytes.saturating_sub(total_bytes);
                let frame_n =
                    read_webchannel_frame(reader, &mut chunk_buf, declared_len, rem_after_hdr)?;
                total_bytes = total_bytes.saturating_add(frame_n);
                let chunk_str = String::from_utf8_lossy(&chunk_buf);
                out.push_str(&chunk_str);
                if !chunk_str.ends_with('\n') {
                    out.push('\n');
                }
                if webchannel_chunk_has_close(&chunk_str) || frame_n == 0 {
                    break;
                }
                continue;
            }
        }
        // Fallback: non-length-prefixed body (e.g. plain JSON/HTML error page)
        out.push_str(&line_str);
        let rem_fallback = max_bytes.saturating_sub(total_bytes);
        if rem_fallback > 0 {
            chunk_buf.clear();
            let mut limited = reader.take(rem_fallback as u64);
            limited
                .read_to_end(&mut chunk_buf)
                .map_err(|e| format!("Failed reading fallback stream body: {e}"))?;
            out.push_str(&String::from_utf8_lossy(&chunk_buf));
        }
        break;
    }
    Ok(out)
}

fn read_bounded_line_bytes<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize, String> {
    buf.clear();
    let mut read_total = 0usize;
    while read_total < max_bytes {
        let available = reader
            .fill_buf()
            .map_err(|e| format!("Failed reading stream line: {e}"))?;
        if available.is_empty() {
            break;
        }
        let budget = max_bytes.saturating_sub(read_total);
        let slice = &available[..available.len().min(budget)];
        if let Some(nl) = slice.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            buf.extend_from_slice(&slice[..take]);
            reader.consume(take);
            read_total = read_total.saturating_add(take);
            break;
        }
        let take = slice.len();
        buf.extend_from_slice(slice);
        reader.consume(take);
        read_total = read_total.saturating_add(take);
    }
    Ok(read_total)
}

fn read_webchannel_frame<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    declared_len: usize,
    max_bytes: usize,
) -> Result<usize, String> {
    buf.clear();
    let target = declared_len.min(max_bytes);
    let mut read_total = 0usize;
    while read_total < target {
        let available = reader
            .fill_buf()
            .map_err(|e| format!("Failed reading WebChannel frame: {e}"))?;
        if available.is_empty() {
            break;
        }
        let take = available.len().min(target.saturating_sub(read_total));
        buf.extend_from_slice(&available[..take]);
        reader.consume(take);
        read_total = read_total.saturating_add(take);
    }
    // Google WebChannel occasionally counts characters/UTF-16 units rather than UTF-8 bytes.
    // If multi-byte UTF-8 text leaves the JSON array incomplete, continue reading with a bounded
    // overshoot and only attempt JSON parsing at potential array/line boundaries (`]` / `\n`)
    // to prevent O(N^2) CPU exhaustion on malformed streams.
    let overshoot_limit = target
        .saturating_mul(4)
        .max(target.saturating_add(4096))
        .min(max_bytes);
    if serde_json::from_slice::<Value>(buf).is_err() {
        while read_total < overshoot_limit {
            let mut byte = [0u8; 1];
            let n = reader
                .read(&mut byte)
                .map_err(|e| format!("Failed completing UTF-8 WebChannel frame: {e}"))?;
            if n == 0 {
                break;
            }
            buf.push(byte[0]);
            read_total = read_total.saturating_add(1);
            if matches!(byte[0], b']' | b'\n') && serde_json::from_slice::<Value>(buf).is_ok() {
                break;
            }
        }
    }
    Ok(read_total)
}

/// Extracts a Google RPC error embedded inside a WebChannel `{"__sm__": ...}` status packet.
pub fn extract_webchannel_rpc_error(stream_body: &str) -> Option<String> {
    let mut found = None;
    for_each_json_array(stream_body, |packets| {
        for pkt in packets {
            if found.is_some() {
                return;
            }
            let Some(sm) = pkt.get(1).and_then(|v| v.get("__sm__")) else {
                continue;
            };
            found = find_rpc_error_object(sm, 0);
        }
    });
    found
}

fn find_rpc_error_object(val: &Value, depth: usize) -> Option<String> {
    if depth > 10 {
        return None;
    }
    match val {
        Value::Object(map) => {
            if let Some(Value::Object(err)) = map.get("error") {
                let code = err.get("code").and_then(Value::as_i64);
                let status = err
                    .get("status")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let message = err
                    .get("message")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if message.is_some() || status.is_some() {
                    let mut parts = Vec::with_capacity(3);
                    if let Some(c) = code {
                        parts.push(c.to_string());
                    }
                    if let Some(st) = status {
                        parts.push(st.to_string());
                    }
                    let prefix = parts.join(" ");
                    return Some(match (prefix.is_empty(), message) {
                        (false, Some(msg)) => format!("{prefix}: {msg}"),
                        (false, None) => prefix,
                        (true, Some(msg)) => msg.to_string(),
                        (true, None) => "Unknown WebChannel RPC error".to_string(),
                    });
                }
            }
            for child in map.values() {
                if let Some(err) = find_rpc_error_object(child, depth + 1) {
                    return Some(err);
                }
            }
            None
        }
        Value::Array(items) => {
            for item in items {
                if let Some(err) = find_rpc_error_object(item, depth + 1) {
                    return Some(err);
                }
            }
            None
        }
        _ => None,
    }
}
