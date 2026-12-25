//! Protobuf wire-format framing and `processSession` reply decoding.

use super::webchannel::for_each_json_array;
use crate::domain::{ChatReply, ConversationContext};
use base64::Engine as _;
use serde_json::Value;

type ProtoField<'a> = (u64, Option<&'a [u8]>);

/// Encodes a prompt and optional multi-turn continuation tuple into the `processSession` protobuf frame.
pub fn encode_prompt_frame(prompt: &str, continuation: Option<&ConversationContext>) -> Vec<u8> {
    let prompt_bytes = prompt.as_bytes();
    let mut inner = Vec::with_capacity(prompt_bytes.len() + 6);
    push_delimited(&mut inner, 0x0a, prompt_bytes);

    let mut wrapper = Vec::with_capacity(inner.len() + 96);
    if let Some(ctx) = continuation.filter(|c| !c.conversation_id.trim().is_empty()) {
        let cid = ctx.conversation_id.trim().as_bytes();
        let rid = ctx
            .response_id
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .as_bytes();
        let rcid = ctx
            .candidate_id
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .as_bytes();
        let mut cont = Vec::with_capacity(cid.len() + rid.len() + rcid.len() + 9);
        push_delimited(&mut cont, 0x0a, cid);
        if !rid.is_empty() {
            push_delimited(&mut cont, 0x12, rid);
        }
        if !rcid.is_empty() {
            push_delimited(&mut cont, 0x1a, rcid);
        }
        push_delimited(&mut wrapper, 0x1a, &cont);
    }
    push_delimited(&mut wrapper, 0x4a, &inner);

    let mut outer = Vec::with_capacity(wrapper.len() + 8);
    outer.push(0x08);
    outer.push(0x01);
    push_delimited(&mut outer, 0x12, &wrapper);
    outer
}

/// Decodes an `encode_prompt_frame` protobuf payload back into `(prompt, Option<ConversationContext>)`.
pub fn decode_prompt_frame(frame: &[u8]) -> Option<(String, Option<ConversationContext>)> {
    let outer_fields = parse_proto_fields(frame)?;
    let wrapper_bytes = outer_fields
        .iter()
        .find_map(|(num, val)| (*num == 2).then_some(*val).flatten())?;
    let wrapper_fields = parse_proto_fields(wrapper_bytes)?;

    let mut continuation = None;
    let mut prompt = None;
    for (num, val) in wrapper_fields {
        let Some(sub) = val else {
            continue;
        };
        if num == 3 {
            let cont_fields = parse_proto_fields(sub)?;
            let cid = find_string_field(&cont_fields, 1).unwrap_or_default();
            let rid = find_string_field(&cont_fields, 2);
            let rcid = find_string_field(&cont_fields, 3);
            continuation = ConversationContext::new(&cid, rid.as_deref(), rcid.as_deref());
        } else if num == 9 {
            let inner_fields = parse_proto_fields(sub)?;
            prompt = find_string_field(&inner_fields, 1);
        }
    }
    Some((prompt?, continuation))
}

fn push_delimited(buf: &mut Vec<u8>, tag: u8, payload: &[u8]) {
    buf.push(tag);
    push_varint(buf, payload.len());
    buf.extend_from_slice(payload);
}

fn push_varint(buf: &mut Vec<u8>, mut val: usize) {
    loop {
        let byte = (val & 0x7f) as u8;
        val >>= 7;
        if val == 0 {
            buf.push(byte);
            break;
        }
        buf.push(byte | 0x80);
    }
}

/// Reads an unsigned 64-bit base-128 varint, rejecting 10th-byte overflow (`shift == 63 && byte > 1`).
pub fn read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < data.len() && shift < 64 {
        let byte = data[*pos];
        if shift == 63 && byte > 1 {
            return None;
        }
        *pos += 1;
        result |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

fn parse_proto_fields(data: &[u8]) -> Option<Vec<ProtoField<'_>>> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < data.len() {
        let key = read_varint(data, &mut pos)?;
        let field_num = key >> 3;
        if field_num == 0 {
            return None;
        }
        match key & 0x07 {
            0 => {
                read_varint(data, &mut pos)?;
                out.push((field_num, None));
            }
            w @ (1 | 5) => {
                let skip = if w == 1 { 8 } else { 4 };
                pos = pos.checked_add(skip).filter(|&p| p <= data.len())?;
                out.push((field_num, None));
            }
            2 => {
                let len = usize::try_from(read_varint(data, &mut pos)?).ok()?;
                let end = pos.checked_add(len).filter(|&e| e <= data.len())?;
                out.push((field_num, Some(&data[pos..end])));
                pos = end;
            }
            _ => return None,
        }
    }
    Some(out)
}

fn find_string_field(fields: &[ProtoField<'_>], target: u64) -> Option<String> {
    fields.iter().find_map(|(num, val)| {
        (*num == target)
            .then_some(*val)
            .flatten()
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(str::to_string)
    })
}

fn is_printable_utf8_text(s: &str) -> bool {
    !s.is_empty()
        && s.as_bytes()[0] >= 0x20
        && s.chars()
            .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
}

fn is_natural_alpha_prose_prefix(data: &[u8]) -> bool {
    data.len() >= 3
        && data[0].is_ascii_alphabetic()
        && data[1].is_ascii_lowercase()
        && (data[2].is_ascii_lowercase() || matches!(data[2], b' ' | b',' | b'.' | b'\''))
}

fn collect_proto_strings(data: &[u8], out: &mut Vec<String>, depth: usize) -> bool {
    if depth > 12 {
        return false;
    }
    let Some(fields) = parse_proto_fields(data).filter(|f| !f.is_empty()) else {
        return false;
    };
    // Never treat pure varint/fixed32/fixed64 parses (e.g. "hi", "error", "is great!") as submessages.
    if fields.iter().all(|(_, val)| val.is_none()) {
        return false;
    }
    if depth > 0 {
        if let Ok(s) = std::str::from_utf8(data) {
            if is_printable_utf8_text(s) {
                if fields.iter().any(|(_, val)| val.is_none()) {
                    return false;
                }
                if s.chars().all(|c| !c.is_control()) && is_natural_alpha_prose_prefix(data) {
                    return false;
                }
            }
        }
    }

    let before = out.len();
    for (_, val) in fields {
        let Some(bytes) = val else {
            continue;
        };
        if !bytes.is_empty() && collect_proto_strings(bytes, out, depth + 1) {
            continue;
        }
        if let Ok(s) = std::str::from_utf8(bytes) {
            if !s.is_empty() {
                out.push(s.to_string());
            }
        }
    }
    out.len() > before
}

/// Extracts `conversation_id`, `response_id`, `candidate_id`, and readable text from WebChannel chunks.
pub fn decode_process_session_response(stream_body: &str, model: &str) -> ChatReply {
    let mut state = ReplyDecodeState::new(model);
    for_each_json_array(stream_body, |packets| {
        for pkt in packets {
            let Some(payload) = pkt.get(1).and_then(Value::as_array) else {
                continue;
            };
            if payload
                .first()
                .and_then(Value::as_str)
                .is_some_and(|tag| matches!(tag, "noop" | "close" | "c"))
            {
                continue;
            }
            for item in payload {
                match item {
                    Value::String(s) => state.ingest_payload_entry(s),
                    Value::Array(_) => state.walk_json_value(item),
                    _ => {}
                }
            }
        }
    });

    ChatReply {
        text: state.best_text,
        model: model.to_string(),
        conversation_id: state.conversation_id,
        response_id: state.response_id,
        candidate_id: state.candidate_id,
    }
}

struct ReplyDecodeState {
    active_model: String,
    conversation_id: Option<String>,
    response_id: Option<String>,
    candidate_id: Option<String>,
    best_text: String,
}

impl ReplyDecodeState {
    fn new(model: &str) -> Self {
        Self {
            active_model: model.trim().to_string(),
            conversation_id: None,
            response_id: None,
            candidate_id: None,
            best_text: String::new(),
        }
    }

    fn ingest_payload_entry(&mut self, entry: &str) {
        let trimmed = entry.trim();
        if trimmed.is_empty() || matches!(trimmed, "noop" | "close" | "wrb.fr") {
            return;
        }
        if trimmed.starts_with('[') {
            if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                self.walk_json_value(&val);
                return;
            }
        }
        let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(trimmed) else {
            return;
        };
        let mut proto_strings = Vec::new();
        if collect_proto_strings(&raw, &mut proto_strings, 0) && !proto_strings.is_empty() {
            for s in &proto_strings {
                self.classify_token(s);
            }
            return;
        }
        if raw.len() <= 3 && std::str::from_utf8(&raw).is_err() {
            return;
        }
        let lossy = String::from_utf8_lossy(&raw);
        for word in lossy.split(|c: char| {
            c == '\u{fffd}' || (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        }) {
            self.classify_token(word);
        }
    }

    fn walk_json_value(&mut self, val: &Value) {
        match val {
            Value::String(s) => {
                if s.trim().starts_with('[') {
                    if let Ok(nested) = serde_json::from_str::<Value>(s.trim()) {
                        self.walk_json_value(&nested);
                        return;
                    }
                }
                self.classify_token(s);
            }
            Value::Array(items) => {
                for item in items {
                    self.walk_json_value(item);
                }
            }
            _ => {}
        }
    }

    fn classify_token(&mut self, raw: &str) {
        let w = raw.trim();
        if is_prefixed_id(w, "c_") {
            self.conversation_id = Some(w.to_string());
        } else if is_prefixed_id(w, "r_") {
            self.response_id = Some(w.to_string());
        } else if is_prefixed_id(w, "rc_") {
            self.candidate_id = Some(w.to_string());
        } else if is_candidate_reply_text(w, &self.active_model) && w.len() >= self.best_text.len()
        {
            self.best_text = w.to_string();
        }
    }
}

fn is_prefixed_id(w: &str, prefix: &str) -> bool {
    w.starts_with(prefix) && w.len() > 8 && !w.chars().any(char::is_whitespace)
}

fn is_model_identifier(w: &str, active_model: &str) -> bool {
    if w.chars().any(char::is_whitespace) {
        return false;
    }
    if !active_model.is_empty() && w.eq_ignore_ascii_case(active_model) {
        return true;
    }
    let lower = w.to_ascii_lowercase();
    lower.starts_with("gemini-") || lower.starts_with("models/gemini-")
}

fn is_candidate_reply_text(w: &str, active_model: &str) -> bool {
    !w.is_empty()
        && !matches!(w, "noop" | "close" | "wrb.fr")
        && !w.starts_with("boq_")
        && !w.contains("response_committed")
        && !w.starts_with("c_")
        && !w.starts_with("r_")
        && !w.starts_with("rc_")
        && !is_model_identifier(w, active_model)
        && !w.contains('\u{fffd}')
        && w.chars().any(char::is_alphanumeric)
}
