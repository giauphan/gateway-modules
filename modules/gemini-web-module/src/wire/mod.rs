//! Wire-Protocol Codec: `batchexecute` / WebChannel framing, `StreamGenerate`,
//! Protobuf `processSession` framing, and RFC 3986 URL/form helpers.

mod protobuf;
mod webchannel;

pub use protobuf::{
    decode_process_session_response, decode_prompt_frame, encode_prompt_frame, read_varint,
};
pub use webchannel::{
    decode_stream_generate_response, extract_webchannel_rpc_error, extract_wrb_json,
    for_each_json_array, for_each_wrb_packet, parse_webchannel_sid, read_webchannel_stream,
    webchannel_chunk_has_close,
};

/// Percent-encodes a string according to RFC 3986 unreserved characters.
pub fn url_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Decodes `application/x-www-form-urlencoded` percent-encoded strings cleanly.
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Extracts a key from an `application/x-www-form-urlencoded` query or body string.
pub fn extract_form_param(encoded: &str, key: &str) -> Option<String> {
    for pair in encoded.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if percent_decode(k) == key {
            return Some(percent_decode(v));
        }
    }
    None
}

/// Extracts a decoded query parameter from a URL.
pub fn extract_query_param(url: &str, key: &str) -> Option<String> {
    let (_, query) = url.split_once('?')?;
    extract_form_param(query, key)
}
