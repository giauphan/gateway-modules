//! Pure HTML-to-text extraction primitives.
//!
//! These helpers perform deterministic string decomposition with no I/O or
//! framework dependencies, so both domain/application logic and infrastructure
//! adapters can share them without violating the dependency rule.

use std::borrow::Cow;

fn decode_html_entity(entity: &str) -> Option<char> {
    if let Some(num_str) = entity.strip_prefix('#') {
        let code = if let Some(hex) = num_str
            .strip_prefix('x')
            .or_else(|| num_str.strip_prefix('X'))
        {
            u32::from_str_radix(hex, 16).ok()?
        } else {
            num_str.parse::<u32>().ok()?
        };
        return (code > 0).then(|| char::from_u32(code)).flatten();
    }
    match entity {
        "lt" | "LT" => Some('<'),
        "gt" | "GT" => Some('>'),
        "quot" | "QUOT" => Some('"'),
        "apos" | "APOS" => Some('\''),
        "nbsp" | "NBSP" => Some(' '),
        "amp" | "AMP" => Some('&'),
        "mdash" => Some('\u{2014}'),
        "ndash" => Some('\u{2013}'),
        "rsquo" => Some('\u{2019}'),
        "lsquo" => Some('\u{2018}'),
        "rdquo" => Some('\u{201D}'),
        "ldquo" => Some('\u{201C}'),
        _ => None,
    }
}

pub fn clean_html_entities(text: &str) -> String {
    if !text.contains('&') {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp_idx) = rest.find('&') {
        if let Some(prefix) = rest.get(..amp_idx) {
            out.push_str(prefix);
        }
        let after_amp = rest.get(amp_idx + 1..).unwrap_or("");
        let semi_opt = after_amp
            .get(..after_amp.len().min(12))
            .and_then(|w| w.find(';'));
        if let Some(semi_idx) = semi_opt {
            let entity = after_amp.get(..semi_idx).unwrap_or("");
            if let Some(decoded) = decode_html_entity(entity) {
                out.push(decoded);
                rest = after_amp.get(semi_idx + 1..).unwrap_or("");
                continue;
            }
        }
        out.push('&');
        rest = after_amp;
    }
    out.push_str(rest);
    out
}

fn is_block_tag(t: &str) -> bool {
    matches!(
        t,
        "p" | "div" | "li" | "tr" | "article" | "section" | "blockquote"
    ) || (t.len() == 2 && t.starts_with('h') && t.ends_with(|c: char| ('1'..='6').contains(&c)))
}

fn is_space_break_tag(t: &str) -> bool {
    matches!(t, "br" | "td")
}

fn starts_with_ci(chars: &[char], needle: &str) -> bool {
    let mut source = chars.iter();
    needle.chars().all(|expected| {
        source
            .next()
            .is_some_and(|actual| actual.eq_ignore_ascii_case(&expected))
    })
}

fn starts_with_tag_ci(chars: &[char], needle: &str) -> bool {
    if !starts_with_ci(chars, needle) {
        return false;
    }
    match chars.get(needle.chars().count()) {
        None => true,
        Some(c) => c.is_whitespace() || *c == '>' || *c == '/',
    }
}

fn skip_comment(chars: &[char], mut index: usize) -> usize {
    index += 4;
    while index + 2 < chars.len() {
        if chars[index] == '-' && chars[index + 1] == '-' && chars[index + 2] == '>' {
            return index + 3;
        }
        index += 1;
    }
    chars.len()
}

fn skip_past_gt(chars: &[char], mut index: usize) -> usize {
    while index < chars.len() && chars[index] != '>' {
        index += 1;
    }
    (index + 1).min(chars.len())
}

fn raw_text_closing_tag(raw_tag: &'static str) -> &'static str {
    if raw_tag == "script" {
        "</script"
    } else {
        "</style"
    }
}

/// Internal marker inserted where a block element ends or begins; turned into a
/// single `\n` during normalization so block boundaries survive whitespace
/// collapsing (sentence extraction relies on them).
const BLOCK_BOUNDARY: char = '\u{1e}';

fn tag_boundary(tag_name: &str) -> Option<char> {
    if is_block_tag(tag_name) {
        Some(BLOCK_BOUNDARY)
    } else if is_space_break_tag(tag_name) {
        Some(' ')
    } else {
        None
    }
}

fn classify_completed_tag(tag_buf: &str) -> (Option<&'static str>, Option<char>) {
    let tag_lower = tag_buf.to_ascii_lowercase();
    let tag_name = tag_lower
        .trim_start_matches('/')
        .trim_end_matches('/')
        .split_whitespace()
        .next()
        .unwrap_or("");
    let is_closing = tag_lower.starts_with('/');
    let is_self_closing = tag_lower.trim_end().ends_with('/');
    if !is_closing && !is_self_closing {
        if tag_name == "script" {
            return (Some("script"), None);
        }
        if tag_name == "style" {
            return (Some("style"), None);
        }
    }
    (None, tag_boundary(tag_name))
}

#[derive(Default)]
struct HtmlScanState {
    tag_buf: String,
    quote: Option<char>,
    in_tag: bool,
    raw_text_tag: Option<&'static str>,
}

impl HtmlScanState {
    fn step_raw_text(
        &mut self,
        chars: &[char],
        index: usize,
        raw_tag: &'static str,
        cleaned: &mut String,
    ) -> usize {
        let closing = raw_text_closing_tag(raw_tag);
        if chars[index] == '<' && starts_with_tag_ci(&chars[index..], closing) {
            self.raw_text_tag = None;
            cleaned.push(' ');
            skip_past_gt(chars, index)
        } else {
            index + 1
        }
    }

    fn step_in_tag(&mut self, c: char, cleaned: &mut String) {
        if let Some(active_quote) = self.quote {
            if c == active_quote {
                self.quote = None;
            }
            return;
        }
        if c == '"' || c == '\'' {
            self.quote = Some(c);
        } else if c == '>' {
            self.in_tag = false;
            let (next_raw, boundary) = classify_completed_tag(&self.tag_buf);
            self.raw_text_tag = next_raw;
            if let Some(boundary) = boundary {
                cleaned.push(boundary);
            }
            self.tag_buf.clear();
        } else {
            self.tag_buf.push(c);
        }
    }

    fn step_text(&mut self, chars: &[char], index: usize, cleaned: &mut String) -> usize {
        let c = chars[index];
        if c != '<' {
            cleaned.push(c);
            return index + 1;
        }
        if starts_with_ci(&chars[index..], "<!--") {
            return skip_comment(chars, index);
        }
        let starts_tag = chars
            .get(index + 1)
            .is_some_and(|next| next.is_ascii_alphabetic() || matches!(next, '/' | '!' | '?'));
        if starts_tag {
            self.in_tag = true;
            self.tag_buf.clear();
            self.quote = None;
        } else {
            cleaned.push(c);
        }
        index + 1
    }
}

/// Collapses arbitrary whitespace to single spaces while preserving block
/// boundaries as exactly one `\n`, so consecutive unpunctuated paragraphs stay
/// separate sentences instead of merging into one.
fn normalize_extracted_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pending_newline = false;
    let mut pending_space = false;
    for c in text.chars() {
        if c == BLOCK_BOUNDARY {
            pending_newline = true;
            pending_space = false;
        } else if c.is_whitespace() {
            if !pending_newline {
                pending_space = true;
            }
        } else {
            if pending_newline {
                if !out.is_empty() {
                    out.push('\n');
                }
                pending_newline = false;
            } else if pending_space && !out.is_empty() {
                out.push(' ');
            }
            pending_space = false;
            out.push(c);
        }
    }
    out
}

pub fn extract_main_text(html: &str) -> String {
    // U+001E is the internal block-boundary marker; drop any that arrive from the
    // source so caller text can never forge a block split during normalization.
    let source = if html.contains(BLOCK_BOUNDARY) {
        Cow::Owned(html.replace(BLOCK_BOUNDARY, ""))
    } else {
        Cow::Borrowed(html)
    };
    let chars: Vec<char> = source.chars().collect();
    let mut cleaned = String::with_capacity(source.len());
    let mut state = HtmlScanState {
        tag_buf: String::with_capacity(32),
        ..Default::default()
    };
    let mut index = 0;

    while index < chars.len() {
        if let Some(raw_tag) = state.raw_text_tag {
            index = state.step_raw_text(&chars, index, raw_tag, &mut cleaned);
        } else if state.in_tag {
            state.step_in_tag(chars[index], &mut cleaned);
            index += 1;
        } else {
            index = state.step_text(&chars, index, &mut cleaned);
        }
    }

    let decoded = clean_html_entities(&cleaned);
    normalize_extracted_text(&decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_main_text_ignores_gt_inside_quoted_attribute() {
        let html = r#"<p><a title="1 > 0">Research reduced latency.</a></p>"#;
        let text = extract_main_text(html);
        assert_eq!(text, "Research reduced latency.");
        assert!(!text.contains("0\">"));
    }

    #[test]
    fn test_extract_main_text_handles_self_closing_br() {
        let html = "<p>First<br/>Second</p>";
        assert_eq!(extract_main_text(html), "First Second");
    }

    #[test]
    fn test_extract_main_text_ignores_lt_inside_script() {
        let html = "<script>if (1 < 2) {}</script><p>Research reduced latency.</p>";
        assert_eq!(extract_main_text(html), "Research reduced latency.");
    }

    #[test]
    fn test_extract_main_text_keeps_similarly_prefixed_tags() {
        let html = "<script-card>Measured throughput increased 30%.</script-card>";
        assert_eq!(
            extract_main_text(html),
            "Measured throughput increased 30%."
        );
    }

    #[test]
    fn test_extract_main_text_ignores_script_tag_inside_attribute() {
        let html = r#"<div data-template="<script>"><p>Latency fell 30%.</p></div>"#;
        assert_eq!(extract_main_text(html), "Latency fell 30%.");
    }

    #[test]
    fn test_extract_main_text_skips_comments_with_apostrophes() {
        let html = "<!-- Publisher's note --><p>Latency fell 30%.</p>";
        assert_eq!(extract_main_text(html), "Latency fell 30%.");
    }

    #[test]
    fn test_extract_main_text_keeps_literal_less_than() {
        let html = "<p>Latency < 10ms, throughput improved 30%.</p>";
        assert_eq!(
            extract_main_text(html),
            "Latency < 10ms, throughput improved 30%."
        );
    }

    #[test]
    fn test_extract_main_text_separates_unpunctuated_paragraph_blocks() {
        let html =
            "<p>Latency regressed under concurrent load</p><p>Batching restored throughput</p>";
        assert_eq!(
            extract_main_text(html),
            "Latency regressed under concurrent load\nBatching restored throughput"
        );
    }

    #[test]
    fn test_extract_main_text_strips_source_block_boundary_marker() {
        // U+001E is internal to the normalizer; source text must not be able to forge a split.
        assert_eq!(extract_main_text("<p>Alpha\u{1e}Beta</p>"), "AlphaBeta");
        assert_eq!(
            extract_main_text("<p>Alpha</p>\u{1e}<p>Beta</p>"),
            "Alpha\nBeta",
            "a source U+001E must not double the real block boundary"
        );
        assert_eq!(
            extract_main_text("<p>A\u{1e} B\u{1e}\u{1e}C</p>"),
            "A BC",
            "stripping must leave ordinary spacing intact"
        );
    }

    #[test]
    fn test_clean_html_entities_decodes_once() {
        assert_eq!(clean_html_entities("&amp;lt;"), "&lt;");
        assert_eq!(clean_html_entities("&amp;amp;"), "&amp;");
        assert_eq!(clean_html_entities("&amp;"), "&");
        assert_eq!(
            clean_html_entities("Rust&#x27;s &#8212; fast"),
            "Rust's — fast"
        );
    }
}
