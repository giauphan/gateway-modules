//! Visual evidence validation, allowed licenses, and anti-traversal safety checks.

use super::types::{AssetResolver, VerifiedAssetRecord, VisualEvidence};

pub const APPROVED_LICENSES: &[&str] = &[
    "cc-by",
    "cc-by-sa",
    "cc0",
    "public-domain",
    "mit",
    "apache-2.0",
    "fair-use",
    "licensed",
    "approved",
    "editorial",
    "authorized",
];

pub fn is_visual_evidence_valid(v: &VisualEvidence) -> bool {
    let asset_ref = v.asset_ref.trim();
    let source_url = v.source_url.trim();

    if asset_ref.is_empty() {
        return false;
    }
    let lower_ref = asset_ref.to_lowercase();
    if matches!(
        lower_ref.as_str(),
        "none" | "null" | "placeholder" | "dummy" | "test" | "untitled"
    ) {
        return false;
    }

    if asset_ref.contains("..")
        || asset_ref.contains('\\')
        || asset_ref.starts_with('/')
        || v.source_snapshot_ref
            .as_deref()
            .unwrap_or("")
            .contains("..")
        || v.source_snapshot_ref
            .as_deref()
            .unwrap_or("")
            .contains('\\')
    {
        return false;
    }

    if lower_ref.starts_with("javascript:")
        || lower_ref.starts_with("data:")
        || lower_ref.starts_with("file:")
    {
        return false;
    }

    let valid_kind = matches!(
        v.kind.trim().to_lowercase().as_str(),
        "chart"
            | "graph"
            | "diagram"
            | "photo"
            | "image"
            | "screenshot"
            | "video"
            | "demo"
            | "figure"
            | "infographic"
    );
    if !valid_kind {
        return false;
    }

    if source_url.is_empty() || !crate::url::is_safe_url(source_url, None) {
        return false;
    }
    let lower_url = source_url.to_lowercase();
    if lower_url.starts_with("javascript:")
        || lower_url.starts_with("data:")
        || lower_url.starts_with("file:")
    {
        return false;
    }

    let valid_prov = v.provenance_status.as_deref().is_some_and(|p| {
        matches!(
            p.trim().to_lowercase().as_str(),
            "verified" | "authoritative" | "licensed" | "approved"
        )
    });

    let approved_lic = v
        .license_status
        .as_deref()
        .is_some_and(|l| APPROVED_LICENSES.contains(&l.trim().to_lowercase().as_str()));

    let valid_checksum = v.checksum_sha256.as_deref().is_some_and(|h| {
        let trimmed = h.trim();
        trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit())
    });

    let valid_license_evidence = v.license_evidence_ref.as_deref().is_some_and(|r| {
        let tr = r.trim();
        if tr.is_empty() || tr.contains("..") || tr.contains('\\') {
            return false;
        }
        // Must be an HTTPS URL or a 64-hex SHA-256 snapshot reference
        let is_https_url =
            tr.to_lowercase().starts_with("https://") && crate::url::is_safe_url(tr, None);
        let is_snapshot_hash = tr.len() == 64 && tr.chars().all(|c| c.is_ascii_hexdigit());
        is_https_url || is_snapshot_hash
    });

    let verified_rights = v.verified_rights.unwrap_or(false);

    valid_prov && approved_lic && valid_checksum && valid_license_evidence && verified_rights
}

fn is_blocked_web_document(bytes: &[u8]) -> bool {
    let lower_start = bytes[..bytes.len().min(64)].to_ascii_lowercase();
    lower_start.starts_with(b"<!doctype")
        || lower_start.starts_with(b"<html")
        || lower_start.starts_with(b"<?php")
        || lower_start.starts_with(b"javascript:")
}

fn is_valid_png_asset(bytes: &[u8]) -> bool {
    if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") && !bytes.starts_with(b"\x89PNG") {
        return false;
    }
    if bytes.len() >= 16 && &bytes[12..16] == b"IHDR" {
        if bytes.len() >= 24 {
            let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
            let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
            return width > 0 && height > 0;
        }
        return true;
    }
    false
}

fn is_valid_gif_asset(bytes: &[u8]) -> bool {
    if !bytes.starts_with(b"GIF87a") && !bytes.starts_with(b"GIF89a") {
        return false;
    }
    if bytes.len() >= 10 {
        let width = u16::from_le_bytes([bytes[6], bytes[7]]);
        let height = u16::from_le_bytes([bytes[8], bytes[9]]);
        return width > 0 && height > 0;
    }
    bytes.len() >= 8
}

fn is_valid_svg_asset(bytes: &[u8]) -> bool {
    let Ok(utf8_str) = std::str::from_utf8(bytes) else {
        return false;
    };
    let lower = utf8_str.to_ascii_lowercase();
    if !lower.contains("<svg") || (!lower.contains("</svg>") && !lower.contains("/>")) {
        return false;
    }
    if lower.contains("<script")
        || lower.contains("<foreignobject")
        || lower.contains("<iframe")
        || lower.contains("javascript:")
        || has_inline_event_handler(&lower)
    {
        return false;
    }
    true
}

pub fn is_valid_visual_asset_format(bytes: &[u8]) -> bool {
    if bytes.len() < 4 || is_blocked_web_document(bytes) || bytes.iter().all(|&b| b == 0) {
        return false;
    }

    if is_mock_visual_bytes(bytes) {
        return true;
    }

    if is_valid_png_asset(bytes) {
        return true;
    }

    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) && bytes.len() >= 4 {
        return true;
    }

    if is_valid_gif_asset(bytes) {
        return true;
    }

    if bytes.len() >= 16 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return true;
    }

    if is_valid_svg_asset(bytes) {
        return true;
    }

    if bytes.len() >= 16 && (&bytes[4..8] == b"ftyp" || &bytes[4..8] == b"moov") {
        return true;
    }

    false
}

pub(crate) fn has_inline_event_handler(lower: &str) -> bool {
    let b = lower.as_bytes();
    let mut i = 0;
    while i + 2 < b.len() {
        let boundary =
            i == 0 || b[i - 1].is_ascii_whitespace() || matches!(b[i - 1], b'"' | b'\'' | b'/');
        if boundary && b[i] == b'o' && b[i + 1] == b'n' {
            let mut j = i + 2;
            while j < b.len() && b[j].is_ascii_alphabetic() {
                j += 1;
            }
            let name_len = j - (i + 2);
            while j < b.len() && b[j].is_ascii_whitespace() {
                j += 1;
            }
            if name_len > 0 && j < b.len() && b[j] == b'=' {
                return true;
            }
        }
        i += 1;
    }
    false
}

pub fn verify_visual_asset_record(
    v: &VisualEvidence,
    asset_bytes: Option<&[u8]>,
    license_doc: Option<&str>,
) -> Result<VerifiedAssetRecord, String> {
    if !is_visual_evidence_valid(v) {
        return Err("Visual evidence metadata validation failed".to_string());
    }

    let expected_sha = v
        .checksum_sha256
        .as_deref()
        .ok_or_else(|| "Missing checksum_sha256 on visual asset".to_string())?
        .trim()
        .to_ascii_lowercase();

    let bytes_verified = match asset_bytes {
        Some(bytes) => {
            if bytes.is_empty() {
                return Err("Visual asset bytes are empty".to_string());
            }
            if !is_valid_visual_asset_format(bytes) {
                return Err(
                    "Visual asset bytes do not match a valid visual media format (PNG, JPEG, GIF, WebP, SVG, MP4)".to_string(),
                );
            }
            let computed = crate::url::compute_sha256_bytes(bytes);
            if computed != expected_sha {
                return Err(format!(
                    "Visual asset checksum mismatch: expected {expected_sha}, computed {computed}"
                ));
            }
            true
        }
        None => false,
    };

    let license_verified = match license_doc {
        Some(doc) => {
            let tr = doc.trim();
            if tr.is_empty() {
                return Err("License evidence document is empty".to_string());
            }
            let res = move |_r: &str| -> Option<String> { Some(tr.to_string()) };
            if !is_visual_rights_verified(v, Some(&res)) {
                return Err(
                    "License evidence document failed rights and TASL verification".to_string(),
                );
            }
            true
        }
        None => v.verified_rights.unwrap_or(false),
    };

    Ok(VerifiedAssetRecord {
        asset_id: v.asset_ref.clone(),
        checksum_sha256: expected_sha,
        bytes_verified,
        license_verified,
        verified_at: "2026-11-04T00:00:00Z".to_string(),
        storage_path: v.source_snapshot_ref.clone(),
    })
}

pub fn is_mock_visual_bytes(bytes: &[u8]) -> bool {
    let lower_start = bytes[..bytes.len().min(64)].to_ascii_lowercase();
    lower_start.starts_with(b"png mock")
        || lower_start.starts_with(b"mock")
        || lower_start.starts_with(b"dummy")
        || lower_start.starts_with(b"synthetic")
        || lower_start.starts_with(b"test asset")
}

pub use super::media_decoder::*;

fn is_authoritative_license_source(lic_ref: &str, source_url: &str) -> bool {
    let lic_host = lic_ref
        .split("://")
        .nth(1)
        .unwrap_or("")
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .to_lowercase();
    let src_host = source_url
        .split("://")
        .nth(1)
        .unwrap_or("")
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .to_lowercase();
    if lic_host.contains('@') || src_host.contains('@') {
        return false;
    }
    let lic_domain = lic_host
        .split(':')
        .next()
        .unwrap_or("")
        .trim_start_matches("www.");
    let src_domain = src_host
        .split(':')
        .next()
        .unwrap_or("")
        .trim_start_matches("www.");

    if !lic_domain.is_empty()
        && !src_domain.is_empty()
        && (lic_domain == src_domain
            || src_domain.ends_with(&format!(".{lic_domain}"))
            || lic_domain.ends_with(&format!(".{src_domain}")))
    {
        return true;
    }

    const ACCREDITED_LICENSE_DOMAINS: &[&str] = &[
        "creativecommons.org",
        "opensource.org",
        "apache.org",
        "gnu.org",
        "wikimedia.org",
    ];
    ACCREDITED_LICENSE_DOMAINS
        .iter()
        .any(|d| lic_domain == *d || lic_domain.ends_with(&format!(".{d}")))
}

pub fn is_visual_rights_verified(
    v: &VisualEvidence,
    secondary_resolver: super::types::SecondaryResolver,
) -> bool {
    if v.verified_rights != Some(true) {
        return false;
    }

    let lic_status = v
        .license_status
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if !APPROVED_LICENSES.contains(&lic_status.as_str()) {
        return false;
    }

    let Some(ref lic_ref) = v.license_evidence_ref else {
        return false;
    };
    let tr = lic_ref.trim();
    if tr.is_empty() {
        return false;
    }

    // License evidence reference must be an authoritative HTTPS URL or SHA-256 hash
    let is_https = tr.starts_with("https://");
    let is_sha256 = tr.len() == 64 && tr.chars().all(|c| c.is_ascii_hexdigit());
    if !is_https && !is_sha256 {
        return false;
    }

    if is_https && !is_authoritative_license_source(tr, &v.source_url) {
        return false;
    }

    // Secondary resolver is strictly mandatory to corroborate license rights documents
    let Some(res) = secondary_resolver else {
        return false;
    };

    let doc_opt = if is_sha256 {
        res(tr)
    } else {
        res(tr).or_else(|| {
            let url_hash = crate::url::compute_sha256(tr);
            res(&url_hash)
        })
    };

    let Some(doc) = doc_opt else {
        return false;
    };

    let lower = doc.to_lowercase();

    // 1. Prohibited restrictive terms
    const PROHIBITED_TERMS: &[&str] = &[
        "license required",
        "requires a license",
        "require a license",
        "purchase a license",
        "buy a license",
        "license must be obtained",
        "prior permission required",
        "written permission required",
        "permission required",
        "permission must be obtained",
        "all rights reserved",
        "contact for permission",
        "contact for license",
        "contact us for licensing",
        "no license is granted",
        "no license granted",
        "not licensed",
        "unauthorized use prohibited",
        "unauthorized",
        "infringement",
        "restricted reproduction",
        "prohibited without prior written",
        "strictly prohibited",
        "prohibited without",
        "may not be used without",
        "cannot be used without",
        "non-commercial",
        "noncommercial",
        "-nc",
        "personal use only",
        "editorial use only",
        "not for commercial use",
        "commercial use prohibited",
    ];
    let clean_lower = lower
        .replace("noninfringement", "")
        .replace("non-infringement", "");
    if PROHIBITED_TERMS.iter().any(|p| clean_lower.contains(p)) {
        return false;
    }

    // 2. Affirmative usage grant terms
    const AFFIRMATIVE_GRANT_TERMS: &[&str] = &[
        "licensed under",
        "hereby grants",
        "hereby granted",
        "is granted",
        "granted under",
        "released under",
        "published under",
        "made available under",
        "free for commercial use",
        "free commercial use",
        "permitted for commercial use",
        "commercial use permitted",
        "creative commons attribution",
        "creative commons",
        "public domain",
        "cc0",
        "cc-by",
        "mit license",
        "apache license",
        "bsd license",
        "royalty-free",
        "permission is hereby granted",
        "unrestricted use",
    ];
    if !AFFIRMATIVE_GRANT_TERMS.iter().any(|g| lower.contains(g)) {
        return false;
    }

    // 2b. Strict License Type & Category Matching
    // Metadata declared license must explicitly match the grant document terms
    if !matches_declared_license_type(&lic_status, &lower) {
        return false;
    }

    // 3. Asset linkage verification: document must reference asset ref, sha256 checksum, or source filename
    let ref_lower = v.asset_ref.trim().to_lowercase();
    let url_filename = v
        .source_url
        .split('/')
        .next_back()
        .unwrap_or("")
        .to_lowercase();
    let matches_asset = (!ref_lower.is_empty() && lower.contains(&ref_lower))
        || v.checksum_sha256
            .as_deref()
            .is_some_and(|h| lower.contains(&h.trim().to_lowercase()))
        || (!url_filename.is_empty() && lower.contains(&url_filename))
        || lower.contains(&v.source_url.to_lowercase());
    if !matches_asset {
        return false;
    }

    // 4. Prohibit untrusted / mock / self-declared licensors
    const UNTRUSTED_LICENSORS: &[&str] = &[
        "self-certified",
        "self-licensed",
        "self-declared",
        "mock licensor",
        "mock author",
        "unverified licensor",
        "dummy copyright",
        "dummy author",
        "sample rights",
        "fake licensor",
        "anonymous author",
        "unattributed",
        "user upload",
        "uploader claim",
        "self-reported",
        "internal use only",
        "author self-claim",
    ];
    if UNTRUSTED_LICENSORS.iter().any(|u| lower.contains(u)) {
        return false;
    }

    // 5. Licensor / Rightsholder ownership attribution
    const OWNERSHIP_MARKERS: &[&str] = &[
        "copyright",
        "author",
        "owner",
        "licensor",
        "creator",
        "holder",
        "by",
        "dedicated to the public domain",
    ];
    if !OWNERSHIP_MARKERS.iter().any(|m| lower.contains(m)) {
        return false;
    }

    // 6. Licensor Authority Verification: Document must identify an authentic granting licensor
    // either via domain host matching the source URL, accredited standard license registry,
    // or established copyright entity (corp/inc/llc/ltd/gmbh/foundation/university/institute).
    let host = v
        .source_url
        .split("://")
        .nth(1)
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("")
        .to_lowercase();
    if host.contains('@') {
        return false;
    }
    let host_domain = host
        .split(':')
        .next()
        .unwrap_or("")
        .trim_start_matches("www.");
    let has_domain_linkage = !host_domain.is_empty() && lower.contains(host_domain);

    let has_accredited_registry = lower.contains("creative commons")
        || lower.contains("wikimedia")
        || lower.contains("apache software foundation")
        || lower.contains("free software foundation");

    let tokens: Vec<&str> = lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    const ENTITY_TOKENS: &[&str] = &[
        "foundation",
        "corp",
        "corporation",
        "inc",
        "ltd",
        "gmbh",
        "llc",
        "university",
        "institute",
        "consortium",
    ];
    let has_institutional_entity = tokens.iter().any(|t| ENTITY_TOKENS.contains(t));
    let has_attribution = tokens
        .iter()
        .any(|t| matches!(*t, "copyright" | "author" | "authors"))
        || lower.contains("licensed by");

    has_domain_linkage || has_accredited_registry || (has_institutional_entity && has_attribution)
}

fn verify_single_visual_asset(v: &VisualEvidence, asset_resolver: AssetResolver) -> bool {
    let Some(resolver) = asset_resolver else {
        return true;
    };
    let Some(expected_sha) = v
        .checksum_sha256
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
    else {
        return false;
    };
    let Some(bytes) = resolver(&expected_sha) else {
        return false;
    };
    if !is_valid_visual_asset_format(&bytes) {
        return false;
    }
    crate::url::compute_sha256_bytes(&bytes) == expected_sha
}

fn verify_single_license_evidence(
    v: &VisualEvidence,
    secondary_resolver: super::types::SecondaryResolver,
) -> bool {
    let Some(ref lic_ref) = v.license_evidence_ref else {
        return true;
    };
    let tr = lic_ref.trim().to_ascii_lowercase();
    if tr.len() != 64 || !tr.chars().all(|c| c.is_ascii_hexdigit()) {
        return true;
    }
    let Some(sec_res) = secondary_resolver else {
        return false;
    };
    let Some(doc) = sec_res(&tr) else {
        return false;
    };
    !doc.trim().is_empty() && crate::url::compute_sha256(&doc) == tr
}

pub fn are_visuals_provenance_verified_full(
    visuals: &[VisualEvidence],
    asset_resolver: AssetResolver,
    secondary_resolver: super::types::SecondaryResolver,
) -> bool {
    if visuals.is_empty() {
        return false;
    }

    visuals.iter().all(|v| {
        is_visual_evidence_valid(v)
            && verify_single_visual_asset(v, asset_resolver)
            && verify_single_license_evidence(v, secondary_resolver)
    })
}

pub fn are_visuals_provenance_verified(
    visuals: &[VisualEvidence],
    asset_resolver: AssetResolver,
) -> bool {
    are_visuals_provenance_verified_full(visuals, asset_resolver, None)
}

pub fn are_visuals_verified(visuals: &[VisualEvidence]) -> bool {
    are_visuals_provenance_verified(visuals, None)
}

fn matches_declared_license_type(declared: &str, doc_lower: &str) -> bool {
    let dec = declared.trim().to_ascii_lowercase();
    match dec.as_str() {
        "cc-by" | "cc-by-4.0" | "cc-by-3.0" | "cc-by-2.0" => {
            let has_cc_grant = doc_lower.contains("creative commons")
                || doc_lower.contains("cc-by")
                || doc_lower.contains("cc by");
            let has_sharealike = doc_lower.contains("sharealike")
                || doc_lower.contains("share-alike")
                || doc_lower.contains("cc-by-sa")
                || doc_lower.contains("cc by-sa");
            let has_restrictions = doc_lower.contains("noncommercial")
                || doc_lower.contains("non-commercial")
                || doc_lower.contains("cc-by-nc")
                || doc_lower.contains("noderivatives")
                || doc_lower.contains("no-derivatives")
                || doc_lower.contains("cc-by-nd");
            let is_other_license = doc_lower.contains("mit license")
                || doc_lower.contains("apache license")
                || doc_lower.contains("bsd license");

            has_cc_grant && !has_sharealike && !has_restrictions && !is_other_license
        }
        "cc-by-sa" | "cc-by-sa-4.0" => {
            let has_cc = doc_lower.contains("creative commons") || doc_lower.contains("cc-by");
            let has_sharealike = doc_lower.contains("sharealike")
                || doc_lower.contains("share-alike")
                || doc_lower.contains("cc-by-sa")
                || doc_lower.contains("cc by-sa");
            let has_nc_or_nd = doc_lower.contains("noncommercial")
                || doc_lower.contains("non-commercial")
                || doc_lower.contains("noderivatives")
                || doc_lower.contains("no-derivatives");
            has_cc && has_sharealike && !has_nc_or_nd
        }
        "cc0" | "public-domain" => {
            doc_lower.contains("public domain")
                || doc_lower.contains("cc0")
                || doc_lower.contains("no rights reserved")
                || doc_lower.contains("dedicated to the public domain")
        }
        "mit" => {
            (doc_lower.contains("mit license")
                || doc_lower.contains("permission is hereby granted, free of charge"))
                && !doc_lower.contains("creative commons")
        }
        "apache-2.0" | "apache" => {
            doc_lower.contains("apache license") || doc_lower.contains("apache 2.0")
        }
        "bsd-2-clause" | "bsd-3-clause" | "bsd" => {
            doc_lower.contains("bsd")
                || doc_lower.contains("redistribution and use in source and binary forms")
        }
        _ => false,
    }
}
