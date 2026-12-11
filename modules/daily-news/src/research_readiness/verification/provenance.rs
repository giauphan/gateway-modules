//! Provenance classification, domain matching, and cryptographic/attestation verification.

use super::attribution::has_auditor_attribution;
use super::corroboration::is_audit_artifact_corroborated;
use super::crypto::{
    locate_attestation_bounds, BEGIN_GW_ATTESTATION, BEGIN_TRUSTED_ATTESTATION, END_GW_ATTESTATION,
    END_TRUSTED_ATTESTATION,
};
use super::issuers::{
    contains_accredited_phrase, find_accredited_issuer, get_accredited_domains,
    is_mock_organization, is_mock_reviewer_or_org,
};
use crate::research_readiness::types::{ClaimEvidence, SecondaryResolver, VerificationRecord};
use crate::source_capture::find_ascii_ci;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditProvenanceStatus {
    Unverified,
    AuditContentMatched,
    ResolvedDocument,
    IssuerAuthenticated,
}

pub fn check_audit_provenance_level(
    audit_text: &str,
    rec: &VerificationRecord,
    claim: &ClaimEvidence,
) -> AuditProvenanceStatus {
    check_audit_provenance_level_with_resolver(audit_text, rec, claim, None)
}

fn has_resolved_document_linkage(
    rec: &VerificationRecord,
    secondary_resolver: SecondaryResolver,
) -> bool {
    let Some(res) = secondary_resolver else {
        return false;
    };
    let Some(ref sec_ref) = rec.secondary_source_ref else {
        return false;
    };
    let doc_opt = res(sec_ref).or_else(|| {
        let hash = crate::url::compute_sha256(sec_ref);
        res(&hash)
    });
    doc_opt.is_some_and(|d| !d.trim().is_empty())
}

pub fn check_audit_provenance_level_with_resolver(
    audit_text: &str,
    rec: &VerificationRecord,
    claim: &ClaimEvidence,
    secondary_resolver: SecondaryResolver,
) -> AuditProvenanceStatus {
    if !is_audit_artifact_corroborated(audit_text, rec, claim) {
        return AuditProvenanceStatus::Unverified;
    }

    if is_audit_source_verified_with_resolver(audit_text, rec, secondary_resolver) {
        AuditProvenanceStatus::IssuerAuthenticated
    } else if has_resolved_document_linkage(rec, secondary_resolver) {
        AuditProvenanceStatus::ResolvedDocument
    } else {
        AuditProvenanceStatus::AuditContentMatched
    }
}

pub fn is_audit_source_verified(audit_text: &str, rec: &VerificationRecord) -> bool {
    is_audit_source_verified_with_resolver(audit_text, rec, None)
}

pub(crate) fn has_untrusted_audit_markers(lower: &str) -> bool {
    const UNTRUSTED_AUDIT_MARKERS: &[&str] = &[
        "not an official report",
        "self-certified",
        "self-assessment",
        "self-evaluation",
        "self-audit",
        "self-reported",
        "self-generated",
        "self-declared",
        "internal evaluation",
        "internal review only",
        "internal notes only",
        "unverified draft",
        "unofficial draft",
        "author audit",
        "author-verified",
        "user-generated",
        "unaccredited report",
        "unverified document",
        "author statement",
        "simulated report",
        "mock verification",
        "draft evaluation",
    ];
    UNTRUSTED_AUDIT_MARKERS.iter().any(|m| lower.contains(m))
}

/// Extracts only the signed/attested body preceding an attestation envelope.
/// Returns `None` if an attestation marker is present with malformed framing or
/// non-whitespace trailing text after `-----END ... ATTESTATION-----`.
pub(crate) fn extract_audit_body(audit_text: &str) -> Option<&str> {
    let has_any_attestation_marker = find_ascii_ci(audit_text, BEGIN_GW_ATTESTATION).is_some()
        || find_ascii_ci(audit_text, END_GW_ATTESTATION).is_some()
        || find_ascii_ci(audit_text, BEGIN_TRUSTED_ATTESTATION).is_some()
        || find_ascii_ci(audit_text, END_TRUSTED_ATTESTATION).is_some();

    if has_any_attestation_marker {
        let (start_idx, _, _) = locate_attestation_bounds(audit_text)?;
        Some(audit_text.get(..start_idx)?.trim())
    } else {
        Some(audit_text.trim())
    }
}

pub(crate) fn check_authoritative_domain_match(
    sec_ref: &str,
    accred: &str,
    domains: &[&str],
    rec: &VerificationRecord,
    secondary_resolver: SecondaryResolver,
) -> bool {
    let sec_tr = sec_ref.trim().to_lowercase();
    let matches_domain = domains.iter().any(|d| {
        sec_tr.starts_with(&format!("https://{d}/"))
            || sec_tr.starts_with(&format!("https://www.{d}/"))
    });
    if !matches_domain {
        return false;
    }

    let Some(res) = secondary_resolver else {
        return false;
    };
    let resolved_doc = res(sec_ref).or_else(|| {
        let hash = crate::url::compute_sha256(sec_ref);
        res(&hash)
    });
    let Some(doc) = resolved_doc else {
        return false;
    };

    let Some(doc_body) = extract_audit_body(&doc) else {
        return false;
    };
    let full_doc_lower = doc.to_lowercase();
    let res_lower = doc_body.to_lowercase();
    if has_untrusted_audit_markers(&full_doc_lower) || res_lower.len() < 30 {
        return false;
    }

    const AUTHENTIC_REPORT_MARKERS: &[&str] = &[
        "audit report",
        "audit trail",
        "audit findings",
        "security assessment",
        "formal verification",
        "benchmark evaluation",
        "benchmark report",
        "benchmarking",
        "verification report",
        "evaluation report",
        "technical review",
        "certification report",
        "security review",
    ];
    if !AUTHENTIC_REPORT_MARKERS
        .iter()
        .any(|m| res_lower.contains(m))
    {
        return false;
    }

    let matches_record = rec
        .audit_trail_ref
        .as_deref()
        .is_some_and(|r| !r.trim().is_empty() && res_lower.contains(&r.trim().to_lowercase()))
        || (!rec.record_id.trim().is_empty()
            && res_lower.contains(&rec.record_id.trim().to_lowercase()))
        || (!rec.reviewer_id.trim().is_empty()
            && res_lower.contains(&rec.reviewer_id.trim().to_lowercase()))
        || (rec.secondary_source_ref.as_deref().is_some_and(|s| {
            let report_slug = s.split('/').next_back().unwrap_or("").trim().to_lowercase();
            !report_slug.is_empty() && res_lower.contains(&report_slug)
        }));

    contains_accredited_phrase(&res_lower, accred) && matches_record
}

pub(crate) fn verify_cryptographic_provenance(
    audit_text: &str,
    lower: &str,
    accred: &str,
    domains: &[&str],
    rec: &VerificationRecord,
    secondary_resolver: SecondaryResolver,
) -> bool {
    let has_crypto_envelope = (lower.contains("-----begin pgp signature-----")
        || lower.contains("-----begin pgp signed message-----")
        || lower.contains("-----begin digital signature-----"))
        && (lower.contains("-----end pgp") || lower.contains("-----end digital signature-----"));

    let has_digital_sig_header = lower.contains("signature:")
        || lower.contains("signed-by:")
        || lower.contains("cryptographic signature");

    let has_supported_algo =
        lower.contains("ed25519") || lower.contains("secp256k1") || lower.contains("rsa");

    if !has_crypto_envelope && (!has_digital_sig_header || !has_supported_algo) {
        return false;
    }

    let Some(sec_ref) = rec.secondary_source_ref.as_deref() else {
        return false;
    };
    if !check_authoritative_domain_match(sec_ref, accred, domains, rec, secondary_resolver) {
        return false;
    }

    // Attempt cryptographic attestation verification
    if let Some(parsed) = super::crypto::parse_attestation_envelope(audit_text) {
        let Some(actual_body) = extract_audit_body(audit_text) else {
            return false;
        };
        if actual_body.is_empty() {
            return false;
        };
        let audit_text_sha = crate::url::compute_sha256(audit_text);
        let actual_body_sha = crate::url::compute_sha256(actual_body);
        if find_accredited_issuer(&parsed.issuer) == Some(accred)
            && super::crypto::verify_parsed_attestation_with_body(
                &parsed,
                sec_ref,
                rec.audit_trail_ref.as_deref(),
                Some(&audit_text_sha),
                Some(&actual_body_sha),
                super::crypto::global_trust_store(),
            )
        {
            return true;
        }
    }

    // In absence of verified cryptographic envelope with known key in trust store, fail closed
    false
}

pub(crate) fn verify_trusted_fetch_attestation(
    audit_text: &str,
    lower: &str,
    accred: &str,
    domains: &[&str],
    rec: &VerificationRecord,
    secondary_resolver: SecondaryResolver,
) -> bool {
    let Some(sec_ref) = rec.secondary_source_ref.as_deref() else {
        return false;
    };
    if !check_authoritative_domain_match(sec_ref, accred, domains, rec, secondary_resolver) {
        return false;
    }

    let has_attestation_markers = (lower.contains(BEGIN_GW_ATTESTATION)
        || lower.contains(BEGIN_TRUSTED_ATTESTATION)
        || lower.contains("gateway-attestation:")
        || lower.contains("trusted-fetch-attestation:"))
        && (lower.contains("tls_verified: true")
            || lower.contains("tls-verified: true")
            || lower.contains("attested_issuer:"));

    if !has_attestation_markers {
        return false;
    }

    let Some(parsed) = super::crypto::parse_attestation_envelope(audit_text) else {
        return false;
    };

    if find_accredited_issuer(&parsed.issuer) != Some(accred) {
        return false;
    }

    let Some(actual_body) = extract_audit_body(audit_text) else {
        return false;
    };
    if actual_body.is_empty() {
        return false;
    };
    let audit_text_sha = crate::url::compute_sha256(audit_text);
    let actual_body_sha = crate::url::compute_sha256(actual_body);
    super::crypto::verify_parsed_attestation_with_body(
        &parsed,
        sec_ref,
        rec.audit_trail_ref.as_deref(),
        Some(&audit_text_sha),
        Some(&actual_body_sha),
        super::crypto::global_trust_store(),
    )
}

pub fn is_audit_source_verified_with_resolver(
    audit_text: &str,
    rec: &VerificationRecord,
    secondary_resolver: SecondaryResolver,
) -> bool {
    let Some(body) = extract_audit_body(audit_text) else {
        return false;
    };
    if body.is_empty() {
        return false;
    }

    let lower = audit_text.trim().to_lowercase();
    if has_untrusted_audit_markers(&lower) {
        return false;
    }

    let org_lower = rec.organization.trim().to_lowercase();
    if is_mock_organization(&org_lower) || is_mock_reviewer_or_org(&rec.reviewer_id) {
        return false;
    }

    let Some(accred) = find_accredited_issuer(&org_lower) else {
        return false;
    };
    let body_lower = body.to_lowercase();
    if !contains_accredited_phrase(&body_lower, accred)
        || !has_auditor_attribution(&body_lower, accred)
    {
        return false;
    }

    let domains = get_accredited_domains(accred);
    verify_cryptographic_provenance(audit_text, &lower, accred, domains, rec, secondary_resolver)
        || verify_trusted_fetch_attestation(
            audit_text,
            &lower,
            accred,
            domains,
            rec,
            secondary_resolver,
        )
}
