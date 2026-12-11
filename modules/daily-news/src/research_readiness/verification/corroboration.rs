//! Independent claim verification and audit artifact corroboration rules.

use super::attribution::has_auditor_attribution;
use super::issuers::{
    contains_accredited_phrase, find_accredited_issuer, find_mock_issuer,
    is_verification_record_valid,
};
use super::provenance::{extract_audit_body, has_untrusted_audit_markers};
use crate::research_readiness::types::{AuditResolver, ClaimEvidence, VerificationRecord};

pub fn is_audit_artifact_corroborated(
    audit_text: &str,
    rec: &VerificationRecord,
    claim: &ClaimEvidence,
) -> bool {
    let Some(signed_body) = extract_audit_body(audit_text) else {
        return false;
    };
    if signed_body.len() < 100 {
        return false;
    }

    let full_lower = audit_text.trim().to_lowercase().replace('\u{2019}', "'");
    if has_untrusted_audit_markers(&full_lower) {
        return false;
    }

    let lower = signed_body.to_lowercase().replace('\u{2019}', "'");

    let org_lower = rec.organization.trim().to_lowercase();
    if org_lower.is_empty() {
        return false;
    }
    let Some(accred_name) =
        find_accredited_issuer(&org_lower).or_else(|| find_mock_issuer(&org_lower))
    else {
        return false;
    };
    if !contains_accredited_phrase(&lower, accred_name) {
        return false;
    }

    if !has_auditor_attribution(&lower, accred_name) {
        return false;
    }

    if has_untrusted_audit_markers(&lower) {
        return false;
    }

    const AUDIT_VERDICT_TOKENS: &[&str] = &[
        "verified",
        "audit",
        "confirmed",
        "finding",
        "findings",
        "reproduced",
        "pass",
        "benchmark",
        "accredited",
        "certik",
        "trail of bits",
        "openzeppelin",
        "laboratory",
    ];

    let verdict_count = AUDIT_VERDICT_TOKENS
        .iter()
        .filter(|tok| lower.contains(*tok))
        .count();
    if verdict_count < 2 {
        return false;
    }

    let claim_tokens: Vec<&str> = claim
        .statement
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| s.len() >= 4)
        .collect();
    !claim_tokens.is_empty()
        && (claim_tokens
            .iter()
            .any(|tok| lower.contains(&tok.to_lowercase()))
            || lower.contains(&claim.claim_id.to_lowercase()))
}

pub fn is_claim_independently_verified_with_audit_resolver(
    claim: &ClaimEvidence,
    audit_resolver: AuditResolver,
) -> bool {
    if claim.verification_status != "INDEPENDENTLY_VERIFIED" {
        return false;
    }
    let rec = match claim.verification_record.as_ref() {
        Some(r) => r,
        None => return false,
    };

    if !is_verification_record_valid(rec) {
        return false;
    }

    if let Some(resolver) = audit_resolver {
        let audit_ref = match rec.audit_trail_ref.as_deref() {
            Some(a) => a.trim().to_ascii_lowercase(),
            None => return false,
        };

        match resolver(&audit_ref) {
            Some(audit_text) => {
                let computed = crate::url::compute_sha256(&audit_text);
                if computed != audit_ref {
                    return false;
                }
                if !is_audit_artifact_corroborated(&audit_text, rec, claim) {
                    return false;
                }
            }
            None => return false,
        }
    }

    true
}

pub fn is_claim_independently_verified(claim: &ClaimEvidence) -> bool {
    is_claim_independently_verified_with_audit_resolver(claim, None)
}
