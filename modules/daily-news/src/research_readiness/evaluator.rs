//! Research readiness evaluation engine and multi-stage verification pipeline.

use super::types::{
    AssetResolver, AuditResolver, ClaimEvidence, ClaimGroundingStatus, ContentOrigin, EvidenceRef,
    PrimarySourceEvidence, ReadinessStatus, ResearchReadiness, SecondaryResolver, VisualEvidence,
};
use super::verification::{
    is_claim_independently_verified_with_audit_resolver, is_verification_record_valid,
};
use super::visual::are_visuals_provenance_verified_full;

fn snapshot_contains_excerpt(snapshot_text: &str, excerpt: &str) -> bool {
    let tr_excerpt = excerpt.trim();
    if snapshot_text.contains(tr_excerpt) {
        return true;
    }
    let norm_excerpt = tr_excerpt
        .split_whitespace()
        .collect::<Vec<&str>>()
        .join(" ");
    let cleaned_snapshot = crate::domain::extract_main_text(snapshot_text);
    if cleaned_snapshot.contains(&norm_excerpt) {
        return true;
    }
    let mut cleaned = String::with_capacity(snapshot_text.len());
    let mut in_tag = false;
    for c in snapshot_text.chars() {
        if c == '<' {
            in_tag = true;
        } else if c == '>' {
            in_tag = false;
            cleaned.push(' ');
        } else if !in_tag {
            cleaned.push(c);
        }
    }
    let norm_clean = cleaned.split_whitespace().collect::<Vec<&str>>().join(" ");
    norm_clean.contains(&norm_excerpt)
}

#[inline]
fn build_readiness(status: ReadinessStatus, reason: String, missing: &str) -> ResearchReadiness {
    ResearchReadiness {
        status,
        reasons: vec![reason],
        missing_fields: if missing.is_empty() {
            vec![]
        } else {
            vec![missing.to_string()]
        },
        contract_version: "2.0".to_string(),
    }
}

fn check_primary_source(
    primary_source: Option<&PrimarySourceEvidence>,
    snapshot_text: Option<&str>,
) -> Result<String, ResearchReadiness> {
    let has_source = matches!(
        primary_source,
        Some(s) if s.fetch_status == "SUCCESS"
            && !s.url.trim().is_empty()
            && s.snapshot_ref.as_deref().is_some_and(|r| !r.trim().is_empty())
            && s.snapshot_sha256.as_deref().is_some_and(|h| {
                let trimmed = h.trim();
                trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit())
            })
    );

    if !has_source {
        return Err(build_readiness(
            ReadinessStatus::NeedsSource,
            "Primary article has not been captured or verified".to_string(),
            "primary_source",
        ));
    }

    let primary_sha = primary_source
        .and_then(|s| s.snapshot_sha256.as_deref())
        .map(|h| h.trim().to_ascii_lowercase())
        .unwrap_or_default();

    if let Some(text) = snapshot_text {
        let computed_sha = crate::url::compute_sha256(text);
        if computed_sha != primary_sha {
            return Err(build_readiness(
                ReadinessStatus::NeedsSource,
                format!("Snapshot SHA-256 mismatch against stored primary source (expected {primary_sha}, computed {computed_sha})"),
                "valid_snapshot_sha256",
            ));
        }
    }

    Ok(primary_sha)
}

fn has_contradictory_negation(exc_lower: &str) -> bool {
    const NEGATION_PATTERNS: &[&str] = &[
        "not been benchmarked",
        "has not been benchmarked",
        "have not been benchmarked",
        "has not been tested",
        "untested",
        "unbenchmarked",
        "unproven",
        "no evidence of",
        "not yet tested",
        "failed to reduce",
        "did not decrease",
        "did not improve",
    ];
    NEGATION_PATTERNS.iter().any(|neg| exc_lower.contains(neg))
}

fn has_semantic_polarity_conflict(stmt_lower: &str, exc_lower: &str) -> bool {
    const OPPOSING_POLARITY_GROUPS: &[(&[&str], &[&str])] = &[
        (
            &[
                "increase",
                "increased",
                "increasing",
                "higher",
                "rise",
                "rose",
                "rising",
                "grow",
                "grew",
                "growth",
            ],
            &[
                "decrease",
                "decreased",
                "decreasing",
                "lower",
                "drop",
                "dropped",
                "dropping",
                "fell",
                "reduction",
                "reduced",
            ],
        ),
        (
            &[
                "improve",
                "improved",
                "improving",
                "improvement",
                "faster",
                "speedup",
                "accelerate",
                "boost",
            ],
            &[
                "degrade",
                "degraded",
                "degradation",
                "regression",
                "slower",
                "slowdown",
                "bottleneck",
            ],
        ),
        (
            &[
                "success",
                "successful",
                "succeeded",
                "pass",
                "passed",
                "passing",
            ],
            &["fail", "failed", "failing", "failure", "crash", "crashed"],
        ),
        (
            &["enable", "enabled", "enabling", "activated"],
            &["disable", "disabled", "disabling", "deactivated"],
        ),
    ];

    let stmt_words: Vec<&str> = stmt_lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    let exc_words: Vec<&str> = exc_lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();

    for &(pos_words, neg_words) in OPPOSING_POLARITY_GROUPS {
        let stmt_has_pos = pos_words.iter().any(|&w| stmt_words.contains(&w));
        let stmt_has_neg = neg_words.iter().any(|&w| stmt_words.contains(&w));

        let exc_has_pos = pos_words.iter().any(|&w| exc_words.contains(&w));
        let exc_has_neg = neg_words.iter().any(|&w| exc_words.contains(&w));

        if (stmt_has_pos && !stmt_has_neg && exc_has_neg && !exc_has_pos)
            || (stmt_has_neg && !stmt_has_pos && exc_has_pos && !exc_has_neg)
        {
            return true;
        }
    }
    false
}

fn is_metric_token_corroborated(clean: &str, exc_lower: &str) -> bool {
    if clean.contains('%') {
        return exc_lower.contains(clean);
    }
    if let Some(multiplier) = clean.strip_suffix('x') {
        if !multiplier.is_empty() && multiplier.chars().all(|c| c.is_ascii_digit()) {
            return exc_lower.contains(clean);
        }
    }
    const METRIC_SUFFIXES: &[&str] = &["ms", "kb", "mb", "gb", "qps"];
    for suffix in METRIC_SUFFIXES {
        if let Some(num_part) = clean.strip_suffix(suffix) {
            if !num_part.is_empty() && num_part.chars().all(|c| c.is_ascii_digit()) {
                return exc_lower.contains(clean);
            }
        }
    }
    true
}

fn are_empirical_metrics_corroborated(stmt_lower: &str, exc_lower: &str) -> bool {
    for w in stmt_lower.split_whitespace() {
        let clean = w.trim_matches(|c: char| !c.is_alphanumeric() && c != '%');
        if !is_metric_token_corroborated(clean, exc_lower) {
            return false;
        }
    }
    true
}

fn is_informative_overlap_entailed(stmt_trimmed: &str, exc_lower: &str) -> bool {
    let content_statement = if let Some((_, rest)) = stmt_trimmed.split_once(':') {
        rest.trim()
    } else {
        stmt_trimmed
    };
    let content_lower = content_statement.to_lowercase();

    const STOPWORDS: &[&str] = &[
        "the",
        "a",
        "an",
        "is",
        "are",
        "was",
        "were",
        "of",
        "in",
        "to",
        "for",
        "with",
        "on",
        "at",
        "by",
        "from",
        "and",
        "or",
        "that",
        "this",
        "it",
        "technical",
        "identified",
        "observed",
        "problem",
        "solution",
        "outcome",
        "claim",
        "approach",
        "remedy",
        "architecture",
        "implemented",
        "proposed",
        "company",
        "team",
        "project",
        "system",
        "systems",
        "service",
        "article",
        "report",
        "news",
        "today",
        "yesterday",
        "announced",
        "releases",
        "released",
        "update",
        "updates",
        "features",
        "available",
        "users",
        "platform",
        "production",
        "work",
        "engineering",
        "using",
        "also",
        "into",
    ];

    let informative_tokens: Vec<&str> = content_lower
        .split(|c: char| !c.is_alphanumeric() && c != '%' && c != '-')
        .map(str::trim)
        .filter(|s| s.len() >= 3 && !STOPWORDS.contains(s))
        .collect();

    if informative_tokens.is_empty() {
        return true;
    }

    let matching_count = informative_tokens
        .iter()
        .filter(|&&t| exc_lower.contains(t))
        .count();

    let ratio = matching_count as f64 / informative_tokens.len() as f64;
    if informative_tokens.len() == 1 {
        matching_count == 1
    } else if informative_tokens.len() <= 3 {
        matching_count >= 1 && ratio >= 0.50
    } else {
        matching_count >= 2 && ratio >= 0.50
    }
}

pub fn verify_claim_semantic_entailment(statement: &str, excerpt: &str) -> ClaimGroundingStatus {
    let stmt_trimmed = statement.trim();
    let exc_trimmed = excerpt.trim();

    if stmt_trimmed.is_empty() || exc_trimmed.is_empty() {
        return ClaimGroundingStatus::ExcerptNotFound;
    }

    let stmt_lower = stmt_trimmed.to_lowercase();
    let exc_lower = exc_trimmed.to_lowercase();

    // 1. Negation / contradiction check runs FIRST — before any containment shortcut.
    if has_contradictory_negation(&exc_lower)
        || has_semantic_polarity_conflict(&stmt_lower, &exc_lower)
    {
        return ClaimGroundingStatus::Contradicted;
    }

    // 2. Direct containment check (safe after negation gate)
    if exc_lower.contains(&stmt_lower) || stmt_lower.contains(&exc_lower) {
        return ClaimGroundingStatus::ClaimEntailed;
    }

    // 3. Empirical metric assertions corroboration
    if !are_empirical_metrics_corroborated(&stmt_lower, &exc_lower) {
        return ClaimGroundingStatus::ExcerptFound;
    }

    // 4. Informative term overlap check
    if is_informative_overlap_entailed(stmt_trimmed, &exc_lower) {
        ClaimGroundingStatus::ClaimEntailed
    } else {
        ClaimGroundingStatus::ExcerptFound
    }
}

fn get_grounding_context<'a>(snapshot_text: Option<&'a str>, excerpt: &'a str) -> &'a str {
    let text = match snapshot_text {
        Some(t) => t,
        None => return excerpt,
    };
    if let Some(pos) = text.find(excerpt) {
        let start = text[..pos].rfind(['.', '\n']).map(|i| i + 1).unwrap_or(0);
        let end_offset = pos + excerpt.len();
        let end = text[end_offset..]
            .find(['.', '\n'])
            .map(|i| end_offset + i)
            .unwrap_or(text.len());
        &text[start..end]
    } else {
        excerpt
    }
}

fn is_evidence_ref_grounded(
    r: &EvidenceRef,
    primary_sha: &str,
    claim: &ClaimEvidence,
    snapshot_text: Option<&str>,
    secondary_resolver: SecondaryResolver,
) -> bool {
    let has_locator = r
        .locator
        .as_deref()
        .is_some_and(|loc| !loc.trim().is_empty());
    let has_excerpt = r.excerpt.trim().len() >= 10;
    let ref_str = r.source_ref.trim().to_ascii_lowercase();
    let is_primary = primary_sha == ref_str;

    if !has_locator || !has_excerpt {
        return false;
    }

    let mut secondary_text_opt: Option<String> = None;
    let excerpt_found = if is_primary {
        match snapshot_text {
            Some(text) => snapshot_contains_excerpt(text, &r.excerpt),
            None => true,
        }
    } else {
        let is_valid_hex = ref_str.len() == 64 && ref_str.chars().all(|ch| ch.is_ascii_hexdigit());
        let verified_check = claim.verification_status == "INDEPENDENTLY_VERIFIED"
            && claim
                .verification_record
                .as_ref()
                .is_some_and(is_verification_record_valid);
        let has_secondary_link = claim
            .verification_record
            .as_ref()
            .filter(|vr| is_verification_record_valid(vr))
            .and_then(|vr| vr.secondary_source_ref.as_deref())
            .map(|s| s.trim().to_ascii_lowercase())
            .is_some_and(|s| s == ref_str);

        if !is_valid_hex || !verified_check || !has_secondary_link {
            return false;
        }

        match secondary_resolver {
            Some(resolver) => {
                if let Some(sec_text) = resolver(&ref_str) {
                    let computed_sha = crate::url::compute_sha256(&sec_text);
                    let found =
                        computed_sha == ref_str && snapshot_contains_excerpt(&sec_text, &r.excerpt);
                    if found {
                        secondary_text_opt = Some(sec_text);
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            None => false,
        }
    };

    if !excerpt_found {
        return false;
    }

    if is_primary && snapshot_text.is_none() {
        return true;
    }

    let context = if is_primary {
        get_grounding_context(snapshot_text, &r.excerpt)
    } else {
        get_grounding_context(secondary_text_opt.as_deref(), &r.excerpt)
    };

    let grounding = verify_claim_semantic_entailment(&claim.statement, context);
    matches!(
        grounding,
        ClaimGroundingStatus::ClaimEntailed | ClaimGroundingStatus::IndependentlyVerified
    )
}

fn are_all_claims_grounded(
    claims: &[ClaimEvidence],
    primary_sha: &str,
    snapshot_text: Option<&str>,
    secondary_resolver: SecondaryResolver,
) -> bool {
    claims.iter().all(|c| {
        let valid_status = c.verification_status == "SOURCE_SUPPORTED"
            || c.verification_status == "INDEPENDENTLY_VERIFIED";
        valid_status
            && !c.evidence_refs.is_empty()
            && c.evidence_refs.iter().all(|r| {
                is_evidence_ref_grounded(r, primary_sha, c, snapshot_text, secondary_resolver)
            })
    })
}

fn has_valid_independent_check(claims: &[ClaimEvidence], audit_resolver: AuditResolver) -> bool {
    let has_any = claims
        .iter()
        .any(|c| c.verification_status == "INDEPENDENTLY_VERIFIED");
    has_any
        && claims
            .iter()
            .filter(|c| c.verification_status == "INDEPENDENTLY_VERIFIED")
            .all(|c| is_claim_independently_verified_with_audit_resolver(c, audit_resolver))
}

pub fn evaluate_readiness(
    primary_source: Option<&PrimarySourceEvidence>,
    snapshot_text: Option<&str>,
    claims: &[ClaimEvidence],
    visuals: &[VisualEvidence],
    origin: ContentOrigin,
) -> ResearchReadiness {
    evaluate_readiness_full(
        primary_source,
        snapshot_text,
        claims,
        visuals,
        origin,
        None,
        None,
        None,
    )
}

pub fn evaluate_readiness_with_snapshot_text(
    primary_source: Option<&PrimarySourceEvidence>,
    snapshot_text: Option<&str>,
    claims: &[ClaimEvidence],
    visuals: &[VisualEvidence],
    origin: ContentOrigin,
) -> ResearchReadiness {
    evaluate_readiness_full(
        primary_source,
        snapshot_text,
        claims,
        visuals,
        origin,
        None,
        None,
        None,
    )
}

pub fn evaluate_readiness_with_snapshot_store(
    primary_source: Option<&PrimarySourceEvidence>,
    snapshot_text: Option<&str>,
    claims: &[ClaimEvidence],
    visuals: &[VisualEvidence],
    origin: ContentOrigin,
    secondary_resolver: SecondaryResolver,
) -> ResearchReadiness {
    evaluate_readiness_full(
        primary_source,
        snapshot_text,
        claims,
        visuals,
        origin,
        secondary_resolver,
        None,
        None,
    )
}

fn check_mock_provenance(
    claims: &[ClaimEvidence],
    visuals: &[VisualEvidence],
    asset_resolver: AssetResolver,
) -> bool {
    let has_mock_audit = claims.iter().any(|c| {
        c.verification_record.as_ref().is_some_and(|vr| {
            super::verification::is_mock_reviewer_or_org(&vr.reviewer_id)
                || super::verification::is_mock_reviewer_or_org(&vr.organization)
        })
    });

    let has_mock_visual = visuals.iter().any(|v| {
        v.provenance_status
            .as_deref()
            .is_some_and(|p| p.trim().eq_ignore_ascii_case("mock"))
            || v.asset_ref
                .split(|c: char| !c.is_alphanumeric())
                .any(|tok| tok.eq_ignore_ascii_case("mock") || tok.eq_ignore_ascii_case("dummy"))
            || asset_resolver.is_some_and(|res| {
                v.checksum_sha256
                    .as_deref()
                    .and_then(res)
                    .is_some_and(|bytes| super::visual::is_mock_visual_bytes(&bytes))
            })
    });

    has_mock_audit || has_mock_visual
}

fn check_strict_video_ready_gates(
    claims: &[ClaimEvidence],
    visuals: &[VisualEvidence],
    secondary_resolver: SecondaryResolver,
    audit_resolver: AuditResolver,
    asset_resolver: AssetResolver,
) -> Option<ResearchReadiness> {
    let has_independent = claims
        .iter()
        .any(|c| c.verification_status == "INDEPENDENTLY_VERIFIED");

    let source_verified = has_independent
        && claims
            .iter()
            .filter(|c| c.verification_status == "INDEPENDENTLY_VERIFIED")
            .all(|c| {
                c.verification_record.as_ref().is_some_and(|vr| {
                    if let Some(audit_res) = audit_resolver {
                        if let Some(ref audit_ref) = vr.audit_trail_ref {
                            if let Some(audit_text) = audit_res(audit_ref) {
                                return super::verification::is_audit_source_verified_with_resolver(
                                    &audit_text,
                                    vr,
                                    secondary_resolver,
                                ) && super::verification::is_audit_artifact_corroborated(
                                    &audit_text,
                                    vr,
                                    c,
                                );
                            }
                        }
                    }
                    false
                })
            });

    if !source_verified {
        return Some(build_readiness(
            ReadinessStatus::NeedsVerification,
            "Independent verification lacks verified accredited source provenance or contains self-declared markers across one or more claims".to_string(),
            "source_verified",
        ));
    }

    let media_decodable = visuals.iter().all(|v| {
        if let Some(asset_res) = asset_resolver {
            if let Some(ref sha) = v.checksum_sha256 {
                if let Some(bytes) = asset_res(sha) {
                    return super::visual::is_visual_media_decodable(&bytes);
                }
            }
        }
        false
    });

    if !media_decodable {
        return Some(build_readiness(
            ReadinessStatus::NeedsVisualEvidence,
            "Visual assets are incomplete or undecodable (missing image raster chunks or corrupt media structure)".to_string(),
            "media_decodable",
        ));
    }

    let rights_verified = visuals
        .iter()
        .all(|v| super::visual::is_visual_rights_verified(v, secondary_resolver));

    if !rights_verified {
        return Some(build_readiness(
            ReadinessStatus::NeedsVisualEvidence,
            "Visual asset license rights could not be verified from license evidence document"
                .to_string(),
            "rights_verified",
        ));
    }

    None
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_readiness_full(
    primary_source: Option<&PrimarySourceEvidence>,
    snapshot_text: Option<&str>,
    claims: &[ClaimEvidence],
    visuals: &[VisualEvidence],
    _origin: ContentOrigin,
    secondary_resolver: SecondaryResolver,
    audit_resolver: AuditResolver,
    asset_resolver: AssetResolver,
) -> ResearchReadiness {
    let primary_sha = match check_primary_source(primary_source, snapshot_text) {
        Ok(sha) => sha,
        Err(readiness) => return readiness,
    };

    if claims.is_empty() {
        return build_readiness(
            ReadinessStatus::NeedsResearch,
            "No grounded claims supported by captured primary source".to_string(),
            "claims",
        );
    }

    if !are_all_claims_grounded(claims, &primary_sha, snapshot_text, secondary_resolver) {
        return build_readiness(
            ReadinessStatus::NeedsResearch,
            "One or more claims lack validated evidence references or are not found in primary/secondary source artifacts".to_string(),
            "valid_evidence_refs",
        );
    }

    if !has_valid_independent_check(claims, audit_resolver) {
        return build_readiness(
            ReadinessStatus::NeedsVerification,
            "Independent verification has not been run or lacks accredited verification record with audit trail".to_string(),
            "independent_fact_check",
        );
    }

    if !are_visuals_provenance_verified_full(visuals, asset_resolver, secondary_resolver) {
        return build_readiness(
            ReadinessStatus::NeedsVisualEvidence,
            "No verified visual evidence assets available (assets must have valid checksum SHA-256, approved license, license evidence reference, and verified rights)".to_string(),
            "visual_evidence",
        );
    }

    if snapshot_text.is_none() {
        return build_readiness(
            ReadinessStatus::NeedsResearch,
            "Primary source snapshot bytes must be verified against snapshot storage before video readiness".to_string(),
            "verified_snapshot_text",
        );
    }

    // Full Verification Gate: Resolvers are mandatory to corroborate audit trail and asset bytes
    if audit_resolver.is_none() {
        return build_readiness(
            ReadinessStatus::NeedsVerification,
            "Independent verification audit resolver required to corroborate audit trail bytes before video readiness".to_string(),
            "verified_audit_trail",
        );
    }

    if asset_resolver.is_none() {
        return build_readiness(
            ReadinessStatus::NeedsVisualEvidence,
            "Visual asset byte resolver required to verify visual asset bytes before video readiness".to_string(),
            "verified_visual_bytes",
        );
    }

    if check_mock_provenance(claims, visuals, asset_resolver) {
        return build_readiness(
            ReadinessStatus::MockVerified,
            "Synthetically verified with mock/test artifacts; trusted accredited issuer and production media binary required for VIDEO_READY".to_string(),
            "trusted_production_evidence",
        );
    }

    if let Some(gate_err) = check_strict_video_ready_gates(
        claims,
        visuals,
        secondary_resolver,
        audit_resolver,
        asset_resolver,
    ) {
        return gate_err;
    }

    build_readiness(
        ReadinessStatus::VideoReady,
        "All primary source, claim, and visual verification criteria satisfied with trusted provenance".to_string(),
        "",
    )
}
