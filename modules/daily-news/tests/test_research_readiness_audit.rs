//! Continuation of research readiness verification tests split from `test_research_readiness.rs`
//! to keep every file strictly under the 800-line ceiling.

use daily_news::domain::{
    compute_sha256, evaluate_readiness, evaluate_readiness_with_snapshot_text, ClaimEvidence,
    ContentOrigin, EvidenceRef, PrimarySourceEvidence, ReadinessStatus, VerificationRecord,
    VisualEvidence,
};

fn sample_visual(asset_ref: &str, kind: &str, source_url: &str) -> VisualEvidence {
    VisualEvidence {
        asset_ref: asset_ref.to_string(),
        kind: kind.to_string(),
        source_url: source_url.to_string(),
        source_snapshot_ref: None,
        license_status: Some("cc-by".to_string()),
        provenance_status: Some("verified".to_string()),
        checksum_sha256: Some(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
        ),
        license_evidence_ref: Some("https://example.com/license".to_string()),
        verified_rights: Some(true),
    }
}

fn sample_verification_record(org: &str) -> VerificationRecord {
    VerificationRecord {
        record_id: "vr_test_01".to_string(),
        verified_at: "2026-11-04T05:00:00Z".to_string(),
        reviewer_id: "accredited_reviewer_01".to_string(),
        organization: org.to_string(),
        method: "reproducible_benchmark".to_string(),
        audit_trail_ref: Some(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
        ),
        secondary_source_ref: None,
    }
}

#[test]
fn test_single_claim_independent_not_enough_if_other_claims_unverified() {
    let source = PrimarySourceEvidence {
        url: "https://example.com/benchmark".to_string(),
        fetch_status: "SUCCESS".to_string(),
        content_quality: Some("ARTICLE_CONTENT_VALID".to_string()),
        content_type: Some("text/html".to_string()),
        title: Some("Benchmark".to_string()),
        published_at: None,
        excerpt: Some("We measured 4x improvement in throughput.".to_string()),
        snapshot_ref: Some(".state/evidence/1234.txt".to_string()),
        snapshot_sha256: Some(
            "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef".to_string(),
        ),
        captured_at: Some("2026-11-03T12:00:00Z".to_string()),
        extraction_method: Some("conservative_html".to_string()),
    };

    let claims = vec![
        ClaimEvidence {
            claim_id: "c1".to_string(),
            statement: "4x improvement".to_string(),
            evidence_refs: vec![EvidenceRef {
                source_ref: "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
                    .to_string(),
                excerpt: "We measured 4x improvement in throughput.".to_string(),
                locator: Some("p:2".to_string()),
            }],
            verification_status: "INDEPENDENTLY_VERIFIED".to_string(),
            reviewer: Some("Benchmarking Laboratory QA".to_string()),
            verification_record: None,
        },
        ClaimEvidence {
            claim_id: "c2".to_string(),
            statement: "Unverified wild claim".to_string(),
            evidence_refs: vec![],
            verification_status: "UNVERIFIED".to_string(),
            reviewer: None,
            verification_record: None,
        },
    ];

    let visuals = vec![sample_visual(
        "vis_1",
        "chart",
        "https://example.com/chart.png",
    )];

    let readiness = evaluate_readiness(
        Some(&source),
        None,
        &claims,
        &visuals,
        ContentOrigin::Article,
    );
    assert_ne!(readiness.status, ReadinessStatus::VideoReady);
    assert_eq!(readiness.status, ReadinessStatus::NeedsResearch);
}

#[test]
fn test_unverified_snapshot_text_fails_closed_cannot_yield_video_ready() {
    let source = PrimarySourceEvidence {
        url: "https://example.com/benchmark".to_string(),
        fetch_status: "SUCCESS".to_string(),
        content_quality: Some("ARTICLE_CONTENT_VALID".to_string()),
        content_type: Some("text/html".to_string()),
        title: Some("Benchmark Results".to_string()),
        published_at: None,
        excerpt: Some("We measured 4x improvement".to_string()),
        snapshot_ref: Some(".state/evidence/1234.txt".to_string()),
        snapshot_sha256: Some(
            "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef".to_string(),
        ),
        captured_at: Some("2026-11-03T12:00:00Z".to_string()),
        extraction_method: Some("conservative_html".to_string()),
    };

    let claims = vec![ClaimEvidence {
        claim_id: "c1".to_string(),
        statement: "4x latency improvement".to_string(),
        evidence_refs: vec![EvidenceRef {
            source_ref: "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
                .to_string(),
            excerpt: "We measured 4x improvement".to_string(),
            locator: Some("Paragraph 3".to_string()),
        }],
        verification_status: "INDEPENDENTLY_VERIFIED".to_string(),
        reviewer: None,
        verification_record: Some(sample_verification_record("Benchmarking Laboratory")),
    }];

    let visuals = vec![sample_visual(
        "vis_1",
        "chart",
        "https://example.com/chart.png",
    )];

    let readiness = evaluate_readiness(
        Some(&source),
        None,
        &claims,
        &visuals,
        ContentOrigin::Article,
    );
    assert_ne!(readiness.status, ReadinessStatus::VideoReady);
    assert_eq!(readiness.status, ReadinessStatus::NeedsResearch);
    assert!(readiness
        .missing_fields
        .contains(&"verified_snapshot_text".to_string()));
}

#[test]
fn test_fake_reviewer_tokens_rejected_needs_verification() {
    let snapshot_text = "Benchmark Results: We measured 4x improvement across systems.";
    let sha256 = compute_sha256(snapshot_text);

    let source = PrimarySourceEvidence {
        url: "https://example.com/benchmark".to_string(),
        fetch_status: "SUCCESS".to_string(),
        content_quality: Some("ARTICLE_CONTENT_VALID".to_string()),
        content_type: Some("text/html".to_string()),
        title: Some("Benchmark Results".to_string()),
        published_at: None,
        excerpt: Some("We measured 4x improvement across systems.".to_string()),
        snapshot_ref: Some(format!(".state/evidence/{sha256}.txt")),
        snapshot_sha256: Some(sha256.clone()),
        captured_at: Some("2026-11-03T12:00:00Z".to_string()),
        extraction_method: Some("conservative_html".to_string()),
    };

    let visuals = vec![sample_visual(
        "vis_1",
        "chart",
        "https://example.com/chart.png",
    )];

    let fake_reviewers = [
        "QA team",
        "alice_qa",
        "Reviewer 1",
        "expert",
        "fake_reviewer",
        "test_qa",
    ];

    for fake_rev in fake_reviewers {
        let claims = vec![ClaimEvidence {
            claim_id: "c1".to_string(),
            statement: "4x latency improvement".to_string(),
            evidence_refs: vec![EvidenceRef {
                source_ref: sha256.clone(),
                excerpt: "We measured 4x improvement across systems.".to_string(),
                locator: Some("Paragraph 3".to_string()),
            }],
            verification_status: "INDEPENDENTLY_VERIFIED".to_string(),
            reviewer: Some(fake_rev.to_string()),
            verification_record: None,
        }];

        let readiness = evaluate_readiness_with_snapshot_text(
            Some(&source),
            Some(snapshot_text),
            &claims,
            &visuals,
            ContentOrigin::Article,
        );
        assert_eq!(readiness.status, ReadinessStatus::NeedsVerification);
    }
}

#[test]
fn test_verification_record_structured_evidence() {
    let snapshot_text =
        "Verified cryptographic audit findings: All signature boundaries are hardened.";
    let sha256 = compute_sha256(snapshot_text);

    let source = PrimarySourceEvidence {
        url: "https://example.com/audit".to_string(),
        fetch_status: "SUCCESS".to_string(),
        content_quality: Some("ARTICLE_CONTENT_VALID".to_string()),
        content_type: Some("text/html".to_string()),
        title: Some("Audit Report".to_string()),
        published_at: None,
        excerpt: Some("All signature boundaries are hardened.".to_string()),
        snapshot_ref: Some(format!(".state/evidence/{sha256}.txt")),
        snapshot_sha256: Some(sha256.clone()),
        captured_at: Some("2026-11-04T05:00:00Z".to_string()),
        extraction_method: Some("conservative_html".to_string()),
    };

    let record = VerificationRecord {
        record_id: "vr_audit_001".to_string(),
        verified_at: "2026-11-04T05:00:00Z".to_string(),
        reviewer_id: "lead_auditor_42".to_string(),
        organization: "CertiK Security Laboratory".to_string(),
        method: "cryptographic_audit".to_string(),
        audit_trail_ref: Some(compute_sha256(
            "Certik Cryptographic Audit Report #2026-001",
        )),
        secondary_source_ref: None,
    };

    let claims = vec![ClaimEvidence {
        claim_id: "c_audit_1".to_string(),
        statement: "All signature boundaries are hardened".to_string(),
        evidence_refs: vec![EvidenceRef {
            source_ref: sha256,
            excerpt: "All signature boundaries are hardened.".to_string(),
            locator: Some("section:findings".to_string()),
        }],
        verification_status: "INDEPENDENTLY_VERIFIED".to_string(),
        reviewer: None,
        verification_record: Some(record),
    }];

    let visuals = vec![sample_visual(
        "vis_audit_diagram",
        "diagram",
        "https://example.com/diagram.png",
    )];

    let readiness = evaluate_readiness_with_snapshot_text(
        Some(&source),
        Some(snapshot_text),
        &claims,
        &visuals,
        ContentOrigin::Article,
    );
    assert_ne!(readiness.status, ReadinessStatus::VideoReady);
    assert_eq!(readiness.status, ReadinessStatus::NeedsVerification);

    let base_audit = "Official Cryptographic Audit Report from CertiK (https://certik.com/reports/2026-001 ref #: 2026-001): CertiK independently verified findings confirmed for hardened signature boundaries across all test cases.";
    let base_sha = compute_sha256(base_audit);
    daily_news::research_readiness::global_trust_store().enable_test_keys();
    let att = daily_news::research_readiness::make_test_certik_attestation(
        "https://certik.com/reports/2026-001",
        &base_sha,
    );
    let audit_doc = format!("{base_audit}\n{att}");
    let audit_sha = compute_sha256(&audit_doc);
    let mut resolved_claims = claims;
    if let Some(rec) = resolved_claims[0].verification_record.as_mut() {
        rec.audit_trail_ref = Some(audit_sha.clone());
        rec.secondary_source_ref = Some("https://certik.com/reports/2026-001".to_string());
    }

    let png_bytes = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0\x1f\x15\xc4\x89\0\0\0\x0bIDATx\x9cc`\0\x02\0\0\x05\0\x01z^\xab?\0\0\0\0IEND\xaeB`\x82";
    let png_sha = daily_news::url::compute_sha256_bytes(png_bytes);
    let mut resolved_vis = visuals;
    resolved_vis[0].checksum_sha256 = Some(png_sha.clone());

    let license_doc = "Copyright 2026 Example Corp. Licensed under CC-BY for commercial use and distribution of vis_audit_diagram.";
    let audit_doc_for_sec = audit_doc.clone();
    let sec_res = move |r: &str| -> Option<String> {
        if r == "https://example.com/license" || r == compute_sha256("https://example.com/license")
        {
            Some(license_doc.to_string())
        } else if r == "https://certik.com/reports/2026-001"
            || r == compute_sha256("https://certik.com/reports/2026-001")
        {
            Some(audit_doc_for_sec.to_string())
        } else {
            None
        }
    };

    let audit_res = move |h: &str| -> Option<String> {
        if h == audit_sha {
            Some(audit_doc.to_string())
        } else {
            None
        }
    };
    let asset_res = move |h: &str| -> Option<Vec<u8>> {
        if h == png_sha {
            Some(png_bytes.to_vec())
        } else {
            None
        }
    };

    let readiness_full = daily_news::research_readiness::evaluate_readiness_full(
        Some(&source),
        Some(snapshot_text),
        &resolved_claims,
        &resolved_vis,
        ContentOrigin::Article,
        Some(&sec_res),
        Some(&audit_res),
        Some(&asset_res),
    );
    assert_eq!(readiness_full.status, ReadinessStatus::VideoReady);
}

#[test]
fn test_invalid_visual_assets_ssrf_and_placeholders_rejected() {
    let snapshot_text = "Official release: New benchmark results published.";
    let sha256 = compute_sha256(snapshot_text);

    let source = PrimarySourceEvidence {
        url: "https://example.com/notes".to_string(),
        fetch_status: "SUCCESS".to_string(),
        content_quality: Some("ARTICLE_CONTENT_VALID".to_string()),
        content_type: Some("text/html".to_string()),
        title: Some("Release".to_string()),
        published_at: None,
        excerpt: Some("New benchmark results published.".to_string()),
        snapshot_ref: Some(format!(".state/evidence/{sha256}.txt")),
        snapshot_sha256: Some(sha256.clone()),
        captured_at: Some("2026-11-04T05:00:00Z".to_string()),
        extraction_method: Some("conservative_html".to_string()),
    };

    let claims = vec![ClaimEvidence {
        claim_id: "c1".to_string(),
        statement: "Benchmark results".to_string(),
        evidence_refs: vec![EvidenceRef {
            source_ref: sha256,
            excerpt: "New benchmark results published.".to_string(),
            locator: Some("p:1".to_string()),
        }],
        verification_status: "INDEPENDENTLY_VERIFIED".to_string(),
        reviewer: None,
        verification_record: Some(sample_verification_record("Benchmarking Laboratory")),
    }];

    let visuals_ssrf = vec![VisualEvidence {
        source_url: "http://169.254.169.254/latest/meta-data/img.png".to_string(),
        ..sample_visual("vis_ssrf", "chart", "https://example.com/chart.png")
    }];
    let r1 = evaluate_readiness_with_snapshot_text(
        Some(&source),
        Some(snapshot_text),
        &claims,
        &visuals_ssrf,
        ContentOrigin::Article,
    );
    assert_eq!(r1.status, ReadinessStatus::NeedsVisualEvidence);

    let visuals_placeholder = vec![VisualEvidence {
        asset_ref: "placeholder".to_string(),
        ..sample_visual("placeholder", "chart", "https://example.com/chart.png")
    }];
    let r2 = evaluate_readiness_with_snapshot_text(
        Some(&source),
        Some(snapshot_text),
        &claims,
        &visuals_placeholder,
        ContentOrigin::Article,
    );
    assert_eq!(r2.status, ReadinessStatus::NeedsVisualEvidence);

    let visuals_traversal = vec![VisualEvidence {
        asset_ref: "../../etc/shadow.png".to_string(),
        ..sample_visual("traversal", "chart", "https://example.com/chart.png")
    }];
    let r3 = evaluate_readiness_with_snapshot_text(
        Some(&source),
        Some(snapshot_text),
        &claims,
        &visuals_traversal,
        ContentOrigin::Article,
    );
    assert_eq!(r3.status, ReadinessStatus::NeedsVisualEvidence);
}
