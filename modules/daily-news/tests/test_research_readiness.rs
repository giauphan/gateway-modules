use daily_news::domain::{
    compute_sha256, evaluate_readiness, evaluate_readiness_with_snapshot_text, ClaimEvidence,
    ContentOrigin, EvidenceRef, PrimarySourceEvidence, ReadinessStatus, ResearchReadiness,
    VerificationRecord, VisualEvidence,
};
use daily_news::research_readiness::media_decoder::mp4::parse_mp4_box_length;
use daily_news::research_readiness::media_decoder::{decode_mp4_stream, is_visual_media_decodable};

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
fn test_missing_primary_source_yields_needs_source() {
    let readiness = evaluate_readiness(None, None, &[], &[], ContentOrigin::HeadlineOnly);
    assert_eq!(readiness.status, ReadinessStatus::NeedsSource);
    assert!(readiness.reasons[0].contains("Primary article has not been captured"));
    assert_eq!(readiness.missing_fields, vec!["primary_source".to_string()]);
}

#[test]
fn test_captured_source_without_claims_yields_needs_research() {
    let source = PrimarySourceEvidence {
        url: "https://example.com/article".to_string(),
        fetch_status: "SUCCESS".to_string(),
        content_quality: Some("ARTICLE_CONTENT_VALID".to_string()),
        content_type: Some("text/html".to_string()),
        title: Some("Article Title".to_string()),
        published_at: None,
        excerpt: Some("Captured excerpt of article".to_string()),
        snapshot_ref: Some(".state/evidence/abcd.txt".to_string()),
        snapshot_sha256: Some(
            "abcd1234ef567890abcd1234ef567890abcd1234ef567890abcd1234ef567890".to_string(),
        ),
        captured_at: Some("2026-11-03T12:00:00Z".to_string()),
        extraction_method: Some("conservative_html".to_string()),
    };

    let readiness = evaluate_readiness(Some(&source), None, &[], &[], ContentOrigin::Article);
    assert_eq!(readiness.status, ReadinessStatus::NeedsResearch);
    assert_eq!(readiness.missing_fields, vec!["claims".to_string()]);
}

#[test]
fn test_claims_without_independent_check_yields_needs_verification() {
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
        verification_status: "SOURCE_SUPPORTED".to_string(),
        reviewer: None,
        verification_record: None,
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
    assert_eq!(readiness.status, ReadinessStatus::NeedsVerification);
    assert!(readiness.reasons[0].contains("Independent verification has not been run"));
    assert_eq!(
        readiness.missing_fields,
        vec!["independent_fact_check".to_string()]
    );
}

#[test]
fn test_missing_visual_evidence_yields_needs_visual_evidence() {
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

    let readiness = evaluate_readiness(Some(&source), None, &claims, &[], ContentOrigin::Article);
    assert_eq!(readiness.status, ReadinessStatus::NeedsVisualEvidence);
    assert_eq!(
        readiness.missing_fields,
        vec!["visual_evidence".to_string()]
    );
}

#[test]
fn test_all_criteria_met_yields_video_ready() {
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

    let claims = vec![ClaimEvidence {
        claim_id: "c1".to_string(),
        statement: "4x latency improvement".to_string(),
        evidence_refs: vec![EvidenceRef {
            source_ref: sha256,
            excerpt: "We measured 4x improvement across systems.".to_string(),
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

    let readiness = evaluate_readiness_with_snapshot_text(
        Some(&source),
        Some(snapshot_text),
        &claims,
        &visuals,
        ContentOrigin::Article,
    );
    assert_ne!(readiness.status, ReadinessStatus::VideoReady);
    assert_eq!(readiness.status, ReadinessStatus::NeedsVerification);

    let base_audit = "Official Cryptographic Audit Trail Report from CertiK (https://certik.com/reports/2026-01 ref #: 2026-01): verified findings confirmed for 4x latency improvement across all systems.";
    let base_sha = compute_sha256(base_audit);
    daily_news::research_readiness::global_trust_store().enable_test_keys();
    let att = daily_news::research_readiness::make_test_certik_attestation(
        "https://certik.com/reports/2026-01",
        &base_sha,
    );
    let audit_doc = format!("{base_audit}\n{att}");
    let audit_sha = compute_sha256(&audit_doc);
    let mut accredited_claims = claims;
    accredited_claims[0].verification_record = Some(VerificationRecord {
        record_id: "vr_prod_01".to_string(),
        verified_at: "2026-11-04T05:00:00Z".to_string(),
        reviewer_id: "certik_auditor".to_string(),
        organization: "CertiK".to_string(),
        method: "reproducible_benchmark".to_string(),
        audit_trail_ref: Some(audit_sha.clone()),
        secondary_source_ref: Some("https://certik.com/reports/2026-01".to_string()),
    });

    let png_bytes = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0\x1f\x15\xc4\x89\0\0\0\x0bIDATx\x9cc`\0\x02\0\0\x05\0\x01z^\xab?\0\0\0\0IEND\xaeB`\x82";
    let png_sha = daily_news::url::compute_sha256_bytes(png_bytes);
    let mut resolved_visuals = visuals;
    resolved_visuals[0].checksum_sha256 = Some(png_sha.clone());

    let license_doc = "Copyright 2026 Example Corp. Licensed under CC-BY for commercial use and distribution of vis_1.";
    let audit_doc_for_sec = audit_doc.clone();
    let sec_res = move |r: &str| -> Option<String> {
        if r == "https://example.com/license" || r == compute_sha256("https://example.com/license")
        {
            Some(license_doc.to_string())
        } else if r == "https://certik.com/reports/2026-01"
            || r == compute_sha256("https://certik.com/reports/2026-01")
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
        &accredited_claims,
        &resolved_visuals,
        ContentOrigin::Article,
        Some(&sec_res),
        Some(&audit_res),
        Some(&asset_res),
    );
    assert_eq!(readiness_full.status, ReadinessStatus::VideoReady);
}

#[test]
fn test_readiness_serde_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
    let original = ResearchReadiness {
        status: ReadinessStatus::NeedsVerification,
        reasons: vec!["Independent check pending".to_string()],
        missing_fields: vec!["independent_fact_check".to_string()],
        contract_version: "2.0".to_string(),
    };

    let serialized = serde_json::to_string(&original)?;
    let deserialized: ResearchReadiness = serde_json::from_str(&serialized)?;
    assert_eq!(original, deserialized);
    Ok(())
}

#[test]
fn test_unknown_enum_deserialization_fallback() -> Result<(), Box<dyn std::error::Error>> {
    use daily_news::domain::PublishedAtKind;

    #[derive(serde::Deserialize)]
    struct Wrapper {
        origin: ContentOrigin,
        kind: PublishedAtKind,
    }

    let json_data = r#"{"origin": "future_unknown_origin", "kind": "unseen_publication_kind"}"#;
    let parsed: Wrapper = serde_json::from_str(json_data)?;
    assert_eq!(parsed.origin, ContentOrigin::Unknown);
    assert_eq!(parsed.kind, PublishedAtKind::Unknown);
    Ok(())
}

#[test]
fn test_fake_unverified_claim_cannot_self_report_video_ready() {
    let source = PrimarySourceEvidence {
        url: "https://example.com/benchmark".to_string(),
        fetch_status: "SUCCESS".to_string(),
        content_quality: Some("ARTICLE_CONTENT_VALID".to_string()),
        content_type: Some("text/html".to_string()),
        title: Some("Benchmark Results".to_string()),
        published_at: None,
        excerpt: Some("We measured 4x improvement in throughput.".to_string()),
        snapshot_ref: Some(".state/evidence/1234.txt".to_string()),
        snapshot_sha256: Some(
            "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef".to_string(),
        ),
        captured_at: Some("2026-11-03T12:00:00Z".to_string()),
        extraction_method: Some("conservative_html".to_string()),
    };

    let claims = vec![ClaimEvidence {
        claim_id: "c1".to_string(),
        statement: "4x improvement".to_string(),
        evidence_refs: vec![EvidenceRef {
            source_ref: "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
                .to_string(),
            excerpt: "We measured 4x improvement in throughput.".to_string(),
            locator: Some("p:2".to_string()),
        }],
        verification_status: "INDEPENDENTLY_VERIFIED".to_string(),
        reviewer: None,
        verification_record: None,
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
    assert_eq!(readiness.status, ReadinessStatus::NeedsVerification);
}

#[test]
fn test_snapshot_sha256_mismatch_fails_verification() {
    let source = PrimarySourceEvidence {
        url: "https://example.com/benchmark".to_string(),
        fetch_status: "SUCCESS".to_string(),
        content_quality: Some("ARTICLE_CONTENT_VALID".to_string()),
        content_type: Some("text/html".to_string()),
        title: Some("Benchmark Results".to_string()),
        published_at: None,
        excerpt: Some("Real article content".to_string()),
        snapshot_ref: Some(".state/evidence/abcd.txt".to_string()),
        snapshot_sha256: Some(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        ),
        captured_at: Some("2026-11-03T12:00:00Z".to_string()),
        extraction_method: Some("conservative_html".to_string()),
    };

    let claims = vec![ClaimEvidence {
        claim_id: "c1".to_string(),
        statement: "Performance boost".to_string(),
        evidence_refs: vec![EvidenceRef {
            source_ref: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .to_string(),
            excerpt: "Real article content".to_string(),
            locator: Some("p:1".to_string()),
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

    let snapshot_text = "Some totally different content whose hash will not match all a's";
    let readiness = evaluate_readiness_with_snapshot_text(
        Some(&source),
        Some(snapshot_text),
        &claims,
        &visuals,
        ContentOrigin::Article,
    );

    assert_eq!(readiness.status, ReadinessStatus::NeedsSource);
    assert!(readiness.reasons.iter().any(|r| r.contains("mismatch")));
}

#[test]
fn test_evidence_excerpt_missing_from_snapshot_fails() {
    use sha2::{Digest, Sha256};

    let actual_text = "Official release notes: We optimized memory allocation by 25%.";
    let actual_sha = Sha256::digest(actual_text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();

    let source = PrimarySourceEvidence {
        url: "https://example.com/notes".to_string(),
        fetch_status: "SUCCESS".to_string(),
        content_quality: Some("ARTICLE_CONTENT_VALID".to_string()),
        content_type: Some("text/html".to_string()),
        title: Some("Release Notes".to_string()),
        published_at: None,
        excerpt: Some("We optimized memory allocation by 25%.".to_string()),
        snapshot_ref: Some(".state/evidence/notes.txt".to_string()),
        snapshot_sha256: Some(actual_sha.clone()),
        captured_at: Some("2026-11-03T12:00:00Z".to_string()),
        extraction_method: Some("conservative_html".to_string()),
    };

    let claims = vec![ClaimEvidence {
        claim_id: "c1".to_string(),
        statement: "90% CPU drop".to_string(),
        evidence_refs: vec![EvidenceRef {
            source_ref: actual_sha,
            excerpt: "Fabricated claim: CPU usage dropped by 90% across all servers".to_string(),
            locator: Some("p:5".to_string()),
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

    let readiness = evaluate_readiness_with_snapshot_text(
        Some(&source),
        Some(actual_text),
        &claims,
        &visuals,
        ContentOrigin::Article,
    );

    assert_eq!(readiness.status, ReadinessStatus::NeedsResearch);
    assert!(readiness
        .reasons
        .iter()
        .any(|r| r.contains("not found in primary")));
}

#[test]
fn test_visual_evidence_invalid_license_or_provenance_rejected() {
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

    let claims = vec![ClaimEvidence {
        claim_id: "c1".to_string(),
        statement: "4x improvement".to_string(),
        evidence_refs: vec![EvidenceRef {
            source_ref: "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
                .to_string(),
            excerpt: "We measured 4x improvement in throughput.".to_string(),
            locator: Some("p:2".to_string()),
        }],
        verification_status: "INDEPENDENTLY_VERIFIED".to_string(),
        reviewer: None,
        verification_record: Some(sample_verification_record("Benchmarking Laboratory")),
    }];

    let visuals_bad_license = vec![VisualEvidence {
        license_status: Some("all-rights-reserved".to_string()),
        ..sample_visual("vis_1", "chart", "https://example.com/chart.png")
    }];

    let r1 = evaluate_readiness(
        Some(&source),
        None,
        &claims,
        &visuals_bad_license,
        ContentOrigin::Article,
    );
    assert_eq!(r1.status, ReadinessStatus::NeedsVisualEvidence);

    let visuals_xss_url = vec![VisualEvidence {
        source_url: "javascript:alert(1)".to_string(),
        ..sample_visual("vis_1", "chart", "https://example.com/chart.png")
    }];

    let r2 = evaluate_readiness(
        Some(&source),
        None,
        &claims,
        &visuals_xss_url,
        ContentOrigin::Article,
    );
    assert_eq!(r2.status, ReadinessStatus::NeedsVisualEvidence);
}

#[test]
fn test_real_isobmff_mp4_visual_sample_entry_32_36_and_fragmented_mdats() {
    fn mp4_box(box_type: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + payload.len());
        out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
        out.extend_from_slice(box_type);
        out.extend_from_slice(payload);
        out
    }

    fn build_stsd_86(width: u16, height: u16, wrong_24_nonzero: bool) -> Vec<u8> {
        let mut payload = Vec::with_capacity(94);
        payload.extend_from_slice(&[0u8; 4]);
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&86u32.to_be_bytes());
        payload.extend_from_slice(b"avc1");
        payload.extend_from_slice(&[0u8; 6]);
        payload.extend_from_slice(&1u16.to_be_bytes());
        // Bytes 16..32 are pre_defined[3] / reserved (all 0 in real ISO/IEC 14496-12 MP4s!)
        let mut pre_def = [0u8; 16];
        if wrong_24_nonzero {
            pre_def[8] = 0x05;
            pre_def[10] = 0x05;
        }
        payload.extend_from_slice(&pre_def);
        payload.extend_from_slice(&width.to_be_bytes()); // +32..34
        payload.extend_from_slice(&height.to_be_bytes()); // +34..36
        payload.extend_from_slice(&0x0048_0000u32.to_be_bytes());
        payload.extend_from_slice(&0x0048_0000u32.to_be_bytes());
        payload.extend_from_slice(&0u32.to_be_bytes());
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&[0u8; 32]);
        payload.extend_from_slice(&0x0018u16.to_be_bytes());
        payload.extend_from_slice(&0xFFFFu16.to_be_bytes());
        mp4_box(b"stsd", &payload)
    }

    // 1. parse_mp4_box_length with box_len == 0 extends only to container `end - pos`, not `bytes.len() - pos`
    let buf = [0u8; 100];
    assert_eq!(parse_mp4_box_length(&buf, 20, 60, 0), Some(40));

    // 2. Real ISO-BMFF MP4 with zeros at +24..28, 1920x1080 at +32..36, AND two mdat boxes
    let ftyp = mp4_box(b"ftyp", b"isom\0\0\x02\0isomiso2mp41");
    let hdlr = mp4_box(
        b"hdlr",
        b"\0\0\0\0\0\0\0\0vide\0\0\0\0\0\0\0\0\0\0\0\0VideoHandler\0",
    );
    let vmhd = mp4_box(b"vmhd", &[0u8; 12]);
    let stsd_ok = build_stsd_86(1920, 1080, false);

    let mut stsz_payload = vec![0u8; 4];
    stsz_payload.extend_from_slice(&32u32.to_be_bytes()); // constant sample_size = 32
    stsz_payload.extend_from_slice(&2u32.to_be_bytes()); // sample_count = 2
    let stsz = mp4_box(b"stsz", &stsz_payload);

    let mut placeholder_stco = vec![0u8; 4];
    placeholder_stco.extend_from_slice(&2u32.to_be_bytes());
    placeholder_stco.extend_from_slice(&0u32.to_be_bytes());
    placeholder_stco.extend_from_slice(&0u32.to_be_bytes());
    let dummy_stbl = mp4_box(
        b"stbl",
        &[
            stsd_ok.as_slice(),
            stsz.as_slice(),
            mp4_box(b"stco", &placeholder_stco).as_slice(),
        ]
        .concat(),
    );
    let dummy_moov = mp4_box(
        b"moov",
        &mp4_box(
            b"trak",
            &mp4_box(
                b"mdia",
                &[
                    hdlr.as_slice(),
                    mp4_box(b"minf", &[vmhd.as_slice(), dummy_stbl.as_slice()].concat()).as_slice(),
                ]
                .concat(),
            ),
        ),
    );

    let mdat1 = mp4_box(b"mdat", &[0xAA; 32]);
    let mdat2 = mp4_box(b"mdat", &[0xBB; 32]);
    let mdat1_payload_off = (ftyp.len() + dummy_moov.len() + 8) as u32;
    let mdat2_payload_off = (ftyp.len() + dummy_moov.len() + mdat1.len() + 8) as u32;

    let mut real_stco_payload = vec![0u8; 4];
    real_stco_payload.extend_from_slice(&2u32.to_be_bytes());
    real_stco_payload.extend_from_slice(&mdat1_payload_off.to_be_bytes());
    real_stco_payload.extend_from_slice(&mdat2_payload_off.to_be_bytes());
    let real_stco = mp4_box(b"stco", &real_stco_payload);

    let build_mp4_with_stsd = |stsd_box: &[u8]| -> Vec<u8> {
        let stbl = mp4_box(
            b"stbl",
            &[stsd_box, stsz.as_slice(), real_stco.as_slice()].concat(),
        );
        let minf = mp4_box(b"minf", &[vmhd.as_slice(), stbl.as_slice()].concat());
        let mdia = mp4_box(b"mdia", &[hdlr.as_slice(), minf.as_slice()].concat());
        let moov = mp4_box(b"moov", &mp4_box(b"trak", &mdia));
        [
            ftyp.as_slice(),
            moov.as_slice(),
            mdat1.as_slice(),
            mdat2.as_slice(),
        ]
        .concat()
    };

    let valid_fragmented_mp4 = build_mp4_with_stsd(&stsd_ok);
    assert!(decode_mp4_stream(&valid_fragmented_mp4));
    assert!(is_visual_media_decodable(&valid_fragmented_mp4));

    // Zero width/height at +32..36 MUST be rejected even if +24..28 had non-zero bytes
    let stsd_zero_dims = build_stsd_86(0, 0, true);
    let invalid_zero_dim_mp4 = build_mp4_with_stsd(&stsd_zero_dims);
    assert!(!decode_mp4_stream(&invalid_zero_dim_mp4));
}
