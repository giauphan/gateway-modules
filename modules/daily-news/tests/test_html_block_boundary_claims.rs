use daily_news::enrichment::build_substantive_research_package;

#[test]
fn unpunctuated_paragraph_blocks_yield_separate_claims() {
    let html = "<p>Latency regressed under concurrent load</p>\
                <p>We implemented request batching to restore throughput</p>";
    let sha = "a".repeat(64);

    let (claims, storyboard) = build_substantive_research_package(
        "cand",
        &sha,
        "Latency regressed under concurrent load",
        "Scaling Study",
        html,
        None,
    );

    let problem = claims
        .iter()
        .find(|c| c.claim_id == "cand_claim_problem")
        .expect("problem claim");
    assert!(problem
        .statement
        .contains("Latency regressed under concurrent load"));
    assert!(
        !problem.statement.contains("request batching"),
        "block boundary lost, problem claim merged paragraphs: {}",
        problem.statement
    );

    let solution = claims
        .iter()
        .find(|c| c.claim_id == "cand_claim_solution")
        .expect("solution claim must come from the second paragraph");
    assert!(solution.statement.contains("request batching"));

    assert_eq!(
        storyboard.symptom.as_deref(),
        Some("Latency regressed under concurrent load")
    );
    assert_eq!(
        storyboard.remedy.as_deref(),
        Some("We implemented request batching to restore throughput")
    );
}
