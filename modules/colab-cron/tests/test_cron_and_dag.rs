use colab_cron::domain::{
    expand_matrix, format_utc_iso8601, validate_dag, CronExpression, PipelineJob, PipelineStep,
    StepCondition, StepKind,
};
use std::collections::BTreeMap;
use std::error::Error;

fn make_job(id: &str, needs: &[&str]) -> PipelineJob {
    PipelineJob {
        id: id.to_string(),
        name: id.to_string(),
        needs: needs.iter().map(|s| (*s).to_string()).collect(),
        runs_on: vec!["colab".to_string()],
        required_gpu: None,
        matrix: BTreeMap::new(),
        steps: vec![PipelineStep {
            name: "echo".to_string(),
            kind: StepKind::Shell,
            command: Some("echo ok".to_string()),
            params: BTreeMap::new(),
            timeout_secs: None,
            continue_on_error: false,
        }],
        timeout_secs: 600,
        max_retries: 1,
        allow_failure: false,
        condition: StepCondition::OnSuccess,
        working_dir: None,
        env: BTreeMap::new(),
    }
}

#[test]
fn cron_five_and_six_field_and_macros() -> Result<(), Box<dyn Error>> {
    // 2026-01-01T00:00:00Z = 1767225600
    let base = 1_767_225_600_u64;

    let every_5m = CronExpression::parse("*/5 * * * *")?;
    let next1 = every_5m.next_fire_after(base)?;
    assert_eq!(next1, base + 300);

    let every_30s = CronExpression::parse("@every 30s")?;
    assert_eq!(every_30s.next_fire_after(base)?, base + 30);

    let six_field = CronExpression::parse("15 30 14 * * MON-FRI")?;
    let next_six = six_field.next_fire_after(base)?;
    // 2026-01-01 is Thursday -> 14:30:15Z same day
    assert_eq!(format_utc_iso8601(next_six), "2026-01-01T14:30:15Z");

    let daily = CronExpression::parse("@daily")?;
    let fires = daily.next_n_fires(base, 3)?;
    assert_eq!(fires.len(), 3);
    assert_eq!(format_utc_iso8601(fires[0]), "2026-01-02T00:00:00Z");
    assert_eq!(format_utc_iso8601(fires[1]), "2026-01-03T00:00:00Z");
    assert_eq!(format_utc_iso8601(fires[2]), "2026-01-04T00:00:00Z");

    assert!(CronExpression::parse("invalid cron").is_err());
    assert!(CronExpression::parse("99 * * * *").is_err());
    assert!(CronExpression::parse("@every 1s").is_err());
    Ok(())
}

#[test]
fn cron_leap_year_feb_29() -> Result<(), Box<dyn Error>> {
    let feb_29_only = CronExpression::parse("0 12 29 2 *")?;
    // After 2026-01-01, next Feb 29 is 2028-02-29T12:00:00Z
    let next = feb_29_only.next_fire_after(1_767_225_600)?;
    assert_eq!(format_utc_iso8601(next), "2028-02-29T12:00:00Z");
    Ok(())
}

#[test]
fn dag_validation_and_cycle_rejection() -> Result<(), Box<dyn Error>> {
    let valid_diamond = vec![
        make_job("checkout", &[]),
        make_job("lint", &["checkout"]),
        make_job("test", &["checkout"]),
        make_job("deploy", &["lint", "test"]),
    ];
    validate_dag(&valid_diamond)?;

    let cycle = vec![
        make_job("a", &["b"]),
        make_job("b", &["c"]),
        make_job("c", &["a"]),
    ];
    assert!(validate_dag(&cycle).is_err());

    let missing_dep = vec![make_job("a", &["nonexistent"])];
    assert!(validate_dag(&missing_dep).is_err());

    let self_dep = vec![make_job("a", &["a"])];
    assert!(validate_dag(&self_dep).is_err());
    Ok(())
}

#[test]
fn matrix_expansion_cartesian_product() {
    let mut matrix = BTreeMap::new();
    matrix.insert(
        "arch".to_string(),
        vec!["x86_64".to_string(), "aarch64".to_string()],
    );
    matrix.insert(
        "python".to_string(),
        vec!["3.11".to_string(), "3.12".to_string()],
    );

    let expanded = expand_matrix(&matrix);
    assert_eq!(expanded.len(), 4);
    assert_eq!(expanded[0].0, "arch=x86_64,python=3.11");
    assert_eq!(expanded[3].0, "arch=aarch64,python=3.12");
}
