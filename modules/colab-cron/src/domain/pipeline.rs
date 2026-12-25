//! Self-hosted CI/CD Pipeline, Job DAG, Matrix Expansion, and Step definitions.

use crate::domain::error::DomainError;
use crate::domain::ids::PipelineId;
use crate::domain::url_guard::{
    validate_external_url, validate_git_branch, validate_relative_subpath, validate_repo_url,
};
use crate::domain::worker::GpuType;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const MAX_JOBS_PER_PIPELINE: usize = 64;
const MAX_MATRIX_COMBINATIONS: usize = 64;
const MAX_TOTAL_EXECUTIONS_PER_RUN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StepKind {
    Checkout,
    #[default]
    Shell,
    SetupRuntime,
    CacheRestore,
    CacheSave,
    UploadArtifact,
    WebhookNotify,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StepCondition {
    #[default]
    OnSuccess,
    OnFailure,
    Always,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineStep {
    pub name: String,
    #[serde(default)]
    pub kind: StepKind,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub params: BTreeMap<String, String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub continue_on_error: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineJob {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub needs: Vec<String>,
    #[serde(default)]
    pub runs_on: Vec<String>,
    #[serde(default)]
    pub required_gpu: Option<GpuType>,
    #[serde(default)]
    pub matrix: BTreeMap<String, Vec<String>>,
    pub steps: Vec<PipelineStep>,
    #[serde(default = "default_job_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    #[serde(default)]
    pub allow_failure: bool,
    #[serde(default)]
    pub condition: StepCondition,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

const fn default_job_timeout() -> u64 {
    1800
}

const fn default_max_retries() -> u32 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pipeline {
    pub id: PipelineId,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub repo_url: Option<String>,
    #[serde(default = "default_branch_name")]
    pub default_branch: String,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub webhook_secret_ref: Option<String>,
    #[serde(default)]
    pub notify_webhook_url: Option<String>,
    pub jobs: Vec<PipelineJob>,
    pub created_at: u64,
    pub updated_at: u64,
}

fn default_branch_name() -> String {
    "main".to_string()
}

impl Pipeline {
    /// Validates pipeline invariants, repo URL, branch, step paths, matrix cardinality, and acyclic DAG dependencies.
    ///
    /// # Errors
    /// Returns `DomainError` if jobs are empty, DAG contains cycles/missing refs, or URL/branch/paths are unsafe.
    pub fn validate(&mut self, allow_private_urls: bool) -> Result<(), DomainError> {
        if self.name.trim().is_empty() {
            return Err(DomainError::Validation(
                "pipeline name cannot be empty".to_string(),
            ));
        }
        let branch_trimmed = self.default_branch.trim();
        self.default_branch = if branch_trimmed.is_empty() {
            "main".to_string()
        } else {
            validate_git_branch(branch_trimmed)?
        };
        self.repo_url = validate_optional_url(self.repo_url.as_deref(), allow_private_urls, true)?;
        self.notify_webhook_url = validate_optional_url(
            self.notify_webhook_url.as_deref(),
            allow_private_urls,
            false,
        )?;

        if self.jobs.is_empty() {
            return Err(DomainError::InvalidDag(
                "pipeline must define at least one job".to_string(),
            ));
        }
        if self.jobs.len() > MAX_JOBS_PER_PIPELINE {
            return Err(DomainError::Validation(format!(
                "pipeline defines {} jobs (limit {MAX_JOBS_PER_PIPELINE})",
                self.jobs.len()
            )));
        }

        let mut total_executions = 0_usize;
        for job in &mut self.jobs {
            let combos = validate_pipeline_job(job)?;
            total_executions = total_executions.saturating_add(combos);
        }
        if total_executions > MAX_TOTAL_EXECUTIONS_PER_RUN {
            return Err(DomainError::Validation(format!(
                "pipeline expands to {total_executions} job executions (limit {MAX_TOTAL_EXECUTIONS_PER_RUN})"
            )));
        }

        validate_dag(&self.jobs)
    }
}

fn validate_optional_url(
    opt: Option<&str>,
    allow_private: bool,
    is_repo: bool,
) -> Result<Option<String>, DomainError> {
    let Some(raw) = opt else {
        return Ok(None);
    };
    if raw.trim().is_empty() {
        return Ok(None);
    }
    if is_repo {
        validate_repo_url(raw, allow_private).map(Some)
    } else {
        validate_external_url(raw, allow_private).map(Some)
    }
}

fn validate_pipeline_job(job: &mut PipelineJob) -> Result<usize, DomainError> {
    validate_job_id(&job.id)?;
    if job.steps.is_empty() {
        return Err(DomainError::InvalidDag(format!(
            "job '{}' must contain at least one step",
            job.id
        )));
    }
    if job.timeout_secs == 0 {
        job.timeout_secs = default_job_timeout();
    }
    if let Some(ref wd) = job.working_dir {
        if wd.chars().any(char::is_control) {
            return Err(DomainError::Validation(format!(
                "job '{}' working_dir contains control characters",
                job.id
            )));
        }
    }
    for step in &job.steps {
        validate_pipeline_step(&job.id, step)?;
    }
    let combinations = matrix_cardinality(&job.matrix)?;
    if combinations > MAX_MATRIX_COMBINATIONS {
        return Err(DomainError::Validation(format!(
            "job '{}' matrix expands to {combinations} tasks (limit {MAX_MATRIX_COMBINATIONS})",
            job.id
        )));
    }
    Ok(combinations)
}

fn validate_pipeline_step(job_id: &str, step: &PipelineStep) -> Result<(), DomainError> {
    match step.kind {
        StepKind::CacheRestore | StepKind::CacheSave => {
            if let Some(path) = step.params.get("path") {
                validate_relative_subpath(path)?;
            }
            if let Some(key) = step.params.get("key") {
                validate_cache_key(job_id, key)?;
            }
        }
        StepKind::UploadArtifact => {
            if let Some(path) = step.params.get("path") {
                validate_relative_subpath(path)?;
            }
        }
        StepKind::Checkout | StepKind::Shell | StepKind::SetupRuntime | StepKind::WebhookNotify => {
        }
    }
    Ok(())
}

fn validate_cache_key(job_id: &str, key: &str) -> Result<(), DomainError> {
    let trimmed = key.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.starts_with('.')
        || trimmed.starts_with('-')
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.chars().any(char::is_control)
    {
        return Err(DomainError::Validation(format!(
            "job '{job_id}' has unsafe cache key '{key}'"
        )));
    }
    Ok(())
}

fn validate_job_id(id: &str) -> Result<(), DomainError> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(DomainError::InvalidDag(format!(
            "invalid job id '{id}': must match [A-Za-z0-9_-]{{1,64}}"
        )));
    }
    Ok(())
}

fn matrix_cardinality(matrix: &BTreeMap<String, Vec<String>>) -> Result<usize, DomainError> {
    let mut total = 1_usize;
    for (k, vals) in matrix {
        if vals.is_empty() {
            return Err(DomainError::Validation(format!(
                "matrix axis '{k}' cannot be empty"
            )));
        }
        total = total.saturating_mul(vals.len());
    }
    Ok(total)
}

/// Validates that `jobs` forms a valid Directed Acyclic Graph (no duplicates, no missing `needs`, no cycles).
///
/// # Errors
/// Returns `DomainError::InvalidDag` on duplicate job IDs, unknown dependencies, or dependency cycles.
pub fn validate_dag(jobs: &[PipelineJob]) -> Result<(), DomainError> {
    let seen = collect_unique_job_ids(jobs)?;
    let (in_degree, dependents) = build_dependency_graph(jobs, &seen)?;
    let visited = kahn_topological_visit(in_degree, &dependents);
    if visited != jobs.len() {
        return Err(DomainError::InvalidDag(
            "pipeline job dependencies contain a cycle".to_string(),
        ));
    }
    Ok(())
}

fn collect_unique_job_ids(jobs: &[PipelineJob]) -> Result<BTreeSet<&str>, DomainError> {
    let mut seen = BTreeSet::new();
    for job in jobs {
        if !seen.insert(job.id.as_str()) {
            return Err(DomainError::InvalidDag(format!(
                "duplicate job id '{}'",
                job.id
            )));
        }
    }
    Ok(seen)
}

type DagGraph<'a> = (HashMap<&'a str, usize>, HashMap<&'a str, Vec<&'a str>>);

fn build_dependency_graph<'a>(
    jobs: &'a [PipelineJob],
    seen: &BTreeSet<&'a str>,
) -> Result<DagGraph<'a>, DomainError> {
    let mut in_degree: HashMap<&str, usize> = HashMap::with_capacity(jobs.len());
    let mut dependents: HashMap<&str, Vec<&str>> = HashMap::with_capacity(jobs.len());

    for job in jobs {
        in_degree.entry(job.id.as_str()).or_insert(0);
        for dep in &job.needs {
            if dep == &job.id {
                return Err(DomainError::InvalidDag(format!(
                    "job '{}' cannot depend on itself",
                    job.id
                )));
            }
            if !seen.contains(dep.as_str()) {
                return Err(DomainError::InvalidDag(format!(
                    "job '{}' references unknown dependency '{dep}'",
                    job.id
                )));
            }
            if let Some(count) = in_degree.get_mut(job.id.as_str()) {
                *count += 1;
            }
            dependents
                .entry(dep.as_str())
                .or_default()
                .push(job.id.as_str());
        }
    }
    Ok((in_degree, dependents))
}

fn kahn_topological_visit<'a>(
    mut in_degree: HashMap<&'a str, usize>,
    dependents: &HashMap<&'a str, Vec<&'a str>>,
) -> usize {
    let mut queue: Vec<&str> = in_degree
        .iter()
        .filter_map(|(&id, &deg)| (deg == 0).then_some(id))
        .collect();
    let mut visited = 0_usize;

    while let Some(node) = queue.pop() {
        visited += 1;
        let Some(children) = dependents.get(node) else {
            continue;
        };
        for &child in children {
            if let Some(deg) = in_degree.get_mut(child) {
                *deg -= 1;
                if *deg == 0 {
                    queue.push(child);
                }
            }
        }
    }
    visited
}

/// Expands a job's matrix configuration into a deterministic list of `(matrix_label, env_overrides)`.
#[must_use]
pub fn expand_matrix(
    matrix: &BTreeMap<String, Vec<String>>,
) -> Vec<(String, BTreeMap<String, String>)> {
    if matrix.is_empty() {
        return vec![("default".to_string(), BTreeMap::new())];
    }

    let mut acc: Vec<BTreeMap<String, String>> = vec![BTreeMap::new()];
    for (axis, values) in matrix {
        let mut next = Vec::with_capacity(acc.len().saturating_mul(values.len()));
        for existing in &acc {
            for val in values {
                let mut combined = existing.clone();
                combined.insert(axis.clone(), val.clone());
                next.push(combined);
            }
        }
        acc = next;
    }

    acc.into_iter()
        .map(|combo| {
            let label = combo
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<String>>()
                .join(",");
            (label, combo)
        })
        .collect()
}
