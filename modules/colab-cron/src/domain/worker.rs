//! Multi-Google-Colab worker fleet domain entities and selection policies.

use crate::domain::error::DomainError;
use crate::domain::ids::WorkerId;
use crate::domain::url_guard::validate_external_url;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const DEFAULT_COLAB_MAX_SESSION_SECS: u64 = 39_600; // 11 hours (1h buffer before 12h Colab cutoff)
pub const DEFAULT_HEARTBEAT_TIMEOUT_SECS: u64 = 90;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "UPPERCASE")]
pub enum GpuType {
    #[default]
    Cpu,
    T4,
    L4,
    V100,
    A100,
    #[serde(rename = "TPU_V2")]
    TpuV2,
    #[serde(untagged)]
    Custom(String),
}

impl GpuType {
    #[must_use]
    pub fn parse_lossy(raw: &str) -> Self {
        let up = raw.trim().to_ascii_uppercase();
        if up.is_empty() || up == "CPU" || up == "NONE" {
            return Self::Cpu;
        }
        if up.contains("A100") {
            return Self::A100;
        }
        if up.contains("V100") {
            return Self::V100;
        }
        if up.contains("TPU") {
            return Self::TpuV2;
        }
        if up.contains("L4") {
            return Self::L4;
        }
        if up.contains("T4") {
            return Self::T4;
        }
        Self::Custom(up)
    }

    #[must_use]
    pub fn is_cpu(&self) -> bool {
        matches!(self, Self::Cpu)
    }

    #[must_use]
    pub fn tier_rank(&self) -> u8 {
        match self {
            Self::Cpu => 1,
            Self::T4 | Self::Custom(_) => 2,
            Self::L4 => 3,
            Self::V100 => 4,
            Self::TpuV2 => 5,
            Self::A100 => 6,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TransportMode {
    /// Colab notebook polls orchestrator over HTTPS (works behind Google NAT with zero open ports).
    #[default]
    PullAgent,
    /// Orchestrator pushes jobs to a Colab tunnel URL (Cloudflared / Ngrok / Tailscale).
    PushTunnel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WorkerStatus {
    Online,
    Busy,
    Draining,
    Cooldown,
    #[default]
    Offline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WorkerSelectionStrategy {
    RoundRobin,
    LeastLoaded,
    #[default]
    GpuPriority,
    FailoverPriority,
}

impl WorkerSelectionStrategy {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "round_robin" | "rr" => Some(Self::RoundRobin),
            "least_loaded" | "least" => Some(Self::LeastLoaded),
            "gpu_priority" | "gpu" => Some(Self::GpuPriority),
            "failover_priority" | "failover" | "priority" => Some(Self::FailoverPriority),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct WorkerHardwareStats {
    pub gpu_model: Option<String>,
    pub vram_mb: Option<u64>,
    pub ram_mb: Option<u64>,
    pub disk_free_mb: Option<u64>,
    pub python_version: Option<String>,
    pub runtime_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColabWorker {
    pub id: WorkerId,
    pub name: String,
    pub account_label: String,
    pub gpu_type: GpuType,
    pub transport_mode: TransportMode,
    pub endpoint_url: Option<String>,
    pub labels: Vec<String>,
    pub status: WorkerStatus,
    pub priority: u32,
    pub max_concurrent_jobs: u32,
    pub active_jobs: u32,
    pub registered_at: u64,
    pub session_started_at: u64,
    pub max_session_secs: u64,
    pub last_heartbeat_at: u64,
    pub cooldown_until: Option<u64>,
    pub consecutive_failures: u32,
    pub total_jobs_completed: u64,
    pub total_jobs_failed: u64,
    pub hardware: WorkerHardwareStats,
    pub auth_token_hash: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RegisterWorkerInput {
    pub id: WorkerId,
    pub name: String,
    pub account_label: String,
    pub gpu_type: GpuType,
    pub transport_mode: TransportMode,
    pub endpoint_url: Option<String>,
    pub labels: Vec<String>,
    pub priority: u32,
    pub max_concurrent_jobs: u32,
    pub max_session_secs: u64,
    pub allow_private_endpoints: bool,
}

impl ColabWorker {
    /// Creates a validated `ColabWorker` entity.
    ///
    /// # Errors
    /// Returns `DomainError` when name is empty, `PushTunnel` lacks a valid URL, or SSRF check fails.
    pub fn register(input: RegisterWorkerInput, now_secs: u64) -> Result<Self, DomainError> {
        let name = input.name.trim();
        if name.is_empty() || name.len() > 120 {
            return Err(DomainError::Validation(
                "worker name must be 1..=120 characters".to_string(),
            ));
        }

        let validated_endpoint = match (input.transport_mode, input.endpoint_url) {
            (TransportMode::PushTunnel | TransportMode::PullAgent, Some(raw))
                if !raw.trim().is_empty() =>
            {
                Some(validate_external_url(&raw, input.allow_private_endpoints)?)
            }
            (TransportMode::PushTunnel, _) => {
                return Err(DomainError::Validation(
                    "push_tunnel workers require a valid endpoint_url".to_string(),
                ));
            }
            (TransportMode::PullAgent, _) => None,
        };

        let mut normalized_labels: BTreeSet<String> = BTreeSet::new();
        for lbl in input.labels {
            let clean = lbl.trim().to_ascii_lowercase();
            if !clean.is_empty() && clean.len() <= 48 {
                normalized_labels.insert(clean);
            }
        }
        if normalized_labels.is_empty() {
            normalized_labels.insert("colab".to_string());
        }

        let max_conc = input.max_concurrent_jobs.clamp(1, 16);
        let max_sess = if input.max_session_secs < 300 {
            DEFAULT_COLAB_MAX_SESSION_SECS
        } else {
            input.max_session_secs
        };

        Ok(Self {
            id: input.id,
            name: name.to_string(),
            account_label: if input.account_label.trim().is_empty() {
                "default-account".to_string()
            } else {
                input.account_label.trim().to_string()
            },
            gpu_type: input.gpu_type,
            transport_mode: input.transport_mode,
            endpoint_url: validated_endpoint,
            labels: normalized_labels.into_iter().collect(),
            status: match input.transport_mode {
                TransportMode::PushTunnel => WorkerStatus::Online,
                TransportMode::PullAgent => WorkerStatus::Offline,
            },
            priority: input.priority,
            max_concurrent_jobs: max_conc,
            active_jobs: 0,
            registered_at: now_secs,
            session_started_at: now_secs,
            max_session_secs: max_sess,
            last_heartbeat_at: now_secs,
            cooldown_until: None,
            consecutive_failures: 0,
            total_jobs_completed: 0,
            total_jobs_failed: 0,
            hardware: WorkerHardwareStats::default(),
            auth_token_hash: None,
        })
    }

    #[must_use]
    pub fn remaining_session_secs(&self, now_secs: u64) -> u64 {
        let expires_at = self
            .session_started_at
            .saturating_add(self.max_session_secs);
        expires_at.saturating_sub(now_secs)
    }

    #[must_use]
    pub fn should_drain_for_ttl(&self, now_secs: u64) -> bool {
        self.remaining_session_secs(now_secs) <= 300
    }

    #[must_use]
    pub fn has_capacity(&self) -> bool {
        self.active_jobs < self.max_concurrent_jobs
    }

    #[must_use]
    pub fn matches_requirements(
        &self,
        required_labels: &[String],
        required_gpu: Option<&GpuType>,
    ) -> bool {
        if let Some(req_gpu) = required_gpu {
            if *req_gpu != GpuType::Cpu && self.gpu_type.tier_rank() < req_gpu.tier_rank() {
                return false;
            }
        }
        for req in required_labels {
            let needle = req.trim().to_ascii_lowercase();
            if needle.is_empty() {
                continue;
            }
            if !self.labels.iter().any(|l| l == &needle) {
                return false;
            }
        }
        true
    }

    #[must_use]
    pub fn is_eligible_for(
        &self,
        required_labels: &[String],
        required_gpu: Option<&GpuType>,
        now_secs: u64,
    ) -> bool {
        if let Some(until) = self.cooldown_until {
            if now_secs < until {
                return false;
            }
        }
        if !matches!(self.status, WorkerStatus::Online | WorkerStatus::Busy) {
            return false;
        }
        if self.should_drain_for_ttl(now_secs) || !self.has_capacity() {
            return false;
        }
        self.matches_requirements(required_labels, required_gpu)
    }

    pub fn apply_heartbeat(
        &mut self,
        now_secs: u64,
        hardware: Option<WorkerHardwareStats>,
        reset_session: bool,
    ) {
        self.last_heartbeat_at = now_secs;
        if reset_session {
            self.session_started_at = now_secs;
        }
        if let Some(mut hw) = hardware {
            if let Some(ref model) = hw.gpu_model {
                let clean_model = model.trim();
                if clean_model.is_empty() {
                    hw.gpu_model.clone_from(&self.hardware.gpu_model);
                } else {
                    self.gpu_type = GpuType::parse_lossy(clean_model);
                }
            } else {
                hw.gpu_model.clone_from(&self.hardware.gpu_model);
            }
            self.hardware = hw;
        }
        if let Some(until) = self.cooldown_until {
            if now_secs >= until {
                self.cooldown_until = None;
                self.consecutive_failures = 0;
            }
        }
        if self.cooldown_until.is_none() {
            self.status = if self.should_drain_for_ttl(now_secs) {
                WorkerStatus::Draining
            } else if self.active_jobs >= self.max_concurrent_jobs {
                WorkerStatus::Busy
            } else {
                WorkerStatus::Online
            };
        }
    }

    pub fn record_completion(&mut self, succeeded: bool, now_secs: u64) {
        self.active_jobs = self.active_jobs.saturating_sub(1);
        if succeeded {
            self.total_jobs_completed = self.total_jobs_completed.saturating_add(1);
            self.consecutive_failures = 0;
            self.cooldown_until = None;
            if !matches!(self.status, WorkerStatus::Offline | WorkerStatus::Draining) {
                self.status = if self.active_jobs >= self.max_concurrent_jobs {
                    WorkerStatus::Busy
                } else {
                    WorkerStatus::Online
                };
            }
        } else {
            self.total_jobs_failed = self.total_jobs_failed.saturating_add(1);
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
            if self.consecutive_failures >= 2 {
                let shift = (self.consecutive_failures - 2).min(4);
                let backoff = 30_u64.saturating_mul(1_u64 << shift).min(600);
                self.cooldown_until = Some(now_secs.saturating_add(backoff));
                if self.status != WorkerStatus::Offline {
                    self.status = WorkerStatus::Cooldown;
                }
            } else if !matches!(self.status, WorkerStatus::Offline | WorkerStatus::Draining) {
                self.status = if self.active_jobs >= self.max_concurrent_jobs {
                    WorkerStatus::Busy
                } else {
                    WorkerStatus::Online
                };
            }
        }
    }
}

/// Selects the best eligible worker according to `strategy` and updates `rr_cursor`.
#[must_use]
pub fn select_worker<'a>(
    workers: &'a [ColabWorker],
    required_labels: &[String],
    required_gpu: Option<&GpuType>,
    strategy: WorkerSelectionStrategy,
    rr_cursor: &mut usize,
    now_secs: u64,
    mode_filter: Option<TransportMode>,
) -> Option<&'a ColabWorker> {
    let eligible: Vec<&ColabWorker> = workers
        .iter()
        .filter(|w| {
            mode_filter.is_none_or(|m| w.transport_mode == m)
                && w.is_eligible_for(required_labels, required_gpu, now_secs)
        })
        .collect();

    if eligible.is_empty() {
        return None;
    }

    match strategy {
        WorkerSelectionStrategy::RoundRobin => {
            let idx = *rr_cursor % eligible.len();
            *rr_cursor = rr_cursor.wrapping_add(1);
            Some(eligible[idx])
        }
        WorkerSelectionStrategy::LeastLoaded => eligible
            .into_iter()
            .min_by_key(|w| (w.active_jobs, w.consecutive_failures, w.priority)),
        WorkerSelectionStrategy::GpuPriority => {
            if let Some(req_gpu) = required_gpu {
                if *req_gpu == GpuType::Cpu {
                    return eligible.into_iter().min_by_key(|w| {
                        (
                            w.gpu_type.tier_rank(),
                            w.active_jobs,
                            w.consecutive_failures,
                        )
                    });
                }
            }
            eligible.into_iter().max_by_key(|w| {
                (
                    w.gpu_type.tier_rank(),
                    std::cmp::Reverse(w.active_jobs),
                    std::cmp::Reverse(w.consecutive_failures),
                    std::cmp::Reverse(w.priority),
                    w.remaining_session_secs(now_secs),
                )
            })
        }
        WorkerSelectionStrategy::FailoverPriority => eligible.into_iter().min_by_key(|w| {
            (
                w.priority,
                w.consecutive_failures,
                w.active_jobs,
                std::cmp::Reverse(w.remaining_session_secs(now_secs)),
            )
        }),
    }
}
