//! Google Colab Subscription Tier Session Concurrency & Resource Policies.

use crate::domain::error::DomainError;
use crate::domain::worker::GpuType;
use serde::{Deserialize, Serialize};

pub const PRO_PLUS_MAX_SESSIONS: u32 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ColabSubscriptionTier {
    /// Free ($0): 2-4 standard CPU sessions; any GPU tab throttles total sessions down immediately.
    #[default]
    Free,
    /// Pay As You Go: 3-5 sessions while Compute Units > 0 (~0.07-0.15 units/hr on CPU).
    PayAsYouGo,
    /// Colab Pro: 3-5 standard CPU sessions; drops to 2-3 if High-RAM on CPU is selected.
    Pro,
    /// Colab Pro+: 5-8 sessions with Background execution supported for headless CPU tabs.
    ProPlus,
}

impl ColabSubscriptionTier {
    #[must_use]
    pub fn parse_lossy(raw: &str) -> Self {
        let norm = raw.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        match norm.as_str() {
            "pay_as_you_go" | "payg" => Self::PayAsYouGo,
            "pro" | "colab_pro" => Self::Pro,
            "pro_plus" | "pro+" | "colab_pro+" | "colab_pro_plus" => Self::ProPlus,
            _ => Self::Free,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::PayAsYouGo => "pay_as_you_go",
            Self::Pro => "pro",
            Self::ProPlus => "pro_plus",
        }
    }
}

/// Effective session concurrency & resource policy computed from a `ColabAccount` tier and state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ColabSessionPolicy {
    pub tier: ColabSubscriptionTier,
    pub min_sessions: u32,
    pub max_sessions: u32,
    pub active_sessions: u32,
    pub active_gpu_sessions: u32,
    pub high_ram: bool,
    pub background_execution_enabled: bool,
    pub compute_units_remaining: Option<f64>,
    pub cpu_units_per_hour_min: Option<f64>,
    pub cpu_units_per_hour_max: Option<f64>,
    pub can_provision_more: bool,
    pub policy_note: String,
}

impl ColabSessionPolicy {
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn compute(
        tier: ColabSubscriptionTier,
        enabled: bool,
        preferred_gpu: &GpuType,
        active_sessions: u32,
        active_gpu_sessions: u32,
        high_ram: bool,
        background_execution: bool,
        compute_units: Option<f64>,
    ) -> Self {
        let (min_sessions, max_sessions, cpu_min, cpu_max, note) = match tier {
            ColabSubscriptionTier::Free => {
                if active_gpu_sessions > 0 || !preferred_gpu.is_cpu() {
                    (
                        1,
                        2,
                        None,
                        None,
                        "Free ($0): GPU tab active/preferred — total sessions throttled to 1-2"
                            .to_string(),
                    )
                } else {
                    (
                        2,
                        4,
                        None,
                        None,
                        "Free ($0): standard CPU — up to 3-4 sessions while not overloaded"
                            .to_string(),
                    )
                }
            }
            ColabSubscriptionTier::PayAsYouGo => {
                let has_units = compute_units.is_none_or(|u| u > 0.0);
                let max_s = if has_units { 5 } else { 0 };
                (
                    3,
                    max_s,
                    Some(0.07),
                    Some(0.15),
                    "Pay As You Go: 3-5 sessions while Compute Units > 0 (~0.07-0.15 units/hr on CPU)"
                        .to_string(),
                )
            }
            ColabSubscriptionTier::Pro => {
                if high_ram {
                    (
                        2,
                        3,
                        None,
                        None,
                        "Colab Pro: High-RAM CPU enabled — max sessions reduced to 2-3".to_string(),
                    )
                } else {
                    (
                        3,
                        5,
                        None,
                        None,
                        "Colab Pro: standard CPU — 3-5 concurrent sessions".to_string(),
                    )
                }
            }
            ColabSubscriptionTier::ProPlus => (
                5,
                PRO_PLUS_MAX_SESSIONS,
                None,
                None,
                "Colab Pro+: 5-8 sessions; Background execution supported for headless CPU tabs"
                    .to_string(),
            ),
        };
        let bg_enabled = tier == ColabSubscriptionTier::ProPlus && background_execution;
        Self {
            tier,
            min_sessions,
            max_sessions,
            active_sessions,
            active_gpu_sessions,
            high_ram,
            background_execution_enabled: bg_enabled,
            compute_units_remaining: compute_units,
            cpu_units_per_hour_min: cpu_min,
            cpu_units_per_hour_max: cpu_max,
            can_provision_more: enabled && active_sessions < max_sessions,
            policy_note: note,
        }
    }

    /// Validates whether a new session with `gpu` can be provisioned under `tier` rules.
    ///
    /// # Errors
    /// Returns `DomainError::Conflict` if tier session cap, GPU throttle, or compute units limit is reached.
    pub fn check_can_provision(
        account_id: &str,
        tier: ColabSubscriptionTier,
        active_sessions: u32,
        active_gpu_sessions: u32,
        high_ram: bool,
        compute_units: Option<f64>,
        gpu: &GpuType,
    ) -> Result<(), DomainError> {
        match tier {
            ColabSubscriptionTier::Free => {
                check_free_tier_provision(account_id, active_sessions, active_gpu_sessions, gpu)
            }
            ColabSubscriptionTier::PayAsYouGo => {
                check_payg_provision(account_id, active_sessions, compute_units)
            }
            ColabSubscriptionTier::Pro => {
                let cap = if high_ram && gpu.is_cpu() { 3 } else { 5 };
                if active_sessions >= cap {
                    return Err(DomainError::Conflict(format!(
                        "Colab Pro account '{account_id}' reached session cap ({active_sessions}/{cap}, high_ram={high_ram})"
                    )));
                }
                Ok(())
            }
            ColabSubscriptionTier::ProPlus => {
                if active_sessions >= PRO_PLUS_MAX_SESSIONS {
                    return Err(DomainError::Conflict(format!(
                        "Colab Pro+ account '{account_id}' reached session cap ({active_sessions}/{PRO_PLUS_MAX_SESSIONS})"
                    )));
                }
                Ok(())
            }
        }
    }
}

fn check_free_tier_provision(
    account_id: &str,
    active_sessions: u32,
    active_gpu_sessions: u32,
    gpu: &GpuType,
) -> Result<(), DomainError> {
    if !gpu.is_cpu() && active_gpu_sessions >= 1 {
        return Err(DomainError::Conflict(format!(
            "Free account '{account_id}' already has an active GPU session; GPU throttles concurrent tabs"
        )));
    }
    let cap = if !gpu.is_cpu() || active_gpu_sessions > 0 {
        2
    } else {
        4
    };
    if active_sessions >= cap {
        return Err(DomainError::Conflict(format!(
            "Free account '{account_id}' reached session cap ({active_sessions}/{cap})"
        )));
    }
    Ok(())
}

fn check_payg_provision(
    account_id: &str,
    active_sessions: u32,
    compute_units: Option<f64>,
) -> Result<(), DomainError> {
    if compute_units.is_some_and(|u| u <= 0.0) {
        return Err(DomainError::Conflict(format!(
            "Pay As You Go account '{account_id}' has 0 compute units remaining"
        )));
    }
    if active_sessions >= 5 {
        return Err(DomainError::Conflict(format!(
            "Pay As You Go account '{account_id}' reached max sessions ({active_sessions}/5)"
        )));
    }
    Ok(())
}
