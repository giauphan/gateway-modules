//! Quota-aware Google Drive load-balancing, rebalancing, and 0-byte account drain planners.

use std::cmp::Ordering;
use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use super::errors::DomainError;
use super::paths::AccountId;
use super::types::{
    AccountHealthStatus, AllocationStrategy, CenterDriveConfig, DriveAccountRecord,
    FolderPlacementPolicy, StoredFileRecord, VirtualFolder,
};

const FOLDER_AFFINITY_BONUS: f64 = 0.05;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateScore {
    pub account_id: AccountId,
    pub email: String,
    pub effective_free_bytes: u64,
    pub fill_ratio: f64,
    pub folder_bound: bool,
    pub score: f64,
    pub eligible: bool,
    pub skip_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllocationPlan {
    pub chosen_account_id: AccountId,
    pub strategy_used: AllocationStrategy,
    pub reason: String,
    pub allow_failover: bool,
    pub ranked_candidates: Vec<CandidateScore>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RebalanceMoveProposal {
    pub file_id: String,
    pub file_name: String,
    pub virtual_folder_path: String,
    pub size_bytes: u64,
    pub from_account_id: AccountId,
    pub to_account_id: AccountId,
    pub reason: String,
}

struct CandidateEvalCtx<'a> {
    strategy: AllocationStrategy,
    preferred_id: Option<&'a AccountId>,
    bound_accounts: &'a [AccountId],
    size_bytes: u64,
    cfg: &'a CenterDriveConfig,
    now: u64,
    excluded: &'a [AccountId],
}

pub fn rank_and_select_accounts(
    accounts: &[DriveAccountRecord],
    folder: Option<&VirtualFolder>,
    bound_accounts: &[AccountId],
    size_bytes: u64,
    cfg: &CenterDriveConfig,
    now: u64,
    excluded: &[AccountId],
) -> Result<AllocationPlan, DomainError> {
    if accounts.is_empty() {
        return Err(DomainError::InsufficientStorage(
            "no Google Drive accounts are connected to center-drive-storage".to_string(),
        ));
    }

    if let Some(vf) = folder.filter(|f| f.placement_policy == FolderPlacementPolicy::PinnedAccount)
    {
        return select_pinned_account(
            accounts,
            vf,
            &CandidateEvalCtx {
                strategy: cfg.strategy,
                preferred_id: vf.preferred_account_id.as_ref(),
                bound_accounts,
                size_bytes,
                cfg,
                now,
                excluded,
            },
        );
    }

    let effective_strategy = match folder.map(|f| f.placement_policy) {
        Some(FolderPlacementPolicy::FolderAffinity) => AllocationStrategy::FolderAffinity,
        _ => cfg.strategy,
    };

    let eval_ctx = CandidateEvalCtx {
        strategy: effective_strategy,
        preferred_id: folder.and_then(|f| f.preferred_account_id.as_ref()),
        bound_accounts,
        size_bytes,
        cfg,
        now,
        excluded,
    };
    let mut ranked: Vec<(CandidateScore, u64, u64)> = accounts
        .iter()
        .map(|acc| {
            let score = evaluate_candidate(acc, &eval_ctx);
            (score, acc.last_assigned_at.unwrap_or(0), acc.upload_count)
        })
        .collect();

    ranked.sort_by(|lhs, rhs| compare_candidates(effective_strategy, lhs, rhs));

    let candidates: Vec<CandidateScore> = ranked.into_iter().map(|(c, _, _)| c).collect();
    let Some(winner) = candidates.iter().find(|c| c.eligible) else {
        return Err(DomainError::InsufficientStorage(format!(
            "no eligible Google Drive account has >= {size_bytes} free bytes (margin: {}, max_fill_ratio: {:.2})",
            cfg.reserve_margin_bytes, cfg.max_fill_ratio
        )));
    };

    let reason = format!(
        "selected '{}' ({}) via {} with {} effective free bytes (fill {:.1}%)",
        winner.account_id,
        winner.email,
        effective_strategy.as_str(),
        winner.effective_free_bytes,
        winner.fill_ratio * 100.0
    );

    Ok(AllocationPlan {
        chosen_account_id: winner.account_id.clone(),
        strategy_used: effective_strategy,
        reason,
        allow_failover: true,
        ranked_candidates: candidates,
    })
}

fn select_pinned_account(
    accounts: &[DriveAccountRecord],
    folder: &VirtualFolder,
    ctx: &CandidateEvalCtx<'_>,
) -> Result<AllocationPlan, DomainError> {
    let pinned_id = ctx.preferred_id.ok_or_else(|| {
        DomainError::Validation(format!(
            "folder '{}' uses pinned_account policy without preferred_account_id",
            folder.path
        ))
    })?;
    let acc = accounts
        .iter()
        .find(|a| &a.id == pinned_id)
        .ok_or_else(|| DomainError::NotFound {
            kind: "drive_account",
            id: pinned_id.to_string(),
        })?;

    let cand = evaluate_candidate(acc, ctx);
    if !cand.eligible {
        let why = cand.skip_reason.as_deref().unwrap_or("ineligible");
        return Err(DomainError::InsufficientStorage(format!(
            "pinned account '{pinned_id}' for folder '{}' cannot store {} bytes: {why}",
            folder.path, ctx.size_bytes
        )));
    }

    Ok(AllocationPlan {
        chosen_account_id: pinned_id.clone(),
        strategy_used: ctx.strategy,
        reason: format!(
            "pinned folder '{}' routed strictly to '{}'",
            folder.path, pinned_id
        ),
        allow_failover: false,
        ranked_candidates: vec![cand],
    })
}

fn evaluate_candidate(acc: &DriveAccountRecord, ctx: &CandidateEvalCtx<'_>) -> CandidateScore {
    let free = acc.effective_free_bytes(ctx.cfg.reserve_margin_bytes);
    let fill = acc.fill_ratio();
    let folder_bound =
        ctx.bound_accounts.iter().any(|b| b == &acc.id) || ctx.preferred_id == Some(&acc.id);

    let skip_reason = if ctx.excluded.iter().any(|e| e == &acc.id) {
        Some("excluded_in_attempt".to_string())
    } else if !acc.enabled {
        Some("account_disabled".to_string())
    } else if !acc.has_usable_credentials() {
        Some("missing_credentials".to_string())
    } else if acc.cooldown_until.is_some_and(|u| u > ctx.now) {
        Some(format!(
            "cooldown:{}",
            acc.cooldown_reason.as_deref().unwrap_or("temporary")
        ))
    } else if free < ctx.size_bytes {
        Some("insufficient_effective_free_bytes".to_string())
    } else if ctx.size_bytes > 0
        && acc.projected_fill_ratio(ctx.size_bytes) > ctx.cfg.max_fill_ratio
    {
        Some("exceeds_max_fill_ratio".to_string())
    } else if !matches!(
        acc.health_status(
            ctx.now,
            ctx.cfg.reserve_margin_bytes,
            ctx.cfg.max_fill_ratio
        ),
        AccountHealthStatus::Healthy
    ) {
        Some("account_near_full".to_string())
    } else {
        None
    };

    let eligible = skip_reason.is_none();
    let score = if eligible {
        compute_score(acc, ctx.strategy, ctx.preferred_id, folder_bound, free)
    } else {
        -1.0
    };

    CandidateScore {
        account_id: acc.id.clone(),
        email: acc.email.clone(),
        effective_free_bytes: free,
        fill_ratio: fill,
        folder_bound,
        score,
        eligible,
        skip_reason,
    }
}

#[allow(clippy::cast_precision_loss)]
fn compute_score(
    acc: &DriveAccountRecord,
    strategy: AllocationStrategy,
    preferred_id: Option<&AccountId>,
    folder_bound: bool,
    free: u64,
) -> f64 {
    match strategy {
        AllocationStrategy::MostFreeSpace | AllocationStrategy::RoundRobin => free as f64,
        AllocationStrategy::WeightedFreeRatio => {
            let limit = acc.quota_limit_bytes.max(1) as f64;
            let free_ratio = (free as f64) / limit;
            let weight = f64::from(acc.weight.max(1));
            let bonus = if folder_bound {
                FOLDER_AFFINITY_BONUS
            } else {
                0.0
            };
            (free_ratio * weight) + bonus
        }
        AllocationStrategy::FolderAffinity => {
            let affinity_tier = if preferred_id == Some(&acc.id) {
                2.0e15
            } else if folder_bound {
                1.0e15
            } else {
                0.0
            };
            affinity_tier + (free as f64)
        }
    }
}

fn compare_candidates(
    strategy: AllocationStrategy,
    lhs: &(CandidateScore, u64, u64),
    rhs: &(CandidateScore, u64, u64),
) -> Ordering {
    match (lhs.0.eligible, rhs.0.eligible) {
        (true, false) => return Ordering::Less,
        (false, true) => return Ordering::Greater,
        _ => {}
    }
    if strategy == AllocationStrategy::RoundRobin && lhs.0.eligible && rhs.0.eligible {
        let by_assigned = lhs.1.cmp(&rhs.1);
        if by_assigned != Ordering::Equal {
            return by_assigned;
        }
    }
    let by_score = rhs.0.score.total_cmp(&lhs.0.score);
    if by_score != Ordering::Equal {
        return by_score;
    }
    lhs.2
        .cmp(&rhs.2)
        .then_with(|| lhs.1.cmp(&rhs.1))
        .then_with(|| lhs.0.account_id.cmp(&rhs.0.account_id))
}

pub fn plan_rebalance_moves(
    accounts: &[DriveAccountRecord],
    files: &[StoredFileRecord],
    folders: &[VirtualFolder],
    target_max_fill_ratio: f64,
    max_moves: usize,
    reserve_margin_bytes: u64,
    now: u64,
) -> Vec<RebalanceMoveProposal> {
    if max_moves == 0 || accounts.len() < 2 {
        return Vec::new();
    }
    let pinned_paths: HashSet<&str> = folders
        .iter()
        .filter(|f| f.placement_policy == FolderPlacementPolicy::PinnedAccount)
        .map(|f| f.path.as_str())
        .collect();

    let mut sim_accounts: Vec<DriveAccountRecord> = accounts.to_vec();
    let mut movable: Vec<&StoredFileRecord> = files
        .iter()
        .filter(|f| f.size_bytes > 0 && !pinned_paths.contains(f.virtual_folder_path.as_str()))
        .collect();
    movable.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut proposals = Vec::new();
    for file in movable {
        if proposals.len() >= max_moves {
            break;
        }
        let Some(src_idx) = sim_accounts.iter().position(|a| a.id == file.account_id) else {
            continue;
        };
        let src_fill = sim_accounts[src_idx].fill_ratio();
        if !sim_accounts[src_idx].enabled || src_fill <= target_max_fill_ratio {
            continue;
        }
        let Some(dst_idx) = select_cleanest_destination(
            &sim_accounts,
            &file.account_id,
            file.size_bytes,
            target_max_fill_ratio,
            reserve_margin_bytes,
            now,
        ) else {
            continue;
        };
        let dst_id = sim_accounts[dst_idx].id.clone();
        let reason = format!(
            "source '{}' at {:.1}% (> {:.1}% target) -> '{}' ({} bytes free)",
            file.account_id,
            src_fill * 100.0,
            target_max_fill_ratio * 100.0,
            dst_id,
            sim_accounts[dst_idx].effective_free_bytes(reserve_margin_bytes)
        );
        sim_accounts[src_idx].quota_used_bytes = sim_accounts[src_idx]
            .quota_used_bytes
            .saturating_sub(file.size_bytes);
        sim_accounts[dst_idx].quota_used_bytes = sim_accounts[dst_idx]
            .quota_used_bytes
            .saturating_add(file.size_bytes);

        proposals.push(RebalanceMoveProposal {
            file_id: file.id.clone(),
            file_name: file.file_name.clone(),
            virtual_folder_path: file.virtual_folder_path.clone(),
            size_bytes: file.size_bytes,
            from_account_id: file.account_id.clone(),
            to_account_id: dst_id,
            reason,
        });
    }
    proposals
}

#[allow(clippy::too_many_arguments)]
pub fn plan_account_drain_moves(
    accounts: &[DriveAccountRecord],
    files: &[StoredFileRecord],
    folders: &[VirtualFolder],
    source_account_id: &AccountId,
    max_moves: usize,
    max_fill_ratio: f64,
    reserve_margin_bytes: u64,
    force_unpin: bool,
    now: u64,
) -> Vec<RebalanceMoveProposal> {
    if max_moves == 0 || accounts.len() < 2 {
        return Vec::new();
    }
    let pinned_paths: HashSet<&str> = if force_unpin {
        HashSet::new()
    } else {
        folders
            .iter()
            .filter(|f| f.placement_policy == FolderPlacementPolicy::PinnedAccount)
            .map(|f| f.path.as_str())
            .collect()
    };

    let mut sim_accounts: Vec<DriveAccountRecord> = accounts.to_vec();
    let mut drainable: Vec<&StoredFileRecord> = files
        .iter()
        .filter(|f| {
            &f.account_id == source_account_id
                && !pinned_paths.contains(f.virtual_folder_path.as_str())
        })
        .collect();
    drainable.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut proposals = Vec::new();
    for file in drainable {
        if proposals.len() >= max_moves {
            break;
        }
        let Some(dst_idx) = select_cleanest_destination(
            &sim_accounts,
            source_account_id,
            file.size_bytes,
            max_fill_ratio,
            reserve_margin_bytes,
            now,
        ) else {
            continue;
        };
        let dst_id = sim_accounts[dst_idx].id.clone();
        let dst_free = sim_accounts[dst_idx].effective_free_bytes(reserve_margin_bytes);
        if let Some(src) = sim_accounts.iter_mut().find(|a| &a.id == source_account_id) {
            src.quota_used_bytes = src.quota_used_bytes.saturating_sub(file.size_bytes);
        }
        sim_accounts[dst_idx].quota_used_bytes = sim_accounts[dst_idx]
            .quota_used_bytes
            .saturating_add(file.size_bytes);

        proposals.push(RebalanceMoveProposal {
            file_id: file.id.clone(),
            file_name: file.file_name.clone(),
            virtual_folder_path: file.virtual_folder_path.clone(),
            size_bytes: file.size_bytes,
            from_account_id: source_account_id.clone(),
            to_account_id: dst_id.clone(),
            reason: format!("drain '{source_account_id}' -> '{dst_id}' ({dst_free} bytes free)"),
        });
    }
    proposals
}

fn select_cleanest_destination(
    sim_accounts: &[DriveAccountRecord],
    excluded_source: &AccountId,
    size_bytes: u64,
    max_fill_ratio: f64,
    reserve_margin_bytes: u64,
    now: u64,
) -> Option<usize> {
    sim_accounts
        .iter()
        .enumerate()
        .filter(|(_, dst)| {
            &dst.id != excluded_source
                && dst.is_eligible_for_bytes(size_bytes, now, reserve_margin_bytes, max_fill_ratio)
        })
        .max_by(|(_, a), (_, b)| {
            a.effective_free_bytes(reserve_margin_bytes)
                .cmp(&b.effective_free_bytes(reserve_margin_bytes))
                .then_with(|| b.id.cmp(&a.id))
        })
        .map(|(idx, _)| idx)
}
