//! Storage-side facade for the distributed handoff reservation rules.
//!
//! Lease expiry, claimability, commit validation and idempotency-key normalization are pure domain
//! logic and live in `crate::domain::handoff_reservation`; they are re-exported here so storage
//! adapters and callers keep a stable facade.

pub use crate::domain::handoff_reservation::{
    check_reservation_claimable, compute_lease_expiry, create_handoff_reservation,
    current_epoch_seconds, normalize_idempotency_key, validate_commit_idempotency_record,
    validate_reservation_commit,
};
