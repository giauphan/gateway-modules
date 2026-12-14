//! Pure Rust Cron Expression Parser & UTC Scheduler Math.
//!
//! Supports:
//! - Standard 5-field cron: `min hour dom month dow`
//! - Extended 6-field cron: `sec min hour dom month dow`
//! - Macros: `@yearly`, `@annually`, `@monthly`, `@weekly`, `@daily`, `@midnight`, `@hourly`
//! - Interval syntax: `@every <N>s` / `@every <N>m` / `@every <N>h`
//! - Ranges (`1-5`), steps (`*/15`, `10-50/10`), lists (`1,15,30`), and names (`JAN-DEC`, `SUN-SAT`).

use crate::domain::cron_calendar::find_next_matching_epoch;
use crate::domain::error::DomainError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

pub use crate::domain::cron_calendar::{civil_from_days, format_utc_iso8601, weekday_from_days};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OverlapPolicy {
    #[default]
    SkipIfRunning,
    Allow,
    CancelPrevious,
    Queue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ScheduleSpec {
    IntervalSecs(u64),
    Fields {
        seconds: Vec<u8>,
        minutes: Vec<u8>,
        hours: Vec<u8>,
        days_of_month: Vec<u8>,
        months: Vec<u8>,
        days_of_week: Vec<u8>,
        dom_wildcard: bool,
        dow_wildcard: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronExpression {
    raw: String,
    spec: ScheduleSpec,
}

impl CronExpression {
    /// Parses a cron expression or macro (`@daily`, `@every 5m`, `*/5 * * * *`, `0 */10 * * * *`).
    ///
    /// # Errors
    /// Returns `DomainError::InvalidCronExpression` if syntax or bounds are invalid.
    pub fn parse(input: &str) -> Result<Self, DomainError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(DomainError::InvalidCronExpression {
                expression: input.to_string(),
                reason: "expression cannot be empty".to_string(),
            });
        }

        let spec = if trimmed.starts_with('@') {
            parse_macro_or_interval(trimmed)?
        } else {
            parse_cron_fields(trimmed)?
        };

        Ok(Self {
            raw: trimmed.to_string(),
            spec,
        })
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Computes the next UTC epoch timestamp strictly after `after_epoch_secs`.
    ///
    /// # Errors
    /// Returns `DomainError::InvalidCronExpression` if no valid date matches within 8 years (e.g. Feb 31).
    pub fn next_fire_after(&self, after_epoch_secs: u64) -> Result<u64, DomainError> {
        match &self.spec {
            ScheduleSpec::IntervalSecs(step) => {
                let s = (*step).max(1);
                Ok((after_epoch_secs / s).saturating_add(1).saturating_mul(s))
            }
            ScheduleSpec::Fields {
                seconds,
                minutes,
                hours,
                days_of_month,
                months,
                days_of_week,
                dom_wildcard,
                dow_wildcard,
            } => find_next_matching_epoch(
                after_epoch_secs,
                seconds,
                minutes,
                hours,
                days_of_month,
                months,
                days_of_week,
                *dom_wildcard,
                *dow_wildcard,
                &self.raw,
            ),
        }
    }

    /// Previews the next `count` scheduled UTC epoch timestamps after `after_epoch_secs`.
    ///
    /// # Errors
    /// Propagates any evaluation error from `next_fire_after`.
    pub fn next_n_fires(
        &self,
        after_epoch_secs: u64,
        count: usize,
    ) -> Result<Vec<u64>, DomainError> {
        let bounded = count.min(64);
        let mut out = Vec::with_capacity(bounded);
        let mut cursor = after_epoch_secs;
        for _ in 0..bounded {
            let next = self.next_fire_after(cursor)?;
            out.push(next);
            cursor = next;
        }
        Ok(out)
    }
}

impl fmt::Display for CronExpression {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl Serialize for CronExpression {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for CronExpression {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

fn parse_macro_or_interval(raw: &str) -> Result<ScheduleSpec, DomainError> {
    let lower = raw.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("@every ") {
        let dur_str = rest.trim();
        let secs =
            parse_duration_secs(dur_str).ok_or_else(|| DomainError::InvalidCronExpression {
                expression: raw.to_string(),
                reason: "expected @every <N>s | <N>m | <N>h (min 5s)".to_string(),
            })?;
        if !(5..=86_400 * 365).contains(&secs) {
            return Err(DomainError::InvalidCronExpression {
                expression: raw.to_string(),
                reason: "interval must be between 5s and 365d".to_string(),
            });
        }
        return Ok(ScheduleSpec::IntervalSecs(secs));
    }

    let equivalent = match lower.as_str() {
        "@yearly" | "@annually" => "0 0 1 1 *",
        "@monthly" => "0 0 1 * *",
        "@weekly" => "0 0 * * 0",
        "@daily" | "@midnight" => "0 0 * * *",
        "@hourly" => "0 * * * *",
        _ => {
            return Err(DomainError::InvalidCronExpression {
                expression: raw.to_string(),
                reason: "unknown cron macro".to_string(),
            });
        }
    };
    parse_cron_fields(equivalent)
}

fn parse_duration_secs(s: &str) -> Option<u64> {
    if let Some(n) = s.strip_suffix('s') {
        return n.trim().parse::<u64>().ok();
    }
    if let Some(n) = s.strip_suffix('m') {
        return n.trim().parse::<u64>().ok().map(|v| v.saturating_mul(60));
    }
    if let Some(n) = s.strip_suffix('h') {
        return n.trim().parse::<u64>().ok().map(|v| v.saturating_mul(3600));
    }
    None
}

fn parse_cron_fields(raw: &str) -> Result<ScheduleSpec, DomainError> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    let (sec_str, min_str, hour_str, day_month_str, month_str, day_week_str) = match parts.len() {
        5 => ("0", parts[0], parts[1], parts[2], parts[3], parts[4]),
        6 => (parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]),
        _ => {
            return Err(DomainError::InvalidCronExpression {
                expression: raw.to_string(),
                reason: "expected 5 or 6 whitespace-separated fields".to_string(),
            });
        }
    };

    let seconds = parse_field(sec_str, 0, 59, None, raw)?;
    let minutes = parse_field(min_str, 0, 59, None, raw)?;
    let hours = parse_field(hour_str, 0, 23, None, raw)?;
    let days_of_month = parse_field(day_month_str, 1, 31, None, raw)?;
    let months = parse_field(month_str, 1, 12, Some(month_name_to_num), raw)?;
    let mut days_of_week = parse_field(day_week_str, 0, 7, Some(dow_name_to_num), raw)?;
    for d in &mut days_of_week {
        if *d == 7 {
            *d = 0;
        }
    }
    days_of_week.sort_unstable();
    days_of_week.dedup();

    Ok(ScheduleSpec::Fields {
        seconds,
        minutes,
        hours,
        days_of_month,
        months,
        days_of_week,
        dom_wildcard: day_month_str.trim() == "*",
        dow_wildcard: day_week_str.trim() == "*",
    })
}

fn month_name_to_num(s: &str) -> Option<u8> {
    match s.to_ascii_uppercase().as_str() {
        "JAN" => Some(1),
        "FEB" => Some(2),
        "MAR" => Some(3),
        "APR" => Some(4),
        "MAY" => Some(5),
        "JUN" => Some(6),
        "JUL" => Some(7),
        "AUG" => Some(8),
        "SEP" => Some(9),
        "OCT" => Some(10),
        "NOV" => Some(11),
        "DEC" => Some(12),
        _ => None,
    }
}

fn dow_name_to_num(s: &str) -> Option<u8> {
    match s.to_ascii_uppercase().as_str() {
        "SUN" => Some(0),
        "MON" => Some(1),
        "TUE" => Some(2),
        "WED" => Some(3),
        "THU" => Some(4),
        "FRI" => Some(5),
        "SAT" => Some(6),
        _ => None,
    }
}

fn parse_atom(atom: &str, min: u8, max: u8, mapper: Option<fn(&str) -> Option<u8>>) -> Option<u8> {
    let val = if let Some(m) = mapper {
        m(atom).or_else(|| atom.parse::<u8>().ok())?
    } else {
        atom.parse::<u8>().ok()?
    };
    (val >= min && val <= max).then_some(val)
}

fn push_stepped_range(values: &mut Vec<u8>, start: u8, end: u8, step: u8) {
    let mut cur = start;
    while cur <= end {
        values.push(cur);
        match cur.checked_add(step) {
            Some(next) => cur = next,
            None => break,
        }
    }
}

fn parse_field_segment(
    seg: &str,
    min: u8,
    max: u8,
    mapper: Option<fn(&str) -> Option<u8>>,
    full_expr: &str,
    values: &mut Vec<u8>,
) -> Result<(), DomainError> {
    let (range_part, has_step, step) = if let Some((l, r)) = seg.split_once('/') {
        let st = r
            .trim()
            .parse::<u8>()
            .ok()
            .filter(|&s| s > 0)
            .ok_or_else(|| DomainError::InvalidCronExpression {
                expression: full_expr.to_string(),
                reason: format!("invalid step in '{seg}'"),
            })?;
        (l.trim(), true, st)
    } else {
        (seg, false, 1)
    };

    if range_part == "*" {
        push_stepped_range(values, min, max, step);
        return Ok(());
    }
    if let Some((start_s, end_s)) = range_part.split_once('-') {
        let start = parse_atom(start_s.trim(), min, max, mapper).ok_or_else(|| {
            DomainError::InvalidCronExpression {
                expression: full_expr.to_string(),
                reason: format!("invalid range start in '{seg}'"),
            }
        })?;
        let end = parse_atom(end_s.trim(), min, max, mapper).ok_or_else(|| {
            DomainError::InvalidCronExpression {
                expression: full_expr.to_string(),
                reason: format!("invalid range end in '{seg}'"),
            }
        })?;
        if start > end {
            return Err(DomainError::InvalidCronExpression {
                expression: full_expr.to_string(),
                reason: format!("range start > end in '{seg}'"),
            });
        }
        push_stepped_range(values, start, end, step);
        return Ok(());
    }
    let single = parse_atom(range_part, min, max, mapper).ok_or_else(|| {
        DomainError::InvalidCronExpression {
            expression: full_expr.to_string(),
            reason: format!("invalid value '{seg}'"),
        }
    })?;
    if has_step {
        push_stepped_range(values, single, max, step);
    } else {
        values.push(single);
    }
    Ok(())
}

fn parse_field(
    field: &str,
    min: u8,
    max: u8,
    mapper: Option<fn(&str) -> Option<u8>>,
    full_expr: &str,
) -> Result<Vec<u8>, DomainError> {
    let mut values = Vec::new();
    for segment in field.split(',') {
        let seg = segment.trim();
        if seg.is_empty() {
            return Err(DomainError::InvalidCronExpression {
                expression: full_expr.to_string(),
                reason: format!("empty segment in field '{field}'"),
            });
        }
        parse_field_segment(seg, min, max, mapper, full_expr, &mut values)?;
    }
    values.sort_unstable();
    values.dedup();
    if values.is_empty() {
        return Err(DomainError::InvalidCronExpression {
            expression: full_expr.to_string(),
            reason: format!("field '{field}' matched no values"),
        });
    }
    Ok(values)
}
