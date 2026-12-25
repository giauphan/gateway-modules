//! UTC Calendar Math and Cron Next-Fire Search Helpers.

use crate::domain::error::DomainError;

#[allow(clippy::too_many_arguments)]
pub(crate) fn find_next_matching_epoch(
    after_epoch_secs: u64,
    seconds: &[u8],
    minutes: &[u8],
    hours: &[u8],
    days_of_month: &[u8],
    months: &[u8],
    days_of_week: &[u8],
    month_day_wildcard: bool,
    week_day_wildcard: bool,
    raw_expr: &str,
) -> Result<u64, DomainError> {
    let start_epoch = after_epoch_secs.saturating_add(1);
    let mut day_num = i64::try_from(start_epoch / 86_400).unwrap_or(0);
    let start_tod = start_epoch % 86_400;
    let max_days = day_num + 366 * 8;

    let mut is_first_day = true;
    while day_num <= max_days {
        let (_year, month, dom) = civil_from_days(day_num);
        let dow = weekday_from_days(day_num);

        let month_ok = months.binary_search(&month).is_ok();
        let day_of_month_ok = days_of_month.binary_search(&dom).is_ok();
        let day_of_week_ok = days_of_week.binary_search(&dow).is_ok();
        let day_match = match (month_day_wildcard, week_day_wildcard) {
            (true, true) => true,
            (true, false) => day_of_week_ok,
            (false, true) => day_of_month_ok,
            (false, false) => day_of_month_ok || day_of_week_ok,
        };

        if month_ok && day_match {
            let min_tod = if is_first_day { start_tod } else { 0 };
            for &h in hours {
                for &m in minutes {
                    for &s in seconds {
                        let tod = u64::from(h) * 3600 + u64::from(m) * 60 + u64::from(s);
                        if tod >= min_tod {
                            let day_u64 = u64::try_from(day_num).unwrap_or(0);
                            return Ok(day_u64 * 86_400 + tod);
                        }
                    }
                }
            }
        }
        is_first_day = false;
        day_num += 1;
    }

    Err(DomainError::InvalidCronExpression {
        expression: raw_expr.to_string(),
        reason: "no matching calendar date within 8 years".to_string(),
    })
}

/// Howard Hinnant's civil-from-days algorithm (UTC, `days` since 1970-01-01).
#[must_use]
pub fn civil_from_days(days: i64) -> (i32, u8, u8) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    (
        i32::try_from(year).unwrap_or(1970),
        u8::try_from(m).unwrap_or(1),
        u8::try_from(d).unwrap_or(1),
    )
}

/// Returns weekday 0 = Sunday .. 6 = Saturday for `days` since 1970-01-01 (Thursday = 4).
#[must_use]
pub fn weekday_from_days(days: i64) -> u8 {
    let rem = (days + 4).rem_euclid(7);
    u8::try_from(rem).unwrap_or(0)
}

/// Formats UTC epoch seconds as `YYYY-MM-DDTHH:MM:SSZ`.
#[must_use]
pub fn format_utc_iso8601(epoch_secs: u64) -> String {
    let days = i64::try_from(epoch_secs / 86_400).unwrap_or(0);
    let tod = epoch_secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    let hh = tod / 3600;
    let mm = (tod % 3600) / 60;
    let ss = tod % 60;
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}
