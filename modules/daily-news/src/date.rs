//! Pure date/time parsing, formatting, and boundary calculation.
//!
//! Guards all civil/timestamp conversions against `i64`/`i32` arithmetic overflow
//! and eliminates unbounded year-stepping loops via O(1) civil calendar conversion.

/// Maximum supported UTC epoch timestamp: `9999-12-31T23:59:59+00:00`.
pub const MAX_REASONABLE_EPOCH_SECS: u64 = 253_402_300_799;

fn days_from_civil(y: i64, m: u64, d: u64) -> Option<i64> {
    let y128 = i128::from(y) - if m <= 2 { 1 } else { 0 };
    let era = if y128 >= 0 { y128 } else { y128 - 399 } / 400;
    let yoe = u128::try_from(y128 - era * 400).ok()?;
    let m128 = u128::from(m);
    let d128 = u128::from(d);
    let doy = (153 * (if m128 > 2 { m128 - 3 } else { m128 + 9 }) + 2) / 5 + d128 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + i128::try_from(doe).ok()? - 719_468;
    i64::try_from(days).ok()
}

fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = u128::from(days) + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year as u64, m as u64, d as u64)
}

fn parse_date_part(date_part: &str) -> Result<i64, String> {
    let d_parts: Vec<&str> = date_part.split('-').collect();
    if d_parts.len() != 3 {
        return Err(format!("Invalid date part: {date_part}"));
    }
    if d_parts
        .iter()
        .any(|p| p.is_empty() || p.len() > 8 || !p.chars().all(|c| c.is_ascii_digit()))
    {
        return Err(format!("Invalid date digits: {date_part}"));
    }
    let year: i64 = d_parts[0]
        .parse()
        .map_err(|e| format!("Invalid year: {e}"))?;
    if !(1969..=9999).contains(&year) {
        if year < 1970 {
            return Err("Pre-1970 dates unsupported".to_string());
        }
        return Err(format!("Year {year} exceeds supported range (1970-9999)"));
    }
    let month: u64 = d_parts[1]
        .parse()
        .map_err(|e| format!("Invalid month: {e}"))?;
    let day: u64 = d_parts[2]
        .parse()
        .map_err(|e| format!("Invalid day: {e}"))?;
    if !(1..=12).contains(&month) {
        return Err(format!("Month out of range (1-12): {month}"));
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_days = match month {
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day < 1 || day > max_days {
        return Err(format!(
            "Day {day} out of range for month {month} in year {year} (max {max_days})"
        ));
    }

    days_from_civil(year, month, day).ok_or_else(|| "Date civil calculation overflow".to_string())
}

fn parse_timezone_offset(tz_info: Option<&str>) -> Result<i64, String> {
    let Some(tz) = tz_info else {
        return Ok(0);
    };
    let (sign, raw_tz) = if let Some(rest) = tz.strip_prefix('-') {
        (-1i64, rest)
    } else if let Some(rest) = tz.strip_prefix('+') {
        (1i64, rest)
    } else {
        return Err(format!("Invalid timezone offset prefix: {tz}"));
    };
    if raw_tz.is_empty() {
        return Err("Empty timezone offset".to_string());
    }

    let (off_h, off_m) = if let Some((h_str, m_str)) = raw_tz.split_once(':') {
        if h_str.is_empty()
            || h_str.len() > 2
            || m_str.len() != 2
            || !h_str.chars().all(|c| c.is_ascii_digit())
            || !m_str.chars().all(|c| c.is_ascii_digit())
        {
            return Err(format!("Invalid timezone offset format: {tz}"));
        }
        let h: i64 = h_str
            .parse()
            .map_err(|e| format!("Invalid timezone hour: {e}"))?;
        let m: i64 = m_str
            .parse()
            .map_err(|e| format!("Invalid timezone minute: {e}"))?;
        (h, m)
    } else if raw_tz.len() == 4 {
        let h_slice = raw_tz
            .get(..2)
            .ok_or_else(|| format!("Invalid timezone offset: {raw_tz}"))?;
        let m_slice = raw_tz
            .get(2..4)
            .ok_or_else(|| format!("Invalid timezone offset: {raw_tz}"))?;
        if !h_slice.chars().all(|c| c.is_ascii_digit())
            || !m_slice.chars().all(|c| c.is_ascii_digit())
        {
            return Err(format!("Invalid timezone offset digits: {raw_tz}"));
        }
        let h: i64 = h_slice
            .parse()
            .map_err(|e| format!("Invalid timezone hour: {e}"))?;
        let m: i64 = m_slice
            .parse()
            .map_err(|e| format!("Invalid timezone minute: {e}"))?;
        (h, m)
    } else if raw_tz.len() <= 2 && raw_tz.chars().all(|c| c.is_ascii_digit()) {
        let h: i64 = raw_tz
            .parse()
            .map_err(|e| format!("Invalid timezone hour: {e}"))?;
        (h, 0)
    } else {
        return Err(format!("Invalid timezone offset: {tz}"));
    };
    if !(0..=23).contains(&off_h) {
        return Err(format!("Timezone hour offset {off_h} out of range (0-23)"));
    }
    if !(0..=59).contains(&off_m) {
        return Err(format!(
            "Timezone minute offset {off_m} out of range (0-59)"
        ));
    }
    Ok(sign * (off_h * 3600 + off_m * 60))
}

fn parse_time_of_day(time_sub: &str) -> Result<i64, String> {
    let trimmed = time_sub.trim();
    let t_parts: Vec<&str> = trimmed.split(':').collect();
    if !(2..=3).contains(&t_parts.len()) {
        return Err(format!("Invalid time part: {time_sub}"));
    }
    if t_parts[0].is_empty()
        || t_parts[0].len() > 2
        || t_parts[1].is_empty()
        || t_parts[1].len() > 2
        || !t_parts[0].chars().all(|c| c.is_ascii_digit())
        || !t_parts[1].chars().all(|c| c.is_ascii_digit())
    {
        return Err(format!("Invalid hour/minute digits: {time_sub}"));
    }
    let h: i64 = t_parts[0]
        .parse()
        .map_err(|e| format!("Invalid hour: {e}"))?;
    let m: i64 = t_parts[1]
        .parse()
        .map_err(|e| format!("Invalid minute: {e}"))?;
    if !(0..=23).contains(&h) {
        return Err(format!("Hour {h} out of range (0-23)"));
    }
    if !(0..=59).contains(&m) {
        return Err(format!("Minute {m} out of range (0-59)"));
    }
    let s_val: i64 = if t_parts.len() == 3 {
        let sec_raw = t_parts[2];
        let s_str = if let Some((whole, frac)) = sec_raw.split_once('.') {
            if frac.is_empty() || !frac.chars().all(|c| c.is_ascii_digit()) {
                return Err(format!("Invalid fractional seconds: {sec_raw}"));
            }
            whole
        } else {
            sec_raw
        };
        if s_str.is_empty() || s_str.len() > 2 || !s_str.chars().all(|c| c.is_ascii_digit()) {
            return Err(format!("Invalid second digits: {sec_raw}"));
        }
        let s: i64 = s_str.parse().map_err(|e| format!("Invalid second: {e}"))?;
        if !(0..=60).contains(&s) {
            return Err(format!("Second {s} out of range (0-60)"));
        }
        s
    } else {
        0
    };
    Ok(h * 3600 + m * 60 + s_val)
}

pub fn parse_iso_to_epoch(ts: &str) -> Result<u64, String> {
    let s = ts.trim();
    if s.is_empty() {
        return Err("Empty timestamp".to_string());
    }

    if s.chars().all(|c| c.is_ascii_digit()) {
        let num = s
            .parse::<u64>()
            .map_err(|e| format!("Numeric timestamp overflow: {e}"))?;
        let secs = if num > 100_000_000_000 {
            num / 1000
        } else {
            num
        };
        if secs > MAX_REASONABLE_EPOCH_SECS {
            return Err(format!(
                "Timestamp {secs} exceeds supported epoch range (max {MAX_REASONABLE_EPOCH_SECS})"
            ));
        }
        return Ok(secs);
    }

    let (date_part, time_part) = if let Some((d, t)) = s.split_once(['T', 't']) {
        (d, Some(t))
    } else if let Some((d, t)) = s.split_once(' ') {
        (d, Some(t))
    } else {
        (s, None)
    };

    let days = parse_date_part(date_part)?;
    if time_part.is_none() && days < 0 {
        return Err("Pre-1970 dates unsupported".to_string());
    }
    let mut local_seconds: i64 = days
        .checked_mul(86400)
        .ok_or_else(|| "Date timestamp overflow".to_string())?;
    let mut offset_seconds: i64 = 0;

    if let Some(t_str) = time_part {
        let t_clean = t_str.trim();
        let (time_sub, tz_info) = if let Some(idx) = t_clean.find(['+', '-']) {
            let head = t_clean
                .get(..idx)
                .ok_or_else(|| format!("Invalid time segment: {t_clean}"))?;
            let tail = t_clean
                .get(idx..)
                .ok_or_else(|| format!("Invalid timezone segment: {t_clean}"))?;
            (head, Some(tail))
        } else if let Some(stripped) = t_clean.strip_suffix(['Z', 'z']) {
            (stripped, None)
        } else {
            (t_clean, None)
        };

        offset_seconds = parse_timezone_offset(tz_info)?;
        local_seconds = local_seconds
            .checked_add(parse_time_of_day(time_sub)?)
            .ok_or_else(|| "Timestamp seconds overflow".to_string())?;
    }

    let utc_seconds = local_seconds
        .checked_sub(offset_seconds)
        .ok_or_else(|| "UTC timestamp overflow".to_string())?;
    if utc_seconds < 0 {
        return Err("Pre-1970 timestamp".to_string());
    }
    let utc_u64 = utc_seconds as u64;
    if utc_u64 > MAX_REASONABLE_EPOCH_SECS {
        return Err(format!(
            "Timestamp {utc_u64} exceeds supported epoch range (max {MAX_REASONABLE_EPOCH_SECS})"
        ));
    }
    Ok(utc_u64)
}

pub fn parse_boundary_datetime(val: &str, is_end_of_day: bool) -> Result<u64, String> {
    let s = val.trim();
    if s.is_empty() {
        return Err("Empty date boundary".to_string());
    }
    let is_date_only = !s.contains(['T', 't', ' ', ':']) && !s.chars().all(|c| c.is_ascii_digit());
    if is_date_only && s.chars().filter(|&c| c == '-').count() == 2 {
        let base_epoch = parse_iso_to_epoch(s)?;
        return if is_end_of_day {
            Ok(base_epoch
                .saturating_add(86399)
                .min(MAX_REASONABLE_EPOCH_SECS))
        } else {
            Ok(base_epoch)
        };
    }
    parse_iso_to_epoch(s)
}

pub fn current_utc_timestamp() -> String {
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1793618000);
    format_utc_timestamp(epoch)
}

pub fn format_utc_timestamp(epoch_secs: u64) -> String {
    // Clamp to 9999-12-31T23:59:59Z to prevent billion-iteration DoS loops
    let clamped = epoch_secs.min(MAX_REASONABLE_EPOCH_SECS);
    let days = clamped / 86400;
    let rem_secs = clamped % 86400;
    let hours = rem_secs / 3600;
    let minutes = (rem_secs % 3600) / 60;
    let seconds = rem_secs % 60;

    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hours:02}:{minutes:02}:{seconds:02}+00:00")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_date_boundary_and_epoch() {
        let start = parse_boundary_datetime("2026-10-28", false).unwrap();
        let end = parse_boundary_datetime("2026-10-28", true).unwrap();
        assert_eq!(end - start, 86399);

        let iso = parse_boundary_datetime("2026-11-01T15:30:00Z", false).unwrap();
        assert!(iso > start);

        let formatted = format_utc_timestamp(iso);
        assert_eq!(formatted, "2026-11-01T15:30:00+00:00");

        assert!(parse_boundary_datetime("not-a-valid-date", false).is_err());
        assert!(parse_iso_to_epoch("2026-02-31").is_err());
        assert!(parse_iso_to_epoch("2026-11-05T25:99:00Z").is_err());
        assert!(parse_iso_to_epoch("2026-11-05T12:00:00+99:99").is_err());
        assert!(parse_iso_to_epoch("2026-04-31").is_err());
        assert!(parse_iso_to_epoch("2024-02-29").is_ok());
        assert!(parse_iso_to_epoch("2023-02-29").is_err());

        // Extreme overflow / multi-billion-year protection
        assert!(parse_iso_to_epoch("9223372036854775807-01-01").is_err());
        assert!(parse_iso_to_epoch("-9223372036854775808-01-01").is_err());
        assert!(parse_iso_to_epoch("18446744073709551615").is_err());
        assert_eq!(
            format_utc_timestamp(u64::MAX),
            "9999-12-31T23:59:59+00:00",
            "format_utc_timestamp must clamp extreme u64 epochs in O(1) without overflow"
        );
    }
}
