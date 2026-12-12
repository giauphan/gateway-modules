//! Minimal Pure-Rust PKZIP (Deflate Method 8 + CRC32) Single-Entry Archive Writer.
//!
//! Clean Architecture: Infrastructure Submodule (`storage::zip_writer`).

use flate2::write::DeflateEncoder;
use flate2::{Compression, Crc};
use std::io::Write;

/// Civil UTC date-time components derived from Unix epoch seconds (Howard Hinnant algorithm).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct UtcDateTime {
    pub year: i64,
    pub month: u64,
    pub day: u64,
    pub hour: u64,
    pub minute: u64,
    pub second: u64,
}

pub(super) fn epoch_to_utc(epoch_secs: u64) -> UtcDateTime {
    let days = (epoch_secs / 86_400) as i64;
    let secs_of_day = epoch_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    UtcDateTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
    }
}

pub(super) fn format_utc_filename_stamp(epoch_secs: u64) -> String {
    let dt = epoch_to_utc(epoch_secs);
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
    )
}

fn utc_to_msdos_time_date(epoch_secs: u64) -> (u16, u16) {
    let dt = epoch_to_utc(epoch_secs);
    let clamped_year = dt.year.clamp(1980, 2107) as u16;
    let dos_time = ((dt.hour as u16) << 11) | ((dt.minute as u16) << 5) | ((dt.second as u16) / 2);
    let dos_date = ((clamped_year - 1980) << 9) | ((dt.month as u16) << 5) | (dt.day as u16);
    (dos_time, dos_date)
}

/// Builds a standard PKZIP archive (Deflate method 8 + CRC32 + UTC MS-DOS timestamp)
/// containing a single file entry.
pub fn write_single_entry_zip(
    entry_name: &str,
    data: &[u8],
    modified_epoch_secs: u64,
) -> Result<Vec<u8>, String> {
    let name_bytes = entry_name.as_bytes();
    let name_len =
        u16::try_from(name_bytes.len()).map_err(|_| "ZIP entry name exceeds 65535 bytes")?;
    let uncompressed_len =
        u32::try_from(data.len()).map_err(|_| "ZIP uncompressed payload exceeds 4 GiB")?;
    let (dos_time, dos_date) = utc_to_msdos_time_date(modified_epoch_secs);

    let mut crc = Crc::new();
    crc.update(data);
    let crc32 = crc.sum();

    let mut encoder =
        DeflateEncoder::new(Vec::with_capacity(data.len() / 4), Compression::default());
    encoder
        .write_all(data)
        .map_err(|e| format!("Deflate write failed: {e}"))?;
    let compressed = encoder
        .finish()
        .map_err(|e| format!("Deflate finish failed: {e}"))?;
    let compressed_len =
        u32::try_from(compressed.len()).map_err(|_| "ZIP compressed payload exceeds 4 GiB")?;

    let local_header_len = 30 + name_bytes.len();
    let cd_header_len = 46 + name_bytes.len();
    let mut out = Vec::with_capacity(local_header_len + compressed.len() + cd_header_len + 22);

    // Local File Header (PK\x03\x04)
    out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes()); // Deflate
    out.extend_from_slice(&dos_time.to_le_bytes());
    out.extend_from_slice(&dos_date.to_le_bytes());
    out.extend_from_slice(&crc32.to_le_bytes());
    out.extend_from_slice(&compressed_len.to_le_bytes());
    out.extend_from_slice(&uncompressed_len.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(&compressed);

    let cd_offset =
        u32::try_from(out.len()).map_err(|_| "ZIP central directory offset overflow")?;

    // Central Directory Header (PK\x01\x02)
    out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes()); // Deflate
    out.extend_from_slice(&dos_time.to_le_bytes());
    out.extend_from_slice(&dos_date.to_le_bytes());
    out.extend_from_slice(&crc32.to_le_bytes());
    out.extend_from_slice(&compressed_len.to_le_bytes());
    out.extend_from_slice(&uncompressed_len.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(name_bytes);

    let cd_size =
        u32::try_from(cd_header_len).map_err(|_| "ZIP central directory size overflow")?;

    // End of Central Directory Record (PK\x05\x06)
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());

    Ok(out)
}
