//! Local Tesseract CLI adapter (stdin -> stdout TSV, bounded concurrency, hard timeout).

use crate::domain::{BBox, DomainError, OcrLine, OcrWord, TesseractInfo};
use crate::ports::{EngineInput, EngineOutput, OcrEnginePort};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(10);

struct ConcurrencyGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for ConcurrencyGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct TesseractEngine {
    bin_path: String,
    max_concurrency: usize,
    active_jobs: Arc<AtomicUsize>,
}

impl TesseractEngine {
    #[must_use]
    pub fn new(bin_path: &str, max_concurrency: usize) -> Self {
        Self {
            bin_path: if bin_path.trim().is_empty() {
                "tesseract".to_string()
            } else {
                bin_path.trim().to_string()
            },
            max_concurrency: max_concurrency.clamp(1, 32),
            active_jobs: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn try_acquire(&self) -> Result<ConcurrencyGuard, DomainError> {
        let mut current = self.active_jobs.load(Ordering::Acquire);
        loop {
            if current >= self.max_concurrency {
                return Err(DomainError::RateLimited);
            }
            match self.active_jobs.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(ConcurrencyGuard {
                        active: Arc::clone(&self.active_jobs),
                    });
                }
                Err(next) => current = next,
            }
        }
    }
}

impl OcrEnginePort for TesseractEngine {
    fn recognize(&self, input: EngineInput<'_>) -> Result<EngineOutput, DomainError> {
        let _guard = self.try_acquire()?;
        let mut cmd = Command::new(&self.bin_path);
        cmd.arg("stdin")
            .arg("stdout")
            .arg("--oem")
            .arg("3")
            .arg("--dpi")
            .arg("300")
            .arg("--psm")
            .arg(input.psm.to_string())
            .arg("-l")
            .arg(input.lang);

        if let Some(wl) = input.whitelist {
            if !wl.is_empty() {
                cmd.arg("-c").arg(format!("tessedit_char_whitelist={wl}"));
            }
        }
        cmd.arg("tsv")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| {
            DomainError::EngineUnavailable(format!("failed to spawn '{}': {e}", self.bin_path))
        })?;

        let stdin_pipe = child
            .stdin
            .take()
            .ok_or_else(|| DomainError::EngineFailed("missing tesseract stdin pipe".into()))?;
        let payload = input.png_bytes.to_vec();
        let writer_handle = thread::spawn(move || {
            let mut pipe = stdin_pipe;
            let _ = pipe.write_all(&payload);
            let _ = pipe.flush();
        });

        let stdout_pipe = child
            .stdout
            .take()
            .ok_or_else(|| DomainError::EngineFailed("missing tesseract stdout pipe".into()))?;
        let stderr_pipe = child
            .stderr
            .take()
            .ok_or_else(|| DomainError::EngineFailed("missing tesseract stderr pipe".into()))?;

        let stdout_handle = thread::spawn(move || read_bounded_pipe(stdout_pipe, MAX_OUTPUT_BYTES));
        let stderr_handle = thread::spawn(move || read_bounded_pipe(stderr_pipe, 64 * 1024));

        let deadline = Instant::now() + Duration::from_millis(input.timeout_ms.max(250));
        let exit_status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        if let Err(e) = child.kill() {
                            eprintln!(
                                "[ocr-reader] Warning: failed to kill timed-out tesseract: {e}"
                            );
                        }
                        if let Err(e) = child.wait() {
                            eprintln!(
                                "[ocr-reader] Warning: failed to reap timed-out tesseract: {e}"
                            );
                        }
                        let _ = writer_handle.join();
                        let _ = stdout_handle.join();
                        let _ = stderr_handle.join();
                        return Err(DomainError::Timeout(input.timeout_ms));
                    }
                    thread::sleep(POLL_INTERVAL);
                }
                Err(e) => {
                    return Err(DomainError::EngineFailed(format!("wait failed: {e}")));
                }
            }
        };

        if let Err(e) = writer_handle.join() {
            eprintln!("[ocr-reader] Warning: stdin writer thread panicked: {e:?}");
        }
        let stdout_bytes = stdout_handle
            .join()
            .map_err(|_| DomainError::EngineFailed("stdout reader panicked".into()))??;
        let stderr_bytes = stderr_handle
            .join()
            .map_err(|_| DomainError::EngineFailed("stderr reader panicked".into()))?
            .unwrap_or_default();

        if !exit_status.success() {
            let err_msg = String::from_utf8_lossy(&stderr_bytes);
            let compact = err_msg.trim();
            return Err(DomainError::EngineFailed(if compact.is_empty() {
                format!("tesseract exited with {exit_status}")
            } else {
                format!("tesseract exited with {exit_status}: {compact}")
            }));
        }

        let tsv = String::from_utf8_lossy(&stdout_bytes);
        Ok(parse_tesseract_tsv(&tsv))
    }

    fn probe(&self) -> TesseractInfo {
        let version = Command::new(&self.bin_path)
            .arg("--version")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .ok()
            .and_then(|out| {
                let text = if out.stdout.is_empty() {
                    String::from_utf8_lossy(&out.stderr).into_owned()
                } else {
                    String::from_utf8_lossy(&out.stdout).into_owned()
                };
                text.lines().next().map(|s| s.trim().to_string())
            })
            .filter(|s| !s.is_empty());

        let available = version.is_some();
        let languages = if available {
            Command::new(&self.bin_path)
                .arg("--list-langs")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .ok()
                .map_or_default(|out| {
                    String::from_utf8_lossy(&out.stdout)
                        .lines()
                        .skip(1)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .collect()
                })
        } else {
            Vec::new()
        };

        TesseractInfo {
            available,
            version,
            languages,
        }
    }
}

fn read_bounded_pipe<R: Read>(mut reader: R, max_bytes: usize) -> Result<Vec<u8>, DomainError> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(out.len());
                if remaining > 0 {
                    out.extend_from_slice(&chunk[..n.min(remaining)]);
                }
            }
            Err(e) => {
                return Err(DomainError::EngineFailed(format!("pipe read failed: {e}")));
            }
        }
    }
    Ok(out)
}

type LineKey = (u32, u32, u32, u32);

/// Parses Tesseract TSV output into normalized text, lines, words, bounding boxes, and mean confidence.
#[must_use]
pub fn parse_tesseract_tsv(tsv: &str) -> EngineOutput {
    let mut words = Vec::new();
    let mut line_groups: BTreeMap<LineKey, Vec<OcrWord>> = BTreeMap::new();
    let mut conf_sum = 0.0f64;
    let mut conf_count = 0u64;

    for (idx, line) in tsv.lines().enumerate() {
        if idx == 0 && line.starts_with("level\t") {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 12 {
            continue;
        }
        let level = cols[0].parse::<u8>().unwrap_or(0);
        if level != 5 {
            continue;
        }
        let text = cols[11].trim();
        if text.is_empty() {
            continue;
        }
        let page = cols[1].parse::<u32>().unwrap_or(0);
        let block = cols[2].parse::<u32>().unwrap_or(0);
        let par = cols[3].parse::<u32>().unwrap_or(0);
        let line_num = cols[4].parse::<u32>().unwrap_or(0);
        let left = cols[6].parse::<u32>().unwrap_or(0);
        let top = cols[7].parse::<u32>().unwrap_or(0);
        let width = cols[8].parse::<u32>().unwrap_or(0);
        let height = cols[9].parse::<u32>().unwrap_or(0);
        let raw_conf = cols[10].parse::<f32>().unwrap_or(-1.0);
        let confidence = if raw_conf.is_finite() && raw_conf >= 0.0 {
            conf_sum += f64::from(raw_conf);
            conf_count += 1;
            raw_conf.clamp(0.0, 100.0)
        } else {
            0.0
        };

        let word = OcrWord {
            text: text.to_string(),
            confidence,
            bbox: BBox {
                x: left,
                y: top,
                width,
                height,
            },
            line_num,
        };
        words.push(word.clone());
        line_groups
            .entry((page, block, par, line_num))
            .or_default()
            .push(word);
    }

    let (lines, raw_lines) = build_ocr_lines(line_groups);

    #[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
    let avg_conf = if conf_count > 0 {
        (((conf_sum / (conf_count as f64)) * 100.0).round() / 100.0) as f32
    } else {
        0.0
    };

    EngineOutput {
        raw_text: raw_lines.join("\n"),
        confidence: avg_conf,
        lines,
        words,
    }
}

fn build_ocr_lines(line_groups: BTreeMap<LineKey, Vec<OcrWord>>) -> (Vec<OcrLine>, Vec<String>) {
    let mut lines = Vec::with_capacity(line_groups.len());
    let mut raw_lines = Vec::with_capacity(line_groups.len());

    for group in line_groups.into_values() {
        let text = group
            .iter()
            .map(|w| w.text.as_str())
            .collect::<Vec<&str>>()
            .join(" ");
        let mut min_x = u32::MAX;
        let mut min_y = u32::MAX;
        let mut max_r = 0u32;
        let mut max_b = 0u32;
        let mut line_conf_sum = 0.0f64;

        for w in &group {
            min_x = min_x.min(w.bbox.x);
            min_y = min_y.min(w.bbox.y);
            max_r = max_r.max(w.bbox.x.saturating_add(w.bbox.width));
            max_b = max_b.max(w.bbox.y.saturating_add(w.bbox.height));
            line_conf_sum += f64::from(w.confidence);
        }

        #[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
        let line_conf = if group.is_empty() {
            0.0
        } else {
            (line_conf_sum / (group.len() as f64)) as f32
        };

        raw_lines.push(text.clone());
        lines.push(OcrLine {
            text,
            confidence: (line_conf * 100.0).round() / 100.0,
            bbox: BBox {
                x: if min_x == u32::MAX { 0 } else { min_x },
                y: if min_y == u32::MAX { 0 } else { min_y },
                width: max_r.saturating_sub(min_x),
                height: max_b.saturating_sub(min_y),
            },
        });
    }

    (lines, raw_lines)
}
