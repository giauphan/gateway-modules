//! Pure-Rust image preprocessing adapter (powered by `image` crate).

use crate::domain::{validate_crop, DomainError, ImageFormat, OcrMode, PreprocessPreset};
use crate::ports::{ImagePreprocessorPort, PreprocessOptions, PreprocessedImage};
use image::imageops::{resize, FilterType};
use image::{DynamicImage, GrayImage, ImageEncoder, ImageReader, Luma};
use std::io::Cursor;

const PAD_PX: u32 = 12;

#[derive(Debug, Default)]
pub struct PureRustPreprocessor;

impl ImagePreprocessorPort for PureRustPreprocessor {
    fn prepare_variants(
        &self,
        raw_bytes: &[u8],
        opts: PreprocessOptions,
    ) -> Result<Vec<PreprocessedImage>, DomainError> {
        let img = decode_bounded(raw_bytes, opts.format, opts.max_pixels)?;
        let orig_width = img.width();
        let orig_height = img.height();

        let cropped = if let Some(rect) = opts.crop {
            let valid = validate_crop(rect, orig_width, orig_height)?;
            img.crop_imm(valid.x, valid.y, valid.width, valid.height)
        } else {
            img
        };

        let effective = resolve_preset(opts.preset, opts.mode);
        let primary = build_variant(&cropped, effective, orig_width, orig_height, opts.format)?;

        if !opts.multi_pass {
            return Ok(vec![primary]);
        }

        let secondary_preset = match effective {
            PreprocessPreset::Digits | PreprocessPreset::Captcha | PreprocessPreset::None => {
                PreprocessPreset::Document
            }
            PreprocessPreset::Document => PreprocessPreset::Captcha,
            PreprocessPreset::Invert | PreprocessPreset::Auto => PreprocessPreset::Digits,
        };
        let secondary = build_variant(
            &cropped,
            secondary_preset,
            orig_width,
            orig_height,
            opts.format,
        )?;
        Ok(vec![primary, secondary])
    }
}

fn decode_bounded(
    raw_bytes: &[u8],
    format: ImageFormat,
    max_pixels: u64,
) -> Result<DynamicImage, DomainError> {
    let reader = ImageReader::new(Cursor::new(raw_bytes))
        .with_guessed_format()
        .map_err(|e| DomainError::ImageDecode(format!("format guess failed: {e}")))?;

    if let Ok((w, h)) = reader.into_dimensions() {
        let pixels = u64::from(w).saturating_mul(u64::from(h));
        if pixels > max_pixels {
            return Err(DomainError::PayloadTooLarge(format!(
                "image dimensions {w}x{h} ({pixels} px) exceed limit of {max_pixels} px"
            )));
        }
    }

    let img_format = match format {
        ImageFormat::Png => image::ImageFormat::Png,
        ImageFormat::Jpeg => image::ImageFormat::Jpeg,
        ImageFormat::Gif => image::ImageFormat::Gif,
        ImageFormat::Webp => image::ImageFormat::WebP,
        ImageFormat::Bmp => image::ImageFormat::Bmp,
        ImageFormat::Tiff => image::ImageFormat::Tiff,
    };

    let reader2 = ImageReader::with_format(Cursor::new(raw_bytes), img_format);
    let decoded = reader2
        .decode()
        .map_err(|e| DomainError::ImageDecode(format!("decode failed: {e}")))?;

    let pixels = u64::from(decoded.width()).saturating_mul(u64::from(decoded.height()));
    if pixels > max_pixels {
        return Err(DomainError::PayloadTooLarge(format!(
            "decoded image {pixels} px exceeds limit of {max_pixels} px"
        )));
    }
    Ok(decoded)
}

const fn resolve_preset(preset: PreprocessPreset, mode: OcrMode) -> PreprocessPreset {
    match preset {
        PreprocessPreset::Auto => match mode {
            OcrMode::Number => PreprocessPreset::Digits,
            OcrMode::Alphanumeric | OcrMode::Code => PreprocessPreset::Captcha,
            OcrMode::Auto | OcrMode::Text | OcrMode::Structured => PreprocessPreset::Document,
        },
        other => other,
    }
}

fn build_variant(
    img: &DynamicImage,
    preset: PreprocessPreset,
    orig_width: u32,
    orig_height: u32,
    format: ImageFormat,
) -> Result<PreprocessedImage, DomainError> {
    let (processed, label) = match preset {
        PreprocessPreset::None => (img.to_luma8(), "none".to_string()),
        PreprocessPreset::Document | PreprocessPreset::Auto => {
            let mut gray = img.to_luma8();
            let mut tags = vec!["grayscale"];
            let mean = mean_luma(&gray);
            if mean < 105 {
                invert_gray(&mut gray);
                tags.push("invert");
            }
            stretch_contrast(&mut gray);
            tags.push("contrast");
            let upscaled = maybe_upscale(gray, 48, 2);
            if upscaled.1 {
                tags.push("upscale");
            }
            let padded = add_white_border(&upscaled.0, PAD_PX);
            tags.push("pad");
            (padded, tags.join("+"))
        }
        PreprocessPreset::Digits | PreprocessPreset::Captcha => {
            let mut gray = img.to_luma8();
            let mut tags = vec!["grayscale"];
            if mean_luma(&gray) < 115 {
                invert_gray(&mut gray);
                tags.push("invert");
            }
            let scale = if gray.height() < 40 {
                3
            } else if gray.height() < 90 {
                2
            } else {
                1
            };
            if scale > 1 {
                gray = resize(
                    &gray,
                    gray.width().saturating_mul(scale),
                    gray.height().saturating_mul(scale),
                    FilterType::CatmullRom,
                );
                tags.push(if scale == 3 { "upscale3x" } else { "upscale2x" });
            }
            stretch_contrast(&mut gray);
            let denoised = if matches!(preset, PreprocessPreset::Captcha) {
                tags.push("median3");
                median_3x3(&gray)
            } else {
                gray
            };
            let thresh = otsu_threshold(&denoised);
            let binary = apply_threshold(&denoised, thresh);
            tags.push("otsu");
            let padded = add_white_border(&binary, PAD_PX);
            tags.push("pad");
            (padded, tags.join("+"))
        }
        PreprocessPreset::Invert => {
            let mut gray = img.to_luma8();
            invert_gray(&mut gray);
            stretch_contrast(&mut gray);
            let upscaled = maybe_upscale(gray, 70, 2);
            let thresh = otsu_threshold(&upscaled.0);
            let binary = apply_threshold(&upscaled.0, thresh);
            let padded = add_white_border(&binary, PAD_PX);
            (padded, "grayscale+invert+contrast+otsu+pad".to_string())
        }
    };

    let png_bytes = encode_png(&processed)?;
    Ok(PreprocessedImage {
        png_bytes,
        orig_width,
        orig_height,
        format,
        label,
    })
}

fn maybe_upscale(gray: GrayImage, min_height: u32, factor: u32) -> (GrayImage, bool) {
    if gray.height() < min_height && gray.width() < 2000 {
        let up = resize(
            &gray,
            gray.width().saturating_mul(factor),
            gray.height().saturating_mul(factor),
            FilterType::CatmullRom,
        );
        (up, true)
    } else {
        (gray, false)
    }
}

fn mean_luma(img: &GrayImage) -> u8 {
    let total_px = u64::from(img.width()).saturating_mul(u64::from(img.height()));
    if total_px == 0 {
        return 255;
    }
    let sum: u64 = img.pixels().map(|p| u64::from(p.0[0])).sum();
    u8::try_from((sum / total_px).min(255)).unwrap_or(255)
}

fn invert_gray(img: &mut GrayImage) {
    for p in img.pixels_mut() {
        p.0[0] = 255 - p.0[0];
    }
}

fn stretch_contrast(img: &mut GrayImage) {
    let mut min_v = 255u8;
    let mut max_v = 0u8;
    for p in img.pixels() {
        let v = p.0[0];
        if v < min_v {
            min_v = v;
        }
        if v > max_v {
            max_v = v;
        }
    }
    if max_v <= min_v.saturating_add(16) {
        return;
    }
    let span = f32::from(max_v - min_v);
    for p in img.pixels_mut() {
        let norm = (f32::from(p.0[0].saturating_sub(min_v)) / span) * 255.0;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        {
            p.0[0] = norm.clamp(0.0, 255.0) as u8;
        }
    }
}

fn otsu_threshold(img: &GrayImage) -> u8 {
    let mut hist = [0u64; 256];
    for p in img.pixels() {
        hist[usize::from(p.0[0])] += 1;
    }
    let total = u64::from(img.width()).saturating_mul(u64::from(img.height()));
    if total == 0 {
        return 128;
    }
    let mut sum_all = 0.0f64;
    for (i, &count) in hist.iter().enumerate() {
        #[allow(clippy::cast_precision_loss)]
        {
            sum_all += (i as f64) * (count as f64);
        }
    }
    let mut sum_back = 0.0f64;
    let mut back_weight = 0u64;
    let mut max_var = -1.0f64;
    let mut best_t = 128u8;

    for (i, &count) in hist.iter().enumerate() {
        back_weight += count;
        if back_weight == 0 {
            continue;
        }
        let front_weight = total.saturating_sub(back_weight);
        if front_weight == 0 {
            break;
        }
        #[allow(clippy::cast_precision_loss)]
        let i_f = i as f64;
        #[allow(clippy::cast_precision_loss)]
        {
            sum_back += i_f * (count as f64);
        }
        #[allow(clippy::cast_precision_loss)]
        let back_w = back_weight as f64;
        #[allow(clippy::cast_precision_loss)]
        let front_w = front_weight as f64;
        let back_mean = sum_back / back_w;
        let front_mean = (sum_all - sum_back) / front_w;
        let diff = back_mean - front_mean;
        let var = back_w * front_w * diff * diff;
        if var > max_var {
            max_var = var;
            best_t = u8::try_from(i).unwrap_or(128);
        }
    }
    best_t
}

fn apply_threshold(img: &GrayImage, threshold: u8) -> GrayImage {
    let mut out = GrayImage::new(img.width(), img.height());
    for (x, y, p) in img.enumerate_pixels() {
        let v = if p.0[0] >= threshold { 255 } else { 0 };
        out.put_pixel(x, y, Luma([v]));
    }
    out
}

fn median_3x3(img: &GrayImage) -> GrayImage {
    let (w, h) = img.dimensions();
    if w < 3 || h < 3 {
        return img.clone();
    }
    let mut out = img.clone();
    let mut window = [0u8; 9];
    for y in 1..(h - 1) {
        for x in 1..(w - 1) {
            let mut idx = 0usize;
            for dy in [u32::MAX, 0, 1] {
                let ny = y.wrapping_add(dy);
                for dx in [u32::MAX, 0, 1] {
                    let nx = x.wrapping_add(dx);
                    window[idx] = img.get_pixel(nx, ny).0[0];
                    idx += 1;
                }
            }
            window.sort_unstable();
            out.put_pixel(x, y, Luma([window[4]]));
        }
    }
    out
}

fn add_white_border(img: &GrayImage, pad: u32) -> GrayImage {
    let new_w = img.width().saturating_add(pad.saturating_mul(2));
    let new_h = img.height().saturating_add(pad.saturating_mul(2));
    let mut canvas = GrayImage::from_pixel(new_w, new_h, Luma([255]));
    for (x, y, p) in img.enumerate_pixels() {
        canvas.put_pixel(x.saturating_add(pad), y.saturating_add(pad), *p);
    }
    canvas
}

fn encode_png(img: &GrayImage) -> Result<Vec<u8>, DomainError> {
    let mut buf = Vec::with_capacity((img.width().saturating_mul(img.height()) as usize) / 4 + 256);
    let encoder = image::codecs::png::PngEncoder::new(&mut buf);
    encoder
        .write_image(
            img.as_raw(),
            img.width(),
            img.height(),
            image::ExtendedColorType::L8,
        )
        .map_err(|e| DomainError::ImageDecode(format!("PNG encode failed: {e}")))?;
    Ok(buf)
}
