use std::path::Path;

use image::{ColorType, ImageFormat, save_buffer_with_format};
use serde::{Deserialize, Serialize};

use crate::{ProbeError, Result};

/// Detected dark border bars (letterbox top/bottom, pillarbox left/right).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LetterboxInfo {
    pub top_px: u32,
    pub bottom_px: u32,
    pub left_px: u32,
    pub right_px: u32,
    pub has_letterbox: bool,
    pub has_pillarbox: bool,
}

/// Zero-token pixel telemetry computed in a fast single pass over an RGBA8 frame.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PixelMetrics {
    pub mean_luma: f64,
    pub std_luma: f64,
    pub blank_or_solid: bool,
    pub black_pixel_ratio: f64,
    pub white_pixel_ratio: f64,
    pub edge_density: f64,
    pub color_buckets: u32,
    pub letterbox: LetterboxInfo,
    pub dhash_hex: String,
}

/// Quantitative & perceptual diff between a captured RGBA8 frame and a golden PNG.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageDiffReport {
    pub golden_path: String,
    pub actual_size: [u32; 2],
    pub golden_size: [u32; 2],
    pub dimension_mismatch: bool,
    pub mae: f64,
    pub rmse: f64,
    pub psnr_db: Option<f64>,
    pub ssim_approx: f64,
    pub changed_pixel_ratio: f64,
    pub tolerance: u8,
    pub dhash_hamming: u32,
    pub diff_bbox: Option<[u32; 4]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff_png: Option<String>,
}

/// Frame-to-frame motion telemetry for detecting hung/frozen render threads.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MotionReport {
    pub changed_pixel_ratio: f64,
    pub mean_abs_delta: f64,
    pub dhash_hamming: u32,
    pub is_frozen: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval_ms: Option<u64>,
}

#[inline]
fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[inline]
fn round6(v: f64) -> f64 {
    (v * 1_000_000.0).round() / 1_000_000.0
}

#[inline]
fn rgb_luma(r: u8, g: u8, b: u8) -> f64 {
    0.2126 * f64::from(r) + 0.7152 * f64::from(g) + 0.0722 * f64::from(b)
}

#[inline]
fn hash_from_grid(grid: &[f64; 72]) -> u64 {
    let mut hash = 0u64;
    for row in 0..8usize {
        let base = row * 9;
        for col in 0..8usize {
            let bit_idx = row * 8 + col;
            if grid[base + col] > grid[base + col + 1] {
                hash |= 1u64 << bit_idx;
            }
        }
    }
    hash
}

/// Formats a 64-bit perceptual difference hash as a zero-padded 16-char lowercase hex string.
pub fn dhash_to_hex(hash: u64) -> String {
    format!("{hash:016x}")
}

/// Computes the Hamming distance between two 16-char hex dHash strings.
pub fn dhash_hamming_hex(a: &str, b: &str) -> Option<u32> {
    let ha = u64::from_str_radix(a.trim(), 16).ok()?;
    let hb = u64::from_str_radix(b.trim(), 16).ok()?;
    Some((ha ^ hb).count_ones())
}

/// Computes a deterministic 64-bit perceptual difference hash (dHash) over a 9x8 downsampled luma grid.
pub fn compute_dhash(rgba: &[u8], width: u32, height: u32) -> u64 {
    let w = width as usize;
    let h = height as usize;
    if w == 0 || h == 0 || rgba.len() < w.saturating_mul(h).saturating_mul(4) {
        return 0;
    }

    let mut grid = [0.0f64; 72];
    if w >= 9 && h >= 8 {
        let mut counts = [0u32; 72];
        for y in 0..h {
            let gy = (y * 8) / h;
            let row_off = y * w * 4;
            for x in 0..w {
                let gx = (x * 9) / w;
                let idx = row_off + x * 4;
                let luma = rgb_luma(rgba[idx], rgba[idx + 1], rgba[idx + 2]);
                let cell = gy * 9 + gx;
                grid[cell] += luma;
                counts[cell] += 1;
            }
        }
        for i in 0..72 {
            if counts[i] > 0 {
                grid[i] /= f64::from(counts[i]);
            }
        }
    } else {
        // Nearest-neighbor upsampling for tiny images (< 9x8).
        for gy in 0..8usize {
            let sy = (gy * h) / 8;
            for gx in 0..9usize {
                let sx = (gx * w) / 9;
                let idx = (sy * w + sx) * 4;
                grid[gy * 9 + gx] = rgb_luma(rgba[idx], rgba[idx + 1], rgba[idx + 2]);
            }
        }
    }

    hash_from_grid(&grid)
}

/// Computes full single-pass `PixelMetrics` over a tightly packed RGBA8 buffer.
pub fn compute_pixel_metrics(rgba: &[u8], width: u32, height: u32) -> PixelMetrics {
    let w = width as usize;
    let h = height as usize;
    let pixel_count = w.saturating_mul(h);
    if pixel_count == 0 || rgba.len() < pixel_count.saturating_mul(4) {
        return PixelMetrics {
            mean_luma: 0.0,
            std_luma: 0.0,
            blank_or_solid: true,
            black_pixel_ratio: 0.0,
            white_pixel_ratio: 0.0,
            edge_density: 0.0,
            color_buckets: 0,
            letterbox: LetterboxInfo {
                top_px: 0,
                bottom_px: 0,
                left_px: 0,
                right_px: 0,
                has_letterbox: false,
                has_pillarbox: false,
            },
            dhash_hex: dhash_to_hex(0),
        };
    }

    let mut sum_luma = 0.0f64;
    let mut sum_luma_sq = 0.0f64;
    let mut black_pixels = 0u64;
    let mut white_pixels = 0u64;
    let mut edge_pixels = 0u64;
    let mut interior_pixels = 0u64;
    let mut bucket_mask = 0u64;

    let mut dark_row_counts = vec![0u32; h];
    let mut dark_col_counts = vec![0u32; w];
    let mut prev_row_luma = vec![0.0f64; w];

    let fast_grid = w >= 9 && h >= 8;
    let mut dhash_sums = [0.0f64; 72];
    let mut dhash_counts = [0u32; 72];

    for y in 0..h {
        let gy = if fast_grid { (y * 8) / h } else { 0 };
        let row_off = y * w * 4;
        let mut prev_x_luma = 0.0f64;
        let mut dark_in_row = 0u32;

        for x in 0..w {
            let idx = row_off + x * 4;
            let r = rgba[idx];
            let g = rgba[idx + 1];
            let b = rgba[idx + 2];

            let luma = rgb_luma(r, g, b);
            sum_luma += luma;
            sum_luma_sq += luma * luma;

            if luma < 8.0 {
                black_pixels += 1;
            } else if luma > 247.0 {
                white_pixels += 1;
            }

            if luma < 10.0 {
                dark_in_row += 1;
                dark_col_counts[x] += 1;
            }

            // 4x4x4 = 64 quantized RGB buckets tracked in a single u64 bitmask.
            let bucket = (usize::from(r >> 6) << 4) | (usize::from(g >> 6) << 2) | usize::from(b >> 6);
            bucket_mask |= 1u64 << bucket;

            // Single-pass horizontal + vertical luma gradient on interior pixels.
            if y >= 1 && x >= 1 {
                interior_pixels += 1;
                let grad = (luma - prev_x_luma).abs() + (luma - prev_row_luma[x]).abs();
                if grad > 24.0 {
                    edge_pixels += 1;
                }
            }
            prev_x_luma = luma;
            prev_row_luma[x] = luma;

            if fast_grid {
                let gx = (x * 9) / w;
                let cell = gy * 9 + gx;
                dhash_sums[cell] += luma;
                dhash_counts[cell] += 1;
            }
        }
        dark_row_counts[y] = dark_in_row;
    }

    let n = pixel_count as f64;
    let mean_luma = sum_luma / n;
    let variance = (sum_luma_sq / n - mean_luma * mean_luma).max(0.0);
    let std_luma = variance.sqrt();
    let blank_or_solid = std_luma < 1.0;

    let black_pixel_ratio = black_pixels as f64 / n;
    let white_pixel_ratio = white_pixels as f64 / n;
    let edge_density = if interior_pixels > 0 {
        edge_pixels as f64 / interior_pixels as f64
    } else {
        0.0
    };

    // Border rows/cols where >98% of pixels have luma < 10.
    let row_is_dark = |count: u32| -> bool { (u64::from(count) * 100) > (w as u64 * 98) };
    let col_is_dark = |count: u32| -> bool { (u64::from(count) * 100) > (h as u64 * 98) };

    let mut top_px = 0u32;
    for &c in &dark_row_counts {
        if row_is_dark(c) {
            top_px += 1;
        } else {
            break;
        }
    }
    let mut bottom_px = 0u32;
    if top_px < height {
        for &c in dark_row_counts.iter().rev() {
            if row_is_dark(c) {
                bottom_px += 1;
            } else {
                break;
            }
        }
    }

    let mut left_px = 0u32;
    for &c in &dark_col_counts {
        if col_is_dark(c) {
            left_px += 1;
        } else {
            break;
        }
    }
    let mut right_px = 0u32;
    if left_px < width {
        for &c in dark_col_counts.iter().rev() {
            if col_is_dark(c) {
                right_px += 1;
            } else {
                break;
            }
        }
    }

    let has_letterbox = top_px >= 2 && bottom_px >= 2 && top_px.saturating_add(bottom_px) < height;
    let has_pillarbox = left_px >= 2 && right_px >= 2 && left_px.saturating_add(right_px) < width;

    let dhash = if fast_grid {
        for i in 0..72 {
            if dhash_counts[i] > 0 {
                dhash_sums[i] /= f64::from(dhash_counts[i]);
            }
        }
        hash_from_grid(&dhash_sums)
    } else {
        compute_dhash(rgba, width, height)
    };

    PixelMetrics {
        mean_luma: round2(mean_luma),
        std_luma: round2(std_luma),
        blank_or_solid,
        black_pixel_ratio: round6(black_pixel_ratio),
        white_pixel_ratio: round6(white_pixel_ratio),
        edge_density: round6(edge_density),
        color_buckets: bucket_mask.count_ones(),
        letterbox: LetterboxInfo {
            top_px,
            bottom_px,
            left_px,
            right_px,
            has_letterbox,
            has_pillarbox,
        },
        dhash_hex: dhash_to_hex(dhash),
    }
}

/// Compares an actual RGBA8 buffer against a golden PNG on disk.
/// Handles dimension mismatches cleanly without panicking and optionally emits a red-highlighted diff PNG.
pub fn compare_rgba_to_png(
    actual_rgba: &[u8],
    w: u32,
    h: u32,
    golden_path: &Path,
    diff_out_path: Option<&Path>,
    tolerance: u8,
) -> Result<ImageDiffReport> {
    let expected_len = (w as usize)
        .checked_mul(h as usize)
        .and_then(|p| p.checked_mul(4))
        .ok_or_else(|| ProbeError::InvalidArg("actual image dimensions overflow".into()))?;
    if actual_rgba.len() < expected_len {
        return Err(ProbeError::InvalidArg(format!(
            "actual RGBA buffer too short: got {}, expected {}",
            actual_rgba.len(),
            expected_len
        )));
    }

    let golden_img = image::open(golden_path)?.to_rgba8();
    let gw = golden_img.width();
    let gh = golden_img.height();
    let golden_raw = golden_img.as_raw();

    let hash_a = compute_dhash(&actual_rgba[..expected_len], w, h);
    let hash_g = compute_dhash(golden_raw, gw, gh);
    let dhash_hamming = (hash_a ^ hash_g).count_ones();

    if w != gw || h != gh || w == 0 || h == 0 {
        return Ok(ImageDiffReport {
            golden_path: golden_path.display().to_string(),
            actual_size: [w, h],
            golden_size: [gw, gh],
            dimension_mismatch: true,
            mae: 0.0,
            rmse: 0.0,
            psnr_db: None,
            ssim_approx: 0.0,
            changed_pixel_ratio: 1.0,
            tolerance,
            dhash_hamming,
            diff_bbox: None,
            diff_png: None,
        });
    }

    let w_usize = w as usize;
    let h_usize = h as usize;
    let pixel_count = w_usize * h_usize;
    let tol = i32::from(tolerance);

    let mut sum_abs = 0.0f64;
    let mut sum_sq = 0.0f64;
    let mut changed_pixels = 0u64;

    let mut min_x = u32::MAX;
    let mut min_y = u32::MAX;
    let mut max_x = 0u32;
    let mut max_y = 0u32;

    // Global SSIM accumulators over luma.
    let mut sum_x = 0.0f64;
    let mut sum_y = 0.0f64;
    let mut sum_x2 = 0.0f64;
    let mut sum_y2 = 0.0f64;
    let mut sum_xy = 0.0f64;

    let mut diff_buf = diff_out_path.map(|_| vec![0u8; expected_len]);

    for y in 0..h_usize {
        let row_off = y * w_usize * 4;
        for x in 0..w_usize {
            let idx = row_off + x * 4;
            let ar = actual_rgba[idx];
            let ag = actual_rgba[idx + 1];
            let ab = actual_rgba[idx + 2];

            let gr = golden_raw[idx];
            let gg = golden_raw[idx + 1];
            let gb = golden_raw[idx + 2];

            let dr = (i32::from(ar) - i32::from(gr)).abs();
            let dg = (i32::from(ag) - i32::from(gg)).abs();
            let db = (i32::from(ab) - i32::from(gb)).abs();

            sum_abs += f64::from(dr + dg + db);
            sum_sq += f64::from(dr * dr + dg * dg + db * db);

            let lx = rgb_luma(ar, ag, ab);
            let ly = rgb_luma(gr, gg, gb);
            sum_x += lx;
            sum_y += ly;
            sum_x2 += lx * lx;
            sum_y2 += ly * ly;
            sum_xy += lx * ly;

            let max_delta = dr.max(dg).max(db);
            let is_changed = max_delta > tol;
            if is_changed {
                changed_pixels += 1;
                let ux = x as u32;
                let uy = y as u32;
                if ux < min_x {
                    min_x = ux;
                }
                if uy < min_y {
                    min_y = uy;
                }
                if ux > max_x {
                    max_x = ux;
                }
                if uy > max_y {
                    max_y = uy;
                }
            }

            if let Some(buf) = diff_buf.as_mut() {
                if is_changed {
                    buf[idx] = 255;
                    buf[idx + 1] = 32;
                    buf[idx + 2] = 32;
                    buf[idx + 3] = 255;
                } else {
                    let dim = (lx * 0.25).round().clamp(0.0, 255.0) as u8;
                    buf[idx] = dim;
                    buf[idx + 1] = dim;
                    buf[idx + 2] = dim;
                    buf[idx + 3] = 255;
                }
            }
        }
    }

    let n = pixel_count as f64;
    let total_channels = n * 3.0;
    let mae = sum_abs / total_channels;
    let mse = sum_sq / total_channels;
    let rmse = mse.sqrt();
    let psnr_db = if mse > 0.0 {
        Some(round2(20.0 * (255.0 / rmse).log10()))
    } else {
        None
    };

    let mu_x = sum_x / n;
    let mu_y = sum_y / n;
    let var_x = (sum_x2 / n - mu_x * mu_x).max(0.0);
    let var_y = (sum_y2 / n - mu_y * mu_y).max(0.0);
    let cov_xy = sum_xy / n - mu_x * mu_y;
    const C1: f64 = 6.5025; // (0.01 * 255)^2
    const C2: f64 = 58.5225; // (0.03 * 255)^2
    let denom = (mu_x * mu_x + mu_y * mu_y + C1) * (var_x + var_y + C2);
    let ssim_approx = if denom > 0.0 {
        (((2.0 * mu_x * mu_y + C1) * (2.0 * cov_xy + C2)) / denom).clamp(-1.0, 1.0)
    } else {
        1.0
    };

    let changed_pixel_ratio = changed_pixels as f64 / n;
    let diff_bbox = if changed_pixels > 0 {
        Some([min_x, min_y, max_x - min_x + 1, max_y - min_y + 1])
    } else {
        None
    };

    let saved_diff_png = if let (Some(path), Some(buf)) = (diff_out_path, diff_buf) {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        save_buffer_with_format(path, &buf, w, h, ColorType::Rgba8, ImageFormat::Png)?;
        Some(path.display().to_string())
    } else {
        None
    };

    Ok(ImageDiffReport {
        golden_path: golden_path.display().to_string(),
        actual_size: [w, h],
        golden_size: [gw, gh],
        dimension_mismatch: false,
        mae: round6(mae),
        rmse: round6(rmse),
        psnr_db,
        ssim_approx: round6(ssim_approx),
        changed_pixel_ratio: round6(changed_pixel_ratio),
        tolerance,
        dhash_hamming,
        diff_bbox,
        diff_png: saved_diff_png,
    })
}

/// Computes frame-to-frame motion between two RGBA8 buffers of identical dimensions.
pub fn compute_frame_motion(frame_a: &[u8], frame_b: &[u8], w: u32, h: u32) -> MotionReport {
    let pixel_count = (w as usize).saturating_mul(h as usize);
    let byte_len = pixel_count.saturating_mul(4);
    if pixel_count == 0 || frame_a.len() < byte_len || frame_b.len() < byte_len {
        return MotionReport {
            changed_pixel_ratio: 0.0,
            mean_abs_delta: 0.0,
            dhash_hamming: 0,
            is_frozen: true,
            interval_ms: None,
        };
    }

    let mut changed_pixels = 0u64;
    let mut sum_delta = 0.0f64;

    for (pa, pb) in frame_a[..byte_len]
        .chunks_exact(4)
        .zip(frame_b[..byte_len].chunks_exact(4))
    {
        let dr = (i32::from(pa[0]) - i32::from(pb[0])).abs();
        let dg = (i32::from(pa[1]) - i32::from(pb[1])).abs();
        let db = (i32::from(pa[2]) - i32::from(pb[2])).abs();
        let max_d = dr.max(dg).max(db);
        if max_d > 0 {
            changed_pixels += 1;
        }
        sum_delta += f64::from(dr + dg + db) / 3.0;
    }

    let n = pixel_count as f64;
    let changed_pixel_ratio = changed_pixels as f64 / n;
    let mean_abs_delta = sum_delta / n;
    let hash_a = compute_dhash(&frame_a[..byte_len], w, h);
    let hash_b = compute_dhash(&frame_b[..byte_len], w, h);
    let dhash_hamming = (hash_a ^ hash_b).count_ones();
    let is_frozen = changed_pixel_ratio < 0.0005 && mean_abs_delta < 0.5;

    MotionReport {
        changed_pixel_ratio: round6(changed_pixel_ratio),
        mean_abs_delta: round6(mean_abs_delta),
        dhash_hamming,
        is_frozen,
        interval_ms: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_solid(w: u32, h: u32, rgba: [u8; 4]) -> Vec<u8> {
        let mut buf = Vec::with_capacity((w * h * 4) as usize);
        for _ in 0..(w * h) {
            buf.extend_from_slice(&rgba);
        }
        buf
    }

    #[test]
    fn metrics_solid_black_and_white() {
        let black = make_solid(64, 36, [0, 0, 0, 255]);
        let mb = compute_pixel_metrics(&black, 64, 36);
        assert!(mb.blank_or_solid);
        assert_eq!(mb.mean_luma, 0.0);
        assert_eq!(mb.std_luma, 0.0);
        assert_eq!(mb.black_pixel_ratio, 1.0);
        assert_eq!(mb.white_pixel_ratio, 0.0);
        assert_eq!(mb.edge_density, 0.0);
        assert_eq!(mb.color_buckets, 1);
        assert!(!mb.letterbox.has_letterbox);
        assert!(!mb.letterbox.has_pillarbox);

        let white = make_solid(64, 36, [255, 255, 255, 255]);
        let mw = compute_pixel_metrics(&white, 64, 36);
        assert!(mw.blank_or_solid);
        assert_eq!(mw.mean_luma, 255.0);
        assert_eq!(mw.white_pixel_ratio, 1.0);
        assert_eq!(mw.black_pixel_ratio, 0.0);
        assert_eq!(mw.color_buckets, 1);
    }

    #[test]
    fn dhash_hamming_hex_roundtrip() {
        let a = "0000000000000000";
        let b = "000000000000000f";
        assert_eq!(dhash_hamming_hex(a, b), Some(4));
        assert_eq!(dhash_hamming_hex("invalid", b), None);
    }
}
