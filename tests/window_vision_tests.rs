use std::io::{BufRead, BufReader};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use image::{ColorType, ImageFormat, save_buffer_with_format};
use tempfile::TempDir;

use agy_probe::win32_ffi::{CREATE_NO_WINDOW, GetForegroundWindow, PostMessageW, WM_CLOSE};
use agy_probe::window::metrics::{
    compare_rgba_to_png, compute_dhash, compute_frame_motion, compute_pixel_metrics,
    dhash_hamming_hex, dhash_to_hex,
};
use agy_probe::window::{self, WindowInspectOptions, WindowInspectOptionsEx};

fn self_exe_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_agy-probe"))
}

struct UiFixtureGuard {
    child: Child,
    hwnd_usize: usize,
    hwnd_hex: String,
    pid: u32,
}

impl UiFixtureGuard {
    fn spawn(mode: &str) -> Self {
        let mut child = Command::new(self_exe_path())
            .args(["__self-test", mode])
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .expect("spawn ui fixture");

        let stdout = child.stdout.take().expect("fixture stdout");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read READY line");
        assert!(
            line.starts_with("READY "),
            "unexpected fixture handshake: '{line}'"
        );
        let mut hwnd_hex = String::new();
        let mut pid = 0u32;
        for part in line.split_whitespace() {
            if let Some(h) = part.strip_prefix("hwnd=") {
                hwnd_hex = h.to_string();
            } else if let Some(p) = part.strip_prefix("pid=") {
                pid = p.parse().expect("parse pid");
            }
        }
        let hwnd_usize =
            usize::from_str_radix(hwnd_hex.trim_start_matches("0x"), 16).expect("parse hwnd");
        assert!(hwnd_usize != 0 && pid != 0, "invalid READY line: {line}");
        Self {
            child,
            hwnd_usize,
            hwnd_hex,
            pid,
        }
    }
}

impl Drop for UiFixtureGuard {
    fn drop(&mut self) {
        if self.hwnd_usize != 0 {
            // SAFETY: Post isolated WM_CLOSE to our own test fixture window.
            unsafe {
                let _ = PostMessageW(self.hwnd_usize as *mut std::ffi::c_void, WM_CLOSE, 0, 0);
            }
        }
        for _ in 0..20 {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn fill_solid(w: u32, h: u32, rgba: [u8; 4]) -> Vec<u8> {
    let mut buf = Vec::with_capacity((w * h * 4) as usize);
    for _ in 0..(w * h) {
        buf.extend_from_slice(&rgba);
    }
    buf
}

fn fill_content_pattern(buf: &mut [u8], w: u32, h: u32, x0: u32, y0: u32, x1: u32, y1: u32) {
    let ws = w as usize;
    for y in y0.min(h)..y1.min(h) {
        for x in x0.min(w)..x1.min(w) {
            let idx = (y as usize * ws + x as usize) * 4;
            let checker = ((x / 8) + (y / 8)) % 2 == 0;
            let r = ((x * 255) / w.max(1)) as u8;
            let g = if checker { 200u8 } else { 40u8 };
            let b = ((y * 255) / h.max(1)) as u8;
            buf[idx] = r;
            buf[idx + 1] = g;
            buf[idx + 2] = b;
            buf[idx + 3] = 255;
        }
    }
}

#[test]
fn synthetic_solid_black_and_white_detection() {
    let black = fill_solid(160, 90, [0, 0, 0, 255]);
    let mb = compute_pixel_metrics(&black, 160, 90);
    assert!(mb.blank_or_solid);
    assert_eq!(mb.black_pixel_ratio, 1.0);
    assert_eq!(mb.white_pixel_ratio, 0.0);
    assert_eq!(mb.edge_density, 0.0);
    assert_eq!(mb.color_buckets, 1);
    assert!(!mb.letterbox.has_letterbox);
    assert!(!mb.letterbox.has_pillarbox);

    let white = fill_solid(160, 90, [255, 255, 255, 255]);
    let mw = compute_pixel_metrics(&white, 160, 90);
    assert!(mw.blank_or_solid);
    assert_eq!(mw.white_pixel_ratio, 1.0);
    assert_eq!(mw.black_pixel_ratio, 0.0);
    assert_eq!(mw.edge_density, 0.0);
    assert_eq!(mw.color_buckets, 1);
    assert!(!mw.letterbox.has_letterbox);
    assert!(!mw.letterbox.has_pillarbox);
}

#[test]
fn synthetic_pillarbox_and_letterbox_detection() {
    // 4:3 content centered inside 16:9 (160x90 -> 120x90 inner, 20px left/right bars)
    let mut pillar = fill_solid(160, 90, [0, 0, 0, 255]);
    fill_content_pattern(&mut pillar, 160, 90, 20, 0, 140, 90);
    let mp = compute_pixel_metrics(&pillar, 160, 90);
    assert!(!mp.blank_or_solid);
    assert!(mp.letterbox.has_pillarbox, "expected pillarbox: {:?}", mp.letterbox);
    assert!(!mp.letterbox.has_letterbox, "unexpected letterbox: {:?}", mp.letterbox);
    assert_eq!(mp.letterbox.left_px, 20);
    assert_eq!(mp.letterbox.right_px, 20);
    assert_eq!(mp.letterbox.top_px, 0);
    assert_eq!(mp.letterbox.bottom_px, 0);

    // 21:9 content centered inside 16:9 (160x90 -> 160x68 inner, 11px top/bottom bars)
    let mut letter = fill_solid(160, 90, [0, 0, 0, 255]);
    fill_content_pattern(&mut letter, 160, 90, 0, 11, 160, 79);
    let ml = compute_pixel_metrics(&letter, 160, 90);
    assert!(!ml.blank_or_solid);
    assert!(ml.letterbox.has_letterbox, "expected letterbox: {:?}", ml.letterbox);
    assert!(!ml.letterbox.has_pillarbox, "unexpected pillarbox: {:?}", ml.letterbox);
    assert_eq!(ml.letterbox.top_px, 11);
    assert_eq!(ml.letterbox.bottom_px, 11);
    assert_eq!(ml.letterbox.left_px, 0);
    assert_eq!(ml.letterbox.right_px, 0);
}

#[test]
fn synthetic_full_frame_content_and_dhash_invariance() {
    let w = 160u32;
    let h = 90u32;
    let mut full = fill_solid(w, h, [0, 0, 0, 255]);
    fill_content_pattern(&mut full, w, h, 0, 0, w, h);
    let mf = compute_pixel_metrics(&full, w, h);
    assert!(!mf.blank_or_solid);
    assert!(!mf.letterbox.has_letterbox);
    assert!(!mf.letterbox.has_pillarbox);
    assert_eq!(mf.letterbox.top_px, 0);
    assert_eq!(mf.letterbox.bottom_px, 0);
    assert_eq!(mf.letterbox.left_px, 0);
    assert_eq!(mf.letterbox.right_px, 0);
    assert!(mf.edge_density > 0.05, "expected high edge density, got {}", mf.edge_density);
    assert!(mf.color_buckets >= 8, "expected multi-bucket palette, got {}", mf.color_buckets);
    assert_eq!(mf.dhash_hex.len(), 16);

    // Build a horizontally flipped copy and a slightly brightened copy of a gradient image.
    let mut grad = vec![0u8; (w * h * 4) as usize];
    let mut grad_bright = vec![0u8; (w * h * 4) as usize];
    let mut grad_flipped = vec![0u8; (w * h * 4) as usize];
    for y in 0..h {
        for x in 0..w {
            let v = ((x * 200) / w) as u8;
            let idx = ((y * w + x) * 4) as usize;
            grad[idx] = v;
            grad[idx + 1] = v;
            grad[idx + 2] = v;
            grad[idx + 3] = 255;

            let vb = v.saturating_add(25);
            grad_bright[idx] = vb;
            grad_bright[idx + 1] = vb;
            grad_bright[idx + 2] = vb;
            grad_bright[idx + 3] = 255;

            let fx = w - 1 - x;
            let fv = ((fx * 200) / w) as u8;
            grad_flipped[idx] = fv;
            grad_flipped[idx + 1] = fv;
            grad_flipped[idx + 2] = fv;
            grad_flipped[idx + 3] = 255;
        }
    }
    let h_orig = dhash_to_hex(compute_dhash(&grad, w, h));
    let h_bright = dhash_to_hex(compute_dhash(&grad_bright, w, h));
    let h_flip = dhash_to_hex(compute_dhash(&grad_flipped, w, h));
    assert_eq!(
        dhash_hamming_hex(&h_orig, &h_bright),
        Some(0),
        "uniform brightness shift must preserve dHash"
    );
    assert!(
        dhash_hamming_hex(&h_orig, &h_flip).unwrap() > 32,
        "flipped gradient must have large dHash hamming distance"
    );
}

#[test]
fn synthetic_golden_png_diff_identical_partial_and_mismatch() {
    let tmp = TempDir::new().expect("tempdir");
    let w = 80u32;
    let h = 60u32;
    let mut golden = fill_solid(w, h, [20, 40, 60, 255]);
    fill_content_pattern(&mut golden, w, h, 4, 4, 76, 56);

    let golden_path = tmp.path().join("golden.png");
    save_buffer_with_format(&golden_path, &golden, w, h, ColorType::Rgba8, ImageFormat::Png)
        .expect("write golden png");

    // 1. Identical comparison
    let same = compare_rgba_to_png(&golden, w, h, &golden_path, None, 0).expect("self diff");
    assert!(!same.dimension_mismatch);
    assert_eq!(same.mae, 0.0);
    assert_eq!(same.rmse, 0.0);
    assert_eq!(same.psnr_db, None);
    assert!((same.ssim_approx - 1.0).abs() < 1e-6);
    assert_eq!(same.changed_pixel_ratio, 0.0);
    assert_eq!(same.dhash_hamming, 0);
    assert_eq!(same.diff_bbox, None);

    // 2. Partial diff with exact bounding box [10, 12, 15, 8] + diff PNG created
    let mut actual = golden.clone();
    for y in 12..20u32 {
        for x in 10..25u32 {
            let idx = ((y * w + x) * 4) as usize;
            actual[idx] = 255;
            actual[idx + 1] = 0;
            actual[idx + 2] = 0;
            actual[idx + 3] = 255;
        }
    }
    let diff_png = tmp.path().join("diff_out.png");
    let partial =
        compare_rgba_to_png(&actual, w, h, &golden_path, Some(&diff_png), 0).expect("partial diff");
    assert!(!partial.dimension_mismatch);
    assert!(partial.mae > 0.0 && partial.rmse > 0.0);
    assert!(partial.psnr_db.is_some());
    assert!(partial.ssim_approx < 1.0);
    assert_eq!(partial.diff_bbox, Some([10, 12, 15, 8]));
    assert!(diff_png.is_file(), "diff PNG must be written");
    assert_eq!(partial.diff_png.as_deref(), Some(diff_png.to_string_lossy().as_ref()));

    // 3. Dimension mismatch handled cleanly without panicking
    let smaller = fill_solid(40, 30, [0, 0, 0, 255]);
    let mismatch =
        compare_rgba_to_png(&smaller, 40, 30, &golden_path, None, 0).expect("mismatch diff");
    assert!(mismatch.dimension_mismatch);
    assert_eq!(mismatch.actual_size, [40, 30]);
    assert_eq!(mismatch.golden_size, [80, 60]);
    assert_eq!(mismatch.diff_bbox, None);
    assert_eq!(mismatch.diff_png, None);

    // 4. Tolerance handling: small delta <= tolerance yields 0 changed pixels, delta > tolerance is flagged
    let mut noisy = golden.clone();
    for y in 20..24u32 {
        for x in 30..35u32 {
            let idx = ((y * w + x) * 4) as usize;
            noisy[idx] = noisy[idx].saturating_add(5);
        }
    }
    let within_tol =
        compare_rgba_to_png(&noisy, w, h, &golden_path, None, 5).expect("within tolerance");
    assert_eq!(within_tol.changed_pixel_ratio, 0.0);
    assert_eq!(within_tol.diff_bbox, None);
    assert_eq!(within_tol.tolerance, 5);

    let above_tol =
        compare_rgba_to_png(&noisy, w, h, &golden_path, None, 4).expect("above tolerance");
    assert!(above_tol.changed_pixel_ratio > 0.0);
    assert_eq!(above_tol.diff_bbox, Some([30, 20, 5, 4]));
    assert_eq!(above_tol.tolerance, 4);
}

#[test]
fn synthetic_motion_detection_frozen_vs_animated() {
    let w = 64u32;
    let h = 64u32;
    let mut a = fill_solid(w, h, [10, 20, 30, 255]);
    fill_content_pattern(&mut a, w, h, 8, 8, 56, 56);

    let frozen = compute_frame_motion(&a, &a, w, h);
    assert!(frozen.is_frozen);
    assert_eq!(frozen.changed_pixel_ratio, 0.0);
    assert_eq!(frozen.mean_abs_delta, 0.0);
    assert_eq!(frozen.dhash_hamming, 0);

    let mut b = a.clone();
    fill_content_pattern(&mut b, w, h, 16, 16, 48, 48);
    // Flip a region strongly so motion is unambiguous.
    for y in 16..48u32 {
        for x in 16..48u32 {
            let idx = ((y * w + x) * 4) as usize;
            b[idx] = 255 - b[idx];
            b[idx + 1] = 255 - b[idx + 1];
            b[idx + 2] = 255 - b[idx + 2];
        }
    }
    let anim = compute_frame_motion(&a, &b, w, h);
    assert!(!anim.is_frozen, "expected animated frame: {anim:?}");
    assert!(anim.changed_pixel_ratio > 0.2);
    assert!(anim.mean_abs_delta > 10.0);
}

#[test]
fn live_hidden_window_metadata_client_crop_self_diff_and_motion() {
    let fixture = UiFixtureGuard::spawn("ui_empty_fixture");
    let tmp = TempDir::new().expect("tempdir");

    let fg_before = unsafe { GetForegroundWindow() } as usize;

    // 1. Metadata + wait_for_window_ms + full capture
    let full_png = tmp.path().join("full.png");
    let rep = window::inspect_window_ex(&WindowInspectOptionsEx {
        base: WindowInspectOptions {
            hwnd: Some(fixture.hwnd_hex.clone()),
            capture_png: Some(full_png.clone()),
            ..Default::default()
        },
        wait_for_window_ms: Some(1500),
        ..Default::default()
    })
    .expect("inspect ui_empty_fixture");

    assert_eq!(rep.count, 1);
    let win = &rep.windows[0];
    assert_eq!(win.pid, fixture.pid);
    assert_eq!(win.window_mode, "windowed");
    assert!(win.dpi.is_some_and(|d| d >= 96), "unexpected dpi: {:?}", win.dpi);
    assert!(win.aspect_ratio.is_some(), "expected aspect_ratio: {win:?}");
    assert!(
        win.process_name
            .as_deref()
            .is_some_and(|n| n.to_ascii_lowercase().contains("agy-probe")),
        "unexpected process_name: {:?}",
        win.process_name
    );

    let full_cap = rep.capture.expect("full capture");
    assert!(full_png.is_file());
    assert!(!full_cap.client_cropped);
    assert!(full_cap.metrics.is_some());

    // 2. client_only crop matches client_size, self-diff = 0 RMSE, motion_check detects static frozen window
    let client_png = tmp.path().join("client.png");
    let rep_client = window::inspect_window_ex(&WindowInspectOptionsEx {
        base: WindowInspectOptions {
            hwnd: Some(fixture.hwnd_hex.clone()),
            capture_png: Some(client_png.clone()),
            ..Default::default()
        },
        client_only: true,
        motion_check_ms: Some(80),
        ..Default::default()
    })
    .expect("inspect client_only with motion");

    let cap_c = rep_client.capture.expect("client capture");
    assert!(cap_c.client_cropped);
    assert_eq!(cap_c.width as i32, win.client_size[0]);
    assert_eq!(cap_c.height as i32, win.client_size[1]);
    let motion = cap_c.motion.expect("motion report");
    assert!(motion.is_frozen, "static empty fixture should be frozen: {motion:?}");
    assert_eq!(motion.interval_ms, Some(80));

    // Self-diff against the client_only PNG just saved
    let client_png2 = tmp.path().join("client2.png");
    let rep_diff = window::inspect_window_ex(&WindowInspectOptionsEx {
        base: WindowInspectOptions {
            hwnd: Some(fixture.hwnd_hex.clone()),
            capture_png: Some(client_png2),
            ..Default::default()
        },
        client_only: true,
        compare_with_png: Some(client_png),
        diff_tolerance: Some(0),
        ..Default::default()
    })
    .expect("inspect client_only self diff");

    let cap_d = rep_diff.capture.expect("diff capture");
    let diff = cap_d.golden_diff.expect("golden_diff");
    assert!(!diff.dimension_mismatch);
    assert_eq!(diff.rmse, 0.0);
    assert_eq!(diff.mae, 0.0);
    assert_eq!(diff.changed_pixel_ratio, 0.0);
    assert_eq!(diff.dhash_hamming, 0);

    // 3. In-memory motion_check_ms and compare_with_png WITHOUT capture_png must still run
    let rep_inmem = window::inspect_window_ex(&WindowInspectOptionsEx {
        base: WindowInspectOptions {
            hwnd: Some(fixture.hwnd_hex.clone()),
            ..Default::default()
        },
        client_only: true,
        compare_with_png: Some(tmp.path().join("client.png")),
        motion_check_ms: Some(60),
        ..Default::default()
    })
    .expect("in-memory compare+motion without capture_png");
    let cap_im = rep_inmem.capture.expect("in-memory capture");
    assert_eq!(cap_im.png_path, "");
    assert!(cap_im.client_cropped);
    assert_eq!(cap_im.golden_diff.expect("in-mem diff").rmse, 0.0);
    assert!(cap_im.motion.expect("in-mem motion").is_frozen);

    // 4. Real wait_for_window_ms polling test: spawn ui_fixture WITHOUT waiting on READY first
    let mut raw_child = Command::new(self_exe_path())
        .args(["__self-test", "ui_fixture"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .expect("spawn raw ui_fixture");
    let raw_pid = raw_child.id();

    let wait_res = window::inspect_window_ex(&WindowInspectOptionsEx {
        base: WindowInspectOptions {
            pid: Some(raw_pid),
            include_hidden: Some(true),
            ..Default::default()
        },
        wait_for_window_ms: Some(3000),
        motion_check_ms: Some(50),
        ..Default::default()
    });

    // Always clean up raw_child even if assertions fail.
    let _ = raw_child.kill();
    let _ = raw_child.wait();

    let rep2 = wait_res.expect("wait_for_window_ms should find drawable window");
    assert!(
        rep2.windows.iter().any(|w| w.rect[2] > 0 && w.rect[3] > 0),
        "expected non-zero window after wait_for_window_ms: {:?}",
        rep2.windows
    );
    let cap2 = rep2.capture.expect("capture after wait_for_window_ms");
    assert!(cap2.width > 0 && cap2.height > 0);
    // Do not assert is_frozen here: wait_for_window_ms can catch the window right after
    // CreateWindowExW while initial WM_PAINT/child controls are still rendering.
    assert!(cap2.motion.is_some());

    // Zero focus theft check
    let fg_after = unsafe { GetForegroundWindow() } as usize;
    assert_ne!(fg_after, fixture.hwnd_usize);
    let _ = fg_before;
}
