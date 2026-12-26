use std::ffi::c_void;
use std::io::Read;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

use image::{ColorType, ImageFormat, save_buffer_with_format};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::win32_ffi::*;
use crate::{ProbeError, Result};

#[path = "vision_metrics.rs"]
pub mod metrics;

pub use metrics::{ImageDiffReport, LetterboxInfo, MotionReport, PixelMetrics};

// Local user32 declarations kept inside window.rs so win32_ffi.rs remains untouched.
type HMONITOR = *mut c_void;
type GetDpiForWindowFn = unsafe extern "system" fn(HWND) -> UINT;

const GWL_STYLE: i32 = -16;
const GWL_EXSTYLE: i32 = -20;
const WS_CAPTION_FLAG: u32 = 0x00C0_0000;
const WS_POPUP_FLAG: u32 = 0x8000_0000;
const WS_EX_TOPMOST_FLAG: u32 = 0x0000_0008;
const MONITOR_DEFAULTTONEAREST: DWORD = 2;

#[repr(C)]
#[derive(Clone, Copy)]
struct MONITORINFO {
    cb_size: DWORD,
    rc_monitor: RECT,
    rc_work: RECT,
    dw_flags: DWORD,
}

impl Default for MONITORINFO {
    fn default() -> Self {
        Self {
            cb_size: std::mem::size_of::<Self>() as DWORD,
            rc_monitor: RECT::default(),
            rc_work: RECT::default(),
            dw_flags: 0,
        }
    }
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetWindowLongW(hwnd: HWND, n_index: i32) -> LONG;
    fn IsZoomed(hwnd: HWND) -> BOOL;
    fn ClientToScreen(hwnd: HWND, lp_point: *mut POINT) -> BOOL;
    fn MonitorFromWindow(hwnd: HWND, dw_flags: DWORD) -> HMONITOR;
    fn GetMonitorInfoW(h_monitor: HMONITOR, lpmi: *mut MONITORINFO) -> BOOL;
}

fn get_dpi_for_window(hwnd: HWND) -> Option<u32> {
    static FN_PTR: OnceLock<Option<GetDpiForWindowFn>> = OnceLock::new();
    let func = *FN_PTR.get_or_init(|| {
        let user32_wide = to_wide_null("user32.dll");
        // SAFETY: user32.dll is loaded in this module; lookup is read-only.
        unsafe {
            let hmod = GetModuleHandleW(user32_wide.as_ptr());
            if hmod.is_null() {
                return None;
            }
            let proc = GetProcAddress(hmod, b"GetDpiForWindow\0".as_ptr());
            if proc.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*const c_void, GetDpiForWindowFn>(proc))
            }
        }
    });
    let f = func?;
    // SAFETY: f is user32!GetDpiForWindow called on a candidate HWND.
    let dpi = unsafe { f(hwnd) };
    if dpi > 0 { Some(dpi) } else { None }
}

fn canonical_aspect_ratio(width: i32, height: i32) -> Option<String> {
    if width <= 0 || height <= 0 {
        return None;
    }
    let ratio = f64::from(width) / f64::from(height);
    const KNOWN: &[(f64, &str, f64)] = &[
        (16.0 / 9.0, "16:9", 0.03),
        (16.0 / 10.0, "16:10", 0.03),
        (4.0 / 3.0, "4:3", 0.03),
        (5.0 / 4.0, "5:4", 0.03),
        (3.0 / 2.0, "3:2", 0.03),
        (21.0 / 9.0, "21:9", 0.08),
        (32.0 / 9.0, "32:9", 0.08),
        (1.0, "1:1", 0.02),
        (9.0 / 16.0, "9:16", 0.03),
        (3.0 / 4.0, "3:4", 0.03),
    ];
    for &(target, label, tol) in KNOWN {
        if (ratio - target).abs() <= tol {
            return Some(label.to_string());
        }
    }
    Some(format!("{ratio:.2}:1"))
}

fn detect_window_mode(hwnd: HWND, iconic: bool, wr: &RECT, style: u32) -> String {
    if iconic {
        return "minimized".to_string();
    }
    let has_caption = (style & WS_CAPTION_FLAG) == WS_CAPTION_FLAG;
    // Check borderless fullscreen before IsZoomed so captionless fullscreen windows
    // with WS_MAXIMIZE set aren't misclassified as "maximized".
    // SAFETY: Read-only monitor geometry query.
    let hmon = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
    if !hmon.is_null() {
        let mut mi = MONITORINFO::default();
        if unsafe { GetMonitorInfoW(hmon, &mut mi) } != 0 {
            let covers_monitor = wr.left <= mi.rc_monitor.left + 1
                && wr.top <= mi.rc_monitor.top + 1
                && wr.right >= mi.rc_monitor.right - 1
                && wr.bottom >= mi.rc_monitor.bottom - 1;
            if covers_monitor && !has_caption {
                return "borderless_fullscreen".to_string();
            }
        }
    }
    // SAFETY: Read-only user32 window placement query.
    if unsafe { IsZoomed(hwnd) } != 0 {
        return "maximized".to_string();
    }
    let has_popup = (style & WS_POPUP_FLAG) != 0;
    if has_popup && !has_caption {
        "popup".to_string()
    } else {
        "windowed".to_string()
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct PostMessageOptions {
    #[serde(default)]
    pub close: bool,
    #[serde(default)]
    pub vk_code: Option<u16>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct WindowInspectOptions {
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub hwnd: Option<String>,
    #[serde(default)]
    pub title_contains: Option<String>,
    #[serde(default)]
    pub class_contains: Option<String>,
    #[serde(default)]
    pub include_hidden: Option<bool>,
    #[serde(default)]
    pub capture_png: Option<PathBuf>,
    #[serde(default)]
    pub close: bool,
    #[serde(default)]
    pub vk_code: Option<u16>,
    #[serde(default)]
    pub post_message: Option<PostMessageOptions>,
    #[serde(default)]
    pub check_agy_vision: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct WindowInspectOptionsEx {
    #[serde(flatten)]
    pub base: WindowInspectOptions,
    #[serde(default)]
    pub client_only: bool,
    #[serde(default)]
    pub compare_with_png: Option<PathBuf>,
    #[serde(default)]
    pub diff_png: Option<PathBuf>,
    #[serde(default)]
    pub diff_tolerance: Option<u8>,
    #[serde(default)]
    pub motion_check_ms: Option<u64>,
    #[serde(default)]
    pub wait_for_window_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WindowReport {
    pub count: usize,
    pub windows: Vec<WindowInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture: Option<CaptureInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agy_vision: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WindowInfo {
    pub hwnd_hex: String,
    pub pid: u32,
    pub tid: u32,
    pub title: String,
    pub class_name: String,
    pub visible: bool,
    pub iconic: bool,
    pub hung: bool,
    pub rect: [i32; 4],
    pub client_size: [i32; 2],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dpi: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aspect_ratio: Option<String>,
    pub window_mode: String,
    pub topmost: bool,
    pub client_origin_screen: [i32; 2],
}

#[derive(Debug, Clone, Serialize)]
pub struct CaptureInfo {
    pub hwnd_hex: String,
    pub png_path: String,
    pub width: u32,
    pub height: u32,
    pub mean_luma: f64,
    pub std_luma: f64,
    pub blank_or_solid: bool,
    pub print_window_flags: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metrics: Option<PixelMetrics>,
    pub client_cropped: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub golden_diff: Option<ImageDiffReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub motion: Option<MotionReport>,
}

struct EnumState {
    pid: Option<u32>,
    title_lower: Option<String>,
    class_lower: Option<String>,
    include_hidden: bool,
    results: Vec<(HWND, WindowInfo)>,
}

pub(crate) fn parse_hwnd_str(s: &str) -> Result<HWND> {
    let trimmed = s.trim();
    let val = if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        usize::from_str_radix(hex, 16)
    } else {
        trimmed.parse::<usize>()
    }
    .map_err(|_| ProbeError::InvalidArg(format!("invalid hwnd value: '{s}'")))?;
    if val == 0 {
        return Err(ProbeError::InvalidArg("hwnd cannot be 0".into()));
    }
    Ok(val as HWND)
}

pub(crate) fn read_window_info(hwnd: HWND) -> WindowInfo {
    let mut pid: DWORD = 0;
    // SAFETY: Standard user32 read-only queries on an HWND.
    let tid = unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    let visible = unsafe { IsWindowVisible(hwnd) != 0 };
    let iconic = unsafe { IsIconic(hwnd) != 0 };
    let hung = unsafe { IsHungAppWindow(hwnd) != 0 };

    let title_len = unsafe { GetWindowTextLengthW(hwnd) };
    let title = if title_len > 0 {
        let cap = (title_len as usize).min(1024) + 1;
        let mut buf = vec![0u16; cap];
        let got = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), cap as i32) };
        if got > 0 {
            from_wide(&buf[..got as usize])
        } else {
            String::new()
        }
    } else {
        String::new()
    };

    let mut cls_buf = [0u16; 256];
    let cls_len = unsafe { GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32) };
    let class_name = if cls_len > 0 {
        from_wide(&cls_buf[..cls_len as usize])
    } else {
        String::new()
    };

    let mut wr = RECT::default();
    let _ = unsafe { GetWindowRect(hwnd, &mut wr) };
    let mut cr = RECT::default();
    let _ = unsafe { GetClientRect(hwnd, &mut cr) };
    let mut client_pt = POINT { x: 0, y: 0 };
    let client_origin_screen = if unsafe { ClientToScreen(hwnd, &mut client_pt) } != 0 {
        [client_pt.x, client_pt.y]
    } else {
        [wr.left, wr.top]
    };

    let style = unsafe { GetWindowLongW(hwnd, GWL_STYLE) } as u32;
    let ex_style = unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) } as u32;
    let topmost = (ex_style & WS_EX_TOPMOST_FLAG) != 0;
    let window_mode = detect_window_mode(hwnd, iconic, &wr, style);
    let client_w = cr.right - cr.left;
    let client_h = cr.bottom - cr.top;
    let aspect_ratio = canonical_aspect_ratio(client_w, client_h);
    let dpi = get_dpi_for_window(hwnd);
    let process_name = query_process_image_basename(pid);

    WindowInfo {
        hwnd_hex: format!("0x{:x}", hwnd as usize),
        pid,
        tid,
        title,
        class_name,
        visible,
        iconic,
        hung,
        rect: [wr.left, wr.top, wr.right - wr.left, wr.bottom - wr.top],
        client_size: [client_w, client_h],
        process_name,
        dpi,
        aspect_ratio,
        window_mode,
        topmost,
        client_origin_screen,
    }
}

unsafe extern "system" fn enum_windows_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    if lparam == 0 {
        return FALSE;
    }
    // SAFETY: lparam points to stack-allocated EnumState alive for the full EnumWindows call.
    let state = unsafe { &mut *(lparam as *mut EnumState) };

    // Cheaply pre-filter before calling full read_window_info (which does OpenProcess/DPI/monitor queries).
    if !state.include_hidden && unsafe { IsWindowVisible(hwnd) } == 0 {
        return TRUE;
    }
    if let Some(pid) = state.pid {
        let mut win_pid: DWORD = 0;
        let _ = unsafe { GetWindowThreadProcessId(hwnd, &mut win_pid) };
        if win_pid != pid {
            return TRUE;
        }
    }

    let info = read_window_info(hwnd);
    if !state.include_hidden && !info.visible {
        return TRUE;
    }
    if let Some(pid) = state.pid {
        if info.pid != pid {
            return TRUE;
        }
    }
    if let Some(ref title_sub) = state.title_lower {
        if !info.title.to_ascii_lowercase().contains(title_sub) {
            return TRUE;
        }
    }
    if let Some(ref class_sub) = state.class_lower {
        if !info.class_name.to_ascii_lowercase().contains(class_sub) {
            return TRUE;
        }
    }
    state.results.push((hwnd, info));
    TRUE
}

struct ScreenDcGuard(HDC);
impl Drop for ScreenDcGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Paired with GetDC(null).
            unsafe {
                let _ = ReleaseDC(ptr::null_mut(), self.0);
            }
        }
    }
}

struct MemDcGuard(HDC);
impl Drop for MemDcGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Paired with CreateCompatibleDC.
            unsafe {
                let _ = DeleteDC(self.0);
            }
        }
    }
}

struct BitmapGuard(HBITMAP);
impl Drop for BitmapGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Paired with CreateDIBSection; dropped after SelectedObjGuard restores old bitmap.
            unsafe {
                let _ = DeleteObject(self.0 as HGDIOBJ);
            }
        }
    }
}

struct SelectedObjGuard {
    dc: HDC,
    old: HGDIOBJ,
}
impl Drop for SelectedObjGuard {
    fn drop(&mut self) {
        if !self.dc.is_null() && !self.old.is_null() {
            // SAFETY: Restores previous GDI object into dc before bitmap/dc destruction.
            unsafe {
                let _ = SelectObject(self.dc, self.old);
            }
        }
    }
}

/// Captures a window offscreen via `PrintWindow` into a tightly packed RGBA8 buffer.
/// When `client_only` is true, crops the DIB to the client rect using `ClientToScreen` minus window rect.
/// Returns `(rgba, width, height, print_window_flags, client_cropped)`.
pub(crate) fn capture_window_rgba(
    hwnd: HWND,
    info: &WindowInfo,
    client_only: bool,
) -> Result<(Vec<u8>, u32, u32, u32, bool)> {
    let w_i32 = info.rect[2];
    let h_i32 = info.rect[3];
    if w_i32 <= 0 || h_i32 <= 0 {
        return Err(ProbeError::InvalidArg(format!(
            "window {} has non-positive dimensions {}x{}",
            info.hwnd_hex, w_i32, h_i32
        )));
    }
    let width = w_i32 as u32;
    let height = h_i32 as u32;
    let pixel_count = (width as usize)
        .checked_mul(height as usize)
        .ok_or_else(|| ProbeError::InvalidArg("window dimensions overflow".into()))?;
    let byte_len = pixel_count
        .checked_mul(4)
        .ok_or_else(|| ProbeError::InvalidArg("bitmap byte size overflow".into()))?;

    // SAFETY: Acquire screen DC, compatible memory DC, and top-down 32-bit DIB section,
    // each wrapped in RAII guards dropped in reverse order (SelectedObj -> Bitmap -> MemDC -> ScreenDC).
    let screen_dc = unsafe { GetDC(ptr::null_mut()) };
    if screen_dc.is_null() {
        return Err(ProbeError::Win32 {
            api: "GetDC",
            code: unsafe { GetLastError() },
        });
    }
    let _screen_guard = ScreenDcGuard(screen_dc);

    let mem_dc = unsafe { CreateCompatibleDC(screen_dc) };
    if mem_dc.is_null() {
        return Err(ProbeError::Win32 {
            api: "CreateCompatibleDC",
            code: unsafe { GetLastError() },
        });
    }
    let _mem_guard = MemDcGuard(mem_dc);

    let mut bmi = BITMAPINFO::default();
    bmi.bmi_header.bi_size = std::mem::size_of::<BITMAPINFOHEADER>() as DWORD;
    bmi.bmi_header.bi_width = w_i32;
    bmi.bmi_header.bi_height = -h_i32; // Negative height = top-down DIB.
    bmi.bmi_header.bi_planes = 1;
    bmi.bmi_header.bi_bit_count = 32;
    bmi.bmi_header.bi_compression = BI_RGB;

    let mut bits_ptr: *mut c_void = ptr::null_mut();
    let hbmp = unsafe {
        CreateDIBSection(
            mem_dc,
            &bmi,
            DIB_RGB_COLORS,
            &mut bits_ptr,
            ptr::null_mut(),
            0,
        )
    };
    if hbmp.is_null() {
        return Err(ProbeError::Win32 {
            api: "CreateDIBSection",
            code: unsafe { GetLastError() },
        });
    }
    let _bmp_guard = BitmapGuard(hbmp);
    if bits_ptr.is_null() {
        return Err(ProbeError::Win32 {
            api: "CreateDIBSection(bits)",
            code: unsafe { GetLastError() },
        });
    }

    let old_obj = unsafe { SelectObject(mem_dc, hbmp as HGDIOBJ) };
    if old_obj.is_null() || old_obj == INVALID_HANDLE_VALUE {
        return Err(ProbeError::Win32 {
            api: "SelectObject",
            code: unsafe { GetLastError() },
        });
    }
    let _sel_guard = SelectedObjGuard {
        dc: mem_dc,
        old: old_obj,
    };

    let mut used_flags = PW_RENDERFULLCONTENT;
    let mut ok = unsafe { PrintWindow(hwnd, mem_dc, PW_RENDERFULLCONTENT) };
    if ok == 0 {
        used_flags = 0;
        ok = unsafe { PrintWindow(hwnd, mem_dc, 0) };
    }
    if ok == 0 {
        return Err(ProbeError::Win32 {
            api: "PrintWindow",
            code: unsafe { GetLastError() },
        });
    }

    // SAFETY: CreateDIBSection allocated `byte_len` contiguous bytes at `bits_ptr` and remains valid while `_bmp_guard` lives.
    let bgra = unsafe { std::slice::from_raw_parts(bits_ptr as *const u8, byte_len) };

    if client_only && info.client_size[0] > 0 && info.client_size[1] > 0 {
        let dx = info.client_origin_screen[0].saturating_sub(info.rect[0]).max(0) as u32;
        let dy = info.client_origin_screen[1].saturating_sub(info.rect[1]).max(0) as u32;
        if dx < width && dy < height {
            let cw = (info.client_size[0] as u32).min(width - dx);
            let ch = (info.client_size[1] as u32).min(height - dy);
            if cw > 0 && ch > 0 {
                let mut cropped = vec![0u8; (cw as usize) * (ch as usize) * 4];
                let src_stride = (width as usize) * 4;
                let dst_stride = (cw as usize) * 4;
                for y in 0..ch as usize {
                    let src_row_off = (dy as usize + y) * src_stride + (dx as usize) * 4;
                    let dst_row_off = y * dst_stride;
                    for (src, dst) in bgra[src_row_off..src_row_off + dst_stride]
                        .chunks_exact(4)
                        .zip(cropped[dst_row_off..dst_row_off + dst_stride].chunks_exact_mut(4))
                    {
                        dst[0] = src[2];
                        dst[1] = src[1];
                        dst[2] = src[0];
                        dst[3] = 255;
                    }
                }
                return Ok((cropped, cw, ch, used_flags, true));
            }
        }
    }

    let mut rgba = vec![0u8; byte_len];
    for (src, dst) in bgra.chunks_exact(4).zip(rgba.chunks_exact_mut(4)) {
        dst[0] = src[2];
        dst[1] = src[1];
        dst[2] = src[0];
        dst[3] = 255;
    }

    Ok((rgba, width, height, used_flags, false))
}

/// Captures a window offscreen (optionally saving to `out_path`) with full telemetry,
/// optional client crop, golden PNG comparison, and optional motion check.
pub(crate) fn capture_window_offscreen_ex(
    hwnd: HWND,
    info: &WindowInfo,
    out_path: Option<&Path>,
    opts: &WindowInspectOptionsEx,
) -> Result<CaptureInfo> {
    let (rgba, width, height, used_flags, client_cropped) =
        capture_window_rgba(hwnd, info, opts.client_only)?;

    let pixel_metrics = metrics::compute_pixel_metrics(&rgba, width, height);

    let png_path_str = if let Some(path) = out_path {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        save_buffer_with_format(path, &rgba, width, height, ColorType::Rgba8, ImageFormat::Png)?;
        path.display().to_string()
    } else {
        String::new()
    };

    let golden_diff = if let Some(ref golden_path) = opts.compare_with_png {
        let tol = opts.diff_tolerance.unwrap_or(0);
        Some(metrics::compare_rgba_to_png(
            &rgba,
            width,
            height,
            golden_path,
            opts.diff_png.as_deref(),
            tol,
        )?)
    } else {
        None
    };

    let motion = if let Some(raw_ms) = opts.motion_check_ms {
        let interval_ms = raw_ms.clamp(50, 3000);
        thread::sleep(Duration::from_millis(interval_ms));
        let fresh_info = read_window_info(hwnd);
        if let Ok((frame_b, wb, hb, _, _)) =
            capture_window_rgba(hwnd, &fresh_info, opts.client_only)
        {
            if wb == width && hb == height {
                let mut rep = metrics::compute_frame_motion(&rgba, &frame_b, width, height);
                rep.interval_ms = Some(interval_ms);
                Some(rep)
            } else {
                Some(MotionReport {
                    changed_pixel_ratio: 1.0,
                    mean_abs_delta: 0.0,
                    dhash_hamming: 0,
                    is_frozen: false,
                    interval_ms: Some(interval_ms),
                })
            }
        } else {
            None
        }
    } else {
        None
    };

    Ok(CaptureInfo {
        hwnd_hex: info.hwnd_hex.clone(),
        png_path: png_path_str,
        width,
        height,
        mean_luma: pixel_metrics.mean_luma,
        std_luma: pixel_metrics.std_luma,
        blank_or_solid: pixel_metrics.blank_or_solid,
        print_window_flags: used_flags,
        metrics: Some(pixel_metrics),
        client_cropped,
        golden_diff,
        motion,
    })
}

pub(crate) fn capture_window_offscreen(
    hwnd: HWND,
    info: &WindowInfo,
    out_path: &Path,
) -> Result<CaptureInfo> {
    capture_window_offscreen_ex(hwnd, info, Some(out_path), &WindowInspectOptionsEx::default())
}

fn find_agy_vision_exe() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("USERPROFILE") {
        let cand = PathBuf::from(home)
            .join(".cargo")
            .join("bin")
            .join("agy-vision.exe");
        if cand.is_file() {
            return Some(cand);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("agy-vision.exe");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

pub(crate) fn run_agy_vision_l10n(png_path: &Path) -> Value {
    const AGY_VISION_TIMEOUT_MS: u64 = 30_000;
    let Some(exe) = find_agy_vision_exe() else {
        return serde_json::json!({
            "available": false,
            "error": "agy-vision.exe not found in ~/.cargo/bin or PATH"
        });
    };
    let mut child = match Command::new(&exe)
        .args(["check-l10n", "--image"])
        .arg(png_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            return serde_json::json!({
                "available": false,
                "error": e.to_string()
            });
        }
    };

    let stdout_handle = child.stdout.take().map(|mut s| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_handle = child.stderr.take().map(|mut s| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf);
            buf
        })
    });

    let deadline = Instant::now() + Duration::from_millis(AGY_VISION_TIMEOUT_MS);
    let mut exit_code: Option<i32> = None;
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                exit_code = st.code();
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }

    let stdout_bytes = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    if timed_out {
        return serde_json::json!({
            "available": true,
            "timed_out": true,
            "timeout_ms": AGY_VISION_TIMEOUT_MS
        });
    }

    let stdout = String::from_utf8_lossy(&stdout_bytes);
    if let Ok(parsed) = serde_json::from_str::<Value>(stdout.trim()) {
        parsed
    } else {
        serde_json::json!({
            "available": true,
            "exit_code": exit_code,
            "stdout": stdout.chars().take(1024).collect::<String>(),
            "stderr": String::from_utf8_lossy(&stderr_bytes).chars().take(512).collect::<String>()
        })
    }
}

/// Resolves matching top-level HWNDs using explicit `hwnd`, `pid`, `title_contains`, or `class_contains`.
pub(crate) fn find_matching_windows(
    hwnd: Option<&str>,
    pid: Option<u32>,
    title_contains: Option<&str>,
    class_contains: Option<&str>,
    include_hidden: Option<bool>,
) -> Result<Vec<(HWND, WindowInfo)>> {
    if let Some(hwnd_str) = hwnd {
        let h = parse_hwnd_str(hwnd_str)?;
        // SAFETY: IsWindow safely validates whether an arbitrary HWND value is a live window.
        if unsafe { IsWindow(h) } == 0 {
            Ok(Vec::new())
        } else {
            Ok(vec![(h, read_window_info(h))])
        }
    } else {
        let inc_hidden = include_hidden.unwrap_or(pid.is_some());
        let mut state = EnumState {
            pid,
            title_lower: title_contains.map(|s| s.to_ascii_lowercase()),
            class_lower: class_contains.map(|s| s.to_ascii_lowercase()),
            include_hidden: inc_hidden,
            results: Vec::new(),
        };
        // SAFETY: Passing pointer to stack-resident EnumState during synchronous EnumWindows traversal.
        unsafe {
            let _ = EnumWindows(enum_windows_proc, (&mut state as *mut EnumState) as LPARAM);
        }
        Ok(state.results)
    }
}

/// Enumerates matching Win32 windows without stealing focus, optionally waits for a window to appear,
/// captures an offscreen PNG via `PrintWindow` (with pixel telemetry, client crop, golden diff, and
/// motion check), posts isolated window messages, and optionally runs `agy-vision check-l10n`.
pub fn inspect_window_ex(opts: &WindowInspectOptionsEx) -> Result<WindowReport> {
    let base = &opts.base;
    let do_close = base.close || base.post_message.as_ref().is_some_and(|p| p.close);
    let do_vk = base
        .vk_code
        .or_else(|| base.post_message.as_ref().and_then(|p| p.vk_code));
    let has_filter = base.pid.is_some()
        || base.hwnd.is_some()
        || base.title_contains.is_some()
        || base.class_contains.is_some();

    if (do_close || do_vk.is_some()) && !has_filter {
        return Err(ProbeError::InvalidArg(
            "close/vk_code requires at least one targeting filter (pid, hwnd, title_contains, or class_contains)".into(),
        ));
    }

    let want_capture = base.capture_png.is_some()
        || opts.compare_with_png.is_some()
        || opts.motion_check_ms.is_some();

    let wait_ms = opts.wait_for_window_ms.unwrap_or(0).min(30_000);
    let deadline = Instant::now() + Duration::from_millis(wait_ms);
    let matched = loop {
        let found = find_matching_windows(
            base.hwnd.as_deref(),
            base.pid,
            base.title_contains.as_deref(),
            base.class_contains.as_deref(),
            base.include_hidden,
        )?;
        let ready = if want_capture {
            found.iter().any(|(_, info)| info.rect[2] > 0 && info.rect[3] > 0)
        } else {
            !found.is_empty()
        };
        if ready || wait_ms == 0 || Instant::now() >= deadline {
            break found;
        }
        thread::sleep(Duration::from_millis(30));
    };

    let target = matched
        .iter()
        .find(|(_, info)| info.rect[2] > 0 && info.rect[3] > 0)
        .or_else(|| matched.first());

    let mut capture = None;
    let mut agy_vision = None;
    if want_capture {
        let (hwnd, info) = target.ok_or_else(|| {
            ProbeError::NotFound("no matching window found to capture".into())
        })?;
        let cap = capture_window_offscreen_ex(*hwnd, info, base.capture_png.as_deref(), opts)?;
        if base.check_agy_vision {
            if let Some(ref png_path) = base.capture_png {
                agy_vision = Some(run_agy_vision_l10n(png_path));
            }
        }
        capture = Some(cap);
    }

    let mut actions = Vec::new();
    if do_close || do_vk.is_some() {
        let (hwnd, info) = target.ok_or_else(|| {
            ProbeError::NotFound("no matching window found for post_message action".into())
        })?;
        if let Some(vk) = do_vk {
            // Isolated PostMessageW to the exact target HWND — never changes foreground focus or calls SendInput.
            // SAFETY: hwnd is a valid window handle; WM_KEYDOWN/WM_KEYUP posted asynchronously.
            let ok_down = unsafe { PostMessageW(*hwnd, WM_KEYDOWN, usize::from(vk), 0) };
            let ok_up =
                unsafe { PostMessageW(*hwnd, WM_KEYUP, usize::from(vk), 0xC000_0001u32 as isize) };
            actions.push(format!(
                "post_key(vk=0x{vk:02x}, hwnd={}, ok={})",
                info.hwnd_hex,
                ok_down != 0 && ok_up != 0
            ));
        }
        if do_close {
            // SAFETY: Isolated WM_CLOSE posted to the exact target HWND.
            let ok = unsafe { PostMessageW(*hwnd, WM_CLOSE, 0, 0) };
            actions.push(format!(
                "post_close(hwnd={}, ok={})",
                info.hwnd_hex,
                ok != 0
            ));
        }
    }

    let windows: Vec<WindowInfo> = matched.into_iter().map(|(_, info)| info).collect();
    Ok(WindowReport {
        count: windows.len(),
        windows,
        capture,
        actions,
        agy_vision,
    })
}

/// Enumerates matching Win32 windows without stealing focus, optionally captures an offscreen PNG
/// via `PrintWindow`, posts isolated window messages, and optionally runs `agy-vision check-l10n`.
pub fn inspect_window(opts: &WindowInspectOptions) -> Result<WindowReport> {
    inspect_window_ex(&WindowInspectOptionsEx {
        base: opts.clone(),
        ..Default::default()
    })
}
