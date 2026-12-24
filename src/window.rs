use std::ffi::c_void;
use std::io::Read;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use image::{ColorType, save_buffer_with_format, ImageFormat};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::win32_ffi::*;
use crate::{ProbeError, Result};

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
        client_size: [cr.right - cr.left, cr.bottom - cr.top],
    }
}

unsafe extern "system" fn enum_windows_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    if lparam == 0 {
        return FALSE;
    }
    // SAFETY: lparam points to stack-allocated EnumState alive for the full EnumWindows call.
    let state = unsafe { &mut *(lparam as *mut EnumState) };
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

pub(crate) fn capture_window_offscreen(hwnd: HWND, info: &WindowInfo, out_path: &Path) -> Result<CaptureInfo> {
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
    let mut rgba = vec![0u8; byte_len];
    let mut sum_luma = 0.0f64;
    let mut sum_luma_sq = 0.0f64;

    for (src, dst) in bgra.chunks_exact(4).zip(rgba.chunks_exact_mut(4)) {
        let b = src[0];
        let g = src[1];
        let r = src[2];
        dst[0] = r;
        dst[1] = g;
        dst[2] = b;
        dst[3] = 255;
        let luma = 0.2126 * f64::from(r) + 0.7152 * f64::from(g) + 0.0722 * f64::from(b);
        sum_luma += luma;
        sum_luma_sq += luma * luma;
    }

    let n = pixel_count as f64;
    let mean_luma = sum_luma / n;
    let variance = (sum_luma_sq / n - mean_luma * mean_luma).max(0.0);
    let std_luma = variance.sqrt();
    let blank_or_solid = std_luma < 1.0;

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    save_buffer_with_format(out_path, &rgba, width, height, ColorType::Rgba8, ImageFormat::Png)?;

    Ok(CaptureInfo {
        hwnd_hex: info.hwnd_hex.clone(),
        png_path: out_path.display().to_string(),
        width,
        height,
        mean_luma: (mean_luma * 100.0).round() / 100.0,
        std_luma: (std_luma * 100.0).round() / 100.0,
        blank_or_solid,
        print_window_flags: used_flags,
    })
}

fn find_agy_vision_exe() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("USERPROFILE") {
        let cand = PathBuf::from(home).join(".cargo").join("bin").join("agy-vision.exe");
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

/// Enumerates matching Win32 windows without stealing focus, optionally captures an offscreen PNG
/// via `PrintWindow`, posts isolated window messages, and optionally runs `agy-vision check-l10n`.
pub fn inspect_window(opts: &WindowInspectOptions) -> Result<WindowReport> {
    let do_close = opts.close || opts.post_message.as_ref().is_some_and(|p| p.close);
    let do_vk = opts
        .vk_code
        .or_else(|| opts.post_message.as_ref().and_then(|p| p.vk_code));
    let has_filter = opts.pid.is_some()
        || opts.hwnd.is_some()
        || opts.title_contains.is_some()
        || opts.class_contains.is_some();

    if (do_close || do_vk.is_some()) && !has_filter {
        return Err(ProbeError::InvalidArg(
            "close/vk_code requires at least one targeting filter (pid, hwnd, title_contains, or class_contains)".into(),
        ));
    }

    let matched = find_matching_windows(
        opts.hwnd.as_deref(),
        opts.pid,
        opts.title_contains.as_deref(),
        opts.class_contains.as_deref(),
        opts.include_hidden,
    )?;

    let target = matched
        .iter()
        .find(|(_, info)| info.rect[2] > 0 && info.rect[3] > 0)
        .or_else(|| matched.first());

    let mut capture = None;
    let mut agy_vision = None;
    if let Some(ref png_path) = opts.capture_png {
        let (hwnd, info) = target.ok_or_else(|| {
            ProbeError::NotFound("no matching window found to capture".into())
        })?;
        let cap = capture_window_offscreen(*hwnd, info, png_path)?;
        if opts.check_agy_vision {
            agy_vision = Some(run_agy_vision_l10n(png_path));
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
