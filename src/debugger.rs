#[path = "audio_mute.rs"]
pub mod audio_mute;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use libloading::Library;
use serde::{Deserialize, Serialize};

use crate::pe::{
    self, BinaryInspectOptions, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386, PeAnomaly,
    read_u16_le, read_u32_le,
};
use crate::win32_ffi::*;
use crate::window::{self, CaptureInfo, WindowInspectOptionsEx};
use crate::{ProbeError, Result};

const HEAD_CAP: usize = 4 * 1024;
const TAIL_CAP: usize = 16 * 1024;
const MAX_DEBUG_STRINGS: usize = 40;
const MAX_STACK_FRAMES: usize = 16;
const MAX_HANG_THREADS: usize = 4;
const MAX_LOADED_MODULES_REPORT: usize = 64;
const MAX_TRIAGE_HINTS: usize = 4;

const STATUS_WX86_BREAKPOINT: u32 = 0x4000_001F;
const EXCEPTION_BREAKPOINT: u32 = 0x8000_0003;
const DBG_PRINTEXCEPTION_C: u32 = 0x4001_0006;
const DBG_PRINTEXCEPTION_WIDE_C: u32 = 0x4001_000A;
const MS_VC_EXCEPTION: u32 = 0x406D_1388;

const EXCEPTION_ACCESS_VIOLATION: u32 = 0xC000_0005;
const EXCEPTION_ILLEGAL_INSTRUCTION: u32 = 0xC000_001D;
const STATUS_INVALID_IMAGE_FORMAT: u32 = 0xC000_007B;
const EXCEPTION_INT_DIVIDE_BY_ZERO: u32 = 0xC000_0094;
const EXCEPTION_PRIV_INSTRUCTION: u32 = 0xC000_0096;
const EXCEPTION_STACK_OVERFLOW: u32 = 0xC000_00FD;
const STATUS_DLL_NOT_FOUND: u32 = 0xC000_0135;
const STATUS_ENTRYPOINT_NOT_FOUND: u32 = 0xC000_0139;
const STATUS_HEAP_CORRUPTION: u32 = 0xC000_0374;
const STATUS_STACK_BUFFER_OVERRUN: u32 = 0xC000_0409;
const CPP_EH_EXCEPTION: u32 = 0xE06D_7363;

/// `NORMAL_PRIORITY_CLASS` — explicitly restores normal scheduling when `normal_priority = true`
/// even if the parent process itself runs at below-normal priority.
pub const NORMAL_PRIORITY_CLASS: DWORD = 0x0000_0020;

/// `BELOW_NORMAL_PRIORITY_CLASS` — keeps automated smoke/recomp targets from starving the desktop or agents.
pub const BELOW_NORMAL_PRIORITY_CLASS: DWORD = 0x0000_4000;

const GR_GDIOBJECTS: DWORD = 0;
const GR_USEROBJECTS: DWORD = 1;
const ADDR_MODE_FLAT: u32 = 3;

static PROCESS_LAUNCH_LOCK: Mutex<()> = Mutex::new(());
static DBGHELP_EXT_LOCK: Mutex<()> = Mutex::new(());

// ============================================================================
// Local Win32 FFI for Telemetry & Extended DbgHelp (win32_ffi.rs untouched)
// ============================================================================

#[repr(C)]
#[allow(clippy::upper_case_acronyms)]
#[derive(Clone, Copy, Default)]
struct FILETIME {
    dw_low_date_time: DWORD,
    dw_high_date_time: DWORD,
}

impl FILETIME {
    fn to_ms(self) -> u64 {
        let ticks = (u64::from(self.dw_high_date_time) << 32) | u64::from(self.dw_low_date_time);
        // FILETIME is in 100-nanosecond intervals: 10_000 ticks = 1 ms.
        ticks / 10_000
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetProcessTimes(
        h_process: HANDLE,
        lp_creation_time: *mut FILETIME,
        lp_exit_time: *mut FILETIME,
        lp_kernel_time: *mut FILETIME,
        lp_user_time: *mut FILETIME,
    ) -> BOOL;
    fn GetProcessHandleCount(h_process: HANDLE, pdw_handle_count: *mut DWORD) -> BOOL;
    fn QueryInformationJobObject(
        h_job: HANDLE,
        job_object_information_class: DWORD,
        lp_job_object_information: *mut c_void,
        cb_job_object_information_length: DWORD,
        lp_return_length: *mut DWORD,
    ) -> BOOL;
    fn GetPriorityClass(h_process: HANDLE) -> DWORD;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetGuiResources(h_process: HANDLE, ui_flags: DWORD) -> DWORD;
}

// ============================================================================
// ABI-Verified DbgHelp64 Structures & Dynamic Loader
// Cross-verified against llvm-mingw `psdk_inc/_dbg_common.h` and clang sizeof/offsetof.
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ADDRESS64 {
    offset: u64,
    segment: WORD,
    mode: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KDHELP64 {
    thread: u64,
    th_callback_stack: DWORD,
    th_callback_bstore: DWORD,
    next_callback: DWORD,
    frame_pointer: DWORD,
    ki_call_user_mode: u64,
    ke_user_callback_dispatcher: u64,
    system_range_start: u64,
    ki_user_exception_dispatcher: u64,
    stack_base: u64,
    stack_limit: u64,
    build_version: DWORD,
    retpoline_stub_function_table_size: DWORD,
    retpoline_stub_function_table: u64,
    retpoline_stub_offset: DWORD,
    retpoline_stub_size: DWORD,
    reserved0: [u64; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct STACKFRAME64 {
    addr_pc: ADDRESS64,
    addr_return: ADDRESS64,
    addr_frame: ADDRESS64,
    addr_stack: ADDRESS64,
    addr_bstore: ADDRESS64,
    func_table_entry: *mut c_void,
    params: [u64; 4],
    far: BOOL,
    virtual_: BOOL,
    reserved: [u64; 3],
    kd_help: KDHELP64,
}

impl Default for STACKFRAME64 {
    fn default() -> Self {
        // SAFETY: STACKFRAME64 is a POD #[repr(C)] struct where all-zero bits are valid.
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IMAGEHLP_LINEW64 {
    size_of_struct: DWORD,
    key: *mut c_void,
    line_number: DWORD,
    file_name: *mut u16,
    address: u64,
}

impl Default for IMAGEHLP_LINEW64 {
    fn default() -> Self {
        Self {
            size_of_struct: std::mem::size_of::<Self>() as DWORD,
            key: ptr::null_mut(),
            line_number: 0,
            file_name: ptr::null_mut(),
            address: 0,
        }
    }
}

type SymSetOptionsFn = unsafe extern "system" fn(DWORD) -> DWORD;
type SymInitializeWFn = unsafe extern "system" fn(HANDLE, *const u16, BOOL) -> BOOL;
type SymCleanupFn = unsafe extern "system" fn(HANDLE) -> BOOL;
type SymLoadModuleExWFn = unsafe extern "system" fn(
    HANDLE,
    HANDLE,
    *const u16,
    *const u16,
    u64,
    DWORD,
    *mut c_void,
    DWORD,
) -> u64;
type SymFromAddrWFn = unsafe extern "system" fn(HANDLE, u64, *mut u64, *mut SYMBOL_INFOW) -> BOOL;
type SymGetLineFromAddrW64Fn =
    unsafe extern "system" fn(HANDLE, u64, *mut DWORD, *mut IMAGEHLP_LINEW64) -> BOOL;
type SymFunctionTableAccess64Fn = unsafe extern "system" fn(HANDLE, u64) -> *mut c_void;
type SymGetModuleBase64Fn = unsafe extern "system" fn(HANDLE, u64) -> u64;
type StackWalk64Fn = unsafe extern "system" fn(
    DWORD,                              // MachineType
    HANDLE,                             // hProcess
    HANDLE,                             // hThread
    *mut STACKFRAME64,                  // StackFrame
    *mut c_void,                        // ContextRecord
    *const c_void,                      // ReadMemoryRoutine (NULL -> ReadProcessMemory)
    Option<SymFunctionTableAccess64Fn>, // FunctionTableAccessRoutine
    Option<SymGetModuleBase64Fn>,       // GetModuleBaseRoutine
    *const c_void,                      // TranslateAddress
) -> BOOL;

/// Extended dynamic `dbghelp.dll` session supporting `StackWalk64`, `SymFunctionTableAccess64`,
/// `SymGetModuleBase64`, `SymFromAddrW`, and `SymGetLineFromAddrW64`.
/// Holds `DBGHELP_EXT_LOCK` for its entire lifetime because `dbghelp.dll` is single-threaded.
struct DbgHelpExtSession {
    _lib: Library,
    h_process: HANDLE,
    sym_load_module: Option<SymLoadModuleExWFn>,
    sym_from_addr: Option<SymFromAddrWFn>,
    sym_get_line: Option<SymGetLineFromAddrW64Fn>,
    stack_walk64: Option<StackWalk64Fn>,
    sym_func_table_access64: Option<SymFunctionTableAccess64Fn>,
    sym_get_module_base64: Option<SymGetModuleBase64Fn>,
    sym_cleanup: Option<SymCleanupFn>,
    initialized: bool,
    // Dropped AFTER `Drop::drop` runs `SymCleanup`, preserving dbghelp single-threaded exclusivity.
    _lock: MutexGuard<'static, ()>,
}

impl DbgHelpExtSession {
    fn try_new(h_process: HANDLE, search_path: Option<&str>) -> Option<Self> {
        let lock = DBGHELP_EXT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: Loading standard system dbghelp.dll while holding DBGHELP_EXT_LOCK.
        let lib = unsafe { Library::new("dbghelp.dll").ok()? };
        // SAFETY: Resolving documented Win32 dbghelp.dll exports with exact extern "system" ABIs.
        unsafe {
            let sym_set_options: Option<SymSetOptionsFn> = lib
                .get::<SymSetOptionsFn>(b"SymSetOptions\0")
                .ok()
                .map(|s| *s);
            let sym_init: SymInitializeWFn =
                *lib.get::<SymInitializeWFn>(b"SymInitializeW\0").ok()?;
            let sym_cleanup: Option<SymCleanupFn> =
                lib.get::<SymCleanupFn>(b"SymCleanup\0").ok().map(|s| *s);
            let sym_load_module: Option<SymLoadModuleExWFn> = lib
                .get::<SymLoadModuleExWFn>(b"SymLoadModuleExW\0")
                .ok()
                .map(|s| *s);
            let sym_from_addr: Option<SymFromAddrWFn> = lib
                .get::<SymFromAddrWFn>(b"SymFromAddrW\0")
                .ok()
                .map(|s| *s);
            let sym_get_line: Option<SymGetLineFromAddrW64Fn> = lib
                .get::<SymGetLineFromAddrW64Fn>(b"SymGetLineFromAddrW64\0")
                .ok()
                .map(|s| *s);
            let stack_walk64: Option<StackWalk64Fn> =
                lib.get::<StackWalk64Fn>(b"StackWalk64\0").ok().map(|s| *s);
            let sym_func_table_access64: Option<SymFunctionTableAccess64Fn> = lib
                .get::<SymFunctionTableAccess64Fn>(b"SymFunctionTableAccess64\0")
                .ok()
                .map(|s| *s);
            let sym_get_module_base64: Option<SymGetModuleBase64Fn> = lib
                .get::<SymGetModuleBase64Fn>(b"SymGetModuleBase64\0")
                .ok()
                .map(|s| *s);

            if let Some(set_opts) = sym_set_options {
                let _ = set_opts(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS | SYMOPT_LOAD_LINES);
            }
            let search_wide = search_path
                .filter(|s| !s.is_empty())
                .map(to_wide_null);
            let search_ptr = search_wide
                .as_ref()
                .map_or(ptr::null(), |v| v.as_ptr());
            if sym_init(h_process, search_ptr, FALSE) == 0 {
                return None;
            }
            Some(Self {
                _lib: lib,
                h_process,
                sym_load_module,
                sym_from_addr,
                sym_get_line,
                stack_walk64,
                sym_func_table_access64,
                sym_get_module_base64,
                sym_cleanup,
                initialized: true,
                _lock: lock,
            })
        }
    }

    fn load_module(&self, image_path: &str, base: u64, size: u32) {
        let Some(load_fn) = self.sym_load_module else {
            return;
        };
        let wide = to_wide_null(image_path);
        // SAFETY: h_process is initialized with SymInitializeW and wide is NUL-terminated.
        unsafe {
            let _ = load_fn(
                self.h_process,
                ptr::null_mut(),
                wide.as_ptr(),
                ptr::null(),
                base,
                size,
                ptr::null_mut(),
                0,
            );
        }
    }

    fn symbol_from_addr(&self, addr: u64) -> Option<(String, u64)> {
        let from_addr = self.sym_from_addr?;
        let mut info = SYMBOL_INFOW {
            // Offset of `name` field (84) + 1 WCHAR (2) + alignment = 88 bytes per Win32 SYMBOL_INFOW spec.
            size_of_struct: 88,
            type_index: 0,
            reserved: [0; 2],
            index: 0,
            size: 0,
            mod_base: 0,
            flags: 0,
            value: 0,
            address: 0,
            register: 0,
            scope: 0,
            tag: 0,
            name_len: 0,
            max_name_len: MAX_SYM_NAME as DWORD,
            name: [0u16; MAX_SYM_NAME],
        };
        let mut disp: u64 = 0;
        // SAFETY: info is properly initialized with SizeOfStruct=88 and MaxNameLen=MAX_SYM_NAME.
        let ok = unsafe { from_addr(self.h_process, addr, &mut disp, &mut info) };
        if ok == 0 {
            return None;
        }
        let len = (info.name_len as usize).min(MAX_SYM_NAME);
        let name = if len > 0 {
            from_wide(&info.name[..len])
        } else {
            from_wide(&info.name)
        };
        if name.is_empty() {
            None
        } else {
            Some((name, disp))
        }
    }

    fn line_from_addr(&self, addr: u64) -> Option<(String, u32)> {
        let get_line = self.sym_get_line?;
        let mut line = IMAGEHLP_LINEW64::default();
        let mut disp: DWORD = 0;
        // SAFETY: line.size_of_struct is initialized to sizeof(IMAGEHLP_LINEW64) = 40.
        let ok = unsafe { get_line(self.h_process, addr, &mut disp, &mut line) };
        if ok == 0 || line.file_name.is_null() {
            return None;
        }
        // SAFETY: SymGetLineFromAddrW64 populates file_name with a valid NUL-terminated UTF-16 string
        // backed by dbghelp's internal buffer (valid while DBGHELP_EXT_LOCK is held).
        let mut len = 0usize;
        while len < 1024 {
            let ch = unsafe { *line.file_name.add(len) };
            if ch == 0 {
                break;
            }
            len += 1;
        }
        if len == 0 {
            return None;
        }
        let slice = unsafe { std::slice::from_raw_parts(line.file_name, len) };
        let path = String::from_utf16_lossy(slice);
        if path.is_empty() {
            None
        } else {
            Some((path, line.line_number))
        }
    }

    fn walk_stack(
        &self,
        h_thread: HANDLE,
        captured: &CapturedContext,
        modules: &[LoadedModule],
    ) -> Vec<StackFrame> {
        let Some(walk_fn) = self.stack_walk64 else {
            return Vec::new();
        };

        let mut frame = STACKFRAME64::default();
        let mut x64_ctx;
        let mut wow_ctx;
        let (machine, ctx_ptr): (DWORD, *mut c_void) = match captured {
            CapturedContext::X64(ctx) => {
                x64_ctx = *ctx;
                frame.addr_pc = ADDRESS64 {
                    offset: x64_ctx.rip,
                    segment: 0,
                    mode: ADDR_MODE_FLAT,
                };
                frame.addr_frame = ADDRESS64 {
                    offset: x64_ctx.rbp,
                    segment: 0,
                    mode: ADDR_MODE_FLAT,
                };
                frame.addr_stack = ADDRESS64 {
                    offset: x64_ctx.rsp,
                    segment: 0,
                    mode: ADDR_MODE_FLAT,
                };
                (
                    u32::from(IMAGE_FILE_MACHINE_AMD64),
                    (&mut x64_ctx as *mut CONTEXT) as *mut c_void,
                )
            }
            CapturedContext::Wow64(ctx) => {
                wow_ctx = *ctx;
                frame.addr_pc = ADDRESS64 {
                    offset: u64::from(wow_ctx.eip),
                    segment: 0,
                    mode: ADDR_MODE_FLAT,
                };
                frame.addr_frame = ADDRESS64 {
                    offset: u64::from(wow_ctx.ebp),
                    segment: 0,
                    mode: ADDR_MODE_FLAT,
                };
                frame.addr_stack = ADDRESS64 {
                    offset: u64::from(wow_ctx.esp),
                    segment: 0,
                    mode: ADDR_MODE_FLAT,
                };
                (
                    u32::from(IMAGE_FILE_MACHINE_I386),
                    (&mut wow_ctx as *mut WOW64_CONTEXT) as *mut c_void,
                )
            }
        };

        let mut frames = Vec::new();
        let mut prev_pc_sp: Option<(u64, u64)> = None;

        for idx in 0..MAX_STACK_FRAMES {
            // SAFETY: Valid machine type, initialized dbghelp h_process, live suspended/stopped h_thread,
            // properly aligned CONTEXT / WOW64_CONTEXT clone, and ABI-exact STACKFRAME64.
            let ok = unsafe {
                walk_fn(
                    machine,
                    self.h_process,
                    h_thread,
                    &mut frame,
                    ctx_ptr,
                    ptr::null(),
                    self.sym_func_table_access64,
                    self.sym_get_module_base64,
                    ptr::null(),
                )
            };
            if ok == 0 {
                break;
            }
            let pc = frame.addr_pc.offset;
            let sp = frame.addr_stack.offset;
            if pc == 0 {
                break;
            }
            if prev_pc_sp == Some((pc, sp)) {
                break;
            }
            prev_pc_sp = Some((pc, sp));

            // For return addresses (caller frames idx > 0), querying `pc - 1` maps to the exact call-site line.
            let line_lookup_addr = if idx > 0 { pc.saturating_sub(1) } else { pc };
            frames.push(make_frame_with_line_addr(pc, line_lookup_addr, modules, Some(self)));
        }

        frames
    }
}

impl Drop for DbgHelpExtSession {
    fn drop(&mut self) {
        if self.initialized {
            if let Some(cleanup) = self.sym_cleanup {
                // SAFETY: Paired 1:1 with successful SymInitializeW for h_process.
                unsafe {
                    let _ = cleanup(self.h_process);
                }
            }
            self.initialized = false;
        }
    }
}

// ============================================================================
// Public Options & Report Types (100% Backwards-Compatible)
// ============================================================================

#[derive(Debug, Clone, Deserialize)]
pub struct RunOptions {
    pub exe: PathBuf,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub allow_audio: bool,
    #[serde(default)]
    pub debug_children: bool,
}

fn default_timeout_ms() -> u64 {
    15_000
}

fn default_capture_delay_ms() -> u64 {
    150
}

fn default_graceful_close_ms() -> u64 {
    1_500
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct RunExpectations {
    #[serde(default)]
    pub exit_code: Option<u32>,
    #[serde(default)]
    pub no_crash: bool,
    #[serde(default)]
    pub stdout_contains: Vec<String>,
    #[serde(default)]
    pub stderr_empty: bool,
    #[serde(default)]
    pub module_loaded: Vec<String>,
    #[serde(default)]
    pub window_not_blank: bool,
    #[serde(default)]
    pub no_letterbox: bool,
    #[serde(default)]
    pub no_pillarbox: bool,
    #[serde(default)]
    pub not_frozen: bool,
    #[serde(default)]
    pub max_golden_diff_ratio: Option<f64>,
    #[serde(default)]
    pub max_peak_mb: Option<u64>,
}

/// Extended options for `run_probe_ex`, adding priority control, automated headless window
/// smoke driving (wait-for-window, focusless key injection, offscreen PNG capture, graceful `WM_CLOSE`),
/// visual assertions (`client_only`, golden diff, motion check), and declarative post-run expectations.
#[derive(Debug, Clone, Deserialize)]
pub struct RunOptionsEx {
    pub exe: PathBuf,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub allow_audio: bool,
    #[serde(default)]
    pub debug_children: bool,
    #[serde(default)]
    pub normal_priority: bool,
    #[serde(default)]
    pub wait_for_window_ms: Option<u64>,
    #[serde(default = "default_capture_delay_ms")]
    pub capture_delay_ms: u64,
    #[serde(default)]
    pub smoke_keys: Vec<u16>,
    #[serde(default)]
    pub capture_png: Option<PathBuf>,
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
    pub close_after_smoke: bool,
    #[serde(default = "default_graceful_close_ms")]
    pub graceful_close_ms: u64,
    #[serde(default)]
    pub expect: Option<RunExpectations>,
}

impl Default for RunOptionsEx {
    fn default() -> Self {
        Self {
            exe: PathBuf::new(),
            args: Vec::new(),
            cwd: None,
            env: BTreeMap::new(),
            timeout_ms: default_timeout_ms(),
            allow_audio: false,
            debug_children: false,
            normal_priority: false,
            wait_for_window_ms: None,
            capture_delay_ms: default_capture_delay_ms(),
            smoke_keys: Vec::new(),
            capture_png: None,
            client_only: false,
            compare_with_png: None,
            diff_png: None,
            diff_tolerance: None,
            motion_check_ms: None,
            close_after_smoke: false,
            graceful_close_ms: default_graceful_close_ms(),
            expect: None,
        }
    }
}

impl From<&RunOptions> for RunOptionsEx {
    fn from(o: &RunOptions) -> Self {
        Self {
            exe: o.exe.clone(),
            args: o.args.clone(),
            cwd: o.cwd.clone(),
            env: o.env.clone(),
            timeout_ms: o.timeout_ms,
            allow_audio: o.allow_audio,
            debug_children: o.debug_children,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AssertionReport {
    pub passed: bool,
    pub checks_run: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunTriage {
    pub verdict: String,
    pub category: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_modules_loaded: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ProcessTelemetry {
    pub cpu_user_ms: u64,
    pub cpu_kernel_ms: u64,
    pub peak_memory_bytes: u64,
    pub handle_count: u32,
    pub gdi_objects: u32,
    pub user_objects: u32,
    pub peak_thread_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_appeared_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_window_hwnd: Option<String>,
    pub audio_sessions_muted: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority_class: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunReport {
    pub exe: String,
    pub pid: u32,
    pub arch: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<u32>,
    pub elapsed_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preflight_anomalies: Vec<PeAnomaly>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crash_report: Option<CrashReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hang_threads: Vec<HangThreadSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_first_chance: Option<FirstChanceSummary>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub first_chance_counts: BTreeMap<String, u32>,
    pub triage: RunTriage,
    pub telemetry: ProcessTelemetry,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smoke_capture: Option<CaptureInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assertions: Option<AssertionReport>,
    pub stdout: CapturedStream,
    pub stderr: CapturedStream,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub debug_strings: Vec<String>,
    pub loaded_module_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub loaded_modules: Vec<LoadedModuleInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CapturedStream {
    pub total_bytes: u64,
    pub truncated: bool,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FirstChanceSummary {
    pub exception_code: String,
    pub exception_name: String,
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_offset: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccessViolationInfo {
    pub operation: String,
    pub target_address: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CrashReport {
    pub exception_code: String,
    pub exception_name: String,
    pub first_chance: bool,
    pub thread_id: u32,
    pub fault_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fault_module: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_violation: Option<AccessViolationInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code_bytes_around_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fault_ip_byte_offset: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpp_exception_type: Option<String>,
    pub registers: BTreeMap<String, String>,
    pub stack_frames: Vec<StackFrame>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StackFrame {
    pub ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_offset: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_line: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HangThreadSnapshot {
    pub thread_id: u32,
    pub is_main: bool,
    pub ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_offset: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_line: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LoadedModuleInfo {
    pub name: String,
    pub base: String,
    pub size: u32,
    pub path: String,
}

#[derive(Debug, Clone)]
struct LoadedModule {
    base: u64,
    size: u32,
    name: String,
    path: String,
    exec_ranges: Vec<(u64, u64)>,
}

impl LoadedModule {
    fn contains(&self, addr: u64) -> bool {
        let end = self.base.saturating_add(u64::from(self.size));
        addr >= self.base && addr < end
    }

    fn contains_exec(&self, addr: u64) -> bool {
        if self.exec_ranges.is_empty() {
            return self.contains(addr);
        }
        self.exec_ranges
            .iter()
            .any(|&(start, end)| addr >= start && addr < end)
    }

    fn format_offset(&self, addr: u64) -> String {
        let rva = addr.saturating_sub(self.base);
        format!("{}+0x{:x}", self.name, rva)
    }
}

#[allow(clippy::large_enum_variant)]
enum CapturedContext {
    X64(CONTEXT),
    Wow64(WOW64_CONTEXT),
}

struct ErrorModeGuard(UINT);

impl ErrorModeGuard {
    fn suppress_popups() -> Self {
        // SAFETY: SetErrorMode is a standard Win32 process-level API; guarded by PROCESS_LAUNCH_LOCK.
        let prev = unsafe {
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX)
        };
        Self(prev)
    }
}

impl Drop for ErrorModeGuard {
    fn drop(&mut self) {
        // SAFETY: Restoring exact previous error mode returned by SetErrorMode.
        unsafe {
            let _ = SetErrorMode(self.0);
        }
    }
}

fn exception_name(code: u32) -> &'static str {
    match code {
        EXCEPTION_ACCESS_VIOLATION => "EXCEPTION_ACCESS_VIOLATION",
        EXCEPTION_ILLEGAL_INSTRUCTION => "EXCEPTION_ILLEGAL_INSTRUCTION",
        0xC000_0025 => "EXCEPTION_NONCONTINUABLE_EXCEPTION",
        0xC000_0026 => "EXCEPTION_INVALID_DISPOSITION",
        STATUS_INVALID_IMAGE_FORMAT => "STATUS_INVALID_IMAGE_FORMAT",
        0xC000_008C => "EXCEPTION_ARRAY_BOUNDS_EXCEEDED",
        0xC000_008D => "EXCEPTION_FLT_DENORMAL_OPERAND",
        0xC000_008E => "EXCEPTION_FLT_DIVIDE_BY_ZERO",
        EXCEPTION_INT_DIVIDE_BY_ZERO => "EXCEPTION_INT_DIVIDE_BY_ZERO",
        0xC000_0095 => "EXCEPTION_INT_OVERFLOW",
        EXCEPTION_PRIV_INSTRUCTION => "EXCEPTION_PRIV_INSTRUCTION",
        EXCEPTION_STACK_OVERFLOW => "EXCEPTION_STACK_OVERFLOW",
        STATUS_DLL_NOT_FOUND => "STATUS_DLL_NOT_FOUND",
        STATUS_ENTRYPOINT_NOT_FOUND => "STATUS_ENTRYPOINT_NOT_FOUND",
        STATUS_HEAP_CORRUPTION => "STATUS_HEAP_CORRUPTION",
        STATUS_STACK_BUFFER_OVERRUN => "STATUS_STACK_BUFFER_OVERRUN",
        EXCEPTION_BREAKPOINT => "EXCEPTION_BREAKPOINT",
        0x8000_0004 => "EXCEPTION_SINGLE_STEP",
        CPP_EH_EXCEPTION => "CPP_EH_EXCEPTION",
        _ => "UNKNOWN_EXCEPTION",
    }
}

fn is_fatal_first_chance(code: u32) -> bool {
    matches!(
        code,
        STATUS_STACK_BUFFER_OVERRUN
            | STATUS_HEAP_CORRUPTION
            | STATUS_DLL_NOT_FOUND
            | STATUS_ENTRYPOINT_NOT_FOUND
            | STATUS_INVALID_IMAGE_FORMAT
    )
}

fn quote_win32_arg(arg: &str) -> String {
    let needs_quotes = arg.is_empty()
        || arg
            .bytes()
            .any(|b| b == b' ' || b == b'\t' || b == b'"' || b == b'\n' || b == b'\r');
    if !needs_quotes {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn build_command_line(exe: &Path, args: &[String]) -> Vec<u16> {
    let mut cmd = quote_win32_arg(&exe.to_string_lossy());
    for arg in args {
        cmd.push(' ');
        cmd.push_str(&quote_win32_arg(arg));
    }
    to_wide_null(&cmd)
}

fn build_environment_block(allow_audio: bool, overrides: &BTreeMap<String, String>) -> Vec<u16> {
    let mut map: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (k, v) in std::env::vars_os() {
        let ks = k.to_string_lossy().into_owned();
        let vs = v.to_string_lossy().into_owned();
        map.insert(ks.to_ascii_uppercase(), (ks, vs));
    }
    if !allow_audio {
        for (k, v) in [
            ("SDL_AUDIODRIVER", "dummy"),
            ("SDL_AUDIO_DRIVER", "dummy"),
            ("ALSOFT_DRIVERS", "null"),
            ("PULSE_SERVER", "none"),
        ] {
            map.insert(k.to_string(), (k.to_string(), v.to_string()));
        }
    }
    for (k, v) in overrides {
        map.insert(k.to_ascii_uppercase(), (k.clone(), v.clone()));
    }
    let mut block: Vec<u16> = Vec::new();
    for (_upper, (k, v)) in map {
        block.extend(k.encode_utf16());
        block.push(b'=' as u16);
        block.extend(v.encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

fn create_inheritable_pipe() -> Result<(OwnedHandle, OwnedHandle)> {
    let sa = SECURITY_ATTRIBUTES {
        n_length: std::mem::size_of::<SECURITY_ATTRIBUTES>() as DWORD,
        lp_security_descriptor: ptr::null_mut(),
        b_inherit_handle: TRUE,
    };
    let mut read_h: HANDLE = ptr::null_mut();
    let mut write_h: HANDLE = ptr::null_mut();
    // SAFETY: Valid pointers for CreatePipe.
    let ok = unsafe { CreatePipe(&mut read_h, &mut write_h, &sa, 0) };
    if ok == 0 {
        return Err(ProbeError::Win32 {
            api: "CreatePipe",
            code: unsafe { GetLastError() },
        });
    }
    let read_owned = OwnedHandle::new(read_h).ok_or(ProbeError::Win32 {
        api: "CreatePipe(read)",
        code: 0,
    })?;
    let write_owned = OwnedHandle::new(write_h).ok_or(ProbeError::Win32 {
        api: "CreatePipe(write)",
        code: 0,
    })?;
    // Ensure parent read end is NOT inherited by the child process.
    // SAFETY: read_owned is a valid pipe handle.
    let ok = unsafe { SetHandleInformation(read_owned.raw(), HANDLE_FLAG_INHERIT, 0) };
    if ok == 0 {
        return Err(ProbeError::Win32 {
            api: "SetHandleInformation",
            code: unsafe { GetLastError() },
        });
    }
    Ok((read_owned, write_owned))
}

fn open_nul_stdin() -> Option<OwnedHandle> {
    let sa = SECURITY_ATTRIBUTES {
        n_length: std::mem::size_of::<SECURITY_ATTRIBUTES>() as DWORD,
        lp_security_descriptor: ptr::null_mut(),
        b_inherit_handle: TRUE,
    };
    let nul = to_wide_null("NUL");
    // SAFETY: Opening Windows NUL device read-only with inheritable handle.
    let h = unsafe {
        CreateFileW(
            nul.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &sa,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    OwnedHandle::new(h)
}

fn spawn_pipe_reader(handle: OwnedHandle) -> thread::JoinHandle<CapturedStream> {
    thread::spawn(move || {
        let mut head: Vec<u8> = Vec::new();
        let mut tail: Vec<u8> = Vec::new();
        let mut total_bytes: u64 = 0;
        let mut buf = [0u8; 4096];

        loop {
            let mut nread: DWORD = 0;
            // SAFETY: handle is owned exclusively by this thread; buf is valid writable memory.
            let ok = unsafe {
                ReadFile(
                    handle.raw(),
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len() as DWORD,
                    &mut nread,
                    ptr::null_mut(),
                )
            };
            if ok == 0 || nread == 0 {
                break;
            }
            let chunk = &buf[..nread as usize];
            total_bytes = total_bytes.saturating_add(chunk.len() as u64);

            if head.len() < HEAD_CAP {
                let take = (HEAD_CAP - head.len()).min(chunk.len());
                head.extend_from_slice(&chunk[..take]);
                if take < chunk.len() {
                    append_tail(&mut tail, &chunk[take..]);
                }
            } else {
                append_tail(&mut tail, chunk);
            }
        }

        let truncated = total_bytes > (HEAD_CAP + TAIL_CAP) as u64;
        let text = if truncated {
            format!(
                "{}\n...[truncated {} bytes]...\n{}",
                String::from_utf8_lossy(&head),
                total_bytes.saturating_sub((head.len() + tail.len()) as u64),
                String::from_utf8_lossy(&tail)
            )
        } else {
            let mut combined = head;
            combined.extend_from_slice(&tail);
            String::from_utf8_lossy(&combined).into_owned()
        };

        CapturedStream {
            total_bytes,
            truncated,
            text,
        }
    })
}

fn append_tail(tail: &mut Vec<u8>, chunk: &[u8]) {
    if chunk.len() >= TAIL_CAP {
        tail.clear();
        tail.extend_from_slice(&chunk[chunk.len() - TAIL_CAP..]);
    } else {
        let needed = tail.len() + chunk.len();
        if needed > TAIL_CAP {
            let drop_n = needed - TAIL_CAP;
            tail.drain(..drop_n);
        }
        tail.extend_from_slice(chunk);
    }
}

fn read_remote_bytes(h_process: HANDLE, addr: u64, len: usize) -> Option<Vec<u8>> {
    if addr == 0 || len == 0 {
        return None;
    }
    let mut buf = vec![0u8; len];
    let mut read_n: usize = 0;
    // SAFETY: buf has `len` writable bytes; ReadProcessMemory validates remote address safely.
    let ok = unsafe {
        ReadProcessMemory(
            h_process,
            addr as usize as *const c_void,
            buf.as_mut_ptr() as *mut c_void,
            len,
            &mut read_n,
        )
    };
    if ok == 0 || read_n == 0 {
        return None;
    }
    buf.truncate(read_n);
    Some(buf)
}

/// Captures up to 32 bytes around `fault_ip` (16 bytes before, 16 bytes at/after),
/// respecting page boundaries so unmapped adjacent guard pages never prevent reading the faulting instruction.
fn capture_code_bytes_around_ip(h_process: HANDLE, fault_ip: u64) -> (Option<String>, Option<usize>) {
    if fault_ip == 0 {
        return (None, None);
    }

    let before = if fault_ip >= 16 {
        if let Some(b) = read_remote_bytes(h_process, fault_ip - 16, 16) {
            b
        } else {
            let page_start = fault_ip & !0xFFF;
            let avail = (fault_ip - page_start).min(16) as usize;
            if avail > 0 {
                read_remote_bytes(h_process, fault_ip - avail as u64, avail).unwrap_or_default()
            } else {
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };

    let at_and_after = if let Some(b) = read_remote_bytes(h_process, fault_ip, 16) {
        b
    } else {
        let page_rem = (0x1000 - (fault_ip & 0xFFF)).min(16) as usize;
        if page_rem > 0 {
            read_remote_bytes(h_process, fault_ip, page_rem).unwrap_or_default()
        } else {
            Vec::new()
        }
    };

    if before.is_empty() && at_and_after.is_empty() {
        return (None, None);
    }

    let offset = before.len();
    let mut all = Vec::with_capacity(before.len() + at_and_after.len());
    all.extend_from_slice(&before);
    all.extend_from_slice(&at_and_after);

    let hex = all
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    (Some(hex), Some(offset))
}

/// Decodes an MSVC RTTI `TypeDescriptor::name` (e.g. `.?AVruntime_error@std@@` -> `std::runtime_error`).
/// Falls back to returning the original printable string for non-standard/primitive type names.
fn demangle_msvc_rtti_name(raw: &str) -> String {
    let trimmed = raw.trim_matches('\0').trim();
    if let Some(rest) = trimmed
        .strip_prefix(".?AV")
        .or_else(|| trimmed.strip_prefix(".?AU"))
        .or_else(|| trimmed.strip_prefix(".?AW"))
    {
        if let Some(body) = rest.strip_suffix("@@") {
            let parts: Vec<&str> = body.split('@').filter(|s| !s.is_empty()).collect();
            if !parts.is_empty() {
                return parts.into_iter().rev().collect::<Vec<_>>().join("::");
            }
        }
    }
    trimmed.to_string()
}

/// Safely walks MSVC C++ EH metadata (`0xE06D7363`):
/// `_s_ThrowInfo` -> `_s_CatchableTypeArray` -> `_s_CatchableType` -> `TypeDescriptor::name`.
/// Handles both x64 RVA-based (`exception_information[3]` image base) and x86 direct pointers.
fn decode_msvc_cpp_exception_with<F>(
    rec: &EXCEPTION_RECORD,
    is_wow64: bool,
    read_mem: F,
) -> Option<String>
where
    F: Fn(u64, usize) -> Option<Vec<u8>>,
{
    if rec.exception_code != CPP_EH_EXCEPTION || rec.number_parameters < 3 {
        return None;
    }
    let throw_info_addr = rec.exception_information[2] as u64;
    if throw_info_addr == 0 {
        return None;
    }

    let image_base = if !is_wow64 && rec.number_parameters >= 4 {
        rec.exception_information[3] as u64
    } else {
        0
    };
    let use_rva = !is_wow64 && image_base != 0;

    let resolve_ptr = |val: u32| -> Option<u64> {
        if val == 0 {
            return None;
        }
        if use_rva {
            image_base.checked_add(u64::from(val))
        } else {
            Some(u64::from(val))
        }
    };

    // _s_ThrowInfo (16 bytes): { attributes(0), pmfnUnwind(4), pForwardCompat(8), pCatchableTypeArray(12) }
    let ti_bytes = read_mem(throw_info_addr, 16)?;
    let cta_val = read_u32_le(&ti_bytes, 12)?;
    let cta_addr = resolve_ptr(cta_val)?;

    // _s_CatchableTypeArray: { nCatchableTypes(0), arrayOfCatchableTypes[0](4) }
    let cta_bytes = read_mem(cta_addr, 8)?;
    let n_types = read_u32_le(&cta_bytes, 0)? as i32;
    if n_types <= 0 || n_types > 128 {
        return None;
    }
    let first_ct_val = read_u32_le(&cta_bytes, 4)?;
    let ct_addr = resolve_ptr(first_ct_val)?;

    // _s_CatchableType: { properties(0), pType(4), ... }
    let ct_bytes = read_mem(ct_addr, 8)?;
    let td_val = read_u32_le(&ct_bytes, 4)?;
    let td_addr = resolve_ptr(td_val)?;

    // TypeDescriptor: { pVFTable (ptr), spare (ptr), char name[] }
    let name_offset: u64 = if is_wow64 { 8 } else { 16 };
    let name_addr = td_addr.checked_add(name_offset)?;
    let name_bytes = read_mem(name_addr, 256).or_else(|| {
        let page_rem = (0x1000 - (name_addr & 0xFFF)).min(256) as usize;
        if page_rem > 0 {
            read_mem(name_addr, page_rem)
        } else {
            None
        }
    })?;
    let nul_pos = name_bytes.iter().position(|&b| b == 0).unwrap_or(name_bytes.len());
    if nul_pos == 0 {
        return None;
    }
    let raw_name = std::str::from_utf8(&name_bytes[..nul_pos]).ok()?;
    if !raw_name.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
        return None;
    }
    let clean = demangle_msvc_rtti_name(raw_name);
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

fn decode_msvc_cpp_exception(
    h_process: HANDLE,
    rec: &EXCEPTION_RECORD,
    is_wow64: bool,
) -> Option<String> {
    decode_msvc_cpp_exception_with(rec, is_wow64, |addr, len| read_remote_bytes(h_process, addr, len))
}

fn path_from_file_handle(h_file: HANDLE) -> Option<String> {
    if h_file.is_null() || h_file == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut buf = vec![0u16; 1024];
    // SAFETY: h_file is a valid file handle from debug event; buf is writable UTF-16 buffer.
    let len = unsafe {
        GetFinalPathNameByHandleW(h_file, buf.as_mut_ptr(), buf.len() as DWORD, FILE_NAME_NORMALIZED)
    };
    if len == 0 {
        return None;
    }
    let len_usize = len as usize;
    if len_usize >= buf.len() {
        buf.resize(len_usize + 1, 0);
        let len2 = unsafe {
            GetFinalPathNameByHandleW(
                h_file,
                buf.as_mut_ptr(),
                buf.len() as DWORD,
                FILE_NAME_NORMALIZED,
            )
        };
        if len2 == 0 || len2 as usize >= buf.len() {
            return None;
        }
        let s = from_wide(&buf[..len2 as usize]);
        return Some(strip_verbatim_prefix(&s));
    }
    let s = from_wide(&buf[..len_usize]);
    Some(strip_verbatim_prefix(&s))
}

fn strip_verbatim_prefix(path: &str) -> String {
    if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = path.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        path.to_string()
    }
}

fn read_remote_image_name(
    h_process: HANDLE,
    lp_image_name: *mut c_void,
    f_unicode: WORD,
    is_wow64: bool,
) -> Option<String> {
    if lp_image_name.is_null() {
        return None;
    }
    let ptr_addr = lp_image_name as usize as u64;
    let str_ptr = if is_wow64 {
        let bytes = read_remote_bytes(h_process, ptr_addr, 4)?;
        if bytes.len() < 4 {
            return None;
        }
        u64::from(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    } else {
        let bytes = read_remote_bytes(h_process, ptr_addr, 8)?;
        if bytes.len() < 8 {
            return None;
        }
        u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ])
    };
    if str_ptr == 0 {
        return None;
    }
    let raw = read_remote_bytes(h_process, str_ptr, 520)?;
    if f_unicode != 0 {
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let s = from_wide(&units);
        if s.is_empty() { None } else { Some(s) }
    } else {
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        let s = String::from_utf8_lossy(&raw[..end]).into_owned();
        if s.is_empty() { None } else { Some(s) }
    }
}

fn read_remote_pe_layout(h_process: HANDLE, base: u64) -> (u32, Vec<(u64, u64)>) {
    let Some(hdr) = read_remote_bytes(h_process, base, 4096) else {
        return (0x1000, Vec::new());
    };
    if hdr.len() < 64 || &hdr[0..2] != b"MZ" {
        return (0x1000, Vec::new());
    }
    let Some(e_lfanew) = read_u32_le(&hdr, 0x3C).and_then(|v| usize::try_from(v).ok()) else {
        return (0x1000, Vec::new());
    };
    if hdr.get(e_lfanew..e_lfanew.saturating_add(4)) != Some(b"PE\0\0") {
        return (0x1000, Vec::new());
    }
    let coff_off = e_lfanew + 4;
    let num_sections = read_u16_le(&hdr, coff_off + 2).unwrap_or(0) as usize;
    let opt_size = read_u16_le(&hdr, coff_off + 16).unwrap_or(0) as usize;
    let opt_off = coff_off + 20;
    let size_of_image = read_u32_le(&hdr, opt_off + 56).unwrap_or(0x1000).max(0x1000);

    let mut exec_ranges = Vec::new();
    let sec_off = opt_off.saturating_add(opt_size);
    for i in 0..num_sections.min(128) {
        let off = sec_off.saturating_add(i * 40);
        if off + 40 > hdr.len() {
            break;
        }
        let vsize = read_u32_le(&hdr, off + 8).unwrap_or(0);
        let va = read_u32_le(&hdr, off + 12).unwrap_or(0);
        let rsize = read_u32_le(&hdr, off + 16).unwrap_or(0);
        let chars = read_u32_le(&hdr, off + 36).unwrap_or(0);
        if (chars & 0x2000_0020) != 0 {
            let span = u64::from(vsize.max(rsize));
            if span > 0 {
                let start = base.saturating_add(u64::from(va));
                exec_ranges.push((start, start.saturating_add(span)));
            }
        }
    }
    (size_of_image, exec_ranges)
}

fn basename_from_path(path: &str, fallback_base: u64) -> String {
    PathBuf::from(path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("mod_0x{fallback_base:x}"))
}

fn find_module(modules: &[LoadedModule], addr: u64) -> Option<&LoadedModule> {
    modules.iter().find(|m| m.contains(addr))
}

fn is_exec_addr(modules: &[LoadedModule], addr: u64) -> bool {
    modules.iter().any(|m| m.contains_exec(addr))
}

fn capture_thread_context(
    h_thread: HANDLE,
    is_wow64: bool,
) -> Option<(u64, u64, u64, BTreeMap<String, String>, CapturedContext)> {
    let mut regs = BTreeMap::new();
    if is_wow64 {
        let mut ctx = WOW64_CONTEXT::default();
        ctx.context_flags = WOW64_CONTEXT_FULL;
        if !wow64_get_thread_context(h_thread, &mut ctx) {
            return None;
        }
        regs.insert("eip".into(), format!("0x{:08x}", ctx.eip));
        regs.insert("esp".into(), format!("0x{:08x}", ctx.esp));
        regs.insert("ebp".into(), format!("0x{:08x}", ctx.ebp));
        regs.insert("eax".into(), format!("0x{:08x}", ctx.eax));
        regs.insert("ebx".into(), format!("0x{:08x}", ctx.ebx));
        regs.insert("ecx".into(), format!("0x{:08x}", ctx.ecx));
        regs.insert("edx".into(), format!("0x{:08x}", ctx.edx));
        regs.insert("esi".into(), format!("0x{:08x}", ctx.esi));
        regs.insert("edi".into(), format!("0x{:08x}", ctx.edi));
        regs.insert("eflags".into(), format!("0x{:08x}", ctx.eflags));
        Some((
            u64::from(ctx.eip),
            u64::from(ctx.esp),
            u64::from(ctx.ebp),
            regs,
            CapturedContext::Wow64(ctx),
        ))
    } else {
        let mut ctx = CONTEXT::default();
        ctx.context_flags = CONTEXT_FULL;
        // SAFETY: CONTEXT is #[repr(C, align(16))] and 1232 bytes; h_thread is a valid thread handle.
        let ok = unsafe { GetThreadContext(h_thread, &mut ctx) };
        if ok == 0 {
            return None;
        }
        regs.insert("rip".into(), format!("0x{:016x}", ctx.rip));
        regs.insert("rsp".into(), format!("0x{:016x}", ctx.rsp));
        regs.insert("rbp".into(), format!("0x{:016x}", ctx.rbp));
        regs.insert("rax".into(), format!("0x{:016x}", ctx.rax));
        regs.insert("rbx".into(), format!("0x{:016x}", ctx.rbx));
        regs.insert("rcx".into(), format!("0x{:016x}", ctx.rcx));
        regs.insert("rdx".into(), format!("0x{:016x}", ctx.rdx));
        regs.insert("rsi".into(), format!("0x{:016x}", ctx.rsi));
        regs.insert("rdi".into(), format!("0x{:016x}", ctx.rdi));
        regs.insert("r8".into(), format!("0x{:016x}", ctx.r8));
        regs.insert("r9".into(), format!("0x{:016x}", ctx.r9));
        regs.insert("r10".into(), format!("0x{:016x}", ctx.r10));
        regs.insert("r11".into(), format!("0x{:016x}", ctx.r11));
        regs.insert("r12".into(), format!("0x{:016x}", ctx.r12));
        regs.insert("r13".into(), format!("0x{:016x}", ctx.r13));
        regs.insert("r14".into(), format!("0x{:016x}", ctx.r14));
        regs.insert("r15".into(), format!("0x{:016x}", ctx.r15));
        regs.insert("eflags".into(), format!("0x{:08x}", ctx.eflags));
        Some((ctx.rip, ctx.rsp, ctx.rbp, regs, CapturedContext::X64(ctx)))
    }
}

fn format_symbol(dbghelp: Option<&DbgHelpExtSession>, addr: u64) -> Option<String> {
    dbghelp?.symbol_from_addr(addr).map(|(name, disp)| {
        if disp == 0 {
            name
        } else {
            format!("{name}+0x{disp:x}")
        }
    })
}

fn resolve_line(dbghelp: Option<&DbgHelpExtSession>, addr: u64, fallback_addr: u64) -> (Option<String>, Option<u32>) {
    let Some(dh) = dbghelp else {
        return (None, None);
    };
    if let Some((f, l)) = dh.line_from_addr(addr) {
        return (Some(f), Some(l));
    }
    if fallback_addr != addr {
        if let Some((f, l)) = dh.line_from_addr(fallback_addr) {
            return (Some(f), Some(l));
        }
    }
    (None, None)
}

fn make_frame_with_line_addr(
    addr: u64,
    line_addr: u64,
    modules: &[LoadedModule],
    dbghelp: Option<&DbgHelpExtSession>,
) -> StackFrame {
    let (source_file, source_line) = resolve_line(dbghelp, line_addr, addr);
    StackFrame {
        ip: format!("0x{addr:016x}"),
        module_offset: find_module(modules, addr).map(|m| m.format_offset(addr)),
        symbol: format_symbol(dbghelp, addr),
        source_file,
        source_line,
    }
}

fn make_frame(
    addr: u64,
    modules: &[LoadedModule],
    dbghelp: Option<&DbgHelpExtSession>,
) -> StackFrame {
    make_frame_with_line_addr(addr, addr, modules, dbghelp)
}

fn init_dbghelp(h_process: HANDLE, modules: &[LoadedModule]) -> Option<DbgHelpExtSession> {
    // Include parent directories of non-system loaded modules so PDBs next to the target EXE/DLLs resolve automatically.
    let mut dirs: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for m in modules {
        if m.path.is_empty() || is_windows_system_path(&m.path) {
            continue;
        }
        if let Some(parent) = Path::new(&m.path).parent() {
            let p_str = parent.to_string_lossy().into_owned();
            if !p_str.is_empty() && seen.insert(p_str.to_ascii_lowercase()) {
                dirs.push(p_str);
            }
        }
    }
    let search_path = if dirs.is_empty() {
        None
    } else {
        Some(dirs.join(";"))
    };
    let session = DbgHelpExtSession::try_new(h_process, search_path.as_deref())?;
    for m in modules {
        if !m.path.is_empty() {
            session.load_module(&m.path, m.base, m.size);
        }
    }
    Some(session)
}

fn build_backtrace(
    h_process: HANDLE,
    h_thread: HANDLE,
    ip: u64,
    sp: u64,
    bp: u64,
    is_wow64: bool,
    captured: &CapturedContext,
    modules: &[LoadedModule],
    dbghelp: Option<&DbgHelpExtSession>,
) -> Vec<StackFrame> {
    // 1. Primary unwinder: real DbgHelp StackWalk64 (x64 & WOW64 x86).
    let mut frames = if let Some(dh) = dbghelp {
        dh.walk_stack(h_thread, captured, modules)
    } else {
        Vec::new()
    };

    if frames.len() >= 2 {
        return frames;
    }

    // 2. Fallback: only used when StackWalk64 is unavailable or yields <2 frames.
    let mut seen_ips: HashSet<u64> = HashSet::new();
    for f in &frames {
        if let Some(hex) = f.ip.strip_prefix("0x") {
            if let Ok(v) = u64::from_str_radix(hex, 16) {
                seen_ips.insert(v);
            }
        }
    }

    if ip != 0 && seen_ips.insert(ip) {
        frames.insert(0, make_frame(ip, modules, dbghelp));
    }

    let word_size = if is_wow64 { 4usize } else { 8usize };

    // Frame-pointer chain walk
    let mut cur_bp = bp;
    for _ in 0..MAX_STACK_FRAMES {
        if frames.len() >= MAX_STACK_FRAMES || cur_bp == 0 || cur_bp < sp {
            break;
        }
        let Some(pair) = read_remote_bytes(h_process, cur_bp, word_size * 2) else {
            break;
        };
        if pair.len() < word_size * 2 {
            break;
        }
        let (next_bp, ret_addr) = if is_wow64 {
            (
                u64::from(u32::from_le_bytes([pair[0], pair[1], pair[2], pair[3]])),
                u64::from(u32::from_le_bytes([pair[4], pair[5], pair[6], pair[7]])),
            )
        } else {
            (
                u64::from_le_bytes([
                    pair[0], pair[1], pair[2], pair[3], pair[4], pair[5], pair[6], pair[7],
                ]),
                u64::from_le_bytes([
                    pair[8], pair[9], pair[10], pair[11], pair[12], pair[13], pair[14], pair[15],
                ]),
            )
        };
        if ret_addr != 0 && is_exec_addr(modules, ret_addr) && seen_ips.insert(ret_addr) {
            frames.push(make_frame_with_line_addr(
                ret_addr,
                ret_addr.saturating_sub(1),
                modules,
                dbghelp,
            ));
        }
        if next_bp <= cur_bp || next_bp.saturating_sub(cur_bp) > 0x10_0000 {
            break;
        }
        cur_bp = next_bp;
    }

    // Stack scan fallback for frame-pointer-omitted x64/x86 frames
    if frames.len() < MAX_STACK_FRAMES && sp != 0 {
        let mut cursor = sp;
        let scan_end = sp.saturating_add(4096);
        while cursor < scan_end && frames.len() < MAX_STACK_FRAMES {
            let chunk_len = ((scan_end - cursor) as usize).min(512);
            let Some(chunk) = read_remote_bytes(h_process, cursor, chunk_len) else {
                break;
            };
            for slot in chunk.chunks_exact(word_size) {
                if frames.len() >= MAX_STACK_FRAMES {
                    break;
                }
                let cand = if is_wow64 {
                    u64::from(u32::from_le_bytes([slot[0], slot[1], slot[2], slot[3]]))
                } else {
                    u64::from_le_bytes([
                        slot[0], slot[1], slot[2], slot[3], slot[4], slot[5], slot[6], slot[7],
                    ])
                };
                if cand != 0 && is_exec_addr(modules, cand) && seen_ips.insert(cand) {
                    frames.push(make_frame_with_line_addr(
                        cand,
                        cand.saturating_sub(1),
                        modules,
                        dbghelp,
                    ));
                }
            }
            if chunk.len() < chunk_len {
                break;
            }
            cursor = cursor.saturating_add(chunk.len() as u64);
        }
    }

    frames
}

fn sample_process_telemetry(
    proc_handle: HANDLE,
    job_handle: Option<HANDLE>,
    telemetry: &mut ProcessTelemetry,
) {
    let mut create_ft = FILETIME::default();
    let mut exit_ft = FILETIME::default();
    let mut kernel_ft = FILETIME::default();
    let mut user_ft = FILETIME::default();
    // SAFETY: proc_handle is a valid process handle; FILETIME structs are POD.
    if unsafe {
        GetProcessTimes(
            proc_handle,
            &mut create_ft,
            &mut exit_ft,
            &mut kernel_ft,
            &mut user_ft,
        )
    } != 0
    {
        telemetry.cpu_kernel_ms = telemetry.cpu_kernel_ms.max(kernel_ft.to_ms());
        telemetry.cpu_user_ms = telemetry.cpu_user_ms.max(user_ft.to_ms());
    }

    let mut handles: DWORD = 0;
    // SAFETY: proc_handle is a valid process handle.
    if unsafe { GetProcessHandleCount(proc_handle, &mut handles) } != 0 {
        telemetry.handle_count = telemetry.handle_count.max(handles);
    }

    // SAFETY: GetGuiResources safely returns 0 if process has no GUI objects or has exited.
    let gdi = unsafe { GetGuiResources(proc_handle, GR_GDIOBJECTS) };
    let user = unsafe { GetGuiResources(proc_handle, GR_USEROBJECTS) };
    telemetry.gdi_objects = telemetry.gdi_objects.max(gdi);
    telemetry.user_objects = telemetry.user_objects.max(user);

    // SAFETY: GetPriorityClass returns 0 on failure or the Win32 priority class mask.
    let prio = unsafe { GetPriorityClass(proc_handle) };
    if prio != 0 {
        telemetry.priority_class = Some(prio);
    }

    if let Some(h_job) = job_handle {
        let mut ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        let mut ret_len: DWORD = 0;
        // SAFETY: h_job is a valid Job Object handle; ext matches JOBOBJECT_EXTENDED_LIMIT_INFORMATION.
        let ok = unsafe {
            QueryInformationJobObject(
                h_job,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                &mut ext as *mut _ as *mut c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as DWORD,
                &mut ret_len,
            )
        };
        if ok != 0 {
            let peak = (ext.peak_job_memory_used.max(ext.peak_process_memory_used)) as u64;
            telemetry.peak_memory_bytes = telemetry.peak_memory_bytes.max(peak);
        }
    }
}

fn find_primary_pid_window(pid: u32) -> Option<(HWND, window::WindowInfo)> {
    let matched = window::find_matching_windows(None, Some(pid), None, None, Some(true)).ok()?;
    matched
        .iter()
        .find(|(_, info)| info.visible && info.rect[2] > 0 && info.rect[3] > 0)
        .or_else(|| {
            matched
                .iter()
                .find(|(_, info)| info.rect[2] > 0 && info.rect[3] > 0)
        })
        .cloned()
}

fn is_windows_system_path(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let norm = path.replace('/', "\\").to_ascii_lowercase();
    let sys_root = std::env::var("SystemRoot")
        .unwrap_or_else(|_| r"C:\Windows".to_string())
        .replace('/', "\\")
        .to_ascii_lowercase();
    let prefix = if sys_root.ends_with('\\') {
        sys_root
    } else {
        format!("{sys_root}\\")
    };
    norm.starts_with(&prefix) || norm.starts_with(r"c:\windows\")
}

fn collect_local_modules(modules: &[LoadedModule], main_exe: &Path) -> Vec<String> {
    let main_exe_norm = main_exe
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    let main_exe_name = main_exe
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for m in modules {
        if m.path.is_empty() || is_windows_system_path(&m.path) {
            continue;
        }
        let path_norm = m.path.replace('/', "\\").to_ascii_lowercase();
        let name_lower = m.name.to_ascii_lowercase();
        if path_norm == main_exe_norm
            || (name_lower == main_exe_name && name_lower.ends_with(".exe"))
        {
            continue;
        }
        if seen.insert(name_lower) {
            out.push(m.name.clone());
        }
    }
    out
}

fn evaluate_expectations(
    expect: &RunExpectations,
    status: &str,
    exit_code: Option<u32>,
    crash_report: Option<&CrashReport>,
    stdout: &CapturedStream,
    stderr: &CapturedStream,
    loaded_modules: &[LoadedModule],
    smoke_capture: Option<&CaptureInfo>,
    telemetry: &ProcessTelemetry,
) -> AssertionReport {
    let mut checks_run = 0usize;
    let mut failures = Vec::new();

    if let Some(expected_code) = expect.exit_code {
        checks_run += 1;
        if status != "exited" || exit_code != Some(expected_code) {
            failures.push(format!(
                "exit_code mismatch: expected {expected_code}, got {exit_code:?} (status={status})"
            ));
        }
    }

    if expect.no_crash {
        checks_run += 1;
        if status == "crashed" || crash_report.is_some() {
            let desc = crash_report
                .map(|c| format!("{} ({})", c.exception_name, c.exception_code))
                .unwrap_or_else(|| "crashed".to_string());
            failures.push(format!("expected no crash, but process crashed: {desc}"));
        }
    }

    for needle in &expect.stdout_contains {
        checks_run += 1;
        if !stdout.text.contains(needle.as_str()) {
            failures.push(format!("stdout missing expected substring '{needle}'"));
        }
    }

    if expect.stderr_empty {
        checks_run += 1;
        if !stderr.text.trim().is_empty() {
            failures.push(format!(
                "expected empty stderr, got {} bytes",
                stderr.total_bytes
            ));
        }
    }

    for expected_mod in &expect.module_loaded {
        checks_run += 1;
        let target_lower = expected_mod.to_ascii_lowercase();
        let target_with_dll = if target_lower.ends_with(".dll") {
            target_lower.clone()
        } else {
            format!("{target_lower}.dll")
        };
        let found = loaded_modules.iter().any(|m| {
            let n = m.name.to_ascii_lowercase();
            n == target_lower || n == target_with_dll
        });
        if !found {
            failures.push(format!(
                "expected module '{expected_mod}' was not loaded by target process"
            ));
        }
    }

    if expect.window_not_blank {
        checks_run += 1;
        match smoke_capture {
            Some(cap) if !cap.blank_or_solid && cap.width > 0 && cap.height > 0 => {}
            Some(cap) => {
                failures.push(format!(
                    "window_not_blank failed: captured {}x{} frame was blank/solid (mean_luma={}, std_luma={})",
                    cap.width, cap.height, cap.mean_luma, cap.std_luma
                ));
            }
            None => {
                failures.push(
                    "window_not_blank failed: no target window was captured during smoke run"
                        .to_string(),
                );
            }
        }
    }

    if expect.no_letterbox {
        checks_run += 1;
        match smoke_capture.and_then(|c| c.metrics.as_ref()) {
            Some(m) if !m.letterbox.has_letterbox => {}
            Some(m) => {
                failures.push(format!(
                    "no_letterbox failed: detected letterbox bars top={}px bottom={}px",
                    m.letterbox.top_px, m.letterbox.bottom_px
                ));
            }
            None => {
                failures.push(
                    "no_letterbox failed: no target window metrics were captured during smoke run"
                        .to_string(),
                );
            }
        }
    }

    if expect.no_pillarbox {
        checks_run += 1;
        match smoke_capture.and_then(|c| c.metrics.as_ref()) {
            Some(m) if !m.letterbox.has_pillarbox => {}
            Some(m) => {
                failures.push(format!(
                    "no_pillarbox failed: detected pillarbox bars left={}px right={}px",
                    m.letterbox.left_px, m.letterbox.right_px
                ));
            }
            None => {
                failures.push(
                    "no_pillarbox failed: no target window metrics were captured during smoke run"
                        .to_string(),
                );
            }
        }
    }

    if expect.not_frozen {
        checks_run += 1;
        match smoke_capture.and_then(|c| c.motion.as_ref()) {
            Some(motion) if !motion.is_frozen => {}
            Some(motion) => {
                failures.push(format!(
                    "not_frozen failed: window frame remained frozen (changed_pixel_ratio={}, mean_abs_delta={})",
                    motion.changed_pixel_ratio, motion.mean_abs_delta
                ));
            }
            None => {
                failures.push(
                    "not_frozen failed: no motion capture was recorded during smoke run"
                        .to_string(),
                );
            }
        }
    }

    if let Some(max_ratio) = expect.max_golden_diff_ratio {
        checks_run += 1;
        match smoke_capture.and_then(|c| c.golden_diff.as_ref()) {
            Some(gd) if !gd.dimension_mismatch && gd.changed_pixel_ratio <= max_ratio => {}
            Some(gd) if gd.dimension_mismatch => {
                failures.push(format!(
                    "max_golden_diff_ratio failed: dimension mismatch actual {:?} vs golden {:?}",
                    gd.actual_size, gd.golden_size
                ));
            }
            Some(gd) => {
                failures.push(format!(
                    "max_golden_diff_ratio failed: changed_pixel_ratio {} exceeded max {}",
                    gd.changed_pixel_ratio, max_ratio
                ));
            }
            None => {
                failures.push(
                    "max_golden_diff_ratio failed: no golden_diff was recorded (set compare_with_png)"
                        .to_string(),
                );
            }
        }
    }

    if let Some(max_mb) = expect.max_peak_mb {
        checks_run += 1;
        let limit_bytes = max_mb.saturating_mul(1024 * 1024);
        if telemetry.peak_memory_bytes > limit_bytes {
            let actual_mb = telemetry.peak_memory_bytes as f64 / (1024.0 * 1024.0);
            failures.push(format!(
                "peak memory {actual_mb:.2} MB exceeded max_peak_mb {max_mb} MB"
            ));
        }
    }

    AssertionReport {
        passed: failures.is_empty(),
        checks_run,
        failures,
    }
}

fn parse_hex_u64(s: &str) -> Option<u64> {
    let trimmed = s.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    u64::from_str_radix(hex, 16).ok()
}

fn build_run_triage(
    status: &str,
    exit_code: Option<u32>,
    crash_report: Option<&CrashReport>,
    hang_threads: &[HangThreadSnapshot],
    first_chance_counts: &BTreeMap<String, u32>,
    preflight_anomalies: &[PeAnomaly],
    local_modules_loaded: Vec<String>,
    assertions: Option<&AssertionReport>,
    telemetry: &ProcessTelemetry,
) -> RunTriage {
    let mut hints: Vec<String> = Vec::new();
    let code_u32 = crash_report
        .and_then(|c| parse_hex_u64(&c.exception_code).map(|v| v as u32))
        .or(exit_code);

    let (verdict, category) = if matches!(
        code_u32,
        Some(STATUS_DLL_NOT_FOUND | STATUS_INVALID_IMAGE_FORMAT | STATUS_ENTRYPOINT_NOT_FOUND)
    ) && (status == "crashed" || exit_code.unwrap_or(0) != 0)
    {
        match code_u32.unwrap() {
            STATUS_DLL_NOT_FOUND => {
                hints.push("Missing DLL at load time (0xC0000135); check preflight_anomalies or run probe_binary.".into());
                ("loader_error", "LOADER_MISSING_DLL")
            }
            STATUS_INVALID_IMAGE_FORMAT => {
                hints.push("Architecture mismatch or corrupt DLL (0xC000007B); ensure x86/x64 DLLs match target arch.".into());
                ("loader_error", "LOADER_ARCH_MISMATCH")
            }
            _ => {
                hints.push("Missing imported export (0xC0000139); verify proxy DLL export table and forwarders.".into());
                ("loader_error", "LOADER_MISSING_EXPORT")
            }
        }
    } else if status == "crashed" {
        let cat = match code_u32 {
            Some(EXCEPTION_ACCESS_VIOLATION) => {
                if let Some(av) = crash_report.and_then(|c| c.access_violation.as_ref()) {
                    let target = parse_hex_u64(&av.target_address).unwrap_or(u64::MAX);
                    if target < 0x10000 {
                        if av.operation == "write" {
                            hints.push(format!(
                                "Null/near-null pointer write to {} at {}.",
                                av.target_address,
                                crash_report
                                    .and_then(|c| c.fault_module.as_deref())
                                    .unwrap_or("unknown")
                            ));
                            "NULL_DEREF_WRITE"
                        } else if av.operation == "read" {
                            hints.push(format!(
                                "Null/near-null pointer read from {} at {}.",
                                av.target_address,
                                crash_report
                                    .and_then(|c| c.fault_module.as_deref())
                                    .unwrap_or("unknown")
                            ));
                            "NULL_DEREF_READ"
                        } else {
                            "ACCESS_VIOLATION"
                        }
                    } else {
                        hints.push(format!(
                            "Invalid memory {} at {} from {}.",
                            av.operation,
                            av.target_address,
                            crash_report
                                .and_then(|c| c.fault_module.as_deref())
                                .unwrap_or("unknown")
                        ));
                        "ACCESS_VIOLATION"
                    }
                } else {
                    "ACCESS_VIOLATION"
                }
            }
            Some(EXCEPTION_STACK_OVERFLOW) => {
                hints.push("Stack overflow (0xC00000FD); check recursive call loop or oversized stack allocation in stack_frames.".into());
                "STACK_OVERFLOW"
            }
            Some(STATUS_HEAP_CORRUPTION) => {
                hints.push("Windows heap corruption (0xC0000374); check double-free, buffer overrun, or mismatched CRT allocators.".into());
                "HEAP_CORRUPTION"
            }
            Some(STATUS_STACK_BUFFER_OVERRUN) => {
                hints.push("Security cookie / fastfail (0xC0000409); check stack buffer overwrite or abort()/std::terminate.".into());
                "STACK_BUFFER_OVERRUN"
            }
            Some(EXCEPTION_ILLEGAL_INSTRUCTION | EXCEPTION_PRIV_INSTRUCTION) => {
                hints.push("Illegal/privileged instruction; inspect code_bytes_around_ip for unsupported AVX/SIMD or bad jump target.".into());
                "ILLEGAL_INSTRUCTION"
            }
            Some(CPP_EH_EXCEPTION) => {
                if let Some(ty) = crash_report.and_then(|c| c.cpp_exception_type.as_deref()) {
                    hints.push(format!("Unhandled MSVC C++ exception of type '{ty}'."));
                } else {
                    hints.push("Unhandled MSVC C++ exception (0xE06D7363); check stack_frames for throw site.".into());
                }
                "CPP_UNHANDLED_EXCEPTION"
            }
            Some(EXCEPTION_INT_DIVIDE_BY_ZERO) => {
                hints.push("Integer divide by zero (0xC0000094) at fault_module.".into());
                "DIVIDE_BY_ZERO"
            }
            _ => "CRASH",
        };
        if let Some(top) = crash_report.and_then(|c| c.stack_frames.first()) {
            if let (Some(sf), Some(sl)) = (&top.source_file, top.source_line) {
                hints.push(format!("Fault source location: {sf}:{sl}."));
            }
        }
        ("crashed", cat)
    } else if status == "timed_out" {
        if let Some(main_thr) = hang_threads.iter().find(|t| t.is_main) {
            let loc = main_thr
                .symbol
                .as_deref()
                .or(main_thr.module_offset.as_deref())
                .unwrap_or(&main_thr.ip);
            hints.push(format!("Main thread blocked at {loc} when timeout elapsed."));
        }
        if telemetry.window_appeared_ms.is_some() {
            hints.push("Target created a window and stayed alive; set wait_for_window_ms + close_after_smoke for fast smoke exit.".into());
        }
        ("timed_out", "HANG_OR_DEADLOCK")
    } else if assertions.is_some_and(|a| !a.passed) {
        if let Some(first_fail) = assertions.and_then(|a| a.failures.first()) {
            hints.push(format!("Assertion failed: {first_fail}"));
        }
        ("assertion_failed", "ASSERTION_FAILED")
    } else if exit_code.unwrap_or(0) != 0 {
        hints.push(format!(
            "Process exited with non-zero code {}; check stdout/stderr/debug_strings.",
            exit_code.unwrap_or(0)
        ));
        ("nonzero_exit", "NONZERO_EXIT")
    } else {
        ("ok", "CLEAN")
    };

    let total_first_chance: u32 = first_chance_counts.values().copied().sum();
    if total_first_chance >= 50 {
        hints.push(format!(
            "Detected {total_first_chance} first-chance exceptions (exception storm can severely degrade frame pacing)."
        ));
    }

    if !preflight_anomalies.is_empty() && verdict != "loader_error" {
        hints.push(format!(
            "PE preflight flagged {} anomaly(s) (first: {} on {}).",
            preflight_anomalies.len(),
            preflight_anomalies[0].code,
            preflight_anomalies[0].dll_name
        ));
    }

    hints.truncate(MAX_TRIAGE_HINTS);

    RunTriage {
        verdict: verdict.to_string(),
        category: category.to_string(),
        local_modules_loaded,
        hints,
    }
}

fn drain_debug_events_briefly(main_pid: u32, max_ms: u64) {
    let deadline = Instant::now() + Duration::from_millis(max_ms);
    while Instant::now() < deadline {
        // SAFETY: DEBUG_EVENT is POD; zeroed before WaitForDebugEvent.
        let mut ev: DEBUG_EVENT = unsafe { std::mem::zeroed() };
        let got = unsafe { WaitForDebugEvent(&mut ev, 20) };
        if got == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_SEM_TIMEOUT {
                continue;
            }
            break;
        }
        unsafe {
            match ev.dw_debug_event_code {
                CREATE_PROCESS_DEBUG_EVENT => {
                    let _ = OwnedHandle::new(ev.u.create_process_info.h_file);
                }
                LOAD_DLL_DEBUG_EVENT => {
                    let _ = OwnedHandle::new(ev.u.load_dll.h_file);
                }
                _ => {}
            }
            let _ = ContinueDebugEvent(ev.dw_process_id, ev.dw_thread_id, DBG_CONTINUE);
        }
        if ev.dw_debug_event_code == EXIT_PROCESS_DEBUG_EVENT && ev.dw_process_id == main_pid {
            break;
        }
    }
}

fn snapshot_hang_threads(
    proc_handle: HANDLE,
    main_pid: u32,
    main_tid: u32,
    is_wow64: bool,
    threads: &BTreeMap<u32, (u32, HANDLE)>,
    main_mods: &[LoadedModule],
) -> Vec<HangThreadSnapshot> {
    let mut hang_threads = Vec::new();
    let dbghelp = init_dbghelp(proc_handle, main_mods);

    let mut target_tids: Vec<(u32, HANDLE, bool)> = Vec::new();
    if let Some(&(_, h_main)) = threads.get(&main_tid) {
        target_tids.push((main_tid, h_main, true));
    }
    for (&tid, &(pid, h_thr)) in threads {
        if target_tids.len() >= MAX_HANG_THREADS {
            break;
        }
        if pid == main_pid && tid != main_tid {
            target_tids.push((tid, h_thr, false));
        }
    }

    for (tid, h_thr, is_main) in target_tids {
        // SAFETY: h_thr is an active thread handle of the target process.
        let suspend_res = unsafe { SuspendThread(h_thr) };
        if suspend_res != u32::MAX {
            if let Some((ip, _sp, _bp, _regs, _ctx)) = capture_thread_context(h_thr, is_wow64) {
                let (source_file, source_line) = resolve_line(dbghelp.as_ref(), ip, ip);
                hang_threads.push(HangThreadSnapshot {
                    thread_id: tid,
                    is_main,
                    ip: format!("0x{ip:016x}"),
                    module_offset: find_module(main_mods, ip).map(|m| m.format_offset(ip)),
                    symbol: format_symbol(dbghelp.as_ref(), ip),
                    source_file,
                    source_line,
                });
            }
            unsafe {
                let _ = ResumeThread(h_thr);
            }
        }
    }
    drop(dbghelp);
    hang_threads
}

enum SmokeState {
    Passive,
    WaitingForWindow { deadline: Instant },
    DelayBeforeCapture { hwnd: HWND, ready_at: Instant },
    SettleAfterKeys { hwnd: HWND, ready_at: Instant },
    ClosingGracefully { deadline: Instant },
    Done,
}

/// Launches a Windows executable hidden, muted, and at below-normal priority under the Win32 Debug API,
/// capturing stdout/stderr, `OutputDebugStringA/W`, loaded modules, crash registers/StackWalk64 backtrace,
/// source lines, code bytes around IP, MSVC C++ exception types, runtime telemetry, and deterministic triage.
/// Runs on a dedicated OS thread so every invocation gets an isolated Win32 Debug Object.
pub fn run_probe(opts: &RunOptions) -> Result<RunReport> {
    let ext = RunOptionsEx::from(opts);
    run_probe_ex(&ext)
}

/// Extended headless smoke-testing & crash-triage runner supporting window detection, focusless
/// key injection, offscreen PNG capture, graceful `WM_CLOSE`, priority control, and assertions.
pub fn run_probe_ex(opts: &RunOptionsEx) -> Result<RunReport> {
    if !opts.exe.is_file() {
        return Err(ProbeError::NotFound(format!(
            "executable does not exist: {}",
            opts.exe.display()
        )));
    }
    if let Some(ref golden) = opts.compare_with_png {
        if !golden.is_file() {
            return Err(ProbeError::NotFound(format!(
                "compare_with_png file does not exist: {}",
                golden.display()
            )));
        }
    }
    let cloned = opts.clone();
    thread::spawn(move || run_probe_on_dedicated_thread(&cloned))
        .join()
        .map_err(|_| ProbeError::InvalidArg("debug worker thread panicked".into()))?
}

fn run_probe_on_dedicated_thread(opts: &RunOptionsEx) -> Result<RunReport> {
    let timeout_ms = opts.timeout_ms.clamp(100, 300_000);

    // Pre-flight PE/DLL check so disk-level MISSING_DLL / ARCH_MISMATCH anomalies are surfaced immediately.
    let preflight_anomalies = pe::inspect_binary(&BinaryInspectOptions {
        path: opts.exe.clone(),
        resolve_imports: true,
        extra_search_dirs: Vec::new(),
        compare_with: None,
        extract_strings: false,
    })
    .map(|r| r.anomalies)
    .unwrap_or_default();

    // Create Job Object with KILL_ON_JOB_CLOSE so child tree cannot leak on timeout/drop.
    // SAFETY: Standard Win32 CreateJobObjectW call.
    let job_raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    let job_handle = OwnedHandle::new(job_raw).ok_or_else(|| ProbeError::Win32 {
        api: "CreateJobObjectW",
        code: unsafe { GetLastError() },
    })?;
    let mut job_info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    job_info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: job_handle is valid and job_info size matches Win32 struct layout.
    let ok = unsafe {
        SetInformationJobObject(
            job_handle.raw(),
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            &job_info as *const _ as *const c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as DWORD,
        )
    };
    if ok == 0 {
        return Err(ProbeError::Win32 {
            api: "SetInformationJobObject",
            code: unsafe { GetLastError() },
        });
    }

    let app_wide = to_wide_null(&opts.exe.to_string_lossy());
    let mut cmd_wide = build_command_line(&opts.exe, &opts.args);
    let env_wide = build_environment_block(opts.allow_audio, &opts.env);
    let cwd_wide = opts
        .cwd
        .as_ref()
        .map(|p| to_wide_null(&p.to_string_lossy()));

    let debug_flag = if opts.debug_children {
        DEBUG_PROCESS
    } else {
        DEBUG_ONLY_THIS_PROCESS
    };
    let priority_flag = if opts.normal_priority {
        NORMAL_PRIORITY_CLASS
    } else {
        BELOW_NORMAL_PRIORITY_CLASS
    };
    let creation_flags = debug_flag
        | priority_flag
        | CREATE_NO_WINDOW
        | CREATE_UNICODE_ENVIRONMENT
        | CREATE_SUSPENDED;

    let started = Instant::now();
    // Create inheritable child pipes, launch process, and close parent-side inheritable handles
    // strictly inside PROCESS_LAUNCH_LOCK so concurrent probe_run calls never cross-inherit pipe write ends.
    let (stdout_read, stderr_read, pi) = {
        let _lock = PROCESS_LAUNCH_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (stdout_read, stdout_write) = create_inheritable_pipe()?;
        let (stderr_read, stderr_write) = create_inheritable_pipe()?;
        let stdin_nul = open_nul_stdin();

        let mut si = STARTUPINFOW::default();
        si.dw_flags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES;
        si.w_show_window = SW_HIDE;
        si.h_std_input = stdin_nul
            .as_ref()
            .map(OwnedHandle::raw)
            .unwrap_or(ptr::null_mut());
        si.h_std_output = stdout_write.raw();
        si.h_std_error = stderr_write.raw();

        let mut pi = PROCESS_INFORMATION::default();
        let _err_guard = ErrorModeGuard::suppress_popups();

        // SAFETY: All pointers reference valid NUL-terminated UTF-16 buffers and valid handles.
        let ok = unsafe {
            CreateProcessW(
                app_wide.as_ptr(),
                cmd_wide.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                TRUE,
                creation_flags,
                env_wide.as_ptr() as *const c_void,
                cwd_wide.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
                &si,
                &mut pi,
            )
        };
        // Drop child-side inheritable handles before releasing PROCESS_LAUNCH_LOCK.
        drop(stdout_write);
        drop(stderr_write);
        drop(stdin_nul);

        if ok == 0 {
            return Err(ProbeError::Win32 {
                api: "CreateProcessW",
                code: unsafe { GetLastError() },
            });
        }
        (stdout_read, stderr_read, pi)
    };

    let proc_handle = OwnedHandle::new(pi.h_process).ok_or(ProbeError::Win32 {
        api: "CreateProcessW(hProcess)",
        code: 0,
    })?;
    let main_thread_handle = OwnedHandle::new(pi.h_thread).ok_or(ProbeError::Win32 {
        api: "CreateProcessW(hThread)",
        code: 0,
    })?;

    let stdout_reader = spawn_pipe_reader(stdout_read);
    let stderr_reader = spawn_pipe_reader(stderr_read);

    // Assign suspended child to Job Object before resuming so zero children can escape.
    // SAFETY: Both handles are valid.
    unsafe {
        let _ = AssignProcessToJobObject(job_handle.raw(), proc_handle.raw());
    }

    let is_wow64 = is_wow64_process(proc_handle.raw());
    let arch = if is_wow64 { "x86" } else { "x64" }.to_string();

    let mut telemetry = ProcessTelemetry {
        peak_thread_count: 1,
        ..ProcessTelemetry::default()
    };
    sample_process_telemetry(proc_handle.raw(), Some(job_handle.raw()), &mut telemetry);

    // Resume main thread now that job assignment is in place.
    // SAFETY: main_thread_handle is the suspended primary thread of the newly spawned child.
    unsafe {
        let _ = ResumeThread(main_thread_handle.raw());
    }

    let main_pid = pi.dw_process_id;
    let main_tid = pi.dw_thread_id;

    let mut threads: BTreeMap<u32, (u32, HANDLE)> = BTreeMap::new();
    let mut processes: BTreeMap<u32, HANDLE> = BTreeMap::new();
    let mut process_is_wow64: HashMap<u32, bool> = HashMap::new();
    let mut modules_by_pid: HashMap<u32, Vec<LoadedModule>> = HashMap::new();
    processes.insert(main_pid, proc_handle.raw());
    process_is_wow64.insert(main_pid, is_wow64);
    modules_by_pid.insert(main_pid, Vec::new());
    threads.insert(main_tid, (main_pid, main_thread_handle.raw()));

    let mut debug_strings: Vec<String> = Vec::new();
    let mut seen_initial_bp: HashSet<u32> = HashSet::new();
    let mut seen_wow64_bp: HashSet<u32> = HashSet::new();
    let mut last_first_chance: Option<FirstChanceSummary> = None;
    let mut first_chance_counts: BTreeMap<String, u32> = BTreeMap::new();
    let mut crash_report: Option<CrashReport> = None;
    let mut hang_threads: Vec<HangThreadSnapshot> = Vec::new();
    let mut smoke_capture: Option<CaptureInfo> = None;
    let mut exit_code: Option<u32> = None;
    let mut status = "exited".to_string();

    let deadline = started + Duration::from_millis(timeout_ms);
    let mut job_handle_opt = Some(job_handle);

    let want_window_capture = opts.capture_png.is_some()
        || opts.compare_with_png.is_some()
        || opts.motion_check_ms.is_some()
        || opts.expect.as_ref().is_some_and(|e| {
            e.window_not_blank
                || e.no_letterbox
                || e.no_pillarbox
                || e.not_frozen
                || e.max_golden_diff_ratio.is_some()
        });
    let smoke_active = opts.wait_for_window_ms.is_some()
        || want_window_capture
        || !opts.smoke_keys.is_empty()
        || opts.close_after_smoke;

    let mut smoke_state = if smoke_active {
        let win_wait = opts.wait_for_window_ms.unwrap_or(timeout_ms).min(timeout_ms);
        SmokeState::WaitingForWindow {
            deadline: started + Duration::from_millis(win_wait),
        }
    } else {
        SmokeState::Passive
    };

    let mut last_window_poll: Option<Instant> = None;
    let mut last_audio_mute = started;
    let mut last_telemetry_sample = started;
    let mut window_detected = false;

    loop {
        let now = Instant::now();

        // Periodic telemetry sampling while alive
        if now.duration_since(last_telemetry_sample) >= Duration::from_millis(250) {
            last_telemetry_sample = now;
            sample_process_telemetry(
                proc_handle.raw(),
                job_handle_opt.as_ref().map(OwnedHandle::raw),
                &mut telemetry,
            );
        }

        // Periodic WASAPI per-PID silence enforcement every ~500ms while alive
        if !opts.allow_audio && now.duration_since(last_audio_mute) >= Duration::from_millis(500) {
            last_audio_mute = now;
            let pids: Vec<u32> = processes.keys().copied().collect();
            telemetry.audio_sessions_muted += audio_mute::mute_pids_audio_sessions(&pids);
        }

        // Passive or active target window detection + non-blocking smoke driver state machine
        if !window_detected
            && last_window_poll.is_none_or(|t| now.duration_since(t) >= Duration::from_millis(25))
        {
            last_window_poll = Some(now);
            if let Some((hwnd, info)) = find_primary_pid_window(main_pid) {
                window_detected = true;
                telemetry.window_appeared_ms = Some(started.elapsed().as_millis() as u64);
                telemetry.first_window_hwnd = Some(info.hwnd_hex.clone());
                sample_process_telemetry(
                    proc_handle.raw(),
                    job_handle_opt.as_ref().map(OwnedHandle::raw),
                    &mut telemetry,
                );
                if !opts.allow_audio {
                    let pids: Vec<u32> = processes.keys().copied().collect();
                    telemetry.audio_sessions_muted += audio_mute::mute_pids_audio_sessions(&pids);
                    last_audio_mute = now;
                }
                if matches!(smoke_state, SmokeState::WaitingForWindow { .. }) {
                    let delay = opts.capture_delay_ms.min(10_000);
                    smoke_state = SmokeState::DelayBeforeCapture {
                        hwnd,
                        ready_at: Instant::now() + Duration::from_millis(delay),
                    };
                }
            }
        }

        // Advance smoke state machine without ever blocking debug event pumping
        let mut force_graceful_timeout = false;
        match smoke_state {
            SmokeState::WaitingForWindow {
                deadline: win_deadline,
            } if now >= win_deadline => {
                smoke_state = SmokeState::Done;
            }
            SmokeState::DelayBeforeCapture { hwnd, ready_at } if now >= ready_at => {
                // Re-resolve if an initial splash window was replaced by the real main window.
                let active_hwnd = if unsafe { IsWindow(hwnd) } != 0 {
                    hwnd
                } else if let Some((new_hwnd, _)) = find_primary_pid_window(main_pid) {
                    new_hwnd
                } else {
                    hwnd
                };
                if !opts.smoke_keys.is_empty() && unsafe { IsWindow(active_hwnd) } != 0 {
                    for &vk in &opts.smoke_keys {
                        // SAFETY: Isolated PostMessageW to exact target HWND — zero focus theft.
                        unsafe {
                            let _ = PostMessageW(active_hwnd, WM_KEYDOWN, usize::from(vk), 0);
                            let _ = PostMessageW(
                                active_hwnd,
                                WM_KEYUP,
                                usize::from(vk),
                                0xC000_0001u32 as isize,
                            );
                        }
                    }
                    smoke_state = SmokeState::SettleAfterKeys {
                        hwnd: active_hwnd,
                        ready_at: Instant::now() + Duration::from_millis(40),
                    };
                } else {
                    smoke_state = SmokeState::SettleAfterKeys {
                        hwnd: active_hwnd,
                        ready_at: now,
                    };
                }
            }
            SmokeState::SettleAfterKeys { hwnd, ready_at } if now >= ready_at => {
                let active_hwnd = if unsafe { IsWindow(hwnd) } != 0 {
                    hwnd
                } else if let Some((new_hwnd, _)) = find_primary_pid_window(main_pid) {
                    new_hwnd
                } else {
                    hwnd
                };
                if want_window_capture && unsafe { IsWindow(active_hwnd) } != 0 {
                    let fresh_info = window::read_window_info(active_hwnd);
                    let effective_motion_ms = opts.motion_check_ms.or_else(|| {
                        opts.expect
                            .as_ref()
                            .and_then(|e| e.not_frozen.then_some(100))
                    });
                    let win_opts = WindowInspectOptionsEx {
                        client_only: opts.client_only,
                        compare_with_png: opts.compare_with_png.clone(),
                        diff_png: opts.diff_png.clone(),
                        diff_tolerance: opts.diff_tolerance,
                        motion_check_ms: effective_motion_ms,
                        ..WindowInspectOptionsEx::default()
                    };
                    if let Ok(cap) = window::capture_window_offscreen_ex(
                        active_hwnd,
                        &fresh_info,
                        opts.capture_png.as_deref(),
                        &win_opts,
                    ) {
                        smoke_capture = Some(cap);
                    }
                }
                if opts.close_after_smoke && unsafe { IsWindow(active_hwnd) } != 0 {
                    // SAFETY: Isolated focusless WM_CLOSE posted to target HWND.
                    unsafe {
                        let _ = PostMessageW(active_hwnd, WM_CLOSE, 0, 0);
                    }
                    let grace = opts.graceful_close_ms.clamp(50, 30_000);
                    smoke_state = SmokeState::ClosingGracefully {
                        deadline: Instant::now() + Duration::from_millis(grace),
                    };
                } else {
                    smoke_state = SmokeState::Done;
                }
            }
            SmokeState::ClosingGracefully {
                deadline: close_deadline,
            } if now >= close_deadline => {
                force_graceful_timeout = true;
            }
            _ => {}
        }

        if now >= deadline || force_graceful_timeout {
            status = "timed_out".to_string();
            sample_process_telemetry(
                proc_handle.raw(),
                job_handle_opt.as_ref().map(OwnedHandle::raw),
                &mut telemetry,
            );
            let main_mods = modules_by_pid
                .get(&main_pid)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            hang_threads = snapshot_hang_threads(
                proc_handle.raw(),
                main_pid,
                main_tid,
                is_wow64,
                &threads,
                main_mods,
            );

            // Terminate strictly the exact spawned process handle and drop Job Object before draining.
            unsafe {
                let _ = TerminateProcess(proc_handle.raw(), 124);
            }
            drop(job_handle_opt.take());
            drain_debug_events_briefly(main_pid, 300);
            break;
        }

        let wait_ms: DWORD = match smoke_state {
            SmokeState::Passive | SmokeState::Done => 50,
            _ => 20,
        };

        // SAFETY: DEBUG_EVENT is POD; zero-initialized before WaitForDebugEvent.
        let mut ev: DEBUG_EVENT = unsafe { std::mem::zeroed() };
        let got = unsafe { WaitForDebugEvent(&mut ev, wait_ms) };
        if got == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_SEM_TIMEOUT {
                continue;
            }
            // No more debuggee events; break cleanly.
            break;
        }

        let mut continue_status = DBG_CONTINUE;
        let mut should_break = false;

        match ev.dw_debug_event_code {
            CREATE_PROCESS_DEBUG_EVENT => {
                // SAFETY: Active union variant matches dw_debug_event_code.
                let info = unsafe { ev.u.create_process_info };
                let _file_guard = OwnedHandle::new(info.h_file);
                let ev_proc = if !info.h_process.is_null() {
                    processes.insert(ev.dw_process_id, info.h_process);
                    info.h_process
                } else {
                    processes
                        .get(&ev.dw_process_id)
                        .copied()
                        .unwrap_or(proc_handle.raw())
                };
                if !info.h_thread.is_null() {
                    threads.insert(ev.dw_thread_id, (ev.dw_process_id, info.h_thread));
                }
                let ev_wow64 = if ev.dw_process_id == main_pid {
                    is_wow64
                } else {
                    is_wow64_process(ev_proc)
                };
                process_is_wow64.insert(ev.dw_process_id, ev_wow64);

                let base = info.lp_base_of_image as usize as u64;
                let path = path_from_file_handle(info.h_file)
                    .or_else(|| {
                        read_remote_image_name(ev_proc, info.lp_image_name, info.f_unicode, ev_wow64)
                    })
                    .unwrap_or_else(|| {
                        if ev.dw_process_id == main_pid {
                            opts.exe.display().to_string()
                        } else {
                            String::new()
                        }
                    });
                let name = basename_from_path(&path, base);
                let (size, exec_ranges) = read_remote_pe_layout(ev_proc, base);
                let mods = modules_by_pid.entry(ev.dw_process_id).or_default();
                mods.retain(|m| m.base != base);
                mods.push(LoadedModule {
                    base,
                    size,
                    name,
                    path,
                    exec_ranges,
                });

                if ev.dw_process_id == main_pid {
                    let main_live = threads.values().filter(|&&(p, _)| p == main_pid).count();
                    telemetry.peak_thread_count = telemetry.peak_thread_count.max(main_live);
                    sample_process_telemetry(
                        proc_handle.raw(),
                        job_handle_opt.as_ref().map(OwnedHandle::raw),
                        &mut telemetry,
                    );
                }
            }
            CREATE_THREAD_DEBUG_EVENT => {
                let info = unsafe { ev.u.create_thread };
                if !info.h_thread.is_null() {
                    threads.insert(ev.dw_thread_id, (ev.dw_process_id, info.h_thread));
                    if ev.dw_process_id == main_pid {
                        let main_live = threads.values().filter(|&&(p, _)| p == main_pid).count();
                        telemetry.peak_thread_count = telemetry.peak_thread_count.max(main_live);
                    }
                }
            }
            EXIT_THREAD_DEBUG_EVENT => {
                threads.remove(&ev.dw_thread_id);
            }
            LOAD_DLL_DEBUG_EVENT => {
                let info = unsafe { ev.u.load_dll };
                let _file_guard = OwnedHandle::new(info.h_file);
                let ev_proc = processes
                    .get(&ev.dw_process_id)
                    .copied()
                    .unwrap_or(proc_handle.raw());
                let ev_wow64 = process_is_wow64
                    .get(&ev.dw_process_id)
                    .copied()
                    .unwrap_or(is_wow64);
                let base = info.lp_base_of_dll as usize as u64;
                let path = path_from_file_handle(info.h_file)
                    .or_else(|| {
                        read_remote_image_name(ev_proc, info.lp_image_name, info.f_unicode, ev_wow64)
                    })
                    .unwrap_or_default();
                let name = basename_from_path(&path, base);
                let (size, exec_ranges) = read_remote_pe_layout(ev_proc, base);
                let mods = modules_by_pid.entry(ev.dw_process_id).or_default();
                mods.retain(|m| m.base != base);
                mods.push(LoadedModule {
                    base,
                    size,
                    name,
                    path,
                    exec_ranges,
                });
            }
            UNLOAD_DLL_DEBUG_EVENT => {
                let info = unsafe { ev.u.unload_dll };
                if let Some(mods) = modules_by_pid.get_mut(&ev.dw_process_id) {
                    let base = info.lp_base_of_dll as usize as u64;
                    mods.retain(|m| m.base != base);
                }
            }
            OUTPUT_DEBUG_STRING_EVENT => {
                if debug_strings.len() < MAX_DEBUG_STRINGS {
                    let info = unsafe { ev.u.debug_string };
                    let target_proc = processes
                        .get(&ev.dw_process_id)
                        .copied()
                        .unwrap_or(proc_handle.raw());
                    let data_addr = info.lp_debug_string_data as usize as u64;
                    let char_len = (info.n_debug_string_length as usize).min(4096);
                    if data_addr != 0 && char_len > 0 {
                        let byte_len = if info.f_unicode != 0 {
                            char_len * 2
                        } else {
                            char_len
                        };
                        if let Some(raw) = read_remote_bytes(target_proc, data_addr, byte_len) {
                            let s = if info.f_unicode != 0 {
                                let units: Vec<u16> = raw
                                    .chunks_exact(2)
                                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                                    .collect();
                                from_wide(&units)
                            } else {
                                let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                                String::from_utf8_lossy(&raw[..end]).into_owned()
                            };
                            let trimmed = s.trim_end_matches(['\0', '\r', '\n']).to_string();
                            if !trimmed.is_empty() {
                                debug_strings.push(trimmed);
                            }
                        }
                    }
                }
            }
            EXCEPTION_DEBUG_EVENT => {
                let exc = unsafe { ev.u.exception };
                let rec = exc.exception_record;
                let code = rec.exception_code;
                let first_chance = exc.dw_first_chance != 0;
                let fault_addr = rec.exception_address as usize as u64;
                let ev_wow64 = process_is_wow64
                    .get(&ev.dw_process_id)
                    .copied()
                    .unwrap_or(is_wow64);
                let ev_mods = modules_by_pid
                    .get(&ev.dw_process_id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);

                if code == EXCEPTION_BREAKPOINT && seen_initial_bp.insert(ev.dw_process_id) {
                    continue_status = DBG_CONTINUE;
                } else if code == STATUS_WX86_BREAKPOINT
                    && ev_wow64
                    && seen_wow64_bp.insert(ev.dw_process_id)
                {
                    continue_status = DBG_CONTINUE;
                } else if matches!(
                    code,
                    DBG_PRINTEXCEPTION_C | DBG_PRINTEXCEPTION_WIDE_C | MS_VC_EXCEPTION
                ) {
                    continue_status = DBG_CONTINUE;
                } else if first_chance && !is_fatal_first_chance(code) {
                    let fc_key = format!("{}(0x{code:08x})", exception_name(code));
                    *first_chance_counts.entry(fc_key).or_insert(0) += 1;
                    last_first_chance = Some(FirstChanceSummary {
                        exception_code: format!("0x{code:08x}"),
                        exception_name: exception_name(code).to_string(),
                        address: format!("0x{fault_addr:016x}"),
                        module_offset: find_module(ev_mods, fault_addr)
                            .map(|m| m.format_offset(fault_addr)),
                    });
                    continue_status = DBG_EXCEPTION_NOT_HANDLED;
                } else {
                    // Unhandled second-chance crash OR non-continuable fatal exception.
                    status = "crashed".to_string();
                    exit_code = Some(code);

                    sample_process_telemetry(
                        proc_handle.raw(),
                        job_handle_opt.as_ref().map(OwnedHandle::raw),
                        &mut telemetry,
                    );

                    let target_proc = processes
                        .get(&ev.dw_process_id)
                        .copied()
                        .unwrap_or(proc_handle.raw());

                    let access_violation = if code == EXCEPTION_ACCESS_VIOLATION
                        && rec.number_parameters >= 2
                    {
                        let op = match rec.exception_information[0] {
                            0 => "read".to_string(),
                            1 => "write".to_string(),
                            8 => "dep_exec".to_string(),
                            other => format!("0x{other:x}"),
                        };
                        let target = rec.exception_information[1] as u64;
                        Some(AccessViolationInfo {
                            operation: op,
                            target_address: format!("0x{target:016x}"),
                        })
                    } else {
                        None
                    };

                    let cpp_exception_type = if code == CPP_EH_EXCEPTION {
                        decode_msvc_cpp_exception(target_proc, &rec, ev_wow64)
                    } else {
                        None
                    };

                    let dbghelp = init_dbghelp(target_proc, ev_mods);
                    let mut effective_ip = fault_addr;
                    let (registers, stack_frames) =
                        if let Some(&(_, h_thr)) = threads.get(&ev.dw_thread_id) {
                            if let Some((ip, sp, bp, regs, captured_ctx)) =
                                capture_thread_context(h_thr, ev_wow64)
                            {
                                let use_ip = if ip != 0 { ip } else { fault_addr };
                                effective_ip = use_ip;
                                let frames = build_backtrace(
                                    target_proc,
                                    h_thr,
                                    use_ip,
                                    sp,
                                    bp,
                                    ev_wow64,
                                    &captured_ctx,
                                    ev_mods,
                                    dbghelp.as_ref(),
                                );
                                (regs, frames)
                            } else {
                                (
                                    BTreeMap::new(),
                                    vec![make_frame(fault_addr, ev_mods, dbghelp.as_ref())],
                                )
                            }
                        } else {
                            (
                                BTreeMap::new(),
                                vec![make_frame(fault_addr, ev_mods, dbghelp.as_ref())],
                            )
                        };
                    drop(dbghelp);

                    let (code_bytes_around_ip, fault_ip_byte_offset) =
                        capture_code_bytes_around_ip(target_proc, effective_ip);

                    crash_report = Some(CrashReport {
                        exception_code: format!("0x{code:08x}"),
                        exception_name: exception_name(code).to_string(),
                        first_chance,
                        thread_id: ev.dw_thread_id,
                        fault_address: format!("0x{fault_addr:016x}"),
                        fault_module: find_module(ev_mods, fault_addr)
                            .map(|m| m.format_offset(fault_addr)),
                        access_violation,
                        code_bytes_around_ip,
                        fault_ip_byte_offset,
                        cpp_exception_type,
                        registers,
                        stack_frames,
                    });

                    // Terminate strictly the spawned process handle (and main parent if a child crashed)
                    // so WerFault never runs and no orphan process stalls teardown.
                    unsafe {
                        let _ = TerminateProcess(target_proc, code);
                        if ev.dw_process_id != main_pid {
                            let _ = TerminateProcess(proc_handle.raw(), code);
                        }
                    }
                    continue_status = DBG_CONTINUE;
                    should_break = true;
                }
            }
            EXIT_PROCESS_DEBUG_EVENT => {
                let info = unsafe { ev.u.exit_process };
                if ev.dw_process_id == main_pid {
                    // Sample live process & job telemetry while the exit event still holds the process open.
                    sample_process_telemetry(
                        proc_handle.raw(),
                        job_handle_opt.as_ref().map(OwnedHandle::raw),
                        &mut telemetry,
                    );
                    exit_code = Some(info.dw_exit_code);
                    should_break = true;
                }
                processes.remove(&ev.dw_process_id);
                process_is_wow64.remove(&ev.dw_process_id);
                seen_initial_bp.remove(&ev.dw_process_id);
                seen_wow64_bp.remove(&ev.dw_process_id);
                if ev.dw_process_id != main_pid {
                    modules_by_pid.remove(&ev.dw_process_id);
                }
            }
            _ => {}
        }

        // SAFETY: Always pair WaitForDebugEvent with ContinueDebugEvent.
        unsafe {
            let _ = ContinueDebugEvent(ev.dw_process_id, ev.dw_thread_id, continue_status);
        }

        if should_break {
            if status == "crashed" {
                drop(job_handle_opt.take());
                drain_debug_events_briefly(main_pid, 300);
            }
            break;
        }
    }

    // Final post-exit sample before closing Job Object & process handle.
    unsafe {
        let _ = WaitForSingleObject(proc_handle.raw(), 1000);
    }
    sample_process_telemetry(
        proc_handle.raw(),
        job_handle_opt.as_ref().map(OwnedHandle::raw),
        &mut telemetry,
    );

    // Drop Job Object so any lingering descendants terminate before joining pipes.
    drop(job_handle_opt.take());
    drop(main_thread_handle);
    drop(proc_handle);

    let stdout = stdout_reader.join().unwrap_or(CapturedStream {
        total_bytes: 0,
        truncated: false,
        text: String::new(),
    });
    let stderr = stderr_reader.join().unwrap_or(CapturedStream {
        total_bytes: 0,
        truncated: false,
        text: String::new(),
    });

    let loaded_modules = modules_by_pid.remove(&main_pid).unwrap_or_default();
    let local_modules_loaded = collect_local_modules(&loaded_modules, &opts.exe);

    let assertions = opts.expect.as_ref().map(|exp| {
        evaluate_expectations(
            exp,
            &status,
            exit_code,
            crash_report.as_ref(),
            &stdout,
            &stderr,
            &loaded_modules,
            smoke_capture.as_ref(),
            &telemetry,
        )
    });

    let triage = build_run_triage(
        &status,
        exit_code,
        crash_report.as_ref(),
        &hang_threads,
        &first_chance_counts,
        &preflight_anomalies,
        local_modules_loaded,
        assertions.as_ref(),
        &telemetry,
    );

    let loaded_module_count = loaded_modules.len();
    let loaded_modules_report = loaded_modules
        .into_iter()
        .take(MAX_LOADED_MODULES_REPORT)
        .map(|m| LoadedModuleInfo {
            name: m.name,
            base: format!("0x{:016x}", m.base),
            size: m.size,
            path: m.path,
        })
        .collect();

    Ok(RunReport {
        exe: opts.exe.display().to_string(),
        pid: main_pid,
        arch,
        status,
        exit_code,
        elapsed_ms: started.elapsed().as_millis() as u64,
        preflight_anomalies,
        crash_report,
        hang_threads,
        last_first_chance,
        first_chance_counts,
        triage,
        telemetry,
        smoke_capture,
        assertions,
        stdout,
        stderr,
        debug_strings,
        loaded_module_count,
        loaded_modules: loaded_modules_report,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn dbghelp64_struct_sizes_and_offsets_match_windows_sdk() {
        assert_eq!(size_of::<ADDRESS64>(), 16);
        assert_eq!(offset_of!(ADDRESS64, segment), 8);
        assert_eq!(offset_of!(ADDRESS64, mode), 12);

        assert_eq!(size_of::<KDHELP64>(), 112);
        assert_eq!(offset_of!(KDHELP64, reserved0), 96);

        assert_eq!(size_of::<STACKFRAME64>(), 264);
        assert_eq!(offset_of!(STACKFRAME64, func_table_entry), 80);
        assert_eq!(offset_of!(STACKFRAME64, params), 88);
        assert_eq!(offset_of!(STACKFRAME64, far), 120);
        assert_eq!(offset_of!(STACKFRAME64, reserved), 128);
        assert_eq!(offset_of!(STACKFRAME64, kd_help), 152);

        assert_eq!(size_of::<IMAGEHLP_LINEW64>(), 40);
        assert_eq!(offset_of!(IMAGEHLP_LINEW64, key), 8);
        assert_eq!(offset_of!(IMAGEHLP_LINEW64, line_number), 16);
        assert_eq!(offset_of!(IMAGEHLP_LINEW64, file_name), 24);
        assert_eq!(offset_of!(IMAGEHLP_LINEW64, address), 32);

        assert_eq!(size_of::<FILETIME>(), 8);
    }

    #[test]
    fn demangle_msvc_rtti_name_handles_std_and_custom_types() {
        assert_eq!(
            demangle_msvc_rtti_name(".?AVruntime_error@std@@"),
            "std::runtime_error"
        );
        assert_eq!(
            demangle_msvc_rtti_name(".?AUCustomError@engine@game@@"),
            "game::engine::CustomError"
        );
        assert_eq!(demangle_msvc_rtti_name(".?AVSimpleErr@@"), "SimpleErr");
        assert_eq!(demangle_msvc_rtti_name("int"), "int");
    }

    #[test]
    fn decode_msvc_cpp_exception_x64_rva_and_x86_direct_ptrs() {
        // 1. x64 RVA-based layout with image_base = 0x14000_0000
        let image_base: u64 = 0x0000_0001_4000_0000;
        let ti_addr = image_base + 0x1000;
        let cta_rva: u32 = 0x2000;
        let ct_rva: u32 = 0x3000;
        let td_rva: u32 = 0x4000;

        let mut mem_x64: HashMap<u64, Vec<u8>> = HashMap::new();
        // _s_ThrowInfo: [attrs, unwind, fwd, pCatchableTypeArray]
        let mut ti = [0u8; 16];
        ti[12..16].copy_from_slice(&cta_rva.to_le_bytes());
        mem_x64.insert(ti_addr, ti.to_vec());

        // _s_CatchableTypeArray: [nCatchableTypes=1, array[0]=ct_rva]
        let mut cta = [0u8; 8];
        cta[0..4].copy_from_slice(&1u32.to_le_bytes());
        cta[4..8].copy_from_slice(&ct_rva.to_le_bytes());
        mem_x64.insert(image_base + u64::from(cta_rva), cta.to_vec());

        // _s_CatchableType: [props=0, pType=td_rva]
        let mut ct = [0u8; 8];
        ct[4..8].copy_from_slice(&td_rva.to_le_bytes());
        mem_x64.insert(image_base + u64::from(ct_rva), ct.to_vec());

        // TypeDescriptor name at td_addr + 16
        mem_x64.insert(
            image_base + u64::from(td_rva) + 16,
            b".?AVout_of_range@std@@\0".to_vec(),
        );

        let mut rec_x64: EXCEPTION_RECORD = unsafe { std::mem::zeroed() };
        rec_x64.exception_code = CPP_EH_EXCEPTION;
        rec_x64.number_parameters = 4;
        rec_x64.exception_information[0] = 0x1993_0520;
        rec_x64.exception_information[2] = ti_addr as usize;
        rec_x64.exception_information[3] = image_base as usize;

        let decoded_x64 = decode_msvc_cpp_exception_with(&rec_x64, false, |addr, _len| {
            mem_x64.get(&addr).cloned()
        });
        assert_eq!(decoded_x64.as_deref(), Some("std::out_of_range"));

        // 2. x86 WOW64 direct 32-bit pointer layout (no image_base)
        let ti32: u32 = 0x0041_1000;
        let cta32: u32 = 0x0041_2000;
        let ct32: u32 = 0x0041_3000;
        let td32: u32 = 0x0041_4000;

        let mut mem_x86: HashMap<u64, Vec<u8>> = HashMap::new();
        let mut ti_b = [0u8; 16];
        ti_b[12..16].copy_from_slice(&cta32.to_le_bytes());
        mem_x86.insert(u64::from(ti32), ti_b.to_vec());

        let mut cta_b = [0u8; 8];
        cta_b[0..4].copy_from_slice(&1u32.to_le_bytes());
        cta_b[4..8].copy_from_slice(&ct32.to_le_bytes());
        mem_x86.insert(u64::from(cta32), cta_b.to_vec());

        let mut ct_b = [0u8; 8];
        ct_b[4..8].copy_from_slice(&td32.to_le_bytes());
        mem_x86.insert(u64::from(ct32), ct_b.to_vec());

        // TypeDescriptor name at td_addr + 8 on x86
        mem_x86.insert(u64::from(td32) + 8, b".?AUVulkanFatal@recomp@@\0".to_vec());

        let mut rec_x86: EXCEPTION_RECORD = unsafe { std::mem::zeroed() };
        rec_x86.exception_code = CPP_EH_EXCEPTION;
        rec_x86.number_parameters = 3;
        rec_x86.exception_information[0] = 0x1993_0520;
        rec_x86.exception_information[2] = ti32 as usize;

        let decoded_x86 = decode_msvc_cpp_exception_with(&rec_x86, true, |addr, _len| {
            mem_x86.get(&addr).cloned()
        });
        assert_eq!(decoded_x86.as_deref(), Some("recomp::VulkanFatal"));

        // 3. Page-boundary TypeDescriptor fallback: 256-byte read crosses unmapped page end -> returns None,
        //    page-clamped read (remaining bytes to 0x1000 boundary) succeeds!
        let td_near_end_rva: u32 = 0x4FD0; // td_addr + 16 = 0x4FE0 -> only 0x20 (32) bytes left in page
        let mut mem_page: HashMap<u64, Vec<u8>> = HashMap::new();
        mem_page.insert(ti_addr, ti.to_vec());
        mem_page.insert(image_base + u64::from(cta_rva), cta.to_vec());
        let mut ct_near = [0u8; 8];
        ct_near[4..8].copy_from_slice(&td_near_end_rva.to_le_bytes());
        mem_page.insert(image_base + u64::from(ct_rva), ct_near.to_vec());
        let page_end = image_base + 0x5000;
        let name_near_addr = image_base + u64::from(td_near_end_rva) + 16;
        mem_page.insert(name_near_addr, b".?AVbad_alloc@std@@\0".to_vec());

        let decoded_page = decode_msvc_cpp_exception_with(&rec_x64, false, |addr, len| {
            // Simulate Win32 ReadProcessMemory ERROR_PARTIAL_COPY when crossing unmapped page_end.
            if addr < page_end && addr.saturating_add(len as u64) > page_end {
                return None;
            }
            mem_page.get(&addr).cloned()
        });
        assert_eq!(decoded_page.as_deref(), Some("std::bad_alloc"));

        // 4. Corrupt/null pointers return None safely
        let mut rec_bad: EXCEPTION_RECORD = unsafe { std::mem::zeroed() };
        rec_bad.exception_code = CPP_EH_EXCEPTION;
        rec_bad.number_parameters = 4;
        assert_eq!(
            decode_msvc_cpp_exception_with(&rec_bad, false, |_, _| None),
            None
        );
    }

    #[test]
    fn env_block_injects_all_audio_silence_vars_when_muted() {
        let block = build_environment_block(false, &BTreeMap::new());
        let text = String::from_utf16_lossy(&block);
        let entries: Vec<&str> = text.split('\0').filter(|s| !s.is_empty()).collect();
        assert!(entries.contains(&"SDL_AUDIODRIVER=dummy"));
        assert!(entries.contains(&"SDL_AUDIO_DRIVER=dummy"));
        assert!(entries.contains(&"ALSOFT_DRIVERS=null"));
        assert!(entries.contains(&"PULSE_SERVER=none"));
    }

    #[test]
    fn triage_classifies_loader_crash_timeout_and_assertions_deterministically() {
        let empty_fc = BTreeMap::new();
        let telem = ProcessTelemetry::default();

        // Loader missing DLL
        let loader_t = build_run_triage(
            "crashed",
            Some(STATUS_DLL_NOT_FOUND),
            None,
            &[],
            &empty_fc,
            &[],
            vec!["d3d9.dll".into()],
            None,
            &telem,
        );
        assert_eq!(loader_t.verdict, "loader_error");
        assert_eq!(loader_t.category, "LOADER_MISSING_DLL");
        assert_eq!(loader_t.local_modules_loaded, vec!["d3d9.dll"]);
        assert!(loader_t.hints.len() <= MAX_TRIAGE_HINTS);

        // Null deref write
        let crash_write = CrashReport {
            exception_code: "0xc0000005".into(),
            exception_name: "EXCEPTION_ACCESS_VIOLATION".into(),
            first_chance: false,
            thread_id: 1,
            fault_address: "0x00007ff700001234".into(),
            fault_module: Some("game.exe+0x1234".into()),
            access_violation: Some(AccessViolationInfo {
                operation: "write".into(),
                target_address: "0x0000000000000018".into(),
            }),
            code_bytes_around_ip: Some("89 41 18".into()),
            fault_ip_byte_offset: Some(0),
            cpp_exception_type: None,
            registers: BTreeMap::new(),
            stack_frames: Vec::new(),
        };
        let t_write = build_run_triage(
            "crashed",
            Some(EXCEPTION_ACCESS_VIOLATION),
            Some(&crash_write),
            &[],
            &empty_fc,
            &[],
            Vec::new(),
            None,
            &telem,
        );
        assert_eq!(t_write.verdict, "crashed");
        assert_eq!(t_write.category, "NULL_DEREF_WRITE");

        // C++ unhandled exception
        let crash_cpp = CrashReport {
            exception_code: "0xe06d7363".into(),
            exception_name: "CPP_EH_EXCEPTION".into(),
            first_chance: false,
            thread_id: 1,
            fault_address: "0x00007ffb00001000".into(),
            fault_module: Some("KERNELBASE.dll+0x1000".into()),
            access_violation: None,
            code_bytes_around_ip: None,
            fault_ip_byte_offset: None,
            cpp_exception_type: Some("std::runtime_error".into()),
            registers: BTreeMap::new(),
            stack_frames: Vec::new(),
        };
        let t_cpp = build_run_triage(
            "crashed",
            Some(CPP_EH_EXCEPTION),
            Some(&crash_cpp),
            &[],
            &empty_fc,
            &[],
            Vec::new(),
            None,
            &telem,
        );
        assert_eq!(t_cpp.verdict, "crashed");
        assert_eq!(t_cpp.category, "CPP_UNHANDLED_EXCEPTION");
        assert!(t_cpp.hints.iter().any(|h| h.contains("std::runtime_error")));
    }
}
