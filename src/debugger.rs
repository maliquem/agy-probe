use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::pe::{self, BinaryInspectOptions, PeAnomaly, read_u16_le, read_u32_le};
use crate::win32_ffi::*;
use crate::{ProbeError, Result};

const HEAD_CAP: usize = 4 * 1024;
const TAIL_CAP: usize = 16 * 1024;
const MAX_DEBUG_STRINGS: usize = 40;
const MAX_STACK_FRAMES: usize = 16;
const MAX_HANG_THREADS: usize = 4;
const MAX_LOADED_MODULES_REPORT: usize = 64;

const STATUS_WX86_BREAKPOINT: u32 = 0x4000_001F;
const EXCEPTION_BREAKPOINT: u32 = 0x8000_0003;
const DBG_PRINTEXCEPTION_C: u32 = 0x4001_0006;
const DBG_PRINTEXCEPTION_WIDE_C: u32 = 0x4001_000A;
const MS_VC_EXCEPTION: u32 = 0x406D_1388;

const EXCEPTION_ACCESS_VIOLATION: u32 = 0xC000_0005;
const STATUS_INVALID_IMAGE_FORMAT: u32 = 0xC000_007B;
const STATUS_DLL_NOT_FOUND: u32 = 0xC000_0135;
const STATUS_ENTRYPOINT_NOT_FOUND: u32 = 0xC000_0139;
const STATUS_HEAP_CORRUPTION: u32 = 0xC000_0374;
const STATUS_STACK_BUFFER_OVERRUN: u32 = 0xC000_0409;

static PROCESS_LAUNCH_LOCK: Mutex<()> = Mutex::new(());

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
        0xC000_0005 => "EXCEPTION_ACCESS_VIOLATION",
        0xC000_001D => "EXCEPTION_ILLEGAL_INSTRUCTION",
        0xC000_0025 => "EXCEPTION_NONCONTINUABLE_EXCEPTION",
        0xC000_0026 => "EXCEPTION_INVALID_DISPOSITION",
        0xC000_007B => "STATUS_INVALID_IMAGE_FORMAT",
        0xC000_008C => "EXCEPTION_ARRAY_BOUNDS_EXCEEDED",
        0xC000_008D => "EXCEPTION_FLT_DENORMAL_OPERAND",
        0xC000_008E => "EXCEPTION_FLT_DIVIDE_BY_ZERO",
        0xC000_0094 => "EXCEPTION_INT_DIVIDE_BY_ZERO",
        0xC000_0095 => "EXCEPTION_INT_OVERFLOW",
        0xC000_0096 => "EXCEPTION_PRIV_INSTRUCTION",
        0xC000_00FD => "EXCEPTION_STACK_OVERFLOW",
        0xC000_0135 => "STATUS_DLL_NOT_FOUND",
        0xC000_0139 => "STATUS_ENTRYPOINT_NOT_FOUND",
        0xC000_0374 => "STATUS_HEAP_CORRUPTION",
        0xC000_0409 => "STATUS_STACK_BUFFER_OVERRUN",
        0x8000_0003 => "EXCEPTION_BREAKPOINT",
        0x8000_0004 => "EXCEPTION_SINGLE_STEP",
        0xE06D_7363 => "CPP_EH_EXCEPTION",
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

fn build_command_line(exe: &PathBuf, args: &[String]) -> Vec<u16> {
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
        map.insert(
            "SDL_AUDIODRIVER".to_string(),
            ("SDL_AUDIODRIVER".to_string(), "dummy".to_string()),
        );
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

fn capture_thread_regs(
    h_thread: HANDLE,
    is_wow64: bool,
) -> Option<(u64, u64, u64, BTreeMap<String, String>)> {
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
        Some((u64::from(ctx.eip), u64::from(ctx.esp), u64::from(ctx.ebp), regs))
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
        Some((ctx.rip, ctx.rsp, ctx.rbp, regs))
    }
}

fn format_symbol(dbghelp: Option<&DbgHelpSession>, addr: u64) -> Option<String> {
    dbghelp?.symbol_from_addr(addr).map(|(name, disp)| {
        if disp == 0 {
            name
        } else {
            format!("{name}+0x{disp:x}")
        }
    })
}

fn make_frame(
    addr: u64,
    modules: &[LoadedModule],
    dbghelp: Option<&DbgHelpSession>,
) -> StackFrame {
    StackFrame {
        ip: format!("0x{addr:016x}"),
        module_offset: find_module(modules, addr).map(|m| m.format_offset(addr)),
        symbol: format_symbol(dbghelp, addr),
    }
}

fn init_dbghelp(h_process: HANDLE, modules: &[LoadedModule]) -> Option<DbgHelpSession> {
    let session = DbgHelpSession::try_new(h_process)?;
    for m in modules {
        if !m.path.is_empty() {
            session.load_module(&m.path, m.base, m.size);
        }
    }
    Some(session)
}

fn build_backtrace(
    h_process: HANDLE,
    ip: u64,
    sp: u64,
    bp: u64,
    is_wow64: bool,
    modules: &[LoadedModule],
    dbghelp: Option<&DbgHelpSession>,
) -> Vec<StackFrame> {
    let mut frames = Vec::new();
    let mut seen_ips = HashSet::new();

    if ip != 0 {
        frames.push(make_frame(ip, modules, dbghelp));
        seen_ips.insert(ip);
    }

    let word_size = if is_wow64 { 4usize } else { 8usize };

    // 1. Frame-pointer chain walk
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
            frames.push(make_frame(ret_addr, modules, dbghelp));
        }
        if next_bp <= cur_bp || next_bp.saturating_sub(cur_bp) > 0x10_0000 {
            break;
        }
        cur_bp = next_bp;
    }

    // 2. Stack scan fallback for frame-pointer-omitted x64/x86 frames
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
                    frames.push(make_frame(cand, modules, dbghelp));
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

/// Launches a Windows executable hidden and muted under the Win32 Debug API, capturing
/// stdout/stderr, `OutputDebugStringA/W`, loaded modules, crash registers/backtrace, or hang RIPs.
/// Runs the Win32 debug session on a dedicated OS thread so every invocation gets an isolated
/// Win32 Debug Object (preventing cross-call event leakage in long-lived MCP server sessions).
pub fn run_probe(opts: &RunOptions) -> Result<RunReport> {
    if !opts.exe.is_file() {
        return Err(ProbeError::NotFound(format!(
            "executable does not exist: {}",
            opts.exe.display()
        )));
    }
    let cloned = opts.clone();
    thread::spawn(move || run_probe_on_dedicated_thread(&cloned))
        .join()
        .map_err(|_| ProbeError::InvalidArg("debug worker thread panicked".into()))?
}

fn run_probe_on_dedicated_thread(opts: &RunOptions) -> Result<RunReport> {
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
    let creation_flags =
        debug_flag | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED;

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
    let mut crash_report: Option<CrashReport> = None;
    let mut hang_threads: Vec<HangThreadSnapshot> = Vec::new();
    let mut exit_code: Option<u32> = None;
    let mut status = "exited".to_string();

    let deadline = started + Duration::from_millis(timeout_ms);
    let mut job_handle_opt = Some(job_handle);

    loop {
        if Instant::now() >= deadline {
            status = "timed_out".to_string();
            let main_mods = modules_by_pid
                .get(&main_pid)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let dbghelp = init_dbghelp(proc_handle.raw(), main_mods);

            // Snapshot main thread first, then up to MAX_HANG_THREADS - 1 other threads of main_pid.
            let mut target_tids: Vec<(u32, HANDLE, bool)> = Vec::new();
            if let Some(&(_, h_main)) = threads.get(&main_tid) {
                target_tids.push((main_tid, h_main, true));
            }
            for (&tid, &(pid, h_thr)) in &threads {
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
                    if let Some((ip, _sp, _bp, _regs)) = capture_thread_regs(h_thr, is_wow64) {
                        hang_threads.push(HangThreadSnapshot {
                            thread_id: tid,
                            is_main,
                            ip: format!("0x{ip:016x}"),
                            module_offset: find_module(main_mods, ip).map(|m| m.format_offset(ip)),
                            symbol: format_symbol(dbghelp.as_ref(), ip),
                        });
                    }
                    unsafe {
                        let _ = ResumeThread(h_thr);
                    }
                }
            }
            drop(dbghelp);

            // Terminate strictly the exact spawned process handle and drop Job Object before draining.
            unsafe {
                let _ = TerminateProcess(proc_handle.raw(), 124);
            }
            drop(job_handle_opt.take());
            drain_debug_events_briefly(main_pid, 300);
            break;
        }

        // SAFETY: DEBUG_EVENT is POD; zero-initialized before WaitForDebugEvent.
        let mut ev: DEBUG_EVENT = unsafe { std::mem::zeroed() };
        let got = unsafe { WaitForDebugEvent(&mut ev, 50) };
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
            }
            CREATE_THREAD_DEBUG_EVENT => {
                let info = unsafe { ev.u.create_thread };
                if !info.h_thread.is_null() {
                    threads.insert(ev.dw_thread_id, (ev.dw_process_id, info.h_thread));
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

                    let dbghelp = init_dbghelp(target_proc, ev_mods);
                    let (registers, stack_frames) = if let Some(&(_, h_thr)) =
                        threads.get(&ev.dw_thread_id)
                    {
                        if let Some((ip, sp, bp, regs)) = capture_thread_regs(h_thr, ev_wow64) {
                            let use_ip = if ip != 0 { ip } else { fault_addr };
                            let frames = build_backtrace(
                                target_proc,
                                use_ip,
                                sp,
                                bp,
                                ev_wow64,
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

                    crash_report = Some(CrashReport {
                        exception_code: format!("0x{code:08x}"),
                        exception_name: exception_name(code).to_string(),
                        first_chance,
                        thread_id: ev.dw_thread_id,
                        fault_address: format!("0x{fault_addr:016x}"),
                        fault_module: find_module(ev_mods, fault_addr)
                            .map(|m| m.format_offset(fault_addr)),
                        access_violation,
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
                processes.remove(&ev.dw_process_id);
                process_is_wow64.remove(&ev.dw_process_id);
                seen_initial_bp.remove(&ev.dw_process_id);
                seen_wow64_bp.remove(&ev.dw_process_id);
                if ev.dw_process_id != main_pid {
                    modules_by_pid.remove(&ev.dw_process_id);
                }
                if ev.dw_process_id == main_pid {
                    exit_code = Some(info.dw_exit_code);
                    should_break = true;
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

    // Drop Job Object first so any lingering descendants terminate before joining pipes/process handle.
    drop(job_handle_opt.take());
    unsafe {
        let _ = WaitForSingleObject(proc_handle.raw(), 1000);
    }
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
        stdout,
        stderr,
        debug_strings,
        loaded_module_count,
        loaded_modules: loaded_modules_report,
    })
}
