#![allow(non_camel_case_types, non_snake_case, dead_code)]

use std::ffi::c_void;
use std::ptr;
use std::sync::{Mutex, MutexGuard, OnceLock};

use libloading::Library;

pub type BOOL = i32;
pub type DWORD = u32;
pub type WORD = u16;
pub type LONG = i32;
pub type UINT = u32;
pub type WPARAM = usize;
pub type LPARAM = isize;
pub type LRESULT = isize;
pub type HANDLE = *mut c_void;
pub type HWND = *mut c_void;
pub type HDC = *mut c_void;
pub type HBITMAP = *mut c_void;
pub type HGDIOBJ = *mut c_void;
pub type HMODULE = *mut c_void;
pub type HINSTANCE = *mut c_void;
pub type HICON = *mut c_void;
pub type HCURSOR = *mut c_void;
pub type HBRUSH = *mut c_void;
pub type HMENU = *mut c_void;
pub type ATOM = WORD;
pub type HRESULT = i32;
pub type BSTR = *mut u16;
pub type ULONG = u32;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GUID {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl GUID {
    pub const fn from_u128(v: u128) -> Self {
        let bytes = v.to_be_bytes();
        Self {
            data1: u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            data2: u16::from_be_bytes([bytes[4], bytes[5]]),
            data3: u16::from_be_bytes([bytes[6], bytes[7]]),
            data4: [
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ],
        }
    }
}

// COM / OLE constants
pub const S_OK: HRESULT = 0;
pub const S_FALSE: HRESULT = 1;
pub const RPC_E_CHANGED_MODE: HRESULT = 0x8001_0106u32 as i32;
pub const COINIT_MULTITHREADED: DWORD = 0x0;
pub const CLSCTX_INPROC_SERVER: DWORD = 0x1;

// Process query constants
pub const PROCESS_QUERY_LIMITED_INFORMATION: DWORD = 0x1000;

pub const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;
pub const FALSE: BOOL = 0;
pub const TRUE: BOOL = 1;

// Process creation & startup flags
pub const DEBUG_PROCESS: DWORD = 0x0000_0001;
pub const DEBUG_ONLY_THIS_PROCESS: DWORD = 0x0000_0002;
pub const CREATE_SUSPENDED: DWORD = 0x0000_0004;
pub const CREATE_UNICODE_ENVIRONMENT: DWORD = 0x0000_0400;
pub const CREATE_NO_WINDOW: DWORD = 0x0800_0000;

pub const STARTF_USESHOWWINDOW: DWORD = 0x0000_0001;
pub const STARTF_USESTDHANDLES: DWORD = 0x0000_0100;
pub const SW_HIDE: WORD = 0;

pub const HANDLE_FLAG_INHERIT: DWORD = 0x0000_0001;

// Error mode flags
pub const SEM_FAILCRITICALERRORS: UINT = 0x0001;
pub const SEM_NOGPFAULTERRORBOX: UINT = 0x0002;
pub const SEM_NOOPENFILEERRORBOX: UINT = 0x8000;

// File creation flags for NUL device
pub const GENERIC_READ: DWORD = 0x8000_0000;
pub const FILE_SHARE_READ: DWORD = 0x0000_0001;
pub const FILE_SHARE_WRITE: DWORD = 0x0000_0002;
pub const OPEN_EXISTING: DWORD = 3;
pub const FILE_ATTRIBUTE_NORMAL: DWORD = 0x0000_0080;

// Job object constants
pub const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: DWORD = 9;
pub const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: DWORD = 0x0000_2000;

// Debug events
pub const EXCEPTION_DEBUG_EVENT: DWORD = 1;
pub const CREATE_THREAD_DEBUG_EVENT: DWORD = 2;
pub const CREATE_PROCESS_DEBUG_EVENT: DWORD = 3;
pub const EXIT_THREAD_DEBUG_EVENT: DWORD = 4;
pub const EXIT_PROCESS_DEBUG_EVENT: DWORD = 5;
pub const LOAD_DLL_DEBUG_EVENT: DWORD = 6;
pub const UNLOAD_DLL_DEBUG_EVENT: DWORD = 7;
pub const OUTPUT_DEBUG_STRING_EVENT: DWORD = 8;
pub const RIP_EVENT: DWORD = 9;

pub const DBG_CONTINUE: DWORD = 0x0001_0002;
pub const DBG_EXCEPTION_NOT_HANDLED: DWORD = 0x8001_0001;
pub const ERROR_SEM_TIMEOUT: DWORD = 121;
pub const WAIT_OBJECT_0: DWORD = 0;
pub const INFINITE: DWORD = 0xFFFF_FFFF;

// Thread context flags
pub const CONTEXT_AMD64: DWORD = 0x0010_0000;
pub const CONTEXT_CONTROL: DWORD = CONTEXT_AMD64 | 0x0000_0001;
pub const CONTEXT_INTEGER: DWORD = CONTEXT_AMD64 | 0x0000_0002;
pub const CONTEXT_SEGMENTS: DWORD = CONTEXT_AMD64 | 0x0000_0004;
pub const CONTEXT_FULL: DWORD = CONTEXT_CONTROL | CONTEXT_INTEGER | 0x0000_0008;

pub const WOW64_CONTEXT_I386: DWORD = 0x0001_0000;
pub const WOW64_CONTEXT_CONTROL: DWORD = WOW64_CONTEXT_I386 | 0x0000_0001;
pub const WOW64_CONTEXT_INTEGER: DWORD = WOW64_CONTEXT_I386 | 0x0000_0002;
pub const WOW64_CONTEXT_SEGMENTS: DWORD = WOW64_CONTEXT_I386 | 0x0000_0004;
pub const WOW64_CONTEXT_FULL: DWORD =
    WOW64_CONTEXT_CONTROL | WOW64_CONTEXT_INTEGER | WOW64_CONTEXT_SEGMENTS;

// Window / GDI constants
pub const PW_RENDERFULLCONTENT: UINT = 0x0000_0002;
pub const BI_RGB: DWORD = 0;
pub const DIB_RGB_COLORS: UINT = 0;
pub const WM_DESTROY: UINT = 0x0002;
pub const WM_SETTEXT: UINT = 0x000C;
pub const WM_PAINT: UINT = 0x000F;
pub const WM_CLOSE: UINT = 0x0010;
pub const WM_KEYDOWN: UINT = 0x0100;
pub const WM_KEYUP: UINT = 0x0101;
pub const WM_COMMAND: UINT = 0x0111;
pub const WM_TIMER: UINT = 0x0113;
pub const BM_CLICK: UINT = 0x00F5;
pub const SMTO_ABORTIFHUNG: UINT = 0x0002;
pub const GA_ROOT: UINT = 2;
pub const FILE_NAME_NORMALIZED: DWORD = 0x0;

// Window styles & ShowWindow commands for hidden offscreen test fixtures (never activates/steals focus)
pub const SW_SHOWNOACTIVATE: i32 = 4;
pub const WS_OVERLAPPEDWINDOW: DWORD = 0x00CF_0000;
pub const WS_CHILD: DWORD = 0x4000_0000;
pub const WS_VISIBLE: DWORD = 0x1000_0000;
pub const WS_BORDER: DWORD = 0x0080_0000;
pub const WS_TABSTOP: DWORD = 0x0001_0000;
pub const WS_EX_TOOLWINDOW: DWORD = 0x0000_0080;
pub const WS_EX_NOACTIVATE: DWORD = 0x0800_0000;
pub const BS_PUSHBUTTON: DWORD = 0x0000_0000;
pub const BS_AUTOCHECKBOX: DWORD = 0x0000_0003;
pub const ES_LEFT: DWORD = 0x0000_0000;
pub const ES_AUTOHSCROLL: DWORD = 0x0000_0080;
pub const COLOR_WINDOW: usize = 5;

// DbgHelp constants
pub const SYMOPT_UNDNAME: DWORD = 0x0000_0002;
pub const SYMOPT_DEFERRED_LOADS: DWORD = 0x0000_0004;
pub const SYMOPT_LOAD_LINES: DWORD = 0x0000_0010;
pub const MAX_SYM_NAME: usize = 256;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SECURITY_ATTRIBUTES {
    pub n_length: DWORD,
    pub lp_security_descriptor: *mut c_void,
    pub b_inherit_handle: BOOL,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct STARTUPINFOW {
    pub cb: DWORD,
    pub lp_reserved: *mut u16,
    pub lp_desktop: *mut u16,
    pub lp_title: *mut u16,
    pub dw_x: DWORD,
    pub dw_y: DWORD,
    pub dw_x_size: DWORD,
    pub dw_y_size: DWORD,
    pub dw_x_count_chars: DWORD,
    pub dw_y_count_chars: DWORD,
    pub dw_fill_attribute: DWORD,
    pub dw_flags: DWORD,
    pub w_show_window: WORD,
    pub cb_reserved2: WORD,
    pub lp_reserved2: *mut u8,
    pub h_std_input: HANDLE,
    pub h_std_output: HANDLE,
    pub h_std_error: HANDLE,
}

impl Default for STARTUPINFOW {
    fn default() -> Self {
        Self {
            cb: std::mem::size_of::<Self>() as DWORD,
            lp_reserved: ptr::null_mut(),
            lp_desktop: ptr::null_mut(),
            lp_title: ptr::null_mut(),
            dw_x: 0,
            dw_y: 0,
            dw_x_size: 0,
            dw_y_size: 0,
            dw_x_count_chars: 0,
            dw_y_count_chars: 0,
            dw_fill_attribute: 0,
            dw_flags: 0,
            w_show_window: 0,
            cb_reserved2: 0,
            lp_reserved2: ptr::null_mut(),
            h_std_input: ptr::null_mut(),
            h_std_output: ptr::null_mut(),
            h_std_error: ptr::null_mut(),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PROCESS_INFORMATION {
    pub h_process: HANDLE,
    pub h_thread: HANDLE,
    pub dw_process_id: DWORD,
    pub dw_thread_id: DWORD,
}

impl Default for PROCESS_INFORMATION {
    fn default() -> Self {
        Self {
            h_process: ptr::null_mut(),
            h_thread: ptr::null_mut(),
            dw_process_id: 0,
            dw_thread_id: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IO_COUNTERS {
    pub read_operation_count: u64,
    pub write_operation_count: u64,
    pub other_operation_count: u64,
    pub read_transfer_count: u64,
    pub write_transfer_count: u64,
    pub other_transfer_count: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
    pub per_process_user_time_limit: i64,
    pub per_job_user_time_limit: i64,
    pub limit_flags: DWORD,
    pub minimum_working_set_size: usize,
    pub maximum_working_set_size: usize,
    pub active_process_limit: DWORD,
    pub affinity: usize,
    pub priority_class: DWORD,
    pub scheduling_class: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
    pub basic_limit_information: JOBOBJECT_BASIC_LIMIT_INFORMATION,
    pub io_info: IO_COUNTERS,
    pub process_memory_limit: usize,
    pub job_memory_limit: usize,
    pub peak_process_memory_used: usize,
    pub peak_job_memory_used: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EXCEPTION_RECORD {
    pub exception_code: DWORD,
    pub exception_flags: DWORD,
    pub exception_record: *mut EXCEPTION_RECORD,
    pub exception_address: *mut c_void,
    pub number_parameters: DWORD,
    pub exception_information: [usize; 15],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EXCEPTION_DEBUG_INFO {
    pub exception_record: EXCEPTION_RECORD,
    pub dw_first_chance: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CREATE_THREAD_DEBUG_INFO {
    pub h_thread: HANDLE,
    pub lp_thread_local_base: *mut c_void,
    pub lp_start_address: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CREATE_PROCESS_DEBUG_INFO {
    pub h_file: HANDLE,
    pub h_process: HANDLE,
    pub h_thread: HANDLE,
    pub lp_base_of_image: *mut c_void,
    pub dw_debug_info_file_offset: DWORD,
    pub n_debug_info_size: DWORD,
    pub lp_thread_local_base: *mut c_void,
    pub lp_start_address: *mut c_void,
    pub lp_image_name: *mut c_void,
    pub f_unicode: WORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EXIT_THREAD_DEBUG_INFO {
    pub dw_exit_code: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EXIT_PROCESS_DEBUG_INFO {
    pub dw_exit_code: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LOAD_DLL_DEBUG_INFO {
    pub h_file: HANDLE,
    pub lp_base_of_dll: *mut c_void,
    pub dw_debug_info_file_offset: DWORD,
    pub n_debug_info_size: DWORD,
    pub lp_image_name: *mut c_void,
    pub f_unicode: WORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct UNLOAD_DLL_DEBUG_INFO {
    pub lp_base_of_dll: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct OUTPUT_DEBUG_STRING_INFO {
    pub lp_debug_string_data: *const u8,
    pub f_unicode: WORD,
    pub n_debug_string_length: WORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RIP_INFO {
    pub dw_error: DWORD,
    pub dw_type: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union DEBUG_EVENT_U {
    pub exception: EXCEPTION_DEBUG_INFO,
    pub create_thread: CREATE_THREAD_DEBUG_INFO,
    pub create_process_info: CREATE_PROCESS_DEBUG_INFO,
    pub exit_thread: EXIT_THREAD_DEBUG_INFO,
    pub exit_process: EXIT_PROCESS_DEBUG_INFO,
    pub load_dll: LOAD_DLL_DEBUG_INFO,
    pub unload_dll: UNLOAD_DLL_DEBUG_INFO,
    pub debug_string: OUTPUT_DEBUG_STRING_INFO,
    pub rip_info: RIP_INFO,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DEBUG_EVENT {
    pub dw_debug_event_code: DWORD,
    pub dw_process_id: DWORD,
    pub dw_thread_id: DWORD,
    pub u: DEBUG_EVENT_U,
}

#[repr(C, align(16))]
#[derive(Clone, Copy, Default)]
pub struct M128A {
    pub low: u64,
    pub high: i64,
}

#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct CONTEXT {
    pub p1_home: u64,
    pub p2_home: u64,
    pub p3_home: u64,
    pub p4_home: u64,
    pub p5_home: u64,
    pub p6_home: u64,
    pub context_flags: DWORD,
    pub mx_csr: DWORD,
    pub seg_cs: WORD,
    pub seg_ds: WORD,
    pub seg_es: WORD,
    pub seg_fs: WORD,
    pub seg_gs: WORD,
    pub seg_ss: WORD,
    pub eflags: DWORD,
    pub dr0: u64,
    pub dr1: u64,
    pub dr2: u64,
    pub dr3: u64,
    pub dr6: u64,
    pub dr7: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rbx: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub flt_save: [M128A; 32],
    pub vector_register: [M128A; 26],
    pub vector_control: u64,
    pub debug_control: u64,
    pub last_branch_to_rip: u64,
    pub last_branch_from_rip: u64,
    pub last_exception_to_rip: u64,
    pub last_exception_from_rip: u64,
}

impl Default for CONTEXT {
    fn default() -> Self {
        // SAFETY: CONTEXT is a POD #[repr(C, align(16))] struct where all-zero bits are valid.
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WOW64_FLOATING_SAVE_AREA {
    pub control_word: DWORD,
    pub status_word: DWORD,
    pub tag_word: DWORD,
    pub error_offset: DWORD,
    pub error_selector: DWORD,
    pub data_offset: DWORD,
    pub data_selector: DWORD,
    pub register_area: [u8; 80],
    pub cr0_npx_state: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WOW64_CONTEXT {
    pub context_flags: DWORD,
    pub dr0: DWORD,
    pub dr1: DWORD,
    pub dr2: DWORD,
    pub dr3: DWORD,
    pub dr6: DWORD,
    pub dr7: DWORD,
    pub float_save: WOW64_FLOATING_SAVE_AREA,
    pub seg_gs: DWORD,
    pub seg_fs: DWORD,
    pub seg_es: DWORD,
    pub seg_ds: DWORD,
    pub edi: DWORD,
    pub esi: DWORD,
    pub ebx: DWORD,
    pub edx: DWORD,
    pub ecx: DWORD,
    pub eax: DWORD,
    pub ebp: DWORD,
    pub eip: DWORD,
    pub seg_cs: DWORD,
    pub eflags: DWORD,
    pub esp: DWORD,
    pub seg_ss: DWORD,
    pub extended_registers: [u8; 512],
}

impl Default for WOW64_CONTEXT {
    fn default() -> Self {
        // SAFETY: WOW64_CONTEXT is a POD #[repr(C)] struct where all-zero bits are valid.
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RECT {
    pub left: LONG,
    pub top: LONG,
    pub right: LONG,
    pub bottom: LONG,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct POINT {
    pub x: LONG,
    pub y: LONG,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MSG {
    pub hwnd: HWND,
    pub message: UINT,
    pub wparam: WPARAM,
    pub lparam: LPARAM,
    pub time: DWORD,
    pub pt: POINT,
}

impl Default for MSG {
    fn default() -> Self {
        Self {
            hwnd: ptr::null_mut(),
            message: 0,
            wparam: 0,
            lparam: 0,
            time: 0,
            pt: POINT::default(),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PAINTSTRUCT {
    pub hdc: HDC,
    pub f_erase: BOOL,
    pub rc_paint: RECT,
    pub f_restore: BOOL,
    pub f_inc_update: BOOL,
    pub rgb_reserved: [u8; 32],
}

impl Default for PAINTSTRUCT {
    fn default() -> Self {
        Self {
            hdc: ptr::null_mut(),
            f_erase: 0,
            rc_paint: RECT::default(),
            f_restore: 0,
            f_inc_update: 0,
            rgb_reserved: [0u8; 32],
        }
    }
}

pub type WNDPROC = unsafe extern "system" fn(HWND, UINT, WPARAM, LPARAM) -> LRESULT;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WNDCLASSEXW {
    pub cb_size: UINT,
    pub style: UINT,
    pub lpfn_wnd_proc: Option<WNDPROC>,
    pub cb_cls_extra: i32,
    pub cb_wnd_extra: i32,
    pub h_instance: HINSTANCE,
    pub h_icon: HICON,
    pub h_cursor: HCURSOR,
    pub hbr_background: HBRUSH,
    pub lpsz_menu_name: *const u16,
    pub lpsz_class_name: *const u16,
    pub h_icon_sm: HICON,
}

impl Default for WNDCLASSEXW {
    fn default() -> Self {
        Self {
            cb_size: std::mem::size_of::<Self>() as UINT,
            style: 0,
            lpfn_wnd_proc: None,
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: ptr::null_mut(),
            h_icon: ptr::null_mut(),
            h_cursor: ptr::null_mut(),
            hbr_background: ptr::null_mut(),
            lpsz_menu_name: ptr::null(),
            lpsz_class_name: ptr::null(),
            h_icon_sm: ptr::null_mut(),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct BITMAPINFOHEADER {
    pub bi_size: DWORD,
    pub bi_width: LONG,
    pub bi_height: LONG,
    pub bi_planes: WORD,
    pub bi_bit_count: WORD,
    pub bi_compression: DWORD,
    pub bi_size_image: DWORD,
    pub bi_x_pels_per_meter: LONG,
    pub bi_y_pels_per_meter: LONG,
    pub bi_clr_used: DWORD,
    pub bi_clr_important: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RGBQUAD {
    pub rgb_blue: u8,
    pub rgb_green: u8,
    pub rgb_red: u8,
    pub rgb_reserved: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct BITMAPINFO {
    pub bmi_header: BITMAPINFOHEADER,
    pub bmi_colors: [RGBQUAD; 1],
}

#[repr(C)]
pub struct SYMBOL_INFOW {
    pub size_of_struct: DWORD,
    pub type_index: DWORD,
    pub reserved: [u64; 2],
    pub index: DWORD,
    pub size: DWORD,
    pub mod_base: u64,
    pub flags: DWORD,
    pub value: u64,
    pub address: u64,
    pub register: DWORD,
    pub scope: DWORD,
    pub tag: DWORD,
    pub name_len: DWORD,
    pub max_name_len: DWORD,
    pub name: [u16; MAX_SYM_NAME],
}

pub type WNDENUMPROC = unsafe extern "system" fn(hwnd: HWND, lparam: LPARAM) -> BOOL;

#[link(name = "kernel32")]
unsafe extern "system" {
    pub fn GetLastError() -> DWORD;
    pub fn CloseHandle(h_object: HANDLE) -> BOOL;
    pub fn CreatePipe(
        h_read_pipe: *mut HANDLE,
        h_write_pipe: *mut HANDLE,
        lp_pipe_attributes: *const SECURITY_ATTRIBUTES,
        n_size: DWORD,
    ) -> BOOL;
    pub fn SetHandleInformation(h_object: HANDLE, dw_mask: DWORD, dw_flags: DWORD) -> BOOL;
    pub fn ReadFile(
        h_file: HANDLE,
        lp_buffer: *mut c_void,
        n_number_of_bytes_to_read: DWORD,
        lp_number_of_bytes_read: *mut DWORD,
        lp_overlapped: *mut c_void,
    ) -> BOOL;
    pub fn CreateFileW(
        lp_file_name: *const u16,
        dw_desired_access: DWORD,
        dw_share_mode: DWORD,
        lp_security_attributes: *const SECURITY_ATTRIBUTES,
        dw_creation_disposition: DWORD,
        dw_flags_and_attributes: DWORD,
        h_template_file: HANDLE,
    ) -> HANDLE;
    pub fn SetErrorMode(u_mode: UINT) -> UINT;
    pub fn CreateJobObjectW(
        lp_job_attributes: *const SECURITY_ATTRIBUTES,
        lp_name: *const u16,
    ) -> HANDLE;
    pub fn SetInformationJobObject(
        h_job: HANDLE,
        job_object_information_class: DWORD,
        lp_job_object_information: *const c_void,
        cb_job_object_information_length: DWORD,
    ) -> BOOL;
    pub fn AssignProcessToJobObject(h_job: HANDLE, h_process: HANDLE) -> BOOL;
    pub fn CreateProcessW(
        lp_application_name: *const u16,
        lp_command_line: *mut u16,
        lp_process_attributes: *const SECURITY_ATTRIBUTES,
        lp_thread_attributes: *const SECURITY_ATTRIBUTES,
        b_inherit_handles: BOOL,
        dw_creation_flags: DWORD,
        lp_environment: *const c_void,
        lp_current_directory: *const u16,
        lp_startup_info: *const STARTUPINFOW,
        lp_process_information: *mut PROCESS_INFORMATION,
    ) -> BOOL;
    pub fn ResumeThread(h_thread: HANDLE) -> DWORD;
    pub fn SuspendThread(h_thread: HANDLE) -> DWORD;
    pub fn TerminateProcess(h_process: HANDLE, u_exit_code: UINT) -> BOOL;
    pub fn WaitForSingleObject(h_handle: HANDLE, dw_milliseconds: DWORD) -> DWORD;
    pub fn WaitForDebugEvent(lp_debug_event: *mut DEBUG_EVENT, dw_milliseconds: DWORD) -> BOOL;
    pub fn ContinueDebugEvent(
        dw_process_id: DWORD,
        dw_thread_id: DWORD,
        dw_continue_status: DWORD,
    ) -> BOOL;
    pub fn GetThreadContext(h_thread: HANDLE, lp_context: *mut CONTEXT) -> BOOL;
    pub fn ReadProcessMemory(
        h_process: HANDLE,
        lp_base_address: *const c_void,
        lp_buffer: *mut c_void,
        n_size: usize,
        lp_number_of_bytes_read: *mut usize,
    ) -> BOOL;
    pub fn GetFinalPathNameByHandleW(
        h_file: HANDLE,
        lpsz_file_path: *mut u16,
        cch_file_path: DWORD,
        dw_flags: DWORD,
    ) -> DWORD;
    pub fn GetModuleHandleW(lp_module_name: *const u16) -> HMODULE;
    pub fn GetProcAddress(h_module: HMODULE, lp_proc_name: *const u8) -> *const c_void;
    pub fn OutputDebugStringW(lp_output_string: *const u16);
    pub fn OpenProcess(
        dw_desired_access: DWORD,
        b_inherit_handle: BOOL,
        dw_process_id: DWORD,
    ) -> HANDLE;
    pub fn QueryFullProcessImageNameW(
        h_process: HANDLE,
        dw_flags: DWORD,
        lp_exe_name: *mut u16,
        lpdw_size: *mut DWORD,
    ) -> BOOL;
}

#[link(name = "user32")]
unsafe extern "system" {
    pub fn EnumWindows(lp_enum_func: WNDENUMPROC, lparam: LPARAM) -> BOOL;
    pub fn IsWindow(hwnd: HWND) -> BOOL;
    pub fn IsWindowVisible(hwnd: HWND) -> BOOL;
    pub fn IsIconic(hwnd: HWND) -> BOOL;
    pub fn IsHungAppWindow(hwnd: HWND) -> BOOL;
    pub fn GetWindowThreadProcessId(hwnd: HWND, lpdw_process_id: *mut DWORD) -> DWORD;
    pub fn GetWindowTextLengthW(hwnd: HWND) -> i32;
    pub fn GetWindowTextW(hwnd: HWND, lp_string: *mut u16, n_max_count: i32) -> i32;
    pub fn SetWindowTextW(hwnd: HWND, lp_string: *const u16) -> BOOL;
    pub fn GetClassNameW(hwnd: HWND, lp_class_name: *mut u16, n_max_count: i32) -> i32;
    pub fn GetWindowRect(hwnd: HWND, lp_rect: *mut RECT) -> BOOL;
    pub fn GetClientRect(hwnd: HWND, lp_rect: *mut RECT) -> BOOL;
    pub fn GetDC(hwnd: HWND) -> HDC;
    pub fn ReleaseDC(hwnd: HWND, hdc: HDC) -> i32;
    pub fn PrintWindow(hwnd: HWND, hdc_blt: HDC, n_flags: UINT) -> BOOL;
    pub fn PostMessageW(hwnd: HWND, msg: UINT, wparam: WPARAM, lparam: LPARAM) -> BOOL;
    pub fn SendMessageTimeoutW(
        hwnd: HWND,
        msg: UINT,
        wparam: WPARAM,
        lparam: LPARAM,
        fu_flags: UINT,
        u_timeout: UINT,
        lpdw_result: *mut usize,
    ) -> LRESULT;
    pub fn GetForegroundWindow() -> HWND;
    pub fn GetAncestor(hwnd: HWND, ga_flags: UINT) -> HWND;
    pub fn RegisterClassExW(lpwcx: *const WNDCLASSEXW) -> ATOM;
    pub fn CreateWindowExW(
        dw_ex_style: DWORD,
        lp_class_name: *const u16,
        lp_window_name: *const u16,
        dw_style: DWORD,
        x: i32,
        y: i32,
        n_width: i32,
        n_height: i32,
        h_wnd_parent: HWND,
        h_menu: HMENU,
        h_instance: HINSTANCE,
        lp_param: *mut c_void,
    ) -> HWND;
    pub fn DefWindowProcW(hwnd: HWND, msg: UINT, wparam: WPARAM, lparam: LPARAM) -> LRESULT;
    pub fn ShowWindow(hwnd: HWND, n_cmd_show: i32) -> BOOL;
    pub fn UpdateWindow(hwnd: HWND) -> BOOL;
    pub fn DestroyWindow(hwnd: HWND) -> BOOL;
    pub fn GetMessageW(
        lp_msg: *mut MSG,
        hwnd: HWND,
        w_msg_filter_min: UINT,
        w_msg_filter_max: UINT,
    ) -> BOOL;
    pub fn TranslateMessage(lp_msg: *const MSG) -> BOOL;
    pub fn DispatchMessageW(lp_msg: *const MSG) -> LRESULT;
    pub fn PostQuitMessage(n_exit_code: i32);
    pub fn SetTimer(
        hwnd: HWND,
        n_id_event: usize,
        u_elapse: UINT,
        lp_timer_func: *const c_void,
    ) -> usize;
    pub fn KillTimer(hwnd: HWND, u_id_event: usize) -> BOOL;
    pub fn BeginPaint(hwnd: HWND, lp_paint: *mut PAINTSTRUCT) -> HDC;
    pub fn EndPaint(hwnd: HWND, lp_paint: *const PAINTSTRUCT) -> BOOL;
    pub fn FillRect(hdc: HDC, lprc: *const RECT, hbr: HBRUSH) -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    pub fn CreateCompatibleDC(hdc: HDC) -> HDC;
    pub fn DeleteDC(hdc: HDC) -> BOOL;
    pub fn CreateDIBSection(
        hdc: HDC,
        pbmi: *const BITMAPINFO,
        usage: UINT,
        ppv_bits: *mut *mut c_void,
        h_section: HANDLE,
        offset: DWORD,
    ) -> HBITMAP;
    pub fn SelectObject(hdc: HDC, h: HGDIOBJ) -> HGDIOBJ;
    pub fn DeleteObject(ho: HGDIOBJ) -> BOOL;
    pub fn CreateSolidBrush(color: DWORD) -> HBRUSH;
}

#[link(name = "ole32")]
unsafe extern "system" {
    pub fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: DWORD) -> HRESULT;
    pub fn CoUninitialize();
    pub fn CoCreateInstance(
        rclsid: *const GUID,
        p_unk_outer: *mut c_void,
        dw_cls_context: DWORD,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT;
}

#[link(name = "oleaut32")]
unsafe extern "system" {
    pub fn SysAllocStringLen(str_in: *const u16, ui: UINT) -> BSTR;
    pub fn SysStringLen(pbstr: BSTR) -> UINT;
    pub fn SysFreeString(bstr_string: BSTR);
}

/// Owned Win32 `HANDLE` that automatically calls `CloseHandle` on drop.
pub struct OwnedHandle(HANDLE);

impl OwnedHandle {
    pub fn new(raw: HANDLE) -> Option<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(raw))
        }
    }

    pub fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: OwnedHandle exclusively owns this Win32 handle.
            unsafe {
                let _ = CloseHandle(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

// SAFETY: Win32 kernel HANDLEs (pipes, processes, jobs) are process-wide tokens safe to move across threads.
unsafe impl Send for OwnedHandle {}

/// Encodes a Rust string as NUL-terminated UTF-16 for Win32 `*W` APIs.
pub fn to_wide_null(s: &str) -> Vec<u16> {
    let mut wide: Vec<u16> = s.encode_utf16().collect();
    wide.push(0);
    wide
}

/// Decodes a UTF-16 slice up to the first NUL unit (lossy on unpaired surrogates).
pub fn from_wide(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end])
}

/// Queries the executable basename (e.g., `"windowsterminal.exe"`) for `pid` without elevated rights.
pub fn query_process_image_basename(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    // SAFETY: PROCESS_QUERY_LIMITED_INFORMATION requests minimal read-only process metadata.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
    let handle = OwnedHandle::new(raw)?;
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as DWORD;
    // SAFETY: handle is valid for the duration of this call; buf has `len` UTF-16 code units.
    let ok = unsafe { QueryFullProcessImageNameW(handle.raw(), 0, buf.as_mut_ptr(), &mut len) };
    if ok == 0 || len == 0 {
        return None;
    }
    let full = from_wide(&buf[..(len as usize).min(buf.len())]);
    std::path::Path::new(&full)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
}

type IsWow64ProcessFn = unsafe extern "system" fn(HANDLE, *mut BOOL) -> BOOL;
type Wow64GetThreadContextFn = unsafe extern "system" fn(HANDLE, *mut WOW64_CONTEXT) -> BOOL;

fn kernel32_proc(name: &[u8]) -> Option<*const c_void> {
    debug_assert!(name.ends_with(b"\0"));
    let k32_wide = to_wide_null("kernel32.dll");
    // SAFETY: kernel32.dll is permanently loaded in every Win32 process; strings are NUL-terminated.
    unsafe {
        let hmod = GetModuleHandleW(k32_wide.as_ptr());
        if hmod.is_null() {
            return None;
        }
        let proc = GetProcAddress(hmod, name.as_ptr());
        if proc.is_null() { None } else { Some(proc) }
    }
}

pub fn is_wow64_process(h_process: HANDLE) -> bool {
    static FN_PTR: OnceLock<Option<IsWow64ProcessFn>> = OnceLock::new();
    let func = *FN_PTR.get_or_init(|| {
        kernel32_proc(b"IsWow64Process\0").map(|p| {
            // SAFETY: GetProcAddress returned kernel32!IsWow64Process matching IsWow64ProcessFn ABI.
            unsafe { std::mem::transmute::<*const c_void, IsWow64ProcessFn>(p) }
        })
    });
    let Some(f) = func else {
        return false;
    };
    let mut result: BOOL = 0;
    // SAFETY: h_process is a valid process handle and result is a valid out pointer.
    let ok = unsafe { f(h_process, &mut result) };
    ok != 0 && result != 0
}

pub fn wow64_get_thread_context(h_thread: HANDLE, ctx: &mut WOW64_CONTEXT) -> bool {
    static FN_PTR: OnceLock<Option<Wow64GetThreadContextFn>> = OnceLock::new();
    let func = *FN_PTR.get_or_init(|| {
        kernel32_proc(b"Wow64GetThreadContext\0").map(|p| {
            // SAFETY: GetProcAddress returned kernel32!Wow64GetThreadContext matching Wow64GetThreadContextFn ABI.
            unsafe { std::mem::transmute::<*const c_void, Wow64GetThreadContextFn>(p) }
        })
    });
    let Some(f) = func else {
        return false;
    };
    // SAFETY: h_thread is a valid thread handle and ctx is a properly sized WOW64_CONTEXT.
    unsafe { f(h_thread, ctx as *mut WOW64_CONTEXT) != 0 }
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

static DBGHELP_LOCK: Mutex<()> = Mutex::new(());

/// Optional dynamic `dbghelp.dll` session for symbol resolution on crash/hang.
/// Holds `DBGHELP_LOCK` for its entire lifetime because Win32 `dbghelp.dll` APIs are single-threaded.
pub struct DbgHelpSession {
    _lib: Library,
    h_process: HANDLE,
    sym_load_module: Option<SymLoadModuleExWFn>,
    sym_from_addr: Option<SymFromAddrWFn>,
    sym_cleanup: Option<SymCleanupFn>,
    initialized: bool,
    // Dropped AFTER `Drop::drop` runs `SymCleanup`, preserving single-threaded dbghelp exclusivity.
    _lock: MutexGuard<'static, ()>,
}

impl DbgHelpSession {
    pub fn try_new(h_process: HANDLE) -> Option<Self> {
        let lock = DBGHELP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: Loading standard system dbghelp.dll dynamically while holding DBGHELP_LOCK.
        let lib = unsafe { Library::new("dbghelp.dll").ok()? };
        // SAFETY: Resolving documented Win32 dbghelp.dll entry points with exact extern "system" signatures.
        unsafe {
            let sym_set_options: Option<SymSetOptionsFn> = lib
                .get::<SymSetOptionsFn>(b"SymSetOptions\0")
                .ok()
                .map(|s| *s);
            let sym_init: SymInitializeWFn = *lib.get::<SymInitializeWFn>(b"SymInitializeW\0").ok()?;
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

            if let Some(set_opts) = sym_set_options {
                let _ = set_opts(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS | SYMOPT_LOAD_LINES);
            }
            if sym_init(h_process, ptr::null(), FALSE) == 0 {
                return None;
            }
            Some(Self {
                _lib: lib,
                h_process,
                sym_load_module,
                sym_from_addr,
                sym_cleanup,
                initialized: true,
                _lock: lock,
            })
        }
    }

    pub fn load_module(&self, image_path: &str, base: u64, size: u32) {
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

    pub fn symbol_from_addr(&self, addr: u64) -> Option<(String, u64)> {
        let from_addr = self.sym_from_addr?;
        let mut info = SYMBOL_INFOW {
            // Offset of `name` field + 1 WCHAR per Win32 SYMBOL_INFOW documentation = 88 bytes.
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
}

impl Drop for DbgHelpSession {
    fn drop(&mut self) {
        if self.initialized {
            if let Some(cleanup) = self.sym_cleanup {
                // SAFETY: Paired with successful SymInitializeW for h_process.
                unsafe {
                    let _ = cleanup(self.h_process);
                }
            }
            self.initialized = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn win32_struct_sizes_and_alignments() {
        assert_eq!(size_of::<CONTEXT>(), 1232, "x64 CONTEXT must be 1232 bytes");
        assert_eq!(align_of::<CONTEXT>(), 16, "x64 CONTEXT must be 16-byte aligned");
        assert_eq!(offset_of!(CONTEXT, context_flags), 48);
        assert_eq!(offset_of!(CONTEXT, rax), 120);
        assert_eq!(offset_of!(CONTEXT, rsp), 152);
        assert_eq!(offset_of!(CONTEXT, rip), 248);

        assert_eq!(
            size_of::<WOW64_CONTEXT>(),
            716,
            "WOW64_CONTEXT must be 716 bytes"
        );
        assert_eq!(offset_of!(WOW64_CONTEXT, float_save), 28);
        assert_eq!(offset_of!(WOW64_CONTEXT, ebp), 180);
        assert_eq!(offset_of!(WOW64_CONTEXT, eip), 184);
        assert_eq!(offset_of!(WOW64_CONTEXT, esp), 196);

        assert_eq!(size_of::<STARTUPINFOW>(), 104);
        assert_eq!(size_of::<SECURITY_ATTRIBUTES>(), 24);
        assert_eq!(size_of::<JOBOBJECT_BASIC_LIMIT_INFORMATION>(), 64);
        assert_eq!(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>(), 144);
        assert_eq!(size_of::<DEBUG_EVENT>(), 176);
        assert_eq!(size_of::<BITMAPINFOHEADER>(), 40);
        assert_eq!(offset_of!(SYMBOL_INFOW, name), 84);
        assert_eq!(size_of::<GUID>(), 16);
        assert_eq!(size_of::<WNDCLASSEXW>(), 80);
        assert_eq!(size_of::<MSG>(), 48);
        assert_eq!(size_of::<PAINTSTRUCT>(), 72);
    }

    #[test]
    fn wide_string_roundtrip() {
        let w = to_wide_null("agy-probe UTF8 café");
        assert_eq!(*w.last().unwrap(), 0);
        assert_eq!(from_wide(&w), "agy-probe UTF8 café");
    }
}
