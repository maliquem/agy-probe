use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::ptr;
use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};

use clap::{Parser, Subcommand};

use agy_probe::debugger::{self, RunExpectations, RunOptionsEx};
use agy_probe::mcp;
use agy_probe::pe::{self, BinaryInspectOptionsEx, DirAuditOptions};
use agy_probe::uia::{self, UiActOptions, UiActOptionsEx, UiBatchOptions, UiTreeOptions, UiTreeOptionsEx};
use agy_probe::win32_ffi::*;
use agy_probe::window::{self, WindowInspectOptions, WindowInspectOptionsEx};

#[derive(Parser)]
#[command(
    name = "agy-probe",
    version,
    about = "Pure-Rust headless Win32 crash, PE binary & offscreen window forensic inspector + MCP server"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect a PE32, PE32+, or raw binary file and validate imported DLLs
    Binary {
        #[arg(long)]
        path: PathBuf,
        #[arg(long)]
        no_resolve_imports: bool,
        #[arg(long = "extra-search-dir")]
        extra_search_dirs: Vec<PathBuf>,
        #[arg(long)]
        compare_with: Option<PathBuf>,
        #[arg(long)]
        strings: bool,
        #[arg(long = "scan-pattern")]
        scan_patterns: Vec<String>,
    },
    /// Audit a game or recomp directory for arch mismatches, proxy overrides, LAA & PDB coverage
    DirAudit {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        recursive: bool,
        #[arg(long, default_value_t = 64)]
        max_files: usize,
        #[arg(long = "extra-search-dir")]
        extra_search_dirs: Vec<PathBuf>,
    },
    /// Run a Windows executable hidden & muted under Win32 Debug API
    Run {
        #[arg(long)]
        exe: PathBuf,
        #[arg(long)]
        cwd: Option<PathBuf>,
        #[arg(long, default_value_t = 15_000)]
        timeout_ms: u64,
        #[arg(long)]
        allow_audio: bool,
        #[arg(long)]
        debug_children: bool,
        #[arg(long)]
        normal_priority: bool,
        #[arg(long)]
        wait_for_window_ms: Option<u64>,
        #[arg(long, default_value_t = 150)]
        capture_delay_ms: u64,
        #[arg(long)]
        capture_png: Option<PathBuf>,
        #[arg(long)]
        client_only: bool,
        #[arg(long)]
        compare_with_png: Option<PathBuf>,
        #[arg(long)]
        diff_png: Option<PathBuf>,
        #[arg(long)]
        diff_tolerance: Option<u8>,
        #[arg(long)]
        motion_check_ms: Option<u64>,
        #[arg(long = "smoke-key")]
        smoke_keys: Vec<u16>,
        #[arg(long)]
        close_after_smoke: bool,
        #[arg(long, default_value_t = 1_500)]
        graceful_close_ms: u64,
        #[arg(long)]
        expect_exit_code: Option<u32>,
        #[arg(long)]
        expect_no_crash: bool,
        #[arg(long = "expect-stdout")]
        expect_stdout: Vec<String>,
        #[arg(long)]
        expect_stderr_empty: bool,
        #[arg(long = "expect-module")]
        expect_module: Vec<String>,
        #[arg(long)]
        expect_window_not_blank: bool,
        #[arg(long)]
        expect_no_letterbox: bool,
        #[arg(long)]
        expect_no_pillarbox: bool,
        #[arg(long)]
        expect_not_frozen: bool,
        #[arg(long)]
        expect_max_golden_diff_ratio: Option<f64>,
        #[arg(long)]
        expect_max_peak_mb: Option<u64>,
        #[arg(long = "env", value_name = "KEY=VAL")]
        env_overrides: Vec<String>,
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Enumerate HWNDs, capture offscreen PNGs via PrintWindow, or post isolated messages
    Window {
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long)]
        hwnd: Option<String>,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        class: Option<String>,
        #[arg(long)]
        include_hidden: Option<bool>,
        #[arg(long)]
        capture_png: Option<PathBuf>,
        #[arg(long)]
        client_only: bool,
        #[arg(long)]
        compare_with_png: Option<PathBuf>,
        #[arg(long)]
        diff_png: Option<PathBuf>,
        #[arg(long)]
        diff_tolerance: Option<u8>,
        #[arg(long)]
        motion_check_ms: Option<u64>,
        #[arg(long)]
        wait_for_window_ms: Option<u64>,
        #[arg(long)]
        close: bool,
        #[arg(long)]
        vk_code: Option<u16>,
        #[arg(long)]
        check_agy_vision: bool,
    },
    /// Inspect a window's UI Automation tree without stealing focus (in-memory refs only)
    UiTree {
        #[arg(long)]
        hwnd: Option<String>,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        class: Option<String>,
        #[arg(long)]
        root_ref: Option<String>,
        #[arg(long)]
        include_hidden: Option<bool>,
        #[arg(long)]
        max_depth: Option<usize>,
        #[arg(long)]
        max_nodes: Option<usize>,
        #[arg(long)]
        skeleton: bool,
        #[arg(long)]
        raw_view: bool,
        #[arg(long)]
        interactive_only: bool,
        #[arg(long)]
        role: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        exact_name: bool,
        #[arg(long)]
        fallback_capture_png: Option<PathBuf>,
        #[arg(long)]
        auto_vision_fallback: bool,
        #[arg(long)]
        check_agy_vision: bool,
        #[arg(long)]
        diff_from_snapshot: Option<u64>,
        #[arg(long)]
        diff_only: bool,
    },
    /// Execute a focusless UI Automation or Win32 control action (invoke, set_value, toggle, etc.)
    UiAct {
        #[arg(long)]
        action: String,
        #[arg(long = "ref")]
        element_ref: Option<String>,
        #[arg(long)]
        hwnd: Option<String>,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        class: Option<String>,
        #[arg(long)]
        include_hidden: Option<bool>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        automation_id: Option<String>,
        #[arg(long)]
        role: Option<String>,
        #[arg(long)]
        exact_name: bool,
        #[arg(long, default_value_t = 0)]
        index: usize,
        #[arg(long)]
        raw_view: bool,
        #[arg(long)]
        value: Option<String>,
        #[arg(long)]
        vk_code: Option<u16>,
        #[arg(long)]
        allow_restricted_target: bool,
        #[arg(long)]
        range_value: Option<f64>,
        #[arg(long)]
        scroll_horizontal: Option<String>,
        #[arg(long)]
        scroll_vertical: Option<String>,
        #[arg(long)]
        scroll_percent_x: Option<f64>,
        #[arg(long)]
        scroll_percent_y: Option<f64>,
        #[arg(long)]
        wait_timeout_ms: Option<u64>,
        #[arg(long)]
        expect_name: Option<String>,
        #[arg(long)]
        expect_value: Option<String>,
        #[arg(long)]
        expect_toggle_state: Option<String>,
        #[arg(long)]
        expect_enabled: Option<bool>,
    },
    /// Execute a multi-step focusless UI Automation batch from JSON
    UiBatch {
        #[arg(long, conflicts_with = "file")]
        json: Option<String>,
        #[arg(long, conflicts_with = "json")]
        file: Option<PathBuf>,
    },
    /// Run the MCP stdio server (newline & Content-Length framing)
    Mcp,
    /// Hidden self-test helper used by integration tests
    #[command(name = "__self-test", hide = true)]
    SelfTest {
        mode: String,
    },
}

#[inline(never)]
fn trigger_access_violation() -> u8 {
    // SAFETY: Intentional invalid read at 0xDEAD strictly inside hidden `__self-test access_violation` mode.
    // Using `*const u8` (align 1) avoids Rust debug alignment precondition aborts so the CPU actually faults on 0xDEAD.
    unsafe { core::ptr::read_volatile(0xDEADusize as *const u8) }
}

static UI_FIXTURE_STATUS_HWND: AtomicIsize = AtomicIsize::new(0);
static UI_FIXTURE_CLICKS: AtomicU32 = AtomicU32::new(0);
const UI_FIXTURE_BTN_ID: usize = 101;
const UI_FIXTURE_EDIT_ID: usize = 102;
const UI_FIXTURE_CHECK_ID: usize = 103;
const UI_FIXTURE_STATUS_ID: usize = 104;
const UI_FIXTURE_TIMER_ID: usize = 1;

unsafe extern "system" fn ui_fixture_wnd_proc(
    hwnd: HWND,
    msg: UINT,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_COMMAND => {
            let ctrl_id = wparam & 0xFFFF;
            if ctrl_id == UI_FIXTURE_BTN_ID {
                let count = UI_FIXTURE_CLICKS.fetch_add(1, Ordering::Relaxed) + 1;
                let status_hwnd = UI_FIXTURE_STATUS_HWND.load(Ordering::Relaxed) as HWND;
                if !status_hwnd.is_null() {
                    let txt = to_wide_null(&format!("clicked:{count}"));
                    // SAFETY: status_hwnd is a live child STATIC control created on this thread; txt is NUL-terminated.
                    unsafe {
                        let _ = SetWindowTextW(status_hwnd, txt.as_ptr());
                    }
                }
                return 0;
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_TIMER => {
            if wparam == UI_FIXTURE_TIMER_ID {
                unsafe {
                    let _ = KillTimer(hwnd, UI_FIXTURE_TIMER_ID);
                    let _ = DestroyWindow(hwnd);
                }
                return 0;
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_CLOSE => {
            unsafe {
                let _ = KillTimer(hwnd, UI_FIXTURE_TIMER_ID);
                let _ = DestroyWindow(hwnd);
            }
            0
        }
        WM_DESTROY => {
            unsafe {
                PostQuitMessage(0);
            }
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

unsafe extern "system" fn ui_empty_fixture_wnd_proc(
    hwnd: HWND,
    msg: UINT,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            // SAFETY: Standard Win32 BeginPaint/EndPaint pair inside WM_PAINT.
            unsafe {
                let hdc = BeginPaint(hwnd, &mut ps);
                if !hdc.is_null() {
                    let mut cr = RECT::default();
                    let _ = GetClientRect(hwnd, &mut cr);
                    let mid = (cr.left + cr.right) / 2;
                    let left_rc = RECT {
                        left: cr.left,
                        top: cr.top,
                        right: mid,
                        bottom: cr.bottom,
                    };
                    let right_rc = RECT {
                        left: mid,
                        top: cr.top,
                        right: cr.right,
                        bottom: cr.bottom,
                    };
                    let br_left = CreateSolidBrush(0x0050_2010);
                    let br_right = CreateSolidBrush(0x00D0_B030);
                    if !br_left.is_null() {
                        let _ = FillRect(hdc, &left_rc, br_left);
                        let _ = DeleteObject(br_left as HGDIOBJ);
                    }
                    if !br_right.is_null() {
                        let _ = FillRect(hdc, &right_rc, br_right);
                        let _ = DeleteObject(br_right as HGDIOBJ);
                    }
                }
                let _ = EndPaint(hwnd, &ps);
            }
            0
        }
        WM_TIMER => {
            if wparam == UI_FIXTURE_TIMER_ID {
                unsafe {
                    let _ = KillTimer(hwnd, UI_FIXTURE_TIMER_ID);
                    let _ = DestroyWindow(hwnd);
                }
                return 0;
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_CLOSE => {
            unsafe {
                let _ = KillTimer(hwnd, UI_FIXTURE_TIMER_ID);
                let _ = DestroyWindow(hwnd);
            }
            0
        }
        WM_DESTROY => {
            unsafe {
                PostQuitMessage(0);
            }
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn run_ui_fixture(with_controls: bool) -> ExitCode {
    let class_str = if with_controls {
        "AgyProbeUiFixtureClass"
    } else {
        "AgyProbeEmptyGpuFixtureClass"
    };
    let title_str = if with_controls {
        "AgyProbeUiFixture"
    } else {
        "AgyProbeEmptyGpuFixture"
    };
    let class_w = to_wide_null(class_str);
    let title_w = to_wide_null(title_str);

    // SAFETY: Registers a lightweight process-local window class and creates an offscreen
    // WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW window shown with SW_SHOWNOACTIVATE (zero focus theft).
    unsafe {
        let hinst = GetModuleHandleW(ptr::null());
        let wc = WNDCLASSEXW {
            lpfn_wnd_proc: Some(if with_controls {
                ui_fixture_wnd_proc
            } else {
                ui_empty_fixture_wnd_proc
            }),
            h_instance: hinst,
            hbr_background: (COLOR_WINDOW + 1) as HBRUSH,
            lpsz_class_name: class_w.as_ptr(),
            ..WNDCLASSEXW::default()
        };
        if RegisterClassExW(&wc) == 0 {
            eprintln!("RegisterClassExW failed: {}", GetLastError());
            return ExitCode::from(5);
        }

        let hwnd = CreateWindowExW(
            WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW,
            class_w.as_ptr(),
            title_w.as_ptr(),
            WS_OVERLAPPEDWINDOW,
            -16000,
            -16000,
            420,
            260,
            ptr::null_mut(),
            ptr::null_mut(),
            hinst,
            ptr::null_mut(),
        );
        if hwnd.is_null() {
            eprintln!("CreateWindowExW failed: {}", GetLastError());
            return ExitCode::from(6);
        }

        if with_controls {
            let btn_cls = to_wide_null("BUTTON");
            let edit_cls = to_wide_null("EDIT");
            let static_cls = to_wide_null("STATIC");

            let apply_txt = to_wide_null("ApplyBtn");
            let _ = CreateWindowExW(
                0,
                btn_cls.as_ptr(),
                apply_txt.as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                16,
                16,
                120,
                32,
                hwnd,
                UI_FIXTURE_BTN_ID as HMENU,
                hinst,
                ptr::null_mut(),
            );

            // Preceding STATIC label supplies UIA CurrentName ("SearchBox") for the adjacent EDIT control.
            let search_lbl = to_wide_null("SearchBox");
            let _ = CreateWindowExW(
                0,
                static_cls.as_ptr(),
                search_lbl.as_ptr(),
                WS_CHILD | WS_VISIBLE,
                16,
                56,
                90,
                24,
                hwnd,
                105 as HMENU,
                hinst,
                ptr::null_mut(),
            );

            let empty_txt = to_wide_null("");
            let _ = CreateWindowExW(
                0,
                edit_cls.as_ptr(),
                empty_txt.as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_BORDER | WS_TABSTOP | ES_LEFT | ES_AUTOHSCROLL,
                112,
                56,
                220,
                26,
                hwnd,
                UI_FIXTURE_EDIT_ID as HMENU,
                hinst,
                ptr::null_mut(),
            );

            let check_txt = to_wide_null("EnableOpt");
            let _ = CreateWindowExW(
                0,
                btn_cls.as_ptr(),
                check_txt.as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                16,
                96,
                160,
                28,
                hwnd,
                UI_FIXTURE_CHECK_ID as HMENU,
                hinst,
                ptr::null_mut(),
            );

            let status_txt = to_wide_null("clicked:0");
            let status_hwnd = CreateWindowExW(
                0,
                static_cls.as_ptr(),
                status_txt.as_ptr(),
                WS_CHILD | WS_VISIBLE,
                16,
                140,
                240,
                28,
                hwnd,
                UI_FIXTURE_STATUS_ID as HMENU,
                hinst,
                ptr::null_mut(),
            );
            UI_FIXTURE_STATUS_HWND.store(status_hwnd as isize, Ordering::Relaxed);
            UI_FIXTURE_CLICKS.store(0, Ordering::Relaxed);
        }

        // Show without activating so foreground focus never moves.
        let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        let _ = UpdateWindow(hwnd);
        // Safety self-exit timer after 25 seconds so tests never orphan GUI processes.
        let _ = SetTimer(hwnd, UI_FIXTURE_TIMER_ID, 25_000, ptr::null());

        println!("READY hwnd=0x{:x} pid={}", hwnd as usize, std::process::id());
        let _ = std::io::stdout().flush();

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
            let _ = TranslateMessage(&msg);
            let _ = DispatchMessageW(&msg);
        }
    }
    ExitCode::SUCCESS
}

fn run_self_test(mode: &str) -> ExitCode {
    match mode {
        "clean_exit" => {
            println!("agy-probe self-test stdout ok");
            eprintln!("agy-probe self-test stderr ok");
            let msg = to_wide_null("agy-probe debug string clean_exit");
            // SAFETY: msg is NUL-terminated UTF-16.
            unsafe {
                OutputDebugStringW(msg.as_ptr());
            }
            let _ = std::io::stdout().flush();
            let _ = std::io::stderr().flush();
            ExitCode::SUCCESS
        }
        "debug_string" => {
            let msg = to_wide_null("agy-probe debug string marker 42");
            // SAFETY: msg is NUL-terminated UTF-16.
            unsafe {
                OutputDebugStringW(msg.as_ptr());
            }
            ExitCode::SUCCESS
        }
        "access_violation" => {
            let msg = to_wide_null("agy-probe about to fault at 0xDEAD");
            unsafe {
                OutputDebugStringW(msg.as_ptr());
            }
            let v = std::hint::black_box(trigger_access_violation());
            println!("{v}");
            ExitCode::from(1)
        }
        "timeout_hang" => {
            println!("agy-probe entering sleep");
            let _ = std::io::stdout().flush();
            std::thread::sleep(std::time::Duration::from_secs(30));
            ExitCode::SUCCESS
        }
        "spawn_child" => {
            let exe = match std::env::current_exe() {
                Ok(p) => p,
                Err(_) => return ExitCode::from(3),
            };
            let status = std::process::Command::new(exe)
                .args(["__self-test", "clean_exit"])
                .status();
            match status {
                Ok(st) if st.success() => ExitCode::SUCCESS,
                _ => ExitCode::from(4),
            }
        }
        "ui_fixture" => run_ui_fixture(true),
        "ui_empty_fixture" => run_ui_fixture(false),
        other => {
            eprintln!("unknown self-test mode: {other}");
            ExitCode::from(2)
        }
    }
}

fn parse_env_pairs(pairs: &[String]) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for pair in pairs {
        let Some((k, v)) = pair.split_once('=') else {
            return Err(format!("invalid --env '{pair}', expected KEY=VAL"));
        };
        if k.is_empty() {
            return Err(format!("empty env key in '{pair}'"));
        }
        map.insert(k.to_string(), v.to_string());
    }
    Ok(map)
}

fn print_json_result<T: serde::Serialize>(res: agy_probe::Result<T>) -> ExitCode {
    match res {
        Ok(report) => match serde_json::to_string_pretty(&report) {
            Ok(json) => {
                println!("{json}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("serialization error: {e}");
                ExitCode::from(1)
            }
        },
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::SelfTest { mode } => run_self_test(&mode),
        Commands::Mcp => match mcp::serve_stdio() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("mcp error: {e}");
                ExitCode::from(1)
            }
        },
        Commands::Binary {
            path,
            no_resolve_imports,
            extra_search_dirs,
            compare_with,
            strings,
            scan_patterns,
        } => {
            let opts = BinaryInspectOptionsEx {
                path,
                resolve_imports: !no_resolve_imports,
                extra_search_dirs,
                compare_with,
                extract_strings: strings,
                scan_patterns,
            };
            print_json_result(pe::inspect_binary_ex(&opts))
        }
        Commands::DirAudit {
            dir,
            recursive,
            max_files,
            extra_search_dirs,
        } => {
            let opts = DirAuditOptions {
                dir,
                recursive,
                max_files,
                extra_search_dirs,
            };
            print_json_result(pe::inspect_directory(&opts))
        }
        Commands::Run {
            exe,
            cwd,
            timeout_ms,
            allow_audio,
            debug_children,
            normal_priority,
            wait_for_window_ms,
            capture_delay_ms,
            capture_png,
            client_only,
            compare_with_png,
            diff_png,
            diff_tolerance,
            motion_check_ms,
            smoke_keys,
            close_after_smoke,
            graceful_close_ms,
            expect_exit_code,
            expect_no_crash,
            expect_stdout,
            expect_stderr_empty,
            expect_module,
            expect_window_not_blank,
            expect_no_letterbox,
            expect_no_pillarbox,
            expect_not_frozen,
            expect_max_golden_diff_ratio,
            expect_max_peak_mb,
            env_overrides,
            args,
        } => {
            let env = match parse_env_pairs(&env_overrides) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
            };
            let has_expect = expect_exit_code.is_some()
                || expect_no_crash
                || !expect_stdout.is_empty()
                || expect_stderr_empty
                || !expect_module.is_empty()
                || expect_window_not_blank
                || expect_no_letterbox
                || expect_no_pillarbox
                || expect_not_frozen
                || expect_max_golden_diff_ratio.is_some()
                || expect_max_peak_mb.is_some();
            let expect = if has_expect {
                Some(RunExpectations {
                    exit_code: expect_exit_code,
                    no_crash: expect_no_crash,
                    stdout_contains: expect_stdout,
                    stderr_empty: expect_stderr_empty,
                    module_loaded: expect_module,
                    window_not_blank: expect_window_not_blank,
                    no_letterbox: expect_no_letterbox,
                    no_pillarbox: expect_no_pillarbox,
                    not_frozen: expect_not_frozen,
                    max_golden_diff_ratio: expect_max_golden_diff_ratio,
                    max_peak_mb: expect_max_peak_mb,
                })
            } else {
                None
            };
            let opts = RunOptionsEx {
                exe,
                args,
                cwd,
                env,
                timeout_ms,
                allow_audio,
                debug_children,
                normal_priority,
                wait_for_window_ms,
                capture_delay_ms,
                smoke_keys,
                capture_png,
                client_only,
                compare_with_png,
                diff_png,
                diff_tolerance,
                motion_check_ms,
                close_after_smoke,
                graceful_close_ms,
                expect,
            };
            print_json_result(debugger::run_probe_ex(&opts))
        }
        Commands::Window {
            pid,
            hwnd,
            title,
            class,
            include_hidden,
            capture_png,
            client_only,
            compare_with_png,
            diff_png,
            diff_tolerance,
            motion_check_ms,
            wait_for_window_ms,
            close,
            vk_code,
            check_agy_vision,
        } => {
            let opts = WindowInspectOptionsEx {
                base: WindowInspectOptions {
                    pid,
                    hwnd,
                    title_contains: title,
                    class_contains: class,
                    include_hidden,
                    capture_png,
                    close,
                    vk_code,
                    post_message: None,
                    check_agy_vision,
                },
                client_only,
                compare_with_png,
                diff_png,
                diff_tolerance,
                motion_check_ms,
                wait_for_window_ms,
            };
            print_json_result(window::inspect_window_ex(&opts))
        }
        Commands::UiTree {
            hwnd,
            pid,
            title,
            class,
            root_ref,
            include_hidden,
            max_depth,
            max_nodes,
            skeleton,
            raw_view,
            interactive_only,
            role,
            name,
            exact_name,
            fallback_capture_png,
            auto_vision_fallback,
            check_agy_vision,
            diff_from_snapshot,
            diff_only,
        } => {
            let opts = UiTreeOptionsEx {
                base: UiTreeOptions {
                    hwnd,
                    pid,
                    title_contains: title,
                    class_contains: class,
                    root_ref,
                    include_hidden,
                    max_depth,
                    max_nodes,
                    skeleton,
                    raw_view,
                    interactive_only,
                    role,
                    name_contains: name,
                    exact_name,
                    fallback_capture_png,
                    auto_vision_fallback,
                    check_agy_vision,
                },
                diff_from_snapshot,
                diff_only,
            };
            print_json_result(uia::inspect_ui_tree_ex(&opts))
        }
        Commands::UiAct {
            action,
            element_ref,
            hwnd,
            pid,
            title,
            class,
            include_hidden,
            name,
            automation_id,
            role,
            exact_name,
            index,
            raw_view,
            value,
            vk_code,
            allow_restricted_target,
            range_value,
            scroll_horizontal,
            scroll_vertical,
            scroll_percent_x,
            scroll_percent_y,
            wait_timeout_ms,
            expect_name,
            expect_value,
            expect_toggle_state,
            expect_enabled,
        } => {
            let opts = UiActOptionsEx {
                base: UiActOptions {
                    action,
                    element_ref,
                    hwnd,
                    pid,
                    title_contains: title,
                    class_contains: class,
                    include_hidden,
                    name,
                    automation_id,
                    role,
                    exact_name,
                    index,
                    raw_view,
                    value,
                    vk_code,
                    allow_restricted_target,
                },
                range_value,
                scroll_horizontal,
                scroll_vertical,
                scroll_percent_x,
                scroll_percent_y,
                wait_timeout_ms,
                expect_name,
                expect_value,
                expect_toggle_state,
                expect_enabled,
            };
            print_json_result(uia::act_on_ui_element_ex(&opts))
        }
        Commands::UiBatch { json, file } => {
            let raw = match (json, file) {
                (Some(j), None) => j,
                (None, Some(path)) => match std::fs::read_to_string(&path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("error reading {}: {e}", path.display());
                        return ExitCode::from(1);
                    }
                },
                _ => {
                    eprintln!("error: provide either --json <STRING> or --file <PATH>");
                    return ExitCode::from(2);
                }
            };
            let opts: UiBatchOptions = match serde_json::from_str(&raw) {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("error parsing UiBatchOptions JSON: {e}");
                    return ExitCode::from(2);
                }
            };
            print_json_result(uia::act_ui_batch(&opts))
        }
    }
}
