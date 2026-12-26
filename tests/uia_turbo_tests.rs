use std::ffi::c_void;
use std::io::{BufRead, BufReader};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::ptr;
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use agy_probe::uia::{
    self, IID_IUIAUTOMATION_CACHE_REQUEST, IID_IUIAUTOMATION_CONDITION,
    IID_IUIAUTOMATION_RANGE_VALUE_PATTERN, IID_IUIAUTOMATION_SCROLL_PATTERN,
    UIA_AUTOMATION_ID_PROPERTY_ID, UIA_BOUNDING_RECTANGLE_PROPERTY_ID,
    UIA_CLASS_NAME_PROPERTY_ID, UIA_CONTROL_TYPE_PROPERTY_ID, UIA_IS_ENABLED_PROPERTY_ID,
    UIA_IS_OFFSCREEN_PROPERTY_ID, UIA_NAME_PROPERTY_ID, UIA_NATIVE_WINDOW_HANDLE_PROPERTY_ID,
    UIA_RANGE_VALUE_PATTERN_ID, UIA_SCROLL_PATTERN_ID, UiActOptions, UiActOptionsEx,
    UiBatchOptions, UiTreeOptions, UiTreeOptionsEx,
};
use agy_probe::win32_ffi::{
    COLOR_WINDOW, CREATE_NO_WINDOW, CreateWindowExW, DefWindowProcW, DestroyWindow,
    DispatchMessageW, GetForegroundWindow, GetLastError, GetMessageW, GetModuleHandleW, HBRUSH,
    HMENU, HWND, KillTimer, LPARAM, LRESULT, MSG, PostMessageW, PostQuitMessage, RegisterClassExW,
    SW_SHOWNOACTIVATE, SendMessageTimeoutW, SetTimer, ShowWindow, SMTO_ABORTIFHUNG,
    TranslateMessage, UINT, UpdateWindow, WM_CLOSE, WM_DESTROY, WM_TIMER, WNDCLASSEXW, WPARAM,
    WS_BORDER, WS_CHILD, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_OVERLAPPEDWINDOW, WS_TABSTOP,
    WS_VISIBLE, to_wide_null,
};
use agy_probe::window::{self, WindowInspectOptions};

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
            // SAFETY: Isolated WM_CLOSE posted strictly to our own test fixture window.
            unsafe {
                let _ = PostMessageW(self.hwnd_usize as HWND, WM_CLOSE, 0, 0);
            }
        }
        for _ in 0..20 {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn count_legacy_agent_desktop_snapshots() -> usize {
    let Some(home) = std::env::var_os("USERPROFILE") else {
        return 0;
    };
    let dir = PathBuf::from(home).join(".agent-desktop").join("snapshots");
    match std::fs::read_dir(dir) {
        Ok(rd) => rd.filter_map(|e| e.ok()).count(),
        Err(_) => 0,
    }
}

// ============================================================================
// Offscreen Win32 Trackbar + Scrollable ListBox Fixture (Dedicated GUI Thread)
// ============================================================================

#[repr(C)]
struct INITCOMMONCONTROLSEX {
    dw_size: u32,
    dw_icc: u32,
}

#[link(name = "comctl32")]
unsafe extern "system" {
    fn InitCommonControlsEx(picce: *const INITCOMMONCONTROLSEX) -> i32;
}

const ICC_BAR_CLASSES: u32 = 0x0000_0004;
const WS_VSCROLL: u32 = 0x0020_0000;
const TBS_AUTOTICKS: u32 = 0x0001;
const TBM_SETRANGE: u32 = 0x0406;
const TBM_SETPOS: u32 = 0x0405;
const LBS_NOTIFY: u32 = 0x0001;
const LB_ADDSTRING: u32 = 0x0180;
const SLIDER_CTRL_ID: usize = 201;
const LISTBOX_CTRL_ID: usize = 202;
const RANGE_FIXTURE_TIMER_ID: usize = 9;

unsafe extern "system" fn range_scroll_wnd_proc(
    hwnd: HWND,
    msg: UINT,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_TIMER => {
            if wparam == RANGE_FIXTURE_TIMER_ID {
                unsafe {
                    let _ = KillTimer(hwnd, RANGE_FIXTURE_TIMER_ID);
                    let _ = DestroyWindow(hwnd);
                }
                return 0;
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_CLOSE => {
            unsafe {
                let _ = KillTimer(hwnd, RANGE_FIXTURE_TIMER_ID);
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

struct RangeScrollFixtureGuard {
    hwnd_usize: usize,
    hwnd_hex: String,
    join: Option<JoinHandle<()>>,
}

impl RangeScrollFixtureGuard {
    fn spawn() -> Self {
        let (tx, rx) = mpsc::channel::<Result<usize, String>>();
        let join = thread::spawn(move || {
            let icc = INITCOMMONCONTROLSEX {
                dw_size: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
                dw_icc: ICC_BAR_CLASSES,
            };
            // SAFETY: Standard comctl32 initialization for msctls_trackbar32.
            unsafe {
                let _ = InitCommonControlsEx(&icc);
            }

            let cls_name = format!(
                "AgyProbeRangeScrollFixture_{}_{:?}",
                std::process::id(),
                thread::current().id()
            );
            let cls_w = to_wide_null(&cls_name);
            let title_w = to_wide_null("AgyProbeRangeScrollFixture");

            // SAFETY: Creates an offscreen WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW window with a
            // real Win32 Trackbar slider and a scrollable ListBox on a dedicated message-pump thread.
            unsafe {
                let hinst = GetModuleHandleW(ptr::null());
                let wc = WNDCLASSEXW {
                    lpfn_wnd_proc: Some(range_scroll_wnd_proc),
                    h_instance: hinst,
                    hbr_background: (COLOR_WINDOW + 1) as HBRUSH,
                    lpsz_class_name: cls_w.as_ptr(),
                    ..WNDCLASSEXW::default()
                };
                if RegisterClassExW(&wc) == 0 {
                    let _ = tx.send(Err(format!("RegisterClassExW failed: {}", GetLastError())));
                    return;
                }

                let hwnd = CreateWindowExW(
                    WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW,
                    cls_w.as_ptr(),
                    title_w.as_ptr(),
                    WS_OVERLAPPEDWINDOW,
                    -16000,
                    -16000,
                    460,
                    320,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    hinst,
                    ptr::null_mut(),
                );
                if hwnd.is_null() {
                    let _ = tx.send(Err(format!("CreateWindowExW failed: {}", GetLastError())));
                    return;
                }

                // Preceding STATIC label names the Trackbar ("VolumeSlider") in UIA.
                let static_cls = to_wide_null("STATIC");
                let slider_lbl = to_wide_null("VolumeSlider");
                let _ = CreateWindowExW(
                    0,
                    static_cls.as_ptr(),
                    slider_lbl.as_ptr(),
                    WS_CHILD | WS_VISIBLE,
                    16,
                    16,
                    120,
                    24,
                    hwnd,
                    205 as HMENU,
                    hinst,
                    ptr::null_mut(),
                );

                // Win32 Trackbar slider (0..=100, initial value 25)
                let trackbar_cls = to_wide_null("msctls_trackbar32");
                let empty_w = to_wide_null("");
                let slider_hwnd = CreateWindowExW(
                    0,
                    trackbar_cls.as_ptr(),
                    empty_w.as_ptr(),
                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | TBS_AUTOTICKS,
                    140,
                    16,
                    260,
                    32,
                    hwnd,
                    SLIDER_CTRL_ID as HMENU,
                    hinst,
                    ptr::null_mut(),
                );
                if !slider_hwnd.is_null() {
                    let mut res = 0usize;
                    let range_lparam = ((100usize << 16) | 0usize) as LPARAM;
                    let _ = SendMessageTimeoutW(
                        slider_hwnd,
                        TBM_SETRANGE,
                        1,
                        range_lparam,
                        SMTO_ABORTIFHUNG,
                        500,
                        &mut res,
                    );
                    let _ = SendMessageTimeoutW(
                        slider_hwnd,
                        TBM_SETPOS,
                        1,
                        25,
                        SMTO_ABORTIFHUNG,
                        500,
                        &mut res,
                    );
                }

                // Scrollable ListBox with 60 items -> exposes UIA IUIAutomationScrollPattern
                let lb_cls = to_wide_null("LISTBOX");
                let lb_hwnd = CreateWindowExW(
                    0,
                    lb_cls.as_ptr(),
                    empty_w.as_ptr(),
                    WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL | WS_TABSTOP | LBS_NOTIFY,
                    16,
                    68,
                    380,
                    160,
                    hwnd,
                    LISTBOX_CTRL_ID as HMENU,
                    hinst,
                    ptr::null_mut(),
                );
                if !lb_hwnd.is_null() {
                    let mut res = 0usize;
                    for i in 0..60 {
                        let item_w = to_wide_null(&format!("Mod Entry {i:02}"));
                        let _ = SendMessageTimeoutW(
                            lb_hwnd,
                            LB_ADDSTRING,
                            0,
                            item_w.as_ptr() as LPARAM,
                            SMTO_ABORTIFHUNG,
                            500,
                            &mut res,
                        );
                    }
                }

                let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
                let _ = UpdateWindow(hwnd);
                let _ = SetTimer(hwnd, RANGE_FIXTURE_TIMER_ID, 25_000, ptr::null());

                let _ = tx.send(Ok(hwnd as usize));

                let mut msg = MSG::default();
                while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
                    let _ = TranslateMessage(&msg);
                    let _ = DispatchMessageW(&msg);
                }
            }
        });

        let hwnd_usize = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("fixture thread startup")
            .expect("create range/scroll fixture window");
        Self {
            hwnd_usize,
            hwnd_hex: format!("0x{hwnd_usize:x}"),
            join: Some(join),
        }
    }
}

impl Drop for RangeScrollFixtureGuard {
    fn drop(&mut self) {
        if self.hwnd_usize != 0 {
            // SAFETY: Post isolated WM_CLOSE to our own test fixture window.
            unsafe {
                let _ = PostMessageW(self.hwnd_usize as *mut c_void, WM_CLOSE, 0, 0);
            }
        }
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

// ============================================================================
// Integration Tests
// ============================================================================

#[test]
fn uia_turbo_com_constants_and_guids_verified() {
    // Pattern & Property IDs verified against Windows SDK / llvm-mingw uiautomationclient.h
    assert_eq!(UIA_RANGE_VALUE_PATTERN_ID, 10003);
    assert_eq!(UIA_SCROLL_PATTERN_ID, 10004);
    assert_eq!(UIA_BOUNDING_RECTANGLE_PROPERTY_ID, 30001);
    assert_eq!(UIA_CONTROL_TYPE_PROPERTY_ID, 30003);
    assert_eq!(UIA_NAME_PROPERTY_ID, 30005);
    assert_eq!(UIA_IS_ENABLED_PROPERTY_ID, 30010);
    assert_eq!(UIA_AUTOMATION_ID_PROPERTY_ID, 30011);
    assert_eq!(UIA_CLASS_NAME_PROPERTY_ID, 30012);
    assert_eq!(UIA_NATIVE_WINDOW_HANDLE_PROPERTY_ID, 30020);
    assert_eq!(UIA_IS_OFFSCREEN_PROPERTY_ID, 30022);

    assert_eq!(IID_IUIAUTOMATION_CONDITION.data1, 0x352F_FBA8);
    assert_eq!(IID_IUIAUTOMATION_CACHE_REQUEST.data1, 0xB32A_92B5);
    assert_eq!(IID_IUIAUTOMATION_RANGE_VALUE_PATTERN.data1, 0x5921_3F4F);
    assert_eq!(IID_IUIAUTOMATION_SCROLL_PATTERN.data1, 0x88F4_D42A);
}

#[test]
fn uia_turbo_cached_walk_accuracy_speed_and_zero_focus_theft() {
    let snapshots_before = count_legacy_agent_desktop_snapshots();
    let fixture = UiFixtureGuard::spawn("ui_fixture");

    let tree = uia::inspect_ui_tree(&UiTreeOptions {
        hwnd: Some(fixture.hwnd_hex.clone()),
        ..Default::default()
    })
    .expect("cached inspect_ui_tree");

    assert!(
        tree.used_cache_request,
        "expected IUIAutomationCacheRequest to be active during tree walk"
    );
    assert_eq!(tree.pid, fixture.pid);
    assert!(!tree.gpu_rendered_hint);
    assert!(tree.client_uia_children >= 4);

    // Verify all fixture controls have exact IDs, roles, values, states, and valid bounding rects.
    let apply = tree
        .nodes
        .iter()
        .find(|n| n.automation_id == "101")
        .expect("ApplyBtn node");
    assert_eq!(apply.role, "button");
    assert_eq!(apply.name, "ApplyBtn");
    assert!(apply.enabled);
    assert!(apply.rect[2] > 0 && apply.rect[3] > 0);

    let search = tree
        .nodes
        .iter()
        .find(|n| n.automation_id == "102")
        .expect("SearchBox edit node");
    assert_eq!(search.role, "edit");
    assert_eq!(search.value.as_deref(), Some(""));
    assert!(search.enabled);
    assert!(search.rect[2] > 0 && search.rect[3] > 0);

    let chk = tree
        .nodes
        .iter()
        .find(|n| n.automation_id == "103")
        .expect("EnableOpt checkbox node");
    assert_eq!(chk.role, "checkbox");
    assert_eq!(chk.name, "EnableOpt");
    assert_eq!(chk.toggle_state.as_deref(), Some("off"));
    assert!(chk.enabled);
    assert!(chk.rect[2] > 0 && chk.rect[3] > 0);

    let status = tree
        .nodes
        .iter()
        .find(|n| n.automation_id == "104")
        .expect("clicked:0 status label node");
    assert_eq!(status.role, "text");
    assert_eq!(status.name, "clicked:0");
    assert!(status.rect[2] > 0 && status.rect[3] > 0);

    // Subtree walk via root_ref should also hydrate cache request cleanly.
    let sub = uia::inspect_ui_tree(&UiTreeOptions {
        root_ref: Some(apply.node_ref.clone()),
        ..Default::default()
    })
    .expect("cached root_ref subtree walk");
    assert!(sub.used_cache_request);
    assert_eq!(sub.nodes[0].name, "ApplyBtn");

    // Benchmark sanity check: 5 repeated cached walks must complete quickly without leaking handles.
    let bench_start = Instant::now();
    let mut total_walk_ms = 0u64;
    for _ in 0..5 {
        let rep = uia::inspect_ui_tree(&UiTreeOptions {
            hwnd: Some(fixture.hwnd_hex.clone()),
            ..Default::default()
        })
        .expect("bench cached walk");
        assert!(rep.used_cache_request);
        assert_eq!(rep.node_count, tree.node_count);
        total_walk_ms += rep.walk_ms;
    }
    let bench_elapsed = bench_start.elapsed();
    assert!(
        bench_elapsed < Duration::from_secs(5),
        "5 cached tree walks took too long: {bench_elapsed:?} (sum walk_ms={total_walk_ms})"
    );

    // Zero focus theft and zero disk snapshot files.
    let fg = unsafe { GetForegroundWindow() } as usize;
    assert_ne!(
        fg, fixture.hwnd_usize,
        "cached tree walk must never steal foreground focus"
    );
    assert_eq!(snapshots_before, count_legacy_agent_desktop_snapshots());
}

#[test]
fn uia_turbo_snapshot_diff_and_diff_only_minimal_nodes() {
    let fixture = UiFixtureGuard::spawn("ui_fixture");

    // Snapshot 1 (baseline)
    let snap1 = uia::inspect_ui_tree_ex(&UiTreeOptionsEx {
        base: UiTreeOptions {
            hwnd: Some(fixture.hwnd_hex.clone()),
            ..Default::default()
        },
        ..Default::default()
    })
    .expect("snapshot 1");
    assert!(snap1.used_cache_request);
    assert!(snap1.diff.is_none());
    let full_count = snap1.node_count;
    assert!(full_count >= 6, "expected >=6 nodes in full tree, got {full_count}");

    // Mutate SearchBox, EnableOpt, and ApplyBtn (which increments clicked:0 -> clicked:1)
    uia::act_on_ui_element(&UiActOptions {
        action: "set_value".into(),
        hwnd: Some(fixture.hwnd_hex.clone()),
        automation_id: Some("102".into()),
        value: Some("diff-test-value".into()),
        ..Default::default()
    })
    .expect("set_value SearchBox");

    uia::act_on_ui_element(&UiActOptions {
        action: "toggle".into(),
        hwnd: Some(fixture.hwnd_hex.clone()),
        automation_id: Some("103".into()),
        ..Default::default()
    })
    .expect("toggle EnableOpt");

    uia::act_on_ui_element(&UiActOptions {
        action: "invoke".into(),
        hwnd: Some(fixture.hwnd_hex.clone()),
        automation_id: Some("101".into()),
        ..Default::default()
    })
    .expect("invoke ApplyBtn");

    // Wait cleanly for WM_COMMAND label update instead of manual sleep!
    uia::act_on_ui_element_ex(&UiActOptionsEx {
        base: UiActOptions {
            action: "wait_for".into(),
            hwnd: Some(fixture.hwnd_hex.clone()),
            automation_id: Some("104".into()),
            ..Default::default()
        },
        wait_timeout_ms: Some(2000),
        expect_name: Some("clicked:1".into()),
        ..Default::default()
    })
    .expect("wait_for clicked:1");

    // Snapshot 2 with diff_from_snapshot + diff_only=true
    let snap2 = uia::inspect_ui_tree_ex(&UiTreeOptionsEx {
        base: UiTreeOptions {
            hwnd: Some(fixture.hwnd_hex.clone()),
            ..Default::default()
        },
        diff_from_snapshot: Some(snap1.snapshot_id),
        diff_only: true,
    })
    .expect("snapshot 2 diff_only");

    let diff = snap2.diff.as_ref().expect("UiTreeDiff populated");
    assert_eq!(diff.base_snapshot_id, snap1.snapshot_id);
    assert!(
        diff.unchanged_count >= 3,
        "expected unchanged nodes omitted: {diff:?}"
    );
    assert!(
        snap2.nodes.len() < full_count,
        "diff_only must omit unchanged nodes: snap2={} vs full={full_count}",
        snap2.nodes.len()
    );
    assert_eq!(snap2.node_count, snap2.nodes.len());
    assert!(
        !snap2.nodes.iter().any(|n| n.automation_id == "101"),
        "unchanged ApplyBtn must not appear in diff_only nodes: {:?}",
        snap2.nodes
    );

    // Verify exact 3 changed controls in diff.changed
    let ch_search = diff
        .changed
        .iter()
        .find(|c| c.automation_id == "102")
        .expect("SearchBox change");
    assert_eq!(ch_search.old_value, Some(Some(String::new())));
    assert_eq!(
        ch_search.new_value,
        Some(Some("diff-test-value".to_string()))
    );

    let ch_toggle = diff
        .changed
        .iter()
        .find(|c| c.automation_id == "103")
        .expect("EnableOpt change");
    assert_eq!(ch_toggle.old_toggle_state, Some(Some("off".to_string())));
    assert_eq!(ch_toggle.new_toggle_state, Some(Some("on".to_string())));

    let ch_status = diff
        .changed
        .iter()
        .find(|c| c.automation_id == "104")
        .expect("clicked status change");
    assert_eq!(ch_status.old_name.as_deref(), Some("clicked:0"));
    assert_eq!(ch_status.new_name.as_deref(), Some("clicked:1"));

    // Also verify diff_from_snapshot with diff_only=false retains FULL node list alongside diff
    let snap2_full = uia::inspect_ui_tree_ex(&UiTreeOptionsEx {
        base: UiTreeOptions {
            hwnd: Some(fixture.hwnd_hex.clone()),
            ..Default::default()
        },
        diff_from_snapshot: Some(snap1.snapshot_id),
        diff_only: false,
    })
    .expect("snapshot 2 diff_only=false");
    assert_eq!(snap2_full.node_count, full_count);
    assert_eq!(snap2_full.nodes.len(), full_count);
    assert!(
        snap2_full.nodes.iter().any(|n| n.automation_id == "101"),
        "diff_only=false must still include unchanged ApplyBtn"
    );
    assert!(snap2_full.diff.is_some());

    // Chained diff from snap2 with no changes must yield 0 returned nodes & unchanged_count == full_count!
    let snap3 = uia::inspect_ui_tree_ex(&UiTreeOptionsEx {
        base: UiTreeOptions {
            hwnd: Some(fixture.hwnd_hex.clone()),
            ..Default::default()
        },
        diff_from_snapshot: Some(snap2.snapshot_id),
        diff_only: true,
    })
    .expect("snapshot 3 chained zero-change diff");
    let diff3 = snap3.diff.as_ref().expect("diff3");
    assert_eq!(snap3.node_count, 0);
    assert!(snap3.nodes.is_empty());
    assert!(diff3.added.is_empty());
    assert!(diff3.removed.is_empty());
    assert!(diff3.changed.is_empty());
    assert_eq!(diff3.unchanged_count, full_count);

    // Error cases: invalid base snapshot & diff_only without base snapshot
    assert!(
        uia::inspect_ui_tree_ex(&UiTreeOptionsEx {
            base: UiTreeOptions {
                hwnd: Some(fixture.hwnd_hex.clone()),
                ..Default::default()
            },
            diff_from_snapshot: Some(999_999_999),
            diff_only: false,
        })
        .is_err()
    );
    assert!(
        uia::inspect_ui_tree_ex(&UiTreeOptionsEx {
            base: UiTreeOptions {
                hwnd: Some(fixture.hwnd_hex.clone()),
                ..Default::default()
            },
            diff_from_snapshot: None,
            diff_only: true,
        })
        .is_err()
    );
}

#[test]
fn uia_turbo_wait_for_immediate_delayed_state_change_and_timeout() {
    let fixture = UiFixtureGuard::spawn("ui_fixture");

    // 1. Immediate match on already-existing control
    let t0 = Instant::now();
    let immediate = uia::act_on_ui_element_ex(&UiActOptionsEx {
        base: UiActOptions {
            action: "wait_for".into(),
            hwnd: Some(fixture.hwnd_hex.clone()),
            role: Some("button".into()),
            name: Some("ApplyBtn".into()),
            ..Default::default()
        },
        wait_timeout_ms: Some(2000),
        expect_enabled: Some(true),
        ..Default::default()
    })
    .expect("immediate wait_for ApplyBtn");
    assert!(immediate.ok);
    assert_eq!(immediate.name, "ApplyBtn");
    assert!(immediate.mechanism.starts_with("uia_wait_for("));
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "immediate wait_for should return quickly, took {:?}",
        t0.elapsed()
    );

    // 2. Real async state transition: invoke ApplyBtn from a background thread after 120ms
    //    while wait_for actively polls for automation_id=104 to become "clicked:1".
    let hwnd_for_bg = fixture.hwnd_hex.clone();
    let bg = thread::spawn(move || {
        thread::sleep(Duration::from_millis(120));
        uia::act_on_ui_element(&UiActOptions {
            action: "invoke".into(),
            hwnd: Some(hwnd_for_bg),
            automation_id: Some("101".into()),
            ..Default::default()
        })
        .expect("bg invoke ApplyBtn");
    });

    let wait_started = Instant::now();
    let waited = uia::act_on_ui_element_ex(&UiActOptionsEx {
        base: UiActOptions {
            action: "wait_for".into(),
            hwnd: Some(fixture.hwnd_hex.clone()),
            automation_id: Some("104".into()),
            ..Default::default()
        },
        wait_timeout_ms: Some(3000),
        expect_name: Some("clicked:1".into()),
        ..Default::default()
    })
    .expect("wait_for async clicked:1");
    bg.join().expect("bg thread join");
    assert!(waited.ok);
    assert_eq!(waited.name, "clicked:1");
    assert!(
        wait_started.elapsed() >= Duration::from_millis(80),
        "expected wait_for to genuinely wait for delayed click"
    );

    // 2b. Verify wait_for with element_ref, expect_value, and expect_toggle_state
    let tree_for_ref = uia::inspect_ui_tree(&UiTreeOptions {
        hwnd: Some(fixture.hwnd_hex.clone()),
        ..Default::default()
    })
    .expect("tree for wait_for ref");
    let status_ref = tree_for_ref
        .nodes
        .iter()
        .find(|n| n.automation_id == "104")
        .unwrap()
        .node_ref
        .clone();

    let hwnd_bg2 = fixture.hwnd_hex.clone();
    let bg2 = thread::spawn(move || {
        thread::sleep(Duration::from_millis(90));
        uia::act_on_ui_element(&UiActOptions {
            action: "invoke".into(),
            hwnd: Some(hwnd_bg2),
            automation_id: Some("101".into()),
            ..Default::default()
        })
        .expect("bg2 invoke");
    });
    let waited_ref = uia::act_on_ui_element_ex(&UiActOptionsEx {
        base: UiActOptions {
            action: "wait_for".into(),
            element_ref: Some(status_ref),
            ..Default::default()
        },
        wait_timeout_ms: Some(2500),
        expect_name: Some("clicked:2".into()),
        ..Default::default()
    })
    .expect("wait_for by element_ref clicked:2");
    bg2.join().expect("bg2 join");
    assert_eq!(waited_ref.name, "clicked:2");

    uia::act_on_ui_element(&UiActOptions {
        action: "set_value".into(),
        hwnd: Some(fixture.hwnd_hex.clone()),
        automation_id: Some("102".into()),
        value: Some("expected-val".into()),
        ..Default::default()
    })
    .expect("set_value for expect_value");
    let w_val = uia::act_on_ui_element_ex(&UiActOptionsEx {
        base: UiActOptions {
            action: "wait_for".into(),
            hwnd: Some(fixture.hwnd_hex.clone()),
            automation_id: Some("102".into()),
            ..Default::default()
        },
        wait_timeout_ms: Some(1000),
        expect_value: Some("expected-val".into()),
        ..Default::default()
    })
    .expect("wait_for expect_value");
    assert_eq!(w_val.value.as_deref(), Some("expected-val"));

    uia::act_on_ui_element(&UiActOptions {
        action: "toggle".into(),
        hwnd: Some(fixture.hwnd_hex.clone()),
        automation_id: Some("103".into()),
        ..Default::default()
    })
    .expect("toggle for expect_toggle_state");
    let w_tog = uia::act_on_ui_element_ex(&UiActOptionsEx {
        base: UiActOptions {
            action: "wait_for".into(),
            hwnd: Some(fixture.hwnd_hex.clone()),
            automation_id: Some("103".into()),
            ..Default::default()
        },
        wait_timeout_ms: Some(1000),
        expect_toggle_state: Some("on".into()),
        ..Default::default()
    })
    .expect("wait_for expect_toggle_state");
    assert_eq!(w_tog.toggle_state.as_deref(), Some("on"));

    // 3. Clean timeout when condition is never met (also verify clamp floor >= 50ms)
    let clamp_started = Instant::now();
    let clamp_err = uia::act_on_ui_element_ex(&UiActOptionsEx {
        base: UiActOptions {
            action: "wait_for".into(),
            hwnd: Some(fixture.hwnd_hex.clone()),
            automation_id: Some("104".into()),
            ..Default::default()
        },
        wait_timeout_ms: Some(1), // clamped to 50ms
        expect_name: Some("never-appears-clamp".into()),
        ..Default::default()
    })
    .expect_err("clamped wait_for must time out");
    assert!(clamp_err.to_string().contains("limit 50ms"));
    assert!(clamp_started.elapsed() >= Duration::from_millis(40));

    let timeout_started = Instant::now();
    let err = uia::act_on_ui_element_ex(&UiActOptionsEx {
        base: UiActOptions {
            action: "wait_for".into(),
            hwnd: Some(fixture.hwnd_hex.clone()),
            automation_id: Some("104".into()),
            ..Default::default()
        },
        wait_timeout_ms: Some(150),
        expect_name: Some("clicked:999".into()),
        ..Default::default()
    })
    .expect_err("unmet wait_for must time out");
    let timeout_elapsed = timeout_started.elapsed();
    assert!(
        err.to_string().contains("wait_for timed out"),
        "unexpected timeout error: {err}"
    );
    assert!(
        timeout_elapsed >= Duration::from_millis(120) && timeout_elapsed < Duration::from_secs(2),
        "timeout duration unexpected: {timeout_elapsed:?}"
    );

    // 4. Fast-fail on missing selectors (must NOT wait 3000ms)
    let bad_started = Instant::now();
    let bad_err = uia::act_on_ui_element_ex(&UiActOptionsEx {
        base: UiActOptions {
            action: "wait_for".into(),
            ..Default::default()
        },
        wait_timeout_ms: Some(3000),
        ..Default::default()
    })
    .expect_err("wait_for with no selectors must fail immediately");
    assert!(bad_started.elapsed() < Duration::from_millis(500));
    assert!(bad_err.to_string().contains("invalid argument"));
}

#[test]
fn uia_turbo_act_ui_batch_four_step_sequence_and_policy_denied() {
    let fixture = UiFixtureGuard::spawn("ui_fixture");

    // 1. 4-step sequence in a single call: set_value -> toggle -> invoke -> wait_for clicked:1
    let batch = uia::act_ui_batch(&UiBatchOptions {
        hwnd: Some(fixture.hwnd_hex.clone()),
        steps: vec![
            UiActOptionsEx::from(UiActOptions {
                action: "set_value".into(),
                automation_id: Some("102".into()),
                value: Some("batch-mod-preset".into()),
                ..Default::default()
            }),
            UiActOptionsEx::from(UiActOptions {
                action: "toggle".into(),
                role: Some("checkbox".into()),
                name: Some("EnableOpt".into()),
                ..Default::default()
            }),
            UiActOptionsEx::from(UiActOptions {
                action: "invoke".into(),
                role: Some("button".into()),
                name: Some("ApplyBtn".into()),
                ..Default::default()
            }),
            UiActOptionsEx {
                base: UiActOptions {
                    action: "wait_for".into(),
                    automation_id: Some("104".into()),
                    ..Default::default()
                },
                wait_timeout_ms: Some(2500),
                expect_name: Some("clicked:1".into()),
                ..Default::default()
            },
        ],
        ..Default::default()
    })
    .expect("4-step act_ui_batch");

    assert!(batch.untrusted_screen_data);
    assert!(batch.ok, "batch failed: {batch:?}");
    assert_eq!(batch.completed_steps, 4);
    assert_eq!(batch.total_steps, 4);
    assert_eq!(batch.steps.len(), 4);
    assert_eq!(
        batch.steps[0].report.as_ref().unwrap().value.as_deref(),
        Some("batch-mod-preset")
    );
    assert_eq!(
        batch.steps[1]
            .report
            .as_ref()
            .unwrap()
            .toggle_state
            .as_deref(),
        Some("on")
    );
    assert!(batch.steps[2].ok);
    assert_eq!(
        batch.steps[3].report.as_ref().unwrap().name,
        "clicked:1"
    );

    // 2. stop_on_error=true stops immediately on first error
    let stopped = uia::act_ui_batch(&UiBatchOptions {
        hwnd: Some(fixture.hwnd_hex.clone()),
        stop_on_error: true,
        steps: vec![
            UiActOptionsEx::from(UiActOptions {
                action: "invoke".into(),
                automation_id: Some("999999".into()),
                ..Default::default()
            }),
            UiActOptionsEx::from(UiActOptions {
                action: "inspect".into(),
                automation_id: Some("104".into()),
                ..Default::default()
            }),
        ],
        ..Default::default()
    })
    .expect("stop_on_error=true batch");
    assert!(!stopped.ok);
    assert_eq!(stopped.completed_steps, 0);
    assert_eq!(stopped.total_steps, 2);
    assert_eq!(stopped.steps.len(), 1);
    assert!(!stopped.steps[0].ok);
    assert!(stopped.steps[0].error.is_some());

    // 3. stop_on_error=false continues executing remaining steps
    let continued = uia::act_ui_batch(&UiBatchOptions {
        hwnd: Some(fixture.hwnd_hex.clone()),
        stop_on_error: false,
        steps: vec![
            UiActOptionsEx::from(UiActOptions {
                action: "invoke".into(),
                automation_id: Some("999999".into()),
                ..Default::default()
            }),
            UiActOptionsEx::from(UiActOptions {
                action: "inspect".into(),
                automation_id: Some("104".into()),
                ..Default::default()
            }),
        ],
        ..Default::default()
    })
    .expect("stop_on_error=false batch");
    assert!(!continued.ok);
    assert_eq!(continued.completed_steps, 1);
    assert_eq!(continued.total_steps, 2);
    assert_eq!(continued.steps.len(), 2);
    assert!(!continued.steps[0].ok);
    assert!(continued.steps[1].ok);
    assert_eq!(
        continued.steps[1].report.as_ref().unwrap().name,
        "clicked:1"
    );

    // 4. Empty steps rejected cleanly
    assert!(uia::act_ui_batch(&UiBatchOptions::default()).is_err());

    // 5. POLICY_DENIED enforced on restricted targets inside act_ui_batch
    let err_range = uia::check_target_policy(
        "CASCADIA_HOSTING_WINDOW_CLASS",
        "PowerShell",
        Some("WindowsTerminal.exe"),
        "set_range_value",
        false,
    )
    .unwrap_err();
    assert!(err_range.to_string().contains("POLICY_DENIED"));

    let err_scroll = uia::check_target_policy(
        "Chrome_WidgetWin_1",
        "Antigravity",
        Some("Antigravity.exe"),
        "scroll",
        false,
    )
    .unwrap_err();
    assert!(err_scroll.to_string().contains("POLICY_DENIED"));

    // Deterministic live restricted-class window fixture (class="mintty" + child button)
    // proves POLICY_DENIED blocks both top-level and child-HWND GA_ROOT bypass in act_ui_batch on ANY machine!
    {
        let (rtx, rrx) = mpsc::channel::<(usize, usize)>();
        let r_handle = thread::spawn(move || {
            let cls_w = to_wide_null("mintty");
            let title_w = to_wide_null("SyntheticRestrictedTerminal");
            let btn_cls = to_wide_null("BUTTON");
            let btn_txt = to_wide_null("DangerBtn");
            unsafe {
                let hinst = GetModuleHandleW(ptr::null());
                let wc = WNDCLASSEXW {
                    lpfn_wnd_proc: Some(range_scroll_wnd_proc),
                    h_instance: hinst,
                    hbr_background: (COLOR_WINDOW + 1) as HBRUSH,
                    lpsz_class_name: cls_w.as_ptr(),
                    ..WNDCLASSEXW::default()
                };
                let _ = RegisterClassExW(&wc);
                let parent = CreateWindowExW(
                    WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW,
                    cls_w.as_ptr(),
                    title_w.as_ptr(),
                    WS_OVERLAPPEDWINDOW,
                    -16000,
                    -16000,
                    240,
                    120,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    hinst,
                    ptr::null_mut(),
                );
                let child = CreateWindowExW(
                    0,
                    btn_cls.as_ptr(),
                    btn_txt.as_ptr(),
                    WS_CHILD | WS_VISIBLE,
                    10,
                    10,
                    100,
                    28,
                    parent,
                    701 as HMENU,
                    hinst,
                    ptr::null_mut(),
                );
                let _ = ShowWindow(parent, SW_SHOWNOACTIVATE);
                let _ = SetTimer(parent, RANGE_FIXTURE_TIMER_ID, 25_000, ptr::null());
                let _ = rtx.send((parent as usize, child as usize));
                let mut msg = MSG::default();
                while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
                    let _ = TranslateMessage(&msg);
                    let _ = DispatchMessageW(&msg);
                }
            }
        });
        let (parent_usize, child_usize) = rrx.recv_timeout(Duration::from_secs(5)).expect("restricted fixture");
        struct Cleanup(usize, Option<JoinHandle<()>>);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                unsafe { let _ = PostMessageW(self.0 as HWND, WM_CLOSE, 0, 0); }
                if let Some(h) = self.1.take() { let _ = h.join(); }
            }
        }
        let _r_cleanup = Cleanup(parent_usize, Some(r_handle));

        // Direct top-level restricted target blocked in batch
        let denied_top = uia::act_ui_batch(&UiBatchOptions {
            hwnd: Some(format!("0x{parent_usize:x}")),
            allow_restricted_target: false,
            stop_on_error: true,
            steps: vec![
                UiActOptionsEx::from(UiActOptions {
                    action: "invoke".into(),
                    name: Some("DangerBtn".into()),
                    ..Default::default()
                }),
                UiActOptionsEx::from(UiActOptions {
                    action: "inspect".into(),
                    ..Default::default()
                }),
            ],
            ..Default::default()
        })
        .expect("top-level restricted batch");
        assert!(!denied_top.ok);
        assert_eq!(denied_top.completed_steps, 0);
        assert_eq!(denied_top.steps.len(), 1);
        assert!(denied_top.steps[0].error.as_deref().unwrap_or("").contains("POLICY_DENIED"));

        // Child HWND targeting inside restricted parent also blocked via GA_ROOT ancestor check
        let denied_child = uia::act_ui_batch(&UiBatchOptions {
            hwnd: Some(format!("0x{child_usize:x}")),
            allow_restricted_target: false,
            stop_on_error: true,
            steps: vec![UiActOptionsEx::from(UiActOptions {
                action: "post_key".into(),
                vk_code: Some(0x10),
                ..Default::default()
            })],
            ..Default::default()
        })
        .expect("child-hwnd restricted batch");
        assert!(!denied_child.ok);
        assert_eq!(denied_child.completed_steps, 0);
        assert!(denied_child.steps[0].error.as_deref().unwrap_or("").contains("POLICY_DENIED"));
    }

    // Live desktop restricted window test (never mutates; blocked before sending any message)
    let desktop = window::inspect_window(&WindowInspectOptions::default()).expect("enum desktop");
    if let Some(restricted) = desktop.windows.iter().find(|w| {
        let cls = w.class_name.to_ascii_lowercase();
        cls == "cascadia_hosting_window_class"
            || cls == "consolewindowclass"
            || cls == "mintty"
            || (cls == "chrome_widgetwin_1"
                && ["code", "antigravity", "cursor", "chrome", "edge", "brave"]
                    .iter()
                    .any(|t| w.title.to_ascii_lowercase().contains(t)))
    }) {
        let denied_batch = uia::act_ui_batch(&UiBatchOptions {
            hwnd: Some(restricted.hwnd_hex.clone()),
            allow_restricted_target: false,
            stop_on_error: true,
            steps: vec![
                UiActOptionsEx::from(UiActOptions {
                    action: "post_key".into(),
                    vk_code: Some(0x10),
                    ..Default::default()
                }),
                UiActOptionsEx::from(UiActOptions {
                    action: "inspect".into(),
                    ..Default::default()
                }),
            ],
            ..Default::default()
        })
        .expect("restricted batch returns report with POLICY_DENIED step error");
        assert!(!denied_batch.ok);
        assert_eq!(denied_batch.completed_steps, 0);
        assert_eq!(denied_batch.steps.len(), 1);
        assert!(
            denied_batch.steps[0]
                .error
                .as_deref()
                .unwrap_or("")
                .contains("POLICY_DENIED"),
            "expected POLICY_DENIED in batch step error: {:?}",
            denied_batch.steps[0]
        );
    }

    // Confirm focus never moved to fixture
    let fg = unsafe { GetForegroundWindow() } as usize;
    assert_ne!(fg, fixture.hwnd_usize);
}

#[test]
fn uia_turbo_live_range_value_slider_and_scroll_listbox_focusless() {
    let fixture = RangeScrollFixtureGuard::spawn();

    // 1. Cached tree walk extracts Slider's initial range_value == 25.0
    let snap1 = uia::inspect_ui_tree_ex(&UiTreeOptionsEx {
        base: UiTreeOptions {
            hwnd: Some(fixture.hwnd_hex.clone()),
            ..Default::default()
        },
        ..Default::default()
    })
    .expect("inspect range/scroll fixture");
    assert!(snap1.used_cache_request);

    let slider = snap1
        .nodes
        .iter()
        .find(|n| n.automation_id == SLIDER_CTRL_ID.to_string())
        .expect("Trackbar slider node");
    assert_eq!(slider.role, "slider");
    assert_eq!(
        slider.range_value,
        Some(25.0),
        "expected cached/tree range_value=25.0 on Win32 Trackbar: {slider:?}"
    );

    // 2. Focusless set_range_value (IUIAutomationRangeValuePattern::SetValue) -> 72.0
    let set_rep = uia::act_on_ui_element_ex(&UiActOptionsEx {
        base: UiActOptions {
            action: "set_range_value".into(),
            hwnd: Some(fixture.hwnd_hex.clone()),
            automation_id: Some(SLIDER_CTRL_ID.to_string()),
            ..Default::default()
        },
        range_value: Some(72.0),
        ..Default::default()
    })
    .expect("set_range_value on Trackbar");
    assert!(set_rep.ok);
    assert_eq!(set_rep.mechanism, "RangeValuePattern::SetValue");
    assert_eq!(set_rep.range_value, Some(72.0));
    assert_eq!(set_rep.range_min, Some(0.0));
    assert_eq!(set_rep.range_max, Some(100.0));

    // Also test out-of-bounds rejection (150.0 > max 100.0), NaN/Inf rejection, and numeric string fallback
    let oob = uia::act_on_ui_element_ex(&UiActOptionsEx {
        base: UiActOptions {
            action: "set_range_value".into(),
            hwnd: Some(fixture.hwnd_hex.clone()),
            automation_id: Some(SLIDER_CTRL_ID.to_string()),
            ..Default::default()
        },
        range_value: Some(150.0),
        ..Default::default()
    })
    .expect_err("out-of-bounds range_value must be rejected");
    assert!(oob.to_string().contains("outside valid bounds"));

    assert!(
        uia::act_on_ui_element_ex(&UiActOptionsEx {
            base: UiActOptions {
                action: "set_range_value".into(),
                hwnd: Some(fixture.hwnd_hex.clone()),
                automation_id: Some(SLIDER_CTRL_ID.to_string()),
                ..Default::default()
            },
            range_value: Some(f64::NAN),
            ..Default::default()
        })
        .is_err()
    );

    // Base act_on_ui_element numeric string fallback ("42") sets Trackbar cleanly
    let via_base = uia::act_on_ui_element(&UiActOptions {
        action: "set_range_value".into(),
        hwnd: Some(fixture.hwnd_hex.clone()),
        automation_id: Some(SLIDER_CTRL_ID.to_string()),
        value: Some("42".into()),
        ..Default::default()
    })
    .expect("set_range_value via base numeric string");
    assert_eq!(via_base.range_value, Some(42.0));

    // Restore back to 72.0 for diff test below
    let restore = uia::act_on_ui_element_ex(&UiActOptionsEx {
        base: UiActOptions {
            action: "set_range_value".into(),
            hwnd: Some(fixture.hwnd_hex.clone()),
            automation_id: Some(SLIDER_CTRL_ID.to_string()),
            ..Default::default()
        },
        range_value: Some(72.0),
        ..Default::default()
    })
    .expect("restore slider to 72.0");
    assert_eq!(restore.range_value, Some(72.0));

    // 3. Snapshot diff detects range_value change 25.0 -> 72.0
    let snap2 = uia::inspect_ui_tree_ex(&UiTreeOptionsEx {
        base: UiTreeOptions {
            hwnd: Some(fixture.hwnd_hex.clone()),
            ..Default::default()
        },
        diff_from_snapshot: Some(snap1.snapshot_id),
        diff_only: true,
    })
    .expect("diff after set_range_value");
    let diff = snap2.diff.as_ref().expect("diff");
    let slider_ch = diff
        .changed
        .iter()
        .find(|c| c.automation_id == SLIDER_CTRL_ID.to_string())
        .expect("slider change in diff");
    assert_eq!(slider_ch.old_range_value, Some(Some(25.0)));
    assert_eq!(slider_ch.new_range_value, Some(Some(72.0)));

    // 4. Focusless scroll on ListBox (IUIAutomationScrollPattern::Scroll & SetScrollPercent)
    let scroll_step = uia::act_on_ui_element_ex(&UiActOptionsEx {
        base: UiActOptions {
            action: "scroll".into(),
            hwnd: Some(fixture.hwnd_hex.clone()),
            automation_id: Some(LISTBOX_CTRL_ID.to_string()),
            ..Default::default()
        },
        scroll_vertical: Some("large_inc".into()),
        ..Default::default()
    })
    .expect("scroll large_inc on ListBox");
    assert!(scroll_step.ok);
    assert_eq!(scroll_step.mechanism, "ScrollPattern::Scroll");
    assert!(
        scroll_step.scroll_vertical_percent.unwrap_or(0.0) > 0.0,
        "expected vertical scroll percent > 0 after large_inc: {scroll_step:?}"
    );

    let scroll_pct = uia::act_on_ui_element_ex(&UiActOptionsEx {
        base: UiActOptions {
            action: "scroll".into(),
            hwnd: Some(fixture.hwnd_hex.clone()),
            automation_id: Some(LISTBOX_CTRL_ID.to_string()),
            ..Default::default()
        },
        scroll_percent_y: Some(80.0),
        ..Default::default()
    })
    .expect("SetScrollPercent(80%) on ListBox");
    assert!(scroll_pct.ok);
    assert_eq!(scroll_pct.mechanism, "ScrollPattern::SetScrollPercent");
    assert!(
        scroll_pct.scroll_vertical_percent.unwrap_or(0.0) >= 50.0,
        "expected vertical scroll percent near 80%: {scroll_pct:?}"
    );

    let scroll_top = uia::act_on_ui_element_ex(&UiActOptionsEx {
        base: UiActOptions {
            action: "scroll".into(),
            hwnd: Some(fixture.hwnd_hex.clone()),
            automation_id: Some(LISTBOX_CTRL_ID.to_string()),
            ..Default::default()
        },
        scroll_percent_y: Some(0.0),
        ..Default::default()
    })
    .expect("SetScrollPercent(0%) back to top");
    assert_eq!(scroll_top.scroll_vertical_percent, Some(0.0));

    // Invalid scroll combinations & unsupported control rejected cleanly
    assert!(
        uia::act_on_ui_element_ex(&UiActOptionsEx {
            base: UiActOptions {
                action: "scroll".into(),
                hwnd: Some(fixture.hwnd_hex.clone()),
                automation_id: Some(LISTBOX_CTRL_ID.to_string()),
                ..Default::default()
            },
            scroll_vertical: Some("small_inc".into()),
            scroll_percent_y: Some(50.0),
            ..Default::default()
        })
        .is_err()
    );
    assert!(
        uia::act_on_ui_element_ex(&UiActOptionsEx {
            base: UiActOptions {
                action: "scroll".into(),
                hwnd: Some(fixture.hwnd_hex.clone()),
                automation_id: Some(LISTBOX_CTRL_ID.to_string()),
                ..Default::default()
            },
            ..Default::default()
        })
        .is_err()
    );
    assert!(
        uia::act_on_ui_element_ex(&UiActOptionsEx {
            base: UiActOptions {
                action: "scroll".into(),
                hwnd: Some(fixture.hwnd_hex.clone()),
                automation_id: Some(LISTBOX_CTRL_ID.to_string()),
                ..Default::default()
            },
            scroll_vertical: Some("diagonal".into()),
            ..Default::default()
        })
        .is_err()
    );
    assert!(
        uia::act_on_ui_element_ex(&UiActOptionsEx {
            base: UiActOptions {
                action: "scroll".into(),
                hwnd: Some(fixture.hwnd_hex.clone()),
                automation_id: Some(SLIDER_CTRL_ID.to_string()),
                ..Default::default()
            },
            scroll_vertical: Some("small_inc".into()),
            ..Default::default()
        })
        .is_err()
    );

    // Zero focus theft confirmed
    let fg = unsafe { GetForegroundWindow() } as usize;
    assert_ne!(
        fg, fixture.hwnd_usize,
        "range_value and scroll actions must never steal foreground focus"
    );
}
