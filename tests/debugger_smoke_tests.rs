use std::path::PathBuf;
use std::time::Instant;

use tempfile::TempDir;

use agy_probe::debugger::{
    self, BELOW_NORMAL_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS, RunExpectations, RunOptionsEx,
    audio_mute,
};
use agy_probe::win32_ffi::GetForegroundWindow;

fn self_exe_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_agy-probe"))
}

#[test]
fn wasapi_audio_mute_safe_on_zero_current_and_invalid_pids() {
    assert_eq!(audio_mute::mute_pid_audio_sessions(0), 0);
    assert_eq!(audio_mute::mute_pid_audio_sessions(u32::MAX - 1), 0);
    // Must cleanly traverse WASAPI (or return 0 on headless machines) without panicking or leaking COM refs.
    let _muted = audio_mute::mute_pid_audio_sessions(std::process::id());
}

#[test]
fn probe_run_clean_exit_priority_telemetry_and_passing_expectations() {
    let report = debugger::run_probe_ex(&RunOptionsEx {
        exe: self_exe_path(),
        args: vec!["__self-test".into(), "clean_exit".into()],
        timeout_ms: 10_000,
        expect: Some(RunExpectations {
            exit_code: Some(0),
            no_crash: true,
            stdout_contains: vec!["agy-probe self-test stdout ok".into()],
            stderr_empty: false,
            module_loaded: vec!["kernel32.dll".into(), "ntdll".into()],
            window_not_blank: false,
            max_peak_mb: Some(512),
            ..RunExpectations::default()
        }),
        ..RunOptionsEx::default()
    })
    .expect("run_probe_ex clean_exit");

    assert_eq!(report.status, "exited");
    assert_eq!(report.exit_code, Some(0));
    assert_eq!(report.triage.verdict, "ok", "triage={:?}", report.triage);
    assert_eq!(report.triage.category, "CLEAN");
    assert!(report.triage.hints.len() <= 4);

    // Default BELOW_NORMAL_PRIORITY_CLASS must be active.
    assert_eq!(
        report.telemetry.priority_class,
        Some(BELOW_NORMAL_PRIORITY_CLASS),
        "telemetry={:?}",
        report.telemetry
    );
    assert!(
        report.telemetry.peak_memory_bytes > 0,
        "expected non-zero peak_memory_bytes: {:?}",
        report.telemetry
    );
    assert!(
        report.telemetry.peak_thread_count >= 1,
        "expected peak_thread_count >= 1: {:?}",
        report.telemetry
    );
    // CPU counters must be valid non-absurd millisecond totals.
    assert!(report.telemetry.cpu_user_ms < 10_000);
    assert!(report.telemetry.cpu_kernel_ms < 10_000);

    let assertions = report.assertions.expect("assertions report");
    assert!(
        assertions.passed,
        "expected all assertions to pass: {assertions:?}"
    );
    assert_eq!(assertions.checks_run, 6);
    assert!(assertions.failures.is_empty());

    // Opting out with normal_priority=true must NOT force BELOW_NORMAL_PRIORITY_CLASS.
    let normal_rep = debugger::run_probe_ex(&RunOptionsEx {
        exe: self_exe_path(),
        args: vec!["__self-test".into(), "clean_exit".into()],
        timeout_ms: 10_000,
        normal_priority: true,
        ..RunOptionsEx::default()
    })
    .expect("run_probe_ex normal_priority");
    assert_eq!(
        normal_rep.telemetry.priority_class,
        Some(NORMAL_PRIORITY_CLASS),
        "normal_priority=true should explicitly launch at NORMAL_PRIORITY_CLASS"
    );
}

#[test]
fn probe_run_injects_universal_audio_silence_env_vars() {
    let cmd_exe = PathBuf::from(r"C:\Windows\System32\cmd.exe");
    assert!(cmd_exe.is_file(), "expected Windows cmd.exe");

    let muted_rep = debugger::run_probe_ex(&RunOptionsEx {
        exe: cmd_exe.clone(),
        args: vec![
            "/C".into(),
            "echo SDL1=%SDL_AUDIODRIVER% SDL2=%SDL_AUDIO_DRIVER% AL=%ALSOFT_DRIVERS% PULSE=%PULSE_SERVER%"
                .into(),
        ],
        timeout_ms: 10_000,
        allow_audio: false,
        ..RunOptionsEx::default()
    })
    .expect("run cmd.exe muted");

    assert_eq!(muted_rep.status, "exited");
    assert_eq!(muted_rep.exit_code, Some(0));
    let out = &muted_rep.stdout.text;
    assert!(out.contains("SDL1=dummy"), "stdout={out:?}");
    assert!(out.contains("SDL2=dummy"), "stdout={out:?}");
    assert!(out.contains("AL=null"), "stdout={out:?}");
    assert!(out.contains("PULSE=none"), "stdout={out:?}");
}

#[test]
fn probe_run_access_violation_triage_code_bytes_stackwalk64_and_no_crash_assertion() {
    let report = debugger::run_probe_ex(&RunOptionsEx {
        exe: self_exe_path(),
        args: vec!["__self-test".into(), "access_violation".into()],
        timeout_ms: 10_000,
        expect: Some(RunExpectations {
            no_crash: true,
            ..RunExpectations::default()
        }),
        ..RunOptionsEx::default()
    })
    .expect("run_probe_ex access_violation");

    assert_eq!(report.status, "crashed", "report={report:?}");
    assert_eq!(report.triage.verdict, "crashed");
    assert_eq!(
        report.triage.category, "NULL_DEREF_READ",
        "triage={:?}",
        report.triage
    );
    assert!(report.triage.hints.len() <= 4);

    let crash = report.crash_report.expect("crash_report");
    let code_hex = crash
        .code_bytes_around_ip
        .as_deref()
        .expect("code_bytes_around_ip must be captured");
    let byte_tokens: Vec<&str> = code_hex.split_whitespace().collect();
    assert!(
        !byte_tokens.is_empty() && byte_tokens.len() <= 32,
        "unexpected code_bytes_around_ip length: {code_hex:?}"
    );
    assert!(
        byte_tokens
            .iter()
            .all(|t| t.len() == 2 && u8::from_str_radix(t, 16).is_ok()),
        "code_bytes_around_ip must be valid hex pairs: {code_hex:?}"
    );
    let ip_off = crash
        .fault_ip_byte_offset
        .expect("fault_ip_byte_offset must be set");
    assert!(
        ip_off < byte_tokens.len(),
        "fault_ip_byte_offset={ip_off} out of bounds for {} bytes",
        byte_tokens.len()
    );

    // StackWalk64 should unwind >= 2 frames with module offsets (trigger_access_violation -> callers).
    assert!(
        crash.stack_frames.len() >= 2,
        "expected StackWalk64 to produce >=2 frames, got {:?}",
        crash.stack_frames
    );
    assert!(
        crash.stack_frames[0]
            .module_offset
            .as_deref()
            .is_some_and(|m| m.to_ascii_lowercase().starts_with("agy-probe.exe+0x")),
        "top frame should map to agy-probe.exe: {:?}",
        crash.stack_frames[0]
    );

    // expect.no_crash = true must fail cleanly.
    let assertions = report.assertions.expect("assertions report");
    assert!(!assertions.passed, "no_crash assertion must fail on crash");
    assert_eq!(assertions.checks_run, 1);
    assert_eq!(assertions.failures.len(), 1);
}

#[test]
fn probe_run_headless_window_smoke_capture_graceful_close_and_zero_focus_theft() {
    let tmp = TempDir::new().expect("tempdir");
    let png_path = tmp.path().join("smoke_empty_fixture.png");

    let wall_start = Instant::now();
    let report = debugger::run_probe_ex(&RunOptionsEx {
        exe: self_exe_path(),
        args: vec!["__self-test".into(), "ui_empty_fixture".into()],
        timeout_ms: 15_000,
        wait_for_window_ms: Some(5_000),
        capture_delay_ms: 150,
        smoke_keys: vec![0x09], // VK_TAB focusless via PostMessageW
        capture_png: Some(png_path.clone()),
        close_after_smoke: true,
        graceful_close_ms: 1_500,
        expect: Some(RunExpectations {
            exit_code: Some(0),
            no_crash: true,
            window_not_blank: true,
            ..RunExpectations::default()
        }),
        ..RunOptionsEx::default()
    })
    .expect("run_probe_ex ui_empty_fixture smoke");
    let wall_ms = wall_start.elapsed().as_millis();

    // Must complete fast via graceful WM_CLOSE (<3s), NOT wait for the 15s timeout or 25s self-exit timer!
    assert!(
        wall_ms < 3_000,
        "window smoke took too long ({wall_ms} ms); report={report:?}"
    );
    assert_eq!(report.status, "exited", "report={report:?}");
    assert_eq!(report.exit_code, Some(0));
    assert_eq!(report.triage.verdict, "ok", "triage={:?}", report.triage);
    assert_eq!(report.triage.category, "CLEAN");

    assert!(
        report.telemetry.window_appeared_ms.is_some(),
        "expected window_appeared_ms in telemetry: {:?}",
        report.telemetry
    );
    let hwnd_hex = report
        .telemetry
        .first_window_hwnd
        .as_deref()
        .expect("expected first_window_hwnd");
    let fixture_hwnd =
        usize::from_str_radix(hwnd_hex.trim_start_matches("0x"), 16).expect("parse hwnd hex");

    // Foreground window must NEVER have been stolen by the fixture.
    let fg_now = unsafe { GetForegroundWindow() } as usize;
    assert_ne!(
        fg_now, fixture_hwnd,
        "headless smoke fixture must never steal foreground focus"
    );

    let cap = report
        .smoke_capture
        .as_ref()
        .expect("expected smoke_capture");
    assert!(png_path.is_file(), "expected PNG at {png_path:?}");
    assert!(cap.width > 0 && cap.height > 0);
    assert!(
        !cap.blank_or_solid,
        "custom-painted fixture capture should not be blank/solid: {cap:?}"
    );

    let assertions = report.assertions.expect("assertions report");
    assert!(
        assertions.passed,
        "expected all smoke assertions to pass: {assertions:?}"
    );
    assert_eq!(assertions.checks_run, 3);
}

#[test]
fn probe_run_failing_assertions_sets_verdict_assertion_failed() {
    let report = debugger::run_probe_ex(&RunOptionsEx {
        exe: self_exe_path(),
        args: vec!["__self-test".into(), "clean_exit".into()],
        timeout_ms: 10_000,
        expect: Some(RunExpectations {
            exit_code: Some(42),
            no_crash: true,
            stdout_contains: vec!["definitely-not-in-stdout-xyz".into()],
            stderr_empty: true,
            module_loaded: vec!["definitely_missing_proxy_xyz.dll".into()],
            window_not_blank: false,
            max_peak_mb: Some(0),
            ..RunExpectations::default()
        }),
        ..RunOptionsEx::default()
    })
    .expect("run_probe_ex failing assertions");

    assert_eq!(report.status, "exited");
    assert_eq!(report.exit_code, Some(0));
    assert_eq!(
        report.triage.verdict, "assertion_failed",
        "triage={:?}",
        report.triage
    );
    assert_eq!(report.triage.category, "ASSERTION_FAILED");
    assert!(!report.triage.hints.is_empty() && report.triage.hints.len() <= 4);

    let assertions = report.assertions.expect("assertions report");
    assert!(!assertions.passed);
    assert_eq!(assertions.checks_run, 6);
    assert_eq!(
        assertions.failures.len(),
        5,
        "expected 5 failing checks (exit_code, stdout_contains, stderr_empty, module_loaded, max_peak_mb): {:?}",
        assertions.failures
    );
}

#[test]
fn run_options_ex_deserializes_minimal_json_with_defaults() {
    let parsed: RunOptionsEx =
        serde_json::from_str(r#"{"exe":"C:\\Windows\\System32\\cmd.exe"}"#).expect("deserialize");
    assert_eq!(parsed.timeout_ms, 15_000);
    assert_eq!(parsed.capture_delay_ms, 150);
    assert_eq!(parsed.graceful_close_ms, 1_500);
    assert!(!parsed.allow_audio);
    assert!(!parsed.normal_priority);
    assert!(!parsed.close_after_smoke);
    assert!(parsed.wait_for_window_ms.is_none());
    assert!(parsed.expect.is_none());
}
