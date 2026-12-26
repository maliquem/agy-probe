use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Cursor};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Instant;

use serde_json::{Value, json};
use tempfile::TempDir;

use agy_probe::debugger::{self, RunOptions};
use agy_probe::mcp;
use agy_probe::pe::{
    self, BinaryInspectOptions, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386,
};
use agy_probe::uia::{self, UiActOptions, UiTreeOptions};
use agy_probe::win32_ffi::{CREATE_NO_WINDOW, GetForegroundWindow, PostMessageW, WM_CLOSE};
use agy_probe::window::{self, WindowInspectOptions};

/// Minimal valid PE32 (x86) or PE32+ (x64) builder for deterministic unit/integration fixtures.
/// Single section `.rdata` at RVA 0x1000, file offset 0x200.
fn build_synthetic_pe(
    is_64: bool,
    dll_export_name: Option<&str>,
    exports: &[&str],
    imports: &[(&str, &[&str])],
) -> Vec<u8> {
    const FILE_ALIGN: usize = 0x200;
    const SEC_RVA: u32 = 0x1000;
    const SEC_RAW: usize = 0x200;

    let mut sec = Vec::<u8>::new();
    let push_bytes = |buf: &mut Vec<u8>, data: &[u8]| -> u32 {
        let rva = SEC_RVA + buf.len() as u32;
        buf.extend_from_slice(data);
        rva
    };
    let align_sec = |buf: &mut Vec<u8>, align: usize| {
        let rem = buf.len() % align;
        if rem != 0 {
            buf.resize(buf.len() + (align - rem), 0);
        }
    };

    // Reserve a tiny code stub at start of section for export RVAs
    let stub_rva = push_bytes(&mut sec, &[0xC3, 0x90, 0x90, 0x90]); // ret; nop; nop; nop

    // --- Export Directory (DataDirectory[0]) ---
    let (exp_dir_rva, exp_dir_size) = if !exports.is_empty() || dll_export_name.is_some() {
        align_sec(&mut sec, 4);
        let dir_start = sec.len();
        let dir_rva = SEC_RVA + dir_start as u32;
        sec.resize(dir_start + 40, 0);

        let name_rva = if let Some(dn) = dll_export_name {
            let mut b = dn.as_bytes().to_vec();
            b.push(0);
            push_bytes(&mut sec, &b)
        } else {
            0
        };

        align_sec(&mut sec, 4);
        let funcs_rva = SEC_RVA + sec.len() as u32;
        for _ in exports {
            sec.extend_from_slice(&stub_rva.to_le_bytes());
        }

        let mut name_rvas = Vec::with_capacity(exports.len());
        for &exp in exports {
            let mut b = exp.as_bytes().to_vec();
            b.push(0);
            name_rvas.push(push_bytes(&mut sec, &b));
        }

        align_sec(&mut sec, 4);
        let names_table_rva = SEC_RVA + sec.len() as u32;
        for rva in &name_rvas {
            sec.extend_from_slice(&rva.to_le_bytes());
        }

        align_sec(&mut sec, 2);
        let ords_table_rva = SEC_RVA + sec.len() as u32;
        for i in 0..exports.len() {
            sec.extend_from_slice(&(i as u16).to_le_bytes());
        }

        let dir_size = (sec.len() - dir_start) as u32;
        // Fill IMAGE_EXPORT_DIRECTORY fields
        sec[dir_start + 12..dir_start + 16].copy_from_slice(&name_rva.to_le_bytes());
        sec[dir_start + 16..dir_start + 20].copy_from_slice(&1u32.to_le_bytes()); // Base = 1
        sec[dir_start + 20..dir_start + 24].copy_from_slice(&(exports.len() as u32).to_le_bytes());
        sec[dir_start + 24..dir_start + 28].copy_from_slice(&(exports.len() as u32).to_le_bytes());
        sec[dir_start + 28..dir_start + 32].copy_from_slice(&funcs_rva.to_le_bytes());
        sec[dir_start + 32..dir_start + 36].copy_from_slice(&names_table_rva.to_le_bytes());
        sec[dir_start + 36..dir_start + 40].copy_from_slice(&ords_table_rva.to_le_bytes());

        (dir_rva, dir_size)
    } else {
        (0, 0)
    };

    // --- Import Directory (DataDirectory[1]) ---
    let (imp_dir_rva, imp_dir_size) = if !imports.is_empty() {
        align_sec(&mut sec, 4);
        let dir_start = sec.len();
        let dir_rva = SEC_RVA + dir_start as u32;
        let desc_count = imports.len() + 1; // +1 null terminator
        sec.resize(dir_start + desc_count * 20, 0);

        for (idx, &(dll_name, funcs)) in imports.iter().enumerate() {
            let mut dll_bytes = dll_name.as_bytes().to_vec();
            dll_bytes.push(0);
            let dll_rva = push_bytes(&mut sec, &dll_bytes);

            let mut ibn_rvas = Vec::with_capacity(funcs.len());
            for &fn_name in funcs {
                align_sec(&mut sec, 2);
                let mut ibn = vec![0u8, 0u8]; // Hint = 0
                ibn.extend_from_slice(fn_name.as_bytes());
                ibn.push(0);
                ibn_rvas.push(push_bytes(&mut sec, &ibn));
            }

            align_sec(&mut sec, if is_64 { 8 } else { 4 });
            let oft_rva = SEC_RVA + sec.len() as u32;
            for rva in &ibn_rvas {
                if is_64 {
                    sec.extend_from_slice(&u64::from(*rva).to_le_bytes());
                } else {
                    sec.extend_from_slice(&rva.to_le_bytes());
                }
            }
            // Null terminator thunk
            if is_64 {
                sec.extend_from_slice(&0u64.to_le_bytes());
            } else {
                sec.extend_from_slice(&0u32.to_le_bytes());
            }

            let d_off = dir_start + idx * 20;
            sec[d_off..d_off + 4].copy_from_slice(&oft_rva.to_le_bytes()); // OriginalFirstThunk
            sec[d_off + 12..d_off + 16].copy_from_slice(&dll_rva.to_le_bytes()); // Name
            sec[d_off + 16..d_off + 20].copy_from_slice(&oft_rva.to_le_bytes()); // FirstThunk
        }

        (dir_rva, (desc_count * 20) as u32)
    } else {
        (0, 0)
    };

    let sec_vsize = sec.len().max(16) as u32;
    let sec_raw_len = sec.len().div_ceil(FILE_ALIGN) * FILE_ALIGN;
    sec.resize(sec_raw_len, 0);

    // Build headers in first 0x200 bytes
    let mut img = vec![0u8; SEC_RAW];
    img[0..2].copy_from_slice(b"MZ");
    let e_lfanew: usize = 0x80;
    img[0x3C..0x40].copy_from_slice(&(e_lfanew as u32).to_le_bytes());

    img[e_lfanew..e_lfanew + 4].copy_from_slice(b"PE\0\0");
    let coff = e_lfanew + 4;
    let machine: u16 = if is_64 {
        IMAGE_FILE_MACHINE_AMD64
    } else {
        IMAGE_FILE_MACHINE_I386
    };
    let opt_size: u16 = if is_64 { 240 } else { 224 };
    img[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
    img[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections = 1
    img[coff + 16..coff + 18].copy_from_slice(&opt_size.to_le_bytes());
    let chars: u16 = if dll_export_name.is_some() {
        0x2102
    } else {
        0x0102
    };
    img[coff + 18..coff + 20].copy_from_slice(&chars.to_le_bytes());

    let opt = coff + 20;
    let opt_magic: u16 = if is_64 { 0x020B } else { 0x010B };
    img[opt..opt + 2].copy_from_slice(&opt_magic.to_le_bytes());
    img[opt + 16..opt + 20].copy_from_slice(&stub_rva.to_le_bytes()); // AddressOfEntryPoint
    if is_64 {
        img[opt + 24..opt + 32].copy_from_slice(&0x0000_0001_4000_0000u64.to_le_bytes());
    } else {
        img[opt + 28..opt + 32].copy_from_slice(&0x0040_0000u32.to_le_bytes());
    }
    let size_of_image = SEC_RVA + ((sec_vsize + 0xFFF) & !0xFFF);
    img[opt + 56..opt + 60].copy_from_slice(&size_of_image.to_le_bytes());
    img[opt + 60..opt + 64].copy_from_slice(&(SEC_RAW as u32).to_le_bytes()); // SizeOfHeaders
    img[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // WINDOWS_CUI

    let dd_count_off = opt + if is_64 { 108 } else { 92 };
    let dd_off = opt + if is_64 { 112 } else { 96 };
    img[dd_count_off..dd_count_off + 4].copy_from_slice(&16u32.to_le_bytes());
    // DataDirectory[0]: Export
    img[dd_off..dd_off + 4].copy_from_slice(&exp_dir_rva.to_le_bytes());
    img[dd_off + 4..dd_off + 8].copy_from_slice(&exp_dir_size.to_le_bytes());
    // DataDirectory[1]: Import
    img[dd_off + 8..dd_off + 12].copy_from_slice(&imp_dir_rva.to_le_bytes());
    img[dd_off + 12..dd_off + 16].copy_from_slice(&imp_dir_size.to_le_bytes());

    // Section table header (40 bytes)
    let sh = opt + opt_size as usize;
    img[sh..sh + 6].copy_from_slice(b".rdata");
    img[sh + 8..sh + 12].copy_from_slice(&sec_vsize.to_le_bytes());
    img[sh + 12..sh + 16].copy_from_slice(&SEC_RVA.to_le_bytes());
    img[sh + 16..sh + 20].copy_from_slice(&(sec_raw_len as u32).to_le_bytes());
    img[sh + 20..sh + 24].copy_from_slice(&(SEC_RAW as u32).to_le_bytes());
    img[sh + 36..sh + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // RX + CODE

    img.extend_from_slice(&sec);
    img
}

#[test]
fn pe_inspect_system_binaries() {
    let k32 = PathBuf::from(r"C:\Windows\System32\kernel32.dll");
    let report = pe::inspect_binary(&BinaryInspectOptions {
        path: k32,
        resolve_imports: true,
        extra_search_dirs: Vec::new(),
        compare_with: None,
        extract_strings: false,
    })
    .expect("inspect kernel32.dll");

    assert!(report.is_pe);
    let pe = report.pe.expect("pe details");
    assert_eq!(pe.machine, "x64");
    assert_eq!(pe.format, "PE32+");
    assert!(!pe.sections.is_empty());
    let exp = pe.exports.expect("kernel32 exports");
    assert!(exp.total_count > 100);
    // Virtual API sets must never be flagged as MISSING_DLL
    assert!(
        pe.imports
            .iter()
            .any(|i| i.status == "virtual_apiset" && i.dll_name.to_ascii_lowercase().starts_with("api-ms-win-")),
        "expected api-ms-win-* virtual_apiset entries"
    );
    assert!(
        !report.anomalies.iter().any(|a| a.code == "MISSING_DLL"),
        "unexpected MISSING_DLL on kernel32.dll: {:?}",
        report.anomalies
    );
    assert!(
        !report
            .anomalies
            .iter()
            .any(|a| a.code == "PROXY_DLL_OVERRIDE"),
        "system binary in System32 must never emit false-positive PROXY_DLL_OVERRIDE: {:?}",
        report.anomalies
    );

    let notepad = PathBuf::from(r"C:\Windows\System32\notepad.exe");
    if notepad.is_file() {
        let np_rep = pe::inspect_binary(&BinaryInspectOptions {
            path: notepad,
            resolve_imports: true,
            extra_search_dirs: Vec::new(),
            compare_with: None,
            extract_strings: false,
        })
        .expect("inspect notepad.exe");
        assert!(np_rep.is_pe);
        assert!(
            !np_rep
                .anomalies
                .iter()
                .any(|a| a.code == "PROXY_DLL_OVERRIDE"),
            "notepad.exe in System32 must not emit false-positive PROXY_DLL_OVERRIDE: {:?}",
            np_rep.anomalies
        );
    }
}

#[test]
fn pe_synthetic_dll_forensics_and_binary_diff() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. x64 ddraw.dll placed next to an x86 game exe -> ARCH_MISMATCH + PROXY_DLL_OVERRIDE
    let bad_ddraw_x64 = build_synthetic_pe(true, Some("ddraw.dll"), &["DirectDrawCreate"], &[]);
    std::fs::write(tmp.path().join("ddraw.dll"), &bad_ddraw_x64).unwrap();

    // 2. x86 dinput8.dll missing one imported symbol AND recursively importing a missing DLL ->
    //    PROXY_DLL_OVERRIDE + MISSING_EXPORT + transitive MISSING_DLL
    let proxy_dinput8_x86 = build_synthetic_pe(
        false,
        Some("dinput8.dll"),
        &["DirectInput8Create"],
        &[("transitive_missing_dep.dll", &["Init"])],
    );
    std::fs::write(tmp.path().join("dinput8.dll"), &proxy_dinput8_x86).unwrap();

    // 3. x86 game.exe importing ddraw.dll, dinput8.dll, nonexistent_mod.dll, and a virtual apiset
    let game_exe = build_synthetic_pe(
        false,
        None,
        &[],
        &[
            ("ddraw.dll", &["DirectDrawCreate"]),
            ("dinput8.dll", &["DirectInput8Create", "MissingExportFn"]),
            ("nonexistent_mod_xyz.dll", &["Foo"]),
            ("api-ms-win-crt-runtime-l1-1-0.dll", &["_initterm"]),
        ],
    );
    let game_path = tmp.path().join("game_x86.exe");
    std::fs::write(&game_path, &game_exe).unwrap();

    // Modified copy for compare_with binary diff
    let mut game_exe_patched = game_exe.clone();
    game_exe_patched[0x10] ^= 0xFF;
    game_exe_patched[0x11] ^= 0xAA;
    game_exe_patched.extend_from_slice(&[0xDE, 0xAD]);
    let patched_path = tmp.path().join("game_x86_patched.exe");
    std::fs::write(&patched_path, &game_exe_patched).unwrap();

    let report = pe::inspect_binary(&BinaryInspectOptions {
        path: game_path,
        resolve_imports: true,
        extra_search_dirs: Vec::new(),
        compare_with: Some(patched_path),
        extract_strings: true,
    })
    .expect("inspect synthetic x86 exe");

    assert!(report.is_pe);
    let pe = report.pe.as_ref().expect("pe");
    assert_eq!(pe.machine, "x86");
    assert_eq!(pe.format, "PE32");
    assert!(!report.strings_sample.is_empty());

    // Verify all 4 anomaly classes + transitive recursive check
    assert!(
        report
            .anomalies
            .iter()
            .any(|a| a.code == "MISSING_DLL" && a.dll_name == "nonexistent_mod_xyz.dll" && a.ntstatus.as_deref() == Some("0xC0000135")),
        "expected MISSING_DLL: {:?}",
        report.anomalies
    );
    assert!(
        report
            .anomalies
            .iter()
            .any(|a| a.code == "ARCH_MISMATCH" && a.dll_name == "ddraw.dll" && a.ntstatus.as_deref() == Some("0xC000007B")),
        "expected ARCH_MISMATCH on ddraw.dll: {:?}",
        report.anomalies
    );
    assert!(
        report.anomalies.iter().any(|a| {
            a.code == "MISSING_EXPORT"
                && a.dll_name == "dinput8.dll"
                && a.ntstatus.as_deref() == Some("0xC0000139")
                && a.missing_symbols.iter().any(|s| s == "MissingExportFn")
        }),
        "expected MISSING_EXPORT on dinput8.dll: {:?}",
        report.anomalies
    );
    assert!(
        report.anomalies.iter().any(|a| {
            a.code == "PROXY_DLL_OVERRIDE"
                && a.dll_name == "dinput8.dll"
                && a.all_imported_symbols_present == Some(false)
                && a.shadowed_system_path
                    .as_deref()
                    .map(|p| p.to_ascii_lowercase().contains("syswow64"))
                    .unwrap_or(false)
        }),
        "expected PROXY_DLL_OVERRIDE shadowing SysWOW64: {:?}",
        report.anomalies
    );
    assert!(
        report.anomalies.iter().any(|a| {
            a.code == "MISSING_DLL"
                && a.importer == "dinput8.dll"
                && a.dll_name == "transitive_missing_dep.dll"
        }),
        "expected recursive transitive MISSING_DLL from dinput8.dll: {:?}",
        report.anomalies
    );

    // Verify virtual apiset had no anomaly
    assert!(
        pe.imports
            .iter()
            .any(|i| i.dll_name == "api-ms-win-crt-runtime-l1-1-0.dll" && i.status == "virtual_apiset")
    );

    // Verify compare_with diff
    let diff = report.diff.expect("binary diff");
    assert!(!diff.identical);
    assert_eq!(diff.first_diff_offset, Some(0x10));
    assert_eq!(diff.differing_bytes, 4); // 2 modified bytes + 2 appended bytes
    assert_eq!(diff.ranges.len(), 2);
}

fn self_exe_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_agy-probe"))
}

#[test]
fn probe_run_clean_exit_and_debug_string() {
    let report = debugger::run_probe(&RunOptions {
        exe: self_exe_path(),
        args: vec!["__self-test".into(), "clean_exit".into()],
        cwd: None,
        env: BTreeMap::new(),
        timeout_ms: 10_000,
        allow_audio: false,
        debug_children: false,
    })
    .expect("run clean_exit");

    assert_eq!(report.status, "exited");
    assert_eq!(report.exit_code, Some(0));
    assert!(
        report.stdout.text.contains("agy-probe self-test stdout ok"),
        "stdout: {:?}",
        report.stdout.text
    );
    assert!(
        report.stderr.text.contains("agy-probe self-test stderr ok"),
        "stderr: {:?}",
        report.stderr.text
    );
    assert!(
        report
            .debug_strings
            .iter()
            .any(|s| s.contains("agy-probe debug string clean_exit")),
        "debug_strings: {:?}",
        report.debug_strings
    );
    assert!(report.loaded_module_count > 0);
}

#[test]
fn probe_run_catches_access_violation_without_werfault() {
    let report = debugger::run_probe(&RunOptions {
        exe: self_exe_path(),
        args: vec!["__self-test".into(), "access_violation".into()],
        cwd: None,
        env: BTreeMap::new(),
        timeout_ms: 10_000,
        allow_audio: false,
        debug_children: false,
    })
    .expect("run access_violation");

    assert_eq!(report.status, "crashed", "report: {report:?}");
    let crash = report.crash_report.expect("crash_report");
    assert_eq!(crash.exception_code, "0xc0000005");
    assert_eq!(crash.exception_name, "EXCEPTION_ACCESS_VIOLATION");
    let fault_mod = crash.fault_module.as_deref().unwrap_or("");
    assert!(
        fault_mod.to_ascii_lowercase().starts_with("agy-probe.exe+0x"),
        "unexpected fault_module: {fault_mod}"
    );
    let av = crash.access_violation.expect("access_violation info");
    assert_eq!(av.operation, "read");
    assert_eq!(av.target_address, "0x000000000000dead");
    assert!(
        crash
            .registers
            .get("rip")
            .is_some_and(|v| v != "0x0000000000000000"),
        "registers: {:?}",
        crash.registers
    );
    assert!(
        crash
            .registers
            .get("rsp")
            .is_some_and(|v| v != "0x0000000000000000"),
        "registers: {:?}",
        crash.registers
    );
    assert!(!crash.stack_frames.is_empty(), "expected non-empty stack frames");
}

#[test]
fn probe_run_timeout_kills_child_and_snapshots_hang_threads() {
    let started = Instant::now();
    let report = debugger::run_probe(&RunOptions {
        exe: self_exe_path(),
        args: vec!["__self-test".into(), "timeout_hang".into()],
        cwd: None,
        env: BTreeMap::new(),
        timeout_ms: 400,
        allow_audio: false,
        debug_children: false,
    })
    .expect("run timeout_hang");

    let wall = started.elapsed();
    assert_eq!(report.status, "timed_out");
    assert!(
        wall.as_millis() < 3000,
        "timeout child took too long to terminate: {wall:?}"
    );
    assert!(
        !report.hang_threads.is_empty(),
        "expected hang_threads snapshot"
    );
    let main_thr = report
        .hang_threads
        .iter()
        .find(|t| t.is_main)
        .expect("main thread snapshot");
    assert_ne!(main_thr.ip, "0x0000000000000000");
    assert!(
        main_thr.module_offset.is_some(),
        "expected module_offset for hung main thread: {main_thr:?}"
    );
}

#[test]
fn probe_window_enumerates_and_handles_invalid_hwnd() {
    let report = window::inspect_window(&WindowInspectOptions::default()).expect("enumerate");
    assert_eq!(report.count, report.windows.len());

    let bad = window::inspect_window(&WindowInspectOptions {
        hwnd: Some("not-a-hex".into()),
        ..Default::default()
    });
    assert!(bad.is_err());

    // If any visible non-zero window exists on desktop, test offscreen PrintWindow capture without focus theft.
    if let Some(win) = report
        .windows
        .iter()
        .find(|w| w.visible && !w.iconic && w.rect[2] > 16 && w.rect[3] > 16)
    {
        let tmp = TempDir::new().expect("tempdir");
        let png = tmp.path().join("offscreen_capture.png");
        let cap_report = window::inspect_window(&WindowInspectOptions {
            hwnd: Some(win.hwnd_hex.clone()),
            capture_png: Some(png.clone()),
            ..Default::default()
        });
        if let Ok(r) = cap_report {
            let cap = r.capture.expect("capture info");
            assert!(png.is_file());
            assert!(cap.width > 0 && cap.height > 0);
            assert!(cap.mean_luma.is_finite() && cap.std_luma.is_finite());
        }
    }
}

#[test]
fn mcp_newline_and_content_length_framing() {
    // 1. Newline-delimited JSON-RPC
    let init_req = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}});
    let notif = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
    let ping_req = json!({"jsonrpc":"2.0","id":2,"method":"ping"});
    let list_req = json!({"jsonrpc":"2.0","id":3,"method":"tools/list"});
    let call_bin = json!({
        "jsonrpc":"2.0","id":4,"method":"tools/call",
        "params":{"name":"probe_binary","arguments":{"path": self_exe_path().to_string_lossy()}}
    });
    let call_win = json!({
        "jsonrpc":"2.0","id":5,"method":"tools/call",
        "params":{"name":"probe_window","arguments":{}}
    });

    let input = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n",
        init_req, notif, ping_req, list_req, call_bin, call_win
    );
    let mut output = Vec::new();
    mcp::serve_io(Cursor::new(input.as_bytes()), &mut output).expect("serve newline");

    let out_str = String::from_utf8(output).expect("utf8");
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(lines.len(), 5, "notification must not emit response; lines={lines:?}");

    let r_init: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(r_init["result"]["serverInfo"]["name"], "agy-probe");

    let r_list: Value = serde_json::from_str(lines[2]).unwrap();
    let tools = r_list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 7);
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        vec![
            "probe_binary",
            "probe_run",
            "probe_window",
            "probe_ui_tree",
            "probe_ui_act",
            "probe_dir_audit",
            "probe_ui_batch"
        ]
    );

    let r_bin: Value = serde_json::from_str(lines[3]).unwrap();
    assert_eq!(r_bin["result"]["isError"], false);
    let text = r_bin["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!text.contains('\n'), "compact text must be single-line");
    assert!(
        text.len() < 1200,
        "compact MCP text should stay well under ~300 tokens, got {} bytes: {text}",
        text.len()
    );
    assert!(r_bin["result"]["structuredContent"]["is_pe"] == true);

    // 2. Content-Length framing with preceding Content-Type header and uppercase CONTENT-LENGTH
    let body1 = serde_json::to_string(&init_req).unwrap();
    let body2 = serde_json::to_string(&list_req).unwrap();
    let framed_in = format!(
        "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nCONTENT-LENGTH: {}\r\n\r\n{}Content-Length: {}\r\n\r\n{}",
        body1.len(),
        body1,
        body2.len(),
        body2
    );
    let mut framed_out = Vec::new();
    mcp::serve_io(Cursor::new(framed_in.as_bytes()), &mut framed_out).expect("serve cl");

    let framed_str = String::from_utf8(framed_out).expect("utf8");
    assert!(framed_str.starts_with("Content-Length: "));
    assert!(framed_str.contains("\"probe_binary\""));
    assert!(framed_str.contains("\"probe_run\""));
    assert!(framed_str.contains("\"probe_window\""));
    assert!(framed_str.contains("\"probe_ui_tree\""));
    assert!(framed_str.contains("\"probe_ui_act\""));
    assert!(framed_str.contains("\"probe_dir_audit\""));
    assert!(framed_str.contains("\"probe_ui_batch\""));
}

#[test]
fn probe_run_debug_children_and_sequential_mcp_calls() {
    // Regression test for Finding 1: child process initial loader breakpoint under debug_children=true
    let child_rep = debugger::run_probe(&RunOptions {
        exe: self_exe_path(),
        args: vec!["__self-test".into(), "spawn_child".into()],
        cwd: None,
        env: BTreeMap::new(),
        timeout_ms: 10_000,
        allow_audio: false,
        debug_children: true,
    })
    .expect("run spawn_child with debug_children=true");
    assert_eq!(child_rep.status, "exited", "child_rep={child_rep:?}");
    assert_eq!(child_rep.exit_code, Some(0));

    // Regression test for Finding 2: sequential probe_run calls inside a single MCP session
    let run1 = json!({
        "jsonrpc":"2.0","id":10,"method":"tools/call",
        "params":{"name":"probe_run","arguments":{"exe": self_exe_path().to_string_lossy(), "args": ["__self-test", "access_violation"], "timeout_ms": 10000}}
    });
    let run2 = json!({
        "jsonrpc":"2.0","id":11,"method":"tools/call",
        "params":{"name":"probe_run","arguments":{"exe": self_exe_path().to_string_lossy(), "args": ["__self-test", "clean_exit"], "timeout_ms": 10000}}
    });
    let input = format!("{run1}\n{run2}\n");
    let mut out = Vec::new();
    mcp::serve_io(Cursor::new(input.as_bytes()), &mut out).expect("serve sequential probe_run");
    let out_str = String::from_utf8(out).unwrap();
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(lines.len(), 2);
    let r1: Value = serde_json::from_str(lines[0]).unwrap();
    let r2: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(r1["result"]["structuredContent"]["status"], "crashed");
    assert_eq!(r2["result"]["structuredContent"]["status"], "exited");
    assert_eq!(r2["result"]["structuredContent"]["exit_code"], 0);
}

#[test]
fn probe_window_rejects_unfiltered_close_or_vk_and_unmatched_target() {
    // Regression test for Finding 6: unfiltered close/vk_code must be rejected
    let unfiltered_close = window::inspect_window(&WindowInspectOptions {
        close: true,
        ..Default::default()
    });
    assert!(unfiltered_close.is_err());

    let unfiltered_vk = window::inspect_window(&WindowInspectOptions {
        vk_code: Some(0x1B),
        ..Default::default()
    });
    assert!(unfiltered_vk.is_err());

    // Filtered close matching 0 windows must return Err(NotFound), never Ok with silent no-op
    let unmatched = window::inspect_window(&WindowInspectOptions {
        pid: Some(u32::MAX - 1),
        close: true,
        ..Default::default()
    });
    assert!(unmatched.is_err());
}

#[test]
fn pe_rejects_path_traversal_import_names() {
    let tmp = TempDir::new().expect("tempdir");
    let exe = build_synthetic_pe(
        true,
        None,
        &[],
        &[
            (r"C:\Windows\System32\kernel32.dll", &["ExitProcess"]),
            (r"..\escaped.dll", &["Foo"]),
        ],
    );
    let exe_path = tmp.path().join("trav.exe");
    std::fs::write(&exe_path, &exe).unwrap();

    let rep = pe::inspect_binary(&BinaryInspectOptions {
        path: exe_path,
        resolve_imports: true,
        extra_search_dirs: Vec::new(),
        compare_with: None,
        extract_strings: false,
    })
    .expect("inspect traversal PE");

    let pe_det = rep.pe.expect("pe");
    assert!(
        pe_det.imports.iter().all(|i| i.status == "missing" && i.resolved_path.is_none()),
        "unsafe import paths must never resolve host files: {:?}",
        pe_det.imports
    );
}

#[test]
fn pe_handles_empty_and_malformed_binaries_without_panicking() {
    let tmp = TempDir::new().expect("tempdir");

    let empty_path = tmp.path().join("empty.bin");
    std::fs::write(&empty_path, &[]).unwrap();
    let empty_rep = pe::inspect_binary(&BinaryInspectOptions {
        path: empty_path,
        resolve_imports: true,
        extra_search_dirs: Vec::new(),
        compare_with: None,
        extract_strings: true,
    })
    .expect("inspect empty file");
    assert!(!empty_rep.is_pe);
    assert_eq!(empty_rep.size_bytes, 0);
    assert_eq!(empty_rep.entropy, 0.0);

    // Truncated MZ header with out-of-bounds e_lfanew = 0xFFFF_FFF0
    let mut bad_mz = vec![0u8; 64];
    bad_mz[0..2].copy_from_slice(b"MZ");
    bad_mz[0x3C..0x40].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
    let bad_path = tmp.path().join("corrupt.exe");
    std::fs::write(&bad_path, &bad_mz).unwrap();
    let bad_rep = pe::inspect_binary(&BinaryInspectOptions {
        path: bad_path,
        resolve_imports: true,
        extra_search_dirs: Vec::new(),
        compare_with: None,
        extract_strings: false,
    })
    .expect("inspect corrupt MZ");
    assert!(!bad_rep.is_pe);
    assert_eq!(bad_rep.size_bytes, 64);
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

#[test]
fn probe_ui_tree_and_act_on_live_hidden_win32_fixture() {
    let snapshots_before = count_legacy_agent_desktop_snapshots();
    let fixture = UiFixtureGuard::spawn("ui_fixture");

    // 1. Inspect UIA tree directly via Rust API
    let tree = uia::inspect_ui_tree(&UiTreeOptions {
        hwnd: Some(fixture.hwnd_hex.clone()),
        ..Default::default()
    })
    .expect("inspect_ui_tree on live fixture");

    assert!(tree.untrusted_screen_data);
    assert!(!tree.gpu_rendered_hint, "standard Win32 fixture must not flag gpu_rendered_hint: {tree:?}");
    assert!(tree.client_uia_children >= 4, "expected >=4 client controls, got {}", tree.client_uia_children);
    assert_eq!(tree.pid, fixture.pid);
    assert!(
        tree.nodes.iter().any(|n| n.role == "button" && n.name == "ApplyBtn" && n.node_ref.starts_with("@s")),
        "missing ApplyBtn in nodes: {:?}",
        tree.nodes
    );
    assert!(
        tree.nodes.iter().any(|n| n.role == "edit" && (n.name == "SearchBox" || n.automation_id == "102")),
        "missing SearchBox edit in nodes: {:?}",
        tree.nodes
    );
    assert!(
        tree.nodes.iter().any(|n| n.role == "checkbox" && n.name == "EnableOpt"),
        "missing EnableOpt checkbox in nodes: {:?}",
        tree.nodes
    );
    assert!(
        tree.nodes.iter().any(|n| n.role == "text" && n.name == "clicked:0"),
        "missing initial clicked:0 status label in nodes: {:?}",
        tree.nodes
    );

    // Confirm foreground focus was NOT stolen by fixture or UIA walk
    let fg_after_tree = unsafe { GetForegroundWindow() } as usize;
    assert_ne!(
        fg_after_tree, fixture.hwnd_usize,
        "hidden fixture must never become foreground window"
    );

    // Verify root_ref subtree inspection works
    let apply_node = tree
        .nodes
        .iter()
        .find(|n| n.role == "button" && n.name == "ApplyBtn")
        .unwrap();
    let sub_tree = uia::inspect_ui_tree(&UiTreeOptions {
        root_ref: Some(apply_node.node_ref.clone()),
        ..Default::default()
    })
    .expect("inspect_ui_tree by root_ref");
    assert_eq!(sub_tree.nodes[0].name, "ApplyBtn");

    // 2. Stateless probe_ui_act: set_value + get_value on SearchBox, toggle on EnableOpt, invoke on ApplyBtn
    let set_rep = uia::act_on_ui_element(&UiActOptions {
        action: "set_value".into(),
        hwnd: Some(fixture.hwnd_hex.clone()),
        role: Some("edit".into()),
        automation_id: Some("102".into()),
        value: Some("hello-stateless".into()),
        ..Default::default()
    })
    .expect("stateless set_value on SearchBox");
    assert!(set_rep.ok);
    assert_eq!(set_rep.value.as_deref(), Some("hello-stateless"));

    let get_rep = uia::act_on_ui_element(&UiActOptions {
        action: "get_value".into(),
        hwnd: Some(fixture.hwnd_hex.clone()),
        role: Some("edit".into()),
        automation_id: Some("102".into()),
        ..Default::default()
    })
    .expect("stateless get_value on SearchBox");
    assert_eq!(get_rep.value.as_deref(), Some("hello-stateless"));

    let toggle_rep = uia::act_on_ui_element(&UiActOptions {
        action: "toggle".into(),
        hwnd: Some(fixture.hwnd_hex.clone()),
        role: Some("checkbox".into()),
        name: Some("EnableOpt".into()),
        ..Default::default()
    })
    .expect("stateless toggle on EnableOpt");
    assert_eq!(toggle_rep.toggle_state.as_deref(), Some("on"));

    let inv_rep = uia::act_on_ui_element(&UiActOptions {
        action: "invoke".into(),
        hwnd: Some(fixture.hwnd_hex.clone()),
        role: Some("button".into()),
        name: Some("ApplyBtn".into()),
        ..Default::default()
    })
    .expect("stateless invoke on ApplyBtn");
    assert!(inv_rep.ok);

    // Wait briefly for Win32 message queue to process WM_COMMAND and verify status label updated to clicked:1
    let mut saw_clicked_1 = false;
    for _ in 0..20 {
        let status_rep = uia::act_on_ui_element(&UiActOptions {
            action: "inspect".into(),
            hwnd: Some(fixture.hwnd_hex.clone()),
            automation_id: Some("104".into()),
            ..Default::default()
        })
        .expect("inspect status label");
        if status_rep.name == "clicked:1" {
            saw_clicked_1 = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(saw_clicked_1, "expected status label to update to clicked:1 after focusless invoke");

    // 3. Ref-based probe_ui_tree + probe_ui_act inside an MCP serve_io session
    let mcp_tree_req = json!({
        "jsonrpc": "2.0", "id": 100, "method": "tools/call",
        "params": {
            "name": "probe_ui_tree",
            "arguments": { "hwnd": fixture.hwnd_hex }
        }
    });
    let mut out1 = Vec::new();
    mcp::serve_io(
        Cursor::new(format!("{mcp_tree_req}\n").as_bytes()),
        &mut out1,
    )
    .expect("mcp probe_ui_tree");
    let r_tree: Value = serde_json::from_slice(&out1).expect("parse mcp tree response");
    assert_eq!(r_tree["result"]["isError"], false);
    let compact_text = r_tree["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        compact_text.len() < 1200,
        "probe_ui_tree compact text must stay <~300 tokens, got {} bytes: {compact_text}",
        compact_text.len()
    );
    assert_eq!(
        r_tree["result"]["structuredContent"]["untrusted_screen_data"],
        true
    );

    let nodes = r_tree["result"]["structuredContent"]["nodes"]
        .as_array()
        .unwrap();
    let edit_ref = nodes
        .iter()
        .find(|n| n["role"] == "edit")
        .unwrap()["ref"]
        .as_str()
        .unwrap()
        .to_string();
    let check_ref = nodes
        .iter()
        .find(|n| n["role"] == "checkbox")
        .unwrap()["ref"]
        .as_str()
        .unwrap()
        .to_string();
    let btn_ref = nodes
        .iter()
        .find(|n| n["role"] == "button" && n["name"] == "ApplyBtn")
        .unwrap()["ref"]
        .as_str()
        .unwrap()
        .to_string();
    let status_ref = nodes
        .iter()
        .find(|n| n["automation_id"] == "104")
        .unwrap()["ref"]
        .as_str()
        .unwrap()
        .to_string();

    let act_reqs = format!(
        "{}\n{}\n{}\n",
        json!({
            "jsonrpc": "2.0", "id": 101, "method": "tools/call",
            "params": {
                "name": "probe_ui_act",
                "arguments": { "action": "set_value", "element_ref": edit_ref, "value": "hello-mcp-ref" }
            }
        }),
        json!({
            "jsonrpc": "2.0", "id": 102, "method": "tools/call",
            "params": {
                "name": "probe_ui_act",
                "arguments": { "action": "toggle", "element_ref": check_ref }
            }
        }),
        json!({
            "jsonrpc": "2.0", "id": 103, "method": "tools/call",
            "params": {
                "name": "probe_ui_act",
                "arguments": { "action": "invoke", "element_ref": btn_ref }
            }
        })
    );
    let mut out2 = Vec::new();
    mcp::serve_io(Cursor::new(act_reqs.as_bytes()), &mut out2).expect("mcp probe_ui_act batch");
    let act_str = String::from_utf8(out2).unwrap();
    let act_lines: Vec<&str> = act_str.lines().collect();
    assert_eq!(act_lines.len(), 3);

    let r_set: Value = serde_json::from_str(act_lines[0]).unwrap();
    assert_eq!(r_set["result"]["isError"], false);
    assert_eq!(
        r_set["result"]["structuredContent"]["value"],
        "hello-mcp-ref"
    );

    let r_tog: Value = serde_json::from_str(act_lines[1]).unwrap();
    assert_eq!(r_tog["result"]["isError"], false);
    assert_eq!(r_tog["result"]["structuredContent"]["toggle_state"], "off");

    let r_inv: Value = serde_json::from_str(act_lines[2]).unwrap();
    assert_eq!(r_inv["result"]["isError"], false);

    // Confirm status label incremented to clicked:2 via ref-based inspect
    let mut saw_clicked_2 = false;
    for _ in 0..20 {
        let st = uia::act_on_ui_element(&UiActOptions {
            action: "inspect".into(),
            element_ref: Some(status_ref.clone()),
            ..Default::default()
        })
        .expect("inspect status ref");
        if st.name == "clicked:2" {
            saw_clicked_2 = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(saw_clicked_2, "expected clicked:2 after MCP ref-based invoke");

    // Verify interactive_only alone excludes non-interactive root window and static text
    let interactive = uia::inspect_ui_tree(&UiTreeOptions {
        hwnd: Some(fixture.hwnd_hex.clone()),
        interactive_only: true,
        ..Default::default()
    })
    .expect("interactive_only inspect_ui_tree");
    assert!(
        !interactive.nodes.iter().any(|n| n.role == "window" || n.role == "text"),
        "interactive_only must exclude root window and static text: {:?}",
        interactive.nodes
    );
    assert!(interactive.nodes.iter().any(|n| n.name == "ApplyBtn"));
    assert!(interactive.nodes.iter().any(|n| n.role == "edit"));
    assert!(interactive.nodes.iter().any(|n| n.role == "checkbox"));

    // Verify interactive_only + role + name_contains filters
    let buttons_only = uia::inspect_ui_tree(&UiTreeOptions {
        hwnd: Some(fixture.hwnd_hex.clone()),
        interactive_only: true,
        role: Some("button".into()),
        name_contains: Some("apply".into()),
        ..Default::default()
    })
    .expect("filtered inspect_ui_tree");
    assert_eq!(buttons_only.nodes.len(), 1);
    assert_eq!(buttons_only.nodes[0].name, "ApplyBtn");

    // Verify truncated tree (max_nodes=1) does NOT falsely set gpu_rendered_hint=true
    let trunc_tree = uia::inspect_ui_tree(&UiTreeOptions {
        hwnd: Some(fixture.hwnd_hex.clone()),
        max_nodes: Some(1),
        ..Default::default()
    })
    .expect("truncated inspect_ui_tree");
    assert!(trunc_tree.truncated);
    assert!(
        !trunc_tree.gpu_rendered_hint,
        "truncated walk must not emit false-positive gpu_rendered_hint"
    );

    // Verify focusless post_key works on fixture without stealing focus
    let pk_rep = uia::act_on_ui_element(&UiActOptions {
        action: "post_key".into(),
        hwnd: Some(fixture.hwnd_hex.clone()),
        vk_code: Some(0x09), // VK_TAB
        ..Default::default()
    })
    .expect("post_key on fixture");
    assert!(pk_rep.ok);
    assert!(pk_rep.mechanism.contains("PostMessageW"));

    // Confirm foreground window must still not be the fixture
    let fg_end = unsafe { GetForegroundWindow() } as usize;
    assert_ne!(
        fg_end, fixture.hwnd_usize,
        "focusless actions must never steal foreground focus"
    );

    // Zero plaintext snapshot files written to ~/.agent-desktop/snapshots
    let snapshots_after = count_legacy_agent_desktop_snapshots();
    assert_eq!(
        snapshots_before, snapshots_after,
        "agy-probe must NEVER write snapshot files to ~/.agent-desktop/snapshots"
    );
}

#[test]
fn probe_ui_tree_gpu_empty_window_fallback_capture() {
    let fixture = UiFixtureGuard::spawn("ui_empty_fixture");
    let tmp = TempDir::new().expect("tempdir");
    let png = tmp.path().join("gpu_fallback.png");

    let tree = uia::inspect_ui_tree(&UiTreeOptions {
        hwnd: Some(fixture.hwnd_hex.clone()),
        fallback_capture_png: Some(png.clone()),
        ..Default::default()
    })
    .expect("inspect_ui_tree on empty GPU fixture");

    assert!(tree.untrusted_screen_data);
    assert!(
        tree.gpu_rendered_hint,
        "childless window must set gpu_rendered_hint=true: {tree:?}"
    );
    assert!(tree.client_uia_children < 3);
    let cap = tree.fallback_capture.expect("fallback_capture info");
    assert!(png.is_file(), "fallback PNG must exist at {png:?}");
    assert!(cap.width > 0 && cap.height > 0);
    assert!(
        !cap.blank_or_solid,
        "custom-painted empty fixture PNG should not be solid/blank: {cap:?}"
    );

    // Also verify auto_vision_fallback writes default %TEMP%\agy-probe-ui-<hwnd>.png
    let auto_tree = uia::inspect_ui_tree(&UiTreeOptions {
        hwnd: Some(fixture.hwnd_hex.clone()),
        auto_vision_fallback: true,
        ..Default::default()
    })
    .expect("inspect_ui_tree auto_vision_fallback");
    assert!(auto_tree.gpu_rendered_hint);
    let auto_cap = auto_tree.fallback_capture.expect("auto fallback capture");
    let auto_path = PathBuf::from(&auto_cap.png_path);
    assert!(auto_path.is_file());
    let _ = std::fs::remove_file(&auto_path);
}

#[test]
fn probe_ui_act_policy_denied_guardrail() {
    // Deterministic unit-level check across terminal, IDE, and browser targets
    let err = uia::check_target_policy(
        "CASCADIA_HOSTING_WINDOW_CLASS",
        "Windows PowerShell",
        Some("WindowsTerminal.exe"),
        "invoke",
        false,
    )
    .unwrap_err();
    assert!(err.to_string().contains("POLICY_DENIED"), "err={err}");

    let err_ide = uia::check_target_policy(
        "Chrome_WidgetWin_1",
        "agy-probe - Antigravity",
        Some("Antigravity.exe"),
        "set_value",
        false,
    )
    .unwrap_err();
    assert!(err_ide.to_string().contains("POLICY_DENIED"), "err={err_ide}");

    // Live check: if any restricted terminal/IDE/browser window is open on desktop,
    // probe_ui_act must refuse mutating post_key with POLICY_DENIED without touching it.
    let desktop = window::inspect_window(&WindowInspectOptions::default()).expect("enum windows");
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
        let res = uia::act_on_ui_element(&UiActOptions {
            action: "post_key".into(),
            hwnd: Some(restricted.hwnd_hex.clone()),
            vk_code: Some(0x10),
            allow_restricted_target: false,
            ..Default::default()
        });
        let msg = res.expect_err("restricted live window must return POLICY_DENIED").to_string();
        assert!(msg.contains("POLICY_DENIED"), "unexpected error: {msg}");
    }
}


