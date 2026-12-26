use std::io::{BufRead, BufReader, Cursor};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

use agy_probe::debugger::{self, RunExpectations, RunOptionsEx};
use agy_probe::mcp;
use agy_probe::pe::{IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386};
use agy_probe::win32_ffi::{CREATE_NO_WINDOW, GetForegroundWindow, PostMessageW, WM_CLOSE};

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

#[derive(Default)]
struct E2ePeSpec<'a> {
    is_64: bool,
    is_dll: bool,
    large_address_aware: bool,
    dll_characteristics: u16,
    dll_export_name: Option<&'a str>,
    exports: &'a [&'a str],
    imports: &'a [(&'a str, &'a [&'a str])],
    code_payload: &'a [u8],
}

fn build_e2e_pe(spec: &E2ePeSpec<'_>) -> Vec<u8> {
    const FILE_ALIGN: usize = 0x200;
    const SEC_ALIGN: u32 = 0x1000;
    const HEADERS_SIZE: usize = 0x200;
    const TEXT_RVA: u32 = 0x1000;

    let align_up = |v: usize, a: usize| -> usize { v.div_ceil(a) * a };
    let align_up_u32 = |v: u32, a: u32| -> u32 { v.div_ceil(a) * a };

    let mut text = if spec.code_payload.is_empty() {
        vec![0xC3, 0x90, 0x90, 0x90]
    } else {
        spec.code_payload.to_vec()
    };
    let text_vsize = text.len().max(16) as u32;
    let text_raw_len = align_up(text.len(), FILE_ALIGN);
    text.resize(text_raw_len, 0);

    let rdata_rva = TEXT_RVA + align_up_u32(text_vsize, SEC_ALIGN);
    let rdata_raw_off = HEADERS_SIZE + text_raw_len;
    let mut rdata = Vec::<u8>::new();

    let push_bytes = |buf: &mut Vec<u8>, data: &[u8]| -> u32 {
        let rva = rdata_rva + buf.len() as u32;
        buf.extend_from_slice(data);
        rva
    };
    let align_rdata = |buf: &mut Vec<u8>, align: usize| {
        let rem = buf.len() % align;
        if rem != 0 {
            buf.resize(buf.len() + (align - rem), 0);
        }
    };

    let (exp_dir_rva, exp_dir_size) = if !spec.exports.is_empty() || spec.dll_export_name.is_some()
    {
        align_rdata(&mut rdata, 4);
        let dir_start = rdata.len();
        let dir_rva = rdata_rva + dir_start as u32;
        rdata.resize(dir_start + 40, 0);

        let name_rva = if let Some(dn) = spec.dll_export_name {
            let mut b = dn.as_bytes().to_vec();
            b.push(0);
            push_bytes(&mut rdata, &b)
        } else {
            0
        };

        align_rdata(&mut rdata, 4);
        let funcs_rva = rdata_rva + rdata.len() as u32;
        for _ in spec.exports {
            rdata.extend_from_slice(&TEXT_RVA.to_le_bytes());
        }

        let mut name_rvas = Vec::with_capacity(spec.exports.len());
        for &exp in spec.exports {
            let mut b = exp.as_bytes().to_vec();
            b.push(0);
            name_rvas.push(push_bytes(&mut rdata, &b));
        }

        align_rdata(&mut rdata, 4);
        let names_table_rva = rdata_rva + rdata.len() as u32;
        for rva in &name_rvas {
            rdata.extend_from_slice(&rva.to_le_bytes());
        }

        align_rdata(&mut rdata, 2);
        let ords_table_rva = rdata_rva + rdata.len() as u32;
        for i in 0..spec.exports.len() {
            rdata.extend_from_slice(&(i as u16).to_le_bytes());
        }

        let dir_size = (rdata.len() - dir_start) as u32;
        rdata[dir_start + 12..dir_start + 16].copy_from_slice(&name_rva.to_le_bytes());
        rdata[dir_start + 16..dir_start + 20].copy_from_slice(&1u32.to_le_bytes());
        rdata[dir_start + 20..dir_start + 24]
            .copy_from_slice(&(spec.exports.len() as u32).to_le_bytes());
        rdata[dir_start + 24..dir_start + 28]
            .copy_from_slice(&(spec.exports.len() as u32).to_le_bytes());
        rdata[dir_start + 28..dir_start + 32].copy_from_slice(&funcs_rva.to_le_bytes());
        rdata[dir_start + 32..dir_start + 36].copy_from_slice(&names_table_rva.to_le_bytes());
        rdata[dir_start + 36..dir_start + 40].copy_from_slice(&ords_table_rva.to_le_bytes());

        (dir_rva, dir_size)
    } else {
        (0, 0)
    };

    let (imp_dir_rva, imp_dir_size) = if !spec.imports.is_empty() {
        align_rdata(&mut rdata, 4);
        let dir_start = rdata.len();
        let dir_rva = rdata_rva + dir_start as u32;
        let desc_count = spec.imports.len() + 1;
        rdata.resize(dir_start + desc_count * 20, 0);

        for (idx, &(dll_name, funcs)) in spec.imports.iter().enumerate() {
            let mut dll_bytes = dll_name.as_bytes().to_vec();
            dll_bytes.push(0);
            let dll_rva = push_bytes(&mut rdata, &dll_bytes);

            let mut ibn_rvas = Vec::with_capacity(funcs.len());
            for &fn_name in funcs {
                align_rdata(&mut rdata, 2);
                let mut ibn = vec![0u8, 0u8];
                ibn.extend_from_slice(fn_name.as_bytes());
                ibn.push(0);
                ibn_rvas.push(push_bytes(&mut rdata, &ibn));
            }

            align_rdata(&mut rdata, if spec.is_64 { 8 } else { 4 });
            let oft_rva = rdata_rva + rdata.len() as u32;
            for rva in &ibn_rvas {
                if spec.is_64 {
                    rdata.extend_from_slice(&u64::from(*rva).to_le_bytes());
                } else {
                    rdata.extend_from_slice(&rva.to_le_bytes());
                }
            }
            if spec.is_64 {
                rdata.extend_from_slice(&0u64.to_le_bytes());
            } else {
                rdata.extend_from_slice(&0u32.to_le_bytes());
            }

            let d_off = dir_start + idx * 20;
            rdata[d_off..d_off + 4].copy_from_slice(&oft_rva.to_le_bytes());
            rdata[d_off + 12..d_off + 16].copy_from_slice(&dll_rva.to_le_bytes());
            rdata[d_off + 16..d_off + 20].copy_from_slice(&oft_rva.to_le_bytes());
        }

        (dir_rva, (desc_count * 20) as u32)
    } else {
        (0, 0)
    };

    let rdata_vsize = rdata.len().max(16) as u32;
    let rdata_raw_len = align_up(rdata.len().max(1), FILE_ALIGN);
    rdata.resize(rdata_raw_len, 0);

    let mut hdr = vec![0u8; HEADERS_SIZE];
    hdr[0..2].copy_from_slice(b"MZ");
    let e_lfanew: usize = 0x60;
    hdr[0x3C..0x40].copy_from_slice(&(e_lfanew as u32).to_le_bytes());

    hdr[e_lfanew..e_lfanew + 4].copy_from_slice(b"PE\0\0");
    let coff = e_lfanew + 4;
    let machine = if spec.is_64 {
        IMAGE_FILE_MACHINE_AMD64
    } else {
        IMAGE_FILE_MACHINE_I386
    };
    let opt_size: u16 = if spec.is_64 { 240 } else { 224 };
    hdr[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
    hdr[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes());
    hdr[coff + 16..coff + 18].copy_from_slice(&opt_size.to_le_bytes());
    let mut chars: u16 = 0x0102;
    if spec.is_dll {
        chars |= 0x2000;
    }
    if spec.large_address_aware {
        chars |= 0x0020;
    }
    hdr[coff + 18..coff + 20].copy_from_slice(&chars.to_le_bytes());

    let opt = coff + 20;
    let opt_magic: u16 = if spec.is_64 { 0x020B } else { 0x010B };
    hdr[opt..opt + 2].copy_from_slice(&opt_magic.to_le_bytes());
    hdr[opt + 16..opt + 20].copy_from_slice(&TEXT_RVA.to_le_bytes());
    if spec.is_64 {
        hdr[opt + 24..opt + 32].copy_from_slice(&0x0000_0001_4000_0000u64.to_le_bytes());
    } else {
        hdr[opt + 28..opt + 32].copy_from_slice(&0x0040_0000u32.to_le_bytes());
    }
    let size_of_image = rdata_rva + align_up_u32(rdata_vsize, SEC_ALIGN);
    hdr[opt + 56..opt + 60].copy_from_slice(&size_of_image.to_le_bytes());
    hdr[opt + 60..opt + 64].copy_from_slice(&(HEADERS_SIZE as u32).to_le_bytes());
    hdr[opt + 68..opt + 70].copy_from_slice(&2u16.to_le_bytes()); // WINDOWS_GUI
    hdr[opt + 70..opt + 72].copy_from_slice(&spec.dll_characteristics.to_le_bytes());

    let dd_count_off = opt + if spec.is_64 { 108 } else { 92 };
    let dd_off = opt + if spec.is_64 { 112 } else { 96 };
    hdr[dd_count_off..dd_count_off + 4].copy_from_slice(&16u32.to_le_bytes());
    hdr[dd_off..dd_off + 4].copy_from_slice(&exp_dir_rva.to_le_bytes());
    hdr[dd_off + 4..dd_off + 8].copy_from_slice(&exp_dir_size.to_le_bytes());
    hdr[dd_off + 8..dd_off + 12].copy_from_slice(&imp_dir_rva.to_le_bytes());
    hdr[dd_off + 12..dd_off + 16].copy_from_slice(&imp_dir_size.to_le_bytes());

    let sh0 = opt + opt_size as usize;
    hdr[sh0..sh0 + 5].copy_from_slice(b".text");
    hdr[sh0 + 8..sh0 + 12].copy_from_slice(&text_vsize.to_le_bytes());
    hdr[sh0 + 12..sh0 + 16].copy_from_slice(&TEXT_RVA.to_le_bytes());
    hdr[sh0 + 16..sh0 + 20].copy_from_slice(&(text_raw_len as u32).to_le_bytes());
    hdr[sh0 + 20..sh0 + 24].copy_from_slice(&(HEADERS_SIZE as u32).to_le_bytes());
    hdr[sh0 + 36..sh0 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

    let sh1 = sh0 + 40;
    hdr[sh1..sh1 + 6].copy_from_slice(b".rdata");
    hdr[sh1 + 8..sh1 + 12].copy_from_slice(&rdata_vsize.to_le_bytes());
    hdr[sh1 + 12..sh1 + 16].copy_from_slice(&rdata_rva.to_le_bytes());
    hdr[sh1 + 16..sh1 + 20].copy_from_slice(&(rdata_raw_len as u32).to_le_bytes());
    hdr[sh1 + 20..sh1 + 24].copy_from_slice(&(rdata_raw_off as u32).to_le_bytes());
    hdr[sh1 + 36..sh1 + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());

    let mut out = hdr;
    out.extend_from_slice(&text);
    out.extend_from_slice(&rdata);
    out
}

fn assert_compact_mcp_text(resp: &Value, context: &str) {
    assert_eq!(
        resp["result"]["isError"], false,
        "{context}: tool returned isError=true: {resp}"
    );
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .expect("content[0].text string");
    assert!(
        !text.contains('\n') && !text.contains('\r'),
        "{context}: compact text must be single-line, got: {text}"
    );
    assert!(
        text.len() < 1200,
        "{context}: compact text must be < 1200 bytes (<300 tokens), got {} bytes: {text}",
        text.len()
    );
    let parsed: Value = serde_json::from_str(text)
        .unwrap_or_else(|e| panic!("{context}: compact text is not valid JSON ({e}): {text}"));
    assert!(parsed.is_object(), "{context}: compact JSON must be object");
}

fn parse_content_length_responses(raw: &[u8]) -> Vec<Value> {
    let mut cursor = raw;
    let mut out = Vec::new();
    while !cursor.is_empty() {
        let s = std::str::from_utf8(cursor).expect("utf8 Content-Length stream");
        let hdr_end = s
            .find("\r\n\r\n")
            .expect("expected Content-Length header separator");
        let hdr = &s[..hdr_end];
        let len_str = hdr
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("content-length") {
                    Some(v.trim())
                } else {
                    None
                }
            })
            .expect("Content-Length header");
        let len: usize = len_str.parse().expect("parse Content-Length");
        let body_start = hdr_end + 4;
        let body = &cursor[body_start..body_start + len];
        out.push(serde_json::from_slice(body).expect("parse framed JSON"));
        cursor = &cursor[body_start + len..];
    }
    out
}

#[test]
fn e2e_mcp_probe_dir_audit_and_probe_binary_patterns() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. Synthetic game folder: x86 exe missing LAA + proxy d3d9.dll + mixed x64 .asi
    let game_dir = tmp.path().join("retro_game_very_long_worktree_folder_name_0123456789");
    let plugins_dir = game_dir.join("scripts");
    std::fs::create_dir_all(&plugins_dir).unwrap();

    let proxy_d3d9 = build_e2e_pe(&E2ePeSpec {
        is_64: false,
        is_dll: true,
        dll_export_name: Some("d3d9.dll"),
        exports: &["Direct3DCreate9"],
        ..Default::default()
    });
    std::fs::write(game_dir.join("d3d9.dll"), &proxy_d3d9).unwrap();

    let game_x86 = build_e2e_pe(&E2ePeSpec {
        is_64: false,
        is_dll: false,
        large_address_aware: false,
        dll_characteristics: 0x0140, // ASLR | NX
        imports: &[
            ("d3d9.dll", &["Direct3DCreate9"]),
            ("XInput1_4.dll", &["XInputGetState"]),
        ],
        code_payload: &[0x55, 0x8B, 0xEC, 0x48, 0x8B, 0x45, 0x08, 0x48, 0x85, 0xC0, 0xC3],
        ..Default::default()
    });
    let game_exe_path = game_dir.join("RetroGame.exe");
    std::fs::write(&game_exe_path, &game_x86).unwrap();

    let asi_x64 = build_e2e_pe(&E2ePeSpec {
        is_64: true,
        is_dll: true,
        dll_export_name: Some("widescreen.asi"),
        exports: &["InitializeASI"],
        ..Default::default()
    });
    std::fs::write(plugins_dir.join("widescreen.asi"), &asi_x64).unwrap();

    // Send probe_dir_audit + probe_binary over NDJSON MCP
    let req_audit = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "name": "probe_dir_audit",
            "arguments": {
                "dir": game_dir.to_string_lossy(),
                "recursive": true
            }
        }
    });
    let req_bin = json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {
            "name": "probe_binary",
            "arguments": {
                "path": game_exe_path.to_string_lossy(),
                "scan_patterns": ["48 8B ?? ?? 48 85 C0", "55 8B EC"]
            }
        }
    });

    let ndjson_in = format!("{req_audit}\n{req_bin}\n");
    let mut ndjson_out = Vec::new();
    mcp::serve_io(Cursor::new(ndjson_in.as_bytes()), &mut ndjson_out).expect("mcp serve ndjson");
    let out_str = String::from_utf8(ndjson_out).unwrap();
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(lines.len(), 2);

    let r_audit: Value = serde_json::from_str(lines[0]).unwrap();
    assert_compact_mcp_text(&r_audit, "probe_dir_audit");
    let sc_audit = &r_audit["result"]["structuredContent"];
    assert_eq!(sc_audit["arch_counts"]["x86"], 2);
    assert_eq!(sc_audit["arch_counts"]["x64"], 1);
    assert!(sc_audit["mixed_arch_warning"].is_string());
    assert_eq!(sc_audit["laa_missing_32bit_exes"][0], "RetroGame.exe");
    assert!(
        sc_audit["proxy_dll_overrides"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["dll_name"] == "d3d9.dll")
    );
    assert!(
        sc_audit["asi_plugins"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p.as_str().unwrap().contains("widescreen.asi"))
    );

    let r_bin: Value = serde_json::from_str(lines[1]).unwrap();
    assert_compact_mcp_text(&r_bin, "probe_binary");
    let sc_bin = &r_bin["result"]["structuredContent"];
    assert_eq!(sc_bin["pe"]["compat_flags"]["aslr"], true);
    assert_eq!(sc_bin["pe"]["compat_flags"]["dep_nx"], true);
    assert_eq!(sc_bin["pe"]["compat_flags"]["large_address_aware"], false);
    assert!(
        sc_bin["pe"]["game_profile"]["graphics_apis"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g.as_str().unwrap().contains("D3D9"))
    );
    assert!(
        sc_bin["pe"]["game_profile"]["input_apis"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g.as_str().unwrap().contains("XInput"))
    );
    assert_eq!(sc_bin["pattern_matches"].as_array().unwrap().len(), 2);
    assert_eq!(sc_bin["pattern_matches"][0]["match_count"], 1);
    assert_eq!(sc_bin["pattern_matches"][1]["match_count"], 1);
}

#[test]
fn e2e_mcp_probe_run_smoke_cross_module_and_probe_window_content_length() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. Cross-module probe_run smoke test via NDJSON MCP on ui_empty_fixture
    let req_run = json!({
        "jsonrpc": "2.0", "id": 10, "method": "tools/call",
        "params": {
            "name": "probe_run",
            "arguments": {
                "exe": self_exe_path().to_string_lossy(),
                "args": ["__self-test", "ui_empty_fixture"],
                "timeout_ms": 15000,
                "wait_for_window_ms": 5000,
                "capture_delay_ms": 120,
                "client_only": true,
                "motion_check_ms": 60,
                "close_after_smoke": true,
                "graceful_close_ms": 1500,
                "expect": {
                    "exit_code": 0,
                    "no_crash": true,
                    "window_not_blank": true,
                    "no_letterbox": true,
                    "no_pillarbox": true
                }
            }
        }
    });
    let mut run_out = Vec::new();
    mcp::serve_io(
        Cursor::new(format!("{req_run}\n").as_bytes()),
        &mut run_out,
    )
    .expect("mcp probe_run");
    let r_run: Value = serde_json::from_slice(&run_out).unwrap();
    assert_compact_mcp_text(&r_run, "probe_run");

    let sc_run = &r_run["result"]["structuredContent"];
    assert_eq!(sc_run["status"], "exited");
    assert_eq!(sc_run["triage"]["verdict"], "ok", "triage={sc_run}");
    assert_eq!(sc_run["assertions"]["passed"], true, "assertions={sc_run}");
    assert_eq!(sc_run["assertions"]["checks_run"], 5);
    assert_eq!(sc_run["smoke_capture"]["client_cropped"], true);
    assert_eq!(sc_run["smoke_capture"]["png_path"], ""); // zero unnecessary temp PNGs!
    assert!(sc_run["smoke_capture"]["metrics"].is_object());
    assert_eq!(
        sc_run["smoke_capture"]["metrics"]["letterbox"]["has_letterbox"],
        false
    );
    assert_eq!(sc_run["smoke_capture"]["motion"]["is_frozen"], true);
    assert_eq!(sc_run["smoke_capture"]["motion"]["interval_ms"], 60);

    // Confirm foreground focus was never stolen during smoke run.
    let fg_after_run = unsafe { GetForegroundWindow() } as usize;
    let first_hwnd = usize::from_str_radix(
        sc_run["telemetry"]["first_window_hwnd"]
            .as_str()
            .unwrap()
            .trim_start_matches("0x"),
        16,
    )
    .unwrap();
    assert_ne!(fg_after_run, first_hwnd);

    // 2. probe_window over Content-Length framing with client_only + compare_with_png + motion_check_ms
    let fixture = UiFixtureGuard::spawn("ui_empty_fixture");
    // Allow DWM to finish composing the initial WM_PAINT frame before capturing golden PNG.
    std::thread::sleep(std::time::Duration::from_millis(100));
    let golden_png = tmp.path().join("golden_client.png");

    let req_win_save = json!({
        "jsonrpc": "2.0", "id": 20, "method": "tools/call",
        "params": {
            "name": "probe_window",
            "arguments": {
                "hwnd": fixture.hwnd_hex,
                "client_only": true,
                "capture_png": golden_png.to_string_lossy()
            }
        }
    });
    let req_win_check = json!({
        "jsonrpc": "2.0", "id": 21, "method": "tools/call",
        "params": {
            "name": "probe_window",
            "arguments": {
                "hwnd": fixture.hwnd_hex,
                "client_only": true,
                "compare_with_png": golden_png.to_string_lossy(),
                "motion_check_ms": 60
            }
        }
    });
    let b1 = serde_json::to_string(&req_win_save).unwrap();
    let b2 = serde_json::to_string(&req_win_check).unwrap();
    let framed_in = format!(
        "Content-Length: {}\r\n\r\n{}Content-Length: {}\r\n\r\n{}",
        b1.len(),
        b1,
        b2.len(),
        b2
    );
    let mut framed_out = Vec::new();
    mcp::serve_io(Cursor::new(framed_in.as_bytes()), &mut framed_out)
        .expect("mcp Content-Length probe_window");

    let resps = parse_content_length_responses(&framed_out);
    assert_eq!(resps.len(), 2);
    assert_compact_mcp_text(&resps[0], "probe_window save");
    assert_compact_mcp_text(&resps[1], "probe_window compare+motion");
    assert!(golden_png.is_file());

    assert_eq!(
        resps[0]["result"]["structuredContent"]["windows"][0]["pid"],
        fixture.pid
    );
    let cap2 = &resps[1]["result"]["structuredContent"]["capture"];
    assert_eq!(cap2["client_cropped"], true);
    assert_eq!(cap2["golden_diff"]["rmse"], 0.0);
    assert_eq!(cap2["golden_diff"]["changed_pixel_ratio"], 0.0);
    assert_eq!(cap2["motion"]["is_frozen"], true);

    // 3. Also verify RunExpectations.not_frozen & max_golden_diff_ratio failure evaluation cleanly
    let fail_rep = debugger::run_probe_ex(&RunOptionsEx {
        exe: self_exe_path(),
        args: vec!["__self-test".into(), "ui_empty_fixture".into()],
        timeout_ms: 10_000,
        wait_for_window_ms: Some(4_000),
        capture_delay_ms: 80,
        client_only: true,
        compare_with_png: Some(golden_png),
        motion_check_ms: Some(60),
        close_after_smoke: true,
        expect: Some(RunExpectations {
            no_crash: true,
            not_frozen: true, // ui_empty_fixture is static -> must trigger assertion_failed!
            max_golden_diff_ratio: Some(0.05),
            ..RunExpectations::default()
        }),
        ..RunOptionsEx::default()
    })
    .expect("run_probe_ex not_frozen negative check");
    assert_eq!(fail_rep.triage.verdict, "assertion_failed");
    let ass = fail_rep.assertions.expect("assertions");
    assert!(!ass.passed);
    assert_eq!(ass.checks_run, 3);
    assert_eq!(ass.failures.len(), 1);
    assert!(ass.failures[0].contains("not_frozen failed"));

    // 4. Verify probe_run crash compaction via MCP stays < 1200 bytes even with long worktree source paths
    let req_crash = json!({
        "jsonrpc": "2.0", "id": 22, "method": "tools/call",
        "params": {
            "name": "probe_run",
            "arguments": {
                "exe": self_exe_path().to_string_lossy(),
                "args": ["__self-test", "access_violation"],
                "timeout_ms": 10000
            }
        }
    });
    let mut crash_out = Vec::new();
    mcp::serve_io(
        Cursor::new(format!("{req_crash}\n").as_bytes()),
        &mut crash_out,
    )
    .expect("mcp probe_run crash");
    let r_crash: Value = serde_json::from_slice(&crash_out).unwrap();
    assert_compact_mcp_text(&r_crash, "probe_run crash");
    assert_eq!(
        r_crash["result"]["structuredContent"]["status"],
        "crashed"
    );
    assert_eq!(
        r_crash["result"]["structuredContent"]["triage"]["verdict"],
        "crashed"
    );
}

#[test]
fn e2e_mcp_ui_tree_diff_batch_and_wait_for() {
    let fixture = UiFixtureGuard::spawn("ui_fixture");

    // 1. Initial probe_ui_tree snapshot
    let req_tree1 = json!({
        "jsonrpc": "2.0", "id": 30, "method": "tools/call",
        "params": {
            "name": "probe_ui_tree",
            "arguments": {
                "hwnd": fixture.hwnd_hex,
                "interactive_only": false
            }
        }
    });
    let mut out1 = Vec::new();
    mcp::serve_io(Cursor::new(format!("{req_tree1}\n").as_bytes()), &mut out1)
        .expect("mcp tree1");
    let r_tree1: Value = serde_json::from_slice(&out1).unwrap();
    assert_compact_mcp_text(&r_tree1, "probe_ui_tree initial");
    let snap1 = r_tree1["result"]["structuredContent"]["snapshot_id"]
        .as_u64()
        .expect("snapshot_id");
    assert_eq!(
        r_tree1["result"]["structuredContent"]["used_cache_request"],
        true
    );

    // 2. 4-step focusless launcher sequence via probe_ui_batch + standalone wait_for via probe_ui_act
    let req_batch = json!({
        "jsonrpc": "2.0", "id": 31, "method": "tools/call",
        "params": {
            "name": "probe_ui_batch",
            "arguments": {
                "hwnd": fixture.hwnd_hex,
                "stop_on_error": true,
                "steps": [
                    { "action": "set_value", "role": "edit", "automation_id": "102", "value": "e2e-launch" },
                    { "action": "toggle", "role": "checkbox", "name": "EnableOpt" },
                    { "action": "invoke", "role": "button", "name": "ApplyBtn" },
                    { "action": "wait_for", "automation_id": "104", "expect_name": "clicked:1", "wait_timeout_ms": 2000 }
                ]
            }
        }
    });
    let req_act_wait = json!({
        "jsonrpc": "2.0", "id": 32, "method": "tools/call",
        "params": {
            "name": "probe_ui_act",
            "arguments": {
                "action": "wait_for",
                "hwnd": fixture.hwnd_hex,
                "automation_id": "104",
                "expect_name": "clicked:1",
                "expect_enabled": true,
                "wait_timeout_ms": 1500
            }
        }
    });
    let req_tree_diff = json!({
        "jsonrpc": "2.0", "id": 33, "method": "tools/call",
        "params": {
            "name": "probe_ui_tree",
            "arguments": {
                "hwnd": fixture.hwnd_hex,
                "diff_from_snapshot": snap1,
                "diff_only": true
            }
        }
    });

    let batch_in = format!("{req_batch}\n{req_act_wait}\n{req_tree_diff}\n");
    let mut out2 = Vec::new();
    mcp::serve_io(Cursor::new(batch_in.as_bytes()), &mut out2).expect("mcp batch+act+diff");
    let out_str2 = String::from_utf8(out2).unwrap();
    let lines2: Vec<&str> = out_str2.lines().collect();
    assert_eq!(lines2.len(), 3);

    let r_batch: Value = serde_json::from_str(lines2[0]).unwrap();
    assert_compact_mcp_text(&r_batch, "probe_ui_batch");
    let sc_batch = &r_batch["result"]["structuredContent"];
    assert_eq!(sc_batch["ok"], true);
    assert_eq!(sc_batch["completed_steps"], 4);
    assert_eq!(sc_batch["total_steps"], 4);

    let r_wait: Value = serde_json::from_str(lines2[1]).unwrap();
    assert_compact_mcp_text(&r_wait, "probe_ui_act wait_for");
    assert_eq!(r_wait["result"]["structuredContent"]["ok"], true);
    assert_eq!(r_wait["result"]["structuredContent"]["name"], "clicked:1");

    let r_diff: Value = serde_json::from_str(lines2[2]).unwrap();
    assert_compact_mcp_text(&r_diff, "probe_ui_tree diff_only");
    let sc_diff = &r_diff["result"]["structuredContent"];
    let diff_nodes = sc_diff["nodes"].as_array().unwrap();
    assert!(
        !diff_nodes.iter().any(|n| n["name"] == "ApplyBtn"),
        "unchanged ApplyBtn must be omitted in diff_only mode: {sc_diff}"
    );
    assert!(
        diff_nodes.iter().any(|n| n["name"] == "clicked:1"),
        "changed status label must appear in diff_only nodes: {sc_diff}"
    );
    assert_eq!(sc_diff["diff"]["base_snapshot_id"], snap1);
    let changed = sc_diff["diff"]["changed"].as_array().unwrap();
    assert!(
        !changed.is_empty(),
        "expected diff.changed after 4-step batch: {sc_diff}"
    );

    // Zero focus theft check
    let fg_now = unsafe { GetForegroundWindow() } as usize;
    assert_ne!(fg_now, fixture.hwnd_usize);
}

#[test]
fn e2e_cli_binary_dir_audit_and_run_smoke() {
    let tmp = TempDir::new().expect("tempdir");
    let audit_dir = tmp.path().join("cli_game");
    std::fs::create_dir_all(&audit_dir).unwrap();

    let exe_bytes = build_e2e_pe(&E2ePeSpec {
        is_64: false,
        is_dll: false,
        large_address_aware: false,
        imports: &[("OPENGL32.dll", &["glBegin"])],
        code_payload: &[0x55, 0x8B, 0xEC, 0x90, 0xC3],
        ..Default::default()
    });
    let exe_path = audit_dir.join("gl_game.exe");
    std::fs::write(&exe_path, &exe_bytes).unwrap();

    // 1. CLI `dir-audit`
    let out_audit = Command::new(self_exe_path())
        .args([
            "dir-audit",
            "--dir",
            audit_dir.to_str().unwrap(),
            "--recursive",
            "--max-files",
            "16",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .expect("run cli dir-audit");
    assert!(
        out_audit.status.success(),
        "dir-audit failed: {}",
        String::from_utf8_lossy(&out_audit.stderr)
    );
    let audit_json: Value =
        serde_json::from_slice(&out_audit.stdout).expect("parse dir-audit stdout");
    assert_eq!(audit_json["arch_counts"]["x86"], 1);
    assert_eq!(audit_json["laa_missing_32bit_exes"][0], "gl_game.exe");

    // 2. CLI `binary --scan-pattern`
    let out_bin = Command::new(self_exe_path())
        .args([
            "binary",
            "--path",
            exe_path.to_str().unwrap(),
            "--scan-pattern",
            "55 8B ?? 90 C3",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .expect("run cli binary");
    assert!(
        out_bin.status.success(),
        "binary failed: {}",
        String::from_utf8_lossy(&out_bin.stderr)
    );
    let bin_json: Value = serde_json::from_slice(&out_bin.stdout).expect("parse binary stdout");
    assert_eq!(bin_json["pattern_matches"][0]["match_count"], 1);

    // 3. CLI `run --expect-no-crash --expect-window-not-blank --client-only`
    let out_run = Command::new(self_exe_path())
        .args([
            "run",
            "--exe",
            self_exe_path().to_str().unwrap(),
            "--timeout-ms",
            "12000",
            "--wait-for-window-ms",
            "5000",
            "--client-only",
            "--close-after-smoke",
            "--expect-no-crash",
            "--expect-window-not-blank",
            "--expect-no-letterbox",
            "--expect-no-pillarbox",
            "--",
            "__self-test",
            "ui_empty_fixture",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .expect("run cli run");
    assert!(
        out_run.status.success(),
        "cli run failed: {}",
        String::from_utf8_lossy(&out_run.stderr)
    );
    let run_json: Value = serde_json::from_slice(&out_run.stdout).expect("parse run stdout");
    assert_eq!(run_json["triage"]["verdict"], "ok", "run_json={run_json}");
    assert_eq!(run_json["assertions"]["passed"], true);
    assert_eq!(run_json["smoke_capture"]["client_cropped"], true);
}
