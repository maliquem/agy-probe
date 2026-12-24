use std::io::{BufRead, Write};

use serde_json::{Map, Value, json};

use crate::debugger::{self, RunOptions};
use crate::pe::{self, BinaryInspectOptions};
use crate::uia::{self, UiActOptions, UiTreeOptions};
use crate::window::{self, WindowInspectOptions};
use crate::{ProbeError, Result};

const MAX_MCP_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    Newline,
    ContentLength,
}

/// Recursively strips `null`, empty arrays, and empty objects so default MCP `content[0].text`
/// stays compact (<300 tokens on typical reports) while `structuredContent` preserves full output.
pub fn compact_json_value(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, val) in map {
                let c = compact_json_value(val);
                let is_empty = match &c {
                    Value::Null => true,
                    Value::Array(a) => a.is_empty(),
                    Value::Object(o) => o.is_empty(),
                    Value::String(s) => s.is_empty(),
                    _ => false,
                };
                if !is_empty {
                    out.insert(k.clone(), c);
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => {
            let mut out = Vec::new();
            for item in arr {
                let c = compact_json_value(item);
                let is_empty = match &c {
                    Value::Null => true,
                    Value::Array(a) => a.is_empty(),
                    Value::Object(o) => o.is_empty(),
                    _ => false,
                };
                if !is_empty {
                    out.push(c);
                }
            }
            Value::Array(out)
        }
        other => other.clone(),
    }
}

fn truncate_str_tail(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    let tail: String = s.chars().skip(count - max_chars).collect();
    format!("...{tail}")
}

fn truncate_str_head(s: &str, max_chars: usize) -> String {
    let mut iter = s.chars();
    let head: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_some() {
        format!("{head}...")
    } else {
        head
    }
}

fn compact_summary_for_tool(tool_name: &str, full: &Value) -> String {
    let mut compacted = compact_json_value(full);
    // Keep default text concise (<300 tokens on typical reports) while structuredContent retains the full object.
    if let Value::Object(ref mut obj) = compacted {
        match tool_name {
            "probe_binary" => {
                if let Some(Value::Object(pe_obj)) = obj.get_mut("pe") {
                    if let Some(Value::Array(secs)) = pe_obj.get_mut("sections") {
                        let summary: Vec<Value> = secs
                            .iter()
                            .take(6)
                            .map(|s| {
                                json!({
                                    "n": s.get("name").and_then(Value::as_str).unwrap_or(""),
                                    "f": s.get("flags").and_then(Value::as_str).unwrap_or(""),
                                    "e": s.get("entropy").and_then(Value::as_f64).unwrap_or(0.0)
                                })
                            })
                            .collect();
                        let total = secs.len();
                        *secs = summary;
                        if total > 6 {
                            pe_obj.insert("sections_total".into(), json!(total));
                        }
                    }
                    if let Some(Value::Array(imports)) = pe_obj.get_mut("imports") {
                        let total = imports.len();
                        let mut slim = Vec::new();
                        for imp in imports.iter().take(6) {
                            let dll = imp.get("dll_name").and_then(Value::as_str).unwrap_or("");
                            let status = imp.get("status").and_then(Value::as_str).unwrap_or("");
                            let cnt = imp
                                .get("function_count")
                                .and_then(Value::as_u64)
                                .unwrap_or(0);
                            slim.push(json!({"dll": dll, "n": cnt, "st": status}));
                        }
                        *imports = slim;
                        if total > 6 {
                            pe_obj.insert("imports_total".into(), json!(total));
                        }
                    }
                    if let Some(Value::Object(exp_obj)) = pe_obj.get_mut("exports") {
                        if let Some(Value::Array(prev)) = exp_obj.get_mut("preview") {
                            prev.truncate(4);
                        }
                    }
                }
            }
            "probe_run" => {
                obj.remove("loaded_modules");
                if let Some(Value::Array(ds)) = obj.get_mut("debug_strings") {
                    ds.truncate(5);
                }
                for key in ["stdout", "stderr"] {
                    if let Some(Value::Object(stream)) = obj.get_mut(key) {
                        if let Some(Value::String(txt)) = stream.get_mut("text") {
                            *txt = truncate_str_tail(txt, 240);
                        }
                    }
                }
                if let Some(Value::Object(crash)) = obj.get_mut("crash_report") {
                    if let Some(Value::Array(frames)) = crash.get_mut("stack_frames") {
                        frames.truncate(6);
                    }
                    if let Some(Value::Object(regs)) = crash.get_mut("registers") {
                        regs.retain(|k, _| {
                            matches!(
                                k.as_str(),
                                "rip" | "rsp" | "rbp" | "rax" | "rcx" | "rdx" | "eip" | "esp" | "ebp" | "eax"
                            )
                        });
                    }
                }
            }
            "probe_window" => {
                if let Some(Value::Array(wins)) = obj.get_mut("windows") {
                    wins.truncate(6);
                }
            }
            "probe_ui_tree" => {
                if let Some(Value::String(t)) = obj.get_mut("title") {
                    *t = truncate_str_head(t, 64);
                }
                if let Some(Value::Object(av)) = obj.get_mut("agy_vision") {
                    av.retain(|k, _| {
                        matches!(
                            k.as_str(),
                            "available" | "ok" | "verdict" | "error" | "timed_out" | "exit_code"
                        )
                    });
                }
                if let Some(Value::Array(nodes)) = obj.get_mut("nodes") {
                    let total = nodes.len();
                    let slim: Vec<Value> = nodes
                        .iter()
                        .take(8)
                        .map(|n| {
                            let mut item = Map::new();
                            if let Some(r) = n.get("ref").and_then(Value::as_str) {
                                item.insert("r".into(), json!(r));
                            }
                            if let Some(k) = n.get("role").and_then(Value::as_str) {
                                item.insert("k".into(), json!(k));
                            }
                            if let Some(nm) = n.get("name").and_then(Value::as_str) {
                                if !nm.is_empty() {
                                    item.insert("n".into(), json!(truncate_str_head(nm, 32)));
                                }
                            }
                            if let Some(aid) = n.get("automation_id").and_then(Value::as_str) {
                                if !aid.is_empty() {
                                    item.insert("a".into(), json!(truncate_str_head(aid, 20)));
                                }
                            }
                            if let Some(v) = n.get("value").and_then(Value::as_str) {
                                if !v.is_empty() {
                                    item.insert("v".into(), json!(truncate_str_head(v, 24)));
                                }
                            }
                            if let Some(t) = n.get("toggle_state").and_then(Value::as_str) {
                                item.insert("t".into(), json!(t));
                            }
                            Value::Object(item)
                        })
                        .collect();
                    *nodes = slim;
                    if total > 8 {
                        obj.insert("nodes_omitted".into(), json!(total - 8));
                    }
                }
            }
            "probe_ui_act" => {
                if let Some(Value::String(v)) = obj.get_mut("value") {
                    *v = truncate_str_head(v, 120);
                }
                if let Some(Value::String(n)) = obj.get_mut("name") {
                    *n = truncate_str_head(n, 80);
                }
            }
            _ => {}
        }
    }
    serde_json::to_string(&compacted).unwrap_or_else(|_| "{}".to_string())
}

fn read_frame<R: BufRead>(reader: &mut R) -> Result<Option<(String, Framing)>> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !trimmed.starts_with('{') && !trimmed.starts_with('[') && trimmed.contains(':') {
            let mut content_len: Option<usize> = None;
            let mut header_line = trimmed.to_string();
            loop {
                if let Some((k, v)) = header_line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        let parsed: usize = v.trim().parse().map_err(|_| {
                            ProbeError::InvalidArg(format!(
                                "invalid Content-Length header: '{header_line}'"
                            ))
                        })?;
                        if parsed > MAX_MCP_MESSAGE_BYTES {
                            return Err(ProbeError::InvalidArg(format!(
                                "Content-Length {parsed} exceeds max {MAX_MCP_MESSAGE_BYTES}"
                            )));
                        }
                        content_len = Some(parsed);
                    }
                }
                line.clear();
                let h = reader.read_line(&mut line)?;
                if h == 0 {
                    return Ok(None);
                }
                let next_trimmed = line.trim();
                if next_trimmed.is_empty() {
                    break;
                }
                header_line = next_trimmed.to_string();
            }
            let len = content_len.ok_or_else(|| {
                ProbeError::InvalidArg("header block missing Content-Length".into())
            })?;
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body)?;
            let text = String::from_utf8(body)
                .map_err(|e| ProbeError::InvalidArg(format!("invalid UTF-8 MCP body: {e}")))?;
            return Ok(Some((text, Framing::ContentLength)));
        }
        return Ok(Some((trimmed.to_string(), Framing::Newline)));
    }
}

fn write_frame<W: Write>(writer: &mut W, payload: &Value, framing: Framing) -> Result<()> {
    let body = serde_json::to_string(payload)?;
    match framing {
        Framing::Newline => {
            writer.write_all(body.as_bytes())?;
            writer.write_all(b"\n")?;
        }
        Framing::ContentLength => {
            write!(writer, "Content-Length: {}\r\n\r\n{}", body.len(), body)?;
        }
    }
    writer.flush()?;
    Ok(())
}

fn tools_schema() -> Value {
    json!({
        "tools": [
            {
                "name": "probe_binary",
                "description": "Inspect PE32 (x86), PE32+ (x64), or raw binary files: headers, section entropy, exports, imports, recursive DLL resolution (MISSING_DLL, ARCH_MISMATCH, PROXY_DLL_OVERRIDE, MISSING_EXPORT), optional string sample, and binary diff.",
                "inputSchema": {
                    "type": "object",
                    "required": ["path"],
                    "properties": {
                        "path": { "type": "string", "description": "Path to binary/PE file to inspect." },
                        "resolve_imports": { "type": "boolean", "default": true, "description": "Resolve imported DLLs and check for missing/mismatched/proxy/missing-export anomalies." },
                        "extra_search_dirs": { "type": "array", "items": { "type": "string" }, "description": "Additional local directories to search before system dirs." },
                        "compare_with": { "type": "string", "description": "Optional second file path for compact binary diffing." },
                        "extract_strings": { "type": "boolean", "default": false, "description": "Include sample ASCII/UTF-16LE strings." },
                        "verbose": { "type": "boolean", "default": false, "description": "Return full uncompacted JSON in content[0].text." }
                    }
                }
            },
            {
                "name": "probe_run",
                "description": "Launch a Windows executable hidden and muted under the Win32 Debug API (zero focus theft, zero WerFault popups, Job Object cleanup). Captures stdout/stderr, OutputDebugStringA/W, loaded modules, crash exception/registers/backtrace (x64 & WOW64 x86), or timeout hang RIPs.",
                "inputSchema": {
                    "type": "object",
                    "required": ["exe"],
                    "properties": {
                        "exe": { "type": "string", "description": "Path to executable to run." },
                        "args": { "type": "array", "items": { "type": "string" }, "description": "Command-line arguments." },
                        "cwd": { "type": "string", "description": "Working directory." },
                        "env": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Environment variable overrides." },
                        "timeout_ms": { "type": "integer", "default": 15000, "minimum": 100, "maximum": 300000 },
                        "allow_audio": { "type": "boolean", "default": false, "description": "When false, sets SDL_AUDIODRIVER=dummy." },
                        "debug_children": { "type": "boolean", "default": false, "description": "Attach Win32 debugger to child processes as well." },
                        "verbose": { "type": "boolean", "default": false, "description": "Return full uncompacted JSON in content[0].text." }
                    }
                }
            },
            {
                "name": "probe_window",
                "description": "Enumerate Win32 HWNDs without stealing focus, detect hung windows, capture offscreen PNGs via PrintWindow(PW_RENDERFULLCONTENT) with blank/solid luma stats, optionally post isolated WM_CLOSE/key messages, and optionally run agy-vision check-l10n.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "pid": { "type": "integer", "description": "Filter by process ID." },
                        "hwnd": { "type": "string", "description": "Exact HWND in hex (0x...) or decimal." },
                        "title_contains": { "type": "string", "description": "Case-insensitive window title substring." },
                        "class_contains": { "type": "string", "description": "Case-insensitive window class substring." },
                        "include_hidden": { "type": "boolean", "description": "Include hidden windows (defaults true when pid/hwnd specified)." },
                        "capture_png": { "type": "string", "description": "Output PNG path for offscreen PrintWindow capture." },
                        "close": { "type": "boolean", "default": false, "description": "Post isolated WM_CLOSE to matched HWND." },
                        "vk_code": { "type": "integer", "description": "Post isolated WM_KEYDOWN/WM_KEYUP virtual-key code to matched HWND." },
                        "post_message": {
                            "type": "object",
                            "description": "Optional isolated PostMessageW payload (alternative to top-level close/vk_code).",
                            "properties": {
                                "close": { "type": "boolean", "default": false },
                                "vk_code": { "type": "integer" }
                            }
                        },
                        "check_agy_vision": { "type": "boolean", "default": false, "description": "Run agy-vision check-l10n on captured PNG if available." },
                        "verbose": { "type": "boolean", "default": false, "description": "Return full uncompacted JSON in content[0].text." }
                    }
                }
            },
            {
                "name": "probe_ui_tree",
                "description": "Inspect a Win32 window's UI Automation (IUIAutomation) tree without stealing focus, minting @s<snap>:e<id> refs strictly in an in-memory ring buffer (zero plaintext snapshot files on disk). Auto-flags GPU/custom-rendered windows (<3 UIA client children) with optional offscreen PrintWindow PNG + agy-vision fallback.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "hwnd": { "type": "string", "description": "Target HWND in hex (0x...) or decimal." },
                        "pid": { "type": "integer", "description": "Target process ID." },
                        "title_contains": { "type": "string", "description": "Case-insensitive window title substring." },
                        "class_contains": { "type": "string", "description": "Case-insensitive window class substring." },
                        "root_ref": { "type": "string", "description": "Optional in-memory snapshot ref ('@s1:e3') to inspect a subtree." },
                        "include_hidden": { "type": "boolean", "description": "Include hidden top-level windows when resolving by title/class." },
                        "max_depth": { "type": "integer", "default": 5, "minimum": 1, "maximum": 16 },
                        "max_nodes": { "type": "integer", "default": 150, "minimum": 1, "maximum": 1000 },
                        "skeleton": { "type": "boolean", "default": false, "description": "Shallow structural pass (defaults max_depth to 2)." },
                        "raw_view": { "type": "boolean", "default": false, "description": "Use RawViewWalker instead of ControlViewWalker." },
                        "interactive_only": { "type": "boolean", "default": false, "description": "Return only interactive control types (buttons, edits, checkboxes, etc.)." },
                        "role": { "type": "string", "description": "Filter nodes by clean role name (e.g., button, edit, checkbox)." },
                        "name_contains": { "type": "string", "description": "Filter nodes by element name substring (or exact when exact_name=true)." },
                        "exact_name": { "type": "boolean", "default": false, "description": "Require exact case-insensitive match for name_contains." },
                        "fallback_capture_png": { "type": "string", "description": "Optional PNG path for offscreen PrintWindow fallback capture." },
                        "auto_vision_fallback": { "type": "boolean", "default": false, "description": "Automatically capture offscreen PNG into %TEMP% when gpu_rendered_hint is true." },
                        "check_agy_vision": { "type": "boolean", "default": false, "description": "Run agy-vision check-l10n on the fallback PNG when captured." },
                        "verbose": { "type": "boolean", "default": false, "description": "Return full uncompacted JSON in content[0].text." }
                    }
                }
            },
            {
                "name": "probe_ui_act",
                "description": "Perform focusless UI Automation or targeted Win32 actions (get_value, inspect, invoke, click, set_value, toggle, select, expand, collapse, post_key) by @s<snap>:e<id> ref or stateless selectors. Never steals focus or moves the cursor; blocks terminal/IDE/browser self-injection with POLICY_DENIED unless allow_restricted_target=true.",
                "inputSchema": {
                    "type": "object",
                    "required": ["action"],
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["get_value", "inspect", "invoke", "click", "set_value", "toggle", "select", "expand", "collapse", "post_key"],
                            "description": "Focusless UI action to execute."
                        },
                        "element_ref": { "type": "string", "description": "In-memory snapshot ref ('@s1:e3') from probe_ui_tree." },
                        "hwnd": { "type": "string", "description": "Target HWND in hex (0x...) or decimal for stateless lookup." },
                        "pid": { "type": "integer", "description": "Target PID for stateless lookup." },
                        "title_contains": { "type": "string", "description": "Window title substring for stateless lookup." },
                        "class_contains": { "type": "string", "description": "Window class substring for stateless lookup." },
                        "include_hidden": { "type": "boolean" },
                        "name": { "type": "string", "description": "Element name filter for stateless lookup." },
                        "automation_id": { "type": "string", "description": "Exact UIA AutomationId for stateless lookup." },
                        "role": { "type": "string", "description": "Element role filter (e.g., button, edit, checkbox) for stateless lookup." },
                        "exact_name": { "type": "boolean", "default": false },
                        "index": { "type": "integer", "default": 0, "minimum": 0, "description": "0-based index among matching elements." },
                        "raw_view": { "type": "boolean", "default": false },
                        "value": { "type": "string", "description": "Text value for set_value action." },
                        "vk_code": { "type": "integer", "description": "Win32 virtual-key code for post_key action." },
                        "allow_restricted_target": { "type": "boolean", "default": false, "description": "Explicitly override POLICY_DENIED guardrail on terminals/IDEs/browsers." },
                        "verbose": { "type": "boolean", "default": false, "description": "Return full uncompacted JSON in content[0].text." }
                    }
                }
            }
        ]
    })
}

fn handle_tool_call(name: &str, args: Value) -> Value {
    let verbose = args
        .get("verbose")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let outcome: Result<Value> = match name {
        "probe_binary" => serde_json::from_value::<BinaryInspectOptions>(args)
            .map_err(ProbeError::from)
            .and_then(|o| pe::inspect_binary(&o))
            .and_then(|r| serde_json::to_value(r).map_err(ProbeError::from)),
        "probe_run" => serde_json::from_value::<RunOptions>(args)
            .map_err(ProbeError::from)
            .and_then(|o| debugger::run_probe(&o))
            .and_then(|r| serde_json::to_value(r).map_err(ProbeError::from)),
        "probe_window" => serde_json::from_value::<WindowInspectOptions>(args)
            .map_err(ProbeError::from)
            .and_then(|o| window::inspect_window(&o))
            .and_then(|r| serde_json::to_value(r).map_err(ProbeError::from)),
        "probe_ui_tree" => serde_json::from_value::<UiTreeOptions>(args)
            .map_err(ProbeError::from)
            .and_then(|o| uia::inspect_ui_tree(&o))
            .and_then(|r| serde_json::to_value(r).map_err(ProbeError::from)),
        "probe_ui_act" => serde_json::from_value::<UiActOptions>(args)
            .map_err(ProbeError::from)
            .and_then(|o| uia::act_on_ui_element(&o))
            .and_then(|r| serde_json::to_value(r).map_err(ProbeError::from)),
        other => Err(ProbeError::InvalidArg(format!("unknown tool: '{other}'"))),
    };

    match outcome {
        Ok(full) => {
            let text = if verbose {
                serde_json::to_string(&full).unwrap_or_else(|_| "{}".to_string())
            } else {
                compact_summary_for_tool(name, &full)
            };
            json!({
                "content": [{ "type": "text", "text": text }],
                "structuredContent": full,
                "isError": false
            })
        }
        Err(err) => json!({
            "content": [{ "type": "text", "text": format!("error: {err}") }],
            "isError": true
        }),
    }
}

fn handle_request(req: &Value) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    // Notifications (no id) must not produce a JSON-RPC response.
    let id_val = id?;

    let response = match method {
        "initialize" => {
            let proto = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("2025-03-26");
            json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "agy-probe",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            })
        }
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": {}
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": tools_schema()
        }),
        "tools/call" => {
            let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "result": handle_tool_call(tool_name, args)
            })
        }
        other => json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "error": {
                "code": -32601,
                "message": format!("Method not found: {other}")
            }
        }),
    };

    Some(response)
}

/// Serves MCP JSON-RPC requests over any `BufRead`/`Write` pair, supporting both newline-delimited
/// and `Content-Length` framing.
pub fn serve_io<R: BufRead, W: Write>(mut reader: R, mut writer: W) -> Result<()> {
    while let Some((raw, framing)) = read_frame(&mut reader)? {
        match serde_json::from_str::<Value>(&raw) {
            Ok(req) => {
                if let Some(resp) = handle_request(&req) {
                    write_frame(&mut writer, &resp, framing)?;
                }
            }
            Err(err) => {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32700,
                        "message": format!("Parse error: {err}")
                    }
                });
                write_frame(&mut writer, &resp, framing)?;
            }
        }
    }
    Ok(())
}

pub fn serve_stdio() -> Result<()> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    serve_io(stdin.lock(), stdout.lock())
}
