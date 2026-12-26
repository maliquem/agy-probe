use std::io::{BufRead, Write};

use serde_json::{Map, Value, json};

use crate::debugger::{self, RunOptionsEx};
use crate::pe::{self, BinaryInspectOptionsEx, DirAuditOptions};
use crate::uia::{self, UiActOptionsEx, UiBatchOptions, UiTreeOptionsEx};
use crate::window::{self, WindowInspectOptionsEx};
use crate::{ProbeError, Result};

const MAX_MCP_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
const COMPACT_TEXT_BUDGET_BYTES: usize = 1150;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    Newline,
    ContentLength,
}

/// Recursively strips `null`, empty strings, empty arrays, and empty objects so default MCP
/// `content[0].text` stays compact (<300 tokens on typical reports) while `structuredContent`
/// preserves full output.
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

fn path_basename(p: &str) -> String {
    let norm = p.replace('/', "\\");
    let base = norm
        .rsplit('\\')
        .find(|seg| !seg.is_empty())
        .unwrap_or(p);
    truncate_str_tail(base, 64)
}

fn round2_f64(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn compact_game_profile_value(gp: &Map<String, Value>) -> Option<Value> {
    let mut out = Map::new();
    for (src, dst) in [
        ("graphics_apis", "gfx"),
        ("audio_apis", "aud"),
        ("input_apis", "inp"),
        ("runtimes", "rt"),
        ("packer_or_drm_hints", "drm"),
    ] {
        if let Some(Value::Array(arr)) = gp.get(src) {
            let items: Vec<Value> = arr
                .iter()
                .filter_map(Value::as_str)
                .take(5)
                .map(|s| json!(truncate_str_head(s, 32)))
                .collect();
            if !items.is_empty() {
                out.insert(dst.into(), Value::Array(items));
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(Value::Object(out))
    }
}

fn compact_compat_flags_value(cf: &Map<String, Value>) -> Option<Value> {
    let mapping = [
        ("large_address_aware", "laa"),
        ("aslr", "aslr"),
        ("high_entropy_va", "high_entropy"),
        ("dep_nx", "nx"),
        ("no_seh", "no_seh"),
        ("cfg", "cfg"),
        ("is_dll", "dll"),
        ("is_dotnet", "dotnet"),
    ];
    let mut active = Vec::new();
    for (k, short) in mapping {
        if cf.get(k).and_then(Value::as_bool) == Some(true) {
            active.push(json!(short));
        }
    }
    if active.is_empty() {
        None
    } else {
        Some(Value::Array(active))
    }
}

fn compact_slim_capture(cap: &Map<String, Value>, include_extra_metrics: bool) -> Value {
    let mut out = Map::new();
    if let Some(w) = cap.get("width").and_then(Value::as_u64) {
        out.insert("w".into(), json!(w));
    }
    if let Some(h) = cap.get("height").and_then(Value::as_u64) {
        out.insert("h".into(), json!(h));
    }
    if let Some(b) = cap.get("blank_or_solid").and_then(Value::as_bool) {
        out.insert("blank".into(), json!(b));
    }
    if let Some(Value::Object(metrics)) = cap.get("metrics") {
        if include_extra_metrics {
            if let Some(bk) = metrics.get("black_pixel_ratio").and_then(Value::as_f64) {
                out.insert("black".into(), json!(round2_f64(bk)));
            }
            if let Some(ed) = metrics.get("edge_density").and_then(Value::as_f64) {
                out.insert("edge".into(), json!(round2_f64(ed)));
            }
            if let Some(dh) = metrics.get("dhash_hex").and_then(Value::as_str) {
                out.insert("dhash".into(), json!(dh));
            }
        }
        if let Some(Value::Object(lb)) = metrics.get("letterbox") {
            let has_lb = lb
                .get("has_letterbox")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let has_pb = lb
                .get("has_pillarbox")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            out.insert("bars".into(), json!(has_lb || has_pb));
        }
    }
    if let Some(Value::Object(motion)) = cap.get("motion") {
        if let Some(frozen) = motion.get("is_frozen").and_then(Value::as_bool) {
            out.insert("frozen".into(), json!(frozen));
        }
    }
    if let Some(Value::Object(gd)) = cap.get("golden_diff") {
        if let Some(ratio) = gd.get("changed_pixel_ratio").and_then(Value::as_f64) {
            out.insert("diff_ratio".into(), json!(ratio));
        }
        if include_extra_metrics {
            if let Some(psnr) = gd.get("psnr_db").and_then(Value::as_f64) {
                out.insert("psnr".into(), json!(round2_f64(psnr)));
            }
        }
    }
    Value::Object(out)
}

fn compact_agy_vision_summary(av: &mut Map<String, Value>) {
    av.retain(|k, _| {
        matches!(
            k.as_str(),
            "available" | "ok" | "verdict" | "error" | "timed_out" | "exit_code"
        )
    });
    if let Some(Value::String(err)) = av.get_mut("error") {
        *err = truncate_str_head(err, 80);
    }
}

fn enforce_compact_budget(val: &mut Value, budget: usize) -> String {
    let mut s = serde_json::to_string(val).unwrap_or_else(|_| "{}".to_string());
    if s.len() <= budget {
        return s;
    }

    // Progressive trimming of heavy nested arrays & strings while preserving top-level verdicts.
    if let Value::Object(obj) = val {
        for key in ["strings_sample", "debug_strings", "actions", "hang_threads"] {
            obj.remove(key);
            s = serde_json::to_string(obj).unwrap_or_else(|_| "{}".to_string());
            if s.len() <= budget {
                return s;
            }
        }

        for stream_key in ["stdout", "stderr"] {
            if let Some(Value::Object(stream)) = obj.get_mut(stream_key) {
                if let Some(Value::String(txt)) = stream.get_mut("text") {
                    *txt = truncate_str_tail(txt, 40);
                }
            }
            s = serde_json::to_string(obj).unwrap_or_else(|_| "{}".to_string());
            if s.len() <= budget {
                return s;
            }
        }

        // Trim arrays down iteratively (top-level and inside `pe` / `crash_report`).
        let mut changed = true;
        while s.len() > budget && changed {
            changed = false;
            for arr_key in [
                "anomalies",
                "pattern_matches",
                "windows",
                "nodes",
                "steps",
                "top_anomalies",
                "asi_sample",
                "laa_missing_sample",
                "preflight_anomalies",
            ] {
                if let Some(Value::Array(arr)) = obj.get_mut(arr_key) {
                    if arr.len() > 1 {
                        arr.pop();
                        changed = true;
                    }
                }
            }
            if let Some(Value::Object(pe_obj)) = obj.get_mut("pe") {
                for arr_key in ["sections", "imports"] {
                    if let Some(Value::Array(arr)) = pe_obj.get_mut(arr_key) {
                        if arr.len() > 1 {
                            arr.pop();
                            changed = true;
                        }
                    }
                }
                if let Some(Value::Object(exp_obj)) = pe_obj.get_mut("exports") {
                    if exp_obj.remove("preview").is_some() {
                        changed = true;
                    }
                }
            }
            if let Some(Value::Object(crash)) = obj.get_mut("crash_report") {
                if let Some(Value::Array(frames)) = crash.get_mut("stack_frames") {
                    if frames.len() > 2 {
                        frames.pop();
                        changed = true;
                    }
                }
            }
            if changed {
                s = serde_json::to_string(obj).unwrap_or_else(|_| "{}".to_string());
            }
        }

        if s.len() > budget {
            for drop_key in ["stdout", "stderr", "pattern_matches", "strings_sample"] {
                obj.remove(drop_key);
                s = serde_json::to_string(obj).unwrap_or_else(|_| "{}".to_string());
                if s.len() <= budget {
                    return s;
                }
            }
        }
        if s.len() > budget {
            if let Some(Value::Object(pe_obj)) = obj.get_mut("pe") {
                pe_obj.remove("sections");
                pe_obj.remove("imports");
                pe_obj.remove("exports");
                s = serde_json::to_string(obj).unwrap_or_else(|_| "{}".to_string());
                if s.len() <= budget {
                    return s;
                }
            }
        }
    }

    if s.len() > budget {
        // Hard JSON-valid fallback summary that can never exceed budget.
        let summary = json!({
            "compact_truncated": true,
            "bytes_full_compact": s.len(),
            "note": "See structuredContent for complete report"
        });
        serde_json::to_string(&summary).unwrap_or_else(|_| "{}".to_string())
    } else {
        s
    }
}

fn compact_summary_for_tool(tool_name: &str, full: &Value) -> String {
    let mut compacted = compact_json_value(full);
    if let Value::Object(ref mut obj) = compacted {
        match tool_name {
            "probe_binary" => {
                if let Some(Value::String(p)) = obj.get_mut("path") {
                    *p = path_basename(p);
                }
                if let Some(Value::Object(pe_obj)) = obj.get_mut("pe") {
                    pe_obj.remove("machine_raw");
                    pe_obj.remove("subsystem_raw");
                    pe_obj.remove("characteristics");
                    pe_obj.remove("dll_characteristics");

                    if let Some(Value::Object(cf)) = pe_obj.get("compat_flags").cloned() {
                        match compact_compat_flags_value(&cf) {
                            Some(v) => {
                                pe_obj.insert("compat_flags".into(), v);
                            }
                            None => {
                                pe_obj.remove("compat_flags");
                            }
                        }
                    }

                    if let Some(Value::Object(pdb)) = pe_obj.get("pdb_info").cloned() {
                        let mut slim_pdb = Map::new();
                        if let Some(pdb_path) = pdb.get("pdb_path").and_then(Value::as_str) {
                            slim_pdb.insert("pdb".into(), json!(path_basename(pdb_path)));
                        }
                        if let Some(exists) = pdb.get("pdb_exists").and_then(Value::as_bool) {
                            slim_pdb.insert("exists".into(), json!(exists));
                        }
                        pe_obj.insert("pdb_info".into(), Value::Object(slim_pdb));
                    }

                    if let Some(Value::Object(man)) = pe_obj.get("manifest").cloned() {
                        let mut slim_man = Map::new();
                        if let Some(dpi) = man.get("dpi_awareness").and_then(Value::as_str) {
                            slim_man.insert("dpi".into(), json!(dpi));
                        }
                        if let Some(uac) = man
                            .get("requested_execution_level")
                            .and_then(Value::as_str)
                        {
                            slim_man.insert("uac".into(), json!(uac));
                        }
                        if man.get("long_path_aware").and_then(Value::as_bool) == Some(true) {
                            slim_man.insert("long_path".into(), json!(true));
                        }
                        if slim_man.is_empty() {
                            pe_obj.remove("manifest");
                        } else {
                            pe_obj.insert("manifest".into(), Value::Object(slim_man));
                        }
                    }

                    if let Some(Value::Object(gp)) = pe_obj.get("game_profile").cloned() {
                        match compact_game_profile_value(&gp) {
                            Some(v) => {
                                pe_obj.insert("game_profile".into(), v);
                            }
                            None => {
                                pe_obj.remove("game_profile");
                            }
                        }
                    }

                    if let Some(Value::Array(secs)) = pe_obj.get_mut("sections") {
                        let total = secs.len();
                        let summary: Vec<Value> = secs
                            .iter()
                            .take(5)
                            .map(|s| {
                                json!({
                                    "n": s.get("name").and_then(Value::as_str).unwrap_or(""),
                                    "f": s.get("flags").and_then(Value::as_str).unwrap_or(""),
                                    "e": s.get("entropy").and_then(Value::as_f64).unwrap_or(0.0)
                                })
                            })
                            .collect();
                        *secs = summary;
                        if total > 5 {
                            pe_obj.insert("sections_total".into(), json!(total));
                        }
                    }

                    if let Some(Value::Array(imports)) = pe_obj.get_mut("imports") {
                        let total = imports.len();
                        let mut slim = Vec::new();
                        for imp in imports.iter().take(5) {
                            let dll = imp.get("dll_name").and_then(Value::as_str).unwrap_or("");
                            let status = imp.get("status").and_then(Value::as_str).unwrap_or("");
                            let cnt = imp
                                .get("function_count")
                                .and_then(Value::as_u64)
                                .unwrap_or(0);
                            let mut entry = json!({"dll": dll, "n": cnt, "st": status});
                            if imp.get("is_delay_load").and_then(Value::as_bool) == Some(true) {
                                if let Some(m) = entry.as_object_mut() {
                                    m.insert("dl".into(), json!(true));
                                }
                            }
                            slim.push(entry);
                        }
                        *imports = slim;
                        if total > 5 {
                            pe_obj.insert("imports_total".into(), json!(total));
                        }
                    }

                    if let Some(Value::Object(exp_obj)) = pe_obj.get_mut("exports") {
                        exp_obj.remove("ordinal_base");
                        if let Some(Value::Array(prev)) = exp_obj.get_mut("preview") {
                            let names: Vec<Value> = prev
                                .iter()
                                .take(3)
                                .filter_map(|e| e.get("name").and_then(Value::as_str))
                                .map(|n| json!(truncate_str_head(n, 32)))
                                .collect();
                            if names.is_empty() {
                                exp_obj.remove("preview");
                            } else {
                                *prev = names;
                            }
                        }
                    }
                }

                if let Some(Value::Array(anoms)) = obj.get_mut("anomalies") {
                    let total = anoms.len();
                    let slim: Vec<Value> = anoms
                        .iter()
                        .take(5)
                        .map(|a| {
                            let mut m = Map::new();
                            if let Some(c) = a.get("code").and_then(Value::as_str) {
                                m.insert("code".into(), json!(c));
                            }
                            if let Some(d) = a.get("dll_name").and_then(Value::as_str) {
                                m.insert("dll".into(), json!(d));
                            }
                            if let Some(imp) = a.get("importer").and_then(Value::as_str) {
                                m.insert("imp".into(), json!(path_basename(imp)));
                            }
                            if let Some(det) = a.get("detail").and_then(Value::as_str) {
                                m.insert("detail".into(), json!(truncate_str_head(det, 64)));
                            }
                            Value::Object(m)
                        })
                        .collect();
                    *anoms = slim;
                    if total > 5 {
                        obj.insert("anomalies_total".into(), json!(total));
                    }
                }

                if let Some(Value::Array(pats)) = obj.get_mut("pattern_matches") {
                    let total = pats.len();
                    let slim: Vec<Value> = pats
                        .iter()
                        .take(4)
                        .map(|p| {
                            let mut m = Map::new();
                            if let Some(pat) = p.get("pattern").and_then(Value::as_str) {
                                m.insert("pat".into(), json!(truncate_str_head(pat, 32)));
                            }
                            if let Some(n) = p.get("match_count").and_then(Value::as_u64) {
                                m.insert("n".into(), json!(n));
                            }
                            if let Some(rva) = p
                                .get("matches")
                                .and_then(Value::as_array)
                                .and_then(|arr| arr.first())
                                .and_then(|h| h.get("rva"))
                                .and_then(Value::as_str)
                            {
                                m.insert("rva".into(), json!(rva));
                            }
                            Value::Object(m)
                        })
                        .collect();
                    *pats = slim;
                    if total > 4 {
                        obj.insert("patterns_total".into(), json!(total));
                    }
                }

                if let Some(Value::Array(strs)) = obj.get_mut("strings_sample") {
                    *strs = strs
                        .iter()
                        .take(5)
                        .filter_map(Value::as_str)
                        .map(|s| json!(truncate_str_head(s, 32)))
                        .collect();
                }

                if let Some(Value::Object(diff)) = obj.get_mut("diff") {
                    if let Some(Value::String(pb)) = diff.get_mut("path_b") {
                        *pb = path_basename(pb);
                    }
                    if let Some(Value::Array(ranges)) = diff.get_mut("ranges") {
                        ranges.truncate(3);
                    }
                }
            }

            "probe_dir_audit" => {
                if let Some(Value::String(d)) = obj.get_mut("dir") {
                    *d = path_basename(d);
                }
                if let Some(Value::String(w)) = obj.get_mut("mixed_arch_warning") {
                    *w = truncate_str_head(w, 110);
                }

                let missing_cnt = obj
                    .get("missing_dependencies")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                let proxy_cnt = obj
                    .get("proxy_dll_overrides")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                let laa_cnt = obj
                    .get("laa_missing_32bit_exes")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);

                let mut top_anoms: Vec<Value> = Vec::new();
                for key in ["missing_dependencies", "proxy_dll_overrides"] {
                    if let Some(Value::Array(arr)) = obj.get(key) {
                        for a in arr {
                            if top_anoms.len() >= 5 {
                                break;
                            }
                            let mut m = Map::new();
                            if let Some(c) = a.get("code").and_then(Value::as_str) {
                                m.insert("code".into(), json!(c));
                            }
                            if let Some(imp) = a.get("importer").and_then(Value::as_str) {
                                m.insert("imp".into(), json!(path_basename(imp)));
                            }
                            if let Some(dll) = a.get("dll_name").and_then(Value::as_str) {
                                m.insert("dll".into(), json!(dll));
                            }
                            top_anoms.push(Value::Object(m));
                        }
                    }
                }

                let laa_sample: Vec<Value> = obj
                    .get("laa_missing_32bit_exes")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .take(3)
                            .filter_map(Value::as_str)
                            .map(|p| json!(path_basename(p)))
                            .collect()
                    })
                    .unwrap_or_default();

                let asi_arr = obj
                    .get("asi_plugins")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let asi_cnt = asi_arr.len();
                let asi_sample: Vec<Value> = asi_arr
                    .iter()
                    .take(4)
                    .filter_map(Value::as_str)
                    .map(|p| json!(path_basename(p)))
                    .collect();

                let mut pdb_slim = Map::new();
                if let Some(Value::Object(ps)) = obj.get("pdb_summary") {
                    for (src, dst) in [
                        ("with_pdb_info", "with_pdb"),
                        ("pdb_found_on_disk", "found"),
                        ("pdb_missing_on_disk", "missing"),
                    ] {
                        if let Some(n) = ps.get(src).and_then(Value::as_u64) {
                            if n > 0 {
                                pdb_slim.insert(dst.into(), json!(n));
                            }
                        }
                    }
                }

                if let Some(Value::Object(gp)) = obj.get("game_profile").cloned() {
                    match compact_game_profile_value(&gp) {
                        Some(v) => {
                            obj.insert("game_profile".into(), v);
                        }
                        None => {
                            obj.remove("game_profile");
                        }
                    }
                }

                obj.remove("files");
                obj.remove("missing_dependencies");
                obj.remove("proxy_dll_overrides");
                obj.remove("laa_missing_32bit_exes");
                obj.remove("asi_plugins");
                obj.remove("pdb_summary");

                if missing_cnt > 0 {
                    obj.insert("missing_count".into(), json!(missing_cnt));
                }
                if proxy_cnt > 0 {
                    obj.insert("proxy_count".into(), json!(proxy_cnt));
                }
                if laa_cnt > 0 {
                    obj.insert("laa_missing_count".into(), json!(laa_cnt));
                }
                if !laa_sample.is_empty() {
                    obj.insert("laa_missing_sample".into(), Value::Array(laa_sample));
                }
                if asi_cnt > 0 {
                    obj.insert("asi_count".into(), json!(asi_cnt));
                    obj.insert("asi_sample".into(), Value::Array(asi_sample));
                }
                if !pdb_slim.is_empty() {
                    obj.insert("pdb_summary".into(), Value::Object(pdb_slim));
                }
                if !top_anoms.is_empty() {
                    obj.insert("top_anomalies".into(), Value::Array(top_anoms));
                }
            }

            "probe_run" => {
                if let Some(Value::String(exe)) = obj.get_mut("exe") {
                    *exe = path_basename(exe);
                }
                obj.remove("loaded_modules");
                obj.remove("first_chance_counts");
                obj.remove("last_first_chance");

                if let Some(Value::Object(triage)) = obj.get_mut("triage") {
                    if let Some(Value::Array(mods)) = triage.get_mut("local_modules_loaded") {
                        mods.truncate(5);
                    }
                    if let Some(Value::Array(hints)) = triage.get_mut("hints") {
                        *hints = hints
                            .iter()
                            .take(3)
                            .filter_map(Value::as_str)
                            .map(|h| json!(truncate_str_head(h, 96)))
                            .collect();
                    }
                }

                if let Some(Value::Object(assertions)) = obj.get_mut("assertions") {
                    if let Some(Value::Array(fails)) = assertions.get_mut("failures") {
                        *fails = fails
                            .iter()
                            .take(3)
                            .filter_map(Value::as_str)
                            .map(|f| json!(truncate_str_head(f, 88)))
                            .collect();
                    }
                }

                if let Some(Value::Object(telem)) = obj.get("telemetry").cloned() {
                    let mut slim_t = Map::new();
                    let cpu_ms = telem
                        .get("cpu_user_ms")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        + telem
                            .get("cpu_kernel_ms")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                    slim_t.insert("cpu_ms".into(), json!(cpu_ms));
                    if let Some(peak_b) = telem.get("peak_memory_bytes").and_then(Value::as_u64) {
                        if peak_b > 0 {
                            let peak_mb = round2_f64(peak_b as f64 / (1024.0 * 1024.0));
                            slim_t.insert("peak_mb".into(), json!(peak_mb));
                        }
                    }
                    if let Some(h) = telem.get("handle_count").and_then(Value::as_u64) {
                        if h > 0 {
                            slim_t.insert("handles".into(), json!(h));
                        }
                    }
                    if let Some(g) = telem.get("gdi_objects").and_then(Value::as_u64) {
                        if g > 0 {
                            slim_t.insert("gdi".into(), json!(g));
                        }
                    }
                    if let Some(wm) = telem.get("window_appeared_ms").and_then(Value::as_u64) {
                        slim_t.insert("win_ms".into(), json!(wm));
                    }
                    if let Some(muted) = telem.get("audio_sessions_muted").and_then(Value::as_u64) {
                        if muted > 0 {
                            slim_t.insert("muted".into(), json!(muted));
                        }
                    }
                    obj.insert("telemetry".into(), Value::Object(slim_t));
                }

                if let Some(Value::Object(cap)) = obj.get("smoke_capture").cloned() {
                    obj.insert(
                        "smoke_capture".into(),
                        compact_slim_capture(&cap, false),
                    );
                }

                if let Some(Value::Array(pre)) = obj.get_mut("preflight_anomalies") {
                    *pre = pre
                        .iter()
                        .take(3)
                        .map(|a| {
                            json!({
                                "code": a.get("code").and_then(Value::as_str).unwrap_or(""),
                                "dll": a.get("dll_name").and_then(Value::as_str).unwrap_or("")
                            })
                        })
                        .collect();
                }

                if let Some(Value::Array(ht)) = obj.get_mut("hang_threads") {
                    *ht = ht
                        .iter()
                        .take(3)
                        .map(|t| {
                            let mut m = Map::new();
                            if let Some(tid) = t.get("thread_id").and_then(Value::as_u64) {
                                m.insert("tid".into(), json!(tid));
                            }
                            if t.get("is_main").and_then(Value::as_bool) == Some(true) {
                                m.insert("main".into(), json!(true));
                            }
                            if let Some(mo) = t.get("module_offset").and_then(Value::as_str) {
                                m.insert("mod".into(), json!(mo));
                            }
                            if let Some(sym) = t.get("symbol").and_then(Value::as_str) {
                                m.insert("sym".into(), json!(truncate_str_head(sym, 40)));
                            }
                            Value::Object(m)
                        })
                        .collect();
                }

                if let Some(Value::Array(ds)) = obj.get_mut("debug_strings") {
                    *ds = ds
                        .iter()
                        .take(3)
                        .filter_map(Value::as_str)
                        .map(|s| json!(truncate_str_head(s, 64)))
                        .collect();
                }

                let has_crash = obj.contains_key("crash_report");
                let stream_cap = if has_crash { 64 } else { 140 };
                for key in ["stdout", "stderr"] {
                    if let Some(Value::Object(stream)) = obj.get_mut(key) {
                        if let Some(Value::String(txt)) = stream.get_mut("text") {
                            *txt = truncate_str_tail(txt, stream_cap);
                        }
                    }
                }

                if let Some(Value::Object(crash)) = obj.get_mut("crash_report") {
                    crash.remove("first_chance");
                    crash.remove("thread_id");
                    if let Some(Value::String(cb)) = crash.get_mut("code_bytes_around_ip") {
                        *cb = truncate_str_head(cb, 72);
                    }
                    if let Some(Value::Array(frames)) = crash.get_mut("stack_frames") {
                        let slim_frames: Vec<Value> = frames
                            .iter()
                            .take(6)
                            .map(|f| {
                                let mut m = Map::new();
                                if let Some(ip) = f.get("ip").and_then(Value::as_str) {
                                    m.insert("ip".into(), json!(ip));
                                }
                                if let Some(mo) = f.get("module_offset").and_then(Value::as_str) {
                                    m.insert("mod".into(), json!(mo));
                                }
                                if let Some(sym) = f.get("symbol").and_then(Value::as_str) {
                                    m.insert("sym".into(), json!(truncate_str_head(sym, 40)));
                                }
                                if let Some(sf) = f.get("source_file").and_then(Value::as_str) {
                                    let base = path_basename(sf);
                                    if let Some(sl) = f.get("source_line").and_then(Value::as_u64) {
                                        m.insert("loc".into(), json!(format!("{base}:{sl}")));
                                    } else {
                                        m.insert("loc".into(), json!(base));
                                    }
                                }
                                Value::Object(m)
                            })
                            .collect();
                        *frames = slim_frames;
                    }
                    if let Some(Value::Object(regs)) = crash.get_mut("registers") {
                        regs.retain(|k, _| {
                            matches!(
                                k.as_str(),
                                "rip"
                                    | "rsp"
                                    | "rbp"
                                    | "rax"
                                    | "rcx"
                                    | "rdx"
                                    | "eip"
                                    | "esp"
                                    | "ebp"
                                    | "eax"
                            )
                        });
                    }
                }
            }

            "probe_window" => {
                if let Some(Value::Array(wins)) = obj.get_mut("windows") {
                    let total = wins.len();
                    let slim: Vec<Value> = wins
                        .iter()
                        .take(6)
                        .map(|w| {
                            let mut m = Map::new();
                            if let Some(h) = w.get("hwnd_hex").and_then(Value::as_str) {
                                m.insert("hwnd".into(), json!(h));
                            }
                            if let Some(p) = w.get("pid").and_then(Value::as_u64) {
                                m.insert("pid".into(), json!(p));
                            }
                            if let Some(mode) = w.get("window_mode").and_then(Value::as_str) {
                                m.insert("mode".into(), json!(mode));
                            }
                            if let Some(dpi) = w.get("dpi").and_then(Value::as_u64) {
                                m.insert("dpi".into(), json!(dpi));
                            }
                            if let Some(ar) = w.get("aspect_ratio").and_then(Value::as_str) {
                                m.insert("ar".into(), json!(ar));
                            }
                            if let Some(t) = w.get("title").and_then(Value::as_str) {
                                if !t.is_empty() {
                                    m.insert("title".into(), json!(truncate_str_head(t, 44)));
                                }
                            }
                            Value::Object(m)
                        })
                        .collect();
                    *wins = slim;
                    if total > 6 {
                        obj.insert("windows_omitted".into(), json!(total - 6));
                    }
                }
                if let Some(Value::Object(cap)) = obj.get("capture").cloned() {
                    obj.insert("capture".into(), compact_slim_capture(&cap, true));
                }
                if let Some(Value::Array(acts)) = obj.get_mut("actions") {
                    acts.truncate(4);
                }
                if let Some(Value::Object(av)) = obj.get_mut("agy_vision") {
                    compact_agy_vision_summary(av);
                }
            }

            "probe_ui_tree" => {
                obj.remove("max_depth");
                obj.remove("max_nodes");
                obj.remove("total_visited");

                if let Some(Value::String(t)) = obj.get_mut("title") {
                    *t = truncate_str_head(t, 48);
                }
                if let Some(Value::String(c)) = obj.get_mut("class_name") {
                    *c = truncate_str_head(c, 28);
                }
                if let Some(Value::Object(av)) = obj.get_mut("agy_vision") {
                    compact_agy_vision_summary(av);
                }
                if let Some(Value::Object(fc)) = obj.get("fallback_capture").cloned() {
                    let mut slim_fc = compact_slim_capture(&fc, false);
                    if let (Some(m), Some(p)) = (
                        slim_fc.as_object_mut(),
                        fc.get("png_path").and_then(Value::as_str),
                    ) {
                        if !p.is_empty() {
                            m.insert("png".into(), json!(path_basename(p)));
                        }
                    }
                    obj.insert("fallback_capture".into(), slim_fc);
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
                                    item.insert("n".into(), json!(truncate_str_head(nm, 24)));
                                }
                            }
                            if let Some(aid) = n.get("automation_id").and_then(Value::as_str) {
                                if !aid.is_empty() {
                                    item.insert("a".into(), json!(truncate_str_head(aid, 16)));
                                }
                            }
                            if let Some(v) = n.get("value").and_then(Value::as_str) {
                                if !v.is_empty() {
                                    item.insert("v".into(), json!(truncate_str_head(v, 18)));
                                }
                            }
                            if let Some(t) = n.get("toggle_state").and_then(Value::as_str) {
                                item.insert("t".into(), json!(t));
                            }
                            if let Some(rv) = n.get("range_value").and_then(Value::as_f64) {
                                item.insert("rv".into(), json!(rv));
                            }
                            Value::Object(item)
                        })
                        .collect();
                    *nodes = slim;
                    if total > 8 {
                        obj.insert("nodes_omitted".into(), json!(total - 8));
                    }
                }
                if let Some(Value::Object(diff)) = obj.get("diff").cloned() {
                    let mut slim_diff = Map::new();
                    if let Some(b) = diff.get("base_snapshot_id").and_then(Value::as_u64) {
                        slim_diff.insert("base".into(), json!(b));
                    }
                    if let Some(u) = diff.get("unchanged_count").and_then(Value::as_u64) {
                        slim_diff.insert("unchanged".into(), json!(u));
                    }
                    let added_n = diff
                        .get("added")
                        .and_then(Value::as_array)
                        .map_or(0, Vec::len);
                    let removed_n = diff
                        .get("removed")
                        .and_then(Value::as_array)
                        .map_or(0, Vec::len);
                    let changed_n = diff
                        .get("changed")
                        .and_then(Value::as_array)
                        .map_or(0, Vec::len);
                    slim_diff.insert("added".into(), json!(added_n));
                    slim_diff.insert("removed".into(), json!(removed_n));
                    slim_diff.insert("changed".into(), json!(changed_n));
                    if let Some(Value::Array(ch)) = diff.get("changed") {
                        let sample: Vec<Value> = ch
                            .iter()
                            .take(4)
                            .map(|c| {
                                let mut m = Map::new();
                                if let Some(r) = c.get("ref").and_then(Value::as_str) {
                                    m.insert("r".into(), json!(r));
                                }
                                if let Some(k) = c.get("role").and_then(Value::as_str) {
                                    m.insert("k".into(), json!(k));
                                }
                                if let Some(nm) = c.get("name").and_then(Value::as_str) {
                                    if !nm.is_empty() {
                                        m.insert("n".into(), json!(truncate_str_head(nm, 20)));
                                    }
                                }
                                Value::Object(m)
                            })
                            .collect();
                        if !sample.is_empty() {
                            slim_diff.insert("changed_sample".into(), Value::Array(sample));
                        }
                    }
                    obj.insert("diff".into(), Value::Object(slim_diff));
                }
            }

            "probe_ui_act" => {
                if let Some(Value::String(v)) = obj.get_mut("value") {
                    *v = truncate_str_head(v, 100);
                }
                if let Some(Value::String(n)) = obj.get_mut("name") {
                    *n = truncate_str_head(n, 64);
                }
                if let Some(Value::String(c)) = obj.get_mut("class_name") {
                    *c = truncate_str_head(c, 32);
                }
                if let Some(Value::String(a)) = obj.get_mut("automation_id") {
                    *a = truncate_str_head(a, 32);
                }
                if let Some(Value::String(m)) = obj.get_mut("mechanism") {
                    *m = truncate_str_head(m, 48);
                }
            }

            "probe_ui_batch" => {
                if let Some(Value::Array(steps)) = obj.get_mut("steps") {
                    let total = steps.len();
                    let slim: Vec<Value> = steps
                        .iter()
                        .take(10)
                        .map(|st| {
                            let mut m = Map::new();
                            if let Some(i) = st.get("step_index").and_then(Value::as_u64) {
                                m.insert("i".into(), json!(i));
                            }
                            if let Some(a) = st.get("action").and_then(Value::as_str) {
                                m.insert("act".into(), json!(a));
                            }
                            if let Some(ok) = st.get("ok").and_then(Value::as_bool) {
                                m.insert("ok".into(), json!(ok));
                            }
                            if let Some(ms) = st.get("elapsed_ms").and_then(Value::as_u64) {
                                m.insert("ms".into(), json!(ms));
                            }
                            if let Some(err) = st.get("error").and_then(Value::as_str) {
                                m.insert("err".into(), json!(truncate_str_head(err, 64)));
                            }
                            if let Some(Value::Object(rep)) = st.get("report") {
                                if let Some(v) = rep.get("value").and_then(Value::as_str) {
                                    if !v.is_empty() {
                                        m.insert("val".into(), json!(truncate_str_head(v, 32)));
                                    }
                                }
                                if let Some(t) = rep.get("toggle_state").and_then(Value::as_str) {
                                    m.insert("tog".into(), json!(t));
                                }
                                if let Some(rv) = rep.get("range_value").and_then(Value::as_f64) {
                                    m.insert("rv".into(), json!(rv));
                                }
                            }
                            Value::Object(m)
                        })
                        .collect();
                    *steps = slim;
                    if total > 10 {
                        obj.insert("steps_omitted".into(), json!(total - 10));
                    }
                }
            }

            _ => {}
        }
    }

    enforce_compact_budget(&mut compacted, COMPACT_TEXT_BUDGET_BYTES)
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

fn extend_json_obj(dst: &mut Map<String, Value>, src: Value) {
    if let Value::Object(m) = src {
        dst.extend(m);
    }
}

fn ui_act_step_properties_schema() -> Value {
    let mut props = Map::new();
    extend_json_obj(
        &mut props,
        json!({
            "action": {
                "type": "string",
                "enum": [
                    "get_value", "inspect", "invoke", "click", "set_value",
                    "set_range_value", "scroll", "wait_for", "toggle",
                    "select", "expand", "collapse", "post_key"
                ],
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
            "role": { "type": "string", "description": "Element role filter (e.g., button, edit, checkbox, slider) for stateless lookup." }
        }),
    );
    extend_json_obj(
        &mut props,
        json!({
            "exact_name": { "type": "boolean", "default": false },
            "index": { "type": "integer", "default": 0, "minimum": 0, "description": "0-based index among matching elements." },
            "raw_view": { "type": "boolean", "default": false },
            "value": { "type": "string", "description": "Text value for set_value action." },
            "vk_code": { "type": "integer", "description": "Win32 virtual-key code for post_key action." },
            "allow_restricted_target": { "type": "boolean", "default": false, "description": "Explicitly override POLICY_DENIED guardrail on terminals/IDEs/browsers." },
            "range_value": { "type": "number", "description": "Numeric value for set_range_value action (IUIAutomationRangeValuePattern)." }
        }),
    );
    extend_json_obj(
        &mut props,
        json!({
            "scroll_horizontal": {
                "type": "string",
                "enum": ["none", "small_dec", "large_dec", "small_inc", "large_inc"],
                "description": "Horizontal step amount for scroll action."
            },
            "scroll_vertical": {
                "type": "string",
                "enum": ["none", "small_dec", "large_dec", "small_inc", "large_inc"],
                "description": "Vertical step amount for scroll action."
            },
            "scroll_percent_x": { "type": "number", "minimum": 0.0, "maximum": 100.0, "description": "Horizontal scroll percentage (0..100) for scroll action." },
            "scroll_percent_y": { "type": "number", "minimum": 0.0, "maximum": 100.0, "description": "Vertical scroll percentage (0..100) for scroll action." },
            "wait_timeout_ms": { "type": "integer", "minimum": 1, "maximum": 30000, "description": "Polling timeout in ms for wait_for action." },
            "expect_name": { "type": "string", "description": "Expected element name for wait_for action." },
            "expect_value": { "type": "string", "description": "Expected element value for wait_for action." },
            "expect_toggle_state": { "type": "string", "description": "Expected toggle_state ('on'/'off'/'indeterminate') for wait_for action." },
            "expect_enabled": { "type": "boolean", "description": "Expected enabled state for wait_for action." }
        }),
    );
    Value::Object(props)
}

fn schema_probe_binary() -> Value {
    json!({
        "name": "probe_binary",
        "description": "Inspect PE32 (x86), PE32+ (x64), or raw binary files: headers, compat/security flags, PDB CodeView info, RT_MANIFEST DPI/UAC, game/recomp profile, section entropy, exports, regular + delay-load imports, recursive DLL resolution, SWAR IDA pattern scanning, string sample, and binary diff.",
        "inputSchema": {
            "type": "object",
            "required": ["path"],
            "properties": {
                "path": { "type": "string", "description": "Path to binary/PE file to inspect." },
                "resolve_imports": { "type": "boolean", "default": true, "description": "Resolve imported DLLs and check for missing/mismatched/proxy/missing-export anomalies." },
                "extra_search_dirs": { "type": "array", "items": { "type": "string" }, "description": "Additional local directories to search before system dirs." },
                "compare_with": { "type": "string", "description": "Optional second file path for compact binary diffing." },
                "extract_strings": { "type": "boolean", "default": false, "description": "Include sample ASCII/UTF-16LE strings." },
                "scan_patterns": { "type": "array", "items": { "type": "string" }, "description": "Optional IDA-style hex byte patterns with '??' wildcards (e.g. '48 8B ?? ?? 48 85 C0')." },
                "verbose": { "type": "boolean", "default": false, "description": "Return full uncompacted JSON in content[0].text." }
            }
        }
    })
}

fn schema_probe_run() -> Value {
    let mut props = Map::new();
    extend_json_obj(
        &mut props,
        json!({
            "exe": { "type": "string", "description": "Path to executable to run." },
            "args": { "type": "array", "items": { "type": "string" }, "description": "Command-line arguments." },
            "cwd": { "type": "string", "description": "Working directory." },
            "env": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Environment variable overrides." },
            "timeout_ms": { "type": "integer", "default": 15000, "minimum": 100, "maximum": 300000 },
            "allow_audio": { "type": "boolean", "default": false, "description": "When false, injects dummy audio env vars and mutes target WASAPI sessions." },
            "debug_children": { "type": "boolean", "default": false, "description": "Attach Win32 debugger to child processes as well." },
            "normal_priority": { "type": "boolean", "default": false, "description": "Run at NORMAL_PRIORITY_CLASS instead of BELOW_NORMAL_PRIORITY_CLASS." },
            "wait_for_window_ms": { "type": "integer", "minimum": 0, "maximum": 300000, "description": "Wait up to N ms for a target window before smoke capture/keys/close." },
            "capture_delay_ms": { "type": "integer", "default": 150, "minimum": 0, "maximum": 10000, "description": "Delay after window appears before sending smoke_keys / capturing." }
        }),
    );
    extend_json_obj(
        &mut props,
        json!({
            "smoke_keys": { "type": "array", "items": { "type": "integer" }, "description": "Virtual-key codes posted via isolated PostMessageW after window appears." },
            "capture_png": { "type": "string", "description": "Optional PNG output path for smoke window capture (when omitted, in-memory checks write zero temp PNGs)." },
            "client_only": { "type": "boolean", "default": false, "description": "Crop smoke capture strictly to the window client area." },
            "compare_with_png": { "type": "string", "description": "Optional golden PNG path to diff against the smoke capture." },
            "diff_png": { "type": "string", "description": "Optional output path for red-highlighted golden diff PNG." },
            "diff_tolerance": { "type": "integer", "minimum": 0, "maximum": 255, "description": "Per-channel tolerance for golden PNG diff." },
            "motion_check_ms": { "type": "integer", "minimum": 50, "maximum": 3000, "description": "Interval between two offscreen captures to detect frozen render frames." },
            "close_after_smoke": { "type": "boolean", "default": false, "description": "Post isolated WM_CLOSE to target window after smoke capture." },
            "graceful_close_ms": { "type": "integer", "default": 1500, "minimum": 50, "maximum": 30000, "description": "Grace period after WM_CLOSE before forceful termination." },
            "verbose": { "type": "boolean", "default": false, "description": "Return full uncompacted JSON in content[0].text." }
        }),
    );
    props.insert(
        "expect".into(),
        json!({
            "type": "object",
            "description": "Declarative post-run assertions evaluated into RunReport.assertions.",
            "properties": {
                "exit_code": { "type": "integer" },
                "no_crash": { "type": "boolean", "default": false },
                "stdout_contains": { "type": "array", "items": { "type": "string" } },
                "stderr_empty": { "type": "boolean", "default": false },
                "module_loaded": { "type": "array", "items": { "type": "string" } },
                "window_not_blank": { "type": "boolean", "default": false },
                "no_letterbox": { "type": "boolean", "default": false },
                "no_pillarbox": { "type": "boolean", "default": false },
                "not_frozen": { "type": "boolean", "default": false },
                "max_golden_diff_ratio": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                "max_peak_mb": { "type": "integer", "minimum": 0 }
            }
        }),
    );
    json!({
        "name": "probe_run",
        "description": "Launch a Windows executable hidden, muted (SDL/ALSA/Pulse env + WASAPI per-PID mute), and at below-normal priority under the Win32 Debug API (zero focus theft, zero WerFault popups, Job Object cleanup). Supports automated headless smoke driving (wait_for_window_ms, smoke_keys, offscreen client_only/golden-diff/motion capture, graceful WM_CLOSE), StackWalk64 + source lines, MSVC C++ RTTI triage, and declarative assertions.",
        "inputSchema": {
            "type": "object",
            "required": ["exe"],
            "properties": Value::Object(props)
        }
    })
}

fn schema_probe_window() -> Value {
    let mut props = Map::new();
    extend_json_obj(
        &mut props,
        json!({
            "pid": { "type": "integer", "description": "Filter by process ID." },
            "hwnd": { "type": "string", "description": "Exact HWND in hex (0x...) or decimal." },
            "title_contains": { "type": "string", "description": "Case-insensitive window title substring." },
            "class_contains": { "type": "string", "description": "Case-insensitive window class substring." },
            "include_hidden": { "type": "boolean", "description": "Include hidden windows (defaults true when pid/hwnd specified)." },
            "capture_png": { "type": "string", "description": "Output PNG path for offscreen PrintWindow capture." },
            "client_only": { "type": "boolean", "default": false, "description": "Crop capture strictly to the window client area." },
            "compare_with_png": { "type": "string", "description": "Optional golden PNG path for quantitative/perceptual image diff." }
        }),
    );
    extend_json_obj(
        &mut props,
        json!({
            "diff_png": { "type": "string", "description": "Optional output PNG path highlighting pixels differing from golden image." },
            "diff_tolerance": { "type": "integer", "minimum": 0, "maximum": 255, "description": "Per-channel tolerance (0-255) for golden diff." },
            "motion_check_ms": { "type": "integer", "minimum": 50, "maximum": 3000, "description": "Capture two frames separated by N ms to compute frame motion / freeze detection." },
            "wait_for_window_ms": { "type": "integer", "minimum": 0, "maximum": 30000, "description": "Poll up to N ms for matching window to appear." },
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
        }),
    );
    json!({
        "name": "probe_window",
        "description": "Enumerate Win32 HWNDs with DPI/aspect-ratio/mode metadata without stealing focus, detect hung windows, wait for window appearance, capture offscreen RGBA/PNG via PrintWindow (with client_only crop, pure-Rust PixelMetrics, letterbox/pillarbox & dHash, golden PNG diff, and motion freeze check), post isolated WM_CLOSE/key messages, and optionally run agy-vision check-l10n.",
        "inputSchema": {
            "type": "object",
            "properties": Value::Object(props)
        }
    })
}

fn schema_probe_ui_tree() -> Value {
    let mut props = Map::new();
    extend_json_obj(
        &mut props,
        json!({
            "hwnd": { "type": "string", "description": "Target HWND in hex (0x...) or decimal." },
            "pid": { "type": "integer", "description": "Target process ID." },
            "title_contains": { "type": "string", "description": "Case-insensitive window title substring." },
            "class_contains": { "type": "string", "description": "Case-insensitive window class substring." },
            "root_ref": { "type": "string", "description": "Optional in-memory snapshot ref ('@s1:e3') to inspect a subtree." },
            "include_hidden": { "type": "boolean", "description": "Include hidden top-level windows when resolving by title/class." },
            "max_depth": { "type": "integer", "default": 5, "minimum": 1, "maximum": 16 },
            "max_nodes": { "type": "integer", "default": 150, "minimum": 1, "maximum": 1000 },
            "skeleton": { "type": "boolean", "default": false, "description": "Shallow structural pass (defaults max_depth to 2)." },
            "raw_view": { "type": "boolean", "default": false, "description": "Use RawViewWalker instead of ControlViewWalker." }
        }),
    );
    extend_json_obj(
        &mut props,
        json!({
            "interactive_only": { "type": "boolean", "default": false, "description": "Return only interactive control types (buttons, edits, checkboxes, sliders, etc.)." },
            "role": { "type": "string", "description": "Filter nodes by clean role name (e.g., button, edit, checkbox, slider)." },
            "name_contains": { "type": "string", "description": "Filter nodes by element name substring (or exact when exact_name=true)." },
            "exact_name": { "type": "boolean", "default": false, "description": "Require exact case-insensitive match for name_contains." },
            "fallback_capture_png": { "type": "string", "description": "Optional PNG path for offscreen PrintWindow fallback capture." },
            "auto_vision_fallback": { "type": "boolean", "default": false, "description": "Automatically capture offscreen PNG into %TEMP% when gpu_rendered_hint is true." },
            "check_agy_vision": { "type": "boolean", "default": false, "description": "Run agy-vision check-l10n on the fallback PNG when captured." },
            "diff_from_snapshot": { "type": "integer", "description": "Previous in-memory snapshot_id to compute added/removed/changed UI nodes against." },
            "diff_only": { "type": "boolean", "default": false, "description": "When diff_from_snapshot is set, filter nodes to only added/changed elements alongside diff." },
            "verbose": { "type": "boolean", "default": false, "description": "Return full uncompacted JSON in content[0].text." }
        }),
    );
    json!({
        "name": "probe_ui_tree",
        "description": "Inspect a Win32 window's UI Automation tree via single-IPC IUIAutomationCacheRequest without stealing focus, minting @s<snap>:e<id> refs strictly in an in-memory ring buffer (zero plaintext snapshot files on disk). Supports incremental snapshot diffing (diff_from_snapshot + diff_only) and auto-flags GPU/custom-rendered windows with offscreen PrintWindow + optional agy-vision fallback.",
        "inputSchema": {
            "type": "object",
            "properties": Value::Object(props)
        }
    })
}

fn schema_probe_ui_act() -> Value {
    let mut act_props = ui_act_step_properties_schema();
    if let Some(m) = act_props.as_object_mut() {
        m.insert(
            "verbose".into(),
            json!({ "type": "boolean", "default": false, "description": "Return full uncompacted JSON in content[0].text." }),
        );
    }
    json!({
        "name": "probe_ui_act",
        "description": "Perform focusless UI Automation or targeted Win32 actions (get_value, inspect, invoke, click, set_value, set_range_value, scroll, wait_for, toggle, select, expand, collapse, post_key) by @s<snap>:e<id> ref or stateless selectors. Never steals focus or moves the cursor; blocks terminal/IDE/browser self-injection with POLICY_DENIED unless allow_restricted_target=true.",
        "inputSchema": {
            "type": "object",
            "required": ["action"],
            "properties": act_props
        }
    })
}

fn schema_probe_dir_audit() -> Value {
    json!({
        "name": "probe_dir_audit",
        "description": "Audit a PC game or static recomp directory (.exe, .dll, .asi) for architecture distribution, mixed x86/x64 risks, proxy DLL overrides/export gaps, missing dependencies, 32-bit EXEs missing LARGE_ADDRESS_AWARE, PDB symbol availability, and aggregated GameProfile.",
        "inputSchema": {
            "type": "object",
            "required": ["dir"],
            "properties": {
                "dir": { "type": "string", "description": "Directory path to audit." },
                "recursive": { "type": "boolean", "default": false, "description": "Recursively scan subdirectories (up to depth 8)." },
                "max_files": { "type": "integer", "default": 64, "minimum": 1, "maximum": 512, "description": "Maximum number of PE/module files to scan." },
                "extra_search_dirs": { "type": "array", "items": { "type": "string" }, "description": "Additional directories to search when resolving DLL imports." },
                "verbose": { "type": "boolean", "default": false, "description": "Return full uncompacted JSON in content[0].text." }
            }
        }
    })
}

fn schema_probe_ui_batch() -> Value {
    json!({
        "name": "probe_ui_batch",
        "description": "Execute a multi-step sequence of focusless UI Automation actions inside a single COM session, sharing default window selectors and enforcing POLICY_DENIED on every step.",
        "inputSchema": {
            "type": "object",
            "required": ["steps"],
            "properties": {
                "hwnd": { "type": "string", "description": "Default target HWND in hex (0x...) or decimal shared by steps without their own target." },
                "pid": { "type": "integer", "description": "Default target PID shared by steps." },
                "title_contains": { "type": "string", "description": "Default window title substring shared by steps." },
                "class_contains": { "type": "string", "description": "Default window class substring shared by steps." },
                "include_hidden": { "type": "boolean", "description": "Default include_hidden shared by steps." },
                "raw_view": { "type": "boolean", "default": false, "description": "Force RawViewWalker across all steps." },
                "allow_restricted_target": { "type": "boolean", "default": false, "description": "Override POLICY_DENIED across all steps." },
                "stop_on_error": { "type": "boolean", "default": true, "description": "Stop executing remaining steps on first failure." },
                "steps": {
                    "type": "array",
                    "minItems": 1,
                    "description": "Ordered list of focusless UI actions to execute.",
                    "items": {
                        "type": "object",
                        "required": ["action"],
                        "properties": ui_act_step_properties_schema()
                    }
                },
                "verbose": { "type": "boolean", "default": false, "description": "Return full uncompacted JSON in content[0].text." }
            }
        }
    })
}

fn tools_schema() -> Value {
    json!({
        "tools": [
            schema_probe_binary(),
            schema_probe_run(),
            schema_probe_window(),
            schema_probe_ui_tree(),
            schema_probe_ui_act(),
            schema_probe_dir_audit(),
            schema_probe_ui_batch()
        ]
    })
}

fn handle_tool_call(name: &str, args: Value) -> Value {
    let verbose = args
        .get("verbose")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let outcome: Result<Value> = match name {
        "probe_binary" => serde_json::from_value::<BinaryInspectOptionsEx>(args)
            .map_err(ProbeError::from)
            .and_then(|o| pe::inspect_binary_ex(&o))
            .and_then(|r| serde_json::to_value(r).map_err(ProbeError::from)),
        "probe_dir_audit" => serde_json::from_value::<DirAuditOptions>(args)
            .map_err(ProbeError::from)
            .and_then(|o| pe::inspect_directory(&o))
            .and_then(|r| serde_json::to_value(r).map_err(ProbeError::from)),
        "probe_run" => serde_json::from_value::<RunOptionsEx>(args)
            .map_err(ProbeError::from)
            .and_then(|o| debugger::run_probe_ex(&o))
            .and_then(|r| serde_json::to_value(r).map_err(ProbeError::from)),
        "probe_window" => serde_json::from_value::<WindowInspectOptionsEx>(args)
            .map_err(ProbeError::from)
            .and_then(|o| window::inspect_window_ex(&o))
            .and_then(|r| serde_json::to_value(r).map_err(ProbeError::from)),
        "probe_ui_tree" => serde_json::from_value::<UiTreeOptionsEx>(args)
            .map_err(ProbeError::from)
            .and_then(|o| uia::inspect_ui_tree_ex(&o))
            .and_then(|r| serde_json::to_value(r).map_err(ProbeError::from)),
        "probe_ui_act" => serde_json::from_value::<UiActOptionsEx>(args)
            .map_err(ProbeError::from)
            .and_then(|o| uia::act_on_ui_element_ex(&o))
            .and_then(|r| serde_json::to_value(r).map_err(ProbeError::from)),
        "probe_ui_batch" => serde_json::from_value::<UiBatchOptions>(args)
            .map_err(ProbeError::from)
            .and_then(|o| uia::act_ui_batch(&o))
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
