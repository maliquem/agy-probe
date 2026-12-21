use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use agy_probe::debugger::{self, RunOptions};
use agy_probe::mcp;
use agy_probe::pe::{self, BinaryInspectOptions};
use agy_probe::win32_ffi::{OutputDebugStringW, to_wide_null};
use agy_probe::window::{self, WindowInspectOptions};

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
        close: bool,
        #[arg(long)]
        vk_code: Option<u16>,
        #[arg(long)]
        check_agy_vision: bool,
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
        } => {
            let opts = BinaryInspectOptions {
                path,
                resolve_imports: !no_resolve_imports,
                extra_search_dirs,
                compare_with,
                extract_strings: strings,
            };
            match pe::inspect_binary(&opts) {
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
        Commands::Run {
            exe,
            cwd,
            timeout_ms,
            allow_audio,
            debug_children,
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
            let opts = RunOptions {
                exe,
                args,
                cwd,
                env,
                timeout_ms,
                allow_audio,
                debug_children,
            };
            match debugger::run_probe(&opts) {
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
        Commands::Window {
            pid,
            hwnd,
            title,
            class,
            include_hidden,
            capture_png,
            close,
            vk_code,
            check_agy_vision,
        } => {
            let opts = WindowInspectOptions {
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
            };
            match window::inspect_window(&opts) {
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
    }
}
