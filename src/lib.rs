pub mod debugger;
pub mod mcp;
pub mod pe;
pub mod uia;
pub mod win32_ffi;
pub mod window;

pub use debugger::{
    AssertionReport, ProcessTelemetry, RunExpectations, RunOptions, RunOptionsEx, RunReport,
    RunTriage, run_probe, run_probe_ex,
};
pub use pe::{
    BinaryInspectOptions, BinaryInspectOptionsEx, BinaryReport, DirAuditOptions, DirAuditReport,
    inspect_binary, inspect_binary_ex, inspect_directory,
};
pub use uia::{
    UiActOptions, UiActOptionsEx, UiActReport, UiBatchOptions, UiBatchReport, UiTreeOptions,
    UiTreeOptionsEx, UiTreeReport, act_on_ui_element, act_on_ui_element_ex, act_ui_batch,
    inspect_ui_tree, inspect_ui_tree_ex,
};
pub use window::{
    CaptureInfo, ImageDiffReport, LetterboxInfo, MotionReport, PixelMetrics, WindowInfo,
    WindowInspectOptions, WindowInspectOptionsEx, WindowReport, inspect_window, inspect_window_ex,
};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProbeError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("image error: {0}")]
    Image(#[from] image::ImageError),

    #[error("Win32 error in {api}: code 0x{code:08x} ({code})")]
    Win32 { api: &'static str, code: u32 },

    #[error("invalid argument: {0}")]
    InvalidArg(String),

    #[error("not found: {0}")]
    NotFound(String),
}

pub type Result<T> = std::result::Result<T, ProbeError>;
