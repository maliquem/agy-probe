use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::File;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::UNIX_EPOCH;

use memmap2::Mmap;
use serde::{Deserialize, Serialize};

use crate::{ProbeError, Result};

pub const IMAGE_FILE_MACHINE_I386: u16 = 0x014C;
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;

const IMAGE_FILE_LARGE_ADDRESS_AWARE: u16 = 0x0020;
const IMAGE_FILE_DLL: u16 = 0x2000;

const IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA: u16 = 0x0020;
const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE: u16 = 0x0040;
const IMAGE_DLLCHARACTERISTICS_NX_COMPAT: u16 = 0x0100;
const IMAGE_DLLCHARACTERISTICS_NO_SEH: u16 = 0x0400;
const IMAGE_DLLCHARACTERISTICS_GUARD_CF: u16 = 0x4000;

const IMAGE_DEBUG_TYPE_CODEVIEW: u32 = 2;
const RT_MANIFEST: u32 = 24;

const MAX_SECTIONS: usize = 256;
const MAX_EXPORTS: usize = 65_536;
const MAX_EXPORT_PREVIEW: usize = 40;
const MAX_IMPORT_DLLS: usize = 512;
const MAX_IMPORT_THUNKS_PER_DLL: usize = 16_384;
const MAX_IMPORT_PREVIEW_PER_DLL: usize = 20;
const MAX_CSTR_LEN: usize = 512;
const MAX_DIFF_RANGES: usize = 16;
const MAX_STRINGS: usize = 40;
const MAX_RECURSIVE_DLLS: usize = 64;
const MAX_RECURSION_DEPTH: usize = 4;
const MAX_DEBUG_DIRS: usize = 64;
const MAX_CV_RECORD_BYTES: usize = 4096;
const MAX_MANIFEST_BYTES: usize = 64 * 1024;
const MAX_RSRC_ENTRIES_PER_LEVEL: usize = 256;
const MAX_PATTERNS: usize = 64;
const MAX_PATTERN_BYTES: usize = 256;
const MAX_PATTERN_HITS: usize = 32;
const MAX_ANOMALY_SYMBOLS_PREVIEW: usize = 16;
const DEFAULT_DIR_AUDIT_MAX_FILES: usize = 64;
const MAX_DIR_AUDIT_FILES: usize = 512;
const MAX_DIR_AUDIT_DEPTH: usize = 8;
const MAX_DIR_PDB_ENTRIES: usize = 32;
const DLL_CACHE_MAX_ENTRIES: usize = 512;

fn is_false(b: &bool) -> bool {
    !*b
}

enum FileBytes {
    Empty,
    Mmap(Mmap),
    Owned(Vec<u8>),
}

impl FileBytes {
    fn open(path: &Path) -> Result<Self> {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        if len == 0 {
            return Ok(Self::Empty);
        }
        // SAFETY: Read-only mapping of a regular file for forensic inspection.
        match unsafe { Mmap::map(&file) } {
            Ok(mmap) => Ok(Self::Mmap(mmap)),
            Err(_) => Ok(Self::Owned(std::fs::read(path)?)),
        }
    }
}

impl Deref for FileBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Empty => &[],
            Self::Mmap(m) => m.as_ref(),
            Self::Owned(v) => v.as_slice(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct BinaryInspectOptions {
    pub path: PathBuf,
    #[serde(default = "default_true")]
    pub resolve_imports: bool,
    #[serde(default)]
    pub extra_search_dirs: Vec<PathBuf>,
    #[serde(default)]
    pub compare_with: Option<PathBuf>,
    #[serde(default)]
    pub extract_strings: bool,
}

impl Default for BinaryInspectOptions {
    fn default() -> Self {
        Self {
            path: PathBuf::new(),
            resolve_imports: true,
            extra_search_dirs: Vec::new(),
            compare_with: None,
            extract_strings: false,
        }
    }
}

/// Extended options for `inspect_binary_ex`, keeping `BinaryInspectOptions` 100% backwards-compatible.
#[derive(Debug, Clone, Deserialize)]
pub struct BinaryInspectOptionsEx {
    pub path: PathBuf,
    #[serde(default = "default_true")]
    pub resolve_imports: bool,
    #[serde(default)]
    pub extra_search_dirs: Vec<PathBuf>,
    #[serde(default)]
    pub compare_with: Option<PathBuf>,
    #[serde(default)]
    pub extract_strings: bool,
    #[serde(default)]
    pub scan_patterns: Vec<String>,
}

impl Default for BinaryInspectOptionsEx {
    fn default() -> Self {
        Self {
            path: PathBuf::new(),
            resolve_imports: true,
            extra_search_dirs: Vec::new(),
            compare_with: None,
            extract_strings: false,
            scan_patterns: Vec::new(),
        }
    }
}

impl From<&BinaryInspectOptions> for BinaryInspectOptionsEx {
    fn from(opts: &BinaryInspectOptions) -> Self {
        Self {
            path: opts.path.clone(),
            resolve_imports: opts.resolve_imports,
            extra_search_dirs: opts.extra_search_dirs.clone(),
            compare_with: opts.compare_with.clone(),
            extract_strings: opts.extract_strings,
            scan_patterns: Vec::new(),
        }
    }
}

impl From<BinaryInspectOptions> for BinaryInspectOptionsEx {
    fn from(opts: BinaryInspectOptions) -> Self {
        Self {
            path: opts.path,
            resolve_imports: opts.resolve_imports,
            extra_search_dirs: opts.extra_search_dirs,
            compare_with: opts.compare_with,
            extract_strings: opts.extract_strings,
            scan_patterns: Vec::new(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_dir_audit_max_files() -> usize {
    DEFAULT_DIR_AUDIT_MAX_FILES
}

#[derive(Debug, Clone, Serialize)]
pub struct BinaryReport {
    pub path: String,
    pub size_bytes: u64,
    pub fnv1a64_hex: String,
    pub magic_hex: String,
    pub entropy: f64,
    pub is_pe: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pe: Option<PeDetails>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anomalies: Vec<PeAnomaly>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub strings_sample: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<BinaryDiff>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pattern_matches: Vec<PatternMatchResult>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeDetails {
    pub format: String,
    pub machine: String,
    pub machine_raw: u16,
    pub subsystem: String,
    pub subsystem_raw: u16,
    pub image_base: String,
    pub entry_point_rva: String,
    pub size_of_image: u32,
    pub timestamp: u32,
    pub characteristics: String,
    pub dll_characteristics: String,
    pub compat_flags: PeCompatFlags,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pdb_info: Option<PdbDebugInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest: Option<PeManifestInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub game_profile: Option<GameProfile>,
    pub sections: Vec<PeSection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exports: Option<PeExportSummary>,
    pub imports: Vec<PeImportDll>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PeCompatFlags {
    pub large_address_aware: bool,
    pub aslr: bool,
    pub high_entropy_va: bool,
    pub dep_nx: bool,
    pub no_seh: bool,
    pub cfg: bool,
    pub is_dll: bool,
    pub is_dotnet: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PdbDebugInfo {
    pub format: String,
    pub pdb_path: String,
    pub guid: String,
    pub age: u32,
    pub pdb_exists: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PeManifestInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dpi_awareness: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_execution_level: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub long_path_aware: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct GameProfile {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub graphics_apis: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audio_apis: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_apis: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtimes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packer_or_drm_hints: Vec<String>,
}

impl GameProfile {
    pub fn is_empty(&self) -> bool {
        self.graphics_apis.is_empty()
            && self.audio_apis.is_empty()
            && self.input_apis.is_empty()
            && self.runtimes.is_empty()
            && self.packer_or_drm_hints.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PatternMatchHit {
    pub file_offset: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rva: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub va: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PatternMatchResult {
    pub pattern: String,
    pub match_count: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
    pub matches: Vec<PatternMatchHit>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeSection {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub flags: String,
    pub characteristics: u32,
    pub entropy: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeExport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub ordinal: u32,
    pub rva: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forwarded_to: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeExportSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dll_name: Option<String>,
    pub ordinal_base: u32,
    pub total_count: usize,
    pub preview: Vec<PeExport>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeImportDll {
    pub dll_name: String,
    pub function_count: usize,
    pub functions_preview: Vec<String>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_machine: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_delay_load: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeAnomaly {
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ntstatus: Option<String>,
    pub importer: String,
    pub dll_name: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shadowed_system_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub all_imported_symbols_present: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_symbols: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BinaryDiff {
    pub path_b: String,
    pub identical: bool,
    pub size_a: u64,
    pub size_b: u64,
    pub differing_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_diff_offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ranges: Vec<DiffRange>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffRange {
    pub offset: u64,
    pub len: u64,
    pub hex_a: String,
    pub hex_b: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DirAuditOptions {
    pub dir: PathBuf,
    #[serde(default)]
    pub recursive: bool,
    #[serde(default = "default_dir_audit_max_files")]
    pub max_files: usize,
    #[serde(default)]
    pub extra_search_dirs: Vec<PathBuf>,
}

impl Default for DirAuditOptions {
    fn default() -> Self {
        Self {
            dir: PathBuf::new(),
            recursive: false,
            max_files: default_dir_audit_max_files(),
            extra_search_dirs: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ArchCounts {
    pub x86: usize,
    pub x64: usize,
    pub arm64: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub other: usize,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DirPdbEntry {
    pub file: String,
    pub pdb_path: String,
    pub guid: String,
    pub pdb_exists: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DirPdbSummary {
    pub with_pdb_info: usize,
    pub pdb_found_on_disk: usize,
    pub pdb_missing_on_disk: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<DirPdbEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DirFileSummary {
    pub relative_path: String,
    pub kind: String,
    pub is_pe: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub large_address_aware: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_pdb: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub pdb_exists: bool,
    pub anomaly_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DirAuditReport {
    pub dir: String,
    pub recursive: bool,
    pub total_files_scanned: usize,
    pub pe_files_count: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub non_pe_files_count: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
    pub arch_counts: ArchCounts,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mixed_arch_warning: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asi_plugins: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxy_dll_overrides: Vec<PeAnomaly>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_dependencies: Vec<PeAnomaly>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub laa_missing_32bit_exes: Vec<String>,
    pub pdb_summary: DirPdbSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub game_profile: Option<GameProfile>,
    pub files: Vec<DirFileSummary>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct DllCacheStats {
    pub entries: usize,
    pub hits: u64,
    pub misses: u64,
}

#[derive(Debug, Clone)]
enum ImportSymbol {
    Name(String),
    Ordinal(u32),
}

impl ImportSymbol {
    fn display(&self) -> String {
        match self {
            Self::Name(n) => n.clone(),
            Self::Ordinal(ord) => format!("#{ord}"),
        }
    }
}

#[derive(Debug, Clone)]
struct RawImportEntry {
    dll_name: String,
    symbols: Vec<ImportSymbol>,
    is_delay_load: bool,
}

struct ParsedPeInternal {
    details: PeDetails,
    image_base_u64: u64,
    export_names: HashSet<String>,
    export_ordinals: HashSet<u32>,
    ordinal_only_exports: Vec<u32>,
    export_total_count: usize,
    forwarded_exports: Vec<(String, String)>,
    raw_imports: Vec<RawImportEntry>,
}

pub fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice = bytes.get(offset..end)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

pub fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

pub fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let slice = bytes.get(offset..end)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

pub fn read_cstr_at(bytes: &[u8], offset: usize) -> Option<String> {
    let tail = bytes.get(offset..)?;
    let cap = tail.len().min(MAX_CSTR_LEN);
    let end = tail[..cap].iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&tail[..end]).into_owned())
}

fn read_cstr_bounded(slice: &[u8]) -> String {
    let cap = slice.len().min(MAX_CSTR_LEN);
    let end = slice[..cap].iter().position(|&b| b == 0).unwrap_or(cap);
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

pub fn rva_to_file_offset(rva: u32, sections: &[PeSection]) -> Option<usize> {
    for sec in sections {
        let span = sec.virtual_size.max(sec.raw_size);
        if rva >= sec.virtual_address {
            let delta = rva - sec.virtual_address;
            if delta < span && delta < sec.raw_size {
                let raw = sec.raw_offset.checked_add(delta)?;
                return usize::try_from(raw).ok();
            }
        }
    }
    None
}

/// Maps a raw file offset back to `(rva, section_name)` if it lies inside a PE section's raw data.
pub fn file_offset_to_rva(file_offset: usize, sections: &[PeSection]) -> Option<(u32, String)> {
    let off = u32::try_from(file_offset).ok()?;
    for sec in sections {
        if sec.raw_size == 0 {
            continue;
        }
        let end = sec.raw_offset.saturating_add(sec.raw_size);
        if off >= sec.raw_offset && off < end {
            let delta = off - sec.raw_offset;
            let span = sec.virtual_size.max(sec.raw_size);
            if delta < span {
                let rva = sec.virtual_address.checked_add(delta)?;
                return Some((rva, sec.name.clone()));
            }
        }
    }
    None
}

fn rva_to_file_offset_with_headers(
    rva: u32,
    sections: &[PeSection],
    size_of_headers: u32,
    file_len: usize,
) -> Option<usize> {
    if let Some(off) = rva_to_file_offset(rva, sections) {
        return Some(off);
    }
    let off = usize::try_from(rva).ok()?;
    if rva < size_of_headers && off < file_len {
        Some(off)
    } else {
        None
    }
}

pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    (ent * 1000.0).round() / 1000.0
}

pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub fn machine_name(machine: u16) -> String {
    match machine {
        IMAGE_FILE_MACHINE_I386 => "x86".to_string(),
        IMAGE_FILE_MACHINE_AMD64 => "x64".to_string(),
        IMAGE_FILE_MACHINE_ARM64 => "ARM64".to_string(),
        other => format!("0x{other:04X}"),
    }
}

fn subsystem_name(sub: u16) -> String {
    match sub {
        0 => "UNKNOWN",
        1 => "NATIVE",
        2 => "WINDOWS_GUI",
        3 => "WINDOWS_CUI",
        5 => "OS2_CUI",
        7 => "POSIX_CUI",
        9 => "WINDOWS_CE_GUI",
        10 => "EFI_APPLICATION",
        11 => "EFI_BOOT_SERVICE_DRIVER",
        12 => "EFI_RUNTIME_DRIVER",
        14 => "XBOX",
        16 => "WINDOWS_BOOT_APPLICATION",
        _ => return format!("0x{sub:04X}"),
    }
    .to_string()
}

fn section_flags_str(ch: u32) -> String {
    let mut s = String::with_capacity(3);
    if ch & 0x4000_0000 != 0 {
        s.push('R');
    }
    if ch & 0x8000_0000 != 0 {
        s.push('W');
    }
    if ch & 0x2000_0000 != 0 {
        s.push('X');
    }
    if s.is_empty() {
        s.push('-');
    }
    s
}

/// Parse CodeView RSDS / NB10 debug directory entry (`DataDirectory[6]`).
fn parse_codeview_pdb(
    bytes: &[u8],
    debug_rva: u32,
    debug_size: u32,
    sections: &[PeSection],
    size_of_headers: u32,
) -> Option<PdbDebugInfo> {
    let debug_off =
        rva_to_file_offset_with_headers(debug_rva, sections, size_of_headers, bytes.len())?;
    let entry_count = (debug_size as usize / 28).min(MAX_DEBUG_DIRS);
    for i in 0..entry_count {
        let Some(off) = debug_off.checked_add(i.saturating_mul(28)) else {
            break;
        };
        let Some(dtype) = read_u32_le(bytes, off.checked_add(12)?) else {
            break;
        };
        if dtype != IMAGE_DEBUG_TYPE_CODEVIEW {
            continue;
        }
        let Some(size_of_data) = read_u32_le(bytes, off.checked_add(16)?) else {
            continue;
        };
        let Some(addr_raw) = read_u32_le(bytes, off.checked_add(20)?) else {
            continue;
        };
        let Some(ptr_raw) = read_u32_le(bytes, off.checked_add(24)?) else {
            continue;
        };
        if size_of_data < 16 {
            continue;
        }

        let data_off = if ptr_raw != 0 && (ptr_raw as usize) < bytes.len() {
            Some(ptr_raw as usize)
        } else if addr_raw != 0 {
            rva_to_file_offset_with_headers(addr_raw, sections, size_of_headers, bytes.len())
        } else {
            None
        };
        let Some(data_off) = data_off else {
            continue;
        };

        let avail = bytes.len().saturating_sub(data_off);
        let data_len = usize::try_from(size_of_data)
            .unwrap_or(0)
            .min(avail)
            .min(MAX_CV_RECORD_BYTES);
        let Some(cv) = bytes.get(data_off..data_off.saturating_add(data_len)) else {
            continue;
        };

        if cv.len() >= 24 && &cv[0..4] == b"RSDS" {
            let d1 = u32::from_le_bytes([cv[4], cv[5], cv[6], cv[7]]);
            let d2 = u16::from_le_bytes([cv[8], cv[9]]);
            let d3 = u16::from_le_bytes([cv[10], cv[11]]);
            let d4 = &cv[12..20];
            let guid = format!(
                "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
                d4[0], d4[1], d4[2], d4[3], d4[4], d4[5], d4[6], d4[7]
            );
            let age = u32::from_le_bytes([cv[20], cv[21], cv[22], cv[23]]);
            let pdb_path = read_cstr_bounded(&cv[24..]);
            return Some(PdbDebugInfo {
                format: "RSDS".to_string(),
                pdb_path,
                guid,
                age,
                pdb_exists: false,
            });
        }

        if cv.len() >= 16 && &cv[0..4] == b"NB10" {
            let signature = u32::from_le_bytes([cv[8], cv[9], cv[10], cv[11]]);
            let age = u32::from_le_bytes([cv[12], cv[13], cv[14], cv[15]]);
            let pdb_path = read_cstr_bounded(&cv[16..]);
            return Some(PdbDebugInfo {
                format: "NB10".to_string(),
                pdb_path,
                guid: format!("{signature:08X}"),
                age,
                pdb_exists: false,
            });
        }
    }
    None
}

fn check_pdb_exists(pdb_path: &str, binary_path: Option<&Path>) -> bool {
    if pdb_path.is_empty() {
        return false;
    }
    if Path::new(pdb_path).is_file() {
        return true;
    }
    if let Some(bin_dir) = binary_path.and_then(|p| p.parent()) {
        if let Some(base) = pdb_path.rsplit(['\\', '/']).next() {
            if is_safe_dll_filename(base) && bin_dir.join(base).is_file() {
                return true;
            }
        }
    }
    false
}

/// Parse embedded `RT_MANIFEST` (resource type 24) from `DataDirectory[2]`.
fn parse_embedded_manifest(
    bytes: &[u8],
    res_rva: u32,
    sections: &[PeSection],
    size_of_headers: u32,
) -> Option<PeManifestInfo> {
    let res_base =
        rva_to_file_offset_with_headers(res_rva, sections, size_of_headers, bytes.len())?;

    // Helper: read (num_named, num_id, entries_file_offset) for a resource directory at relative offset.
    let read_dir_header = |rel_off: u32| -> Option<(usize, usize, usize)> {
        let off = res_base.checked_add(usize::try_from(rel_off).ok()?)?;
        let num_named = read_u16_le(bytes, off.checked_add(12)?)? as usize;
        let num_id = read_u16_le(bytes, off.checked_add(14)?)? as usize;
        let entries_off = off.checked_add(16)?;
        Some((num_named, num_id, entries_off))
    };

    let read_entry = |entries_off: usize, idx: usize| -> Option<(u32, u32)> {
        let e_off = entries_off.checked_add(idx.checked_mul(8)?)?;
        let name_or_id = read_u32_le(bytes, e_off)?;
        let offset_to_data = read_u32_le(bytes, e_off.checked_add(4)?)?;
        Some((name_or_id, offset_to_data))
    };

    // Level 1: Resource Type directory — ID entries follow named entries; find RT_MANIFEST (24).
    let (l1_named, l1_id, l1_entries) = read_dir_header(0)?;
    let mut l2_rel: Option<u32> = None;
    for i in 0..l1_id.min(MAX_RSRC_ENTRIES_PER_LEVEL) {
        let Some((name_or_id, off_data)) = read_entry(l1_entries, l1_named.saturating_add(i))
        else {
            break;
        };
        if (name_or_id & 0x8000_0000) == 0 && (name_or_id & 0xFFFF) == RT_MANIFEST {
            if (off_data & 0x8000_0000) != 0 {
                l2_rel = Some(off_data & 0x7FFF_FFFF);
            }
            break;
        }
    }
    let l2_rel = l2_rel?;

    // Level 2: Manifest resource name/ID — prefer ID 1 (EXE), else ID 2 (DLL), else first entry.
    let (l2_named, l2_id, l2_entries) = read_dir_header(l2_rel)?;
    let l2_total = l2_named
        .saturating_add(l2_id)
        .min(MAX_RSRC_ENTRIES_PER_LEVEL);
    let mut chosen_l2: Option<u32> = None;
    let mut chosen_priority: u8 = 0; // 3 = ID 1, 2 = ID 2, 1 = any other
    for i in 0..l2_total {
        let Some((name_or_id, off_data)) = read_entry(l2_entries, i) else {
            break;
        };
        let is_id = (name_or_id & 0x8000_0000) == 0;
        let prio = if is_id && (name_or_id & 0xFFFF) == 1 {
            3
        } else if is_id && (name_or_id & 0xFFFF) == 2 {
            2
        } else {
            1
        };
        if prio > chosen_priority {
            chosen_priority = prio;
            chosen_l2 = Some(off_data);
            if prio == 3 {
                break;
            }
        }
    }
    let l2_off_data = chosen_l2?;

    // Level 3: Language directory (or direct leaf if unusual 2-level tree).
    let leaf_rel = if (l2_off_data & 0x8000_0000) != 0 {
        let (l3_named, l3_id, l3_entries) = read_dir_header(l2_off_data & 0x7FFF_FFFF)?;
        let l3_total = l3_named
            .saturating_add(l3_id)
            .min(MAX_RSRC_ENTRIES_PER_LEVEL);
        let mut found_leaf = None;
        for i in 0..l3_total {
            let Some((_lang, off_data)) = read_entry(l3_entries, i) else {
                break;
            };
            if (off_data & 0x8000_0000) == 0 {
                found_leaf = Some(off_data);
                break;
            }
        }
        found_leaf?
    } else {
        l2_off_data
    };

    // Leaf IMAGE_RESOURCE_DATA_ENTRY: OffsetToData (RVA!), Size, CodePage, Reserved
    let leaf_off = res_base.checked_add(usize::try_from(leaf_rel).ok()?)?;
    let data_rva = read_u32_le(bytes, leaf_off)?;
    let data_size = read_u32_le(bytes, leaf_off.checked_add(4)?)?;
    if data_rva == 0 || data_size == 0 {
        return None;
    }
    let data_off =
        rva_to_file_offset_with_headers(data_rva, sections, size_of_headers, bytes.len())?;
    let clamped_len = usize::try_from(data_size)
        .unwrap_or(0)
        .min(MAX_MANIFEST_BYTES)
        .min(bytes.len().saturating_sub(data_off));
    if clamped_len == 0 {
        return None;
    }
    let raw = bytes.get(data_off..data_off.saturating_add(clamped_len))?;
    let xml = decode_manifest_xml(raw);
    Some(parse_manifest_xml(&xml))
}

fn decode_manifest_xml(raw: &[u8]) -> String {
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(&raw[3..]).into_owned();
    }
    if raw.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = raw[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if raw.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = raw[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if raw.len() >= 4 && raw[1] == 0 && raw[3] == 0 && (raw[0] == b'<' || raw[0].is_ascii_whitespace()) {
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(raw).into_owned()
}

fn strip_xml_comments(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 4..];
        match after.find("-->") {
            Some(end) => rest = &after[end + 3..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

fn xml_local_name(tag: &str) -> &str {
    tag.rsplit_once(':').map(|(_, local)| local).unwrap_or(tag)
}

/// Find the closing `>` of a tag header starting after `<`, respecting quoted attribute values.
fn find_tag_end(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    for (i, &b) in bytes.iter().enumerate() {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(i),
            None => {}
        }
    }
    None
}

fn extract_xml_element_text(xml: &str, target_local: &str) -> Option<String> {
    let bytes = xml.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let rel = xml[pos..].find('<')?;
        let lt = pos + rel;
        let after_lt = lt + 1;
        if after_lt >= bytes.len() {
            break;
        }
        let first = bytes[after_lt];
        if first == b'/' || first == b'!' || first == b'?' {
            pos = after_lt + 1;
            continue;
        }
        let Some(tag_end_rel) = find_tag_end(&xml[after_lt..]) else {
            break;
        };
        let tag_end = after_lt + tag_end_rel;
        let header = &xml[after_lt..tag_end];
        let trimmed_header = header.trim_end();
        let self_closing = trimmed_header.ends_with('/');
        let name_end = header
            .find(|c: char| c.is_ascii_whitespace() || c == '/')
            .unwrap_or(header.len());
        let tag_name = &header[..name_end];
        let content_start = tag_end + 1;

        if !self_closing && xml_local_name(tag_name).eq_ignore_ascii_case(target_local) {
            // Find matching closing tag </...target_local>
            let mut scan = content_start;
            while scan < bytes.len() {
                let Some(close_rel) = xml[scan..].find("</") else {
                    break;
                };
                let close_lt = scan + close_rel;
                let close_name_start = close_lt + 2;
                let Some(close_gt_rel) = xml[close_name_start..].find('>') else {
                    break;
                };
                let close_tag = xml[close_name_start..close_name_start + close_gt_rel].trim();
                if xml_local_name(close_tag).eq_ignore_ascii_case(target_local) {
                    let inner = xml[content_start..close_lt].trim();
                    if !inner.is_empty() {
                        return Some(inner.to_string());
                    }
                    break;
                }
                scan = close_name_start + close_gt_rel + 1;
            }
        }
        pos = content_start;
    }
    None
}

fn extract_xml_attr(xml: &str, target_local: &str, attr_name: &str) -> Option<String> {
    let bytes = xml.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let rel = xml[pos..].find('<')?;
        let lt = pos + rel;
        let after_lt = lt + 1;
        if after_lt >= bytes.len() {
            break;
        }
        let first = bytes[after_lt];
        if first == b'/' || first == b'!' || first == b'?' {
            pos = after_lt + 1;
            continue;
        }
        let Some(tag_end_rel) = find_tag_end(&xml[after_lt..]) else {
            break;
        };
        let tag_end = after_lt + tag_end_rel;
        let header = &xml[after_lt..tag_end];
        let name_end = header
            .find(|c: char| c.is_ascii_whitespace() || c == '/')
            .unwrap_or(header.len());
        let tag_name = &header[..name_end];
        if xml_local_name(tag_name).eq_ignore_ascii_case(target_local) {
            let attrs = header[name_end..].trim_end_matches('/');
            if let Some(val) = parse_attr_from_slice(attrs, attr_name) {
                return Some(val);
            }
        }
        pos = tag_end + 1;
    }
    None
}

fn parse_attr_from_slice(attrs: &str, target_attr: &str) -> Option<String> {
    let bytes = attrs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let key = &attrs[key_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            if i == key_start {
                i = i.saturating_add(1);
                while i < bytes.len() && !attrs.is_char_boundary(i) {
                    i += 1;
                }
            }
            continue;
        }
        i += 1; // skip '='
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let quote = bytes[i];
        if quote != b'"' && quote != b'\'' {
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            continue;
        }
        i += 1; // skip opening quote
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let val = &attrs[val_start..i];
        i += 1; // skip closing quote
        if xml_local_name(key).eq_ignore_ascii_case(target_attr) {
            return Some(val.trim().to_string());
        }
    }
    None
}

fn normalize_dpi_awareness_value(raw: &str) -> Option<String> {
    let primary = raw
        .split(',')
        .map(str::trim)
        .find(|s| !s.is_empty())?;
    let canonical = match primary.to_ascii_lowercase().as_str() {
        "permonitorv2" => "PerMonitorV2",
        "permonitor" => "PerMonitor",
        "system" => "System",
        "unaware" => "Unaware",
        "gdiscaling" => "GdiScaling",
        _ => return Some(primary.to_string()),
    };
    Some(canonical.to_string())
}

fn parse_manifest_xml(raw_xml: &str) -> PeManifestInfo {
    let cleaned = strip_xml_comments(raw_xml);

    // Windows 10 1607+ <dpiAwareness> takes precedence over legacy <dpiAware>
    let dpi_awareness = extract_xml_element_text(&cleaned, "dpiAwareness")
        .and_then(|v| normalize_dpi_awareness_value(&v))
        .or_else(|| {
            extract_xml_element_text(&cleaned, "dpiAware").map(|v| {
                match v.trim().to_ascii_lowercase().as_str() {
                    "true/pm" | "per monitor" | "permonitor" => "PerMonitor".to_string(),
                    "true" => "System".to_string(),
                    "false" => "Unaware".to_string(),
                    _ => v.trim().to_string(),
                }
            })
        })
        .or_else(|| {
            extract_xml_element_text(&cleaned, "gdiScaling").and_then(|v| {
                if v.trim().eq_ignore_ascii_case("true") {
                    Some("GdiScaling".to_string())
                } else {
                    None
                }
            })
        });

    let requested_execution_level =
        extract_xml_attr(&cleaned, "requestedExecutionLevel", "level");

    let long_path_aware = extract_xml_element_text(&cleaned, "longPathAware")
        .map(|v| v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    PeManifestInfo {
        dpi_awareness,
        requested_execution_level,
        long_path_aware,
    }
}

/// Single-pass automatic PC game / static recomp fingerprinting over imports (regular + delay-load)
/// and section headers/entropy.
fn build_game_profile(
    raw_imports: &[RawImportEntry],
    sections: &[PeSection],
) -> Option<GameProfile> {
    let mut graphics = BTreeSet::<String>::new();
    let mut audio = BTreeSet::<String>::new();
    let mut input = BTreeSet::<String>::new();
    let mut runtimes = BTreeSet::<String>::new();
    let mut hints = BTreeSet::<String>::new();

    for imp in raw_imports {
        let lower = imp.dll_name.to_ascii_lowercase();
        let dll = lower.as_str();

        // Graphics APIs
        match dll {
            "ddraw.dll" => {
                graphics.insert("DDraw".into());
            }
            "d3d8.dll" => {
                graphics.insert("D3D8".into());
            }
            "d3d9.dll" => {
                graphics.insert("D3D9".into());
            }
            "d3d10.dll" | "d3d10_1.dll" | "d3d10core.dll" => {
                graphics.insert("D3D10".into());
            }
            "d3d11.dll" => {
                graphics.insert("D3D11".into());
            }
            "d3d12.dll" => {
                graphics.insert("D3D12".into());
            }
            "opengl32.dll" => {
                graphics.insert("OpenGL".into());
            }
            "vulkan-1.dll" => {
                graphics.insert("Vulkan".into());
            }
            "glide.dll" | "glide2x.dll" | "glide3x.dll" => {
                graphics.insert("Glide".into());
            }
            "sdl2.dll" => {
                graphics.insert("SDL2".into());
            }
            "sdl3.dll" => {
                graphics.insert("SDL3".into());
            }
            "gdi32.dll" => {
                graphics.insert("GDI".into());
            }
            _ => {}
        }

        // Audio APIs
        if dll == "dsound.dll" {
            audio.insert("DirectSound".into());
        } else if dll.starts_with("xaudio2_") || dll.starts_with("x3daudio") {
            audio.insert("XAudio2".into());
        } else if dll == "mmdevapi.dll" || dll == "audioclient.dll" || dll == "audioses.dll" {
            audio.insert("WASAPI".into());
        } else if dll == "openal32.dll" || dll == "soft_oal.dll" || dll == "wrap_oal.dll" {
            audio.insert("OpenAL".into());
        } else if dll == "fmod.dll"
            || dll == "fmod64.dll"
            || dll == "fmodex.dll"
            || dll == "fmodex64.dll"
            || dll == "fmodstudio.dll"
            || dll == "fmodstudio64.dll"
            || dll == "fmod_event.dll"
            || dll == "fmodl.dll"
            || dll == "fmodl64.dll"
        {
            audio.insert("FMOD".into());
        } else if dll == "mss32.dll" || dll == "mss64.dll" {
            audio.insert("Miles".into());
        } else if dll == "binkw32.dll"
            || dll == "binkw64.dll"
            || dll == "bink2w32.dll"
            || dll == "bink2w64.dll"
        {
            audio.insert("Bink".into());
            runtimes.insert("Bink".into());
        } else if dll == "sdl2_mixer.dll" || dll == "sdl3_mixer.dll" {
            audio.insert("SDL_Audio".into());
        } else if dll == "winmm.dll" {
            let mut has_audio = false;
            let mut has_joy = false;
            let mut has_only_timer = !imp.symbols.is_empty();
            for sym in &imp.symbols {
                if let ImportSymbol::Name(n) = sym {
                    if n.starts_with("joy") {
                        has_joy = true;
                        has_only_timer = false;
                    } else if n.starts_with("waveOut")
                        || n.starts_with("waveIn")
                        || n.starts_with("midiOut")
                        || n.starts_with("midiIn")
                        || n.starts_with("PlaySound")
                        || n.starts_with("sndPlaySound")
                        || n.starts_with("mixer")
                        || n.starts_with("mciSend")
                        || n.starts_with("auxGet")
                        || n.starts_with("auxSet")
                    {
                        has_audio = true;
                        has_only_timer = false;
                    } else if !n.starts_with("time") {
                        has_only_timer = false;
                    }
                } else {
                    has_only_timer = false;
                }
            }
            if has_joy {
                input.insert("WinMM_Joy".into());
            }
            if has_audio || (!has_joy && !has_only_timer) {
                audio.insert("WinMM".into());
            }
        }

        // SDL2 / SDL3 audio & gamepad symbols
        if dll == "sdl2.dll" || dll == "sdl3.dll" {
            for sym in &imp.symbols {
                if let ImportSymbol::Name(n) = sym {
                    if n.starts_with("SDL_OpenAudio")
                        || n.starts_with("SDL_Audio")
                        || n.starts_with("SDL_QueueAudio")
                        || n.starts_with("SDL_MixAudio")
                        || n.starts_with("SDL_CreateAudioStream")
                        || n.starts_with("SDL_PutAudioStreamData")
                    {
                        audio.insert("SDL_Audio".into());
                    }
                    if n.starts_with("SDL_GameController")
                        || n.starts_with("SDL_Joystick")
                        || n.starts_with("SDL_Gamepad")
                        || n.starts_with("SDL_OpenGamepad")
                        || n.starts_with("SDL_GetGamepad")
                        || n.starts_with("SDL_HasGamepad")
                    {
                        input.insert("SDL_Gamepad".into());
                    }
                }
            }
        }

        // Input APIs
        if dll == "dinput.dll" || dll == "dinput8.dll" {
            input.insert("DirectInput".into());
        } else if dll.starts_with("xinput") && dll.ends_with(".dll") {
            input.insert("XInput".into());
        } else if dll == "user32.dll" {
            for sym in &imp.symbols {
                if let ImportSymbol::Name(n) = sym {
                    if matches!(
                        n.as_str(),
                        "RegisterRawInputDevices"
                            | "GetRawInputData"
                            | "GetRawInputDeviceList"
                            | "GetRawInputDeviceInfoA"
                            | "GetRawInputDeviceInfoW"
                            | "GetRawInputBuffer"
                            | "DefRawInputProc"
                    ) {
                        input.insert("RawInput".into());
                        break;
                    }
                }
            }
        }

        // Runtimes (MSVC CRT, D3DX, PhysX, CriWare, SteamAPI, GOG)
        if dll == "msvcrt.dll" {
            runtimes.insert("MSVC_CRT (msvcrt)".into());
        } else if dll == "msvcp60.dll" || dll == "msvcrt40.dll" || dll == "msvcr60.dll" {
            runtimes.insert("MSVC_CRT_6.0 (VS98)".into());
        } else if dll == "msvcr70.dll" || dll == "msvcp70.dll" || dll == "msvcr70d.dll" {
            runtimes.insert("MSVC_CRT_7.0 (VS2002)".into());
        } else if dll == "msvcr71.dll" || dll == "msvcp71.dll" || dll == "msvcr71d.dll" {
            runtimes.insert("MSVC_CRT_7.1 (VS2003)".into());
        } else if dll == "msvcr80.dll" || dll == "msvcp80.dll" || dll == "msvcr80d.dll" {
            runtimes.insert("MSVC_CRT_8.0 (VS2005)".into());
        } else if dll == "msvcr90.dll" || dll == "msvcp90.dll" || dll == "msvcr90d.dll" {
            runtimes.insert("MSVC_CRT_9.0 (VS2008)".into());
        } else if dll == "msvcr100.dll" || dll == "msvcp100.dll" || dll == "msvcr100d.dll" {
            runtimes.insert("MSVC_CRT_10.0 (VS2010)".into());
        } else if dll == "msvcr110.dll" || dll == "msvcp110.dll" || dll == "msvcr110d.dll" {
            runtimes.insert("MSVC_CRT_11.0 (VS2012)".into());
        } else if dll == "msvcr120.dll" || dll == "msvcp120.dll" || dll == "msvcr120d.dll" {
            runtimes.insert("MSVC_CRT_12.0 (VS2013)".into());
        } else if dll == "vcruntime140.dll"
            || dll == "vcruntime140_1.dll"
            || dll == "vcruntime140d.dll"
            || dll == "msvcp140.dll"
            || dll == "msvcp140d.dll"
            || dll == "ucrtbase.dll"
            || dll == "ucrtbased.dll"
            || dll.starts_with("api-ms-win-crt-runtime-")
        {
            runtimes.insert("MSVC_CRT_14.x (UCRT/VS2015+)".into());
        } else if dll.starts_with("d3dx9_") {
            runtimes.insert("D3DX9".into());
        } else if dll.starts_with("d3dx10_") {
            runtimes.insert("D3DX10".into());
        } else if dll.starts_with("d3dx11_") {
            runtimes.insert("D3DX11".into());
        } else if dll.starts_with("physx")
            || dll.starts_with("nxcharacter")
            || dll.starts_with("nxcooking")
        {
            runtimes.insert("PhysX".into());
        } else if dll.starts_with("cri_ware")
            || dll.starts_with("cri_mana")
            || dll.starts_with("cri_adx")
            || dll.starts_with("criware")
        {
            runtimes.insert("CriWare".into());
        } else if dll == "steam_api.dll" || dll == "steam_api64.dll" {
            runtimes.insert("SteamAPI".into());
        } else if dll == "galaxy.dll" || dll == "galaxy64.dll" || dll.starts_with("gog") {
            runtimes.insert("GOG".into());
        }

        // DRM DLL hints
        if dll == "secdrv.sys" || dll == "drvmgt.dll" || dll == "clcd16.dll" || dll == "clcd32.dll" {
            hints.insert("SafeDisc".into());
        } else if dll == "paul.dll" || dll.starts_with("securom") {
            hints.insert("SecuROM".into());
        }
    }

    // Section-based packer / DRM & high-entropy code detection
    for sec in sections {
        let lower = sec.name.to_ascii_lowercase();
        let name = lower.as_str();
        if name == "upx0"
            || name == "upx1"
            || name == "upx2"
            || name == ".upx0"
            || name == ".upx1"
            || name == ".upx2"
            || name == "upx!"
        {
            hints.insert("UPX".into());
        } else if name == ".themida" || name == ".winlice" || name == ".oreans" {
            hints.insert("Themida".into());
        } else if name == ".vmp0" || name == ".vmp1" || name == ".vmp2" || name == ".vmp" {
            hints.insert("VMProtect".into());
        } else if name == "stxt371" || name == "stxt774" || name == ".sforce" {
            hints.insert("SafeDisc".into());
        } else if name == ".cms_t" || name == ".cms_d" || name == ".securom" {
            hints.insert("SecuROM".into());
        } else if name == ".aspack" || name == ".adata" {
            hints.insert("ASPack".into());
        }

        let is_code_or_exec =
            (sec.characteristics & 0x2000_0000 != 0) || (sec.characteristics & 0x0000_0020 != 0);
        if is_code_or_exec && sec.raw_size >= 512 && sec.entropy > 7.2 {
            hints.insert(format!(
                "HighEntropyCodeSection({}:{:.3})",
                sec.name, sec.entropy
            ));
        }
    }

    let profile = GameProfile {
        graphics_apis: graphics.into_iter().collect(),
        audio_apis: audio.into_iter().collect(),
        input_apis: input.into_iter().collect(),
        runtimes: runtimes.into_iter().collect(),
        packer_or_drm_hints: hints.into_iter().collect(),
    };
    if profile.is_empty() {
        None
    } else {
        Some(profile)
    }
}

fn parse_pe(bytes: &[u8]) -> Option<ParsedPeInternal> {
    if bytes.len() < 64 || &bytes[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = usize::try_from(read_u32_le(bytes, 0x3C)?).ok()?;
    let sig_end = e_lfanew.checked_add(4)?;
    if bytes.get(e_lfanew..sig_end)? != b"PE\0\0" {
        return None;
    }

    let coff_off = sig_end;
    let machine_raw = read_u16_le(bytes, coff_off)?;
    let number_of_sections = read_u16_le(bytes, coff_off.checked_add(2)?)? as usize;
    let timestamp = read_u32_le(bytes, coff_off.checked_add(4)?)?;
    let size_of_optional_header = read_u16_le(bytes, coff_off.checked_add(16)?)? as usize;
    let characteristics = read_u16_le(bytes, coff_off.checked_add(18)?)?;

    let opt_off = coff_off.checked_add(20)?;
    if size_of_optional_header < 96 || opt_off.checked_add(size_of_optional_header)? > bytes.len() {
        return None;
    }

    let opt_magic = read_u16_le(bytes, opt_off)?;
    let (is_pe32_plus, format) = match opt_magic {
        0x010B => (false, "PE32".to_string()),
        0x020B => (true, "PE32+".to_string()),
        _ => return None,
    };

    let entry_point_rva = read_u32_le(bytes, opt_off.checked_add(16)?)?;
    let image_base = if is_pe32_plus {
        read_u64_le(bytes, opt_off.checked_add(24)?)?
    } else {
        u64::from(read_u32_le(bytes, opt_off.checked_add(28)?)?)
    };
    let size_of_image = read_u32_le(bytes, opt_off.checked_add(56)?)?;
    let size_of_headers = read_u32_le(bytes, opt_off.checked_add(60)?)?;
    let subsystem_raw = read_u16_le(bytes, opt_off.checked_add(68)?)?;
    let dll_characteristics = read_u16_le(bytes, opt_off.checked_add(70)?)?;

    let dd_count_rel: usize = if is_pe32_plus { 108 } else { 92 };
    let dd_table_rel: usize = if is_pe32_plus { 112 } else { 96 };
    let num_data_dirs = if dd_count_rel + 4 <= size_of_optional_header {
        read_u32_le(bytes, opt_off.checked_add(dd_count_rel)?)? as usize
    } else {
        0
    };

    let read_data_dir = |index: usize| -> Option<(u32, u32)> {
        if index >= num_data_dirs {
            return None;
        }
        let rel = dd_table_rel.checked_add(index.checked_mul(8)?)?;
        if rel.checked_add(8)? > size_of_optional_header {
            return None;
        }
        let off = opt_off.checked_add(rel)?;
        let rva = read_u32_le(bytes, off)?;
        let size = read_u32_le(bytes, off.checked_add(4)?)?;
        if rva == 0 || size == 0 {
            None
        } else {
            Some((rva, size))
        }
    };

    let compat_flags = PeCompatFlags {
        large_address_aware: (characteristics & IMAGE_FILE_LARGE_ADDRESS_AWARE) != 0,
        aslr: (dll_characteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0,
        high_entropy_va: (dll_characteristics & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA) != 0,
        dep_nx: (dll_characteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT) != 0,
        no_seh: (dll_characteristics & IMAGE_DLLCHARACTERISTICS_NO_SEH) != 0,
        cfg: (dll_characteristics & IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0,
        is_dll: (characteristics & IMAGE_FILE_DLL) != 0,
        is_dotnet: read_data_dir(14).is_some(),
    };

    let sec_table_off = opt_off.checked_add(size_of_optional_header)?;
    let sec_count = number_of_sections.min(MAX_SECTIONS);
    let mut sections = Vec::with_capacity(sec_count);
    for i in 0..sec_count {
        let Some(off) = sec_table_off.checked_add(i.checked_mul(40)?) else {
            break;
        };
        let Some(sec_bytes) = bytes.get(off..off.saturating_add(40)) else {
            break;
        };
        if sec_bytes.len() < 40 {
            break;
        }
        let name_end = sec_bytes[0..8].iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&sec_bytes[0..name_end]).into_owned();
        let virtual_size =
            u32::from_le_bytes([sec_bytes[8], sec_bytes[9], sec_bytes[10], sec_bytes[11]]);
        let virtual_address =
            u32::from_le_bytes([sec_bytes[12], sec_bytes[13], sec_bytes[14], sec_bytes[15]]);
        let raw_size =
            u32::from_le_bytes([sec_bytes[16], sec_bytes[17], sec_bytes[18], sec_bytes[19]]);
        let raw_offset =
            u32::from_le_bytes([sec_bytes[20], sec_bytes[21], sec_bytes[22], sec_bytes[23]]);
        let sec_chars =
            u32::from_le_bytes([sec_bytes[36], sec_bytes[37], sec_bytes[38], sec_bytes[39]]);

        let ent = if raw_size > 0 {
            let start = usize::try_from(raw_offset).unwrap_or(usize::MAX);
            let end = start.saturating_add(usize::try_from(raw_size).unwrap_or(0));
            let slice = bytes.get(start..end.min(bytes.len())).unwrap_or(&[]);
            shannon_entropy(slice)
        } else {
            0.0
        };

        sections.push(PeSection {
            name,
            virtual_address,
            virtual_size,
            raw_offset,
            raw_size,
            flags: section_flags_str(sec_chars),
            characteristics: sec_chars,
            entropy: ent,
        });
    }

    // Parse Export Table (DataDirectory[0])
    let mut export_names = HashSet::new();
    let mut export_ordinals = HashSet::new();
    let mut ordinal_only_exports = Vec::new();
    let mut export_total_count = 0usize;
    let mut forwarded_exports = Vec::new();
    let exports = read_data_dir(0).and_then(|(exp_rva, exp_size)| {
        let exp_off =
            rva_to_file_offset_with_headers(exp_rva, &sections, size_of_headers, bytes.len())?;
        let dll_name_rva = read_u32_le(bytes, exp_off.checked_add(12)?)?;
        let ordinal_base = read_u32_le(bytes, exp_off.checked_add(16)?)?;
        let num_functions = (read_u32_le(bytes, exp_off.checked_add(20)?)? as usize).min(MAX_EXPORTS);
        let num_names = (read_u32_le(bytes, exp_off.checked_add(24)?)? as usize).min(MAX_EXPORTS);
        let funcs_rva = read_u32_le(bytes, exp_off.checked_add(28)?)?;
        let names_rva = read_u32_le(bytes, exp_off.checked_add(32)?)?;
        let ords_rva = read_u32_le(bytes, exp_off.checked_add(36)?)?;

        let dll_name =
            rva_to_file_offset_with_headers(dll_name_rva, &sections, size_of_headers, bytes.len())
                .and_then(|o| read_cstr_at(bytes, o));

        let funcs_off =
            rva_to_file_offset_with_headers(funcs_rva, &sections, size_of_headers, bytes.len())?;

        let mut names_by_idx: HashMap<u16, String> = HashMap::new();
        if num_names > 0 {
            if let (Some(names_off), Some(ords_off)) = (
                rva_to_file_offset_with_headers(names_rva, &sections, size_of_headers, bytes.len()),
                rva_to_file_offset_with_headers(ords_rva, &sections, size_of_headers, bytes.len()),
            ) {
                for i in 0..num_names {
                    let Some(name_rva_pos) = names_off.checked_add(i.checked_mul(4)?) else {
                        break;
                    };
                    let Some(ord_pos) = ords_off.checked_add(i.checked_mul(2)?) else {
                        break;
                    };
                    let Some(name_rva) = read_u32_le(bytes, name_rva_pos) else {
                        break;
                    };
                    let Some(func_idx) = read_u16_le(bytes, ord_pos) else {
                        break;
                    };
                    if let Some(name_off) = rva_to_file_offset_with_headers(
                        name_rva,
                        &sections,
                        size_of_headers,
                        bytes.len(),
                    ) {
                        if let Some(name_str) = read_cstr_at(bytes, name_off) {
                            export_names.insert(name_str.clone());
                            names_by_idx.entry(func_idx).or_insert(name_str);
                        }
                    }
                }
            }
        }

        let exp_end_rva = exp_rva.saturating_add(exp_size);
        let mut total_count = 0usize;
        let mut preview = Vec::new();

        for i in 0..num_functions {
            let Some(pos) = funcs_off.checked_add(i.checked_mul(4)?) else {
                break;
            };
            let Some(func_rva) = read_u32_le(bytes, pos) else {
                break;
            };
            if func_rva == 0 {
                continue;
            }
            let ordinal = ordinal_base.saturating_add(i as u32);
            export_ordinals.insert(ordinal);
            total_count += 1;

            let name = u16::try_from(i)
                .ok()
                .and_then(|idx| names_by_idx.get(&idx).cloned());
            if name.is_none() {
                ordinal_only_exports.push(ordinal);
            }

            let forwarded_to = if func_rva >= exp_rva && func_rva < exp_end_rva {
                rva_to_file_offset_with_headers(func_rva, &sections, size_of_headers, bytes.len())
                    .and_then(|o| read_cstr_at(bytes, o))
            } else {
                None
            };

            if let Some(ref fwd) = forwarded_to {
                let disp = name.clone().unwrap_or_else(|| format!("#{ordinal}"));
                forwarded_exports.push((disp, fwd.clone()));
            }

            if preview.len() < MAX_EXPORT_PREVIEW {
                preview.push(PeExport {
                    name,
                    ordinal,
                    rva: format!("0x{func_rva:08x}"),
                    forwarded_to,
                });
            }
        }

        export_total_count = total_count;
        Some(PeExportSummary {
            dll_name,
            ordinal_base,
            total_count,
            preview,
        })
    });

    // Helper: parse an INT thunk table (regular or delay-load v2 RVA or delay-load v1 VA)
    let parse_thunk_table = |thunk_rva: u32, is_va_thunks: bool| -> Vec<ImportSymbol> {
        let mut symbols = Vec::new();
        if thunk_rva == 0 {
            return symbols;
        }
        let Some(thunk_off) =
            rva_to_file_offset_with_headers(thunk_rva, &sections, size_of_headers, bytes.len())
        else {
            return symbols;
        };
        let step = if is_pe32_plus { 8usize } else { 4usize };
        for t in 0..MAX_IMPORT_THUNKS_PER_DLL {
            let Some(entry_off) = thunk_off.checked_add(t.saturating_mul(step)) else {
                break;
            };
            let val = if is_pe32_plus {
                match read_u64_le(bytes, entry_off) {
                    Some(v) => v,
                    None => break,
                }
            } else {
                match read_u32_le(bytes, entry_off) {
                    Some(v) => u64::from(v),
                    None => break,
                }
            };
            if val == 0 {
                break;
            }
            let is_ord = if is_pe32_plus {
                (val & 0x8000_0000_0000_0000) != 0
            } else {
                (val & 0x8000_0000) != 0
            };
            if is_ord {
                symbols.push(ImportSymbol::Ordinal((val & 0xFFFF) as u32));
            } else {
                let ibn_rva = if is_va_thunks {
                    val.checked_sub(image_base)
                        .and_then(|d| u32::try_from(d).ok())
                } else {
                    u32::try_from(val & 0x7FFF_FFFF).ok()
                };
                if let Some(ibn_rva) = ibn_rva {
                    if let Some(ibn_off) = rva_to_file_offset_with_headers(
                        ibn_rva,
                        &sections,
                        size_of_headers,
                        bytes.len(),
                    ) {
                        if let Some(fn_name) =
                            ibn_off.checked_add(2).and_then(|o| read_cstr_at(bytes, o))
                        {
                            if !fn_name.is_empty() {
                                symbols.push(ImportSymbol::Name(fn_name));
                            }
                        }
                    }
                }
            }
        }
        symbols
    };

    // Parse Import Table (DataDirectory[1])
    let mut raw_imports = Vec::new();
    if let Some((imp_rva, _imp_size)) = read_data_dir(1) {
        if let Some(imp_off) =
            rva_to_file_offset_with_headers(imp_rva, &sections, size_of_headers, bytes.len())
        {
            for i in 0..MAX_IMPORT_DLLS {
                let Some(desc_off) = imp_off.checked_add(i.saturating_mul(20)) else {
                    break;
                };
                let Some(oft) = read_u32_le(bytes, desc_off) else {
                    break;
                };
                let Some(ts) = read_u32_le(bytes, desc_off.saturating_add(4)) else {
                    break;
                };
                let Some(fwd) = read_u32_le(bytes, desc_off.saturating_add(8)) else {
                    break;
                };
                let Some(name_rva) = read_u32_le(bytes, desc_off.saturating_add(12)) else {
                    break;
                };
                let Some(ft) = read_u32_le(bytes, desc_off.saturating_add(16)) else {
                    break;
                };
                if oft == 0 && ts == 0 && fwd == 0 && name_rva == 0 && ft == 0 {
                    break;
                }
                let Some(dll_name_off) = rva_to_file_offset_with_headers(
                    name_rva,
                    &sections,
                    size_of_headers,
                    bytes.len(),
                ) else {
                    continue;
                };
                let Some(dll_name) = read_cstr_at(bytes, dll_name_off) else {
                    continue;
                };
                if dll_name.is_empty() {
                    continue;
                }

                let thunk_rva = if oft != 0 { oft } else { ft };
                let symbols = parse_thunk_table(thunk_rva, false);
                raw_imports.push(RawImportEntry {
                    dll_name,
                    symbols,
                    is_delay_load: false,
                });
            }
        }
    }

    // Parse Delay-Load Import Table (DataDirectory[13]: IMAGE_DELAYLOAD_DESCRIPTOR, 32 bytes each)
    if let Some((delay_rva, delay_size)) = read_data_dir(13) {
        if delay_size >= 32 {
            if let Some(delay_off) =
                rva_to_file_offset_with_headers(delay_rva, &sections, size_of_headers, bytes.len())
            {
                let max_desc = (delay_size as usize / 32).min(MAX_IMPORT_DLLS);
                for i in 0..max_desc {
                    let Some(desc_off) = delay_off.checked_add(i.saturating_mul(32)) else {
                        break;
                    };
                    let Some(gr_attrs) = read_u32_le(bytes, desc_off) else {
                        break;
                    };
                    let Some(dll_name_raw) = read_u32_le(bytes, desc_off.saturating_add(4)) else {
                        break;
                    };
                    let Some(mod_handle_raw) = read_u32_le(bytes, desc_off.saturating_add(8)) else {
                        break;
                    };
                    let Some(iat_raw) = read_u32_le(bytes, desc_off.saturating_add(12)) else {
                        break;
                    };
                    let Some(int_raw) = read_u32_le(bytes, desc_off.saturating_add(16)) else {
                        break;
                    };
                    let Some(bound_iat_raw) = read_u32_le(bytes, desc_off.saturating_add(20)) else {
                        break;
                    };
                    let Some(unload_raw) = read_u32_le(bytes, desc_off.saturating_add(24)) else {
                        break;
                    };
                    let Some(ts_raw) = read_u32_le(bytes, desc_off.saturating_add(28)) else {
                        break;
                    };

                    if (gr_attrs == 0
                        && dll_name_raw == 0
                        && mod_handle_raw == 0
                        && iat_raw == 0
                        && int_raw == 0
                        && bound_iat_raw == 0
                        && unload_raw == 0
                        && ts_raw == 0)
                        || dll_name_raw == 0
                    {
                        break;
                    }

                    let is_rva_based = (gr_attrs & 1) != 0;
                    let to_rva = |raw: u32| -> Option<u32> {
                        if raw == 0 {
                            return None;
                        }
                        if is_rva_based {
                            Some(raw)
                        } else {
                            u64::from(raw)
                                .checked_sub(image_base)
                                .and_then(|d| u32::try_from(d).ok())
                        }
                    };

                    let Some(dll_name_rva) = to_rva(dll_name_raw) else {
                        continue;
                    };
                    let Some(dll_name_off) = rva_to_file_offset_with_headers(
                        dll_name_rva,
                        &sections,
                        size_of_headers,
                        bytes.len(),
                    ) else {
                        continue;
                    };
                    let Some(dll_name) = read_cstr_at(bytes, dll_name_off) else {
                        continue;
                    };
                    if dll_name.is_empty() {
                        continue;
                    }

                    let symbols = match to_rva(int_raw) {
                        Some(int_rva) => parse_thunk_table(int_rva, !is_rva_based),
                        None => Vec::new(),
                    };
                    raw_imports.push(RawImportEntry {
                        dll_name,
                        symbols,
                        is_delay_load: true,
                    });
                }
            }
        }
    }

    // Parse CodeView PDB Debug Info (DataDirectory[6])
    let pdb_info = read_data_dir(6).and_then(|(dbg_rva, dbg_size)| {
        parse_codeview_pdb(bytes, dbg_rva, dbg_size, &sections, size_of_headers)
    });

    // Parse Embedded RT_MANIFEST (DataDirectory[2])
    let manifest = read_data_dir(2)
        .and_then(|(res_rva, _res_size)| parse_embedded_manifest(bytes, res_rva, &sections, size_of_headers));

    // Automatic Game / Recomp Fingerprinting
    let game_profile = build_game_profile(&raw_imports, &sections);

    let imports_summary = raw_imports
        .iter()
        .map(|entry| PeImportDll {
            dll_name: entry.dll_name.clone(),
            function_count: entry.symbols.len(),
            functions_preview: entry
                .symbols
                .iter()
                .take(MAX_IMPORT_PREVIEW_PER_DLL)
                .map(ImportSymbol::display)
                .collect(),
            status: "unresolved".to_string(),
            resolved_path: None,
            resolved_machine: None,
            is_delay_load: entry.is_delay_load,
        })
        .collect();

    Some(ParsedPeInternal {
        details: PeDetails {
            format,
            machine: machine_name(machine_raw),
            machine_raw,
            subsystem: subsystem_name(subsystem_raw),
            subsystem_raw,
            image_base: format!("0x{image_base:016x}"),
            entry_point_rva: format!("0x{entry_point_rva:08x}"),
            size_of_image,
            timestamp,
            characteristics: format!("0x{characteristics:04x}"),
            dll_characteristics: format!("0x{dll_characteristics:04x}"),
            compat_flags,
            pdb_info,
            manifest,
            game_profile,
            sections,
            exports,
            imports: imports_summary,
        },
        image_base_u64: image_base,
        export_names,
        export_ordinals,
        ordinal_only_exports,
        export_total_count,
        forwarded_exports,
        raw_imports,
    })
}

fn is_virtual_apiset(dll_name: &str) -> bool {
    let lower = dll_name.to_ascii_lowercase();
    lower.starts_with("api-ms-win-") || lower.starts_with("ext-ms-win-")
}

fn windows_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

fn system_dir_for_machine(machine_raw: u16) -> PathBuf {
    let root = windows_root();
    if machine_raw == IMAGE_FILE_MACHINE_I386 {
        let wow64 = root.join("SysWOW64");
        if wow64.is_dir() {
            return wow64;
        }
    }
    root.join("System32")
}

fn normalize_path_key(path: &Path) -> String {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let s = resolved.to_string_lossy();
    let stripped = s
        .strip_prefix(r"\\?\UNC\")
        .map(|rest| format!(r"\\{rest}"))
        .or_else(|| s.strip_prefix(r"\\?\").map(str::to_string))
        .unwrap_or_else(|| s.into_owned());
    stripped.trim_end_matches(['\\', '/']).to_ascii_lowercase()
}

fn is_safe_dll_filename(dll_name: &str) -> bool {
    if dll_name.is_empty() || dll_name == "." || dll_name == ".." {
        return false;
    }
    !dll_name
        .chars()
        .any(|c| matches!(c, '\\' | '/' | ':' | '\0'))
}

struct ResolvedDll {
    path: PathBuf,
    from_local: bool,
}

fn resolve_dll_path(
    dll_name: &str,
    local_dirs: &[PathBuf],
    sys_dir: &Path,
    win_dir: &Path,
    path_dirs: &[PathBuf],
) -> Option<ResolvedDll> {
    if !is_safe_dll_filename(dll_name) {
        return None;
    }
    for dir in local_dirs {
        let cand = dir.join(dll_name);
        if cand.is_file() {
            return Some(ResolvedDll {
                path: cand,
                from_local: true,
            });
        }
    }
    let sys_cand = sys_dir.join(dll_name);
    if sys_cand.is_file() {
        return Some(ResolvedDll {
            path: sys_cand,
            from_local: false,
        });
    }
    let win_cand = win_dir.join(dll_name);
    if win_cand.is_file() {
        return Some(ResolvedDll {
            path: win_cand,
            from_local: false,
        });
    }
    for dir in path_dirs {
        let cand = dir.join(dll_name);
        if cand.is_file() {
            return Some(ResolvedDll {
                path: cand,
                from_local: false,
            });
        }
    }
    None
}

// =============================================================================
// Process-Global Bounded LRU DLL Metadata Cache (keyed by path + size + mtime)
// =============================================================================

struct CachedDllInfo {
    machine_raw: u16,
    machine: String,
    export_names: HashSet<String>,
    export_ordinals: HashSet<u32>,
    ordinal_only_exports: Vec<u32>,
    export_total_count: usize,
    forwarded_exports: Vec<(String, String)>,
    export_dll_name: Option<String>,
    raw_imports: Vec<RawImportEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DllCacheKey {
    normalized_path: String,
    size_bytes: u64,
    mtime_nanos: u128,
}

struct GlobalDllCache {
    tick: u64,
    entries: HashMap<DllCacheKey, (u64, Option<Arc<CachedDllInfo>>)>,
    hits: u64,
    misses: u64,
}

impl GlobalDllCache {
    fn new() -> Self {
        Self {
            tick: 0,
            entries: HashMap::new(),
            hits: 0,
            misses: 0,
        }
    }

    fn lookup(&mut self, key: &DllCacheKey) -> Option<Option<Arc<CachedDllInfo>>> {
        let next_tick = self.tick.wrapping_add(1);
        if let Some((last_used, cached)) = self.entries.get_mut(key) {
            *last_used = next_tick;
            let result = cached.clone();
            self.tick = next_tick;
            self.hits = self.hits.saturating_add(1);
            Some(result)
        } else {
            self.misses = self.misses.saturating_add(1);
            None
        }
    }

    fn insert(&mut self, key: DllCacheKey, value: Option<Arc<CachedDllInfo>>) {
        self.tick = self.tick.wrapping_add(1);
        let now_tick = self.tick;

        // Evict stale entries for the same file path (different size/mtime)
        self.entries
            .retain(|k, _| k.normalized_path != key.normalized_path || *k == key);

        // Bounded LRU eviction at DLL_CACHE_MAX_ENTRIES
        if self.entries.len() >= DLL_CACHE_MAX_ENTRIES && !self.entries.contains_key(&key) {
            if let Some(lru_key) = self
                .entries
                .iter()
                .min_by_key(|(_, (t, _))| *t)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&lru_key);
            }
        }

        self.entries.insert(key, (now_tick, value));
    }
}

static GLOBAL_DLL_CACHE: OnceLock<Mutex<GlobalDllCache>> = OnceLock::new();

fn global_dll_cache() -> &'static Mutex<GlobalDllCache> {
    GLOBAL_DLL_CACHE.get_or_init(|| Mutex::new(GlobalDllCache::new()))
}

/// Returns current process-global DLL metadata cache statistics.
pub fn dll_cache_stats() -> DllCacheStats {
    let guard = global_dll_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    DllCacheStats {
        entries: guard.entries.len(),
        hits: guard.hits,
        misses: guard.misses,
    }
}

/// Clears all entries and resets hit/miss counters in the process-global DLL cache.
pub fn clear_dll_cache() {
    let mut guard = global_dll_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.entries.clear();
    guard.tick = 0;
    guard.hits = 0;
    guard.misses = 0;
}

fn build_dll_cache_key(path: &Path) -> Option<DllCacheKey> {
    let meta = std::fs::metadata(path).ok()?;
    let size_bytes = meta.len();
    let mtime_nanos = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some(DllCacheKey {
        normalized_path: normalize_path_key(path),
        size_bytes,
        mtime_nanos,
    })
}

fn load_cached_dll(path: &Path) -> Option<Arc<CachedDllInfo>> {
    let key = build_dll_cache_key(path)?;

    {
        let mut guard = global_dll_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(hit) = guard.lookup(&key) {
            return hit;
        }
    }

    // Parse outside mutex so concurrent callers never block on disk I/O
    let parsed = FileBytes::open(path)
        .ok()
        .and_then(|fb| parse_pe(&fb))
        .map(|p| {
            Arc::new(CachedDllInfo {
                machine_raw: p.details.machine_raw,
                machine: p.details.machine,
                export_names: p.export_names,
                export_ordinals: p.export_ordinals,
                ordinal_only_exports: p.ordinal_only_exports,
                export_total_count: p.export_total_count,
                forwarded_exports: p.forwarded_exports,
                export_dll_name: p.details.exports.and_then(|e| e.dll_name),
                raw_imports: p.raw_imports,
            })
        });

    let mut guard = global_dll_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.insert(key, parsed.clone());
    parsed
}

fn find_missing_symbols(syms: &[ImportSymbol], dll: &CachedDllInfo) -> Vec<String> {
    let mut missing = Vec::new();
    for sym in syms {
        let present = match sym {
            ImportSymbol::Name(n) => dll.export_names.contains(n),
            ImportSymbol::Ordinal(ord) => dll.export_ordinals.contains(ord),
        };
        if !present {
            missing.push(sym.display());
        }
    }
    missing
}

fn dll_stem_lower(name: &str) -> String {
    let base = name.rsplit(['\\', '/']).next().unwrap_or(name);
    let lower = base.to_ascii_lowercase();
    lower
        .strip_suffix(".dll")
        .or_else(|| lower.strip_suffix(".asi"))
        .or_else(|| lower.strip_suffix(".exe"))
        .unwrap_or(&lower)
        .to_string()
}

/// Detect exports that forward back to the DLL's own bare basename (infinite loader loop).
fn detect_self_forward_loops(
    forwarded_exports: &[(String, String)],
    file_path: &Path,
    export_dll_name: Option<&str>,
) -> Vec<String> {
    if forwarded_exports.is_empty() {
        return Vec::new();
    }
    let mut own_stems = HashSet::new();
    if let Some(fname) = file_path.file_name().and_then(|s| s.to_str()) {
        let stem = dll_stem_lower(fname);
        if !stem.is_empty() {
            own_stems.insert(stem);
        }
    }
    if let Some(exp_name) = export_dll_name {
        let stem = dll_stem_lower(exp_name);
        if !stem.is_empty() {
            own_stems.insert(stem);
        }
    }
    if own_stems.is_empty() {
        return Vec::new();
    }

    let mut loops = Vec::new();
    for (exp_name, target) in forwarded_exports {
        let Some((target_mod, _target_sym)) = target.rsplit_once('.') else {
            continue;
        };
        // Explicit path forwarders (e.g. "C:\Windows\System32\d3d9.Direct3DCreate9") do NOT loop
        // back to the local proxy unless pointing at the same normalized file.
        if target_mod.contains('\\') || target_mod.contains('/') {
            continue;
        }
        let target_stem = dll_stem_lower(target_mod);
        if own_stems.contains(&target_stem) {
            loops.push(format!("{exp_name} -> {target}"));
        }
    }
    loops
}

/// Compare exports of a local proxy DLL against the shadowed system DLL; returns
/// `(missing_exports_sorted, system_total_exports)`.
fn compute_system_export_gap(
    proxy_export_names: &HashSet<String>,
    proxy_export_ordinals: &HashSet<u32>,
    sys_info: &CachedDllInfo,
) -> (Vec<String>, usize) {
    let mut missing_names: Vec<String> = sys_info
        .export_names
        .iter()
        .filter(|name| !proxy_export_names.contains(*name))
        .cloned()
        .collect();
    missing_names.sort_unstable();

    let mut missing_ords: Vec<u32> = sys_info
        .ordinal_only_exports
        .iter()
        .copied()
        .filter(|ord| !proxy_export_ordinals.contains(ord))
        .collect();
    missing_ords.sort_unstable();

    for ord in missing_ords {
        missing_names.push(format!("#{ord}"));
    }

    let sys_total = sys_info
        .export_total_count
        .max(sys_info.export_names.len() + sys_info.ordinal_only_exports.len());
    (missing_names, sys_total)
}

// =============================================================================
// Fast IDA-Style Byte Pattern Scanner (SWAR 8-byte anchor search, pure Rust)
// =============================================================================

struct CompiledPattern {
    raw: String,
    bytes: Vec<(u8, u8)>, // (expected_value & mask, mask)
    anchor_idx: usize,
    anchor_byte: u8,
    has_exact_anchor: bool,
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn anchor_byte_commonness(b: u8) -> u8 {
    // Prefer rarer x86/x64 opcodes/immediates as anchor to minimize false candidate checks.
    match b {
        0x00 | 0xFF | 0xCC | 0x90 => 4,
        0x48 | 0x8B | 0x89 | 0xE8 | 0x24 | 0x0F | 0x85 | 0xC3 | 0x83 => 3,
        0x4C | 0x44 | 0x41 | 0x55 | 0x56 | 0x57 | 0x33 | 0x74 | 0x75 => 2,
        _ => 1,
    }
}

fn compile_ida_pattern(pattern: &str) -> Result<CompiledPattern> {
    let mut bytes = Vec::new();
    for tok in pattern.split_whitespace() {
        if tok == "?" || tok == "??" {
            bytes.push((0u8, 0u8));
            continue;
        }
        let tb = tok.as_bytes();
        if tb.len() != 2 {
            return Err(ProbeError::InvalidArg(format!(
                "invalid IDA pattern token '{tok}' in '{pattern}'"
            )));
        }
        let (hi_val, hi_mask) = if tb[0] == b'?' {
            (0u8, 0x00u8)
        } else if let Some(n) = hex_nibble(tb[0]) {
            (n << 4, 0xF0u8)
        } else {
            return Err(ProbeError::InvalidArg(format!(
                "invalid hex token '{tok}' in '{pattern}'"
            )));
        };
        let (lo_val, lo_mask) = if tb[1] == b'?' {
            (0u8, 0x00u8)
        } else if let Some(n) = hex_nibble(tb[1]) {
            (n, 0x0Fu8)
        } else {
            return Err(ProbeError::InvalidArg(format!(
                "invalid hex token '{tok}' in '{pattern}'"
            )));
        };
        bytes.push((hi_val | lo_val, hi_mask | lo_mask));
    }

    if bytes.is_empty() {
        return Err(ProbeError::InvalidArg(
            "IDA pattern cannot be empty".to_string(),
        ));
    }
    if bytes.len() > MAX_PATTERN_BYTES {
        return Err(ProbeError::InvalidArg(format!(
            "IDA pattern exceeds max length of {MAX_PATTERN_BYTES} bytes"
        )));
    }
    if bytes.iter().all(|&(_, m)| m == 0) {
        return Err(ProbeError::InvalidArg(format!(
            "IDA pattern '{pattern}' cannot consist solely of wildcards"
        )));
    }

    let mut best_idx = 0usize;
    let mut best_byte = 0u8;
    let mut best_score = u8::MAX;
    let mut has_exact = false;

    for (idx, &(val, mask)) in bytes.iter().enumerate() {
        if mask == 0xFF {
            let score = anchor_byte_commonness(val);
            if !has_exact || score < best_score {
                has_exact = true;
                best_score = score;
                best_idx = idx;
                best_byte = val;
            }
        }
    }

    Ok(CompiledPattern {
        raw: pattern.to_string(),
        bytes,
        anchor_idx: best_idx,
        anchor_byte: best_byte,
        has_exact_anchor: has_exact,
    })
}

#[inline]
fn find_byte_swar(haystack: &[u8], needle: u8) -> Option<usize> {
    let splat = u64::from_ne_bytes([needle; 8]);
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;

    let mut i = 0usize;
    let len = haystack.len();
    while i + 8 <= len {
        let word = u64::from_ne_bytes([
            haystack[i],
            haystack[i + 1],
            haystack[i + 2],
            haystack[i + 3],
            haystack[i + 4],
            haystack[i + 5],
            haystack[i + 6],
            haystack[i + 7],
        ]);
        let x = word ^ splat;
        let has_zero = x.wrapping_sub(LO) & !x & HI;
        if has_zero != 0 {
            for j in 0..8 {
                if haystack[i + j] == needle {
                    return Some(i + j);
                }
            }
        }
        i += 8;
    }
    while i < len {
        if haystack[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn scan_single_pattern(
    haystack: &[u8],
    compiled: &CompiledPattern,
    pe_ctx: Option<(&[PeSection], u64)>,
) -> PatternMatchResult {
    let pat_len = compiled.bytes.len();
    if pat_len > haystack.len() {
        return PatternMatchResult {
            pattern: compiled.raw.clone(),
            match_count: 0,
            truncated: false,
            matches: Vec::new(),
        };
    }

    let mut matches = Vec::new();
    let mut truncated = false;
    let max_start = haystack.len() - pat_len;

    let make_hit = |start: usize| -> PatternMatchHit {
        let (rva, va, section_name) = match pe_ctx {
            Some((sections, image_base)) => match file_offset_to_rva(start, sections) {
                Some((r, sec)) => {
                    let va_val = image_base.wrapping_add(u64::from(r));
                    (
                        Some(format!("0x{r:08x}")),
                        Some(format!("0x{va_val:016x}")),
                        Some(sec),
                    )
                }
                None => (None, None, None),
            },
            None => (None, None, None),
        };
        PatternMatchHit {
            file_offset: start as u64,
            rva,
            va,
            section_name,
        }
    };

    if compiled.has_exact_anchor {
        let anchor_idx = compiled.anchor_idx;
        let anchor_byte = compiled.anchor_byte;
        let tail_slack = pat_len - 1 - anchor_idx;
        let search_end = haystack.len() - tail_slack;
        let mut cursor = anchor_idx;

        while cursor < search_end {
            let Some(rel) = find_byte_swar(&haystack[cursor..search_end], anchor_byte) else {
                break;
            };
            let pos = cursor + rel;
            let start = pos - anchor_idx;
            let window = &haystack[start..start + pat_len];
            let mut ok = true;
            for (k, &(val, mask)) in compiled.bytes.iter().enumerate() {
                if mask != 0 && (window[k] & mask) != val {
                    ok = false;
                    break;
                }
            }
            if ok {
                if matches.len() < MAX_PATTERN_HITS {
                    matches.push(make_hit(start));
                } else {
                    truncated = true;
                    break;
                }
            }
            cursor = pos + 1;
        }
    } else {
        // Nibble-only masked pattern fallback
        for start in 0..=max_start {
            let window = &haystack[start..start + pat_len];
            let mut ok = true;
            for (k, &(val, mask)) in compiled.bytes.iter().enumerate() {
                if mask != 0 && (window[k] & mask) != val {
                    ok = false;
                    break;
                }
            }
            if ok {
                if matches.len() < MAX_PATTERN_HITS {
                    matches.push(make_hit(start));
                } else {
                    truncated = true;
                    break;
                }
            }
        }
    }

    PatternMatchResult {
        pattern: compiled.raw.clone(),
        match_count: matches.len(),
        truncated,
        matches,
    }
}

fn scan_patterns_with_pe(
    bytes: &[u8],
    patterns: &[String],
    pe_ctx: Option<(&[PeSection], u64)>,
) -> Result<Vec<PatternMatchResult>> {
    if patterns.is_empty() {
        return Ok(Vec::new());
    }
    if patterns.len() > MAX_PATTERNS {
        return Err(ProbeError::InvalidArg(format!(
            "too many scan_patterns ({}); max is {MAX_PATTERNS}",
            patterns.len()
        )));
    }
    let mut compiled = Vec::with_capacity(patterns.len());
    for p in patterns {
        compiled.push(compile_ida_pattern(p)?);
    }
    Ok(compiled
        .iter()
        .map(|c| scan_single_pattern(bytes, c, pe_ctx))
        .collect())
}

/// Scans an in-memory byte buffer for IDA-style wildcard byte patterns (e.g. `"48 89 5C 24 ?? 57"`).
/// Automatically resolves PE section `rva`, `va`, and `section_name` when `bytes` is a valid PE image.
pub fn scan_bytes_patterns(bytes: &[u8], patterns: &[String]) -> Result<Vec<PatternMatchResult>> {
    let parsed = parse_pe(bytes);
    let pe_ctx = parsed
        .as_ref()
        .map(|p| (p.details.sections.as_slice(), p.image_base_u64));
    scan_patterns_with_pe(bytes, patterns, pe_ctx)
}

/// Scans a binary file on disk for IDA-style wildcard byte patterns with PE RVA/VA/section resolution.
pub fn scan_file_patterns(path: &Path, patterns: &[String]) -> Result<Vec<PatternMatchResult>> {
    if !path.is_file() {
        return Err(ProbeError::NotFound(format!(
            "binary file does not exist: {}",
            path.display()
        )));
    }
    let fb = FileBytes::open(path)?;
    scan_bytes_patterns(&fb, patterns)
}

// =============================================================================
// String Sampling & Binary Diff
// =============================================================================

fn extract_sample_strings(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    // ASCII scan
    let mut run_start: Option<usize> = None;
    for (i, &b) in bytes.iter().enumerate() {
        let printable = (0x20..=0x7E).contains(&b);
        if printable {
            if run_start.is_none() {
                run_start = Some(i);
            }
        } else if let Some(start) = run_start.take() {
            if i - start >= 4 {
                let s = String::from_utf8_lossy(&bytes[start..i.min(start + 120)]).into_owned();
                if seen.insert(s.clone()) {
                    out.push(s);
                    if out.len() >= MAX_STRINGS / 2 {
                        break;
                    }
                }
            }
        }
    }
    if out.len() < MAX_STRINGS / 2 {
        if let Some(start) = run_start {
            if bytes.len() - start >= 4 {
                let s = String::from_utf8_lossy(&bytes[start..bytes.len().min(start + 120)])
                    .into_owned();
                if seen.insert(s.clone()) {
                    out.push(s);
                }
            }
        }
    }

    // UTF-16LE ASCII-range scan
    let mut buf = String::new();
    let mut i = 0usize;
    while i + 1 < bytes.len() && out.len() < MAX_STRINGS {
        let lo = bytes[i];
        let hi = bytes[i + 1];
        if hi == 0 && (0x20..=0x7E).contains(&lo) {
            if buf.len() < 120 {
                buf.push(lo as char);
            }
            i += 2;
        } else {
            if buf.len() >= 4 && seen.insert(buf.clone()) {
                out.push(buf.clone());
            }
            buf.clear();
            i += 2;
        }
    }
    if buf.len() >= 4 && out.len() < MAX_STRINGS && seen.insert(buf.clone()) {
        out.push(buf);
    }

    out
}

pub fn compute_binary_diff(a: &[u8], b: &[u8], path_b: &Path) -> BinaryDiff {
    let size_a = a.len() as u64;
    let size_b = b.len() as u64;
    let min_len = a.len().min(b.len());
    let max_len = a.len().max(b.len());

    let mut differing_bytes = 0u64;
    let mut first_diff_offset: Option<u64> = None;
    let mut raw_ranges: Vec<(usize, usize)> = Vec::new();
    let mut cur_start: Option<usize> = None;
    let mut cur_end: usize = 0;

    for i in 0..min_len {
        if a[i] != b[i] {
            differing_bytes += 1;
            if first_diff_offset.is_none() {
                first_diff_offset = Some(i as u64);
            }
            match cur_start {
                None => {
                    cur_start = Some(i);
                    cur_end = i + 1;
                }
                Some(_) if i <= cur_end + 4 => {
                    cur_end = i + 1;
                }
                Some(s) => {
                    if raw_ranges.len() < MAX_DIFF_RANGES {
                        raw_ranges.push((s, cur_end));
                    }
                    cur_start = Some(i);
                    cur_end = i + 1;
                }
            }
        }
    }

    if max_len > min_len {
        let tail_diff = (max_len - min_len) as u64;
        differing_bytes += tail_diff;
        if first_diff_offset.is_none() {
            first_diff_offset = Some(min_len as u64);
        }
        match cur_start {
            None => {
                cur_start = Some(min_len);
                cur_end = max_len;
            }
            Some(_) if min_len <= cur_end + 4 => {
                cur_end = max_len;
            }
            Some(s) => {
                if raw_ranges.len() < MAX_DIFF_RANGES {
                    raw_ranges.push((s, cur_end));
                }
                cur_start = Some(min_len);
                cur_end = max_len;
            }
        }
    }

    if let Some(s) = cur_start {
        if raw_ranges.len() < MAX_DIFF_RANGES {
            raw_ranges.push((s, cur_end));
        }
    }

    let ranges = raw_ranges
        .into_iter()
        .map(|(s, e)| {
            let preview_end_a = e.min(s + 16).min(a.len());
            let preview_end_b = e.min(s + 16).min(b.len());
            let slice_a = if s < a.len() { &a[s..preview_end_a] } else { &[] };
            let slice_b = if s < b.len() { &b[s..preview_end_b] } else { &[] };
            DiffRange {
                offset: s as u64,
                len: (e - s) as u64,
                hex_a: bytes_to_hex(slice_a),
                hex_b: bytes_to_hex(slice_b),
            }
        })
        .collect();

    BinaryDiff {
        path_b: path_b.display().to_string(),
        identical: differing_bytes == 0,
        size_a,
        size_b,
        differing_bytes,
        first_diff_offset,
        ranges,
    }
}

// =============================================================================
// Binary Inspection Entrypoints
// =============================================================================

/// Inspects a PE32, PE32+, or arbitrary binary file, delegating to `inspect_binary_ex`.
pub fn inspect_binary(opts: &BinaryInspectOptions) -> Result<BinaryReport> {
    inspect_binary_ex(&BinaryInspectOptionsEx::from(opts))
}

/// Full forensic PE/binary inspector supporting delay-load imports, CodeView PDB extraction,
/// compatibility/security flags, RT_MANIFEST DPI/UAC/long-path parsing, game/recomp profiling,
/// proxy self-forward & export-gap checks, global DLL metadata caching, and IDA pattern scanning.
pub fn inspect_binary_ex(opts: &BinaryInspectOptionsEx) -> Result<BinaryReport> {
    if !opts.path.is_file() {
        return Err(ProbeError::NotFound(format!(
            "binary file does not exist: {}",
            opts.path.display()
        )));
    }
    let fb = FileBytes::open(&opts.path)?;
    let bytes: &[u8] = &fb;
    let size_bytes = bytes.len() as u64;
    let fnv1a64_hex = format!("0x{:016x}", fnv1a_64(bytes));
    let magic_hex = bytes_to_hex(&bytes[..bytes.len().min(16)]);
    let entropy = shannon_entropy(bytes);
    let strings_sample = if opts.extract_strings {
        extract_sample_strings(bytes)
    } else {
        Vec::new()
    };

    let diff = match &opts.compare_with {
        Some(path_b) => {
            if !path_b.is_file() {
                return Err(ProbeError::NotFound(format!(
                    "compare_with file does not exist: {}",
                    path_b.display()
                )));
            }
            let fb_b = FileBytes::open(path_b)?;
            Some(compute_binary_diff(bytes, &fb_b, path_b))
        }
        None => None,
    };

    let mut anomalies = Vec::new();
    let mut parsed_opt = parse_pe(bytes);

    let pattern_matches = {
        let pe_ctx = parsed_opt
            .as_ref()
            .map(|p| (p.details.sections.as_slice(), p.image_base_u64));
        scan_patterns_with_pe(bytes, &opts.scan_patterns, pe_ctx)?
    };

    let pe = if let Some(ref mut parsed) = parsed_opt {
        if let Some(ref mut pdb) = parsed.details.pdb_info {
            pdb.pdb_exists = check_pdb_exists(&pdb.pdb_path, Some(&opts.path));
        }

        let root_name = opts
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| opts.path.display().to_string());

        // Static LAA anomaly for 32-bit x86 non-DLL EXEs
        if parsed.details.machine_raw == IMAGE_FILE_MACHINE_I386
            && !parsed.details.compat_flags.is_dll
            && !parsed.details.compat_flags.large_address_aware
        {
            anomalies.push(PeAnomaly {
                code: "MISSING_LAA_32BIT".to_string(),
                ntstatus: None,
                importer: root_name.clone(),
                dll_name: root_name.clone(),
                detail: "32-bit x86 executable lacks IMAGE_FILE_LARGE_ADDRESS_AWARE (0x0020); virtual address space is capped at 2 GiB".to_string(),
                resolved_path: Some(opts.path.display().to_string()),
                shadowed_system_path: None,
                all_imported_symbols_present: None,
                missing_symbols: Vec::new(),
            });
        }

        let win_dir = windows_root();
        let sys_dir = system_dir_for_machine(parsed.details.machine_raw);
        let win_key = normalize_path_key(&win_dir);
        let sys_key = normalize_path_key(&sys_dir);
        let sys32_key = normalize_path_key(&win_dir.join("System32"));
        let wow64_key = normalize_path_key(&win_dir.join("SysWOW64"));

        let is_windows_system_dir = |dir: &Path| -> bool {
            let k = normalize_path_key(dir);
            k == win_key || k == sys_key || k == sys32_key || k == wow64_key
        };

        // Direct self-forward loop check on the inspected binary itself
        let export_dll_name_opt = parsed
            .details
            .exports
            .as_ref()
            .and_then(|e| e.dll_name.as_deref());
        let self_loops =
            detect_self_forward_loops(&parsed.forwarded_exports, &opts.path, export_dll_name_opt);
        if !self_loops.is_empty() {
            anomalies.push(PeAnomaly {
                code: "PROXY_SELF_FORWARD_LOOP".to_string(),
                ntstatus: None,
                importer: root_name.clone(),
                dll_name: root_name.clone(),
                detail: format!(
                    "DLL '{}' forwards {} export(s) to its own basename (infinite forward loop)",
                    root_name,
                    self_loops.len()
                ),
                resolved_path: Some(opts.path.display().to_string()),
                shadowed_system_path: None,
                all_imported_symbols_present: None,
                missing_symbols: self_loops
                    .into_iter()
                    .take(MAX_ANOMALY_SYMBOLS_PREVIEW)
                    .collect(),
            });
        }

        // Direct system export gap check when inspecting a standalone local proxy DLL
        if parsed.details.compat_flags.is_dll {
            let parent_is_local = opts
                .path
                .parent()
                .map(|p| !p.as_os_str().is_empty() && !is_windows_system_dir(p))
                .unwrap_or(false);
            if parent_is_local && is_safe_dll_filename(&root_name) {
                let sys_shadow = sys_dir.join(&root_name);
                if sys_shadow.is_file()
                    && normalize_path_key(&opts.path) != normalize_path_key(&sys_shadow)
                {
                    if let Some(sys_info) = load_cached_dll(&sys_shadow) {
                        if sys_info.machine_raw == parsed.details.machine_raw {
                            let (gap, sys_total) = compute_system_export_gap(
                                &parsed.export_names,
                                &parsed.export_ordinals,
                                &sys_info,
                            );
                            if !gap.is_empty() {
                                anomalies.push(PeAnomaly {
                                    code: "PROXY_SYSTEM_EXPORT_GAP".to_string(),
                                    ntstatus: None,
                                    importer: root_name.clone(),
                                    dll_name: root_name.clone(),
                                    detail: format!(
                                        "Local proxy '{}' is missing {}/{} export(s) present in shadowed system '{}'",
                                        opts.path.display(),
                                        gap.len(),
                                        sys_total,
                                        sys_shadow.display()
                                    ),
                                    resolved_path: Some(opts.path.display().to_string()),
                                    shadowed_system_path: Some(sys_shadow.display().to_string()),
                                    all_imported_symbols_present: None,
                                    missing_symbols: gap
                                        .into_iter()
                                        .take(MAX_ANOMALY_SYMBOLS_PREVIEW)
                                        .collect(),
                                });
                            }
                        }
                    }
                }
            }
        }

        if opts.resolve_imports {
            let mut local_dirs = Vec::new();
            if let Some(parent) = opts.path.parent() {
                if !parent.as_os_str().is_empty() && !is_windows_system_dir(parent) {
                    local_dirs.push(parent.to_path_buf());
                }
            }
            for dir in &opts.extra_search_dirs {
                if !is_windows_system_dir(dir) {
                    local_dirs.push(dir.clone());
                }
            }

            let path_dirs: Vec<PathBuf> = std::env::var_os("PATH")
                .map(|v| std::env::split_paths(&v).collect())
                .unwrap_or_default();

            let mut visited_recursive: HashSet<String> = HashSet::new();
            let mut checked_proxy_integrity: HashSet<String> = HashSet::new();
            let mut queue: VecDeque<(String, u16, PathBuf, Vec<RawImportEntry>, usize)> =
                VecDeque::new();

            // Resolve direct imports (both regular and delay-load) and update parsed.details.imports
            for (idx, imp_entry) in parsed.raw_imports.iter().enumerate() {
                let dll_name = &imp_entry.dll_name;
                let syms = &imp_entry.symbols;
                let delay_tag = if imp_entry.is_delay_load {
                    " (delay-load)"
                } else {
                    ""
                };

                if is_virtual_apiset(dll_name) {
                    if let Some(entry) = parsed.details.imports.get_mut(idx) {
                        entry.status = "virtual_apiset".to_string();
                    }
                    continue;
                }

                match resolve_dll_path(dll_name, &local_dirs, &sys_dir, &win_dir, &path_dirs) {
                    None => {
                        if let Some(entry) = parsed.details.imports.get_mut(idx) {
                            entry.status = "missing".to_string();
                        }
                        anomalies.push(PeAnomaly {
                            code: "MISSING_DLL".to_string(),
                            ntstatus: Some("0xC0000135".to_string()),
                            importer: root_name.clone(),
                            dll_name: dll_name.clone(),
                            detail: format!(
                                "Imported{delay_tag} DLL '{dll_name}' not found in app dir, system dir ({}), Windows dir, or PATH",
                                sys_dir.display()
                            ),
                            resolved_path: None,
                            shadowed_system_path: None,
                            all_imported_symbols_present: None,
                            missing_symbols: Vec::new(),
                        });
                    }
                    Some(resolved) => {
                        let resolved_str = resolved.path.display().to_string();
                        let dll_info = load_cached_dll(&resolved.path);
                        let mut status = "resolved".to_string();
                        let mut resolved_machine = None;
                        let mut missing_syms = Vec::new();
                        let mut arch_ok = false;

                        if let Some(ref info) = dll_info {
                            resolved_machine = Some(info.machine.clone());
                            if info.machine_raw != parsed.details.machine_raw {
                                status = "arch_mismatch".to_string();
                                anomalies.push(PeAnomaly {
                                    code: "ARCH_MISMATCH".to_string(),
                                    ntstatus: Some("0xC000007B".to_string()),
                                    importer: root_name.clone(),
                                    dll_name: dll_name.clone(),
                                    detail: format!(
                                        "Target is {} (0x{:04X}) but resolved{delay_tag} '{}' is {} (0x{:04X})",
                                        parsed.details.machine,
                                        parsed.details.machine_raw,
                                        resolved_str,
                                        info.machine,
                                        info.machine_raw
                                    ),
                                    resolved_path: Some(resolved_str.clone()),
                                    shadowed_system_path: None,
                                    all_imported_symbols_present: None,
                                    missing_symbols: Vec::new(),
                                });
                            } else {
                                arch_ok = true;
                                missing_syms = find_missing_symbols(syms, info);
                                if !missing_syms.is_empty() {
                                    status = "missing_export".to_string();
                                    let preview: Vec<String> = missing_syms
                                        .iter()
                                        .take(MAX_ANOMALY_SYMBOLS_PREVIEW)
                                        .cloned()
                                        .collect();
                                    anomalies.push(PeAnomaly {
                                        code: "MISSING_EXPORT".to_string(),
                                        ntstatus: Some("0xC0000139".to_string()),
                                        importer: root_name.clone(),
                                        dll_name: dll_name.clone(),
                                        detail: format!(
                                            "{} imported{delay_tag} symbol(s) missing from '{}'",
                                            missing_syms.len(),
                                            resolved_str
                                        ),
                                        resolved_path: Some(resolved_str.clone()),
                                        shadowed_system_path: None,
                                        all_imported_symbols_present: Some(false),
                                        missing_symbols: preview,
                                    });
                                }

                                // Queue local/app-folder DLL for recursive dependency validation
                                if resolved.from_local
                                    && visited_recursive.len() < MAX_RECURSIVE_DLLS
                                {
                                    let key = resolved_str.to_ascii_lowercase();
                                    if visited_recursive.insert(key) {
                                        queue.push_back((
                                            dll_name.clone(),
                                            info.machine_raw,
                                            resolved.path.clone(),
                                            info.raw_imports.clone(),
                                            1,
                                        ));
                                    }
                                }
                            }
                        } else {
                            status = "invalid_pe".to_string();
                        }

                        // Detect local proxy DLL hazards (override, self-forward loop, system export gap)
                        if resolved.from_local {
                            let resolved_norm = normalize_path_key(&resolved.path);
                            let first_time_for_proxy =
                                checked_proxy_integrity.insert(resolved_norm.clone());

                            if first_time_for_proxy {
                                if let Some(ref info) = dll_info {
                                    let loops = detect_self_forward_loops(
                                        &info.forwarded_exports,
                                        &resolved.path,
                                        info.export_dll_name.as_deref(),
                                    );
                                    if !loops.is_empty() {
                                        anomalies.push(PeAnomaly {
                                            code: "PROXY_SELF_FORWARD_LOOP".to_string(),
                                            ntstatus: None,
                                            importer: root_name.clone(),
                                            dll_name: dll_name.clone(),
                                            detail: format!(
                                                "Local proxy '{}' forwards {} export(s) to its own basename (infinite forward loop)",
                                                resolved_str,
                                                loops.len()
                                            ),
                                            resolved_path: Some(resolved_str.clone()),
                                            shadowed_system_path: None,
                                            all_imported_symbols_present: None,
                                            missing_symbols: loops
                                                .into_iter()
                                                .take(MAX_ANOMALY_SYMBOLS_PREVIEW)
                                                .collect(),
                                        });
                                    }
                                }
                            }

                            let sys_shadow = sys_dir.join(dll_name);
                            if sys_shadow.is_file()
                                && resolved_norm != normalize_path_key(&sys_shadow)
                            {
                                let all_present = arch_ok && missing_syms.is_empty();
                                anomalies.push(PeAnomaly {
                                    code: "PROXY_DLL_OVERRIDE".to_string(),
                                    ntstatus: None,
                                    importer: root_name.clone(),
                                    dll_name: dll_name.clone(),
                                    detail: format!(
                                        "Local{delay_tag} '{}' shadows system '{}'",
                                        resolved_str,
                                        sys_shadow.display()
                                    ),
                                    resolved_path: Some(resolved_str.clone()),
                                    shadowed_system_path: Some(sys_shadow.display().to_string()),
                                    all_imported_symbols_present: Some(all_present),
                                    missing_symbols: missing_syms
                                        .iter()
                                        .take(MAX_ANOMALY_SYMBOLS_PREVIEW)
                                        .cloned()
                                        .collect(),
                                });

                                if first_time_for_proxy && arch_ok {
                                    if let (Some(proxy_info), Some(sys_info)) =
                                        (dll_info.as_ref(), load_cached_dll(&sys_shadow))
                                    {
                                        if sys_info.machine_raw == proxy_info.machine_raw {
                                            let (gap, sys_total) = compute_system_export_gap(
                                                &proxy_info.export_names,
                                                &proxy_info.export_ordinals,
                                                &sys_info,
                                            );
                                            if !gap.is_empty() {
                                                anomalies.push(PeAnomaly {
                                                    code: "PROXY_SYSTEM_EXPORT_GAP".to_string(),
                                                    ntstatus: None,
                                                    importer: root_name.clone(),
                                                    dll_name: dll_name.clone(),
                                                    detail: format!(
                                                        "Local proxy '{}' is missing {}/{} export(s) present in shadowed system '{}'",
                                                        resolved_str,
                                                        gap.len(),
                                                        sys_total,
                                                        sys_shadow.display()
                                                    ),
                                                    resolved_path: Some(resolved_str.clone()),
                                                    shadowed_system_path: Some(
                                                        sys_shadow.display().to_string(),
                                                    ),
                                                    all_imported_symbols_present: Some(all_present),
                                                    missing_symbols: gap
                                                        .into_iter()
                                                        .take(MAX_ANOMALY_SYMBOLS_PREVIEW)
                                                        .collect(),
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if let Some(entry) = parsed.details.imports.get_mut(idx) {
                            entry.status = status;
                            entry.resolved_path = Some(resolved_str);
                            entry.resolved_machine = resolved_machine;
                        }
                    }
                }
            }

            // Recursive validation for local/bundled DLLs (bounded by depth & visited count)
            while let Some((imp_name, imp_machine, _imp_path, imp_deps, depth)) = queue.pop_front()
            {
                if depth > MAX_RECURSION_DEPTH {
                    continue;
                }
                let dep_sys_dir = system_dir_for_machine(imp_machine);
                for dep in imp_deps {
                    let dep_dll = dep.dll_name;
                    let dep_syms = dep.symbols;
                    let delay_tag = if dep.is_delay_load {
                        " (delay-load)"
                    } else {
                        ""
                    };
                    if is_virtual_apiset(&dep_dll) {
                        continue;
                    }
                    match resolve_dll_path(&dep_dll, &local_dirs, &dep_sys_dir, &win_dir, &path_dirs)
                    {
                        None => {
                            anomalies.push(PeAnomaly {
                                code: "MISSING_DLL".to_string(),
                                ntstatus: Some("0xC0000135".to_string()),
                                importer: imp_name.clone(),
                                dll_name: dep_dll,
                                detail: format!(
                                    "Transitive{delay_tag} import of '{imp_name}' not found in search paths"
                                ),
                                resolved_path: None,
                                shadowed_system_path: None,
                                all_imported_symbols_present: None,
                                missing_symbols: Vec::new(),
                            });
                        }
                        Some(resolved) => {
                            let resolved_str = resolved.path.display().to_string();
                            if let Some(info) = load_cached_dll(&resolved.path) {
                                if info.machine_raw != imp_machine {
                                    anomalies.push(PeAnomaly {
                                        code: "ARCH_MISMATCH".to_string(),
                                        ntstatus: Some("0xC000007B".to_string()),
                                        importer: imp_name.clone(),
                                        dll_name: dep_dll.clone(),
                                        detail: format!(
                                            "Transitive{delay_tag} import '{}' is {} (0x{:04X}) but '{}' is {} (0x{:04X})",
                                            dep_dll,
                                            info.machine,
                                            info.machine_raw,
                                            imp_name,
                                            machine_name(imp_machine),
                                            imp_machine
                                        ),
                                        resolved_path: Some(resolved_str.clone()),
                                        shadowed_system_path: None,
                                        all_imported_symbols_present: None,
                                        missing_symbols: Vec::new(),
                                    });
                                } else {
                                    let missing_syms = find_missing_symbols(&dep_syms, &info);
                                    if !missing_syms.is_empty() {
                                        anomalies.push(PeAnomaly {
                                            code: "MISSING_EXPORT".to_string(),
                                            ntstatus: Some("0xC0000139".to_string()),
                                            importer: imp_name.clone(),
                                            dll_name: dep_dll.clone(),
                                            detail: format!(
                                                "{} transitive{delay_tag} symbol(s) missing from '{}'",
                                                missing_syms.len(),
                                                resolved_str
                                            ),
                                            resolved_path: Some(resolved_str.clone()),
                                            shadowed_system_path: None,
                                            all_imported_symbols_present: Some(false),
                                            missing_symbols: missing_syms
                                                .iter()
                                                .take(MAX_ANOMALY_SYMBOLS_PREVIEW)
                                                .cloned()
                                                .collect(),
                                        });
                                    }
                                    if resolved.from_local {
                                        let resolved_norm = normalize_path_key(&resolved.path);
                                        let first_time_for_proxy =
                                            checked_proxy_integrity.insert(resolved_norm.clone());
                                        if first_time_for_proxy {
                                            let loops = detect_self_forward_loops(
                                                &info.forwarded_exports,
                                                &resolved.path,
                                                info.export_dll_name.as_deref(),
                                            );
                                            if !loops.is_empty() {
                                                anomalies.push(PeAnomaly {
                                                    code: "PROXY_SELF_FORWARD_LOOP".to_string(),
                                                    ntstatus: None,
                                                    importer: imp_name.clone(),
                                                    dll_name: dep_dll.clone(),
                                                    detail: format!(
                                                        "Transitive local proxy '{}' forwards {} export(s) to its own basename (infinite forward loop)",
                                                        resolved_str,
                                                        loops.len()
                                                    ),
                                                    resolved_path: Some(resolved_str.clone()),
                                                    shadowed_system_path: None,
                                                    all_imported_symbols_present: None,
                                                    missing_symbols: loops
                                                        .into_iter()
                                                        .take(MAX_ANOMALY_SYMBOLS_PREVIEW)
                                                        .collect(),
                                                });
                                            }
                                            let dep_sys_shadow = dep_sys_dir.join(&dep_dll);
                                            if dep_sys_shadow.is_file()
                                                && resolved_norm
                                                    != normalize_path_key(&dep_sys_shadow)
                                            {
                                                let all_present = missing_syms.is_empty();
                                                anomalies.push(PeAnomaly {
                                                    code: "PROXY_DLL_OVERRIDE".to_string(),
                                                    ntstatus: None,
                                                    importer: imp_name.clone(),
                                                    dll_name: dep_dll.clone(),
                                                    detail: format!(
                                                        "Transitive local{delay_tag} '{}' shadows system '{}'",
                                                        resolved_str,
                                                        dep_sys_shadow.display()
                                                    ),
                                                    resolved_path: Some(resolved_str.clone()),
                                                    shadowed_system_path: Some(
                                                        dep_sys_shadow.display().to_string(),
                                                    ),
                                                    all_imported_symbols_present: Some(all_present),
                                                    missing_symbols: missing_syms
                                                        .iter()
                                                        .take(MAX_ANOMALY_SYMBOLS_PREVIEW)
                                                        .cloned()
                                                        .collect(),
                                                });
                                                if let Some(sys_info) =
                                                    load_cached_dll(&dep_sys_shadow)
                                                {
                                                    if sys_info.machine_raw == info.machine_raw {
                                                        let (gap, sys_total) =
                                                            compute_system_export_gap(
                                                                &info.export_names,
                                                                &info.export_ordinals,
                                                                &sys_info,
                                                            );
                                                        if !gap.is_empty() {
                                                            anomalies.push(PeAnomaly {
                                                                code: "PROXY_SYSTEM_EXPORT_GAP"
                                                                    .to_string(),
                                                                ntstatus: None,
                                                                importer: imp_name.clone(),
                                                                dll_name: dep_dll.clone(),
                                                                detail: format!(
                                                                    "Transitive local proxy '{}' is missing {}/{} export(s) present in shadowed system '{}'",
                                                                    resolved_str,
                                                                    gap.len(),
                                                                    sys_total,
                                                                    dep_sys_shadow.display()
                                                                ),
                                                                resolved_path: Some(
                                                                    resolved_str.clone(),
                                                                ),
                                                                shadowed_system_path: Some(
                                                                    dep_sys_shadow
                                                                        .display()
                                                                        .to_string(),
                                                                ),
                                                                all_imported_symbols_present: Some(
                                                                    all_present,
                                                                ),
                                                                missing_symbols: gap
                                                                    .into_iter()
                                                                    .take(
                                                                        MAX_ANOMALY_SYMBOLS_PREVIEW,
                                                                    )
                                                                    .collect(),
                                                            });
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        if depth < MAX_RECURSION_DEPTH
                                            && visited_recursive.len() < MAX_RECURSIVE_DLLS
                                        {
                                            let key = resolved_str.to_ascii_lowercase();
                                            if visited_recursive.insert(key) {
                                                queue.push_back((
                                                    dep_dll,
                                                    info.machine_raw,
                                                    resolved.path,
                                                    info.raw_imports.clone(),
                                                    depth + 1,
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Some(parsed.details.clone())
    } else {
        None
    };

    Ok(BinaryReport {
        path: opts.path.display().to_string(),
        size_bytes,
        fnv1a64_hex,
        magic_hex,
        entropy,
        is_pe: pe.is_some(),
        pe,
        anomalies,
        strings_sample,
        diff,
        pattern_matches,
    })
}

// =============================================================================
// Directory Preflight Audit (`inspect_directory`)
// =============================================================================

fn pe_file_kind(path: &Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?;
    if ext.eq_ignore_ascii_case("exe") {
        Some("exe")
    } else if ext.eq_ignore_ascii_case("dll") {
        Some("dll")
    } else if ext.eq_ignore_ascii_case("asi") {
        Some("asi")
    } else {
        None
    }
}

fn collect_audit_candidates(
    root: &Path,
    recursive: bool,
    max_files: usize,
) -> Result<(Vec<(PathBuf, &'static str)>, bool)> {
    let mut results = Vec::new();
    let mut truncated = false;
    let mut queue = VecDeque::new();
    queue.push_back((root.to_path_buf(), 0usize));

    while let Some((dir, depth)) = queue.pop_front() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if depth == 0 => return Err(ProbeError::Io(e)),
            Err(_) => continue,
        };
        let mut children: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|de| de.path()))
            .collect();
        children.sort();

        for child in children {
            let Ok(meta) = std::fs::symlink_metadata(&child) else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if recursive && depth < MAX_DIR_AUDIT_DEPTH {
                    queue.push_back((child, depth + 1));
                }
            } else if ft.is_file() {
                if let Some(kind) = pe_file_kind(&child) {
                    if results.len() >= max_files {
                        truncated = true;
                        return Ok((results, truncated));
                    }
                    results.push((child, kind));
                }
            }
        }
    }

    Ok((results, truncated))
}

/// Audits a PC game or static recomp directory for `.exe`, `.dll`, and `.asi` modules,
/// summarizing architecture distribution, mixed-arch risks, proxy overrides/gaps, missing
/// dependencies, LAA-missing 32-bit EXEs, PDB symbol availability, and aggregated `GameProfile`.
pub fn inspect_directory(opts: &DirAuditOptions) -> Result<DirAuditReport> {
    if !opts.dir.is_dir() {
        return Err(ProbeError::NotFound(format!(
            "directory does not exist: {}",
            opts.dir.display()
        )));
    }

    let max_files = if opts.max_files == 0 {
        DEFAULT_DIR_AUDIT_MAX_FILES
    } else {
        opts.max_files.min(MAX_DIR_AUDIT_FILES)
    };

    let (candidates, truncated) = collect_audit_candidates(&opts.dir, opts.recursive, max_files)?;

    let mut search_dirs = vec![opts.dir.clone()];
    for extra in &opts.extra_search_dirs {
        search_dirs.push(extra.clone());
    }

    let mut arch_counts = ArchCounts::default();
    let mut pe_files_count = 0usize;
    let mut non_pe_files_count = 0usize;
    let mut asi_plugins = Vec::new();
    let mut proxy_dll_overrides = Vec::new();
    let mut missing_dependencies = Vec::new();
    let mut laa_missing_32bit_exes = Vec::new();
    let mut pdb_summary = DirPdbSummary::default();
    let mut files = Vec::with_capacity(candidates.len());

    let mut agg_graphics = BTreeSet::<String>::new();
    let mut agg_audio = BTreeSet::<String>::new();
    let mut agg_input = BTreeSet::<String>::new();
    let mut agg_runtimes = BTreeSet::<String>::new();
    let mut agg_hints = BTreeSet::<String>::new();

    let mut seen_missing = HashSet::<(String, String, String)>::new();
    let mut seen_proxy = HashSet::<(String, String, String)>::new();

    for (path, kind) in candidates {
        let rel_path = path
            .strip_prefix(&opts.dir)
            .unwrap_or(&path)
            .display()
            .to_string();

        if kind == "asi" {
            asi_plugins.push(rel_path.clone());
        }

        let Ok(report) = inspect_binary_ex(&BinaryInspectOptionsEx {
            path: path.clone(),
            resolve_imports: true,
            extra_search_dirs: search_dirs.clone(),
            compare_with: None,
            extract_strings: false,
            scan_patterns: Vec::new(),
        }) else {
            non_pe_files_count += 1;
            files.push(DirFileSummary {
                relative_path: rel_path,
                kind: kind.to_string(),
                is_pe: false,
                machine: None,
                large_address_aware: false,
                has_pdb: false,
                pdb_exists: false,
                anomaly_count: 0,
            });
            continue;
        };

        let mut machine_opt = None;
        let mut laa = false;
        let mut has_pdb = false;
        let mut pdb_exists = false;

        if let Some(ref pe) = report.pe {
            pe_files_count += 1;
            machine_opt = Some(pe.machine.clone());
            laa = pe.compat_flags.large_address_aware;

            match pe.machine_raw {
                IMAGE_FILE_MACHINE_I386 => arch_counts.x86 += 1,
                IMAGE_FILE_MACHINE_AMD64 => arch_counts.x64 += 1,
                IMAGE_FILE_MACHINE_ARM64 => arch_counts.arm64 += 1,
                _ => arch_counts.other += 1,
            }

            if pe.machine_raw == IMAGE_FILE_MACHINE_I386
                && !pe.compat_flags.is_dll
                && !pe.compat_flags.large_address_aware
            {
                laa_missing_32bit_exes.push(rel_path.clone());
            }

            if let Some(ref pdb) = pe.pdb_info {
                has_pdb = true;
                pdb_exists = pdb.pdb_exists;
                pdb_summary.with_pdb_info += 1;
                if pdb.pdb_exists {
                    pdb_summary.pdb_found_on_disk += 1;
                } else {
                    pdb_summary.pdb_missing_on_disk += 1;
                }
                if pdb_summary.entries.len() < MAX_DIR_PDB_ENTRIES {
                    pdb_summary.entries.push(DirPdbEntry {
                        file: rel_path.clone(),
                        pdb_path: pdb.pdb_path.clone(),
                        guid: pdb.guid.clone(),
                        pdb_exists: pdb.pdb_exists,
                    });
                }
            }

            if let Some(ref gp) = pe.game_profile {
                agg_graphics.extend(gp.graphics_apis.iter().cloned());
                agg_audio.extend(gp.audio_apis.iter().cloned());
                agg_input.extend(gp.input_apis.iter().cloned());
                agg_runtimes.extend(gp.runtimes.iter().cloned());
                agg_hints.extend(gp.packer_or_drm_hints.iter().cloned());
            }
        } else {
            non_pe_files_count += 1;
        }

        for anom in &report.anomalies {
            match anom.code.as_str() {
                "PROXY_DLL_OVERRIDE" | "PROXY_SELF_FORWARD_LOOP" | "PROXY_SYSTEM_EXPORT_GAP" => {
                    let key = (
                        anom.code.clone(),
                        anom.importer.to_ascii_lowercase(),
                        anom.dll_name.to_ascii_lowercase(),
                    );
                    if seen_proxy.insert(key) {
                        proxy_dll_overrides.push(anom.clone());
                    }
                }
                "MISSING_DLL" | "MISSING_EXPORT" | "ARCH_MISMATCH" => {
                    let key = (
                        anom.code.clone(),
                        anom.importer.to_ascii_lowercase(),
                        anom.dll_name.to_ascii_lowercase(),
                    );
                    if seen_missing.insert(key) {
                        missing_dependencies.push(anom.clone());
                    }
                }
                _ => {}
            }
        }

        files.push(DirFileSummary {
            relative_path: rel_path,
            kind: kind.to_string(),
            is_pe: report.is_pe,
            machine: machine_opt,
            large_address_aware: laa,
            has_pdb,
            pdb_exists,
            anomaly_count: report.anomalies.len(),
        });
    }

    let mut present_arches = Vec::new();
    if arch_counts.x86 > 0 {
        present_arches.push(format!("x86={}", arch_counts.x86));
    }
    if arch_counts.x64 > 0 {
        present_arches.push(format!("x64={}", arch_counts.x64));
    }
    if arch_counts.arm64 > 0 {
        present_arches.push(format!("ARM64={}", arch_counts.arm64));
    }
    if arch_counts.other > 0 {
        present_arches.push(format!("other={}", arch_counts.other));
    }

    let mixed_arch_warning = if present_arches.len() > 1 {
        Some(format!(
            "Mixed PE architectures detected in directory ({}); verify 32-bit vs 64-bit DLL/ASI plugin compatibility",
            present_arches.join(", ")
        ))
    } else {
        None
    };

    let agg_profile = GameProfile {
        graphics_apis: agg_graphics.into_iter().collect(),
        audio_apis: agg_audio.into_iter().collect(),
        input_apis: agg_input.into_iter().collect(),
        runtimes: agg_runtimes.into_iter().collect(),
        packer_or_drm_hints: agg_hints.into_iter().collect(),
    };

    Ok(DirAuditReport {
        dir: opts.dir.display().to_string(),
        recursive: opts.recursive,
        total_files_scanned: files.len(),
        pe_files_count,
        non_pe_files_count,
        truncated,
        arch_counts,
        mixed_arch_warning,
        asi_plugins,
        proxy_dll_overrides,
        missing_dependencies,
        laa_missing_32bit_exes,
        pdb_summary,
        game_profile: if agg_profile.is_empty() {
            None
        } else {
            Some(agg_profile)
        },
        files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_xml_parses_dpi_uac_long_path_and_ignores_comments() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <!-- <dpiAwareness>Unaware</dpiAwareness> -->
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <v3:requestedExecutionLevel level="requireAdministrator" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true</dpiAware>
      <ws2:dpiAwareness xmlns:ws2="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</ws2:dpiAwareness>
      <ws2:longPathAware xmlns:ws2="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</ws2:longPathAware>
    </windowsSettings>
  </application>
</assembly>"#;
        let info = parse_manifest_xml(xml);
        assert_eq!(info.dpi_awareness.as_deref(), Some("PerMonitorV2"));
        assert_eq!(
            info.requested_execution_level.as_deref(),
            Some("requireAdministrator")
        );
        assert!(info.long_path_aware);
    }

    #[test]
    fn manifest_xml_legacy_dpi_aware_fallback() {
        let xml_pm = r#"<assembly><application><windowsSettings><dpiAware>true/pm</dpiAware></windowsSettings></application></assembly>"#;
        assert_eq!(
            parse_manifest_xml(xml_pm).dpi_awareness.as_deref(),
            Some("PerMonitor")
        );
        let xml_sys = r#"<assembly><dpiAware>true</dpiAware></assembly>"#;
        assert_eq!(
            parse_manifest_xml(xml_sys).dpi_awareness.as_deref(),
            Some("System")
        );
        let xml_unaware = r#"<assembly><dpiAware>false</dpiAware></assembly>"#;
        assert_eq!(
            parse_manifest_xml(xml_unaware).dpi_awareness.as_deref(),
            Some("Unaware")
        );
    }

    #[test]
    fn manifest_utf16le_bom_decoding() {
        let xml = "<assembly><dpiAwareness>PerMonitorV2</dpiAwareness></assembly>";
        let mut raw = vec![0xFFu8, 0xFEu8];
        for unit in xml.encode_utf16() {
            raw.extend_from_slice(&unit.to_le_bytes());
        }
        let decoded = decode_manifest_xml(&raw);
        let info = parse_manifest_xml(&decoded);
        assert_eq!(info.dpi_awareness.as_deref(), Some("PerMonitorV2"));
    }

    #[test]
    fn ida_pattern_compile_and_swar_search_edge_cases() {
        let mut buf = vec![0x90u8; 128];
        buf[17..23].copy_from_slice(&[0x48, 0x89, 0x5C, 0x24, 0x18, 0x57]);
        buf[73..79].copy_from_slice(&[0x48, 0x89, 0x5C, 0x24, 0xAA, 0x57]);

        let res = scan_bytes_patterns(&buf, &["48 89 5C 24 ?? 57".to_string()]).unwrap();
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].match_count, 2);
        assert!(!res[0].truncated);
        assert_eq!(res[0].matches[0].file_offset, 17);
        assert_eq!(res[0].matches[1].file_offset, 73);

        // Single '?' wildcard and nibble wildcard
        let res2 = scan_bytes_patterns(&buf, &["4? 89 5C 24 ? 57".to_string()]).unwrap();
        assert_eq!(res2[0].match_count, 2);

        // Invalid patterns must return Err cleanly
        assert!(scan_bytes_patterns(&buf, &["".to_string()]).is_err());
        assert!(scan_bytes_patterns(&buf, &["?? ? ??".to_string()]).is_err());
        assert!(scan_bytes_patterns(&buf, &["ZZ 12".to_string()]).is_err());
    }

    #[test]
    fn ida_pattern_bounded_at_32_hits() {
        let mut buf = Vec::new();
        for _ in 0..50 {
            buf.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        }
        let res = scan_bytes_patterns(&buf, &["DE AD ?? EF".to_string()]).unwrap();
        assert_eq!(res[0].match_count, MAX_PATTERN_HITS);
        assert!(res[0].truncated);
    }

    #[test]
    fn self_forward_loop_detection_distinguishes_bare_vs_explicit_path() {
        let forwards = vec![
            ("Direct3DCreate9".into(), "d3d9.Direct3DCreate9".into()),
            (
                "Direct3DCreate9Ex".into(),
                r"C:\Windows\System32\d3d9.Direct3DCreate9Ex".into(),
            ),
            ("ValidForward".into(), "d3d9_orig.ValidForward".into()),
            ("SelfWithExt".into(), "D3D9.DLL.SelfWithExt".into()),
        ];
        let loops = detect_self_forward_loops(
            &forwards,
            Path::new(r"C:\Games\Test\d3d9.dll"),
            Some("d3d9.dll"),
        );
        assert_eq!(loops.len(), 2);
        assert!(loops.iter().any(|s| s.contains("Direct3DCreate9")));
        assert!(loops.iter().any(|s| s.contains("SelfWithExt")));
    }

    #[test]
    fn game_profile_detects_winmm_timer_only_vs_audio_and_joy() {
        let timer_only = vec![RawImportEntry {
            dll_name: "WINMM.dll".into(),
            symbols: vec![
                ImportSymbol::Name("timeGetTime".into()),
                ImportSymbol::Name("timeBeginPeriod".into()),
            ],
            is_delay_load: false,
        }];
        assert!(build_game_profile(&timer_only, &[]).is_none());

        let audio_and_joy = vec![RawImportEntry {
            dll_name: "winmm.dll".into(),
            symbols: vec![
                ImportSymbol::Name("waveOutOpen".into()),
                ImportSymbol::Name("joyGetPosEx".into()),
            ],
            is_delay_load: true,
        }];
        let gp = build_game_profile(&audio_and_joy, &[]).expect("profile");
        assert!(gp.audio_apis.contains(&"WinMM".to_string()));
        assert!(gp.input_apis.contains(&"WinMM_Joy".to_string()));
    }

    #[test]
    fn manifest_xml_handles_malformed_non_ascii_and_unclosed_tags_without_panic() {
        let fuzz_inputs = [
            "<requestedExecutionLevel é=\"bad\" level=\"asInvoker\"/>",
            "<requestedExecutionLevel é level='highestAvailable' >",
            "<!-- unclosed comment <dpiAwareness>PerMonitorV2</dpiAwareness>",
            "<dpiAwareness>PerMonitorV2",
            "<requestedExecutionLevel level=\"unterminated",
            "<<<<>>>>=\"'\"'éáíóú€🚀",
            "<dpiAwareness/>",
        ];
        for sample in fuzz_inputs {
            let _ = parse_manifest_xml(sample);
        }
        let parsed = parse_manifest_xml("<requestedExecutionLevel é level='highestAvailable'/>");
        assert_eq!(
            parsed.requested_execution_level.as_deref(),
            Some("highestAvailable")
        );
    }

    #[test]
    fn global_dll_cache_enforces_lru_cap_and_evicts_stale_path_versions() {
        let mut cache = GlobalDllCache::new();
        for i in 0..DLL_CACHE_MAX_ENTRIES {
            let key = DllCacheKey {
                normalized_path: format!("c:\\fake\\dll_{i}.dll"),
                size_bytes: 1024,
                mtime_nanos: 1000,
            };
            cache.insert(key, None);
        }
        assert_eq!(cache.entries.len(), DLL_CACHE_MAX_ENTRIES);

        // Touch entry 0 so entry 1 becomes the LRU victim
        let key0 = DllCacheKey {
            normalized_path: "c:\\fake\\dll_0.dll".to_string(),
            size_bytes: 1024,
            mtime_nanos: 1000,
        };
        assert!(cache.lookup(&key0).is_some());
        assert_eq!(cache.hits, 1);

        // Insert a brand-new 513th entry -> must evict dll_1, NOT dll_0
        let extra = DllCacheKey {
            normalized_path: "c:\\fake\\dll_extra.dll".to_string(),
            size_bytes: 2048,
            mtime_nanos: 2000,
        };
        cache.insert(extra.clone(), None);
        assert_eq!(cache.entries.len(), DLL_CACHE_MAX_ENTRIES);
        assert!(cache.entries.contains_key(&key0));
        assert!(cache.entries.contains_key(&extra));
        let key1 = DllCacheKey {
            normalized_path: "c:\\fake\\dll_1.dll".to_string(),
            size_bytes: 1024,
            mtime_nanos: 1000,
        };
        assert!(!cache.entries.contains_key(&key1));

        // Updating dll_0 with a new mtime replaces the stale entry without growing the map
        let key0_v2 = DllCacheKey {
            normalized_path: "c:\\fake\\dll_0.dll".to_string(),
            size_bytes: 1024,
            mtime_nanos: 9999,
        };
        cache.insert(key0_v2.clone(), None);
        assert_eq!(cache.entries.len(), DLL_CACHE_MAX_ENTRIES);
        assert!(!cache.entries.contains_key(&key0));
        assert!(cache.entries.contains_key(&key0_v2));
    }

    #[test]
    fn file_offset_to_rva_maps_sections_and_rejects_headers() {
        let secs = vec![
            PeSection {
                name: ".text".into(),
                virtual_address: 0x1000,
                virtual_size: 0x400,
                raw_offset: 0x200,
                raw_size: 0x400,
                flags: "RX".into(),
                characteristics: 0x6000_0020,
                entropy: 5.0,
            },
            PeSection {
                name: ".rdata".into(),
                virtual_address: 0x2000,
                virtual_size: 0x200,
                raw_offset: 0x600,
                raw_size: 0x200,
                flags: "R".into(),
                characteristics: 0x4000_0040,
                entropy: 3.0,
            },
        ];
        assert_eq!(file_offset_to_rva(0x100, &secs), None);
        assert_eq!(
            file_offset_to_rva(0x210, &secs),
            Some((0x1010, ".text".to_string()))
        );
        assert_eq!(
            file_offset_to_rva(0x604, &secs),
            Some((0x2004, ".rdata".to_string()))
        );
        assert_eq!(file_offset_to_rva(0x800, &secs), None);
    }

    #[test]
    fn ida_pattern_leading_wildcard_and_overlapping_hits() {
        let buf = [0x11u8, 0xAA, 0xAA, 0xAA, 0x57, 0x22];
        let res_lead = scan_bytes_patterns(&buf, &["?? ?? 57".to_string()]).unwrap();
        assert_eq!(res_lead[0].match_count, 1);
        assert_eq!(res_lead[0].matches[0].file_offset, 2);

        let res_ov = scan_bytes_patterns(&buf, &["AA AA".to_string()]).unwrap();
        assert_eq!(res_ov[0].match_count, 2);
        assert_eq!(res_ov[0].matches[0].file_offset, 1);
        assert_eq!(res_ov[0].matches[1].file_offset, 2);
    }

    #[test]
    fn options_serde_backwards_compatibility_defaults() {
        let base: BinaryInspectOptions = serde_json::from_str(r#"{"path":"game.exe"}"#).unwrap();
        assert!(base.resolve_imports);
        assert!(base.extra_search_dirs.is_empty());
        assert!(base.compare_with.is_none());
        assert!(!base.extract_strings);

        let ex: BinaryInspectOptionsEx = serde_json::from_str(r#"{"path":"game.exe"}"#).unwrap();
        assert!(ex.resolve_imports);
        assert!(ex.scan_patterns.is_empty());

        let ex2: BinaryInspectOptionsEx =
            serde_json::from_str(r#"{"path":"game.exe","scan_patterns":["48 89 ?? 57"]}"#)
                .unwrap();
        assert_eq!(ex2.scan_patterns, vec!["48 89 ?? 57"]);

        let dir_opts: DirAuditOptions = serde_json::from_str(r#"{"dir":"C:\\game"}"#).unwrap();
        assert_eq!(dir_opts.max_files, 64);
        assert!(!dir_opts.recursive);
    }
}
