use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::ops::Deref;
use std::path::{Path, PathBuf};

use memmap2::Mmap;
use serde::{Deserialize, Serialize};

use crate::{ProbeError, Result};

pub const IMAGE_FILE_MACHINE_I386: u16 = 0x014C;
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;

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

fn default_true() -> bool {
    true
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
    pub sections: Vec<PeSection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exports: Option<PeExportSummary>,
    pub imports: Vec<PeImportDll>,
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

struct ParsedPeInternal {
    details: PeDetails,
    export_names: HashSet<String>,
    export_ordinals: HashSet<u32>,
    raw_imports: Vec<(String, Vec<ImportSymbol>)>,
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
        let virtual_size = u32::from_le_bytes([sec_bytes[8], sec_bytes[9], sec_bytes[10], sec_bytes[11]]);
        let virtual_address =
            u32::from_le_bytes([sec_bytes[12], sec_bytes[13], sec_bytes[14], sec_bytes[15]]);
        let raw_size = u32::from_le_bytes([sec_bytes[16], sec_bytes[17], sec_bytes[18], sec_bytes[19]]);
        let raw_offset =
            u32::from_le_bytes([sec_bytes[20], sec_bytes[21], sec_bytes[22], sec_bytes[23]]);
        let sec_chars =
            u32::from_le_bytes([sec_bytes[36], sec_bytes[37], sec_bytes[38], sec_bytes[39]]);

        let ent = if raw_size > 0 {
            let start = usize::try_from(raw_offset).unwrap_or(usize::MAX);
            let end = start.saturating_add(usize::try_from(raw_size).unwrap_or(0));
            let slice = bytes
                .get(start..end.min(bytes.len()))
                .unwrap_or(&[]);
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
    let exports = read_data_dir(0).and_then(|(exp_rva, exp_size)| {
        let exp_off = rva_to_file_offset_with_headers(exp_rva, &sections, size_of_headers, bytes.len())?;
        let dll_name_rva = read_u32_le(bytes, exp_off.checked_add(12)?)?;
        let ordinal_base = read_u32_le(bytes, exp_off.checked_add(16)?)?;
        let num_functions = (read_u32_le(bytes, exp_off.checked_add(20)?)? as usize).min(MAX_EXPORTS);
        let num_names = (read_u32_le(bytes, exp_off.checked_add(24)?)? as usize).min(MAX_EXPORTS);
        let funcs_rva = read_u32_le(bytes, exp_off.checked_add(28)?)?;
        let names_rva = read_u32_le(bytes, exp_off.checked_add(32)?)?;
        let ords_rva = read_u32_le(bytes, exp_off.checked_add(36)?)?;

        let dll_name = rva_to_file_offset_with_headers(dll_name_rva, &sections, size_of_headers, bytes.len())
            .and_then(|o| read_cstr_at(bytes, o));

        let funcs_off = rva_to_file_offset_with_headers(funcs_rva, &sections, size_of_headers, bytes.len())?;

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

            if preview.len() < MAX_EXPORT_PREVIEW {
                let forwarded_to = if func_rva >= exp_rva && func_rva < exp_end_rva {
                    rva_to_file_offset_with_headers(func_rva, &sections, size_of_headers, bytes.len())
                        .and_then(|o| read_cstr_at(bytes, o))
                } else {
                    None
                };
                let name = u16::try_from(i).ok().and_then(|idx| names_by_idx.get(&idx).cloned());
                preview.push(PeExport {
                    name,
                    ordinal,
                    rva: format!("0x{func_rva:08x}"),
                    forwarded_to,
                });
            }
        }

        Some(PeExportSummary {
            dll_name,
            ordinal_base,
            total_count,
            preview,
        })
    });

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
                let mut symbols = Vec::new();
                if thunk_rva != 0 {
                    if let Some(thunk_off) = rva_to_file_offset_with_headers(
                        thunk_rva,
                        &sections,
                        size_of_headers,
                        bytes.len(),
                    ) {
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
                            } else if let Ok(ibn_rva) = u32::try_from(val & 0x7FFF_FFFF) {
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
                }
                raw_imports.push((dll_name, symbols));
            }
        }
    }

    let imports_summary = raw_imports
        .iter()
        .map(|(dll, syms)| PeImportDll {
            dll_name: dll.clone(),
            function_count: syms.len(),
            functions_preview: syms
                .iter()
                .take(MAX_IMPORT_PREVIEW_PER_DLL)
                .map(ImportSymbol::display)
                .collect(),
            status: "unresolved".to_string(),
            resolved_path: None,
            resolved_machine: None,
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
            sections,
            exports,
            imports: imports_summary,
        },
        export_names,
        export_ordinals,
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

struct CachedDllInfo {
    machine_raw: u16,
    machine: String,
    export_names: HashSet<String>,
    export_ordinals: HashSet<u32>,
    raw_imports: Vec<(String, Vec<ImportSymbol>)>,
}

fn load_cached_dll<'a>(
    path: &Path,
    cache: &'a mut HashMap<String, Option<CachedDllInfo>>,
) -> Option<&'a CachedDllInfo> {
    let key = path.to_string_lossy().to_ascii_lowercase();
    if !cache.contains_key(&key) {
        let parsed = FileBytes::open(path)
            .ok()
            .and_then(|fb| parse_pe(&fb))
            .map(|p| CachedDllInfo {
                machine_raw: p.details.machine_raw,
                machine: p.details.machine,
                export_names: p.export_names,
                export_ordinals: p.export_ordinals,
                raw_imports: p.raw_imports,
            });
        cache.insert(key.clone(), parsed);
    }
    cache.get(&key).and_then(|o| o.as_ref())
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

/// Inspects a PE32, PE32+, or arbitrary binary file, with optional recursive DLL validation and binary diffing.
pub fn inspect_binary(opts: &BinaryInspectOptions) -> Result<BinaryReport> {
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
    let pe = if let Some(mut parsed) = parse_pe(bytes) {
        if opts.resolve_imports {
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

            let root_name = opts
                .path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| opts.path.display().to_string());

            let mut cache: HashMap<String, Option<CachedDllInfo>> = HashMap::new();
            let mut visited_recursive: HashSet<String> = HashSet::new();
            let mut queue: VecDeque<(String, u16, PathBuf, Vec<(String, Vec<ImportSymbol>)>, usize)> =
                VecDeque::new();

            // Resolve direct imports and update parsed.details.imports
            for (idx, (dll_name, syms)) in parsed.raw_imports.iter().enumerate() {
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
                                "Imported DLL '{dll_name}' not found in app dir, system dir ({}), Windows dir, or PATH",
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
                        let dll_info = load_cached_dll(&resolved.path, &mut cache);
                        let mut status = "resolved".to_string();
                        let mut resolved_machine = None;
                        let mut missing_syms = Vec::new();
                        let mut arch_ok = false;

                        if let Some(info) = dll_info {
                            resolved_machine = Some(info.machine.clone());
                            if info.machine_raw != parsed.details.machine_raw {
                                status = "arch_mismatch".to_string();
                                anomalies.push(PeAnomaly {
                                    code: "ARCH_MISMATCH".to_string(),
                                    ntstatus: Some("0xC000007B".to_string()),
                                    importer: root_name.clone(),
                                    dll_name: dll_name.clone(),
                                    detail: format!(
                                        "Target is {} (0x{:04X}) but resolved '{}' is {} (0x{:04X})",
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
                                    let preview: Vec<String> =
                                        missing_syms.iter().take(16).cloned().collect();
                                    anomalies.push(PeAnomaly {
                                        code: "MISSING_EXPORT".to_string(),
                                        ntstatus: Some("0xC0000139".to_string()),
                                        importer: root_name.clone(),
                                        dll_name: dll_name.clone(),
                                        detail: format!(
                                            "{} imported symbol(s) missing from '{}'",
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

                        // Detect PROXY_DLL_OVERRIDE: local DLL shadows a distinct system DLL
                        if resolved.from_local {
                            let sys_shadow = sys_dir.join(dll_name);
                            if sys_shadow.is_file()
                                && normalize_path_key(&resolved.path)
                                    != normalize_path_key(&sys_shadow)
                            {
                                let all_present = arch_ok && missing_syms.is_empty();
                                anomalies.push(PeAnomaly {
                                    code: "PROXY_DLL_OVERRIDE".to_string(),
                                    ntstatus: None,
                                    importer: root_name.clone(),
                                    dll_name: dll_name.clone(),
                                    detail: format!(
                                        "Local '{}' shadows system '{}'",
                                        resolved_str,
                                        sys_shadow.display()
                                    ),
                                    resolved_path: Some(resolved_str.clone()),
                                    shadowed_system_path: Some(sys_shadow.display().to_string()),
                                    all_imported_symbols_present: Some(all_present),
                                    missing_symbols: missing_syms.into_iter().take(16).collect(),
                                });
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
                for (dep_dll, dep_syms) in imp_deps {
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
                                    "Transitive import of '{imp_name}' not found in search paths"
                                ),
                                resolved_path: None,
                                shadowed_system_path: None,
                                all_imported_symbols_present: None,
                                missing_symbols: Vec::new(),
                            });
                        }
                        Some(resolved) => {
                            let resolved_str = resolved.path.display().to_string();
                            if let Some(info) = load_cached_dll(&resolved.path, &mut cache) {
                                if info.machine_raw != imp_machine {
                                    anomalies.push(PeAnomaly {
                                        code: "ARCH_MISMATCH".to_string(),
                                        ntstatus: Some("0xC000007B".to_string()),
                                        importer: imp_name.clone(),
                                        dll_name: dep_dll.clone(),
                                        detail: format!(
                                            "Transitive import '{}' is {} (0x{:04X}) but '{}' is {} (0x{:04X})",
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
                                    let missing_syms = find_missing_symbols(&dep_syms, info);
                                    if !missing_syms.is_empty() {
                                        anomalies.push(PeAnomaly {
                                            code: "MISSING_EXPORT".to_string(),
                                            ntstatus: Some("0xC0000139".to_string()),
                                            importer: imp_name.clone(),
                                            dll_name: dep_dll.clone(),
                                            detail: format!(
                                                "{} transitive symbol(s) missing from '{}'",
                                                missing_syms.len(),
                                                resolved_str
                                            ),
                                            resolved_path: Some(resolved_str.clone()),
                                            shadowed_system_path: None,
                                            all_imported_symbols_present: Some(false),
                                            missing_symbols: missing_syms
                                                .into_iter()
                                                .take(16)
                                                .collect(),
                                        });
                                    }
                                    if resolved.from_local
                                        && depth < MAX_RECURSION_DEPTH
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
        Some(parsed.details)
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
    })
}
