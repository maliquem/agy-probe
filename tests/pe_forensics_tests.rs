use std::fs::OpenOptions;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use tempfile::TempDir;

use agy_probe::pe::{
    self, BinaryInspectOptions, BinaryInspectOptionsEx, DirAuditOptions, IMAGE_FILE_MACHINE_AMD64,
    IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386,
};

#[derive(Clone)]
struct ExportSpec<'a> {
    name: &'a str,
    forward_to: Option<&'a str>,
}

#[derive(Clone)]
struct DelayImportSpec<'a> {
    dll_name: &'a str,
    funcs: &'a [&'a str],
    ordinals: &'a [u16],
    use_v1_va: bool,
}

#[derive(Clone)]
enum CodeViewSpec<'a> {
    Rsds {
        guid_bytes: [u8; 16],
        age: u32,
        pdb_path: &'a str,
    },
    Nb10 {
        signature: u32,
        age: u32,
        pdb_path: &'a str,
    },
}

#[derive(Clone)]
struct ExtraSectionSpec<'a> {
    name: &'a str,
    characteristics: u32,
    data: Vec<u8>,
}

#[derive(Default)]
struct SyntheticPeSpec<'a> {
    machine: u16, // 0 => infer from is_64
    is_64: bool,
    is_dll: bool,
    large_address_aware: bool,
    dll_characteristics: u16,
    is_dotnet: bool,
    dll_export_name: Option<&'a str>,
    exports: Vec<ExportSpec<'a>>,
    imports: Vec<(&'a str, Vec<&'a str>)>,
    delay_imports: Vec<DelayImportSpec<'a>>,
    codeview: Option<CodeViewSpec<'a>>,
    manifest_xml: Option<&'a str>,
    code_payload: Vec<u8>,
    extra_sections: Vec<ExtraSectionSpec<'a>>,
}

/// Full-featured pure-Rust PE32 / PE32+ fixture builder supporting:
/// exports (regular + forwarded), regular imports, delay-load imports (v2 RVA and v1 VA),
/// CodeView RSDS/NB10 debug info, embedded RT_MANIFEST resource tree, CLR DataDirectory[14],
/// custom code payloads (for IDA pattern scanning), and extra sections (UPX, high-entropy, etc.).
fn build_rich_pe(spec: &SyntheticPeSpec<'_>) -> Vec<u8> {
    const FILE_ALIGN: usize = 0x200;
    const SEC_ALIGN: u32 = 0x1000;
    const HEADERS_SIZE: usize = 0x400; // Room for up to ~12 section headers
    const TEXT_RVA: u32 = 0x1000;

    let is_64 = spec.is_64;
    let machine = if spec.machine != 0 {
        spec.machine
    } else if is_64 {
        IMAGE_FILE_MACHINE_AMD64
    } else {
        IMAGE_FILE_MACHINE_I386
    };
    let image_base: u64 = if is_64 {
        0x0000_0001_4000_0000
    } else {
        0x0040_0000
    };

    let align_up = |v: usize, a: usize| -> usize { v.div_ceil(a) * a };
    let align_up_u32 = |v: u32, a: u32| -> u32 { v.div_ceil(a) * a };

    // Section 0: `.text`
    let mut text_bytes = if spec.code_payload.is_empty() {
        vec![0xC3, 0x90, 0x90, 0x90]
    } else {
        spec.code_payload.clone()
    };
    let text_vsize = text_bytes.len().max(16) as u32;
    let text_raw_len = align_up(text_bytes.len(), FILE_ALIGN);
    text_bytes.resize(text_raw_len, 0);

    // Section 1: `.rdata` (exports, imports, delay-imports, debug/codeview, manifest rsrc, CLR stub)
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

    // DataDirectory[0]: Export Directory (supports forwarder strings inside export directory bounds!)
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

        // Allocate forwarder strings inside [exp_dir_rva, exp_dir_rva + exp_dir_size)
        let mut func_rvas = Vec::with_capacity(spec.exports.len());
        for exp in &spec.exports {
            if let Some(fwd) = exp.forward_to {
                let mut b = fwd.as_bytes().to_vec();
                b.push(0);
                func_rvas.push(push_bytes(&mut rdata, &b));
            } else {
                func_rvas.push(TEXT_RVA);
            }
        }

        align_rdata(&mut rdata, 4);
        let funcs_rva = rdata_rva + rdata.len() as u32;
        for rva in &func_rvas {
            rdata.extend_from_slice(&rva.to_le_bytes());
        }

        let mut name_rvas = Vec::with_capacity(spec.exports.len());
        for exp in &spec.exports {
            let mut b = exp.name.as_bytes().to_vec();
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

    // DataDirectory[1]: Regular Import Directory
    let (imp_dir_rva, imp_dir_size) = if !spec.imports.is_empty() {
        align_rdata(&mut rdata, 4);
        let dir_start = rdata.len();
        let dir_rva = rdata_rva + dir_start as u32;
        let desc_count = spec.imports.len() + 1;
        rdata.resize(dir_start + desc_count * 20, 0);

        for (idx, (dll_name, funcs)) in spec.imports.iter().enumerate() {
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

            align_rdata(&mut rdata, if is_64 { 8 } else { 4 });
            let oft_rva = rdata_rva + rdata.len() as u32;
            for rva in &ibn_rvas {
                if is_64 {
                    rdata.extend_from_slice(&u64::from(*rva).to_le_bytes());
                } else {
                    rdata.extend_from_slice(&rva.to_le_bytes());
                }
            }
            if is_64 {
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

    // DataDirectory[13]: Delay-Load Import Directory (v2 RVA or v1 VA)
    let (delay_dir_rva, delay_dir_size) = if !spec.delay_imports.is_empty() {
        align_rdata(&mut rdata, 4);
        let dir_start = rdata.len();
        let dir_rva = rdata_rva + dir_start as u32;
        let desc_count = spec.delay_imports.len() + 1;
        rdata.resize(dir_start + desc_count * 32, 0);

        for (idx, dimp) in spec.delay_imports.iter().enumerate() {
            let mut dll_bytes = dimp.dll_name.as_bytes().to_vec();
            dll_bytes.push(0);
            let dll_rva = push_bytes(&mut rdata, &dll_bytes);

            let mut ibn_rvas = Vec::with_capacity(dimp.funcs.len());
            for &fn_name in dimp.funcs {
                align_rdata(&mut rdata, 2);
                let mut ibn = vec![0u8, 0u8];
                ibn.extend_from_slice(fn_name.as_bytes());
                ibn.push(0);
                ibn_rvas.push(push_bytes(&mut rdata, &ibn));
            }

            align_rdata(&mut rdata, if is_64 { 8 } else { 4 });
            let int_rva = rdata_rva + rdata.len() as u32;
            for rva in &ibn_rvas {
                let entry_val = if dimp.use_v1_va {
                    image_base + u64::from(*rva)
                } else {
                    u64::from(*rva)
                };
                if is_64 {
                    rdata.extend_from_slice(&entry_val.to_le_bytes());
                } else {
                    rdata.extend_from_slice(&(entry_val as u32).to_le_bytes());
                }
            }
            for &ord in dimp.ordinals {
                if is_64 {
                    let val = 0x8000_0000_0000_0000u64 | u64::from(ord);
                    rdata.extend_from_slice(&val.to_le_bytes());
                } else {
                    let val = 0x8000_0000u32 | u32::from(ord);
                    rdata.extend_from_slice(&val.to_le_bytes());
                }
            }
            if is_64 {
                rdata.extend_from_slice(&0u64.to_le_bytes());
            } else {
                rdata.extend_from_slice(&0u32.to_le_bytes());
            }

            let d_off = dir_start + idx * 32;
            let gr_attrs: u32 = if dimp.use_v1_va { 0 } else { 1 };
            let dll_field: u32 = if dimp.use_v1_va {
                (image_base + u64::from(dll_rva)) as u32
            } else {
                dll_rva
            };
            let int_field: u32 = if dimp.use_v1_va {
                (image_base + u64::from(int_rva)) as u32
            } else {
                int_rva
            };
            rdata[d_off..d_off + 4].copy_from_slice(&gr_attrs.to_le_bytes());
            rdata[d_off + 4..d_off + 8].copy_from_slice(&dll_field.to_le_bytes());
            rdata[d_off + 16..d_off + 20].copy_from_slice(&int_field.to_le_bytes());
        }

        (dir_rva, (desc_count * 32) as u32)
    } else {
        (0, 0)
    };

    // DataDirectory[6]: Debug Directory (CodeView RSDS or NB10)
    let (dbg_dir_rva, dbg_dir_size) = if let Some(ref cv) = spec.codeview {
        align_rdata(&mut rdata, 4);
        let cv_rel_off = rdata.len();
        let cv_rva = rdata_rva + cv_rel_off as u32;
        let cv_file_off = (rdata_raw_off + cv_rel_off) as u32;

        match cv {
            CodeViewSpec::Rsds {
                guid_bytes,
                age,
                pdb_path,
            } => {
                rdata.extend_from_slice(b"RSDS");
                rdata.extend_from_slice(guid_bytes);
                rdata.extend_from_slice(&age.to_le_bytes());
                rdata.extend_from_slice(pdb_path.as_bytes());
                rdata.push(0);
            }
            CodeViewSpec::Nb10 {
                signature,
                age,
                pdb_path,
            } => {
                rdata.extend_from_slice(b"NB10");
                rdata.extend_from_slice(&0u32.to_le_bytes()); // offset
                rdata.extend_from_slice(&signature.to_le_bytes());
                rdata.extend_from_slice(&age.to_le_bytes());
                rdata.extend_from_slice(pdb_path.as_bytes());
                rdata.push(0);
            }
        }
        let cv_size = (rdata.len() - cv_rel_off) as u32;

        align_rdata(&mut rdata, 4);
        let dir_rva = rdata_rva + rdata.len() as u32;
        let mut entry = [0u8; 28];
        entry[12..16].copy_from_slice(&2u32.to_le_bytes()); // IMAGE_DEBUG_TYPE_CODEVIEW
        entry[16..20].copy_from_slice(&cv_size.to_le_bytes());
        entry[20..24].copy_from_slice(&cv_rva.to_le_bytes());
        entry[24..28].copy_from_slice(&cv_file_off.to_le_bytes());
        rdata.extend_from_slice(&entry);

        (dir_rva, 28u32)
    } else {
        (0, 0)
    };

    // DataDirectory[2]: 3-Level Resource Directory with RT_MANIFEST (24) -> ID 1 -> Lang 1033
    let (rsrc_dir_rva, rsrc_dir_size) = if let Some(xml) = spec.manifest_xml {
        align_rdata(&mut rdata, 4);
        let res_start = rdata.len();
        let res_rva = rdata_rva + res_start as u32;

        // Layout relative to res_start:
        // 0x00: L1 dir (16B) + 1 entry (8B) = 24B -> points to L2 at 0x18
        // 0x18: L2 dir (16B) + 1 entry (8B) = 24B -> points to L3 at 0x30
        // 0x30: L3 dir (16B) + 1 entry (8B) = 24B -> points to Leaf at 0x48
        // 0x48: Leaf IMAGE_RESOURCE_DATA_ENTRY (16B) -> points to payload RVA at 0x58
        // 0x58: XML bytes
        let xml_bytes = xml.as_bytes();
        let payload_rva = res_rva + 0x58;

        // L1: Type 24 (RT_MANIFEST)
        let mut l1 = [0u8; 24];
        l1[14..16].copy_from_slice(&1u16.to_le_bytes()); // NumberOfIdEntries = 1
        l1[16..20].copy_from_slice(&24u32.to_le_bytes()); // RT_MANIFEST
        l1[20..24].copy_from_slice(&(0x8000_0000u32 | 0x18).to_le_bytes());
        rdata.extend_from_slice(&l1);

        // L2: Resource ID 1
        let mut l2 = [0u8; 24];
        l2[14..16].copy_from_slice(&1u16.to_le_bytes());
        l2[16..20].copy_from_slice(&1u32.to_le_bytes());
        l2[20..24].copy_from_slice(&(0x8000_0000u32 | 0x30).to_le_bytes());
        rdata.extend_from_slice(&l2);

        // L3: Lang 1033 (en-US)
        let mut l3 = [0u8; 24];
        l3[14..16].copy_from_slice(&1u16.to_le_bytes());
        l3[16..20].copy_from_slice(&1033u32.to_le_bytes());
        l3[20..24].copy_from_slice(&0x48u32.to_le_bytes()); // leaf (no high bit)
        rdata.extend_from_slice(&l3);

        // Leaf: IMAGE_RESOURCE_DATA_ENTRY
        let mut leaf = [0u8; 16];
        leaf[0..4].copy_from_slice(&payload_rva.to_le_bytes());
        leaf[4..8].copy_from_slice(&(xml_bytes.len() as u32).to_le_bytes());
        rdata.extend_from_slice(&leaf);

        rdata.extend_from_slice(xml_bytes);
        let total = (rdata.len() - res_start) as u32;
        (res_rva, total)
    } else {
        (0, 0)
    };

    // DataDirectory[14]: Optional CLR header stub for is_dotnet flag
    let (clr_rva, clr_size) = if spec.is_dotnet {
        align_rdata(&mut rdata, 4);
        let rva = push_bytes(&mut rdata, &[0u8; 72]);
        (rva, 72u32)
    } else {
        (0, 0)
    };

    let rdata_vsize = rdata.len().max(16) as u32;
    let rdata_raw_len = align_up(rdata.len().max(16), FILE_ALIGN);
    rdata.resize(rdata_raw_len, 0);

    // Prepare section metadata list
    struct BuiltSec {
        name: [u8; 8],
        vsize: u32,
        rva: u32,
        raw_off: u32,
        raw_len: u32,
        chars: u32,
        bytes: Vec<u8>,
    }
    let name8 = |s: &str| -> [u8; 8] {
        let mut b = [0u8; 8];
        let n = s.len().min(8);
        b[..n].copy_from_slice(&s.as_bytes()[..n]);
        b
    };

    let mut all_secs = vec![
        BuiltSec {
            name: name8(".text"),
            vsize: text_vsize,
            rva: TEXT_RVA,
            raw_off: HEADERS_SIZE as u32,
            raw_len: text_raw_len as u32,
            chars: 0x6000_0020, // RX + CODE
            bytes: text_bytes,
        },
        BuiltSec {
            name: name8(".rdata"),
            vsize: rdata_vsize,
            rva: rdata_rva,
            raw_off: rdata_raw_off as u32,
            raw_len: rdata_raw_len as u32,
            chars: 0x4000_0040, // R + INITIALIZED_DATA
            bytes: rdata,
        },
    ];

    let mut next_rva = rdata_rva + align_up_u32(rdata_vsize, SEC_ALIGN);
    let mut next_raw = rdata_raw_off + rdata_raw_len;
    for ex in &spec.extra_sections {
        let vsize = ex.data.len().max(16) as u32;
        let mut padded = ex.data.clone();
        let raw_len = align_up(padded.len().max(16), FILE_ALIGN);
        padded.resize(raw_len, 0);
        all_secs.push(BuiltSec {
            name: name8(ex.name),
            vsize,
            rva: next_rva,
            raw_off: next_raw as u32,
            raw_len: raw_len as u32,
            chars: ex.characteristics,
            bytes: padded,
        });
        next_rva += align_up_u32(vsize, SEC_ALIGN);
        next_raw += raw_len;
    }

    // Build headers
    let mut img = vec![0u8; HEADERS_SIZE];
    img[0..2].copy_from_slice(b"MZ");
    let e_lfanew: usize = 0x80;
    img[0x3C..0x40].copy_from_slice(&(e_lfanew as u32).to_le_bytes());
    img[e_lfanew..e_lfanew + 4].copy_from_slice(b"PE\0\0");

    let coff = e_lfanew + 4;
    let opt_size: u16 = if is_64 { 240 } else { 224 };
    img[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
    img[coff + 2..coff + 4].copy_from_slice(&(all_secs.len() as u16).to_le_bytes());
    img[coff + 16..coff + 18].copy_from_slice(&opt_size.to_le_bytes());

    let mut chars: u16 = 0x0002; // EXECUTABLE_IMAGE
    if !is_64 {
        chars |= 0x0100; // 32BIT_MACHINE
    }
    if spec.is_dll {
        chars |= 0x2000;
    }
    if spec.large_address_aware {
        chars |= 0x0020;
    }
    img[coff + 18..coff + 20].copy_from_slice(&chars.to_le_bytes());

    let opt = coff + 20;
    let opt_magic: u16 = if is_64 { 0x020B } else { 0x010B };
    img[opt..opt + 2].copy_from_slice(&opt_magic.to_le_bytes());
    img[opt + 16..opt + 20].copy_from_slice(&TEXT_RVA.to_le_bytes());
    if is_64 {
        img[opt + 24..opt + 32].copy_from_slice(&image_base.to_le_bytes());
    } else {
        img[opt + 28..opt + 32].copy_from_slice(&(image_base as u32).to_le_bytes());
    }
    img[opt + 56..opt + 60].copy_from_slice(&next_rva.to_le_bytes());
    img[opt + 60..opt + 64].copy_from_slice(&(HEADERS_SIZE as u32).to_le_bytes());
    img[opt + 68..opt + 70].copy_from_slice(&2u16.to_le_bytes()); // WINDOWS_GUI
    img[opt + 70..opt + 72].copy_from_slice(&spec.dll_characteristics.to_le_bytes());

    let dd_count_off = opt + if is_64 { 108 } else { 92 };
    let dd_off = opt + if is_64 { 112 } else { 96 };
    img[dd_count_off..dd_count_off + 4].copy_from_slice(&16u32.to_le_bytes());

    let write_dd = |buf: &mut [u8], idx: usize, rva: u32, size: u32| {
        let o = dd_off + idx * 8;
        buf[o..o + 4].copy_from_slice(&rva.to_le_bytes());
        buf[o + 4..o + 8].copy_from_slice(&size.to_le_bytes());
    };
    write_dd(&mut img, 0, exp_dir_rva, exp_dir_size);
    write_dd(&mut img, 1, imp_dir_rva, imp_dir_size);
    write_dd(&mut img, 2, rsrc_dir_rva, rsrc_dir_size);
    write_dd(&mut img, 6, dbg_dir_rva, dbg_dir_size);
    write_dd(&mut img, 13, delay_dir_rva, delay_dir_size);
    write_dd(&mut img, 14, clr_rva, clr_size);

    let sh_base = opt + opt_size as usize;
    for (i, sec) in all_secs.iter().enumerate() {
        let sh = sh_base + i * 40;
        img[sh..sh + 8].copy_from_slice(&sec.name);
        img[sh + 8..sh + 12].copy_from_slice(&sec.vsize.to_le_bytes());
        img[sh + 12..sh + 16].copy_from_slice(&sec.rva.to_le_bytes());
        img[sh + 16..sh + 20].copy_from_slice(&sec.raw_len.to_le_bytes());
        img[sh + 20..sh + 24].copy_from_slice(&sec.raw_off.to_le_bytes());
        img[sh + 36..sh + 40].copy_from_slice(&sec.chars.to_le_bytes());
    }

    for sec in all_secs {
        img.extend_from_slice(&sec.bytes);
    }
    img
}

fn plain_exports<'a>(names: &[&'a str]) -> Vec<ExportSpec<'a>> {
    names
        .iter()
        .map(|&name| ExportSpec {
            name,
            forward_to: None,
        })
        .collect()
}

#[test]
fn delay_load_imports_v2_rva_and_v1_va_validation_and_proxy() {
    let tmp = TempDir::new().unwrap();

    // 1. Valid local delay-load DLL (v2) with transitive missing dep
    let valid_delay = build_rich_pe(&SyntheticPeSpec {
        is_64: false,
        is_dll: true,
        dll_export_name: Some("good_delay.dll"),
        exports: plain_exports(&["DelayInit", "DelayRender"]),
        delay_imports: vec![DelayImportSpec {
            dll_name: "transitive_delay_missing.dll",
            funcs: &["SubFunc"],
            ordinals: &[],
            use_v1_va: false,
        }],
        ..Default::default()
    });
    std::fs::write(tmp.path().join("good_delay.dll"), &valid_delay).unwrap();

    // 2. Local x86 proxy for dinput8.dll loaded via legacy v1 VA delay-load descriptor
    let proxy_delay = build_rich_pe(&SyntheticPeSpec {
        is_64: false,
        is_dll: true,
        dll_export_name: Some("dinput8.dll"),
        exports: plain_exports(&["DirectInput8Create"]),
        ..Default::default()
    });
    std::fs::write(tmp.path().join("dinput8.dll"), &proxy_delay).unwrap();

    // 3. Wrong-arch x64 DLL loaded via delay-load -> ARCH_MISMATCH
    let wrong_arch_delay = build_rich_pe(&SyntheticPeSpec {
        is_64: true,
        is_dll: true,
        dll_export_name: Some("wrong_arch_delay.dll"),
        exports: plain_exports(&["Foo"]),
        ..Default::default()
    });
    std::fs::write(tmp.path().join("wrong_arch_delay.dll"), &wrong_arch_delay).unwrap();

    // 4. x86 EXE with 1 regular import + 4 delay-load imports (valid v2, missing v2, arch-mismatch v2, proxy v1 VA)
    let exe = build_rich_pe(&SyntheticPeSpec {
        is_64: false,
        large_address_aware: true,
        imports: vec![("api-ms-win-crt-runtime-l1-1-0.dll", vec!["_initterm"])],
        delay_imports: vec![
            DelayImportSpec {
                dll_name: "good_delay.dll",
                funcs: &["DelayInit", "MissingDelaySym"],
                ordinals: &[1, 99], // #1 exists (base=1, 2 exports), #99 is missing!
                use_v1_va: false,
            },
            DelayImportSpec {
                dll_name: "missing_delay_xyz.dll",
                funcs: &["GhostFn"],
                ordinals: &[],
                use_v1_va: false,
            },
            DelayImportSpec {
                dll_name: "wrong_arch_delay.dll",
                funcs: &["Foo"],
                ordinals: &[],
                use_v1_va: false,
            },
            DelayImportSpec {
                dll_name: "dinput8.dll",
                funcs: &["DirectInput8Create"],
                ordinals: &[],
                use_v1_va: true, // Legacy VA-based v1 descriptor!
            },
        ],
        ..Default::default()
    });
    let exe_path = tmp.path().join("delay_test.exe");
    std::fs::write(&exe_path, &exe).unwrap();

    let report = pe::inspect_binary(&BinaryInspectOptions {
        path: exe_path,
        resolve_imports: true,
        extra_search_dirs: Vec::new(),
        compare_with: None,
        extract_strings: false,
    })
    .unwrap();

    let pe = report.pe.as_ref().expect("pe details");
    // Regular import must have is_delay_load == false (and omitted from JSON)
    let reg = pe
        .imports
        .iter()
        .find(|i| i.dll_name == "api-ms-win-crt-runtime-l1-1-0.dll")
        .expect("regular import");
    assert!(!reg.is_delay_load);
    let reg_json = serde_json::to_string(reg).unwrap();
    assert!(!reg_json.contains("is_delay_load"));

    // All 4 delay-load entries must have is_delay_load == true
    let good = pe
        .imports
        .iter()
        .find(|i| i.dll_name == "good_delay.dll")
        .expect("good_delay.dll");
    assert!(good.is_delay_load);
    assert_eq!(good.status, "missing_export");
    assert!(serde_json::to_string(good).unwrap().contains("\"is_delay_load\":true"));

    let v1_dinput = pe
        .imports
        .iter()
        .find(|i| i.dll_name == "dinput8.dll")
        .expect("v1 delay dinput8.dll");
    assert!(v1_dinput.is_delay_load);
    assert_eq!(v1_dinput.status, "resolved");
    assert_eq!(v1_dinput.function_count, 1);
    assert_eq!(v1_dinput.functions_preview, vec!["DirectInput8Create"]);

    // Verify all anomalies from delay-load validation
    assert!(report.anomalies.iter().any(|a| {
        a.code == "MISSING_DLL"
            && a.dll_name == "missing_delay_xyz.dll"
            && a.ntstatus.as_deref() == Some("0xC0000135")
    }));
    assert!(report.anomalies.iter().any(|a| {
        a.code == "ARCH_MISMATCH"
            && a.dll_name == "wrong_arch_delay.dll"
            && a.ntstatus.as_deref() == Some("0xC000007B")
    }));
    assert!(report.anomalies.iter().any(|a| {
        a.code == "MISSING_EXPORT"
            && a.dll_name == "good_delay.dll"
            && a.missing_symbols.contains(&"MissingDelaySym".to_string())
            && a.missing_symbols.contains(&"#99".to_string())
            && !a.missing_symbols.contains(&"#1".to_string())
    }));
    assert!(report.anomalies.iter().any(|a| {
        a.code == "MISSING_DLL"
            && a.importer == "good_delay.dll"
            && a.dll_name == "transitive_delay_missing.dll"
    }));
    assert!(report.anomalies.iter().any(|a| {
        a.code == "PROXY_DLL_OVERRIDE"
            && a.dll_name == "dinput8.dll"
            && a.all_imported_symbols_present == Some(true)
    }));
}

#[test]
fn codeview_rsds_and_nb10_pdb_extraction_and_exists_check() {
    let tmp = TempDir::new().unwrap();
    let pdb_file = tmp.path().join("recomp_game.pdb");
    std::fs::write(&pdb_file, b"Microsoft C/C++ MSF 7.00\r\n").unwrap();
    let pdb_str = pdb_file.display().to_string();

    // Mixed-endian GUID bytes for 11223344-5566-7788-99AA-BBCCDDEEFF00
    let guid_bytes: [u8; 16] = [
        0x44, 0x33, 0x22, 0x11, // d1 LE
        0x66, 0x55, // d2 LE
        0x88, 0x77, // d3 LE
        0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, // d4 BE
    ];

    let exe_present = build_rich_pe(&SyntheticPeSpec {
        is_64: true,
        large_address_aware: true,
        codeview: Some(CodeViewSpec::Rsds {
            guid_bytes,
            age: 7,
            pdb_path: &pdb_str,
        }),
        ..Default::default()
    });
    let exe_present_path = tmp.path().join("recomp_present.exe");
    std::fs::write(&exe_present_path, &exe_present).unwrap();

    let rep1 = pe::inspect_binary(&BinaryInspectOptions {
        path: exe_present_path,
        resolve_imports: false,
        ..Default::default()
    })
    .unwrap();
    let pdb1 = rep1.pe.unwrap().pdb_info.expect("RSDS pdb_info");
    assert_eq!(pdb1.format, "RSDS");
    assert_eq!(pdb1.guid, "11223344-5566-7788-99AA-BBCCDDEEFF00");
    assert_eq!(pdb1.age, 7);
    assert_eq!(pdb1.pdb_path, pdb_str);
    assert!(pdb1.pdb_exists, "existing PDB must set pdb_exists=true");

    // Missing PDB + NB10 format
    let exe_nb10 = build_rich_pe(&SyntheticPeSpec {
        is_64: false,
        large_address_aware: true,
        codeview: Some(CodeViewSpec::Nb10 {
            signature: 0x3A1B_2C3D,
            age: 3,
            pdb_path: r"Z:\does_not_exist\legacy_vc6.pdb",
        }),
        ..Default::default()
    });
    let exe_nb10_path = tmp.path().join("legacy_vc6.exe");
    std::fs::write(&exe_nb10_path, &exe_nb10).unwrap();

    let rep2 = pe::inspect_binary(&BinaryInspectOptions {
        path: exe_nb10_path,
        resolve_imports: false,
        ..Default::default()
    })
    .unwrap();
    let pdb2 = rep2.pe.unwrap().pdb_info.expect("NB10 pdb_info");
    assert_eq!(pdb2.format, "NB10");
    assert_eq!(pdb2.guid, "3A1B2C3D");
    assert_eq!(pdb2.age, 3);
    assert!(!pdb2.pdb_exists, "missing PDB must set pdb_exists=false");

    // Build-machine path where basename exists next to the binary -> pdb_exists=true!
    let exe_sibling = build_rich_pe(&SyntheticPeSpec {
        is_64: true,
        codeview: Some(CodeViewSpec::Rsds {
            guid_bytes,
            age: 1,
            pdb_path: r"C:\ci\remote_build_agent\recomp_game.pdb",
        }),
        ..Default::default()
    });
    let exe_sibling_path = tmp.path().join("sibling_check.exe");
    std::fs::write(&exe_sibling_path, &exe_sibling).unwrap();
    let rep3 = pe::inspect_binary(&BinaryInspectOptions {
        path: exe_sibling_path,
        resolve_imports: false,
        ..Default::default()
    })
    .unwrap();
    assert!(
        rep3.pe.unwrap().pdb_info.unwrap().pdb_exists,
        "sibling PDB next to binary must resolve pdb_exists=true"
    );
}

#[test]
fn compat_flags_and_missing_laa_32bit_anomaly() {
    let tmp = TempDir::new().unwrap();

    // 1. x86 non-DLL EXE without LAA -> MUST emit MISSING_LAA_32BIT (ntstatus: None)
    let x86_no_laa = build_rich_pe(&SyntheticPeSpec {
        is_64: false,
        is_dll: false,
        large_address_aware: false,
        dll_characteristics: 0x0140, // ASLR + DEP/NX
        ..Default::default()
    });
    let p_no_laa = tmp.path().join("old_game.exe");
    std::fs::write(&p_no_laa, &x86_no_laa).unwrap();

    let rep_no_laa = pe::inspect_binary(&BinaryInspectOptions {
        path: p_no_laa,
        resolve_imports: false,
        ..Default::default()
    })
    .unwrap();
    let cf = &rep_no_laa.pe.as_ref().unwrap().compat_flags;
    assert!(!cf.large_address_aware);
    assert!(cf.aslr);
    assert!(cf.dep_nx);
    assert!(!cf.high_entropy_va);
    assert!(!cf.no_seh);
    assert!(!cf.cfg);
    assert!(!cf.is_dll);
    assert!(!cf.is_dotnet);
    assert!(
        rep_no_laa
            .anomalies
            .iter()
            .any(|a| a.code == "MISSING_LAA_32BIT" && a.ntstatus.is_none()),
        "expected MISSING_LAA_32BIT with ntstatus None: {:?}",
        rep_no_laa.anomalies
    );

    // 2. x86 EXE WITH LAA + all security flags + .NET CLR -> NO MISSING_LAA_32BIT
    let x86_laa = build_rich_pe(&SyntheticPeSpec {
        is_64: false,
        is_dll: false,
        large_address_aware: true,
        dll_characteristics: 0x4560, // HIGH_ENTROPY_VA | ASLR | DEP_NX | NO_SEH | CFG
        is_dotnet: true,
        ..Default::default()
    });
    let p_laa = tmp.path().join("patched_laa.exe");
    std::fs::write(&p_laa, &x86_laa).unwrap();

    let rep_laa = pe::inspect_binary(&BinaryInspectOptions {
        path: p_laa,
        resolve_imports: false,
        ..Default::default()
    })
    .unwrap();
    let cf2 = &rep_laa.pe.as_ref().unwrap().compat_flags;
    assert!(cf2.large_address_aware);
    assert!(cf2.aslr);
    assert!(cf2.high_entropy_va);
    assert!(cf2.dep_nx);
    assert!(cf2.no_seh);
    assert!(cf2.cfg);
    assert!(!cf2.is_dll);
    assert!(cf2.is_dotnet);
    assert!(
        !rep_laa.anomalies.iter().any(|a| a.code == "MISSING_LAA_32BIT"),
        "LAA-enabled EXE must not emit MISSING_LAA_32BIT"
    );

    // 3. x86 DLL without LAA -> must NOT emit MISSING_LAA_32BIT (only EXEs need LAA!)
    let x86_dll = build_rich_pe(&SyntheticPeSpec {
        is_64: false,
        is_dll: true,
        large_address_aware: false,
        ..Default::default()
    });
    let p_dll = tmp.path().join("plugin.dll");
    std::fs::write(&p_dll, &x86_dll).unwrap();
    let rep_dll = pe::inspect_binary(&BinaryInspectOptions {
        path: p_dll,
        resolve_imports: false,
        ..Default::default()
    })
    .unwrap();
    assert!(rep_dll.pe.as_ref().unwrap().compat_flags.is_dll);
    assert!(!rep_dll.anomalies.iter().any(|a| a.code == "MISSING_LAA_32BIT"));
}

#[test]
fn embedded_rt_manifest_dpi_uac_and_long_path_parsing() {
    let tmp = TempDir::new().unwrap();
    let manifest_xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
</assembly>"#;

    let exe = build_rich_pe(&SyntheticPeSpec {
        is_64: true,
        manifest_xml: Some(manifest_xml),
        ..Default::default()
    });
    let exe_path = tmp.path().join("modern_hidpi.exe");
    std::fs::write(&exe_path, &exe).unwrap();

    let report = pe::inspect_binary(&BinaryInspectOptions {
        path: exe_path,
        resolve_imports: false,
        ..Default::default()
    })
    .unwrap();
    let man = report
        .pe
        .unwrap()
        .manifest
        .expect("embedded RT_MANIFEST must be parsed");
    assert_eq!(man.dpi_awareness.as_deref(), Some("PerMonitorV2"));
    assert_eq!(man.requested_execution_level.as_deref(), Some("asInvoker"));
    assert!(man.long_path_aware);
}

#[test]
fn proxy_self_forward_loop_and_system_export_gap() {
    let tmp = TempDir::new().unwrap();

    // Local x86 dinput8.dll shadowing SysWOW64\dinput8.dll:
    // - Exports DirectInput8Create forwarded to itself ("dinput8.DirectInput8Create") -> SELF_FORWARD_LOOP!
    // - Exports SafeHelper forwarded to explicit system path -> NOT a loop!
    // - Missing other SysWOW64\dinput8.dll exports (e.g. DllCanUnloadNow, DllGetClassObject, ...) -> PROXY_SYSTEM_EXPORT_GAP!
    let bad_proxy = build_rich_pe(&SyntheticPeSpec {
        is_64: false,
        is_dll: true,
        dll_export_name: Some("dinput8.dll"),
        exports: vec![
            ExportSpec {
                name: "DirectInput8Create",
                forward_to: Some("dinput8.DirectInput8Create"),
            },
            ExportSpec {
                name: "SafeForward",
                forward_to: Some(r"C:\Windows\SysWOW64\dinput8.DirectInput8Create"),
            },
        ],
        ..Default::default()
    });
    let proxy_path = tmp.path().join("dinput8.dll");
    std::fs::write(&proxy_path, &bad_proxy).unwrap();

    let game_exe = build_rich_pe(&SyntheticPeSpec {
        is_64: false,
        large_address_aware: true,
        imports: vec![("dinput8.dll", vec!["DirectInput8Create"])],
        ..Default::default()
    });
    let game_path = tmp.path().join("game_with_proxy.exe");
    std::fs::write(&game_path, &game_exe).unwrap();

    let rep_game = pe::inspect_binary(&BinaryInspectOptions {
        path: game_path,
        resolve_imports: true,
        ..Default::default()
    })
    .unwrap();

    let loop_anom = rep_game
        .anomalies
        .iter()
        .find(|a| a.code == "PROXY_SELF_FORWARD_LOOP" && a.dll_name == "dinput8.dll")
        .expect("expected PROXY_SELF_FORWARD_LOOP when importing self-forwarding proxy");
    assert!(
        loop_anom
            .missing_symbols
            .iter()
            .any(|s| s.contains("DirectInput8Create -> dinput8.DirectInput8Create")),
        "missing_symbols={:?}",
        loop_anom.missing_symbols
    );
    assert!(
        !loop_anom
            .missing_symbols
            .iter()
            .any(|s| s.contains("SafeForward")),
        "explicit system path forwarder must not be flagged as self-loop"
    );

    let gap_anom = rep_game
        .anomalies
        .iter()
        .find(|a| a.code == "PROXY_SYSTEM_EXPORT_GAP" && a.dll_name == "dinput8.dll")
        .expect("expected PROXY_SYSTEM_EXPORT_GAP against SysWOW64\\dinput8.dll");
    assert!(!gap_anom.missing_symbols.is_empty());
    assert!(gap_anom.missing_symbols.len() <= 16);
    assert!(gap_anom.shadowed_system_path.is_some());

    // Direct standalone inspection of the proxy DLL itself must also surface both hazards!
    let rep_proxy = pe::inspect_binary(&BinaryInspectOptions {
        path: proxy_path,
        resolve_imports: false,
        ..Default::default()
    })
    .unwrap();
    assert!(
        rep_proxy
            .anomalies
            .iter()
            .any(|a| a.code == "PROXY_SELF_FORWARD_LOOP")
    );
    assert!(
        rep_proxy
            .anomalies
            .iter()
            .any(|a| a.code == "PROXY_SYSTEM_EXPORT_GAP")
    );
}

#[test]
fn game_profile_fingerprinting_classic_and_modern_stacks() {
    let tmp = TempDir::new().unwrap();

    // Deterministic high-entropy pseudo-random 2 KiB code section (>7.2 entropy)
    let mut high_ent = Vec::with_capacity(2048);
    let mut rng: u32 = 0x1234_5678;
    for _ in 0..2048 {
        rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        high_ent.push((rng >> 24) as u8);
    }

    let classic_game = build_rich_pe(&SyntheticPeSpec {
        is_64: false,
        large_address_aware: true,
        imports: vec![
            ("d3d9.dll", vec!["Direct3DCreate9"]),
            ("dsound.dll", vec!["DirectSoundCreate8"]),
            ("dinput8.dll", vec!["DirectInput8Create"]),
            ("binkw32.dll", vec!["_BinkOpen@8"]),
            ("msvcr90.dll", vec!["malloc"]),
            ("d3dx9_43.dll", vec!["D3DXCreateTextureFromFileA"]),
        ],
        delay_imports: vec![DelayImportSpec {
            dll_name: "steam_api.dll",
            funcs: &["SteamAPI_Init"],
            ordinals: &[],
            use_v1_va: false,
        }],
        extra_sections: vec![ExtraSectionSpec {
            name: "UPX1",
            characteristics: 0xE000_0020, // RWX + CODE
            data: high_ent,
        }],
        ..Default::default()
    });
    let p1 = tmp.path().join("classic_d3d9.exe");
    std::fs::write(&p1, &classic_game).unwrap();

    let rep1 = pe::inspect_binary(&BinaryInspectOptions {
        path: p1,
        resolve_imports: false,
        ..Default::default()
    })
    .unwrap();
    let gp = rep1
        .pe
        .unwrap()
        .game_profile
        .expect("game_profile for classic game");
    assert!(gp.graphics_apis.contains(&"D3D9".to_string()));
    assert!(gp.audio_apis.contains(&"DirectSound".to_string()));
    assert!(gp.audio_apis.contains(&"Bink".to_string()));
    assert!(gp.input_apis.contains(&"DirectInput".to_string()));
    assert!(gp.runtimes.contains(&"Bink".to_string()));
    assert!(gp.runtimes.contains(&"D3DX9".to_string()));
    assert!(gp.runtimes.contains(&"SteamAPI".to_string()));
    assert!(
        gp.runtimes.iter().any(|r| r.contains("MSVC_CRT_9.0")),
        "runtimes={:?}",
        gp.runtimes
    );
    assert!(gp.packer_or_drm_hints.contains(&"UPX".to_string()));
    assert!(
        gp.packer_or_drm_hints
            .iter()
            .any(|h| h.starts_with("HighEntropyCodeSection(UPX1:")),
        "hints={:?}",
        gp.packer_or_drm_hints
    );

    // Modern recomp profile: Vulkan + SDL2 (audio+gamepad) + XAudio2 + RawInput + PhysX + GOG
    let modern_recomp = build_rich_pe(&SyntheticPeSpec {
        is_64: true,
        imports: vec![
            ("vulkan-1.dll", vec!["vkCreateInstance"]),
            (
                "SDL2.dll",
                vec!["SDL_Init", "SDL_OpenAudioDevice", "SDL_GameControllerOpen"],
            ),
            ("xaudio2_9.dll", vec!["XAudio2Create"]),
            ("user32.dll", vec!["RegisterRawInputDevices"]),
            ("PhysX3_x64.dll", vec!["PxCreatePhysics"]),
            ("Galaxy64.dll", vec!["Init"]),
        ],
        ..Default::default()
    });
    let p2 = tmp.path().join("modern_recomp.exe");
    std::fs::write(&p2, &modern_recomp).unwrap();

    let rep2 = pe::inspect_binary(&BinaryInspectOptions {
        path: p2,
        resolve_imports: false,
        ..Default::default()
    })
    .unwrap();
    let gp2 = rep2.pe.unwrap().game_profile.expect("modern game_profile");
    assert!(gp2.graphics_apis.contains(&"Vulkan".to_string()));
    assert!(gp2.graphics_apis.contains(&"SDL2".to_string()));
    assert!(gp2.audio_apis.contains(&"XAudio2".to_string()));
    assert!(gp2.audio_apis.contains(&"SDL_Audio".to_string()));
    assert!(gp2.input_apis.contains(&"SDL_Gamepad".to_string()));
    assert!(gp2.input_apis.contains(&"RawInput".to_string()));
    assert!(gp2.runtimes.contains(&"PhysX".to_string()));
    assert!(gp2.runtimes.contains(&"GOG".to_string()));
}

#[test]
fn ida_wildcard_pattern_scanner_resolves_rva_va_and_section() {
    let tmp = TempDir::new().unwrap();

    // Place a known x64 prologue inside `.text` (raw offset 0x400, RVA 0x1000, image_base 0x140000000)
    let mut code = vec![0x90u8; 0x100];
    // Hit 1 at +0x20 inside .text -> file_offset 0x420, RVA 0x1020, VA 0x0000000140001020
    code[0x20..0x26].copy_from_slice(&[0x48, 0x89, 0x5C, 0x24, 0x08, 0x57]);
    // Hit 2 at +0x84 inside .text -> file_offset 0x484, RVA 0x1084, VA 0x0000000140001084
    code[0x84..0x8A].copy_from_slice(&[0x48, 0x89, 0x5C, 0x24, 0x20, 0x57]);

    let exe = build_rich_pe(&SyntheticPeSpec {
        is_64: true,
        code_payload: code,
        ..Default::default()
    });
    let exe_path = tmp.path().join("pattern_target.exe");
    std::fs::write(&exe_path, &exe).unwrap();

    let patterns = vec![
        "48 89 5C 24 ?? 57".to_string(),
        "4D 5A ? ?".to_string(), // MZ header (outside sections -> rva/va/section_name == None)
    ];

    let report = pe::inspect_binary_ex(&BinaryInspectOptionsEx {
        path: exe_path.clone(),
        resolve_imports: false,
        scan_patterns: patterns.clone(),
        ..Default::default()
    })
    .unwrap();

    assert_eq!(report.pattern_matches.len(), 2);

    let text_res = &report.pattern_matches[0];
    assert_eq!(text_res.match_count, 2);
    assert!(!text_res.truncated);
    assert_eq!(text_res.matches[0].file_offset, 0x420);
    assert_eq!(text_res.matches[0].rva.as_deref(), Some("0x00001020"));
    assert_eq!(
        text_res.matches[0].va.as_deref(),
        Some("0x0000000140001020")
    );
    assert_eq!(text_res.matches[0].section_name.as_deref(), Some(".text"));

    assert_eq!(text_res.matches[1].file_offset, 0x484);
    assert_eq!(text_res.matches[1].rva.as_deref(), Some("0x00001084"));
    assert_eq!(
        text_res.matches[1].va.as_deref(),
        Some("0x0000000140001084")
    );
    assert_eq!(text_res.matches[1].section_name.as_deref(), Some(".text"));

    let mz_res = &report.pattern_matches[1];
    assert!(mz_res.match_count >= 1);
    assert_eq!(mz_res.matches[0].file_offset, 0);
    assert_eq!(mz_res.matches[0].rva, None);
    assert_eq!(mz_res.matches[0].va, None);
    assert_eq!(mz_res.matches[0].section_name, None);

    // Direct standalone entrypoint scan_file_patterns must return identical matches
    let direct = pe::scan_file_patterns(&exe_path, &patterns).unwrap();
    assert_eq!(direct, report.pattern_matches);
}

#[test]
fn directory_audit_mixed_arch_asi_proxy_pdb_and_profile_aggregation() {
    let tmp = TempDir::new().unwrap();
    let scripts_dir = tmp.path().join("scripts");
    std::fs::create_dir_all(&scripts_dir).unwrap();

    let pdb_path = tmp.path().join("game.pdb");
    std::fs::write(&pdb_path, b"fake pdb").unwrap();
    let pdb_str = pdb_path.display().to_string();

    // 1. x86 EXE without LAA, with existing PDB, D3D9 + DSound + proxy dinput8.dll
    let game_exe = build_rich_pe(&SyntheticPeSpec {
        is_64: false,
        large_address_aware: false,
        imports: vec![
            ("d3d9.dll", vec!["Direct3DCreate9"]),
            ("dinput8.dll", vec!["DirectInput8Create"]),
            ("missing_game_dep.dll", vec!["Init"]),
        ],
        codeview: Some(CodeViewSpec::Rsds {
            guid_bytes: [1u8; 16],
            age: 1,
            pdb_path: &pdb_str,
        }),
        ..Default::default()
    });
    std::fs::write(tmp.path().join("game.exe"), &game_exe).unwrap();

    // 2. Local x86 proxy dinput8.dll
    let proxy = build_rich_pe(&SyntheticPeSpec {
        is_64: false,
        is_dll: true,
        dll_export_name: Some("dinput8.dll"),
        exports: plain_exports(&["DirectInput8Create"]),
        ..Default::default()
    });
    std::fs::write(tmp.path().join("dinput8.dll"), &proxy).unwrap();

    // 3. Accidental x64 helper DLL in same folder -> triggers mixed_arch_warning!
    let x64_helper = build_rich_pe(&SyntheticPeSpec {
        is_64: true,
        is_dll: true,
        codeview: Some(CodeViewSpec::Rsds {
            guid_bytes: [2u8; 16],
            age: 2,
            pdb_path: r"Z:\missing\helper.pdb",
        }),
        imports: vec![("xinput1_4.dll", vec!["XInputGetState"])],
        ..Default::default()
    });
    std::fs::write(tmp.path().join("helper64.dll"), &x64_helper).unwrap();

    // 4. ARM64 dummy DLL to verify ARM64 counter too
    let arm64_mod = build_rich_pe(&SyntheticPeSpec {
        machine: IMAGE_FILE_MACHINE_ARM64,
        is_64: true,
        is_dll: true,
        ..Default::default()
    });
    std::fs::write(tmp.path().join("arm_plugin.dll"), &arm64_mod).unwrap();

    // 5. x86 .asi widescreen mod in scripts/ subfolder (tests recursive=true + ASI discovery + profile aggregation)
    let asi_mod = build_rich_pe(&SyntheticPeSpec {
        is_64: false,
        is_dll: true,
        imports: vec![("binkw32.dll", vec!["_BinkOpen@8"])],
        ..Default::default()
    });
    std::fs::write(scripts_dir.join("widescreen_fix.asi"), &asi_mod).unwrap();

    // Non-recursive audit skips scripts/widescreen_fix.asi
    let non_rec = pe::inspect_directory(&DirAuditOptions {
        dir: tmp.path().to_path_buf(),
        recursive: false,
        max_files: 64,
        extra_search_dirs: Vec::new(),
    })
    .unwrap();
    assert_eq!(non_rec.total_files_scanned, 4);
    assert!(non_rec.asi_plugins.is_empty());

    // Recursive audit finds all 5 binaries including scripts/widescreen_fix.asi
    let rec = pe::inspect_directory(&DirAuditOptions {
        dir: tmp.path().to_path_buf(),
        recursive: true,
        max_files: 64,
        extra_search_dirs: Vec::new(),
    })
    .unwrap();
    assert_eq!(rec.total_files_scanned, 5);
    assert_eq!(rec.pe_files_count, 5);
    assert!(!rec.truncated);
    assert_eq!(rec.arch_counts.x86, 3);
    assert_eq!(rec.arch_counts.x64, 1);
    assert_eq!(rec.arch_counts.arm64, 1);
    assert!(rec.mixed_arch_warning.is_some());
    assert_eq!(rec.asi_plugins.len(), 1);
    assert!(rec.asi_plugins[0].ends_with("widescreen_fix.asi"));
    assert_eq!(rec.laa_missing_32bit_exes, vec!["game.exe"]);
    assert_eq!(rec.pdb_summary.with_pdb_info, 2);
    assert_eq!(rec.pdb_summary.pdb_found_on_disk, 1);
    assert_eq!(rec.pdb_summary.pdb_missing_on_disk, 1);
    assert!(
        rec.proxy_dll_overrides
            .iter()
            .any(|a| a.code == "PROXY_DLL_OVERRIDE" && a.dll_name == "dinput8.dll")
    );
    assert!(
        rec.missing_dependencies
            .iter()
            .any(|a| a.code == "MISSING_DLL" && a.dll_name == "missing_game_dep.dll")
    );
    let agg_gp = rec.game_profile.expect("aggregated GameProfile");
    assert!(agg_gp.graphics_apis.contains(&"D3D9".to_string()));
    assert!(agg_gp.input_apis.contains(&"DirectInput".to_string()));
    assert!(agg_gp.input_apis.contains(&"XInput".to_string()));
    assert!(agg_gp.audio_apis.contains(&"Bink".to_string()));
    assert!(agg_gp.runtimes.contains(&"Bink".to_string()));

    // Bounded max_files truncation check
    let capped = pe::inspect_directory(&DirAuditOptions {
        dir: tmp.path().to_path_buf(),
        recursive: true,
        max_files: 2,
        extra_search_dirs: Vec::new(),
    })
    .unwrap();
    assert_eq!(capped.total_files_scanned, 2);
    assert!(capped.truncated);
}

#[test]
fn global_dll_cache_hit_consistency_and_same_size_mtime_invalidation() {
    let tmp = TempDir::new().unwrap();

    // Export names of identical length ("ExportAlpha" vs "ExportBravo" = 11 chars) so both DLLs
    // have the EXACT SAME file size on disk — proving mtime alone invalidates the global cache!
    let dll_v1 = build_rich_pe(&SyntheticPeSpec {
        is_64: true,
        is_dll: true,
        dll_export_name: Some("cache_dep.dll"),
        exports: plain_exports(&["ExportAlpha"]),
        ..Default::default()
    });
    let dll_v2 = build_rich_pe(&SyntheticPeSpec {
        is_64: true,
        is_dll: true,
        dll_export_name: Some("cache_dep.dll"),
        exports: plain_exports(&["ExportBravo"]),
        ..Default::default()
    });
    assert_eq!(
        dll_v1.len(),
        dll_v2.len(),
        "test requires identical file sizes to isolate mtime invalidation"
    );

    let dep_path = tmp.path().join("cache_dep.dll");
    std::fs::write(&dep_path, &dll_v1).unwrap();

    let app = build_rich_pe(&SyntheticPeSpec {
        is_64: true,
        imports: vec![("cache_dep.dll", vec!["ExportAlpha", "ExportBravo"])],
        ..Default::default()
    });
    let app_path = tmp.path().join("cache_app.exe");
    std::fs::write(&app_path, &app).unwrap();

    let opts = BinaryInspectOptions {
        path: app_path,
        resolve_imports: true,
        ..Default::default()
    };

    // First inspection: cache miss -> parses v1 (ExportBravo missing)
    let r1 = pe::inspect_binary(&opts).unwrap();
    let m1 = r1
        .anomalies
        .iter()
        .find(|a| a.code == "MISSING_EXPORT" && a.dll_name == "cache_dep.dll")
        .expect("v1 missing ExportBravo");
    assert_eq!(m1.missing_symbols, vec!["ExportBravo"]);

    // Second inspection: guaranteed cache hit with identical result
    let stats_before_hit = pe::dll_cache_stats();
    let r2 = pe::inspect_binary(&opts).unwrap();
    let stats_after_hit = pe::dll_cache_stats();
    assert!(
        stats_after_hit.hits > stats_before_hit.hits,
        "expected global DLL cache hit increment: before={stats_before_hit:?}, after={stats_after_hit:?}"
    );
    let m2 = r2
        .anomalies
        .iter()
        .find(|a| a.code == "MISSING_EXPORT" && a.dll_name == "cache_dep.dll")
        .expect("cached v1 missing ExportBravo");
    assert_eq!(m2.missing_symbols, vec!["ExportBravo"]);

    // Overwrite with SAME-SIZE v2 and explicitly bump mtime by +10s
    std::fs::write(&dep_path, &dll_v2).unwrap();
    let f = OpenOptions::new().write(true).open(&dep_path).unwrap();
    f.set_modified(SystemTime::now() + Duration::from_secs(10))
        .unwrap();
    drop(f);

    // Third inspection: cache key mtime changed -> re-parses v2 -> now ExportAlpha is missing!
    let r3 = pe::inspect_binary(&opts).unwrap();
    let m3 = r3
        .anomalies
        .iter()
        .find(|a| a.code == "MISSING_EXPORT" && a.dll_name == "cache_dep.dll")
        .expect("v2 missing ExportAlpha");
    assert_eq!(
        m3.missing_symbols,
        vec!["ExportAlpha"],
        "cache failed to invalidate on same-size mtime change!"
    );
}

#[test]
fn malformed_and_truncated_tables_fuzz_resilience_zero_panics() {
    let tmp = TempDir::new().unwrap();

    // Base PE with populated directories to mutate/truncate aggressively
    let base = build_rich_pe(&SyntheticPeSpec {
        is_64: true,
        is_dll: true,
        dll_export_name: Some("fuzz.dll"),
        exports: plain_exports(&["Fn1"]),
        imports: vec![("kernel32.dll", vec!["ExitProcess"])],
        delay_imports: vec![DelayImportSpec {
            dll_name: "user32.dll",
            funcs: &["MessageBoxW"],
            ordinals: &[],
            use_v1_va: false,
        }],
        codeview: Some(CodeViewSpec::Rsds {
            guid_bytes: [0xAB; 16],
            age: 1,
            pdb_path: "fuzz.pdb",
        }),
        manifest_xml: Some("<assembly><dpiAwareness>PerMonitorV2</dpiAwareness></assembly>"),
        ..Default::default()
    });

    // 1. Prefix truncations across headers, data dirs, and section tables
    let mut probe_path = tmp.path().join("fuzz_trunc.bin");
    for &cut in &[0usize, 1, 2, 63, 64, 0x80, 0x84, 0x100, 0x160, 0x200, 0x400, 0x620] {
        let len = cut.min(base.len());
        std::fs::write(&probe_path, &base[..len]).unwrap();
        let rep = pe::inspect_binary_ex(&BinaryInspectOptionsEx {
            path: probe_path.clone(),
            resolve_imports: true,
            scan_patterns: vec!["4D 5A ?? ??".to_string()],
            ..Default::default()
        })
        .expect("truncated file must never error or panic");
        assert_eq!(rep.size_bytes, len as u64);
    }

    // 2. Cyclic RT_MANIFEST resource directory (L1 points to itself, huge counts, huge manifest size)
    let mut cyclic = base.clone();
    let opt = 0x80 + 4 + 20;
    let dd_off = opt + 112;
    // Point DataDirectory[2] (Resource), [6] (Debug), and [13] (DelayLoad) to pathological sizes & RVAs
    for idx in [0usize, 1, 2, 6, 13] {
        let o = dd_off + idx * 8;
        cyclic[o..o + 4].copy_from_slice(&0x2000u32.to_le_bytes()); // .rdata RVA
        cyclic[o + 4..o + 8].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    }
    // Corrupt `.rdata` start with self-referencing resource directory (0x8000_0000 -> offset 0)
    let rdata_off = 0x600usize;
    if rdata_off + 32 <= cyclic.len() {
        cyclic[rdata_off + 12..rdata_off + 14].copy_from_slice(&0xFFFFu16.to_le_bytes());
        cyclic[rdata_off + 14..rdata_off + 16].copy_from_slice(&0xFFFFu16.to_le_bytes());
        cyclic[rdata_off + 16..rdata_off + 20].copy_from_slice(&24u32.to_le_bytes());
        cyclic[rdata_off + 20..rdata_off + 24].copy_from_slice(&0x8000_0000u32.to_le_bytes());
    }
    probe_path = tmp.path().join("fuzz_cyclic.exe");
    std::fs::write(&probe_path, &cyclic).unwrap();
    let rep_cyc = pe::inspect_binary(&BinaryInspectOptions {
        path: probe_path,
        resolve_imports: true,
        ..Default::default()
    })
    .unwrap();
    assert!(rep_cyc.is_pe);

    // 3. Deterministic pseudo-random byte corruption over the PE (32 mutated variants)
    let mut rng: u64 = 0xDEAD_BEEF_CAFE_BABE;
    for iter in 0..32usize {
        let mut mutated = base.clone();
        for _ in 0..24 {
            rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let idx = (rng as usize) % mutated.len();
            mutated[idx] = (rng >> 32) as u8;
        }
        // Keep MZ + PE\0\0 intact on half the variants so inner table parsers get exercised
        if iter % 2 == 0 {
            mutated[0..2].copy_from_slice(b"MZ");
            mutated[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
            mutated[0x80..0x84].copy_from_slice(b"PE\0\0");
        }
        let mut_path = tmp.path().join(format!("fuzz_rand_{iter}.bin"));
        std::fs::write(&mut_path, &mutated).unwrap();
        let _ = pe::inspect_binary_ex(&BinaryInspectOptionsEx {
            path: mut_path,
            resolve_imports: true,
            scan_patterns: vec!["?? 5A ??".to_string()],
            ..Default::default()
        })
        .expect("mutated PE must never panic");
    }
}

#[test]
fn real_windows_system_binaries_pdb_compat_and_manifest() {
    let k32 = PathBuf::from(r"C:\Windows\System32\kernel32.dll");
    let rep_k32 = pe::inspect_binary(&BinaryInspectOptions {
        path: k32,
        resolve_imports: true,
        ..Default::default()
    })
    .unwrap();
    let pe_k32 = rep_k32.pe.expect("kernel32 PE");
    assert!(pe_k32.compat_flags.is_dll);
    assert!(pe_k32.compat_flags.aslr);
    assert!(pe_k32.compat_flags.dep_nx);
    assert!(pe_k32.compat_flags.high_entropy_va);
    let pdb = pe_k32.pdb_info.expect("kernel32.dll CodeView RSDS PDB");
    assert_eq!(pdb.format, "RSDS");
    assert_eq!(pdb.guid.len(), 36);
    assert!(
        pdb.pdb_path.to_ascii_lowercase().contains("kernel32"),
        "pdb_path={}",
        pdb.pdb_path
    );
    assert!(
        !rep_k32
            .anomalies
            .iter()
            .any(|a| a.code == "MISSING_LAA_32BIT" || a.code == "PROXY_SELF_FORWARD_LOOP")
    );

    let notepad = PathBuf::from(r"C:\Windows\System32\notepad.exe");
    if notepad.is_file() {
        let rep_np = pe::inspect_binary(&BinaryInspectOptions {
            path: notepad,
            resolve_imports: true,
            ..Default::default()
        })
        .unwrap();
        let pe_np = rep_np.pe.expect("notepad PE");
        assert!(!pe_np.compat_flags.is_dll);
        assert!(pe_np.compat_flags.aslr);
        assert!(pe_np.compat_flags.dep_nx);
        if let Some(ref man) = pe_np.manifest {
            assert!(
                man.dpi_awareness.is_some() || man.requested_execution_level.is_some(),
                "expected parsed manifest fields on notepad.exe: {man:?}"
            );
        }
    }
}
