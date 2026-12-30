//! PE32+ / COFF x86_64 reversible differential binary splicer.

use std::collections::BTreeMap;

use xqua_cas::hash::{hash, hex_encode};

use super::{
    BaselineIndex, BaselineMeta, ChangedFunc, ParsedFunc, ParsedLeafObj, ParsedReloc, SpliceAction,
    SpliceOutput, SymSlot, align_up, read_cstr, read_i32_le, read_u16_le, read_u32_le, read_u64_le,
};

const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_SYM_CLASS_EXTERNAL: u8 = 2;
const IMAGE_SYM_CLASS_STATIC: u8 = 3;

const IMAGE_REL_AMD64_ADDR32NB: u16 = 3;
const IMAGE_REL_AMD64_REL32: u16 = 4;
const IMAGE_REL_AMD64_REL32_5: u16 = 9;

struct CoffSec {
    name: String,
    vsize: u32,
    vaddr: u32,
    raw_size: u32,
    raw_ptr: u32,
    reloc_ptr: u32,
    n_relocs: u16,
}

pub(crate) fn parse_leaf(
    obj_id: &str,
    blake3: &str,
    bytes: &[u8],
) -> std::result::Result<ParsedLeafObj, String> {
    if bytes.len() < 20 {
        return Err("coff_too_short".into());
    }
    let machine = read_u16_le(bytes, 0).ok_or("coff_machine")?;
    if machine != IMAGE_FILE_MACHINE_AMD64 {
        return Err(format!("unsupported_coff_arch:{machine:#x}"));
    }
    let n_sections = read_u16_le(bytes, 2).ok_or("coff_nsecs")? as usize;
    let sym_ptr = read_u32_le(bytes, 8).ok_or("coff_symptr")? as usize;
    let n_syms = read_u32_le(bytes, 12).ok_or("coff_nsyms")? as usize;
    let opt_hdr_sz = read_u16_le(bytes, 16).ok_or("coff_opt")? as usize;

    let strtab_off = sym_ptr + n_syms * 18;
    let strtab = bytes.get(strtab_off..).unwrap_or(&[]);

    let mut secs = Vec::with_capacity(n_sections);
    let mut sec_off = 20 + opt_hdr_sz;
    for _ in 0..n_sections {
        if sec_off + 40 > bytes.len() {
            return Err("coff_sec_oob".into());
        }
        let name = read_coff_sec_name(&bytes[sec_off..sec_off + 8], strtab);
        secs.push(CoffSec {
            name,
            vsize: read_u32_le(bytes, sec_off + 8).ok_or("vsize")?,
            vaddr: read_u32_le(bytes, sec_off + 12).ok_or("vaddr")?,
            raw_size: read_u32_le(bytes, sec_off + 16).ok_or("raw_sz")?,
            raw_ptr: read_u32_le(bytes, sec_off + 20).ok_or("raw_ptr")?,
            reloc_ptr: read_u32_le(bytes, sec_off + 24).ok_or("rel_ptr")?,
            n_relocs: read_u16_le(bytes, sec_off + 32).ok_or("n_rel")?,
        });
        sec_off += 40;
    }

    let mut sym_names = vec![String::new(); n_syms];
    let mut sym_secs = vec![0i16; n_syms];
    let mut sym_vals = vec![0u32; n_syms];
    let mut sym_types = vec![0u16; n_syms];
    let mut sym_classes = vec![0u8; n_syms];
    let mut idx = 0usize;
    while idx < n_syms {
        let base = sym_ptr + idx * 18;
        if base + 18 > bytes.len() {
            break;
        }
        let name = if read_u32_le(bytes, base) == Some(0) {
            let off = read_u32_le(bytes, base + 4).unwrap_or(0) as usize;
            read_cstr(strtab, off)
        } else {
            read_cstr(&bytes[base..base + 8], 0)
        };
        let n_aux = bytes[base + 17] as usize;
        sym_names[idx] = name;
        sym_vals[idx] = read_u32_le(bytes, base + 8).unwrap_or(0);
        sym_secs[idx] = read_u16_le(bytes, base + 12).unwrap_or(0) as i16;
        sym_types[idx] = read_u16_le(bytes, base + 14).unwrap_or(0);
        sym_classes[idx] = bytes[base + 16];
        idx += 1 + n_aux;
    }

    let mut rodata_blobs = BTreeMap::new();
    let mut rodata_hashes = BTreeMap::new();
    let mut data_parts = Vec::new();
    let mut functions = Vec::new();
    let mut non_text_rodata_refs = false;

    for (sec_idx, sec) in secs.iter().enumerate() {
        let sec_num = (sec_idx + 1) as i16;
        if sec.name.starts_with(".rdata") {
            let slice = bytes
                .get(sec.raw_ptr as usize..sec.raw_ptr as usize + sec.raw_size as usize)
                .unwrap_or(&[]);
            rodata_hashes.insert(
                sec.name.clone(),
                hex_encode(&hash("xqua/pe-rodata/v1", &[slice])),
            );
            rodata_blobs.insert(sec.name.clone(), slice.to_vec());
        } else if sec.name.starts_with(".data")
            || sec.name.starts_with(".bss")
            || sec.name.starts_with(".tls")
            || sec.name.starts_with(".CRT")
        {
            data_parts.extend_from_slice(sec.name.as_bytes());
            data_parts.extend_from_slice(&sec.raw_size.max(sec.vsize).to_le_bytes());
            if sec.raw_ptr != 0 && sec.raw_size > 0 {
                let slice = bytes
                    .get(sec.raw_ptr as usize..sec.raw_ptr as usize + sec.raw_size as usize)
                    .unwrap_or(&[]);
                data_parts.extend_from_slice(slice);
            }
        } else if sec.name.starts_with(".text") {
            let mut relocs = Vec::with_capacity(sec.n_relocs as usize);
            for r in 0..sec.n_relocs as usize {
                let base = sec.reloc_ptr as usize + r * 10;
                if base + 10 > bytes.len() {
                    break;
                }
                let r_va = read_u32_le(bytes, base).unwrap_or(0) as u64;
                let sym_idx = read_u32_le(bytes, base + 4).unwrap_or(0) as usize;
                let r_type = read_u16_le(bytes, base + 8).unwrap_or(0) as u32;
                relocs.push(ParsedReloc {
                    offset: r_va,
                    kind: r_type,
                    addend: 0,
                    target_name: sym_names.get(sym_idx).cloned().unwrap_or_default(),
                    target_local: sym_classes.get(sym_idx).copied() == Some(IMAGE_SYM_CLASS_STATIC),
                    target_section_data: None,
                });
            }
            let mut sec_funcs: Vec<(usize, u32)> = (0..n_syms)
                .filter(|&s| {
                    sym_secs[s] == sec_num && sym_types[s] == 0x20 && !sym_names[s].is_empty()
                })
                .map(|s| (s, sym_vals[s]))
                .collect();
            sec_funcs.sort_by_key(|&(_, v)| v);
            for (f_idx, &(s, start_u32)) in sec_funcs.iter().enumerate() {
                let start = start_u32 as usize;
                let end = sec_funcs[f_idx + 1..]
                    .iter()
                    .find(|&&(_, v)| v > start_u32)
                    .map(|&(_, v)| v as usize)
                    .unwrap_or(sec.raw_size as usize)
                    .min(sec.raw_size as usize);
                if end <= start {
                    continue;
                }
                let code = bytes
                    .get(sec.raw_ptr as usize + start..sec.raw_ptr as usize + end)
                    .unwrap_or(&[]);
                if code.is_empty() {
                    continue;
                }
                let fn_relocs: Vec<ParsedReloc> = relocs
                    .iter()
                    .filter(|r| r.offset >= start as u64 && r.offset < end as u64)
                    .map(|r| ParsedReloc {
                        offset: r.offset - start as u64,
                        kind: r.kind,
                        addend: 0,
                        target_name: r.target_name.clone(),
                        target_local: r.target_local,
                        target_section_data: None,
                    })
                    .collect();
                let reloc_digest: Vec<u8> = fn_relocs
                    .iter()
                    .flat_map(|r| {
                        let ro_bytes = rodata_blobs
                            .get(&r.target_name)
                            .map(Vec::as_slice)
                            .unwrap_or(&[]);
                        [
                            r.offset.to_le_bytes().as_slice(),
                            r.kind.to_le_bytes().as_slice(),
                            r.target_name.as_bytes(),
                            ro_bytes,
                        ]
                        .concat()
                    })
                    .collect();
                let content_hash = hex_encode(&hash("xqua/pe-fn/v1", &[code, &reloc_digest]));
                functions.push(ParsedFunc {
                    name: sym_names[s].clone(),
                    global: sym_classes[s] == IMAGE_SYM_CLASS_EXTERNAL,
                    code: code.to_vec(),
                    relocs: fn_relocs,
                    content_hash,
                    has_lsda: false,
                    eh_frame: None,
                });
            }
        } else if sec.n_relocs > 0 {
            for r in 0..sec.n_relocs as usize {
                let base = sec.reloc_ptr as usize + r * 10;
                if base + 10 > bytes.len() {
                    break;
                }
                let sym_idx = read_u32_le(bytes, base + 4).unwrap_or(0) as usize;
                let tname = sym_names.get(sym_idx).map(String::as_str).unwrap_or("");
                if tname.starts_with(".rdata") {
                    non_text_rodata_refs = true;
                }
            }
        }
    }

    Ok(ParsedLeafObj {
        obj_id: obj_id.to_string(),
        blake3: blake3.to_string(),
        functions,
        rodata_blobs,
        rodata_hashes,
        non_text_rodata_refs,
        data_hash: hex_encode(&hash("xqua/pe-data/v1", &[&data_parts])),
        has_unsupported_sections: None,
    })
}

fn read_coff_sec_name(raw: &[u8], strtab: &[u8]) -> String {
    let s = read_cstr(raw, 0);
    if let Some(off_str) = s.strip_prefix('/')
        && let Ok(off) = off_str.parse::<usize>()
    {
        return read_cstr(strtab, off);
    }
    s
}

pub(crate) fn index_baseline(
    bin_bytes: &[u8],
    map_bytes: Option<&[u8]>,
    leaves: &[ParsedLeafObj],
) -> std::result::Result<BaselineIndex, String> {
    if bin_bytes.len() < 64 || &bin_bytes[0..2] != b"MZ" {
        return Err("not_pe".into());
    }
    let pe_off = read_u32_le(bin_bytes, 0x3c).ok_or("pe_off")? as usize;
    if bin_bytes.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return Err("pe_sig".into());
    }
    let machine = read_u16_le(bin_bytes, pe_off + 4).ok_or("pe_machine")?;
    if machine != IMAGE_FILE_MACHINE_AMD64 {
        return Err(format!("unsupported_pe_arch:{machine:#x}"));
    }
    let n_sections = read_u16_le(bin_bytes, pe_off + 6).ok_or("pe_nsecs")? as usize;
    let opt_sz = read_u16_le(bin_bytes, pe_off + 20).ok_or("pe_optsz")? as usize;
    let opt_off = pe_off + 24;
    if opt_sz < 112 {
        return Err("pe_opt_short".into());
    }
    // Fail closed on Authenticode-signed PE binaries (`DataDirectory[4]` = SECURITY).
    let sec_dir_size = read_u32_le(bin_bytes, opt_off + 112 + 4 * 8 + 4).unwrap_or(0);
    if sec_dir_size != 0 {
        return Err("pe_signed_binary".into());
    }
    let image_base = read_u64_le(bin_bytes, opt_off + 24).ok_or("pe_imgbase")?;

    let mut secs = Vec::with_capacity(n_sections);
    let mut sec_off = opt_off + opt_sz;
    for _ in 0..n_sections {
        if sec_off + 40 > bin_bytes.len() {
            return Err("pe_sec_oob".into());
        }
        secs.push(CoffSec {
            name: read_cstr(&bin_bytes[sec_off..sec_off + 8], 0),
            vsize: read_u32_le(bin_bytes, sec_off + 8).ok_or("pe_vsize")?,
            vaddr: read_u32_le(bin_bytes, sec_off + 12).ok_or("pe_vaddr")?,
            raw_size: read_u32_le(bin_bytes, sec_off + 16).ok_or("pe_rawsz")?,
            raw_ptr: read_u32_le(bin_bytes, sec_off + 20).ok_or("pe_rawptr")?,
            reloc_ptr: 0,
            n_relocs: 0,
        });
        sec_off += 40;
    }

    let mut all_defined_addrs = BTreeMap::new();
    if let Some(map_bytes) = map_bytes {
        let map_text = String::from_utf8_lossy(map_bytes);
        all_defined_addrs = parse_msvc_map(&map_text, image_base);
    }

    let mut sorted_addrs: Vec<(u64, String)> = all_defined_addrs
        .iter()
        .map(|(n, &a)| (a, n.clone()))
        .collect();
    sorted_addrs.sort_by_key(|(a, _)| *a);

    let mut global_syms = BTreeMap::new();
    for leaf in leaves {
        for func in &leaf.functions {
            if !func.global {
                continue;
            }
            if let Some(&vaddr) = all_defined_addrs.get(&func.name)
                && let Some(file_off) = rva_to_fileoff(&secs, vaddr.saturating_sub(image_base))
            {
                let next_addr = sorted_addrs
                    .iter()
                    .find(|(a, _)| *a > vaddr)
                    .map(|(a, _)| *a)
                    .unwrap_or(vaddr + func.code.len() as u64);
                let size = next_addr.saturating_sub(vaddr).min(64 * 1024);
                global_syms.insert(
                    func.name.clone(),
                    SymSlot {
                        obj_id: leaf.obj_id.clone(),
                        name: func.name.clone(),
                        global: true,
                        vaddr,
                        file_off,
                        size,
                        content_hash: func.content_hash.clone(),
                        has_lsda: false,
                        gc_stripped: false,
                    },
                );
            } else {
                global_syms.insert(
                    func.name.clone(),
                    SymSlot {
                        obj_id: leaf.obj_id.clone(),
                        name: func.name.clone(),
                        global: true,
                        vaddr: 0,
                        file_off: 0,
                        size: 0,
                        content_hash: func.content_hash.clone(),
                        has_lsda: false,
                        gc_stripped: true,
                    },
                );
            }
        }
    }

    Ok(BaselineIndex {
        global_syms,
        local_syms: BTreeMap::new(),
        all_defined_addrs,
        plt_addrs: BTreeMap::new(),
    })
}

pub(crate) fn parse_msvc_map(text: &str, _image_base: u64) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    let mut ambiguous = std::collections::BTreeSet::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3
            && parts[0].contains(':')
            && let Ok(addr) = u64::from_str_radix(parts[2].trim_start_matches("0x"), 16)
        {
            let name = parts[1];
            if ambiguous.contains(name) {
                continue;
            }
            if out.contains_key(name) {
                out.remove(name);
                ambiguous.insert(name.to_string());
            } else {
                out.insert(name.to_string(), addr);
            }
        }
    }
    out
}

fn rva_to_fileoff(secs: &[CoffSec], rva: u64) -> Option<u64> {
    for sec in secs {
        let span = sec.vsize.max(sec.raw_size) as u64;
        if rva >= sec.vaddr as u64 && rva < sec.vaddr as u64 + span {
            return Some(sec.raw_ptr as u64 + (rva - sec.vaddr as u64));
        }
    }
    None
}

pub(crate) fn splice(
    meta: &BaselineMeta,
    base_bytes: &[u8],
    changed: &[ChangedFunc],
    _new_rodata: &BTreeMap<(String, String), Vec<u8>>,
) -> std::result::Result<SpliceOutput, String> {
    let pe_off = read_u32_le(base_bytes, 0x3c).ok_or("pe_off")? as usize;
    let image_base = read_u64_le(base_bytes, pe_off + 24 + 24).ok_or("pe_imgbase")?;
    let mut bytes = base_bytes.to_vec();
    let all_fit_inplace = changed
        .iter()
        .all(|c| c.func.code.len() as u64 <= c.slot.size);
    if all_fit_inplace {
        for c in changed {
            let mut patched = c.func.code.clone();
            apply_pe_relocs(&mut patched, c.slot.vaddr, image_base, &c.func.relocs, meta)?;
            let off = c.slot.file_off as usize;
            let slot_sz = c.slot.size as usize;
            if off + slot_sz > bytes.len() || patched.len() > slot_sz {
                return Err("pe_slot_oob".into());
            }
            bytes[off..off + patched.len()].copy_from_slice(&patched);
            bytes[off + patched.len()..off + slot_sz].fill(0x90);
        }
        return Ok(SpliceOutput {
            bytes,
            action: SpliceAction::SplicedInplace,
        });
    }
    let _ = align_up;
    Err("pe_needs_full_link".into())
}

fn apply_pe_relocs(
    code: &mut [u8],
    fn_vaddr: u64,
    image_base: u64,
    relocs: &[ParsedReloc],
    meta: &BaselineMeta,
) -> std::result::Result<(), String> {
    for r in relocs {
        if r.target_name.starts_with(".rdata") {
            return Err(format!("pe_rodata_reloc_unsupported:{}", r.target_name));
        }
        let target_addr = *meta
            .all_defined_addrs
            .get(&r.target_name)
            .ok_or_else(|| format!("pe_unresolved_reloc:{}", r.target_name))?;
        let off = r.offset as usize;
        let implicit = read_i32_le(code, off).ok_or("pe_reloc_oob")? as i64;
        let kind = r.kind as u16;
        match kind {
            IMAGE_REL_AMD64_ADDR32NB => {
                let rva = (target_addr as i64 - image_base as i64) + implicit;
                let val = i32::try_from(rva).map_err(|_| "pe_addr32nb_overflow")?;
                code[off..off + 4].copy_from_slice(&val.to_le_bytes());
            }
            IMAGE_REL_AMD64_REL32..=IMAGE_REL_AMD64_REL32_5 => {
                let extra = (kind - IMAGE_REL_AMD64_REL32) as i64;
                let p = (fn_vaddr + r.offset) as i64 + 4 + extra;
                let rel = (target_addr as i64 - p) + implicit;
                let val = i32::try_from(rel).map_err(|_| "pe_rel32_overflow")?;
                code[off..off + 4].copy_from_slice(&val.to_le_bytes());
            }
            other => return Err(format!("unsupported_pe_reloc:{other}")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_msvc_map_lines() {
        let map = " 0001:00000100       main                       0000000140001100 f   app.obj\n";
        let syms = parse_msvc_map(map, 0x1_4000_0000);
        assert_eq!(syms.get("main"), Some(&0x1_4000_1100));
    }
}
