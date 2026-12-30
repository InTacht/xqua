//! Mach-O ARM64 reversible differential binary splicer + pure-Rust ad-hoc `LC_CODE_SIGNATURE`.

use std::collections::BTreeMap;

use xqua_bridge::sha256;
use xqua_cas::hash::{hash, hex_encode};

use super::{
    BaselineIndex, BaselineMeta, ChangedFunc, ParsedFunc, ParsedLeafObj, ParsedReloc, SpliceAction,
    SpliceOutput, SymSlot, align_up, read_cstr, read_u32_le, read_u64_le,
};

const MH_MAGIC_64: u32 = 0xFEED_FACF;
const CPU_TYPE_ARM64: u32 = 0x0100_000C;
const LC_SYMTAB: u32 = 0x2;
const LC_DYSYMTAB: u32 = 0xB;
const LC_SEGMENT_64: u32 = 0x19;
const LC_CODE_SIGNATURE: u32 = 0x1D;
const LC_FUNCTION_STARTS: u32 = 0x26;
const LC_DATA_IN_CODE: u32 = 0x29;
const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;

const ARM64_RELOC_BRANCH26: u32 = 2;
const ARM64_RELOC_PAGE21: u32 = 3;
const ARM64_RELOC_PAGEOFF12: u32 = 4;
const ARM64_RELOC_ADDEND: u32 = 10;

const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xFADE_0CC0;
const CSMAGIC_CODEDIRECTORY: u32 = 0xFADE_0C02;
const CSSLOT_SIGNATURES: u32 = 0x10000;

struct MachoSeg {
    vmaddr: u64,
    fileoff: u64,
    filesize: u64,
}

struct ParsedMacho {
    segs: Vec<MachoSeg>,
    secs: Vec<MachoSec>,
    syms: Vec<MachoSym>,
}

struct MachoSec {
    segname: String,
    sectname: String,
    addr: u64,
    size: u64,
    offset: u32,
    reloff: u32,
    nreloc: u32,
}

struct MachoSym {
    name: String,
    n_type: u8,
    n_sect: u8,
    n_value: u64,
}

fn parse_macho64(bytes: &[u8]) -> std::result::Result<ParsedMacho, String> {
    if bytes.len() < 32 || read_u32_le(bytes, 0) != Some(MH_MAGIC_64) {
        return Err("not_macho64".into());
    }
    let cputype = read_u32_le(bytes, 4).ok_or("macho_cpu")?;
    if cputype != CPU_TYPE_ARM64 {
        return Err(format!("unsupported_macho_cpu:{cputype:#x}"));
    }
    let ncmds = read_u32_le(bytes, 16).ok_or("macho_ncmds")?;
    let _sizeofcmds = read_u32_le(bytes, 20).ok_or("macho_sizeofcmds")?;
    let mut off = 32usize;
    let mut segs = Vec::new();
    let mut secs = Vec::new();
    let mut symtab_cmd: Option<(u32, u32, u32, u32)> = None;

    for _ in 0..ncmds {
        let cmd = read_u32_le(bytes, off).ok_or("lc_cmd")?;
        let cmdsize = read_u32_le(bytes, off + 4).ok_or("lc_size")? as usize;
        if cmdsize < 8 || off + cmdsize > bytes.len() {
            return Err("lc_oob".into());
        }
        if cmd == LC_SEGMENT_64 && cmdsize >= 72 {
            let vmaddr = read_u64_le(bytes, off + 24).ok_or("seg_vmaddr")?;
            let fileoff = read_u64_le(bytes, off + 40).ok_or("seg_fileoff")?;
            let filesize = read_u64_le(bytes, off + 48).ok_or("seg_filesize")?;
            let nsects = read_u32_le(bytes, off + 64).ok_or("seg_nsects")? as usize;
            segs.push(MachoSeg {
                vmaddr,
                fileoff,
                filesize,
            });
            let mut sec_off = off + 72;
            for _ in 0..nsects {
                if sec_off + 80 > off + cmdsize {
                    return Err("sec_oob".into());
                }
                secs.push(MachoSec {
                    sectname: read_cstr(&bytes[sec_off..sec_off + 16], 0),
                    segname: read_cstr(&bytes[sec_off + 16..sec_off + 32], 0),
                    addr: read_u64_le(bytes, sec_off + 32).ok_or("sec_addr")?,
                    size: read_u64_le(bytes, sec_off + 40).ok_or("sec_size")?,
                    offset: read_u32_le(bytes, sec_off + 48).ok_or("sec_off")?,
                    reloff: read_u32_le(bytes, sec_off + 56).ok_or("sec_reloff")?,
                    nreloc: read_u32_le(bytes, sec_off + 60).ok_or("sec_nreloc")?,
                });
                sec_off += 80;
            }
        } else if cmd == LC_SYMTAB && cmdsize >= 24 {
            symtab_cmd = Some((
                read_u32_le(bytes, off + 8).ok_or("symoff")?,
                read_u32_le(bytes, off + 12).ok_or("nsyms")?,
                read_u32_le(bytes, off + 16).ok_or("stroff")?,
                read_u32_le(bytes, off + 20).ok_or("strsize")?,
            ));
        }
        off += cmdsize;
    }

    let mut syms = Vec::new();
    if let Some((symoff, nsyms, stroff, strsize)) = symtab_cmd
        && let Some(strtab) = bytes.get(stroff as usize..(stroff + strsize) as usize)
    {
        for i in 0..nsyms as usize {
            let base = symoff as usize + i * 16;
            let Some(strx) = read_u32_le(bytes, base) else {
                break;
            };
            let Some(&n_type) = bytes.get(base + 4) else {
                break;
            };
            let Some(&n_sect) = bytes.get(base + 5) else {
                break;
            };
            let Some(n_value) = read_u64_le(bytes, base + 8) else {
                break;
            };
            syms.push(MachoSym {
                name: read_cstr(strtab, strx as usize),
                n_type,
                n_sect,
                n_value,
            });
        }
    }

    Ok(ParsedMacho { segs, secs, syms })
}

pub(crate) fn parse_leaf(
    obj_id: &str,
    blake3: &str,
    bytes: &[u8],
) -> std::result::Result<ParsedLeafObj, String> {
    let ParsedMacho { secs, syms, .. } = parse_macho64(bytes)?;
    let mut rodata_blobs = BTreeMap::new();
    let mut rodata_hashes = BTreeMap::new();
    let mut data_parts = Vec::new();
    let mut has_lsda_sec = false;

    for sec in &secs {
        if sec.sectname == "__gcc_except_tab" {
            has_lsda_sec = true;
        } else if sec.segname == "__TEXT"
            && (sec.sectname == "__cstring" || sec.sectname == "__const")
        {
            let slice = bytes
                .get(sec.offset as usize..sec.offset as usize + sec.size as usize)
                .unwrap_or(&[]);
            let key = format!("{},{}", sec.segname, sec.sectname);
            rodata_hashes.insert(
                key.clone(),
                hex_encode(&hash("xqua/macho-rodata/v1", &[slice])),
            );
            rodata_blobs.insert(key, slice.to_vec());
        } else if sec.segname == "__DATA"
            || sec.segname == "__DATA_CONST"
            || sec.sectname == "__bss"
        {
            data_parts.extend_from_slice(sec.sectname.as_bytes());
            data_parts.extend_from_slice(&sec.size.to_le_bytes());
            if sec.offset != 0 {
                let slice = bytes
                    .get(sec.offset as usize..sec.offset as usize + sec.size as usize)
                    .unwrap_or(&[]);
                data_parts.extend_from_slice(slice);
            }
        }
    }

    let text_idx = secs
        .iter()
        .position(|s| s.segname == "__TEXT" && s.sectname == "__text")
        .ok_or("macho_no_text")?;
    let text_sec = &secs[text_idx];
    let text_n_sect = (text_idx + 1) as u8;

    let mut non_text_rodata_refs = false;
    for (s_idx, sec) in secs.iter().enumerate() {
        if s_idx == text_idx || sec.nreloc == 0 {
            continue;
        }
        for i in 0..sec.nreloc as usize {
            let base = sec.reloff as usize + i * 8;
            let Some(r_word) = read_u32_le(bytes, base + 4) else {
                break;
            };
            let symnum = r_word & 0x00ff_ffff;
            let extern_flag = ((r_word >> 27) & 1) != 0;
            if !extern_flag
                && let Some(target_sec) = secs.get((symnum as usize).saturating_sub(1))
                && target_sec.segname == "__TEXT"
                && (target_sec.sectname == "__cstring" || target_sec.sectname == "__const")
            {
                non_text_rodata_refs = true;
            }
        }
    }

    let mut text_relocs = Vec::new();
    let mut pending_addend: Option<i64> = None;
    for i in 0..text_sec.nreloc as usize {
        let base = text_sec.reloff as usize + i * 8;
        let r_addr = read_u32_le(bytes, base).ok_or("macho_rel_addr")?;
        let r_word = read_u32_le(bytes, base + 4).ok_or("macho_rel_word")?;
        let symnum = r_word & 0x00ff_ffff;
        let extern_flag = ((r_word >> 27) & 1) != 0;
        let r_type = (r_word >> 28) & 0xf;
        if r_type == ARM64_RELOC_ADDEND && !extern_flag {
            let signed = ((symnum as i32) << 8) >> 8;
            pending_addend = Some(signed as i64);
            continue;
        }
        let addend = pending_addend.take().unwrap_or(0);
        let (target_name, target_local) = if extern_flag {
            let sym = syms.get(symnum as usize);
            let name = sym.map(|s| s.name.clone()).unwrap_or_default();
            let local = sym.is_some_and(|s| (s.n_type & 0x01) == 0);
            (name, local)
        } else {
            let name = secs
                .get((symnum as usize).saturating_sub(1))
                .map(|s| format!("{},{}", s.segname, s.sectname))
                .unwrap_or_default();
            (name, true)
        };
        text_relocs.push(ParsedReloc {
            offset: r_addr as u64,
            kind: r_type,
            addend,
            target_name,
            target_local,
            target_section_data: None,
        });
    }

    let mut text_syms: Vec<&MachoSym> = syms
        .iter()
        .filter(|s| {
            (s.n_type & 0xe0) == 0
                && (s.n_type & 0x0e) == 0x0e
                && s.n_sect == text_n_sect
                && !s.name.is_empty()
        })
        .collect();
    text_syms.sort_by_key(|s| s.n_value);

    let mut functions = Vec::new();
    for (idx, sym) in text_syms.iter().enumerate() {
        let start = sym.n_value;
        let end = text_syms[idx + 1..]
            .iter()
            .find(|n| n.n_value > start)
            .map(|n| n.n_value)
            .unwrap_or(text_sec.addr + text_sec.size);
        let size = end.saturating_sub(start);
        if size == 0 {
            continue;
        }
        let file_off = (text_sec.offset as u64 + (start - text_sec.addr)) as usize;
        let Some(code) = bytes.get(file_off..file_off + size as usize) else {
            continue;
        };
        let relocs: Vec<ParsedReloc> = text_relocs
            .iter()
            .filter(|r| r.offset >= (start - text_sec.addr) && r.offset < (end - text_sec.addr))
            .map(|r| ParsedReloc {
                offset: r.offset - (start - text_sec.addr),
                kind: r.kind,
                addend: r.addend,
                target_name: r.target_name.clone(),
                target_local: r.target_local,
                target_section_data: None,
            })
            .collect();
        let reloc_digest: Vec<u8> = relocs
            .iter()
            .flat_map(|r| {
                let ro_bytes = rodata_blobs
                    .get(&r.target_name)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                [
                    r.offset.to_le_bytes().as_slice(),
                    r.kind.to_le_bytes().as_slice(),
                    r.addend.to_le_bytes().as_slice(),
                    r.target_name.as_bytes(),
                    ro_bytes,
                ]
                .concat()
            })
            .collect();
        let content_hash = hex_encode(&hash("xqua/macho-fn/v1", &[code, &reloc_digest]));
        functions.push(ParsedFunc {
            name: sym.name.clone(),
            global: (sym.n_type & 0x01) != 0,
            code: code.to_vec(),
            relocs,
            content_hash,
            has_lsda: has_lsda_sec,
            eh_frame: None,
        });
    }

    Ok(ParsedLeafObj {
        obj_id: obj_id.to_string(),
        blake3: blake3.to_string(),
        functions,
        rodata_blobs,
        rodata_hashes,
        non_text_rodata_refs,
        data_hash: hex_encode(&hash("xqua/macho-data/v1", &[&data_parts])),
        has_unsupported_sections: None,
    })
}

pub(crate) fn index_baseline(
    bin_bytes: &[u8],
    leaves: &[ParsedLeafObj],
) -> std::result::Result<BaselineIndex, String> {
    let ParsedMacho { segs, secs, syms } = parse_macho64(bin_bytes)?;
    let mut all_defined_addrs = BTreeMap::new();
    let mut ambiguous_names = std::collections::BTreeSet::new();
    let mut text_syms: Vec<&MachoSym> = syms
        .iter()
        .filter(|s| {
            (s.n_type & 0xe0) == 0
                && (s.n_type & 0x0e) == 0x0e
                && s.n_sect != 0
                && !s.name.is_empty()
        })
        .collect();
    text_syms.sort_by_key(|s| s.n_value);

    let mut bin_globals = BTreeMap::new();
    let mut bin_locals: BTreeMap<String, Vec<(u64, u64, u64)>> = BTreeMap::new();
    for (idx, sym) in text_syms.iter().enumerate() {
        if ambiguous_names.contains(&sym.name) {
            // Leave omitted.
        } else if all_defined_addrs.contains_key(&sym.name) {
            all_defined_addrs.remove(&sym.name);
            ambiguous_names.insert(sym.name.clone());
        } else {
            all_defined_addrs.insert(sym.name.clone(), sym.n_value);
        }
        let Some(sec) = secs.get((sym.n_sect as usize).saturating_sub(1)) else {
            continue;
        };
        if sec.segname != "__TEXT" || sec.sectname != "__text" {
            continue;
        }
        let next_addr = text_syms[idx + 1..]
            .iter()
            .find(|n| n.n_sect == sym.n_sect && n.n_value > sym.n_value)
            .map(|n| n.n_value)
            .unwrap_or(sec.addr + sec.size);
        let size = next_addr.saturating_sub(sym.n_value);
        let Some(file_off) = vmaddr_to_fileoff(&segs, sym.n_value) else {
            continue;
        };
        if (sym.n_type & 0x01) != 0 {
            bin_globals.insert(sym.name.clone(), (sym.n_value, file_off, size));
        } else {
            bin_locals
                .entry(sym.name.clone())
                .or_default()
                .push((sym.n_value, file_off, size));
        }
    }

    let mut global_syms = BTreeMap::new();
    let mut local_syms = BTreeMap::new();
    for leaf in leaves {
        for func in &leaf.functions {
            if func.global {
                if let Some(&(vaddr, file_off, size)) = bin_globals.get(&func.name) {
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
                            has_lsda: func.has_lsda,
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
                            has_lsda: func.has_lsda,
                            gc_stripped: true,
                        },
                    );
                }
            } else if let Some(cands) = bin_locals.get(&func.name)
                && cands.len() == 1
            {
                let (vaddr, file_off, size) = cands[0];
                local_syms.insert(
                    (leaf.obj_id.clone(), func.name.clone()),
                    SymSlot {
                        obj_id: leaf.obj_id.clone(),
                        name: func.name.clone(),
                        global: false,
                        vaddr,
                        file_off,
                        size,
                        content_hash: func.content_hash.clone(),
                        has_lsda: func.has_lsda,
                        gc_stripped: false,
                    },
                );
            } else {
                local_syms.insert(
                    (leaf.obj_id.clone(), func.name.clone()),
                    SymSlot {
                        obj_id: leaf.obj_id.clone(),
                        name: func.name.clone(),
                        global: false,
                        vaddr: 0,
                        file_off: 0,
                        size: 0,
                        content_hash: func.content_hash.clone(),
                        has_lsda: func.has_lsda,
                        gc_stripped: true,
                    },
                );
            }
        }
    }

    Ok(BaselineIndex {
        global_syms,
        local_syms,
        all_defined_addrs,
        plt_addrs: BTreeMap::new(),
    })
}

fn vmaddr_to_fileoff(segs: &[MachoSeg], vmaddr: u64) -> Option<u64> {
    for seg in segs {
        if seg.filesize > 0 && vmaddr >= seg.vmaddr && vmaddr < seg.vmaddr + seg.filesize {
            return Some(seg.fileoff + (vmaddr - seg.vmaddr));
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
    let _ = parse_macho64(base_bytes)?;
    let mut bytes = base_bytes.to_vec();

    let all_fit_inplace = changed
        .iter()
        .all(|c| c.func.code.len() as u64 <= c.slot.size);

    if all_fit_inplace {
        for c in changed {
            let mut patched = c.func.code.clone();
            apply_macho_relocs(&c.obj_id, &mut patched, c.slot.vaddr, &c.func.relocs, meta)?;
            let off = c.slot.file_off as usize;
            let slot_sz = c.slot.size as usize;
            if off + slot_sz > bytes.len() || patched.len() > slot_sz {
                return Err("macho_slot_oob".into());
            }
            bytes[off..off + patched.len()].copy_from_slice(&patched);
            for chunk in bytes[off + patched.len()..off + slot_sz]
                .as_chunks_mut::<4>()
                .0
            {
                chunk.copy_from_slice(&0xd503_201fu32.to_le_bytes());
            }
        }
        refresh_code_signature_in_place(&mut bytes)?;
        return Ok(SpliceOutput {
            bytes,
            action: SpliceAction::SplicedInplace,
        });
    }

    // Check `proof-referee` pin: Mode 2 requires `old_slot_size >= 4` and reloc/unwind support.
    let _ = (
        LC_DYSYMTAB,
        LC_FUNCTION_STARTS,
        LC_DATA_IN_CODE,
        LC_DYLD_EXPORTS_TRIE,
        LC_DYLD_CHAINED_FIXUPS,
        align_up,
    );
    Err("macho_needs_full_link".into())
}

fn apply_macho_relocs(
    obj_id: &str,
    code: &mut [u8],
    fn_vaddr: u64,
    relocs: &[ParsedReloc],
    meta: &BaselineMeta,
) -> std::result::Result<(), String> {
    for r in relocs {
        if r.target_name.contains(',') {
            return Err(format!("macho_rodata_reloc_unsupported:{}", r.target_name));
        }
        let target_addr = if r.target_local {
            if let Some(slot) = meta
                .local_syms
                .get(obj_id)
                .and_then(|m| m.get(&r.target_name))
                .filter(|s| !s.gc_stripped)
            {
                slot.vaddr
            } else if let Some(&addr) = meta.all_defined_addrs.get(&r.target_name) {
                addr
            } else {
                return Err(format!("macho_unresolved_local:{}", r.target_name));
            }
        } else if let Some(&addr) = meta.all_defined_addrs.get(&r.target_name) {
            addr
        } else {
            return Err(format!("macho_unresolved_reloc:{}", r.target_name));
        };
        let s = target_addr as i64 + r.addend;
        let p = (fn_vaddr + r.offset) as i64;
        let off = r.offset as usize;
        match r.kind {
            ARM64_RELOC_BRANCH26 => {
                let delta = s - p;
                if !(-0x0800_0000..0x0800_0000).contains(&delta) || (delta & 3) != 0 {
                    return Err("macho_branch26_overflow".into());
                }
                let imm26 = ((delta >> 2) as u32) & 0x03ff_ffff;
                let orig = read_u32_le(code, off).ok_or("macho_reloc_oob")?;
                let patched = (orig & 0xfc00_0000) | imm26;
                code[off..off + 4].copy_from_slice(&patched.to_le_bytes());
            }
            ARM64_RELOC_PAGE21 => {
                let page_s = s & !0xfff;
                let page_p = p & !0xfff;
                let delta = (page_s - page_p) >> 12;
                if !(-0x0010_0000..0x0010_0000).contains(&delta) {
                    return Err("macho_page21_overflow".into());
                }
                let imm = delta as u32;
                let immlo = (imm & 0x3) << 29;
                let immhi = ((imm >> 2) & 0x7_ffff) << 5;
                let orig = read_u32_le(code, off).ok_or("macho_reloc_oob")?;
                let patched = (orig & 0x9f00_001f) | immlo | immhi;
                code[off..off + 4].copy_from_slice(&patched.to_le_bytes());
            }
            ARM64_RELOC_PAGEOFF12 => {
                let orig = read_u32_le(code, off).ok_or("macho_reloc_oob")?;
                // Determine shift from instruction encoding (ldr/str vs add).
                let is_ldst = (orig & 0x3b00_0000) == 0x3900_0000;
                let shift = if is_ldst {
                    let size = (orig >> 30) & 0x3;
                    let v = (orig >> 26) & 0x1;
                    let opc = (orig >> 22) & 0x3;
                    if v == 1 && size == 0 && (opc & 0x2) != 0 {
                        4
                    } else {
                        size as usize
                    }
                } else {
                    0
                };
                let imm12 = (((s as u64 & 0xfff) >> shift) as u32) & 0xfff;
                let patched = (orig & !(0xfff << 10)) | (imm12 << 10);
                code[off..off + 4].copy_from_slice(&patched.to_le_bytes());
            }
            other => return Err(format!("unsupported_macho_reloc:{other}")),
        }
    }
    Ok(())
}

/// Update SHA-256 page hashes inside an existing `LC_CODE_SIGNATURE` SuperBlob.
pub(crate) fn refresh_code_signature_in_place(bytes: &mut [u8]) -> std::result::Result<(), String> {
    let ncmds = read_u32_le(bytes, 16).ok_or("macho_ncmds")?;
    let mut off = 32usize;
    let mut sig_off = None;
    let mut sig_size = None;
    for _ in 0..ncmds {
        let cmd = read_u32_le(bytes, off).ok_or("lc_cmd")?;
        let cmdsize = read_u32_le(bytes, off + 4).ok_or("lc_size")? as usize;
        if cmd == LC_CODE_SIGNATURE && cmdsize >= 16 {
            sig_off = read_u32_le(bytes, off + 8).map(|v| v as usize);
            sig_size = read_u32_le(bytes, off + 12).map(|v| v as usize);
            break;
        }
        off += cmdsize;
    }
    let (Some(sig_off), Some(sig_size)) = (sig_off, sig_size) else {
        return Ok(());
    };
    if sig_off + sig_size > bytes.len() || sig_size < 12 {
        return Err("macho_codesig_oob".into());
    }
    let magic = u32::from_be_bytes(bytes[sig_off..sig_off + 4].try_into().unwrap());
    if magic != CSMAGIC_EMBEDDED_SIGNATURE {
        return Err("macho_codesig_magic".into());
    }
    let count = u32::from_be_bytes(bytes[sig_off + 8..sig_off + 12].try_into().unwrap()) as usize;
    if sig_off + 12 + count * 8 > sig_off + sig_size {
        return Err("macho_codesig_idx_oob".into());
    }
    for i in 0..count {
        let idx_off = sig_off + 12 + i * 8;
        let blob_type = u32::from_be_bytes(bytes[idx_off..idx_off + 4].try_into().unwrap());
        let blob_rel =
            u32::from_be_bytes(bytes[idx_off + 4..idx_off + 8].try_into().unwrap()) as usize;
        if blob_type == CSSLOT_SIGNATURES {
            let cms_off = sig_off + blob_rel;
            if cms_off + 8 <= sig_off + sig_size {
                let cms_len =
                    u32::from_be_bytes(bytes[cms_off + 4..cms_off + 8].try_into().unwrap());
                if cms_len > 8 {
                    return Err("macho_cms_signed".into());
                }
            }
        }
        let cd_off = sig_off + blob_rel;
        if cd_off + 44 > sig_off + sig_size {
            continue;
        }
        let cd_magic = u32::from_be_bytes(bytes[cd_off..cd_off + 4].try_into().unwrap());
        if cd_magic != CSMAGIC_CODEDIRECTORY {
            continue;
        }
        let hash_offset =
            u32::from_be_bytes(bytes[cd_off + 16..cd_off + 20].try_into().unwrap()) as usize;
        let n_code_slots =
            u32::from_be_bytes(bytes[cd_off + 24..cd_off + 28].try_into().unwrap()) as usize;
        let code_limit =
            u32::from_be_bytes(bytes[cd_off + 28..cd_off + 32].try_into().unwrap()) as usize;
        let hash_size = bytes[cd_off + 32] as usize;
        let hash_type = bytes[cd_off + 33];
        let page_shift = bytes[cd_off + 35];
        if hash_type != 2 || hash_size != 32 || code_limit == 0 || code_limit > sig_off {
            return Err("macho_unsupported_codedir".into());
        }
        let page_size = 1usize << page_shift;
        for slot in 0..n_code_slots {
            let start = slot * page_size;
            let end = (start + page_size).min(code_limit);
            let digest = sha256(&bytes[start..end]);
            let dst = cd_off + hash_offset + slot * 32;
            if dst + 32 > sig_off + sig_size {
                return Err("macho_codedir_slot_oob".into());
            }
            bytes[dst..dst + 32].copy_from_slice(&digest);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_directory_sha256_refresh_updates_page_hash() {
        // Synthetic Mach-O 64 header with 1 LC_CODE_SIGNATURE covering a 4096-byte page.
        let mut buf = vec![0u8; 4096 + 128];
        buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        buf[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        buf[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds
        buf[20..24].copy_from_slice(&16u32.to_le_bytes()); // sizeofcmds
        buf[32..36].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
        buf[36..40].copy_from_slice(&16u32.to_le_bytes());
        buf[40..44].copy_from_slice(&4096u32.to_le_bytes()); // sig_off
        buf[44..48].copy_from_slice(&128u32.to_le_bytes()); // sig_size

        let sig = 4096usize;
        buf[sig..sig + 4].copy_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
        buf[sig + 4..sig + 8].copy_from_slice(&128u32.to_be_bytes());
        buf[sig + 8..sig + 12].copy_from_slice(&1u32.to_be_bytes());
        buf[sig + 16..sig + 20].copy_from_slice(&20u32.to_be_bytes()); // cd_rel

        let cd = sig + 20;
        buf[cd..cd + 4].copy_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
        buf[cd + 16..cd + 20].copy_from_slice(&44u32.to_be_bytes()); // hash_offset
        buf[cd + 24..cd + 28].copy_from_slice(&1u32.to_be_bytes()); // nCodeSlots
        buf[cd + 28..cd + 32].copy_from_slice(&4096u32.to_be_bytes()); // codeLimit
        buf[cd + 32] = 32; // hashSize
        buf[cd + 33] = 2; // SHA-256
        buf[cd + 35] = 12; // 4096 bytes

        buf[128] = 0x42;
        refresh_code_signature_in_place(&mut buf).unwrap();
        let expected = sha256(&buf[..4096]);
        assert_eq!(&buf[cd + 44..cd + 76], expected.as_slice());
    }
}
