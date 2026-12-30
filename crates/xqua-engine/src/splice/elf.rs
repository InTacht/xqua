//! ELF64 (x86_64 and AArch64) reversible differential binary splicer.

use std::collections::BTreeMap;

use xqua_cas::hash::{hash, hex_encode};

use super::{
    BaselineIndex, BaselineMeta, ChangedFunc, ParsedEhFrame, ParsedFunc, ParsedLeafObj,
    ParsedReloc, SpliceAction, SpliceOutput, SymSlot, align_up, read_cstr, read_i32_le,
    read_i64_le, read_u16_le, read_u32_le, read_u64_le,
};

const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;

const PT_LOAD: u32 = 1;
const PT_PHDR: u32 = 6;
const PT_GNU_EH_FRAME: u32 = 0x6474_e550;

const PF_X: u32 = 1;
const PF_R: u32 = 4;

const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;
const SHT_DYNSYM: u32 = 11;

const STT_FUNC: u8 = 2;
const STB_LOCAL: u8 = 0;

const R_X86_64_PC32: u32 = 2;
const R_X86_64_PLT32: u32 = 4;

const R_AARCH64_ADR_PREL_PG_HI21: u32 = 275;
const R_AARCH64_ADD_ABS_LO12_NC: u32 = 277;
const R_AARCH64_LDST8_ABS_LO12_NC: u32 = 278;
const R_AARCH64_JUMP26: u32 = 282;
const R_AARCH64_CALL26: u32 = 283;
const R_AARCH64_LDST16_ABS_LO12_NC: u32 = 284;
const R_AARCH64_LDST32_ABS_LO12_NC: u32 = 285;
const R_AARCH64_LDST64_ABS_LO12_NC: u32 = 286;
const R_AARCH64_LDST128_ABS_LO12_NC: u32 = 299;

struct ElfShdr {
    name: String,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_entsize: u64,
}

struct ElfSym {
    name: String,
    info: u8,
    shndx: u16,
    value: u64,
    size: u64,
}

#[derive(Clone)]
struct ElfPhdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

fn parse_shdrs(bytes: &[u8]) -> std::result::Result<(u16, Vec<ElfShdr>), String> {
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" || bytes[4] != 2 || bytes[5] != 1 {
        return Err("not_elf64_le".into());
    }
    let machine = read_u16_le(bytes, 18).ok_or("elf_ehdr")?;
    if machine != EM_X86_64 && machine != EM_AARCH64 {
        return Err(format!("unsupported_elf_arch:{machine}"));
    }
    let e_shoff = read_u64_le(bytes, 40).ok_or("elf_shoff")? as usize;
    let e_shentsize = read_u16_le(bytes, 58).ok_or("elf_shentsize")? as usize;
    let e_shnum = read_u16_le(bytes, 60).ok_or("elf_shnum")? as usize;
    let e_shstrndx = read_u16_le(bytes, 62).ok_or("elf_shstrndx")? as usize;
    if e_shoff == 0 || e_shnum == 0 || e_shentsize < 64 {
        return Err("elf_no_sections".into());
    }
    let shstr_off = e_shoff + e_shstrndx * e_shentsize;
    let strtab_file_off = read_u64_le(bytes, shstr_off + 24).ok_or("elf_shstr_off")? as usize;
    let strtab_size = read_u64_le(bytes, shstr_off + 32).ok_or("elf_shstr_sz")? as usize;
    let shstr = bytes
        .get(strtab_file_off..strtab_file_off + strtab_size)
        .ok_or("elf_shstr_oob")?;

    let mut out = Vec::with_capacity(e_shnum);
    for idx in 0..e_shnum {
        let base = e_shoff + idx * e_shentsize;
        let name_off = read_u32_le(bytes, base).ok_or("sh_name")? as usize;
        out.push(ElfShdr {
            name: read_cstr(shstr, name_off),
            sh_type: read_u32_le(bytes, base + 4).ok_or("sh_type")?,
            sh_flags: read_u64_le(bytes, base + 8).ok_or("sh_flags")?,
            sh_addr: read_u64_le(bytes, base + 16).ok_or("sh_addr")?,
            sh_offset: read_u64_le(bytes, base + 24).ok_or("sh_offset")?,
            sh_size: read_u64_le(bytes, base + 32).ok_or("sh_size")?,
            sh_link: read_u32_le(bytes, base + 40).ok_or("sh_link")?,
            sh_info: read_u32_le(bytes, base + 44).ok_or("sh_info")?,
            sh_entsize: read_u64_le(bytes, base + 56).ok_or("sh_entsize")?,
        });
    }
    Ok((machine, out))
}

fn parse_symtab(bytes: &[u8], shdrs: &[ElfShdr], sh_type: u32) -> Vec<ElfSym> {
    let Some(sym_sh) = shdrs.iter().find(|s| s.sh_type == sh_type) else {
        return Vec::new();
    };
    let Some(str_sh) = shdrs.get(sym_sh.sh_link as usize) else {
        return Vec::new();
    };
    let Some(strtab) =
        bytes.get(str_sh.sh_offset as usize..(str_sh.sh_offset + str_sh.sh_size) as usize)
    else {
        return Vec::new();
    };
    let entsize = if sym_sh.sh_entsize >= 24 {
        sym_sh.sh_entsize as usize
    } else {
        24
    };
    let count = (sym_sh.sh_size as usize) / entsize;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let base = sym_sh.sh_offset as usize + i * entsize;
        let Some(name_off) = read_u32_le(bytes, base) else {
            break;
        };
        let Some(&info) = bytes.get(base + 4) else {
            break;
        };
        let Some(shndx) = read_u16_le(bytes, base + 6) else {
            break;
        };
        let Some(value) = read_u64_le(bytes, base + 8) else {
            break;
        };
        let Some(size) = read_u64_le(bytes, base + 16) else {
            break;
        };
        out.push(ElfSym {
            name: read_cstr(strtab, name_off as usize),
            info,
            shndx,
            value,
            size,
        });
    }
    out
}

pub(crate) fn parse_leaf(
    obj_id: &str,
    blake3: &str,
    bytes: &[u8],
) -> std::result::Result<ParsedLeafObj, String> {
    let (_machine, shdrs) = parse_shdrs(bytes)?;
    let syms = parse_symtab(bytes, &shdrs, SHT_SYMTAB);

    let mut rodata_blobs = BTreeMap::new();
    let mut rodata_hashes = BTreeMap::new();
    let mut data_parts: Vec<u8> = Vec::new();
    let mut lsda_sections = Vec::new();
    let mut eh_frame_idx = None;
    for (idx, sh) in shdrs.iter().enumerate() {
        if sh.name == ".eh_frame" {
            eh_frame_idx = Some(idx);
        } else if sh.name.starts_with(".gcc_except_table") {
            lsda_sections.push(idx);
        } else if sh.name.starts_with(".rodata") {
            let slice = bytes
                .get(sh.sh_offset as usize..(sh.sh_offset + sh.sh_size) as usize)
                .unwrap_or(&[]);
            rodata_hashes.insert(
                sh.name.clone(),
                hex_encode(&hash("xqua/elf-rodata/v1", &[slice])),
            );
            rodata_blobs.insert(sh.name.clone(), slice.to_vec());
        } else if sh.name.starts_with(".data")
            || sh.name.starts_with(".bss")
            || sh.name.starts_with(".tdata")
            || sh.name.starts_with(".tbss")
            || sh.name.starts_with(".init_array")
            || sh.name.starts_with(".fini_array")
        {
            data_parts.extend_from_slice(sh.name.as_bytes());
            data_parts.extend_from_slice(&sh.sh_size.to_le_bytes());
            if sh.sh_type != 8 {
                let slice = bytes
                    .get(sh.sh_offset as usize..(sh.sh_offset + sh.sh_size) as usize)
                    .unwrap_or(&[]);
                data_parts.extend_from_slice(slice);
            }
        }
    }

    let mut non_text_rodata_refs = false;
    let mut relas_by_target: BTreeMap<usize, Vec<(ParsedReloc, usize, u64)>> = BTreeMap::new();
    for sh in &shdrs {
        if sh.sh_type != SHT_RELA || sh.sh_entsize < 24 {
            continue;
        }
        let target_sec = sh.sh_info as usize;
        let target_is_text = shdrs
            .get(target_sec)
            .is_some_and(|t| t.name.starts_with(".text"));
        let target_is_eh = eh_frame_idx == Some(target_sec);
        let count = (sh.sh_size / sh.sh_entsize) as usize;
        let mut list = Vec::with_capacity(count);
        for i in 0..count {
            let base = sh.sh_offset as usize + i * sh.sh_entsize as usize;
            let r_offset = read_u64_le(bytes, base).ok_or("rela_off")?;
            let r_info = read_u64_le(bytes, base + 8).ok_or("rela_info")?;
            let r_addend = read_i64_le(bytes, base + 16).ok_or("rela_addend")?;
            let sym_idx = (r_info >> 32) as usize;
            let kind = (r_info & 0xffff_ffff) as u32;
            let sym = syms.get(sym_idx).ok_or("rela_sym")?;
            let target_local = (sym.info >> 4) == STB_LOCAL;
            let points_to_rodata = (sym.shndx as usize) < shdrs.len()
                && shdrs[sym.shndx as usize].name.starts_with(".rodata");
            if points_to_rodata && !target_is_text && !target_is_eh {
                non_text_rodata_refs = true;
            }
            let target_section_data = if sym.name.is_empty() && points_to_rodata {
                let target_sh = &shdrs[sym.shndx as usize];
                bytes
                    .get(
                        target_sh.sh_offset as usize
                            ..(target_sh.sh_offset + target_sh.sh_size) as usize,
                    )
                    .map(|s| s.to_vec())
            } else {
                None
            };
            let target_name = if !sym.name.is_empty() {
                sym.name.clone()
            } else if let Some(target_sh) = shdrs.get(sym.shndx as usize) {
                target_sh.name.clone()
            } else {
                String::new()
            };
            list.push((
                ParsedReloc {
                    offset: r_offset,
                    kind,
                    addend: r_addend,
                    target_name,
                    target_local,
                    target_section_data,
                },
                sym.shndx as usize,
                sym.value,
            ));
        }
        relas_by_target.insert(target_sec, list);
    }

    let eh_map = eh_frame_idx
        .and_then(|idx| {
            let eh_sh = &shdrs[idx];
            let eh_bytes =
                bytes.get(eh_sh.sh_offset as usize..(eh_sh.sh_offset + eh_sh.sh_size) as usize)?;
            let eh_relas = relas_by_target.get(&idx).map(Vec::as_slice).unwrap_or(&[]);
            Some(parse_leaf_eh_frame(eh_bytes, eh_relas))
        })
        .unwrap_or_default();

    let mut functions = Vec::new();
    for sym in &syms {
        if (sym.info & 0xf) != STT_FUNC || sym.shndx == 0 || sym.name.is_empty() || sym.size == 0 {
            continue;
        }
        let sh_idx = sym.shndx as usize;
        let Some(sh) = shdrs.get(sh_idx) else {
            continue;
        };
        let fn_start = (sh.sh_offset + sym.value) as usize;
        let fn_end = fn_start + sym.size as usize;
        let Some(code) = bytes.get(fn_start..fn_end) else {
            continue;
        };
        let relocs: Vec<ParsedReloc> = relas_by_target
            .get(&sh_idx)
            .into_iter()
            .flatten()
            .filter(|(r, _, _)| r.offset >= sym.value && r.offset < sym.value + sym.size)
            .map(|(r, _, _)| ParsedReloc {
                offset: r.offset - sym.value,
                kind: r.kind,
                addend: r.addend,
                target_name: r.target_name.clone(),
                target_local: r.target_local,
                target_section_data: r.target_section_data.clone(),
            })
            .collect();
        let has_lsda = !lsda_sections.is_empty()
            && sh.name.starts_with(".text.")
            && lsda_sections.iter().any(|&l| {
                shdrs[l]
                    .name
                    .strip_prefix(".gcc_except_table.")
                    .is_some_and(|suffix| sh.name.ends_with(suffix))
            });
        let reloc_digest: Vec<u8> = relocs
            .iter()
            .flat_map(|r| {
                let ro_bytes = r
                    .target_section_data
                    .as_deref()
                    .or_else(|| rodata_blobs.get(&r.target_name).map(Vec::as_slice))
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
        let content_hash = hex_encode(&hash("xqua/elf-fn/v1", &[code, &reloc_digest]));
        let eh_frame = if has_lsda {
            None
        } else {
            eh_map
                .get(&(sh_idx, sym.value))
                .or_else(|| eh_map.get(&(usize::MAX, 0)).filter(|_| false))
                .cloned()
                .or_else(|| {
                    eh_map
                        .iter()
                        .find(|((_, val), _)| false && *val == sym.value)
                        .map(|(_, v)| v.clone())
                })
        };
        functions.push(ParsedFunc {
            name: sym.name.clone(),
            global: (sym.info >> 4) != STB_LOCAL,
            code: code.to_vec(),
            relocs,
            content_hash,
            has_lsda,
            eh_frame,
        });
    }

    Ok(ParsedLeafObj {
        obj_id: obj_id.to_string(),
        blake3: blake3.to_string(),
        functions,
        rodata_blobs,
        rodata_hashes,
        non_text_rodata_refs,
        data_hash: hex_encode(&hash("xqua/elf-data/v1", &[&data_parts])),
        has_unsupported_sections: None,
    })
}

pub(crate) fn index_baseline(
    bin_bytes: &[u8],
    leaves: &[ParsedLeafObj],
) -> std::result::Result<BaselineIndex, String> {
    let (_machine, shdrs) = parse_shdrs(bin_bytes)?;
    let syms = parse_symtab(bin_bytes, &shdrs, SHT_SYMTAB);
    if syms.is_empty() {
        return Err("elf_no_symtab".into());
    }

    let mut all_defined_addrs = BTreeMap::new();
    let mut ambiguous_names = std::collections::BTreeSet::new();
    let mut bin_globals: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
    let mut bin_locals: BTreeMap<String, Vec<(u64, u64, u64)>> = BTreeMap::new();

    for sym in &syms {
        if sym.shndx == 0 || sym.name.is_empty() {
            continue;
        }
        if ambiguous_names.contains(&sym.name) {
            // Leave omitted.
        } else if all_defined_addrs.contains_key(&sym.name) {
            all_defined_addrs.remove(&sym.name);
            ambiguous_names.insert(sym.name.clone());
        } else {
            all_defined_addrs.insert(sym.name.clone(), sym.value);
        }
        if (sym.info & 0xf) == STT_FUNC
            && let Some(file_off) = vaddr_to_file_off(&shdrs, sym.value)
        {
            if (sym.info >> 4) == STB_LOCAL {
                bin_locals
                    .entry(sym.name.clone())
                    .or_default()
                    .push((sym.value, file_off, sym.size));
            } else {
                bin_globals.insert(sym.name.clone(), (sym.value, file_off, sym.size));
            }
        }
    }

    let plt_addrs = parse_plt_addrs(bin_bytes, &shdrs);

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
        plt_addrs,
    })
}

fn parse_plt_addrs(bin_bytes: &[u8], shdrs: &[ElfShdr]) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    let dynsyms = parse_symtab(bin_bytes, shdrs, SHT_DYNSYM);
    if dynsyms.is_empty() {
        return out;
    }
    let Some(plt) = shdrs
        .iter()
        .find(|s| s.name == ".plt" || s.name == ".plt.sec")
    else {
        return out;
    };
    let plt_entry_size = 16u64;
    let base_idx = if plt.name == ".plt" { 1 } else { 0 };
    let mut plt_idx = base_idx;
    for sh in shdrs {
        if sh.sh_type == SHT_RELA
            && (sh.name == ".rela.plt" || sh.name == ".rela.iplt")
            && sh.sh_entsize >= 24
        {
            let count = (sh.sh_size / sh.sh_entsize) as usize;
            for i in 0..count {
                let base = sh.sh_offset as usize + i * sh.sh_entsize as usize;
                let Some(r_info) = read_u64_le(bin_bytes, base + 8) else {
                    break;
                };
                let sym_idx = (r_info >> 32) as usize;
                if let Some(sym) = dynsyms.get(sym_idx)
                    && !sym.name.is_empty()
                {
                    let addr = plt.sh_addr + plt_idx * plt_entry_size;
                    if addr < plt.sh_addr + plt.sh_size {
                        out.insert(sym.name.clone(), addr);
                    }
                }
                plt_idx += 1;
            }
        }
    }
    out
}

fn vaddr_to_file_off(shdrs: &[ElfShdr], vaddr: u64) -> Option<u64> {
    for sh in shdrs {
        if sh.sh_flags != 0 && vaddr >= sh.sh_addr && vaddr < sh.sh_addr + sh.sh_size {
            return Some(sh.sh_offset + (vaddr - sh.sh_addr));
        }
    }
    None
}

pub(crate) fn splice(
    meta: &BaselineMeta,
    base_bytes: &[u8],
    changed: &[ChangedFunc],
    new_rodata: &BTreeMap<(String, String), Vec<u8>>,
) -> std::result::Result<SpliceOutput, String> {
    let (machine, _shdrs) = parse_shdrs(base_bytes)?;
    let mut bytes = base_bytes.to_vec();

    let all_fit_inplace = changed.iter().all(|c| {
        c.func.code.len() as u64 <= c.slot.size
            && c.func
                .relocs
                .iter()
                .all(|r| r.target_section_data.is_none())
    });

    if all_fit_inplace {
        for c in changed {
            let mut patched = c.func.code.clone();
            apply_relocs(
                machine,
                &c.obj_id,
                &mut patched,
                c.slot.vaddr,
                &c.func.relocs,
                meta,
                &BTreeMap::new(),
            )?;
            let off = c.slot.file_off as usize;
            let slot_sz = c.slot.size as usize;
            if off + slot_sz > bytes.len() || patched.len() > slot_sz {
                return Err("slot_oob".into());
            }
            bytes[off..off + patched.len()].copy_from_slice(&patched);
            fill_nop(&mut bytes[off + patched.len()..off + slot_sz], machine);
        }
        return Ok(SpliceOutput {
            bytes,
            action: SpliceAction::SplicedInplace,
        });
    }

    // Mode 2: Reversible Appended Segment (`PT_LOAD` RX + `PT_LOAD` R).
    let tramp_len = if machine == EM_X86_64 { 5usize } else { 4usize };
    for c in changed {
        if (c.slot.size as usize) < tramp_len {
            return Err(format!("tiny_slot_for_trampoline:{}", c.slot.name));
        }
    }

    let phdrs = parse_phdrs(&bytes)?;
    let max_vaddr_end = phdrs
        .iter()
        .filter(|p| p.p_type == PT_LOAD)
        .map(|p| p.p_vaddr + p.p_memsz)
        .max()
        .ok_or("elf_no_pt_load")?;

    let page = if machine == EM_AARCH64 {
        0x10000u64
    } else {
        0x1000u64
    };
    let file_base = align_up(bytes.len() as u64, page);
    let rx_vaddr_base = align_up(max_vaddr_end, page).max(file_base);

    let mut ro_bytes = Vec::new();
    let mut ro_addrs: BTreeMap<(String, String), u64> = BTreeMap::new();
    for c in changed {
        for r in &c.func.relocs {
            if let Some(blob) = new_rodata.get(&(c.obj_id.clone(), r.target_name.clone())) {
                if let std::collections::btree_map::Entry::Vacant(e) =
                    ro_addrs.entry((c.obj_id.clone(), r.target_name.clone()))
                {
                    let off = align_up(ro_bytes.len() as u64, 16);
                    ro_bytes.resize(off as usize, 0);
                    e.insert(off);
                    ro_bytes.extend_from_slice(blob);
                }
            } else if let Some(inline_blob) = &r.target_section_data {
                let key = (c.obj_id.clone(), r.target_name.clone());
                if let std::collections::btree_map::Entry::Vacant(e) = ro_addrs.entry(key) {
                    let off = align_up(ro_bytes.len() as u64, 16);
                    ro_bytes.resize(off as usize, 0);
                    e.insert(off);
                    ro_bytes.extend_from_slice(inline_blob);
                }
            }
        }
    }

    let mut rx_bytes = Vec::new();
    let mut fn_new_vaddrs = Vec::with_capacity(changed.len());
    for c in changed {
        let off = align_up(rx_bytes.len() as u64, 16);
        rx_bytes.resize(off as usize, 0);
        let new_vaddr = rx_vaddr_base + off;
        fn_new_vaddrs.push((off, new_vaddr));
        rx_bytes.extend_from_slice(&c.func.code);
    }

    let ro_file_off = file_base + align_up(rx_bytes.len() as u64, page);
    let ro_vaddr_base = rx_vaddr_base + align_up(rx_bytes.len() as u64, page);
    let resolved_ro: BTreeMap<(String, String), u64> = ro_addrs
        .into_iter()
        .map(|(k, off)| (k, ro_vaddr_base + off))
        .collect();

    for (idx, c) in changed.iter().enumerate() {
        let (off, new_vaddr) = fn_new_vaddrs[idx];
        let mut obj_ro = BTreeMap::new();
        for ((oid, sname), addr) in &resolved_ro {
            if oid == &c.obj_id {
                obj_ro.insert(sname.clone(), *addr);
            }
        }
        let slice = &mut rx_bytes[off as usize..off as usize + c.func.code.len()];
        apply_relocs(
            machine,
            &c.obj_id,
            slice,
            new_vaddr,
            &c.func.relocs,
            meta,
            &obj_ro,
        )?;

        // Write trampoline at baseline slot.
        let tramp = encode_trampoline(machine, c.slot.vaddr, new_vaddr)?;
        let slot_off = c.slot.file_off as usize;
        bytes[slot_off..slot_off + tramp.len()].copy_from_slice(&tramp);
    }

    let mut updated_phdrs = phdrs;

    // Update `PT_GNU_EH_FRAME` sorted `.eh_frame_hdr` + appended CIE/FDE records so
    // `libunwind` can unwind relocated Mode 2 functions.
    if let Some(eh_ph) = updated_phdrs
        .iter()
        .find(|p| p.p_type == PT_GNU_EH_FRAME)
        .cloned()
    {
        let eh_off = eh_ph.p_offset as usize;
        let eh_sz = eh_ph.p_filesz as usize;
        let hdr_bytes = bytes
            .get(eh_off..eh_off + eh_sz)
            .ok_or("elf_eh_frame_hdr_oob")?;
        let (orig_eh_frame_vaddr, mut eh_pairs) = parse_eh_frame_hdr(hdr_bytes, eh_ph.p_vaddr)?;

        for (idx, c) in changed.iter().enumerate() {
            let Some(eh) = &c.func.eh_frame else {
                return Err(format!("elf_missing_mode2_fde:{}", c.func.name));
            };
            let new_vaddr = fn_new_vaddrs[idx].1;
            let cie_off_in_ro = align_up(ro_bytes.len() as u64, 4);
            ro_bytes.resize(cie_off_in_ro as usize, 0);
            let cie_vaddr = ro_vaddr_base + cie_off_in_ro;
            ro_bytes.extend_from_slice(&eh.cie);

            let fde_off_in_ro = align_up(ro_bytes.len() as u64, 4);
            ro_bytes.resize(fde_off_in_ro as usize, 0);
            let fde_vaddr = ro_vaddr_base + fde_off_in_ro;
            let fde_start = fde_off_in_ro as usize;
            ro_bytes.extend_from_slice(&eh.fde);

            let cie_ptr = u32::try_from((fde_vaddr + 4) - cie_vaddr)
                .map_err(|_| "elf_eh_cie_ptr_overflow")?;
            ro_bytes[fde_start + 4..fde_start + 8].copy_from_slice(&cie_ptr.to_le_bytes());

            let pc_off = eh.pc_begin_off;
            let pc_rel = i32::try_from(new_vaddr as i64 - (fde_vaddr + pc_off as u64) as i64)
                .map_err(|_| "elf_eh_pc_begin_overflow")?;
            ro_bytes[fde_start + pc_off..fde_start + pc_off + 4]
                .copy_from_slice(&pc_rel.to_le_bytes());

            eh_pairs.push((new_vaddr, fde_vaddr));
        }

        eh_pairs.sort_by_key(|(loc, _)| *loc);

        let new_hdr_off_in_ro = align_up(ro_bytes.len() as u64, 4);
        ro_bytes.resize(new_hdr_off_in_ro as usize, 0);
        let new_hdr_vaddr = ro_vaddr_base + new_hdr_off_in_ro;
        let new_hdr_file_off = ro_file_off + new_hdr_off_in_ro;
        let new_hdr_bytes = encode_eh_frame_hdr(orig_eh_frame_vaddr, new_hdr_vaddr, &eh_pairs)?;
        let new_hdr_sz = new_hdr_bytes.len() as u64;
        ro_bytes.extend_from_slice(&new_hdr_bytes);

        for ph in &mut updated_phdrs {
            if ph.p_type == PT_GNU_EH_FRAME {
                ph.p_offset = new_hdr_file_off;
                ph.p_vaddr = new_hdr_vaddr;
                ph.p_paddr = new_hdr_vaddr;
                ph.p_filesz = new_hdr_sz;
                ph.p_memsz = new_hdr_sz;
            }
        }
    }

    // Relocate PHDR table inside the new RO segment so `PT_LOAD` RX + R are visible to `ld.so`.
    let new_phdrs_off_in_ro = align_up(ro_bytes.len() as u64, 8);
    let new_phoff = ro_file_off + new_phdrs_off_in_ro;
    let new_ph_vaddr = ro_vaddr_base + new_phdrs_off_in_ro;

    for ph in &mut updated_phdrs {
        if ph.p_type == PT_PHDR {
            ph.p_offset = new_phoff;
            ph.p_vaddr = new_ph_vaddr;
            ph.p_paddr = new_ph_vaddr;
            ph.p_filesz += 2 * 56;
            ph.p_memsz += 2 * 56;
        }
    }
    updated_phdrs.push(ElfPhdr {
        p_type: PT_LOAD,
        p_flags: PF_R | PF_X,
        p_offset: file_base,
        p_vaddr: rx_vaddr_base,
        p_paddr: rx_vaddr_base,
        p_filesz: rx_bytes.len() as u64,
        p_memsz: rx_bytes.len() as u64,
        p_align: page,
    });
    let total_ro_sz = new_phdrs_off_in_ro + ((updated_phdrs.len() + 1) as u64) * 56;
    updated_phdrs.push(ElfPhdr {
        p_type: PT_LOAD,
        p_flags: PF_R,
        p_offset: ro_file_off,
        p_vaddr: ro_vaddr_base,
        p_paddr: ro_vaddr_base,
        p_filesz: total_ro_sz,
        p_memsz: total_ro_sz,
        p_align: page,
    });

    ro_bytes.resize(new_phdrs_off_in_ro as usize, 0);
    for ph in &updated_phdrs {
        write_phdr(&mut ro_bytes, ph);
    }

    bytes.resize(file_base as usize, 0);
    bytes.extend_from_slice(&rx_bytes);
    bytes.resize(ro_file_off as usize, 0);
    bytes.extend_from_slice(&ro_bytes);

    // Update ELF header `e_phoff` and `e_phnum`.
    bytes[32..40].copy_from_slice(&new_phoff.to_le_bytes());
    bytes[56..58].copy_from_slice(&(updated_phdrs.len() as u16).to_le_bytes());

    Ok(SpliceOutput {
        bytes,
        action: SpliceAction::SplicedSegment,
    })
}

fn parse_eh_frame_hdr(
    hdr: &[u8],
    hdr_vaddr: u64,
) -> std::result::Result<(u64, Vec<(u64, u64)>), String> {
    if hdr.len() < 12 || hdr[0] != 1 || hdr[1] != 0x1b || hdr[2] != 0x03 || hdr[3] != 0x3b {
        return Err("elf_eh_frame_hdr_unsupported".into());
    }
    let eh_ptr_rel = read_i32_le(hdr, 4).ok_or("elf_eh_ptr")?;
    let fde_count = read_u32_le(hdr, 8).ok_or("elf_eh_cnt")? as usize;
    if 12 + fde_count * 8 > hdr.len() {
        return Err("elf_eh_hdr_oob".into());
    }
    let orig_eh_frame_vaddr = (hdr_vaddr as i64 + 4 + eh_ptr_rel as i64) as u64;
    let mut pairs = Vec::with_capacity(fde_count);
    for i in 0..fde_count {
        let off = 12 + i * 8;
        let loc_rel = read_i32_le(hdr, off).ok_or("elf_eh_loc")?;
        let fde_rel = read_i32_le(hdr, off + 4).ok_or("elf_eh_fde")?;
        let abs_loc = (hdr_vaddr as i64 + loc_rel as i64) as u64;
        let abs_fde = (hdr_vaddr as i64 + fde_rel as i64) as u64;
        pairs.push((abs_loc, abs_fde));
    }
    Ok((orig_eh_frame_vaddr, pairs))
}

fn encode_eh_frame_hdr(
    orig_eh_frame_vaddr: u64,
    new_hdr_vaddr: u64,
    pairs: &[(u64, u64)],
) -> std::result::Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(12 + pairs.len() * 8);
    out.extend_from_slice(&[1, 0x1b, 0x03, 0x3b]);
    let eh_ptr_rel = i32::try_from(orig_eh_frame_vaddr as i64 - (new_hdr_vaddr as i64 + 4))
        .map_err(|_| "elf_eh_ptr_overflow")?;
    out.extend_from_slice(&eh_ptr_rel.to_le_bytes());
    let cnt = u32::try_from(pairs.len()).map_err(|_| "elf_eh_cnt_overflow")?;
    out.extend_from_slice(&cnt.to_le_bytes());
    for &(abs_loc, abs_fde) in pairs {
        let loc_rel = i32::try_from(abs_loc as i64 - new_hdr_vaddr as i64)
            .map_err(|_| "elf_eh_loc_overflow")?;
        let fde_rel = i32::try_from(abs_fde as i64 - new_hdr_vaddr as i64)
            .map_err(|_| "elf_eh_fde_overflow")?;
        out.extend_from_slice(&loc_rel.to_le_bytes());
        out.extend_from_slice(&fde_rel.to_le_bytes());
    }
    Ok(out)
}

fn parse_leaf_eh_frame(
    eh: &[u8],
    eh_relas: &[(ParsedReloc, usize, u64)],
) -> BTreeMap<(usize, u64), ParsedEhFrame> {
    let mut out = BTreeMap::new();
    let mut cies: BTreeMap<usize, (Vec<u8>, bool)> = BTreeMap::new();
    let mut off = 0usize;
    while off + 4 <= eh.len() {
        let Some(len) = read_u32_le(eh, off) else {
            break;
        };
        if len == 0 {
            break;
        }
        if len == 0xffff_ffff {
            break;
        }
        let rec_len = len as usize;
        let rec_end = off + 4 + rec_len;
        if rec_end > eh.len() || rec_len < 4 {
            break;
        }
        let Some(cie_id) = read_u32_le(eh, off + 4) else {
            break;
        };
        if cie_id == 0 {
            let cie_bytes = eh[off..rec_end].to_vec();
            let aug_ok = parse_cie_supported(&cie_bytes);
            cies.insert(off, (cie_bytes, aug_ok));
        } else {
            let cie_ptr_field = off + 4;
            if let Some(cie_off) = cie_ptr_field.checked_sub(cie_id as usize)
                && let Some((cie_bytes, true)) = cies.get(&cie_off)
                && rec_len >= 12
                && let Some((rela, sh_idx, sym_val)) = eh_relas
                    .iter()
                    .find(|(r, _, _)| r.offset as usize == off + 8)
                && *sh_idx != 0
            {
                let fn_vaddr_in_sec = (*sym_val as i64 + rela.addend) as u64;
                out.insert(
                    (*sh_idx, fn_vaddr_in_sec),
                    ParsedEhFrame {
                        cie: cie_bytes.clone(),
                        fde: eh[off..rec_end].to_vec(),
                        pc_begin_off: 8,
                    },
                );
            }
        }
        off = rec_end;
    }
    out
}

fn parse_cie_supported(cie: &[u8]) -> bool {
    // Header: len(4), cie_id(4), version(1), aug_str(NUL-term)
    if cie.len() < 10 {
        return false;
    }
    let version = cie[8];
    if version != 1 && version != 3 {
        return false;
    }
    let Some(nul_rel) = cie[9..].iter().position(|&b| b == 0) else {
        return false;
    };
    let aug = &cie[9..9 + nul_rel];
    // Reject LSDA ('L') or personality ('P') or unexpected augmentation chars.
    aug.iter().all(|&b| matches!(b, b'z' | b'R' | b'S'))
}

fn parse_phdrs(bytes: &[u8]) -> std::result::Result<Vec<ElfPhdr>, String> {
    let e_phoff = read_u64_le(bytes, 32).ok_or("elf_phoff")? as usize;
    let e_phentsize = read_u16_le(bytes, 54).ok_or("elf_phentsize")? as usize;
    let e_phnum = read_u16_le(bytes, 56).ok_or("elf_phnum")? as usize;
    if e_phoff == 0 || e_phnum == 0 || e_phentsize < 56 {
        return Err("elf_no_phdrs".into());
    }
    let mut out = Vec::with_capacity(e_phnum);
    for i in 0..e_phnum {
        let base = e_phoff + i * e_phentsize;
        out.push(ElfPhdr {
            p_type: read_u32_le(bytes, base).ok_or("p_type")?,
            p_flags: read_u32_le(bytes, base + 4).ok_or("p_flags")?,
            p_offset: read_u64_le(bytes, base + 8).ok_or("p_offset")?,
            p_vaddr: read_u64_le(bytes, base + 16).ok_or("p_vaddr")?,
            p_paddr: read_u64_le(bytes, base + 24).ok_or("p_paddr")?,
            p_filesz: read_u64_le(bytes, base + 32).ok_or("p_filesz")?,
            p_memsz: read_u64_le(bytes, base + 40).ok_or("p_memsz")?,
            p_align: read_u64_le(bytes, base + 48).ok_or("p_align")?,
        });
    }
    Ok(out)
}

fn write_phdr(out: &mut Vec<u8>, ph: &ElfPhdr) {
    out.extend_from_slice(&ph.p_type.to_le_bytes());
    out.extend_from_slice(&ph.p_flags.to_le_bytes());
    out.extend_from_slice(&ph.p_offset.to_le_bytes());
    out.extend_from_slice(&ph.p_vaddr.to_le_bytes());
    out.extend_from_slice(&ph.p_paddr.to_le_bytes());
    out.extend_from_slice(&ph.p_filesz.to_le_bytes());
    out.extend_from_slice(&ph.p_memsz.to_le_bytes());
    out.extend_from_slice(&ph.p_align.to_le_bytes());
}

fn apply_relocs(
    machine: u16,
    obj_id: &str,
    code: &mut [u8],
    fn_vaddr: u64,
    relocs: &[ParsedReloc],
    meta: &BaselineMeta,
    obj_ro: &BTreeMap<String, u64>,
) -> std::result::Result<(), String> {
    for r in relocs {
        let target_addr = if let Some(&addr) = obj_ro.get(&r.target_name) {
            addr
        } else if r.target_local {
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
                return Err(format!("unresolved_local_reloc_target:{}", r.target_name));
            }
        } else if let Some(&addr) = meta.all_defined_addrs.get(&r.target_name) {
            addr
        } else if let Some(&addr) = meta.plt_addrs.get(&r.target_name) {
            addr
        } else {
            return Err(format!("unresolved_reloc_target:{}", r.target_name));
        };
        let s = target_addr as i64 + r.addend;
        let p = (fn_vaddr + r.offset) as i64;
        let off = r.offset as usize;
        match (machine, r.kind) {
            (EM_X86_64, R_X86_64_PC32 | R_X86_64_PLT32) => {
                let val = s - p;
                let rel = i32::try_from(val).map_err(|_| "x86_64_pc32_overflow")?;
                let slot = code.get_mut(off..off + 4).ok_or("reloc_oob")?;
                slot.copy_from_slice(&rel.to_le_bytes());
            }
            (EM_AARCH64, R_AARCH64_CALL26 | R_AARCH64_JUMP26) => {
                let delta = s - p;
                if !(-0x0800_0000..0x0800_0000).contains(&delta) || (delta & 3) != 0 {
                    return Err("aarch64_branch26_overflow".into());
                }
                let imm26 = ((delta >> 2) as u32) & 0x03ff_ffff;
                let orig = read_u32_le(code, off).ok_or("reloc_oob")?;
                let patched = (orig & 0xfc00_0000) | imm26;
                code[off..off + 4].copy_from_slice(&patched.to_le_bytes());
            }
            (EM_AARCH64, R_AARCH64_ADR_PREL_PG_HI21) => {
                let page_s = s & !0xfff;
                let page_p = p & !0xfff;
                let delta = (page_s - page_p) >> 12;
                if !(-0x0010_0000..0x0010_0000).contains(&delta) {
                    return Err("aarch64_adrp_overflow".into());
                }
                let imm = delta as u32;
                let immlo = (imm & 0x3) << 29;
                let immhi = ((imm >> 2) & 0x7_ffff) << 5;
                let orig = read_u32_le(code, off).ok_or("reloc_oob")?;
                let patched = (orig & 0x9f00_001f) | immlo | immhi;
                code[off..off + 4].copy_from_slice(&patched.to_le_bytes());
            }
            (
                EM_AARCH64,
                R_AARCH64_ADD_ABS_LO12_NC
                | R_AARCH64_LDST8_ABS_LO12_NC
                | R_AARCH64_LDST16_ABS_LO12_NC
                | R_AARCH64_LDST32_ABS_LO12_NC
                | R_AARCH64_LDST64_ABS_LO12_NC
                | R_AARCH64_LDST128_ABS_LO12_NC,
            ) => {
                let shift = match r.kind {
                    R_AARCH64_LDST16_ABS_LO12_NC => 1,
                    R_AARCH64_LDST32_ABS_LO12_NC => 2,
                    R_AARCH64_LDST64_ABS_LO12_NC => 3,
                    R_AARCH64_LDST128_ABS_LO12_NC => 4,
                    _ => 0,
                };
                let imm12 = (((s as u64 & 0xfff) >> shift) as u32) & 0xfff;
                let orig = read_u32_le(code, off).ok_or("reloc_oob")?;
                let patched = (orig & !(0xfff << 10)) | (imm12 << 10);
                code[off..off + 4].copy_from_slice(&patched.to_le_bytes());
            }
            (_, kind) => return Err(format!("unsupported_elf_reloc:{kind}")),
        }
    }
    Ok(())
}

fn encode_trampoline(machine: u16, from: u64, to: u64) -> std::result::Result<Vec<u8>, String> {
    if machine == EM_X86_64 {
        let rel = i32::try_from((to as i64) - (from as i64 + 5))
            .map_err(|_| "trampoline_x86_64_overflow")?;
        let mut out = vec![0xE9];
        out.extend_from_slice(&rel.to_le_bytes());
        Ok(out)
    } else {
        let delta = (to as i64) - (from as i64);
        if !(-0x0800_0000..0x0800_0000).contains(&delta) || (delta & 3) != 0 {
            return Err("trampoline_aarch64_overflow".into());
        }
        let insn = 0x1400_0000u32 | (((delta >> 2) as u32) & 0x03ff_ffff);
        Ok(insn.to_le_bytes().to_vec())
    }
}

fn fill_nop(buf: &mut [u8], machine: u16) {
    if machine == EM_X86_64 {
        buf.fill(0x90);
    } else {
        for chunk in buf.as_chunks_mut::<4>().0 {
            chunk.copy_from_slice(&0xd503_201fu32.to_le_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trampoline_encodings_and_range_guards() {
        let t64 = encode_trampoline(EM_X86_64, 0x1000, 0x2000).unwrap();
        assert_eq!(t64, vec![0xE9, 0xfb, 0x0f, 0x00, 0x00]);
        assert!(encode_trampoline(EM_X86_64, 0x1000, 0x1_0000_2000).is_err());

        let ta = encode_trampoline(EM_AARCH64, 0x1000, 0x2000).unwrap();
        assert_eq!(u32::from_le_bytes(ta.try_into().unwrap()), 0x1400_0400);
        assert!(encode_trampoline(EM_AARCH64, 0x1000, 0x2000_0000).is_err());
    }
}
