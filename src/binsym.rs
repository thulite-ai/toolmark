//! Zero-dependency binary symbol-table reader for ELF, Mach-O, PE, and WebAssembly.
//!
//! Reads both defined and undefined/imported symbols directly from artifact bytes
//! so artifact-wide `forbid_symbols` and `require_symbols` checks cover `.symtab`,
//! `.dynsym`, Mach-O `LC_SYMTAB`, PE export/import/COFF tables, static archives,
//! and WebAssembly import/export/`name` sections without external crates.

use crate::model::{Arch, Format, InputKind};

/// Container format recognized by [`parse`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinaryKind {
    /// 32- or 64-bit ELF object, shared library, or executable.
    Elf,
    /// 64-bit Mach-O or universal (fat) Mach-O binary.
    MachO,
    /// Portable Executable (PE32 / PE32+).
    Pe,
    /// WebAssembly binary module.
    Wasm,
    /// Unix `ar` static archive of ELF/Mach-O/COFF members.
    Archive,
}

impl BinaryKind {
    /// Human-readable container name for reports and diagnostics.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Elf => "ELF",
            Self::MachO => "Mach-O",
            Self::Pe => "PE",
            Self::Wasm => "WebAssembly",
            Self::Archive => "archive",
        }
    }
}

/// One symbol extracted from a binary artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinarySymbol {
    /// Raw symbol name as stored in the binary.
    pub name: String,
    /// Optional import module (for WebAssembly imports).
    pub module: Option<String>,
    /// Where the symbol was found (`.symtab`, `.dynsym`, `*UND*`, `export`, `import`, `name`, etc.).
    pub section: String,
    /// `true` for defined/exported symbols; `false` for undefined/imported symbols.
    pub defined: bool,
}

/// Parsed symbol inventory of a binary artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinarySymbols {
    /// Recognized container format.
    pub kind: BinaryKind,
    /// Classified artifact kind.
    pub input_kind: InputKind,
    /// Format string for report `facts`.
    pub format_label: String,
    /// Architecture when known to toolmark's instruction model.
    pub arch: Option<Arch>,
    /// Symbol naming convention (`Format::MachO` strips one leading `_`).
    pub name_format: Format,
    /// Whether an ELF binary had a static `.symtab` section (false if stripped).
    pub elf_has_symtab: bool,
    /// Whether an ELF binary had a dynamic `.dynsym` section.
    pub elf_has_dynsym: bool,
    /// Extracted symbols (both defined and undefined/imported).
    pub symbols: Vec<BinarySymbol>,
}

/// Attempts to parse symbol tables directly from `bytes` (ELF, Mach-O, PE,
/// WebAssembly, or `ar` static archive).
///
/// Returns `None` when `bytes` does not start with a recognized binary magic
/// (for example, a captured text listing for a replay test).
#[must_use]
pub fn parse(bytes: &[u8]) -> Option<BinarySymbols> {
    parse_checked(bytes, &mut Vec::new())
}

/// [`parse`], and also lists every part of an ELF or Mach-O symbol table
/// that could not be read: a table, entry or name outside the file, or a
/// name with no terminator. Each one can hide a symbol.
pub(crate) fn parse_checked(bytes: &[u8], problems: &mut Vec<String>) -> Option<BinarySymbols> {
    if bytes.starts_with(b"!<arch>\n") {
        return parse_archive(bytes, problems);
    }
    if bytes.starts_with(b"\x7fELF") {
        return parse_elf(bytes, problems);
    }
    if bytes.starts_with(b"\0asm\x01\0\0\0") {
        return parse_wasm(bytes);
    }
    if is_macho_magic(bytes) {
        return parse_macho(bytes, problems);
    }
    if bytes.starts_with(b"MZ") {
        return parse_pe(bytes);
    }
    None
}

fn read_u16(bytes: &[u8], at: usize, le: bool) -> Option<u16> {
    let s = bytes.get(at..at.checked_add(2)?)?;
    let arr = [*s.first()?, *s.get(1)?];
    Some(if le {
        u16::from_le_bytes(arr)
    } else {
        u16::from_be_bytes(arr)
    })
}

fn read_u32(bytes: &[u8], at: usize, le: bool) -> Option<u32> {
    let s = bytes.get(at..at.checked_add(4)?)?;
    let arr = [*s.first()?, *s.get(1)?, *s.get(2)?, *s.get(3)?];
    Some(if le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    })
}

fn read_u64(bytes: &[u8], at: usize, le: bool) -> Option<u64> {
    let s = bytes.get(at..at.checked_add(8)?)?;
    let arr = [
        *s.first()?,
        *s.get(1)?,
        *s.get(2)?,
        *s.get(3)?,
        *s.get(4)?,
        *s.get(5)?,
        *s.get(6)?,
        *s.get(7)?,
    ];
    Some(if le {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    })
}

/// A symbol name at `offset` in a string table: `Err` when the offset is
/// outside the table or the name has no terminator inside it.
fn read_name(table: &[u8], offset: usize) -> Result<Option<String>, ()> {
    let rest = table.get(offset..).ok_or(())?;
    let end = rest.iter().position(|&b| b == 0).ok_or(())?;
    Ok(read_cstr(rest, 0).filter(|_| end > 0))
}

fn read_cstr(table: &[u8], offset: usize) -> Option<String> {
    let rest = table.get(offset..)?;
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    let slice = rest.get(..end)?;
    if slice.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(slice).into_owned())
}

fn parse_archive(bytes: &[u8], problems: &mut Vec<String>) -> Option<BinarySymbols> {
    let mut pos = 8_usize; // after "!<arch>\n"
    let mut symbols = Vec::new();
    let mut arch = None;
    let mut name_format = Format::Elf;
    let mut members = 0_usize;
    let mut elf_has_symtab = false;
    let mut elf_has_dynsym = false;

    while let Some(header) = bytes.get(pos..pos.saturating_add(60)) {
        if header.get(58..60) != Some(b"`\n".as_slice()) {
            break;
        }
        let name_field = std::str::from_utf8(header.get(0..16)?).ok()?.trim();
        let size_str = std::str::from_utf8(header.get(48..58)?).ok()?.trim();
        let size = size_str.parse::<usize>().ok()?;
        let data_start = pos.checked_add(60)?;
        let data_end = data_start.checked_add(size)?;
        let member = bytes.get(data_start..data_end)?;

        // Skip archive symbol index (`/` or `//` or `__.SYMDEF*`).
        let is_index = name_field == "/"
            || name_field == "//"
            || name_field.starts_with("/ ")
            || name_field.starts_with("__.SYMDEF");
        if !is_index {
            // BSD long names `#1/<len>` prefix the member payload with `<len>` bytes of name.
            let payload = if let Some(rest) = name_field.strip_prefix("#1/")
                && let Ok(name_len) = rest.trim().parse::<usize>()
            {
                member.get(name_len..).unwrap_or(member)
            } else {
                member
            };
            if let Some(parsed) = parse_checked(payload, problems) {
                members = members.saturating_add(1);
                if arch.is_none() {
                    arch = parsed.arch;
                    name_format = parsed.name_format;
                }
                elf_has_symtab |= parsed.elf_has_symtab;
                elf_has_dynsym |= parsed.elf_has_dynsym;
                symbols.extend(parsed.symbols);
            }
        }
        pos = data_end.saturating_add(size % 2);
        if members >= 4096 {
            break;
        }
    }

    Some(BinarySymbols {
        kind: BinaryKind::Archive,
        input_kind: InputKind::StaticArchive,
        format_label: format!("ar static archive ({members} object member(s))"),
        arch,
        name_format,
        elf_has_symtab,
        elf_has_dynsym,
        symbols,
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "ELF32 and ELF64 section header and symbol table parsing share one layout pass"
)]
fn parse_elf(bytes: &[u8], problems: &mut Vec<String>) -> Option<BinarySymbols> {
    const SHT_SYMTAB: u32 = 2;
    const SHT_DYNSYM: u32 = 11;
    const STT_SECTION: u8 = 3;
    const STT_FILE: u8 = 4;

    let class = *bytes.get(4)?;
    let le = match *bytes.get(5)? {
        1 => true,
        2 => false,
        _ => return None,
    };
    let e_machine = read_u16(bytes, 18, le)?;
    let arch = match e_machine {
        62 => Some(Arch::X86_64),
        183 => Some(Arch::Aarch64),
        243 => Some(Arch::Riscv64),
        _ => None,
    };
    let is_64 = match class {
        1 => false,
        2 => true,
        _ => return None,
    };

    let (shoff, sh_stride, shnum) = if is_64 {
        (
            usize::try_from(read_u64(bytes, 40, le)?).ok()?,
            usize::from(read_u16(bytes, 58, le)?),
            usize::from(read_u16(bytes, 60, le)?),
        )
    } else {
        (
            usize::try_from(read_u32(bytes, 32, le)?).ok()?,
            usize::from(read_u16(bytes, 46, le)?),
            usize::from(read_u16(bytes, 48, le)?),
        )
    };

    let sh_entry_range = |idx: usize| -> Option<(u32, usize, usize, usize, usize)> {
        let off = idx.checked_mul(sh_stride)?.checked_add(shoff)?;
        if is_64 {
            let sec_kind = read_u32(bytes, off.checked_add(4)?, le)?;
            let sec_offset = usize::try_from(read_u64(bytes, off.checked_add(24)?, le)?).ok()?;
            let sec_size = usize::try_from(read_u64(bytes, off.checked_add(32)?, le)?).ok()?;
            let sec_link = usize::try_from(read_u32(bytes, off.checked_add(40)?, le)?).ok()?;
            let entry_len = usize::try_from(read_u64(bytes, off.checked_add(56)?, le)?).ok()?;
            Some((sec_kind, sec_offset, sec_size, sec_link, entry_len))
        } else {
            let sec_kind = read_u32(bytes, off.checked_add(4)?, le)?;
            let sec_offset = usize::try_from(read_u32(bytes, off.checked_add(16)?, le)?).ok()?;
            let sec_size = usize::try_from(read_u32(bytes, off.checked_add(20)?, le)?).ok()?;
            let sec_link = usize::try_from(read_u32(bytes, off.checked_add(24)?, le)?).ok()?;
            let entry_len = usize::try_from(read_u32(bytes, off.checked_add(36)?, le)?).ok()?;
            Some((sec_kind, sec_offset, sec_size, sec_link, entry_len))
        }
    };

    let mut symbols = Vec::new();
    let mut elf_has_symtab = false;
    let mut elf_has_dynsym = false;

    if shoff > 0 && sh_stride > 0 {
        for idx in 0..shnum.min(65536) {
            let Some((sec_kind, sec_offset, sec_size, sec_link, entry_len)) = sh_entry_range(idx)
            else {
                problems.push(format!(
                    "ELF section header {idx} of {shnum} lies outside the file"
                ));
                break;
            };
            if sec_kind != SHT_SYMTAB && sec_kind != SHT_DYNSYM {
                continue;
            }
            if sec_kind == SHT_SYMTAB {
                elf_has_symtab = true;
            } else {
                elf_has_dynsym = true;
            }
            let min_entry = if is_64 { 24 } else { 16 };
            let entsize = if entry_len >= min_entry {
                entry_len
            } else {
                min_entry
            };
            let section_tag = if sec_kind == SHT_DYNSYM {
                ".dynsym"
            } else {
                ".symtab"
            };
            let Some(strtab) = sh_entry_range(sec_link).and_then(|(_, str_off, str_size, _, _)| {
                bytes.get(str_off..str_off.checked_add(str_size)?)
            }) else {
                problems.push(format!(
                    "ELF {section_tag}: its string table (section {sec_link}) lies outside the file"
                ));
                continue;
            };
            let Some(symtab) = sec_offset
                .checked_add(sec_size)
                .and_then(|end| bytes.get(sec_offset..end))
            else {
                problems.push(format!(
                    "ELF {section_tag}: {sec_size} bytes at offset {sec_offset} lie outside the file"
                ));
                continue;
            };
            let count = symtab.len() / entsize;
            for sym_i in 0..count {
                let Some(pos) = sym_i.checked_mul(entsize) else {
                    break;
                };
                let (st_name, st_info, st_shndx) = if is_64 {
                    let Some(st_name) = read_u32(symtab, pos, le) else {
                        break;
                    };
                    let Some(&st_info) = symtab.get(pos.saturating_add(4)) else {
                        break;
                    };
                    let Some(st_shndx) = read_u16(symtab, pos.saturating_add(6), le) else {
                        break;
                    };
                    (st_name, st_info, st_shndx)
                } else {
                    let Some(st_name) = read_u32(symtab, pos, le) else {
                        break;
                    };
                    let Some(&st_info) = symtab.get(pos.saturating_add(12)) else {
                        break;
                    };
                    let Some(st_shndx) = read_u16(symtab, pos.saturating_add(14), le) else {
                        break;
                    };
                    (st_name, st_info, st_shndx)
                };
                let st_type = st_info & 0x0f;
                if st_type == STT_SECTION || st_type == STT_FILE {
                    continue;
                }
                let name = match usize::try_from(st_name)
                    .map_err(|_| ())
                    .and_then(|at| read_name(strtab, at))
                {
                    Ok(Some(name)) => name,
                    Ok(None) => continue,
                    Err(()) => {
                        problems.push(format!(
                            "ELF {section_tag}: symbol {sym_i} has a name outside its string table or with no terminator"
                        ));
                        continue;
                    }
                };
                // Skip Arm/AArch64/RV mapping markers ($x, $d, $a, $t).
                if name.starts_with('$') {
                    continue;
                }
                let defined = st_shndx != 0;
                symbols.push(BinarySymbol {
                    name,
                    module: None,
                    section: if defined {
                        section_tag.to_owned()
                    } else {
                        "*UND*".to_owned()
                    },
                    defined,
                });
            }
        }
    }

    let bits = if is_64 { "elf64" } else { "elf32" };
    let mach = match e_machine {
        62 => "x86-64",
        183 => "littleaarch64",
        243 => "littleriscv",
        3 => "i386",
        40 => "arm",
        _ => "unknown",
    };
    Some(BinarySymbols {
        kind: BinaryKind::Elf,
        input_kind: InputKind::from_artifact_bytes(bytes),
        format_label: format!("{bits}-{mach}"),
        arch,
        name_format: Format::Elf,
        elf_has_symtab,
        elf_has_dynsym,
        symbols,
    })
}

fn is_macho_magic(bytes: &[u8]) -> bool {
    matches!(
        bytes.get(0..4),
        Some([0xcf, 0xfa, 0xed, 0xfe] | [0xfe, 0xed, 0xfa, 0xcf] | [0xca, 0xfe, 0xba, 0xbe | 0xbf])
    )
}

fn parse_macho(bytes: &[u8], problems: &mut Vec<String>) -> Option<BinarySymbols> {
    let magic = bytes.get(0..4)?;
    if magic == [0xca, 0xfe, 0xba, 0xbe] {
        // Fat / universal Mach-O (32-bit offsets).
        let nfat = usize::try_from(read_u32(bytes, 4, false)?).ok()?;
        if nfat == 0 {
            return None;
        }
        let mut combined: Option<BinarySymbols> = None;
        if nfat > 32 {
            problems.push(format!(
                "Mach-O universal file lists {nfat} slices; only the first 32 were read"
            ));
        }
        for idx in 0..nfat.min(32) {
            let entry = 8_usize.checked_add(idx.checked_mul(20)?)?;
            let off = usize::try_from(read_u32(bytes, entry.checked_add(8)?, false)?).ok()?;
            let size = usize::try_from(read_u32(bytes, entry.checked_add(12)?, false)?).ok()?;
            let slice = bytes.get(off..off.checked_add(size)?)?;
            let parsed = parse_macho_64(slice, problems);
            if parsed.is_none() {
                problems.push(format!(
                    "Mach-O universal slice {idx} is not a readable 64-bit Mach-O file"
                ));
            }
            if let Some(parsed) = parsed {
                if let Some(acc) = combined.as_mut() {
                    acc.symbols.extend(parsed.symbols);
                } else {
                    combined = Some(parsed);
                }
            }
        }
        return combined;
    }
    parse_macho_64(bytes, problems)
}

#[allow(
    clippy::too_many_lines,
    reason = "load commands and the symbol table read best in one pass"
)]
fn parse_macho_64(bytes: &[u8], problems: &mut Vec<String>) -> Option<BinarySymbols> {
    const LC_SYMTAB: u32 = 0x2;
    const N_STAB: u8 = 0xe0;
    const N_TYPE: u8 = 0x0e;
    const N_UNDF: u8 = 0x00;

    let le = match bytes.get(0..4)? {
        [0xcf, 0xfa, 0xed, 0xfe] => true,
        [0xfe, 0xed, 0xfa, 0xcf] => false,
        _ => return None,
    };
    let cputype = read_u32(bytes, 4, le)?;
    let ncmds = usize::try_from(read_u32(bytes, 16, le)?).ok()?;
    let arch = match cputype {
        0x0100_0007 => Some(Arch::X86_64),
        0x0100_000c => Some(Arch::Aarch64),
        _ => None,
    };

    let mut symbols = Vec::new();
    let mut off = 32_usize; // sizeof(mach_header_64)
    for idx in 0..ncmds.min(4096) {
        let Some(cmd) = read_u32(bytes, off, le) else {
            problems.push(format!(
                "Mach-O load command {idx} of {ncmds} lies outside the file"
            ));
            break;
        };
        let Some(cmdsize) =
            read_u32(bytes, off.checked_add(4)?, le).and_then(|v| usize::try_from(v).ok())
        else {
            problems.push(format!(
                "Mach-O load command {idx} of {ncmds} lies outside the file"
            ));
            break;
        };
        if cmdsize < 8 {
            problems.push(format!(
                "Mach-O load command {idx} has a size of {cmdsize} bytes"
            ));
            break;
        }
        if cmd == LC_SYMTAB && cmdsize >= 24 {
            let symoff = usize::try_from(read_u32(bytes, off.checked_add(8)?, le)?).ok()?;
            let nsyms = usize::try_from(read_u32(bytes, off.checked_add(12)?, le)?).ok()?;
            let stroff = usize::try_from(read_u32(bytes, off.checked_add(16)?, le)?).ok()?;
            let strsize = usize::try_from(read_u32(bytes, off.checked_add(20)?, le)?).ok()?;
            let strtab = stroff
                .checked_add(strsize)
                .and_then(|end| bytes.get(stroff..end));
            if strtab.is_none() {
                problems.push(format!(
                    "Mach-O string table ({strsize} bytes at offset {stroff}) lies outside the file"
                ));
            }
            if let Some(strtab) = strtab {
                for sym_i in 0..nsyms {
                    let entry = sym_i
                        .checked_mul(16)
                        .and_then(|d| symoff.checked_add(d))
                        .and_then(|pos| Some((pos, read_u32(bytes, pos, le)?)))
                        .and_then(|(pos, strx)| {
                            Some((
                                usize::try_from(strx).ok()?,
                                *bytes.get(pos.checked_add(4)?)?,
                            ))
                        });
                    let Some((n_strx, n_type)) = entry else {
                        problems.push(format!(
                            "Mach-O symbol table lists {nsyms} entries and entry {sym_i} lies outside the file"
                        ));
                        break;
                    };
                    if (n_type & N_STAB) != 0 {
                        continue;
                    }
                    let name = match read_name(strtab, n_strx) {
                        Ok(Some(name)) => name,
                        Ok(None) => continue,
                        Err(()) => {
                            problems.push(format!(
                                "Mach-O symbol {sym_i} has a name outside the string table or with no terminator"
                            ));
                            continue;
                        }
                    };
                    let defined = (n_type & N_TYPE) != N_UNDF;
                    symbols.push(BinarySymbol {
                        name,
                        module: None,
                        section: if defined {
                            "mach-o".to_owned()
                        } else {
                            "*UND*".to_owned()
                        },
                        defined,
                    });
                }
            }
        }
        off = off.checked_add(cmdsize)?;
    }

    let label = match arch {
        Some(Arch::Aarch64) => "mach-o arm64",
        Some(Arch::X86_64) => "mach-o 64-bit x86-64",
        _ => "mach-o 64-bit",
    };
    Some(BinarySymbols {
        kind: BinaryKind::MachO,
        input_kind: InputKind::from_artifact_bytes(bytes),
        format_label: label.to_owned(),
        arch,
        name_format: Format::MachO,
        elf_has_symtab: false,
        elf_has_dynsym: false,
        symbols,
    })
}

struct PeSection {
    va: u32,
    vsize: u32,
    raw_ptr: u32,
    raw_size: u32,
}

fn rva_to_offset(sections: &[PeSection], rva: u32) -> Option<usize> {
    for sec in sections {
        let span = sec.vsize.max(sec.raw_size);
        if rva >= sec.va && rva < sec.va.saturating_add(span) {
            let delta = rva.checked_sub(sec.va)?;
            if delta < sec.raw_size {
                return usize::try_from(sec.raw_ptr.checked_add(delta)?).ok();
            }
        }
    }
    None
}

#[allow(
    clippy::too_many_lines,
    reason = "PE export, import, and COFF symbol tables share the same section map"
)]
fn parse_pe(bytes: &[u8]) -> Option<BinarySymbols> {
    let pe_off = usize::try_from(read_u32(bytes, 0x3c, true)?).ok()?;
    if bytes.get(pe_off..pe_off.checked_add(4)?) != Some(b"PE\0\0".as_slice()) {
        return None;
    }
    let coff = pe_off.checked_add(4)?;
    let machine = read_u16(bytes, coff, true)?;
    let num_sections = usize::from(read_u16(bytes, coff.checked_add(2)?, true)?);
    let sym_ptr = usize::try_from(read_u32(bytes, coff.checked_add(8)?, true)?).ok()?;
    let num_syms = usize::try_from(read_u32(bytes, coff.checked_add(12)?, true)?).ok()?;
    let opt_size = usize::from(read_u16(bytes, coff.checked_add(16)?, true)?);
    let characteristics = read_u16(bytes, coff.checked_add(18)?, true)?;

    let arch = match machine {
        0x8664 => Some(Arch::X86_64),
        0xaa64 => Some(Arch::Aarch64),
        0x5064 => Some(Arch::Riscv64),
        _ => None,
    };
    let opt_off = coff.checked_add(20)?;
    let sec_off = opt_off.checked_add(opt_size)?;

    let mut sections = Vec::with_capacity(num_sections.min(256));
    for idx in 0..num_sections.min(256) {
        let pos = sec_off.checked_add(idx.checked_mul(40)?)?;
        let vsize = read_u32(bytes, pos.checked_add(8)?, true)?;
        let va = read_u32(bytes, pos.checked_add(12)?, true)?;
        let raw_size = read_u32(bytes, pos.checked_add(16)?, true)?;
        let raw_ptr = read_u32(bytes, pos.checked_add(20)?, true)?;
        sections.push(PeSection {
            va,
            vsize,
            raw_ptr,
            raw_size,
        });
    }

    let mut symbols = Vec::new();

    // 1. PE Optional Header data directories (exports + imports).
    if opt_size >= 2
        && let Some(magic) = read_u16(bytes, opt_off, true)
        && matches!(magic, 0x10b | 0x20b)
    {
        let pe32_plus = magic == 0x20b;
        let dd_rel = if pe32_plus { 112_usize } else { 96_usize };
        let dd_count_rel = dd_rel.saturating_sub(4);
        let num_dd = read_u32(bytes, opt_off.saturating_add(dd_count_rel), true).unwrap_or(0);
        let dd_off = opt_off.saturating_add(dd_rel);

        // Export table (DataDirectory[0])
        if num_dd >= 1
            && opt_size >= dd_rel.saturating_add(8)
            && let (Some(exp_rva), Some(exp_size)) = (
                read_u32(bytes, dd_off, true),
                read_u32(bytes, dd_off.saturating_add(4), true),
            )
            && exp_rva != 0
            && exp_size >= 40
            && let Some(exp_off) = rva_to_offset(&sections, exp_rva)
            && let (Some(num_names), Some(names_rva)) = (
                read_u32(bytes, exp_off.saturating_add(24), true),
                read_u32(bytes, exp_off.saturating_add(32), true),
            )
            && let Some(names_off) = rva_to_offset(&sections, names_rva)
        {
            for i in 0..usize::try_from(num_names).unwrap_or(0).min(65536) {
                let Some(ptr_pos) = i.checked_mul(4).and_then(|d| names_off.checked_add(d)) else {
                    break;
                };
                let Some(name_rva) = read_u32(bytes, ptr_pos, true) else {
                    break;
                };
                if let Some(name_off) = rva_to_offset(&sections, name_rva)
                    && let Some(name) = read_cstr(bytes, name_off)
                {
                    symbols.push(BinarySymbol {
                        name,
                        module: None,
                        section: "export".to_owned(),
                        defined: true,
                    });
                }
            }
        }

        // Import table (DataDirectory[1])
        if num_dd >= 2
            && opt_size >= dd_rel.saturating_add(16)
            && let (Some(imp_rva), Some(imp_size)) = (
                read_u32(bytes, dd_off.saturating_add(8), true),
                read_u32(bytes, dd_off.saturating_add(12), true),
            )
            && imp_rva != 0
            && imp_size >= 20
            && let Some(imp_off) = rva_to_offset(&sections, imp_rva)
        {
            for d in 0..4096_usize {
                let Some(desc) = d.checked_mul(20).and_then(|x| imp_off.checked_add(x)) else {
                    break;
                };
                let (Some(orig_ft), Some(name_rva), Some(ft)) = (
                    read_u32(bytes, desc, true),
                    read_u32(bytes, desc.saturating_add(12), true),
                    read_u32(bytes, desc.saturating_add(16), true),
                ) else {
                    break;
                };
                if orig_ft == 0 && name_rva == 0 && ft == 0 {
                    break;
                }
                let dll = rva_to_offset(&sections, name_rva).and_then(|o| read_cstr(bytes, o));
                let thunk_rva = if orig_ft != 0 { orig_ft } else { ft };
                let Some(thunk_off) = rva_to_offset(&sections, thunk_rva) else {
                    continue;
                };
                let stride = if pe32_plus { 8_usize } else { 4_usize };
                for t in 0..65536_usize {
                    let Some(tpos) = t.checked_mul(stride).and_then(|x| thunk_off.checked_add(x))
                    else {
                        break;
                    };
                    let entry = if pe32_plus {
                        let Some(v) = read_u64(bytes, tpos, true) else {
                            break;
                        };
                        if v == 0 {
                            break;
                        }
                        if (v & (1_u64 << 63)) != 0 {
                            continue; // import by ordinal
                        }
                        u32::try_from(v & 0x7fff_ffff).ok()
                    } else {
                        let Some(v) = read_u32(bytes, tpos, true) else {
                            break;
                        };
                        if v == 0 {
                            break;
                        }
                        if (v & (1_u32 << 31)) != 0 {
                            continue; // import by ordinal
                        }
                        Some(v & 0x7fff_ffff)
                    };
                    if let Some(hint_name_rva) = entry
                        && let Some(hint_off) = rva_to_offset(&sections, hint_name_rva)
                        && let Some(name) = read_cstr(bytes, hint_off.saturating_add(2))
                    {
                        symbols.push(BinarySymbol {
                            name,
                            module: dll.clone(),
                            section: "*UND*".to_owned(),
                            defined: false,
                        });
                    }
                }
            }
        }
    }

    // 2. Optional COFF symbol table.
    if sym_ptr > 0 && num_syms > 0 {
        let strtab_off = num_syms
            .checked_mul(18)
            .and_then(|len| sym_ptr.checked_add(len));
        let mut idx = 0_usize;
        while idx < num_syms.min(1_000_000) {
            let Some(pos) = idx.checked_mul(18).and_then(|d| sym_ptr.checked_add(d)) else {
                break;
            };
            let Some(rec) = bytes.get(pos..pos.saturating_add(18)) else {
                break;
            };
            let aux = usize::from(*rec.get(17).unwrap_or(&0));
            let sec_num = read_u16(rec, 12, true).map_or(0_i16, u16::cast_signed);
            let name = if read_u32(rec, 0, true) == Some(0) {
                read_u32(rec, 4, true)
                    .and_then(|o| usize::try_from(o).ok())
                    .and_then(|o| {
                        strtab_off.and_then(|base| read_cstr(bytes, base.checked_add(o)?))
                    })
            } else {
                let raw = rec.get(0..8).unwrap_or(&[]);
                let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                let slice = raw.get(..end).unwrap_or(&[]);
                (!slice.is_empty()).then(|| String::from_utf8_lossy(slice).into_owned())
            };
            if let Some(name) = name
                && !name.starts_with('.')
                && sec_num >= 0
            {
                let defined = sec_num > 0;
                symbols.push(BinarySymbol {
                    name,
                    module: None,
                    section: if defined {
                        "coff".to_owned()
                    } else {
                        "*UND*".to_owned()
                    },
                    defined,
                });
            }
            idx = idx.saturating_add(1).saturating_add(aux);
        }
    }

    let is_dll = (characteristics & 0x2000) != 0;
    let mach_label = match machine {
        0x8664 => "x86-64",
        0xaa64 => "aarch64",
        0x5064 => "riscv64",
        0x014c => "i386",
        _ => "unknown",
    };
    Some(BinarySymbols {
        kind: BinaryKind::Pe,
        input_kind: if is_dll {
            InputKind::SharedLibrary
        } else {
            InputKind::Executable
        },
        format_label: format!("pe-{mach_label}"),
        arch,
        name_format: Format::Elf,
        elf_has_symtab: false,
        elf_has_dynsym: false,
        symbols,
    })
}

fn read_uleb128(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let mut result = 0_u32;
    let mut shift = 0_u32;
    for _ in 0..5 {
        let byte = *bytes.get(*pos)?;
        *pos = pos.checked_add(1)?;
        result |= u32::from(byte & 0x7f).checked_shl(shift)?;
        if (byte & 0x80) == 0 {
            return Some(result);
        }
        shift = shift.saturating_add(7);
    }
    None
}

fn read_wasm_name(bytes: &[u8], pos: &mut usize) -> Option<String> {
    let len = usize::try_from(read_uleb128(bytes, pos)?).ok()?;
    let end = pos.checked_add(len)?;
    let slice = bytes.get(*pos..end)?;
    *pos = end;
    Some(String::from_utf8_lossy(slice).into_owned())
}

fn skip_wasm_limits(bytes: &[u8], pos: &mut usize) -> Option<()> {
    let flags = *bytes.get(*pos)?;
    *pos = pos.checked_add(1)?;
    let _ = read_uleb128(bytes, pos)?;
    if (flags & 0x01) != 0 {
        let _ = read_uleb128(bytes, pos)?;
    }
    Some(())
}

#[allow(
    clippy::too_many_lines,
    reason = "WebAssembly import, export, and custom name sections are walked in one linear scan"
)]
fn parse_wasm(bytes: &[u8]) -> Option<BinarySymbols> {
    if !bytes.starts_with(b"\0asm\x01\0\0\0") {
        return None;
    }
    let mut pos = 8_usize;
    let mut symbols = Vec::new();

    while pos < bytes.len() {
        let sec_id = *bytes.get(pos)?;
        pos = pos.checked_add(1)?;
        let sec_len = usize::try_from(read_uleb128(bytes, &mut pos)?).ok()?;
        let sec_end = pos.checked_add(sec_len)?;
        let payload = bytes.get(pos..sec_end)?;
        pos = sec_end;

        match sec_id {
            // Import section
            2 => {
                let mut cur = 0_usize;
                if let Some(count) = read_uleb128(payload, &mut cur) {
                    for _ in 0..count {
                        let (Some(module), Some(field), Some(&kind)) = (
                            read_wasm_name(payload, &mut cur),
                            read_wasm_name(payload, &mut cur),
                            payload.get(cur),
                        ) else {
                            break;
                        };
                        cur = cur.saturating_add(1);
                        let ok = match kind {
                            // func typeidx
                            0x00 => read_uleb128(payload, &mut cur).is_some(),
                            // table: reftype + limits
                            0x01 => {
                                cur = cur.saturating_add(1);
                                skip_wasm_limits(payload, &mut cur).is_some()
                            }
                            // memory: limits
                            0x02 => skip_wasm_limits(payload, &mut cur).is_some(),
                            // global: valtype + mutability
                            0x03 => {
                                cur = cur.saturating_add(2);
                                cur <= payload.len()
                            }
                            // tag: attr + typeidx
                            0x04 => {
                                cur = cur.saturating_add(1);
                                read_uleb128(payload, &mut cur).is_some()
                            }
                            _ => false,
                        };
                        if !ok {
                            break;
                        }
                        symbols.push(BinarySymbol {
                            name: field,
                            module: Some(module),
                            section: "import".to_owned(),
                            defined: false,
                        });
                    }
                }
            }
            // Export section
            7 => {
                let mut cur = 0_usize;
                if let Some(count) = read_uleb128(payload, &mut cur) {
                    for _ in 0..count {
                        let Some(name) = read_wasm_name(payload, &mut cur) else {
                            break;
                        };
                        if payload.get(cur).is_none() {
                            break;
                        }
                        cur = cur.saturating_add(1);
                        if read_uleb128(payload, &mut cur).is_none() {
                            break;
                        }
                        symbols.push(BinarySymbol {
                            name,
                            module: None,
                            section: "export".to_owned(),
                            defined: true,
                        });
                    }
                }
            }
            // Custom section: check for standard `"name"` section.
            0 => {
                let mut cur = 0_usize;
                if read_wasm_name(payload, &mut cur).as_deref() == Some("name") {
                    while cur < payload.len() {
                        let Some(&sub_id) = payload.get(cur) else {
                            break;
                        };
                        cur = cur.saturating_add(1);
                        let Some(sub_len) =
                            read_uleb128(payload, &mut cur).and_then(|v| usize::try_from(v).ok())
                        else {
                            break;
                        };
                        let Some(sub_end) = cur.checked_add(sub_len) else {
                            break;
                        };
                        let Some(sub) = payload.get(cur..sub_end) else {
                            break;
                        };
                        cur = sub_end;
                        if sub_id == 1 {
                            // Function names subsection
                            let mut sc = 0_usize;
                            if let Some(count) = read_uleb128(sub, &mut sc) {
                                for _ in 0..count {
                                    if read_uleb128(sub, &mut sc).is_none() {
                                        break;
                                    }
                                    let Some(name) = read_wasm_name(sub, &mut sc) else {
                                        break;
                                    };
                                    symbols.push(BinarySymbol {
                                        name,
                                        module: None,
                                        section: "name".to_owned(),
                                        defined: true,
                                    });
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Some(BinarySymbols {
        kind: BinaryKind::Wasm,
        input_kind: InputKind::WasmModule,
        format_label: "wasm32".to_owned(),
        arch: None,
        name_format: Format::Elf,
        elf_has_symtab: false,
        elf_has_dynsym: false,
        symbols,
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "synthetic binary fixtures use fixed header offsets"
)]
mod tests {
    use super::{BinaryKind, parse};
    use crate::model::{Arch, InputKind};

    fn push_uleb(out: &mut Vec<u8>, mut val: u32) {
        loop {
            let mut byte = (val & 0x7f) as u8;
            val >>= 7;
            if val != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if val == 0 {
                break;
            }
        }
    }

    fn wasm_section(id: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![id];
        push_uleb(&mut out, u32::try_from(payload.len()).unwrap());
        out.extend_from_slice(payload);
        out
    }

    fn elf64_sample() -> Vec<u8> {
        // Minimal ELF64 LE executable with .symtab + .strtab + .dynsym + .dynstr.
        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // 64-bit
        buf[5] = 1; // LE
        buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64

        let strtab_off = buf.len();
        buf.extend_from_slice(b"\0hello_entry\0__udivti3\0");
        let strtab_sz = buf.len() - strtab_off;

        let dynstr_off = buf.len();
        buf.extend_from_slice(b"\0memcmp\0");
        let dynstr_sz = buf.len() - dynstr_off;

        let symtab_off = buf.len();
        // Null sym
        buf.extend_from_slice(&[0u8; 24]);
        // Defined FUNC hello_entry (st_name=1, STT_FUNC=2, shndx=1)
        let mut s1 = [0u8; 24];
        s1[0..4].copy_from_slice(&1u32.to_le_bytes());
        s1[4] = 0x12; // STB_GLOBAL | STT_FUNC
        s1[6..8].copy_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&s1);
        // Undefined __udivti3 (st_name=13, shndx=0)
        let mut s2 = [0u8; 24];
        s2[0..4].copy_from_slice(&13u32.to_le_bytes());
        s2[4] = 0x10; // STB_GLOBAL | STT_NOTYPE
        buf.extend_from_slice(&s2);
        let symtab_sz = buf.len() - symtab_off;

        let dynsym_off = buf.len();
        buf.extend_from_slice(&[0u8; 24]);
        let mut d1 = [0u8; 24];
        d1[0..4].copy_from_slice(&1u32.to_le_bytes());
        d1[4] = 0x12;
        buf.extend_from_slice(&d1);
        let dynsym_sz = buf.len() - dynsym_off;

        let shoff = buf.len();
        let write_sh = |buf: &mut Vec<u8>, ty: u32, off: usize, sz: usize, link: u32, ent: u64| {
            let mut sh = [0u8; 64];
            sh[4..8].copy_from_slice(&ty.to_le_bytes());
            sh[24..32].copy_from_slice(&(off as u64).to_le_bytes());
            sh[32..40].copy_from_slice(&(sz as u64).to_le_bytes());
            sh[40..44].copy_from_slice(&link.to_le_bytes());
            sh[56..64].copy_from_slice(&ent.to_le_bytes());
            buf.extend_from_slice(&sh);
        };
        write_sh(&mut buf, 0, 0, 0, 0, 0); // 0: NULL
        write_sh(&mut buf, 3, strtab_off, strtab_sz, 0, 0); // 1: .strtab
        write_sh(&mut buf, 3, dynstr_off, dynstr_sz, 0, 0); // 2: .dynstr
        write_sh(&mut buf, 2, symtab_off, symtab_sz, 1, 24); // 3: .symtab
        write_sh(&mut buf, 11, dynsym_off, dynsym_sz, 2, 24); // 4: .dynsym

        buf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&5u16.to_le_bytes());

        buf
    }

    #[test]
    fn parses_elf64_defined_and_undefined_symbols() {
        let buf = elf64_sample();
        let parsed = parse(&buf).unwrap();
        assert_eq!(parsed.kind, BinaryKind::Elf);
        assert_eq!(parsed.arch, Some(Arch::X86_64));
        assert!(parsed.elf_has_symtab && parsed.elf_has_dynsym);
        assert!(
            parsed
                .symbols
                .iter()
                .any(|s| s.name == "hello_entry" && s.defined)
        );
        assert!(
            parsed
                .symbols
                .iter()
                .any(|s| s.name == "__udivti3" && !s.defined)
        );
        assert!(
            parsed
                .symbols
                .iter()
                .any(|s| s.name == "memcmp" && !s.defined)
        );
    }

    fn macho_sample() -> Vec<u8> {
        let mut buf = vec![0u8; 32 + 24];
        buf[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]); // MH_MAGIC_64 LE
        buf[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // ARM64
        buf[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        buf[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds = 1

        let symoff = buf.len();
        // 2 nlist_64 entries (16 bytes each)
        // Entry 0: defined _main (n_strx=1, n_type=0x0f N_SECT|N_EXT)
        let mut n0 = [0u8; 16];
        n0[0..4].copy_from_slice(&1u32.to_le_bytes());
        n0[4] = 0x0f;
        buf.extend_from_slice(&n0);
        // Entry 1: undefined _memcmp (n_strx=7, n_type=0x01 N_UNDF|N_EXT)
        let mut n1 = [0u8; 16];
        n1[0..4].copy_from_slice(&7u32.to_le_bytes());
        n1[4] = 0x01;
        buf.extend_from_slice(&n1);

        let stroff = buf.len();
        buf.extend_from_slice(b"\0_main\0_memcmp\0");
        let strsize = buf.len() - stroff;

        // LC_SYMTAB at offset 32
        buf[32..36].copy_from_slice(&2u32.to_le_bytes());
        buf[36..40].copy_from_slice(&24u32.to_le_bytes());
        buf[40..44].copy_from_slice(&u32::try_from(symoff).unwrap().to_le_bytes());
        buf[44..48].copy_from_slice(&2u32.to_le_bytes());
        buf[48..52].copy_from_slice(&u32::try_from(stroff).unwrap().to_le_bytes());
        buf[52..56].copy_from_slice(&u32::try_from(strsize).unwrap().to_le_bytes());

        buf
    }

    #[test]
    fn parses_macho_lc_symtab_defined_and_undefined() {
        let buf = macho_sample();
        let parsed = parse(&buf).unwrap();
        assert_eq!(parsed.kind, BinaryKind::MachO);
        assert_eq!(parsed.arch, Some(Arch::Aarch64));
        assert!(
            parsed
                .symbols
                .iter()
                .any(|s| s.name == "_main" && s.defined)
        );
        assert!(
            parsed
                .symbols
                .iter()
                .any(|s| s.name == "_memcmp" && !s.defined)
        );
    }

    #[test]
    fn parses_pe_exports_and_imports() {
        // Minimal PE32+ DLL with 1 section holding export + import tables at RVA 0x1000 / raw 0x200.
        let mut buf = vec![0u8; 0x400];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        let pe = 0x80;
        buf[pe..pe + 4].copy_from_slice(b"PE\0\0");
        let coff = pe + 4;
        buf[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
        buf[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        let opt_size = 112 + 16; // enough for 2 data directories
        buf[coff + 16..coff + 18].copy_from_slice(&u16::try_from(opt_size).unwrap().to_le_bytes());
        buf[coff + 18..coff + 20].copy_from_slice(&0x2000u16.to_le_bytes()); // DLL

        let opt = coff + 20;
        buf[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
        buf[opt + 108..opt + 112].copy_from_slice(&2u32.to_le_bytes()); // NumberOfRvaAndSizes
        // Export dir at RVA 0x1000 size 40
        buf[opt + 112..opt + 116].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[opt + 116..opt + 120].copy_from_slice(&40u32.to_le_bytes());
        // Import dir at RVA 0x1080 size 40
        buf[opt + 120..opt + 124].copy_from_slice(&0x1080u32.to_le_bytes());
        buf[opt + 124..opt + 128].copy_from_slice(&40u32.to_le_bytes());

        let sec = opt + opt_size;
        buf[sec..sec + 6].copy_from_slice(b".rdata");
        buf[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes()); // vsize
        buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // va
        buf[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes()); // raw_size
        buf[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // raw_ptr

        // Export directory at raw 0x200 (RVA 0x1000)
        buf[0x200 + 24..0x200 + 28].copy_from_slice(&1u32.to_le_bytes()); // NumberOfNames
        buf[0x200 + 32..0x200 + 36].copy_from_slice(&0x1040u32.to_le_bytes()); // AddressOfNames
        buf[0x240..0x244].copy_from_slice(&0x1050u32.to_le_bytes()); // name RVA
        buf[0x250..0x25a].copy_from_slice(b"ct_select\0");

        // Import directory at raw 0x280 (RVA 0x1080)
        buf[0x280..0x284].copy_from_slice(&0x10c0u32.to_le_bytes()); // OriginalFirstThunk
        buf[0x280 + 12..0x280 + 16].copy_from_slice(&0x10e0u32.to_le_bytes()); // DLL name RVA
        // Thunk array at raw 0x2c0 (RVA 0x10c0): 8-byte RVA to hint/name + 0 terminator
        buf[0x2c0..0x2c8].copy_from_slice(&0x1100u64.to_le_bytes());
        buf[0x2e0..0x2eb].copy_from_slice(b"msvcrt.dll\0");
        buf[0x302..0x309].copy_from_slice(b"memcmp\0");

        let parsed = parse(&buf).unwrap();
        assert_eq!(parsed.kind, BinaryKind::Pe);
        assert_eq!(parsed.input_kind, InputKind::SharedLibrary);
        assert_eq!(parsed.arch, Some(Arch::X86_64));
        assert!(
            parsed
                .symbols
                .iter()
                .any(|s| s.name == "ct_select" && s.defined)
        );
        assert!(parsed.symbols.iter().any(|s| s.name == "memcmp"
            && !s.defined
            && s.module.as_deref() == Some("msvcrt.dll")));
    }

    #[test]
    fn parses_wasm_imports_exports_and_name_section() {
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        // Import section: 1 func import env::memcmp
        let mut imp = vec![1, 3];
        imp.extend_from_slice(b"env");
        imp.push(6);
        imp.extend_from_slice(b"memcmp");
        imp.extend_from_slice(&[0x00, 0x00]); // func type 0
        wasm.extend(wasm_section(2, &imp));

        // Export section: 1 func export "entry"
        let mut exp = vec![1, 5];
        exp.extend_from_slice(b"entry");
        exp.extend_from_slice(&[0x00, 0x01]);
        wasm.extend(wasm_section(7, &exp));

        // Custom "name" section with function name subsection (id=1): func 1 -> "aes_encrypt"
        let mut sub = vec![1, 1, 11];
        sub.extend_from_slice(b"aes_encrypt");
        let mut custom = vec![4];
        custom.extend_from_slice(b"name");
        custom.push(1); // subsection 1: function names
        push_uleb(&mut custom, u32::try_from(sub.len()).unwrap());
        custom.extend(sub);
        wasm.extend(wasm_section(0, &custom));

        let parsed = parse(&wasm).unwrap();
        assert_eq!(parsed.kind, BinaryKind::Wasm);
        assert_eq!(parsed.input_kind, InputKind::WasmModule);
        assert!(
            parsed
                .symbols
                .iter()
                .any(|s| s.name == "memcmp" && !s.defined && s.module.as_deref() == Some("env"))
        );
        assert!(
            parsed
                .symbols
                .iter()
                .any(|s| s.name == "entry" && s.defined)
        );
        assert!(
            parsed
                .symbols
                .iter()
                .any(|s| s.name == "aes_encrypt" && s.defined)
        );
    }

    fn problems(bytes: &[u8]) -> Vec<String> {
        let mut problems = Vec::new();
        let _ = super::parse_checked(bytes, &mut problems);
        problems
    }

    #[test]
    fn whole_tables_report_no_problems() {
        assert_eq!(problems(&elf64_sample()), Vec::<String>::new());
        assert_eq!(problems(&macho_sample()), Vec::<String>::new());
    }

    #[test]
    fn unreadable_elf_symbol_tables_are_reported() {
        let sample = elf64_sample();
        let shoff =
            usize::try_from(u64::from_le_bytes(sample[40..48].try_into().unwrap())).unwrap();
        let header = |idx: usize| shoff + idx * 64;
        // .symtab moved past the end of the file.
        let mut buf = sample.clone();
        let at = header(3) + 24;
        buf[at..at + 8].copy_from_slice(&0x10_0000_u64.to_le_bytes());
        assert!(
            problems(&buf).iter().any(|p| p.contains(".symtab")),
            "{:?}",
            problems(&buf)
        );
        // .strtab cut short, so `hello_entry` has no terminator.
        let mut buf = sample.clone();
        let at = header(1) + 32;
        buf[at..at + 8].copy_from_slice(&5_u64.to_le_bytes());
        assert!(problems(&buf).iter().any(|p| p.contains("no terminator")));
        // A name offset past the string table.
        let mut buf = sample.clone();
        let symtab = usize::try_from(u64::from_le_bytes(
            buf[header(3) + 24..header(3) + 32].try_into().unwrap(),
        ))
        .unwrap();
        buf[symtab + 24..symtab + 28].copy_from_slice(&999_u32.to_le_bytes());
        assert!(!problems(&buf).is_empty());
        // Fewer section headers in the file than the header says.
        let mut buf = sample;
        buf[60..62].copy_from_slice(&9_u16.to_le_bytes());
        assert!(
            problems(&buf)
                .iter()
                .any(|p| p.contains("section header 5 of 9"))
        );
    }

    #[test]
    fn unreadable_macho_symbol_tables_are_reported() {
        let sample = macho_sample();
        // The string table ends inside `_memcmp`.
        let mut buf = sample.clone();
        buf[52..56].copy_from_slice(&10_u32.to_le_bytes());
        assert!(problems(&buf).iter().any(|p| p.contains("no terminator")));
        // More entries than the file holds.
        let mut buf = sample.clone();
        buf[44..48].copy_from_slice(&1000_u32.to_le_bytes());
        assert!(
            problems(&buf)
                .iter()
                .any(|p| p.contains("lists 1000 entries"))
        );
        // The string table past the end of the file.
        let mut buf = sample.clone();
        buf[48..52].copy_from_slice(&0x10_0000_u32.to_le_bytes());
        assert!(problems(&buf).iter().any(|p| p.contains("string table")));
        // The file ends inside the load commands.
        let mut buf = sample;
        buf.truncate(34);
        assert!(
            problems(&buf)
                .iter()
                .any(|p| p.contains("load command 0 of 1"))
        );
    }
}
