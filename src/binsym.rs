//! Zero-dependency binary symbol-table reader for ELF, Mach-O, PE, and WebAssembly.
//!
//! Reads both defined and undefined/imported symbols directly from artifact bytes
//! so artifact-wide `forbid_symbols` and `require_symbols` checks cover `.symtab`,
//! `.dynsym`, Mach-O `LC_SYMTAB`, PE export/import/COFF tables, static archives,
//! and WebAssembly import/export/`name` sections without external crates.

mod functions;
mod imports;
mod machine;
mod thin;
mod universal;

use self::functions::Named;
#[cfg(test)]
pub(crate) use self::imports::tests::{library, riscv};
pub(crate) use self::imports::{CodeMap, code_map};
use self::machine::Machine;
pub(crate) use self::thin::fill_thin_archive;
pub(crate) use self::universal::programs;
use std::collections::{BTreeMap, BTreeSet};

use crate::model::{Arch, Format, InputKind, coff_header};
use crate::report::count;

/// Container format recognized by [`parse`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinaryKind {
    /// 32- or 64-bit ELF object, shared library, or executable.
    Elf,
    /// 64-bit Mach-O or universal (fat) Mach-O binary.
    MachO,
    /// Portable Executable (PE32 / PE32+), or a COFF object file.
    Pe,
    /// WebAssembly binary module.
    Wasm,
    /// Unix `ar` static archive.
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
    /// Architecture when known to toolmark's instruction model. None for a
    /// universal file with programs for several architectures.
    pub arch: Option<Arch>,
    /// Symbol naming convention (`Format::MachO` strips one leading `_`).
    /// 32-bit Windows objects have it too. Import and export tables do not.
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
    parse_checked(bytes, &mut Gaps::default())
}

/// What [`parse_checked`] could not tell about a file's symbols.
#[derive(Debug, Default)]
pub(crate) struct Gaps {
    /// Parts of the file that could not be read, such as a table, entry or
    /// name outside the file. Each one can hide a symbol.
    pub unread: Vec<String>,
    /// How many more there were after the first [`Gaps::SHOWN`].
    pub more: usize,
    /// Symbols a whole file leaves without a name, such as the internal
    /// functions of a stripped module.
    pub unnamed: Vec<String>,
    /// What a complete reading of the names still does not cover.
    pub limits: Vec<String>,
    /// The processors that the file, or its members, say they are for.
    pub machines: BTreeSet<Machine>,
}

impl Gaps {
    /// A damaged file can have one bad name per symbol.
    const SHOWN: usize = 20;

    fn skipped(&mut self, part: String) {
        if self.unread.len() < Self::SHOWN {
            self.unread.push(part);
        } else {
            self.more = self.more.saturating_add(1);
        }
    }

    /// Every program of a universal file can have the same note.
    fn nameless(&mut self, note: String) {
        if !self.unnamed.contains(&note) {
            self.unnamed.push(note);
        }
    }
}

/// The notes about the members of an archive, each once and with the names of
/// the members it is about.
#[derive(Default)]
struct MemberNotes {
    unnamed: BTreeMap<String, Vec<String>>,
    limits: BTreeMap<String, Vec<String>>,
}

impl MemberNotes {
    /// Takes the notes from `own`, what the reader could not tell about
    /// `member`, and leaves the unread parts for `gaps`.
    fn add(&mut self, member: &str, own: Gaps, gaps: &mut Gaps) {
        for part in own.unread {
            gaps.skipped(format!("archive member `{member}`: {part}"));
        }
        gaps.more = gaps.more.saturating_add(own.more);
        gaps.machines.extend(own.machines);
        for (notes, new) in [
            (&mut self.unnamed, own.unnamed),
            (&mut self.limits, own.limits),
        ] {
            for note in new {
                notes.entry(note).or_default().push(format!("`{member}`"));
            }
        }
    }

    fn report(self, gaps: &mut Gaps) {
        const SHOWN: usize = 5;
        let text = |(note, mut members): (String, Vec<String>)| {
            let more = members.len().saturating_sub(SHOWN);
            if more > 0 {
                members.truncate(SHOWN);
                members.push(format!("{more} more"));
            }
            let last = members.pop().unwrap_or_default();
            if members.is_empty() {
                format!("{note} (archive member {last})")
            } else {
                format!("{note} (archive members {} and {last})", members.join(", "))
            }
        };
        gaps.unnamed.extend(self.unnamed.into_iter().map(text));
        gaps.limits.extend(self.limits.into_iter().map(text));
    }
}

/// Whether `name` is one of the marks that Arm, AArch64 and RISC-V files keep
/// where code and data meet: `$a`, `$d`, `$t` or `$x`, alone, with a number
/// (`$d.12`) or with a RISC-V instruction set (`$xrv64i2p1_m2p0`).
pub(crate) fn is_mapping_symbol(name: &str) -> bool {
    let Some(rest) = name
        .strip_prefix('$')
        .and_then(|name| name.strip_prefix(['a', 'd', 't', 'x']))
    else {
        return false;
    };
    let set = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_';
    rest.is_empty()
        || rest
            .strip_prefix('.')
            .is_some_and(|number| number.bytes().all(|b| b.is_ascii_digit()))
        || (rest.starts_with("rv") && name.starts_with("$x") && rest.bytes().all(set))
}

/// [`parse`], and also lists what could not be read.
pub(crate) fn parse_checked(bytes: &[u8], gaps: &mut Gaps) -> Option<BinarySymbols> {
    if is_archive(bytes) {
        return Some(parse_archive(bytes, gaps, true));
    }
    if universal::is_universal(bytes) {
        return parse_universal(bytes, gaps, true);
    }
    parse_object(bytes, gaps)
}

fn is_archive(bytes: &[u8]) -> bool {
    bytes.starts_with(b"!<arch>\n")
}

/// Reads a file that holds no other file.
fn parse_object(bytes: &[u8], gaps: &mut Gaps) -> Option<BinarySymbols> {
    if bytes.starts_with(b"\x7fELF") {
        return parse_elf(bytes, gaps);
    }
    if let Some(sections) = bytes.strip_prefix(b"\0asm\x01\0\0\0") {
        gaps.machines.insert(machine::WASM);
        return Some(parse_wasm(sections, gaps));
    }
    if is_macho_magic(bytes) {
        return parse_macho(bytes, gaps);
    }
    if bytes.starts_with(b"MZ") {
        return parse_pe(bytes, gaps);
    }
    if let Some(symbol) = import_member(bytes) {
        let number = read_u16(bytes, 6, true);
        gaps.machines.extend(number.and_then(machine::of_pe));
        return Some(symbol);
    }
    parse_coff(bytes, gaps)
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

/// A member name from an `ar` header: short, GNU long (`/123`, an offset in
/// the `//` member) or BSD long (`#1/20`, the first bytes of the member).
/// Returns the name and the member's own content.
fn archive_member<'a>(field: &str, long_names: &[u8], member: &'a [u8]) -> (String, &'a [u8]) {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    if let Some(len) = field.strip_prefix("#1/").and_then(|n| n.parse().ok())
        && let Some((name, content)) = member.split_at_checked(len)
    {
        let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
        return (text(name.get(..end).unwrap_or(name)), content);
    }
    if let Some(at) = field.strip_prefix('/').and_then(|n| n.parse().ok())
        && let Some(rest) = long_names.get(at..)
    {
        let name = rest.split(|&b| b == b'\n' || b == 0).next().unwrap_or(rest);
        return (text(name.strip_suffix(b"/").unwrap_or(name)), member);
    }
    let short = field.strip_suffix('/').filter(|name| !name.is_empty());
    (short.unwrap_or(field).to_owned(), member)
}

/// Reads the members of an archive, also universal files if `universal` is set.
/// Files in files in files only come from someone who wants to exhaust the
/// reader.
fn parse_archive(bytes: &[u8], gaps: &mut Gaps, universal: bool) -> BinarySymbols {
    let mut pos = 8_usize; // after "!<arch>\n"
    let mut symbols = Vec::new();
    let mut arch = None;
    let mut name_format = Format::Elf;
    let mut members = 0_usize;
    let mut elf_has_symtab = false;
    let mut elf_has_dynsym = false;
    let mut long_names: &[u8] = &[];
    let mut notes = MemberNotes::default();

    while pos < bytes.len() {
        let header = bytes
            .get(pos..pos.saturating_add(60))
            .filter(|header| header.ends_with(b"`\n"));
        let field = |range: std::ops::Range<usize>| {
            let raw = header.and_then(|header| header.get(range)).unwrap_or(&[]);
            String::from_utf8_lossy(raw).trim().to_owned()
        };
        let Ok(size) = field(48..58).parse::<usize>() else {
            gaps.skipped(format!(
                "archive member header at offset {pos} is not readable"
            ));
            break;
        };
        let start = pos.saturating_add(60);
        let end = start.saturating_add(size);
        let (name, Some(member)) = (field(0..16), bytes.get(start..end)) else {
            gaps.skipped(format!(
                "archive member at offset {pos} has {size} bytes and runs past the end of the file"
            ));
            break;
        };
        let is_first = pos == 8;
        pos = end.saturating_add(size % 2);
        if name == "//" {
            long_names = member;
        }
        // Symbol indexes and name tables: `/`, `//`, `/SYM64/` and `/<...>/`.
        let is_table = matches!(name.as_str(), "/" | "//" | "/SYM64/") || name.starts_with("/<");
        let (name, content) = archive_member(&name, long_names, member);
        // On BSD and macOS the index is the first member. Its names could also
        // belong to an object file further on.
        let is_index = matches!(
            name.as_str(),
            "__.SYMDEF" | "__.SYMDEF SORTED" | "__.SYMDEF_64" | "__.SYMDEF_64 SORTED"
        );
        // `rustc` stores its metadata as `lib.rmeta`, on some targets outside
        // any object file.
        let is_metadata = name == "lib.rmeta" && content.starts_with(b"rust");
        if is_table || (is_index && is_first) || is_metadata {
            continue;
        }
        let mut own = Gaps::default();
        let parsed = if universal && universal::is_universal(content) {
            parse_universal(content, &mut own, false)
        } else {
            parse_object(content, &mut own)
        };
        let Some(parsed) = parsed else {
            if is_index {
                continue;
            }
            let what = if content.starts_with(b"BC\xc0\xde")
                || content.starts_with(b"\xde\xc0\x17\x0b")
            {
                "LLVM bitcode from a build with link-time optimization, which has no symbol table"
            } else {
                "not an object file this reader knows"
            };
            gaps.skipped(format!("archive member `{name}` is {what}"));
            continue;
        };
        notes.add(&name, own, gaps);
        members = members.saturating_add(1);
        if arch.is_none() {
            arch = parsed.arch;
            name_format = parsed.name_format;
        }
        elf_has_symtab |= parsed.elf_has_symtab;
        elf_has_dynsym |= parsed.elf_has_dynsym;
        symbols.extend(parsed.symbols);
    }
    notes.report(gaps);

    BinarySymbols {
        kind: BinaryKind::Archive,
        input_kind: InputKind::StaticArchive,
        format_label: format!("ar static archive ({})", count(members, "object member")),
        arch,
        name_format,
        elf_has_symtab,
        elf_has_dynsym,
        symbols,
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "ELF32 and ELF64 section header and symbol table parsing share one layout pass"
)]
fn parse_elf(bytes: &[u8], gaps: &mut Gaps) -> Option<BinarySymbols> {
    const SHT_SYMTAB: u32 = 2;
    const SHT_DYNSYM: u32 = 11;
    const ET_REL: u16 = 1;
    const ET_EXEC: u16 = 2;
    const ET_DYN: u16 = 3;
    const STB_LOCAL: u8 = 0;
    const STT_SECTION: u8 = 3;
    const STT_FILE: u8 = 4;

    let class = *bytes.get(4)?;
    let le = match *bytes.get(5)? {
        1 => true,
        2 => false,
        _ => return None,
    };
    let e_type = read_u16(bytes, 16, le)?;
    let is_object = e_type == ET_REL;
    let e_machine = read_u16(bytes, 18, le)?;
    let arch = match e_machine {
        62 if class == 2 => Some(Arch::X86_64),
        183 if class == 2 => Some(Arch::Aarch64),
        243 if class == 2 => Some(Arch::Riscv64),
        _ => None,
    };
    let is_64 = match class {
        1 => false,
        2 => true,
        _ => return None,
    };

    gaps.machines.extend(machine::of_elf(e_machine, is_64));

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

    let mut named = Named::default();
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

    // A file with 65,280 sections or more has 0 here and keeps the count in
    // the size field of section 0.
    let shnum = match shnum {
        0 if shoff > 0 => sh_entry_range(0).map_or(1, |(_, _, count, _, _)| count),
        _ => shnum,
    };

    let mut symbols = Vec::new();
    let mut elf_has_symtab = false;
    let mut elf_has_dynsym = false;

    if shoff > 0 && sh_stride < if is_64 { 64 } else { 40 } {
        gaps.skipped(format!(
            "ELF section headers of {sh_stride} bytes are too short"
        ));
    } else if shoff > 0 {
        for idx in 0..shnum {
            let Some((sec_kind, sec_offset, sec_size, sec_link, entry_len)) = sh_entry_range(idx)
            else {
                gaps.skipped(format!(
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
            let entsize = if is_64 { 24 } else { 16 };
            let section_tag = if sec_kind == SHT_DYNSYM {
                ".dynsym"
            } else {
                ".symtab"
            };
            let Some(strtab) = sh_entry_range(sec_link).and_then(|(_, str_off, str_size, _, _)| {
                bytes.get(str_off..str_off.checked_add(str_size)?)
            }) else {
                gaps.skipped(format!(
                    "ELF {section_tag}: its string table (section {sec_link}) lies outside the file"
                ));
                continue;
            };
            let Some(symtab) = sec_offset
                .checked_add(sec_size)
                .and_then(|end| bytes.get(sec_offset..end))
            else {
                gaps.skipped(format!(
                    "ELF {section_tag}: {sec_size} bytes at offset {sec_offset} lie outside the file"
                ));
                continue;
            };
            if entry_len != entsize {
                gaps.skipped(format!(
                    "ELF {section_tag}: its entries have {entry_len} bytes and not {entsize}"
                ));
                continue;
            }
            if symtab.len() % entsize != 0 {
                gaps.skipped(format!(
                    "ELF {section_tag}: {sec_size} bytes end inside an entry"
                ));
            }
            let count = symtab.len() / entsize;
            for sym_i in 0..count {
                let Some(pos) = sym_i.checked_mul(entsize) else {
                    break;
                };
                let (st_name, st_info, st_shndx, st_value, st_size) = if is_64 {
                    let Some(st_name) = read_u32(symtab, pos, le) else {
                        break;
                    };
                    let Some(&st_info) = symtab.get(pos.saturating_add(4)) else {
                        break;
                    };
                    let Some(st_shndx) = read_u16(symtab, pos.saturating_add(6), le) else {
                        break;
                    };
                    let Some(st_value) = read_u64(symtab, pos.saturating_add(8), le) else {
                        break;
                    };
                    let st_size = read_u64(symtab, pos.saturating_add(16), le);
                    (st_name, st_info, st_shndx, st_value, st_size)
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
                    let Some(st_value) = read_u32(symtab, pos.saturating_add(4), le) else {
                        break;
                    };
                    let st_size = read_u32(symtab, pos.saturating_add(8), le).map(u64::from);
                    (st_name, st_info, st_shndx, u64::from(st_value), st_size)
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
                        gaps.skipped(format!(
                            "ELF {section_tag}: symbol {sym_i} has a name outside its string table or with no terminator"
                        ));
                        continue;
                    }
                };
                if name == "__gnu_lto_slim" {
                    gaps.skipped(
                        "a GCC object built with -flto holds compiler bytecode in place of code and symbols (check the linked file, or build with -ffat-lto-objects)"
                            .to_owned(),
                    );
                }
                // Mapping symbols are local, have no type and name no code.
                if st_info == 0 && matches!(e_machine, 40 | 183 | 243) && is_mapping_symbol(&name) {
                    continue;
                }
                let defined = st_shndx != 0;
                // Assemblers for RISC-V keep labels such as `.L0 ` at each start.
                if defined && !(is_object && name.starts_with(".L")) {
                    let section = if is_object { st_shndx } else { 0 };
                    let size = st_size.unwrap_or(0);
                    named.add((section, st_value), size, st_info >> 4 == STB_LOCAL);
                }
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

    let sections = elf_sections(bytes, (is_64, le), (shoff, sh_stride, shnum));
    let is_code = |section: &Section<'_>| section.flags & 4 != 0 && section.size > 0;
    if !elf_has_symtab {
        // Files that hold nothing to load, such as the debug information of
        // another file, had no names to lose.
        if sections.is_empty() || sections.iter().any(Section::is_loaded) {
            gaps.nameless(if elf_has_dynsym {
                "ELF .symtab is absent (stripped); symbol closure audited .dynsym dynamic symbols only and does not cover stripped internal symbols"
            } else {
                "ELF .symtab is absent (stripped); symbol closure does not cover the symbols that the file no longer names"
            }.to_owned());
        }
    } else if matches!(e_type, ET_EXEC | ET_DYN) {
        let jumps = elf_jumps(&sections);
        let starts = functions::elf_starts(bytes, (is_64, le), &jumps);
        named.report("ELF file", starts, gaps);
    } else if is_object && sections.iter().any(is_code) {
        let starts = functions::object_starts(bytes, (is_64, le), e_machine, &sections);
        named.report("ELF object file", starts, gaps);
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

/// One section of an ELF file.
struct Section<'a> {
    name: &'a [u8],
    kind: u32,
    flags: u64,
    address: u64,
    offset: u64,
    size: u64,
    /// The section with the symbols that a list of relocations is about.
    link: usize,
    /// The section that a list of relocations changes.
    info: usize,
}

impl<'a> Section<'a> {
    fn content(&self, bytes: &'a [u8]) -> Option<&'a [u8]> {
        let start = usize::try_from(self.offset).ok()?;
        bytes.get(start..start.checked_add(usize::try_from(self.size).ok()?)?)
    }

    /// Whether a program has this section in memory. Notes for the linker and
    /// the loader do not count.
    fn is_loaded(&self) -> bool {
        const SHT_NOTE: u32 = 7;
        const SHF_ALLOC: u64 = 2;
        self.flags & SHF_ALLOC != 0 && self.size > 0 && self.kind != SHT_NOTE
    }
}

/// The section headers that lie inside the file.
fn elf_sections(
    bytes: &[u8],
    (is_64, le): (bool, bool),
    (first, len, count): (usize, usize, usize),
) -> Vec<Section<'_>> {
    if first == 0 || len < if is_64 { 64 } else { 40 } {
        return Vec::new();
    }
    let header = |idx: usize| idx.checked_mul(len)?.checked_add(first);
    let word = |at: usize, field: usize| read_u32(bytes, at.checked_add(field)?, le);
    // The offsets in a section header of 64 and of 32 bits.
    let number = |at: usize, wide: usize, narrow: usize| {
        if is_64 {
            read_u64(bytes, at.checked_add(wide)?, le)
        } else {
            word(at, narrow).map(u64::from)
        }
    };
    let index = |at: usize, wide: usize, narrow: usize| {
        usize::try_from(word(at, if is_64 { wide } else { narrow })?).ok()
    };
    // An index that does not fit is in section 0.
    let names = read_u16(bytes, if is_64 { 62 } else { 50 }, le)
        .and_then(|idx| match idx {
            0xffff => index(first, 40, 24),
            _ => Some(usize::from(idx)),
        })
        .and_then(header)
        .and_then(|at| usize::try_from(number(at, 24, 16)?).ok())
        .and_then(|at| bytes.get(at..))
        .unwrap_or(&[]);
    let section = |at: usize| {
        let name = names.get(index(at, 0, 0)?..).unwrap_or(&[]);
        Some(Section {
            name: name.split(|b| *b == 0).next().unwrap_or(&[]),
            kind: word(at, 4)?,
            flags: number(at, 8, 8)?,
            address: number(at, 16, 12)?,
            offset: number(at, 24, 16)?,
            size: number(at, 32, 20)?,
            link: index(at, 40, 24)?,
            info: index(at, 44, 28)?,
        })
    };
    // A damaged file can claim any number of sections.
    (0..count).map_while(|idx| section(header(idx)?)).collect()
}

/// The address and size of the sections with the jumps to imported functions,
/// which have unwind data and no names.
fn elf_jumps(sections: &[Section<'_>]) -> Vec<(u64, u64)> {
    let jumps = sections
        .iter()
        .filter(|section| section.name.starts_with(b".plt") || section.name.starts_with(b".iplt"));
    jumps
        .map(|section| (section.address, section.size))
        .collect()
}

fn is_macho_magic(bytes: &[u8]) -> bool {
    matches!(
        bytes.get(0..4),
        Some([0xcf, 0xfa, 0xed, 0xfe] | [0xfe, 0xed, 0xfa, 0xcf])
    )
}

/// Reads every program of a universal file, also static libraries if `archives`
/// is set.
fn parse_universal(bytes: &[u8], gaps: &mut Gaps, archives: bool) -> Option<BinarySymbols> {
    let programs = programs(bytes)?;
    if programs.listed > universal::MOST {
        gaps.skipped(format!(
            "Mach-O universal file lists {} slices; only the first {} were read",
            programs.listed,
            universal::MOST
        ));
    }
    let mut combined: Option<BinarySymbols> = None;
    let mut labels = Vec::new();
    for (idx, program) in programs.read.iter().enumerate() {
        let name = &program.name;
        let Some(slice) = program.bytes else {
            gaps.skipped(format!(
                "Mach-O universal slice {idx} ({name}) runs past the end of the file"
            ));
            continue;
        };
        let parsed = if archives && is_archive(slice) {
            Some(parse_archive(slice, gaps, false))
        } else {
            parse_macho(slice, gaps)
        };
        let Some(parsed) = parsed else {
            gaps.skipped(format!(
                "Mach-O universal slice {idx} ({name}) is not a readable 64-bit Mach-O file"
            ));
            continue;
        };
        labels.push(match parsed.kind {
            BinaryKind::Archive => format!("{name} {}", parsed.format_label),
            _ => name.clone(),
        });
        if let Some(all) = combined.as_mut() {
            all.symbols.extend(parsed.symbols);
            all.arch = all.arch.filter(|arch| parsed.arch == Some(*arch));
        } else {
            combined = Some(parsed);
        }
    }
    let mut combined = combined?;
    combined.format_label = format!("mach-o universal ({})", labels.join(", "));
    Some(combined)
}

/// One entry of a Mach-O symbol table.
struct Nlist {
    name: usize,
    kind: u8,
    value: u64,
}

fn read_nlist(bytes: &[u8], table: usize, idx: usize, le: bool) -> Option<Nlist> {
    let at = table.checked_add(idx.checked_mul(16)?)?;
    Some(Nlist {
        name: usize::try_from(read_u32(bytes, at, le)?).ok()?,
        kind: *bytes.get(at.checked_add(4)?)?,
        value: read_u64(bytes, at.checked_add(8)?, le)?,
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "load commands and the symbol table read best in one pass"
)]
fn parse_macho(bytes: &[u8], gaps: &mut Gaps) -> Option<BinarySymbols> {
    const LC_SYMTAB: u32 = 0x2;
    const LC_SEGMENT_64: u32 = 0x19;
    const LC_FUNCTION_STARTS: u32 = 0x26;
    const N_EXT: u8 = 0x01;
    const N_STAB: u8 = 0xe0;
    const N_TYPE: u8 = 0x0e;
    const N_UNDF: u8 = 0x00;
    const N_INDR: u8 = 0x0a;
    const N_PBUD: u8 = 0x0c;
    const N_SECT: u8 = 0x0e;

    let le = match bytes.get(0..4)? {
        [0xcf, 0xfa, 0xed, 0xfe] => true,
        [0xfe, 0xed, 0xfa, 0xcf] => false,
        _ => return None,
    };
    let cputype = read_u32(bytes, 4, le)?;
    let filetype = read_u32(bytes, 12, le)?;
    let ncmds = usize::try_from(read_u32(bytes, 16, le)?).ok()?;
    let arch = match cputype {
        0x0100_0007 => Some(Arch::X86_64),
        0x0100_000c => Some(Arch::Aarch64),
        _ => None,
    };

    let mut symbols = Vec::new();
    let mut named = Named::default();
    let mut text = None;
    let mut starts = None;
    let mut off = 32_usize; // sizeof(mach_header_64)
    for idx in 0..ncmds {
        let Some(cmd) = read_u32(bytes, off, le) else {
            gaps.skipped(format!(
                "Mach-O load command {idx} of {ncmds} lies outside the file"
            ));
            break;
        };
        let Some(cmdsize) =
            read_u32(bytes, off.checked_add(4)?, le).and_then(|v| usize::try_from(v).ok())
        else {
            gaps.skipped(format!(
                "Mach-O load command {idx} of {ncmds} lies outside the file"
            ));
            break;
        };
        if cmdsize < 8 {
            gaps.skipped(format!(
                "Mach-O load command {idx} has a size of {cmdsize} bytes"
            ));
            break;
        }
        let word = |field: usize| read_u32(bytes, off.checked_add(field)?, le);
        let size = |field: usize| word(field).and_then(|v| usize::try_from(v).ok());
        if cmd == LC_SEGMENT_64
            && bytes.get(off.checked_add(8)?..off.checked_add(24)?)
                == Some(b"__TEXT\0\0\0\0\0\0\0\0\0\0")
        {
            text = Some((
                read_u64(bytes, off.checked_add(24)?, le)?,
                read_u64(bytes, off.checked_add(40)?, le)?,
            ));
        } else if cmd == LC_FUNCTION_STARTS {
            let start = size(8)?;
            starts = bytes.get(start..start.checked_add(size(12)?)?);
        } else if cmd == LC_SYMTAB && cmdsize < 24 {
            gaps.skipped(format!(
                "Mach-O symbol table command has a size of {cmdsize} bytes"
            ));
        } else if cmd == LC_SYMTAB {
            let (symoff, nsyms, stroff, strsize) = (size(8)?, size(12)?, size(16)?, size(20)?);
            let strtab = stroff
                .checked_add(strsize)
                .and_then(|end| bytes.get(stroff..end));
            if strtab.is_none() {
                gaps.skipped(format!(
                    "Mach-O string table ({strsize} bytes at offset {stroff}) lies outside the file"
                ));
            }
            for sym_i in 0..strtab.map_or(0, |_| nsyms) {
                let Some(entry) = read_nlist(bytes, symoff, sym_i, le) else {
                    gaps.skipped(format!(
                        "Mach-O symbol table lists {nsyms} entries and entry {sym_i} lies outside the file"
                    ));
                    break;
                };
                if (entry.kind & N_STAB) != 0 {
                    continue;
                }
                let kind = entry.kind & N_TYPE;
                // An undefined symbol with a value is a common one, which has a
                // size and no place yet. An indirect one is another name for
                // the symbol whose name its value points to.
                let defined = kind != N_PBUD && (kind != N_UNDF || entry.value != 0);
                let other = (kind == N_INDR).then(|| usize::try_from(entry.value));
                let spelled = [
                    Some((entry.name, defined)),
                    other.map(|name| (name.unwrap_or(usize::MAX), false)),
                ];
                for (at, defined) in spelled.into_iter().flatten() {
                    let name = match read_name(strtab.unwrap_or(&[]), at) {
                        Ok(Some(name)) => name,
                        Ok(None) => continue,
                        Err(()) => {
                            gaps.skipped(format!(
                                "Mach-O symbol {sym_i} has a name outside the string table or with no terminator"
                            ));
                            continue;
                        }
                    };
                    if kind == N_SECT {
                        named.add((0, entry.value), 0, entry.kind & N_EXT == 0);
                    }
                    symbols.push(BinarySymbol {
                        name,
                        module: None,
                        section: if defined { "mach-o" } else { "*UND*" }.to_owned(),
                        defined,
                    });
                }
            }
        }
        off = off.checked_add(cmdsize)?;
    }
    // Executables, dynamic libraries, bundles and kernel extensions.
    if matches!(filetype, 2 | 6 | 8 | 11) {
        let starts = starts.zip(text);
        let starts = starts.and_then(|(list, text)| functions::macho_starts(bytes, list, text));
        let starts: Option<Vec<_>> =
            starts.map(|starts| starts.iter().map(|at| ((0, *at), 0)).collect());
        named.report("Mach-O file", starts, gaps);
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

/// The parts of a PE file that name symbols.
struct Pe<'a> {
    bytes: &'a [u8],
    sections: Vec<PeSection>,
    /// PE32+ has 8-byte import entries, PE32 has 4-byte entries.
    wide: bool,
    symbols: Vec<BinarySymbol>,
    /// Imports that give a number and no name.
    by_ordinal: usize,
}

impl<'a> Pe<'a> {
    fn offset(&self, rva: u32) -> Option<usize> {
        self.sections.iter().find_map(|sec| {
            let delta = rva.checked_sub(sec.va)?;
            if delta >= sec.raw_size || delta >= sec.vsize.max(sec.raw_size) {
                return None;
            }
            usize::try_from(sec.raw_ptr.checked_add(delta)?).ok()
        })
    }

    fn u32_at(&self, at: usize, field: usize) -> Option<u32> {
        read_u32(self.bytes, at.checked_add(field)?, true)
    }

    /// The name at `rva`, or `None` when it is empty or outside the file.
    fn name(&self, rva: u32) -> Option<String> {
        read_name(self.bytes, self.offset(rva)?).ok().flatten()
    }

    /// A DLL can pass an exported name on to a function of another DLL. The
    /// address of such an export lies inside the export table and holds text
    /// such as `NTDLL.RtlZeroMemory` or `OTHER.#12`.
    fn read_forwards(
        &mut self,
        table: usize,
        (rva, size): (u32, u32),
        gaps: &mut Gaps,
    ) -> Option<()> {
        let count = usize::try_from(self.u32_at(table, 20)?).ok()?;
        if count == 0 {
            return Some(());
        }
        let start = self.offset(self.u32_at(table, 28)?)?;
        let end = start.checked_add(count.checked_mul(4)?)?;
        let functions: &'a [u8] = self.bytes.get(start..end)?;
        for (idx, entry) in functions.as_chunks::<4>().0.iter().enumerate() {
            let address = read_u32(entry, 0, true)?;
            if address.checked_sub(rva).is_none_or(|inside| inside >= size) {
                continue;
            }
            let target = self.name(address);
            let Some((dll, name)) = target.as_deref().and_then(|to| to.rsplit_once('.')) else {
                gaps.skipped(format!(
                    "PE export {idx} of {count} is passed on to a function with no readable name"
                ));
                continue;
            };
            if name.starts_with('#') {
                self.by_ordinal = self.by_ordinal.saturating_add(1);
                continue;
            }
            self.symbols.push(BinarySymbol {
                name: name.to_owned(),
                module: Some(dll.to_owned()),
                section: "*UND*".to_owned(),
                defined: false,
            });
        }
        Some(())
    }

    fn read_exports(&mut self, directory: (u32, u32), gaps: &mut Gaps) -> Option<()> {
        let table = self.offset(directory.0)?;
        self.read_forwards(table, directory, gaps)?;
        let count = usize::try_from(self.u32_at(table, 24)?).ok()?;
        if count == 0 {
            return Some(());
        }
        let start = self.offset(self.u32_at(table, 32)?)?;
        let end = start.checked_add(count.checked_mul(4)?)?;
        let names: &'a [u8] = self.bytes.get(start..end)?;
        for (idx, entry) in names.as_chunks::<4>().0.iter().enumerate() {
            let name = read_u32(entry, 0, true).and_then(|rva| self.name(rva));
            let Some(name) = name else {
                gaps.skipped(format!("PE export {idx} of {count} has no readable name"));
                continue;
            };
            self.symbols.push(BinarySymbol {
                name,
                module: None,
                section: "export".to_owned(),
                defined: true,
            });
        }
        Some(())
    }

    /// The import descriptors at `rva`. Delay-loaded imports have their own
    /// table with longer descriptors. Either ends at one with no DLL name. The
    /// loader also stops at one with no address table, but its names are read.
    fn read_imports(&mut self, rva: u32, delayed: bool, gaps: &mut Gaps) -> Option<()> {
        let mut at = self.offset(rva)?;
        loop {
            let (dll_rva, names, addresses, len) = if delayed {
                // Bit 0 says the fields are relative to the image, as every
                // linker since Visual C++ 7 writes them.
                if self.u32_at(at, 4)? != 0 && self.u32_at(at, 0)? & 1 == 0 {
                    return None;
                }
                (
                    self.u32_at(at, 4)?,
                    self.u32_at(at, 16)?,
                    self.u32_at(at, 12)?,
                    32,
                )
            } else {
                (
                    self.u32_at(at, 12)?,
                    self.u32_at(at, 0)?,
                    self.u32_at(at, 16)?,
                    20,
                )
            };
            if dll_rva == 0 {
                return Some(());
            }
            let dll = self.name(dll_rva);
            let entries = if names != 0 { names } else { addresses };
            if entries != 0
                && self
                    .read_import_names(entries, dll.as_deref(), gaps)
                    .is_none()
            {
                let dll = dll.as_deref().unwrap_or("a DLL with no readable name");
                gaps.skipped(format!(
                    "PE import list of {dll} is not readable to its end"
                ));
            }
            at = at.checked_add(len)?;
        }
    }

    fn read_import_names(&mut self, rva: u32, dll: Option<&str>, gaps: &mut Gaps) -> Option<()> {
        let mut at = self.offset(rva)?;
        loop {
            let (entry, ordinal) = if self.wide {
                let entry = read_u64(self.bytes, at, true)?;
                (entry & 0x7fff_ffff, entry >> 63 == 1)
            } else {
                let entry = u64::from(read_u32(self.bytes, at, true)?);
                (entry & 0x7fff_ffff, entry >> 31 == 1)
            };
            at = at.checked_add(if self.wide { 8 } else { 4 })?;
            if ordinal {
                self.by_ordinal = self.by_ordinal.saturating_add(1);
                continue;
            }
            if entry == 0 {
                return Some(());
            }
            // Two bytes of hint come before the name.
            let name = u32::try_from(entry)
                .ok()
                .and_then(|rva| self.name(rva.checked_add(2)?));
            let Some(name) = name else {
                let dll = dll.unwrap_or("a DLL with no readable name");
                gaps.skipped(format!("PE import from {dll} has no readable name"));
                continue;
            };
            self.symbols.push(BinarySymbol {
                name,
                module: dll.map(str::to_owned),
                section: "*UND*".to_owned(),
                defined: false,
            });
        }
    }
}

/// The COFF symbol table of an object file, or the one that MinGW linkers
/// write into a program. `big` objects have 32-bit section numbers.
fn read_coff(
    bytes: &[u8],
    (table, count, big): (usize, usize, bool),
    symbols: &mut Vec<BinarySymbol>,
    gaps: &mut Gaps,
) -> Option<()> {
    const STATIC: u8 = 3;
    const SECTION: u8 = 104;
    const WEAK: u8 = 105;
    let len = if big { 20_usize } else { 18 };
    let strings = table.checked_add(count.checked_mul(len)?)?;
    let mut idx = 0_usize;
    while idx < count {
        let at = table.checked_add(idx.checked_mul(len)?)?;
        let rec = bytes.get(at..at.checked_add(len)?)?;
        let value = read_u32(rec, 8, true)?;
        // Absolute (-1) and debug (-2) entries name no code.
        let (section, rest) = if big {
            let section = read_u32(rec, 12, true)?;
            (Some(section).filter(|n| *n < 0xffff_fffe), rec.get(16..)?)
        } else {
            let section = read_u16(rec, 12, true)?;
            let section = Some(section).filter(|n| *n < 0xfffe);
            (section.map(u32::from), rec.get(14..)?)
        };
        let (no_type, class, aux) = (rest.starts_with(&[0, 0]), *rest.get(2)?, *rest.get(3)?);
        let name = if read_u32(rec, 0, true)? == 0 {
            usize::try_from(read_u32(rec, 4, true)?)
                .ok()
                .and_then(|at| read_name(bytes, strings.checked_add(at)?).ok())
        } else {
            Some(read_cstr(rec.get(..8)?, 0))
        };
        if name.is_none() {
            gaps.skipped(format!("COFF symbol {idx} of {count} has no readable name"));
        }
        // A static entry such as `.text`, with more about it in the next
        // entry, or `.idata$4` is a section.
        let is_section = |name: &str| {
            let kind = class == SECTION || (class == STATIC && (aux > 0 || name.contains('$')));
            kind && no_type && name.starts_with('.')
        };
        if let Some(section) = section
            && let Some(name) = name.flatten()
            && !is_section(&name)
        {
            // One with no section and a size is a common symbol. A weak one
            // names its default in the next entry.
            let defined = section > 0 || value > 0 || (class == WEAK && aux > 0);
            symbols.push(BinarySymbol {
                name,
                module: None,
                section: if defined { "coff" } else { "*UND*" }.to_owned(),
                defined,
            });
        }
        idx = idx.checked_add(1)?.checked_add(usize::from(aux))?;
    }
    Some(())
}

const fn coff_arch(machine: u16) -> (Option<Arch>, &'static str) {
    match machine {
        0x8664 => (Some(Arch::X86_64), "x86-64"),
        0xaa64 => (Some(Arch::Aarch64), "aarch64"),
        0x5064 => (Some(Arch::Riscv64), "riscv64"),
        0x014c => (None, "i386"),
        0x01c4 => (None, "arm"),
        _ => (None, "unknown"),
    }
}

/// Windows puts one more underscore before a C name on 32-bit x86 only.
const fn coff_names(machine: u16) -> Format {
    if machine == 0x014c {
        Format::MachO
    } else {
        Format::Elf
    }
}

/// An object file for Windows or UEFI.
fn parse_coff(bytes: &[u8], gaps: &mut Gaps) -> Option<BinarySymbols> {
    let header = coff_header(bytes)?;
    gaps.machines.extend(machine::of_pe(header.machine));
    let (arch, label) = coff_arch(header.machine);
    let mut symbols = Vec::new();
    let table = (header.table, header.count, header.big);
    if header.count > 0 && read_coff(bytes, table, &mut symbols, gaps).is_none() {
        gaps.skipped(format!(
            "COFF symbol table of {} entries runs past the end of the file",
            header.count
        ));
    }
    Some(BinarySymbols {
        kind: BinaryKind::Pe,
        input_kind: InputKind::RelocatableObject,
        format_label: format!("coff-{label}"),
        arch,
        name_format: coff_names(header.machine),
        elf_has_symtab: false,
        elf_has_dynsym: false,
        symbols,
    })
}

/// Where the name in a member of a Windows import library was found. It has
/// the marks of the object files that call it, such as `_memcmp`.
pub(crate) const IMPORT_MEMBER: &str = "import library";

/// The short member with which a Windows import library names one function of
/// a DLL.
fn import_member(bytes: &[u8]) -> Option<BinarySymbols> {
    let header = bytes.get(..20)?;
    if !header.starts_with(&[0, 0, 0xff, 0xff, 0, 0]) {
        return None;
    }
    let machine = read_u16(header, 6, true)?;
    let mut names = bytes.get(20..)?.split(|b| *b == 0);
    let text = |name: &[u8]| String::from_utf8_lossy(name).into_owned();
    let (name, dll) = (text(names.next()?), text(names.next()?));
    let (arch, label) = coff_arch(machine);
    Some(BinarySymbols {
        kind: BinaryKind::Pe,
        input_kind: InputKind::RelocatableObject,
        format_label: format!("coff-import-{label}"),
        arch,
        name_format: coff_names(machine),
        elf_has_symtab: false,
        elf_has_dynsym: false,
        symbols: vec![BinarySymbol {
            name,
            module: Some(dll),
            section: IMPORT_MEMBER.to_owned(),
            defined: false,
        }],
    })
}

fn pe_sections(bytes: &[u8], table: usize, count: usize) -> Option<Vec<PeSection>> {
    (0..count)
        .map(|idx| {
            let at = table.checked_add(idx.checked_mul(40)?)?;
            Some(PeSection {
                vsize: read_u32(bytes, at.checked_add(8)?, true)?,
                va: read_u32(bytes, at.checked_add(12)?, true)?,
                raw_size: read_u32(bytes, at.checked_add(16)?, true)?,
                raw_ptr: read_u32(bytes, at.checked_add(20)?, true)?,
            })
        })
        .collect()
}

/// Whether the optional header is PE32+, and the address and size of each
/// data directory in it.
fn pe_directories(header: &[u8]) -> Option<(bool, Vec<(u32, u32)>)> {
    let (wide, start) = match read_u16(header, 0, true)? {
        0x20b => (true, 112_usize),
        0x10b => (false, 96),
        _ => return None,
    };
    let count = usize::try_from(read_u32(header, start.checked_sub(4)?, true)?).ok()?;
    let entries = header.get(start..)?.as_chunks::<8>().0.iter().take(count);
    let entry = |e: &[u8; 8]| Some((read_u32(e, 0, true)?, read_u32(e, 4, true)?));
    Some((wide, entries.filter_map(entry).collect()))
}

fn parse_pe(bytes: &[u8], gaps: &mut Gaps) -> Option<BinarySymbols> {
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

    gaps.machines.extend(machine::of_pe(machine));
    let (arch, mach_label) = coff_arch(machine);
    let opt_off = coff.checked_add(20)?;
    let sec_off = opt_off.checked_add(opt_size)?;

    let sections = pe_sections(bytes, sec_off, num_sections)?;
    let (wide, directories) = pe_directories(bytes.get(opt_off..sec_off)?)?;
    let directory = |idx: usize| directories.get(idx).copied().filter(|(rva, _)| *rva != 0);

    let mut pe = Pe {
        bytes,
        sections,
        wide,
        symbols: Vec::new(),
        by_ordinal: 0,
    };
    if let Some(exports) = directory(0)
        && pe.read_exports(exports, gaps).is_none()
    {
        gaps.skipped("PE export table lies outside the file".to_owned());
    }
    for (idx, delayed) in [(1, false), (13, true)] {
        if let Some((rva, _)) = directory(idx)
            && pe.read_imports(rva, delayed, gaps).is_none()
        {
            let table = if delayed {
                "delay-load import"
            } else {
                "import"
            };
            gaps.skipped(format!("PE {table} table is not readable to its end"));
        }
    }
    if sym_ptr == 0 || num_syms == 0 {
        gaps.nameless(
            "PE has no COFF symbol table; symbol closure audited exports and imports only and does not cover internal functions"
                .to_owned(),
        );
    } else if read_coff(bytes, (sym_ptr, num_syms, false), &mut pe.symbols, gaps).is_none() {
        gaps.skipped(format!(
            "COFF symbol table of {num_syms} entries runs past the end of the file"
        ));
    }
    if pe.by_ordinal > 0 {
        gaps.nameless(format!(
            "PE imports {} by number, with no name to match against a pattern",
            count(pe.by_ordinal, "function")
        ));
    }

    let is_dll = (characteristics & 0x2000) != 0;
    Some(BinarySymbols {
        kind: BinaryKind::Pe,
        input_kind: if is_dll {
            InputKind::SharedLibrary
        } else {
            InputKind::Executable
        },
        format_label: format!("pe-{mach_label}"),
        arch,
        name_format: coff_names(machine),
        elf_has_symtab: false,
        elf_has_dynsym: false,
        symbols: pe.symbols,
    })
}

/// Reads the fields of a WebAssembly section in order.
struct Wasm<'a> {
    rest: &'a [u8],
}

impl<'a> Wasm<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (&first, rest) = self.rest.split_first()?;
        self.rest = rest;
        Some(first)
    }

    fn take(&mut self, len: u32) -> Option<&'a [u8]> {
        let (taken, rest) = self.rest.split_at_checked(usize::try_from(len).ok()?)?;
        self.rest = rest;
        Some(taken)
    }

    /// Steps over one LEB128 number of up to 64 bits.
    fn skip_number(&mut self) -> Option<()> {
        for _ in 0..10 {
            if self.byte()? & 0x80 == 0 {
                return Some(());
            }
        }
        None
    }

    fn number(&mut self) -> Option<u32> {
        let mut value = 0_u32;
        for shift in [0, 7, 14, 21, 28] {
            let byte = self.byte()?;
            value |= u32::from(byte & 0x7f).checked_shl(shift)?;
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    }

    fn name(&mut self) -> Option<String> {
        let len = self.number()?;
        Some(String::from_utf8_lossy(self.take(len)?).into_owned())
    }

    /// A value type is one byte, or a reference with its own heap type.
    fn skip_value_type(&mut self) -> Option<()> {
        match self.byte()? {
            0x63 | 0x64 => self.skip_number(),
            0x65 | 0x80.. => None,
            _ => Some(()),
        }
    }

    /// Limits have a minimum, then a maximum (bit 0) and a page size (bit 3).
    /// Bits 1 and 2 say that a memory is shared and has 64-bit addresses.
    fn skip_limits(&mut self) -> Option<()> {
        let flags = self.byte()?;
        if flags & 0xf0 != 0 {
            return None;
        }
        self.skip_number()?;
        for bit in [0x01, 0x08] {
            if flags & bit != 0 {
                self.skip_number()?;
            }
        }
        Some(())
    }

    /// Counts an imported function in `functions`.
    fn import(&mut self, functions: &mut WasmFunctions) -> Option<BinarySymbol> {
        let (module, name) = (self.name()?, self.name()?);
        let kind = self.byte()?;
        functions.imported = functions.imported.saturating_add(u32::from(kind == 0));
        match kind {
            0 => self.skip_number()?, // function type
            1 => {
                self.skip_value_type()?;
                self.skip_limits()?;
            }
            2 => self.skip_limits()?,
            3 => {
                self.skip_value_type()?;
                self.byte()?; // mutability
            }
            4 => {
                self.byte()?; // tag attribute
                self.skip_number()?;
            }
            _ => return None,
        }
        Some(BinarySymbol {
            name,
            module: Some(module),
            section: "import".to_owned(),
            defined: false,
        })
    }

    fn export(&mut self, functions: &mut WasmFunctions) -> Option<BinarySymbol> {
        let name = self.name()?;
        if self.byte()? == 0 {
            functions.exported.insert(self.number()?);
        } else {
            self.skip_number()?;
        }
        Some(wasm_defined(name, "export"))
    }

    fn function_name(&mut self, functions: &mut WasmFunctions) -> Option<BinarySymbol> {
        let (function, name) = (self.number()?, self.name()?);
        if !name.is_empty() {
            functions.named.insert(function);
        }
        Some(wasm_defined(name, "name"))
    }

    /// An entry of the symbol table in an object file's `linking` section.
    /// Some have no name of their own: an undefined symbol takes the name of
    /// its import, and a section has none.
    fn linking_symbol(
        &mut self,
        symbols: &mut Vec<BinarySymbol>,
        functions: &mut WasmFunctions,
    ) -> Option<()> {
        const UNDEFINED: u32 = 0x10;
        const EXPLICIT_NAME: u32 = 0x40;
        let kind = self.byte()?;
        let flags = self.number()?;
        let defined = flags & UNDEFINED == 0;
        let name = match kind {
            // function, global, tag, table
            0 | 2 | 4 | 5 => {
                let index = self.number()?;
                let name = (defined || flags & EXPLICIT_NAME != 0).then(|| self.name());
                if kind == 0 && matches!(&name, Some(Some(name)) if !name.is_empty()) {
                    functions.named.insert(index);
                }
                name
            }
            // data: the segment, offset and size follow the name
            1 => {
                let name = self.name();
                if defined {
                    for _ in 0..3 {
                        self.skip_number()?;
                    }
                }
                Some(name)
            }
            // section
            3 => {
                self.skip_number()?;
                None
            }
            _ => return None,
        };
        if let Some(name) = name {
            symbols.push(BinarySymbol {
                defined,
                ..wasm_defined(name?, "linking")
            });
        }
        Some(())
    }
}

/// Which functions of a WebAssembly module have a name. They are numbered, the
/// imported ones first.
#[derive(Default)]
struct WasmFunctions {
    imported: u32,
    defined: u32,
    exported: BTreeSet<u32>,
    named: BTreeSet<u32>,
}

impl WasmFunctions {
    /// Whether the module has no functions of its own, like the one in which
    /// `rustc` keeps the metadata of a library.
    fn is_empty(&self) -> bool {
        self.defined == 0 && self.exported.iter().all(|idx| *idx < self.imported)
    }

    /// How many of the functions that only the module itself can call have no
    /// name, and how many there are.
    fn unnamed(&self) -> (usize, usize) {
        let end = self.imported.saturating_add(self.defined);
        let exported = self.exported.range(self.imported..end).count();
        let named = self.named.range(self.imported..end);
        let named = named.filter(|idx| !self.exported.contains(idx)).count();
        let all = usize::try_from(self.defined).unwrap_or(usize::MAX);
        let internal = all.saturating_sub(exported);
        (internal.saturating_sub(named), internal)
    }
}

fn wasm_defined(name: String, section: &str) -> BinarySymbol {
    BinarySymbol {
        name,
        module: None,
        section: section.to_owned(),
        defined: true,
    }
}

/// Reads a counted list of entries, and says so when one is not readable.
fn wasm_entries<'a>(
    mut section: Wasm<'a>,
    what: &str,
    gaps: &mut Gaps,
    mut read: impl FnMut(&mut Wasm<'a>) -> Option<()>,
) {
    let Some(count) = section.number() else {
        gaps.skipped(format!("WebAssembly {what} list has no readable length"));
        return;
    };
    for idx in 0..count {
        if read(&mut section).is_none() {
            gaps.skipped(format!(
                "WebAssembly {what} {idx} of {count} is not readable"
            ));
            return;
        }
    }
}

/// Reads the sections that follow the header of a WebAssembly module.
fn parse_wasm(sections: &[u8], gaps: &mut Gaps) -> BinarySymbols {
    let mut symbols = Vec::new();
    let mut internal_names = false;
    let mut functions = WasmFunctions::default();
    let mut file = Wasm { rest: sections };
    while let Some(id) = file.byte() {
        let Some(payload) = file.number().and_then(|len| file.take(len)) else {
            gaps.skipped(format!(
                "WebAssembly section {id} runs past the end of the file"
            ));
            break;
        };
        let mut section = Wasm { rest: payload };
        match id {
            2 => wasm_entries(section, "import", gaps, |entry| {
                symbols.push(entry.import(&mut functions)?);
                Some(())
            }),
            3 | 10 => match section.number() {
                Some(count) => functions.defined = functions.defined.max(count),
                None => gaps.skipped("WebAssembly function list has no readable length".to_owned()),
            },
            7 => wasm_entries(section, "export", gaps, |entry| {
                symbols.push(entry.export(&mut functions)?);
                Some(())
            }),
            0 => {
                // Both sections hold numbered parts: part 1 of `name` lists
                // functions, part 8 of `linking` is an object's symbol table.
                let wanted = match section.name().as_deref() {
                    Some("name") => 1,
                    Some("linking") => {
                        let _ = section.number(); // version
                        8
                    }
                    _ => continue,
                };
                while let Some(part) = section.byte() {
                    let Some(rest) = section.number().and_then(|len| section.take(len)) else {
                        gaps.skipped("WebAssembly symbol names run past their section".to_owned());
                        break;
                    };
                    if part != wanted {
                        continue;
                    }
                    internal_names = true;
                    wasm_entries(Wasm { rest }, "symbol name", gaps, |entry| {
                        if wanted == 1 {
                            symbols.push(entry.function_name(&mut functions)?);
                            Some(())
                        } else {
                            entry.linking_symbol(&mut symbols, &mut functions)
                        }
                    });
                }
            }
            _ => {}
        }
    }
    let (unnamed, internal) = functions.unnamed();
    if internal_names && unnamed > 0 && unnamed < internal {
        gaps.limits.push(format!(
            "WebAssembly module does not name {unnamed} of its {}; symbol closure does not cover those",
            count(internal, "internal function")
        ));
    } else if !functions.is_empty() && (!internal_names || unnamed > 0) {
        gaps.nameless(
            "WebAssembly module has no function names (stripped); symbol closure audited imports and exports only and does not cover internal functions"
                .to_owned(),
        );
    }

    BinarySymbols {
        kind: BinaryKind::Wasm,
        input_kind: InputKind::WasmModule,
        format_label: "wasm32".to_owned(),
        arch: None,
        name_format: Format::Elf,
        elf_has_symtab: false,
        elf_has_dynsym: false,
        symbols,
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "synthetic binary fixtures use fixed header offsets"
)]
mod tests {
    use super::{BinaryKind, Gaps, parse};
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

    fn pe_sample() -> Vec<u8> {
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
        buf[0x280 + 16..0x280 + 20].copy_from_slice(&0x10c0u32.to_le_bytes()); // FirstThunk
        // Thunk array at raw 0x2c0 (RVA 0x10c0): 8-byte RVA to hint/name + 0 terminator
        buf[0x2c0..0x2c8].copy_from_slice(&0x1100u64.to_le_bytes());
        buf[0x2e0..0x2eb].copy_from_slice(b"msvcrt.dll\0");
        buf[0x302..0x309].copy_from_slice(b"memcmp\0");
        buf
    }

    #[test]
    fn parses_pe_exports_and_imports() {
        let parsed = parse(&pe_sample()).unwrap();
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
        let mut gaps = Gaps::default();
        let _ = super::parse_checked(bytes, &mut gaps);
        gaps.unread
    }

    fn names(bytes: &[u8]) -> Vec<String> {
        let symbols = parse(bytes).unwrap().symbols;
        symbols.into_iter().map(|symbol| symbol.name).collect()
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
        assert_ne!(problems(&buf), Vec::<String>::new());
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
    fn elf_section_count_kept_in_section_zero_is_used() {
        let mut buf = elf64_sample();
        let shoff = usize::try_from(u64::from_le_bytes(buf[40..48].try_into().unwrap())).unwrap();
        let whole = names(&buf);
        buf[60..62].fill(0);
        buf[shoff + 32..shoff + 40].copy_from_slice(&5_u64.to_le_bytes());
        assert_eq!(names(&buf), whole);
        assert_eq!(problems(&buf), Vec::<String>::new());
        // More sections than the file holds.
        buf[shoff + 32..shoff + 40].copy_from_slice(&70_000_u64.to_le_bytes());
        assert!(
            problems(&buf)
                .iter()
                .any(|p| p.contains("section header 5 of 70000"))
        );
    }

    #[test]
    fn gcc_lto_object_is_reported() {
        let mut buf = elf64_sample();
        let strings = buf[64..]
            .windows(12)
            .position(|w| w == b"\0hello_entry")
            .unwrap()
            + 64;
        let marker = b"\0__gnu_lto_slim\0";
        buf[strings..strings + marker.len()].copy_from_slice(marker);
        assert!(problems(&buf).iter().any(|p| p.contains("-flto")));
    }

    fn archive(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = b"!<arch>\n".to_vec();
        for (name, content) in members {
            out.extend(format!("{name:<48}{:<10}`\n", content.len()).bytes());
            out.extend_from_slice(content);
            if content.len() % 2 == 1 {
                out.push(b'\n');
            }
        }
        out
    }

    #[test]
    fn every_archive_member_is_read_or_reported() {
        let object = elf64_sample();
        let bsd = [b"__.SYMDEF SORTED\0\0\0\0".as_slice(), &[0; 9]].concat();
        let whole = archive(&[
            ("/", &[0; 7]),
            ("/SYM64/", &[0; 8]),
            ("//", b"a_name_longer_than_a_header_field.o/\nnotes.txt/\n"),
            ("#1/20", &bsd),
            ("lib.rmeta/", b"rust\0\0\0\x0a"),
            ("a.o/", &object),
        ]);
        assert_eq!(names(&whole), names(&object));
        assert_eq!(problems(&whole), Vec::<String>::new());

        let odd = archive(&[
            ("//", b"a_name_longer_than_a_header_field.o/\nnotes.txt/\n"),
            ("/0", b"BC\xc0\xde\x35\x14"),
            ("/37", b"read me"),
            ("a.o/", &object),
        ]);
        assert_eq!(names(&odd), names(&object));
        assert_eq!(
            problems(&odd),
            [
                "archive member `a_name_longer_than_a_header_field.o` is LLVM bitcode from a build with link-time optimization, which has no symbol table",
                "archive member `notes.txt` is not an object file this reader knows",
            ]
        );

        // The file ends inside the last member, and inside its header.
        // (The object has an odd length, so one byte of padding comes last.)
        assert!(problems(&whole[..whole.len() - 2])[0].contains("runs past the end"));
        assert!(problems(&whole[..whole.len() - object.len() - 9])[0].contains("not readable"));
    }

    #[test]
    fn archive_with_thousands_of_members_is_read_to_the_end() {
        let filler = b"\x7fELF".iter().copied().chain([2, 1]).chain([0; 58]);
        let filler: Vec<u8> = filler.collect();
        let object = elf64_sample();
        let mut members: Vec<(&str, &[u8])> = vec![("m.o/", &filler); 5000];
        members.push(("last.o/", &object));
        assert_eq!(names(&archive(&members)), names(&object));
    }

    #[test]
    fn a_long_list_of_unread_parts_is_counted() {
        let junk: Vec<(&str, &[u8])> = vec![("x/", b"junk"); 50];
        let mut gaps = Gaps::default();
        let _ = super::parse_checked(&archive(&junk), &mut gaps);
        assert_eq!(
            (gaps.unread.len(), gaps.more),
            (Gaps::SHOWN, 50 - Gaps::SHOWN)
        );
    }

    #[test]
    fn unreadable_pe_tables_are_reported() {
        let sample = pe_sample();
        assert_eq!(problems(&sample), Vec::<String>::new());
        let with = |edits: &[(usize, u32)]| {
            let mut buf = sample.clone();
            for (at, value) in edits {
                buf[*at..*at + 4].copy_from_slice(&value.to_le_bytes());
            }
            problems(&buf).join("; ")
        };
        let directories = 0x80 + 4 + 20 + 112;
        assert!(with(&[(directories, 0x9000)]).contains("export table"));
        assert!(with(&[(directories + 8, 0x9000)]).contains("import table"));
        assert!(with(&[(0x240, 0x9000)]).contains("export 0 of 1"));
        assert!(with(&[(0x200 + 24, 0x1000)]).contains("export table"));
        assert!(with(&[(0x2c0, 0x9000)]).contains("import from msvcrt.dll"));
        assert!(with(&[(0x280, 0x9000)]).contains("import list of msvcrt.dll"));
        // Names with no address table beside them are read all the same.
        let mut no_addresses = sample.clone();
        no_addresses[0x290..0x294].fill(0);
        assert_eq!(names(&no_addresses), names(&sample));
        // A COFF symbol table past the end of the file.
        assert!(with(&[(0x80 + 12, 0x3f0), (0x80 + 16, 2)]).contains("COFF symbol table"));
    }

    #[test]
    fn delay_loaded_and_numbered_imports_are_covered() {
        let mut buf = pe_sample();
        // Room for 14 data directories, with the section table after them.
        let opt = 0x80 + 24;
        let section: Vec<u8> = buf[opt + 128..opt + 168].to_vec();
        buf[opt + 128..opt + 168].fill(0);
        buf[0x80 + 20..0x80 + 22].copy_from_slice(&224_u16.to_le_bytes());
        buf[opt + 108..opt + 112].copy_from_slice(&14_u32.to_le_bytes());
        buf[opt + 224..opt + 264].copy_from_slice(&section);
        let mut put = |at: usize, value: u32| {
            buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
        };
        put(opt + 112 + 13 * 8, 0x1140);
        put(0x340, 1); // the fields are relative to the image
        put(0x344, 0x10e0); // DLL name
        put(0x34c, 0x1180); // address table
        put(0x350, 0x1190); // name table
        put(0x390, 0x11b0);
        put(0x398, 7);
        put(0x39c, 0x8000_0000); // number 7
        buf[0x3b2..0x3bb].copy_from_slice(b"bcrypt_x\0");

        let mut gaps = Gaps::default();
        let parsed = super::parse_checked(&buf, &mut gaps).unwrap();
        assert_eq!(gaps.unread, Vec::<String>::new());
        assert!(
            parsed
                .symbols
                .iter()
                .any(|s| s.name == "bcrypt_x" && !s.defined)
        );
        assert!(
            gaps.unnamed
                .iter()
                .any(|n| n.contains("1 function by number"))
        );
        assert!(
            gaps.unnamed
                .iter()
                .any(|n| n.contains("no COFF symbol table"))
        );
        // Fields in the old form, relative to nothing the reader knows.
        buf[0x340] = 0;
        assert!(problems(&buf)[0].contains("delay-load import table"));
    }

    fn wasm_module(sections: &[(u8, &[u8])]) -> Vec<u8> {
        let mut out = b"\0asm\x01\0\0\0".to_vec();
        for (id, payload) in sections {
            out.extend(wasm_section(*id, payload));
        }
        out
    }

    #[test]
    fn wasm_imports_of_every_kind_are_stepped_over() {
        // A memory with 64-bit addresses, a maximum of 2^48 pages and its own
        // page size, a table and a global of a typed reference, and a tag.
        let imports = [
            b"\x06".as_slice(),
            b"\x01m\x01a\x02\x0d\x01\x80\x80\x80\x80\x80\x80\x40\x00",
            b"\x01m\x01b\x01\x63\x90\x01\x01\x01\x02",
            b"\x01m\x01c\x03\x64\x05\x00",
            b"\x01m\x01d\x04\x00\x03",
            b"\x01m\x01e\x01\x70\x00\x01",
            b"\x01m\x06memcmp\x00\x00",
        ]
        .concat();
        let module = wasm_module(&[(2, &imports)]);
        assert_eq!(names(&module), ["a", "b", "c", "d", "e", "memcmp"]);
        assert_eq!(problems(&module), Vec::<String>::new());

        // An import of a kind that came later hides those after it.
        let unknown = wasm_module(&[(2, b"\x02\x01m\x01a\x20\x00\x01m\x01b\x00\x00")]);
        assert_eq!(
            problems(&unknown),
            ["WebAssembly import 0 of 2 is not readable"]
        );
    }

    #[test]
    fn wasm_object_symbol_table_is_read() {
        // A defined function, an undefined one, one data symbol and a section.
        let linking = [
            b"\x07linking\x02".as_slice(),
            b"\x08\x2a\x05",
            b"\x00\x00\x01\x0baes_encrypt",
            b"\x00\x10\x00",
            b"\x00\x50\x00\x06memcmp",
            b"\x01\x00\x04sbox\x00\x00\x10",
            b"\x03\x02\x01",
        ]
        .concat();
        let module = wasm_module(&[(0, &linking)]);
        let parsed = parse(&module).unwrap();
        let seen: Vec<(&str, bool)> = parsed
            .symbols
            .iter()
            .map(|s| (s.name.as_str(), s.defined))
            .collect();
        assert_eq!(
            seen,
            [("aes_encrypt", true), ("memcmp", false), ("sbox", true)]
        );
        assert_eq!(problems(&module), Vec::<String>::new());
    }

    #[test]
    fn unreadable_wasm_sections_are_reported() {
        let short = |id, payload: &[u8]| problems(&wasm_module(&[(id, payload)])).join("; ");
        assert!(short(2, b"\x02\x01m\x01a\x00\x00").contains("import 1 of 2"));
        assert!(short(7, b"\x01\x05entry\x00").contains("export 0 of 1"));
        assert!(short(2, b"").contains("import list"));
        assert!(short(0, b"\x04name\x01\x09\x01\x00\x01a").contains("run past their section"));
        assert!(short(0, b"\x04name\x01\x04\x02\x00\x01a").contains("symbol name 1 of 2"));
        let mut cut = wasm_module(&[(7, b"\x01\x05entry\x00\x01")]);
        cut.pop();
        assert_eq!(
            problems(&cut),
            ["WebAssembly section 7 runs past the end of the file"]
        );
    }

    #[test]
    fn stripped_wasm_module_says_what_was_not_covered() {
        let notes = |bytes: &[u8]| {
            let mut gaps = Gaps::default();
            let _ = super::parse_checked(bytes, &mut gaps);
            gaps.unnamed
        };
        let stripped = wasm_module(&[(7, b"\x01\x05entry\x00\x01")]);
        assert!(notes(&stripped)[0].contains("no function names"));
        let named = wasm_module(&[(0, b"\x04name\x01\x04\x01\x00\x01a")]);
        assert_eq!(notes(&named), Vec::<String>::new());
        // Two functions of its own, one of them exported. A list of names that is
        // empty, or has an empty name, names nothing.
        let own = |names: &[u8]| {
            wasm_module(&[
                (3, b"\x02\x00\x00"),
                (7, b"\x01\x05entry\x00\x00"),
                (0, &[b"\x04name\x01".as_slice(), names].concat()),
            ])
        };
        for names in [
            b"\x01\x00".as_slice(),
            b"\x04\x01\x00\x01e",
            b"\x03\x01\x01\x00",
        ] {
            assert!(notes(&own(names))[0].contains("no function names"));
        }
        assert_eq!(notes(&own(b"\x04\x01\x01\x01h")), Vec::<String>::new());
        // Without functions there is nothing to name.
        let metadata = (0, b"\x06.rmetarust".as_slice());
        assert_eq!(notes(&wasm_module(&[metadata])), Vec::<String>::new());
        for functions in [(3, b"\x01\x00".as_slice()), (10, b"\x01\x02\x00\x0b")] {
            assert_eq!(notes(&wasm_module(&[metadata, functions])).len(), 1);
        }
        // One note for an archive of stripped modules.
        let both = archive(&[("a.o/", &stripped), ("b.o/", &stripped)]);
        assert_eq!(notes(&both).len(), 1);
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
