//! What a linked file says about its code beside the symbol table.
//!
//! In a Mach-O file, a call to another file goes to a stub, and the stub jumps
//! through a slot that the dynamic linker fills. Neither has a name of its own.
//! The indirect symbol table says which symbol each of them is for.
//!
//! The relocations of an ELF file name its slots. For RISC-V, only the place of
//! a slot tells it from other pointers.

use std::collections::BTreeMap;
use std::ops::Range;

use super::{elf_sections, functions, read_name, read_nlist, read_u16, read_u32, read_u64};
use crate::model::Arch;

/// The names behind the calls to other files, and where functions start.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct CodeMap {
    /// The symbol that the stub or the slot at an address is for.
    pub(crate) imports: BTreeMap<u64, String>,
    /// Where every function starts, also one without a name, in ascending order.
    pub(crate) starts: Vec<u64>,
    /// The global offset table of a RISC-V file. The relocation of a slot in it
    /// has the same type as that of any other pointer.
    pub(crate) table: Range<u64>,
}

/// Reads the code map of the linked file in `bytes`.
pub(crate) fn code_map(bytes: &[u8], arch: Arch) -> CodeMap {
    match arch {
        Arch::Riscv64 => CodeMap {
            table: offset_table(bytes).unwrap_or_default(),
            ..CodeMap::default()
        },
        _ => read(bytes, arch).unwrap_or_default(),
    }
}

/// Where the section `.got` of an ELF file for RISC-V is in memory.
fn offset_table(bytes: &[u8]) -> Option<Range<u64>> {
    const RISCV: u16 = 243;
    let field = |at: usize| read_u16(bytes, at, true).map(usize::from);
    if bytes.get(..6)? != b"\x7fELF\x02\x01" || read_u16(bytes, 18, true)? != RISCV {
        return None;
    }
    let first = usize::try_from(read_u64(bytes, 40, true)?).ok()?;
    let count = match field(60)? {
        // The size of section 0 holds a number that does not fit.
        0 => usize::try_from(read_u64(bytes, first.checked_add(32)?, true)?).ok()?,
        count => count,
    };
    let sections = elf_sections(bytes, (true, true), (first, field(58)?, count));
    let table = sections.iter().find(|section| section.name == b".got")?;
    Some(table.address..table.address.checked_add(table.size)?)
}

/// A section whose entries each belong to one symbol.
struct Entries {
    address: u64,
    size: u64,
    /// The size of one entry.
    step: u64,
    /// Where its first entry is in the indirect symbol table.
    first: usize,
}

fn read(bytes: &[u8], arch: Arch) -> Option<CodeMap> {
    const LC_SYMTAB: u32 = 0x2;
    const LC_DYSYMTAB: u32 = 0xb;
    const LC_SEGMENT_64: u32 = 0x19;
    const LC_FUNCTION_STARTS: u32 = 0x26;
    let word = |at: usize| read_u32(bytes, at, true);
    let size = |at: usize| usize::try_from(word(at)?).ok();
    let cpu = match arch {
        Arch::X86_64 => 0x0100_0007,
        Arch::Aarch64 => 0x0100_000c,
        Arch::Riscv64 => return None,
    };
    // Executables, dynamic libraries, bundles and kernel extensions.
    let linked = matches!(word(12)?, 2 | 6 | 8 | 11);
    if bytes.get(0..4)? != [0xcf, 0xfa, 0xed, 0xfe] || word(4)? != cpu || !linked {
        return None;
    }
    let mut entries = Vec::new();
    let (mut names, mut indirect, mut text, mut starts) = (None, None, None, None);
    let mut at = 32_usize;
    for _ in 0..word(16)? {
        let length = size(at.checked_add(4)?)?;
        if length < 8 {
            return None;
        }
        let field = |offset: usize| size(at.checked_add(offset)?);
        match word(at)? {
            LC_SYMTAB => names = Some((field(8)?, field(16)?, field(20)?)),
            LC_DYSYMTAB => indirect = Some((field(56)?, field(60)?)),
            LC_FUNCTION_STARTS => {
                let start = field(8)?;
                starts = bytes.get(start..start.checked_add(field(12)?)?);
            }
            LC_SEGMENT_64 => {
                if bytes.get(at.checked_add(8)?..at.checked_add(15)?)? == b"__TEXT\0" {
                    let address = read_u64(bytes, at.checked_add(24)?, true)?;
                    text = Some((address, read_u64(bytes, at.checked_add(40)?, true)?));
                }
                for idx in 0..field(64)? {
                    let header = idx.checked_mul(80)?.checked_add(72)?.checked_add(at)?;
                    let header = bytes.get(header..header.checked_add(80)?)?;
                    entries.extend(entry_section(header));
                }
            }
            _ => {}
        }
        at = at.checked_add(length)?;
    }
    let mut map = CodeMap::default();
    if let (Some(list), Some(text)) = (starts, text) {
        map.starts = functions::macho_starts(bytes, list, text).unwrap_or_default();
    }
    let ((symbols, strings, length), (table, count)) = names.zip(indirect)?;
    let strings = bytes.get(strings..strings.checked_add(length)?)?;
    for section in entries {
        let total = section.size.checked_div(section.step).unwrap_or(0);
        for (nth, idx) in (0..total).zip(section.first..count) {
            let entry = word(table.checked_add(idx.checked_mul(4)?)?)?;
            // The slot of a local or an absolute symbol has no entry.
            if entry & 0xc000_0000 != 0 {
                continue;
            }
            let symbol = read_nlist(bytes, symbols, usize::try_from(entry).ok()?, true)?;
            if let Ok(Some(name)) = read_name(strings, symbol.name) {
                let address = section
                    .address
                    .checked_add(nth.checked_mul(section.step)?)?;
                map.imports.insert(address, name);
            }
        }
    }
    Some(map)
}

/// What the header of a section says, if the section holds stubs or slots.
fn entry_section(header: &[u8]) -> Option<Entries> {
    const SLOTS: u32 = 6;
    const LAZY_SLOTS: u32 = 7;
    const STUBS: u32 = 8;
    const LAZY_LIBRARY_SLOTS: u32 = 0x10;
    let step = match read_u32(header, 64, true)? & 0xff {
        SLOTS | LAZY_SLOTS | LAZY_LIBRARY_SLOTS => 8,
        STUBS => u64::from(read_u32(header, 72, true)?),
        _ => return None,
    };
    Some(Entries {
        address: read_u64(header, 32, true)?,
        size: read_u64(header, 40, true)?,
        step,
        first: usize::try_from(read_u32(header, 68, true)?).ok()?,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{CodeMap, code_map};
    use crate::model::Arch;

    fn put(out: &mut Vec<u8>, fields: &[u32]) {
        out.extend(fields.iter().flat_map(|field| field.to_le_bytes()));
    }

    /// One section with an entry of `step` bytes for every import.
    fn section(out: &mut Vec<u8>, address: u32, step: u32, count: u32, kind: u32, first: u32) {
        out.extend([b's'; 32]);
        put(out, &[address, 0, step * count, 0]);
        put(out, &[0, 0, 0, 0, kind, first, step, 0]);
    }

    /// A Mach-O library that calls `names` through stubs from `stubs` on, which
    /// are `step` bytes long, and slots from `slots` on. It lists functions at
    /// 0x1040 and 0x1060.
    pub(crate) fn library(
        arch: Arch,
        names: &[&str],
        (stubs, step): (u32, u32),
        slots: u32,
    ) -> Vec<u8> {
        let cpu = match arch {
            Arch::X86_64 => 0x0100_0007,
            _ => 0x0100_000c,
        };
        // The tables start at 0x200.
        let count = u32::try_from(names.len()).unwrap();
        let symbols = 0x200 + 4 * (2 * count + 1);
        let strings = symbols + 16 * count;
        let size: usize = names.iter().map(|name| name.len() + 1).sum();
        let size = u32::try_from(size).unwrap();
        let mut out = Vec::new();
        put(&mut out, &[0xfeed_facf, cpu, 0, 6, 4, 0, 0, 0]);
        put(&mut out, &[0x19, 72 + 2 * 80]);
        out.extend(b"__TEXT\0\0\0\0\0\0\0\0\0\0");
        put(&mut out, &[0x1000, 0, 0x4000, 0, 0, 0, 0x4000, 0]);
        put(&mut out, &[5, 5, 2, 0]);
        section(&mut out, stubs, step, count, 8, 0);
        // The first entry behind those of the stubs is for a local symbol.
        section(&mut out, slots, 8, count + 1, 6, count);
        put(&mut out, &[2, 24, symbols, count, strings, size]);
        put(&mut out, &[0xb, 80]);
        put(&mut out, &[0; 12]);
        put(&mut out, &[0x200, 2 * count + 1, 0, 0, 0, 0]);
        put(&mut out, &[0x26, 16, strings + size, 4]);
        out.resize(0x200, 0xc0);
        put(&mut out, &(0..count).collect::<Vec<u32>>());
        put(&mut out, &[0x8000_0000]);
        put(&mut out, &(0..count).collect::<Vec<u32>>());
        let mut at = 0_u32;
        for name in names {
            put(&mut out, &[at, 1, 0, 0]);
            at += u32::try_from(name.len()).unwrap() + 1;
        }
        for name in names {
            out.extend(name.as_bytes());
            out.push(0);
        }
        out.extend([0x40, 0x20, 0, 0]);
        out
    }

    /// A RISC-V library with an offset table of two slots at 0x2360.
    pub(crate) fn riscv() -> Vec<u8> {
        let mut out = b"\x7fELF\x02\x01\x01".to_vec();
        out.resize(16, 0);
        put(&mut out, &[3 | 243 << 16, 1, 0, 0, 0, 0, 80, 0, 0]);
        put(&mut out, &[64, 64 << 16, 4 | 1 << 16]);
        out.extend(b"\0.got\0.data\0\0\0\0\0");
        for (name, kind, address, offset, size) in [
            (0, 0, 0, 0, 0),
            (0, 3, 0, 64, 12),
            (6, 1, 0x2350, 0, 16),
            (1, 1, 0x2360, 0, 16),
        ] {
            put(
                &mut out,
                &[name, kind, 3, 0, address, 0, offset, 0, size, 0],
            );
            put(&mut out, &[0; 6]);
        }
        out
    }

    #[test]
    fn the_offset_table_of_a_riscv_file() {
        assert_eq!(code_map(&riscv(), Arch::Riscv64).table, 0x2360..0x2370);
    }

    #[test]
    fn stubs_and_slots_have_the_names_of_their_symbols() {
        let file = library(Arch::Aarch64, &["_a", "_b"], (0x1540, 12), 0x8000);
        let map = code_map(&file, Arch::Aarch64);
        let names: Vec<(u64, &str)> = map.imports.iter().map(|(a, n)| (*a, &n[..])).collect();
        assert_eq!(
            names,
            [
                (0x1540, "_a"),
                (0x154c, "_b"),
                (0x8008, "_a"),
                (0x8010, "_b")
            ]
        );
        assert_eq!(map.starts, [0x1040, 0x1060]);
        // Another processor, and a file that is not finished.
        assert_eq!(code_map(&file, Arch::X86_64), CodeMap::default());
        assert_eq!(code_map(&file, Arch::Riscv64), CodeMap::default());
        assert_eq!(code_map(&riscv(), Arch::Aarch64), CodeMap::default());
        // Only finished files have a map: programs, libraries, bundles and
        // kernel extensions.
        for kind in 0..16 {
            let mut other = file.clone();
            other[12] = kind;
            let map = code_map(&other, Arch::Aarch64);
            let finished = matches!(kind, 2 | 6 | 8 | 11);
            assert_eq!(map.starts.len() == 2, finished, "{kind}");
        }
    }

    #[test]
    fn a_damaged_file_gives_no_wrong_name() {
        let file = library(Arch::X86_64, &["_a", "_b"], (0x1540, 6), 0x3000);
        let whole = code_map(&file, Arch::X86_64);
        assert_eq!(whole.imports.len(), 4);
        for end in 0..file.len() {
            let map = code_map(&file[..end], Arch::X86_64);
            let same = |(at, name): (&u64, &String)| whole.imports.get(at) == Some(name);
            assert!(map.imports.iter().all(same), "{end}: {map:?}");
        }
        for at in 0..file.len() {
            for value in [0, 1, 0x7f, 0xff] {
                let mut damaged = file.clone();
                damaged[at] = value;
                let _ = code_map(&damaged, Arch::X86_64);
            }
        }
    }
}
