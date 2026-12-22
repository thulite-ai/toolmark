//! How many functions of a file have no name in its symbol table.
//!
//! Linked files keep a list of where each function starts, for unwinding and
//! for debuggers. ELF object files have unwind data for each function. `strip`
//! removes names and leaves those, so the two together show what a symbol
//! closure cannot see.

use std::collections::{BTreeMap, BTreeSet};

use super::{Gaps, Section, read_u16, read_u32, read_u64};
use crate::report::count;

/// A place in a file: an address in a linked one, and in an object file the
/// number of a section and an offset in it.
pub(super) type Place = (u16, u64);

/// Where a function starts, and where it ends if the file says so.
pub(super) type Function = (Place, u64);

/// The places that have a name, whether one of the names there is local, and
/// where the code that they stand for ends. `strip` takes local names first.
#[derive(Default)]
pub(super) struct Named {
    at: BTreeMap<Place, (bool, u64)>,
}

impl Named {
    pub(super) fn add(&mut self, place: Place, size: u64, local: bool) {
        let (is_local, end) = self.at.entry(place).or_default();
        *is_local |= local;
        *end = place.1.saturating_add(size).max(*end);
    }

    /// How many of these functions have no name. In assembly written by hand,
    /// the unwind data of a function can start before the function does, and one
    /// function can have two entries. Such an entry has the name inside it, or
    /// the name of the code around it.
    fn missing(&self, mut functions: Vec<Function>) -> usize {
        functions.sort_unstable();
        let mut names = self.at.iter().peekable();
        let mut around = (0, 0);
        functions.retain(|(start, end)| {
            while let Some(((section, _), (_, reach))) = names.next_if(|(place, _)| *place <= start)
            {
                around = around.max((*section, *reach));
            }
            let last = (start.0, end.saturating_sub(1).max(start.1));
            around <= *start && self.at.range(*start..=last).next().is_none()
        });
        functions.len()
    }

    /// Compares the names with `functions`, all that the file lists.
    pub(super) fn report(&self, file: &str, functions: Option<Vec<Function>>, gaps: &mut Gaps) {
        let Some(functions) = functions else {
            gaps.limits.push(format!(
                "{file} has no list of its functions, so symbol closure cannot tell whether some have lost their names"
            ));
            return;
        };
        let all = count(functions.len(), "function");
        let mut names = functions.iter().filter_map(|(start, _)| self.at.get(start));
        let has_local = names.any(|(local, _)| *local);
        let unnamed = self.missing(functions);
        if unnamed == 0 {
            return;
        }
        if has_local {
            gaps.limits.push(format!(
                "{file} does not name {unnamed} of its {all}, as with some hand-written assembly; symbol closure does not cover those"
            ));
        } else {
            gaps.nameless(format!(
                "{file} does not name {unnamed} of its {all} (stripped); symbol closure audited the names that are left"
            ));
        }
    }
}

/// The functions of an ELF program or shared library, from the sorted table
/// (`.eh_frame_hdr`) that its unwinder searches. Those in `jumps`, each an
/// address and a size, are left out.
pub(super) fn elf_starts(
    bytes: &[u8],
    (is_64, le): (bool, bool),
    jumps: &[(u64, u64)],
) -> Option<Vec<Function>> {
    const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
    let half = |at| read_u16(bytes, at, le).map(usize::from);
    let word = |at| read_u32(bytes, at, le).map(u64::from);
    let long = |at| read_u64(bytes, at, le);
    let (first, len, headers) = if is_64 {
        (long(32)?, half(54)?, half(56)?)
    } else {
        (word(28)?, half(42)?, half(44)?)
    };
    let first = usize::try_from(first).ok()?;
    let header = (0..headers)
        .filter_map(|idx| idx.checked_mul(len)?.checked_add(first))
        .find(|at| read_u32(bytes, *at, le) == Some(PT_GNU_EH_FRAME))?;
    let field = |at: usize| header.checked_add(at);
    let (offset, address) = if is_64 {
        (long(field(8)?)?, long(field(16)?)?)
    } else {
        (word(field(4)?)?, word(field(8)?)?)
    };
    let table = bytes.get(usize::try_from(offset).ok()?..)?;
    // Version 1, a pointer to the unwind data, a count, and pairs of signed
    // distances from this table, each of 4 bytes. Linkers write no other form.
    let [1, pointer, 0x03, 0x3b, ..] = table else {
        return None;
    };
    if !matches!(pointer & 0x0f, 0x03 | 0x0b) {
        return None;
    }
    let count = usize::try_from(read_u32(table, 8, le)?).ok()?;
    let pairs = table.get(12..count.checked_mul(8)?.checked_add(12)?)?;
    let is_jump = |at: u64| {
        let inside = |(start, size): &(u64, u64)| at.checked_sub(*start).is_some_and(|n| n < *size);
        jumps.iter().any(inside)
    };
    let starts = pairs.as_chunks::<8>().0.iter().map(|pair| {
        let distance = read_u32(pair, 0, le)?.cast_signed();
        Some(address.wrapping_add_signed(i64::from(distance)))
    });
    let starts = starts.filter(|start| !start.is_some_and(is_jump));
    starts.map(|start| Some(((0, start?), 0))).collect()
}

/// The functions of an ELF object file, from the relocations of its unwind data
/// (`.eh_frame`). `None` when it has none or one that cannot be followed.
pub(super) fn object_starts(
    bytes: &[u8],
    (is_64, le): (bool, bool),
    machine: u16,
    sections: &[Section<'_>],
) -> Option<Vec<Function>> {
    const EM_MIPS: u16 = 8;
    const SHT_RELA: u32 = 4;
    const SHT_REL: u32 = 9;
    // The relocations of 64-bit MIPS have a form of their own.
    if machine == EM_MIPS {
        return None;
    }
    let number = |entry: &[u8], nth: usize| {
        if is_64 {
            read_u64(entry, nth.checked_mul(8)?, le)
        } else {
            read_u32(entry, nth.checked_mul(4)?, le).map(u64::from)
        }
    };
    let mut starts = None;
    for list in sections {
        let Some(unwind) = sections.get(list.info).filter(|to| to.name == b".eh_frame") else {
            continue;
        };
        let words = match list.kind {
            SHT_RELA => 3,
            SHT_REL => 2,
            _ => continue,
        };
        let unwind = unwind.content(bytes)?;
        let symbols = sections.get(list.link)?.content(bytes)?;
        let fields = start_fields(unwind, le)?;
        let starts = starts.get_or_insert_with(Vec::new);
        let len = if is_64 { 8 } else { 4 };
        for entry in list.content(bytes)?.chunks_exact(len * words) {
            let at = usize::try_from(number(entry, 0)?).ok()?;
            if !fields.contains(&at) {
                continue;
            }
            let info = number(entry, 1)?;
            let symbol = usize::try_from(info >> if is_64 { 32 } else { 8 }).ok()?;
            // The section and the value of the symbol.
            let (len, section, value) = if is_64 { (24, 6, 1) } else { (16, 14, 1) };
            let symbol = symbols.get(symbol.checked_mul(len)?..)?.get(..len)?;
            let section = read_u16(symbol, section, le).filter(|idx| (1..0xff00).contains(idx))?;
            // Older tools for RISC-V write the distance as two relocations. The
            // second one names a place in the unwind data.
            let code = |section: &Section<'_>| section.flags & 4 != 0;
            if !sections.get(usize::from(section)).is_some_and(code) {
                continue;
            }
            let distance = if words == 3 {
                number(entry, 2)?
            } else {
                // 32-bit files keep it in the field itself.
                u64::from(read_u32(unwind, at, le)?)
            };
            let start = number(symbol, value)?.wrapping_add(distance);
            let mask = if is_64 { u64::MAX } else { u64::from(u32::MAX) };
            // The length follows, here for a field of 4 bytes. After a longer
            // one this reads 0.
            let len = read_u32(unwind, at.checked_add(4)?, le).unwrap_or(0);
            let start = start & mask;
            starts.push(((section, start), start.saturating_add(u64::from(len))));
        }
    }
    starts
}

/// Where the unwind data gives the start of each function.
fn start_fields(unwind: &[u8], le: bool) -> Option<BTreeSet<usize>> {
    let mut fields = BTreeSet::new();
    let mut at = 0_usize;
    while at < unwind.len() {
        let (len, id) = match read_u32(unwind, at, le)? {
            0 => (0, at.checked_add(4)?),
            0xffff_ffff => (
                read_u64(unwind, at.checked_add(4)?, le)?,
                at.checked_add(12)?,
            ),
            len => (u64::from(len), at.checked_add(4)?),
        };
        // An entry for a function has the distance to the entry it shares
        // with others, which has 0 there.
        if len > 0 && read_u32(unwind, id, le)? != 0 {
            fields.insert(id.checked_add(4)?);
        }
        at = id.checked_add(usize::try_from(len).ok()?)?;
    }
    Some(fields)
}

/// The functions of a linked Mach-O file, from `LC_FUNCTION_STARTS`: how far
/// each one lies from the one before, and the first from `text`, the address
/// and the file offset of the `__TEXT` segment.
pub(super) fn macho_starts(bytes: &[u8], list: &[u8], text: (u64, u64)) -> Option<Vec<u64>> {
    let mut starts = Vec::new();
    let (mut from_text, mut delta, mut shift) = (0_u64, 0_u64, 0_u32);
    for byte in list {
        delta |= u64::from(byte & 0x7f).checked_shl(shift)?;
        shift = shift.checked_add(7)?;
        if byte & 0x80 != 0 {
            continue;
        }
        if delta == 0 {
            break;
        }
        from_text = from_text.checked_add(delta)?;
        (delta, shift) = (0, 0);
        // Linkers also list the filler before some assembly functions. No
        // function starts with an instruction of four zero bytes.
        let at = usize::try_from(text.1.checked_add(from_text)?).ok()?;
        if bytes.get(at..at.checked_add(4)?)? != [0; 4] {
            starts.push(text.0.checked_add(from_text)?);
        }
    }
    Some(starts)
}
