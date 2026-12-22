//! How many functions of a linked file have no name in its symbol table.
//!
//! Linked files keep a list of where each function starts, for unwinding and
//! for debuggers. `strip` removes names and leaves that list, so the two
//! together show what a symbol closure cannot see.

use std::collections::BTreeMap;

use super::{Gaps, read_u16, read_u32, read_u64};
use crate::report::count;

/// The addresses in a linked file that have a name, and whether one of the
/// names there is local. `strip` takes local names first.
#[derive(Default)]
pub(super) struct Named {
    at: BTreeMap<u64, bool>,
}

impl Named {
    pub(super) fn add(&mut self, address: u64, local: bool) {
        *self.at.entry(address).or_default() |= local;
    }

    /// Compares the names with `starts`, the address of each function.
    pub(super) fn report(&self, file: &str, starts: Option<&[u64]>, gaps: &mut Gaps) {
        let Some(starts) = starts else {
            gaps.limits.push(format!(
                "{file} has no list of its functions, so symbol closure cannot tell whether some have lost their names"
            ));
            return;
        };
        let unnamed = starts.iter().filter(|at| !self.at.contains_key(at)).count();
        if unnamed == 0 {
            return;
        }
        let all = count(starts.len(), "function");
        if starts.iter().any(|at| self.at.get(at) == Some(&true)) {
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
) -> Option<Vec<u64>> {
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
    let starts = pairs.chunks_exact(8).map(|pair| {
        let distance = read_u32(pair, 0, le)?.cast_signed();
        Some(address.wrapping_add_signed(i64::from(distance)))
    });
    starts.filter(|start| !start.is_some_and(is_jump)).collect()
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
