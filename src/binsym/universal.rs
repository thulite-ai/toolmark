//! Universal Mach-O files, which hold one program for each kind of processor.

use super::{read_u32, read_u64};
use crate::model::Arch;

/// One program of a universal file.
pub(crate) struct Program<'a> {
    /// The name that `lipo` gives its processor, such as `arm64`.
    pub(crate) name: String,
    pub(crate) arch: Option<Arch>,
    /// None if the file ends before the program does.
    pub(crate) bytes: Option<&'a [u8]>,
}

/// The programs of a universal file, and how many it says it has.
pub(crate) struct Programs<'a> {
    pub(crate) listed: u32,
    pub(crate) read: Vec<Program<'a>>,
}

/// The most programs that are read. There are fewer kinds of processors.
pub(crate) const MOST: u32 = 32;

pub(crate) fn is_universal(bytes: &[u8]) -> bool {
    matches!(bytes.get(0..4), Some([0xca, 0xfe, 0xba, 0xbe | 0xbf]))
}

/// Reads the list at the start of a universal file. `None` for another file.
pub(crate) fn programs(bytes: &[u8]) -> Option<Programs<'_>> {
    if !is_universal(bytes) {
        return None;
    }
    // The list has 32-bit or 64-bit offsets.
    let wide = bytes.get(3) == Some(&0xbf);
    let listed = read_u32(bytes, 4, false)?;
    let mut read = Vec::new();
    let mut at = 8_usize;
    for _ in 0..listed.min(MOST) {
        let word = |offset: usize| read_u32(bytes, at.checked_add(offset)?, false);
        let long = |offset: usize| read_u64(bytes, at.checked_add(offset)?, false);
        let (name, arch) = processor(word(0)?, word(4)?);
        let (offset, size) = if wide {
            (long(8)?, long(16)?)
        } else {
            (word(8)?.into(), word(12)?.into())
        };
        let part = |(offset, size): (u64, u64)| {
            let offset = usize::try_from(offset).ok()?;
            let end = offset.checked_add(usize::try_from(size).ok()?)?;
            bytes.get(offset..end)
        };
        read.push(Program {
            name,
            arch,
            bytes: part((offset, size)),
        });
        at = at.checked_add(if wide { 32 } else { 20 })?;
    }
    Some(Programs { listed, read })
}

fn processor(kind: u32, variant: u32) -> (String, Option<Arch>) {
    // The top byte of the variant holds flags.
    let name = match (kind, variant & 0x00ff_ffff) {
        (0x0100_0007, 8) => "x86_64h",
        (0x0100_0007, _) => "x86_64",
        (0x0100_000c, 2) => "arm64e",
        (0x0100_000c, _) => "arm64",
        (7, _) => "i386",
        (12, _) => "arm",
        _ => return (format!("processor type {kind}"), None),
    };
    (name.to_owned(), Arch::from_triple(name))
}

impl<'a> Programs<'a> {
    /// The program that runs on `target`.
    ///
    /// # Errors
    /// Says which programs the file has when none or several of them fit.
    pub(crate) fn of(&self, target: &str) -> Result<(&Program<'a>, &'a [u8]), String> {
        let name = match target.split('-').next().unwrap_or_default() {
            "aarch64" => "arm64",
            name => name,
        };
        let arch = Arch::from_triple(target);
        let mut fitting = self.read.iter().filter(|p| p.arch == arch);
        let exact = self.read.iter().find(|program| program.name == name);
        let choice = (exact, fitting.next(), fitting.next());
        let ((Some(found), ..) | (None, Some(found), None)) = choice else {
            return Err(format!(
                "the universal file holds programs for {}, and the target `{target}` names none of them",
                self.names()
            ));
        };
        let bytes = found.bytes.ok_or_else(|| {
            format!(
                "the universal file ends before its program for {} does",
                found.name
            )
        })?;
        Ok((found, bytes))
    }

    /// The names of all processors, for messages.
    pub(crate) fn names(&self) -> String {
        let names: Vec<&str> = self.read.iter().map(|p| p.name.as_str()).collect();
        match names.split_last() {
            None => "no processor".to_owned(),
            Some((only, [])) => (*only).to_owned(),
            Some((last, others)) => format!("{} and {last}", others.join(", ")),
        }
    }
}
