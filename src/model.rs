//! The instruction model both inspection modes share.
//!
//! The assembly reader and the disassembly reader each turn their input into
//! [`Body`] values, and the rules in [`crate::rules`] see nothing else. That
//! is what makes a rule mean the same thing before and after linking.

use std::collections::BTreeSet;
use std::fmt;

/// A processor architecture the rules know.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Arch {
    /// 64-bit x86, in AT&T syntax.
    X86_64,
    /// 64-bit Arm.
    Aarch64,
    /// Little-endian 64-bit RISC-V.
    Riscv64,
}

impl Arch {
    /// The name used in policy files and reports.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
            Self::Riscv64 => "riscv64",
        }
    }

    /// The architecture a target triple names, if the rules know it.
    #[must_use]
    pub fn from_triple(triple: &str) -> Option<Self> {
        let arch = triple.split('-').next().unwrap_or("");
        match arch {
            "x86_64" | "x86_64h" => Some(Self::X86_64),
            "aarch64" | "arm64" | "arm64e" => Some(Self::Aarch64),
            _ if arch.starts_with("riscv64") => Some(Self::Riscv64),
            _ => None,
        }
    }

    /// The architecture a policy file names.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "x86_64" => Some(Self::X86_64),
            "aarch64" => Some(Self::Aarch64),
            "riscv64" => Some(Self::Riscv64),
            _ => None,
        }
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Which input a run inspects, and so which kind of claim it can make.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mode {
    /// Compiler-emitted assembly of one crate, before any link-time
    /// optimization.
    Asm,
    /// The disassembly of the final linked artifact.
    Linked,
}

impl Mode {
    /// The name used on the command line and in policy files.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Asm => "asm",
            Self::Linked => "linked",
        }
    }

    /// The mode a command line or policy file names.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "asm" => Some(Self::Asm),
            "linked" => Some(Self::Linked),
            _ => None,
        }
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The object format of an input. It decides how symbol names are spelled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// ELF.
    Elf,
    /// Mach-O, where every symbol carries one extra leading underscore.
    MachO,
}

impl Format {
    /// The format a target triple implies.
    #[must_use]
    pub fn from_triple(triple: &str) -> Self {
        if ["apple", "darwin", "macos", "ios", "tvos", "watchos"]
            .iter()
            .any(|part| triple.split('-').any(|piece| piece.starts_with(part)))
        {
            Self::MachO
        } else {
            Self::Elf
        }
    }

    /// The name used in reports.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Elf => "ELF",
            Self::MachO => "Mach-O",
        }
    }
}

/// The kind of artifact an inspection read.
///
/// Distinguishing executables, shared libraries, archives, relocatable
/// objects, assembly files and replayed listings prevents `linked` mode from
/// over-claiming final post-LTO executable coverage when given a `.o` file,
/// `.a` archive, or replayed disassembler text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum InputKind {
    /// A linked executable (ELF `ET_EXEC` or PIE `ET_DYN`, Mach-O `MH_EXECUTE`).
    Executable,
    /// A linked shared library (ELF non-PIE `ET_DYN`, Mach-O `MH_DYLIB`/`MH_BUNDLE`).
    SharedLibrary,
    /// A static archive (`!<arch>\n` or `!<thin>\n`).
    StaticArchive,
    /// A relocatable object file (ELF `ET_REL`, Mach-O `MH_OBJECT`, COFF).
    RelocatableObject,
    /// Compiler-emitted assembly (`.s`).
    Assembly,
    /// A WebAssembly binary module (`.wasm`).
    WasmModule,
    /// Captured disassembler text replayed by a stand-in tool rather than a live binary.
    ReplayedListing,
}

impl InputKind {
    /// The machine-readable name used in reports and JSON.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Executable => "executable",
            Self::SharedLibrary => "shared_library",
            Self::StaticArchive => "static_archive",
            Self::RelocatableObject => "relocatable_object",
            Self::Assembly => "assembly",
            Self::WasmModule => "wasm_module",
            Self::ReplayedListing => "replayed_listing",
        }
    }

    /// Classifies an artifact given to `linked` mode by inspecting its binary
    /// header bytes directly (ELF, Mach-O, PE, COFF, WebAssembly, or `ar` archive).
    /// Non-binary inputs (such as captured symbol tables passed to a replay
    /// script) classify as [`Self::ReplayedListing`].
    #[must_use]
    pub fn from_artifact_bytes(bytes: &[u8]) -> Self {
        if bytes.starts_with(b"!<arch>\n") || bytes.starts_with(b"!<thin>\n") {
            return Self::StaticArchive;
        }
        if bytes.starts_with(b"\0asm\x01\0\0\0") {
            return Self::WasmModule;
        }
        if let Some(kind) = classify_elf(bytes) {
            return kind;
        }
        if let Some(kind) = classify_macho(bytes) {
            return kind;
        }
        if let Some(kind) = classify_pe(bytes) {
            return kind;
        }
        if coff_header(bytes).is_some() {
            return Self::RelocatableObject;
        }
        Self::ReplayedListing
    }
}

impl fmt::Display for InputKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

fn read_u16(bytes: &[u8], at: usize, le: bool) -> Option<u16> {
    let slice = bytes.get(at..at.checked_add(2)?)?;
    let arr = [(*slice.first()?), (*slice.get(1)?)];
    Some(if le {
        u16::from_le_bytes(arr)
    } else {
        u16::from_be_bytes(arr)
    })
}

fn read_u32(bytes: &[u8], at: usize, le: bool) -> Option<u32> {
    let slice = bytes.get(at..at.checked_add(4)?)?;
    let arr = [
        (*slice.first()?),
        (*slice.get(1)?),
        (*slice.get(2)?),
        (*slice.get(3)?),
    ];
    Some(if le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    })
}

fn read_u64(bytes: &[u8], at: usize, le: bool) -> Option<u64> {
    let slice = bytes.get(at..at.checked_add(8)?)?;
    let arr = [
        (*slice.first()?),
        (*slice.get(1)?),
        (*slice.get(2)?),
        (*slice.get(3)?),
        (*slice.get(4)?),
        (*slice.get(5)?),
        (*slice.get(6)?),
        (*slice.get(7)?),
    ];
    Some(if le {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    })
}

fn classify_elf(bytes: &[u8]) -> Option<InputKind> {
    if bytes.get(0..4) != Some(b"\x7fELF".as_slice()) {
        return None;
    }
    let class = *bytes.get(4)?;
    if !matches!(class, 1 | 2) {
        return None;
    }
    let le = match bytes.get(5)? {
        1 => true,
        2 => false,
        _ => return None,
    };
    let e_type = read_u16(bytes, 16, le)?;
    match e_type {
        2 => Some(InputKind::Executable),
        3 => {
            // ET_DYN is either a PIE executable (has PT_INTERP or DF_1_PIE) or
            // a shared library.
            if class == 2 && elf64_is_pie(bytes, le) {
                Some(InputKind::Executable)
            } else {
                Some(InputKind::SharedLibrary)
            }
        }
        // ET_REL (1) and any other non-executable/non-DSO ELF types stay conservative.
        _ => Some(InputKind::RelocatableObject),
    }
}

fn classify_pe(bytes: &[u8]) -> Option<InputKind> {
    if !bytes.starts_with(b"MZ") {
        return None;
    }
    let pe_off = usize::try_from(read_u32(bytes, 0x3c, true)?).ok()?;
    if bytes.get(pe_off..pe_off.checked_add(4)?) != Some(b"PE\0\0".as_slice()) {
        return None;
    }
    let characteristics = read_u16(bytes, pe_off.checked_add(22)?, true)?;
    if (characteristics & 0x2000) != 0 {
        Some(InputKind::SharedLibrary)
    } else {
        Some(InputKind::Executable)
    }
}

/// Where the header of a COFF object file says its symbols are.
pub(crate) struct CoffHeader {
    pub(crate) machine: u16,
    pub(crate) table: usize,
    pub(crate) count: usize,
    /// The longer header, for more sections than 16 bits can count.
    pub(crate) big: bool,
}

/// The header of an object file for Windows or UEFI.
pub(crate) fn coff_header(bytes: &[u8]) -> Option<CoffHeader> {
    const BIG_OBJECT: [u8; 16] = [
        0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4, 0xdc,
        0xb8,
    ];
    let half = |at| read_u16(bytes, at, true);
    let word = |at| usize::try_from(read_u32(bytes, at, true)?).ok();
    if bytes.starts_with(&[0, 0, 0xff, 0xff]) {
        let big = half(4)? >= 2 && bytes.get(12..28)? == BIG_OBJECT;
        return big.then_some(CoffHeader {
            machine: half(6)?,
            table: word(48)?,
            count: word(52)?,
            big: true,
        });
    }
    // An object file has no optional header, which a program does.
    let machine = half(0)?;
    let object = matches!(machine, 0x014c | 0x01c4 | 0x5064 | 0x8664 | 0xaa64) && half(16)? == 0;
    object.then_some(CoffHeader {
        machine,
        table: word(8)?,
        count: word(12)?,
        big: false,
    })
}

fn elf64_is_pie(bytes: &[u8], le: bool) -> bool {
    const PT_DYNAMIC: u32 = 2;
    const PT_INTERP: u32 = 3;
    const DT_NULL: u64 = 0;
    const DT_FLAGS_1: u64 = 0x6fff_fffb;
    const DF_1_PIE: u64 = 0x0800_0000;

    let Some(phoff) = read_u64(bytes, 32, le).and_then(|v| usize::try_from(v).ok()) else {
        return false;
    };
    let Some(phentsize) = read_u16(bytes, 54, le).map(usize::from) else {
        return false;
    };
    let Some(phnum) = read_u16(bytes, 56, le).map(usize::from) else {
        return false;
    };
    if phentsize < 56 {
        return false;
    }
    for idx in 0..phnum.min(1024) {
        let Some(off) = idx
            .checked_mul(phentsize)
            .and_then(|o| phoff.checked_add(o))
        else {
            break;
        };
        let Some(p_type) = read_u32(bytes, off, le) else {
            break;
        };
        if p_type == PT_INTERP {
            return true;
        }
        if p_type == PT_DYNAMIC {
            let dyn_off =
                read_u64(bytes, off.saturating_add(8), le).and_then(|v| usize::try_from(v).ok());
            let dyn_sz =
                read_u64(bytes, off.saturating_add(32), le).and_then(|v| usize::try_from(v).ok());
            if let (Some(dyn_off), Some(dyn_sz)) = (dyn_off, dyn_sz) {
                let count = (dyn_sz / 16).min(4096);
                for entry in 0..count {
                    let Some(pos) = entry.checked_mul(16).and_then(|o| dyn_off.checked_add(o))
                    else {
                        break;
                    };
                    let (Some(tag), Some(val)) = (
                        read_u64(bytes, pos, le),
                        read_u64(bytes, pos.saturating_add(8), le),
                    ) else {
                        break;
                    };
                    if tag == DT_NULL {
                        break;
                    }
                    if tag == DT_FLAGS_1 && (val & DF_1_PIE) != 0 {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn classify_macho(bytes: &[u8]) -> Option<InputKind> {
    // A universal file is what its first slice is.
    let first_slice = match bytes.get(0..4)? {
        [0xca, 0xfe, 0xba, 0xbe] => u64::from(read_u32(bytes, 16, false)?),
        [0xca, 0xfe, 0xba, 0xbf] => read_u64(bytes, 16, false)?,
        _ => 0,
    };
    let bytes = bytes.get(usize::try_from(first_slice).ok()?..)?;
    let le = match bytes.get(0..4)? {
        [0xcf, 0xfa, 0xed, 0xfe] => true,
        [0xfe, 0xed, 0xfa, 0xcf] => false,
        _ => return None,
    };
    let filetype = read_u32(bytes, 12, le)?;
    match filetype {
        2 => Some(InputKind::Executable),
        6 | 8 => Some(InputKind::SharedLibrary),
        // MH_OBJECT (1) and other non-linked Mach-O types stay conservative.
        _ => Some(InputKind::RelocatableObject),
    }
}

/// One machine instruction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Insn {
    /// Where it is: an address (`0xfe23`) in a linked artifact, or a file and
    /// line (`lib.s:120`) in assembly.
    pub at: String,
    /// The mnemonic, lowercased. A prefix such as `rep` or `lock` is joined
    /// to the instruction it applies to (`rep stosq`).
    pub mnemonic: String,
    /// The operands, lowercased, without comments.
    pub operands: String,
    /// The instruction as the input spelled it, when that differs from the
    /// lowercased form (symbol names keep their letter case here).
    pub shown: String,
    /// For a branch or jump whose target is inside the same body: the index
    /// of the target instruction.
    pub target_local: Option<usize>,
    /// For a branch, jump or call whose target is another symbol: its raw
    /// name, when the input names it.
    pub target_symbol: Option<String>,
    /// The raw name of the symbol whose address this instruction reads from a
    /// table slot (a global offset table entry), when the input names it.
    pub slot_symbol: Option<String>,
    /// Source file path from `.file`/`.loc` (asm) or `llvm-objdump --line-numbers`
    /// (linked), when debug line information was present.
    pub source_file: Option<String>,
    /// 1-based source line number, when debug line information was present.
    pub source_line: Option<u32>,
}

impl Insn {
    /// The instruction as text, mnemonic then operands.
    #[must_use]
    pub fn text(&self) -> String {
        if !self.shown.is_empty() {
            self.shown.clone()
        } else if self.operands.is_empty() {
            self.mnemonic.clone()
        } else {
            format!("{} {}", self.mnemonic, self.operands)
        }
    }
}

/// The instructions of one symbol.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Body {
    /// The raw symbol name.
    pub symbol: String,
    /// Other raw names for the same code.
    pub aliases: Vec<String>,
    /// The resolved range, as text for the report: addresses and section in a
    /// linked artifact, file and lines in assembly.
    pub place: String,
    /// The instructions, in address or line order, one part of the function
    /// after the other.
    pub insns: Vec<Insn>,
    /// Where the second and each later part of the function starts in `insns`.
    /// Compilers move code that rarely runs away from the rest. The
    /// instruction before one of these places does not run into it.
    pub parts: Vec<usize>,
    /// Indices where control may arrive from somewhere other than the
    /// instruction before. What the wipe rule knows about register contents
    /// is forgotten at each of them.
    pub join_points: BTreeSet<usize>,
    /// Inline-assembly barrier markers seen in the body (assembly mode only).
    pub barriers: usize,
}

impl Body {
    /// The instruction that runs after the one at `idx` when that one does not
    /// jump, or the number of instructions when it is not part of the body.
    pub(crate) fn next(&self, idx: usize) -> usize {
        let next = idx.saturating_add(1);
        if self.parts.contains(&next) {
            self.insns.len()
        } else {
            next
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, reason = "fixed-length test header buffers")]
mod tests {
    use super::InputKind;

    #[test]
    fn classifies_binary_artifact_kinds() {
        assert_eq!(
            InputKind::from_artifact_bytes(b"!<arch>\nrest"),
            InputKind::StaticArchive
        );
        assert_eq!(
            InputKind::from_artifact_bytes(b"!<thin>\nrest"),
            InputKind::StaticArchive
        );
        assert_eq!(
            InputKind::from_artifact_bytes(b"\nfoo.o:\tfile format elf64-x86-64\n"),
            InputKind::ReplayedListing
        );

        let mut elf = vec![0u8; 128];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELF64
        elf[5] = 1; // little-endian
        // ET_REL
        elf[16..18].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(
            InputKind::from_artifact_bytes(&elf),
            InputKind::RelocatableObject
        );
        // ET_EXEC
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(InputKind::from_artifact_bytes(&elf), InputKind::Executable);
        // ET_DYN without PT_INTERP / DF_1_PIE -> SharedLibrary
        elf[16..18].copy_from_slice(&3u16.to_le_bytes());
        assert_eq!(
            InputKind::from_artifact_bytes(&elf),
            InputKind::SharedLibrary
        );
        // ET_DYN with PT_INTERP -> Executable (PIE)
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        elf[64..68].copy_from_slice(&3u32.to_le_bytes()); // PT_INTERP
        assert_eq!(InputKind::from_artifact_bytes(&elf), InputKind::Executable);

        // Mach-O 64-bit LE
        let mut macho = vec![0u8; 32];
        macho[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        macho[12..16].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            InputKind::from_artifact_bytes(&macho),
            InputKind::RelocatableObject
        );
        macho[12..16].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            InputKind::from_artifact_bytes(&macho),
            InputKind::Executable
        );
        macho[12..16].copy_from_slice(&6u32.to_le_bytes());
        assert_eq!(
            InputKind::from_artifact_bytes(&macho),
            InputKind::SharedLibrary
        );
    }
}
