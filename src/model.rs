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
}

impl Arch {
    /// The name used in policy files and reports.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    /// The architecture a target triple names, if the rules know it.
    #[must_use]
    pub fn from_triple(triple: &str) -> Option<Self> {
        let arch = triple.split('-').next().unwrap_or("");
        match arch {
            "x86_64" | "x86_64h" => Some(Self::X86_64),
            "aarch64" | "arm64" | "arm64e" => Some(Self::Aarch64),
            _ => None,
        }
    }

    /// The architecture a policy file names.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "x86_64" => Some(Self::X86_64),
            "aarch64" => Some(Self::Aarch64),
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
    /// The instructions, in address or line order.
    pub insns: Vec<Insn>,
    /// Indices where control may arrive from somewhere other than the
    /// instruction before. What the wipe rule knows about register contents
    /// is forgotten at each of them.
    pub join_points: BTreeSet<usize>,
    /// Inline-assembly barrier markers seen in the body (assembly mode only).
    pub barriers: usize,
}
