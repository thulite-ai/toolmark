//! What a directive inside a function does to its code.

use crate::model::Arch;

/// What to make of a directive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Effect {
    /// It adds no bytes and changes no instruction.
    Quiet,
    /// It puts bytes in the function that are not read as instructions.
    Bytes,
    /// This reader does not follow it.
    Unknown,
}

const BYTES: &[&str] = &[
    ".2byte", ".4byte", ".8byte", ".ascii", ".asciiz", ".asciz", ".base64", ".byte", ".dc", ".dcb",
    ".double", ".ds", ".dword", ".fill", ".float", ".half", ".hword", ".incbin", ".insn", ".inst",
    ".int", ".long", ".octa", ".org", ".quad", ".short", ".single", ".skip", ".sleb128", ".space",
    ".string", ".uleb128", ".value", ".word", ".xword", ".zero",
];

/// Those of them that write text, floating-point numbers, or one value many times.
const NO_ADDRESS: &[&str] = &[
    ".ascii", ".asciiz", ".asciz", ".base64", ".dcb", ".double", ".ds", ".fill", ".float",
    ".incbin", ".insn", ".inst", ".org", ".single", ".skip", ".space", ".string", ".zero",
];

/// Names, marks and settings that compilers write between instructions.
const QUIET: &[&str] = &[
    ".addrsig",
    ".addrsig_sym",
    ".aeabi_attribute",
    ".aeabi_subsection",
    ".alt_entry",
    ".arch",
    ".arch_extension",
    ".attribute",
    ".build_version",
    ".bundle_align_mode",
    ".bundle_lock",
    ".bundle_unlock",
    ".code64",
    ".cold",
    ".comm",
    ".cpu",
    ".def",
    ".desc",
    ".eabi_attribute",
    ".endef",
    ".file",
    ".global",
    ".globl",
    ".hidden",
    ".ident",
    ".indirect_symbol",
    ".internal",
    ".ios_version_min",
    ".largecomm",
    ".lazy_reference",
    ".lcomm",
    ".line",
    ".linker_option",
    ".linkonce",
    ".loc",
    ".local",
    ".loh",
    ".lto_discard",
    ".lto_set_conditional",
    ".macosx_version_min",
    ".memtag",
    ".no_dead_strip",
    ".nops",
    ".option",
    ".private_extern",
    ".protected",
    ".pseudoprobe",
    ".scl",
    ".subsections_via_symbols",
    ".symver",
    ".tlsdesccall",
    ".tvos_version_min",
    ".variant_cc",
    ".variant_pcs",
    ".version",
    ".watchos_version_min",
    ".weak",
    ".weak_def_can_be_hidden",
    ".weak_definition",
    ".weak_reference",
];

/// Whether the directive writes integers, which can be the addresses of symbols.
pub(super) fn holds_addresses(name: &str) -> bool {
    BYTES.contains(&name) && !NO_ADDRESS.contains(&name) || name.starts_with(".dc.")
}

/// Reads a directive and what follows it.
pub(super) fn effect(arch: Arch, name: &str, arguments: &str) -> Effect {
    let argument = |idx: usize| arguments.split(',').nth(idx).unwrap_or("").trim();
    match name {
        // Without a fill value the assembler fills code with no-ops.
        ".p2align" | ".align" | ".balign" => match argument(1) {
            "" => Effect::Quiet,
            "0x90" | "144" if arch == Arch::X86_64 => Effect::Quiet,
            _ => Effect::Bytes,
        },
        ".prefalign" if matches!(argument(2), "" | "nop") => Effect::Quiet,
        // A relocation of any other type makes the linker change the code.
        ".reloc" if argument(1).ends_with("_NONE") => Effect::Quiet,
        _ if QUIET.contains(&name)
            || [".cfi_", ".seh_", ".cv_"]
                .iter()
                .any(|start| name.starts_with(start)) =>
        {
            Effect::Quiet
        }
        // `.dc.b` and `.dcb.w` name the size of a value.
        _ if BYTES.contains(&name)
            || [".dc.", ".dcb.", ".ds."]
                .iter()
                .any(|start| name.starts_with(start)) =>
        {
            Effect::Bytes
        }
        _ => Effect::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::{Effect, effect};
    use crate::model::Arch;

    #[test]
    fn only_known_directives_leave_the_code_alone() {
        let x86 = |line: &str| {
            let (name, arguments) = line.split_once(' ').unwrap_or((line, ""));
            effect(Arch::X86_64, name, arguments)
        };
        for quiet in [
            ".cfi_startproc",
            ".globl f",
            ".p2align 4",
            ".p2align 4, 0x90",
            ".p2align 4,,10",
            ".prefalign 4, .Lfunc_end0, nop",
            ".reloc 0, R_X86_64_NONE, f",
            ".loc 1 2 3",
        ] {
            assert_eq!(x86(quiet), Effect::Quiet, "{quiet}");
        }
        for bytes in [
            ".byte 1",
            ".octa 1",
            ".dc.b 1",
            ".dcb.w 1",
            ".incbin \"a\"",
            ".org 9",
            ".p2align 4, 0xcc",
        ] {
            assert_eq!(x86(bytes), Effect::Bytes, "{bytes}");
        }
        for unknown in [
            ".if 1",
            ".rept 2",
            ".include \"a\"",
            ".code32",
            ".reloc 0, R_X86_64_32, f",
            ".prefalign 4, .Lend, 0xcc",
            ".balignl 4",
            ".made_up",
        ] {
            assert_eq!(x86(unknown), Effect::Unknown, "{unknown}");
        }
        assert_eq!(effect(Arch::Aarch64, ".p2align", "2, 0x90"), Effect::Bytes);
    }
}
