//! Reader for compiler-emitted assembly (`rustc --emit=asm`, `cc -S`).
//!
//! It understands the GNU assembler dialect that LLVM and GCC write for ELF
//! and for Mach-O targets, with x86-64 in AT&T syntax. A function runs from
//! its label to its `.size` directive where a `.type name,@function` says that
//! it has one, and otherwise from one non-local label in a code section to the
//! next. Code that the compiler placed elsewhere and that the function jumps
//! to belongs to it as well.
//!
//! Whatever the reader does not follow, such as bytes from a data directive, a
//! macro or a directive it does not know, is an inspection problem for the
//! function it is in and never skipped in silence.

mod directives;
mod names;
mod pieces;
mod reader;
mod sections;
mod text;

pub(crate) use pieces::{AsmFile, read};

use crate::model::{Arch, Body, Format};

/// GNU as and LLVM spell encoding overrides as separate tokens. Keep the
/// entire chain for diagnostics and repeat semantics in both readers.
pub(crate) fn x86_prefix(word: &str) -> bool {
    matches!(
        word,
        "rep"
            | "repe"
            | "repz"
            | "repne"
            | "repnz"
            | "lock"
            | "notrack"
            | "bnd"
            | "xacquire"
            | "xrelease"
            | "data16"
            | "data32"
            | "addr16"
            | "addr32"
            | "cs"
            | "ds"
            | "es"
            | "fs"
            | "gs"
            | "ss"
            | "rex"
            | "rex64"
            | "{rex}"
            | "{rex2}"
            | "{vex}"
            | "{vex2}"
            | "{vex3}"
            | "{evex}"
            | "{disp8}"
            | "{disp32}"
            | "{load}"
            | "{store}"
    ) || word.strip_prefix("rex.").is_some_and(|flags| {
        !flags.is_empty()
            && flags
                .bytes()
                .all(|c| matches!(c, b'w' | b'r' | b'x' | b'b'))
    })
}

pub(crate) fn mnemonic_and_rest(arch: Arch, code: &str) -> (String, &str) {
    let mut rest = code.trim();
    let mut words = Vec::new();
    while !rest.is_empty() {
        let (token, tail) = rest.split_at(rest.find(char::is_whitespace).unwrap_or(rest.len()));
        rest = tail.trim_start();
        let word = token.to_ascii_lowercase();
        let prefix = arch == Arch::X86_64 && x86_prefix(&word);
        words.push(word);
        if !prefix {
            break;
        }
    }
    (words.join(" "), rest)
}

// A bare word followed by another opcode/operand is not an AT&T operand.
// In particular, never interpret an unknown encoding override as the opcode.
pub(crate) fn ambiguous_x86(mnemonic: &str, operands: &str) -> bool {
    let op = crate::rules::base_mnemonic(mnemonic);
    if x86_prefix(op) || op.starts_with('{') {
        return true;
    }
    let mut words = operands.split_whitespace();
    let Some(first) = words.next() else {
        return false;
    };
    if !crate::rules::known_x86(op)
        && (crate::rules::known_x86(first) || x86_prefix(first) || first.starts_with('{'))
    {
        return true;
    }
    if !first.starts_with(char::is_alphabetic) || first.contains([',', '(', '@', ':']) {
        return false;
    }
    match words.next() {
        Some(next) => !next.starts_with([',', '+', '-', '(', '{']),
        None => false,
    }
}

/// One function as read from an assembly file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsmFunction {
    /// The instructions and where they are.
    pub body: Body,
    /// The calls and jumps to functions that only this file can use, and which
    /// of its functions each one reaches.
    pub(crate) callees: Vec<(usize, usize)>,
    /// Reasons the body cannot be trusted to be complete.
    pub problems: Vec<String>,
}

fn is_local_label(format: Format, label: &str) -> bool {
    match format {
        Format::Elf => label.starts_with('.'),
        // C, C++, Rust and Swift names start with an underscore. The methods of
        // Objective-C are `-[Class name]` and `+[Class name]`.
        Format::MachO => !label.starts_with(['_', '-', '+']),
    }
}

/// The symbol whose table slot an operand reads, if it reads one.
fn slot_symbol(operands: &str) -> Option<String> {
    let is_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$');
    for marker in ["@GOTPCREL", "@GOTPAGEOFF", "@GOTPAGE", "@GOT"] {
        if let Some(at) = operands.find(marker) {
            let before = operands.get(..at)?;
            let start = before
                .rfind(|c: char| !is_name(c))
                .map_or(0, |idx| idx.saturating_add(1));
            let name = before.get(start..)?;
            if !name.is_empty() {
                return Some(name.to_owned());
            }
        }
    }
    for marker in [":got_lo12:", ":got:"] {
        if let Some(at) = operands.find(marker) {
            let after = operands.get(at.saturating_add(marker.len())..)?;
            let end = after.find(|c: char| !is_name(c)).unwrap_or(after.len());
            let name = after.get(..end)?;
            if !name.is_empty() {
                return Some(name.to_owned());
            }
        }
    }
    None
}

/// Reads every function in the text of one assembly file. `file` is the name
/// to show in locations.
#[must_use]
pub fn parse(arch: Arch, format: Format, file: &str, text: &str) -> Vec<AsmFunction> {
    let file = read(arch, format, file, text);
    file.functions()
        .map(|(idx, ..)| file.function(idx))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::parse;
    use crate::model::{Arch, Format};

    const X86_ELF: &str = "\t.file\t\"demo.rs\"\n\
\t.section\t.text.select,\"ax\",@progbits\n\
\t.globl\tselect\n\
\t.p2align\t4\n\
\t.type\tselect,@function\n\
select:\n\
\t.cfi_startproc\n\
\ttestb\t$1, %cl\n\
\tje\t.LBB0_2\n\
\tmovq\t(%rsi), %rax              # a comment\n\
.LBB0_2:\n\
\tcallq\t*memset@GOTPCREL(%rip)\n\
\tcallq\tmemset@PLT\n\
\t#APP\n\
\t#NO_APP\n\
\trep;stosq\n\
\tjne\t.LBB0_2\n\
\tjmp\tother_fn\n\
.Lfunc_end0:\n\
\t.size\tselect, .Lfunc_end0-select\n\
\t.cfi_endproc\n\
\n\
\t.type\ttable,@object\n\
\t.section\t.rodata,\"a\",@progbits\n\
table:\n\
\t.quad\t1\n\
\t.size\ttable, 8\n\
\t.section\t.text.second,\"ax\",@progbits\n\
\t.type\tsecond,@function\n\
second:\n\
\tretq\n\
\t.long\t7\n\
\t.size\tsecond, .-second\n";

    #[test]
    fn x86_64_elf_functions() {
        let functions = parse(Arch::X86_64, Format::Elf, "demo.s", X86_ELF);
        assert_eq!(functions.len(), 2);
        let select = &functions[0].body;
        assert_eq!(select.symbol, "select");
        assert_eq!(select.insns.len(), 8);
        assert_eq!(select.insns[0].mnemonic, "testb");
        assert_eq!(select.insns[0].operands, "$1, %cl");
        assert_eq!(select.insns[0].at, "demo.s:8");
        assert_eq!(select.insns[1].target_local, Some(3));
        assert_eq!(select.insns[2].operands, "(%rsi), %rax");
        assert_eq!(select.insns[3].slot_symbol.as_deref(), Some("memset"));
        assert_eq!(select.insns[3].target_symbol, None);
        assert_eq!(select.insns[4].target_symbol.as_deref(), Some("memset@PLT"));
        assert_eq!(select.insns[5].mnemonic, "rep stosq");
        assert_eq!(select.insns[6].target_local, Some(3));
        assert_eq!(select.insns[7].target_symbol.as_deref(), Some("other_fn"));
        assert_eq!(select.barriers, 1);
        assert!(select.join_points.contains(&3));
        assert!(select.place.starts_with("demo.s:5..20"));
        assert_eq!(functions[0].problems, [] as [String; 0]);
        // Data inside a function is reported, data in a data section is not a function.
        assert_eq!(functions[1].body.symbol, "second");
        assert_eq!(functions[1].problems.len(), 1);
        assert!(functions[1].problems[0].contains(".long"));
    }

    #[test]
    fn aarch64_elf_functions() {
        let text = "\t.text\n\t.type\tsel,%function\nsel:\n\
\ttbz\tw3, #0, .LBB0_2      // comment\n\
\tadrp\tx8, :got:memset\n\
\tldr\tx8, [x8, :got_lo12:memset]\n\
\tmov\tw1, wzr\n\
\tblr\tx8\n\
.LBB0_2:\n\
\tbl\tmemset\n\
\tb.ne\t.LBB0_2\n\
\t//APP\n\
\t//NO_APP\n\
\tret\n\
\t.size\tsel, .-sel\n";
        let functions = parse(Arch::Aarch64, Format::Elf, "a.s", text);
        assert_eq!(functions.len(), 1);
        let body = &functions[0].body;
        assert_eq!(body.insns.len(), 8);
        assert_eq!(body.insns[0].operands, "w3, #0, .lbb0_2");
        assert_eq!(body.insns[0].target_local, Some(5));
        assert_eq!(body.insns[2].slot_symbol.as_deref(), Some("memset"));
        assert_eq!(body.insns[5].target_symbol.as_deref(), Some("memset"));
        assert_eq!(body.insns[6].target_local, Some(5));
        assert_eq!(body.barriers, 1);
    }

    #[test]
    fn mach_o_functions_run_from_label_to_label() {
        let text = "\t.section\t__TEXT,__text,regular,pure_instructions\n\
\t.build_version macos, 11, 0\n\
\t.globl\t_first\n\
\t.p2align\t2\n\
_first:\n\
\tcbz\tx1, LBB0_2\n\
\tudiv\tx8, x0, x1 ; a comment\n\
LBB0_2:\n\
\tret\n\
\t.globl\t_second\n\
_second:\n\
\t; InlineAsm Start\n\
\t; InlineAsm End\n\
\tb\t_bzero\n\
\tldr\tx8, [x8, _memset@GOTPAGEOFF]\n\
\t.section\t__TEXT,__const\n\
_table:\n\
\t.quad\t1\n\
.subsections_via_symbols\n";
        let functions = parse(Arch::Aarch64, Format::MachO, "m.s", text);
        assert_eq!(functions.len(), 2);
        assert_eq!(functions[0].body.symbol, "_first");
        assert_eq!(functions[0].body.insns.len(), 3);
        assert_eq!(functions[0].body.insns[0].target_local, Some(2));
        assert_eq!(functions[0].body.insns[1].operands, "x8, x0, x1");
        assert_eq!(functions[1].body.symbol, "_second");
        assert_eq!(functions[1].body.barriers, 1);
        assert_eq!(
            functions[1].body.insns[0].target_symbol.as_deref(),
            Some("_bzero")
        );
        assert_eq!(
            functions[1].body.insns[1].slot_symbol.as_deref(),
            Some("_memset")
        );
    }

    #[test]
    fn mach_o_functions_have_names_without_an_underscore_too() {
        let text = "\t.text\n_first:\n\tnop\nloop:\n\tb.ne\tloop\n\tret\n\
\"-[Box open:]\":\n\tudiv\tx0, x0, x1\n\tret\n\
\t.globl\tstart, other\nstart:\n\tret\n\
\t.private_extern\tinner\ninner:\n\tret\n";
        let functions = parse(Arch::Aarch64, Format::MachO, "m.s", text);
        let read: Vec<_> = functions
            .iter()
            .map(|f| (f.body.symbol.as_str(), f.body.insns.len()))
            .collect();
        // A plain label stays in the function around it, so its code is checked there.
        let expected = [
            ("_first", 3),
            ("-[Box open:]", 2),
            ("start", 1),
            ("inner", 1),
        ];
        assert_eq!(read, expected);
        assert_eq!(functions[0].body.insns[1].target_local, Some(1));
    }

    #[test]
    fn rv64_resolves_reused_numeric_and_named_labels() {
        let text = "mix:\n1: c.add a0,a1\nc.bnez a0,1b\nbeq a0,a2,1f\nj .Lexit\n1: c.sub a0,a3\n.Lexit: jr ra\n";
        let functions = parse(Arch::Riscv64, Format::Elf, "mix.s", text);
        assert_eq!(functions.len(), 1);
        let code = &functions[0].body.insns;
        assert_eq!(code[1].target_local, Some(0));
        assert_eq!(code[2].target_local, Some(4));
        assert_eq!(code[3].target_local, Some(5));
    }

    #[test]
    fn untyped_elf_labels_start_functions() {
        let text = "\t.text\nfirst:\n\tretq\nsecond:\n\tdivq\t%rcx\n\tretq\n";
        let functions = parse(Arch::X86_64, Format::Elf, "h.s", text);
        assert_eq!(functions.len(), 2);
        assert_eq!(functions[1].body.symbol, "second");
        assert_eq!(functions[1].body.insns.len(), 2);
    }

    #[test]
    fn semicolon_splits_instructions_while_keeping_prefixes_and_requiring_matched_barriers() {
        let text = "\t.text\n\t.type\tf,@function\nf:\n\tnop; divq %rsi\n\trep;stosq\n\t#APP\n\tretq\n\t.size\tf, .-f\n";
        let functions = parse(Arch::X86_64, Format::Elf, "semi.s", text);
        assert_eq!(functions.len(), 1);
        let body = &functions[0].body;
        let mnemonics: Vec<&str> = body.insns.iter().map(|i| i.mnemonic.as_str()).collect();
        assert_eq!(mnemonics, ["nop", "divq", "rep stosq", "retq"]);
        assert_eq!(body.barriers, 0);
    }

    #[test]
    fn parses_file_and_loc_source_locations() {
        let text = "\t.file\t\"unit.rs\"\n\
\t.file\t1 \"src/crypto\" \"sbox.rs\"\n\
\t.file\t2 \"src/util.rs\"\n\
\t.text\n\
\t.type\tlookup,@function\n\
lookup:\n\
\t.loc\t1 14 5 prologue_end\n\
\tmovzbl\t(%rsi,%rax,1), %eax\n\
\t.loc\t1 0 5 is_stmt 0\n\
\tnop\n\
\t.loc\t2 99 1\n\
\tretq\n\
\t.size\tlookup, .-lookup\n";
        let functions = parse(Arch::X86_64, Format::Elf, "sbox.s", text);
        assert_eq!(functions.len(), 1);
        let insns = &functions[0].body.insns;
        assert_eq!(insns.len(), 3);
        assert_eq!(insns[0].source_file.as_deref(), Some("src/crypto/sbox.rs"));
        assert_eq!(insns[0].source_line, Some(14));
        assert_eq!(insns[1].source_file, None);
        assert_eq!(insns[1].source_line, None);
        assert_eq!(insns[2].source_file.as_deref(), Some("src/util.rs"));
        assert_eq!(insns[2].source_line, Some(99));
    }
}
