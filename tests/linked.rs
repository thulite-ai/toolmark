//! Calls, jumps and parts of functions in object files and finished files.
//!
//! The listings in `tests/captures/linked` are what `llvm-objdump` 23.1.1 printed
//! with `--syms --dynamic-reloc -d -r -z` for the sources there and in
//! `tests/captures/split`: `cold` and `ibt` built by GCC 16.2.1 (`-O2 -fPIC`, and
//! `-fcf-protection -Wl,-z,ibtplt`), the others by LLVM's `llc` and `lld`
//! (`relaxed` with `-mattr=+relax`, `far` with the script `far.ld`).
#![allow(clippy::unwrap_used, reason = "invalid test input fails the test")]

use std::cell::Cell;
use std::fmt::Write as _;

use toolmark::{
    inspect::inspect_linked_text_with_kind,
    model::InputKind,
    objdump::parse_disassembly,
    policy::Policy,
    report::{Input, Report, Verdict},
};

mod support;
use support::{Run, gate, repo, scratch, script, write};

const X86: &str = "x86_64-unknown-linux-gnu";
const ARM: &str = "aarch64-unknown-linux-gnu";
const RISCV: &str = "riscv64gc-unknown-linux-gnu";
const MAC: &str = "x86_64-apple-darwin";
const OBJECT: InputKind = InputKind::RelocatableObject;
const LIBRARY: InputKind = InputKind::SharedLibrary;

/// Judges what one run of the disassembler printed.
fn inspect(target: &str, kind: InputKind, entry: &str, listing: &str) -> Report {
    inspect_and_count(target, kind, &format!("[[symbol]]\n{entry}"), listing).0
}

/// Also counts how often the disassembler had to list code.
fn inspect_and_count(target: &str, kind: InputKind, rules: &str, listing: &str) -> (Report, usize) {
    let policy = Policy::parse(format!("version=1\n{rules}\n").as_bytes()).unwrap();
    let input = Input {
        path: "probe".to_owned(),
        sha256: "0".repeat(64),
    };
    let code = listing.find("Disassembly of section").unwrap();
    let slots = listing.find("DYNAMIC RELOCATION").unwrap_or(code);
    let head = listing.lines().find(|line| !line.is_empty()).unwrap();
    let code = format!("{head}\n{}", &listing[code..]);
    let (symbols, slots) = (&listing[..slots], &listing[slots..]);
    let runs = Cell::new(0);
    let list = |ranges: &[_]| {
        runs.set(runs.get() + 1);
        parse_disassembly(code.as_bytes(), ranges)
    };
    let facts = Vec::new();
    let report = inspect_linked_text_with_kind(
        &policy, "policy", target, kind, input, facts, symbols, slots, list,
    );
    (report.unwrap(), runs.get())
}

fn capture(name: &str) -> String {
    let file = format!("tests/captures/linked/{name}.txt");
    std::fs::read_to_string(repo().join(file)).unwrap()
}

/// Judges one of the captures. Its name says what it is.
fn judge(name: &str, entry: &str) -> Report {
    inspect_capture(name, entry, &capture(name))
}

fn inspect_capture(name: &str, entry: &str, listing: &str) -> Report {
    let target = match name {
        _ if name.contains("riscv64") => RISCV,
        _ if name.contains("aarch64") => ARM,
        _ => X86,
    };
    let object = name.strip_suffix(".o").is_some();
    inspect(
        target,
        if object { OBJECT } else { LIBRARY },
        entry,
        listing,
    )
}

/// The names of what the only checked function calls or jumps to.
fn callees(report: &Report) -> Vec<&str> {
    assert!(report.errors.is_empty(), "{report:?}");
    assert_eq!(report.symbols.len(), 1);
    let insns = report.symbols.iter().flat_map(|symbol| &symbol.body.insns);
    insns.filter_map(|i| i.target_symbol.as_deref()).collect()
}

#[test]
fn a_call_has_the_name_of_what_it_reaches() {
    for (file, function, expected) in [
        ("ibt-x86_64.so", "t1", "ext"),
        ("ibt-x86_64.so", "t2", "inner"),
        ("ibt-x86_64.so", "c1", "ext"),
        ("ibt-x86_64.so", "c2", "ext2"),
        ("calls-riscv64.o", "cmp", "memcmp"),
        ("calls-riscv64.o", "tail", "memcmp"),
        ("calls-riscv64.o", "soft", "__divdf3"),
        ("calls-riscv64.so", "cmp", "memcmp@plt"),
        ("calls-riscv64.so", "tail", "memcmp@plt"),
        ("calls-riscv64.so", "soft", "__divdf3@plt"),
        ("relaxed-riscv64.o", "cmp", "memcmp"),
        ("relaxed-riscv64.so", "cmp", "memcmp@plt"),
        ("relaxed-riscv64.so", "tail", "memcmp@plt"),
    ] {
        let report = judge(file, &format!("name='{function}'\nforbid_division=true"));
        assert_eq!(callees(&report), [expected], "{file} {function}");
    }
}

#[test]
fn the_rules_know_the_routines_that_a_file_calls() {
    for file in ["calls-riscv64.o", "calls-riscv64.so", "relaxed-riscv64.so"] {
        let report = judge(file, "name='soft'\nforbid_division=true");
        assert_eq!(report.verdict(), Verdict::RuleFailure, "{file}");
        assert!(report.failures[0].instruction.contains("jal"), "{file}");
        let report = judge(file, "name='cmp'\nno_branches=true");
        assert_eq!(report.verdict(), Verdict::RuleFailure, "{file}");
        assert_eq!(report.failures[0].rule, "forbid_vt_compare", "{file}");
        // The loop has no call and its branches stay in the function.
        let report = judge(file, "name='loop'\nforbid_division=true");
        assert_eq!(report.verdict(), Verdict::Pass, "{file}\n{report:?}");
    }
    // The same name in a file for indirect branch tracking.
    let listing = capture("ibt-x86_64.so").replace(" ext\n", " memcmp\n");
    let report = inspect(X86, LIBRARY, "name='c1'\nno_branches=true", &listing);
    assert_eq!(callees(&report), ["memcmp"]);
    assert_eq!(report.verdict(), Verdict::RuleFailure);
}

/// What following the calls of the only selected function observed.
fn followed(report: &Report) -> Vec<&str> {
    let checks = report.symbols.iter().flat_map(|symbol| &symbol.checks);
    checks
        .filter(|check| check.rule == "follow_calls")
        .flat_map(|check| check.observed.iter().map(String::as_str))
        .collect()
}

const FOLLOW: &str = "name='f'\nforbid_division=true\nfollow_calls=true";

#[test]
fn a_helper_of_the_linker_is_the_function_behind_it() {
    // In the library the helpers make an address. In the program they load it
    // from between the code, and only their names say where they go.
    for file in ["far-aarch64.so", "far-aarch64"] {
        let report = judge(file, "name='f'\nno_branches=true");
        assert_eq!(callees(&report), ["g", "memcmp"], "{file}");
        assert_eq!(report.failures.len(), 1, "{file}");
        assert_eq!(report.failures[0].rule, "forbid_vt_compare", "{file}");
        let report = judge(file, FOLLOW);
        assert!(report.errors.is_empty(), "{file} {:?}", report.errors);
        assert_eq!(
            followed(&report),
            [
                "f -> g (depth 1): FAILED (1 finding)",
                "f -> memcmp: FAILED (unchecked external helper)"
            ],
            "{file}"
        );
        assert_eq!(report.failures[0].at, "0x20000000", "{file}");
    }
    let listing = capture("far-aarch64.so");
    // Every linker has names of its own.
    for (helper, compare) in [
        ("__g_veneer", "__memcmp_veneer"),
        ("__g_bti_veneer", "__memcmp_bti_veneer"),
        ("g.thunk.0", "memcmp.thunk.12"),
        ("g.island", "memcmp.island.3"),
    ] {
        let renamed = listing
            .replace("__AArch64ADRPThunk_g", helper)
            .replace("__AArch64ADRPThunk_memcmp", compare);
        let report = inspect_capture("far-aarch64.so", NO_DIVISION, &renamed);
        assert_eq!(callees(&report), ["g", "memcmp"], "{helper}");
    }
    // The entry for `memcmp` can start with a mark for indirect branches.
    let marked = listing
        .replace(
            "2001001c: d503201f     \tnop",
            "2001001c: d503245f     \tbti\tc",
        )
        .replace("x16, x16, #0x20\n", "x16, x16, #0x1c\n");
    let report = inspect_capture("far-aarch64.so", NO_DIVISION, &marked);
    assert_eq!(callees(&report), ["g", "memcmp"]);
    assert!(report.symbols[0].body.insns[2].target_symbol.is_some());
}

#[test]
fn a_helper_that_does_more_is_a_function() {
    let listing = capture("far-aarch64.so");
    let head = "10018: 91000210     \tadd\tx16, x16, #0x0";
    for (instruction, at) in [
        ("udiv\tx0, x0, x1", "0x10018"),
        ("udiv\tx16, x0, x1", "0x10018"),
    ] {
        let line = format!("10018: 9ac10800     \t{instruction}");
        let changed = listing.replace(head, &line);
        let report = inspect_capture("far-aarch64.so", FOLLOW, &changed);
        assert_eq!(report.failures[0].at, at, "{report:?}");
        // The name still says what is called.
        assert_eq!(report.failures[0].symbol, "g");
    }
    // A helper that leads to itself has no end.
    let endless = listing.replace("br\tx16\n", "b\t0x10014 <__AArch64ADRPThunk_g>\n");
    let report = inspect_capture("far-aarch64.so", FOLLOW, &endless);
    assert_eq!(report.verdict(), Verdict::RuleFailure, "{report:?}");
}

#[test]
fn a_part_in_another_place_belongs_to_the_function() {
    for (file, instructions, place) in [
        (
            "cold-x86_64.so",
            27,
            "0x1060..0x1088 (40 bytes, 14 instructions, size from the symbol table) in .text and f.cold at 0x1030..0x105c (44 bytes, 13 instructions, size from the symbol table) in .text",
        ),
        (
            "cold-x86_64.o",
            27,
            "0x0..0x28 (40 bytes, 14 instructions, size from the symbol table) in .text and f.cold at 0x0..0x2c (44 bytes, 13 instructions, size from the symbol table) in .text.unlikely",
        ),
        ("blocks-x86_64.so", 20, "f.__part.1 at"),
        ("blocks-aarch64.so", 16, "f.__part.2 at"),
    ] {
        let report = judge(file, "name='f'\nforbid_division=true");
        assert_eq!(report.verdict(), Verdict::RuleFailure, "{file}\n{report:?}");
        assert_eq!(report.failures.len(), 1, "{file}\n{report:?}");
        let symbol = &report.symbols[0];
        assert_eq!(symbol.instruction_count, instructions, "{file}");
        assert!(symbol.place.contains(place), "{file}: {}", symbol.place);

        let clean = capture(file)
            .replace("\tdivl\t", "\tmull\t")
            .replace("\tudiv\t", "\tmul\t");
        // A part that the pattern also matches does not count on its own.
        let report = inspect_capture(file, "prefix='f'\nforbid_division=true", &clean);
        assert_eq!(report.verdict(), Verdict::Pass, "{file}\n{report:?}");
        assert_eq!(report.symbols.len(), 1, "{file}\n{report:?}");
        // A jump between two parts is no call.
        let follow = "follow_calls=true\nallow_callees=['g','note','g@plt','note@plt']";
        let entry = format!("name='f'\nforbid_division=true\n{follow}");
        let report = inspect_capture(file, &entry, &clean);
        assert_eq!(report.verdict(), Verdict::Pass, "{file}\n{report:?}");
    }
    // Two sections of an object file can have the same addresses.
    let report = judge("cold-x86_64.o", "name='f'\nforbid_division=true");
    assert_eq!(report.failures[0].at, "0x8 in .text.unlikely");
}

#[test]
fn labels_of_one_name_cannot_be_told_apart() {
    // The compiler leaves the distances to the linker and names every label `.L0 `.
    let report = judge("relaxed-riscv64.o", "name='loop'\nforbid_division=true");
    assert_eq!(report.verdict(), Verdict::InspectionError);
    assert!(
        report.errors[0].contains("the file has 12 symbols named `.L0`; inspect the linked file"),
        "{:?}",
        report.errors
    );
}

/// A finished x86-64 file: symbols with their address, flags, size and name, and
/// the code as addresses and instructions. A dot stands where code ends, and what
/// follows an `@` is a relocation.
fn finished(format: &str, symbols: &[(u64, &str, u64, &str)], code: &str) -> String {
    let mac = format.contains("mach-o");
    let section = if mac { "__TEXT,__text" } else { ".text" };
    let mut text = format!("probe:\tfile format {format}\n\nSYMBOL TABLE:\n");
    for (address, flags, size, name) in symbols {
        let _ = write!(text, "{address:016x} {flags} {section}");
        let _ = if mac {
            writeln!(text, " {name}")
        } else {
            writeln!(text, "\t{size:016x} {name}")
        };
    }
    let _ = write!(text, "\nDisassembly of section {section}:\n\n");
    let lines: Vec<(u64, &str)> = code
        .lines()
        .filter_map(|line| line.trim().split_once(": "))
        .map(|(at, insn)| (u64::from_str_radix(at, 16).unwrap(), insn))
        .collect();
    for ((at, insn), (next, _)) in lines.iter().zip(lines.iter().skip(1)) {
        if *insn != "." {
            let bytes = "00 ".repeat(usize::try_from(next - at).unwrap());
            let (insn, reloc) = insn.split_once(" @ ").unwrap_or((insn, ""));
            let insn = insn.replacen(' ', "\t", 1);
            let _ = writeln!(text, "  {at:x}: {bytes}\t{insn}");
            if let Some((kind, symbol)) = reloc.split_once(' ') {
                let _ = writeln!(text, "\t\t{:016x}:  {kind}\t{symbol}", at + 1);
            }
        }
    }
    text
}

const ELF: &str = "elf64-x86-64";
const MACH_O: &str = "mach-o 64-bit x86-64";
const NO_DIVISION: &str = "name='f'\nforbid_division=true";

/// Judges the function `f` of a finished ELF file.
fn elf(symbols: &[(u64, &str, u64, &str)], code: &str) -> Report {
    inspect(X86, LIBRARY, NO_DIVISION, &finished(ELF, symbols, code))
}

/// Judges the function `f` of a finished Mach-O file, which gives no sizes.
fn mac(symbols: &[(u64, &str, u64, &str)], code: &str) -> Report {
    inspect(MAC, LIBRARY, NO_DIVISION, &finished(MACH_O, symbols, code))
}

const LOCAL: &str = "l     F";
const GLOBAL: &str = "g     F";

#[test]
fn a_file_that_does_not_name_all_code() {
    // Whatever a jump leads to belongs to the function or is one of its own.
    let symbols = [(0x10, GLOBAL, 7, "f")];
    let report = elf(&symbols, "10: jmp 0x40 <f+0x30>\n15: retq\n16: retq\n17: .");
    assert_eq!(report.verdict(), Verdict::InspectionError);
    assert!(
        report.errors[0].contains("goes to 0x40, which is in no function"),
        "{:?}",
        report.errors
    );
    // A call that no rule can name is a warning where names matter.
    let code = "10: callq 0x40 <f+0x30>\n15: callq 0x40 <f+0x30>\n1a: retq\n1b: .";
    let listing = finished(ELF, &[(0x10, GLOBAL, 11, "f")], code);
    let report = inspect(X86, LIBRARY, "name='f'\nno_branches=true", &listing);
    assert_eq!(report.verdict(), Verdict::Pass, "{report:?}");
    assert_eq!(
        report.warnings,
        [
            "f: 0x10: `callq 0x40` and 1 more call goes to code without a name, so no rule can tell whether it is a routine such as memcmp"
        ]
    );
    let report = inspect(X86, LIBRARY, "name='f'\nrequire_wipe=true", &listing);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
}

#[test]
fn a_jump_leads_to_the_start_of_an_instruction() {
    let code = "10: jmp 0x16 <f+0x6>\n12: movl $1, %eax\n17: retq\n18: .";
    let report = elf(&[(0x10, GLOBAL, 8, "f")], code);
    assert!(
        report.errors[0].contains("goes to 0x16, where no instruction starts"),
        "{:?}",
        report.errors
    );
}

#[test]
fn a_jump_into_another_function_takes_its_code_along() {
    // Hand-written code shares its last instructions, and `f` divides there.
    let symbols = [(0x10, GLOBAL, 5, "f"), (0x20, GLOBAL, 9, "g")];
    let code = "10: jmp 0x24 <g+0x4>\n15: .\n20: xorl %edx, %edx\n24: divl %ecx\n28: retq\n29: .";
    let report = elf(&symbols, code);
    assert_eq!(report.verdict(), Verdict::RuleFailure, "{report:?}");
    // The start of another function is a tail call.
    let report = elf(&symbols, &code.replace("0x24 <g+0x4>", "0x20 <g>"));
    assert_eq!(report.verdict(), Verdict::Pass, "{report:?}");
    assert_eq!(callees(&report), ["g"]);
    // That code can go on in a third function, around others. Only the largest
    // one holds the address.
    let symbols = [
        (0x10, GLOBAL, 5, "f"),
        (0x18, GLOBAL, 1, "before"),
        (0x20, GLOBAL, 6, "g"),
        (0x40, GLOBAL, 0x20, "h"),
        (0x44, LOCAL, 4, "inside"),
        (0x4c, LOCAL, 4, "also"),
    ];
    let code = "10: jmp 0x21 <g+0x1>\n15: .\n18: retq\n19: .\n20: retq\n21: jmp 0x54 <h+0x14>\n26: .\n\
                40: nopl (%rax)\n44: nopl (%rax)\n48: nopl (%rax)\n4c: nopl (%rax)\n50: nopl (%rax)\n\
                54: divl %ecx\n56: retq\n57: nopl (%rax)\n5f: retq\n60: .";
    let report = elf(&symbols, code);
    assert_eq!(report.failures.len(), 1, "{report:?}");
    assert_eq!(report.failures[0].at, "0x54");
}

#[test]
fn a_function_that_calls_itself() {
    let symbols = [(0x10, GLOBAL, 6, "f")];
    let listing = finished(ELF, &symbols, "10: callq 0x10 <f>\n15: retq\n16: .");
    let entry = format!("{NO_DIVISION}\nfollow_calls=true");
    let report = inspect(X86, LIBRARY, &entry, &listing);
    assert_eq!(report.verdict(), Verdict::Pass, "{report:?}");
    assert_eq!(callees(&report), ["f"]);
}

#[test]
fn a_name_for_one_of_several_functions_is_not_code() {
    let symbols = [(0x10, "g   i  ", 6, "f"), (0x10, LOCAL, 6, "pick")];
    let report = elf(&symbols, "10: callq 0x10 <pick>\n15: retq\n16: .");
    assert!(
        report.errors[0].contains("`f` stands for one of several functions"),
        "{:?}",
        report.errors
    );
    // A call to that address reaches the code there.
    let symbols = [
        (0x10, GLOBAL, 6, "f"),
        (0x20, "g   i  ", 3, "any"),
        (0x20, LOCAL, 3, "pick"),
    ];
    let code = "10: callq 0x20 <any>\n15: retq\n16: .\n20: divl %ecx\n22: retq\n23: .";
    let report = inspect(X86, LIBRARY, FOLLOW, &finished(ELF, &symbols, code));
    assert_eq!(
        followed(&report),
        ["f -> pick (depth 1): FAILED (1 finding)"]
    );
}

#[test]
fn a_part_that_no_jump_names_belongs_to_the_function() {
    // The jump goes through a table and can land anywhere.
    let symbols = [(0x10, LOCAL, 3, "f"), (0x20, LOCAL, 3, "f.cold")];
    let code = "10: jmpq *%rax\n12: retq\n13: .\n20: divl %ecx\n22: retq\n23: .";
    let report = elf(&symbols, code);
    assert_eq!(report.verdict(), Verdict::RuleFailure, "{report:?}");
    let body = &report.symbols[0].body;
    assert_eq!((body.insns.len(), &body.parts[..]), (4, &[2][..]));
    assert_eq!(body.join_points, (0..4).collect());
    // Nothing says which of two functions of a name the part is for.
    let symbols = [
        (0x10, LOCAL, 3, "f"),
        (0x20, LOCAL, 3, "f.cold"),
        (0x30, LOCAL, 3, "f"),
    ];
    let code = format!("{code}\n30: jmpq *%rcx\n32: retq\n33: .");
    let entry = format!("{NO_DIVISION}\nall_matches=true");
    let report = inspect(X86, LIBRARY, &entry, &finished(ELF, &symbols, &code));
    let sizes: Vec<usize> = report.symbols.iter().map(|s| s.instruction_count).collect();
    assert_eq!(sizes, [4, 4], "{report:?}");
    // An unwinder can enter a part that nothing jumps to. A call to some other
    // function changes nothing.
    let symbols = [
        (0x10, LOCAL, 6, "f"),
        (0x20, LOCAL, 3, "f.cold"),
        (0x30, LOCAL, 1, "g"),
    ];
    let code =
        "10: callq 0x30 <g>\n15: retq\n16: .\n20: divl %ecx\n22: retq\n23: .\n30: retq\n31: .";
    let report = elf(&symbols, code);
    assert_eq!(report.verdict(), Verdict::RuleFailure, "{report:?}");
    let body = &report.symbols[0].body;
    assert_eq!(
        (&body.parts[..], &body.join_points),
        (&[2][..], &[2].into())
    );
}

#[test]
fn the_names_parts_and_labels_of_a_body() {
    let symbols = [
        (0x10, GLOBAL, 5, "f"),
        (0x10, GLOBAL, 5, "same"),
        (0x20, LOCAL, 9, "f.cold"),
        (0x30, GLOBAL, 1, "g"),
        (0x30, GLOBAL, 1, "h"),
    ];
    let code = "10: jmp 0x20 <f.cold>\n15: .\n20: je 0x27 <f.cold+0x7>\n22: callq 0x30 <h>\n\
                27: retq\n28: retq\n29: .\n30: retq\n31: .";
    let report = elf(&symbols, code);
    // The disassembler names one of the functions at an address.
    assert_eq!(callees(&report), ["h"]);
    let body = &report.symbols[0].body;
    assert_eq!(
        (&body.symbol[..], &body.aliases[..]),
        ("f", &["same".to_owned()][..])
    );
    assert_eq!(body.parts, [1]);
    assert_eq!(body.join_points, [1, 3].into());
    let local: Vec<_> = body.insns.iter().map(|insn| insn.target_local).collect();
    assert_eq!(local, [Some(1), Some(3), None, None, None]);
    // Without a name of a function, it has the first.
    let report = elf(&symbols, &code.replace("<h>", "<.text+0x30>"));
    assert_eq!(callees(&report), ["g"]);
}

#[test]
fn a_function_in_many_parts() {
    let symbols = [
        (0x10, GLOBAL, 1, "f"),
        (0x20, LOCAL, 1, "f.__part.1"),
        (0x30, LOCAL, 1, "f.__part.2"),
        (0x40, LOCAL, 1, "f.__part.3"),
        (0x50, LOCAL, 1, "f.__part.4"),
        (0x60, LOCAL, 2, "f.__part.5"),
    ];
    let code = "10: retq\n11: .\n20: retq\n21: .\n30: retq\n31: .\n40: retq\n41: .\n\
                50: retq\n51: .\n60: divl %ecx\n62: .";
    let part = |n: u32, at: u32| {
        let end = at + 1;
        format!(
            "f.__part.{n} at 0x{at:x}..0x{end:x} (1 bytes, 1 instructions, size from the symbol table) in .text"
        )
    };
    let place = |report: &Report| report.symbols[0].place.clone();
    let report = elf(&symbols, code);
    assert_eq!(report.failures.len(), 1, "{report:?}");
    let four = [part(1, 0x20), part(2, 0x30), part(3, 0x40)].join(", ");
    assert!(
        place(&report).ends_with(&format!(", {four} and 2 more parts")),
        "{report:?}"
    );
    let report = elf(&symbols[..4], code);
    let four = format!("{}, {} and {}", part(1, 0x20), part(2, 0x30), part(3, 0x40));
    assert!(place(&report).ends_with(&four), "{report:?}");
}

#[test]
fn cold_code_that_became_a_function_is_checked_as_one() {
    // LLVM calls it instead of jumping to it.
    let symbols = [
        (0x10, GLOBAL, 11, "f"),
        (0x20, LOCAL, 3, "f.cold.1"),
        (0x30, GLOBAL, 1, "g"),
    ];
    let code = "10: callq 0x30 <g>\n15: callq 0x20 <f.cold.1>\n1a: retq\n1b: .\n\
                20: divl %ecx\n22: retq\n23: .\n30: retq\n31: .";
    let report = elf(&symbols, code);
    let sizes: Vec<usize> = report.symbols.iter().map(|s| s.instruction_count).collect();
    assert_eq!(sizes, [3, 2], "{report:?}");
    assert_eq!(report.failures[0].symbol, "f.cold.1");
    assert_eq!(report.failures.len(), 1);
}

#[test]
fn a_call_reaches_one_of_two_functions_of_a_name() {
    let symbols = [
        (0x10, GLOBAL, 6, "f"),
        (0x20, LOCAL, 3, "part"),
        (0x30, LOCAL, 3, "part"),
    ];
    for (to, verdict) in [("0x20", Verdict::RuleFailure), ("0x30", Verdict::Pass)] {
        let code = format!(
            "10: callq {to} <part>\n15: retq\n16: .\n20: divl %ecx\n22: retq\n23: .\n\
             30: mull %ecx\n32: retq\n33: ."
        );
        let report = inspect(X86, LIBRARY, FOLLOW, &finished(ELF, &symbols, &code));
        assert_eq!(report.verdict(), verdict, "{report:?}");
    }
}

#[test]
fn a_call_to_what_is_no_function_has_its_name() {
    let symbols = [(0x10, GLOBAL, 6, "f"), (0x20, "l      ", 0, "label")];
    let code = |note: &str| format!("10: callq 0x20 {note}\n15: retq\n16: .\n20: retq\n21: .");
    let report = elf(&symbols, &code("<label>"));
    assert_eq!(callees(&report), ["label"]);
    assert!(report.warnings.is_empty(), "{report:?}");
    // The disassembler also gives the names of sections.
    let report = elf(&symbols, &code("<.text>"));
    assert_eq!(callees(&report), [""; 0]);
    assert!(
        report.warnings[0].contains("goes to code without a name"),
        "{report:?}"
    );
}

#[test]
fn a_jump_into_the_calls_to_other_files() {
    // Without the relocations nothing says which function it is.
    let symbols = [(0x10, GLOBAL, 5, "f")];
    for section in [".plt", ".iplt", ".plt.sec"] {
        let code = format!("10: jmp 0x2010 <{section}+0x10>\n15: .");
        let report = elf(&symbols, &code);
        assert_eq!(report.verdict(), Verdict::Pass, "{section} {report:?}");
        assert!(
            report.warnings[0].contains("goes to code without a name"),
            "{report:?}"
        );
    }
    let report = elf(&symbols, "10: jmp 0x2010 <.text+0x2000>\n15: .");
    assert!(report.errors[0].contains("goes to 0x2010, which is in no function"));
}

#[test]
fn a_part_belongs_to_the_function_that_jumps_to_it() {
    // Two files can each have a local function `f` with a part of its own.
    let symbols = [
        (0x10, LOCAL, 11, "f"),
        (0x20, LOCAL, 11, "f"),
        (0x30, LOCAL, 6, "f.cold"),
        (0x40, LOCAL, 6, "f.cold"),
    ];
    let code = |first: &str, second: &str| {
        let ext = "callq 0x90 <ext@plt>";
        format!(
            "10: je {first} <f.cold>\n15: {ext}\n1a: retq\n1b: .\n\
             20: je {second} <f.cold>\n25: {ext}\n2a: retq\n2b: .\n\
             30: divl %ecx\n35: retq\n36: .\n40: mull %ecx\n45: retq\n46: ."
        )
    };
    for (first, second, bad) in [("0x30", "0x40", "0x10.."), ("0x40", "0x30", "0x20..")] {
        let listing = finished(ELF, &symbols, &code(first, second));
        let entry = format!("{NO_DIVISION}\nall_matches=true");
        let report = inspect(X86, LIBRARY, &entry, &listing);
        assert_eq!(report.verdict(), Verdict::RuleFailure, "{report:?}");
        assert_eq!(report.failures.len(), 1, "{report:?}");
        for symbol in &report.symbols {
            let failed = symbol.checks.iter().any(|check| !check.passed);
            assert_eq!(symbol.instruction_count, 5, "{report:?}");
            assert_eq!(failed, symbol.place.starts_with(bad), "{report:?}");
        }
    }
}

#[test]
fn one_name_for_several_sections_is_ambiguous() {
    // Each block of the function has a section of its own, all named `.text.f`.
    let report = judge("blocks-aarch64.o", NO_DIVISION);
    assert_eq!(report.verdict(), Verdict::InspectionError);
    assert!(
        report.errors[0].contains("ambiguous symbol range: section .text.f is listed 3 times"),
        "{:?}",
        report.errors
    );
}

#[test]
fn filler_behind_the_last_call_is_no_code() {
    let symbols = [(0x10, GLOBAL, 0, "_f"), (0x20, GLOBAL, 0, "_g")];
    for filler in [
        "15: nopl (%rax)\n18: nopw %cs:(%rax,%rax)",
        "15: nop\n16: addb %al, (%rax)\n18: addb %al, (%rax)",
    ] {
        // A branch to the last call is none into the filler.
        for call in [
            "10: callq 0x20 <_g>",
            "e: je 0x10 <_f+0x2>\n10: callq 0x20 <_g>",
        ] {
            let start = if call.starts_with('e') { 0xe } else { 0x10 };
            let symbols = [(start, GLOBAL, 0, "_f"), (0x20, GLOBAL, 0, "_g")];
            let report = mac(&symbols, &format!("{call}\n{filler}\n20: retq\n21: ."));
            assert_eq!(report.verdict(), Verdict::Pass, "{filler}\n{report:?}");
        }
    }
    // Code that runs into the filler runs out of the function.
    for body in [
        "10: movl $1, %eax\n15: nop",
        "10: callq 0x20 <_g>\n15: je 0x18 <_f+0x8>\n17: retq\n18: nop",
        "10: je 0x18 <_f+0x8>\n12: callq 0x20 <_g>\n17: nop\n18: nop",
        "10: callq 0x20 <_g>\n15: addb $1, (%rdi)",
        "10: decl %eax\n12: jne 0x10 <_f>",
    ] {
        let report = mac(&symbols, &format!("{body}\n20: retq\n21: ."));
        assert_eq!(report.verdict(), Verdict::InspectionError, "{body}");
        assert!(
            report.errors[0].contains("can run past the end of the body"),
            "{body}\n{:?}",
            report.errors
        );
    }
}

#[test]
fn an_instruction_made_of_filler_and_the_next_function() {
    // The byte at 0x1f is a zero, and the disassembler reads on behind it.
    let symbols = [(0x10, GLOBAL, 0, "_f"), (0x20, GLOBAL, 0, "_g")];
    let code = |last: &str| {
        let code =
            format!("10: {last}\n15: nopw (%rax)\n1f: addb %dl, 0x48(%rbp)\n20: retq\n21: .");
        finished(MACH_O, &symbols, &code).replace("1f: 00 \t", "1f: 00 55 48 \t")
    };
    for last in ["callq 0x20 <_g>", "jmp 0x20 <_g>", "retq"] {
        let report = inspect(MAC, LIBRARY, NO_DIVISION, &code(last));
        assert_eq!(report.verdict(), Verdict::Pass, "{last}\n{report:?}");
        assert_eq!(report.symbols[0].instruction_count, 2, "{last}");
    }
    for last in ["movl $1, %eax", "je 0x1f <_f+0xf>"] {
        let report = inspect(MAC, LIBRARY, NO_DIVISION, &code(last));
        assert_eq!(report.verdict(), Verdict::InspectionError, "{last}");
    }
    // With a size, nothing may cross the end.
    let symbols = [(0x10, GLOBAL, 5, "f")];
    let report = elf(&symbols, "10: retq\n11: movl $1, %eax\n16: .");
    assert!(
        report.errors[0].contains("the instructions end at 0x16, the symbol ends at 0x15"),
        "{:?}",
        report.errors
    );
}

#[test]
fn a_jump_table_between_the_code_is_named_as_the_cause() {
    let symbols = [(0x10, GLOBAL, 0, "_f"), (0x20, GLOBAL, 0, "_g")];
    let judge = |jump: &str| {
        let table = "12: <unknown>\n14: <unknown>";
        mac(
            &symbols,
            &format!("10: {jump}\n{table}\n16: retq\n20: retq\n21: ."),
        )
    };
    let report = judge("jmpq *%rax");
    assert_eq!(report.errors.len(), 2, "{:?}", report.errors);
    assert!(report.errors[0].contains("did not decode as an instruction"));
    assert!(report.errors[1].contains("the function jumps through a table"));
    let report = judge("jmp 0x16 <_f+0x6>");
    assert_eq!(report.errors.len(), 2, "{:?}", report.errors);
    assert!(!report.errors[1].contains("table"));
}

#[test]
fn the_mark_of_an_empty_section_is_no_function() {
    let listing = "x.o:\tfile format mach-o arm64\n\nSYMBOL TABLE:\n\
        0000000000000000 l     F __TEXT,__text ltmp0\n\
        0000000000000000 l     F __TEXT,__other ltmp1\n\
        0000000000000000 g     F __TEXT,__other _f\n\
        0000000000000004 g     F __TEXT,__other _g\n\n\
        Disassembly of section __TEXT,__other:\n\n\
        0000000000000000 <ltmp1>:\n   0: d65f03c0     \tret\n   4: d65f03c0     \tret\n";
    let judge = |listing: &str| {
        let every = "prefix=''\nforbid_division=true";
        let report = inspect("aarch64-apple-darwin", OBJECT, every, listing);
        assert_eq!(report.verdict(), Verdict::Pass, "{report:?}");
        let names = report.symbols.iter().map(|symbol| symbol.shown.clone());
        names.collect::<Vec<String>>()
    };
    assert_eq!(judge(listing), ["f", "g"]);
    // The only function of a section has two names.
    let one = listing.replace("0000000000000004 g     F __TEXT,__other _g\n", "");
    assert_eq!(judge(&one), ["f"]);
    // Code in front of the first function has no other name.
    let front = listing.replace("0000000000000000 g     F __TEXT,__other _f\n", "");
    assert_eq!(judge(&front), ["ltmp1", "g"]);
}

/// The listing of a library for another processor. Its function `f` starts with
/// `code` at 0x1000, `g` is at 0x2008, and the slot at 0x3010 is for `memcmp`.
fn library(format: &str, code: &str) -> String {
    let mut text = format!(
        "probe:\tfile format {format}\n\nSYMBOL TABLE:\n\
         0000000000001000 g     F .text\t0000000000000040 f\n\
         0000000000002008 g     F .text\t0000000000000004 g\n\n\
         DYNAMIC RELOCATION RECORDS\n0000000000003010 R_JUMP_SLOT memcmp\n\n\
         Disassembly of section .text:\n\n0000000000001000 <f>:\n"
    );
    let mut address = 0x1000;
    let filler = "nop\n".repeat(16 - code.lines().count());
    for insn in code.lines().chain(filler.lines()) {
        let insn = insn.trim().replacen(' ', "\t", 1);
        let _ = writeln!(text, "    {address:x}: 00000000     \t{insn}");
        address += 4;
    }
    text
}

/// The first symbols that a function reaches in code for another processor.
fn reached(target: &str, format: &str, code: &str) -> Vec<String> {
    let text = library(format, code);
    let report = inspect(target, LIBRARY, "name='f'\nforbid_division=true", &text);
    let Some(symbol) = report.symbols.first() else {
        return report.errors;
    };
    let insns = symbol.body.insns.iter();
    insns
        .filter_map(|i| i.target_symbol.as_ref().or(i.slot_symbol.as_ref()).cloned())
        .collect()
}

#[test]
fn an_address_that_two_instructions_make() {
    let arm = |code: &str| reached(ARM, "elf64-littleaarch64", code);
    assert_eq!(arm("adrp x16, 0x2000\nadd x16, x16, #0x8\nblr x16"), ["g"]);
    assert_eq!(arm("adrp x16, 0x2000\nadd x16, x16, #0x8\nbr x16"), ["g"]);
    assert_eq!(arm("adr x9, 0x2008\nblr x9"), ["g"]);
    assert_eq!(arm("adrp x8, 0x3000\nldr x9, [x8, #0x10]"), ["memcmp"]);
    // Other instructions may stand between the two.
    let far = "adrp x8, 0x3000\nmov x0, x19\nldr x8, [x8, #0x10]\nblr x8";
    assert_eq!(arm(far), ["memcmp"]);
    let three = "adrp x8, 0x3000\nadd x8, x8, #0x10\nldr x9, [x8]";
    assert_eq!(arm(three), ["memcmp"]);
    // Later a jump from elsewhere can bring another address.
    for late in [
        "adrp x16, 0x2000\nadd x16, x16, #0x8\nmov x0, x19\nblr x16",
        "adrp x8, 0x3000\nadd x8, x8, #0x10\nmov x0, x19\nldr x9, [x8]",
    ] {
        assert_eq!(arm(late), [""; 0], "{late}");
    }
    // A write to half of the register, a call and a jump end what is known.
    for between in ["mov w8, w1", "bl 0x2008 <g>", "b 0x1010 <f+0x10>", "ret"] {
        let code = format!("adrp x8, 0x3000\n{between}\nldr x8, [x8, #0x10]");
        assert!(!arm(&code).contains(&"memcmp".to_owned()), "{between}");
    }

    let riscv = |code: &str| reached(RISCV, "elf64-littleriscv", code);
    assert_eq!(riscv("auipc ra, 0x1\njalr 0x8(ra)"), ["g"]);
    assert_eq!(riscv("auipc t1, 0x1\njr 0x8(t1)"), ["g"]);
    assert_eq!(riscv("auipc t1, 0x1\naddi t1, t1, 0x8\njr t1"), ["g"]);
    assert_eq!(riscv("auipc t3, 0x2\nld t3, 0x10(t3)"), ["memcmp"]);
    assert_eq!(riscv("auipc t1, 0x1\nmv a0, a1\njalr 0x8(t1)"), ["g"]);
    assert_eq!(
        riscv("auipc t1, 0x2\naddi t1, t1, -0xff8\njalr (t1)"),
        ["g"]
    );
    let moved = "auipc t1, 0x1\naddi t1, t1, 0x8\nmv t2, t1\njr t2";
    assert_eq!(riscv(moved), ["g"]);
    // The distance is a signed number.
    assert_eq!(riscv("nop\nauipc ra, 0xfffff\njalr 0x7(ra)"), [""; 0]);
    for late in [
        "auipc t1, 0x1\naddi t1, t1, 0x8\nmv a0, a1\njr t1",
        "auipc t1, 0x1\naddi t1, t1, 0x8\nmv t2, t1\nnop\njr t2",
        "auipc t1, 0x1\njal 0x1010 <f+0x10>\njr 0x8(t1)",
        "auipc t1, 0x1\nret\njr 0x8(t1)",
    ] {
        assert_eq!(riscv(late), [""; 0], "{late}");
    }
}

#[test]
fn a_jump_behind_the_address_brings_another_one() {
    let branches = |target, code: &str| {
        let format = if target == ARM {
            "elf64-littleaarch64"
        } else {
            "elf64-littleriscv"
        };
        let rules = "name='f'\nno_branches=true";
        let report = inspect(target, LIBRARY, rules, &library(format, code));
        assert!(report.errors.is_empty(), "{code}\n{report:?}");
        let found = report.failures.iter().map(|found| found.at.clone());
        found.collect::<Vec<_>>()
    };
    let arm = |to: &str| format!("b {to}\nadrp x0, 0x2000\nadd x0, x0, #0x8\nbr x0");
    assert_eq!(branches(ARM, &arm("0x1004 <f+0x4>")), [""; 0]);
    assert_eq!(branches(ARM, &arm("0x1008 <f+0x8>")), ["0x100c"]);
    assert_eq!(branches(ARM, &arm("0x100c <f+0xc>")), ["0x100c"]);
    // One way still leads to `g`.
    let skipped = reached(ARM, "elf64-littleaarch64", &arm("0x100c <f+0xc>"));
    assert_eq!(skipped, ["g"]);

    let riscv = |to: &str| format!("j {to}\nauipc a0, 0x1\njr 0x4(a0)");
    assert_eq!(branches(RISCV, &riscv("0x1004 <f+0x4>")), [""; 0]);
    assert_eq!(branches(RISCV, &riscv("0x1008 <f+0x8>")), ["0x1008"]);

    // A jump through a table can lead between instructions, but not into a call
    // that the assembler made of two.
    let table = "adrp x0, 0x2000\nadd x0, x0, #0x8\nblr x0\nbr x1";
    assert_eq!(branches(ARM, table), ["0x1008", "0x100c"]);
    let table = "auipc ra, 0x1\njalr 0x8(ra)\njr a5";
    assert_eq!(branches(RISCV, table), ["0x1008"]);
}

#[test]
fn a_listing_of_unknown_origin_reads_the_same() {
    // Whether the sections share one space of addresses shows in the listing.
    for file in [
        "cold-x86_64.o",
        "cold-x86_64.so",
        "blocks-x86_64.so",
        "blocks-aarch64.o",
        "calls-riscv64.o",
        "calls-riscv64.so",
        "relaxed-riscv64.o",
        "far-aarch64.so",
        "far-aarch64",
        "ibt-x86_64.so",
    ] {
        let every = "prefix=''\nforbid_division=true\nno_branches=true";
        let known = judge(file, every);
        let target = [X86, ARM, RISCV]
            .into_iter()
            .find(|target| known.target == *target)
            .unwrap();
        let replayed = inspect(target, InputKind::ReplayedListing, every, &capture(file));
        assert_eq!(replayed.failures, known.failures, "{file}");
        assert_eq!(replayed.errors, known.errors, "{file}");
        assert_eq!(replayed.warnings, known.warnings, "{file}");
        assert!(
            !known.failures.is_empty() || !known.errors.is_empty(),
            "{file}"
        );
    }
}

#[test]
fn one_run_of_the_disassembler_lists_all_that_is_needed() {
    let shared = [
        (0x10, GLOBAL, 11, "f"),
        (0x20, LOCAL, 3, "OUTLINED_FUNCTION_0"),
        (0x30, GLOBAL, 1, "g"),
        (0x40, GLOBAL, 1, "h"),
    ];
    let code = "10: callq 0x20 <OUTLINED_FUNCTION_0>\n15: callq 0x40 <h>\n1a: retq\n1b: .\n\
                20: divl %ecx\n22: retq\n23: .\n30: retq\n31: .\n40: retq\n41: .";
    let shared = finished(ELF, &shared, code);
    let parts = capture("cold-x86_64.so");
    let far = capture("far-aarch64.so");
    let others = "[[symbol]]\nname='g'\nrequire_wipe=true";
    for (target, listing, first) in [
        (X86, &shared, NO_DIVISION),
        (X86, &shared, FOLLOW),
        (X86, &parts, NO_DIVISION),
        (ARM, &far, NO_DIVISION),
        (ARM, &far, FOLLOW),
    ] {
        let entries = format!("[[symbol]]\n{first}\n{others}");
        let (report, runs) = inspect_and_count(target, LIBRARY, &entries, listing);
        assert_eq!(runs, 1, "{first}\n{report:?}");
        assert!(!report.failures.is_empty(), "{first}\n{report:?}");
    }
}

#[test]
fn a_mark_between_code_and_data_is_no_symbol_of_the_file() {
    let rules = "forbid_symbols=['$*', '__AArch64AbsLongThunk_*']";
    let kind = InputKind::Executable;
    let (report, runs) = inspect_and_count(ARM, kind, rules, &capture("far-aarch64"));
    assert_eq!((report.failures.len(), runs), (2, 0), "{report:?}");
    // x86-64 has no such marks.
    let listing = finished(ELF, &[(0x10, "l      ", 0, "$x")], "10: retq\n11: .");
    let (report, _) = inspect_and_count(X86, LIBRARY, rules, &listing);
    assert_eq!(report.failures.len(), 1, "{report:?}");
}

#[test]
fn a_function_without_a_size_ends_at_the_next_symbol() {
    // Marks for code and data are no symbols. What stands behind them counts.
    let listing = "probe:\tfile format elf64-littleaarch64\n\nSYMBOL TABLE:\n\
        0000000000000010 g     F .text\t0000000000000000 f\n\
        0000000000000010 l       .text\t0000000000000000 $x\n\
        0000000000000014 l       .text\t0000000000000000 $x.1\n\
        000000000000001c l       .text\t0000000000000000 label\n\n\
        Disassembly of section .text:\n\n0000000000000010 <f>:\n\
        10: d503201f     \tnop\n  14: 9ac10800     \tudiv\tx0, x0, x1\n\
        18: d65f03c0     \tret\n  1c: 9ac10800     \tudiv\tx0, x0, x1\n";
    let report = inspect(ARM, LIBRARY, NO_DIVISION, listing);
    assert_eq!(report.failures.len(), 1, "{report:?}");
    assert_eq!(report.symbols[0].instruction_count, 3);
}

/// An object file for x86-64 or an archive of several, each with its symbols and
/// its code.
fn archive(format: &str, members: &[(&str, &str, &str)]) -> String {
    let head = |name: &str| format!("lib.a({name}):\tfile format {format}\n\n");
    let mut text = String::new();
    for (name, symbols, _) in members {
        let _ = write!(text, "{}SYMBOL TABLE:\n{symbols}\n", head(name));
    }
    for (nth, (name, _, code)) in members.iter().enumerate() {
        // The first head stands in front of the listing already.
        let head = if nth > 0 { head(name) } else { String::new() };
        let _ = writeln!(text, "{head}{code}");
    }
    text
}

#[test]
fn a_call_from_one_object_to_another() {
    let code = |callee: &str| {
        format!(
            "Disassembly of section .text:\n\n0000000000000000 <f>:\n\
             0: e8 00 00 00 00 \tcallq\t0x5 <f+0x5>\n\
             \t\t0000000000000001:  R_X86_64_PLT32\t{callee}-0x4\n   5: c3 \tretq\n\n\
             0000000000000006 <g>:\n   6: c3 \tretq\n"
        )
    };
    let symbols = |scope: &str| {
        format!(
            "0000000000000000 g     F .text\t0000000000000006 f\n\
             0000000000000006 {scope}     F .text\t0000000000000001 g\n"
        )
    };
    let other = "Disassembly of section .text:\n\n0000000000000000 <g>:\n\
                 0: f7 f1 \tdivl\t%ecx\n   2: c3 \tretq\n";
    let other_symbols = "0000000000000000 g     F .text\t0000000000000003 g\n";
    let judge = |scope: &str| {
        let one = (symbols(scope), code("g"));
        let listing = archive(
            ELF,
            &[("one.o", &one.0, &one.1), ("two.o", other_symbols, other)],
        );
        inspect(X86, InputKind::StaticArchive, FOLLOW, &listing)
    };
    // Only one object can use a local function.
    let report = judge("l");
    assert_eq!(followed(&report), ["f -> g (depth 1): ok"], "{report:?}");
    // The linker takes one of two global functions.
    let report = judge("g");
    assert_eq!(followed(&report), ["f -> g: FAILED (ambiguous callee)"]);
}

#[test]
fn a_private_function_of_another_object_is_not_the_one_that_is_called() {
    let caller = "Disassembly of section .text:\n\n0000000000000000 <f>:\n\
                  0: e8 00 00 00 00 \tcallq\t0x5 <f+0x5>\n\
                  \t\t0000000000000001:  R_X86_64_PLT32\tg-0x4\n   5: c3 \tretq\n";
    let outside = "0000000000000000 g     F .text\t0000000000000006 f\n\
                  0000000000000000         *UND*\t0000000000000000 g\n";
    let other = "Disassembly of section .text:\n\n0000000000000000 <g>:\n   0: c3 \tretq\n";
    for (scope, want) in [
        ("g", "f -> g (depth 1): ok"),
        ("l", "f -> g: FAILED (unchecked external helper)"),
    ] {
        let symbols = format!("0000000000000000 {scope}     F .text\t0000000000000001 g\n");
        let members = [("one.o", outside, caller), ("two.o", &symbols, other)];
        let report = inspect(
            X86,
            InputKind::StaticArchive,
            FOLLOW,
            &archive(ELF, &members),
        );
        assert_eq!(followed(&report), [want], "{report:?}");
    }
    // The two objects joined into one: the symbols of both stay.
    let symbols = "0000000000000000 g     F .text\t0000000000000006 f\n\
                   0000000000000006 l     F .text\t0000000000000001 g\n\
                   0000000000000000         *UND*\t0000000000000000 g\n";
    let code = format!("{caller}\n0000000000000006 <g>:\n   6: c3 \tretq\n");
    let report = inspect(
        X86,
        OBJECT,
        FOLLOW,
        &archive(ELF, &[("one.o", symbols, &code)]),
    );
    let external = "f -> g: FAILED (unchecked external helper)";
    assert_eq!(followed(&report), [external], "{report:?}");
}

#[test]
fn a_call_through_a_slot_reaches_the_own_function_of_an_object() {
    let symbols = "0000000000000000 g     F .text\t0000000000000007 f\n\
                   0000000000000007 l     F .text\t0000000000000001 g\n";
    let code = "Disassembly of section .text:\n\n0000000000000000 <f>:\n\
                0: ff 15 00 00 00 00 \tcallq\t*(%rip)\n\
                \t\t0000000000000002:  R_X86_64_GOTPCRELX\tg-0x4\n   6: c3 \tretq\n\n\
                0000000000000007 <g>:\n   7: c3 \tretq\n";
    let report = inspect(
        X86,
        OBJECT,
        FOLLOW,
        &archive(ELF, &[("one.o", symbols, code)]),
    );
    assert_eq!(followed(&report), ["f -> g (depth 1): ok"], "{report:?}");
}

#[test]
fn a_part_that_calls_the_next_part_is_followed() {
    let symbols = [
        (0x10, GLOBAL, 6, "f"),
        (0x20, LOCAL, 6, "f.part.0"),
        (0x20, LOCAL, 6, "alias"),
        (0x30, LOCAL, 3, "f.part.1"),
    ];
    let code = "10: callq 0x20 <alias>\n15: retq\n16: .\n\
                20: callq 0x30 <f.part.1>\n25: retq\n26: .\n30: divl %ecx\n32: retq\n33: .";
    let report = elf(&symbols, code);
    assert_eq!(report.failures.len(), 1, "{report:?}");
    assert_eq!(report.failures[0].symbol, "f.part.1");
}

#[test]
fn a_jump_behind_the_last_code_of_a_section_is_an_error() {
    // Without a size `f` goes on to the end of its section.
    let mut listing = finished(
        ELF,
        &[(0x10, GLOBAL, 0, "f")],
        "10: jmp 0x40 <f+0x30>\n15: .",
    );
    listing.push_str("\nDisassembly of section .more:\n\n  40: f7 f1 \tdivl\t%ecx\n");
    let report = inspect(X86, LIBRARY, NO_DIVISION, &listing);
    assert_eq!(report.verdict(), Verdict::InspectionError);
    let error = &report.errors[0];
    assert!(
        error.contains("goes to 0x40, which is in no function"),
        "{error}"
    );
}

/// Two sections of one ELF file, each with its symbols and its code.
fn two_sections(sections: [(&str, &str, &str); 2]) -> String {
    let mut text = format!("probe:\tfile format {ELF}\n\nSYMBOL TABLE:\n");
    for (_, symbols, _) in sections {
        let _ = writeln!(text, "{symbols}");
    }
    for (name, _, code) in sections {
        let _ = write!(text, "\nDisassembly of section {name}:\n\n{code}\n");
    }
    text
}

#[test]
fn sections_of_an_object_file_share_their_addresses() {
    // Only the whole of `f` reaches as far as `h`; `inner` ends before it.
    let own = "0000000000000000 g     F .text\t0000000000000010 f\n\
               0000000000000005 l     F .text\t0000000000000001 inner";
    let other = "0000000000000008 g     F .text.h\t0000000000000001 h\n\
                 0000000000000020 g     F .text.h\t0000000000000001 far";
    let own_code = "0000000000000000 <f>:\n   0: e9 1b 00 00 00 \tjmp\t0x20 <inner+0x1b>\n   \
                    5: 90 90 90 90 90 90 90 90 90 90 \tnopw\t(%rax)\n   f: c3 \tretq";
    let other_code = "0000000000000008 <h>:\n   8: c3 \tretq\n\n\
                      0000000000000020 <far>:\n  20: c3 \tretq";
    let listing = two_sections([(".text", own, own_code), (".text.h", other, other_code)]);
    // `far` has the address that the jump names, and is not where it goes.
    for kind in [OBJECT, InputKind::ReplayedListing] {
        let report = inspect(X86, kind, NO_DIVISION, &listing);
        assert_eq!(report.verdict(), Verdict::InspectionError, "{report:?}");
        assert!(
            report.errors[0].contains("goes to 0x20, which is in no function"),
            "{:?}",
            report.errors
        );
    }
}

#[test]
fn a_replayed_listing_of_a_finished_file_has_one_place_for_an_address() {
    // The second section starts where the first ends.
    let cold = |start: u64| {
        let symbols = format!(
            "{start:016x} l     F .text.unlikely\t0000000000000003 f.cold\n\
             {:016x} g     F .text.unlikely\t0000000000000001 g",
            start + 3
        );
        let code = format!(
            "{start:016x} <f.cold>:\n  {start:x}: f7 f1 \tdivl\t%ecx\n  {:x}: c3 \tretq\n  {:x}: c3 \tretq",
            start + 2,
            start + 3
        );
        (symbols, code)
    };
    let whole = "0000000000000010 g     F .text\t0000000000000003 f";
    let whole_code = "0000000000000010 <f>:\n  10: 75 01 \tjne\t0x13 <f.cold>\n  12: c3 \tretq";
    // Here `inner` lies in `f`, and nobody knows how long `sizeless` is.
    let nested = "0000000000000010 g     F .text\t0000000000000004 f\n\
                  0000000000000012 g     F .text\t0000000000000001 inner\n\
                  0000000000000014 g     F .text\t0000000000000000 sizeless";
    let nested_code = "0000000000000010 <f>:\n  10: 75 03 \tjne\t0x15 <f.cold>\n  \
                       12: 90 \tnop\n  13: c3 \tretq\n  14: c3 \tretq";
    for (start, own, own_code, count) in
        [(0x13, whole, whole_code, 4), (0x15, nested, nested_code, 5)]
    {
        let (other, other_code) = cold(start);
        let listing = two_sections([
            (".text", own, own_code),
            (".text.unlikely", &other, &other_code),
        ]);
        for kind in [LIBRARY, InputKind::ReplayedListing] {
            let report = inspect(X86, kind, NO_DIVISION, &listing);
            assert_eq!(report.verdict(), Verdict::RuleFailure, "{report:?}");
            let body = &report.symbols[0].body;
            assert_eq!(body.insns.len(), count, "{report:?}");
            assert_eq!(body.insns[0].target_local, Some(count - 2), "{report:?}");
        }
    }
}

#[test]
fn a_section_of_another_object_is_another_place() {
    // In a Mach-O archive the sections of each member share their addresses.
    let text = "Disassembly of section __TEXT,__text:\n\n0000000000000000 <_f>:\n   \
                0: 94000040     \tbl\t0x100 <_g>\n   4: d65f03c0     \tret\n\n";
    let cold = |name: &str, insn: &str| {
        format!(
            "Disassembly of section __TEXT,__cold:\n\n0000000000000100 <{name}>:\n \
             100: 9ac10800     \t{insn}\n 104: d65f03c0     \tret\n"
        )
    };
    let symbol =
        |at: u32, section: &str, name: &str| format!("{at:016x} g     F __TEXT,{section} {name}\n");
    let names = |own: &str, cold: &str| symbol(0, "__text", own) + &symbol(0x100, "__cold", cold);
    for (first, second) in [("a.o", "b.o"), ("b.o", "a.o")] {
        let listing = archive(
            "mach-o arm64",
            &[
                (
                    first,
                    &names("_f", "_g"),
                    &(text.to_owned() + &cold("_g", "nop")),
                ),
                (
                    second,
                    &names("_other", "_h"),
                    &(text.replace("_f", "_other") + &cold("_h", "udiv\tx0, x0, x1")),
                ),
            ],
        );
        let report = inspect(
            "aarch64-apple-darwin",
            InputKind::StaticArchive,
            FOLLOW,
            &listing,
        );
        assert_eq!(followed(&report), ["f -> g (depth 1): ok"], "{report:?}");
    }
}

#[test]
fn a_jump_through_a_table_in_an_object_file() {
    // The relocation names the table and not what the jump reaches.
    let symbols = [(0x10, GLOBAL, 8, "f")];
    let code = "10: jmpq *(,%rax,8) @ R_X86_64_32S .rodata\n17: retq\n18: .";
    let report = inspect(X86, OBJECT, NO_DIVISION, &finished(ELF, &symbols, code));
    assert_eq!(report.verdict(), Verdict::Pass, "{report:?}");
    assert_eq!(callees(&report), [""; 0]);
    // A direct jump goes where its relocation says.
    let code = "10: jmp 0x15 <f+0x5> @ R_X86_64_PLT32 memcmp-0x4\n15: nopl (%rax)\n18: .";
    let report = inspect(
        X86,
        OBJECT,
        "name='f'\nno_branches=true",
        &finished(ELF, &symbols, code),
    );
    assert_eq!(callees(&report), ["memcmp"]);
    assert_eq!(report.failures.len(), 1);
}

/// A universal file: programs for these processors, each with its bytes.
fn universal(programs: &[(u32, u32, &[u8])]) -> Vec<u8> {
    let mut file = vec![0xca, 0xfe, 0xba, 0xbe];
    file.extend(u32::try_from(programs.len()).unwrap().to_be_bytes());
    let mut offset = 0x100;
    for (kind, variant, bytes) in programs {
        let size = u32::try_from(bytes.len()).unwrap();
        for field in [*kind, *variant, offset, size, 4] {
            file.extend(field.to_be_bytes());
        }
        offset += 0x40;
    }
    for (nth, (_, _, bytes)) in programs.iter().enumerate() {
        file.resize(0x100 + 0x40 * nth, 0);
        file.extend(*bytes);
    }
    file
}

/// A Mach-O library without symbols, only its header.
fn header(kind: u32, variant: u32) -> Vec<u8> {
    let fields = [0xfeed_facf, kind, variant, 6, 0, 0, 0, 0];
    fields.into_iter().flat_map(u32::to_le_bytes).collect()
}

#[cfg(unix)]
#[test]
fn the_program_for_the_target_of_a_universal_file() {
    const INTEL: u32 = 0x0100_0007;
    const APPLE: u32 = 0x0100_000c;
    let dir = scratch("linked-universal");
    let (intel, mut haswell, arm) = (header(INTEL, 3), header(INTEL, 8), header(APPLE, 0));
    // This one is a program, the others are libraries.
    haswell[12] = 2;
    let file = universal(&[(INTEL, 3, &intel), (INTEL, 8, &haswell), (APPLE, 0, &arm)]);
    let path = dir.join("all.dylib");
    std::fs::write(&path, &file).unwrap();
    let path = path.to_str().unwrap();
    std::fs::write(dir.join("arm64.bin"), &arm).unwrap();
    std::fs::write(dir.join("x86_64h.bin"), &haswell).unwrap();
    // The stand-in only lists the program that it was handed.
    let symbols = "SYMBOL TABLE:\n0000000000000010 g     F __TEXT,__text _f";
    let code = "Disassembly of section __TEXT,__text:";
    let tool = script(
        &dir,
        "objdump",
        &format!(
            "case $1 in --version) echo 'LLVM version 23'; exit;; esac\n\
             for last; do :; done; [ \"$last\" = - ] || exit 3\n\
             cat > '{0}/given'\n\
             if cmp -s '{0}/given' '{0}/arm64.bin'; then name=arm64 line='00000000 \\tret'\n\
             elif cmp -s '{0}/given' '{0}/x86_64h.bin'; then name='64-bit x86-64' line='c3 \\tretq'\n\
             else exit 4; fi\n\
             printf '<stdin>:\\tfile format mach-o %s\\n\\n' \"$name\"\n\
             case $1 in --syms) echo '{symbols}';; -d) printf '{code}\\n\\n  10: %b\\n' \"$line\";; esac",
            dir.display()
        ),
    );
    let policy = write(
        &dir,
        "policy.toml",
        "version = 1\n[[symbol]]\nname = 'f'\nforbid_division = true\n",
    );
    let run = |target: &str| -> Run {
        gate(&[
            "linked",
            path,
            "--policy",
            &policy,
            "--target",
            target,
            "--objdump",
            &tool,
        ])
    };
    for (target, name) in [
        ("aarch64-apple-darwin", "arm64"),
        ("arm64-apple-ios", "arm64"),
        ("arm64e-apple-darwin", "arm64"),
        ("x86_64h-apple-darwin", "x86_64h"),
    ] {
        let kind = if name == "arm64" {
            "shared_library"
        } else {
            "executable"
        };
        run(target)
            .expect_exit(0)
            .expect_text(&format!("input kind: {kind}"))
            .expect_text(&format!(
                "universal file: holds programs for x86_64, x86_64h and arm64, and the instructions of the one for {name} were read"
            ));
    }
    run("riscv64gc-unknown-linux-gnu").expect_exit(2).expect_text(
        "the universal file holds programs for x86_64, x86_64h and arm64, and the target `riscv64gc-unknown-linux-gnu` names none of them",
    );
    // Without the exact one, only a single program can be meant.
    let two = universal(&[(INTEL, 8, &haswell), (INTEL, 8, &haswell)]);
    std::fs::write(path, two).unwrap();
    run("x86_64-apple-darwin")
        .expect_exit(2)
        .expect_text("names none of them");
    // The end of the file is missing.
    std::fs::write(path, &file[..file.len() - 1]).unwrap();
    run("aarch64-apple-darwin")
        .expect_exit(2)
        .expect_text("the universal file ends before its program for arm64 does");
}

#[cfg(unix)]
#[test]
fn the_disassembler_says_nothing_but_fails() {
    let dir = scratch("linked-silent");
    let path = dir.join("f.dylib");
    std::fs::write(&path, header(0x0100_000c, 0)).unwrap();
    let policy = "version = 1\n[[symbol]]\nname = 'f'\nforbid_division = true\n";
    let policy = write(&dir, "policy.toml", policy);
    let code = "Disassembly of section __TEXT,__text:";
    for (end, exit) in [
        ("", 0),
        ("exit 1", 2),
        ("echo no >&2", 2),
        ("kill -9 $$", 2),
    ] {
        let tool = script(
            &dir,
            "objdump",
            &format!(
                "case $1 in --version) echo 'LLVM version 23'; exit;; esac\n\
                 printf 'f.dylib:\\tfile format mach-o arm64\\n\\n'\n\
                 case $1 in\n\
                 --syms) printf 'SYMBOL TABLE:\\n0000000000000010 g     F __TEXT,__text _f\\n';;\n\
                 -d) printf '{code}\\n\\n  10: 00000000 \\tnop\\n; f.c:12\\n  14: 00000000 \\tret\\n'; {end};;\n\
                 esac"
            ),
        );
        let run = gate(&[
            "linked",
            path.to_str().unwrap(),
            "--policy",
            &policy,
            "--target",
            "aarch64-apple-darwin",
            "--objdump",
            &tool,
            "--source-lines",
        ]);
        run.expect_exit(exit);
        if exit == 0 {
            run.expect_no_text("no DWARF line info found");
        } else {
            run.expect_text("while disassembling");
        }
    }
}
