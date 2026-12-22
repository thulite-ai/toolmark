//! What the assembly reader follows, and that it says so when it cannot.
#![allow(clippy::unwrap_used, reason = "invalid test input fails the test")]

use toolmark::{
    inspect::inspect_asm,
    policy::Policy,
    report::{Report, Verdict},
};

const X86: &str = "x86_64-unknown-linux-gnu";
const ARM: &str = "aarch64-unknown-linux-gnu";
const APPLE: &str = "aarch64-apple-darwin";
const RISCV: &str = "riscv64gc-unknown-linux-gnu";
const RULES: &str = "name='f'\nforbid_division=true\nno_branches=true";

fn inspect(target: &str, entry: &str, asm: &str) -> Report {
    let policy = Policy::parse(format!("version=1\n[[symbol]]\n{entry}\n").as_bytes()).unwrap();
    let files = [("probe.s".to_owned(), asm.as_bytes().to_vec())];
    inspect_asm(&policy, "policy", target, &files).unwrap()
}

/// `body` as an ELF function `f` with a type and a size.
fn function(body: &str) -> String {
    format!(".text\n.type f,@function\nf:\n{body}\n.size f, .-f\n")
}

#[track_caller]
fn fails(target: &str, asm: &str) {
    let report = inspect(target, RULES, asm);
    assert_eq!(report.verdict(), Verdict::RuleFailure, "{asm}\n{report:?}");
    assert!(report.errors.is_empty(), "{asm}\n{report:?}");
}

#[track_caller]
fn passes(target: &str, asm: &str) -> Report {
    let report = inspect(target, RULES, asm);
    assert_eq!(report.verdict(), Verdict::Pass, "{asm}\n{report:?}");
    report
}

/// The file is an inspection error, and `text` says why.
#[track_caller]
fn errs(target: &str, asm: &str, text: &str) {
    let report = inspect(target, RULES, asm);
    assert_eq!(
        report.verdict(),
        Verdict::InspectionError,
        "{asm}\n{report:?}"
    );
    assert!(
        report.errors.iter().any(|error| error.contains(text)),
        "expected `{text}` for\n{asm}\n{:?}",
        report.errors
    );
}

#[test]
fn bytes_and_unknown_directives_are_not_a_pass() {
    for directive in [
        ".byte 0xf7, 0xf1",
        ".octa 1",
        ".half 1",
        ".float 1.0",
        ".uleb128 5",
        ".dc.b 1",
        ".dcb.w 1, 1",
        ".incbin \"code.bin\"",
        ".org 64",
        ".p2align 4, 0xcc",
        "f:. = . + 4",
    ] {
        let asm = function(&format!("nop\n{directive}\nret")).replace("f:.", ".");
        errs(X86, &asm, "not decoded as instructions");
    }
    for directive in [
        ".code32",
        ".rept 2\nnop\n.endr",
        ".irp x,1\nnop\n.endr",
        ".include \"code.s\"",
        ".reloc 0, R_X86_64_32, g",
        ".balignl 4, 1",
        ".some_new_directive",
    ] {
        let asm = function(&format!("nop\n{directive}\nret"));
        let report = inspect(X86, RULES, &asm);
        assert_eq!(
            report.verdict(),
            Verdict::InspectionError,
            "{asm}\n{report:?}"
        );
    }
    // Directives that compilers put between instructions change nothing.
    let quiet = ".cfi_startproc\n.p2align 4,,10\n.p2align 3\nnop\n.loc 1 2 3\n.cfi_endproc\n\
                 .reloc 0, R_X86_64_NONE, g\n.p2align 4, 0x90\nret";
    passes(X86, &function(quiet));
}

#[test]
fn conditions_macros_and_names_that_change_the_code() {
    errs(X86, &function(".if 1\ndivl %ecx\n.endif\nret"), "`.if`");
    // The condition can start before the function.
    errs(X86, &format!(".if 1\n{}.endif\n", function("ret")), "`.if`");
    // What it leaves out can be a change of the section.
    for body in [
        ".if 0\n.data\n.endif\ndivl %ecx\n.text\nret",
        "ret\n.if 0\n.set g, 1\n.endif",
    ] {
        errs(
            X86,
            &function(body),
            "`.if` decides whether this code is there",
        );
    }
    let hidden = function("ret").replace(".text", ".if 0\n.data\n.else\n.text\n.endif");
    let both = format!(".text\n.type g,@function\ng: ret\n.size g, .-g\n{hidden}");
    errs(X86, &both, "`.if` decides which section what follows is in");
    let renamed = format!(".if 0\n.set g, h\n.endif\n{}", function("jmp g"));
    errs(X86, &renamed, "its name does not stand for one place");
    // A condition around other things says nothing about the function.
    passes(
        X86,
        &format!(".if 1\n.globl f\n.endif\n{}", function("ret")),
    );
    let used = format!(
        ".macro quotient\ndivl %ecx\n.endm\n{}",
        function("Quotient\nret")
    );
    errs(X86, &used, "is a macro");
    // A macro can take the name of an instruction.
    let named = format!(".macro nop\ndivl %ecx\n.endm\n{}", function("nop\nret"));
    errs(X86, &named, "is a macro");
    // The text of a macro that nothing uses is not code of the function.
    passes(X86, &function(".macro quotient\ndivl %ecx\n.endm\nret"));
    let included = format!(".include \"macros.s\"\n{}", function("nop\nret"));
    errs(X86, &included, "`.include` takes in a file");
    // It is said once, not once for each instruction.
    assert_eq!(inspect(X86, RULES, &included).errors.len(), 1);
    let renamed = format!("total .req x3\n{}", function("ret").replace('@', "%"));
    errs(ARM, &renamed, "gives a register another name");
    errs(
        X86,
        &format!(".intel_syntax noprefix\n{}", function("ret")),
        "AT&T syntax only",
    );
    errs(
        X86,
        &format!(".text; .intel_syntax\n{}", function("ret")),
        "AT&T syntax only",
    );
    errs(X86, &format!(".code32\n{}", function("ret")), "not 64-bit");
    passes(
        X86,
        &format!(".intel_syntax noprefix\n.att_syntax\n{}", function("ret")),
    );
    errs(
        X86,
        &function("di\\\nvl %ecx\nret"),
        "is not an instruction",
    );
}

#[test]
fn every_spelling_of_a_line_is_read() {
    for body in [
        "nop; divl %ecx; ret",
        "/* a */ divl %ecx\nret",
        "/* a\n b */ divl %ecx\nret",
        "cmpb $'#, %al; divl %ecx\nret",
        "a: b: divl %ecx\nret",
        "a : divl %ecx\nret",
        "DIVL %ecx\nret",
        "nop\rdivl %ecx\nret",
        ".ascii \"# ;\" ; ret",
    ] {
        let report = inspect(X86, RULES, &function(body));
        assert_ne!(report.verdict(), Verdict::Pass, "{body:?}\n{report:?}");
    }
    for body in [
        "nop; udiv w0, w0, w1\nret",
        "nop /* a */ ; udiv w0, w0, w1\nret",
    ] {
        fails(ARM, &function(body));
    }
    fails(RISCV, &function("nop /* a */ ; divu a0, a0, a1\nret"));
    let apple = "_f:\n\tnop %% udiv w0, w0, w1\n\tret\n";
    fails(APPLE, apple);
    // A comment is not code, whatever it says.
    passes(
        X86,
        &function("nop # divl %ecx\n// divl %ecx\n/* divl %ecx */ ret"),
    );
    passes(
        ARM,
        &function("mov w0, #1 // udiv w0, w0, w1\n# 1 \"f.S\"; udiv w0, w0, w1\nret"),
    );
    passes(APPLE, "_f:\n\tmov w0, #1 ; udiv w0, w0, w1\n\tret\n");
}

#[test]
fn a_jump_leads_to_code_that_was_read() {
    // Behind the end of the function, behind data in another section, and in a
    // section of its own.
    fails(
        X86,
        ".type f,@function\nf:\njmp .L1\n.size f, .-f\n.L1:\ndivl %ecx\nret\n",
    );
    fails(
        X86,
        ".type f,@function\nf:\njmp *%rax\n.section .rodata\n.L4:\n.long .L5-.L4\n.text\n.L5:\n\
         divl %ecx\nret\n.size f, .-f\n",
    );
    fails(
        X86,
        ".type f,@function\nf:\njmp 1f\n.pushsection .fix,\"ax\",@progbits\n1: divl %ecx\nret\n\
         .popsection\n.size f, .-f\n",
    );
    // A numbered label is the nearest one in the file, whatever the section.
    let report = passes(
        X86,
        ".type f,@function\nf:\njmp 1f\n.pushsection .fix,\"ax\",@progbits\n1: ret\n.popsection\n\
         1: divl %ecx\nret\n.size f, .-f\n"
            .replace("divl %ecx", "nop")
            .as_str(),
    );
    assert_eq!(report.symbols[0].body.insns[0].target_local, Some(3));
    for target in [".L9", ".+4", ".L1+4", "0x40", "9f", ".Ldata", "table"] {
        let asm = format!(
            ".data\n.Ldata: table: .quad 1\n{}",
            function(&format!(".L1:\njmp {target}\nret"))
        );
        errs(X86, &asm, "goes to a place that cannot be told");
    }
    errs(
        ARM,
        &function("cbz x0, .L9\nret"),
        "goes to a place that cannot be told",
    );
    passes(ARM, &function("b ."));
    // A name given with `.set` leads where its value does.
    fails(
        X86,
        ".set there, .L1\n.type f,@function\nf:\njmp there\n.size f, .-f\n.L1:\ndivl %ecx\nret\n",
    );
    for values in [
        ".set there, .L1+4",
        ".set there, .L1\n.set there, .L2",
        ".set there, .L2\n.set there, .L1",
    ] {
        let asm = format!("{values}\n{}", function("jmp there\n.L1:\nnop\n.L2:\nret"));
        errs(X86, &asm, "goes to a place that cannot be told");
    }
    // The register that a long RISC-V jump may overwrite is not its target.
    let report = passes(RISCV, &function("jump .L1, t0\nnop\n.L1:\nret"));
    assert_eq!(report.symbols[0].body.insns[0].target_local, Some(2));
    // A function that jumps to its own name starts again, maybe as another
    // definition of that name.
    let report = passes(X86, &function("nop\njmp f"));
    let again = &report.symbols[0].body.insns[1];
    assert_eq!(again.target_symbol.as_deref(), Some("f"));
    assert_eq!(again.target_local, None);
    fails(
        X86,
        &format!(
            ".set quotient, __udivti3\n{}",
            function("call quotient\nret")
        ),
    );
}

#[test]
fn a_function_ends_where_its_size_says() {
    let early = ".type f,@function\nf:\nret\n.size f, .Lend-f\ndivl %ecx\nret\n.Lend:\n";
    errs(X86, early, "does not say that `f` ends here");
    errs(
        X86,
        ".type f,@function\nf:\nret\n.size f, 40\n",
        "does not say that `f` ends here",
    );
    let nested = ".type f,@function\nf:\nret\n.type g,@function\ng:\ndivl %ecx\nret\n\
                  .size g, .-g\n.size f, .-f\n";
    errs(X86, nested, "another function starts inside it");
    let elsewhere = ".type f,@function\nf:\nret\n.data\n.size f, .-f\n";
    errs(X86, elsewhere, "does not say that `f` ends here");
    // The usual spellings, with an end label and in another section meanwhile.
    for size in [".-f", ". - f", ".Lend-f", ".-.Lstart"] {
        passes(
            X86,
            &format!(
                ".type f,@function\nf:\n.Lstart:\nret\n.data\n.quad 1\n.text\n.Lend:\n.size f, {size}\n"
            ),
        );
    }
    // Two names for one place, each with its own size.
    for (first, second) in [("f", "g"), ("g", "f")] {
        let twice = format!(
            ".type f,@function\n.type g,@function\n{first}:\n{second}:\nnop\n.size g, .-g\n\
             divl %ecx\nret\n.size f, .-f\n"
        );
        fails(X86, &twice);
    }
    // Without a size, a function ends where a table starts.
    passes(X86, "f:\nret\n.type table,@object\ntable:\n.quad 1\n");
    errs(
        X86,
        &function("1$:\nret"),
        "a kind of label that this reader does not know",
    );
}

#[test]
fn a_function_is_shown_where_it_starts() {
    let place = |asm: &str| passes(X86, asm).symbols[0].place.clone();
    // The `.type` line belongs to the function when no other code follows it.
    assert_eq!(
        place(".type f,@function\n.p2align 4\nf:\nret\n.size f, .-f\n"),
        "probe.s:1..5 (1 instruction)"
    );
    let early = ".type f,@function\n.type g,@function\ng:\nret\n.size g, .-g\n\
                 f:\nret\n.size f, .-f\n";
    assert_eq!(place(early), "probe.s:6..8 (1 instruction)");
}

#[test]
fn a_name_given_with_set_is_a_name_of_the_function() {
    let aliased = ".type g,@function\ng:\ndivl %ecx\nret\n.size g, .-g\n.globl f\n.set f, g\n";
    fails(X86, aliased);
    fails(X86, &aliased.replace(".set f, g", ".set f, h\nh = g"));
    let picked = ".type f.resolver, @function\nf.resolver:\nret\n.size f.resolver, .-f.resolver\n\
                  .type f, @gnu_indirect_function\n.set f, f.resolver\n";
    errs(X86, picked, "name those functions instead");
}

#[test]
fn quoted_names_are_names() {
    let asm = ".type \"f\",@function\n\"f\":\njmp \"a b\"\n.size \"f\", .-\"f\"\n\
               \"a b\":\ndivl %ecx\nret\n";
    let report = inspect(X86, RULES, asm);
    let insn = &report.symbols[0].body.insns[0];
    assert_eq!(insn.target_symbol.as_deref(), Some("a b"));
    let apple = "\"_f\":\n\tb \"loop 1\"\n\"loop 1\":\n\tudiv w0, w0, w1\n\tret\n";
    fails(APPLE, apple);
}

#[test]
fn a_table_marked_as_data_is_not_part_of_the_code() {
    let table = "\t.p2align 2, 0x90\n\t.data_region jt32\n.set L0_0_set_2, LBB0_2-LJTI0_0\n\
                 LJTI0_0:\n\t.long L0_0_set_2\n\t.end_data_region\n";
    let apple = "x86_64-apple-darwin";
    let clean =
        format!("_f:\n\tnop\nLBB0_2:\n\tretq\nLfunc_end0:\n{table}_g:\n\tdivl %ecx\n\tretq\n");
    let report = passes(apple, &clean);
    assert_eq!(report.symbols[0].body.insns.len(), 2);
    // Code that goes on behind the table is read, and nothing runs into it.
    fails(
        apple,
        &format!("_f:\n\tretq\n{table}LBB0_2:\n\tdivl %ecx\n\tretq\n"),
    );
    errs(
        apple,
        &format!("_f:\n\tnop\n{table}\tretq\n"),
        "can run past the end",
    );
    errs(
        apple,
        &format!("_f:\n{table}\tretq\n"),
        "data starts where code was expected",
    );
    let marked = "_f:\n\tretq\n\t.data_region\n\tdivl %ecx\n\t.end_data_region\n";
    errs(apple, marked, "is an instruction among data");
    // Only a label right before the table leads to it.
    passes(
        apple,
        &format!("_f:\n\tjmp LBB0_1\nLBB0_1:\n\tretq\n{table}"),
    );
    let into = format!("_f:\n\tjmp LJTI0_0\n{table}");
    errs(apple, &into, "goes to a place that cannot be told");
    let before = format!("_f:\n\tjmp LBB0_9\nLBB0_9:\n{table}\tretq\n");
    errs(apple, &before, "goes to a place that cannot be told");
}

#[test]
fn a_private_function_of_another_file_is_not_the_one_that_is_called() {
    let policy = "version=1\n[[symbol]]\nname='f'\nforbid_division=true\nfollow_calls=true\n";
    let policy = Policy::parse(policy.as_bytes()).unwrap();
    let judge = |files: &[&str]| {
        let files = (0..).zip(files);
        let files = files.map(|(nth, text)| (format!("{nth}.s"), text.as_bytes().to_vec()));
        let files: Vec<_> = files.collect();
        inspect_asm(&policy, "policy", X86, &files).unwrap()
    };
    let g = ".text\n.type g,@function\ng: ret\n.size g,.-g\n";
    let public = format!(".globl g\n{g}");
    for call in ["call g", "call g@PLT", "call *g@GOTPCREL(%rip)"] {
        let f = function(&format!("{call}\nret"));
        for files in [&[f.as_str(), &public][..], &[&format!("{f}{g}"), g]] {
            let report = judge(files);
            assert_eq!(report.verdict(), Verdict::Pass, "{files:?}\n{report:?}");
        }
        let report = judge(&[&f, g]);
        assert_eq!(report.verdict(), Verdict::RuleFailure, "{report:?}");
        let detail = &report.failures[0].detail;
        assert!(detail.contains("unchecked external helper `g`"), "{detail}");
    }
}

#[test]
fn a_routine_is_known_by_its_whole_name() {
    // Data whose name only looks like that of `fmod`.
    for name in ["FMoD", "fmod.data", "fmod_data"] {
        passes(X86, &function(&format!("movq {name}(%rip), %rax\nret")));
    }
    fails(X86, &function("leaq fmod(%rip), %rax\nret"));
    fails(X86, &function("movq $__divdi3, %rax\nret"));
}

/// What a ban on the symbol `external` says about a file.
fn ban(target: &str, asm: &str) -> Report {
    let policy = b"version=1\n[artifact]\nforbid_symbols=['external']\n";
    let policy = Policy::parse(policy).unwrap();
    let files = [("probe.s".to_owned(), asm.as_bytes().to_vec())];
    inspect_asm(&policy, "policy", target, &files).unwrap()
}

#[test]
fn a_ban_covers_every_symbol_that_the_file_names() {
    for (target, code) in [
        (X86, "movl $external, %eax"),
        (X86, "leaq external(%rip), %rax"),
        (X86, "call external@PLT"),
        (ARM, "adrp x0, external\nadd x0, x0, :lo12:external"),
        (ARM, "ldr x0, =external"),
        (APPLE, "adrp x0, _external@PAGE"),
        (RISCV, "la a0, external"),
        (RISCV, "lui a0, %hi(external)"),
    ] {
        let report = ban(target, &function(&format!("{code}\nret")));
        assert_eq!(report.verdict(), Verdict::RuleFailure, "{code}\n{report:?}");
        assert_eq!(report.failures.len(), 1, "{code}\n{report:?}");
    }
    let clean = function("ret");
    for line in [
        ".data\n.quad external",
        ".data\n.globl external\nexternal: .long 1",
        ".rodata\n.4byte external-.",
        ".comm external,4,4",
        ".globl external",
        ".set other, external+4",
        ".cfi_personality 0x9b, external",
    ] {
        let report = ban(X86, &format!("{clean}{line}\n"));
        assert_eq!(report.verdict(), Verdict::RuleFailure, "{line}\n{report:?}");
    }
    for line in [
        "# external",
        ".ascii \"external\"",
        ".quad external_too, .Lexternal, f",
        ".macro m\n.quad external\n.endm",
    ] {
        let report = ban(X86, &format!("{clean}.data\n{line}\n"));
        assert_eq!(report.verdict(), Verdict::Pass, "{line}\n{report:?}");
    }
    // These can hide a name.
    for lines in [
        ".macro m\n.quad external\n.endm\nm",
        ".rept 2\n.quad external\n.endr",
        ".include \"other.s\"",
        ".text\n.intel_syntax noprefix\nmov eax, offset other",
    ] {
        let report = ban(X86, &format!("{clean}.data\n{lines}\n"));
        assert_eq!(
            report.verdict(),
            Verdict::InspectionError,
            "{lines}\n{report:?}"
        );
    }
}
