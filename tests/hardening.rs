//! Small assembly listings exercise the same policy, parser and report as the CLI.
#![allow(clippy::unwrap_used, reason = "invalid test input fails the test")]

use toolmark::{inspect::inspect_asm, policy::Policy, report::Report};

const X86: &str = "x86_64-unknown-linux-gnu";
const ARM: &str = "aarch64-unknown-none";
const FLOOR: &str = "require_wipe=true\nmin_memset_bytes=200";
const LOOP: &str = "require_wipe=true\nrequire_wipe_in_loop=true";

fn inspect(target: &str, entries: &str, asm: &str) -> Report {
    let policy = Policy::parse(format!("version=1\n[[symbol]]\n{entries}\n").as_bytes()).unwrap();
    let report = inspect_asm(
        &policy,
        "policy",
        target,
        &[("probe.s".into(), format!(".text\n{asm}\n").into_bytes())],
    )
    .unwrap();
    assert!(report.errors.is_empty(), "{report:?}");
    report
}

fn function(name: &str, body: &str) -> String {
    format!(".type {name},@function\n{name}:\n{body}\n.size {name}, .-{name}\n")
}

fn passes(target: &str, rules: &str, body: &str) -> bool {
    inspect(target, &format!("name='f'\n{rules}"), &function("f", body))
        .failures
        .is_empty()
}

#[test]
fn compare_calls_and_tails() {
    for (arch, code) in [
        (X86, "callq bcmp@PLT"),
        (X86, "jmp *memcmp@GOTPCREL(%rip)"),
        (X86, "call __memcmpeq@GLIBC_2.35"),
        (ARM, "bl _wmemcmp"),
        (ARM, "b _RNvC4demo6memcmp"),
        (ARM, "bl _ZN4demo4bcmp17h1234567890abcdefE"),
        (X86, "jmp _memcmp"),
        (ARM, "b ___memcmpeq"),
        (X86, "callq strcmp@PLT"),
        (X86, "jmp strncmp"),
        (ARM, "bl _strcmp"),
        (X86, "callq __memcmp_avx2_movbe"),
        (X86, "jmp *__memcmp_evex_movbe@GOTPCREL(%rip)"),
        (ARM, "b ___memcmp_sse4_1"),
        (X86, "call __strncmp_sse42"),
    ] {
        let r = inspect(arch, "name='f'\nno_branches=true", &function("f", code));
        assert!(
            r.failures.iter().any(|f| f.rule == "forbid_vt_compare"),
            "{code}"
        );
    }
    assert!(passes(X86, "no_branches=true", "call my_memcmp\nret"));
    for name in ["my_strcmp", "strcmpx", "memcmp_ct"] {
        assert!(
            passes(X86, "no_branches=true", &format!("call {name}\nret")),
            "{name}"
        );
    }
}

#[test]
fn floating_point_division() {
    for op in [
        "divss", "divsd", "divps", "divpd", "vdivsd", "vdivps", "vdivph",
    ] {
        assert!(!passes(
            X86,
            "forbid_division=true",
            &format!("{op} %xmm1, %xmm0\nretq")
        ));
    }
    // x87, in register and memory forms.
    for code in [
        "fdiv %st(1), %st",
        "fdivp %st, %st(1)",
        "fdivr %st(1), %st",
        "fdivrp %st, %st(1)",
        "fdivl (%rdi)",
        "fdivrs (%rdi)",
        "fidivl (%rdi)",
        "fidivrs (%rdi)",
    ] {
        assert!(
            !passes(X86, "no_float_div=true", &format!("{code}\nretq")),
            "{code}"
        );
    }
    assert!(passes(X86, "no_float_div=true", "fmulp %st, %st(1)\nretq"));
    assert!(!passes(ARM, "no_float_div=true", "fdiv d0, d1, d2\nret"));
    // SVE reversed division.
    assert!(!passes(
        ARM,
        "no_float_div=true",
        "fdivr z0.s, p0/m, z0.s, z1.s\nret"
    ));
    assert!(passes(ARM, "no_float_div=true", "udiv x0, x1, x2\nret"));
}

#[test]
fn unreachable_wipes() {
    for stop in ["retq", "ud2", "jmp .Lend", "jmp elsewhere", "int3"] {
        assert!(!passes(
            X86,
            "require_wipe=true",
            &format!("{stop}\n.Ldead:\nmovq $0, (%rdi)\n.Lend:\nretq")
        ));
    }
    for stop in ["ret", "brk #0", "b .Lend", "br x9", "retaa"] {
        assert!(!passes(
            ARM,
            "require_wipe=true",
            &format!("{stop}\nbl bzero\n.Lend:\nret")
        ));
    }
    assert!(passes(
        ARM,
        "require_wipe=true",
        "cbnz x1, .Llive\nret\n.Llive:\nstr xzr, [x0]\nret"
    ));
    assert!(passes(
        X86,
        "require_wipe=true",
        "jmp .Llive\nret\n.Llive:\ncall bzero"
    ));
}

#[test]
fn memset_byte_floor() {
    for name in [
        "memset",
        "memset_explicit",
        "explicit_memset",
        "_RNvNtC17compiler_builtins3mem6memset",
    ] {
        assert!(
            passes(
                X86,
                FLOOR,
                &format!("movl $0xc8, %edx\nxorl %esi, %esi\njmp {name}@PLT")
            ),
            "{name}"
        );
    }
    for len in ["$100", "$0", "%ecx"] {
        assert!(!passes(
            X86,
            FLOOR,
            &format!("movl {len}, %edx\nxorl %esi, %esi\ncall memset")
        ));
    }
    assert!(passes(
        ARM,
        FLOOR,
        "mov w1, wzr\nmov x2, #0xc8\nb memset_explicit"
    ));
    assert!(!passes(ARM, FLOOR, "mov w1, #0\nmov w2, #100\nbl memset"));
    assert!(!passes(ARM, FLOOR, "mov w1, #1\nmov x2, #200\nb memset"));
    assert!(!passes(
        X86,
        FLOOR,
        "xorl %esi, %esi\nmovl $200, %edx\ncall fake_memset"
    ));
    assert!(!passes(
        X86,
        "require_wipe=true\nwipe_calls=['memset']",
        "movl $3, %esi\ncall memset"
    ));
}

#[test]
fn memset_forgets_clobbers_and_control_transfers() {
    for code in [
        "movb $0, %dl",
        "cmpxchgl %edx, %ecx",
        "mulq %rdi",
        "jne .Lend",
        "call other",
        "movl $2, %esi",
    ] {
        assert!(
            !passes(
                X86,
                FLOOR,
                &format!("movq $200, %rdx\nxorl %esi, %esi\n{code}\ncall memset\n.Lend:\nret")
            ),
            "{code}"
        );
    }
    assert!(!passes(
        ARM,
        FLOOR,
        "mov x2, #200\nmov w1, #0\nldp x3, x2, [x0]\nb memset"
    ));
    assert!(!passes(
        ARM,
        FLOOR,
        "cbz x0, .Lcall\nmov w2, #200\nmov w1, #0\n.Lcall:\nbl memset"
    ));
}

#[test]
fn counted_store_loops() {
    let x86 = "movl $200, %ecx\n.Lloop:\nmovb $0, (%rdi)\nincq %rdi\ndecq %rcx\njne .Lloop\nretq";
    let arm = "mov w2, #25\n.Lloop:\nstr xzr, [x0], #8\nsubs x2, x2, #1\nb.ne .Lloop\nret";
    assert!(passes(X86, FLOOR, x86));
    assert!(!passes(X86, FLOOR, &x86.replace("200", "100")));
    assert!(!passes(X86, FLOOR, &format!("je .Lloop\n{x86}")));
    assert!(passes(ARM, FLOOR, arm));
    assert!(!passes(ARM, FLOOR, &arm.replace("#8", "#4")));
    assert!(passes(
        X86,
        FLOOR,
        "xorl %eax, %eax\nmovl $25, %ecx\nrep stosq\nretq"
    ));
}

#[test]
fn must_wipe_on_a_cycle() {
    assert!(passes(
        ARM,
        LOOP,
        ".Ltop:\nstr xzr, [x0]\ncbnz x1, .Ltop\nret"
    ));
    assert!(!passes(
        ARM,
        LOOP,
        "str xzr, [x0]\n.Ltop:\nnop\ncbnz x1, .Ltop\nret"
    ));
    assert!(!passes(
        X86,
        LOOP,
        ".Ltop:\nje .Lagain\nmovb $0, (%rdi)\nret\n.Lagain:\njmp .Ltop"
    ));
    assert!(!passes(
        X86,
        LOOP,
        "jmp .Lend\n.Ltop:\ncall bzero\njmp .Ltop\n.Lend:\nret"
    ));
}

#[test]
fn verified_helpers_only() {
    let caller = "name='f'\nrequire_wipe=true\nwipe_calls=['g']";
    let both = format!("{caller}\n[[symbol]]\nname='g'\nrequire_wipe=true\nwipe_calls=['f']");
    let asm = |helper| function("f", "call g@PLT\nret") + &function("g", helper);
    let good = asm("movq $0, (%rdi)\nret");
    assert_eq!(inspect(X86, caller, &good).failures.len(), 1);
    assert_eq!(inspect(X86, &both, &asm("ret")).failures.len(), 2);
    assert_eq!(inspect(X86, &both, &asm("jmp f")).failures.len(), 2);
    assert_eq!(inspect(X86, &both, &good).failures, []);
    assert_eq!(
        inspect(X86, &format!("{both}\nmin_wipe_ops=2"), &good)
            .failures
            .len(),
        2
    );
}

#[test]
fn required_helper_in_loop() {
    let rules = "name='f'\nrequire_wipe=true\nrequire_call_in_loop='g'\n[[symbol]]\nname='g'\nrequire_wipe=true";
    let asm = |code| function("f", code) + &function("g", "str xzr, [x0]\nret");
    assert_eq!(
        inspect(ARM, rules, &asm(".Ltop:\nbl g\ncbnz x1, .Ltop\nret")).failures,
        []
    );
    assert_eq!(
        inspect(
            ARM,
            rules,
            &asm("bl g\n.Ltop:\nstr xzr, [x0]\ncbnz x1, .Ltop\nret")
        )
        .failures
        .len(),
        1
    );
}

#[test]
fn drops_by_type_module() {
    let legacy =
        "_ZN51_$LT$m..ct..Fe$u20$as$u20$core..ops..drop..Drop$GT$4drop17hbdd0335bfd711af3E";
    let v0 = "_RNvXC1mNtNtC1m2ct4HashNtNtNtC4core3ops4drop4Drop4drop";
    let asm = function(legacy, "movq $0, (%rdi)\nret")
        + &function(v0, "ret")
        + &function(&v0.replace("2ct", "3ctx"), "ret")
        + &function("_RNvNtC1m2ct4drop", "ret");
    let report = inspect(X86, "drop_impls='m::ct'\nrequire_wipe=true", &asm);
    assert_eq!(report.symbols.len(), 2, "{report:?}");
    assert_eq!(report.failures.len(), 1);
}

#[test]
fn guarded_slice_equality() {
    let policy = "slice_ct_eq=true";
    let clean = "cmpq %rcx, %rsi\njne .Lend\ntestq %rsi, %rsi\nje .Lend\n.Lloop:\nmovzbl (%rdi), %eax\nxorb (%rdx), %al\norb %al, %r8b\ndecq %rsi\njne .Lloop\n.Lend:\nretq";
    assert!(passes(X86, policy, clean));
    for op in [
        "jne .Lend",
        "retq",
        "ud2",
        "jmp .Lend",
        "call foo",
        "jmp elsewhere",
        "jne .Lloop",
    ] {
        assert!(
            !passes(X86, policy, &clean.replace("orb %al, %r8b", op)),
            "{op}"
        );
    }
    assert!(!passes(
        X86,
        policy,
        &clean.replace("decq %rsi", "cmpb %al, %bl")
    ));
    let arm = "cmp x1, x3\nb.ne .Lend\ncbz x1, .Lend\n.Lloop:\nldrb w8, [x0], #1\nldrb w9, [x2], #1\neor w8, w8, w9\norr w10, w10, w8\nsubs x1, x1, #1\nb.ne .Lloop\n.Lend:\nret";
    assert!(passes(ARM, policy, arm));
    assert!(!passes(
        ARM,
        policy,
        &arm.replace("orr w10, w10, w8", "cbnz w8, .Lend")
    ));
}

#[test]
fn invalid_options_are_errors() {
    for entry in [
        "name='f'\nrequire_wipe=true\nmin_memset_bytes=0",
        "name='f'\nno_branches=true\nrequire_wipe_in_loop=true",
        "name='f'\nslice_ct_eq=true\nno_branches=true",
        "drop_impls=''\nrequire_wipe=true",
        "drop_impls='x'\nname='y'\nrequire_wipe=true",
    ] {
        assert!(Policy::parse(format!("version=1\n[[symbol]]\n{entry}\n").as_bytes()).is_err());
    }
}

#[test]
fn a_body_that_runs_past_its_end_is_not_a_pass() {
    let report = |target: &str, asm: &str| {
        let policy = Policy::parse(
            b"version=1\n[[symbol]]\nname='f'\nforbid_division=true\nno_branches=true\n",
        )
        .unwrap();
        inspect_asm(
            &policy,
            "policy",
            target,
            &[("probe.s".into(), format!(".text\n{asm}\n").into_bytes())],
        )
        .unwrap()
    };
    // `f` has no return, so a call to it runs the division and branch in `g`.
    for (target, f, g) in [
        (X86, "nop", "cmpq $0, %rdi\nje .L1\ndivq %rcx\n.L1:\nretq"),
        (X86, "testq %rdi, %rdi\njne .Lout", "divq %rcx\nretq"),
        (ARM, "nop", "udiv x0, x0, x1\nret"),
    ] {
        let asm = format!("{}{}", function("f", f), function("g", g));
        let found = report(target, &asm);
        assert!(
            found
                .errors
                .iter()
                .any(|e| e.contains("can run past the end of the body")),
            "{asm}\n{found:?}"
        );
        assert_ne!(found.verdict(), toolmark::report::Verdict::Pass, "{asm}");
    }
    // A call that does not return, a return, a jump and a trap end a body.
    for (target, f) in [
        (X86, "callq core::panicking::panic"),
        (X86, "retq"),
        (X86, "jmp g"),
        (X86, "ud2"),
        (ARM, "bl abort"),
        (ARM, "brk #0x1"),
    ] {
        let asm = format!("{}{}", function("f", f), function("g", "ret"));
        assert!(report(target, &asm).errors.is_empty(), "{asm}");
    }
}

#[test]
fn sve_reversed_integer_division() {
    for code in [
        "sdivr z0.s, p0/m, z0.s, z1.s",
        "udivr z0.d, p0/m, z0.d, z1.d",
        "sdiv z0.s, p0/m, z0.s, z1.s",
    ] {
        assert!(
            !passes(ARM, "forbid_division=true", &format!("{code}\nret")),
            "{code}"
        );
    }
}
