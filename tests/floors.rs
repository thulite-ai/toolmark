//! Byte-counted wipe floors (`min_wipe_bytes` and `wipe_target`) on small
//! assembly listings, through the same policy reader, parser and report as
//! the command line.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "invalid test input fails the test"
)]

use toolmark::{inspect::inspect_asm, policy::Policy, report::Report};

const X86: &str = "x86_64-unknown-linux-gnu";
const ARM: &str = "aarch64-unknown-none";

fn inspect(target: &str, rules: &str, body: &str) -> Report {
    let policy = Policy::parse(
        format!("version=1\n[[symbol]]\nname='f'\nrequire_wipe=true\n{rules}\n").as_bytes(),
    )
    .unwrap();
    let asm = format!(".text\n.type f,@function\nf:\n{body}\n.size f, .-f\n");
    let report = inspect_asm(
        &policy,
        "policy",
        target,
        &[("probe.s".into(), asm.into_bytes())],
    )
    .unwrap();
    assert!(report.errors.is_empty(), "{report:?}");
    report
}

/// The bytes the floor counted, read from the report.
fn counted(target: &str, wipe_target: &str, body: &str) -> u64 {
    let report = inspect(
        target,
        &format!("min_wipe_bytes=1\nwipe_target='{wipe_target}'"),
        body,
    );
    let text = report.render();
    let line = text
        .lines()
        .find(|line| line.contains("min_wipe_bytes: "))
        .unwrap_or_else(|| panic!("no byte floor in\n{text}"));
    let after = line.split(": ").nth(2).unwrap();
    after.split(' ').next().unwrap().parse().unwrap()
}

fn passes(target: &str, wipe_target: &str, floor: u32, body: &str) -> bool {
    let report = inspect(
        target,
        &format!("min_wipe_bytes={floor}\nwipe_target='{wipe_target}'"),
        body,
    );
    !report
        .failures
        .iter()
        .any(|failure| failure.rule == "min_wipe_bytes")
}

const X86_ARG0_WIPE: &str =
    "movq $0, (%rdi)\nmovq $0, 8(%rdi)\nmovq $0x0, 0x10(%rdi)\nmovq $0, 24(%rdi)\nretq";
const X86_STACK_WIPE: &str = "movq $0x0, -0x8(%rsp)\nmovq $0x0, -0x10(%rsp)\nmovq $0x0, -0x18(%rsp)\nmovq $0x0, -0x20(%rsp)\nretq";
const ARM_ARG0_WIPE: &str = "str xzr, [x0]\nstr xzr, [x0, #8]\nstp xzr, xzr, [x0, #0x10]\nret";
const ARM_STACK_WIPE: &str =
    "sub sp, sp, #32\nstp xzr, xzr, [sp]\nstp xzr, xzr, [sp, #16]\nadd sp, sp, #32\nret";

#[test]
fn a_stack_wipe_does_not_satisfy_an_argument_floor() {
    for (target, stack, arg0) in [
        (X86, X86_STACK_WIPE, X86_ARG0_WIPE),
        (ARM, ARM_STACK_WIPE, ARM_ARG0_WIPE),
    ] {
        assert!(!passes(target, "arg0", 32, stack), "{stack}");
        assert!(passes(target, "stack", 32, stack), "{stack}");
        assert!(passes(target, "any", 32, stack), "{stack}");
        assert!(passes(target, "arg0", 32, arg0), "{arg0}");
        assert!(!passes(target, "stack", 1, arg0), "{arg0}");
        // The operation count alone cannot tell the two apart.
        let ops = inspect(target, "min_wipe_ops=2", stack);
        assert!(ops.failures.is_empty(), "{ops:?}");
    }
    // The default target is arg0.
    let report = inspect(X86, "min_wipe_bytes=32", X86_STACK_WIPE);
    assert_eq!(report.failures.len(), 1, "{report:?}");
    assert!(report.render().contains("0 bytes of arg0 proven zero"));
}

#[test]
fn overlapping_stores_count_once() {
    let x86 = "movq $0, (%rdi)\nmovq $0, 8(%rdi)\nmovq $0, (%rdi)\nmovq $0, 8(%rdi)\nretq";
    assert_eq!(counted(X86, "arg0", x86), 16);
    assert!(!passes(X86, "arg0", 32, x86));
    assert!(passes(X86, "arg0", 16, x86));
    assert_eq!(
        counted(
            X86,
            "arg0",
            "movq $0, (%rdi)\nmovl $0, 4(%rdi)\nmovw $0, 6(%rdi)\nretq"
        ),
        8
    );
    let arm = "stp xzr, xzr, [x0]\nstp xzr, xzr, [x0]\nstr xzr, [x0, #8]\nret";
    assert_eq!(counted(ARM, "arg0", arm), 16);
    assert!(!passes(ARM, "arg0", 32, arm));
}

#[test]
fn a_later_non_zero_store_takes_bytes_back() {
    for (store, left) in [
        ("movq %rax, (%rdi)", 24),
        ("movq $1, (%rdi)", 24),
        ("movb $1, 0x1f(%rdi)", 31),
        ("movl %eax, 4(%rdi)", 28),
        ("addq $1, 8(%rdi)", 0),
        ("incl (%rdi)", 0),
    ] {
        let body = X86_ARG0_WIPE.replace("retq", &format!("{store}\nretq"));
        assert_eq!(counted(X86, "arg0", &body), left, "{store}");
        assert!(!passes(X86, "arg0", 32, &body), "{store}");
    }
    for (store, left) in [
        ("str x8, [x0]", 24),
        ("strb w9, [x0, #31]", 31),
        ("stp x8, x9, [x0, #8]", 16),
    ] {
        let body = ARM_ARG0_WIPE.replace("ret", &format!("{store}\nret"));
        assert_eq!(counted(ARM, "arg0", &body), left, "{store}");
    }
    // A non-zero store to the stack frame cannot alias the caller's buffer.
    assert_eq!(
        counted(
            X86,
            "arg0",
            &X86_ARG0_WIPE.replace("retq", "movq %rax, -8(%rsp)\nretq")
        ),
        32
    );
    // Another argument or an untracked pointer may alias it.
    for store in ["movq %rax, (%rsi)", "movq (%rsi), %rcx\nmovq %rax, (%rcx)"] {
        let body = X86_ARG0_WIPE.replace("retq", &format!("{store}\nretq"));
        assert_eq!(counted(X86, "arg0", &body), 0, "{store}");
    }
    // A zero store to an untracked place never takes bytes back.
    assert_eq!(
        counted(
            X86,
            "arg0",
            &X86_ARG0_WIPE.replace("retq", "movq (%rsi), %rcx\nmovq $0, (%rcx)\nretq")
        ),
        32
    );
}

#[test]
fn a_repointed_stack_pointer_fails_closed() {
    // Pushing zeros through a stack pointer aimed at the caller's buffer.
    let x86_push = "leaq 0x20(%rdi), %rax\nmovq %rsp, %rcx\nmovq %rax, %rsp\npushq $0\npushq $0\npushq $0\npushq $0\nmovq %rcx, %rsp\nretq";
    for target in ["arg0", "stack", "any"] {
        assert_eq!(counted(X86, target, x86_push), 0, "{target}");
    }
    let report = inspect(X86, "min_wipe_bytes=32", x86_push);
    assert!(report.render().contains(
        "stack pointer repointed: stack positions and counted stack bytes are no longer tracked"
    ));
    // Stale offsets: after the repoint, %rsp and copies of it are not the frame.
    for body in [
        "movq %rdi, %rsp\nmovq $0, -8(%rsp)\nmovq $0, -16(%rsp)\nmovq $0, -24(%rsp)\nmovq $0, -32(%rsp)\nretq",
        "movq %rsp, %rbp\nmovq %rdi, %rsp\nmovq $0, -8(%rbp)\nmovq $0, -16(%rbp)\nmovq $0, -24(%rbp)\nmovq $0, -32(%rbp)\nretq",
        "subq %rax, %rsp\nmovq $0, (%rsp)\nmovq $0, 8(%rsp)\nmovq $0, 16(%rsp)\nmovq $0, 24(%rsp)\nretq",
        "popq %rsp\nmovq $0, -8(%rsp)\nmovq $0, -16(%rsp)\nmovq $0, -24(%rsp)\nmovq $0, -32(%rsp)\nretq",
    ] {
        assert_eq!(counted(X86, "stack", body), 0, "{body}");
        assert_eq!(counted(X86, "arg0", body), 0, "{body}");
    }
    // Stack bytes counted before an untracked write are dropped, even when
    // the old stack pointer is put back afterwards.
    for (body, untracked) in [
        (
            "movq $0, -8(%rsp)\nmovq %rsp, %rax\nmovq %rdi, %rsp\nmovq %rax, %rsp\nretq",
            "movq %rdi, %rsp\n",
        ),
        (
            "movq $0, -8(%rsp)\nsubq %rcx, %rsp\naddq %rcx, %rsp\nretq",
            "subq %rcx, %rsp\naddq %rcx, %rsp\n",
        ),
    ] {
        assert_eq!(
            counted(X86, "stack", &body.replace(untracked, "")),
            8,
            "{body}"
        );
        assert_eq!(counted(X86, "stack", body), 0, "{body}");
        assert_eq!(counted(X86, "any", body), 0, "{body}");
    }
    let arm = "sub sp, sp, #16\nstr xzr, [sp, #8]\nmov x9, sp\nmov sp, x0\nmov sp, x9\nadd sp, sp, #16\nret";
    assert_eq!(counted(ARM, "stack", &arm.replace("mov sp, x0\n", "")), 8);
    assert_eq!(counted(ARM, "stack", arm), 0);
    assert_eq!(counted(ARM, "any", arm), 0);
    // The same stores through a frame pointer that was never repointed count.
    assert_eq!(
        counted(
            X86,
            "stack",
            "movq %rsp, %rbp\nmovq $0, -8(%rbp)\nmovq $0, -16(%rbp)\nmovq $0, -24(%rbp)\nmovq $0, -32(%rbp)\nretq"
        ),
        32
    );
    for body in [
        "mov x9, sp\nmov sp, x0\nstp xzr, xzr, [sp, #-16]!\nstp xzr, xzr, [sp, #-16]!\nmov sp, x9\nret",
        "add sp, x0, #32\nstp xzr, xzr, [sp, #-16]!\nstp xzr, xzr, [sp, #-16]!\nret",
        "ldr x8, [x1]\nmov sp, x8\nstp xzr, xzr, [sp, #-16]!\nstp xzr, xzr, [sp, #-16]!\nret",
    ] {
        for target in ["arg0", "stack", "any"] {
            assert_eq!(counted(ARM, target, body), 0, "{target}: {body}");
        }
    }
}

#[test]
fn modelled_stack_pointer_moves_keep_the_frame() {
    // sub/add, push/pop, and alignment with `and`.
    for body in [
        "subq $0x40, %rsp\nmovq $0, (%rsp)\nmovq $0, 8(%rsp)\nmovq $0, 16(%rsp)\nmovq $0, 24(%rsp)\naddq $0x40, %rsp\nretq",
        "pushq $0\npushq $0\npushq $0\npushq $0\naddq $32, %rsp\nretq",
        "pushq %rbp\nmovq %rsp, %rbp\nandq $-0x20, %rsp\nsubq $0x40, %rsp\nvxorps %xmm0, %xmm0, %xmm0\nvmovaps %ymm0, (%rsp)\nmovq %rbp, %rsp\npopq %rbp\nretq",
        "pushq %rbp\nmovq %rsp, %rbp\nsubq $0x20, %rsp\nxorps %xmm0, %xmm0\nmovaps %xmm0, -0x20(%rbp)\nmovaps %xmm0, -0x10(%rbp)\nleave\nretq",
    ] {
        assert_eq!(counted(X86, "stack", body), 32, "{body}");
    }
    assert_eq!(counted(ARM, "stack", ARM_STACK_WIPE), 32);
    assert_eq!(
        counted(
            ARM,
            "stack",
            "stp x29, x30, [sp, #-48]!\nmov x29, sp\nstp xzr, xzr, [x29, #16]\nstp xzr, xzr, [sp, #32]\nldp x29, x30, [sp], #48\nret"
        ),
        32
    );
    // Bytes at or above the stack pointer on entry belong to the caller.
    assert_eq!(counted(X86, "stack", "movq $0, 8(%rsp)\nretq"), 0);
}

#[test]
fn only_proven_zero_values_count() {
    for (setup, zero) in [
        ("xorl %eax, %eax", true),
        ("movl $0, %eax", true),
        ("subq %rax, %rax", true),
        ("movq %rsi, %rax", false),
        ("movl $1, %eax", false),
        ("xorl %eax, %ecx", false),
        ("xorl %eax, %eax\nmovb $1, %ah", false),
        ("xorl %eax, %eax\ncmovneq %rsi, %rax", false),
        ("", false),
    ] {
        let body = format!(
            "{setup}\nmovq %rax, (%rdi)\nmovq %rax, 8(%rdi)\nmovq %rax, 16(%rdi)\nmovq %rax, 24(%rdi)\nretq"
        );
        assert_eq!(passes(X86, "arg0", 32, &body), zero, "{setup}");
    }
    for (setup, store, zero) in [
        ("xorps %xmm0, %xmm0", "movups %xmm0", true),
        ("pxor %xmm0, %xmm0", "movdqu %xmm0", true),
        ("vpxor %xmm0, %xmm0, %xmm0", "vmovdqu %xmm0", true),
        ("pxor %xmm1, %xmm0", "movups %xmm0", false),
        ("movaps (%rsi), %xmm0", "movups %xmm0", false),
        (
            "xorps %xmm0, %xmm0\naddps %xmm2, %xmm0",
            "movups %xmm0",
            false,
        ),
    ] {
        let body = format!("{setup}\n{store}, (%rdi)\n{store}, 16(%rdi)\nretq");
        assert_eq!(passes(X86, "arg0", 32, &body), zero, "{setup}");
    }
    // A legacy SSE zero clears only the low 16 bytes of a ymm register.
    assert!(!passes(
        X86,
        "arg0",
        32,
        "xorps %xmm0, %xmm0\nvmovups %ymm0, (%rdi)\nretq"
    ));
    assert!(passes(
        X86,
        "arg0",
        32,
        "vxorps %xmm0, %xmm0, %xmm0\nvmovups %ymm0, (%rdi)\nvzeroupper\nretq"
    ));
    // A masked AVX-512 zero store does not count.
    assert!(!passes(
        X86,
        "arg0",
        64,
        "vpxord %zmm0, %zmm0, %zmm0\nvmovdqu64 %zmm0, (%rdi) {%k1}\nretq"
    ));
    for (setup, zero) in [
        ("mov x8, xzr", true),
        ("mov w8, wzr", true),
        ("eor x8, x8, x8", true),
        ("mov x8, x1", false),
        ("mov w8, #1", false),
        ("ldr x8, [x1]", false),
    ] {
        let body = format!("{setup}\nstp x8, x8, [x0]\nstp x8, x8, [x0, #16]\nret");
        assert_eq!(passes(ARM, "arg0", 32, &body), zero, "{setup}");
    }
    for (setup, zero) in [
        ("movi v0.2d, #0000000000000000", true),
        ("movi v0.16b, #0", true),
        ("eor v0.16b, v0.16b, v0.16b", true),
        ("fmov d0, xzr", true),
        ("ldr q0, [x1]", false),
        ("movi v0.16b, #1", false),
        ("movi v0.4s, #0, lsl #8", true),
        // Each lane is 0xff here.
        ("movi v0.4s, #0, msl #8", false),
    ] {
        let body = format!("{setup}\nstp q0, q0, [x0]\nret");
        assert_eq!(passes(ARM, "arg0", 32, &body), zero, "{setup}");
    }
}

#[test]
fn the_right_argument_register_only() {
    let x86_arg1 = X86_ARG0_WIPE.replace("%rdi", "%rsi");
    assert_eq!(counted(X86, "arg0", &x86_arg1), 0);
    assert_eq!(counted(X86, "arg1", &x86_arg1), 32);
    assert_eq!(counted(X86, "arg2", &x86_arg1), 0);
    for (reg, target) in [
        ("%rdx", "arg2"),
        ("%rcx", "arg3"),
        ("%r8", "arg4"),
        ("%r9", "arg5"),
    ] {
        assert_eq!(
            counted(X86, target, &X86_ARG0_WIPE.replace("%rdi", reg)),
            32,
            "{reg}"
        );
    }
    // Copies, callee-saved registers and constant offsets keep the base.
    assert_eq!(
        counted(
            X86,
            "arg1",
            "pushq %rbx\nmovq %rsi, %rbx\ncallq other\nleaq 0x10(%rbx), %rax\nmovq $0, -0x10(%rax)\nmovq $0, -8(%rax)\nmovq $0, (%rax)\nmovq $0, 8(%rax)\npopq %rbx\nretq"
        ),
        32
    );
    // A swap of the argument registers moves the target with it.
    assert_eq!(
        counted(
            X86,
            "arg0",
            &format!("movq %rdi, %rax\nmovq %rsi, %rdi\nmovq %rax, %rsi\n{x86_arg1}")
        ),
        32
    );
    let arm_arg1 = ARM_ARG0_WIPE.replace("x0", "x1");
    assert_eq!(counted(ARM, "arg0", &arm_arg1), 0);
    assert_eq!(counted(ARM, "arg1", &arm_arg1), 32);
    assert_eq!(
        counted(
            ARM,
            "arg1",
            "mov x19, x1\nbl other\nadd x8, x19, #32\nstp xzr, xzr, [x8, #-32]\nstp xzr, xzr, [x8, #-16]\nret"
        ),
        32
    );
}

#[test]
fn every_path_that_returns_must_wipe() {
    // One branch skips the wipe.
    let skip = format!(
        "testq %rsi, %rsi\nje .Lskip\n{}\n.Lskip:\nretq",
        X86_ARG0_WIPE.replace("retq", "")
    );
    assert_eq!(counted(X86, "arg0", &skip), 0);
    // Both branches wipe, in different ways.
    let both = "testq %rsi, %rsi\nje .Lvec\nmovq $0, (%rdi)\nmovq $0, 8(%rdi)\nmovq $0, 16(%rdi)\nmovq $0, 24(%rdi)\njmp .Lend\n.Lvec:\nxorps %xmm0, %xmm0\nmovups %xmm0, (%rdi)\nmovups %xmm0, 16(%rdi)\n.Lend:\nretq";
    assert_eq!(counted(X86, "arg0", both), 32);
    // Two returns, one with a partial wipe: the smaller count is the result.
    let two = "testq %rsi, %rsi\nje .Lshort\nmovq $0, (%rdi)\nmovq $0, 8(%rdi)\nmovq $0, 16(%rdi)\nmovq $0, 24(%rdi)\nretq\n.Lshort:\nmovq $0, (%rdi)\nretq";
    assert_eq!(counted(X86, "arg0", two), 8);
    // A path that traps does not return, so it does not lower the count.
    let trap = format!("testq %rsi, %rsi\nje .Lpanic\n{X86_ARG0_WIPE}\n.Lpanic:\nud2");
    assert_eq!(counted(X86, "arg0", &trap), 32);
    // Unreachable stores do not count.
    assert_eq!(counted(X86, "arg0", &format!("retq\n{X86_ARG0_WIPE}")), 0);
    // A pointer stepped in a loop is not tracked across the back edge.
    let looped =
        "movl $4, %ecx\n.Lloop:\nmovq $0, (%rdi)\naddq $8, %rdi\ndecq %rcx\njne .Lloop\nretq";
    assert_eq!(counted(X86, "arg0", looped), 0);
    // A store to a fixed offset inside a loop still counts after the loop.
    let fixed =
        "movl $4, %ecx\n.Lloop:\nmovq $0, (%rdi)\nmovq $0, 8(%rdi)\ndecq %rcx\njne .Lloop\nretq";
    assert_eq!(counted(X86, "arg0", fixed), 16);
    let arm_skip = "cbz x1, .Lskip\nstp xzr, xzr, [x0]\nstp xzr, xzr, [x0, #16]\n.Lskip:\nret";
    assert_eq!(counted(ARM, "arg0", arm_skip), 0);
    let arm_both = "cbz x1, .Lother\nstp xzr, xzr, [x0]\nstp xzr, xzr, [x0, #16]\nb .Lend\n.Lother:\nmovi v0.2d, #0\nstp q0, q0, [x0]\n.Lend:\nret";
    assert_eq!(counted(ARM, "arg0", arm_both), 32);
}

#[test]
fn calls_drop_counted_bytes_unless_they_are_proven_fills() {
    // Any other call may write the bytes back.
    assert_eq!(
        counted(
            X86,
            "arg0",
            &X86_ARG0_WIPE.replace("retq", "callq other@PLT\nretq")
        ),
        0
    );
    assert_eq!(
        counted(X86, "arg0", &X86_ARG0_WIPE.replace("retq", "jmp other")),
        0
    );
    // A memset with a tracked destination, zero fill and constant length.
    for (code, bytes) in [
        ("movl $32, %edx\nxorl %esi, %esi\njmp memset@PLT", 32),
        (
            "movl $32, %edx\nxorl %esi, %esi\ncallq memset@PLT\nretq",
            32,
        ),
        (
            "movl $0x40, %edx\nxorl %esi, %esi\njmpq *memset@GOTPCREL(%rip)",
            64,
        ),
        (
            "leaq 32(%rdi), %rdi\nmovl $32, %edx\nxorl %esi, %esi\ncall memset_explicit\nretq",
            32,
        ),
        ("movl $24, %esi\njmp explicit_bzero", 24),
        ("movl $32, %edx\nmovl $1, %esi\njmp memset@PLT", 0),
        (
            "movl $32, %edx\nxorl %esi, %esi\nmovq %rsi, %rdi\njmp memset@PLT",
            0,
        ),
        ("xorl %esi, %esi\njmp memset@PLT", 0),
        ("movl $32, %edx\nxorl %esi, %esi\njmp fake_memset", 0),
    ] {
        assert_eq!(counted(X86, "arg0", code), bytes, "{code}");
    }
    // The fill is a byte: a fill value of 0x100 writes zeros.
    assert_eq!(
        counted(X86, "arg0", "movl $8, %edx\nmovl $0x100, %esi\njmp memset"),
        8
    );
    // A memset of the caller's buffer keeps a stack wipe below the stack
    // pointer only if the callee's frame cannot reach it.
    assert_eq!(
        counted(
            X86,
            "stack",
            "movq $0, -8(%rsp)\nmovl $8, %edx\nxorl %esi, %esi\ncallq memset\nretq"
        ),
        0
    );
    assert_eq!(
        counted(
            X86,
            "stack",
            "subq $8, %rsp\nmovq $0, (%rsp)\nmovl $8, %edx\nxorl %esi, %esi\ncallq memset\naddq $8, %rsp\nretq"
        ),
        8
    );
    for (code, bytes) in [
        ("mov w1, wzr\nmov x2, #32\nb memset", 32),
        ("mov w1, #0\nmov x2, #0x40\nbl memset\nret", 64),
        ("mov w1, #1\nmov x2, #32\nb memset", 0),
        ("mov x0, x1\nmov w1, wzr\nmov x2, #32\nb memset", 0),
    ] {
        assert_eq!(counted(ARM, "arg0", code), bytes, "{code}");
    }
    assert_eq!(
        counted(
            ARM,
            "arg1",
            "mov x0, x1\nmov w1, wzr\nmov x2, #32\nb memset"
        ),
        32
    );
}

#[test]
fn rep_stos_with_a_known_count() {
    for (code, bytes) in [
        ("xorl %eax, %eax\nmovl $4, %ecx\nrep stosq\nretq", 32),
        (
            "movl $4, %ecx\nxorl %eax, %eax\nrep stosq %rax, %es:(%rdi)\nretq",
            32,
        ),
        ("xorl %eax, %eax\nmovl $32, %ecx\nrep stosb\nretq", 32),
        ("movl $1, %eax\nmovl $4, %ecx\nrep stosq\nretq", 0),
        ("xorl %eax, %eax\nrep stosq\nretq", 0),
        (
            "std\nxorl %eax, %eax\nmovl $4, %ecx\nrep stosq\ncld\nretq",
            0,
        ),
        ("xorl %eax, %eax\nstosq\nstosq\nstosq\nstosq\nretq", 32),
    ] {
        assert_eq!(counted(X86, "arg0", code), bytes, "{code}");
    }
}

#[test]
fn byte_floor_options_are_checked() {
    for (entry, needle) in [
        (
            "name='f'\nrequire_wipe=true\nmin_wipe_bytes=0",
            "at least 1",
        ),
        (
            "name='f'\nno_branches=true\nmin_wipe_bytes=8",
            "require_wipe",
        ),
        (
            "name='f'\nrequire_wipe=true\nwipe_target='arg0'",
            "min_wipe_bytes",
        ),
        (
            "name='f'\nrequire_wipe=true\nmin_wipe_bytes=8\nwipe_target='rdi'",
            "unknown wipe_target",
        ),
    ] {
        let error =
            Policy::parse(format!("version=1\n[[symbol]]\n{entry}\n").as_bytes()).unwrap_err();
        assert!(error.0.contains(needle), "{entry}: {error}");
    }
}

#[test]
fn a_zero_written_to_one_lane_leaves_the_rest_unknown() {
    // Twelve of the sixteen bytes come from `*x1`.
    for lane in [
        "mov v0.s[1], wzr",
        "mov v0.d[0], xzr",
        "mov v0.s[3], v1.s[0]",
    ] {
        let body =
            format!("movi v1.2d, #0\nldr q0, [x1]\n{lane}\nstr q0, [x0]\nstr xzr, [x0, #16]\nret");
        assert_eq!(counted(ARM, "arg0", &body), 8, "{lane}");
        assert!(!passes(ARM, "arg0", 24, &body), "{lane}");
    }
    // A whole-register move of a zero register still counts.
    assert_eq!(
        counted(
            ARM,
            "arg0",
            "movi v1.2d, #0\nmov v0.16b, v1.16b\nstr q0, [x0]\nret"
        ),
        16
    );
}

#[test]
fn a_sign_extended_index_can_point_back_into_the_wipe() {
    // `x2 + sxtw(w1)` is `x0 + 8 - 8`: the store lands on arg0[0..8).
    let body = "stp xzr, xzr, [x0]\nadd x2, x0, #8\nmov w1, #-8\nstr x3, [x2, w1, sxtw]\nret";
    assert_eq!(counted(ARM, "arg0", body), 8);
    assert!(!passes(ARM, "arg0", 16, body));
    // An unsigned extension of the same register is 4 GiB away.
    let far = "stp xzr, xzr, [x0]\nadd x2, x0, #8\nmov w1, #-8\nstr x3, [x2, w1, uxtw]\nret";
    assert_eq!(counted(ARM, "arg0", far), 16);
}

#[test]
fn unmodelled_instructions_drop_counted_bytes() {
    let x86 = [
        // Stores through %rdi under a byte mask held in a register operand.
        "pcmpeqb %xmm2, %xmm2\nmaskmovdqu %xmm2, %xmm1",
        "pcmpeqb %xmm2, %xmm2\nvmaskmovdqu %xmm2, %xmm1",
        // Copies 64 bytes to the address in %rdi.
        "movdir64b (%rsi), %rdi",
        // Writes %eax and %edx without naming them.
        "rdpkru",
    ];
    for insn in x86 {
        let body = format!(
            "xorl %eax, %eax\nxorl %edx, %edx\nmovq $0, (%rdi)\nmovq $0, 8(%rdi)\n{insn}\nmovq %rax, 16(%rdi)\nmovq %rdx, 24(%rdi)\nretq"
        );
        assert!(!passes(X86, "arg0", 16, &body), "{insn}");
        assert!(!passes(X86, "arg0", 32, &body), "{insn}");
    }
    // FEAT_MOPS memset: `setp/setm/sete` store the value of x1.
    let arm = "stp xzr, xzr, [x0]\nmov x3, x0\nmov x4, #16\nsetp [x3]!, x4!, x1\nsetm [x3]!, x4!, x1\nsete [x3]!, x4!, x1\nret";
    assert_eq!(counted(ARM, "arg0", arm), 0);
    // FEAT_LS64: `ld64b` loads x0 to x7 from one operand.
    let ld64b = "mov x9, x0\nmov x2, #0\nld64b x0, [x1]\nstr x2, [x9]\nret";
    assert_eq!(
        counted(ARM, "arg0", &ld64b.replace("ld64b x0, [x1]\n", "")),
        8
    );
    assert_eq!(counted(ARM, "arg0", ld64b), 0);
}
