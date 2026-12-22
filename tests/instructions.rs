//! Every way an assembler spells a branch, a division or a return.
#![allow(clippy::unwrap_used, reason = "invalid test input fails the test")]

use toolmark::{
    inspect::inspect_asm,
    policy::Policy,
    report::{Report, Verdict},
};

const X86: &str = "x86_64-unknown-linux-gnu";
const ARM: &str = "aarch64-unknown-linux-gnu";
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
fn passes(target: &str, asm: &str) {
    let report = inspect(target, RULES, asm);
    assert_eq!(report.verdict(), Verdict::Pass, "{asm}\n{report:?}");
}

#[test]
fn instruction_spellings_of_every_assembler() {
    // GCC leaves out the point, and x86 takes a hint and transactions.
    for branch in [
        "beq .L1",
        "b.eq .L1",
        "bhs .L1",
        "bc.ne .L1",
        "cbeq w0, w1, .L1",
    ] {
        fails(ARM, &function(&format!("{branch}\nnop\n.L1:\nret")));
    }
    for branch in ["jne,pt .L1", "jne,pn .L1", "xbegin .L1", "jrcxz .L1"] {
        fails(X86, &function(&format!("{branch}\nnop\n.L1:\nret")));
    }
    for branch in [
        "beqi a0, 1, .L1",
        "nds.bbc a0, 1, .L1",
        "qc.e.beqi a0, 1, .L1",
    ] {
        fails(RISCV, &function(&format!("{branch}\nnop\n.L1:\nret")));
    }
    for division in [
        "vdivu.vx v8, v8, a0",
        "vrem.vv v8, v8, v9",
        "th.vdiv.vv v8, v8, v9",
        "vfdiv.vv v8, v8, v9",
        "call __divsf3",
        "call __divdf3@plt",
        "tail fmod",
    ] {
        fails(RISCV, &function(&format!("{division}\nret")));
    }
    for division in ["call __divtf3@PLT", "call __udivei4@PLT", "fprem"] {
        fails(X86, &function(&format!("{division}\nret")));
    }
    let entry = "name='f'\nforbid_mnemonics=['beq']";
    let report = inspect(ARM, entry, &function("b.eq .L1\nnop\n.L1:\nret"));
    assert_eq!(report.verdict(), Verdict::RuleFailure);
    passes(RISCV, &function("cm.popret {ra}, 16"));
    passes(ARM, &function(".Lpac:\npaciasppc\nretaasppc .Lpac"));
}
