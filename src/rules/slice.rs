//! A structural check for scalar slice equality, not a data-flow proof.

use super::{
    Arch, Body, BranchKind, Check, Insn, Outcome, base_mnemonic, branch_kind, finding, flow,
    is_call, is_jump, split_operands,
};

fn reads_input(arch: Arch, insn: &Insn) -> bool {
    let op = base_mnemonic(&insn.mnemonic);
    match arch {
        Arch::X86_64 => {
            !op.starts_with("lea")
                && !op.starts_with("nop")
                && split_operands(&insn.operands)
                    .iter()
                    .any(|arg| arg.contains('(') && !arg.contains("%rsp") && !arg.contains("%rbp"))
        }
        Arch::Riscv64 => false,
        Arch::Aarch64 => op.starts_with("ld") && !insn.operands.contains("[sp"),
    }
}

// For the usual two-slice ABI, length is in the second and fourth
// argument registers. Only recognize equality and empty-length guards.
fn guard(arch: Arch, branch: &Insn, prev: Option<&Insn>) -> Option<bool> {
    let op = base_mnemonic(&branch.mnemonic);
    let (a, b) = match arch {
        Arch::X86_64 => ("%rsi", "%rcx"),
        Arch::Aarch64 => ("x1", "x3"),
        Arch::Riscv64 => return None,
    };
    let length = |reg: &str| reg == a || reg == b;
    if arch == Arch::Aarch64 && matches!(op, "cbz" | "cbnz") {
        return length(branch.operands.split(',').next()?).then_some(false);
    }
    if !matches!(
        op,
        "je" | "jne" | "jz" | "jnz" | "b.eq" | "b.ne" | "bc.eq" | "bc.ne"
    ) {
        return None;
    }
    let prev = prev?;
    let ops = split_operands(&prev.operands);
    let [lhs, rhs] = ops.as_slice() else {
        return None;
    };
    match base_mnemonic(&prev.mnemonic) {
        "cmp" | "cmpq" if length(lhs) && length(rhs) && lhs != rhs => Some(true),
        "cmp" | "cmpq" if (*lhs == "$0" && length(rhs)) || (length(lhs) && *rhs == "#0") => {
            Some(false)
        }
        "testq" | "test" | "tst" if length(lhs) && lhs == rhs => Some(false),
        _ => None,
    }
}

fn counter_test(arch: Arch, insn: &Insn) -> bool {
    let ops = split_operands(&insn.operands);
    match (arch, base_mnemonic(&insn.mnemonic), ops.as_slice()) {
        (Arch::X86_64, "cmpq" | "cmp", [a, b]) => {
            (matches!(*a, "%rsi" | "%rcx") || matches!(*b, "%rsi" | "%rcx"))
                && a.starts_with("%r")
                && b.starts_with("%r")
        }
        (Arch::X86_64, "decq" | "incq", [reg]) | (Arch::X86_64, "subq", ["$1" | "$0x1", reg]) => {
            reg.starts_with("%r")
        }
        (Arch::Aarch64, "cmp", [a, b]) => {
            (matches!(*a, "x1" | "x3") || matches!(*b, "x1" | "x3"))
                && a.starts_with('x')
                && b.starts_with('x')
        }
        (Arch::Aarch64, "subs" | "adds", [a, b, "#1" | "#0x1"]) => a == b && a.starts_with('x'),
        _ => false,
    }
}

fn shape(arch: Arch, body: &Body) -> Result<(), (usize, &'static str)> {
    if let Some(&part) = body.parts.first() {
        return Err((part, "a part of the function is placed elsewhere"));
    }
    let flow = flow::Flow::new(arch, body, false);
    let first = body
        .insns
        .iter()
        .enumerate()
        .find(|(i, insn)| flow.reachable.contains(i) && reads_input(arch, insn))
        .map(|(i, _)| i)
        .ok_or((0, "missing input load"))?;
    let mut mismatch = false;
    let mut empty = false;
    let mut back = None;
    for (i, insn) in body.insns.iter().enumerate() {
        let op = base_mnemonic(&insn.mnemonic);
        if is_call(arch, insn) || (is_jump(arch, insn) && insn.target_local.is_none()) {
            return Err((i, "call or external jump in slice comparison"));
        }
        if !flow.reachable.contains(&i) {
            continue;
        }
        let prev = i.checked_sub(1).and_then(|j| body.insns.get(j));
        match branch_kind(arch, insn) {
            Some(BranchKind::Conditional) => {
                let target = insn
                    .target_local
                    .filter(|t| *t < body.insns.len())
                    .ok_or((i, "unresolved conditional target"))?;
                if i < first && target > i {
                    match guard(arch, insn, prev) {
                        Some(true) if !mismatch => mismatch = true,
                        Some(false) if !empty => empty = true,
                        _ => return Err((i, "unexpected length guard")),
                    }
                } else if i > first && target <= first && back.is_none() {
                    let counter = prev.is_some_and(|p| counter_test(arch, p));
                    if !counter || !matches!(op, "jne" | "jnz" | "jb" | "b.ne" | "b.lo" | "bc.ne") {
                        return Err((i, "expected a counter-controlled back-edge"));
                    }
                    back = Some((target, i));
                } else {
                    return Err((i, "unexpected conditional branch in slice comparison"));
                }
            }
            Some(_) => return Err((i, "indirect control flow or conditional repeat")),
            None if is_jump(arch, insn) && insn.target_local.is_some_and(|t| t <= i) => {
                return Err((i, "unexpected backward jump"));
            }
            None => {}
        }
    }
    let (header, end) = back.ok_or((first, "expected one loop covering the first input load"))?;
    if !mismatch || !empty {
        return Err((first, "expected length mismatch and empty-slice guards"));
    }
    for (i, insn) in body.insns.iter().enumerate().take(end).skip(header) {
        if flow::terminal(arch, insn) || branch_kind(arch, insn).is_some() {
            return Err((i, "control transfer inside comparison loop"));
        }
    }
    Ok(())
}

pub(super) fn check(arch: Arch, body: &Body, shown: &str, outcome: &mut Outcome) {
    let result = shape(arch, body);
    let mut summary = "length guards and one comparison loop".to_owned();
    if let Err((i, reason)) = result {
        reason.clone_into(&mut summary);
        if let Some(insn) = body.insns.get(i) {
            outcome
                .findings
                .push(finding(shown, "slice_ct_eq", insn, reason));
        }
    }
    outcome.checks.push(Check {
        rule: "slice_ct_eq",
        passed: result.is_ok(),
        summary,
        observed: Vec::new(),
        wipe_coverage: None,
    });
}
