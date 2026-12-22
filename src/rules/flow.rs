//! Intraprocedural flow for wipe evidence. Calls may return, tail calls do
//! not. Unknown jump destinations provide no evidence of a reachable wipe.

use super::{Arch, Body, BranchKind, Insn, base_mnemonic, branch_kind, is_jump};
use std::collections::BTreeSet;

pub(crate) fn terminal(arch: Arch, insn: &Insn) -> bool {
    let op = base_mnemonic(&insn.mnemonic);
    is_jump(arch, insn)
        || match arch {
            Arch::X86_64 => {
                matches!(
                    op,
                    "ret" | "retq" | "retw" | "retl" | "syscall" | "sysret" | "sysretq"
                ) || op.starts_with("iret")
                    || matches!(
                        op,
                        "ud0" | "ud1" | "ud2" | "ud2a" | "hlt" | "int3" | "lretq" | "ljmp"
                    )
            }
            Arch::Riscv64 => {
                super::riscv::returns(insn)
                    || matches!(
                        op,
                        "ebreak"
                            | "c.ebreak"
                            | "unimp"
                            | "c.unimp"
                            | "ecall"
                            | "mret"
                            | "sret"
                            | "mnret"
                            | "dret"
                    )
            }
            Arch::Aarch64 => matches!(
                op,
                "ret"
                    | "retaa"
                    | "retab"
                    | "retaasppc"
                    | "retabsppc"
                    | "eret"
                    | "eretaa"
                    | "eretab"
                    | "brk"
                    | "udf"
                    | "hlt"
                    | "b.al"
                    | "b.nv"
            ),
        }
}

/// How control leaves one instruction.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Control {
    Fall,
    Jump(usize),
    Branch(usize),
    Return,
    /// Leaves the body through a jump (a tail call when it names a target).
    Leave {
        conditional: bool,
    },
    Stop,
}

pub(crate) fn control(arch: Arch, insn: &Insn) -> Control {
    let terminal = terminal(arch, insn);
    let op = base_mnemonic(&insn.mnemonic);
    if is_jump(arch, insn) || branch_kind(arch, insn) == Some(BranchKind::Conditional) {
        return match insn.target_local {
            Some(t) if terminal => Control::Jump(t),
            Some(t) => Control::Branch(t),
            None => Control::Leave {
                conditional: !terminal,
            },
        };
    }
    if !terminal {
        return Control::Fall;
    }
    let returns = match arch {
        Arch::X86_64 => matches!(op, "ret" | "retq" | "retl" | "retw"),
        Arch::Riscv64 => super::riscv::returns(insn),
        Arch::Aarch64 => matches!(op, "ret" | "retaa" | "retab" | "retaasppc" | "retabsppc"),
    };
    let traps = matches!(
        op,
        "ud0"
            | "ud1"
            | "ud2"
            | "ud2a"
            | "hlt"
            | "int3"
            | "brk"
            | "udf"
            | "ebreak"
            | "c.ebreak"
            | "unimp"
            | "c.unimp"
    );
    if returns {
        Control::Return
    } else if traps {
        Control::Stop
    } else {
        Control::Leave { conditional: false }
    }
}

/// A reachable instruction after which execution can continue past the end
/// of the body, into code that belongs to something else. A call is not
/// one: the analysis assumes it returns, and a call that does not return
/// commonly ends a body.
pub(crate) fn runs_off_end(arch: Arch, body: &Body) -> Option<&Insn> {
    let n = body.insns.len();
    let flow = Flow::new(arch, body, false);
    let filler = filler(arch, body);
    flow.reachable
        .iter()
        .filter(|i| !filler.contains(i))
        .find_map(|&i| {
            let insn = body.insns.get(i)?;
            let past = |t: usize| t >= n;
            let off = match control(arch, insn) {
                Control::Fall => past(body.next(i)) && !super::is_call(arch, insn),
                Control::Leave { conditional: true } => past(body.next(i)),
                Control::Branch(t) => past(t) || past(body.next(i)),
                Control::Jump(t) => past(t),
                Control::Leave { conditional: false } | Control::Return | Control::Stop => false,
            };
            off.then_some(insn)
        })
}

/// The filler behind a call that ends the body or a part of it. A symbol table
/// without sizes counts it to the function.
fn filler(arch: Arch, body: &Body) -> BTreeSet<usize> {
    let mut filler = BTreeSet::new();
    let mut start = 0_usize;
    for end in body.parts.iter().copied().chain([body.insns.len()]) {
        let Some(piece) = body.insns.get(start..end) else {
            break;
        };
        let code = piece.iter().rposition(|insn| !is_filler(arch, insn));
        if let Some(last) = code
            && piece
                .get(last)
                .is_some_and(|insn| super::is_call(arch, insn))
        {
            let behind = start.saturating_add(last).saturating_add(1)..end;
            let mut targets = body.insns.iter().filter_map(|insn| insn.target_local);
            if !targets.any(|to| behind.contains(&to)) {
                filler.extend(behind);
            }
        }
        start = end;
    }
    filler
}

fn is_filler(arch: Arch, insn: &Insn) -> bool {
    match base_mnemonic(&insn.mnemonic) {
        "nop" | "nopw" | "nopl" | "c.nop" => true,
        // Two bytes of zeros.
        "addb" => arch == Arch::X86_64 && insn.operands == "%al, (%rax)",
        _ => false,
    }
}

#[derive(Default)]
pub(super) struct Flow {
    pub reachable: BTreeSet<usize>,
    pub cyclic: BTreeSet<usize>,
}

impl Flow {
    pub(super) fn new(arch: Arch, body: &Body, loops: bool) -> Self {
        let mut flow = Self::default();
        let mut stack = vec![(0usize, false)];
        let mut order = Vec::new();
        let mut reverse = vec![Vec::new(); if loops { body.insns.len() } else { 0 }];
        // Iterative DFS avoids recursion on large generated bodies.
        while let Some((i, done)) = stack.pop() {
            if done {
                order.push(i);
                continue;
            }
            let Some(insn) = body.insns.get(i) else {
                continue;
            };
            if !flow.reachable.insert(i) {
                continue;
            }
            if loops {
                stack.push((i, true));
            }
            let mut edge = |target| {
                stack.push((target, false));
                if let Some(preds) = reverse.get_mut(target) {
                    preds.push(i);
                    if target == i {
                        flow.cyclic.insert(i);
                    }
                }
            };
            match control(arch, insn) {
                Control::Fall | Control::Leave { conditional: true } => edge(body.next(i)),
                Control::Jump(t) => edge(t),
                Control::Branch(t) => {
                    edge(body.next(i));
                    edge(t);
                }
                Control::Leave { conditional: false } | Control::Return | Control::Stop => {}
            }
        }

        // A backward edge alone is insufficient. The wipe must itself be
        // in a strongly connected component with a return path to it.
        let mut visited = BTreeSet::new();
        for start in order.into_iter().rev() {
            let mut pending = vec![start];
            let mut component = Vec::new();
            while let Some(i) = pending.pop() {
                if visited.insert(i)
                    && let Some(preds) = reverse.get(i)
                {
                    component.push(i);
                    pending.extend(preds);
                }
            }
            if component.len() > 1 {
                flow.cyclic.extend(component);
            }
        }
        flow
    }
}
