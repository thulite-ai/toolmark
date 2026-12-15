//! Intraprocedural flow for wipe evidence. Calls may return, tail calls do
//! not. Unknown jump destinations provide no evidence of a reachable wipe.

use super::{Arch, Body, BranchKind, Insn, base_mnemonic, branch_kind, is_jump};
use std::collections::BTreeSet;

pub(super) fn terminal(arch: Arch, insn: &Insn) -> bool {
    let op = base_mnemonic(&insn.mnemonic);
    is_jump(arch, insn)
        || match arch {
            Arch::X86_64 => {
                op.starts_with("ret")
                    || op.starts_with("iret")
                    || matches!(
                        op,
                        "ud0" | "ud1" | "ud2" | "ud2a" | "hlt" | "int3" | "lretq" | "ljmp"
                    )
            }
            Arch::Aarch64 => matches!(
                op,
                "ret"
                    | "retaa"
                    | "retab"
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
            if !terminal(arch, insn) {
                edge(i.saturating_add(1));
            }
            if (is_jump(arch, insn) || branch_kind(arch, insn) == Some(BranchKind::Conditional))
                && let Some(target) = insn.target_local
            {
                edge(target);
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
