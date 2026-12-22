//! RV64 control transfers and integer memory operands, including common aliases.

use super::{BranchKind, Insn, WipeContext, WipeScan, record_call, split_operands};

pub(super) const SCALAR_DIVISION: &[&str] = &[
    "div", "divu", "divw", "divuw", "rem", "remu", "remw", "remuw",
];

/// The instruction without the prefix of the compressed or a vendor extension,
/// such as `th.` in `th.vdiv.vv`.
fn unprefixed(op: &str) -> &str {
    ["c.", "th.", "nds.", "qc.e.", "qc.", "cv.", "aif."]
        .iter()
        .find_map(|prefix| op.strip_prefix(prefix))
        .unwrap_or(op)
}

/// The instruction without its operand types, such as `.vx` in `vdivu.vx`.
fn stem(op: &str) -> &str {
    unprefixed(op).split('.').next().unwrap_or(op)
}

pub(super) fn float_division(op: &str) -> bool {
    matches!(stem(op), "fdiv" | "vfdiv" | "vfrdiv")
}

pub(super) fn integer_division(op: &str) -> bool {
    let op = stem(op);
    SCALAR_DIVISION.contains(&op)
        || matches!(
            op,
            "vdiv" | "vdivu" | "vrem" | "vremu" | "fdivu" | "frem" | "fremu"
        )
}

pub(super) fn conditional(op: &str) -> bool {
    matches!(
        unprefixed(op),
        "beq"
            | "bne"
            | "blt"
            | "bge"
            | "bltu"
            | "bgeu"
            | "beqz"
            | "bnez"
            | "blez"
            | "bgez"
            | "bltz"
            | "bgtz"
            | "bgt"
            | "ble"
            | "bgtu"
            | "bleu"
            // Compare with a constant (Zibi and vendor extensions) or test one bit.
            | "beqi"
            | "bnei"
            | "blti"
            | "bgei"
            | "bltui"
            | "bgeui"
            | "beqimm"
            | "bneimm"
            | "beqc"
            | "bnec"
            | "bbc"
            | "bbs"
    )
}

pub(super) fn returns(insn: &Insn) -> bool {
    if matches!(unprefixed(&insn.mnemonic), "cm.popret" | "cm.popretz") {
        return true;
    }
    if !matches!(insn.mnemonic.as_str(), "ret" | "jr" | "c.jr" | "jalr") {
        return false;
    }
    let ops = split_operands(&insn.operands);
    match (insn.mnemonic.as_str(), ops.as_slice()) {
        ("ret", [])
        | ("jr" | "c.jr", ["ra" | "x1"])
        | ("jalr", ["zero" | "x0", "ra" | "x1", "0" | "0x0"]) => true,
        ("jalr", ["zero" | "x0", addr]) => matches!(
            *addr,
            "0(ra)" | "0(x1)" | "0x0(ra)" | "0x0(x1)" | "(ra)" | "(x1)"
        ),
        _ => false,
    }
}

pub(super) fn jump(insn: &Insn) -> bool {
    if returns(insn) {
        return false;
    }
    match unprefixed(&insn.mnemonic) {
        "j" | "jr" | "tail" | "jump" | "cm.jt" => true,
        "jal" | "jalr" => insn
            .operands
            .split_once(',')
            .is_some_and(|(rd, _)| matches!(rd.trim(), "zero" | "x0")),
        _ => false,
    }
}

pub(super) fn call(insn: &Insn) -> bool {
    matches!(
        unprefixed(&insn.mnemonic),
        "call" | "jal" | "jalr" | "cm.jalt"
    ) && !returns(insn)
        && !jump(insn)
}

pub(super) fn branch(insn: &Insn) -> Option<BranchKind> {
    let op = insn.mnemonic.as_str();
    if conditional(op) {
        Some(BranchKind::Conditional)
    } else if matches!(unprefixed(op), "jr" | "jalr" | "cm.jt" | "cm.jalt")
        && !returns(insn)
        && !super::has_fixed_target(insn)
    {
        Some(if jump(insn) {
            BranchKind::IndirectJump
        } else {
            BranchKind::IndirectCall
        })
    } else {
        None
    }
}

pub(super) fn store_width(op: &str) -> Option<u64> {
    match op {
        "sb" => Some(1),
        "sh" => Some(2),
        "sw" | "c.sw" | "c.swsp" => Some(4),
        "sd" | "c.sd" | "c.sdsp" => Some(8),
        _ => None,
    }
}

pub(super) fn load(op: &str) -> bool {
    matches!(
        op,
        "lb" | "lbu" | "lh" | "lhu" | "lw" | "lwu" | "ld" | "c.lw" | "c.ld" | "c.lwsp" | "c.ldsp"
    )
}

pub(super) fn scan(ctx: &WipeContext<'_>) -> WipeScan {
    let mut scan = WipeScan::default();
    for (i, insn) in ctx.body.insns.iter().enumerate() {
        if !ctx.flow.reachable.contains(&i) {
            continue;
        }
        if store_width(&insn.mnemonic).is_some()
            && let ["zero" | "x0", mem] = split_operands(&insn.operands).as_slice()
            && mem.ends_with(')')
        {
            scan.record_store(
                ctx,
                i,
                format!("zero store at {}: {}", insn.at, insn.text()),
            );
        } else if (call(insn) || jump(insn))
            && let Some(name) = &insn.target_symbol
        {
            record_call(ctx, i, insn, name, false, &mut scan);
        }
    }
    scan
}
