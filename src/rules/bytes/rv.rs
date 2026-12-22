//! RV64 integer loads and stores with base + constant displacement.
use super::{Addr, Base, Ctx, Insn, LogEntry, State, Val, number, offset, split_operands};
use crate::policy::TimingProfile;
use crate::rules::{riscv, timing};

fn reg(name: &str) -> &str {
    const ABI: [&str; 32] = [
        "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
        "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
        "t5", "t6",
    ];
    if name == "fp" {
        return "s0";
    }
    name.strip_prefix('x')
        .and_then(|n| n.parse::<usize>().ok())
        .and_then(|i| ABI.get(i))
        .copied()
        .unwrap_or(name)
}

fn address(st: &State, operand: &str) -> Addr {
    let Some((disp, base)) = operand.strip_suffix(')').and_then(|s| s.split_once('(')) else {
        return Addr::Unknown;
    };
    let by = if disp.is_empty() {
        Some(0)
    } else {
        number(disp)
    };
    match by.and_then(|by| offset(st.regs.get(reg(base.trim())), by)) {
        Some(Val::Ptr(b, off)) => Addr::At(b, off),
        _ => Addr::Unknown,
    }
}

fn alu(op: &str) -> bool {
    timing::allows(TimingProfile::RiscvZkt, op)
        || timing::rv_alias(op)
        || riscv::SCALAR_DIVISION.contains(&op)
        || matches!(op, "c.li" | "c.addi16sp" | "c.addi4spn")
}

pub(super) fn fixed(insn: &Insn, st: &State, count: &mut usize, fail: &mut impl FnMut(String)) {
    let m = insn.mnemonic.as_str();
    if riscv::load(m) || riscv::store_width(m).is_some() {
        *count = count.saturating_add(1);
        if !matches!(split_operands(&insn.operands).as_slice(), [_, mem] if matches!(address(st,mem), Addr::At(..)))
        {
            fail("untracked RV64 base or displacement".to_owned());
        }
    } else if !alu(m)
        && !riscv::returns(insn)
        && !riscv::conditional(m)
        && !matches!(
            m,
            "j" | "c.j" | "jal" | "call" | "tail" | "fence" | "fence.i" | "ebreak" | "c.ebreak"
        )
    {
        fail(format!(
            "unmodeled RV64 instruction or indirect transfer in `{m}`"
        ));
    }
}

pub(super) fn step(ctx: &Ctx<'_>, insn: &Insn, st: &mut State, log: &mut Vec<LogEntry>) {
    let op = insn.mnemonic.as_str();
    let ops = split_operands(&insn.operands);
    if riscv::call(insn) {
        ctx.call(st, insn.target_symbol.as_deref(), log);
        st.regs.retain(|key, _| key == "sp");
    } else if let Some(width) = riscv::store_width(op) {
        if let [src, mem] = ops.as_slice() {
            let zero = reg(src) == "zero" || matches!(st.regs.get(reg(src)), Some(Val::Const(0)));
            st.store(address(st, mem), Some(width), zero, log);
        } else {
            st.drop_all(log, "unmodeled RV64 store");
        }
    } else if matches!(op, "fence" | "fence.i" | "nop" | "c.nop") {
        // No register change.
    } else if alu(op) || riscv::load(op) {
        let Some(dst) = ops.first().map(|d| reg(d)) else {
            return;
        };
        let val = match (op, ops.as_slice()) {
            ("mv" | "c.mv", [_, src]) => st.regs.get(reg(src)).cloned(),
            ("addi" | "c.addi4spn", [_, src, imm]) => {
                number(imm).and_then(|n| offset(st.regs.get(reg(src)), n))
            }
            ("c.addi" | "c.addi16sp", [_, imm]) => {
                number(imm).and_then(|n| offset(st.regs.get(dst), n))
            }
            ("auipc", _) => Some(Val::Ptr(Base::Static, 0)),
            ("li" | "c.li", [_, imm]) => number(imm).map(|n| Val::Const(n.cast_unsigned())),
            _ => None,
        };
        match (dst, val) {
            ("sp", v) => st.set_sp("sp", v, log),
            ("zero", _) => (),
            (_, Some(v)) => {
                st.regs.insert(dst.to_owned(), v);
            }
            _ => {
                st.regs.remove(dst);
            }
        }
    } else {
        st.drop_all(log, "unmodeled RV64 instruction");
        st.regs.clear();
    }
}
