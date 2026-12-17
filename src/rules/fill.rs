//! Small, fail-closed proofs of the length of one contiguous zero fill.
//! No summing across calls, branches, or arbitrary scalar stores.

use super::{Arch, Body, Insn, base_mnemonic, split_operands, x86_is_zero_immediate};

fn number(text: &str) -> Option<u64> {
    let n = text.strip_prefix(['$', '#'])?;
    n.strip_prefix("0x")
        .map_or_else(|| n.parse().ok(), |hex| u64::from_str_radix(hex, 16).ok())
}

// Read only straight-line argument setup. Stop at a label, partial write,
// implicit writer, call, control transfer, or any instruction outside the
// small allowlist. A later definition always wins.
pub(super) fn memset(arch: Arch, body: &Body, i: usize) -> Option<u64> {
    let mut length = None;
    let mut zero = false;
    for j in (0..i).rev() {
        if body.join_points.contains(&j.saturating_add(1)) {
            break;
        }
        let insn = body.insns.get(j)?;
        let op = base_mnemonic(&insn.mnemonic);
        let ops = split_operands(&insn.operands);
        match (arch, op, ops.as_slice()) {
            (Arch::X86_64, "mov" | "movl" | "movq" | "movabsq", [src, dst]) => {
                if length.is_none() && matches!(*dst, "%edx" | "%rdx") {
                    length = Some(number(src)?);
                } else if !zero && matches!(*dst, "%esi" | "%rsi") {
                    if !x86_is_zero_immediate(src) {
                        return None;
                    }
                    zero = true;
                } else if matches!(*dst, "%si" | "%sil" | "%dx" | "%dl" | "%dh") {
                    break;
                }
            }
            (Arch::X86_64, "xor" | "xorl" | "xorq" | "subl" | "subq", [a, b])
                if a == b && matches!(*a, "%esi" | "%rsi") =>
            {
                zero = true;
            }
            (Arch::Aarch64, "mov" | "movz", [dst, src]) => {
                if length.is_none() && matches!(*dst, "x2" | "w2") {
                    length = Some(number(src)?);
                } else if !zero && matches!(*dst, "x1" | "w1") {
                    if !matches!(*src, "xzr" | "wzr") && number(src) != Some(0) {
                        return None;
                    }
                    zero = true;
                }
            }
            (Arch::Aarch64, "eor" | "sub", ["x1" | "w1", a, b]) if a == b => zero = true,
            (Arch::X86_64, "leaq" | "leal", [_, "%rdi" | "%edi"])
            | (Arch::Aarch64, "add" | "sub" | "adrp", ["x0", ..])
            | (_, "nop", _) => {}
            _ => break,
        }
        if zero && length.is_some() {
            return length;
        }
    }
    None
}

fn counter_init(arch: Arch, init: &Insn, counter: &str) -> Option<u64> {
    let ops = split_operands(&init.operands);
    let value = match (arch, base_mnemonic(&init.mnemonic), ops.as_slice()) {
        (Arch::X86_64, "mov" | "movq" | "movl", [n, "%ecx" | "%rcx"]) if counter == "%rcx" => n,
        (Arch::Aarch64, "mov" | "movz", [dst, n])
            if *dst == counter
                || (counter.starts_with('x')
                    && dst.starts_with('w')
                    && dst.get(1..) == counter.get(1..)) =>
        {
            n
        }
        _ => return None,
    };
    number(value).filter(|n| *n > 0 && u32::try_from(*n).is_ok())
}

pub(super) fn store(arch: Arch, body: &Body, i: usize) -> Option<u64> {
    let init = body.insns.get(i.checked_sub(1)?)?;
    let tail = body.insns.get(i..)?;
    let first = tail.first()?;
    if super::x86_repeat(&first.mnemonic)
        && let Some(width) = match base_mnemonic(&first.mnemonic) {
            "stosb" => Some(1),
            "stosw" => Some(2),
            "stosl" | "stosd" => Some(4),
            "stosq" => Some(8),
            _ => None,
        }
    {
        if body.join_points.contains(&i) {
            return None;
        }
        // LLVM may zero the accumulator between the count and the store.
        let count = if matches!(base_mnemonic(&init.mnemonic), "xorl" | "xorq")
            && matches!(
                init.operands.replace(' ', "").as_str(),
                "%eax,%eax" | "%rax,%rax"
            )
            && !body.join_points.contains(&i.checked_sub(1)?)
        {
            body.insns.get(i.checked_sub(2)?)?
        } else {
            init
        };
        return counter_init(arch, count, "%rcx")?.checked_mul(width);
    }
    // Exact counted loops only. No alternate entry at the header or body.
    let ops = split_operands(&first.operands);
    let (counter, width, offset) = match (arch, tail, ops.as_slice()) {
        (Arch::X86_64, [_, step, dec, branch, ..], [src, "(%rdi)"])
            if x86_is_zero_immediate(src)
                && base_mnemonic(&first.mnemonic) == "movb"
                && matches!(base_mnemonic(&step.mnemonic), "inc" | "incq")
                && step.operands == "%rdi"
                && matches!(base_mnemonic(&dec.mnemonic), "dec" | "decq")
                && dec.operands == "%rcx"
                && matches!(base_mnemonic(&branch.mnemonic), "jne" | "jnz") =>
        {
            ("%rcx", 1, 3)
        }
        (Arch::Aarch64, [_, dec, branch, ..], [src, "[x0]", step])
            if dec.mnemonic == "subs"
                && matches!(base_mnemonic(&branch.mnemonic), "b.ne" | "bne") =>
        {
            let width = match (base_mnemonic(&first.mnemonic), *src) {
                ("strb", "wzr") => 1,
                ("strh", "wzr") => 2,
                ("str", "wzr") => 4,
                ("str", "xzr") => 8,
                _ => return None,
            };
            let parts = split_operands(&dec.operands);
            let [dst, from, one] = parts.as_slice() else {
                return None;
            };
            if dst != from
                || !matches!(*dst, "x2" | "w2")
                || number(one) != Some(1)
                || number(step) != Some(width)
            {
                return None;
            }
            (*dst, width, 2)
        }
        _ => return None,
    };
    let end = i.checked_add(offset)?;
    if tail.get(offset)?.target_local != Some(i)
        || body
            .insns
            .iter()
            .enumerate()
            .any(|(j, insn)| j != end && insn.target_local.is_some_and(|t| (i..=end).contains(&t)))
    {
        return None;
    }
    counter_init(arch, init, counter)?.checked_mul(width)
}
