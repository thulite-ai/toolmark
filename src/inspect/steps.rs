//! Addresses that code puts together in a register.
//!
//! One AArch64 or RISC-V instruction is too short for a whole address. A call
//! or the load of a slot far away takes two: `auipc ra, 0x12` and
//! `jalr 0x70(ra)`, or `adrp x16, 0x8000` and `ldr x16, [x16, #0x8]`.

use std::collections::BTreeMap;

use crate::model::Arch;
use crate::objdump::{Decoded, Reloc};
use crate::rules::split_operands;

/// What an instruction reaches through a register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Step<'a> {
    /// It loads the slot at this address.
    Slot(u64),
    /// It goes to this address. The instructions from the one at this index on
    /// put it together.
    Code(u64, usize),
    /// It goes to the symbol of a relocation, likewise.
    Symbol(&'a Reloc, usize),
}

/// What a register holds.
#[derive(Clone, Copy)]
enum Value<'a> {
    Address(u64),
    Symbol(&'a Reloc),
}

/// A value and where it comes from.
#[derive(Clone, Copy)]
struct Held<'a> {
    value: Value<'a>,
    /// The first of two instructions gives only a part of the address. The one
    /// behind it belongs to the same symbol, on every way that leads there.
    part: bool,
    /// The first instruction that made it, and the last one.
    first: usize,
    at: usize,
}

/// The addresses in registers before one instruction.
struct Registers<'a> {
    arch: Arch,
    held: BTreeMap<String, Held<'a>>,
    at: usize,
}

impl<'a> Registers<'a> {
    fn held(&self, name: &str) -> Option<&Held<'a>> {
        self.held.get(&register(self.arch, name))
    }

    /// Whether the instruction before this one made the value.
    fn is_new(&self, name: &str) -> bool {
        self.held(name)
            .is_some_and(|held| held.at.checked_add(1) == Some(self.at))
    }

    /// The value of a register. A whole address counts only in the next
    /// instruction. Later, a jump from elsewhere can bring another one.
    fn get(&self, name: &str) -> Option<Value<'a>> {
        let held = self.held(name)?;
        (held.part || self.is_new(name)).then_some(held.value)
    }

    /// The first instruction that made the value of a register.
    fn first(&self, name: &str) -> Option<usize> {
        self.held(name).map(|held| held.first)
    }

    /// The address in a register and `offset` bytes more.
    fn address(&self, name: &str, offset: i64) -> Option<u64> {
        match self.get(name)? {
            Value::Address(address) => Some(address.wrapping_add_signed(offset)),
            Value::Symbol(_) => None,
        }
    }
}

/// Follows addresses through the instructions of one function. Returns what
/// the instruction at each index reaches.
pub(super) fn follow(arch: Arch, insns: &[Decoded]) -> BTreeMap<usize, Step<'_>> {
    let mut steps = BTreeMap::new();
    if arch == Arch::X86_64 {
        return steps;
    }
    let mut registers = Registers {
        arch,
        held: BTreeMap::new(),
        at: 0,
    };
    for (at, insn) in insns.iter().enumerate() {
        registers.at = at;
        let ops = split_operands(&insn.operands);
        let effect = match arch {
            Arch::Riscv64 => riscv(insn, &ops, &registers),
            _ => aarch64(insn, &ops, &registers),
        };
        let first = ops.get(1).and_then(|base| registers.first(base));
        // Whatever names a register may change it.
        for name in insn.operands.split(|c: char| !c.is_ascii_alphanumeric()) {
            registers.held.remove(&register(arch, name));
        }
        match effect {
            Some(Effect::Holds(value, part)) => {
                if let Some(target) = ops.first() {
                    let first = first.unwrap_or(at);
                    let held = Held {
                        value,
                        part,
                        first,
                        at,
                    };
                    registers.held.insert(register(arch, target), held);
                }
            }
            Some(Effect::Reaches(step)) => {
                steps.insert(at, step);
            }
            None => {}
        }
        if leaves(arch, &insn.mnemonic) {
            registers.held.clear();
        }
    }
    steps
}

/// What one instruction does with the addresses in registers.
#[derive(Clone, Copy)]
enum Effect<'a> {
    /// It puts this into its first operand: a whole address, or a part of one.
    Holds(Value<'a>, bool),
    Reaches(Step<'a>),
}

/// The name under which a register is kept. `w8` is the lower half of `x8`.
fn register(arch: Arch, name: &str) -> String {
    match name.strip_prefix('w') {
        Some(number) if arch == Arch::Aarch64 => format!("x{number}"),
        _ => name.to_owned(),
    }
}

/// Whether other code runs before the next instruction does, if it ever does.
fn leaves(arch: Arch, mnemonic: &str) -> bool {
    let name = mnemonic.trim_start_matches("c.");
    match arch {
        Arch::Riscv64 => {
            matches!(name, "j" | "jr" | "tail" | "call" | "ecall")
                || name.starts_with("jal")
                || name.ends_with("ret")
        }
        _ => matches!(name, "b" | "svc") || ["bl", "br", "ret"].iter().any(|k| name.starts_with(k)),
    }
}

fn number(text: &str) -> Option<i64> {
    let (text, negative) = match text.strip_prefix('-') {
        Some(rest) => (rest, true),
        None => (text, false),
    };
    let value = match text.strip_prefix("0x") {
        Some(digits) => i64::from_str_radix(digits, 16).ok()?,
        None => text.parse().ok()?,
    };
    Some(if negative {
        value.wrapping_neg()
    } else {
        value
    })
}

fn aarch64<'a>(insn: &Decoded, ops: &[&str], registers: &Registers<'a>) -> Option<Effect<'a>> {
    if !insn.relocs.is_empty() {
        return None;
    }
    let holds = |address| Value::Address(address);
    match (insn.mnemonic.as_str(), ops) {
        (name @ ("adrp" | "adr"), [_, page]) => {
            let page = u64::from_str_radix(page.strip_prefix("0x")?, 16).ok()?;
            Some(Effect::Holds(holds(page), name == "adrp"))
        }
        ("add", [_, base, offset]) => {
            let to = registers.address(base, number(offset.strip_prefix('#')?)?)?;
            Some(Effect::Holds(holds(to), false))
        }
        ("ldr", [_, slot]) => {
            let inside = slot.strip_prefix('[')?.strip_suffix(']')?;
            let (base, offset) = match inside.split_once(',') {
                Some((base, offset)) => (base, number(offset.trim().strip_prefix('#')?)?),
                None => (inside, 0),
            };
            let slot = registers.address(base, offset)?;
            Some(Effect::Reaches(Step::Slot(slot)))
        }
        // The jump adds nothing, so the register holds a whole address.
        ("br" | "blr", [target]) if registers.is_new(target) => {
            let to = registers.address(target, 0)?;
            Some(Effect::Reaches(Step::Code(to, registers.first(target)?)))
        }
        _ => None,
    }
}

fn riscv<'a>(insn: &'a Decoded, ops: &[&str], registers: &Registers<'a>) -> Option<Effect<'a>> {
    let mnemonic = insn.mnemonic.trim_start_matches("c.");
    let mut relocs = insn.relocs.iter();
    let call = relocs.find(|reloc| reloc.kind.starts_with("R_RISCV_CALL"));
    // `off(rs)`, or `rs` alone.
    let place = |text: &str| match text.strip_suffix(')').and_then(|t| t.split_once('(')) {
        Some(("", base)) => Some((base.to_owned(), 0)),
        Some((offset, base)) => Some((base.to_owned(), number(offset)?)),
        None => Some((text.to_owned(), 0)),
    };
    match (mnemonic, ops) {
        ("auipc", _) if call.is_some() => {
            call.map(|reloc| Effect::Holds(Value::Symbol(reloc), false))
        }
        ("jalr" | "jr", [.., target]) => {
            let (base, offset) = place(target)?;
            let first = registers.first(&base)?;
            Some(Effect::Reaches(match registers.get(&base)? {
                Value::Symbol(reloc) => Step::Symbol(reloc, first),
                Value::Address(address) => Step::Code(address.wrapping_add_signed(offset), first),
            }))
        }
        _ if !insn.relocs.is_empty() => None,
        ("auipc", [_, upper]) => {
            // The upper 20 bits of a signed distance of 32 bits.
            let upper = i32::try_from(number(upper)?.checked_shl(44)?.checked_shr(32)?).ok()?;
            let to = insn.address.wrapping_add_signed(i64::from(upper));
            Some(Effect::Holds(Value::Address(to), true))
        }
        ("addi", [_, base, offset]) => {
            let to = registers.address(base, number(offset)?)?;
            Some(Effect::Holds(Value::Address(to), false))
        }
        ("mv", [_, base]) => {
            let to = registers.address(base, 0)?;
            Some(Effect::Holds(Value::Address(to), false))
        }
        ("ld", [_, slot]) => {
            let (base, offset) = place(slot)?;
            let slot = registers.address(&base, offset)?;
            Some(Effect::Reaches(Step::Slot(slot)))
        }
        _ => None,
    }
}
