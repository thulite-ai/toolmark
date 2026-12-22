//! Byte-counted wipe floors (`min_wipe_bytes`), exact byte-interval requirements
//! (`required_zero_ranges`), `--explain-wipe` coverage maps, and fixed-address
//! memory access verification (`fixed_addresses`).
//!
//! A forward data-flow pass over the reachable instructions of one body. It
//! tracks addresses derived from an entry argument register, the stack pointer
//! on entry, or a fixed PC/RIP-relative static symbol address through register
//! copies and constant offsets.
//!
//! For wipe floors (`min_wipe_bytes` and `required_zero_ranges`):
//! - A zero store adds its bytes; the same byte stored twice counts once.
//! - A store that is not shown to write zero removes its bytes. Pointers in
//!   different argument registers may alias, so it also drops everything
//!   counted for the other arguments. A store to an untracked address drops
//!   everything.
//! - A call drops everything, except a `memset`-style call with a tracked
//!   destination, a zero fill and a constant length, which adds its bytes.
//!   Any call also drops counted stack bytes below the stack pointer.
//! - Where paths join, a byte counts only if it is counted on every
//!   incoming path.
//! - The floor or required intervals are checked at every reachable return
//!   and tail call.
//! - When the stack pointer gets a value that is not a known offset into
//!   the frame, every stack position and every counted stack byte is
//!   forgotten, and later stores through it count for nothing.
//!
//! For `fixed_addresses`:
//! - After the forward pass converges to its fixed point, every reachable
//!   memory load and store must resolve to a tracked entry-argument pointer,
//!   the tracked stack pointer, or a fixed PC/RIP-relative/static symbol
//!   address plus a known constant offset.
//! - Register-indexed lookups (such as S-box table accesses), loaded pointers,
//!   loop-stepped pointers, and unsettled analyses fail closed as rule failures.

mod rv;
use super::flow::{Control, control};

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use super::{
    Arch, Body, BranchKind, CallKind, Check, Finding, Insn, Outcome, WipeCoverage,
    X86_CALLER_SAVED, X86_GPR_GROUPS, X86_IMPLICIT_WRITERS, X86_NON_WRITERS, X86_VECTOR_MOVES,
    X86_XORS, base_mnemonic, body_source, branch_kind, call_kind, finding, is_call, is_jump,
    is_zero_number, split_operands, takes_code_target, x86_is_memory, x86_is_register, x86_stem,
    x86_stos_accumulator, x86_vector_index,
};
use crate::demangle::plain_target;
use crate::model::Format;
use crate::policy::{SymbolRule, WipeTarget};
use crate::report::count;

/// What a pointer points into.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Base {
    /// The memory an argument register pointed to on entry.
    Arg(u8),
    /// The stack frame. `at` is `None` for the stack pointer on entry, or
    /// the index of the instruction that aligned the pointer down; `limit`
    /// is the most the base can be above the stack pointer on entry.
    Frame { at: Option<usize>, limit: i64 },
    /// A fixed PC/RIP-relative or static symbol address (GOT, `.rodata`, static).
    Static,
}

/// What a register is known to hold.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Val {
    /// An address: the base plus a byte offset.
    Ptr(Base, i64),
    /// A number.
    Const(u64),
    /// The address of a named symbol (such as a GOT-loaded pointer).
    Sym(String),
    /// A vector register whose low `n` bytes are zero.
    Zeros(u8),
}

/// Sorted, disjoint, non-adjacent half-open byte ranges.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Spans(Vec<(i64, i64)>);

impl Spans {
    fn add(&mut self, lo: i64, hi: i64) {
        if lo >= hi {
            return;
        }
        let (mut lo, mut hi) = (lo, hi);
        let mut kept = Vec::with_capacity(self.0.len().saturating_add(1));
        for &(a, b) in &self.0 {
            if b < lo || a > hi {
                kept.push((a, b));
            } else {
                lo = lo.min(a);
                hi = hi.max(b);
            }
        }
        kept.push((lo, hi));
        kept.sort_unstable();
        self.0 = kept;
    }

    /// Removes `[lo, hi)` and says whether anything was removed.
    fn remove(&mut self, lo: i64, hi: i64) -> bool {
        let before = self.0.len();
        let mut kept = Vec::with_capacity(before.saturating_add(1));
        let mut changed = false;
        for &(a, b) in &self.0 {
            if b <= lo || a >= hi {
                kept.push((a, b));
                continue;
            }
            changed = true;
            if a < lo {
                kept.push((a, lo));
            }
            if b > hi {
                kept.push((hi, b));
            }
        }
        self.0 = kept;
        changed
    }

    /// Both lists are sorted and disjoint, so one pass over each is enough.
    fn intersect(&self, other: &Self) -> Self {
        let mut out = Vec::new();
        let (mut i, mut j) = (0_usize, 0_usize);
        while let (Some(&(a, b)), Some(&(c, d))) = (self.0.get(i), other.0.get(j)) {
            let (lo, hi) = (a.max(c), b.min(d));
            if lo < hi {
                out.push((lo, hi));
            }
            if b < d {
                i = i.saturating_add(1);
            } else {
                j = j.saturating_add(1);
            }
        }
        Self(out)
    }

    /// Returns the half-open sub-intervals of `[lo, hi)` that are not in `self`.
    fn missing_in(&self, lo: i64, hi: i64) -> Vec<(i64, i64)> {
        if lo >= hi {
            return Vec::new();
        }
        let mut rem = Self(vec![(lo, hi)]);
        for &(a, b) in &self.0 {
            rem.remove(a, b);
        }
        rem.0
    }

    fn bytes(&self) -> u64 {
        self.0
            .iter()
            .map(|&(a, b)| b.abs_diff(a))
            .fold(0, u64::saturating_add)
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// One event logged by the data-flow step.
#[derive(Clone, Debug, PartialEq, Eq)]
struct LogEntry {
    text: String,
    clobber: bool,
}

impl LogEntry {
    fn note(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            clobber: false,
        }
    }

    fn clobber(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            clobber: true,
        }
    }
}

/// What is known before one instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
struct State {
    regs: BTreeMap<String, Val>,
    zeroed: BTreeMap<Base, Spans>,
    /// x86-64: the direction flag may be set.
    backward: bool,
}

/// Where a memory access goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Addr {
    At(Base, i64),
    Unknown,
}

const X86_ARGS: [&str; 6] = ["%rdi", "%rsi", "%rdx", "%rcx", "%r8", "%r9"];
const X86_SP: &str = "%rsp";
const A64_SP: &str = "sp";

impl State {
    fn entry(arch: Arch) -> Self {
        let mut regs = BTreeMap::new();
        for n in 0..6_u8 {
            let key = match arch {
                Arch::X86_64 => X86_ARGS
                    .get(usize::from(n))
                    .map_or_else(String::new, |r| (*r).to_owned()),
                Arch::Aarch64 => format!("g{n}"),
                Arch::Riscv64 => format!("a{n}"),
            };
            regs.insert(key, Val::Ptr(Base::Arg(n), 0));
        }
        let sp = match arch {
            Arch::X86_64 => X86_SP,
            Arch::Aarch64 | Arch::Riscv64 => A64_SP,
        };
        regs.insert(
            sp.to_owned(),
            Val::Ptr(Base::Frame { at: None, limit: 0 }, 0),
        );
        Self {
            regs,
            zeroed: BTreeMap::new(),
            backward: false,
        }
    }

    fn meet(&self, other: &Self) -> Self {
        let regs = self
            .regs
            .iter()
            .filter(|(k, v)| other.regs.get(*k) == Some(*v))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let zeroed = self
            .zeroed
            .iter()
            .filter_map(|(base, spans)| {
                let both = spans.intersect(other.zeroed.get(base)?);
                (!both.is_empty()).then_some((*base, both))
            })
            .collect();
        Self {
            regs,
            zeroed,
            backward: self.backward || other.backward,
        }
    }

    fn total(&self) -> u64 {
        self.zeroed.values().map(Spans::bytes).sum()
    }

    fn drop_all(&mut self, log: &mut Vec<LogEntry>, why: &str) {
        if self.total() > 0 {
            log.push(LogEntry::clobber(format!(
                "{why}: all counted bytes dropped"
            )));
        }
        self.zeroed.clear();
    }

    /// Drops what is counted for every base that may alias `base`.
    fn drop_aliases(&mut self, base: Base) {
        let frame = matches!(base, Base::Frame { .. });
        self.zeroed
            .retain(|other, _| *other == base || matches!(other, Base::Frame { .. }) != frame);
    }

    fn store(&mut self, addr: Addr, width: Option<u64>, zero: bool, log: &mut Vec<LogEntry>) {
        if matches!(addr, Addr::At(Base::Static, _)) {
            if zero {
                log.push(LogEntry::note(
                    "zero store not counted: targets a static address rather than an argument or stack frame",
                ));
            } else {
                let before = self.total();
                self.drop_aliases(Base::Static);
                if self.total() != before {
                    log.push(LogEntry::clobber(
                        "store not shown to be zero to static address: counted argument bytes dropped",
                    ));
                }
            }
            return;
        }
        let place = match addr {
            Addr::At(base, off) => width.and_then(|w| {
                let w = i64::try_from(w).ok()?;
                let hi = off.checked_add(w)?;
                // A frame store counts only below the stack pointer on entry.
                match base {
                    Base::Frame { limit, .. } if hi.checked_add(limit)? > 0 => None,
                    Base::Static => None,
                    _ => Some((base, off, hi)),
                }
            }),
            Addr::Unknown => None,
        };
        let known_base = match addr {
            Addr::At(base, _) => Some(base),
            Addr::Unknown => None,
        };
        match (place, zero) {
            (Some((base, lo, hi)), true) => {
                self.zeroed.entry(base).or_default().add(lo, hi);
                log.push(LogEntry::note(format!(
                    "zero store to {}",
                    span(base, lo, hi)
                )));
            }
            (None, true) => {
                log.push(LogEntry::note(
                    "zero store not counted: its address or width is not tracked",
                ));
            }
            (Some((base, lo, hi)), false) => {
                let mut changed = self
                    .zeroed
                    .get_mut(&base)
                    .is_some_and(|spans| spans.remove(lo, hi));
                let before = self.zeroed.len();
                self.drop_aliases(base);
                changed |= self.zeroed.len() != before;
                self.zeroed.retain(|_, spans| !spans.is_empty());
                if changed {
                    log.push(LogEntry::clobber(format!(
                        "store not shown to be zero overwrites {}: those bytes and any that may alias them are no longer counted",
                        span(base, lo, hi)
                    )));
                }
            }
            (None, false) => match known_base {
                Some(base @ Base::Arg(_)) => {
                    let before = self.total();
                    self.zeroed.remove(&base);
                    self.drop_aliases(base);
                    if self.total() != before {
                        log.push(LogEntry::clobber(format!(
                            "store of unknown width to {}: nothing counted for it or its aliases",
                            name(base)
                        )));
                    }
                }
                _ => self.drop_all(log, "store not shown to be zero to an untracked address"),
            },
        }
    }

    /// The effect of handing control to another function, which may use the
    /// stack below the stack pointer.
    fn callee_frame(&mut self, sp: &str, log: &mut Vec<LogEntry>) {
        if let Some(Val::Ptr(base @ Base::Frame { .. }, off)) = self.regs.get(sp).cloned() {
            if let Some(spans) = self.zeroed.get_mut(&base)
                && spans.remove(i64::MIN, off)
            {
                log.push(LogEntry::clobber(
                    "the callee's frame overwrites counted stack bytes",
                ));
            }
            self.drop_aliases(base);
            self.zeroed.retain(|_, spans| !spans.is_empty());
        } else {
            self.drop_all(log, "call with an untracked stack pointer");
        }
    }

    /// Sets the stack pointer. Anything but an offset into the frame
    /// forgets every stack position and every counted stack byte.
    fn set_sp(&mut self, sp: &str, value: Option<Val>, log: &mut Vec<LogEntry>) {
        if let Some(value @ Val::Ptr(Base::Frame { .. }, _)) = value {
            self.regs.insert(sp.to_owned(), value);
            return;
        }
        self.regs.remove(sp);
        self.regs
            .retain(|_, v| !matches!(v, Val::Ptr(Base::Frame { .. }, _)));
        self.zeroed
            .retain(|base, _| !matches!(base, Base::Frame { .. }));
        log.push(LogEntry::clobber(
            "stack pointer repointed: stack positions and counted stack bytes are no longer tracked",
        ));
    }

    fn sp_offset(&self, sp: &str) -> Option<(Base, i64)> {
        match self.regs.get(sp) {
            Some(Val::Ptr(base @ Base::Frame { .. }, off)) => Some((*base, *off)),
            _ => None,
        }
    }

    fn target_spans(&self, target: WipeTarget) -> Spans {
        match target {
            WipeTarget::Arg(n) => self.zeroed.get(&Base::Arg(n)).cloned().unwrap_or_default(),
            WipeTarget::Stack => self
                .zeroed
                .iter()
                .filter(|(b, _)| matches!(b, Base::Frame { .. }))
                .max_by_key(|(_, s)| s.bytes())
                .map_or_else(Spans::default, |(_, s)| s.clone()),
            WipeTarget::Any => self
                .zeroed
                .values()
                .max_by_key(|s| s.bytes())
                .cloned()
                .unwrap_or_default(),
        }
    }
}

fn name(base: Base) -> String {
    match base {
        Base::Arg(n) => format!("arg{n}"),
        Base::Frame { at: None, .. } => "stack".to_owned(),
        Base::Frame { at: Some(i), .. } => format!("stack (aligned at instruction {i})"),
        Base::Static => "static".to_owned(),
    }
}

fn span(base: Base, lo: i64, hi: i64) -> String {
    format!("{}[{lo}..{hi})", name(base))
}

fn format_intervals(intervals: &[(i64, i64)]) -> String {
    if intervals.is_empty() {
        return "(none)".to_owned();
    }
    intervals
        .iter()
        .map(|(lo, hi)| format!("[{lo}, {hi})"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A signed number in decimal or `0x` hexadecimal, with an optional `$`
/// or `#` marker. Hexadecimal above `i64::MAX` wraps, as the disassembler
/// prints negative immediates that way.
fn number(text: &str) -> Option<i64> {
    let text = text.trim();
    let text = text.strip_prefix(['$', '#']).unwrap_or(text);
    let (negative, digits) = text
        .strip_prefix('-')
        .map_or((false, text), |rest| (true, rest));
    let value = if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()?.cast_signed()
    } else {
        digits.parse::<i64>().ok()?
    };
    if negative {
        value.checked_neg()
    } else {
        Some(value)
    }
}

fn offset(val: Option<&Val>, by: i64) -> Option<Val> {
    match val? {
        Val::Ptr(base, off) => Some(Val::Ptr(*base, off.checked_add(by)?)),
        Val::Const(c) => Some(Val::Const(c.wrapping_add_signed(by))),
        _ => None,
    }
}

/// `value & mask` for a mask that aligns a frame pointer down.
fn align(at: usize, val: Option<&Val>, mask: i64) -> Option<Val> {
    match val? {
        Val::Const(c) => Some(Val::Const(c & mask.cast_unsigned())),
        Val::Ptr(Base::Frame { limit, .. }, off)
            if mask < 0
                && mask
                    .checked_neg()
                    .is_some_and(|m| m.cast_unsigned().is_power_of_two()) =>
        {
            Some(Val::Ptr(
                Base::Frame {
                    at: Some(at),
                    limit: limit.checked_add(*off)?,
                },
                0,
            ))
        }
        _ => None,
    }
}

struct Ctx<'a> {
    arch: Arch,
    format: Format,
    rule: &'a SymbolRule,
}

impl Ctx<'_> {
    const fn sp(&self) -> &'static str {
        match self.arch {
            Arch::X86_64 => X86_SP,
            Arch::Aarch64 | Arch::Riscv64 => A64_SP,
        }
    }

    /// The registers of a `memset(dst, fill, len)` or `bzero(dst, len)`.
    fn arg_val<'s>(&self, st: &'s State, n: usize) -> Option<&'s Val> {
        let key = match self.arch {
            Arch::X86_64 => (*X86_ARGS.get(n)?).to_owned(),
            Arch::Aarch64 => format!("g{n}"),
            Arch::Riscv64 => format!("a{n}"),
        };
        st.regs.get(&key)
    }

    /// The effect of calling (or tail calling) `callee`.
    fn call(&self, st: &mut State, callee: Option<&str>, log: &mut Vec<LogEntry>) {
        let sp_known = st.sp_offset(self.sp()).is_some();
        st.callee_frame(self.sp(), log);
        let kind = callee.map(|raw| (raw, call_kind(self.format, self.rule, raw)));
        let (raw, fill_and_len) = match kind {
            Some((raw, CallKind::Memset)) => (raw, Some((Some(1), 2))),
            Some((raw, CallKind::Zeroing(_))) => (raw, Some((None, 1))),
            Some((raw, _)) => (raw, None),
            None => {
                st.drop_all(log, "call to an unnamed target");
                return;
            }
        };
        let shown = crate::demangle::display(plain_target(raw), self.format);
        let Some((fill, len)) = fill_and_len else {
            st.drop_all(log, &format!("call to `{shown}`, which may write memory"));
            return;
        };
        let zero_fill = fill.is_none_or(
            |n| matches!(self.arg_val(st, n), Some(Val::Const(c)) if c.trailing_zeros() >= 8),
        );
        let dst = match self.arg_val(st, 0) {
            Some(Val::Ptr(base, off)) => Some((*base, *off)),
            _ => None,
        };
        let length = match self.arg_val(st, len) {
            Some(Val::Const(n)) => Some(*n),
            _ => None,
        };
        match (sp_known, dst, zero_fill, length) {
            (true, Some((base, off)), true, Some(n)) => {
                log.push(LogEntry::note(format!(
                    "`{shown}` with a zero fill and a length of {n} bytes"
                )));
                st.store(Addr::At(base, off), Some(n), true, log);
            }
            _ => st.drop_all(
                log,
                &format!(
                    "`{shown}` without a tracked destination, a zero fill and a constant length"
                ),
            ),
        }
    }
}

/// Converged state of the forward data-flow pass.
struct Analysis {
    input: Vec<Option<State>>,
    logs: BTreeMap<usize, Vec<LogEntry>>,
    exits: BTreeMap<usize, State>,
    preds: Vec<Vec<usize>>,
    settled: bool,
}

#[allow(
    clippy::too_many_lines,
    reason = "the work list and control transitions read best in one place"
)]
fn analyze(ctx: &Ctx<'_>, body: &Body, target: Option<WipeTarget>) -> Analysis {
    let n = body.insns.len();
    let mut input: Vec<Option<State>> = vec![None; n];
    if let Some(first) = input.first_mut() {
        *first = Some(State::entry(ctx.arch));
    }
    let mut queue: BTreeSet<usize> = BTreeSet::from([0]);
    let mut logs: BTreeMap<usize, Vec<LogEntry>> = BTreeMap::new();
    let mut exits: BTreeMap<usize, State> = BTreeMap::new();
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut budget = n.saturating_mul(64).saturating_add(1024);
    let mut settled = true;
    while let Some(i) = queue.pop_first() {
        if budget == 0 {
            settled = false;
            break;
        }
        budget -= 1;
        let (Some(insn), Some(Some(entry))) = (body.insns.get(i), input.get(i)) else {
            continue;
        };
        let mut st = entry.clone();
        let mut log = Vec::new();
        let mut edges = Vec::new();
        match control(ctx.arch, insn) {
            Control::Fall => {
                match ctx.arch {
                    Arch::X86_64 => x86_step(ctx, i, insn, &mut st, &mut log),
                    Arch::Aarch64 => a64_step(ctx, i, insn, &mut st, &mut log),
                    Arch::Riscv64 => rv::step(ctx, insn, &mut st, &mut log),
                }
                edges.push(body.next(i));
            }
            Control::Jump(t) => edges.push(t),
            Control::Branch(t) => {
                if base_mnemonic(&insn.mnemonic).starts_with("loop") {
                    st.regs.remove("%rcx");
                }
                edges.push(body.next(i));
                edges.push(t);
            }
            Control::Return => {
                if let Some(target) = target {
                    let bytes = st.target_spans(target).bytes();
                    log.push(LogEntry::note(format!("return: {bytes} bytes of {target}")));
                }
                exits.insert(i, st.clone());
            }
            Control::Leave { conditional } => {
                let mut tail = st.clone();
                let callee = if is_jump(ctx.arch, insn) || conditional {
                    callee(ctx.arch, insn, &tail)
                } else {
                    log.push(LogEntry::clobber("unmodeled system exit"));
                    None
                };
                ctx.call(&mut tail, callee.as_deref(), &mut log);
                if let Some(target) = target {
                    let bytes = tail.target_spans(target).bytes();
                    log.push(LogEntry::note(format!(
                        "leaves the body: {bytes} bytes of {target}"
                    )));
                }
                exits.insert(i, tail);
                if conditional {
                    edges.push(body.next(i));
                }
            }
            Control::Stop => {}
        }
        // An edge past the last decoded instruction (including a local
        // end label) cannot inherit a successful exit from another path.
        if edges.iter().any(|&t| t >= n) {
            let mut unknown = st.clone();
            unknown.zeroed.clear();
            exits.insert(i, unknown);
            log.push(LogEntry::clobber(
                "fallthrough or jump beyond the body without an explicit exit",
            ));
        }
        logs.insert(i, log);
        for t in edges {
            if let Some(pred_list) = preds.get_mut(t)
                && !pred_list.contains(&i)
            {
                pred_list.push(i);
            }
            let Some(slot) = input.get_mut(t) else {
                continue;
            };
            let merged = match slot {
                None => st.clone(),
                Some(old) => old.meet(&st),
            };
            if slot.as_ref() != Some(&merged) {
                *slot = Some(merged);
                queue.insert(t);
            }
        }
    }
    Analysis {
        input,
        logs,
        exits,
        preds,
        settled,
    }
}

fn callee(arch: Arch, insn: &Insn, st: &State) -> Option<String> {
    if let Some(target) = &insn.target_symbol {
        return Some(target.clone());
    }
    let reg = match arch {
        Arch::X86_64 => {
            let through = insn.operands.strip_prefix('*')?;
            if through.contains("(%rip)") {
                return insn.slot_symbol.clone();
            }
            through.trim().to_owned()
        }
        Arch::Aarch64 => a64_key(insn.operands.trim())?,
        Arch::Riscv64 => return None,
    };
    match st.regs.get(&reg) {
        Some(Val::Sym(name)) => Some(name.clone()),
        _ => None,
    }
}

/// Finds the latest clobbering event on any path reaching `exit_idx`.
fn last_clobber_for_exit(analysis: &Analysis, body: &Body, exit_idx: usize) -> Option<String> {
    let mut visited = BTreeSet::new();
    let mut stack = vec![exit_idx];
    while let Some(node) = stack.pop() {
        if !visited.insert(node) {
            continue;
        }
        if let Some(pred_list) = analysis.preds.get(node) {
            for &pred in pred_list {
                if !visited.contains(&pred) {
                    stack.push(pred);
                }
            }
        }
    }
    for &idx in visited.iter().rev() {
        if let Some(entries) = analysis.logs.get(&idx)
            && let Some(entry) = entries.iter().rev().find(|e| e.clobber)
            && let Some(insn) = body.insns.get(idx)
        {
            return Some(format!("{}: {}: {}", insn.at, insn.text(), entry.text));
        }
    }
    None
}

fn render_bar_line(spans: &Spans, lo: i64, hi: i64) -> String {
    let total = hi.abs_diff(lo);
    let cells = usize::try_from(total).unwrap_or(64).clamp(1, 64);
    let cells_u64 = u64::try_from(cells).unwrap_or(64);
    let mut bar = String::with_capacity(cells);
    for cell in 0..cells {
        let c = u64::try_from(cell).unwrap_or(0);
        let c_next = c.saturating_add(1);
        let off_lo = i64::try_from(total.saturating_mul(c) / cells_u64).unwrap_or(0);
        let off_hi = i64::try_from(total.saturating_mul(c_next) / cells_u64).unwrap_or(0);
        let b_lo = lo.saturating_add(off_lo);
        let b_hi = lo.saturating_add(off_hi);
        // Conservative: mark `█` only when every byte in the bucket is proven zero.
        let covered = b_lo < b_hi && spans.missing_in(b_lo, b_hi).is_empty();
        bar.push(if covered { '█' } else { '?' });
    }
    let missing_bytes: u64 = spans
        .missing_in(lo, hi)
        .iter()
        .map(|(a, b)| b.abs_diff(*a))
        .sum();
    let zero_bytes = total.saturating_sub(missing_bytes);
    if total > 64 {
        let scale = total.div_ceil(cells_u64);
        format!("  [{lo}..{hi})  {bar}  ({zero_bytes}/{total} B zero, 1 cell = {scale} B)")
    } else {
        format!("  [{lo}..{hi})  {bar}  ({zero_bytes}/{total} B zero)")
    }
}

fn build_wipe_coverage(
    target: WipeTarget,
    proven_spans: &Spans,
    floor_bytes: Option<u32>,
    required_ranges: &[(i64, i64)],
    passed: bool,
    weakest_exit: Option<String>,
    last_clobber: Option<String>,
) -> WipeCoverage {
    let proven_bytes = proven_spans.bytes();
    let display_ranges: Vec<(i64, i64)> = if required_ranges.is_empty() {
        let floor = i64::from(floor_bytes.unwrap_or(0));
        match target {
            WipeTarget::Stack => {
                let min_lo = proven_spans
                    .0
                    .first()
                    .map_or(-floor, |&(lo, _)| lo.min(-floor));
                let max_hi = proven_spans.0.last().map_or(0, |&(_, hi)| hi.max(0));
                if min_lo < max_hi {
                    vec![(min_lo, max_hi)]
                } else {
                    Vec::new()
                }
            }
            WipeTarget::Arg(_) | WipeTarget::Any => {
                let min_lo = proven_spans.0.first().map_or(0, |&(lo, _)| lo.min(0));
                let max_hi = proven_spans
                    .0
                    .last()
                    .map_or(floor, |&(_, hi)| hi.max(min_lo.saturating_add(floor)));
                if min_lo < max_hi {
                    vec![(min_lo, max_hi)]
                } else {
                    Vec::new()
                }
            }
        }
    } else {
        required_ranges.to_vec()
    };
    let missing_intervals = if !required_ranges.is_empty() {
        let mut missing = Spans::default();
        for &(lo, hi) in required_ranges {
            for (m_lo, m_hi) in proven_spans.missing_in(lo, hi) {
                missing.add(m_lo, m_hi);
            }
        }
        missing.0
    } else if passed {
        Vec::new()
    } else {
        let mut missing = Spans::default();
        for &(lo, hi) in &display_ranges {
            for (m_lo, m_hi) in proven_spans.missing_in(lo, hi) {
                missing.add(m_lo, m_hi);
            }
        }
        missing.0
    };

    let expected_total: u64 = if required_ranges.is_empty() {
        u64::from(floor_bytes.unwrap_or(0))
    } else {
        let mut req = Spans::default();
        for &(lo, hi) in required_ranges {
            req.add(lo, hi);
        }
        req.bytes()
    };

    let mut ascii_map = Vec::new();
    ascii_map.push(format!(
        "wipe map ({target}, {proven_bytes}/{expected_total} bytes proven zero; █ = proven zero, ? = not established):"
    ));
    for &(lo, hi) in &display_ranges {
        ascii_map.push(render_bar_line(proven_spans, lo, hi));
    }
    ascii_map.push(format!(
        "  proven zero: {}",
        format_intervals(&proven_spans.0)
    ));
    if !missing_intervals.is_empty() {
        ascii_map.push(format!(
            "  missing: {}",
            format_intervals(&missing_intervals)
        ));
    }
    if let Some(exit) = &weakest_exit {
        ascii_map.push(format!("  weakest exit: {exit}"));
    } else {
        ascii_map.push("  weakest exit: (none: no reachable return or tail call)".to_owned());
    }
    if let Some(clobber) = &last_clobber {
        ascii_map.push(format!("  last clobber: {clobber}"));
    }

    WipeCoverage {
        target: target.to_string(),
        proven_bytes,
        floor_bytes,
        zero_intervals: proven_spans.0.clone(),
        required_intervals: required_ranges.to_vec(),
        missing_intervals,
        weakest_exit,
        last_clobber,
        ascii_map,
    }
}

fn format_observed(analysis: &Analysis, body: &Body) -> Vec<String> {
    let mut observed = Vec::new();
    for (i, entries) in &analysis.logs {
        let Some(insn) = body.insns.get(*i) else {
            continue;
        };
        for entry in entries {
            observed.push(format!("{}: {}: {}", insn.at, insn.text(), entry.text));
        }
    }
    if !analysis.settled {
        observed.push("not counted: the analysis did not settle within its step limit".to_owned());
    } else if analysis.exits.is_empty() {
        observed.push("not counted: no reachable return or tail call".to_owned());
    }
    observed
}

/// Checks `rule.min_wipe_bytes` and/or `rule.required_zero_ranges` on `body`.
#[allow(
    clippy::too_many_lines,
    reason = "shares one data-flow pass between byte floor and required-range checks"
)]
pub(super) fn check(
    arch: Arch,
    format: Format,
    body: &Body,
    rule: &SymbolRule,
    shown: &str,
    start: &str,
    outcome: &mut Outcome,
) {
    let ctx = Ctx { arch, format, rule };
    let target = rule.wipe_target;
    let analysis = analyze(&ctx, body, Some(target));
    outcome.incomplete |= !analysis.settled;
    let observed = format_observed(&analysis, body);
    let (source_file, source_line) = body_source(body);

    if rule.min_wipe_bytes > 0 {
        let (weak_idx, weak_spans) = if !analysis.settled || analysis.exits.is_empty() {
            (None, Spans::default())
        } else {
            analysis
                .exits
                .iter()
                .map(|(&idx, st)| (idx, st.target_spans(target)))
                .min_by_key(|(idx, sp)| (sp.bytes(), *idx))
                .map_or((None, Spans::default()), |(idx, sp)| (Some(idx), sp))
        };
        let bytes = weak_spans.bytes();
        let passed = analysis.settled
            && !analysis.exits.is_empty()
            && bytes >= u64::from(rule.min_wipe_bytes);
        let weakest_exit = weak_idx
            .and_then(|idx| body.insns.get(idx))
            .map(|insn| format!("{}: {}", insn.at, insn.text()));
        let last_clobber = weak_idx.and_then(|idx| last_clobber_for_exit(&analysis, body, idx));
        let coverage = build_wipe_coverage(
            target,
            &weak_spans,
            Some(rule.min_wipe_bytes),
            &[],
            passed,
            weakest_exit,
            last_clobber,
        );
        let mut summary =
            format!("{bytes} bytes of {target} proven zero on every path that returns");
        let _ = write!(summary, "; the floor is {}", rule.min_wipe_bytes);
        if !passed {
            outcome.findings.push(Finding {
                symbol: shown.to_owned(),
                rule: "min_wipe_bytes",
                at: start.to_owned(),
                instruction: format!("(whole body, {} instructions)", body.insns.len()),
                detail: format!(
                    "{bytes} bytes of {target} proven zero on every path that returns, below the floor of {}",
                    rule.min_wipe_bytes
                ),
                source_file: source_file.clone(),
                source_line,
            });
        }
        outcome.checks.push(Check {
            rule: "min_wipe_bytes",
            passed,
            summary,
            observed: observed.clone(),
            wipe_coverage: Some(coverage),
        });
    }

    if !rule.required_zero_ranges.is_empty() {
        let (common_spans, weak_idx) = if !analysis.settled || analysis.exits.is_empty() {
            (Spans::default(), None)
        } else {
            let mut common: Option<Spans> = None;
            let mut worst: Option<(u64, u64, usize)> = None;
            for (&idx, st) in &analysis.exits {
                let sp = st.target_spans(target);
                common = Some(match common {
                    None => sp.clone(),
                    Some(prev) => prev.intersect(&sp),
                });
                let missing_bytes: u64 = rule
                    .required_zero_ranges
                    .iter()
                    .flat_map(|&(lo, hi)| sp.missing_in(lo, hi))
                    .map(|(a, b)| b.abs_diff(a))
                    .sum();
                let key = (missing_bytes, u64::MAX - sp.bytes(), idx);
                let replace = worst.is_none_or(|w| (key.0, key.1) > (w.0, w.1));
                if replace {
                    worst = Some((key.0, key.1, idx));
                }
            }
            (common.unwrap_or_default(), worst.map(|(_, _, idx)| idx))
        };
        let weakest_exit = weak_idx
            .and_then(|idx| body.insns.get(idx))
            .map(|insn| format!("{}: {}", insn.at, insn.text()));
        let last_clobber = weak_idx.and_then(|idx| last_clobber_for_exit(&analysis, body, idx));
        let mut missing = Spans::default();
        for &(lo, hi) in &rule.required_zero_ranges {
            for (m_lo, m_hi) in common_spans.missing_in(lo, hi) {
                missing.add(m_lo, m_hi);
            }
        }
        let passed = analysis.settled && !analysis.exits.is_empty() && missing.is_empty();
        let coverage = build_wipe_coverage(
            target,
            &common_spans,
            None,
            &rule.required_zero_ranges,
            passed,
            weakest_exit,
            last_clobber,
        );
        let req_text = format_intervals(&rule.required_zero_ranges);
        let summary = if passed {
            format!(
                "all required zero ranges of {target} proven zero on every path that returns ({req_text})"
            )
        } else {
            format!(
                "missing required zero intervals of {target}: {} (required {req_text})",
                format_intervals(&missing.0)
            )
        };
        if !passed {
            outcome.findings.push(Finding {
                symbol: shown.to_owned(),
                rule: "required_zero_ranges",
                at: start.to_owned(),
                instruction: format!("(whole body, {} instructions)", body.insns.len()),
                detail: summary.clone(),
                source_file,
                source_line,
            });
        }
        outcome.checks.push(Check {
            rule: "required_zero_ranges",
            passed,
            summary,
            observed,
            wipe_coverage: Some(coverage),
        });
    }
}

// ---------------------------------------------------------------- fixed_addresses

/// Checks `rule.fixed_addresses` on `body`: every reachable memory load and
/// store must resolve on the converged fixed-point state to a tracked entry
/// argument pointer + constant offset, the tracked stack pointer + constant
/// offset, or a fixed PC/RIP-relative/static symbol address.
#[allow(
    clippy::too_many_lines,
    reason = "checking x86-64 and AArch64 memory operands on converged states reads best together"
)]
pub(super) fn check_fixed_addresses(
    arch: Arch,
    format: Format,
    body: &Body,
    rule: &SymbolRule,
    shown: &str,
    start: &str,
    outcome: &mut Outcome,
) {
    let ctx = Ctx { arch, format, rule };
    let analysis = analyze(&ctx, body, None);
    let before = outcome.findings.len();
    let (source_file, source_line) = body_source(body);

    if !analysis.settled {
        outcome.incomplete = true;
        outcome.findings.push(Finding {
            symbol: shown.to_owned(),
            rule: "fixed_addresses",
            at: start.to_owned(),
            instruction: format!("(whole body, {} instructions)", body.insns.len()),
            detail: "address data-flow analysis did not settle within step limit; failing closed"
                .to_owned(),
            source_file,
            source_line,
        });
        outcome.checks.push(Check {
            rule: "fixed_addresses",
            passed: false,
            summary: "address analysis did not settle; failed closed".to_owned(),
            observed: Vec::new(),
            wipe_coverage: None,
        });
        return;
    }

    let mut mem_ops = 0_usize;
    let mut fixed_notes = Vec::new();
    for (idx, insn) in body.insns.iter().enumerate() {
        let Some(st) = analysis.input.get(idx).and_then(Option::as_ref) else {
            continue;
        };
        let mut fail = |detail: String| {
            outcome
                .findings
                .push(finding(shown, "fixed_addresses", insn, detail));
        };
        match arch {
            Arch::Riscv64 => rv::fixed(insn, st, &mut mem_ops, &mut fail),
            Arch::X86_64 => {
                x86_check_fixed_insn(insn, st, &mut mem_ops, &mut fixed_notes, &mut fail);
            }
            Arch::Aarch64 => {
                a64_check_fixed_insn(insn, st, &mut mem_ops, &mut fixed_notes, &mut fail);
            }
        }
    }

    let found = outcome.findings.len().saturating_sub(before);
    let summary = if found == 0 {
        format!(
            "0 non-fixed memory accesses across {} in {}",
            count(mem_ops, "memory operation"),
            count(body.insns.len(), "instruction")
        )
    } else {
        format!(
            "{} across {} in {}",
            count(found, "non-fixed or untracked memory access"),
            count(mem_ops, "memory operation"),
            count(body.insns.len(), "instruction")
        )
    };
    outcome.checks.push(Check {
        rule: "fixed_addresses",
        passed: found == 0,
        summary,
        observed: fixed_notes,
        wipe_coverage: None,
    });
}

#[allow(
    clippy::too_many_lines,
    reason = "handles x86-64 string, stack, control, and general memory operands together"
)]
fn x86_check_fixed_insn(
    insn: &Insn,
    st: &State,
    mem_ops: &mut usize,
    _notes: &mut Vec<String>,
    fail: &mut impl FnMut(String),
) {
    let m = base_mnemonic(&insn.mnemonic);
    // A fixed explicit operand cannot establish the full address set
    // for implicit destinations, monitor state or extended state images.
    if matches!(
        m,
        "maskmovdqu"
            | "vmaskmovdqu"
            | "maskmovq"
            | "clzero"
            | "monitor"
            | "monitorx"
            | "mwait"
            | "mwaitx"
            | "movdir64b"
            | "enqcmd"
            | "enqcmds"
            | "xlat"
            | "xlatb"
    ) || [
        "xsave",
        "xrstor",
        "fxsave",
        "fxrstor",
        "vgather",
        "vpgather",
        "vscatter",
        "vpscatter",
    ]
    .iter()
    .any(|stem| m.starts_with(stem))
    {
        *mem_ops = mem_ops.saturating_add(1);
        fail(format!(
            "implicit or indexed memory access in `{m}` cannot be proven fixed"
        ));
        return;
    }
    if !super::known_x86(m) {
        fail(format!(
            "unmodeled instruction or implicit address in `{m}`"
        ));
        return;
    }
    if x86_stem(m, &["nop", "lea"]).is_some() || matches!(m, "fnop" | "endbr32" | "endbr64") {
        return;
    }
    if insn
        .mnemonic
        .split_whitespace()
        .any(|p| matches!(p, "addr16" | "addr32" | "fs" | "gs"))
    {
        fail("address or segment override prevents proving the effective address".to_owned());
        return;
    }
    if (m.starts_with("call") || m.starts_with("ret")) && st.sp_offset(X86_SP).is_none() {
        fail("control transfer with an untracked stack pointer".to_owned());
    }

    let ops: Vec<&str> = split_operands(&insn.operands)
        .into_iter()
        .map(|op| op.split(" {").next().unwrap_or(op).trim())
        .collect();

    if super::bit_test(m)
        && let [bit, dst] = ops.as_slice()
        && x86_is_register(bit)
        && x86_is_memory(dst)
    {
        *mem_ops = mem_ops.saturating_add(1);
        fail("a register bit offset also indexes memory".to_owned());
        return;
    }
    if (m.starts_with("prefetch") || matches!(m, "clflush" | "clflushopt" | "clwb"))
        && !matches!(ops.as_slice(), [addr] if x86_is_memory(addr))
    {
        fail("missing cache operation address".to_owned());
        return;
    }

    if let Some(stem) = string_op(m, &ops) {
        *mem_ops = mem_ops.saturating_add(1);
        let cond_rep = super::conditional_repeat(&insn.mnemonic);
        let repeated = super::x86_repeat(&insn.mnemonic);
        if cond_rep {
            fail(
                "conditional-repeat string instruction accesses a data-dependent address range"
                    .to_owned(),
            );
            return;
        }
        if repeated && (st.backward || !matches!(st.regs.get("%rcx"), Some(Val::Const(_)))) {
            fail(
                "repeated string instruction lacks a proven constant count or forward direction"
                    .to_owned(),
            );
            return;
        }
        let reads_rsi = matches!(stem, "movs" | "lods" | "cmps" | "outs");
        let accesses_rdi = matches!(stem, "stos" | "movs" | "scas" | "cmps" | "ins");
        if ops
            .iter()
            .any(|arg| x86_is_memory(arg) && !matches!(x86_addr(st, arg), Addr::At(..)))
        {
            fail("untracked explicit string address".to_owned());
        }
        if reads_rsi && !matches!(x86_addr(st, "(%rsi)"), Addr::At(..)) {
            fail(
                "string source address `(%rsi)` does not resolve to a fixed tracked pointer"
                    .to_owned(),
            );
        }
        if accesses_rdi && !matches!(x86_addr(st, "(%rdi)"), Addr::At(..)) {
            fail(
                "string destination address `(%rdi)` does not resolve to a fixed tracked pointer"
                    .to_owned(),
            );
        }
        return;
    }

    // Stack operations implicitly read or write (%rsp).
    let is_stack_op = x86_suffix_width(m, "push").is_some()
        || x86_suffix_width(m, "pop").is_some()
        || matches!(
            m,
            "push" | "pop" | "pushf" | "pushfq" | "popf" | "popfq" | "leave" | "leaveq"
        );
    if is_stack_op {
        *mem_ops = mem_ops.saturating_add(1);
        if matches!(m, "leave" | "leaveq") && st.sp_offset("%rbp").is_none() {
            fail("leave with an untracked frame pointer".to_owned());
        }
        if st.sp_offset(X86_SP).is_none() {
            fail("stack memory access with an untracked stack pointer".to_owned());
        }
        for op in &ops {
            if x86_is_memory(op) {
                *mem_ops = mem_ops.saturating_add(1);
                if !matches!(x86_addr(st, op), Addr::At(..)) {
                    fail(format!(
                        "memory operand `{op}` does not resolve to a tracked argument, stack or static address plus a constant offset"
                    ));
                }
            }
        }
        return;
    }

    // Control transfers: direct targets are code labels, not data memory accesses.
    if takes_code_target(Arch::X86_64, &insn.mnemonic) {
        if insn.operands.starts_with('*') {
            fail("indirect jump or call has an unverified control target".to_owned());
        }
        return;
    }

    for op in &ops {
        if x86_is_memory(op) {
            *mem_ops = mem_ops.saturating_add(1);
            if !matches!(x86_addr(st, op), Addr::At(..)) {
                fail(format!(
                    "memory operand `{op}` does not resolve to a tracked argument, stack or static address plus a constant offset"
                ));
            }
        }
    }
}

fn a64_check_fixed_insn(
    insn: &Insn,
    st: &State,
    mem_ops: &mut usize,
    _notes: &mut Vec<String>,
    fail: &mut impl FnMut(String),
) {
    let m = base_mnemonic(&insn.mnemonic);
    let ops = split_operands(&insn.operands);

    if matches!(
        branch_kind(Arch::Aarch64, insn),
        Some(BranchKind::IndirectCall | BranchKind::IndirectJump)
    ) {
        fail("indirect jump or call has an unverified control target".to_owned());
        return;
    }
    if matches!(m, "dc" | "ic" | "at" | "tlbi" | "sys" | "sysl") {
        *mem_ops = mem_ops.saturating_add(1);
        // Maintenance operands may select translation contexts, levels or
        // cache lines. Entry pointers are not literal control values.
        let constant = |r: &str| matches!(a64_read(st, r), Some(Val::Const(_)));
        let fixed = match (m, ops.as_slice()) {
            ("ic", ["iallu" | "ialluis"])
            | ("tlbi", ["vmalle1" | "vmalle1is" | "alle2" | "alle3"]) => true,
            ("dc" | "ic" | "at" | "tlbi", [_, reg]) => constant(reg),
            ("sys", fields) | ("sysl", [_, fields @ ..]) => {
                matches!(fields, [op1, crn, crm, op2, rest @ ..]
                    if number(op1).is_some() && number(op2).is_some()
                        && crn.strip_prefix('c').and_then(number).is_some()
                        && crm.strip_prefix('c').and_then(number).is_some()
                        && (rest.is_empty() || matches!(rest, [reg] if constant(reg))))
            }
            _ => false,
        };
        if !fixed {
            fail(format!("unproven system maintenance operand in `{m}`"));
        }
        return;
    }
    if !known_a64(m) {
        fail(format!(
            "unmodeled instruction or implicit address in `{m}`"
        ));
        return;
    }

    if let Some(mem_idx) = ops.iter().position(|op| op.starts_with('[')) {
        *mem_ops = mem_ops.saturating_add(1);
        let mem = ops.get(mem_idx).copied().unwrap_or("");
        let post = ops.get(mem_idx.saturating_add(1)).copied();
        let (addr, _) = a64_addr(st, mem, post);
        if !matches!(addr, Addr::At(..)) {
            fail(format!(
                "memory operand `{mem}` does not resolve to a tracked argument, stack or static address plus a constant offset"
            ));
        }
        return;
    }

    // PC-relative literal loads (e.g. `ldr x8, .LCPI0_0` or `ldr q0, 0x1040`)
    // have no `[` operand and always read a fixed PC-relative address.
    if matches!(m, "ldr" | "ldrsw" | "prfm")
        && matches!(ops.as_slice(), [_, literal] if a64_key(literal).is_none())
    {
        *mem_ops = mem_ops.saturating_add(1);
    } else if matches!(m, "prfm" | "prfum") {
        fail("unproven prefetch address".to_owned());
    }
}

fn known_a64(m: &str) -> bool {
    super::timing::opcodes(crate::policy::TimingProfile::ArmDit)
        .binary_search(&m)
        .is_ok()
        || A64_MODELED_STORES.contains(&m)
        || matches!(
            m,
            "prfm"
                | "prfum"
                | "udiv"
                | "sdiv"
                | "fdiv"
                | "brk"
                | "hlt"
                | "udf"
                | "b"
                | "bl"
                | "cbz"
                | "cbnz"
                | "tbz"
                | "tbnz"
                | "ldrsw"
                | "ldursw"
                | "ldarb"
                | "ldarh"
                | "ldar"
                | "ldaxr"
                | "ldxr"
                | "ldpsw"
                | "ldnp"
        )
        || m.strip_prefix("b.")
            .or_else(|| m.strip_prefix("bc."))
            .is_some_and(|cond| {
                matches!(
                    cond,
                    "eq" | "ne"
                        | "cs"
                        | "hs"
                        | "cc"
                        | "lo"
                        | "mi"
                        | "pl"
                        | "vs"
                        | "vc"
                        | "hi"
                        | "ls"
                        | "ge"
                        | "lt"
                        | "gt"
                        | "le"
                        | "al"
                        | "nv"
                )
            })
}

// ---------------------------------------------------------------- x86-64

fn string_op<'a>(m: &'a str, ops: &[&str]) -> Option<&'a str> {
    if ops.iter().any(|op| op.starts_with("%xmm")) {
        return None;
    }
    match m {
        "movsd" => Some("movs"),
        "cmpsd" => Some("cmps"),
        "stosd" => Some("stos"),
        _ => x86_stem(m, &["stos", "movs", "cmps", "scas", "lods", "ins", "outs"]),
    }
}

/// The register a name belongs to, its width in bytes, and whether it is a
/// high byte (`%ah`).
fn x86_gpr(reg: &str) -> Option<(&'static str, u8, bool)> {
    X86_GPR_GROUPS.iter().find_map(|group| {
        let idx = group.iter().position(|alias| *alias == reg)?;
        let key = *group.first()?;
        let width = match idx {
            0 => 8,
            1 => 4,
            2 => 2,
            _ => 1,
        };
        Some((key, width, idx == 4))
    })
}

fn x86_vector(reg: &str) -> Option<(String, u8)> {
    let idx = x86_vector_index(reg)?;
    let width = if reg.starts_with("%zmm") {
        64
    } else if reg.starts_with("%ymm") {
        32
    } else {
        16
    };
    Some((format!("%v{idx}"), width))
}

fn mask(width: u8) -> u64 {
    match width {
        1 => 0xff,
        2 => 0xffff,
        4 => 0xffff_ffff,
        _ => u64::MAX,
    }
}

/// The value of an immediate or register operand.
fn x86_read(st: &State, operand: &str) -> Option<Val> {
    if operand.starts_with('$') {
        return number(operand).map(|n| Val::Const(n.cast_unsigned()));
    }
    if let Some((key, width, high)) = x86_gpr(operand) {
        let val = st.regs.get(key)?;
        return match (val, width) {
            (_, 8) => Some(val.clone()),
            (Val::Const(c), _) if high => Some(Val::Const((c >> 8) & 0xff)),
            (Val::Const(c), _) => Some(Val::Const(c & mask(width))),
            _ => None,
        };
    }
    let (key, width) = x86_vector(operand)?;
    match st.regs.get(&key) {
        Some(Val::Zeros(n)) if *n >= width => Some(Val::Zeros(width)),
        _ => None,
    }
}

/// Whether `operand` is shown to supply `width` zero bytes.
fn x86_zero(st: &State, operand: &str, width: u64) -> bool {
    match x86_read(st, operand) {
        Some(Val::Const(0)) => true,
        Some(Val::Zeros(n)) => u64::from(n) >= width,
        _ => false,
    }
}

fn x86_write(st: &mut State, reg: &str, val: Option<Val>, log: &mut Vec<LogEntry>) {
    if let Some((key, width, high)) = x86_gpr(reg) {
        let val = match (width, val) {
            (8, val) => val,
            (4, Some(Val::Const(c))) => Some(Val::Const(c & mask(4))),
            (1 | 2, Some(Val::Const(c))) => match st.regs.get(key) {
                Some(Val::Const(old)) => {
                    let shift = if high { 8 } else { 0 };
                    let m = mask(width) << shift;
                    Some(Val::Const((old & !m) | ((c << shift) & m)))
                }
                _ => None,
            },
            _ => None,
        };
        if key == X86_SP {
            st.set_sp(X86_SP, val, log);
        } else if let Some(val) = val {
            st.regs.insert(key.to_owned(), val);
        } else {
            st.regs.remove(key);
        }
    } else if let Some((key, _)) = x86_vector(reg) {
        match val {
            Some(val @ Val::Zeros(_)) => st.regs.insert(key, val),
            _ => st.regs.remove(&key),
        };
    }
}

/// Where a memory operand points.
fn x86_addr(st: &State, operand: &str) -> Addr {
    // Fixed TLS slot with a constant displacement (such as stack canary `%fs:0x28`).
    if let Some(rest) = operand
        .strip_prefix("%fs:")
        .or_else(|| operand.strip_prefix("%gs:"))
    {
        if !rest.contains('(') && number(rest).is_some() {
            return Addr::At(Base::Static, 0);
        }
        return Addr::Unknown;
    }
    let operand = ["%es:", "%ds:", "%ss:", "%cs:"]
        .iter()
        .find_map(|seg| operand.strip_prefix(seg))
        .unwrap_or(operand);
    let parsed = (|| {
        if operand.contains(':') {
            return None;
        }
        let Some(open) = operand.find('(') else {
            // Bare absolute static symbol or constant address without register indexing.
            return (!operand.is_empty()
                && !operand.starts_with('%')
                && !operand.starts_with('$')
                && !operand.contains(','))
            .then_some(Addr::At(Base::Static, 0));
        };
        let disp = operand.get(..open)?;
        let inner = operand.get(open.saturating_add(1)..)?.strip_suffix(')')?;
        if matches!(inner.trim(), "%rip" | "%eip") {
            return Some(Addr::At(Base::Static, 0));
        }
        let disp = if disp.is_empty() { 0 } else { number(disp)? };
        let mut parts = inner.split(',').map(str::trim);
        let base_reg = parts.next()?;
        let (base, mut off) = match st.regs.get(base_reg) {
            Some(Val::Ptr(base, off)) => (*base, off.checked_add(disp)?),
            Some(Val::Sym(_)) => (Base::Static, disp),
            _ => return None,
        };
        if let Some(index) = parts.next().filter(|p| !p.is_empty()) {
            let scale = parts.next().map_or(Some(1), number)?;
            let Some(Val::Const(c)) = x86_read(st, index) else {
                return None;
            };
            off = off.checked_add(c.cast_signed().checked_mul(scale)?)?;
        }
        if parts.next().is_some() {
            return None;
        }
        Some(Addr::At(base, off))
    })();
    parsed.unwrap_or(Addr::Unknown)
}

fn x86_suffix_width(mnemonic: &str, stem: &str) -> Option<u64> {
    match mnemonic.strip_prefix(stem)? {
        "b" => Some(1),
        "w" => Some(2),
        "l" => Some(4),
        "q" => Some(8),
        _ => None,
    }
}

fn x86_reg_width(operand: &str) -> Option<u64> {
    x86_gpr(operand)
        .map(|(_, w, _)| u64::from(w))
        .or_else(|| x86_vector(operand).map(|(_, w)| u64::from(w)))
}

/// Mnemonics whose memory operand is only read.
fn x86_reads_memory_only(mnemonic: &str) -> bool {
    x86_stem(
        mnemonic,
        &[
            "cmp", "test", "bt", "nop", "mul", "div", "idiv", "imul", "push",
        ],
    )
    .is_some()
        || [
            "ucomis", "comis", "vucomis", "vcomis", "ptest", "vptest", "prefetch", "clflush",
            "clwb", "fld", "fild", "fcom", "ficom", "fucom", "ldmxcsr", "vldmxcsr",
        ]
        .iter()
        .any(|p| mnemonic.starts_with(p))
}

fn x86_forget_all(st: &mut State) {
    st.regs.retain(|k, _| k == X86_SP);
}

#[allow(
    clippy::too_many_lines,
    reason = "one arm per instruction family reads best in one place"
)]
fn x86_step(ctx: &Ctx<'_>, at: usize, insn: &Insn, st: &mut State, log: &mut Vec<LogEntry>) {
    let m = base_mnemonic(&insn.mnemonic);
    let repeated = super::x86_repeat(&insn.mnemonic);
    // An AVX-512 mask (`{%k1}`, `{z}`) writes only some lanes.
    let masked = insn.operands.contains('{');
    let ops: Vec<&str> = split_operands(&insn.operands)
        .into_iter()
        .map(|op| op.split(" {").next().unwrap_or(op).trim())
        .collect();

    match m {
        "std" => {
            st.backward = true;
            return;
        }
        "cld" => {
            st.backward = false;
            return;
        }
        _ => {}
    }

    if let Some(acc) = x86_stos_accumulator(m) {
        let width = x86_reg_width(acc).unwrap_or(1);
        let count = match (repeated, st.regs.get("%rcx")) {
            (false, _) => Some(1),
            (true, Some(Val::Const(n))) => Some(*n),
            _ => None,
        };
        let bytes = count.and_then(|n| n.checked_mul(width));
        let addr = if st.backward {
            Addr::Unknown
        } else {
            x86_addr(st, "(%rdi)")
        };
        let zero = x86_zero(st, acc, width);
        st.store(addr, bytes, zero, log);
        let next = match (st.backward, bytes) {
            (false, Some(b)) => offset(st.regs.get("%rdi"), i64::try_from(b).unwrap_or(i64::MAX)),
            _ => None,
        };
        x86_write(st, "%rdi", next, log);
        if repeated {
            x86_write(st, "%rcx", Some(Val::Const(0)), log);
        }
        return;
    }

    // Other string instructions: `movs` and `ins` write at %rdi.
    if let Some(stem) = string_op(m, &ops) {
        if matches!(stem, "movs" | "ins" | "stos") {
            st.store(x86_addr(st, "(%rdi)"), None, false, log);
        }
        for reg in ["%rdi", "%rsi", "%rcx", "%rax"] {
            x86_write(st, reg, None, log);
        }
        return;
    }

    if is_call(Arch::X86_64, insn) {
        let target = callee(Arch::X86_64, insn, st);
        ctx.call(st, target.as_deref(), log);
        for reg in X86_CALLER_SAVED {
            x86_write(st, reg, None, log);
        }
        st.regs.retain(|k, _| !k.starts_with("%v"));
        return;
    }

    let sp = st.sp_offset(X86_SP);
    if let Some(width) = x86_suffix_width(m, "push").or((m == "push").then_some(8)) {
        let zero = ops.first().is_some_and(|src| x86_zero(st, src, width));
        let w = i64::try_from(width).unwrap_or(8);
        let below = sp.and_then(|(b, o)| Some((b, o.checked_sub(w)?)));
        let addr = below.map_or(Addr::Unknown, |(b, o)| Addr::At(b, o));
        st.store(addr, Some(width), zero, log);
        if let Some((b, o)) = below {
            st.regs.insert(X86_SP.to_owned(), Val::Ptr(b, o));
        }
        return;
    }
    if matches!(m, "pushf" | "pushfq") {
        let below = sp.and_then(|(b, o)| Some((b, o.checked_sub(8)?)));
        let addr = below.map_or(Addr::Unknown, |(b, o)| Addr::At(b, o));
        st.store(addr, Some(8), false, log);
        if let Some((b, o)) = below {
            st.regs.insert(X86_SP.to_owned(), Val::Ptr(b, o));
        }
        return;
    }
    let pop = x86_suffix_width(m, "pop")
        .or((m == "pop").then_some(8))
        .or(matches!(m, "popf" | "popfq").then_some(8));
    if let Some(width) = pop {
        if let Some((b, o)) = sp {
            let up = o.checked_add(i64::try_from(width).unwrap_or(8));
            let val = up.map(|o| Val::Ptr(b, o));
            st.set_sp(X86_SP, val, log);
        }
        if let Some(&dst) = ops.first() {
            if x86_is_register(dst) {
                x86_write(st, dst, None, log);
            } else {
                st.store(x86_addr(st, dst), None, false, log);
            }
        }
        return;
    }
    if m == "leave" || m == "leaveq" {
        // `mov %rbp, %rsp` then `pop %rbp`.
        let up = match st.regs.get("%rbp") {
            Some(frame @ Val::Ptr(Base::Frame { .. }, _)) => offset(Some(frame), 8),
            _ => None,
        };
        st.set_sp(X86_SP, up, log);
        x86_write(st, "%rbp", None, log);
        return;
    }
    if m == "enter" || m == "enterq" {
        st.set_sp(X86_SP, None, log);
        x86_write(st, "%rbp", None, log);
        return;
    }

    let plain_mov = x86_stem(m, &["mov", "movnti"]).is_some() || m == "movabsq" || m == "movabs";
    let scalar_mov = matches!(m, "movd" | "vmovd" | "vmovq");
    if (plain_mov || scalar_mov)
        && let [src, dst] = ops.as_slice()
    {
        let width = x86_suffix_width(m, "movnti")
            .or_else(|| x86_suffix_width(m, "mov"))
            .or(match m {
                "movd" | "vmovd" => Some(4),
                "vmovq" => Some(8),
                _ => None,
            })
            .or_else(|| x86_gpr(src).map(|(_, w, _)| u64::from(w)));
        if x86_is_memory(dst) {
            let zero = width.is_some_and(|w| x86_zero(st, src, w));
            st.store(x86_addr(st, dst), width, zero, log);
        } else if x86_gpr(dst).is_some() {
            let val = if x86_is_memory(src) {
                insn.slot_symbol.clone().map(Val::Sym)
            } else {
                match x86_read(st, src) {
                    Some(Val::Zeros(_)) => Some(Val::Const(0)),
                    other => other,
                }
            };
            x86_write(st, dst, val, log);
        } else if x86_vector(dst).is_some() {
            let zero = !x86_is_memory(src) && width.is_some_and(|w| x86_zero(st, src, w));
            let full = m.starts_with('v');
            x86_write(
                st,
                dst,
                zero.then_some(Val::Zeros(if full { 64 } else { 16 })),
                log,
            );
        }
        return;
    }

    let vector_store_width = |m: &str| -> Option<u64> {
        let m = m.strip_prefix('v').unwrap_or(m);
        match m {
            "movss" => Some(4),
            "movsd" | "movlps" | "movlpd" | "movhps" | "movhpd" => Some(8),
            _ => None,
        }
    };
    if X86_VECTOR_MOVES.contains(&m) || vector_store_width(m).is_some() {
        let (Some(&src), Some(&dst)) = (ops.first(), ops.last()) else {
            return;
        };
        if x86_is_memory(dst) {
            let width = vector_store_width(m).or_else(|| x86_reg_width(src));
            let needed = if m.trim_start_matches('v').starts_with("movh") {
                16
            } else {
                width.unwrap_or(u64::MAX)
            };
            let zero = width.is_some() && x86_zero(st, src, needed);
            if zero && masked {
                log.push(LogEntry::note("masked zero store not counted"));
            } else {
                st.store(x86_addr(st, dst), width, zero, log);
            }
        } else if let Some((key, _)) = x86_vector(dst) {
            let src_zero = vector_store_width(m).is_none()
                && !x86_is_memory(src)
                && !masked
                && x86_reg_width(src).is_some_and(|w| x86_zero(st, src, w));
            let val = if !src_zero {
                None
            } else if m.starts_with('v') {
                Some(Val::Zeros(64))
            } else {
                match st.regs.get(&key) {
                    Some(Val::Zeros(n)) => Some(Val::Zeros((*n).max(16))),
                    _ => Some(Val::Zeros(16)),
                }
            };
            x86_write(st, dst, val, log);
        }
        return;
    }

    // Zeroing idioms and arithmetic on registers.
    if let Some(stem) = x86_stem(m, &["xor", "sub", "add", "and", "or", "shl", "sal", "shr"])
        && let [src, dst] = ops.as_slice()
    {
        if x86_is_memory(dst) {
            let width = x86_suffix_width(m, stem);
            let zero = stem == "and" && x86_zero(st, src, 8);
            st.store(
                x86_addr(st, dst),
                if zero { width } else { None },
                zero,
                log,
            );
            return;
        }
        let Some((_, width, _)) = x86_gpr(dst) else {
            return;
        };
        let lhs = x86_read(st, dst);
        let rhs = x86_read(st, src);
        let same = src == dst;
        let result = match (stem, lhs, rhs) {
            ("xor" | "sub", _, _) if same => Some(Val::Const(0)),
            ("xor", Some(Val::Const(x)), Some(Val::Const(y))) => Some(Val::Const(x ^ y)),
            ("or", Some(Val::Const(x)), Some(Val::Const(y))) => Some(Val::Const(x | y)),
            ("and", _, Some(Val::Const(0))) => Some(Val::Const(0)),
            ("and", ptr, Some(Val::Const(y))) if width == 8 => {
                align(at, ptr.as_ref(), y.cast_signed())
            }
            ("and", Some(Val::Const(x)), Some(Val::Const(y))) => Some(Val::Const(x & y)),
            ("add", ptr, Some(Val::Const(y))) => offset(ptr.as_ref(), y.cast_signed()),
            ("add", Some(Val::Const(x)), ptr @ Some(Val::Ptr(..))) => {
                offset(ptr.as_ref(), x.cast_signed())
            }
            ("sub", ptr, Some(Val::Const(y))) => {
                offset(ptr.as_ref(), y.cast_signed().wrapping_neg())
            }
            ("shl" | "sal", Some(Val::Const(x)), Some(Val::Const(y))) if y < 64 => {
                Some(Val::Const(x << y))
            }
            ("shr", Some(Val::Const(x)), Some(Val::Const(y))) if y < 64 => Some(Val::Const(x >> y)),
            _ => None,
        };
        let result = match (width, result) {
            (8, r) | (_, r @ Some(Val::Const(_))) => r,
            _ => None,
        };
        x86_write(st, dst, result, log);
        return;
    }
    if let Some(stem) = x86_stem(m, &["inc", "dec"])
        && let [dst] = ops.as_slice()
        && x86_is_register(dst)
    {
        let by = if stem == "inc" { 1 } else { -1 };
        let val = offset(x86_read(st, dst).as_ref(), by);
        let val = match (x86_gpr(dst), val) {
            (Some((_, 8, _)), v) | (_, v @ Some(Val::Const(_))) => v,
            _ => None,
        };
        x86_write(st, dst, val, log);
        return;
    }
    if X86_XORS.contains(&m) {
        let same = matches!(ops.as_slice(), [a, b] | [a, b, _] if a == b);
        if let Some(&dst) = ops.last()
            && let Some((key, _)) = x86_vector(dst)
        {
            let val = if !same || masked {
                None
            } else if m.starts_with('v') {
                Some(Val::Zeros(64))
            } else {
                match st.regs.get(&key) {
                    Some(Val::Zeros(n)) => Some(Val::Zeros((*n).max(16))),
                    _ => Some(Val::Zeros(16)),
                }
            };
            x86_write(st, dst, val, log);
        }
        return;
    }
    if m.starts_with("lea")
        && let [src, dst] = ops.as_slice()
    {
        let val = match (x86_gpr(dst), x86_addr(st, src)) {
            (Some((_, 8, _)), Addr::At(base, off)) => Some(Val::Ptr(base, off)),
            _ => None,
        };
        x86_write(st, dst, val, log);
        return;
    }
    if m == "vzeroall" {
        for idx in 0..32 {
            st.regs.insert(format!("%v{idx}"), Val::Zeros(64));
        }
        return;
    }
    if m == "vzeroupper" {
        for idx in 0..32 {
            let key = format!("%v{idx}");
            if let Some(Val::Zeros(n)) = st.regs.get(&key)
                && *n >= 16
            {
                st.regs.insert(key, Val::Zeros(64));
            }
        }
        return;
    }

    // An instruction the model does not know may write memory or registers
    // it does not name (`maskmovdqu` stores through %rdi, `rdpkru` writes
    // %eax and %edx).
    if !super::known_x86(m) {
        st.drop_all(
            log,
            &format!("unmodeled instruction `{m}` may write memory"),
        );
        x86_forget_all(st);
        return;
    }

    // Anything else: a memory destination is a store not shown to be zero,
    // and a register destination is forgotten.
    let rmw = ["xchg", "cmpxchg", "xadd"]
        .iter()
        .any(|stem| m.starts_with(stem));
    if !x86_reads_memory_only(m) {
        let written = if rmw {
            ops.iter().find(|op| x86_is_memory(op))
        } else {
            ops.last().filter(|op| x86_is_memory(op))
        };
        if let Some(dst) = written {
            st.store(x86_addr(st, dst), None, false, log);
        }
    }
    let stem_in = |list: &[&str]| {
        list.iter()
            .any(|stem| m == *stem || x86_suffix_width(m, stem).is_some())
    };
    if rmw
        && ops
            .iter()
            .any(|op| x86_gpr(op).is_some_and(|(k, _, _)| k == X86_SP))
    {
        st.set_sp(X86_SP, None, log);
    }
    let one_operand_multiply = m.starts_with("imul") && ops.len() == 1;
    if repeated || one_operand_multiply || stem_in(X86_IMPLICIT_WRITERS) {
        x86_forget_all(st);
        return;
    }
    if stem_in(X86_NON_WRITERS) {
        return;
    }
    if let Some(&dst) = ops.last()
        && (x86_is_register(dst) || x86_vector(dst).is_some())
    {
        x86_write(st, dst, None, log);
    }
}

// ---------------------------------------------------------------- AArch64

fn is_a64_static_reloc(text: &str) -> bool {
    let text = text.trim();
    text.starts_with(":lo12:")
        || text.starts_with(":got_lo12:")
        || text.starts_with(":got:")
        || text.contains(":lo12:")
        || text.contains(":got_lo12:")
        || text.ends_with("@pageoff")
        || text.ends_with("@gotpageoff")
        || text.ends_with("@page")
        || text.ends_with("@gotpage")
}

/// `g<n>` for `x<n>`/`w<n>`, `sp` for the stack pointer, `v<n>` for every
/// view of vector register `n`.
fn a64_key(reg: &str) -> Option<String> {
    let base = reg.split('.').next()?.trim();
    if matches!(base, "sp" | "wsp") {
        return Some(A64_SP.to_owned());
    }
    super::aarch64_key(base)
}

fn a64_width(reg: &str) -> Option<u64> {
    let base = reg.split('.').next()?.trim();
    if matches!(base, "xzr" | "sp") {
        return Some(8);
    }
    if matches!(base, "wzr" | "wsp") {
        return Some(4);
    }
    let (prefix, digits) = base.split_at_checked(1)?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match prefix {
        "x" | "d" => Some(8),
        "w" | "s" => Some(4),
        "q" => Some(16),
        "h" => Some(2),
        "b" => Some(1),
        _ => None,
    }
}

fn a64_read(st: &State, operand: &str) -> Option<Val> {
    let operand = operand.trim();
    if operand.starts_with('#') {
        return number(operand).map(|n| Val::Const(n.cast_unsigned()));
    }
    if matches!(operand, "xzr" | "wzr") {
        return Some(Val::Const(0));
    }
    let key = a64_key(operand)?;
    let val = st.regs.get(&key)?;
    if key.starts_with('v') {
        return matches!(val, Val::Zeros(_)).then_some(Val::Zeros(16));
    }
    match (a64_width(operand), val) {
        (Some(4), Val::Const(c)) => Some(Val::Const(c & mask(4))),
        (Some(4), _) => None,
        _ => Some(val.clone()),
    }
}

fn a64_zero(st: &State, operand: &str) -> bool {
    matches!(a64_read(st, operand), Some(Val::Const(0) | Val::Zeros(_)))
}

fn a64_write(st: &mut State, reg: &str, val: Option<Val>, log: &mut Vec<LogEntry>) {
    let Some(key) = a64_key(reg) else {
        return;
    };
    let val = if key.starts_with('v') {
        val.filter(|v| matches!(v, Val::Zeros(_)))
    } else if a64_width(reg) == Some(4) {
        match val {
            Some(Val::Const(c)) => Some(Val::Const(c & mask(4))),
            _ => None,
        }
    } else {
        val.filter(|v| !matches!(v, Val::Zeros(_)))
    };
    if key == A64_SP {
        st.set_sp(A64_SP, val, log);
    } else if let Some(val) = val {
        st.regs.insert(key, val);
    } else {
        st.regs.remove(&key);
    }
}

/// The address of a bracketed operand, and the new value of its base
/// register when the instruction writes the base back.
fn a64_addr(st: &State, mem: &str, post: Option<&str>) -> (Addr, Option<(String, Option<Val>)>) {
    let pre = mem.ends_with('!');
    let inner = mem
        .trim_end_matches('!')
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
    let Some(base_reg) = parts.first().copied() else {
        return (Addr::Unknown, None);
    };
    let base_val = match a64_read(st, base_reg) {
        Some(Val::Sym(_)) => Some(Val::Ptr(Base::Static, 0)),
        other => other,
    };
    let index = match parts.get(1..).unwrap_or_default() {
        [] => Some(0),
        [imm] if imm.starts_with('#') => number(imm),
        [reloc]
            if is_a64_static_reloc(reloc)
                && matches!(base_val, Some(Val::Ptr(Base::Static, _))) =>
        {
            Some(0)
        }
        [reg, rest @ ..] => {
            let shift = match rest {
                [] => Some(0),
                [ext] => {
                    let mut words = ext.split_whitespace();
                    let kind = words.next().unwrap_or("");
                    let amount = words.next().map_or(Some(0), number);
                    matches!(kind, "lsl" | "uxtw" | "sxtw" | "sxtx" | "uxtx")
                        .then_some(amount)
                        .flatten()
                }
                _ => None,
            };
            let kind = rest
                .first()
                .and_then(|ext| ext.split_whitespace().next())
                .unwrap_or("lsl");
            match (a64_read(st, reg), shift) {
                (Some(Val::Const(c)), Some(s)) if (0..8).contains(&s) => {
                    // `sxtw` and `uxtw` take only the low 32 bits of the index.
                    let low = u32::try_from(c & mask(4)).unwrap_or(0);
                    let index = match kind {
                        "sxtw" => i64::from(low.cast_signed()),
                        "uxtw" => i64::from(low),
                        _ => c.cast_signed(),
                    };
                    index.checked_mul(1_i64 << s)
                }
                _ => None,
            }
        }
    };
    let post_by = post.map(|p| {
        if p.starts_with('#') {
            number(p)
        } else {
            match a64_read(st, p) {
                Some(Val::Const(c)) => Some(c.cast_signed()),
                _ => None,
            }
        }
    });
    let addr = match (&base_val, index, post_by) {
        (Some(Val::Ptr(b, o)), Some(i), None) => o.checked_add(i).map(|o| Addr::At(*b, o)),
        (Some(Val::Ptr(b, o)), Some(0), Some(_)) => Some(Addr::At(*b, *o)),
        _ => None,
    }
    .unwrap_or(Addr::Unknown);
    let writeback = match post_by {
        Some(by) => Some(by.and_then(|by| offset(base_val.as_ref(), by))),
        None if pre => Some(index.and_then(|i| offset(base_val.as_ref(), i))),
        None => None,
    };
    (addr, writeback.map(|val| (base_reg.to_owned(), val)))
}

const A64_MODELED_STORES: &[&str] = &[
    "str", "strb", "strh", "stur", "sturb", "sturh", "stp", "stnp", "stlr", "stlrb", "stlrh",
    "stlur", "stlurb", "stlurh",
];

const A64_ATOMICS: &[&str] = &[
    "swp", "cas", "ldadd", "ldclr", "ldeor", "ldset", "ldsmax", "ldsmin", "ldumax", "ldumin",
    "stadd", "stclr", "steor", "stset", "stsmax", "stsmin", "stumax", "stumin",
];

#[allow(
    clippy::too_many_lines,
    reason = "one arm per instruction family reads best in one place"
)]
fn a64_step(ctx: &Ctx<'_>, at: usize, insn: &Insn, st: &mut State, log: &mut Vec<LogEntry>) {
    let m = base_mnemonic(&insn.mnemonic);
    let ops = split_operands(&insn.operands);
    let mem_at = ops.iter().position(|op| op.starts_with('['));

    if let Some(mem_idx) = mem_at
        && A64_MODELED_STORES.contains(&m)
        && !insn.operands.contains('{')
    {
        let sources = ops.get(..mem_idx).unwrap_or_default();
        let post = ops.get(mem_idx.saturating_add(1)).copied();
        let mem = ops.get(mem_idx).copied().unwrap_or("");
        let (addr, writeback) = a64_addr(st, mem, post);
        let fixed = match m {
            "strb" | "sturb" | "stlrb" | "stlurb" => Some(1),
            "strh" | "sturh" | "stlrh" | "stlurh" => Some(2),
            _ => None,
        };
        let mut next = 0_i64;
        for src in sources {
            let width = fixed.or_else(|| a64_width(src));
            let zero = a64_zero(st, src);
            let place = match (&addr, width) {
                (Addr::At(b, o), Some(_)) => o.checked_add(next).map(|o| Addr::At(*b, o)),
                _ => None,
            }
            .unwrap_or(Addr::Unknown);
            st.store(place, width, zero, log);
            next = next.saturating_add(width.and_then(|w| i64::try_from(w).ok()).unwrap_or(0));
        }
        if let Some((reg, val)) = writeback {
            a64_write(st, &reg, val, log);
        }
        return;
    }

    if m == "dc" && ops.first().copied() == Some("zva") {
        log.push(LogEntry::note(
            "`dc zva` not counted: the block size is not shown",
        ));
        return;
    }

    if is_call(Arch::Aarch64, insn) {
        let target = callee(Arch::Aarch64, insn, st);
        ctx.call(st, target.as_deref(), log);
        st.regs.retain(|k, _| {
            k == A64_SP
                || k.strip_prefix('g')
                    .and_then(|n| n.parse::<u8>().ok())
                    .is_some_and(|n| (19..=28).contains(&n))
        });
        return;
    }

    if super::AARCH64_NON_WRITERS.contains(&m) {
        return;
    }

    // Other stores and atomics write memory with values not shown to be zero.
    let other_store = m.starts_with("st") || A64_ATOMICS.iter().any(|p| m.starts_with(p));
    if other_store && let Some(mem_idx) = mem_at {
        let mem = ops.get(mem_idx).copied().unwrap_or("");
        let post = ops.get(mem_idx.saturating_add(1)).copied();
        let (addr, writeback) = a64_addr(st, mem, post);
        st.store(addr, None, false, log);
        st.regs.retain(|k, _| k == A64_SP);
        if let Some((reg, val)) = writeback {
            a64_write(st, &reg, val, log);
        }
        return;
    }

    // An instruction the model does not know may write memory or registers
    // it does not name (FEAT_MOPS `setp` stores x1's value, `ld64b` writes
    // eight registers).
    if !known_a64(m) {
        st.drop_all(
            log,
            &format!("unmodeled instruction `{m}` may write memory"),
        );
        st.regs.retain(|k, _| k == A64_SP);
        return;
    }

    let Some(&dst) = ops.first() else {
        st.regs.retain(|k, _| k == A64_SP);
        return;
    };
    if a64_key(dst).is_none() && !matches!(dst, "xzr" | "wzr") {
        st.regs.retain(|k, _| k == A64_SP);
        return;
    }
    let lane = dst.contains('[');
    let second = ops.get(1).copied();
    let third = ops.get(2).copied();
    let lsl12 = ops.get(3).is_some_and(|s| s.replace(' ', "") == "lsl#12");
    let plain = ops.len() == 3 || (ops.len() == 4 && lsl12);
    let val = match m {
        _ if lane => None,
        "adrp" | "adr" => Some(Val::Ptr(Base::Static, 0)),
        "mov" | "movz" if ops.len() == 2 => second.and_then(|s| a64_read(st, s)),
        "movz" if ops.len() == 3 => match (second.and_then(number), third) {
            (Some(n), Some(shift)) => shift
                .trim()
                .strip_prefix("lsl")
                .and_then(number)
                .filter(|s| (0..64).contains(s))
                .map(|s| Val::Const(n.cast_unsigned() << s)),
            _ => None,
        },
        // `msl` shifts ones in.
        "movi" if third.is_some_and(|shift| shift.starts_with("msl")) => None,
        "movi" | "dup" | "fmov" => second
            .filter(|s| a64_zero(st, s) || s.strip_prefix('#').is_some_and(is_zero_number))
            .map(|_| Val::Zeros(16)),
        "eor" | "sub" | "subs" if ops.len() == 3 && second == third => {
            if dst.starts_with('v') {
                Some(Val::Zeros(16))
            } else {
                Some(Val::Const(0))
            }
        }
        "orr" if ops.len() == 3 && matches!(second, Some("xzr" | "wzr")) => {
            third.and_then(|s| a64_read(st, s))
        }
        "add" | "adds" | "sub" | "subs" if plain => {
            let base_val = second.and_then(|s| a64_read(st, s));
            if m == "add"
                && third.is_some_and(is_a64_static_reloc)
                && matches!(base_val, Some(Val::Ptr(Base::Static, _)))
            {
                base_val
            } else {
                let by = third.and_then(|s| match a64_read(st, s) {
                    Some(Val::Const(c)) => Some(c.cast_signed()),
                    _ => None,
                });
                let by = by.and_then(|b| if lsl12 { b.checked_mul(4096) } else { Some(b) });
                let by = if m.starts_with("sub") {
                    by.and_then(i64::checked_neg)
                } else {
                    by
                };
                by.and_then(|b| offset(base_val.as_ref(), b))
            }
        }
        "and" if ops.len() == 3 => {
            match (second.and_then(|s| a64_read(st, s)), third.and_then(number)) {
                (val, Some(mask)) if a64_width(dst) == Some(8) || dst == "sp" => {
                    align(at, val.as_ref(), mask)
                }
                (Some(Val::Const(c)), Some(mask)) => Some(Val::Const(c & mask.cast_unsigned())),
                _ => None,
            }
        }
        _ => insn.slot_symbol.clone().map(Val::Sym),
    };
    let val = if dst.starts_with('v') && m == "mov" && !lane {
        second.filter(|s| a64_zero(st, s)).map(|_| Val::Zeros(16))
    } else {
        val
    };
    if !matches!(dst, "xzr" | "wzr") {
        a64_write(st, dst, val, log);
    }
    if matches!(m, "ldp" | "ldnp" | "ldxp" | "ldaxp" | "ldpsw")
        && let Some(second) = second
    {
        a64_write(st, second, None, log);
    }
    if let Some(mem_idx) = mem_at {
        let mem = ops.get(mem_idx).copied().unwrap_or("");
        let post = ops.get(mem_idx.saturating_add(1)).copied();
        if let (_, Some((reg, val))) = a64_addr(st, mem, post) {
            a64_write(st, &reg, val, log);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Spans, number};

    #[test]
    fn spans_union_subtract_and_intersect() {
        let mut s = Spans::default();
        s.add(0, 8);
        s.add(0, 8);
        assert_eq!(s.bytes(), 8);
        s.add(8, 16);
        assert_eq!(s.0, [(0, 16)]);
        s.add(24, 32);
        assert_eq!(s.bytes(), 24);
        assert!(s.remove(4, 26));
        assert_eq!(s.0, [(0, 4), (26, 32)]);
        assert!(!s.remove(10, 20));
        let mut t = Spans::default();
        t.add(2, 30);
        assert_eq!(s.intersect(&t).0, [(2, 4), (26, 30)]);
        assert_eq!(s.missing_in(0, 32), [(4, 26)]);
    }

    #[test]
    fn intersect_matches_the_pairwise_definition() {
        let mut seed = 0x9e37_79b9_u64;
        let mut next = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            i64::try_from(seed % n).unwrap_or(0)
        };
        for _ in 0..2000 {
            let (mut s, mut t) = (Spans::default(), Spans::default());
            for _ in 0..next(8) {
                let lo = next(64) - 16;
                s.add(lo, lo + next(12));
            }
            for _ in 0..next(8) {
                let lo = next(64) - 16;
                t.add(lo, lo + next(12));
            }
            let mut pairwise = Vec::new();
            for &(a, b) in &s.0 {
                for &(c, d) in &t.0 {
                    if a.max(c) < b.min(d) {
                        pairwise.push((a.max(c), b.min(d)));
                    }
                }
            }
            pairwise.sort_unstable();
            assert_eq!(s.intersect(&t).0, pairwise, "{s:?} {t:?}");
        }
    }

    #[test]
    fn numbers() {
        assert_eq!(number("$-0x20"), Some(-32));
        assert_eq!(number("#16"), Some(16));
        assert_eq!(number("-32"), Some(-32));
        assert_eq!(number("$0xffffffffffffffe0"), Some(-32));
        assert_eq!(number("foo"), None);
    }
}
