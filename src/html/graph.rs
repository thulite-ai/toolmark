//! One row per basic block. Fallthrough edges run down the spine, explicit
//! targets use side lanes, and exits terminate on the right.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use super::{count, escape};
use crate::model::{Arch, Body, Insn};
use crate::rules::flow::{Control, control};

const WIDTH: usize = 500;
const ROW_STEP: usize = 92;
const TOP_CENTER: usize = 48;
const BLOCK_LEFT: usize = 96;

fn leaders(arch: Arch, body: &Body) -> Vec<usize> {
    let n = body.insns.len();
    let mut starts = BTreeSet::from([0, n]);
    starts.extend(&body.parts);
    for (i, insn) in body.insns.iter().enumerate() {
        let transfer = control(arch, insn);
        if let Control::Jump(t) | Control::Branch(t) = transfer
            && t < n
        {
            starts.insert(t);
        }
        if !matches!(transfer, Control::Fall) {
            starts.insert(i.saturating_add(1));
        }
    }
    starts.into_iter().collect()
}

/// The lane left of the blocks where a jump from `row` runs.
const fn lane(row: usize) -> usize {
    (row % 7).saturating_mul(10).saturating_add(14)
}

/// The row inside the function that a block's last instruction jumps to.
fn jump_row(starts: &[usize], ctl: Control) -> Option<usize> {
    let (Control::Jump(t) | Control::Branch(t)) = ctl else {
        return None;
    };
    let row = starts.binary_search(&t).ok()?;
    // The last entry is the end of the function, where no block starts.
    (row.saturating_add(1) < starts.len()).then_some(row)
}

const fn center(row: usize) -> usize {
    row.saturating_mul(ROW_STEP).saturating_add(TOP_CENTER)
}

fn is_noise_insn(insn: &Insn) -> bool {
    let op = insn.mnemonic.rsplit(' ').next().unwrap_or(&insn.mnemonic);
    matches!(
        op,
        "endbr64"
            | "endbr32"
            | "nop"
            | "nopl"
            | "nopw"
            | "nopq"
            | "fnop"
            | "bti"
            | "paciasp"
            | "autiasp"
            | "hint"
            | "c.nop"
            | "ret"
            | "retq"
            | "retl"
            | "retw"
            | "retaa"
            | "retab"
            | "push"
            | "pushq"
            | "pop"
            | "popq"
            | "leave"
            | "leaveq"
    )
}

fn is_meaningful_insn(arch: Arch, insn: &Insn) -> bool {
    let op = insn.mnemonic.rsplit(' ').next().unwrap_or(&insn.mnemonic);
    if is_noise_insn(insn) {
        return false;
    }
    // Prefer memory accesses, divisions, branches, calls, or shifts/ALU over bare register moves.
    let has_mem = insn.operands.contains('(') || insn.operands.contains('[');
    let is_branch_or_call = !matches!(control(arch, insn), Control::Fall)
        || crate::rules::is_call(arch, insn)
        || op.contains("div")
        || op.contains("rem");
    has_mem || is_branch_or_call
}

fn pick_block_label<'a>(
    arch: Arch,
    body: &'a Body,
    start: usize,
    end: usize,
    failing: &BTreeMap<usize, Vec<(&'static str, String)>>,
) -> Option<(usize, &'a Insn)> {
    // 1. First offending instruction inside this basic block.
    for idx in start..end {
        if failing.contains_key(&idx)
            && let Some(insn) = body.insns.get(idx)
        {
            return Some((idx, insn));
        }
    }
    // 2. First meaningful store/load/div/call/branch inside this basic block.
    for idx in start..end {
        if let Some(insn) = body.insns.get(idx)
            && is_meaningful_insn(arch, insn)
        {
            return Some((idx, insn));
        }
    }
    // 3. First non-noise instruction in the block.
    for idx in start..end {
        if let Some(insn) = body.insns.get(idx)
            && !is_noise_insn(insn)
        {
            return Some((idx, insn));
        }
    }
    // 4. Fallback to the first instruction in the block.
    body.insns.get(start).map(|insn| (start, insn))
}

#[allow(
    clippy::too_many_lines,
    reason = "SVG basic-block layout and edge routing read best in one pass"
)]
pub(super) fn render(
    out: &mut String,
    id: usize,
    arch: Arch,
    body: &Body,
    failing: &BTreeMap<usize, Vec<(&'static str, String)>>,
) {
    let starts = leaders(arch, body);
    let block_count = starts.len().saturating_sub(1);
    let falls_off_end = starts.windows(2).last().is_some_and(|pair| {
        let &[_, end] = pair else { return false };
        end == body.insns.len()
            && body.insns.get(end.saturating_sub(1)).is_some_and(|last| {
                matches!(
                    control(arch, last),
                    Control::Fall | Control::Branch(_) | Control::Leave { conditional: true }
                )
            })
    });
    let last_bottom = if block_count == 0 {
        TOP_CENTER
    } else {
        center(block_count.saturating_sub(1)).saturating_add(30)
    };
    let height = if falls_off_end {
        last_bottom.saturating_add(76)
    } else {
        last_bottom.saturating_add(28)
    };
    // Without a jump there is nothing left of the blocks, so that part is cut.
    let left = starts
        .windows(2)
        .enumerate()
        .filter_map(|(row, pair)| {
            let last = body.insns.get(pair.last()?.checked_sub(1)?)?;
            jump_row(&starts, control(arch, last)).map(|_| lane(row))
        })
        .min()
        .unwrap_or(BLOCK_LEFT)
        .saturating_sub(10);
    let width = WIDTH.saturating_sub(left);
    let _ = write!(
        out,
        r##"<svg class="cfg" xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="{left} 0 {width} {height}" role="group" aria-label="Control flow graph"><defs><marker id="arrow{id}" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto"><path fill="#7c7c8a" d="M0 0L6 3L0 6Z"/></marker></defs>"##
    );
    for (row, pair) in starts.windows(2).enumerate() {
        let &[start, end] = pair else { continue };
        let Some(last) = body.insns.get(end.saturating_sub(1)) else {
            continue;
        };
        let (focus_idx, lead) =
            pick_block_label(arch, body, start, end, failing).unwrap_or((start, last));
        let fail_rules: Vec<&str> = (start..end)
            .filter_map(|i| failing.get(&i))
            .flatten()
            .map(|(rule, _)| *rule)
            .collect();
        let is_fail = !fail_rules.is_empty();
        let y = center(row);
        let ctl = control(arch, last);
        let lead_text = lead.text();
        let clipped: String = if lead_text.chars().count() > 26 {
            let mut s: String = lead_text.chars().take(25).collect();
            s.push('…');
            s
        } else {
            lead_text.clone()
        };
        let label = escape(&clipped);
        let title = if is_fail {
            let mut unique = fail_rules;
            unique.sort_unstable();
            unique.dedup();
            format!("B{row} · FAIL ({}) · {}", unique.join(", "), lead_text)
        } else if start.saturating_add(1) < end && lead_text != last.text() {
            format!("B{row} · {} … {}", lead_text, last.text())
        } else {
            format!("B{row} · {lead_text}")
        };
        let fail_attr = if is_fail { r#" data-fail="1""# } else { "" };
        let badge = if is_fail { " · FAIL" } else { "" };
        let _ = write!(
            out,
            r##"<a href="#s{id}i{focus_idx}" class="block"{fail_attr}><title>{}</title><rect x="{BLOCK_LEFT}" y="{}" width="232" height="60" rx="8"/><text class="blk-hdr" x="108" y="{}">B{row} · {}{badge}</text><text class="blk-op" x="108" y="{}">{label}</text></a>"##,
            escape(&title),
            y.saturating_sub(30),
            y.saturating_sub(6),
            count(end.saturating_sub(start), "op"),
            y.saturating_add(16)
        );
        let mut exit = match ctl {
            Control::Return => Some("Return"),
            Control::Stop => Some("Trap"),
            Control::Leave { conditional: true } => Some("Taken exit"),
            Control::Leave { .. } => Some("Exit"),
            _ => None,
        };
        if let Some(to) = jump_row(&starts, ctl) {
            let kind = if matches!(ctl, Control::Branch(_)) {
                "conditional"
            } else {
                "jump"
            };
            let _ = write!(
                out,
                r#"<path class="edge {kind}" d="M{BLOCK_LEFT} {} H{} V{} H94" marker-end="url(#arrow{id})"><title>B{row} → B{to} · {kind}</title></path>"#,
                y.saturating_add(12),
                lane(row),
                center(to).saturating_sub(12)
            );
        } else if matches!(ctl, Control::Jump(_) | Control::Branch(_)) {
            exit = Some("Outside");
        }
        // The part of the function that follows is placed somewhere else.
        let gap = body.parts.contains(&end);
        if gap && matches!(ctl, Control::Fall | Control::Branch(_)) {
            let ends = crate::rules::is_call(arch, last);
            exit = exit.or(Some(if ends { "No return" } else { "Falls off" }));
        }
        if let Some(exit_label) = exit {
            let _ = write!(
                out,
                r#"<path class="edge exit-edge" d="M328 {y} H359" marker-end="url(#arrow{id})"/><g class="exit"><rect x="362" y="{}" width="118" height="32" rx="16"/><text x="374" y="{}">{exit_label}</text></g>"#,
                y.saturating_sub(16),
                y.saturating_add(4)
            );
        }
        if !gap
            && matches!(
                ctl,
                Control::Fall | Control::Branch(_) | Control::Leave { conditional: true }
            )
        {
            let _ = write!(
                out,
                r#"<path class="edge fallthrough" d="M212 {} v30" marker-end="url(#arrow{id})"/>"#,
                y.saturating_add(30)
            );
            if end == body.insns.len() {
                let _ = write!(
                    out,
                    r#"<text class="exit-fall" x="158" y="{}">Falls off end</text>"#,
                    y.saturating_add(82)
                );
            }
        }
    }
    out.push_str("</svg>");
}
