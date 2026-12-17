//! One row per basic block. Fallthrough edges run down the spine, explicit
//! targets use side lanes, and exits terminate on the right.
use std::collections::BTreeSet;
use std::fmt::Write as _;

use super::escape;
use crate::model::{Arch, Body};
use crate::rules::flow::{Control, control};

fn leaders(arch: Arch, body: &Body) -> Vec<usize> {
    let n = body.insns.len();
    let mut starts = BTreeSet::from([0, n]);
    for (i, insn) in body.insns.iter().enumerate() {
        let transfer = control(arch, insn);
        if let Control::Jump(t) | Control::Branch(t) = transfer
            && t < n
        {
            starts.insert(t);
        }
        if !matches!(transfer, Control::Fall) {
            starts.insert(i + 1);
        }
    }
    starts.into_iter().collect()
}

fn center(row: usize) -> usize {
    row * 108 + 52
}

pub(super) fn render(out: &mut String, id: usize, arch: Arch, body: &Body) {
    let starts = leaders(arch, body);
    let height = center(starts.len().saturating_sub(1));
    let _ = write!(
        out,
        r##"<svg class="cfg" xmlns="http://www.w3.org/2000/svg" width="460" height="{height}" viewBox="0 0 460 {height}" role="group" aria-label="Control flow graph"><defs><marker id="arrow{id}" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto"><path fill="#89a4c6" d="M0 0L6 3L0 6Z"/></marker></defs>"##
    );
    for (row, pair) in starts.windows(2).enumerate() {
        let &[start, end] = pair else { continue };
        let Some(last) = body.insns.get(end.saturating_sub(1)) else {
            continue;
        };
        let y = center(row);
        let ctl = control(arch, last);
        let label = escape(&last.text().chars().take(25).collect::<String>());
        let _ = write!(
            out,
            r##"<a href="#s{id}i{start}" class="block"><title>{}</title><rect x="92" y="{}" width="218" height="64" rx="8"/><text x="104" y="{}">B{row} · {} op(s)</text><text x="104" y="{}">{label}</text></a>"##,
            escape(&last.text()),
            y - 32,
            y - 7,
            end - start,
            y + 16
        );
        let mut exit = match ctl {
            Control::Return => Some("Return"),
            Control::Stop => Some("Trap"),
            Control::Leave { conditional: true } => Some("Taken exit"),
            Control::Leave { .. } => Some("Exit"),
            _ => None,
        };
        if let Control::Jump(t) | Control::Branch(t) = ctl {
            if let Ok(to) = starts.binary_search(&t)
                && t < body.insns.len()
            {
                let lane = 14 + row % 6 * 10;
                let ty = center(to);
                let kind = if matches!(ctl, Control::Branch(_)) {
                    "conditional"
                } else {
                    "jump"
                };
                let _ = write!(
                    out,
                    r#"<path class="edge {kind}" d="M92 {} H{lane} V{} H90" marker-end="url(#arrow{id})"><title>B{row} → B{to} · {kind}</title></path>"#,
                    y + 13,
                    ty - 13
                );
            } else {
                exit = Some("Outside");
            }
        }
        if let Some(label) = exit {
            let _ = write!(
                out,
                r#"<path class="edge exit-edge" d="M310 {y} H345" marker-end="url(#arrow{id})"/><g class="exit"><rect x="348" y="{}" width="103" height="34" rx="16"/><text x="358" y="{}">{label}</text></g>"#,
                y - 17,
                y + 4
            );
        }
        if matches!(
            ctl,
            Control::Fall | Control::Branch(_) | Control::Leave { conditional: true }
        ) {
            let _ = write!(
                out,
                r#"<path class="edge fallthrough" d="M201 {} v42" marker-end="url(#arrow{id})"/>"#,
                y + 32
            );
            if end == body.insns.len() {
                let _ = write!(
                    out,
                    r#"<text class="exit" x="152" y="{}">Falls off end</text>"#,
                    y + 91
                );
            }
        }
    }
    out.push_str("</svg>");
}
