//! Index the check's recorded byte stores for the offline instruction listing.
//! Evidence and verdicts stay unchanged. Ambiguous listing keys get no link.
use super::{Arch, BTreeMap, SymbolReport};
use crate::rules::flow::{Control, control};
use std::fmt::Write as _;

fn interval<'a>(event: &'a str, target: &str) -> Option<(&'a str, i64, i64, bool)> {
    let (key, region, zero) = if let Some((key, region)) = event.rsplit_once(": zero store to ") {
        (key, region, true)
    } else {
        let (key, tail) = event.rsplit_once(": store not shown to be zero overwrites ")?;
        (
            key,
            tail.strip_suffix(": those bytes and any that may alias them are no longer counted")?,
            false,
        )
    };
    let (lo, hi) = region
        .strip_prefix(target)?
        .strip_prefix('[')?
        .strip_suffix(')')?
        .split_once("..")?;
    let (lo, hi) = (lo.parse().ok()?, hi.parse().ok()?);
    (lo < hi).then_some((key, lo, hi, zero))
}

pub(super) fn index(sym: &SymbolReport, arch: Arch, observed: &[String], target: &str) -> String {
    let mut ids = BTreeMap::new();
    let mut linear = true;
    for (i, insn) in sym.body.insns.iter().enumerate() {
        linear &= matches!(control(arch, insn), Control::Fall | Control::Return);
        let key = format!("{}: {}", insn.at, insn.text());
        ids.entry(key).and_modify(|v| *v = None).or_insert(Some(i));
    }
    let mut result = String::new();
    for event in observed {
        if let Some((key, lo, hi, zero)) = interval(event, target)
            && let Some(Some(i)) = ids.get(key)
        {
            let _ = write!(result, "{i}:{lo}:{hi}:{},", u8::from(zero));
        }
    }
    format!(
        r#"data-linear="{}" data-writes="{result}""#,
        u8::from(linear)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matches_exact_targets_and_signed_half_open_intervals() {
        let text = "source:5: stp: zero store to stack[-16..0)";
        assert_eq!(
            interval(text, "stack"),
            Some(("source:5: stp", -16, 0, true))
        );
        assert_eq!(interval(text, "arg0"), None);
        assert_eq!(interval("src: zero store to arg01[1..4)", "arg0"), None);
        assert_eq!(interval("src: zero store to arg0[4..1)", "arg0"), None);
        assert_eq!(interval("src: zero store to arg0[1..2)<tag>", "arg0"), None);
    }
}
