//! Functions that a compiler takes apart, told by their names.
//!
//! GCC and LLVM move code that rarely runs out of the function it was written
//! in, put code that several functions share in one place, and make changed
//! copies. Each gets the name of the function and a suffix.

/// How a function belongs to the one its name starts with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tie {
    /// `f.cold`: a piece of `f` that the rest of `f` jumps to.
    Part,
    /// `f.part.0`: a piece of `f` that became a function `f` calls.
    Callee,
    /// `f.constprop.0`: a changed copy of `f`.
    Copy,
}

/// Every function that `name` says it was made from, the nearest last:
/// `f.isra.0.cold` is a part of `f.isra.0`, which is a copy of `f`.
pub(crate) fn origins(name: &str) -> impl Iterator<Item = (&str, Tie)> {
    name.char_indices()
        .filter(|&(at, c)| c == '.' && at > 0)
        .filter_map(|(at, _)| {
            let (origin, suffix) = name.split_at_checked(at)?;
            let tie = match suffix.split('.').nth(1)? {
                "cold" | "__part" | "eh" => Tie::Part,
                "part" | "extracted" => Tie::Callee,
                "constprop" | "isra" | "specialized" | "clone" | "simdclone" => Tie::Copy,
                _ => return None,
            };
            Some((origin, tie))
        })
}

/// How `name` belongs to `function`, if it does.
pub(crate) fn tie(function: &str, name: &str) -> Option<Tie> {
    origins(name).find_map(|(origin, tie)| (origin == function).then_some(tie))
}

/// Whether `name` is code that LLVM took out of several functions because they
/// all hold it. Each of them calls it.
pub(crate) fn shared(name: &str) -> bool {
    let plain = name.strip_prefix('_').unwrap_or(name);
    plain.starts_with("OUTLINED_FUNCTION_")
}

#[cfg(test)]
mod tests {
    use super::{Tie, origins, shared, tie};

    #[test]
    fn a_suffix_says_what_the_compiler_did() {
        assert_eq!(tie("f", "f.cold"), Some(Tie::Part));
        assert_eq!(tie("f", "f.cold.1"), Some(Tie::Part));
        assert_eq!(tie("f", "f.eh"), Some(Tie::Part));
        assert_eq!(tie("_f", "_f.__part.12"), Some(Tie::Part));
        assert_eq!(tie("f", "f.part.0"), Some(Tie::Callee));
        assert_eq!(tie("f", "f.constprop.0"), Some(Tie::Copy));
        // A part of a copy is not a part of the function itself.
        assert_eq!(tie("f", "f.isra.0.cold"), Some(Tie::Copy));
        assert_eq!(tie("f.isra.0", "f.isra.0.cold"), Some(Tie::Part));
        let all: Vec<_> = origins("f.part.0.isra.0").collect();
        assert_eq!(all, [("f", Tie::Callee), ("f.part.0", Tie::Copy)]);
        for other in [
            "f",
            "f.",
            ".cold",
            "g.cold",
            "f.colder",
            "f.llvm.123",
            "fcold",
        ] {
            assert_eq!(tie("f", other), None, "{other}");
        }
        assert!(shared("OUTLINED_FUNCTION_12") && shared("_OUTLINED_FUNCTION_0"));
        assert!(!shared("f"));
    }
}
