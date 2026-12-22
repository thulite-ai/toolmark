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

/// The function that a helper of the linker leads to. A call on AArch64 reaches
/// 128 MB. The linker sends one that goes further through a few instructions of
/// its own, which it names after the function: LLD `__AArch64ADRPThunk_f` and
/// on macOS `f.thunk.0`, GNU ld `__f_veneer`, the linker of Xcode `f.island.2`.
pub(crate) fn beyond(helper: &str) -> Option<&str> {
    let lld = || Some(helper.strip_prefix("__AArch64")?.split_once("Thunk_")?.1);
    let gnu = || {
        let name = helper.strip_prefix("__")?.strip_suffix("_veneer")?;
        Some(name.strip_suffix("_bti").unwrap_or(name))
    };
    let macos = || {
        let name = helper.trim_end_matches(|c: char| c.is_ascii_digit());
        let numbered = name.strip_suffix(".thunk.");
        let numbered = numbered.or_else(|| name.strip_suffix(".island."));
        numbered.or_else(|| helper.strip_suffix(".island"))
    };
    lld()
        .or_else(gnu)
        .or_else(macos)
        .filter(|name| !name.is_empty())
}

/// Whether `name` is code that LLVM took out of several functions because they
/// all hold it. Each of them calls it.
pub(crate) fn shared(name: &str) -> bool {
    let plain = name.strip_prefix('_').unwrap_or(name);
    plain.starts_with("OUTLINED_FUNCTION_")
}

#[cfg(test)]
mod tests {
    use super::{Tie, beyond, origins, shared, tie};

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

    #[test]
    fn a_helper_of_the_linker_has_the_name_of_what_it_leads_to() {
        for (helper, function) in [
            ("__AArch64ADRPThunk_memcmp", "memcmp"),
            ("__AArch64AbsLongThunk_a.thunk", "a.thunk"),
            ("__AArch64AbsXOLongThunk__R1f", "_R1f"),
            ("__AArch64BTIThunk_f", "f"),
            ("__memcmp_veneer", "memcmp"),
            ("___f_bti_veneer", "_f"),
            ("_memcmp.thunk.0", "_memcmp"),
            ("_f.island", "_f"),
            ("_f.island.12", "_f"),
        ] {
            assert_eq!(beyond(helper), Some(function), "{helper}");
        }
        for other in [
            "memcmp",
            "f.thunk",
            "f.thunk.x",
            "f_veneer",
            "__f",
            "___veneer",
            "__veneer",
            ".island",
            ".thunk.0",
            "__AArch64ADRPThunk_",
            "__AArch64_f",
            "island.1",
        ] {
            assert_eq!(beyond(other), None, "{other}");
        }
    }
}
