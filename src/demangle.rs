//! Rust symbol names: demangling, and the spellings a policy may use.
//!
//! The gate demangles names itself instead of asking the disassembler to. A
//! policy then names a function the same way in both modes, whichever of the
//! two Rust mangling schemes the compiler used, and assembly files (which
//! always hold raw names) need no extra tool.
//!
//! Both schemes are covered: the legacy one (`_ZN...E`) in full, and v0
//! (`_R...`) for paths, impls, generic arguments, the common types and
//! integer, `bool` and `char` constants. A v0 name that uses anything else
//! (a function-pointer or `dyn` type, a bound lifetime, a non-ASCII
//! identifier) is not demangled, and such a symbol can be named in a policy
//! by its raw name only. Names from other languages are never demangled.

use std::fmt::Write as _;

use crate::model::Format;

/// Demangles a Rust symbol name. Returns `None` for anything that is not a
/// Rust name this module understands.
#[must_use]
pub fn demangle(raw: &str) -> Option<String> {
    if let Some(rest) = raw.strip_prefix("_R") {
        return v0(rest);
    }
    raw.strip_prefix("_ZN").and_then(legacy)
}

fn legacy(inner: &str) -> Option<String> {
    let bytes = inner.as_bytes();
    let mut pos = 0_usize;
    let mut parts: Vec<&str> = Vec::new();
    loop {
        let byte = *bytes.get(pos)?;
        if byte == b'E' {
            pos = pos.checked_add(1)?;
            break;
        }
        let mut len = 0_usize;
        let mut digits = 0_usize;
        while let Some(digit) = bytes.get(pos).filter(|b| b.is_ascii_digit()) {
            len = len
                .checked_mul(10)?
                .checked_add(usize::from(digit.checked_sub(b'0')?))?;
            pos = pos.checked_add(1)?;
            digits = digits.checked_add(1)?;
        }
        if digits == 0 || len == 0 {
            return None;
        }
        let end = pos.checked_add(len)?;
        parts.push(inner.get(pos..end)?);
        pos = end;
    }
    // A compiler may append a suffix such as `.llvm.123` after the name.
    let rest = inner.get(pos..)?;
    if !(rest.is_empty() || rest.starts_with('.')) {
        return None;
    }
    // Only Rust names end in a hash, and only Rust names are handled here.
    let hash = parts.pop()?;
    let is_hash = hash.len() == 17
        && hash.starts_with('h')
        && hash.bytes().skip(1).all(|b| b.is_ascii_hexdigit());
    if !is_hash || parts.is_empty() {
        return None;
    }
    let mut out = String::new();
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            out.push_str("::");
        }
        legacy_unescape(part, &mut out)?;
    }
    Some(out)
}

fn legacy_unescape(part: &str, out: &mut String) -> Option<()> {
    let mut rest = part;
    if rest.starts_with("_$") {
        rest = rest.get(1..)?;
    }
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("..") {
            out.push_str("::");
            rest = after;
        } else if let Some(after) = rest.strip_prefix('.') {
            out.push('.');
            rest = after;
        } else if let Some(after) = rest.strip_prefix('$') {
            let (code, tail) = after.split_once('$')?;
            match code {
                "SP" => out.push('@'),
                "BP" => out.push('*'),
                "RF" => out.push('&'),
                "LT" => out.push('<'),
                "GT" => out.push('>'),
                "LP" => out.push('('),
                "RP" => out.push(')'),
                "C" => out.push(','),
                _ => {
                    let hex = code.strip_prefix('u')?;
                    out.push(char::from_u32(u32::from_str_radix(hex, 16).ok()?)?);
                }
            }
            rest = tail;
        } else {
            let end = rest.find(['$', '.']).unwrap_or(rest.len());
            out.push_str(rest.get(..end)?);
            rest = rest.get(end..)?;
        }
    }
    Some(())
}

fn v0(inner: &str) -> Option<String> {
    // The name proper uses letters, digits and `_` only; a suffix added by a
    // later tool starts with something else.
    let end = inner
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(inner.len());
    let mut parser = V0 {
        text: inner.get(..end)?,
        pos: 0,
        out: String::new(),
        depth: 0,
    };
    parser.path(true)?;
    Some(parser.out)
}

struct V0<'a> {
    text: &'a str,
    pos: usize,
    out: String,
    depth: u32,
}

impl V0<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos = self.pos.checked_add(1)?;
        Some(byte)
    }

    fn eat(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.pos = self.pos.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// A base-62 number ending in `_`. A lone `_` is zero.
    fn base62(&mut self) -> Option<u64> {
        if self.eat(b'_') {
            return Some(0);
        }
        let mut value = 0_u64;
        loop {
            let byte = self.next()?;
            let digit = match byte {
                b'_' => return value.checked_add(1),
                b'0'..=b'9' => byte.checked_sub(b'0')?,
                b'a'..=b'z' => byte.checked_sub(b'a')?.checked_add(10)?,
                b'A'..=b'Z' => byte.checked_sub(b'A')?.checked_add(36)?,
                _ => return None,
            };
            value = value.checked_mul(62)?.checked_add(u64::from(digit))?;
        }
    }

    /// An optional number introduced by `tag`: zero when absent.
    fn tagged(&mut self, tag: u8) -> Option<u64> {
        if self.eat(tag) {
            self.base62()?.checked_add(1)
        } else {
            Some(0)
        }
    }

    fn ident(&mut self) -> Option<(&str, u64)> {
        let disambiguator = self.tagged(b's')?;
        if self.peek() == Some(b'u') {
            return None;
        }
        let mut len = 0_usize;
        let mut digits = 0_usize;
        while let Some(digit) = self.peek().filter(u8::is_ascii_digit) {
            if digits == 1 && len == 0 {
                break;
            }
            len = len
                .checked_mul(10)?
                .checked_add(usize::from(digit.checked_sub(b'0')?))?;
            self.pos = self.pos.checked_add(1)?;
            digits = digits.checked_add(1)?;
        }
        if digits == 0 {
            return None;
        }
        self.eat(b'_');
        let end = self.pos.checked_add(len)?;
        let name = self.text.get(self.pos..end)?;
        self.pos = end;
        Some((name, disambiguator))
    }

    fn backref(&mut self, parse: impl FnOnce(&mut Self) -> Option<()>) -> Option<()> {
        let start = self.pos.checked_sub(1)?;
        let target = usize::try_from(self.base62()?).ok()?;
        if target >= start || self.depth >= 64 {
            return None;
        }
        let resume = self.pos;
        self.pos = target;
        self.depth = self.depth.saturating_add(1);
        let result = parse(self);
        self.depth = self.depth.saturating_sub(1);
        self.pos = resume;
        result
    }

    fn path(&mut self, in_value: bool) -> Option<()> {
        self.depth = self.depth.checked_add(1).filter(|d| *d < 128)?;
        let tag = self.next()?;
        match tag {
            b'C' => {
                let (name, _) = self.ident()?;
                let name = name.to_owned();
                self.out.push_str(&name);
            }
            b'N' => {
                let namespace = self.next()?;
                self.path(in_value)?;
                let (name, disambiguator) = self.ident()?;
                let name = name.to_owned();
                if namespace.is_ascii_uppercase() {
                    self.out.push_str("::{");
                    match namespace {
                        b'C' => self.out.push_str("closure"),
                        b'S' => self.out.push_str("shim"),
                        other => self.out.push(char::from(other)),
                    }
                    if !name.is_empty() {
                        self.out.push(':');
                        self.out.push_str(&name);
                    }
                    self.out.push('#');
                    self.out.push_str(&disambiguator.to_string());
                    self.out.push('}');
                } else if !name.is_empty() {
                    self.out.push_str("::");
                    self.out.push_str(&name);
                }
            }
            b'M' | b'X' | b'Y' => {
                if tag != b'Y' {
                    // The path of the impl block itself is not part of the name.
                    self.tagged(b's')?;
                    let keep = self.out.len();
                    self.path(false)?;
                    self.out.truncate(keep);
                }
                self.out.push('<');
                self.type_()?;
                if tag != b'M' {
                    self.out.push_str(" as ");
                    self.path(false)?;
                }
                self.out.push('>');
            }
            b'I' => {
                self.path(in_value)?;
                if in_value {
                    self.out.push_str("::");
                }
                self.out.push('<');
                let mut first = true;
                while !self.eat(b'E') {
                    if !first {
                        self.out.push_str(", ");
                    }
                    first = false;
                    self.generic_arg()?;
                }
                self.out.push('>');
            }
            b'B' => self.backref(|parser| parser.path(in_value))?,
            _ => return None,
        }
        self.depth = self.depth.saturating_sub(1);
        Some(())
    }

    fn generic_arg(&mut self) -> Option<()> {
        if self.eat(b'L') {
            // Only the erased lifetime can appear without a binder.
            if self.base62()? != 0 {
                return None;
            }
            self.out.push_str("'_");
            Some(())
        } else if self.eat(b'K') {
            self.const_()
        } else {
            self.type_()
        }
    }

    fn type_(&mut self) -> Option<()> {
        self.depth = self.depth.checked_add(1).filter(|d| *d < 128)?;
        let tag = self.next()?;
        let basic = match tag {
            b'a' => "i8",
            b'b' => "bool",
            b'c' => "char",
            b'd' => "f64",
            b'e' => "str",
            b'f' => "f32",
            b'h' => "u8",
            b'i' => "isize",
            b'j' => "usize",
            b'l' => "i32",
            b'm' => "u32",
            b'n' => "i128",
            b'o' => "u128",
            b's' => "i16",
            b't' => "u16",
            b'u' => "()",
            b'v' => "...",
            b'x' => "i64",
            b'y' => "u64",
            b'z' => "!",
            b'p' => "_",
            _ => "",
        };
        if basic.is_empty() {
            match tag {
                b'A' => {
                    self.out.push('[');
                    self.type_()?;
                    self.out.push_str("; ");
                    self.const_()?;
                    self.out.push(']');
                }
                b'S' => {
                    self.out.push('[');
                    self.type_()?;
                    self.out.push(']');
                }
                b'T' => {
                    self.out.push('(');
                    let mut count = 0_u32;
                    while !self.eat(b'E') {
                        if count > 0 {
                            self.out.push_str(", ");
                        }
                        self.type_()?;
                        count = count.saturating_add(1);
                    }
                    if count == 1 {
                        self.out.push(',');
                    }
                    self.out.push(')');
                }
                b'R' | b'Q' => {
                    self.out.push('&');
                    if self.eat(b'L') && self.base62()? != 0 {
                        return None;
                    }
                    if tag == b'Q' {
                        self.out.push_str("mut ");
                    }
                    self.type_()?;
                }
                b'P' => {
                    self.out.push_str("*const ");
                    self.type_()?;
                }
                b'O' => {
                    self.out.push_str("*mut ");
                    self.type_()?;
                }
                b'B' => self.backref(Self::type_)?,
                // Function pointers and trait objects are not handled.
                b'F' | b'D' => return None,
                _ => {
                    self.pos = self.pos.checked_sub(1)?;
                    self.path(false)?;
                }
            }
        } else {
            self.out.push_str(basic);
        }
        self.depth = self.depth.saturating_sub(1);
        Some(())
    }

    fn const_(&mut self) -> Option<()> {
        let tag = self.next()?;
        match tag {
            b'B' => return self.backref(Self::const_),
            b'p' => {
                self.out.push('_');
                return Some(());
            }
            b'h' | b't' | b'm' | b'y' | b'o' | b'j' | b'b' | b'c' => {}
            b'a' | b's' | b'l' | b'x' | b'n' | b'i' => {
                if self.eat(b'n') {
                    self.out.push('-');
                }
            }
            _ => return None,
        }
        let start = self.pos;
        while self.peek().is_some_and(|b| b.is_ascii_hexdigit()) {
            self.pos = self.pos.checked_add(1)?;
        }
        let hex = self.text.get(start..self.pos)?.to_owned();
        if !self.eat(b'_') {
            return None;
        }
        let value = if hex.is_empty() {
            0
        } else {
            u128::from_str_radix(&hex, 16).ok()?
        };
        match tag {
            b'b' => self.out.push_str(match value {
                0 => "false",
                1 => "true",
                _ => return None,
            }),
            b'c' => {
                let ch = char::from_u32(u32::try_from(value).ok()?)?;
                let _ = write!(self.out, "{ch:?}");
            }
            _ => self.out.push_str(&value.to_string()),
        }
        Some(())
    }
}

/// Removes every `::<...>` group, so `a::f::<u8>` becomes `a::f`.
fn without_generic_args(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut rest = name;
    while let Some(at) = rest.find("::<") {
        out.push_str(rest.get(..at).unwrap_or(""));
        let after = rest.get(at.saturating_add(3)..).unwrap_or("");
        let mut depth = 1_u32;
        let mut end = after.len();
        for (idx, ch) in after.char_indices() {
            match ch {
                '<' => depth = depth.saturating_add(1),
                '>' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        end = idx.saturating_add(1);
                        break;
                    }
                }
                _ => {}
            }
        }
        rest = after.get(end..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

/// Turns the v0 spelling of an inherent method, `<a::T>::f`, into the legacy
/// spelling `a::T::f`. Trait impls (`<T as Trait>::f`) are left alone.
fn inherent_as_path(name: &str) -> Option<String> {
    let inner = name.strip_prefix('<')?;
    let mut depth = 1_u32;
    for (idx, ch) in inner.char_indices() {
        match ch {
            '<' => depth = depth.saturating_add(1),
            '>' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let self_type = inner.get(..idx)?;
                    let rest = inner.get(idx.saturating_add(1)..)?;
                    let plain = self_type
                        .chars()
                        .all(|c| c.is_alphanumeric() || c == '_' || c == ':');
                    if !plain || !rest.starts_with("::") {
                        return None;
                    }
                    return Some(format!("{self_type}{rest}"));
                }
            }
            _ => {}
        }
    }
    None
}

/// Every spelling under which a policy may name the symbol `raw`.
///
/// These are the raw name; on Mach-O the raw name without its extra leading
/// underscore; the demangled Rust path; that path with an inherent impl
/// written the legacy way (`a::T::f` for `<a::T>::f`); and each of those
/// without generic arguments (`a::f` for `a::f::<u8>`). The last two make
/// one policy line match the same function under either mangling scheme.
#[must_use]
pub fn spellings(raw: &str, format: Format) -> Vec<String> {
    let mut out = vec![raw.to_owned()];
    let mut demangled = demangle(raw);
    if format == Format::MachO
        && let Some(stripped) = raw.strip_prefix('_')
    {
        out.push(stripped.to_owned());
        if demangled.is_none() {
            demangled = demangle(stripped);
        }
    }
    if let Some(name) = demangled {
        let as_path = inherent_as_path(&name);
        for spelling in [Some(name), as_path].into_iter().flatten() {
            out.push(without_generic_args(&spelling));
            out.push(spelling);
        }
    }
    out.sort();
    out.dedup();
    out
}

/// The name to show for the symbol `raw`: its demangled Rust path, or the raw
/// name when it is not a Rust name this module understands. On Mach-O the
/// extra leading underscore is dropped either way.
#[must_use]
pub fn display(raw: &str, format: Format) -> String {
    let plain = match format {
        Format::MachO => raw.strip_prefix('_').unwrap_or(raw),
        Format::Elf => raw,
    };
    demangle(raw)
        .or_else(|| demangle(plain))
        .unwrap_or_else(|| plain.to_owned())
}

/// The symbol a branch or call operand refers to, without the decorations a
/// toolchain adds: a version or table suffix (`memset@plt`,
/// `memset@GLIBC_2.2.5`, `memset$got`), a section prefix (`.text.name`) and the
/// marks of 32-bit Windows calls (`@name@8`). A C++ name of the Microsoft
/// compiler (`?wipe@Key@@QEAAXXZ`) stays whole, and no name becomes empty.
#[must_use]
pub fn plain_target(raw: &str) -> &str {
    let name = raw.trim();
    if name.starts_with('?') {
        return name;
    }
    let some = |name: &&str| !name.is_empty();
    let name = name
        .strip_prefix('@')
        .filter(|rest| !rest.starts_with('@'))
        .filter(some)
        .unwrap_or(name);
    let name = name.split('@').next().filter(some).unwrap_or(name);
    let name = name.strip_suffix("$got").filter(some).unwrap_or(name);
    let Some(rest) = name.strip_prefix(".text.").filter(some) else {
        return name;
    };
    ["unlikely.", "hot.", "startup.", "exit."]
        .iter()
        .find_map(|kind| rest.strip_prefix(kind))
        .filter(some)
        .unwrap_or(rest)
}

#[cfg(test)]
mod tests {
    use super::{demangle, display, plain_target, spellings};
    use crate::model::Format;

    #[test]
    fn legacy_names() {
        for (raw, want) in [
            ("_ZN1m2ct6select17h2016de0bd6bcea59E", "m::ct::select"),
            ("_ZN1m2ct2Fe3mul17h80b859a906251d7bE", "m::ct::Fe::mul"),
            (
                "_ZN51_$LT$m..ct..Fe$u20$as$u20$core..ops..drop..Drop$GT$4drop17hbdd0335bfd711af3E",
                "<m::ct::Fe as core::ops::drop::Drop>::drop",
            ),
            (
                "_ZN8ct_prims10wipe_limbs17h6299051ea4373fa5E.llvm.123",
                "ct_prims::wipe_limbs",
            ),
            (
                "_ZN4core3ptr45drop_in_place$LT$$u5b$u64$u3b$$u20$4$u5d$$GT$17h0123456789abcdefE",
                "core::ptr::drop_in_place<[u64; 4]>",
            ),
        ] {
            assert_eq!(demangle(raw).as_deref(), Some(want), "{raw}");
        }
    }

    #[test]
    fn v0_names() {
        for (raw, want) in [
            ("_RNvNtCsb3iiPxmNVDp_1m2ct6select", "m::ct::select"),
            (
                "_RNvCsiuPzwDd4vRc_8ct_prims10wipe_limbs",
                "ct_prims::wipe_limbs",
            ),
            ("_RNvMNtCsb3iiPxmNVDp_1m2ctNtB2_2Fe3mul", "<m::ct::Fe>::mul"),
            ("_RINvNtCsb3iiPxmNVDp_1m2ct3genhEB4_", "m::ct::gen::<u8>"),
            ("_RINvNtCsb3iiPxmNVDp_1m2ct3genyEB4_", "m::ct::gen::<u64>"),
            (
                "_RNvXs0_NtCsb3iiPxmNVDp_1m2ctAyj4_NtB5_4Wipe4wipe",
                "<[u64; 4] as m::ct::Wipe>::wipe",
            ),
            (
                "_RNvNtCsfmnYhcBFRHw_4core9panicking9panic_fmt",
                "core::panicking::panic_fmt",
            ),
            (
                "_RNvNtNtNtCs1p5sz1Ic6rT_17compiler_builtins5float7complex3div13___rust_divhc3",
                "compiler_builtins::float::complex::div::__rust_divhc3",
            ),
            (
                "_RINvCsfZdKXFkz80l_1a1fTReQShEEB2_",
                "a::f::<(&str, &mut [u8])>",
            ),
            ("_RINvCsfZdKXFkz80l_1a1gKb1_Kln2a_EB2_", "a::g::<true, -42>"),
            (
                "_RINvCsfZdKXFkz80l_1a1hNCNvB2_4user0EB2_",
                "a::h::<a::user::{closure#0}>",
            ),
        ] {
            assert_eq!(demangle(raw).as_deref(), Some(want), "{raw}");
        }
    }

    #[test]
    fn names_that_are_not_demangled() {
        for raw in [
            "memset",
            "fixture_ct_select",
            "_ZN3foo3barE",              // no hash: not a Rust name
            "_ZN3foo3bar",               // truncated
            "_ZNK4llvm5Value7getNameEv", // another language
            "_RNvCs1234_1a",             // truncated
            "_RINvCs1234_1a1fFEuE",      // function pointer type
            "_RNvCs1234_1au3abc",        // non-ASCII identifier
            "_R",
            "_ZN",
        ] {
            assert_eq!(demangle(raw), None, "{raw}");
        }
    }

    #[test]
    fn spellings_bridge_the_two_schemes() {
        let legacy = spellings("_ZN1m2ct2Fe3mul17h80b859a906251d7bE", Format::Elf);
        let v0 = spellings("_RNvMNtCsb3iiPxmNVDp_1m2ctNtB2_2Fe3mul", Format::Elf);
        assert!(legacy.contains(&"m::ct::Fe::mul".to_owned()));
        assert!(v0.contains(&"m::ct::Fe::mul".to_owned()));
        assert!(v0.contains(&"<m::ct::Fe>::mul".to_owned()));

        let generic = spellings("_RINvNtCsb3iiPxmNVDp_1m2ct3genhEB4_", Format::Elf);
        assert!(generic.contains(&"m::ct::gen".to_owned()));
        assert!(generic.contains(&"m::ct::gen::<u8>".to_owned()));

        let trait_impl = spellings(
            "_RNvXs0_NtCsb3iiPxmNVDp_1m2ctAyj4_NtB5_4Wipe4wipe",
            Format::Elf,
        );
        assert!(trait_impl.contains(&"<[u64; 4] as m::ct::Wipe>::wipe".to_owned()));
        assert!(
            !trait_impl
                .iter()
                .any(|s| s == "[u64; 4] as m::ct::Wipe::wipe")
        );
    }

    #[test]
    fn mach_o_names_lose_one_underscore() {
        assert!(spellings("_fixture_ct_eq", Format::MachO).contains(&"fixture_ct_eq".to_owned()));
        assert!(!spellings("_fixture_ct_eq", Format::Elf).contains(&"fixture_ct_eq".to_owned()));
        let name = "__RNvCsbxPPl2oKwRZ_8ct_prims10wipe_limbs";
        assert!(spellings(name, Format::MachO).contains(&"ct_prims::wipe_limbs".to_owned()));
        assert_eq!(display(name, Format::MachO), "ct_prims::wipe_limbs");
        assert_eq!(display("_bzero", Format::MachO), "bzero");
        assert_eq!(display("_start", Format::Elf), "_start");
    }

    #[test]
    fn call_targets_lose_their_decorations() {
        assert_eq!(plain_target("memset@plt"), "memset");
        assert_eq!(plain_target("memset@GLIBC_2.2.5"), "memset");
        assert_eq!(plain_target("memset$got"), "memset");
        assert_eq!(plain_target("__udivti3@PLT"), "__udivti3");
        assert_eq!(plain_target("@compare@8"), "compare");
        assert_eq!(plain_target("?go@Key@@YAXXZ"), "?go@Key@@YAXXZ");
        for odd in ["@", "@@x", "$got", ".text.", "$evil"] {
            assert_eq!(plain_target(odd), odd);
        }
        assert_eq!(plain_target("@evil"), "evil");
        assert_eq!(plain_target(".text.unlikely._RNvCs1_1a1f"), "_RNvCs1_1a1f");
        assert_eq!(plain_target(".text._RNvCs1_1a1f"), "_RNvCs1_1a1f");
    }
}
