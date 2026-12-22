//! Which section of the output the assembler is writing to.
//!
//! A function can leave its section and come back: GCC writes a jump table to
//! `.rodata` in the middle of the function that uses it.

use std::collections::BTreeMap;

/// The sections of one file, numbered in the order the file opens them.
pub(super) struct Sections {
    ids: BTreeMap<(String, String), usize>,
    /// The section last opened under each name.
    named: BTreeMap<String, usize>,
    /// The name of each section and whether it holds code.
    known: Vec<(String, bool)>,
    here: usize,
    before: usize,
    stack: Vec<(usize, usize)>,
}

impl Sections {
    pub(super) fn new() -> Self {
        let mut sections = Self {
            ids: BTreeMap::new(),
            named: BTreeMap::new(),
            known: Vec::new(),
            here: 0,
            before: 0,
            stack: Vec::new(),
        };
        sections.id(".text", "", true);
        sections
    }

    /// The number of the current section.
    pub(super) const fn here(&self) -> usize {
        self.here
    }

    /// The names of all sections so far.
    pub(super) fn names(&self) -> impl Iterator<Item = &String> {
        self.named.keys()
    }

    pub(super) fn in_code(&self) -> bool {
        self.known.get(self.here).is_some_and(|(_, code)| *code)
    }

    /// Follows `line` if it is a directive that changes the section, and says
    /// whether it was one.
    pub(super) fn follow(&mut self, line: &str) -> bool {
        let word = line.split_whitespace().next().unwrap_or("");
        let rest = line.get(word.len()..).unwrap_or("").trim();
        let next = match word {
            ".text" => self.id(word, rest, true),
            ".data" | ".bss" | ".rodata" => self.id(word, rest, false),
            ".section" => self.section(rest),
            ".pushsection" => {
                self.stack.push((self.here, self.before));
                self.section(rest)
            }
            ".popsection" => {
                (self.here, self.before) = self.stack.pop().unwrap_or((self.here, self.before));
                return true;
            }
            ".previous" => self.before,
            ".subsection" => {
                let (name, code) = self.known.get(self.here).cloned().unwrap_or_default();
                self.id(&name, rest, code)
            }
            _ => return false,
        };
        self.before = std::mem::replace(&mut self.here, next);
        true
    }

    /// The section with this name and with this number, group or other mark that
    /// tells it from others of the same name.
    fn id(&mut self, name: &str, mark: &str, code: bool) -> usize {
        let mark = if mark == "0" { "" } else { mark };
        let next = self.known.len();
        let id = *self
            .ids
            .entry((name.to_owned(), mark.to_owned()))
            .or_insert(next);
        if id == next {
            self.known.push((name.to_owned(), code));
        }
        self.named.insert(name.to_owned(), id);
        id
    }

    /// Reads what follows `.section`: `.text.f,"ax",@progbits,unique,1` on ELF,
    /// `__TEXT,__text,regular,pure_instructions` on Mach-O.
    fn section(&mut self, rest: &str) -> usize {
        let parts = commas(rest);
        let name = parts.first().map_or("", |name| name.trim_matches('"'));
        let Some(second) = parts.get(1) else {
            // A section the file opened before keeps its flags.
            let code = matches!(name, ".text" | ".init" | ".fini") || name.starts_with(".text.");
            let known = self.named.get(name).copied();
            return known.unwrap_or_else(|| self.id(name, "", code));
        };
        if let Some(flags) = second.strip_prefix('"') {
            let mark = parts.get(3..).unwrap_or_default().join(",");
            return self.id(name, &mark, flags.contains('x'));
        }
        if name.starts_with("__") {
            let code = (name == "__TEXT" && *second == "__text")
                || parts.iter().any(|part| part.contains("pure_instructions"));
            return self.id(&format!("{name},{second}"), "", code);
        }
        self.id(
            name,
            "",
            second.contains("exec") || name.starts_with(".text"),
        )
    }
}

/// Splits at the commas that are not inside quotes.
fn commas(text: &str) -> Vec<&str> {
    let mut quoted = false;
    text.split(|c| {
        quoted ^= c == '"';
        c == ',' && !quoted
    })
    .map(str::trim)
    .collect()
}

#[cfg(test)]
mod tests {
    use super::Sections;

    fn at(sections: &mut Sections, line: &str) -> (usize, bool) {
        assert!(sections.follow(line), "{line}");
        (sections.here(), sections.in_code())
    }

    #[test]
    fn a_section_is_the_same_one_when_the_file_comes_back_to_it() {
        let mut s = Sections::new();
        assert_eq!((s.here(), s.in_code()), (0, true));
        assert_eq!(at(&mut s, ".section .rodata"), (1, false));
        assert_eq!(at(&mut s, ".text"), (0, true));
        let cold = at(&mut s, ".section\t.text.unlikely,\"ax\",@progbits");
        assert_eq!(cold, (2, true));
        assert_eq!(at(&mut s, ".previous"), (0, true));
        assert_eq!(at(&mut s, ".previous"), cold);
        assert_eq!(at(&mut s, ".section .text.unlikely"), cold);
        // The same name with another number or group is another section.
        let one = at(&mut s, ".section .text.f,\"ax\",@progbits,unique,1");
        let two = at(&mut s, ".section .text.f,\"ax\",@progbits,unique,2");
        let group = at(&mut s, ".section .text.f,\"axG\",@progbits,f,comdat");
        assert_eq!((one.0, two.0, group.0), (3, 4, 5));
        assert_eq!(
            at(&mut s, ".section .text.f,\"ax\",@progbits,unique,1"),
            one
        );
        assert_eq!(at(&mut s, ".text 1"), (6, true));
        assert_eq!(at(&mut s, ".subsection 0"), (0, true));
        // Flags decide, and a section without them keeps those it was opened with.
        let hot = at(&mut s, ".section \"my code\",\"axR\",@progbits");
        assert_eq!(hot, (7, true));
        assert_eq!(at(&mut s, ".data"), (8, false));
        assert_eq!(at(&mut s, ".section \"my code\""), hot);
        assert!(!at(&mut s, ".section __mcount_loc,\"a\",@progbits").1);
        assert!(!s.follow(".globl f"));
    }

    #[test]
    fn pushed_sections_and_mach_o_sections() {
        let mut s = Sections::new();
        let text = at(&mut s, ".section\t__TEXT,__text,regular,pure_instructions");
        assert!(text.1);
        assert!(!at(&mut s, ".pushsection __DATA,__data").1);
        assert!(!at(&mut s, ".pushsection __TEXT,__const").1);
        assert!(
            at(
                &mut s,
                ".section __TEXT,__stubs,symbol_stubs,pure_instructions,12"
            )
            .1
        );
        assert!(!at(&mut s, ".popsection").1);
        assert_eq!(at(&mut s, ".popsection"), text);
        // One more than was pushed changes nothing.
        assert_eq!(at(&mut s, ".popsection"), text);
        assert_eq!(at(&mut s, ".section __TEXT,__text,regular"), text);
    }
}
