//! Splits the lines of an assembly file into statements.

use crate::model::{Arch, Format};

/// Goes from line to line, because a `/* comment */` can span several.
#[derive(Default)]
pub(super) struct Lines {
    pub(super) in_comment: bool,
}

impl Lines {
    /// The statements on one line, without the comments.
    pub(super) fn statements(&mut self, arch: Arch, format: Format, line: &str) -> Vec<String> {
        let apple = arch == Arch::Aarch64 && format == Format::MachO;
        // `#` marks an immediate on AArch64, but not at the start of a line.
        let hash = arch != Arch::Aarch64 || line.trim_start().starts_with('#');
        let mut out = vec![String::new()];
        let mut quoted = false;
        let mut chars = line.char_indices();
        while let Some((at, c)) = chars.next() {
            let rest = line.get(at..).unwrap_or("");
            if self.in_comment {
                if rest.starts_with("*/") {
                    chars.next();
                    self.in_comment = false;
                }
                continue;
            }
            if !quoted {
                if rest.starts_with("/*") {
                    chars.next();
                    self.in_comment = true;
                    push(&mut out, ' ');
                    continue;
                }
                if rest.starts_with("//") || (c == '#' && hash) || (c == ';' && apple) {
                    break;
                }
                if c == ';' || (apple && rest.starts_with("%%")) {
                    if c == '%' {
                        chars.next();
                    }
                    out.push(String::new());
                    continue;
                }
            }
            push(&mut out, c);
            // What follows is one character and never ends or starts anything.
            if (quoted && c == '\\') || (!quoted && c == '\'') {
                if let Some((_, next)) = chars.next() {
                    push(&mut out, next);
                    if !quoted
                        && next == '\\'
                        && let Some((_, escaped)) = chars.next()
                    {
                        push(&mut out, escaped);
                    }
                }
            } else if c == '"' {
                quoted = !quoted;
            }
        }
        join_prefixes(arch, &out)
    }
}

fn push(out: &mut [String], c: char) {
    if let Some(last) = out.last_mut() {
        last.push(c);
    }
}

/// Keeps the parts of a prefixed instruction such as `rep;stosq` together.
fn join_prefixes(arch: Arch, pieces: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut prefix = String::new();
    for piece in pieces.iter().map(|piece| piece.trim()) {
        if piece.is_empty() {
            continue;
        }
        let only_prefix = arch == Arch::X86_64
            && piece
                .split_whitespace()
                .all(|word| super::x86_prefix(&word.to_ascii_lowercase()));
        if !prefix.is_empty() {
            prefix.push(' ');
        }
        prefix.push_str(piece);
        if !only_prefix {
            out.push(std::mem::take(&mut prefix));
        }
    }
    if !prefix.is_empty() {
        out.push(prefix);
    }
    out
}

/// Reads a quoted string at the start of `text` and returns what it holds and
/// what comes after it.
pub(super) fn quoted(text: &str) -> Option<(String, &str)> {
    let rest = text.trim_start().strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => return Some((out, rest.get(idx.saturating_add(1)..).unwrap_or(""))),
            '\\' => match chars.next()?.1 {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                'x' => {
                    let mut code = chars.next()?.1.to_digit(16)?;
                    if let Some(d) = chars.peek().and_then(|(_, c)| c.to_digit(16)) {
                        chars.next();
                        code = code.checked_mul(16)?.checked_add(d)?;
                    }
                    out.push(char::from_u32(code)?);
                }
                first @ '0'..='7' => {
                    let mut code = first.to_digit(8)?;
                    for _ in 0..2 {
                        let Some(d) = chars.peek().and_then(|(_, c)| c.to_digit(8)) else {
                            break;
                        };
                        chars.next();
                        code = code.checked_mul(8)?.checked_add(d)?;
                    }
                    out.push(char::from_u32(code)?);
                }
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

/// A symbol name as the assembler reads it: `"a b"@PLT` is `a b@PLT`.
pub(super) fn name(text: &str) -> String {
    let text = text.trim();
    match quoted(text) {
        Some((name, rest)) => name + rest.trim(),
        None => text.to_owned(),
    }
}

/// Splits `label: rest`.
pub(super) fn label(code: &str) -> Option<(String, &str)> {
    if code.starts_with('"') {
        let (label, rest) = quoted(code)?;
        return Some((label, rest.trim_start().strip_prefix(':')?));
    }
    let (label, rest) = code.split_once(':')?;
    let label = label.trim_end();
    let plain = !label.is_empty()
        && !label.bytes().any(|b| {
            b.is_ascii_whitespace() || matches!(b, b',' | b'(' | b')' | b'[' | b']' | b'%' | b'#')
        });
    plain.then(|| (label.to_owned(), rest))
}

/// Splits `name = value`.
pub(super) fn assignment(code: &str) -> Option<(String, &str)> {
    let (name, value) = code.split_once('=')?;
    let name = name.trim_end();
    let one_word = !name.is_empty() && !name.contains(char::is_whitespace);
    (one_word && !name.contains(','))
        .then(|| (self::name(name), value.trim_start_matches('=').trim()))
}

#[cfg(test)]
mod tests {
    use super::{Lines, assignment, label, name};
    use crate::model::{Arch, Format};

    fn split(arch: Arch, format: Format, text: &str) -> Vec<Vec<String>> {
        let mut lines = Lines::default();
        text.lines()
            .map(|line| lines.statements(arch, format, line))
            .collect()
    }

    #[test]
    fn comments_quotes_and_separators() {
        let x86 = |text| split(Arch::X86_64, Format::Elf, text);
        assert_eq!(x86("\tnop; divq %rsi # a; b"), [["nop", "divq %rsi"]]);
        assert_eq!(x86("rep;stosq;ret"), [["rep stosq", "ret"]]);
        assert_eq!(x86("lock # end"), [["lock"]]);
        assert_eq!(
            x86(".ascii \"a;#/*\\\"\" ; nop // more ; div"),
            [[".ascii \"a;#/*\\\"\"", "nop"]]
        );
        // Without the character constant the rest would look like a comment.
        assert_eq!(
            x86("cmpb $'#, %al; divl %ecx"),
            [["cmpb $'#, %al", "divl %ecx"]]
        );
        assert_eq!(x86("cmpb $'\\'', %al; nop"), [["cmpb $'\\'', %al", "nop"]]);
        assert_eq!(
            x86("nop /* a\n# /* b ; divl %ecx\n*/ divl /**/ %ecx"),
            [vec!["nop"], vec![], vec!["divl   %ecx"]]
        );
    }

    #[test]
    fn each_target_has_its_own_comment_marks() {
        let elf = |text| split(Arch::Aarch64, Format::Elf, text);
        assert_eq!(elf("mov w0, #1; ret // end"), [["mov w0, #1", "ret"]]);
        assert_eq!(elf("  # 1 \"file.S\"; ret"), [[""; 0]]);
        let apple = |text| split(Arch::Aarch64, Format::MachO, text);
        assert_eq!(apple("mov w0, #1 ; ret"), [["mov w0, #1"]]);
        assert_eq!(
            apple("ret %% udiv x0, x0, x1"),
            [["ret", "udiv x0, x0, x1"]]
        );
        let riscv = split(Arch::Riscv64, Format::Elf, "nop; ret # end");
        assert_eq!(riscv, [["nop", "ret"]]);
    }

    #[test]
    fn labels_names_and_assignments() {
        assert_eq!(label("f: ret"), Some(("f".into(), " ret")));
        assert_eq!(label("f : ret"), Some(("f".into(), " ret")));
        assert_eq!(label("\"-[A b:]\":"), Some(("-[A b:]".into(), "")));
        for none in [
            "movl %fs:0, %eax",
            "add x0, x0, :lo12:a",
            "\"a",
            ": x",
            "ret",
        ] {
            assert_eq!(label(none), None, "{none}");
        }
        assert_eq!(name(" \"a b\"@PLT "), "a b@PLT");
        assert_eq!(name("a@PLT"), "a@PLT");
        assert_eq!(assignment("a = b"), Some(("a".into(), "b")));
        assert_eq!(assignment(".=.+4"), Some((".".into(), ".+4")));
        assert_eq!(assignment("ldr x0, =a"), None);
        assert_eq!(assignment("ldr x0,=a"), None);
    }
}
