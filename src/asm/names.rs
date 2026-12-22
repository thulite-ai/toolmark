//! The symbols that the operands of instructions and directives name.

use super::text;
use crate::model::Arch;

/// A name in an expression, with the characters around it.
struct Word {
    before: char,
    name: String,
    after: char,
}

/// Every name in `text`. A register such as `%rax` and a modifier such as
/// `@PLT` or `%hi` are among them.
fn words(text: &str) -> Vec<Word> {
    let is_name = |c: char| c.is_alphanumeric() || matches!(c, '_' | '.' | '$');
    let mut words = Vec::new();
    let mut before = ' ';
    let mut rest = text;
    while let Some(first) = rest.chars().next() {
        let (name, tail) = if first == '\'' {
            // `'a` and `'\n` are numbers.
            let len = if rest.starts_with("'\\") { 3 } else { 2 };
            let end = rest
                .char_indices()
                .nth(len)
                .map_or(rest.len(), |(at, _)| at);
            (String::new(), rest.get(end..).unwrap_or(""))
        } else if let Some(quoted) = text::quoted(rest).filter(|_| first == '"') {
            quoted
        } else {
            let end = rest.find(|c| !is_name(c)).unwrap_or(rest.len());
            let (name, tail) = rest.split_at(end.max(first.len_utf8()));
            // `$` in front of a name marks a value on x86-64.
            let name = Some(name).filter(|_| end > 0).unwrap_or("");
            (name.trim_start_matches('$').to_owned(), tail)
        };
        if !name.is_empty() && name != "." && !name.starts_with(|c: char| c.is_ascii_digit()) {
            words.push(Word {
                before,
                name,
                after: tail.chars().next().unwrap_or(' '),
            });
        }
        before = first;
        rest = tail;
    }
    words
}

/// The symbols in an expression such as `f-.`, `f@PLT+4` or `%pcrel_hi(f)`.
pub(super) fn in_expression(text: &str) -> impl Iterator<Item = String> {
    let words = words(text).into_iter();
    words
        .filter(|word| !matches!(word.before, '@' | '%'))
        .map(|word| word.name)
}

/// The symbols in the operands of an instruction, as they are written.
pub(super) fn in_operands(arch: Arch, mnemonic: &str, operands: &str) -> Vec<String> {
    match arch {
        Arch::X86_64 => {
            // `{%k1}{z}` and `{1to8}` say how a vector is written.
            let mut plain = String::new();
            for part in operands.split('{') {
                let outside = part.split_once('}').map_or(part, |(_, outside)| outside);
                plain.push_str(outside);
                plain.push(' ');
            }
            in_expression(&plain).collect()
        }
        Arch::Aarch64 => {
            let last = operands.rsplit(',').next().unwrap_or("").trim();
            let loads = matches!(mnemonic, "adr" | "adrp" | "ldr" | "ldrsw" | "prfm");
            let bare = loads && operands.contains(',') && !last.ends_with(']');
            let bare = in_expression(Some(last).filter(|_| bare).unwrap_or(""));
            let marked = words(operands).into_iter().filter(|word| {
                word.before != '@'
                    && (word.after == '@'
                        || matches!(word.before, '=' | '#')
                        || (word.before == ':' && word.after != ':'))
            });
            bare.chain(marked.map(|word| word.name)).collect()
        }
        Arch::Riscv64 => {
            let mut names = Vec::new();
            let second = operands.split(',').nth(1).unwrap_or("");
            let address = mnemonic == "la" || mnemonic.starts_with("la.");
            let address = address || matches!(mnemonic, "lla" | "lga");
            let memory = mnemonic.trim_start_matches('f');
            let memory = matches!(
                memory,
                "lb" | "lh"
                    | "lw"
                    | "ld"
                    | "lq"
                    | "lbu"
                    | "lhu"
                    | "lwu"
                    | "sb"
                    | "sh"
                    | "sw"
                    | "sd"
                    | "sq"
            );
            if address || (memory && !second.contains('(')) {
                names.extend(in_expression(second));
            }
            // `%lo(f)(a0)` names `f`, and `4(a0)` names a register.
            for part in operands.split('%').skip(1) {
                let inner = part.split_once('(').map_or("", |(_, inner)| inner);
                names.extend(in_expression(inner.split(')').next().unwrap_or("")));
            }
            names
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{in_expression, in_operands};
    use crate::model::Arch;

    #[test]
    fn a_name_is_told_from_registers_numbers_and_modifiers() {
        for (arch, code, names) in [
            (Arch::X86_64, "movl $external, %eax", "external"),
            (Arch::X86_64, "movq external+8(,%rax,4), %rcx", "external"),
            (Arch::X86_64, "movq a@GOTPCREL(%rip), %rax", "a"),
            (Arch::X86_64, "movq %fs:a@tpoff, %rax", "a"),
            (
                Arch::X86_64,
                "leaq \"a b\"-.Lhere(%rip), %rax",
                "a b .Lhere",
            ),
            (Arch::X86_64, "cmpb $'a', %al", ""),
            (
                Arch::X86_64,
                "vaddps a(%rip){1to8}, %ymm0, %ymm1{%k1}{z}",
                "a",
            ),
            (Arch::X86_64, "movl $0x10, 1f(%rip)", ""),
            (Arch::Aarch64, "adrp x8, a", "a"),
            (Arch::Aarch64, "adrp x8, _a@PAGE", "_a _a"),
            (Arch::Aarch64, "add x0, x0, _a@PAGEOFF", "_a"),
            (Arch::Aarch64, "ldr x0, [x0, :got_lo12:a]", "a"),
            (Arch::Aarch64, "movk x0, #:abs_g1_nc:a", "a"),
            (Arch::Aarch64, "ldr x0, =a+4", "a a"),
            (Arch::Aarch64, "ldr x0, [x1], #8", ""),
            (Arch::Aarch64, "ldr q0, [x1, w2, sxtw #4]", ""),
            (Arch::Aarch64, "add x0, x1, w2, uxtw #2", ""),
            (Arch::Riscv64, "lui a0, %hi(a)", "a"),
            (Arch::Riscv64, "sw a1, %lo(a+4)(a0)", "a"),
            (Arch::Riscv64, "la.tls.ie a0, a", "a"),
            (Arch::Riscv64, "fld fa0, a, t0", "a"),
            (Arch::Riscv64, "ld a0, 8(sp)", ""),
            (Arch::Riscv64, "vsetvli a0, a1, e8, m1, ta, ma", ""),
        ] {
            let (mnemonic, operands) = code.split_once(' ').unwrap_or((code, ""));
            let found = in_operands(arch, mnemonic, operands).join(" ");
            assert_eq!(found, names, "{code}");
        }
        let found: Vec<String> = in_expression("a@PLT-.+(b>>2)+'c+%rel32(d)").collect();
        assert_eq!(found, ["a", "b", "d"]);
    }
}
