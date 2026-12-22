//! Reader for compiler-emitted assembly (`rustc --emit=asm`, `cc -S`).
//!
//! It understands the GNU assembler dialect LLVM writes for ELF and for
//! Mach-O targets, with x86-64 in AT&T syntax. A function runs from its
//! `.type name,@function` directive to its `.size` directive where those
//! exist, and otherwise from one non-local label in a code section to the
//! next.
//!
//! Bytes placed in a function with a data directive are not instructions the
//! rules can read. They are recorded as an inspection problem for that
//! function and never skipped in silence.

use std::collections::{BTreeMap, BTreeSet};

use crate::model::{Arch, Body, Format, Insn};

/// GNU as and LLVM spell encoding overrides as separate tokens. Keep the
/// entire chain for diagnostics and repeat semantics in both readers.
pub(crate) fn x86_prefix(word: &str) -> bool {
    matches!(
        word,
        "rep"
            | "repe"
            | "repz"
            | "repne"
            | "repnz"
            | "lock"
            | "notrack"
            | "bnd"
            | "xacquire"
            | "xrelease"
            | "data16"
            | "data32"
            | "addr16"
            | "addr32"
            | "cs"
            | "ds"
            | "es"
            | "fs"
            | "gs"
            | "ss"
            | "rex"
            | "rex64"
            | "{rex}"
            | "{rex2}"
            | "{vex}"
            | "{vex2}"
            | "{vex3}"
            | "{evex}"
            | "{disp8}"
            | "{disp32}"
            | "{load}"
            | "{store}"
    ) || word.strip_prefix("rex.").is_some_and(|flags| {
        !flags.is_empty()
            && flags
                .bytes()
                .all(|c| matches!(c, b'w' | b'r' | b'x' | b'b'))
    })
}

pub(crate) fn mnemonic_and_rest(arch: Arch, code: &str) -> (String, &str) {
    let mut rest = code.trim();
    let mut words = Vec::new();
    while !rest.is_empty() {
        let (token, tail) = rest.split_at(rest.find(char::is_whitespace).unwrap_or(rest.len()));
        rest = tail.trim_start();
        let word = token.to_ascii_lowercase();
        let prefix = arch == Arch::X86_64 && x86_prefix(&word);
        words.push(word);
        if !prefix {
            break;
        }
    }
    (words.join(" "), rest)
}

// A bare word followed by another opcode/operand is not an AT&T operand.
// In particular, never interpret an unknown encoding override as the opcode.
pub(crate) fn ambiguous_x86(mnemonic: &str, operands: &str) -> bool {
    let op = crate::rules::base_mnemonic(mnemonic);
    if x86_prefix(op) || op.starts_with('{') {
        return true;
    }
    let mut words = operands.split_whitespace();
    let Some(first) = words.next() else {
        return false;
    };
    if !crate::rules::known_x86(op)
        && (crate::rules::known_x86(first) || x86_prefix(first) || first.starts_with('{'))
    {
        return true;
    }
    if !first.starts_with(char::is_alphabetic) || first.contains([',', '(', '@', ':']) {
        return false;
    }
    match words.next() {
        Some(next) => !next.starts_with([',', '+', '-', '(', '{']),
        None => false,
    }
}

/// Directives that put raw bytes into the current section.
const DATA_DIRECTIVES: &[&str] = &[
    ".insn", ".byte", ".short", ".word", ".long", ".quad", ".inst", ".int", ".hword", ".2byte",
    ".4byte", ".8byte", ".ascii", ".asciz", ".string", ".zero", ".fill", ".space", ".skip",
];

/// One function as read from an assembly file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsmFunction {
    /// The instructions and where they are.
    pub body: Body,
    /// Reasons the body cannot be trusted to be complete.
    pub problems: Vec<String>,
}

struct Open {
    symbol: String,
    aliases: Vec<String>,
    start_line: usize,
    end_line: usize,
    /// Whether a `.type` directive opened the function, so that only its
    /// `.size` directive closes it.
    typed: bool,
    insns: Vec<Insn>,
    /// The operand text of each instruction with its original letter case.
    raw_operands: Vec<String>,
    labels: BTreeMap<String, usize>,
    numeric: BTreeMap<String, Vec<usize>>,
    barriers: usize,
    in_inline_asm: bool,
    problems: Vec<String>,
}

impl Open {
    fn new(symbol: &str, line: usize, typed: bool) -> Self {
        Self {
            symbol: symbol.to_owned(),
            aliases: Vec::new(),
            start_line: line,
            end_line: line,
            typed,
            insns: Vec::new(),
            raw_operands: Vec::new(),
            labels: BTreeMap::new(),
            numeric: BTreeMap::new(),
            barriers: 0,
            in_inline_asm: false,
            problems: Vec::new(),
        }
    }
}

fn is_local_label(format: Format, label: &str) -> bool {
    match format {
        Format::Elf => label.starts_with('.'),
        // Every global Mach-O symbol starts with an underscore.
        Format::MachO => !label.starts_with('_'),
    }
}

fn strip_comment(arch: Arch, format: Format, line: &str) -> &str {
    let cut = |text: &'_ str, marker: &str| -> usize { text.find(marker).unwrap_or(text.len()) };
    let end = match (arch, format) {
        // `#` starts a comment in AT&T syntax; `$` marks an immediate.
        (Arch::X86_64 | Arch::Riscv64, _) => cut(line, "#"),
        // On AArch64 `#` marks an immediate.
        (Arch::Aarch64, Format::Elf) => cut(line, "//"),
        (Arch::Aarch64, Format::MachO) => cut(line, "//").min(cut(line, ";")),
    };
    line.get(..end).unwrap_or(line)
}

/// Whether a section directive opens a section that holds code.
fn section_is_code(line: &str) -> Option<bool> {
    let first = line.split_whitespace().next()?;
    match first {
        ".text" => return Some(true),
        ".data" | ".bss" | ".rodata" => return Some(false),
        ".section" => {}
        _ => return None,
    }
    let rest = line.get(first.len()..)?.trim();
    let mut parts = rest.split(',').map(str::trim);
    let name = parts.next()?.trim_matches('"');
    let second = parts.next();
    if name == "__TEXT" {
        // Mach-O: segment, section, type, attributes.
        return Some(second == Some("__text") || rest.contains("pure_instructions"));
    }
    if name.starts_with("__") {
        return Some(false);
    }
    if let Some(flags) = second.and_then(|f| f.strip_prefix('"')?.strip_suffix('"')) {
        return Some(flags.contains('x'));
    }
    Some(name == ".text" || name.starts_with(".text."))
}

fn split_label(code: &str) -> Option<(&str, &str)> {
    let (label, rest) = code.split_once(':')?;
    let plain = !label.is_empty()
        && !label.bytes().any(|b| {
            b.is_ascii_whitespace() || matches!(b, b',' | b'(' | b')' | b'[' | b']' | b'%' | b'#')
        });
    plain.then_some((label, rest))
}

/// Splits a single assembly line on unquoted `;` statement separators while
/// keeping x86-64 prefix chains such as `rep;stosq` joined to their target
/// instruction.
fn split_statements(arch: Arch, code: &str) -> Vec<String> {
    let mut raw_parts = Vec::new();
    let mut start = 0_usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in code.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ';' if !in_quotes => {
                let piece = code.get(start..idx).unwrap_or("").trim();
                if !piece.is_empty() {
                    raw_parts.push(piece);
                }
                start = idx.saturating_add(1);
            }
            _ => {}
        }
    }
    let tail = code.get(start..).unwrap_or("").trim();
    if !tail.is_empty() {
        raw_parts.push(tail);
    }

    let mut out: Vec<String> = Vec::new();
    let mut pending_prefix = String::new();
    for piece in raw_parts {
        let is_prefix_only = arch == Arch::X86_64
            && !piece.is_empty()
            && piece
                .split_whitespace()
                .all(|word| x86_prefix(&word.to_ascii_lowercase()));
        if is_prefix_only {
            if !pending_prefix.is_empty() {
                pending_prefix.push(' ');
            }
            pending_prefix.push_str(piece);
        } else if !pending_prefix.is_empty() {
            pending_prefix.push(' ');
            pending_prefix.push_str(piece);
            out.push(std::mem::take(&mut pending_prefix));
        } else {
            out.push(piece.to_owned());
        }
    }
    if !pending_prefix.is_empty() {
        out.push(pending_prefix);
    }
    out
}

fn parse_instruction(arch: Arch, at: String, code: &str) -> Option<(Insn, String)> {
    let (mnemonic, rest) = mnemonic_and_rest(arch, code);
    let mnemonic = crate::rules::canonical(arch, mnemonic);
    if mnemonic.is_empty() {
        return None;
    }
    let raw = rest.split_whitespace().collect::<Vec<_>>().join(" ");
    let shown = if raw.is_empty() {
        mnemonic.clone()
    } else {
        format!("{mnemonic} {raw}")
    };
    let insn = Insn {
        at,
        mnemonic,
        operands: raw.to_ascii_lowercase(),
        shown,
        ..Insn::default()
    };
    Some((insn, raw))
}

/// The symbol whose table slot an operand reads, if it reads one.
fn slot_symbol(operands: &str) -> Option<String> {
    let is_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$');
    for marker in ["@GOTPCREL", "@GOTPAGEOFF", "@GOTPAGE", "@GOT"] {
        if let Some(at) = operands.find(marker) {
            let before = operands.get(..at)?;
            let start = before
                .rfind(|c: char| !is_name(c))
                .map_or(0, |idx| idx.saturating_add(1));
            let name = before.get(start..)?;
            if !name.is_empty() {
                return Some(name.to_owned());
            }
        }
    }
    for marker in [":got_lo12:", ":got:"] {
        if let Some(at) = operands.find(marker) {
            let after = operands.get(at.saturating_add(marker.len())..)?;
            let end = after.find(|c: char| !is_name(c)).unwrap_or(after.len());
            let name = after.get(..end)?;
            if !name.is_empty() {
                return Some(name.to_owned());
            }
        }
    }
    None
}

fn close(arch: Arch, file: &str, open: Open, out: &mut Vec<AsmFunction>) {
    let Open {
        symbol,
        aliases,
        start_line,
        end_line,
        mut insns,
        raw_operands,
        labels,
        numeric,
        barriers,
        problems,
        ..
    } = open;
    for (i, (insn, raw)) in insns.iter_mut().zip(&raw_operands).enumerate() {
        insn.slot_symbol = slot_symbol(raw);
        if !crate::rules::takes_code_target(arch, &insn.mnemonic) || raw.starts_with('*') {
            continue;
        }
        let target = match arch {
            Arch::X86_64 => raw.as_str(),
            Arch::Aarch64 | Arch::Riscv64 => raw.rsplit(',').next().unwrap_or(raw).trim(),
        };
        let numbered = target
            .strip_suffix(['b', 'f'])
            .and_then(|n| numeric.get(n))
            .and_then(|positions| {
                let after = positions.partition_point(|&pos| pos <= i);
                let idx = if target.ends_with('b') {
                    after.checked_sub(1)?
                } else {
                    after
                };
                positions.get(idx)
            });
        if let Some(index) = labels.get(target).or(numbered) {
            insn.target_local = Some(*index);
        } else if !target.is_empty() {
            insn.target_symbol = Some(target.to_owned());
        }
    }
    let join_points: BTreeSet<usize> = labels
        .values()
        .chain(numeric.values().flatten())
        .copied()
        .filter(|index| *index < insns.len())
        .collect();
    out.push(AsmFunction {
        body: Body {
            symbol,
            aliases,
            place: format!(
                "{file}:{start_line}..{end_line} ({} instructions)",
                insns.len()
            ),
            insns,
            join_points,
            barriers,
        },
        problems,
    });
}

/// Parses a quoted assembly string starting at `"` and returns the unescaped
/// text plus the remaining slice after the closing quote.
fn parse_asm_quoted(text: &str) -> Option<(String, &str)> {
    let rest = text.trim_start().strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => return Some((out, rest.get(idx.saturating_add(1)..).unwrap_or(""))),
            '\\' => match chars.next() {
                Some((_, '"')) => out.push('"'),
                Some((_, '\\')) => out.push('\\'),
                Some((_, 'n')) => out.push('\n'),
                Some((_, 't')) => out.push('\t'),
                Some((_, 'r')) => out.push('\r'),
                Some((_, 'x')) => {
                    let mut code = chars.next()?.1.to_digit(16)?;
                    if let Some(d) = chars.peek().and_then(|(_, c)| c.to_digit(16)) {
                        chars.next();
                        code = code * 16 + d;
                    }
                    out.push(char::from_u32(code)?);
                }
                Some((_, first @ '0'..='7')) => {
                    let mut code = first.to_digit(8)?;
                    for _ in 0..2 {
                        let Some(d) = chars.peek().and_then(|(_, c)| c.to_digit(8)) else {
                            break;
                        };
                        chars.next();
                        code = code * 8 + d;
                    }
                    out.push(char::from_u32(code)?);
                }
                Some((_, other)) => out.push(other),
                None => return None,
            },
            other => out.push(other),
        }
    }
    None
}

/// Parses `.file <id> "<path>"` or `.file <id> "<dir>" "<name>" [md5 ...]`.
fn parse_file_directive(code: &str) -> Option<(u32, String)> {
    let rest = code.strip_prefix(".file")?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let rest = rest.trim_start();
    let id_end = rest.find(char::is_whitespace)?;
    let id: u32 = rest.get(..id_end)?.parse().ok()?;
    let after_id = rest.get(id_end..)?.trim_start();
    let (first, after_first) = parse_asm_quoted(after_id)?;
    let path = if let Some((second, _)) = parse_asm_quoted(after_first) {
        if first.is_empty() || second.starts_with('/') {
            second
        } else {
            format!("{}/{second}", first.trim_end_matches('/'))
        }
    } else {
        first
    };
    (!path.is_empty()).then_some((id, path))
}

/// Parses `.loc <file_id> <line> [...]`. Line 0 clears the source location.
fn parse_loc_directive(code: &str) -> Option<(u32, u32)> {
    let rest = code.strip_prefix(".loc")?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let mut words = rest.split_whitespace();
    let file_id = words.next()?.parse::<u32>().ok()?;
    let line = words.next()?.parse::<u32>().ok()?;
    Some((file_id, line))
}

/// Reads every function in the text of one assembly file. `file` is the name
/// to show in locations.
#[must_use]
#[allow(
    clippy::too_many_lines,
    reason = "one pass over the lines with one arm per kind of line reads best in one place"
)]
pub fn parse(arch: Arch, format: Format, file: &str, text: &str) -> Vec<AsmFunction> {
    let mut out = Vec::new();
    let mut current: Option<Open> = None;
    let mut in_code = true;
    let mut objects: BTreeSet<String> = BTreeSet::new();
    let mut source_files: BTreeMap<u32, String> = BTreeMap::new();
    let mut current_loc: Option<(String, u32)> = None;

    for (zero_idx, raw_line) in text.lines().enumerate() {
        let line_no = zero_idx.saturating_add(1);
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Inline assembly is bracketed by matched start/end marker comments.
        let is_barrier_start = matches!(trimmed, "#APP" | "//APP")
            || (trimmed.ends_with("InlineAsm Start")
                && (trimmed.starts_with('#') || trimmed.starts_with(';')));
        let is_barrier_end = matches!(trimmed, "#NO_APP" | "//NO_APP")
            || (trimmed.ends_with("InlineAsm End")
                && (trimmed.starts_with('#') || trimmed.starts_with(';')));
        if is_barrier_start {
            if let Some(open) = current.as_mut() {
                open.in_inline_asm = true;
            }
            continue;
        }
        if is_barrier_end {
            if let Some(open) = current.as_mut()
                && open.in_inline_asm
            {
                open.barriers = open.barriers.saturating_add(1);
                open.in_inline_asm = false;
            }
            continue;
        }
        let code = if trimmed.starts_with(".file") {
            trimmed
        } else {
            strip_comment(arch, format, trimmed).trim()
        };
        if code.is_empty() {
            continue;
        }

        for part in split_statements(arch, code) {
            let code = part.as_str();
            if let Some((id, path)) = parse_file_directive(code) {
                source_files.insert(id, path);
                continue;
            }
            if let Some((file_id, src_line)) = parse_loc_directive(code) {
                current_loc = if src_line == 0 {
                    None
                } else {
                    source_files
                        .get(&file_id)
                        .map(|path| (path.clone(), src_line))
                };
                continue;
            }
            if let Some(is_code) = section_is_code(code) {
                if let Some(open) = current.take() {
                    close(arch, file, open, &mut out);
                }
                current_loc = None;
                in_code = is_code;
                continue;
            }

            if let Some(rest) = code.strip_prefix(".type") {
                if let Some((symbol, kind)) = rest.split_once(',') {
                    let symbol = symbol.trim();
                    let kind = kind.trim();
                    if kind == "@function" || kind == "%function" {
                        if let Some(open) = current.take() {
                            close(arch, file, open, &mut out);
                        }
                        objects.remove(symbol);
                        current_loc = None;
                        current = Some(Open::new(symbol, line_no, true));
                    } else {
                        objects.insert(symbol.to_owned());
                    }
                }
                continue;
            }

            if let Some(rest) = code.strip_prefix(".size") {
                let named = rest.split(',').next().unwrap_or("").trim();
                if current.as_ref().is_some_and(|open| open.symbol == named)
                    && let Some(mut open) = current.take()
                {
                    open.end_line = line_no;
                    close(arch, file, open, &mut out);
                    current_loc = None;
                }
                continue;
            }

            let mut statement = code;
            if let Some((label, rest)) = split_label(code) {
                statement = rest.trim();
                let numbered = label.bytes().all(|b| b.is_ascii_digit());
                let local = numbered || is_local_label(format, label);
                match current.as_mut() {
                    Some(open) if open.symbol == label => {}
                    Some(open) if numbered => {
                        open.numeric
                            .entry(label.to_owned())
                            .or_default()
                            .push(open.insns.len());
                    }
                    Some(open) if local => {
                        open.labels.insert(label.to_owned(), open.insns.len());
                    }
                    Some(open) if open.typed || open.insns.is_empty() => {
                        // A second global name inside a function with stated
                        // bounds, or at the very start of one, is another name
                        // for the same code.
                        if open.insns.is_empty() {
                            open.aliases.push(label.to_owned());
                        }
                        open.labels.insert(label.to_owned(), open.insns.len());
                    }
                    Some(_) => {
                        if let Some(open) = current.take() {
                            close(arch, file, open, &mut out);
                        }
                        current_loc = None;
                        if in_code && !objects.contains(label) {
                            current = Some(Open::new(label, line_no, false));
                        }
                    }
                    None => {
                        current_loc = None;
                        if in_code && !local && !objects.contains(label) {
                            current = Some(Open::new(label, line_no, false));
                        }
                    }
                }
                if statement.is_empty() {
                    continue;
                }
            }

            let Some(open) = current.as_mut() else {
                continue;
            };
            open.end_line = line_no;
            if statement.starts_with('.') {
                let directive = statement.split_whitespace().next().unwrap_or("");
                if DATA_DIRECTIVES.contains(&directive) {
                    open.problems.push(format!(
                        "{file}:{line_no}: `{directive}` puts bytes in the function that are not decoded as instructions"
                    ));
                }
                continue;
            }
            if let Some((mut insn, raw)) =
                parse_instruction(arch, format!("{file}:{line_no}"), statement)
            {
                if arch == Arch::X86_64 && ambiguous_x86(&insn.mnemonic, &insn.operands) {
                    open.problems.push(format!(
                        "{file}:{line_no}: unrecognized or incomplete x86 prefix in `{statement}`"
                    ));
                }
                if let Some((src_file, src_line)) = &current_loc {
                    insn.source_file = Some(src_file.clone());
                    insn.source_line = Some(*src_line);
                }
                open.insns.push(insn);
                open.raw_operands.push(raw);
            }
        }
    }

    if let Some(open) = current.take() {
        close(arch, file, open, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::parse;
    use crate::model::{Arch, Format};

    const X86_ELF: &str = "\t.file\t\"demo.rs\"\n\
\t.section\t.text.select,\"ax\",@progbits\n\
\t.globl\tselect\n\
\t.p2align\t4\n\
\t.type\tselect,@function\n\
select:\n\
\t.cfi_startproc\n\
\ttestb\t$1, %cl\n\
\tje\t.LBB0_2\n\
\tmovq\t(%rsi), %rax              # a comment\n\
.LBB0_2:\n\
\tcallq\t*memset@GOTPCREL(%rip)\n\
\tcallq\tmemset@PLT\n\
\t#APP\n\
\t#NO_APP\n\
\trep;stosq\n\
\tjne\t.LBB0_2\n\
\tjmp\tother_fn\n\
.Lfunc_end0:\n\
\t.size\tselect, .Lfunc_end0-select\n\
\t.cfi_endproc\n\
\n\
\t.type\ttable,@object\n\
\t.section\t.rodata,\"a\",@progbits\n\
table:\n\
\t.quad\t1\n\
\t.size\ttable, 8\n\
\t.section\t.text.second,\"ax\",@progbits\n\
\t.type\tsecond,@function\n\
second:\n\
\tretq\n\
\t.long\t7\n\
\t.size\tsecond, .-second\n";

    #[test]
    fn x86_64_elf_functions() {
        let functions = parse(Arch::X86_64, Format::Elf, "demo.s", X86_ELF);
        assert_eq!(functions.len(), 2);
        let select = &functions[0].body;
        assert_eq!(select.symbol, "select");
        assert_eq!(select.insns.len(), 8);
        assert_eq!(select.insns[0].mnemonic, "testb");
        assert_eq!(select.insns[0].operands, "$1, %cl");
        assert_eq!(select.insns[0].at, "demo.s:8");
        assert_eq!(select.insns[1].target_local, Some(3));
        assert_eq!(select.insns[2].operands, "(%rsi), %rax");
        assert_eq!(select.insns[3].slot_symbol.as_deref(), Some("memset"));
        assert_eq!(select.insns[3].target_symbol, None);
        assert_eq!(select.insns[4].target_symbol.as_deref(), Some("memset@PLT"));
        assert_eq!(select.insns[5].mnemonic, "rep stosq");
        assert_eq!(select.insns[6].target_local, Some(3));
        assert_eq!(select.insns[7].target_symbol.as_deref(), Some("other_fn"));
        assert_eq!(select.barriers, 1);
        assert!(select.join_points.contains(&3));
        assert!(select.place.starts_with("demo.s:5..20"));
        assert_eq!(functions[0].problems, [] as [String; 0]);
        // Data inside a function is reported, data in a data section is not a function.
        assert_eq!(functions[1].body.symbol, "second");
        assert_eq!(functions[1].problems.len(), 1);
        assert!(functions[1].problems[0].contains(".long"));
    }

    #[test]
    fn aarch64_elf_functions() {
        let text = "\t.text\n\t.type\tsel,%function\nsel:\n\
\ttbz\tw3, #0, .LBB0_2      // comment\n\
\tadrp\tx8, :got:memset\n\
\tldr\tx8, [x8, :got_lo12:memset]\n\
\tmov\tw1, wzr\n\
\tblr\tx8\n\
.LBB0_2:\n\
\tbl\tmemset\n\
\tb.ne\t.LBB0_2\n\
\t//APP\n\
\t//NO_APP\n\
\tret\n\
\t.size\tsel, .-sel\n";
        let functions = parse(Arch::Aarch64, Format::Elf, "a.s", text);
        assert_eq!(functions.len(), 1);
        let body = &functions[0].body;
        assert_eq!(body.insns.len(), 8);
        assert_eq!(body.insns[0].operands, "w3, #0, .lbb0_2");
        assert_eq!(body.insns[0].target_local, Some(5));
        assert_eq!(body.insns[2].slot_symbol.as_deref(), Some("memset"));
        assert_eq!(body.insns[5].target_symbol.as_deref(), Some("memset"));
        assert_eq!(body.insns[6].target_local, Some(5));
        assert_eq!(body.barriers, 1);
    }

    #[test]
    fn mach_o_functions_run_from_label_to_label() {
        let text = "\t.section\t__TEXT,__text,regular,pure_instructions\n\
\t.build_version macos, 11, 0\n\
\t.globl\t_first\n\
\t.p2align\t2\n\
_first:\n\
\tcbz\tx1, LBB0_2\n\
\tudiv\tx8, x0, x1 ; a comment\n\
LBB0_2:\n\
\tret\n\
\t.globl\t_second\n\
_second:\n\
\t; InlineAsm Start\n\
\t; InlineAsm End\n\
\tb\t_bzero\n\
\tldr\tx8, [x8, _memset@GOTPAGEOFF]\n\
\t.section\t__TEXT,__const\n\
_table:\n\
\t.quad\t1\n\
.subsections_via_symbols\n";
        let functions = parse(Arch::Aarch64, Format::MachO, "m.s", text);
        assert_eq!(functions.len(), 2);
        assert_eq!(functions[0].body.symbol, "_first");
        assert_eq!(functions[0].body.insns.len(), 3);
        assert_eq!(functions[0].body.insns[0].target_local, Some(2));
        assert_eq!(functions[0].body.insns[1].operands, "x8, x0, x1");
        assert_eq!(functions[1].body.symbol, "_second");
        assert_eq!(functions[1].body.barriers, 1);
        assert_eq!(
            functions[1].body.insns[0].target_symbol.as_deref(),
            Some("_bzero")
        );
        assert_eq!(
            functions[1].body.insns[1].slot_symbol.as_deref(),
            Some("_memset")
        );
    }

    #[test]
    fn rv64_resolves_reused_numeric_and_named_labels() {
        let text = "mix:\n1: c.add a0,a1\nc.bnez a0,1b\nbeq a0,a2,1f\nj .Lexit\n1: c.sub a0,a3\n.Lexit: jr ra\n";
        let functions = parse(Arch::Riscv64, Format::Elf, "mix.s", text);
        assert_eq!(functions.len(), 1);
        let code = &functions[0].body.insns;
        assert_eq!(code[1].target_local, Some(0));
        assert_eq!(code[2].target_local, Some(4));
        assert_eq!(code[3].target_local, Some(5));
    }

    #[test]
    fn untyped_elf_labels_start_functions() {
        let text = "\t.text\nfirst:\n\tretq\nsecond:\n\tdivq\t%rcx\n\tretq\n";
        let functions = parse(Arch::X86_64, Format::Elf, "h.s", text);
        assert_eq!(functions.len(), 2);
        assert_eq!(functions[1].body.symbol, "second");
        assert_eq!(functions[1].body.insns.len(), 2);
    }

    #[test]
    fn semicolon_splits_instructions_while_keeping_prefixes_and_requiring_matched_barriers() {
        let text = "\t.text\n\t.type\tf,@function\nf:\n\tnop; divq %rsi\n\trep;stosq\n\t#APP\n\tretq\n\t.size\tf, .-f\n";
        let functions = parse(Arch::X86_64, Format::Elf, "semi.s", text);
        assert_eq!(functions.len(), 1);
        let body = &functions[0].body;
        let mnemonics: Vec<&str> = body.insns.iter().map(|i| i.mnemonic.as_str()).collect();
        assert_eq!(mnemonics, ["nop", "divq", "rep stosq", "retq"]);
        assert_eq!(body.barriers, 0);
    }

    #[test]
    fn parses_file_and_loc_source_locations() {
        let text = "\t.file\t\"unit.rs\"\n\
\t.file\t1 \"src/crypto\" \"sbox.rs\"\n\
\t.file\t2 \"src/util.rs\"\n\
\t.text\n\
\t.type\tlookup,@function\n\
lookup:\n\
\t.loc\t1 14 5 prologue_end\n\
\tmovzbl\t(%rsi,%rax,1), %eax\n\
\t.loc\t1 0 5 is_stmt 0\n\
\tnop\n\
\t.loc\t2 99 1\n\
\tretq\n\
\t.size\tlookup, .-lookup\n";
        let functions = parse(Arch::X86_64, Format::Elf, "sbox.s", text);
        assert_eq!(functions.len(), 1);
        let insns = &functions[0].body.insns;
        assert_eq!(insns.len(), 3);
        assert_eq!(insns[0].source_file.as_deref(), Some("src/crypto/sbox.rs"));
        assert_eq!(insns[0].source_line, Some(14));
        assert_eq!(insns[1].source_file, None);
        assert_eq!(insns[1].source_line, None);
        assert_eq!(insns[2].source_file.as_deref(), Some("src/util.rs"));
        assert_eq!(insns[2].source_line, Some(99));
    }
}
