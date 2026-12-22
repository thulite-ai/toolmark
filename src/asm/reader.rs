//! Reads the statements of an assembly file in order.

use std::collections::{BTreeMap, BTreeSet};

use super::directives::{Effect, effect, holds_addresses};
use super::pieces::{AsmFile, Piece, Place, Target};
use super::sections::Sections;
use super::text::{self, Lines};
use super::{ambiguous_x86, mnemonic_and_rest, names, slot_symbol};
use crate::model::{Arch, Format, Insn};
use crate::rules;

/// A piece of code while the file still adds to it.
#[derive(Default)]
struct Open {
    piece: Piece,
    section: usize,
    /// Names that a `.type` directive calls functions and whose `.size` has not
    /// come. A function with such a name ends there and not at the next label.
    unsized_names: BTreeSet<String>,
    typed: bool,
    /// Another function started before the `.size` of this one.
    cut: bool,
    source: Option<(String, u32)>,
    /// Between `.data_region` and `.end_data_region`.
    in_data: bool,
    /// The labels that lead to whatever comes next.
    recent: Vec<String>,
}

pub(super) struct Reader {
    arch: Arch,
    format: Format,
    file: AsmFile,
    pieces: Vec<Open>,
    /// The piece that each section adds to.
    open: BTreeMap<usize, usize>,
    sections: Sections,
    /// Functions named by `.type`, with the line that does it.
    declared: BTreeMap<String, usize>,
    objects: BTreeSet<String>,
    /// Names that other files can use.
    exported: BTreeSet<String>,
    /// Functions that the program picks among several when it starts.
    picked: BTreeSet<String>,
    source_files: BTreeMap<u32, String>,
    macros: BTreeSet<String>,
    /// The end of the block of text being skipped, and how often it started.
    block: Option<(&'static str, usize)>,
    /// How many `.if` have no `.endif` yet.
    conditions: usize,
    /// The section in which the first of them stands.
    outside: usize,
    /// What makes the lines that follow mean something else.
    dialect: Option<String>,
    foreign: Option<String>,
    inline_asm: Option<usize>,
    line: usize,
    order: usize,
    /// The piece and the line of the last label or instruction.
    last: Option<usize>,
    last_line: usize,
}

/// Reads a whole file.
pub(super) fn read(arch: Arch, format: Format, path: &str, text: &str) -> AsmFile {
    let mut reader = Reader {
        arch,
        format,
        file: AsmFile::new(arch, format, path),
        pieces: Vec::new(),
        open: BTreeMap::new(),
        sections: Sections::new(),
        declared: BTreeMap::new(),
        objects: BTreeSet::new(),
        exported: BTreeSet::new(),
        picked: BTreeSet::new(),
        source_files: BTreeMap::new(),
        macros: BTreeSet::new(),
        block: None,
        conditions: 0,
        outside: 0,
        dialect: None,
        foreign: None,
        inline_asm: None,
        line: 0,
        order: 0,
        last: None,
        last_line: 0,
    };
    let mut lines = Lines::default();
    for (idx, line) in text.lines().enumerate() {
        reader.line = idx.saturating_add(1);
        if !lines.in_comment && reader.inline_asm_mark(line.trim()) {
            continue;
        }
        for statement in lines.statements(arch, format, line) {
            reader.statement(&statement);
        }
    }
    reader.finish()
}

fn first_word(code: &str) -> (&str, &str) {
    let end = code.find(char::is_whitespace).unwrap_or(code.len());
    let (word, rest) = code.split_at(end);
    (word, rest.trim())
}

fn decided(at: &str) -> String {
    format!("{at}: `.if` decides whether this code is there")
}

/// The address that a branch, a jump or a call names, as it is written.
fn code_target<'a>(arch: Arch, mnemonic: &str, operands: &'a str) -> Option<&'a str> {
    if !rules::takes_code_target(arch, mnemonic) || operands.starts_with('*') {
        return None;
    }
    let target = match arch {
        Arch::X86_64 => operands,
        // `jump symbol, register` names the register it may overwrite last.
        Arch::Riscv64 if mnemonic == "jump" => operands.split(',').next()?,
        Arch::Aarch64 | Arch::Riscv64 => operands.rsplit(',').next()?,
    };
    Some(target.trim()).filter(|target| !target.is_empty())
}

impl Reader {
    fn at(&self) -> String {
        format!("{}:{}", self.file.path, self.line)
    }

    fn here(&self) -> Option<usize> {
        self.open.get(&self.sections.here()).copied()
    }

    fn problem(&mut self, piece: Option<usize>, text: String) {
        if let Some(open) = piece.and_then(|id| self.pieces.get_mut(id))
            && !open.piece.problems.contains(&text)
        {
            open.piece.problems.push(text);
        }
    }

    /// Compilers put comments around inline assembly. A complete pair is a
    /// barrier.
    fn inline_asm_mark(&mut self, line: &str) -> bool {
        let comment = line.starts_with(['#', ';']);
        if matches!(line, "#APP" | "//APP") || (comment && line.ends_with("InlineAsm Start")) {
            self.inline_asm = self.here();
            return true;
        }
        if matches!(line, "#NO_APP" | "//NO_APP") || (comment && line.ends_with("InlineAsm End")) {
            if let Some(open) = self
                .inline_asm
                .take()
                .and_then(|id| self.pieces.get_mut(id))
            {
                open.piece.barriers = open.piece.barriers.saturating_add(1);
            }
            return true;
        }
        false
    }

    fn statement(&mut self, statement: &str) {
        let mut code = statement.trim();
        if self.skips(code) {
            return;
        }
        self.order = self.order.saturating_add(1);
        while let Some((label, rest)) = text::label(code) {
            self.label(label);
            self.order = self.order.saturating_add(1);
            code = rest.trim();
        }
        let (word, rest) = first_word(code);
        if let Some((name, value)) = text::assignment(code) {
            self.assign(name, value, code);
        } else if word.starts_with('.') {
            self.directive(word, rest, code);
        } else if !word.is_empty() {
            self.instruction(code);
        }
    }

    /// Whether the statement is in a block that defines a macro or is repeated.
    fn skips(&mut self, code: &str) -> bool {
        let (word, _) = first_word(code);
        let Some((end, depth)) = &mut self.block else {
            return false;
        };
        let nested = match *end {
            ".endm" => word == ".macro",
            _ => matches!(word, ".rept" | ".rep" | ".irp" | ".irpc"),
        };
        if nested {
            *depth = depth.saturating_add(1);
        } else if word == *end || (*end == ".endm" && word == ".endmacro") {
            *depth = depth.saturating_sub(1);
            if *depth == 0 {
                self.block = None;
            }
        }
        true
    }

    fn label(&mut self, name: String) {
        if !self.sections.in_code() {
            self.file.data.insert(name);
            return;
        }
        let current = self.here();
        let state = current.and_then(|id| self.pieces.get(id));
        if state.is_some_and(|open| open.in_data) {
            self.file.data.insert(name);
            return;
        }
        // No name starts with a digit. `1:` is a label, and so is `1$:` in some
        // assemblers.
        let digit = name.starts_with(|c: char| c.is_ascii_digit());
        let numbered = name.bytes().all(|b| b.is_ascii_digit());
        let declared = self.declared.get(&name).copied();
        let object = self.objects.contains(&name);
        let private = super::is_local_label(self.format, &name) && !self.exported.contains(&name);
        let local = digit || private;
        if declared.is_some() || !(local || object) {
            let function = state.filter(|open| !open.piece.symbol.is_empty());
            match (current, function) {
                // Another name for the same place.
                (Some(id), Some(open)) if open.piece.insns.is_empty() => {
                    self.name(id, name, declared.is_some());
                    return;
                }
                // `.size` ends this function, so the label is inside it.
                (Some(_), Some(open)) if open.typed && declared.is_none() => {}
                _ => {
                    self.begin(name, declared);
                    return;
                }
            }
        }
        // An object after a function that has no `.size` is not part of it.
        let ends = object && state.is_none_or(|open| !open.typed);
        let id = match current {
            Some(id) if !ends => id,
            _ => self.begin(String::new(), None),
        };
        if digit && !numbered {
            let text = format!(
                "{}: `{name}:` is a kind of label that this reader does not know",
                self.at()
            );
            self.problem(Some(id), text);
        }
        self.touch(id);
        let Some(open) = self.pieces.get_mut(id) else {
            return;
        };
        let index = open.piece.insns.len();
        let place = Place { piece: id, index };
        open.piece.joins.insert(index);
        open.recent.push(name.clone());
        if numbered {
            let places = self.file.numbered.entry(name).or_default();
            places.push((self.order, place));
        } else {
            self.file.labels.insert(name, place);
        }
    }

    /// Notes that the current line added to a piece.
    fn touch(&mut self, id: usize) {
        self.last = Some(id);
        self.last_line = self.line;
        if let Some(open) = self.pieces.get_mut(id) {
            open.piece.end_line = self.line;
        }
    }

    /// Gives the function that `id` starts one more name.
    fn name(&mut self, id: usize, name: String, typed: bool) {
        self.file.named.entry(name.clone()).or_insert(id);
        if let Some(open) = self.pieces.get_mut(id) {
            if typed {
                open.typed = true;
                open.unsized_names.insert(name.clone());
            }
            if open.piece.symbol.is_empty() {
                open.piece.symbol = name;
            } else {
                open.piece.aliases.push(name);
            }
        }
        self.touch(id);
    }

    /// Starts a new piece in the current section, a function if it has a name.
    fn begin(&mut self, symbol: String, declared: Option<usize>) -> usize {
        let section = self.sections.here();
        let id = self.pieces.len();
        if let Some(before) = self.open.insert(section, id)
            && let Some(open) = self.pieces.get_mut(before)
        {
            open.cut = !open.unsized_names.is_empty();
        }
        // The `.type` line is where the function starts if only directives
        // follow it.
        let start_line = declared
            .filter(|line| *line > self.last_line)
            .unwrap_or(self.line);
        self.pieces.push(Open {
            section,
            piece: Piece {
                start_line,
                end_line: self.line,
                ..Piece::default()
            },
            ..Open::default()
        });
        if self.conditions > 0 {
            self.problem(Some(id), decided(&self.at()));
        }
        if symbol.is_empty() {
            self.touch(id);
        } else {
            self.name(id, symbol, declared.is_some());
        }
        id
    }

    /// `.set name, value` and `name = value`.
    fn assign(&mut self, name: String, value: &str, code: &str) {
        self.file.mentioned.extend(names::in_expression(value));
        if name == "." {
            let text = format!(
                "{}: `{code}` leaves bytes in the function that are not decoded as instructions",
                self.at()
            );
            self.problem(self.here().filter(|_| self.sections.in_code()), text);
            return;
        }
        let values = self.file.values.entry(name).or_default();
        // In a condition the name can also stand for nothing.
        let none = Some(String::new()).filter(|_| self.conditions > 0);
        for value in none.into_iter().chain([text::name(value)]) {
            if !values.contains(&value) {
                values.push(value);
            }
        }
    }

    /// Notes the symbols that a directive names.
    fn mention(&mut self, word: &str, rest: &str) {
        let nth = |nth: usize| rest.split(',').nth(nth).unwrap_or("");
        let named = match word {
            ".cfi_personality" => nth(1),
            ".reloc" => nth(2),
            ".tlsdesccall" => rest,
            _ if holds_addresses(word) => rest,
            _ => "",
        };
        self.file.mentioned.extend(names::in_expression(named));
        let common = match word {
            ".comm" | ".lcomm" | ".largecomm" | ".tbss" => nth(0),
            ".zerofill" => nth(2),
            _ => return,
        };
        let common = Some(text::name(common)).filter(|name| !name.is_empty());
        self.file.common.extend(common);
    }

    /// The reader leaves out text that can name any symbol.
    fn unread(&mut self, what: &str) {
        let text = || format!("{}:{}: {what}", self.file.path, self.line);
        if self.file.unread.is_none() {
            self.file.unread = Some(text());
        }
    }

    fn directive(&mut self, word: &str, rest: &str, code: &str) {
        if self.sections.follow(code) {
            return;
        }
        self.mention(word, rest);
        match word {
            ".type" => self.declare(rest),
            ".size" => self.size(rest),
            ".globl" | ".global" | ".private_extern" | ".weak" | ".weak_definition" => {
                let names = rest.split(',').map(text::name);
                self.exported.extend(names.clone());
                // An assembler keeps these also when nothing uses them.
                if matches!(word, ".globl" | ".global") {
                    self.file.mentioned.extend(names);
                }
            }
            ".set" | ".equ" | ".equiv" | ".eqv" | ".weakref" => {
                if let Some((name, value)) = rest.split_once(',') {
                    self.assign(text::name(name), value, code);
                }
            }
            ".file" => {
                if let Some((id, path)) = source_file(rest) {
                    self.source_files.insert(id, path);
                }
            }
            ".loc" => {
                let source = self.source(rest);
                if let Some(open) = self.here().and_then(|id| self.pieces.get_mut(id)) {
                    open.source = source;
                }
            }
            ".macro" => {
                let name = rest.split([' ', '\t', ',']).next().unwrap_or("");
                self.macros.insert(name.to_ascii_lowercase());
                self.block = Some((".endm", 1));
            }
            ".rept" | ".rep" | ".irp" | ".irpc" => {
                self.unfollowed(word);
                self.unread(&format!("`{word}` repeats text that was not read"));
                self.block = Some((".endr", 1));
            }
            ".endif" => {
                self.same_section();
                self.conditions = self.conditions.saturating_sub(1);
            }
            ".else" | ".elseif" => self.same_section(),
            _ if word.starts_with(".if") => self.condition(),
            ".include" => {
                self.unread("`.include` takes in a file that was not read");
                self.foreign = Some(format!(
                    "{}: `.include` takes in a file that was not read",
                    self.at()
                ));
            }
            ".att_syntax" | ".code64" if rest.is_empty() || rest == "prefix" => {
                self.dialect = None;
            }
            ".intel_syntax" | ".att_syntax" | ".syntax" => {
                self.dialect = Some(format!(
                    "{}: `{code}` switches the assembler syntax; x86-64 assembly is read in AT&T syntax only",
                    self.at()
                ));
            }
            ".code16" | ".code16gcc" | ".code32" => {
                self.dialect = Some(format!(
                    "{}: `{word}` starts code that is not 64-bit",
                    self.at()
                ));
            }
            ".data_region" => self.data_region(),
            ".end_data_region" => {
                if let Some(open) = self.here().and_then(|id| self.pieces.get_mut(id)) {
                    open.in_data = false;
                    open.piece.breaks.push(open.piece.insns.len());
                }
            }
            _ => self.other_directive(word, rest),
        }
    }

    /// `.if` starts text that the assembler may leave out. It can hold anything,
    /// so the functions that are open here are not certain any more.
    fn condition(&mut self) {
        if self.conditions == 0 {
            self.outside = self.sections.here();
        }
        self.conditions = self.conditions.saturating_add(1);
        let open: Vec<usize> = self.open.values().copied().collect();
        for id in open {
            self.problem(Some(id), decided(&self.at()));
        }
    }

    /// A branch of the outermost `.if` ends here. If it changed the section, no
    /// one can tell what is code from here on.
    fn same_section(&mut self) {
        if self.conditions == 1 && self.sections.here() != self.outside {
            self.file.problems.push(format!(
                "{}: `.if` decides which section what follows is in",
                self.at()
            ));
        }
    }

    fn other_directive(&mut self, word: &str, rest: &str) {
        let marked = |open: &Open| open.in_data;
        match effect(self.arch, word, rest) {
            Effect::Quiet => {}
            Effect::Bytes => {
                let here = self.here().filter(|_| self.sections.in_code());
                if here.and_then(|id| self.pieces.get(id)).is_some_and(marked) {
                    return;
                }
                let text = format!(
                    "{}: `{word}` puts bytes in the function that are not decoded as instructions",
                    self.at()
                );
                self.problem(here, text);
            }
            Effect::Unknown => self.unfollowed(word),
        }
    }

    fn unfollowed(&mut self, word: &str) {
        let text = format!(
            "{}: `{word}` can change the code of the function, and this reader does not follow it",
            self.at()
        );
        self.problem(self.here().filter(|_| self.sections.in_code()), text);
    }

    /// What follows is marked as data. A label right before it leads to data.
    fn data_region(&mut self) {
        let at = self.at();
        let Some(id) = self.here() else { return };
        let Some(open) = self.pieces.get_mut(id) else {
            return;
        };
        open.in_data = true;
        let empty = open.piece.insns.is_empty() && !open.piece.symbol.is_empty();
        let mut leads = empty;
        for name in std::mem::take(&mut open.recent) {
            leads |= name.bytes().all(|b| b.is_ascii_digit());
            self.file.labels.remove(&name);
            self.file.data.insert(name);
        }
        if leads {
            let text = format!("{at}: data starts where code was expected");
            self.problem(Some(id), text);
        }
    }

    fn declare(&mut self, rest: &str) {
        let (name, kind) = match rest.split_once(',') {
            Some((name, kind)) => (name, kind),
            None => first_word(rest),
        };
        let name = text::name(name);
        let kind = kind.trim().trim_matches(['@', '%', '#', '"']);
        match kind {
            "function" | "STT_FUNC" | "2" => {
                self.declared.insert(name, self.line);
            }
            "gnu_indirect_function" | "STT_GNU_IFUNC" | "10" => {
                self.picked.insert(name.clone());
                self.declared.insert(name, self.line);
            }
            "notype" | "STT_NOTYPE" | "0" | "" => {}
            _ => {
                self.objects.insert(name);
            }
        }
    }

    /// `.size f, .-f` ends `f`, in whatever section the file is by now.
    fn size(&mut self, rest: &str) {
        let Some((name, value)) = rest.split_once(',') else {
            return;
        };
        let name = text::name(name);
        let Some(&id) = self.file.named.get(&name) else {
            return;
        };
        let ends_here = self.ends_here(id, value);
        let at = self.at();
        let line = self.line;
        let Some(open) = self.pieces.get_mut(id) else {
            return;
        };
        if self.open.get(&open.section) != Some(&id) {
            if open.cut {
                let text =
                    format!("{at}: `{name}` ends here, but another function starts inside it");
                self.problem(Some(id), text);
            }
            return;
        }
        open.unsized_names.remove(&name);
        if !open.unsized_names.is_empty() {
            return;
        }
        // Another piece may be between the code and this line.
        if self.last == Some(id) {
            open.piece.end_line = line;
        }
        self.open.remove(&open.section);
        if !ends_here {
            let text = format!("{at}: `.size` does not say that `{name}` ends here");
            self.problem(Some(id), text);
        }
    }

    /// Whether the value of a `.size` is the distance from the start of the piece
    /// to its last instruction so far.
    fn ends_here(&self, id: usize, value: &str) -> bool {
        let Some(open) = self.pieces.get(id) else {
            return false;
        };
        let Some((end, start)) = value.rsplit_once('-') else {
            return false;
        };
        let leads = |name: &str, index: usize| {
            self.file.labels.get(name) == Some(&Place { piece: id, index })
        };
        let start = text::name(start);
        let end = text::name(end);
        let from_start = self.file.named.get(&start) == Some(&id) || leads(&start, 0);
        let to_end = if end == "." {
            self.sections.here() == open.section
        } else {
            leads(&end, open.piece.insns.len())
        };
        from_start && to_end
    }

    /// Reads `.loc <file> <line> ...`. Line 0 is no source line.
    fn source(&self, rest: &str) -> Option<(String, u32)> {
        let mut words = rest.split_whitespace();
        let file: u32 = words.next()?.parse().ok()?;
        let line: u32 = words.next()?.parse().ok()?;
        let path = self.source_files.get(&file)?;
        (line > 0).then(|| (path.clone(), line))
    }

    fn instruction(&mut self, code: &str) {
        let (word, rest) = first_word(code);
        if first_word(rest).0 == ".req" {
            self.foreign = Some(format!(
                "{}: `{code}` gives a register another name",
                self.at()
            ));
            return;
        }
        if self.macros.contains(&word.to_ascii_lowercase()) {
            self.unread(&format!(
                "`{word}` is a macro, which this reader does not expand"
            ));
        } else if self.dialect.is_some() {
            self.unread("the syntax of the code from here on is not read");
        }
        if !self.sections.in_code() {
            let (mnemonic, rest) = mnemonic_and_rest(self.arch, code);
            let named = names::in_operands(self.arch, &mnemonic, rest);
            self.file.mentioned.extend(named);
            return;
        }
        let id = self
            .here()
            .unwrap_or_else(|| self.begin(String::new(), None));
        self.touch(id);
        let at = self.at();
        if self.macros.contains(&word.to_ascii_lowercase()) {
            let text = format!("{at}: `{word}` is a macro, which this reader does not expand");
            self.problem(Some(id), text);
            return;
        }
        for text in [self.dialect.clone(), self.foreign.clone()]
            .into_iter()
            .flatten()
        {
            self.problem(Some(id), text);
        }
        if self.conditions > 0 {
            self.problem(Some(id), decided(&at));
        }
        let (mnemonic, rest) = mnemonic_and_rest(self.arch, code);
        let raw = rest.split_whitespace().collect::<Vec<_>>().join(" ");
        let known = |b: u8| b.is_ascii_alphanumeric() || b"_.,{}= ".contains(&b);
        let operands = raw.to_ascii_lowercase();
        if !mnemonic.bytes().all(known) {
            let text = format!("{at}: `{code}` is not an instruction");
            self.problem(Some(id), text);
        } else if self.arch == Arch::X86_64 && ambiguous_x86(&mnemonic, &operands) {
            let text = format!("{at}: unrecognized or incomplete x86 prefix in `{code}`");
            self.problem(Some(id), text);
        }
        let shown = if raw.is_empty() {
            mnemonic.clone()
        } else {
            format!("{mnemonic} {raw}")
        };
        let mnemonic = rules::canonical(self.arch, mnemonic);
        let Some(open) = self.pieces.get_mut(id) else {
            return;
        };
        if open.in_data {
            let text = format!("{at}: `{code}` is an instruction among data");
            self.problem(Some(id), text);
            return;
        }
        if let Some(target) = code_target(self.arch, &mnemonic, &raw) {
            open.piece.targets.push(Target {
                insn: open.piece.insns.len(),
                text: text::name(target),
                quoted: target.starts_with('"'),
                order: self.order,
            });
        } else {
            let named = names::in_operands(self.arch, &mnemonic, &raw);
            self.file.mentioned.extend(named);
        }
        let (source_file, source_line) = open.source.clone().unzip();
        open.recent.clear();
        open.piece.insns.push(Insn {
            at,
            mnemonic,
            operands,
            shown,
            slot_symbol: slot_symbol(&raw),
            source_file,
            source_line,
            ..Insn::default()
        });
    }

    fn finish(mut self) -> AsmFile {
        for name in std::mem::take(&mut self.picked) {
            let id = self.pieces.len();
            let id = self.file.named.get(&name).copied().unwrap_or(id);
            if id == self.pieces.len() {
                let line = self.declared.get(&name).copied().unwrap_or_default();
                self.pieces.push(Open::default());
                self.name(id, name.clone(), false);
                if let Some(open) = self.pieces.get_mut(id) {
                    open.piece.start_line = line;
                    open.piece.end_line = line;
                }
            }
            let text = format!(
                "`{name}` stands for one of several functions, which the program picks when it starts; name those functions instead"
            );
            self.problem(Some(id), text);
        }
        self.file.pieces = self.pieces.into_iter().map(|open| open.piece).collect();
        // The start of a section is no symbol of its own.
        for name in self.sections.names() {
            self.file.mentioned.remove(name);
        }
        self.file.finish(self.exported);
        self.file
    }
}

/// Reads `<id> "<path>"` or `<id> "<dir>" "<name>" ...` after `.file`.
fn source_file(rest: &str) -> Option<(u32, String)> {
    let (id, rest) = first_word(rest);
    let id: u32 = id.parse().ok()?;
    let (first, rest) = text::quoted(rest)?;
    let path = match text::quoted(rest) {
        Some((name, _)) if first.is_empty() || name.starts_with('/') => name,
        Some((name, _)) => format!("{}/{name}", first.trim_end_matches('/')),
        None => first,
    };
    (!path.is_empty()).then_some((id, path))
}
