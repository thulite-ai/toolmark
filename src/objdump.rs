//! Running `llvm-objdump` and reading what it prints.
//!
//! The gate writes no instruction decoder. It asks `llvm-objdump` three
//! things about the artifact and parses the text:
//!
//! 1. `--syms`: the symbol table, which gives each function its address,
//!    section and (on ELF) size.
//! 2. `--dynamic-reloc`: which table slots the dynamic linker fills with
//!    which symbol, so that a call through such a slot can be named.
//! 3. `-d -r -z`: the disassembly with relocations, read as a stream. Only
//!    the instructions inside the address ranges asked for are kept.
//!
//! Names are read raw. Demangling is done by [`crate::demangle`], the same
//! way in both modes.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdout, Command, ExitStatus, Stdio};

use crate::demangle::plain_target;
use crate::model::{Arch, Format};
use crate::report::count;
use crate::split::{self, Tie};

/// One symbol-table entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol {
    /// The archive member the symbol is in, empty for a plain file.
    pub member: String,
    /// Its address (an offset into its section in a relocatable object).
    pub address: u64,
    /// Its size, when the format records one and it is not zero.
    pub size: Option<u64>,
    /// The section it is in.
    pub section: String,
    /// The raw name.
    pub name: String,
    /// Whether the table marks it as a function defined in this file. A part
    /// of a function, such as `f.cold`, counts as one also without a mark.
    pub is_function: bool,
    /// Whether only this file can use the name.
    pub is_local: bool,
    /// Whether the name stands for one of several functions, which the program
    /// picks when it starts (`STT_GNU_IFUNC`).
    pub is_picked: bool,
}

/// The symbol table of an artifact: one file, or every member of an archive.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SymbolTable {
    /// The distinct `file format` strings seen, in order of appearance.
    pub formats: Vec<String>,
    /// How many files or archive members were listed.
    pub members: usize,
    /// Every entry.
    pub symbols: Vec<Symbol>,
}

/// The architecture and object format a `file format` string names.
#[must_use]
pub fn classify_format(file_format: &str) -> Option<(Arch, Format)> {
    let text = file_format.to_ascii_lowercase();
    let format = if text.starts_with("elf64") {
        Format::Elf
    } else if text.starts_with("mach-o") {
        Format::MachO
    } else {
        return None;
    };
    let arch = if text.contains("x86-64") || text.contains("x86_64") {
        Arch::X86_64
    } else if text.contains("aarch64") || text.contains("arm64") {
        // Big-endian and 32-bit-pointer variants are not covered.
        if text.contains("bigaarch64") || text.contains("arm64_32") {
            return None;
        }
        Arch::Aarch64
    } else if matches!(text.as_str(), "elf64-littleriscv" | "elf64-riscv") {
        Arch::Riscv64
    } else {
        return None;
    };
    Some((arch, format))
}

/// Splits a `path:\tfile format <name>` line into archive member and format.
fn file_header(line: &str) -> Option<(String, &str)> {
    let (path, format) = line.rsplit_once("file format ")?;
    let path = path.trim_end().strip_suffix(':')?;
    let member = path
        .strip_suffix(')')
        .and_then(|rest| rest.rsplit_once('('))
        .map_or_else(String::new, |(_, member)| member.to_owned());
    Some((member, format.trim()))
}

fn hex(text: &str) -> Option<u64> {
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| u64::from_str_radix(text, 16).ok())
        .flatten()
}

/// Parses the output of `llvm-objdump --syms`.
///
/// # Errors
/// Returns a message when the text holds no file header, or a line inside a
/// symbol table that does not have the expected shape.
pub fn parse_symbol_table(text: &str) -> Result<SymbolTable, String> {
    let mut table = SymbolTable::default();
    let mut member = String::new();
    let mut in_table = false;
    for line in text.lines() {
        if let Some((name, format)) = file_header(line) {
            member = name;
            in_table = false;
            table.members = table.members.saturating_add(1);
            if !table.formats.iter().any(|seen| seen == format) {
                table.formats.push(format.to_owned());
            }
            continue;
        }
        if line.trim() == "SYMBOL TABLE:" {
            in_table = true;
            continue;
        }
        if !in_table || line.trim().is_empty() {
            continue;
        }
        let symbol = symbol_line(line, &member)
            .ok_or_else(|| format!("unexpected line in the symbol table: `{line}`"))?;
        table.symbols.push(symbol);
    }
    if table.members == 0 {
        return Err("the disassembler printed no `file format` line for the artifact".to_owned());
    }
    mark_parts(&mut table.symbols);
    Ok(table)
}

/// LLVM gives no type to the parts that it splits off a function.
fn mark_parts(symbols: &mut [Symbol]) {
    let split = |symbol: &Symbol| {
        !symbol.is_function
            && !symbol.section.starts_with('*')
            && split::origins(&symbol.name).any(|(_, tie)| tie == Tie::Part)
    };
    if !symbols.iter().any(split) {
        return;
    }
    let functions: BTreeSet<(String, String)> = symbols
        .iter()
        .filter(|symbol| symbol.is_function)
        .map(|symbol| (symbol.member.clone(), symbol.name.clone()))
        .collect();
    for symbol in symbols.iter_mut().filter(|symbol| split(symbol)) {
        symbol.is_function = split::origins(&symbol.name).any(|(origin, tie)| {
            tie == Tie::Part && functions.contains(&(symbol.member.clone(), origin.to_owned()))
        });
    }
}

fn symbol_line(line: &str, member: &str) -> Option<Symbol> {
    // `<address> <7 flag characters> <section>[\t<size>] <name>`
    let (address, rest) = line.split_once(' ')?;
    let address = hex(address)?;
    let flags = rest.get(..7)?;
    let rest = rest.get(7..)?.strip_prefix(' ')?;
    let (section, size, name) = if let Some((section, tail)) = rest.split_once('\t') {
        let (size, name) = tail.split_once(' ').unwrap_or((tail, ""));
        (section, hex(size)?, name)
    } else {
        let (section, name) = rest.split_once(' ').unwrap_or((rest, ""));
        (section, 0, name)
    };
    let mut name = name;
    for visibility in [".hidden ", ".protected ", ".internal "] {
        if let Some(stripped) = name.strip_prefix(visibility) {
            name = stripped;
        }
    }
    Some(Symbol {
        member: member.to_owned(),
        address,
        size: (size > 0).then_some(size),
        section: section.to_owned(),
        name: name.to_owned(),
        is_function: flags.ends_with('F') && section != "*UND*",
        is_local: flags.starts_with('l'),
        is_picked: flags.get(4..5) == Some("i") && section != "*UND*",
    })
}

/// Whether `symbol` marks a place where code and data meet (`$x`, `$d`) and
/// names neither.
pub(crate) fn is_mark(arch: Arch, symbol: &Symbol) -> bool {
    arch != Arch::X86_64 && !symbol.is_function && crate::binsym::is_mapping_symbol(&symbol.name)
}

/// Parses the output of `llvm-objdump --dynamic-reloc` into a map from the
/// address of a table slot to the symbol the dynamic linker puts there.
#[must_use]
pub fn parse_dynamic_relocs(text: &str) -> BTreeMap<u64, String> {
    dynamic_slots(text, &(0..0))
}

/// Does the same for a file with the global offset table `table`, whose slots
/// can have relocations of the type that any pointer has.
pub(crate) fn dynamic_slots(text: &str, table: &std::ops::Range<u64>) -> BTreeMap<u64, String> {
    let mut slots = BTreeMap::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        let (Some(address), Some(kind), Some(symbol), None) =
            (words.next(), words.next(), words.next(), words.next())
        else {
            continue;
        };
        let Some(address) = hex(address) else {
            continue;
        };
        let fills_slot = kind.contains("GLOB_DAT")
            || kind.contains("JUMP_SLOT")
            || kind.contains("JMP_SLOT")
            || kind == "R_RISCV_64" && table.contains(&address);
        if !fills_slot || symbol.starts_with('*') {
            continue;
        }
        let name = plain_target(symbol);
        // An addend means the slot does not hold the symbol's own address.
        if name.contains("+0x") || name.contains("-0x") {
            continue;
        }
        slots.insert(address, name.to_owned());
    }
    slots
}

/// An address range to keep from the disassembly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Range {
    /// Archive member, empty for a plain file.
    pub member: String,
    /// Section name.
    pub section: String,
    /// First address.
    pub start: u64,
    /// One past the last address, or `None` for "to the end of the section".
    pub end: Option<u64>,
}

/// One relocation of an object file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reloc {
    /// The address of the bytes that it fills in.
    pub offset: u64,
    /// Its type, such as `R_X86_64_PLT32`.
    pub kind: String,
    /// The raw name of the symbol that it refers to.
    pub symbol: String,
    /// What is added to the address of the symbol.
    pub addend: i64,
}

/// One disassembled instruction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Decoded {
    /// Its address.
    pub address: u64,
    /// Its length in bytes.
    pub len: u64,
    /// The mnemonic, lowercased, prefixes joined.
    pub mnemonic: String,
    /// The operands, lowercased, without the comment and without the
    /// `<symbol>` note after a code address.
    pub operands: String,
    /// The address a branch or call operand names.
    pub target_address: Option<u64>,
    /// The `symbol` or `symbol+0x10` note printed after that address, raw.
    pub target_note: Option<String>,
    /// The address in the trailing comment, if the comment starts with one.
    pub comment_address: Option<u64>,
    /// The `symbol` note in the trailing comment, raw.
    pub comment_note: Option<String>,
    /// The relocations printed under the instruction.
    pub relocs: Vec<Reloc>,
    /// Source file path from `llvm-objdump --line-numbers`, when present.
    pub source_file: Option<String>,
    /// 1-based source line number from `llvm-objdump --line-numbers`, when present.
    pub source_line: Option<u32>,
}

/// What the disassembly held for one [`Range`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RangeDump {
    /// The instructions inside the range, in address order.
    pub insns: Vec<Decoded>,
    /// How many separate listings of the range's section had instructions in
    /// the range. More than one means the section name is not unique.
    pub listings: u32,
    /// Bytes inside the range that were not decoded as instructions.
    pub problems: Vec<String>,
}

/// Splits `text <note>` at the note, when `text` ends with one.
fn trailing_note(text: &str) -> (&str, Option<&str>) {
    let trimmed = text.trim_end();
    if let Some(body) = trimmed.strip_suffix('>')
        && let Some((before, note)) = body.rsplit_once(" <")
    {
        return (before.trim_end(), Some(note));
    }
    (trimmed, None)
}

fn leading_address(text: &str) -> Option<u64> {
    let word = text.split_whitespace().next()?;
    hex(word.strip_prefix("0x")?)
}

/// Whether a line holds only a prefix. LLVM prints `lock`, `xacquire` and
/// `xrelease` on a line of their own, before the instruction they belong to.
fn lone_prefix(mnemonic: &str, operands: &str) -> bool {
    operands.is_empty() && mnemonic.split(' ').all(crate::asm::x86_prefix)
}

/// Parses one instruction line, `<address>: <bytes>\t<mnemonic>\t<operands>`.
fn instruction_line(line: &str, arch: Arch, format: Format) -> Option<Decoded> {
    let (address, rest) = line.trim_start().split_once(':')?;
    let address = hex(address)?;
    let (bytes, text) = if arch == Arch::Riscv64 {
        // LLVM prints one 16/32-bit word or a sequence of individual bytes.
        // Never consume a hex-looking mnemonic like "add".
        let mut tail = rest.trim_start();
        let mut size = 0;
        while let Some(word) = tail.split_whitespace().next() {
            if !matches!(word.len(), 2 | 4 | 8) || hex(word).is_none() {
                break;
            }
            size += word.len();
            tail = tail.get(word.len()..)?.trim_start();
            if word.len() != 2 || size >= 8 {
                break;
            }
        }
        if !matches!(size, 4 | 8) {
            return None;
        }
        (rest.get(..rest.len().checked_sub(tail.len())?)?, tail)
    } else {
        rest.split_once('\t').unwrap_or((rest, ""))
    };
    let mut digits = 0_u64;
    for word in bytes.split_whitespace() {
        if !word.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        digits = digits.checked_add(u64::try_from(word.len()).ok()?)?;
    }
    if digits == 0 || !digits.is_multiple_of(2) {
        return None;
    }
    let text = text.replace('\t', " ");
    let comment_marker = match (arch, format) {
        (Arch::X86_64 | Arch::Riscv64, _) => " #",
        (Arch::Aarch64, Format::Elf) => " //",
        (Arch::Aarch64, Format::MachO) => " ;",
    };
    let (code, comment) = text
        .split_once(comment_marker)
        .map_or((text.as_str(), ""), |(code, comment)| (code, comment));
    let (mnemonic, rest) = crate::asm::mnemonic_and_rest(arch, code);
    let mut mnemonic = crate::rules::canonical(arch, mnemonic);
    let (operands, target_note) = trailing_note(rest);
    if arch == Arch::X86_64
        && !lone_prefix(&mnemonic, operands)
        && crate::asm::ambiguous_x86(&mnemonic, operands)
    {
        mnemonic.insert_str(0, "<unrecognized prefix> ");
    }
    let target_address = (target_note.is_some()
        || crate::rules::takes_code_target(arch, &mnemonic))
    .then_some(())
    .and_then(|()| {
        let last = operands.rsplit([' ', ',']).next()?;
        hex(last.strip_prefix("0x")?)
    });
    let comment = comment.trim();
    let (comment_text, comment_note) = trailing_note(comment);
    Some(Decoded {
        address,
        len: digits.checked_div(2)?,
        mnemonic,
        operands: operands
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase(),
        target_address,
        target_note: target_note.map(str::to_owned),
        comment_address: leading_address(comment_text),
        comment_note: comment_note.map(str::to_owned),
        relocs: Vec::new(),
        source_file: None,
        source_line: None,
    })
}

/// Parses a `llvm-objdump --line-numbers` source location header such as
/// `; src/lib.rs:42` (ignoring function-name lines like `; foo():`).
fn source_line_header(line: &str) -> Option<(String, u32)> {
    let body = line.strip_prefix("; ")?.trim();
    if body.ends_with("():") || body.is_empty() {
        return None;
    }
    let (file, line_str) = body.rsplit_once(':')?;
    let file = file.trim();
    if file.is_empty() || !line_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let line_num = line_str.parse::<u32>().ok()?;
    (line_num > 0).then(|| (file.to_owned(), line_num))
}

/// Whether `line` is a symbol label header like `0000000000001000 <sym>:`.
fn is_symbol_header(line: &str) -> bool {
    let Some((addr, rest)) = line.split_once(" <") else {
        return false;
    };
    hex(addr).is_some() && rest.ends_with(">:")
}

/// Parses one relocation line, `<address>:  <TYPE>\t<symbol>[+-addend]`.
fn relocation_line(line: &str) -> Option<Reloc> {
    let (address, rest) = line.trim_start().split_once(':')?;
    let offset = hex(address)?;
    let (kind, symbol) = rest.trim_start().split_once('\t')?;
    let kind = kind.trim();
    if !(kind.starts_with("R_") || kind.contains("_RELOC_")) {
        return None;
    }
    // LLVM names some labels `.L0 `, with a space that the symbol table has too.
    let mut symbol = symbol.trim_start();
    let mut addend = 0;
    for (sign, factor) in [("+0x", 1), ("-0x", -1)] {
        if let Some((name, number)) = symbol.rsplit_once(sign)
            && !name.is_empty()
            && let Some(number) = hex(number.trim_end())
        {
            symbol = name;
            addend = number.cast_signed().wrapping_mul(factor);
            break;
        }
    }
    Some(Reloc {
        offset,
        kind: kind.to_owned(),
        symbol: symbol.to_owned(),
        addend,
    })
}

struct Sweep<'a> {
    ranges: &'a [Range],
    dumps: Vec<RangeDump>,
    /// Ranges of the current section, by start address.
    order: Vec<usize>,
    next: usize,
    active: Vec<usize>,
    /// Ranges that already took instructions from the current listing.
    touched: Vec<usize>,
    pending: Option<Decoded>,
}

impl Sweep<'_> {
    /// Takes the next instruction, together with a prefix that was on the line
    /// before it.
    fn push(&mut self, mut insn: Decoded) {
        match self.pending.take() {
            Some(prefix)
                if lone_prefix(&prefix.mnemonic, &prefix.operands)
                    && prefix.address.saturating_add(prefix.len) == insn.address =>
            {
                insn.address = prefix.address;
                insn.len = insn.len.saturating_add(prefix.len);
                insn.mnemonic = format!("{} {}", prefix.mnemonic, insn.mnemonic);
            }
            before => {
                self.pending = before;
                self.flush();
            }
        }
        self.pending = Some(insn);
    }

    fn flush(&mut self) {
        let Some(insn) = self.pending.take() else {
            return;
        };
        while let Some(&idx) = self.order.get(self.next) {
            let starts = self
                .ranges
                .get(idx)
                .is_some_and(|r| r.start <= insn.address);
            if !starts {
                break;
            }
            self.active.push(idx);
            self.next = self.next.saturating_add(1);
        }
        let ranges = self.ranges;
        self.active.retain(|idx| {
            ranges
                .get(*idx)
                .is_some_and(|r| r.end.is_none_or(|end| insn.address < end))
        });
        let undecoded = insn.mnemonic.starts_with('<')
            || insn.mnemonic.starts_with('(')
            || insn.mnemonic.starts_with('.')
            || insn.mnemonic.is_empty()
            || lone_prefix(&insn.mnemonic, &insn.operands);
        for &idx in &self.active {
            let Some(dump) = self.dumps.get_mut(idx) else {
                continue;
            };
            if !self.touched.contains(&idx) {
                self.touched.push(idx);
                dump.listings = dump.listings.saturating_add(1);
            }
            if undecoded {
                dump.problems.push(format!(
                    "{} at 0x{:x} did not decode as an instruction (`{} {}`)",
                    count(insn.len, "byte"),
                    insn.address,
                    insn.mnemonic,
                    insn.operands
                ));
            }
            dump.insns.push(insn.clone());
        }
    }

    fn enter_section(&mut self, member: &str, section: &str) {
        self.flush();
        self.order = (0..self.ranges.len())
            .filter(|idx| {
                self.ranges
                    .get(*idx)
                    .is_some_and(|r| r.member == member && r.section == section)
            })
            .collect();
        let ranges = self.ranges;
        self.order
            .sort_by_key(|idx| ranges.get(*idx).map_or(0, |r| r.start));
        self.next = 0;
        self.active.clear();
        self.touched.clear();
    }
}

/// Reads the output of `llvm-objdump -d -r -z` from `reader` and returns, for
/// each of `ranges`, the instructions inside it.
///
/// # Errors
/// Returns a message when reading fails or a file header names a format the
/// gate does not know.
pub fn parse_disassembly(
    mut reader: impl BufRead,
    ranges: &[Range],
) -> Result<Vec<RangeDump>, String> {
    let mut sweep = Sweep {
        ranges,
        dumps: vec![RangeDump::default(); ranges.len()],
        order: Vec::new(),
        next: 0,
        active: Vec::new(),
        touched: Vec::new(),
        pending: None,
    };
    let mut member = String::new();
    let mut kind: Option<(Arch, Format)> = None;
    let mut in_section = false;
    let mut current_source: Option<(String, u32)> = None;
    let mut buffer = Vec::new();
    loop {
        buffer.clear();
        let read = reader
            .read_until(b'\n', &mut buffer)
            .map_err(|error| format!("reading the disassembly failed: {error}"))?;
        if read == 0 {
            break;
        }
        let line = String::from_utf8_lossy(&buffer);
        let line = line.trim_end_matches(['\n', '\r']);
        if let Some((name, format)) = file_header(line) {
            sweep.flush();
            sweep.order.clear();
            sweep.active.clear();
            member = name;
            in_section = false;
            current_source = None;
            kind =
                Some(classify_format(format).ok_or_else(|| {
                    format!("unsupported file format `{format}` in the disassembly")
                })?);
            continue;
        }
        if let Some(section) = line
            .strip_prefix("Disassembly of section ")
            .and_then(|rest| rest.strip_suffix(':'))
        {
            sweep.enter_section(&member, section);
            in_section = true;
            current_source = None;
            continue;
        }
        let Some((arch, format)) = kind else { continue };
        if !in_section || sweep.order.is_empty() {
            continue;
        }
        if is_symbol_header(line) {
            // A function starts here, so a prefix before it is not one of its own.
            sweep.flush();
            current_source = None;
            continue;
        }
        if let Some(source) = source_line_header(line) {
            current_source = Some(source);
            continue;
        }
        if let Some(mut insn) = instruction_line(line, arch, format) {
            if let Some((src_file, src_line)) = &current_source {
                insn.source_file = Some(src_file.clone());
                insn.source_line = Some(*src_line);
            }
            sweep.push(insn);
        } else if let Some(reloc) = relocation_line(line)
            && let Some(pending) = sweep.pending.as_mut()
        {
            pending.relocs.push(reloc);
        }
    }
    sweep.flush();
    Ok(sweep.dumps)
}

/// Finds `llvm-objdump`: the path given, else the `TOOLMARK_OBJDUMP`
/// environment variable, else the one in the active Rust toolchain
/// (`rustup component add llvm-tools`), else `llvm-objdump` on `PATH`.
///
/// # Errors
/// Returns a message naming every place that was tried.
pub fn find(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        return if path.is_file() {
            Ok(path.to_owned())
        } else {
            Err(format!(
                "the disassembler given with --objdump does not exist: {}",
                path.display()
            ))
        };
    }
    if let Some(path) = std::env::var_os("TOOLMARK_OBJDUMP").filter(|value| !value.is_empty()) {
        let path = PathBuf::from(path);
        return if path.is_file() {
            Ok(path)
        } else {
            Err(format!(
                "the disassembler named by TOOLMARK_OBJDUMP does not exist: {}",
                path.display()
            ))
        };
    }
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    if let Ok(output) = Command::new(rustc).args(["--print", "sysroot"]).output()
        && output.status.success()
    {
        let sysroot = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
        if let Ok(entries) = std::fs::read_dir(sysroot.join("lib").join("rustlib")) {
            let mut found: Vec<PathBuf> = entries
                .filter_map(Result::ok)
                .map(|entry| entry.path().join("bin").join("llvm-objdump"))
                .filter(|candidate| candidate.is_file())
                .collect();
            found.sort();
            if let Some(path) = found.into_iter().next() {
                return Ok(path);
            }
        }
    }
    let on_path = Command::new("llvm-objdump")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if on_path.is_ok_and(|status| status.success()) {
        return Ok(PathBuf::from("llvm-objdump"));
    }
    Err(
        "no llvm-objdump found: none given with --objdump or TOOLMARK_OBJDUMP, none in the active Rust toolchain (install it with `rustup component add llvm-tools`), and none on PATH"
            .to_owned(),
    )
}

/// The first line of `llvm-objdump --version` that names a version.
///
/// # Errors
/// Returns a message when the program cannot be run.
pub fn version(objdump: &Path) -> Result<String, String> {
    let text = capture(objdump, &["--version"], None)?;
    Ok(text
        .lines()
        .map(str::trim)
        .find(|line| line.to_ascii_lowercase().contains("version"))
        .unwrap_or("unknown version")
        .to_owned())
}

fn first_line(text: &str) -> &str {
    text.lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("")
        .trim()
}

/// What the disassembler reads.
#[derive(Clone, Copy)]
pub(crate) enum Artifact<'a> {
    File(&'a Path),
    /// One program of a universal file. The disassembler lists such a file in
    /// another form.
    Program(&'a [u8]),
}

/// Runs the disassembler and hands what it prints to `read`. Also returns how
/// it ended and what it wrote to its error stream.
fn run<T>(
    objdump: &Path,
    args: &[&str],
    artifact: Option<Artifact<'_>>,
    read: impl FnOnce(ChildStdout) -> Result<T, String>,
) -> Result<(Result<T, String>, ExitStatus, String), String> {
    let mut command = Command::new(objdump);
    command.args(args).stdin(Stdio::null());
    let input = match artifact {
        Some(Artifact::File(path)) => {
            command.arg(path);
            None
        }
        Some(Artifact::Program(bytes)) => {
            command.arg("-").stdin(Stdio::piped());
            Some(bytes)
        }
        None => None,
    };
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("cannot run the disassembler {}: {error}", objdump.display()))?;
    let (stdin, stderr) = (child.stdin.take(), child.stderr.take());
    let stdout = child.stdout.take();
    let (parsed, stderr) = std::thread::scope(|scope| {
        if let (Some(mut stdin), Some(bytes)) = (stdin, input) {
            // A disassembler that stops early says why itself.
            scope.spawn(move || stdin.write_all(bytes));
        }
        let stderr = scope.spawn(move || {
            let mut text = Vec::new();
            if let Some(mut stderr) = stderr {
                let _ = stderr.read_to_end(&mut text);
            }
            text
        });
        let parsed = match stdout {
            Some(stdout) => read(stdout),
            None => Err("the disassembler's output could not be read".to_owned()),
        };
        (parsed, stderr.join().unwrap_or_default())
    });
    let status = child
        .wait()
        .map_err(|error| format!("waiting for the disassembler failed: {error}"))?;
    let stderr = String::from_utf8_lossy(&stderr).into_owned();
    Ok((parsed, status, stderr))
}

/// Runs the disassembler and returns what it printed.
///
/// # Errors
/// Returns a message when it cannot be run, exits with a failure, or writes
/// anything to its error stream. A warning from the disassembler means the
/// listing may be incomplete, so it is never ignored.
pub fn capture(objdump: &Path, args: &[&str], artifact: Option<&Path>) -> Result<String, String> {
    print(objdump, args, artifact.map(Artifact::File))
}

/// As [`capture`], also for one program of a universal file.
pub(crate) fn print(
    objdump: &Path,
    args: &[&str],
    artifact: Option<Artifact<'_>>,
) -> Result<String, String> {
    let (text, status, stderr) = run(objdump, args, artifact, |mut stdout| {
        let mut text = Vec::new();
        let read = stdout.read_to_end(&mut text);
        read.map(|_| text)
            .map_err(|error| format!("reading from the disassembler failed: {error}"))
    })?;
    let args = args.join(" ");
    if !status.success() {
        return Err(format!(
            "the disassembler failed ({status}) on `{args}`: {}",
            first_line(&stderr)
        ));
    }
    if !stderr.trim().is_empty() {
        return Err(format!(
            "the disassembler reported a problem on `{args}`: {}",
            first_line(&stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&text?).into_owned())
}

/// The arguments of the disassembly run.
pub const DISASSEMBLE_ARGS: &[&str] = &["-d", "-r", "-z"];

/// The arguments of the disassembly run when `--source-lines` is enabled.
pub const DISASSEMBLE_SOURCE_LINE_ARGS: &[&str] = &["-d", "-r", "-z", "--line-numbers"];

/// Runs `llvm-objdump -d -r -z` on `artifact` and keeps the instructions in
/// `ranges`, reading the listing as it is produced.
///
/// # Errors
/// As [`capture`] and [`parse_disassembly`].
pub fn disassemble(
    objdump: &Path,
    artifact: &Path,
    ranges: &[Range],
) -> Result<Vec<RangeDump>, String> {
    disassemble_with_source_lines(objdump, artifact, ranges, false)
}

/// Runs `llvm-objdump` on `artifact`, optionally passing `--line-numbers` to
/// correlate disassembled instructions with debug source `file:line` info.
///
/// # Errors
/// As [`capture`] and [`parse_disassembly`].
pub fn disassemble_with_source_lines(
    objdump: &Path,
    artifact: &Path,
    ranges: &[Range],
    source_lines: bool,
) -> Result<Vec<RangeDump>, String> {
    list(objdump, Artifact::File(artifact), ranges, source_lines)
}

/// As [`disassemble_with_source_lines`], also for one program of a universal
/// file.
pub(crate) fn list(
    objdump: &Path,
    artifact: Artifact<'_>,
    ranges: &[Range],
    source_lines: bool,
) -> Result<Vec<RangeDump>, String> {
    let args = if source_lines {
        DISASSEMBLE_SOURCE_LINE_ARGS
    } else {
        DISASSEMBLE_ARGS
    };
    let (parsed, status, stderr) = run(objdump, args, Some(artifact), |stdout| {
        parse_disassembly(BufReader::new(stdout), ranges)
    })?;
    if parsed.is_err() && stderr.trim().is_empty() {
        // It could not write the rest, because the reader had stopped.
        return parsed;
    }
    if !status.success() {
        return Err(format!(
            "the disassembler failed ({status}) while disassembling: {}",
            first_line(&stderr)
        ));
    }
    if !stderr.trim().is_empty() {
        return Err(format!(
            "the disassembler reported a problem while disassembling: {}",
            first_line(&stderr)
        ));
    }
    parsed
}

#[cfg(test)]
mod tests {
    use super::{
        Range, classify_format, is_mark, parse_disassembly, parse_dynamic_relocs,
        parse_symbol_table,
    };
    use crate::model::{Arch, Format};

    #[test]
    fn file_formats() {
        assert_eq!(
            classify_format("elf64-x86-64"),
            Some((Arch::X86_64, Format::Elf))
        );
        assert_eq!(
            classify_format("elf64-littleaarch64"),
            Some((Arch::Aarch64, Format::Elf))
        );
        assert_eq!(
            classify_format("mach-o arm64"),
            Some((Arch::Aarch64, Format::MachO))
        );
        assert_eq!(
            classify_format("mach-o 64-bit x86-64"),
            Some((Arch::X86_64, Format::MachO))
        );
        for other in [
            "coff-x86-64",
            "elf32-i386",
            "elf64-bigaarch64",
            "wasm",
            "elf32-littleriscv",
        ] {
            assert_eq!(classify_format(other), None, "{other}");
        }
    }

    #[test]
    fn rv64_mixed_width_listings_and_unannotated_branches() {
        assert_eq!(
            classify_format("elf64-littleriscv"),
            Some((Arch::Riscv64, Format::Elf))
        );
        for line in [
            "  8: c589   c.beqz a1, 0x12",
            "  8: 89 c5\tc.beqz\ta1, 0x12 <f+0x12>",
        ] {
            let insn = super::instruction_line(line, Arch::Riscv64, Format::Elf).unwrap();
            assert_eq!(insn.len, 2);
            assert_eq!(insn.mnemonic, "c.beqz");
            assert_eq!(insn.target_address, Some(0x12));
        }
        let insn = super::instruction_line(
            " a: 33 85 b5 00  add a0, a1, a1",
            Arch::Riscv64,
            Format::Elf,
        )
        .unwrap();
        assert_eq!(insn.len, 4);
        assert_eq!(insn.mnemonic, "add");
    }

    #[test]
    fn elf_symbol_table() {
        let text = "\n/tmp/x/consumer:\tfile format elf64-x86-64\n\nSYMBOL TABLE:\n\
000000000004b8b8 l     O .got\t0000000000000000 fixture_ct_select$got\n\
0000000000013a10 l     F .text\t0000000000000020 _ZN8ct_prims10wipe_limbs17h6299051ea4373fa5E\n\
000000000000fe20 g     F .text\t0000000000000048 fixture_ct_select\n\
0000000000000000       F *UND*\t0000000000000000 memset\n\
0000000000000000 l    df *ABS*\t0000000000000000 unit.0\n\
0000000000001000 g     F .text\t0000000000000010 .hidden helper\n";
        let table = parse_symbol_table(text).unwrap();
        assert_eq!(table.formats, ["elf64-x86-64"]);
        assert_eq!(table.members, 1);
        assert_eq!(table.symbols.len(), 6);
        let select = &table.symbols[2];
        assert_eq!((select.address, select.size), (0xfe20, Some(0x48)));
        assert_eq!(select.section, ".text");
        assert!(select.is_function && select.member.is_empty());
        assert!(!table.symbols[0].is_function);
        assert!(
            !table.symbols[3].is_function,
            "an undefined symbol is not a body"
        );
        assert!(!table.symbols[4].is_function);
        assert_eq!(table.symbols[5].name, "helper");
    }

    #[test]
    fn archive_and_mach_o_symbol_tables() {
        let text = "\nlib.a(first.o):\tfile format mach-o arm64\n\nSYMBOL TABLE:\n\
0000000000000000 l     F __TEXT,__text ltmp0\n\
00000000000001a0 l     O __LD,__compact_unwind ltmp1\n\
0000000000000040 g     F __TEXT,__text _fixture_ct_select\n\
0000000000000000 g     F __TEXT,__text .hidden compiler_builtins::x\n\
\nlib.a(second.o):\tfile format mach-o arm64\n\nSYMBOL TABLE:\n\
0000000000000040 g     F __TEXT,__text _fixture_ct_select\n";
        let table = parse_symbol_table(text).unwrap();
        assert_eq!(table.members, 2);
        assert_eq!(table.formats, ["mach-o arm64"]);
        assert_eq!(table.symbols[2].member, "first.o");
        assert_eq!(table.symbols[2].size, None);
        assert_eq!(table.symbols[2].section, "__TEXT,__text");
        assert_eq!(table.symbols[3].name, "compiler_builtins::x");
        assert_eq!(table.symbols[4].member, "second.o");
    }

    #[test]
    fn a_part_without_a_type_is_code_of_its_function() {
        let mut text = "a.o:\tfile format elf64-littleaarch64\n\nSYMBOL TABLE:\n".to_owned();
        for (kind, section, name) in [
            ("F", ".text", "f"),
            (" ", ".text", "f.cold"),
            (" ", "*ABS*", "f.eh"),
            (" ", ".text", "f.part.0"),
            ("F", ".text", "f.isra.0"),
            (" ", ".text", "f.isra.0.cold"),
            (" ", ".text", "data"),
            (" ", ".text", "data.cold"),
            (" ", ".text", "$x"),
        ] {
            let line = format!("0000000000000000 l     {kind} {section}\t0000000000000004 {name}");
            text = format!("{text}{line}\n");
        }
        // The functions of another member do not count.
        text.push_str(
            "\nb.a(b.o):\tfile format elf64-littleaarch64\n\nSYMBOL TABLE:\n\
             0000000000000000 l       .text\t0000000000000004 f.cold\n",
        );
        let table = parse_symbol_table(&text).unwrap();
        let mut functions = table.symbols.iter().filter(|symbol| symbol.is_function);
        for name in ["f", "f.cold", "f.isra.0", "f.isra.0.cold"] {
            assert_eq!(functions.next().map(|symbol| &symbol.name[..]), Some(name));
        }
        assert_eq!(functions.next(), None);
        // Only some processors have marks between code and data.
        let marks = |arch| table.symbols.iter().filter(|s| is_mark(arch, s)).count();
        assert_eq!(
            [Arch::Aarch64, Arch::Riscv64, Arch::X86_64].map(marks),
            [1, 1, 0]
        );
    }

    #[test]
    fn symbol_table_errors() {
        assert!(parse_symbol_table("").is_err());
        let bad = "a.o:\tfile format elf64-x86-64\nSYMBOL TABLE:\nnot a symbol line\n";
        assert!(
            parse_symbol_table(bad)
                .unwrap_err()
                .contains("unexpected line")
        );
    }

    #[test]
    fn dynamic_relocations() {
        let text = "\nx:\tfile format elf64-x86-64\n\nDYNAMIC RELOCATION RECORDS\n\
000000000004ba70 R_X86_64_GLOB_DAT        memset\n\
000000000004ba78 R_X86_64_JUMP_SLOT       bzero@GLIBC_2.2.5\n\
000000000004ba80 R_X86_64_RELATIVE        *ABS*+0x1234\n\
000000000004ba88 R_X86_64_GLOB_DAT        thing+0x8\n";
        let slots = parse_dynamic_relocs(text);
        assert_eq!(slots.len(), 2);
        assert_eq!(slots[&0x4ba70], "memset");
        assert_eq!(slots[&0x4ba78], "bzero");
    }

    #[test]
    fn a_prefix_on_its_own_line_belongs_to_the_next_instruction() {
        let listing = "\nbin:\tfile format elf64-x86-64\n\nDisassembly of section .text:\n\n\
0000000000000000 <f>:\n\
       0: f2                           \txacquire\n\
       1: f0                           \tlock\n\
       2: 83 07 01                     \taddl\t$0x1, (%rdi)\n\
       5: f0                           \tlock\n\
       6: 0f b1 0f                     \tcmpxchgl\t%ecx, (%rdi)\n\
       9: c3                           \tretq\n\
       a: f0                           \tlock\n\n\
000000000000000b <g>:\n\
       b: 83 07 01                     \taddl\t$0x1, (%rdi)\n\
       e: f0                           \tlock\n";
        let range = |start, end| Range {
            member: String::new(),
            section: ".text".into(),
            start,
            end: Some(end),
        };
        let ranges = [range(0, 10), range(0, 11), range(11, 15)];
        let dumps = parse_disassembly(listing.as_bytes(), &ranges).unwrap();
        let read: Vec<_> = dumps[0]
            .insns
            .iter()
            .map(|insn| (insn.address, insn.len, insn.mnemonic.as_str()))
            .collect();
        assert_eq!(
            read,
            [
                (0, 5, "xacquire lock addl"),
                (5, 4, "lock cmpxchgl"),
                (9, 1, "retq")
            ]
        );
        assert_eq!(dumps[0].problems, [] as [String; 0]);
        // Without an instruction behind it, a prefix is not decoded.
        for (dump, at) in [(&dumps[1], "0xa"), (&dumps[2], "0xe")] {
            assert_eq!(dump.problems.len(), 1, "{:?}", dump.problems);
            assert!(dump.problems[0].contains(&format!("1 byte at {at} did not decode")));
        }
    }

    const X86: &str = "\nbin:\tfile format elf64-x86-64\n\nDisassembly of section .text:\n\n\
000000000000ff20 <fixture_reduce>:\n\
    ff20: 48 85 f6                     \ttestq\t%rsi, %rsi\n\
    ff23: 74 21                        \tje\t0xff46 <fixture_reduce+0x26>\n\
    ff25: 48 f7 f6                     \tdivq\t%rsi\n\
    ff28: f3 48 ab                     \trep\t\tstosq\t%rax, %es:(%rdi)\n\
    ff2b: ff 25 4b bb 03 00            \tjmpq\t*0x3bb4b(%rip)          # 0x4bc38 <memset$got>\n\
    ff31: e9 1b 39 00 00               \tjmp\t0x13a10 <_ZN8ct_prims10wipe_limbs17h6299051ea4373fa5E>\n\
    ff36: c3                           \tretq\n\
    ff37: cc                           \tint3\n\n\
000000000000ff38 <other>:\n\
    ff38: c3                           \tretq\n";

    #[test]
    fn x86_64_listing() {
        let ranges = [
            Range {
                member: String::new(),
                section: ".text".into(),
                start: 0xff20,
                end: Some(0xff37),
            },
            Range {
                member: String::new(),
                section: ".text".into(),
                start: 0xff38,
                end: None,
            },
            Range {
                member: String::new(),
                section: ".data".into(),
                start: 0xff20,
                end: None,
            },
        ];
        let dumps = parse_disassembly(X86.as_bytes(), &ranges).unwrap();
        let first = &dumps[0];
        assert_eq!(first.insns.len(), 7);
        assert_eq!(first.listings, 1);
        assert_eq!((first.insns[0].address, first.insns[0].len), (0xff20, 3));
        assert_eq!(first.insns[0].operands, "%rsi, %rsi");
        assert_eq!(first.insns[1].mnemonic, "je");
        assert_eq!(first.insns[1].operands, "0xff46");
        assert_eq!(first.insns[1].target_address, Some(0xff46));
        assert_eq!(
            first.insns[1].target_note.as_deref(),
            Some("fixture_reduce+0x26")
        );
        assert_eq!(first.insns[3].mnemonic, "rep stosq");
        assert_eq!(first.insns[3].operands, "%rax, %es:(%rdi)");
        assert_eq!(first.insns[4].operands, "*0x3bb4b(%rip)");
        assert_eq!(first.insns[4].comment_address, Some(0x4bc38));
        assert_eq!(first.insns[4].comment_note.as_deref(), Some("memset$got"));
        assert_eq!(
            first.insns[5].target_note.as_deref(),
            Some("_ZN8ct_prims10wipe_limbs17h6299051ea4373fa5E")
        );
        assert_eq!(first.insns[6].mnemonic, "retq");
        assert_eq!(first.problems, [] as [String; 0]);
        assert_eq!(dumps[1].insns.len(), 1);
        assert_eq!(dumps[2].insns, []);
    }

    #[test]
    fn relocatable_aarch64_listing_with_relocations() {
        let text = "\nlib.a(one.o):\tfile format elf64-littleaarch64\n\n\
Disassembly of section .text.fixture_reduce:\n\n\
0000000000000000 <fixture_reduce>:\n\
       0: b4000081     \tcbz\tx1, 0x10 <fixture_reduce+0x10>\n\
       4: 9ac10808     \tudiv\tx8, x0, x1\n\
       8: d28f82a8     \tmov\tx8, #0x7c15             // =31765\n\
       c: d65f03c0     \tret\n\
      10: 94000000     \tbl\t0x10 <fixture_reduce+0x10>\n\
\t\t0000000000000010:  R_AARCH64_CALL26\t.text.unlikely._RNvCs1_4core5panic\n\
      14: 14000000     \tb\t0x14 <fixture_reduce+0x14>\n\
\t\t0000000000000014:  R_AARCH64_JUMP26\tmemset\n\
      18: 00000000     \tudf\t#0x0\n\
      1c: 12345678     \t<unknown>\n\
\nlib.a(two.o):\tfile format elf64-littleaarch64\n\n\
Disassembly of section .text.fixture_reduce:\n\n\
0000000000000000 <fixture_reduce>:\n\
       0: d65f03c0     \tret\n";
        let range = |member: &str| Range {
            member: member.into(),
            section: ".text.fixture_reduce".into(),
            start: 0,
            end: Some(0x20),
        };
        let dumps = parse_disassembly(text.as_bytes(), &[range("one.o"), range("two.o")]).unwrap();
        let one = &dumps[0];
        assert_eq!(one.insns.len(), 8);
        assert_eq!(one.insns[0].operands, "x1, 0x10");
        assert_eq!(one.insns[0].target_address, Some(0x10));
        assert_eq!(one.insns[2].operands, "x8, #0x7c15");
        assert_eq!(
            one.insns[4].relocs,
            [super::Reloc {
                offset: 0x10,
                kind: "R_AARCH64_CALL26".to_owned(),
                symbol: ".text.unlikely._RNvCs1_4core5panic".to_owned(),
                addend: 0,
            }]
        );
        assert_eq!(one.insns[5].relocs[0].symbol, "memset");
        assert_eq!(one.problems.len(), 1, "{:?}", one.problems);
        assert!(one.problems[0].contains("0x1c"));
        assert_eq!(dumps[1].insns.len(), 1);
    }

    #[test]
    fn mach_o_listing_and_repeated_sections() {
        let text = "\nm.o:\tfile format mach-o arm64\n\nDisassembly of section __TEXT,__text:\n\n\
0000000000000000 <ltmp0>:\n\
       0: d65f03c0     \tret\n\n\
0000000000000004 <_f>:\n\
       4: 52820001     \tmov\tw1, #0x1000             ; =4096\n\
       8: 14000000     \tb\t0x8 <_f+0x4>\n\
\t\t0000000000000008:  ARM64_RELOC_BRANCH26\t_bzero\n\
\nDisassembly of section __TEXT,__text:\n\n\
0000000000000004 <_g>:\n\
       4: d65f03c0     \tret\n";
        let ranges = [Range {
            member: String::new(),
            section: "__TEXT,__text".into(),
            start: 4,
            end: Some(12),
        }];
        let dumps = parse_disassembly(text.as_bytes(), &ranges).unwrap();
        assert_eq!(dumps[0].insns.len(), 3);
        assert_eq!(dumps[0].insns[0].operands, "w1, #0x1000");
        let reloc = &dumps[0].insns[1].relocs[0];
        assert_eq!(
            (reloc.kind.as_str(), reloc.symbol.as_str()),
            ("ARM64_RELOC_BRANCH26", "_bzero")
        );
        assert_eq!(
            dumps[0].listings, 2,
            "the same section name was listed twice"
        );
    }

    #[test]
    fn unknown_format_is_an_error() {
        let text = "x.obj:\tfile format coff-x86-64\n";
        assert!(
            parse_disassembly(text.as_bytes(), &[])
                .unwrap_err()
                .contains("unsupported")
        );
    }

    #[test]
    fn parses_line_numbers_comments_without_affecting_range_coverage() {
        let text = "\nbin:\tfile format elf64-x86-64\n\nDisassembly of section .text:\n\n\
0000000000001000 <lookup>:\n\
; lookup():\n\
; src/sbox.rs:18\n\
    1000: 0f b6 04 06                  \tmovzbl\t(%rsi,%rax,1), %eax\n\
; src/sbox.rs:19\n\
    1004: c3                           \tretq\n";
        let ranges = [Range {
            member: String::new(),
            section: ".text".into(),
            start: 0x1000,
            end: Some(0x1005),
        }];
        let dumps = parse_disassembly(text.as_bytes(), &ranges).unwrap();
        let insns = &dumps[0].insns;
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0].source_file.as_deref(), Some("src/sbox.rs"));
        assert_eq!(insns[0].source_line, Some(18));
        assert_eq!(insns[1].source_file.as_deref(), Some("src/sbox.rs"));
        assert_eq!(insns[1].source_line, Some(19));
        assert_eq!(dumps[0].problems, [] as [String; 0]);
    }
}
