//! The code of each function in a file that `llvm-objdump` lists.
//!
//! The symbol table says where functions start and end. A jump or a call names
//! an address, a relocation, or a slot that the dynamic linker fills. Each is
//! turned back into the function that it leads to, so that a function is judged
//! together with the code that the compiler placed elsewhere.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use super::follow::Code;
use super::steps::{self, Step};
use crate::binsym::CodeMap;
use crate::model::{Arch, Body, Format, InputKind, Insn};
use crate::objdump::{self, Decoded, Range, RangeDump, Reloc, SymbolTable};
use crate::rules::{self, BranchKind};
use crate::split::{self, Tie};

/// One function of the symbol table.
pub(super) struct Function<'a> {
    /// Its raw names. Several symbols can share the code.
    pub(super) names: Vec<&'a str>,
    pub(super) range: Range,
    end: End,
    /// Those of its names that only this file, or this member, can use.
    pub(super) private: Vec<&'a str>,
    /// Whether the name stands for one of several functions.
    picked: bool,
}

/// What says where a function ends.
#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    Size,
    NextSymbol,
    /// The next function that a Mach-O file lists. It can be in another section.
    NextFunction,
    Section,
}

impl End {
    const fn note(self) -> &'static str {
        match self {
            Self::Size => "size from the symbol table",
            Self::NextSymbol => "up to the next symbol",
            Self::NextFunction => "up to the next function",
            Self::Section => "up to the end of the section",
        }
    }
}

impl Function<'_> {
    /// Whether `address` is behind its start and before its end. How far a
    /// function without an end goes is known once it is read.
    fn holds(&self, address: u64) -> bool {
        self.range.start <= address && self.range.end.is_none_or(|end| address < end)
    }

    /// Where it is, for messages.
    pub(super) fn place(&self) -> String {
        let mut place = format!("0x{:x} in {}", self.range.start, self.range.section);
        if !self.range.member.is_empty() {
            let _ = write!(place, " of {}", self.range.member);
        }
        place
    }
}

/// Where a jump or a call leads.
#[derive(Clone, Debug)]
enum Goal {
    /// To an address in this file.
    Place(Spot),
    /// To a symbol of another file.
    Named(String),
    /// To a place that cannot be told.
    Unclear(String),
}

/// An address in one section.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Spot {
    section: String,
    address: u64,
    /// What a relocation or the disassembler calls it.
    name: Option<String>,
    /// Whether it is among the calls to other files.
    stub: bool,
}

/// The instructions of one function, without the parts placed elsewhere.
struct Piece {
    insns: Vec<Insn>,
    /// The address of each instruction, and the end of the last one.
    addresses: Vec<u64>,
    goals: Vec<(usize, Goal)>,
    /// The jumps and calls through a register, each with the first instruction
    /// that puts the address together.
    made: Vec<(usize, usize)>,
}

impl Piece {
    fn index_of(&self, address: u64) -> Option<usize> {
        let found = self.addresses.binary_search(&address).ok()?;
        (found < self.insns.len()).then_some(found)
    }

    fn end(&self) -> u64 {
        self.addresses.last().copied().unwrap_or_default()
    }
}

/// The listing of one function, and what was read from it.
struct Listing {
    dump: RangeDump,
    piece: OnceCell<Result<Piece, Vec<String>>>,
}

/// Why the code of a function cannot be put together.
enum Stop {
    /// These functions were not listed yet.
    Load(Vec<usize>),
    /// The code was not read completely.
    Broken(Vec<String>),
}

/// The functions of one section, in the order of their addresses.
#[derive(Default)]
struct Section {
    functions: Vec<usize>,
    /// The furthest end of the functions up to each one.
    reach: Vec<u64>,
}

/// A name and the archive member it is in.
type Name<'a> = (&'a str, &'a str);

/// A linked file, an object file or an archive.
pub(super) struct Linked<'a> {
    arch: Arch,
    format: Format,
    table: &'a SymbolTable,
    pub(super) functions: Vec<Function<'a>>,
    /// The functions made from the function of a name, according to theirs.
    ties: BTreeMap<Name<'a>, Vec<(usize, Tie)>>,
    /// The functions by name.
    named: OnceCell<BTreeMap<Name<'a>, Vec<usize>>>,
    sections: BTreeMap<(String, String), Section>,
    /// Whether each section has addresses of its own, as in object files.
    relative: bool,
    /// The symbols behind slots and stubs, by address.
    imports: BTreeMap<u64, String>,
    /// Where a Mach-O file says that functions start.
    starts: Vec<u64>,
    /// The section and the address of each symbol, none for one of another file.
    places: OnceCell<BTreeMap<Name<'a>, Vec<(&'a str, u64)>>>,
    listings: BTreeMap<usize, Listing>,
}

impl<'a> Linked<'a> {
    pub(super) fn new(
        arch: Arch,
        format: Format,
        kind: InputKind,
        table: &'a SymbolTable,
        slots: BTreeMap<u64, String>,
        map: CodeMap,
    ) -> Self {
        let mut imports = slots;
        imports.extend(map.imports);
        let functions = functions(arch, table, &map.starts);
        let mut sections: BTreeMap<(String, String), Section> = BTreeMap::new();
        for (idx, function) in functions.iter().enumerate() {
            if function.picked {
                continue;
            }
            let range = &function.range;
            let section = sections
                .entry((range.member.clone(), range.section.clone()))
                .or_default();
            let before = section.reach.last().copied().unwrap_or(0);
            section.functions.push(idx);
            section
                .reach
                .push(before.max(range.end.unwrap_or(u64::MAX)));
        }
        let relative = format == Format::Elf
            && match kind {
                InputKind::RelocatableObject | InputKind::StaticArchive => true,
                InputKind::ReplayedListing => overlap(&functions),
                _ => false,
            };
        let mut ties: BTreeMap<Name<'a>, Vec<(usize, Tie)>> = BTreeMap::new();
        for (idx, member, name) in names(table, &functions) {
            for (origin, tie) in split::origins(name) {
                ties.entry((member, origin)).or_default().push((idx, tie));
            }
        }
        Self {
            arch,
            format,
            table,
            functions,
            ties,
            named: OnceCell::new(),
            sections,
            relative,
            imports,
            starts: map.starts,
            places: OnceCell::new(),
            listings: BTreeMap::new(),
        }
    }

    /// The code of a function with everything that belongs to it. `disassemble`
    /// lists what was not needed before.
    pub(super) fn code(
        &mut self,
        root: usize,
        disassemble: &mut impl FnMut(&[Range]) -> Result<Vec<RangeDump>, String>,
    ) -> Result<Code, Vec<String>> {
        loop {
            match self.function(root) {
                Ok(code) => return Ok(code),
                Err(Stop::Broken(problems)) => return Err(problems),
                Err(Stop::Load(more)) => {
                    self.load(more, disassemble).map_err(|error| vec![error])?;
                }
            }
        }
    }

    /// Lists functions in one run of the disassembler.
    pub(super) fn load(
        &mut self,
        wanted: impl IntoIterator<Item = usize>,
        disassemble: &mut impl FnMut(&[Range]) -> Result<Vec<RangeDump>, String>,
    ) -> Result<(), String> {
        let new: BTreeSet<usize> = wanted
            .into_iter()
            .filter(|idx| !self.listings.contains_key(idx))
            .collect();
        let mut ranges: Vec<Range> = new
            .iter()
            .filter_map(|idx| self.functions.get(*idx))
            .map(|function| function.range.clone())
            .collect();
        if ranges.is_empty() {
            return Ok(());
        }
        let tables = if self.listings.is_empty() {
            self.jump_tables()
        } else {
            Vec::new()
        };
        ranges.extend(tables);
        let mut dumps = disassemble(&ranges)?.into_iter();
        for idx in new {
            let listing = Listing {
                dump: dumps.next().unwrap_or_default(),
                piece: OnceCell::new(),
            };
            self.listings.insert(idx, listing);
        }
        for table in dumps {
            self.name_stubs(&table);
        }
        Ok(())
    }

    /// The sections that hold the calls to other files. The disassembler does not
    /// always name their entries. It does not know `.plt.sec`, which x86-64
    /// linkers write for programs with indirect branch tracking.
    fn jump_tables(&self) -> Vec<Range> {
        if self.format != Format::Elf || self.imports.is_empty() {
            return Vec::new();
        }
        [".plt", ".plt.sec", ".plt.got", ".plt.bnd"]
            .map(|section| Range {
                member: String::new(),
                section: section.to_owned(),
                start: 0,
                end: None,
            })
            .to_vec()
    }

    /// Names each entry of such a section after the slot that it jumps through.
    fn name_stubs(&mut self, table: &RangeDump) {
        let steps = steps::follow(self.arch, &table.insns);
        let mut entries = Vec::new();
        for (at, insn) in table.insns.iter().enumerate() {
            // x86-64 jumps through the slot with one instruction. The others
            // need one more to get its address.
            let (slot, first) = if let Some(Step::Slot(slot)) = steps.get(&at) {
                (Some(*slot), at.checked_sub(1))
            } else {
                let jumps = rules::base_mnemonic(&insn.mnemonic).starts_with("jmp");
                (insn.comment_address.filter(|_| jumps), Some(at))
            };
            let Some(name) = slot.and_then(|slot| self.imports.get(&slot)) else {
                continue;
            };
            let entry = |at: usize| table.insns.get(at);
            let mark = first.and_then(|at| entry(at.checked_sub(1)?));
            let mark = mark.filter(|mark| matches!(mark.mnemonic.as_str(), "endbr64" | "bti"));
            for start in first.and_then(entry).into_iter().chain(mark) {
                entries.push((start.address, name.clone()));
            }
        }
        self.imports.extend(entries);
    }

    /// The functions that the first run of the disassembler lists: `selected`,
    /// all that is tied to them by name, and the helpers of the linker. `shared`
    /// also asks for the code that LLVM took out of several functions.
    pub(super) fn first(&self, selected: &[usize], shared: bool) -> BTreeSet<usize> {
        let mut wanted: BTreeSet<usize> = selected.iter().copied().collect();
        wanted.extend((0..self.functions.len()).filter(|idx| self.beyond(*idx).is_some()));
        if shared {
            let members: BTreeSet<&str> = selected.iter().map(|idx| self.member(*idx)).collect();
            let all = self.functions.iter().enumerate();
            let shared = all.filter(|(_, function)| {
                function.names.iter().any(|name| split::shared(name))
                    && members.contains(function.range.member.as_str())
            });
            wanted.extend(shared.map(|(idx, _)| idx));
        }
        let tied = selected.iter().flat_map(|idx| self.made_from(*idx));
        wanted.extend(
            tied.filter(|(_, tie)| *tie != Tie::Copy)
                .map(|(idx, _)| idx),
        );
        wanted
    }

    /// The functions that were made from the function `idx` according to their
    /// names, and what each is to it.
    fn made_from(&self, idx: usize) -> impl Iterator<Item = (usize, Tie)> {
        let function = self.functions.get(idx);
        function.into_iter().flat_map(move |function| {
            let member = function.range.member.as_str();
            let tied = function.names.iter();
            let tied = tied.filter_map(move |name| self.ties.get(&(member, *name)));
            tied.flatten().copied()
        })
    }

    /// The instructions of one function as the disassembler listed them.
    fn piece(&self, idx: usize) -> Result<&Piece, Stop> {
        let (Some(function), Some(listing)) = (self.functions.get(idx), self.listings.get(&idx))
        else {
            return Err(Stop::Load(vec![idx]));
        };
        let piece = listing
            .piece
            .get_or_init(|| self.read(function, &listing.dump));
        piece
            .as_ref()
            .map_err(|problems| Stop::Broken(problems.clone()))
    }

    /// Reads a listing, or says why it is not complete.
    fn read(&self, function: &Function<'_>, dump: &RangeDump) -> Result<Piece, Vec<String>> {
        if function.picked {
            let name = function.names.first().copied().unwrap_or_default();
            return Err(vec![format!(
                "`{name}` stands for one of several functions, which the program picks when it starts; name those functions instead"
            )]);
        }
        let addresses = complete(function, dump).map_err(|found| self.explain(dump, found))?;
        let steps = steps::follow(self.arch, &dump.insns);
        let mut insns = Vec::with_capacity(dump.insns.len());
        let mut goals = Vec::new();
        let mut made = Vec::new();
        // The last address is where the last instruction ends.
        for (at, (decoded, _)) in dump.insns.iter().zip(addresses.iter().skip(1)).enumerate() {
            let mut insn = Insn {
                at: format!("0x{:x}", decoded.address),
                mnemonic: decoded.mnemonic.clone(),
                operands: decoded.operands.clone(),
                source_file: decoded.source_file.clone(),
                source_line: decoded.source_line,
                ..Insn::default()
            };
            insn.slot_symbol = self.slot(decoded, steps.get(&at));
            if let Some(goal) = self.goal(function, decoded, steps.get(&at)) {
                goals.push((at, goal));
            }
            if let Some(Step::Code(_, first) | Step::Symbol(_, first)) = steps.get(&at) {
                made.push((*first, at));
            }
            insns.push(insn);
        }
        Ok(Piece {
            insns,
            addresses,
            goals,
            made,
        })
    }

    /// Replaces many bytes that are no instructions by their cause, where it is
    /// known.
    fn explain(&self, dump: &RangeDump, mut problems: Vec<String>) -> Vec<String> {
        let jumps = |insn: &Decoded| {
            rules::base_mnemonic(&insn.mnemonic).starts_with("jmp")
                && insn.operands.starts_with('*')
        };
        let table = (self.arch, self.format) == (Arch::X86_64, Format::MachO)
            && !dump.problems.is_empty()
            && dump.insns.iter().any(jumps);
        if table {
            problems.truncate(1);
            problems.push(
                "the function jumps through a table, and compilers place such tables behind the code on macOS for x86-64; check the function in the compiler's assembly instead (`toolmark asm`)"
                    .to_owned(),
            );
        }
        problems
    }

    /// The symbol in the slot that an instruction reads.
    fn slot(&self, decoded: &Decoded, step: Option<&Step<'_>>) -> Option<String> {
        let mut relocs = decoded.relocs.iter().rev();
        if let Some(reloc) = relocs.find(|reloc| reloc.kind.contains("GOT")) {
            return Some(reloc.symbol.clone());
        }
        if let Some(Step::Slot(address)) = step {
            return self.imports.get(address).cloned();
        }
        if !decoded.operands.contains("(%rip)") {
            return None;
        }
        let address = decoded.comment_address;
        let named = address.and_then(|address| self.imports.get(&address));
        named.cloned().or_else(|| {
            let note = decoded.comment_note.as_deref()?;
            note.strip_suffix("$got").map(str::to_owned)
        })
    }

    /// Where a jump, a branch or a call goes.
    fn goal(
        &self,
        function: &Function<'_>,
        decoded: &Decoded,
        step: Option<&Step<'_>>,
    ) -> Option<Goal> {
        let note = decoded.target_note.as_deref();
        match step {
            Some(Step::Symbol(reloc, _)) => {
                return Some(self.by_symbol(function, reloc, reloc.addend));
            }
            Some(Step::Code(address, _)) => return Some(self.by_address(function, *address, note)),
            Some(Step::Slot(_)) | None => {}
        }
        // `*` marks a place in memory that holds the address.
        if !rules::takes_code_target(self.arch, &decoded.mnemonic)
            || decoded.operands.starts_with('*')
        {
            return None;
        }
        let reloc = decoded.relocs.iter().find(|reloc| {
            !reloc.kind.contains("GOT") && !reloc.kind.contains("RELAX") && reloc.symbol != "*ABS*"
        });
        let address = decoded.target_address;
        let Some(reloc) = reloc else {
            return Some(self.by_address(function, address?, note));
        };
        let end = decoded.address.saturating_add(decoded.len);
        // On x86-64 the operand of an instruction counts from the end of that
        // instruction. In a Mach-O file it also holds the addend.
        let addend = match (self.arch, self.format) {
            (Arch::X86_64, Format::Elf) => {
                let behind = end.wrapping_sub(reloc.offset);
                reloc.addend.wrapping_add_unsigned(behind)
            }
            (Arch::X86_64, Format::MachO) => {
                address.map_or(0, |to| to.wrapping_sub(end).cast_signed())
            }
            _ => reloc.addend,
        };
        Some(self.by_symbol(function, reloc, addend))
    }

    fn places_of<'s>(&'s self, member: &'s str, name: &'s str) -> Option<&'s [(&'a str, u64)]> {
        let places = self.places.get_or_init(|| places(self.arch, self.table));
        places.get(&(member, name)).map(Vec::as_slice)
    }

    /// The place that a relocation names: `addend` bytes behind a symbol.
    fn by_symbol(&self, function: &Function<'_>, reloc: &Reloc, addend: i64) -> Goal {
        let name = reloc.symbol.as_str();
        match self.places_of(&function.range.member, name) {
            None | Some([]) => Goal::Named(name.to_owned()),
            Some([(section, address)]) => Goal::Place(Spot {
                section: (*section).to_owned(),
                address: address.wrapping_add_signed(addend),
                // The name of a section says nothing about the code in it.
                name: Some(name.to_owned()).filter(|_| addend == 0 && name != *section),
                stub: false,
            }),
            Some(several) => Goal::Unclear(format!(
                "the file has {} symbols named `{}`; inspect the linked file, or build the object without linker relaxation",
                several.len(),
                name.trim_end()
            )),
        }
    }

    /// The place at `address`, which `note` describes.
    fn by_address(&self, function: &Function<'_>, address: u64, note: Option<&str>) -> Goal {
        let (base, inside) = match note.and_then(|note| note.rsplit_once("+0x")) {
            Some((base, _)) => (base, true),
            None => (note.unwrap_or_default(), false),
        };
        // The disassembler gives this name to a call to another file.
        if !inside && base.ends_with("@plt") {
            return Goal::Named(base.to_owned());
        }
        if let Some(name) = self.imports.get(&address) {
            return Goal::Named(name.clone());
        }
        Goal::Place(Spot {
            section: function.range.section.clone(),
            address,
            name: Some(base.to_owned()).filter(|base| !inside && !base.is_empty()),
            stub: [".plt", ".iplt", "__stub", "__auth_stub"]
                .iter()
                .any(|table| base.starts_with(table)),
        })
    }

    /// The function that starts at `spot`.
    fn starting_at(&self, member: &str, spot: &Spot) -> Option<usize> {
        self.near(member, spot, |function| {
            function.range.start == spot.address
        })
    }

    /// The name of the function that the helper `idx` of the linker leads to,
    /// if it is one.
    fn beyond(&self, idx: usize) -> Option<&'a str> {
        let function = self.functions.get(idx)?;
        let mut names = function.names.iter();
        names
            .find_map(|name| split::beyond(name))
            .filter(|_| self.arch == Arch::Aarch64)
    }

    /// Follows a goal through the helpers of the linker. Returns the last of
    /// them, or `from`, and where that one leads.
    fn through_helpers<'s>(
        &'s self,
        mut from: usize,
        mut goal: &'s Goal,
    ) -> Result<(usize, &'s Goal), Stop> {
        let mut seen = BTreeSet::new();
        while let Goal::Place(spot) = goal
            && let Some(helper) = self.starting_at(self.member(from), spot)
            && self.beyond(helper).is_some()
            && seen.insert(helper)
        {
            let piece = match self.piece(helper) {
                Ok(piece) => piece,
                Err(Stop::Broken(_)) => break,
                Err(load) => return Err(load),
            };
            let last = piece.insns.len().checked_sub(1);
            let next = piece.goals.last().filter(|(at, _)| Some(*at) == last);
            let Some((_, next)) = next.filter(|_| self.only_jumps(helper)) else {
                break;
            };
            (from, goal) = (helper, next);
        }
        Ok((from, goal))
    }

    /// Whether the function `idx` does nothing but jump on. It may change the two
    /// registers that are set aside for this.
    fn only_jumps(&self, idx: usize) -> bool {
        let listing = self.listings.get(&idx).into_iter();
        // The address that it loads can lie behind the jump.
        let code: Vec<&Decoded> = listing
            .flat_map(|listing| &listing.dump.insns)
            .take_while(|insn| !insn.mnemonic.starts_with('.'))
            .collect();
        let Some((jump, before)) = code.split_last() else {
            return false;
        };
        matches!(jump.mnemonic.as_str(), "b" | "br")
            && before.iter().all(|insn| match insn.mnemonic.as_str() {
                "bti" | "nop" => true,
                "adrp" | "adr" | "add" | "ldr" | "mov" | "movk" => {
                    insn.operands.starts_with("x16,") || insn.operands.starts_with("x17,")
                }
                _ => false,
            })
    }

    /// The function around `spot`, the innermost one if there are several.
    fn around(&self, member: &str, spot: &Spot) -> Option<usize> {
        self.near(member, spot, |function| function.holds(spot.address))
    }

    /// The nearest function that starts at or before `spot` and that `wanted`
    /// takes.
    fn near(
        &self,
        member: &str,
        spot: &Spot,
        wanted: impl Fn(&Function<'_>) -> bool,
    ) -> Option<usize> {
        let within = |section: &Section| {
            let after = section.functions.partition_point(|idx| {
                let function = self.functions.get(*idx);
                function.is_some_and(|function| function.range.start <= spot.address)
            });
            let before = section.functions.iter().zip(&section.reach).take(after);
            before
                .rev()
                .take_while(|(_, reach)| **reach > spot.address)
                .map(|(idx, _)| *idx)
                .find(|idx| self.functions.get(*idx).is_some_and(&wanted))
        };
        let own = (member.to_owned(), spot.section.clone());
        let found = self.sections.get(&own).and_then(within);
        if found.is_some() || self.relative {
            return found;
        }
        self.sections
            .iter()
            .filter(|((home, _), _)| home == member)
            .find_map(|(_, section)| within(section))
    }

    /// Whether `spot` is in the code of the function `idx`.
    fn is_in(&self, idx: usize, spot: &Spot) -> bool {
        self.functions.get(idx).is_some_and(|function| {
            function.holds(spot.address)
                && (!self.relative || function.range.section == spot.section)
                && self.listings.get(&idx).is_none_or(|listing| {
                    let end = |insn: &Decoded| insn.address.saturating_add(insn.len);
                    listing
                        .dump
                        .insns
                        .last()
                        .is_none_or(|last| spot.address < end(last))
                })
        })
    }

    /// Whether the piece `from` calls the function `to`. LLVM turns some cold
    /// code into a function of its own.
    fn calls(&self, from: usize, to: usize) -> Result<bool, Stop> {
        let member = self.member(from);
        let piece = self.piece(from)?;
        Ok(piece.goals.iter().any(|(at, goal)| {
            matches!(goal, Goal::Place(spot) if self.starting_at(member, spot) == Some(to))
                && piece
                    .insns
                    .get(*at)
                    .is_some_and(|insn| rules::is_call(self.arch, insn))
        }))
    }

    fn member(&self, idx: usize) -> &str {
        self.functions
            .get(idx)
            .map_or("", |function| function.range.member.as_str())
    }

    /// The parts of the function `idx` according to their names.
    fn named_parts(&self, idx: usize) -> Result<Vec<usize>, Stop> {
        let mut parts = Vec::new();
        for (part, tie) in self.made_from(idx) {
            if tie == Tie::Part && !self.calls(idx, part)? && self.owns(idx, part)? {
                parts.push(part);
            }
        }
        Ok(parts)
    }

    /// The functions called `name` in one member.
    fn named<'s>(&'s self, member: &'s str, name: &'s str) -> &'s [usize] {
        let named = self.named.get_or_init(|| {
            let mut named: BTreeMap<Name<'a>, Vec<usize>> = BTreeMap::new();
            for (idx, member, name) in names(self.table, &self.functions) {
                named.entry((member, name)).or_default().push(idx);
            }
            named
        });
        named.get(&(member, name)).map_or(&[], Vec::as_slice)
    }

    /// The function that `name` leads to in one member of an archive, if no other
    /// member can define it.
    fn own(&self, member: &str, name: &str) -> Option<usize> {
        let [_] = self.places_of(member, name)? else {
            return None;
        };
        let [one] = self.named(member, name) else {
            return None;
        };
        let function = self.functions.get(*one)?;
        function.private.contains(&name).then_some(*one)
    }

    /// Whether `part` belongs to the function `idx` and not to another one of
    /// the same name. The jumps between a function and a part tell, where there
    /// are any.
    fn owns(&self, idx: usize, part: usize) -> Result<bool, Stop> {
        let member = self.member(part);
        let Some(part_names) = self.functions.get(part).map(|part| &part.names) else {
            return Ok(false);
        };
        let origins = part_names.iter().flat_map(|name| split::origins(name));
        let others: BTreeSet<usize> = origins
            .filter(|(_, tie)| *tie == Tie::Part)
            .flat_map(|(origin, _)| self.named(member, origin))
            .copied()
            .filter(|other| *other != idx)
            .collect();
        if others.is_empty() || self.joined_by_jump(idx, part)? {
            return Ok(true);
        }
        for other in others {
            if self.joined_by_jump(other, part)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether a jump leads from one of the two functions into the other.
    fn joined_by_jump(&self, one: usize, other: usize) -> Result<bool, Stop> {
        for (from, to) in [(one, other), (other, one)] {
            let piece = self.piece(from)?;
            let leads = piece.goals.iter().any(|(_, goal)| match goal {
                Goal::Place(spot) => self.is_in(to, spot),
                _ => false,
            });
            if leads {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The functions that make up the code of `root`, `root` first.
    fn members(&self, root: usize) -> Result<Vec<usize>, Stop> {
        let mut members = vec![root];
        let mut next = 0_usize;
        while let Some(&idx) = members.get(next) {
            next = next.saturating_add(1);
            let member = self.member(idx);
            let piece = self.piece(idx)?;
            for (at, goal) in &piece.goals {
                let Goal::Place(spot) = goal else { continue };
                let calls = piece
                    .insns
                    .get(*at)
                    .is_none_or(|insn| rules::is_call(self.arch, insn));
                if calls || members.iter().any(|idx| self.is_in(*idx, spot)) {
                    continue;
                }
                // A jump to the start of a function is a tail call. The code of a
                // function without a size can end before the jump gets there.
                if self.starting_at(member, spot).is_none() {
                    let around = self.around(member, spot);
                    members.extend(around.filter(|idx| !members.contains(idx)));
                }
            }
            // A part is known by its name. A jump table can lead to one that no
            // jump names.
            for part in self.named_parts(idx)? {
                if !members.contains(&part) {
                    members.push(part);
                }
            }
        }
        Ok(members)
    }

    /// Puts together the code of the function `root`.
    fn function(&self, root: usize) -> Result<Code, Stop> {
        let members = self.members(root)?;
        let mut starts = Vec::with_capacity(members.len());
        let mut total = 0_usize;
        for idx in &members {
            starts.push(total);
            total = total.saturating_add(self.piece(*idx)?.insns.len());
        }
        let mut code = Code {
            body: Body::default(),
            callees: BTreeMap::new(),
            unnamed: Vec::new(),
        };
        let mut problems = Vec::new();
        let mut made = Vec::new();
        for (idx, start) in members.iter().zip(&starts) {
            let piece = self.piece(*idx)?;
            code.body.insns.extend(piece.insns.iter().cloned());
            if *start > 0 {
                code.body.parts.push(*start);
                code.body.join_points.insert(*start);
                // Each section of an object file starts at address 0.
                if let Some(function) = self.functions.get(*idx).filter(|_| self.relative) {
                    for insn in code.body.insns.iter_mut().skip(*start) {
                        let _ = write!(insn.at, " in {}", function.range.section);
                    }
                }
            }
            let shift = |at: &usize| start.saturating_add(*at);
            made.extend(
                piece
                    .made
                    .iter()
                    .map(|(first, at)| (shift(first), shift(at))),
            );
            for (at, insn) in piece.insns.iter().enumerate() {
                let slot = insn.slot_symbol.as_deref().filter(|_| self.relative);
                if let Some(callee) = slot.and_then(|name| self.own(self.member(*idx), name)) {
                    code.callees.insert(start.saturating_add(at), callee);
                }
            }
            for (at, goal) in &piece.goals {
                let at = start.saturating_add(*at);
                let Some(insn) = code.body.insns.get_mut(at) else {
                    continue;
                };
                let call = rules::is_call(self.arch, insn);
                match self.lead(*idx, (goal, call), &members, &starts)? {
                    Lead::Local(to) => {
                        insn.target_local = Some(to);
                        code.body.join_points.insert(to);
                    }
                    Lead::Function(callee, name) => {
                        insn.target_symbol = Some(name);
                        if let Some(callee) = callee {
                            code.callees.insert(at, callee);
                        }
                    }
                    Lead::Unnamed => code.unnamed.push(at),
                    Lead::Lost(why) => {
                        problems.push(format!("{}: `{}` {why}", insn.at, insn.text()));
                    }
                }
            }
        }
        if !problems.is_empty() {
            return Err(Stop::Broken(problems));
        }
        // A jump through a register can land anywhere in the body.
        if self.distrust(&mut code, &made) {
            code.body.join_points = (0..total).collect();
        }
        if let Some(function) = self.functions.get(root) {
            let mut names = function.names.iter().map(|name| (*name).to_owned());
            code.body.symbol = names.next().unwrap_or_default();
            code.body.aliases = names.collect();
        }
        code.body.place = self.describe(&members)?;
        Ok(code)
    }

    /// Forgets where a jump or a call through a register goes if a jump can lead
    /// behind an instruction that puts the address together, with something else
    /// in the register. Returns whether a jump can go anywhere.
    fn distrust(&self, code: &mut Code, made: &[(usize, usize)]) -> bool {
        let mut anywhere = false;
        for _ in 0..2 {
            for &(first, at) in made {
                let second = first.saturating_add(1);
                // No jump table leads between the two instructions of a RISC-V call.
                let whole = self.arch == Arch::Riscv64 && second == at;
                let joins = &code.body.join_points;
                if (whole || !anywhere) && !(second..=at).any(|at| joins.contains(&at)) {
                    continue;
                }
                code.callees.remove(&at);
                let Some(insn) = code.body.insns.get_mut(at) else {
                    continue;
                };
                insn.target_local = None;
                // One way still leads there.
                if let Some(name) = insn.target_symbol.take()
                    && let Some(insn) = code.body.insns.get_mut(first)
                {
                    insn.slot_symbol = Some(name);
                }
            }
            anywhere =
                code.body.insns.iter().any(|insn| {
                    rules::branch_kind(self.arch, insn) == Some(BranchKind::IndirectJump)
                });
        }
        anywhere
    }

    /// What a goal is for the function that `members` make up.
    fn lead(
        &self,
        from: usize,
        (goal, call): (&Goal, bool),
        members: &[usize],
        starts: &[usize],
    ) -> Result<Lead, Stop> {
        let (last, goal) = self.through_helpers(from, goal)?;
        let lead = self.direct_lead(last, (goal, call), members, starts)?;
        Ok(match (lead, self.beyond(last)) {
            // The name of a helper also says where it leads.
            (Lead::Unnamed | Lead::Lost(_), Some(name)) if last != from => {
                Lead::Function(Some(last), name.to_owned())
            }
            (lead, _) => lead,
        })
    }

    fn direct_lead(
        &self,
        from: usize,
        (goal, call): (&Goal, bool),
        members: &[usize],
        starts: &[usize],
    ) -> Result<Lead, Stop> {
        let spot = match goal {
            Goal::Named(name) => return Ok(Lead::Function(None, name.clone())),
            Goal::Unclear(why) => return Ok(Lead::Lost(format!("cannot be followed: {why}"))),
            Goal::Place(spot) => spot,
        };
        let member = self.member(from);
        let function = self.starting_at(member, spot);
        if !call || function.is_none() {
            for (idx, start) in members.iter().zip(starts) {
                if !self.is_in(*idx, spot) {
                    continue;
                }
                return Ok(match self.piece(*idx)?.index_of(spot.address) {
                    Some(at) => Lead::Local(start.saturating_add(at)),
                    None => Lead::Lost(format!(
                        "goes to 0x{:x}, where no instruction starts",
                        spot.address
                    )),
                });
            }
        }
        if let Some(helper) = function
            && let Some(name) = self.beyond(helper)
        {
            // Its instructions do not say where it goes, but its name does.
            let callee = match self.named(member, name) {
                [one] if self.only_jumps(helper) => Some(*one),
                [] if self.only_jumps(helper) => None,
                _ => Some(helper),
            };
            return Ok(Lead::Function(callee, name.to_owned()));
        }
        let given = spot.name.as_deref();
        if let Some(idx) = function
            && let Some(function) = self.functions.get(idx)
        {
            let given = given.filter(|name| function.names.contains(name));
            let name = given.or_else(|| function.names.first().copied());
            // The linker may take another definition of a name that other files
            // can use.
            let exact = !self.relative || given.is_none_or(|name| function.private.contains(&name));
            return Ok(Lead::Function(
                exact.then_some(idx),
                name.unwrap_or_default().to_owned(),
            ));
        }
        // The disassembler also gives the names of sections.
        if let Some(name) = given.filter(|name| self.places_of(member, name).is_some()) {
            return Ok(Lead::Function(None, name.to_owned()));
        }
        // A Mach-O file lists its functions also after `strip` took their names.
        if call || spot.stub || self.starts.binary_search(&spot.address).is_ok() {
            return Ok(Lead::Unnamed);
        }
        Ok(Lead::Lost(format!(
            "goes to 0x{:x}, which is in no function that the symbol table names (is the file stripped?)",
            spot.address
        )))
    }

    /// Says where a function and its parts are.
    fn describe(&self, members: &[usize]) -> Result<String, Stop> {
        const SHOWN: usize = 4;
        let mut text = String::new();
        for (nth, idx) in members.iter().enumerate() {
            let Some(function) = self.functions.get(*idx) else {
                continue;
            };
            if nth >= SHOWN {
                let more = members.len().saturating_sub(SHOWN);
                let _ = write!(text, " and {}", crate::report::count(more, "more part"));
                break;
            }
            let last = nth.saturating_add(1) == members.len();
            text.push_str(match nth {
                0 => "",
                _ if last => " and ",
                _ => ", ",
            });
            if nth > 0
                && let Some(name) = function.names.first()
            {
                let _ = write!(text, "{name} at ");
            }
            let piece = self.piece(*idx)?;
            let range = &function.range;
            let _ = write!(
                text,
                "0x{:x}..0x{:x} ({} bytes, {} instructions, {}) in {}",
                range.start,
                piece.end(),
                piece.end().saturating_sub(range.start),
                piece.insns.len(),
                function.end.note(),
                range.section
            );
            if !range.member.is_empty() {
                let _ = write!(text, " of {}", range.member);
            }
        }
        Ok(text)
    }
}

/// What a jump or a call is for one function.
enum Lead {
    /// It stays in the function.
    Local(usize),
    /// It goes to another function, which the file may hold.
    Function(Option<usize>, String),
    Unnamed,
    Lost(String),
}

/// Every name of every function, with the member it is in.
fn names<'a>(
    table: &'a SymbolTable,
    functions: &[Function<'a>],
) -> impl Iterator<Item = (usize, &'a str, &'a str)> {
    // The names of the members live as long as the symbol table does.
    let members: BTreeSet<&'a str> = table
        .symbols
        .iter()
        .map(|symbol| symbol.member.as_str())
        .collect();
    functions
        .iter()
        .enumerate()
        .flat_map(move |(idx, function)| {
            let member = members.get(function.range.member.as_str()).copied();
            let member = member.unwrap_or_default();
            let names = function.names.clone();
            names.into_iter().map(move |name| (idx, member, name))
        })
}

/// Whether functions of two sections of one member have the same addresses.
fn overlap(functions: &[Function<'_>]) -> bool {
    let mut ranges: Vec<&Range> = functions
        .iter()
        .filter(|function| !function.picked)
        .map(|function| &function.range)
        .collect();
    ranges.sort_by_key(|range| (&range.member, range.start));
    let mut member = "";
    // How far the functions of each section reach.
    let mut ends: BTreeMap<&str, u64> = BTreeMap::new();
    ranges.into_iter().any(|range| {
        if range.member != member {
            member = &range.member;
            ends.clear();
        }
        let own = range.section.as_str();
        let mut others = ends.iter().filter(|(section, _)| **section != own);
        let met = others.any(|(_, end)| range.start < *end);
        let end = ends.entry(own).or_default();
        *end = range.end.unwrap_or_default().max(*end);
        met
    })
}

/// Checks that a listing holds all of a function. Returns the address of each
/// instruction and the end of the last one.
///
/// Without a size the filler behind a function counts to it. The disassembler
/// can read the last bytes of the filler as one instruction with the first bytes
/// of the next function. That one is left out.
fn complete(function: &Function<'_>, dump: &RangeDump) -> Result<Vec<u64>, Vec<String>> {
    let range = &function.range;
    let Some(first) = dump.insns.first() else {
        return Err(vec![format!(
            "unmapped symbol range: the disassembly has no instructions at {}",
            function.place()
        )]);
    };
    if dump.listings > 1 {
        return Err(vec![format!(
            "ambiguous symbol range: section {} is listed {} times with code at this address",
            range.section, dump.listings
        )]);
    }
    let mut problems = dump.problems.clone();
    if first.address != range.start {
        problems.push(format!(
            "incomplete decode: the first instruction is at 0x{:x}, the symbol starts at 0x{:x}",
            first.address, range.start
        ));
    }
    let mut addresses = Vec::with_capacity(dump.insns.len().saturating_add(1));
    let mut cursor = first.address;
    for insn in &dump.insns {
        let end = insn.address.saturating_add(insn.len);
        let crosses = range.end.is_some_and(|last| last < end);
        if crosses && function.end != End::Size && insn.address == cursor {
            addresses.push(cursor);
            return if problems.is_empty() {
                Ok(addresses)
            } else {
                Err(problems)
            };
        }
        if insn.address != cursor {
            problems.push(format!(
                "incomplete decode: nothing was disassembled between 0x{cursor:x} and 0x{:x}",
                insn.address
            ));
        }
        addresses.push(insn.address);
        cursor = end;
    }
    addresses.push(cursor);
    if let Some(end) = range.end
        && cursor != end
        && (function.end != End::NextFunction || cursor > end)
    {
        problems.push(format!(
            "incomplete decode: the instructions end at 0x{cursor:x}, the symbol ends at 0x{end:x} ({})",
            function.end.note()
        ));
    }
    if problems.is_empty() {
        Ok(addresses)
    } else {
        Err(problems)
    }
}

/// The section and the address of each symbol, none for one of another file.
///
/// Two files that were joined into one object can leave a function that only one
/// of them could use, and a call from the other one to a function of the same
/// name elsewhere. A relocation gives the name alone, so it counts as that call.
fn places(arch: Arch, table: &SymbolTable) -> BTreeMap<Name<'_>, Vec<(&str, u64)>> {
    let mut places: BTreeMap<_, Vec<_>> = BTreeMap::new();
    let mut elsewhere = Vec::new();
    for symbol in &table.symbols {
        if objdump::is_mark(arch, symbol) {
            continue;
        }
        let name = (symbol.member.as_str(), symbol.name.as_str());
        if symbol.section == "*UND*" {
            elsewhere.push(name);
        }
        let known = places.entry(name).or_default();
        let place = (symbol.section.as_str(), symbol.address);
        if !symbol.section.starts_with('*') && !known.contains(&place) {
            known.push(place);
        }
    }
    for name in elsewhere {
        places.insert(name, Vec::new());
    }
    places
}

/// The functions of a symbol table by member, section and address. A function
/// without a size ends at the next symbol, or at the next of `starts`.
fn functions<'a>(arch: Arch, table: &'a SymbolTable, starts: &[u64]) -> Vec<Function<'a>> {
    // Functions that share member, section and address share their code.
    let mut groups: BTreeMap<(&str, &str, u64, bool), Function<'a>> = BTreeMap::new();
    let mut sizes: BTreeMap<(&str, &str, u64), u64> = BTreeMap::new();
    let mut addresses: BTreeMap<(&str, &str), Vec<u64>> = BTreeMap::new();
    for symbol in &table.symbols {
        let (member, section) = (symbol.member.as_str(), symbol.section.as_str());
        if section != "*UND*" && !objdump::is_mark(arch, symbol) {
            let list = addresses.entry((member, section)).or_default();
            list.push(symbol.address);
        }
        if !symbol.is_function && !symbol.is_picked {
            continue;
        }
        if let Some(size) = symbol.size {
            let largest = sizes.entry((member, section, symbol.address)).or_default();
            *largest = size.max(*largest);
        }
        let group = groups
            .entry((member, section, symbol.address, symbol.is_picked))
            .or_insert_with(|| Function {
                names: Vec::new(),
                range: Range {
                    member: member.to_owned(),
                    section: section.to_owned(),
                    start: symbol.address,
                    end: None,
                },
                end: End::Size,
                private: Vec::new(),
                picked: symbol.is_picked,
            });
        group.names.push(&symbol.name);
        if symbol.is_local {
            group.private.push(&symbol.name);
        }
    }
    for list in addresses.values_mut() {
        list.sort_unstable();
        list.dedup();
    }
    // In a Mach-O object file the assembler marks the start of each section. A
    // section without another symbol holds no code.
    let mark = |name: &&str| name.starts_with("ltmp");
    groups.retain(|(member, section, ..), function| {
        let symbols = addresses.get(&(*member, *section)).map_or(0, Vec::len);
        symbols > 1 || !function.names.iter().all(mark)
    });
    // Names that only an assembler gives come last.
    for function in groups.values_mut() {
        let made = |name: &&str| mark(name) || name.ends_with(".localalias");
        function.names.sort_by_key(made);
    }
    let after = |list: &[u64], start: u64| {
        let next = list.partition_point(|address| *address <= start);
        list.get(next).copied()
    };
    for ((member, section, start, _), function) in &mut groups {
        if let Some(size) = sizes.get(&(*member, *section, *start)) {
            function.range.end = start.checked_add(*size);
            continue;
        }
        let symbol = addresses
            .get(&(*member, *section))
            .and_then(|list| after(list, *start));
        let listed = after(starts, *start);
        let next = symbol.into_iter().chain(listed).min();
        function.range.end = next;
        function.end = match next {
            Some(_) if next != symbol => End::NextFunction,
            Some(_) => End::NextSymbol,
            None => End::Section,
        };
    }
    groups.into_values().collect()
}
