//! The pieces of code in one assembly file, and the functions they make up.
//!
//! GCC and LLVM move code that rarely runs to another section and jump there.
//! A function is the piece under its own label and every piece that such a jump
//! leads to, or that is named after it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use super::{AsmFunction, reader};
use crate::model::{Arch, Body, Format, Insn};
use crate::report::count;
use crate::rules;
use crate::split::{self, Tie};

/// Code in one section, from a label to where that code ends.
#[derive(Default)]
pub(super) struct Piece {
    /// The name of the function, empty for code outside every function.
    pub(super) symbol: String,
    pub(super) aliases: Vec<String>,
    pub(super) start_line: usize,
    pub(super) end_line: usize,
    pub(super) insns: Vec<Insn>,
    pub(super) targets: Vec<Target>,
    /// The instructions that a label leads to.
    pub(super) joins: BTreeSet<usize>,
    /// Where the code goes on behind data that is marked as data.
    pub(super) breaks: Vec<usize>,
    pub(super) barriers: usize,
    /// Reasons why this is not all of the code.
    pub(super) problems: Vec<String>,
}

impl Piece {
    pub(super) fn names(&self) -> impl Iterator<Item = &String> {
        let symbol = Some(&self.symbol).filter(|symbol| !symbol.is_empty());
        symbol.into_iter().chain(&self.aliases)
    }
}

/// The code address that an instruction names.
pub(super) struct Target {
    /// Which instruction of the piece it is.
    pub(super) insn: usize,
    /// The address as it is written.
    pub(super) text: String,
    /// Whether it is a name in quotes, which can hold any character.
    pub(super) quoted: bool,
    /// When the file names it. `1f` is the next `1:` in the file.
    pub(super) order: usize,
}

/// A place in the code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Place {
    pub(super) piece: usize,
    pub(super) index: usize,
}

/// Where a jump, a branch or a call goes.
enum Goal<'a> {
    /// To a label in the code.
    Label(Place),
    /// To a function by its name.
    Function(usize),
    /// To a symbol the file does not define.
    Outside(&'a str),
    /// To a place that cannot be told.
    Unclear(&'static str),
}

/// One assembly file.
pub(crate) struct AsmFile {
    pub(super) path: String,
    arch: Arch,
    /// How the names start that the assembler keeps to itself.
    private: &'static str,
    pub(super) pieces: Vec<Piece>,
    /// The labels that do not start a function.
    pub(super) labels: BTreeMap<String, Place>,
    /// Each `1:` with the time it was read.
    pub(super) numbered: BTreeMap<String, Vec<(usize, Place)>>,
    /// The labels of data.
    pub(super) data: BTreeSet<String>,
    /// The values given to names with `.set a, b` and `a = b`.
    pub(super) values: BTreeMap<String, Vec<String>>,
    /// Which piece each function name starts.
    pub(super) named: BTreeMap<String, usize>,
    /// The parts that each function has according to their names.
    parts: BTreeMap<String, Vec<usize>>,
    /// The pieces that are functions, in the order of the file.
    functions: Vec<usize>,
    /// Reasons why the functions of the file cannot be told.
    pub(super) problems: Vec<String>,
    /// The symbols that instructions and data name, calls and jumps left out.
    pub(super) mentioned: BTreeSet<String>,
    /// The names of memory that `.comm` and its like set aside.
    pub(super) common: BTreeSet<String>,
    /// Why the file can name more symbols than these.
    pub(super) unread: Option<String>,
    /// The names that other files can use.
    exported: BTreeSet<String>,
}

/// Reads one assembly file. `path` is the name to show in locations.
pub(crate) fn read(arch: Arch, format: Format, path: &str, text: &str) -> AsmFile {
    reader::read(arch, format, path, text)
}

impl AsmFile {
    pub(super) fn new(arch: Arch, format: Format, path: &str) -> Self {
        Self {
            path: path.to_owned(),
            arch,
            private: match format {
                Format::Elf => ".L",
                Format::MachO => "L",
            },
            pieces: Vec::new(),
            labels: BTreeMap::new(),
            numbered: BTreeMap::new(),
            data: BTreeSet::new(),
            values: BTreeMap::new(),
            named: BTreeMap::new(),
            parts: BTreeMap::new(),
            functions: Vec::new(),
            problems: Vec::new(),
            mentioned: BTreeSet::new(),
            common: BTreeSet::new(),
            unread: None,
            exported: BTreeSet::new(),
        }
    }

    /// Ties the pieces together once all of them are read. Other files can use
    /// the names in `exported`.
    pub(super) fn finish(&mut self, exported: BTreeSet<String>) {
        self.exported = exported;
        self.name_aliases();
        let mut functions = Vec::new();
        for (idx, piece) in self.pieces.iter().enumerate() {
            if !piece.symbol.is_empty() {
                functions.push(idx);
            }
            for (origin, tie) in split::origins(&piece.symbol) {
                if tie == Tie::Part {
                    self.parts.entry(origin.to_owned()).or_default().push(idx);
                }
            }
        }
        functions.sort_by_key(|idx| self.pieces.get(*idx).map(|piece| piece.start_line));
        self.functions = functions;
    }

    /// `.set g, f` gives the function `f` a second name.
    fn name_aliases(&mut self) {
        let mut names: Vec<&String> = self.values.keys().collect();
        names.retain(|name| !self.named.contains_key(*name));
        let found: Vec<(String, usize)> = names
            .into_iter()
            .filter_map(|name| Some((name.clone(), *self.named.get(self.value_of(name)?)?)))
            .collect();
        for (name, idx) in found {
            if let Some(piece) = self.pieces.get_mut(idx) {
                piece.aliases.push(name.clone());
            }
            self.named.insert(name, idx);
        }
    }

    /// The name that `name` stands for at the end of a chain of `.set`, if all of
    /// them give one name.
    fn value_of<'a>(&'a self, name: &'a str) -> Option<&'a str> {
        let mut name = name;
        for _ in 0..=self.values.len() {
            let Some(values) = self.values.get(name) else {
                return Some(name);
            };
            let [value] = values.as_slice() else {
                return None;
            };
            if is_expression(value) {
                return None;
            }
            name = value;
        }
        None
    }

    fn goal<'a>(&'a self, from: Place, target: &'a Target) -> Goal<'a> {
        let written = target.text.as_str();
        if written == "." {
            return Goal::Label(from);
        }
        if let Some(number) = written.strip_suffix(['b', 'f'])
            && !number.is_empty()
            && number.bytes().all(|b| b.is_ascii_digit())
        {
            let places = self.numbered.get(number).map_or(&[][..], Vec::as_slice);
            let after = places.partition_point(|(order, _)| *order < target.order);
            let at = if written.ends_with('b') {
                after.checked_sub(1)
            } else {
                Some(after)
            };
            return match at.and_then(|at| places.get(at)) {
                Some((_, place)) => Goal::Label(*place),
                None => Goal::Unclear("the file has no such label"),
            };
        }
        // `f@PLT` is `f` reached through a table of the linker.
        let plain = written.rsplit_once('@').map_or(written, |(name, _)| name);
        let mut outside = written;
        for name in [written, plain] {
            let Some(value) = self.value_of(name) else {
                return Goal::Unclear("its name does not stand for one place");
            };
            if value != name {
                outside = value;
            }
            let name = value;
            if let Some(place) = self.labels.get(name) {
                return Goal::Label(*place);
            }
            if let Some(piece) = self.named.get(name) {
                return Goal::Function(*piece);
            }
            if self.data.contains(name) {
                return Goal::Unclear("data is there, not code");
            }
        }
        if !target.quoted && is_expression(written) {
            return Goal::Unclear("it is not the name of a place");
        }
        if plain.starts_with(self.private) {
            return Goal::Unclear("the file has no such label");
        }
        Goal::Outside(outside)
    }

    /// Where the jumps and branches of one piece go, calls left out.
    fn jumps(&self, idx: usize) -> impl Iterator<Item = Goal<'_>> {
        let piece = self.pieces.get(idx);
        piece.into_iter().flat_map(move |piece| {
            piece.targets.iter().filter_map(move |target| {
                let insn = piece.insns.get(target.insn)?;
                let from = Place {
                    piece: idx,
                    index: target.insn,
                };
                (!rules::is_call(self.arch, insn)).then(|| self.goal(from, target))
            })
        })
    }

    /// The pieces that make up the function which `root` starts, `root` first.
    fn members(&self, root: usize) -> Vec<usize> {
        let mut members = BTreeSet::from([root]);
        let mut pending = vec![root];
        while let Some(idx) = pending.pop() {
            // A jump to a function by its name is a tail call.
            let mut found: Vec<usize> = self
                .jumps(idx)
                .filter_map(|goal| match goal {
                    Goal::Label(place) => Some(place.piece),
                    Goal::Function(_) | Goal::Outside(_) | Goal::Unclear(_) => None,
                })
                .collect();
            // A part is known by its name. A jump table can lead to one that no
            // jump names.
            if let Some(piece) = self.pieces.get(idx) {
                for name in piece.names() {
                    let named = self.parts.get(name).into_iter().flatten();
                    found.extend(named.filter(|part| !self.calls(idx, **part)));
                }
            }
            for part in found {
                if members.insert(part) {
                    pending.push(part);
                }
            }
        }
        members.remove(&root);
        std::iter::once(root).chain(members).collect()
    }

    /// Whether the piece `from` calls the function that `to` starts. LLVM turns
    /// some cold code into a function of its own.
    fn calls(&self, from: usize, to: usize) -> bool {
        let Some(piece) = self.pieces.get(from) else {
            return false;
        };
        piece.targets.iter().any(|target| {
            let here = Place {
                piece: from,
                index: target.insn,
            };
            piece
                .insns
                .get(target.insn)
                .is_some_and(|insn| rules::is_call(self.arch, insn))
                && matches!(self.goal(here, target), Goal::Function(found) if found == to)
        })
    }

    /// The function that `name` leads to, if no other file can define it.
    fn own(&self, name: &str) -> Option<usize> {
        let plain = name.rsplit_once('@').map_or(name, |(name, _)| name);
        [name, plain].into_iter().find_map(|name| {
            let piece = self.named.get(self.value_of(name)?)?;
            (!self.exported.contains(name)).then_some(*piece)
        })
    }

    pub(crate) fn problems(&self) -> &[String] {
        &self.problems
    }

    /// Every function, with its names, those that only this file can use, and
    /// where it is.
    pub(crate) fn functions(
        &self,
    ) -> impl Iterator<Item = (usize, (Vec<String>, Vec<String>), String)> {
        self.functions.iter().filter_map(|&idx| {
            let piece = self.pieces.get(idx)?;
            let instructions = count(piece.insns.len(), "instruction");
            let private = piece.names().filter(|name| !self.exported.contains(*name));
            Some((
                idx,
                (piece.names().cloned().collect(), private.cloned().collect()),
                format!("{} ({instructions})", self.lines(idx)),
            ))
        })
    }

    /// Why the file can name symbols that this reader did not see.
    pub(crate) fn unread(&self) -> Option<&str> {
        self.unread.as_deref()
    }

    /// Every symbol of the file that is no function.
    pub(crate) fn others(&self) -> impl Iterator<Item = &String> {
        let names = self.data.iter().chain(self.labels.keys());
        let names = names.chain(self.values.keys()).chain(&self.common);
        names.filter(|name| {
            !name.starts_with(self.private)
                && !name.starts_with(|c: char| c.is_ascii_digit())
                && !self.named.contains_key(*name)
        })
    }

    fn defines(&self, name: &str) -> bool {
        self.named.contains_key(name)
            || self.data.contains(name)
            || self.labels.contains_key(name)
            || self.values.contains_key(name)
            || self.common.contains(name)
    }

    /// Every symbol that the file names and does not define.
    pub(crate) fn outside(&self) -> BTreeSet<&str> {
        let mentioned = self.mentioned.iter().map(String::as_str);
        let mut names: BTreeSet<&str> = mentioned
            .filter(|name| !name.starts_with(self.private) && !self.defines(name))
            .collect();
        for (idx, piece) in self.pieces.iter().enumerate() {
            for target in &piece.targets {
                let from = Place {
                    piece: idx,
                    index: target.insn,
                };
                if let Goal::Outside(name) = self.goal(from, target) {
                    names.insert(name);
                }
            }
            let slots = piece.insns.iter().filter_map(|i| i.slot_symbol.as_deref());
            names.extend(slots.filter(|name| {
                let plain = crate::demangle::plain_target(name);
                !self.named.contains_key(plain)
            }));
        }
        names
    }

    fn lines(&self, idx: usize) -> String {
        self.pieces.get(idx).map_or_else(String::new, |piece| {
            format!("{}:{}..{}", self.path, piece.start_line, piece.end_line)
        })
    }

    /// Says where a function and its parts are.
    fn place(&self, members: &[usize]) -> String {
        const SHOWN: usize = 4;
        let mut text = String::new();
        for (at, &member) in members.iter().enumerate() {
            let last = at.saturating_add(1) == members.len();
            if at >= SHOWN {
                let more = members.len().saturating_sub(SHOWN);
                let _ = write!(text, " and {}", count(more, "more part"));
                break;
            }
            text.push_str(match at {
                0 => "",
                _ if last => " and ",
                _ => ", ",
            });
            if at > 0
                && let Some(piece) = self.pieces.get(member)
                && !piece.symbol.is_empty()
            {
                let _ = write!(text, "{} at ", piece.symbol);
            }
            text.push_str(&self.lines(member));
        }
        text
    }

    /// The function that the piece `root` starts, with all its parts.
    pub(crate) fn function(&self, root: usize) -> AsmFunction {
        let members = self.members(root);
        let mut starts = BTreeMap::new();
        let mut total = 0_usize;
        for &member in &members {
            starts.insert(member, total);
            total = total.saturating_add(self.pieces.get(member).map_or(0, |p| p.insns.len()));
        }
        let mut body = Body::default();
        let mut callees = Vec::new();
        let mut problems = Vec::new();
        for &member in &members {
            let Some(piece) = self.pieces.get(member) else {
                continue;
            };
            let start = body.insns.len();
            let shift = |index: &usize| start.saturating_add(*index);
            if member != root {
                body.parts.push(start);
                body.join_points.insert(start);
            }
            body.parts.extend(piece.breaks.iter().map(shift));
            body.join_points.extend(piece.joins.iter().map(shift));
            body.join_points.extend(piece.breaks.iter().map(shift));
            body.insns.extend(piece.insns.iter().cloned());
            body.barriers = body.barriers.saturating_add(piece.barriers);
            problems.extend(piece.problems.iter().cloned());
            // A call through a slot, as in `call *f@GOTPCREL(%rip)`.
            for (at, insn) in piece.insns.iter().enumerate() {
                let slot = insn.slot_symbol.as_deref().and_then(|name| self.own(name));
                callees.extend(slot.map(|callee| (shift(&at), callee)));
            }
            for target in &piece.targets {
                let at = shift(&target.insn);
                let Some(insn) = body.insns.get_mut(at) else {
                    continue;
                };
                let from = Place {
                    piece: member,
                    index: target.insn,
                };
                let call = rules::is_call(self.arch, insn);
                let mut callee = None;
                let place = match self.goal(from, target) {
                    Goal::Label(place) => Some(place),
                    Goal::Function(piece) => {
                        callee = self.own(&target.text);
                        // Only a part of this function can be here.
                        let part = piece != root && !call;
                        part.then_some(Place { piece, index: 0 })
                    }
                    Goal::Outside(name) => {
                        insn.target_symbol = Some(name.to_owned());
                        continue;
                    }
                    Goal::Unclear(why) => {
                        if call {
                            insn.target_symbol = Some(target.text.clone());
                        } else {
                            problems.push(format!(
                                "{}: `{}` goes to a place that cannot be told: {why}",
                                insn.at,
                                insn.text()
                            ));
                        }
                        continue;
                    }
                };
                let local = place.and_then(|to| {
                    let len = self.pieces.get(to.piece)?.insns.len();
                    let start = starts.get(&to.piece)?;
                    // A label at the very end leads to what follows the piece.
                    Some(if to.index < len {
                        start.saturating_add(to.index)
                    } else {
                        total
                    })
                });
                if let Some(index) = local {
                    insn.target_local = Some(index);
                } else {
                    insn.target_symbol = Some(target.text.clone());
                    callees.extend(callee.map(|callee| (at, callee)));
                }
            }
        }
        let len = body.insns.len();
        body.parts.retain(|part| *part > 0 && *part < len);
        body.parts.sort_unstable();
        body.parts.dedup();
        body.join_points.retain(|point| *point < len);
        if let Some(piece) = self.pieces.get(root) {
            body.symbol.clone_from(&piece.symbol);
            body.aliases.clone_from(&piece.aliases);
        }
        let instructions = count(len, "instruction");
        body.place = format!("{} ({instructions})", self.place(&members));
        AsmFunction {
            body,
            callees,
            problems,
        }
    }
}

/// Whether `text` is more than one name: `f+4`, `.-2`, `0x40`.
fn is_expression(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_digit())
        || text.contains(|c: char| c.is_whitespace() || "+-*/()[]<>|&^~!%,=".contains(c))
        || text.is_empty()
        || text == "."
}
