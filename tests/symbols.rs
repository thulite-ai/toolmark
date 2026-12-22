//! `forbid_symbols` and `require_symbols` on small files written here: names
//! with an odd start, names that share one, the marks of 32-bit Windows, and
//! functions that a file no longer names.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "a wrong test file fails its test"
)]

mod support;

use std::path::Path;

use support::{gate, scratch};
use toolmark::model::InputKind;

const X86_64: u16 = 62;
const AARCH64: u16 = 183;
/// `st_info` of a global function, a local one and a local mark with no type.
const GLOBAL: u8 = 0x12;
const LOCAL: u8 = 0x02;
const MARK: u8 = 0;

fn put(out: &mut Vec<u8>, numbers: &[(u64, usize)]) {
    for (number, len) in numbers {
        out.extend_from_slice(&number.to_le_bytes()[..*len]);
    }
}

fn number(n: usize) -> u64 {
    u64::try_from(n).unwrap()
}

/// Adds `name` to a table and returns its offset there.
fn name_at(table: &mut Vec<u8>, name: &str) -> u64 {
    let at = number(table.len());
    table.extend_from_slice(name.as_bytes());
    table.push(0);
    at
}

/// A 64-bit ELF shared library with symbols (name, `st_info`, address), its
/// list of functions, and a `.plt` of 16 bytes at address 0x1000.
fn elf(machine: u16, symbols: &[(&str, u8, u64)], functions: &[u64]) -> Vec<u8> {
    const LIST: u64 = 0x2000;
    let mut names = vec![0];
    let mut table = vec![0; 24];
    for (name, info, address) in symbols {
        let at = name_at(&mut names, name);
        let (info, address) = (u64::from(*info), *address);
        put(
            &mut table,
            &[(at, 4), (info, 1), (0, 1), (1, 2), (address, 8), (4, 8)],
        );
    }
    let mut list = vec![1, 0x1b, 3, 0x3b, 0, 0, 0, 0];
    put(&mut list, &[(number(functions.len()), 4)]);
    for start in functions {
        put(&mut list, &[(start.wrapping_sub(LIST), 4), (0, 4)]);
    }
    let sections = b"\0.plt\0.symtab\0.strtab\0";

    let mut out = b"\x7fELF\x02\x01\x01".to_vec();
    out.resize(64 + 56, 0);
    let mut parts = Vec::new();
    for part in [&list[..], &table, &names, sections] {
        parts.push((number(out.len()), number(part.len())));
        out.extend_from_slice(part);
    }
    let headers = number(out.len());
    // Name, type, address, offset, size, link and entry size.
    for (name, kind, address, (offset, size), link, entry) in [
        (0, 0, 0, (0, 0), 0, 0),
        (1, 1, 0x1000, (0, 16), 0, 16),
        (6, 2, 0, parts[1], 3, 24),
        (14, 3, 0, parts[2], 0, 0),
        (14, 3, 0, parts[3], 0, 0),
    ] {
        put(&mut out, &[(name, 4), (kind, 4), (0, 8), (address, 8)]);
        put(&mut out, &[(offset, 8), (size, 8), (link, 4), (0, 4)]);
        put(&mut out, &[(1, 8), (entry, 8)]);
    }
    let mut head = Vec::new();
    put(&mut head, &[(3, 2), (u64::from(machine), 2), (1, 4)]);
    put(&mut head, &[(0, 8), (64, 8), (headers, 8), (0, 4)]);
    put(
        &mut head,
        &[(64, 2), (56, 2), (1, 2), (64, 2), (5, 2), (4, 2)],
    );
    put(&mut head, &[(0x6474_e550, 4), (4, 4), (parts[0].0, 8)]);
    put(&mut head, &[(LIST, 8), (LIST, 8), (parts[0].1, 8)]);
    out[16..16 + head.len()].copy_from_slice(&head);
    out
}

/// A 64-bit Mach-O file for Arm with symbols (name, `n_type`, value) and how
/// far each function lies from the one before. Its text is at 0x4000, and its
/// code from 0x4100 on has zeros at 0x4120.
fn macho(file_type: u64, symbols: &[(&str, u8, u64)], functions: Option<&[u8]>) -> Vec<u8> {
    let mut names = vec![0];
    let mut table = Vec::new();
    for (name, kind, value) in symbols {
        let at = name_at(&mut names, name);
        put(
            &mut table,
            &[(at, 4), (u64::from(*kind), 1), (1, 1), (0, 2), (*value, 8)],
        );
    }
    let list = functions.unwrap_or_default();
    let mut code = [0xc0; 0x40];
    code[0x20..0x30].fill(0);
    let commands = if functions.is_some() { 3 } else { 2 };

    let mut out = Vec::new();
    put(&mut out, &[(0xfeed_facf, 4), (0x0100_000c, 4), (0, 4)]);
    put(&mut out, &[(file_type, 4), (commands, 4)]);
    out.resize(32, 0);
    put(&mut out, &[(0x19, 4), (72, 4)]);
    out.extend_from_slice(b"__TEXT\0\0\0\0\0\0\0\0\0\0");
    put(&mut out, &[(0x4000, 8), (0x1000, 8), (0, 8), (0x1000, 8)]);
    put(&mut out, &[(5, 4), (5, 4), (0, 4), (0, 4)]);
    let at_table = 0x140 + number(list.len());
    let at_names = at_table + number(table.len());
    put(&mut out, &[(2, 4), (24, 4), (at_table, 4)]);
    put(&mut out, &[(number(symbols.len()), 4), (at_names, 4)]);
    put(&mut out, &[(number(names.len()), 4)]);
    put(&mut out, &[(0x26, 4), (16, 4), (0x140, 4)]);
    put(&mut out, &[(number(list.len()), 4)]);
    out.resize(0x100, 0);
    for part in [&code[..], list, &table, &names] {
        out.extend_from_slice(part);
    }
    out
}

/// A COFF object: symbols with a name, a section, a value and a class. One
/// with an extra entry has more about it in the next 18 bytes.
fn coff(machine: u64, symbols: &[(&str, u64, u64, u64, usize)]) -> Vec<u8> {
    let mut names = vec![0; 4];
    let mut table = Vec::new();
    for (name, section, value, class, extra) in symbols {
        if name.len() > 8 {
            put(&mut table, &[(0, 4), (name_at(&mut names, name), 4)]);
        } else {
            table.extend_from_slice(name.as_bytes());
            table.resize(table.len() + 8 - name.len(), 0);
        }
        put(
            &mut table,
            &[(*value, 4), (*section, 2), (0, 2), (*class, 1)],
        );
        put(&mut table, &[(number(*extra), 1)]);
        table.resize(table.len() + 18 * extra, 0);
    }
    let mut out = Vec::new();
    put(&mut out, &[(machine, 2), (1, 2), (0, 4), (20, 4)]);
    put(&mut out, &[(number(table.len() / 18), 4), (0, 2), (0, 2)]);
    out.extend(table);
    out.extend(names);
    out
}

/// A 32-bit Windows DLL with an export table at 0x1000 and a symbol table.
fn dll_i386() -> Vec<u8> {
    let object = coff(0x014c, &[("_inner_cmp", 1, 0, 3, 0)]);
    let mut out = vec![0; 0x400];
    out[..2].copy_from_slice(b"MZ");
    out[0x3c] = 0x80;
    let mut head = b"PE\0\0".to_vec();
    put(&mut head, &[(0x014c, 2), (1, 2), (0, 4), (0x400, 4)]);
    put(&mut head, &[(1, 4), (104, 2), (0x2000, 2), (0x10b, 2)]);
    head.resize(24 + 92, 0);
    put(&mut head, &[(1, 4), (0x1000, 4), (0x100, 4)]);
    head.extend_from_slice(b".rdata\0\0");
    put(
        &mut head,
        &[(0x200, 4), (0x1000, 4), (0x200, 4), (0x200, 4)],
    );
    out[0x80..0x80 + head.len()].copy_from_slice(&head);
    // Two names, and four functions: the names' own, one that is passed on to
    // a name in another DLL and one passed on to a number there.
    let mut table = vec![0; 20];
    put(&mut table, &[(4, 4), (2, 4), (0x1040, 4), (0x1050, 4)]);
    out[0x200..0x200 + table.len()].copy_from_slice(&table);
    let mut lists = Vec::new();
    put(
        &mut lists,
        &[(0x1180, 4), (0x10a0, 4), (0x10c0, 4), (0x1190, 4)],
    );
    put(&mut lists, &[(0x1060, 4), (0x1070, 4)]);
    out[0x240..0x240 + lists.len()].copy_from_slice(&lists);
    for (at, name) in [
        (0x260, "@fast@8"),
        (0x270, "_kept"),
        (0x2a0, "OTHER.evil_forward"),
        (0x2c0, "OTHER.#7"),
    ] {
        out[at..at + name.len()].copy_from_slice(name.as_bytes());
    }
    out.extend_from_slice(&object[20..]);
    out
}

fn save(dir: &Path, name: &str, bytes: &[u8]) -> String {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    path.to_str().unwrap().to_owned()
}

/// Whether `forbid_symbols` finds `pattern` in the file.
#[track_caller]
fn finds(path: &str, pattern: &str) -> bool {
    let run = gate(&[
        "linked",
        "--allow-stripped",
        "--forbid-symbol",
        pattern,
        path,
    ]);
    match run.code {
        1 => true,
        0 => false,
        _ => panic!("{pattern}: {run:?}"),
    }
}

#[track_caller]
fn expect_found(path: &str, patterns: &[&str], absent: &[&str]) {
    for pattern in patterns {
        assert!(finds(path, pattern), "{pattern} is in {path}");
    }
    for pattern in absent {
        assert!(!finds(path, pattern), "{pattern} is not in {path}");
    }
}

#[test]
fn a_name_with_an_odd_start_is_not_skipped() {
    let dir = scratch("symbols-odd");
    let symbols = [
        ("$evil", GLOBAL, 0x10),
        ("@other", GLOBAL, 0x20),
        ("$x", MARK, 0x30),
        ("$d.12", MARK, 0x30),
        ("$x.memcmp", MARK, 0x30),
        ("$xrv64i2p1_m2p0", MARK, 0x30),
        ("$t", GLOBAL, 0x40),
    ];
    let arm = save(&dir, "arm.so", &elf(AARCH64, &symbols, &[]));
    let found = ["$evil", "*evil*", "@other", "other", "*memcmp", "$t"];
    expect_found(&arm, &found, &["$x", "$d.12", "$xrv64*"]);
    // Only Arm and RISC-V files have such marks.
    let x86 = save(&dir, "x86.so", &elf(X86_64, &symbols, &[]));
    expect_found(&x86, &["$evil", "$x", "$d.12", "$xrv64*", "other"], &[]);
}

#[test]
fn names_with_the_same_start_are_all_compared() {
    let dir = scratch("symbols-same-start");
    let symbols = [
        ("copy@V1", GLOBAL, 0x10),
        ("copy@V2", GLOBAL, 0x20),
        ("?go@Safe@@YAXXZ", GLOBAL, 0x30),
        ("?go@Leaky@@YAXXZ", GLOBAL, 0x40),
    ];
    let path = save(&dir, "names.so", &elf(X86_64, &symbols, &[]));
    let found = ["copy", "*@V1", "*@V2", "*Safe*", "*Leaky*", "?go@*"];
    expect_found(&path, &found, &["*@V3", "?go"]);
    gate(&["linked", "--forbid-symbol", "*@V2", &path])
        .expect_exit(1)
        .expect_text("`copy@V2`")
        .expect_text("audited 3 symbols");
}

#[test]
fn windows_files_name_the_functions_they_use() {
    let dir = scratch("symbols-windows");
    let symbols = [
        (".text", 1, 0, 3, 1),
        (".idata$4", 1, 0, 3, 0),
        (".idata$5", 0, 0, 104, 0),
        (".str", 1, 0, 3, 0),
        ("_memcmp", 0, 0, 2, 0),
        ("@fast_compare@8", 1, 0, 2, 0),
        ("_weak_default", 0, 0, 105, 1),
        ("_common", 0, 16, 2, 0),
        ("@feat.00", 0xffff, 1, 3, 0),
    ];
    let object = save(&dir, "small.obj", &coff(0x014c, &symbols));
    let found = [
        "memcmp",
        "_memcmp",
        "fast_compare",
        ".str",
        "weak_default",
        "common",
    ];
    expect_found(&object, &found, &[".text", ".idata*", "*feat*"]);
    gate(&["linked", "--forbid-symbol", "zz", &object])
        .expect_exit(0)
        .expect_text("input kind: relocatable_object")
        .expect_text("target: coff-i386 (i386)")
        .expect_text("(4 defined, 1 undefined/imported)");
    // Other processors put no underscore before a C name.
    let wide = coff(0x8664, &symbols);
    let object = save(&dir, "wide.obj", &wide);
    expect_found(&object, &["_memcmp"], &["memcmp"]);
    gate(&["linked", "--forbid-symbol", "zz", &object]).expect_text("target: x86_64 (x86_64)");

    // A file with the header of a program has no such table.
    let mut program = wide;
    program[16] = 0xe0;
    assert_eq!(
        InputKind::from_artifact_bytes(&program),
        InputKind::ReplayedListing
    );

    let dll = save(&dir, "small.dll", &dll_i386());
    let found = ["inner_cmp", "fast", "_kept", "evil_forward", "OTHER::evil*"];
    expect_found(&dll, &found, &["kept", "OTHER::#7", "*#*"]);
    gate(&["linked", "--forbid-symbol", "zz", &dll])
        .expect_exit(2)
        .expect_text("PE imports 1 function by number");
}

#[test]
fn a_windows_object_with_very_many_sections_is_read() {
    // Its header is longer, and each symbol has a section number of 4 bytes.
    let mut object = vec![0, 0, 0xff, 0xff, 2, 0, 0x64, 0x86, 0, 0, 0, 0];
    object.extend_from_slice(&[0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b]);
    object.extend_from_slice(&[0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4, 0xdc, 0xb8]);
    object.resize(48, 0);
    put(&mut object, &[(56, 4), (3, 4)]);
    for (name, section) in [(b"in_first", 1), (b"in_70000", 70_000), (b"imported", 0)] {
        object.extend_from_slice(name);
        put(
            &mut object,
            &[(0, 4), (section, 4), (0x20, 2), (2, 1), (0, 1)],
        );
    }
    object.extend_from_slice(&4_u32.to_le_bytes());
    let path = save(&scratch("symbols-big"), "big.obj", &object);
    expect_found(&path, &["in_first", "in_70000", "imported"], &["in_"]);
    closure(&path, &[])
        .expect_exit(0)
        .expect_text("input kind: relocatable_object")
        .expect_text("(2 defined, 1 undefined/imported)");
}

#[test]
fn a_windows_import_library_names_the_dll() {
    let mut member = vec![0, 0, 0xff, 0xff, 0, 0, 0x4c, 0x01];
    member.resize(20, 0);
    member.extend_from_slice(b"_memcmp\0msvcrt.dll\0");
    let library = archive("msvcrt.dll/", &member);
    let path = save(&scratch("symbols-import"), "msvcrt.lib", &library);
    expect_found(&path, &["memcmp", "_memcmp", "msvcrt.dll::*"], &["bcmp"]);
}

/// An archive with one member.
fn archive(name: &str, content: &[u8]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    let head = format!("{name:<48}{:<10}`\n", content.len());
    out.extend(head.as_bytes());
    out.extend(content);
    out
}

/// A universal file with programs for these processors.
fn universal(programs: &[(u32, &[u8])]) -> Vec<u8> {
    let mut file = vec![0xca, 0xfe, 0xba, 0xbe];
    file.extend(u32::try_from(programs.len()).unwrap().to_be_bytes());
    let mut offset = 0x400;
    for (processor, bytes) in programs {
        let size = u32::try_from(bytes.len()).unwrap();
        for field in [*processor, 0, offset, size, 0] {
            file.extend(field.to_be_bytes());
        }
        offset += size;
    }
    file.resize(0x400, 0);
    for (_, bytes) in programs {
        file.extend(*bytes);
    }
    file
}

/// A universal file whose list has offsets and sizes of 64 bits.
fn wide_universal(programs: &[(u32, u32, &[u8])]) -> Vec<u8> {
    let mut file = vec![0xca, 0xfe, 0xba, 0xbf];
    file.extend(u32::try_from(programs.len()).unwrap().to_be_bytes());
    let mut offset = 8 + 32 * programs.len();
    for (processor, variant, bytes) in programs {
        file.extend([processor.to_be_bytes(), variant.to_be_bytes()].concat());
        for field in [offset, bytes.len(), 0] {
            file.extend(u64::try_from(field).unwrap().to_be_bytes());
        }
        offset += bytes.len();
    }
    file.extend(programs.iter().flat_map(|(_, _, bytes)| *bytes));
    file
}

const INTEL: u32 = 0x0100_0007;
const APPLE: u32 = 0x0100_000c;

#[test]
fn a_universal_file_can_hold_programs_and_static_libraries() {
    let dir = scratch("symbols-universal");
    let arm = macho(1, &[("_memcmp", 0x01, 0)], None);
    let mut intel = macho(1, &[("_shared", 0x01, 64)], None);
    intel[4..8].copy_from_slice(&INTEL.to_le_bytes());
    let (arm_library, intel_library) = (archive("a.o/", &arm), archive("b.o/", &intel));
    for (files, label) in [
        ([&intel, &arm], "mach-o universal (x86_64, arm64)"),
        (
            [&intel_library, &arm_library],
            "mach-o universal (x86_64 ar static archive (1 object member), arm64 ar static archive (1 object member))",
        ),
    ] {
        let file = universal(&[(INTEL, files[0]), (APPLE, files[1])]);
        let path = save(&dir, "universal", &file);
        expect_found(&path, &["memcmp", "shared"], &["bcmp"]);
        // Every program counts, whichever of them the target names.
        for target in ["aarch64-apple-darwin", "x86_64-apple-darwin"] {
            closure(&path, &["--target", target])
                .expect_exit(0)
                .expect_text(label)
                .expect_text(&format!("target: {target}"));
        }
        closure(&path, &["--target", "riscv64gc-unknown-linux-gnu"])
            .expect_exit(2)
            .expect_text("holds programs for x86_64 and arm64, and the target");
    }
    assert_eq!(
        InputKind::from_artifact_bytes(&universal(&[(APPLE, &arm_library)])),
        InputKind::StaticArchive
    );
    // An archive can hold a universal object, but no deeper nesting is read.
    let object = universal(&[(INTEL, &intel), (APPLE, &arm)]);
    let path = save(&dir, "one.a", &archive("u.o/", &object));
    expect_found(&path, &["memcmp", "shared"], &["bcmp"]);
    let library = universal(&[(APPLE, &arm_library)]);
    for deeper in [archive("a.a/", &arm_library), archive("u.a/", &library)] {
        closure(&save(&dir, "deep.a", &deeper), &[])
            .expect_exit(2)
            .expect_text("is not an object file this reader knows");
    }
    let deeper = universal(&[(APPLE, &archive("u.o/", &object))]);
    closure(&save(&dir, "deep", &deeper), &[])
        .expect_exit(2)
        .expect_text("is not an object file this reader knows");
    // The last program is cut off.
    let cut = &object[..object.len() - 1];
    closure(&save(&dir, "cut", cut), &[])
        .expect_exit(2)
        .expect_text("slice 1 (arm64) runs past the end of the file");
}

#[test]
fn the_programs_of_a_universal_file_have_names() {
    let dir = scratch("symbols-programs");
    let one = macho(1, &[("_memcmp", 0x01, 0)], None);
    let two = macho(1, &[("_shared", 0x01, 64)], None);
    // The top byte of a variant holds flags.
    let kinds = [
        (INTEL, 3),
        (INTEL, 8),
        (APPLE, 0),
        (APPLE, 0x8000_0002),
        (7, 3),
        (12, 9),
        (18, 0),
    ];
    let mut programs: Vec<(u32, u32, &[u8])> = Vec::new();
    programs.extend(kinds.map(|(kind, variant)| (kind, variant, &one[..])));
    programs[6].2 = &two;
    let path = save(&dir, "wide", &wide_universal(&programs));
    expect_found(&path, &["memcmp", "shared"], &["bcmp"]);
    closure(&path, &[]).expect_exit(0).expect_text(
        "mach-o universal (x86_64, x86_64h, arm64, arm64e, i386, arm, processor type 18)",
    );
    // No real file has more than a few, and the rest would not be checked.
    for (count, exit) in [(32, 0), (33, 2)] {
        let file = universal(&vec![(APPLE, &one[..]); count]);
        let run = closure(&save(&dir, "many", &file), &[]);
        run.expect_exit(exit);
        if exit == 2 {
            run.expect_text("lists 33 slices; only the first 32 were read");
        }
    }
    // The first program says what the file is.
    let library = archive("a.o/", &one);
    for (first, second, kind) in [
        (&library, &one, InputKind::StaticArchive),
        (&one, &library, InputKind::RelocatableObject),
    ] {
        let file = universal(&[(APPLE, first), (INTEL, second)]);
        assert_eq!(InputKind::from_artifact_bytes(&file), kind);
    }
    closure(&path, &["--source-lines"])
        .expect_exit(0)
        .expect_text("--source-lines: no DWARF line info found");
}

#[test]
fn mach_o_names_stand_for_what_they_are() {
    let dir = scratch("symbols-macho");
    // An undefined symbol with a size is shared, and gets its place later.
    let object = macho(1, &[("_memcmp", 0x01, 0), ("_shared", 0x01, 64)], None);
    let path = save(&dir, "small.o", &object);
    expect_found(&path, &["memcmp", "shared"], &["bcmp"]);
    gate(&["linked", "--forbid-symbol", "shared", &path])
        .expect_exit(1)
        .expect_text("matched defined symbol `shared`");
    // The value of an alias is where the other name is. The own entry of
    // `_memcmp` is for debuggers here.
    let alias = macho(1, &[("_alias", 0x0b, 8), ("_memcmp", 0x3c, 0)], None);
    let path = save(&dir, "alias.o", &alias);
    expect_found(&path, &["alias", "memcmp"], &["bcmp"]);

    // The two forms of a universal file.
    for wide in [false, true] {
        let mut file = vec![0xca, 0xfe, 0xba, if wide { 0xbf } else { 0xbe }];
        file.extend_from_slice(&1_u32.to_be_bytes());
        file.extend_from_slice(&[1, 0, 0, 12, 0, 0, 0, 0]);
        let size = number(object.len());
        for field in [0x40, size] {
            let bytes = field.to_be_bytes();
            file.extend_from_slice(if wide { &bytes } else { &bytes[4..] });
        }
        file.resize(0x40, 0);
        file.extend_from_slice(&object);
        assert_eq!(
            InputKind::from_artifact_bytes(&file),
            InputKind::RelocatableObject
        );
        let path = save(&dir, "universal", &file);
        expect_found(&path, &["memcmp", "shared"], &["bcmp"]);
        gate(&["linked", "--forbid-symbol", "zz", &path])
            .expect_text("file format: mach-o universal (arm64)");
    }
}

/// Runs `forbid_symbols` with a pattern that nothing matches.
fn closure(path: &str, options: &[&str]) -> support::Run {
    gate(&[&["linked", "--forbid-symbol", "zz", path], options].concat())
}

#[test]
fn a_file_that_lost_its_local_names_is_not_a_pass() {
    let dir = scratch("symbols-stripped");
    let functions = [0x10, 0x20, 0x30, 0x1000];
    let all = [
        ("shown", GLOBAL, 0x10),
        ("hidden", LOCAL, 0x20),
        ("helper", LOCAL, 0x30),
    ];
    let elf = |symbols: &[_]| elf(X86_64, symbols, &functions);
    // The jump table at 0x1000 is in the list and has no name of its own.
    closure(&save(&dir, "all.so", &elf(&all)), &[])
        .expect_exit(0)
        .expect_no_text("does not name");
    // One hand-written function with no name is no sign of `strip`, also when the
    // local function that kept its name has a global one too.
    let most = [all[0], all[1], ("other_name", GLOBAL, 0x20)];
    closure(&save(&dir, "most.so", &elf(&most)), &[])
        .expect_exit(0)
        .expect_text("non-claim: ELF file does not name 1 of its 3 functions, as with");
    // A local name that is left on data does not change that.
    let left = [all[0], ("table", 0x01, 0x5000)];
    let global = save(&dir, "global.so", &elf(&left));
    closure(&global, &[])
        .expect_exit(2)
        .expect_text("ELF file does not name 2 of its 3 functions (stripped)")
        .expect_text("so forbid_symbols cannot be verified");
    closure(&global, &["--allow-stripped"]).expect_exit(0);
    gate(&["linked", "--require-symbol", "shown", &global]).expect_exit(0);
}

#[test]
fn a_stripped_mach_o_file_is_not_a_pass() {
    let dir = scratch("symbols-stripped-macho");
    // Functions at 0x4100, 0x4110 and 0x4130, and filler at 0x4120. The first
    // distance, 0x100, takes two bytes.
    let list = [0x80, 0x02, 0x10, 0x10, 0x10, 0, 0, 0];
    let all = [
        ("_shown", 0x0f, 0x4100),
        ("_hidden", 0x0e, 0x4110),
        ("_helper", 0x0e, 0x4130),
    ];
    let library = |symbols: &[_], list| macho(6, symbols, list);
    closure(&save(&dir, "all.dylib", &library(&all, Some(&list))), &[])
        .expect_exit(0)
        .expect_no_text("does not name");
    let most = save(&dir, "most.dylib", &library(&all[..2], Some(&list)));
    closure(&most, &[])
        .expect_exit(0)
        .expect_text("non-claim: Mach-O file does not name 1 of its 3 functions, as with");
    let global = save(&dir, "global.dylib", &library(&all[..1], Some(&list)));
    closure(&global, &[])
        .expect_exit(2)
        .expect_text("Mach-O file does not name 2 of its 3 functions (stripped)");
    closure(&global, &["--allow-stripped"]).expect_exit(0);
    // With no list, nothing can be said about names that are gone.
    closure(&save(&dir, "none.dylib", &library(&all[..1], None)), &[])
        .expect_exit(0)
        .expect_text("non-claim: Mach-O file has no list of its functions");
}

#[test]
fn a_report_on_names_says_what_was_read() {
    let dir = scratch("symbols-claims");
    let library = save(
        &dir,
        "library.so",
        &elf(X86_64, &[("f", GLOBAL, 0x10)], &[]),
    );
    closure(&library, &[])
        .expect_text("this run read the symbol tables of a linked shared library")
        .expect_no_text("disassembly");
    // The file's own architecture counts, and a target must agree with it.
    closure(&library, &["--target", "aarch64-apple-darwin"])
        .expect_exit(2)
        .expect_text("does not name x86_64");
    closure(&library, &["--target", "x86_64-unknown-freebsd"])
        .expect_exit(0)
        .expect_text("target: x86_64-unknown-freebsd (x86_64)");
    closure(&library, &["--target", "x86_64-apple-darwin"])
        .expect_exit(2)
        .expect_text("does not name a system with ELF files");
    // Also for a processor whose instructions no rule knows.
    let arm = save(&dir, "arm.so", &elf(40, &[("f", GLOBAL, 0x10)], &[]));
    let wasm = save(&dir, "small.wasm", b"\0asm\x01\0\0\0");
    for (path, machine, target) in [
        (&arm, "arm", "thumbv7em-none-eabihf"),
        (&wasm, "wasm", "wasm32-unknown-unknown"),
    ] {
        let line = ["linked", "--require-symbol", "f", path, "--target"];
        let judged = gate(&[&line[..], &[target]].concat());
        judged.expect_no_text("does not name");
        gate(&[&line[..], &["x86_64-unknown-linux-gnu"]].concat())
            .expect_exit(2)
            .expect_text(&format!("does not name {machine}"));
    }
    let object = save(&dir, "small.obj", &coff(0x014c, &[("_f", 1, 0, 2, 0)]));
    closure(&object, &["--target", "i686-pc-windows-msvc"])
        .expect_exit(0)
        .expect_text("target: i686-pc-windows-msvc (i386)")
        .expect_no_text("does not name");
    closure(&object, &["--target", "x86_64-pc-windows-msvc"])
        .expect_exit(2)
        .expect_text("does not name i386");
    closure(&object, &[])
        .expect_text("this run read the symbol table of a relocatable object file");
}

#[test]
fn damaged_headers_do_not_keep_the_reader_busy() {
    let dir = scratch("symbols-damaged");
    // A universal file whose only slice starts at its own first byte.
    let mut circle = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 1];
    circle.resize(92, 0);
    circle[19] = 0;
    assert_eq!(
        InputKind::from_artifact_bytes(&circle),
        InputKind::ReplayedListing
    );
    // Archives in archives, 20,000 deep.
    let mut nested = Vec::new();
    for level in (0..20_000_usize).rev() {
        nested.extend(archive("a.a/", &[]));
        let size = format!("{:<10}", 68 * level);
        let at = nested.len() - 12;
        nested[at..at + 10].copy_from_slice(size.as_bytes());
    }
    closure(&save(&dir, "nested.a", &nested), &[])
        .expect_exit(2)
        .expect_text("is not an object file this reader knows");
    // Section 0 says how many sections there are when the header has none.
    let mut many = elf(X86_64, &[("f", GLOBAL, 0x10)], &[0x10]);
    let headers = usize::from(u16::from_le_bytes([many[40], many[41]]));
    many[60..62].fill(0);
    many[headers + 32..headers + 40].copy_from_slice(&(1_u64 << 48).to_le_bytes());
    closure(&save(&dir, "many.so", &many), &[])
        .expect_exit(2)
        .expect_text("lies outside the file");
    // All of them at one place.
    many[58..60].fill(0);
    closure(&save(&dir, "many.so", &many), &[])
        .expect_exit(2)
        .expect_text("are too short");
}

/// Puts one archive member behind the others.
fn add_member(library: &mut Vec<u8>, name: &str, content: &[u8]) {
    library.resize(library.len().next_multiple_of(2), b'\n');
    library.extend_from_slice(&archive(name, content)[8..]);
}

#[test]
fn only_the_index_of_an_archive_is_left_out() {
    let dir = scratch("symbols-index");
    let object = elf(X86_64, &[("wanted", GLOBAL, 0x10)], &[0x10]);
    let first = elf(X86_64, &[("f", GLOBAL, 0x10)], &[0x10]);
    for index in [
        "__.SYMDEF",
        "__.SYMDEF SORTED",
        "__.SYMDEF_64",
        "/",
        "/SYM64/",
    ] {
        let mut library = archive(index, &[0; 8]);
        add_member(&mut library, "a.o/", &object);
        let path = save(&dir, "index.a", &library);
        expect_found(&path, &["wanted"], &["f"]);
    }
    // An index is the first member and has one of those names.
    for name in ["__.SYMDEF_x.o/", "__.SYMDEF/", "__.SYMDEF"] {
        let mut library = archive("a.o/", &first);
        add_member(&mut library, name, &object);
        let path = save(&dir, "object.a", &library);
        expect_found(&path, &["wanted", "f"], &["g"]);
    }
}

/// Where the header of a section starts in a file that [`elf`] made.
fn section_header(file: &[u8], section: usize) -> usize {
    let first = u64::from_le_bytes(file[40..48].try_into().unwrap());
    usize::try_from(first).unwrap() + 64 * section
}

#[test]
fn a_member_of_an_archive_that_lost_its_names_is_not_a_pass() {
    let dir = scratch("symbols-stripped-member");
    let whole = elf(X86_64, &[("f", GLOBAL, 0x10)], &[0x10]);
    // The symbol table is gone, and there is a section that the program loads.
    let mut bare = whole.clone();
    let table = section_header(&bare, 2);
    bare[table + 4] = 1;
    let code = section_header(&bare, 1);
    bare[code + 8] = 6;
    // What a build adds for its own use and no program loads.
    let mut extra = bare.clone();
    extra[code + 8] = 0;
    let mut library = archive("a.o/", &whole);
    add_member(&mut library, "extra.o/", &extra);
    closure(&save(&dir, "whole.a", &library), &[]).expect_exit(0);
    for name in ["bare.o/", "other.o/"] {
        add_member(&mut library, name, &bare);
    }
    let path = save(&dir, "bare.a", &library);
    closure(&path, &[])
        .expect_exit(2)
        .expect_text("ELF .symtab is absent (stripped)")
        .expect_text("(archive members `bare.o` and `other.o`)")
        .expect_text("so forbid_symbols cannot be verified");
    closure(&path, &["--allow-stripped"]).expect_exit(0);
    gate(&["linked", "--require-symbol", "f", &path]).expect_exit(0);
}

#[test]
fn a_symbol_table_with_a_broken_entry_is_not_a_pass() {
    let dir = scratch("symbols-partial");
    let whole = elf(X86_64, &[("f", GLOBAL, 0x10)], &[0x10]);
    let table = section_header(&whole, 2);
    // The table ends inside its last entry, or its entries have another size.
    for (field, value) in [(32, 47), (56, 25), (56, 48), (56, 0)] {
        let mut broken = whole.clone();
        broken[table + field] = value;
        closure(&save(&dir, "broken.so", &broken), &[])
            .expect_exit(2)
            .expect_text("ELF .symtab: ")
            .expect_text("so artifact symbol-closure rules cannot be verified");
    }
}

#[test]
fn a_thin_archive_is_read_with_the_files_it_names() {
    let dir = scratch("symbols-thin");
    let whole = elf(X86_64, &[("f", GLOBAL, 0x10)], &[0x10]);
    let mut bare = whole.clone();
    let (table, code) = (section_header(&bare, 2), section_header(&bare, 1));
    bare[table + 4] = 1;
    bare[code + 8] = 6;
    let object = |name: &str, content: &[u8]| save(&dir, name, content);
    object("a rather long name.o", &whole);
    object("bare.o", &bare);
    let names = "a rather long name.o/\nbare.o/\n";
    let archive = |members: &[&str]| {
        let mut out = b"!<thin>\n".to_vec();
        out.extend(format!("{:<48}{:<10}`\n{names}", "//", names.len()).bytes());
        for name in members {
            out.extend(format!("{name:<48}{:<10}`\n", 7).bytes());
        }
        out
    };
    let good = save(&dir, "good.a", &archive(&["/0"]));
    closure(&good, &[]).expect_exit(0);
    gate(&["linked", "--forbid-symbol", "f", &good]).expect_exit(1);
    closure(&save(&dir, "bare.a", &archive(&["/0", "/22"])), &[])
        .expect_exit(2)
        .expect_text("(stripped); symbol closure")
        .expect_text("(archive member `bare.o`)");
    closure(&save(&dir, "gone.a", &archive(&["/0", "gone.o/"])), &[])
        .expect_exit(2)
        .expect_text("gone.o, which the thin archive");
}

/// A 64-bit ELF object file with symbols (name, `st_info`, offset in its code)
/// and unwind data for the functions at some offsets.
fn object(symbols: &[(&str, u8, u64)], functions: &[u64]) -> Vec<u8> {
    let mut names = vec![0];
    // The second symbol stands for the section with the code.
    let mut table = vec![0; 24];
    put(
        &mut table,
        &[(0, 4), (3, 1), (0, 1), (1, 2), (0, 8), (0, 8)],
    );
    for (name, info, offset) in symbols {
        let at = name_at(&mut names, name);
        put(
            &mut table,
            &[
                (at, 4),
                (u64::from(*info), 1),
                (0, 1),
                (1, 2),
                (*offset, 8),
                (4, 8),
            ],
        );
    }
    // The last symbol stands for the unwind data, as in files for RISC-V, where
    // a second relocation takes the place of the field off the start.
    let last = number(table.len() / 24);
    put(
        &mut table,
        &[(0, 4), (3, 1), (0, 1), (2, 2), (0, 8), (0, 8)],
    );
    // What the functions have in common, then an entry for each.
    let mut unwind = Vec::new();
    put(&mut unwind, &[(12, 4), (0, 4), (1, 8)]);
    let mut moves = Vec::new();
    for start in functions {
        let at = number(unwind.len());
        put(&mut moves, &[(at + 8, 8), (2, 4), (1, 4), (*start, 8)]);
        put(&mut moves, &[(at + 8, 8), (2, 4), (last, 4), (at + 8, 8)]);
        put(&mut unwind, &[(12, 4), (at + 4, 4), (0, 4), (4, 4)]);
    }
    let sections = b"\0.text\0.rela.eh_frame\0.symtab\0.strtab\0";
    let mut out = b"\x7fELF\x02\x01\x01".to_vec();
    out.resize(64, 0);
    let mut parts = Vec::new();
    for part in [&[0x90; 0x40][..], &unwind, &moves, &table, &names, sections] {
        parts.push((number(out.len()), number(part.len())));
        out.extend_from_slice(part);
    }
    let headers = number(out.len());
    // Name, type, flags, offset and size, link, info and entry size.
    for (name, kind, flags, (offset, size), link, info, entry) in [
        (0, 0, 0, (0, 0), 0, 0, 0),
        (1, 1, 6, parts[0], 0, 0, 0),
        (12, 1, 2, parts[1], 0, 0, 0),
        (7, 4, 0, parts[2], 4, 2, 24),
        (22, 2, 0, parts[3], 5, 1, 24),
        (30, 3, 0, parts[4], 0, 0, 0),
        (30, 3, 0, parts[5], 0, 0, 0),
    ] {
        put(&mut out, &[(name, 4), (kind, 4), (flags, 8), (0, 8)]);
        put(&mut out, &[(offset, 8), (size, 8), (link, 4), (info, 4)]);
        put(&mut out, &[(1, 8), (entry, 8)]);
    }
    let mut head = Vec::new();
    put(&mut head, &[(1, 2), (u64::from(X86_64), 2), (1, 4)]);
    put(&mut head, &[(0, 8), (0, 8), (headers, 8), (0, 4)]);
    put(
        &mut head,
        &[(64, 2), (0, 2), (0, 2), (64, 2), (7, 2), (6, 2)],
    );
    out[16..16 + head.len()].copy_from_slice(&head);
    out
}

#[test]
fn an_object_file_that_lost_its_local_names_is_not_a_pass() {
    let dir = scratch("symbols-stripped-object");
    let all = [
        ("shown", GLOBAL, 0),
        ("hidden", LOCAL, 0x10),
        ("helper", LOCAL, 0x20),
    ];
    let functions = [0, 0x10, 0x20];
    closure(&save(&dir, "all.o", &object(&all, &functions)), &[])
        .expect_exit(0)
        .expect_no_text("does not name");
    let most = save(&dir, "most.o", &object(&all[..2], &functions));
    closure(&most, &[])
        .expect_exit(0)
        .expect_text("non-claim: ELF object file does not name 1 of its 3 functions, as with");
    // The C library has unwind data that starts before the function does, and two
    // entries for one function. Each name covers 4 bytes here.
    let names = [all[0], ("next", GLOBAL, 0x10)];
    let odd = save(&dir, "odd.o", &object(&names, &[0, 0xf, 0x12]));
    closure(&odd, &[])
        .expect_exit(0)
        .expect_no_text("does not name");
    let before = save(&dir, "before.o", &object(&names, &[0, 0xc]));
    closure(&before, &[])
        .expect_exit(2)
        .expect_text("does not name 1 of its 2 functions (stripped)");
    // A label that an assembler made is no name.
    let labels = [all[0], (".L0 ", MARK, 0x10), (".L0 ", MARK, 0x20)];
    let global = save(&dir, "global.o", &object(&labels, &functions));
    closure(&global, &[])
        .expect_exit(2)
        .expect_text("ELF object file does not name 2 of its 3 functions (stripped)");
    closure(&global, &["--allow-stripped"]).expect_exit(0);
    let library = save(
        &dir,
        "global.a",
        &archive("a.o/", &object(&labels, &functions)),
    );
    closure(&library, &[])
        .expect_exit(2)
        .expect_text("(archive member `a.o`)");
    // Without unwind data nothing can be said about names that are gone.
    let mut plain = object(&all[..1], &functions);
    let list = section_header(&plain, 3);
    plain[list + 4] = 1;
    closure(&save(&dir, "plain.o", &plain), &[])
        .expect_exit(0)
        .expect_text("non-claim: ELF object file has no list of its functions");
}
