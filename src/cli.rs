//! The command line shared by `toolmark` and `cargo toolmark`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::compare;
use crate::demo;
use crate::inspect;
use crate::model::Mode;
use crate::policy::Policy;
use crate::report::{self, Report};

/// How the report is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutputFormat {
    /// The line-oriented report.
    Text,
    /// Schema 1 JSON.
    Json,
    /// SARIF 2.1.0 JSON.
    Sarif,
}

/// Top-level command selected by the user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Command {
    /// Inspect pre-LTO assembly or a linked artifact.
    Inspect(Mode),
    /// Diff two `toolmark --format json` reports.
    Compare,
    /// Run the embedded zero-LLVM demonstration.
    Demo,
}

/// Exit code of an inspection error, which is also what a command line the
/// program cannot act on gets: a run that inspected nothing is not a pass.
pub const EXIT_INSPECTION_ERROR: u8 = 2;

fn usage(program: &str) -> String {
    format!(
        "{program} {version}
Check named functions for division instructions, conditional branches,
non-fixed memory addresses, hardware timing allowlists and missing wipes, in
compiler-emitted assembly or in the final linked artifact.

USAGE:
    {program} asm     --policy <toolmark.toml> --target <triple> <file.s>...
    {program} linked  --policy <toolmark.toml> [--target <triple>] [--objdump <path>] <artifact>
    {program} compare <old-report.json> <new-report.json>
    {program} demo

MODES / COMMANDS:
    asm       Read .s files written by the compiler for single crates
              (cargo rustc --release -- --emit=asm -C codegen-units=1).
              Automatically correlates .file/.loc source lines when present.
              A pass is a pre-LTO claim.
    linked    Disassemble an executable, shared library, static archive or
              object file with llvm-objdump. Reports exact input_kind so a
              relocatable object or archive never over-claims final linking.
    compare   Diff two schema 1 JSON reports across a compiler or LLVM upgrade
              (newly failing symbols, instruction deltas, wipe-byte regressions,
              newly inlined/omitted symbols).
    demo      Run an embedded zero-LLVM demonstration of the 4 canonical wipe
              outcomes (32/32, 0/32 stack-copy, 16/32 overlap, 24/32 overwrite)
              and an S-box fixed_addresses failure.

OPTIONS:
    --policy <file>     The policy (default: toolmark.toml)
    --target <triple>   The target the input was built for, such as
                        x86_64-unknown-linux-gnu or aarch64-apple-darwin.
                        Required for asm; linked defaults to rustc's host.
    --objdump <path>    The llvm-objdump to use for linked (default:
                        $TOOLMARK_OBJDUMP, then the active Rust toolchain's
                        llvm-tools, then PATH)
    --explain-wipe      Print compact ASCII byte-coverage maps under wipe rules
    --source-lines      With linked: invoke llvm-objdump --line-numbers to
                        attach debug source file:line locations to findings
    --report <file>     Also write the report to this file
    --evidence <file>   Write a thulite-evidence-v1 JSON envelope to this file
    --format <text|json|sarif>
                        Report format (default: text). json is schema 1;
                        sarif is SARIF 2.1.0.
    --json              Same as --format json
    --compiler-provenance <text>
                        Record this text in caller_supplied_provenance.
                        The tool stores the flag's text. Observed digests,
                        facts and disassembler output stay separate.
    -h, --help          Print this help
    -V, --version       Print the version

EXIT CODES:
    0   PASS              every rule held on every symbol checked (or no
                          regressions in compare / demo succeeded)
    1   RULE FAILURE      an instruction breaks a rule (or regression found in
                          compare); the report names the symbol, instruction
                          and location
    2   INSPECTION ERROR  the check could not be completed (symbol absent or
                          ambiguous, incomplete decode, no disassembler,
                          malformed policy, bad command line); never a pass
",
        version = env!("CARGO_PKG_VERSION")
    )
}

struct Options {
    command: Command,
    policy: PathBuf,
    target: Option<String>,
    objdump: Option<PathBuf>,
    report: Option<PathBuf>,
    evidence: Option<PathBuf>,
    format: OutputFormat,
    explain_wipe: bool,
    source_lines: bool,
    compiler_provenance: Option<String>,
    inputs: Vec<String>,
}

enum Parsed {
    Run(Options),
    Print(String),
}

#[allow(
    clippy::too_many_lines,
    reason = "the flag table is one match, in the order a reader looks flags up"
)]
fn parse(program: &str, args: &[String]) -> Result<Parsed, String> {
    let mut command = None;
    let mut policy = None;
    let mut target = None;
    let mut objdump = None;
    let mut report = None;
    let mut evidence = None;
    let mut format = None;
    let mut json = false;
    let mut explain_wipe = false;
    let mut source_lines = false;
    let mut compiler_provenance = None;
    let mut inputs = Vec::new();
    let mut rest = args.iter();
    let mut only_inputs = false;
    while let Some(arg) = rest.next() {
        if only_inputs || !arg.starts_with('-') || arg == "-" {
            if command.is_none() && !only_inputs {
                command = Some(match arg.as_str() {
                    "asm" => Command::Inspect(Mode::Asm),
                    "linked" => Command::Inspect(Mode::Linked),
                    "compare" => Command::Compare,
                    "demo" => Command::Demo,
                    other => {
                        return Err(format!(
                            "unknown mode `{other}` (use `asm`, `linked`, `compare` or `demo`)"
                        ));
                    }
                });
            } else {
                inputs.push(arg.clone());
            }
            continue;
        }
        let (flag, inline) = match arg.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => (flag, Some(value.to_owned())),
            _ => (arg.as_str(), None),
        };
        let mut value = |name: &str| -> Result<String, String> {
            inline
                .clone()
                .or_else(|| rest.next().cloned())
                .filter(|value| !value.is_empty())
                .ok_or_else(|| format!("`{name}` needs a value"))
        };
        match flag {
            "-h" | "--help" => return Ok(Parsed::Print(usage(program))),
            "-V" | "--version" => {
                return Ok(Parsed::Print(format!(
                    "toolmark {}\n",
                    env!("CARGO_PKG_VERSION")
                )));
            }
            "--" => only_inputs = true,
            "--policy" => policy = Some(PathBuf::from(value("--policy")?)),
            "--target" => target = Some(value("--target")?),
            "--objdump" => objdump = Some(PathBuf::from(value("--objdump")?)),
            "--report" => report = Some(PathBuf::from(value("--report")?)),
            "--evidence" => evidence = Some(PathBuf::from(value("--evidence")?)),
            "--explain-wipe" => explain_wipe = true,
            "--source-lines" => source_lines = true,
            "--json" => json = true,
            "--format" => {
                let name = value("--format")?;
                let parsed = match name.as_str() {
                    "text" => OutputFormat::Text,
                    "json" => OutputFormat::Json,
                    "sarif" => OutputFormat::Sarif,
                    other => {
                        return Err(format!(
                            "unknown --format `{other}` (use `text`, `json` or `sarif`)"
                        ));
                    }
                };
                if format.is_some_and(|previous| previous != parsed) {
                    return Err("`--format` was given twice with different values".to_owned());
                }
                format = Some(parsed);
            }
            "--compiler-provenance" => {
                if compiler_provenance.is_some() {
                    return Err("`--compiler-provenance` was given twice".to_owned());
                }
                compiler_provenance = Some(value("--compiler-provenance")?);
            }
            other => return Err(format!("unknown option `{other}`")),
        }
    }
    let command = command.ok_or("no mode was given (use `asm`, `linked`, `compare` or `demo`)")?;
    let format = match (format, json) {
        (Some(OutputFormat::Text), true) => {
            return Err("`--json` conflicts with `--format text`".to_owned());
        }
        (Some(OutputFormat::Sarif), true) => {
            return Err("`--json` conflicts with `--format sarif`".to_owned());
        }
        (Some(format), _) => format,
        (None, true) => OutputFormat::Json,
        (None, false) => OutputFormat::Text,
    };
    match command {
        Command::Inspect(Mode::Asm) => {
            if inputs.is_empty() {
                return Err("`asm` needs at least one .s file".to_owned());
            }
            if target.is_none() {
                return Err(
                    "`asm` needs --target: an assembly file does not say what it was built for"
                        .to_owned(),
                );
            }
            if objdump.is_some() {
                return Err("`--objdump` goes with `linked`; `asm` runs no disassembler".to_owned());
            }
            if source_lines {
                return Err(
                    "`--source-lines` goes with `linked`; `asm` reads `.file`/`.loc` automatically"
                        .to_owned(),
                );
            }
        }
        Command::Inspect(Mode::Linked) => {
            if inputs.len() != 1 {
                return Err(format!(
                    "`linked` takes exactly one artifact, {} were given",
                    inputs.len()
                ));
            }
        }
        Command::Compare => {
            if inputs.len() != 2 {
                return Err(format!(
                    "`compare` takes exactly two JSON reports (<old> <new>), {} were given",
                    inputs.len()
                ));
            }
            if format == OutputFormat::Sarif {
                return Err("`compare` supports `--format text` or `--format json`".to_owned());
            }
            if policy.is_some()
                || target.is_some()
                || objdump.is_some()
                || evidence.is_some()
                || explain_wipe
                || source_lines
                || compiler_provenance.is_some()
            {
                return Err(
                    "`compare` accepts only `--format <text|json>`, `--json`, and `--report`"
                        .to_owned(),
                );
            }
        }
        Command::Demo => {
            if !inputs.is_empty() {
                return Err("`demo` takes no positional arguments".to_owned());
            }
            if policy.is_some() || target.is_some() || objdump.is_some() || source_lines {
                return Err(
                    "`demo` uses embedded inputs and does not take `--policy`, `--target`, `--objdump`, or `--source-lines`"
                        .to_owned(),
                );
            }
        }
    }
    Ok(Parsed::Run(Options {
        command,
        policy: policy.unwrap_or_else(|| PathBuf::from("toolmark.toml")),
        target,
        objdump,
        report,
        evidence,
        format,
        explain_wipe,
        source_lines,
        compiler_provenance,
        inputs,
    }))
}

fn inspect(mode: Mode, options: &Options) -> Result<Report, String> {
    let policy_path = options.policy.display().to_string();
    let bytes = std::fs::read(&options.policy)
        .map_err(|error| format!("cannot read the policy {policy_path}: {error}"))?;
    let policy = Policy::parse(&bytes)
        .map_err(|error| format!("malformed policy {policy_path}: {error}"))?;
    match mode {
        Mode::Asm => {
            let mut files = Vec::new();
            for path in &options.inputs {
                let bytes = std::fs::read(path)
                    .map_err(|error| format!("cannot read the assembly file {path}: {error}"))?;
                files.push((path.clone(), bytes));
            }
            let target = options.target.as_deref().unwrap_or_default();
            inspect::inspect_asm(&policy, &policy_path, target, &files)
        }
        Mode::Linked => {
            let artifact = options.inputs.first().map_or(Path::new(""), Path::new);
            inspect::inspect_linked_with_options(
                &policy,
                &policy_path,
                options.target.as_deref(),
                artifact,
                options.objdump.as_deref(),
                options.source_lines,
            )
        }
    }
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "this is the command-line entry point"
)]
fn run_compare(options: &Options) -> ExitCode {
    let old_path = options.inputs.first().map_or("", String::as_str);
    let new_path = options.inputs.get(1).map_or("", String::as_str);
    let old_text = match std::fs::read_to_string(old_path) {
        Ok(text) => text,
        Err(error) => {
            eprintln!("INSPECTION ERROR: cannot read baseline report {old_path}: {error}");
            return ExitCode::from(EXIT_INSPECTION_ERROR);
        }
    };
    let new_text = match std::fs::read_to_string(new_path) {
        Ok(text) => text,
        Err(error) => {
            eprintln!("INSPECTION ERROR: cannot read candidate report {new_path}: {error}");
            return ExitCode::from(EXIT_INSPECTION_ERROR);
        }
    };
    let diff = match compare::compare_json(old_path, &old_text, new_path, &new_text) {
        Ok(diff) => diff,
        Err(message) => {
            eprintln!("INSPECTION ERROR: {message}");
            return ExitCode::from(EXIT_INSPECTION_ERROR);
        }
    };
    let text = match options.format {
        OutputFormat::Json => diff.render_json(),
        OutputFormat::Text | OutputFormat::Sarif => diff.render(),
    };
    print!("{text}");
    if let Some(path) = &options.report
        && let Err(error) = std::fs::write(path, &text)
    {
        eprintln!(
            "INSPECTION ERROR: cannot write the report to {}: {error}",
            path.display()
        );
        return ExitCode::from(EXIT_INSPECTION_ERROR);
    }
    ExitCode::from(diff.exit_code())
}

#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "this is the command-line entry point"
)]
fn run_demo(options: &Options) -> ExitCode {
    let mut report = match demo::run_report() {
        Ok(report) => report,
        Err(message) => {
            eprintln!("INSPECTION ERROR: {message}");
            return ExitCode::from(EXIT_INSPECTION_ERROR);
        }
    };
    report
        .caller_supplied_provenance
        .clone_from(&options.compiler_provenance);
    let text = match options.format {
        OutputFormat::Text => demo::render_text(&report),
        OutputFormat::Json => report.render_json(),
        OutputFormat::Sarif => report.render_sarif(),
    };
    print!("{text}");
    if let Some(path) = &options.report
        && let Err(error) = std::fs::write(path, &text)
    {
        eprintln!(
            "INSPECTION ERROR: cannot write the report to {}: {error}",
            path.display()
        );
        return ExitCode::from(EXIT_INSPECTION_ERROR);
    }
    if let Some(path) = &options.evidence
        && let Err(error) = std::fs::write(path, report.render_evidence())
    {
        eprintln!(
            "INSPECTION ERROR: cannot write the evidence envelope to {}: {error}",
            path.display()
        );
        return ExitCode::from(EXIT_INSPECTION_ERROR);
    }
    ExitCode::SUCCESS
}

/// Runs the program on `args` (without the program name) and returns its
/// exit code. `program` is the name to show in messages.
#[must_use = "the exit code says how the run ended"]
#[allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "this is the command-line entry point"
)]
pub fn run(program: &str, args: &[String]) -> ExitCode {
    let options = match parse(program, args) {
        Ok(Parsed::Print(text)) => {
            print!("{text}");
            return ExitCode::SUCCESS;
        }
        Ok(Parsed::Run(options)) => options,
        Err(message) => {
            eprintln!("INSPECTION ERROR: {message}");
            eprintln!(
                "Nothing was inspected. Run `{program} --help` for usage. (exit {EXIT_INSPECTION_ERROR})"
            );
            return ExitCode::from(EXIT_INSPECTION_ERROR);
        }
    };
    let mode = match options.command {
        Command::Inspect(mode) => mode,
        Command::Compare => return run_compare(&options),
        Command::Demo => return run_demo(&options),
    };
    let mut report = match inspect(mode, &options) {
        Ok(report) => report,
        Err(message) => {
            if options.format == OutputFormat::Sarif {
                let sarif = report::render_sarif_error(&message);
                print!("{sarif}");
                if let Some(path) = &options.report {
                    let _ = std::fs::write(path, &sarif);
                }
            }
            if let Some(path) = &options.evidence {
                let env =
                    report::render_evidence_error(&options.policy.display().to_string(), &message);
                let _ = std::fs::write(path, env);
            }
            eprintln!("INSPECTION ERROR: {message}");
            eprintln!(
                "result: INSPECTION ERROR: the inspection could not be carried out. No pass is claimed. (exit {EXIT_INSPECTION_ERROR})"
            );
            return ExitCode::from(EXIT_INSPECTION_ERROR);
        }
    };
    report
        .caller_supplied_provenance
        .clone_from(&options.compiler_provenance);
    let text = match options.format {
        OutputFormat::Text => report.render_with_explain(options.explain_wipe),
        OutputFormat::Json => report.render_json(),
        OutputFormat::Sarif => report.render_sarif(),
    };
    print!("{text}");
    if let Some(path) = &options.report
        && let Err(error) = std::fs::write(path, &text)
    {
        eprintln!(
            "INSPECTION ERROR: cannot write the report to {}: {error}",
            path.display()
        );
        return ExitCode::from(EXIT_INSPECTION_ERROR);
    }
    if let Some(path) = &options.evidence
        && let Err(error) = std::fs::write(path, report.render_evidence())
    {
        eprintln!(
            "INSPECTION ERROR: cannot write the evidence envelope to {}: {error}",
            path.display()
        );
        return ExitCode::from(EXIT_INSPECTION_ERROR);
    }
    ExitCode::from(report.verdict().exit_code())
}

#[cfg(test)]
#[allow(clippy::panic, reason = "tests assert exact parse results")]
mod tests {
    use super::{Command, OutputFormat, Parsed, parse};
    use crate::model::Mode;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|arg| (*arg).to_owned()).collect()
    }

    #[test]
    fn parses_both_modes() {
        let Ok(Parsed::Run(asm)) = parse(
            "x",
            &args(&[
                "asm",
                "--policy=p.toml",
                "--target",
                "aarch64-apple-darwin",
                "--explain-wipe",
                "a.s",
                "b.s",
            ]),
        ) else {
            panic!("asm arguments were refused");
        };
        assert_eq!(asm.command, Command::Inspect(Mode::Asm));
        assert_eq!(asm.inputs, ["a.s", "b.s"]);
        assert_eq!(asm.target.as_deref(), Some("aarch64-apple-darwin"));
        assert_eq!(asm.policy.to_str(), Some("p.toml"));
        assert!(asm.explain_wipe);

        let Ok(Parsed::Run(linked)) = parse(
            "x",
            &args(&[
                "linked",
                "--objdump",
                "/o",
                "--report",
                "r.txt",
                "--evidence",
                "e.json",
                "--source-lines",
                "--",
                "-odd-name",
            ]),
        ) else {
            panic!("linked arguments were refused");
        };
        assert_eq!(linked.command, Command::Inspect(Mode::Linked));
        assert_eq!(linked.inputs, ["-odd-name"]);
        assert_eq!(linked.policy.to_str(), Some("toolmark.toml"));
        assert!(linked.target.is_none());
        assert!(linked.report.is_some());
        assert!(linked.evidence.is_some());
        assert!(linked.source_lines);
        assert_eq!(linked.format, OutputFormat::Text);
        assert!(linked.compiler_provenance.is_none());
    }

    #[test]
    fn parses_json_sarif_compare_and_demo() {
        let Ok(Parsed::Run(json)) = parse(
            "x",
            &args(&[
                "--format=json",
                "--compiler-provenance",
                "rustc 1.99.1 -C opt-level=3",
                "asm",
                "--target",
                "x86_64-unknown-linux-gnu",
                "a.s",
            ]),
        ) else {
            panic!("json arguments were refused");
        };
        assert_eq!(json.format, OutputFormat::Json);
        assert_eq!(
            json.compiler_provenance.as_deref(),
            Some("rustc 1.99.1 -C opt-level=3")
        );

        let Ok(Parsed::Run(shorthand)) = parse(
            "x",
            &args(&["linked", "--json", "--format", "json", "artifact"]),
        ) else {
            panic!("--json with --format json was refused");
        };
        assert_eq!(shorthand.format, OutputFormat::Json);
        assert!(shorthand.compiler_provenance.is_none());

        let Ok(Parsed::Run(sarif)) =
            parse("x", &args(&["linked", "--format", "sarif", "artifact"]))
        else {
            panic!("sarif arguments were refused");
        };
        assert_eq!(sarif.format, OutputFormat::Sarif);

        let Ok(Parsed::Run(cmp)) = parse("x", &args(&["compare", "old.json", "new.json"])) else {
            panic!("compare arguments were refused");
        };
        assert_eq!(cmp.command, Command::Compare);
        assert_eq!(cmp.inputs, ["old.json", "new.json"]);

        let Ok(Parsed::Run(dm)) = parse("x", &args(&["demo", "--json"])) else {
            panic!("demo arguments were refused");
        };
        assert_eq!(dm.command, Command::Demo);
        assert_eq!(dm.format, OutputFormat::Json);
    }

    #[test]
    fn refuses_what_it_cannot_act_on() {
        for (list, needle) in [
            (&[][..], "no mode"),
            (&["both", "x"], "unknown mode"),
            (
                &["asm", "--target", "x86_64-unknown-linux-gnu"],
                "at least one",
            ),
            (&["asm", "a.s"], "needs --target"),
            (
                &["asm", "--target", "t", "--objdump", "o", "a.s"],
                "goes with `linked`",
            ),
            (
                &["asm", "--target", "t", "--source-lines", "a.s"],
                "goes with `linked`",
            ),
            (&["linked"], "exactly one"),
            (&["linked", "a", "b"], "exactly one"),
            (&["linked", "--frobnicate", "a"], "unknown option"),
            (&["linked", "a", "--policy"], "needs a value"),
            (&["linked", "a", "--target="], "needs a value"),
            (&["linked", "a", "--evidence"], "needs a value"),
            (
                &["asm", "--format", "yaml", "--target", "t", "a.s"],
                "unknown --format",
            ),
            (&["linked", "a", "--format"], "needs a value"),
            (
                &["asm", "--json", "--format", "text", "--target", "t", "a.s"],
                "conflicts with `--format text`",
            ),
            (
                &["asm", "--format", "text", "--json", "--target", "t", "a.s"],
                "conflicts with `--format text`",
            ),
            (
                &["linked", "--format", "sarif", "--json", "a"],
                "conflicts with `--format sarif`",
            ),
            (&["linked", "a", "--compiler-provenance"], "needs a value"),
            (&["compare", "only-one.json"], "exactly two"),
            (
                &["compare", "--format", "sarif", "a.json", "b.json"],
                "supports",
            ),
            (&["demo", "extra"], "no positional"),
        ] {
            match parse("x", &args(list)) {
                Err(message) => assert!(message.contains(needle), "{list:?}: {message}"),
                Ok(_) => panic!("{list:?} was accepted"),
            }
        }
        assert!(matches!(
            parse("x", &args(&["--help"])),
            Ok(Parsed::Print(_))
        ));
        assert!(matches!(
            parse("x", &args(&["linked", "-V"])),
            Ok(Parsed::Print(_))
        ));
    }
}
