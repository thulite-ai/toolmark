//! The command line shared by `toolmark` and `cargo toolmark`.

#![deny(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "these macros panic when a write fails"
)]

use std::ffi::OsString;
use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::compare;
use crate::demo;
use crate::inspect;
use crate::model::Mode;
use crate::policy::Policy;
use crate::report::{self, Evidence, Report, one_line};
use crate::sha256;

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
    {program} check   --policy <toolmark.toml> --target <triple> <file.s>...
    {program} linked  [--policy <toolmark.toml>] [--target <triple>] [--objdump <path>] <artifact>
    {program} compare [--all] <old-report.json> <new-report.json>
    {program} demo    [--explain-wipe] [--html <file>]

MODES / COMMANDS:
    asm       Read .s files written by the compiler for single crates
              (cargo rustc --release -- --emit=asm -C codegen-units=1).
              Automatically correlates .file/.loc source lines when present.
              A pass is a pre-LTO claim.
    check     Alias for asm. Both inspection modes issue check receipts.
    linked    Disassemble an executable, shared library, static archive or
              object file with llvm-objdump (or audit ELF/Mach-O/PE/WASM symbol
              tables directly for --forbid-symbol / --require-symbol rules).
              Reports exact input_kind so a relocatable object or archive never
              over-claims final linking.
    compare   Diff two schema 1 JSON reports across a compiler or LLVM upgrade
              (newly failing symbols, instruction deltas, wipe-byte regressions,
              newly inlined/omitted symbols). Suppresses unchanged deltas by
              default; pass --all to list every compared symbol.
    demo      Run an embedded zero-LLVM demonstration of the 4 canonical wipe
              outcomes (32/32, 0/32 stack-copy, 16/32 overlap, 24/32 overwrite)
              and an S-box fixed_addresses failure. Pass --explain-wipe for
              full byte-coverage maps.

OPTIONS:
    --policy <file>     The policy (default: toolmark.toml; optional when
                        --forbid-symbol or --require-symbol is passed)
    --target <triple>   The target the input was built for, such as
                        x86_64-unknown-linux-gnu or aarch64-apple-darwin.
                        Required for asm; linked defaults to rustc's host.
    --objdump <path>    The llvm-objdump to use for linked (default:
                        $TOOLMARK_OBJDUMP, then the active Rust toolchain's
                        llvm-tools, then PATH)
    --forbid-symbol <pattern>
                        Repeatable. Fail with RULE FAILURE (exit 1) if any
                        defined or undefined/imported symbol matches <pattern>
                        (exact match or `*` glob)
    --require-symbol <pattern>
                        Repeatable. Fail with RULE FAILURE (exit 1) if no
                        symbol in the artifact matches <pattern> (exact or `*`)
    --allow-stripped    With linked: accept a file that no longer names its
                        internal functions. Forbidden patterns are then
                        checked against imports and exports only
    --explain-wipe      Print compact ASCII byte-coverage maps under wipe rules
                        (and full wipe dumps in `demo`)
    --source-lines      With linked: invoke llvm-objdump --line-numbers to
                        attach debug source file:line locations to findings
    --all               With compare: also list symbols with zero delta
    --report <file>     Also write the report to this file
    --html <file>       Write an interactive offline inspection report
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

#[allow(
    clippy::struct_excessive_bools,
    reason = "each boolean flag corresponds directly to one CLI switch"
)]
struct Options {
    command: Command,
    policy: PathBuf,
    policy_explicit: bool,
    target: Option<String>,
    objdump: Option<PathBuf>,
    report: Option<PathBuf>,
    evidence: Option<PathBuf>,
    html: Option<PathBuf>,
    format: OutputFormat,
    explain_wipe: bool,
    source_lines: bool,
    show_all: bool,
    forbid_symbols: Vec<String>,
    require_symbols: Vec<String>,
    allow_stripped: bool,
    compiler_provenance: Option<String>,
    inputs: Vec<String>,
}

/// The options that take no value.
const SWITCHES: [&str; 8] = [
    "--",
    "--all",
    "--allow-stripped",
    "--explain-wipe",
    "--help",
    "--json",
    "--source-lines",
    "--version",
];

/// The options that take one.
const SETTINGS: [&str; 10] = [
    "--compiler-provenance",
    "--evidence",
    "--forbid-symbol",
    "--format",
    "--html",
    "--objdump",
    "--policy",
    "--report",
    "--require-symbol",
    "--target",
];

enum Parsed {
    Run(Box<Options>),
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
    let mut html = None;
    let mut format = None;
    let mut json = false;
    let mut explain_wipe = false;
    let mut source_lines = false;
    let mut show_all = false;
    let mut forbid_symbols = Vec::new();
    let mut require_symbols = Vec::new();
    let mut allow_stripped = false;
    let mut compiler_provenance = None;
    let mut inputs = Vec::new();
    let mut rest = args.iter();
    let mut only_inputs = false;
    while let Some(arg) = rest.next() {
        if only_inputs || !arg.starts_with('-') || arg == "-" {
            if command.is_none() && !only_inputs {
                command = Some(match arg.as_str() {
                    "asm" | "check" => Command::Inspect(Mode::Asm),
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
        if inline.is_some() && SWITCHES.contains(&flag) {
            return Err(format!("`{flag}` takes no value"));
        }
        let mut value = |name: &str| -> Result<String, String> {
            inline
                .clone()
                .or_else(|| rest.next().cloned())
                .filter(|value| !value.is_empty())
                .ok_or_else(|| format!("`{name}` needs a value"))
        };
        // A word that starts with `-` is the next option, so the path was left out.
        let mut output = |name: &str| match value(name)? {
            word if word.starts_with('-') => Err(format!(
                "`{name}` needs a value, and `{word}` is not a file name"
            )),
            path => Ok(PathBuf::from(path)),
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
            "--report" => report = Some(output("--report")?),
            "--html" => html = Some(output("--html")?),
            "--evidence" => evidence = Some(output("--evidence")?),
            "--explain-wipe" => explain_wipe = true,
            "--source-lines" => source_lines = true,
            "--all" => show_all = true,
            "--forbid-symbol" => {
                let pat = value("--forbid-symbol")?;
                if pat.trim().is_empty() {
                    return Err("`--forbid-symbol` cannot be empty".to_owned());
                }
                forbid_symbols.push(pat);
            }
            "--require-symbol" => {
                let pat = value("--require-symbol")?;
                if pat.trim().is_empty() {
                    return Err("`--require-symbol` cannot be empty".to_owned());
                }
                require_symbols.push(pat);
            }
            "--allow-stripped" => allow_stripped = true,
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
    if allow_stripped && command != Command::Inspect(Mode::Linked) {
        return Err("`--allow-stripped` goes with `linked`".to_owned());
    }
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
            if show_all {
                return Err("`--all` goes with `compare`".to_owned());
            }
        }
        Command::Inspect(Mode::Linked) => {
            if inputs.len() != 1 {
                return Err(format!(
                    "`linked` takes exactly one artifact, {} were given",
                    inputs.len()
                ));
            }
            if show_all {
                return Err("`--all` goes with `compare`".to_owned());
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
                || html.is_some()
                || explain_wipe
                || source_lines
                || !forbid_symbols.is_empty()
                || !require_symbols.is_empty()
                || compiler_provenance.is_some()
            {
                return Err(
                    "`compare` accepts only `--all`, `--format <text|json>`, `--json`, `--report`, and `--evidence`"
                        .to_owned(),
                );
            }
        }
        Command::Demo => {
            if !inputs.is_empty() {
                return Err("`demo` takes no positional arguments".to_owned());
            }
            if policy.is_some()
                || target.is_some()
                || objdump.is_some()
                || source_lines
                || show_all
                || !forbid_symbols.is_empty()
                || !require_symbols.is_empty()
            {
                return Err(
                    "`demo` uses embedded inputs and does not take `--policy`, `--target`, `--objdump`, `--source-lines`, `--all`, `--forbid-symbol`, or `--require-symbol`"
                        .to_owned(),
                );
            }
        }
    }
    let policy_explicit = policy.is_some();
    Ok(Parsed::Run(Box::new(Options {
        command,
        policy: policy.unwrap_or_else(|| PathBuf::from("toolmark.toml")),
        policy_explicit,
        target,
        objdump,
        report,
        evidence,
        html,
        format,
        explain_wipe,
        source_lines,
        show_all,
        forbid_symbols,
        require_symbols,
        allow_stripped,
        compiler_provenance,
        inputs,
    })))
}

/// What tells one file from another: every path to a regular file gives the same answer,
/// and so does every path to a place where there is no file yet. Devices and pipes have none.
fn file_id(path: &Path) -> Option<PathBuf> {
    match std::fs::metadata(path) {
        #[cfg(unix)]
        Ok(meta) if meta.is_file() => {
            use std::os::unix::fs::MetadataExt as _;
            Some(PathBuf::from(format!("{}:{}", meta.dev(), meta.ino())))
        }
        #[cfg(not(unix))]
        Ok(meta) if meta.is_file() => std::fs::canonicalize(path).ok(),
        Ok(_) => None,
        Err(_) => {
            let folder = path.parent().filter(|p| !p.as_os_str().is_empty());
            let folder = std::fs::canonicalize(folder.unwrap_or(Path::new("."))).ok()?;
            Some(folder.join(path.file_name()?))
        }
    }
}

/// Refuses an output that would destroy an input file or another output.
fn check_outputs(options: &Options) -> Result<(), String> {
    let mut taken: Vec<(PathBuf, String)> = options
        .inputs
        .iter()
        .map(Path::new)
        .chain([options.policy.as_path()])
        .chain(options.objdump.as_deref())
        .filter_map(|path| Some((file_id(path)?, "is an input file".to_owned())))
        .collect();
    for (name, path) in [
        ("--report", &options.report),
        ("--html", &options.html),
        ("--evidence", &options.evidence),
    ] {
        let Some(path) = path else { continue };
        let Some(id) = file_id(path) else { continue };
        if let Some((_, why)) = taken.iter().find(|(other, _)| *other == id) {
            return Err(format!(
                "`{name} {}` {why}; write it somewhere else",
                path.display()
            ));
        }
        taken.push((id, format!("names the same file as `{name}`")));
    }
    Ok(())
}

fn inspect(mode: Mode, options: &Options, receipt: &mut Evidence) -> Result<Report, String> {
    let has_cli_closure = !options.forbid_symbols.is_empty() || !options.require_symbols.is_empty();
    let (mut policy, policy_path) =
        if !options.policy_explicit && has_cli_closure && !options.policy.exists() {
            let synthetic = Policy {
                symbols: Vec::new(),
                forbid_symbols: Vec::new(),
                require_symbols: Vec::new(),
                allow_stripped: false,
                sha256: sha256::hex_digest(b""),
            };
            (synthetic, "<cli-flags>".to_owned())
        } else {
            let policy_path = options.policy.display().to_string();
            let bytes = std::fs::read(&options.policy)
                .map_err(|error| format!("cannot read the policy {policy_path}: {error}"))?;
            if options.evidence.is_some() {
                receipt.bind("policy", &policy_path, &bytes);
            }
            let policy = Policy::parse(&bytes)
                .map_err(|error| format!("malformed policy {policy_path}: {error}"))?;
            (policy, policy_path)
        };
    policy
        .forbid_symbols
        .extend(options.forbid_symbols.iter().cloned());
    policy
        .require_symbols
        .extend(options.require_symbols.iter().cloned());
    policy.allow_stripped |= options.allow_stripped;

    let mut report = match mode {
        Mode::Asm => {
            let mut files = Vec::new();
            for path in &options.inputs {
                let bytes = std::fs::read(path)
                    .map_err(|error| format!("cannot read the assembly file {path}: {error}"))?;
                if options.evidence.is_some() {
                    receipt.bind("assembly", path, &bytes);
                }
                files.push((path.clone(), bytes));
            }
            let target = options.target.as_deref().unwrap_or_default();
            inspect::inspect_asm(&policy, &policy_path, target, &files)?
        }
        Mode::Linked => {
            let artifact = options.inputs.first().map_or(Path::new(""), Path::new);
            let info = inspect::read_artifact(artifact)?;
            receipt.subject("binary", &info.0.path, &info.0.sha256);
            inspect::inspect_artifact(
                &policy,
                &policy_path,
                options.target.as_deref(),
                artifact,
                options.objdump.as_deref(),
                options.source_lines,
                info,
            )?
        }
    };
    if !options.forbid_symbols.is_empty() {
        report.facts.push(format!(
            "cli --forbid-symbol: {}",
            options.forbid_symbols.join(", ")
        ));
    }
    if !options.require_symbols.is_empty() {
        report.facts.push(format!(
            "cli --require-symbol: {}",
            options.require_symbols.join(", ")
        ));
    }
    if options.allow_stripped {
        report.facts.push("cli --allow-stripped".to_owned());
    }
    Ok(report)
}

fn compare_reports(options: &Options, receipt: &mut Evidence) -> Result<String, String> {
    let old = options.inputs.first().map_or("", String::as_str);
    let new = options.inputs.get(1).map_or("", String::as_str);
    let mut read = |role: &str, path: &str| {
        let bytes =
            std::fs::read(path).map_err(|e| format!("cannot read {role} report {path}: {e}"))?;
        if options.evidence.is_some() {
            receipt.bind(&format!("{role}_report"), path, &bytes);
        }
        String::from_utf8(bytes).map_err(|_| format!("{path}: invalid UTF-8 report"))
    };
    let diff = compare::compare_json(old, &read("baseline", old)?, new, &read("candidate", new)?)?;
    receipt.complete = diff.complete;
    receipt.exit_code = diff.exit_code();
    if options.evidence.is_some() {
        receipt.details = diff.details();
        receipt.claims.push(
            if diff.has_regressions() {
                "comparison detected regressions"
            } else {
                "no regressions detected in the supplied reports"
            }
            .to_owned(),
        );
        receipt.non_claims.push(
            "comparison does not inspect the original artifacts or authenticate either report"
                .to_owned(),
        );
    }
    Ok(match options.format {
        OutputFormat::Json => diff.render_json(),
        _ => diff.render_with_options(options.show_all),
    })
}

fn write_output(path: &Path, role: &str, text: &str, receipt: &mut Evidence) -> Result<(), String> {
    let name = path.display().to_string();
    std::fs::write(path, text)
        .map_err(|error| format!("cannot write the {role} to {name}: {error}"))?;
    receipt.bind(role, &name, text.as_bytes());
    Ok(())
}

fn execute(
    options: &Options,
    receipt: &mut Evidence,
    warnings: &mut Vec<String>,
) -> Result<String, String> {
    let mut report = match options.command {
        Command::Compare => return compare_reports(options, receipt),
        Command::Demo => demo::run_report()?,
        Command::Inspect(mode) => inspect(mode, options, receipt)?,
    };
    report
        .caller_supplied_provenance
        .clone_from(&options.compiler_provenance);
    if options.evidence.is_some() {
        *receipt = report.evidence();
    }
    receipt.exit_code = if options.command == Command::Demo {
        receipt.command = "demo";
        0
    } else {
        report.verdict().exit_code()
    };
    if options.format != OutputFormat::Text {
        warnings.clone_from(&report.warnings);
    }
    if let Some(path) = &options.html {
        write_output(path, "html", &report.render_html(), receipt)?;
    }
    Ok(match options.format {
        OutputFormat::Text if options.command == Command::Demo => {
            demo::render_text_with_explain(&report, options.explain_wipe)
        }
        OutputFormat::Text => report.render_with_explain(options.explain_wipe),
        OutputFormat::Json => report.render_json(),
        OutputFormat::Sarif => report.render_sarif(),
    })
}

/// Writes an answer to stdout. A reader that left early, such as `head`, is not an error.
fn print_out(text: &str) -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => {
            Err(format!("cannot write to stdout: {e}"))
        }
        _ => Ok(()),
    }
}

/// Writes a line to stderr. If that fails too, the exit code still tells.
fn eprint_line(line: &str) {
    let mut text = format!("{line}\n");
    if report::should_color(std::io::stderr().is_terminal()) {
        text = report::colorize_text(&text);
    }
    let _ = std::io::stderr().write_all(text.as_bytes());
}

/// Runs the program on its arguments as the system gives them. One that is
/// not UTF-8 is an inspection error. See [`run`].
#[must_use = "the exit code says how the run ended"]
pub fn run_os(program: &str, args: &[OsString]) -> ExitCode {
    let words: Vec<String> = args
        .iter()
        .map(|arg| arg.to_str().unwrap_or_default().to_owned())
        .collect();
    match args.iter().find(|arg| arg.to_str().is_none()) {
        Some(bad) => {
            let message = format!("argument `{}` is not valid UTF-8", bad.to_string_lossy());
            refuse(&one_line(program), &words, &message)
        }
        None => run(program, &words),
    }
}

/// Runs the program on `args` (without the program name) and returns its
/// exit code. `program` is the name to show in messages.
#[must_use = "the exit code says how the run ended"]
pub fn run(program: &str, args: &[String]) -> ExitCode {
    let program = one_line(program);
    let options = match parse(&program, args) {
        Ok(Parsed::Print(text)) => {
            return match print_out(&text) {
                Ok(()) => ExitCode::SUCCESS,
                Err(message) => {
                    eprint_line(&format!("INSPECTION ERROR: {message}"));
                    ExitCode::from(EXIT_INSPECTION_ERROR)
                }
            };
        }
        Ok(Parsed::Run(options)) => match check_outputs(&options) {
            Ok(()) => options,
            Err(message) => return refuse(&program, args, &message),
        },
        Err(message) => return refuse(&program, args, &message),
    };
    let mut receipt = Evidence::new(match options.command {
        Command::Compare => "compare",
        Command::Demo => "demo",
        Command::Inspect(_) => "check",
    });
    let mut warnings = Vec::new();
    let text = match execute(&options, &mut receipt, &mut warnings) {
        Ok(text) => Some(text),
        Err(message) => {
            receipt.error(&message);
            eprint_line(&format!("INSPECTION ERROR: {}", one_line(&message)));
            eprint_line(&format!(
                "result: INSPECTION ERROR: the inspection could not be carried out. No pass is claimed. (exit {EXIT_INSPECTION_ERROR})"
            ));
            (options.format == OutputFormat::Sarif).then(|| report::render_sarif_error(&message))
        }
    };
    for warning in &warnings {
        eprint_line(&format!("warning: {}", one_line(warning)));
    }
    if let Some(text) = text {
        let printed = if options.format == OutputFormat::Text
            && report::should_color(std::io::stdout().is_terminal())
        {
            print_out(&report::colorize_text(&text))
        } else {
            print_out(&text)
        };
        if let Err(message) = printed {
            receipt.error(&message);
            eprint_line(&format!("INSPECTION ERROR: {message}"));
        }
        if let Some(path) = &options.report
            && let Err(message) = write_output(path, "report", &text, &mut receipt)
        {
            receipt.error(&message);
            eprint_line(&format!("INSPECTION ERROR: {}", one_line(&message)));
        }
    }
    let exit = receipt.exit_code;
    if let Some(path) = &options.evidence
        && !write_receipt(path, receipt)
    {
        return ExitCode::from(EXIT_INSPECTION_ERROR);
    }
    ExitCode::from(exit)
}

fn write_receipt(path: &Path, receipt: Evidence) -> bool {
    std::fs::write(path, receipt.render())
        .inspect_err(|error| {
            eprint_line(&format!(
                "INSPECTION ERROR: cannot write the evidence envelope to {}: {error}",
                one_line(&path.display().to_string())
            ));
        })
        .is_ok()
}

/// A command line that is refused inspects nothing, so a receipt from an earlier run must not
/// stand in for this one. Any other file is left alone, such as the receipt of another tool or
/// a file that another word names: these words may name anything.
fn refuse(program: &str, args: &[String], message: &str) -> ExitCode {
    eprint_line(&format!("INSPECTION ERROR: {}", one_line(message)));
    eprint_line(&format!(
        "Nothing was inspected. Run `{program} --help` for usage. (exit {EXIT_INSPECTION_ERROR})"
    ));
    let mut receipts = Vec::new();
    let mut others = vec!["toolmark.toml"];
    let mut words = args.iter().map(String::as_str).peekable();
    while let Some(word) = words.next() {
        if word == "--" {
            others.extend(words.by_ref());
        }
        let (flag, value) = match word.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => (flag, Some(value)),
            _ => (word, None),
        };
        if !SETTINGS.contains(&flag) {
            others.push(word);
        } else if let Some(value) = value.or_else(|| words.next_if(|next| !next.starts_with("--")))
        {
            if flag == "--evidence" {
                receipts.push(value);
            } else {
                others.push(value);
            }
        }
    }
    let others: Vec<PathBuf> = others
        .iter()
        .filter_map(|path| file_id(Path::new(path)))
        .collect();
    for path in receipts.into_iter().map(Path::new) {
        if path.is_file()
            && !file_id(path).is_some_and(|file| others.contains(&file))
            && std::fs::read_to_string(path).is_ok_and(|old| {
                old.starts_with(
                    "{\n  \"schema\": \"thulite-evidence-v1\",\n  \"tool\": \"toolmark\"",
                )
            })
        {
            let mut receipt = Evidence::new("check");
            receipt.error(message);
            write_receipt(path, receipt);
        }
    }
    ExitCode::from(EXIT_INSPECTION_ERROR)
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

        let Ok(Parsed::Run(cmp)) = parse("x", &args(&["compare", "--all", "old.json", "new.json"]))
        else {
            panic!("compare arguments were refused");
        };
        assert_eq!(cmp.command, Command::Compare);
        assert_eq!(cmp.inputs, ["old.json", "new.json"]);
        assert!(cmp.show_all);

        let Ok(Parsed::Run(closure)) = parse(
            "x",
            &args(&[
                "linked",
                "--forbid-symbol",
                "memcmp",
                "--forbid-symbol=*aes*",
                "--require-symbol",
                "main",
                "artifact",
            ]),
        ) else {
            panic!("symbol-closure arguments were refused");
        };
        assert_eq!(closure.forbid_symbols, ["memcmp", "*aes*"]);
        assert_eq!(closure.require_symbols, ["main"]);
        assert!(!closure.policy_explicit);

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
