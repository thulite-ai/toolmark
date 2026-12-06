//! The command line shared by `crypto-ct-gate` and `cargo ct-gate`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::inspect;
use crate::model::Mode;
use crate::policy::Policy;
use crate::report::Report;

/// Exit code of an inspection error, which is also what a command line the
/// program cannot act on gets: a run that inspected nothing is not a pass.
pub const EXIT_INSPECTION_ERROR: u8 = 2;

fn usage(program: &str) -> String {
    format!(
        "{program} {version}
Check named functions for division instructions, conditional branches and
missing wipes, in compiler-emitted assembly or in the final linked artifact.

USAGE:
    {program} asm    --policy <ct-gate.toml> --target <triple> <file.s>...
    {program} linked --policy <ct-gate.toml> [--target <triple>] [--objdump <path>] <artifact>

MODES:
    asm       Read .s files written by the compiler for single crates
              (cargo rustc --release -- --emit=asm -C codegen-units=1).
              A pass is a pre-LTO claim.
    linked    Disassemble the final executable, shared library, static
              library or object file with llvm-objdump. A pass is a claim
              about the symbols that still exist after linking.

OPTIONS:
    --policy <file>     The policy (default: ct-gate.toml)
    --target <triple>   The target the input was built for, such as
                        x86_64-unknown-linux-gnu or aarch64-apple-darwin.
                        Required for asm; linked defaults to rustc's host.
    --objdump <path>    The llvm-objdump to use for linked (default:
                        $CT_GATE_OBJDUMP, then the active Rust toolchain's
                        llvm-tools, then PATH)
    --report <file>     Also write the report to this file
    -h, --help          Print this help
    -V, --version       Print the version

EXIT CODES:
    0   PASS              every rule held on every symbol checked
    1   RULE FAILURE      an instruction breaks a rule; the report names the
                          symbol, the instruction and where it is
    2   INSPECTION ERROR  the check could not be completed (symbol absent or
                          ambiguous, incomplete decode, no disassembler,
                          malformed policy, bad command line); never a pass
",
        version = env!("CARGO_PKG_VERSION")
    )
}

struct Options {
    mode: Mode,
    policy: PathBuf,
    target: Option<String>,
    objdump: Option<PathBuf>,
    report: Option<PathBuf>,
    inputs: Vec<String>,
}

enum Parsed {
    Run(Options),
    Print(String),
}

fn parse(program: &str, args: &[String]) -> Result<Parsed, String> {
    let mut mode = None;
    let mut policy = None;
    let mut target = None;
    let mut objdump = None;
    let mut report = None;
    let mut inputs = Vec::new();
    let mut rest = args.iter();
    let mut only_inputs = false;
    while let Some(arg) = rest.next() {
        if only_inputs || !arg.starts_with('-') || arg == "-" {
            if mode.is_none() && !only_inputs {
                mode = Some(
                    Mode::from_name(arg)
                        .ok_or_else(|| format!("unknown mode `{arg}` (use `asm` or `linked`)"))?,
                );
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
                    "crypto-ct-gate {}\n",
                    env!("CARGO_PKG_VERSION")
                )));
            }
            "--" => only_inputs = true,
            "--policy" => policy = Some(PathBuf::from(value("--policy")?)),
            "--target" => target = Some(value("--target")?),
            "--objdump" => objdump = Some(PathBuf::from(value("--objdump")?)),
            "--report" => report = Some(PathBuf::from(value("--report")?)),
            other => return Err(format!("unknown option `{other}`")),
        }
    }
    let mode = mode.ok_or("no mode was given (use `asm` or `linked`)")?;
    match mode {
        Mode::Asm => {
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
        }
        Mode::Linked => {
            if inputs.len() != 1 {
                return Err(format!(
                    "`linked` takes exactly one artifact, {} were given",
                    inputs.len()
                ));
            }
        }
    }
    Ok(Parsed::Run(Options {
        mode,
        policy: policy.unwrap_or_else(|| PathBuf::from("ct-gate.toml")),
        target,
        objdump,
        report,
        inputs,
    }))
}

fn inspect(options: &Options) -> Result<Report, String> {
    let policy_path = options.policy.display().to_string();
    let bytes = std::fs::read(&options.policy)
        .map_err(|error| format!("cannot read the policy {policy_path}: {error}"))?;
    let policy = Policy::parse(&bytes)
        .map_err(|error| format!("malformed policy {policy_path}: {error}"))?;
    match options.mode {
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
            inspect::inspect_linked(
                &policy,
                &policy_path,
                options.target.as_deref(),
                artifact,
                options.objdump.as_deref(),
            )
        }
    }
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
    let report = match inspect(&options) {
        Ok(report) => report,
        Err(message) => {
            eprintln!("INSPECTION ERROR: {message}");
            eprintln!(
                "result: INSPECTION ERROR: the inspection could not be carried out. No pass is claimed. (exit {EXIT_INSPECTION_ERROR})"
            );
            return ExitCode::from(EXIT_INSPECTION_ERROR);
        }
    };
    let text = report.render();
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
    ExitCode::from(report.verdict().exit_code())
}

#[cfg(test)]
mod tests {
    use super::{Parsed, parse};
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
                "a.s",
                "b.s",
            ]),
        ) else {
            panic!("asm arguments were refused");
        };
        assert_eq!(asm.mode, Mode::Asm);
        assert_eq!(asm.inputs, ["a.s", "b.s"]);
        assert_eq!(asm.target.as_deref(), Some("aarch64-apple-darwin"));
        assert_eq!(asm.policy.to_str(), Some("p.toml"));

        let Ok(Parsed::Run(linked)) = parse(
            "x",
            &args(&[
                "linked",
                "--objdump",
                "/o",
                "--report",
                "r.txt",
                "--",
                "-odd-name",
            ]),
        ) else {
            panic!("linked arguments were refused");
        };
        assert_eq!(linked.mode, Mode::Linked);
        assert_eq!(linked.inputs, ["-odd-name"]);
        assert_eq!(linked.policy.to_str(), Some("ct-gate.toml"));
        assert!(linked.target.is_none());
        assert!(linked.report.is_some());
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
            (&["linked"], "exactly one"),
            (&["linked", "a", "b"], "exactly one"),
            (&["linked", "--frobnicate", "a"], "unknown option"),
            (&["linked", "a", "--policy"], "needs a value"),
            (&["linked", "a", "--target="], "needs a value"),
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
