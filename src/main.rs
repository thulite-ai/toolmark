#![forbid(unsafe_code)]

//! `toolmark`: see the library documentation and `--help`.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    toolmark::cli::run("toolmark", &args)
}
