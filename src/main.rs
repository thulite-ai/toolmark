#![forbid(unsafe_code)]

//! `toolmark`: see the library documentation and `--help`.

use std::ffi::OsString;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    toolmark::cli::run_os("toolmark", &args)
}
