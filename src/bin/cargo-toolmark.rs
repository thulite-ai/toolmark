#![forbid(unsafe_code)]

//! `cargo toolmark`: the same program as `toolmark`, started by Cargo.
//!
//! Cargo runs `cargo-toolmark toolmark <args>`, so the first argument is
//! dropped when it is the subcommand's own name.

use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|first| first == "toolmark") {
        args.remove(0);
    }
    toolmark::cli::run("cargo toolmark", &args)
}
