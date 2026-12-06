//! `cargo ct-gate`: the same program as `crypto-ct-gate`, started by Cargo.
//!
//! Cargo runs `cargo-ct-gate ct-gate <args>`, so the first argument is
//! dropped when it is the subcommand's own name.

use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|first| first == "ct-gate") {
        args.remove(0);
    }
    crypto_ct_gate::cli::run("cargo ct-gate", &args)
}
