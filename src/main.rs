//! `crypto-ct-gate`: see the library documentation and `--help`.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    crypto_ct_gate::cli::run("crypto-ct-gate", &args)
}
