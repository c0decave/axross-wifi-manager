//! `axross-wifi`: every action of the GUI on the command line.

use std::process::ExitCode;

mod args;

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match args::run(&argv) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("axross-wifi: {e}");
            ExitCode::from(2)
        }
    }
}
