//! `axross-wifi`: every action of the GUI on the command line.
#![deny(unsafe_code)]

use std::process::ExitCode;

mod args;
mod term;

fn main() -> ExitCode {
    term::no_core_dumps();
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match args::run(&argv) {
        Ok(code) => code,
        // 2: the command line was wrong; 1: the command failed
        Err(e) => {
            eprintln!("axross-wifi: {e}");
            let usage = ["unknown command", "unknown option", "missing ", "needs a value", "needs --"]
                .iter()
                .any(|m| e.contains(m));
            ExitCode::from(if usage { 2 } else { 1 })
        }
    }
}
