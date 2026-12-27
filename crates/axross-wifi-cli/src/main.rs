//! `axross-wifi`: every action of the GUI on the command line.
#![deny(unsafe_code)]

use std::process::ExitCode;

use axross_wifi_core::text;

mod args;
mod term;

fn main() -> ExitCode {
    term::no_core_dumps();
    let mut argv: Vec<String> = std::env::args().skip(1).collect();
    // The language: `--lang`, else the one chosen in the window, else AXROSS_LANG, the system's,
    // German. What a program reads (`--json`) is English in every language.
    let saved = axross_wifi_client::store::Store::user().ok().and_then(|s| s.language());
    if let Err(msg) = text::start(&mut argv, saved.as_deref()) {
        eprintln!("axross-wifi: {msg}");
        return ExitCode::from(2);
    }
    if argv.iter().any(|a| a == "--json") {
        text::use_english();
    }
    match args::run(&argv) {
        Ok(code) => code,
        // 2: the command line was wrong (marked by the code that found it); 1: the command failed
        Err(e) => {
            let (usage, e) = match e.strip_prefix(args::USAGE_MARK) {
                Some(rest) => (true, rest.to_string()),
                None => (false, e),
            };
            eprintln!("axross-wifi: {}", axross_wifi_client::helper::localize(&e));
            ExitCode::from(if usage { 2 } else { 1 })
        }
    }
}
