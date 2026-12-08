//! The command line: subcommands and their options, parsed by hand (no
//! argument crate: few options, and every one listed in `--help`).

use std::io::Write;
use std::process::ExitCode;

use axross_wifi_client::{CapsSource, caps_json, read_caps};
use axross_wifi_core::report;

pub const HELP: &str = "\
axross-wifi - several Wi-Fi networks at once on Linux

USAGE:
    axross-wifi <COMMAND> [OPTIONS]

COMMANDS:
    caps        What every radio (USB stick, PCIe card) supports
    help        This text
    version     The version

caps OPTIONS:
    --json              JSON instead of text
    -v, --verbose       every channel, rule, feature and command
    --phy NAME          only this radio (e.g. phy0)
    --record FILE       also write what the kernel said (a fixture; holds the
                        radios' MAC addresses and the SSIDs of running
                        interfaces)
    --replay FILE       read a recording instead of the kernel
";

fn take_value(args: &[String], i: &mut usize, opt: &str) -> Result<String, String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| format!("{opt} needs a value"))
}

pub fn run(args: &[String]) -> Result<ExitCode, String> {
    let Some(cmd) = args.first() else {
        print!("{HELP}");
        return Ok(ExitCode::from(2));
    };
    let rest = &args[1..];
    match cmd.as_str() {
        "caps" => caps(rest),
        "help" | "--help" | "-h" => {
            print!("{HELP}");
            Ok(ExitCode::SUCCESS)
        }
        "version" | "--version" | "-V" => {
            println!("axross-wifi {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!("unknown command {other:?}; see `axross-wifi help`")),
    }
}

fn caps(args: &[String]) -> Result<ExitCode, String> {
    let mut json = false;
    let mut verbose = false;
    let mut phy = None;
    let mut record = None;
    let mut replay = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "-v" | "--verbose" => verbose = true,
            "--phy" => phy = Some(take_value(args, &mut i, "--phy")?),
            "--record" => record = Some(take_value(args, &mut i, "--record")?),
            "--replay" => replay = Some(take_value(args, &mut i, "--replay")?),
            "-h" | "--help" => {
                print!("{HELP}");
                return Ok(ExitCode::SUCCESS);
            }
            other => return Err(format!("caps: unknown option {other:?}")),
        }
        i += 1;
    }
    if record.is_some() && replay.is_some() {
        return Err("caps: --record and --replay exclude each other".into());
    }
    let source = match &replay {
        Some(path) => {
            CapsSource::Replay(std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?)
        }
        None => CapsSource::Kernel,
    };
    let (mut caps, recording) = read_caps(&source, record.is_some()).map_err(|e| e.to_string())?;
    if let Some(name) = &phy {
        caps.phys.retain(|p| &p.name == name);
        if caps.phys.is_empty() {
            return Err(format!("caps: no radio named {name:?}"));
        }
    }
    if let (Some(path), Some(rec)) = (&record, recording) {
        let text = serde_json::to_string_pretty(&rec).map_err(|e| e.to_string())?;
        std::fs::write(path, text + "\n").map_err(|e| format!("{path}: {e}"))?;
        eprintln!(
            "axross-wifi: recording written to {path} (it holds the radios' MAC addresses and the SSIDs of running interfaces)"
        );
    }
    let out = if json {
        caps_json(&caps) + "\n"
    } else {
        report::render(&caps, verbose)
    };
    let mut stdout = std::io::stdout().lock();
    // a closed pipe (`| head`) is not an error
    let _ = stdout.write_all(out.as_bytes());
    Ok(ExitCode::SUCCESS)
}
