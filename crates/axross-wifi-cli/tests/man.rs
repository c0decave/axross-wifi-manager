//! The man page lists what `--help` lists.

use std::process::Command;

#[test]
fn every_command_and_option_of_help_is_in_the_man_page() {
    let out = Command::new(env!("CARGO_BIN_EXE_axross-wifi")).arg("--help").env("AXROSS_LANG", "en").output().unwrap();
    let help = String::from_utf8(out.stdout).unwrap();
    let page = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../dist/man/axross-wifi.1"))
        .unwrap()
        .replace("\\-", "-");
    let body = &help[help.find("\nRadios\n").expect("help sections")..];
    let words = body.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')).filter(|w| w.starts_with("--"));
    let mut seen = 0;
    for word in words {
        assert!(page.contains(word), "{word} is in --help but not in the man page");
        seen += 1;
    }
    assert!(seen > 30);
    // and every entry line
    for line in body.lines().filter(|l| l.starts_with("  ") && !l.starts_with("   ")) {
        let syntax = line.trim().split("  ").next().unwrap_or_default();
        assert!(page.contains(syntax), "{syntax}");
    }
}

#[test]
fn the_self_test_says_ok() {
    let out = Command::new(env!("CARGO_BIN_EXE_axross-wifi")).arg("--self-test").output().unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout), format!("axross-wifi {} ok\n", env!("CARGO_PKG_VERSION")));
}
