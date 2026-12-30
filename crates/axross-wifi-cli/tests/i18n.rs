//! The command line in its four languages: `--lang`, `AXROSS_LANG`, the locale, the language chosen in the window;
//! exit codes that do not depend on the words; what a program reads stays English.

use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_axross-wifi"))
}

fn fixture() -> String {
    format!("{}/../../fixtures/hwsim-3radios.json", env!("CARGO_MANIFEST_DIR"))
}

struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Home {
        let p = std::env::temp_dir().join(format!("axw-cli-i18n-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Home(p)
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run with a clean language environment: only what the test sets decides.
fn run(home: &Path, env: &[(&str, &str)], args: &[&str]) -> (i32, String, String) {
    let mut c = Command::new(bin());
    c.args(args)
        .env_remove("AXROSS_LANG")
        .env_remove("LANG")
        .env_remove("LANGUAGE")
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env("XDG_CONFIG_HOME", home)
        .env("HOME", home)
        .env("AXW_SECRETS", "file")
        .env("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nonexistent/axross-wifi-test-bus");
    for (k, v) in env {
        c.env(k, v);
    }
    let o = c.output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into(),
        String::from_utf8_lossy(&o.stderr).into(),
    )
}

#[test]
fn the_help_comes_in_every_language() {
    let h = Home::new("help");
    for (lang, usage) in [("de", "AUFRUF"), ("en", "USAGE"), ("pl", "UŻYCIE"), ("es", "USO")] {
        let (c, o, e) = run(&h.0, &[], &["--lang", lang, "help"]);
        assert_eq!((c, e.as_str()), (0, ""), "{lang}");
        assert!(o.contains(usage), "{lang}: {o}");
        // the language option and the variable are named
        assert!(o.contains("--lang de|en|pl|es") && o.contains("AXROSS_LANG"), "{lang}");
        // the syntax column is what you type: the same words in every language
        assert!(o.contains("net add NAME ID --role ap|station|mesh|ibss"), "{lang}");
        // nothing runs off the right edge of a terminal
        for l in o.lines() {
            assert!(l.chars().count() <= 96, "{lang}: {l}");
        }
    }
}

#[test]
fn the_language_is_chosen_in_the_order_flag_variable_setting_locale() {
    let h = Home::new("order");
    let usage = |env: &[(&str, &str)], args: &[&str]| run(&h.0, env, args).1;
    // nothing set: German
    assert!(usage(&[], &["help"]).contains("AUFRUF"));
    // an unsupported locale counts as unset
    assert!(usage(&[("LANG", "fr_FR.UTF-8")], &["help"]).contains("AUFRUF"));
    assert!(usage(&[("LANG", "pl_PL.UTF-8")], &["help"]).contains("UŻYCIE"));
    assert!(usage(&[("LC_ALL", "es_ES.UTF-8"), ("LANG", "pl_PL.UTF-8")], &["help"]).contains("USO"));
    // the variable over the locale, the flag over both
    assert!(usage(&[("AXROSS_LANG", "en"), ("LANG", "pl_PL.UTF-8")], &["help"]).contains("USAGE"));
    assert!(usage(&[("AXROSS_LANG", "en")], &["--lang=es", "help"]).contains("USO"));
    // the variable comes before the language chosen in the window (settings.json), and that before
    // the locale; a variable that names none of the four does not count
    std::fs::create_dir_all(h.0.join("axross-wifi")).unwrap();
    std::fs::write(h.0.join("axross-wifi/settings.json"), "{\"language\": \"pl\"}\n").unwrap();
    assert!(usage(&[("AXROSS_LANG", "en")], &["help"]).contains("USAGE"));
    assert!(usage(&[("AXROSS_LANG", "fr"), ("LANG", "es_ES.UTF-8")], &["help"]).contains("UŻYCIE"));
    assert!(usage(&[("LANG", "es_ES.UTF-8")], &["help"]).contains("UŻYCIE"));
    assert!(usage(&[("AXROSS_LANG", "en")], &["--lang", "de", "help"]).contains("AUFRUF"));
    // "auto" means: not chosen
    std::fs::write(h.0.join("axross-wifi/settings.json"), "{\"language\": \"auto\"}\n").unwrap();
    assert!(usage(&[("AXROSS_LANG", "en")], &["help"]).contains("USAGE"));
}

#[test]
fn a_wrong_language_is_a_usage_error() {
    let h = Home::new("wrong");
    let (c, _, e) = run(&h.0, &[], &["--lang", "fr", "help"]);
    assert_eq!(c, 2, "{e}");
    assert!(e.contains("fr"), "{e}");
    let (c, _, _) = run(&h.0, &[], &["help", "--lang"]);
    assert_eq!(c, 2);
}

/// 2 for a mistake in the command line and 1 for a command that failed, in every language: the status does not
/// depend on the words of the message.
#[test]
fn exit_codes_do_not_depend_on_the_language() {
    let h = Home::new("codes");
    for lang in ["de", "en", "pl", "es"] {
        let (c, _, e) = run(&h.0, &[("AXROSS_LANG", lang)], &["frobnicate"]);
        assert_eq!(c, 2, "{lang}: unknown command: {e}");
        let (c, _, e) = run(&h.0, &[("AXROSS_LANG", lang)], &["profile"]);
        assert_eq!(c, 2, "{lang}: missing: {e}");
        let (c, _, e) = run(&h.0, &[("AXROSS_LANG", lang)], &["caps", "--bogus", "--replay", &fixture()]);
        assert_eq!(c, 2, "{lang}: unknown option: {e}");
        let (c, _, e) = run(&h.0, &[("AXROSS_LANG", lang)], &["profile", "show", "nosuch"]);
        assert_eq!(c, 1, "{lang}: failed: {e}");
        let (c, _, e) = run(&h.0, &[("AXROSS_LANG", lang)], &["net", "add", "x", "y", "--role", "ap"]);
        assert_eq!(c, 2, "{lang}: net add needs --radio, --ssid and --zone: {e}");
        let (c, _, e) = run(&h.0, &[("AXROSS_LANG", lang)], &["zone", "rm", "x", "y"]);
        assert_eq!(c, 1, "{lang}: profile x does not exist: {e}");
    }
}

#[test]
fn messages_are_in_the_language_in_use() {
    let h = Home::new("messages");
    let ok = |lang: &str, args: &[&str]| {
        let (c, o, e) = run(&h.0, &[("AXROSS_LANG", lang)], args);
        assert_eq!(c, 0, "{lang} {args:?}: {o}{e}");
        o
    };
    ok("en", &["profile", "new", "lab"]);
    ok("en", &["radio", "add", "lab", "r1", "--phy", "phy1", "--channel", "6", "--country", "DE"]);
    ok("en", &["zone", "add", "lab", "wan", "--uplink"]);
    // the same check, the same findings, four languages
    for (lang, no_errors) in [("de", "keine Fehler"), ("en", "no errors"), ("pl", "brak błędów"), ("es", "sin errores")]
    {
        let (c, o, e) = run(&h.0, &[("AXROSS_LANG", lang)], &["profile", "check", "lab", "--replay", &fixture()]);
        // (a radio without networks: only a note)
        assert_eq!(c, 0, "{lang}: {o}{e}");
        assert!(o.contains(no_errors), "{lang}: {o}");
        let note = match lang {
            "de" => "Hinweis",
            "pl" => "uwaga",
            "es" => "nota",
            _ => "note",
        };
        assert!(e.contains(note), "{lang}: {e}");
    }
    // the capability report
    let o = ok("de", &["caps", "--replay", &fixture(), "--phy", "phy1"]);
    assert!(o.contains("Regulierungsdomäne") || o.contains("Schnittstellentypen"), "{o}");
    assert!(o.contains("phy1 (Wiphy 1)"), "{o}");
    let o = ok("pl", &["caps", "--replay", &fixture(), "--phy", "phy1"]);
    assert!(o.contains("typy interfejsów"), "{o}");
    let o = ok("es", &["caps", "--replay", &fixture(), "--phy", "phy1"]);
    assert!(o.contains("tipos de interfaz"), "{o}");
}

#[test]
fn what_a_program_reads_stays_english() {
    let h = Home::new("json");
    let (_, en, _) = run(&h.0, &[("AXROSS_LANG", "en")], &["caps", "--json", "--replay", &fixture()]);
    for lang in ["de", "pl", "es"] {
        let (c, o, e) = run(&h.0, &[("AXROSS_LANG", lang)], &["caps", "--json", "--replay", &fixture()]);
        assert_eq!(c, 0, "{e}");
        assert_eq!(o, en, "{lang}: --json is the same in every language");
    }
    // the findings of a plan, as JSON, are English too
    let ok = |args: &[&str]| assert_eq!(run(&h.0, &[("AXROSS_LANG", "en")], args).0, 0, "{args:?}");
    ok(&["profile", "new", "lab"]);
    ok(&["zone", "add", "lab", "wan", "--uplink"]);
    let (_, de, _) =
        run(&h.0, &[("AXROSS_LANG", "de")], &["profile", "check", "lab", "--json", "--replay", &fixture()]);
    let (_, en, _) =
        run(&h.0, &[("AXROSS_LANG", "en")], &["profile", "check", "lab", "--json", "--replay", &fixture()]);
    assert_eq!(de, en);
}
