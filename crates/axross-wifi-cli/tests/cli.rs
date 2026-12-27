//! The CLI end to end, against a temporary config folder and the recorded
//! hwsim radios (no helper here: the commands that need it say so).

use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_axross-wifi"))
}

fn fixture() -> String {
    format!("{}/../../fixtures/hwsim-3radios.json", env!("CARGO_MANIFEST_DIR"))
}

fn run(home: &Path, args: &[&str], stdin: Option<&str>) -> (i32, String, String) {
    let mut c = Command::new(bin());
    // no system bus, whatever the host has (CI runners have one): the
    // helper is never reached from these tests
    c.args(args)
        .env("XDG_CONFIG_HOME", home)
        .env("HOME", home)
        .env("AXW_SECRETS", "file")
        // the assertions below read the English texts (tests of the other languages: tests/i18n.rs)
        .env("AXROSS_LANG", "en")
        .env("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nonexistent/axross-wifi-test-bus");
    c.stdin(if stdin.is_some() { std::process::Stdio::piped() } else { std::process::Stdio::null() });
    c.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    let mut child = c.spawn().unwrap();
    if let Some(s) = stdin {
        use std::io::Write;
        child.stdin.take().unwrap().write_all(s.as_bytes()).unwrap();
    }
    let o = child.wait_with_output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into(),
        String::from_utf8_lossy(&o.stderr).into(),
    )
}

#[test]
fn build_a_profile_and_plan_it() {
    let home = std::env::temp_dir().join(format!("axw-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let ok = |args: &[&str]| {
        let (c, o, e) = run(&home, args, None);
        assert_eq!(c, 0, "{args:?}: {o}{e}");
        o
    };
    ok(&["profile", "new", "lab"]);
    ok(&["radio", "add", "lab", "r1", "--phy", "phy1", "--channel", "6", "--country", "de"]);
    ok(&["radio", "add", "lab", "r2", "--phy", "phy2"]);
    ok(&["zone", "add", "lab", "guest"]);
    ok(&["zone", "add", "lab", "wan", "--uplink"]);
    ok(&[
        "net",
        "add",
        "lab",
        "guest",
        "--role",
        "ap",
        "--radio",
        "r1",
        "--ssid",
        "Guest #1",
        "--zone",
        "guest",
        "--security",
        "wpa2-wpa3",
        "--secret",
        "guest-psk",
        "--isolate",
    ]);
    ok(&[
        "net",
        "add",
        "lab",
        "uplink",
        "--role",
        "station",
        "--radio",
        "r2",
        "--ssid",
        "Home",
        "--zone",
        "wan",
        "--security",
        "wpa2",
        "--secret",
        "home-psk",
    ]);
    ok(&["policy", "add", "lab", "guest", "wan", "internet"]);
    // secrets come from stdin, never from the command line
    let (c, _, e) = run(&home, &["secret", "set", "guest-psk"], Some("guest passphrase 1\n"));
    assert_eq!(c, 0, "{e}");
    run(&home, &["secret", "set", "home-psk"], Some("home network key\n"));
    // a PEM text from stdin is kept whole
    let label = ["CERTIFICATE"].join("");
    let pem = format!("-----BEGIN {label}-----\nAAAA\nBBBB\n-----END {label}-----\n");
    let (c, _, e) = run(&home, &["secret", "set", "ca"], Some(&pem));
    assert_eq!(c, 0, "{e}");
    let stored = std::fs::read_to_string(home.join("axross-wifi/secrets.toml")).unwrap();
    assert!(stored.contains("BBBB"), "{stored}");
    // too large: refused
    let (c, _, _) = run(&home, &["secret", "set", "big"], Some(&"x".repeat(70 * 1024)));
    assert_eq!(c, 1);
    // a typo is an error, not ignored
    let (c, _, e) = run(&home, &["secret", "list", "--al"], None);
    assert_eq!(c, 2, "{e}");
    let list = ok(&["secret", "list"]);
    assert!(list.contains("guest-psk") && !list.contains("passphrase"));
    let secrets = std::fs::metadata(home.join("axross-wifi/secrets.toml")).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(secrets.permissions().mode() & 0o777, 0o600);
    // check and plan against the recorded radios
    let f = fixture();
    let (c, o, e) = run(&home, &["profile", "check", "lab", "--replay", &f], None);
    assert_eq!(c, 0, "{o}{e}");
    assert!(o.contains("no errors"));
    let plan = ok(&["profile", "plan", "lab", "--configs", "--replay", &f]);
    assert!(plan.contains("run hostapd-r1 (hostapd)"));
    assert!(plan.contains("wpa_psk=<secret>"), "{plan}");
    assert!(!plan.contains("guest passphrase"), "secrets redacted");
    assert!(plan.contains("table inet axross_wifi"));
    let json = ok(&["profile", "plan", "lab", "--json", "--replay", &f]);
    assert!(serde_json::from_str::<serde_json::Value>(&json).is_ok());
    // suggestions and their application
    let sug = ok(&["routes", "suggest", "lab", "--replay", &f]);
    assert!(sug.contains("policy-routing-axw1s0") || sug.contains("No suggestions"), "{sug}");
    // a broken profile is reported with exit code 1
    ok(&["net", "set", "lab", "guest", "--zone", "nowhere"]);
    let (c, _, e) = run(&home, &["profile", "check", "lab", "--replay", &f], None);
    assert_eq!(c, 1);
    assert!(e.contains("no zone"));
    // net down/up without a helper: only the file changes
    let o = ok(&["net", "down", "lab", "uplink"]);
    assert!(o.contains("disabled"));
    let shown = ok(&["profile", "show", "lab"]);
    assert!(shown.contains("enabled = false"));
    // the helper is not here: a clear message, no hang
    let (c, _, e) = run(&home, &["status"], None);
    assert_ne!(c, 0);
    assert!(e.contains("helper") || e.contains("bus"), "{e}");
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn caps_from_a_recording() {
    let home = std::env::temp_dir();
    let (c, o, _) = run(&home, &["caps", "--replay", &fixture(), "--phy", "phy1"], None);
    assert_eq!(c, 0);
    assert!(o.contains("phy1 (wiphy 1)") && !o.contains("phy0 (wiphy 0)"));
    let (c, o, _) = run(&home, &["caps", "--replay", &fixture(), "--json"], None);
    assert_eq!(c, 0);
    let v: serde_json::Value = serde_json::from_str(&o).unwrap();
    assert_eq!(v["phys"].as_array().unwrap().len(), 3);
    let (c, _, e) = run(&home, &["caps", "--bogus"], None);
    assert_eq!(c, 2);
    assert!(e.contains("unknown option"));
}

/// The takeover flags land in the profile, each with its warning.
#[test]
fn takeover_flags_are_explicit_and_warned() {
    let home = std::env::temp_dir().join(format!("axw-cli-flags-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    assert_eq!(run(&home, &["profile", "new", "t"], None).0, 0);
    let (c, _, e) = run(
        &home,
        &["radio", "add", "t", "r1", "--phy", "phy0", "--allow-uplink", "--force-session", "--release-from-iwd"],
        None,
    );
    assert_eq!(c, 0, "{e}");
    assert!(e.contains("uplink") && e.contains("remote session"), "{e}");
    let toml = std::fs::read_to_string(home.join("axross-wifi/profiles/t.toml")).unwrap();
    for k in ["allow_uplink_takeover = true", "force_session_takeover = true", "release_from_iwd = true"] {
        assert!(toml.contains(k), "{k}: {toml}");
    }
    let (c, _, _) = run(&home, &["radio", "add", "t", "r2", "--phy", "phy1", "--force"], None);
    assert_eq!(c, 2, "an unknown option is a usage error");
    let _ = std::fs::remove_dir_all(&home);
}

/// A network bridged into a wired LAN: no subnet of its own in the plan.
#[test]
fn a_bridged_network_from_the_command_line() {
    let home = std::env::temp_dir().join(format!("axw-cli-br-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let ok = |args: &[&str]| {
        let (c, o, e) = run(&home, args, None);
        assert_eq!(c, 0, "{args:?}: {o}{e}");
        o
    };
    ok(&["profile", "new", "b"]);
    ok(&["radio", "add", "b", "r1", "--phy", "phy1", "--channel", "6"]);
    ok(&["zone", "add", "b", "lan", "--uplink"]);
    ok(&[
        "net", "add", "b", "home", "--role", "ap", "--radio", "r1", "--ssid", "Home", "--zone", "lan", "--bridge",
        "br0",
    ]);
    let toml = std::fs::read_to_string(home.join("axross-wifi/profiles/b.toml")).unwrap();
    assert!(toml.contains("bridge = \"br0\""), "{toml}");
    let plan = ok(&["profile", "plan", "b", "--json", "--replay", &fixture()]);
    let v: serde_json::Value = serde_json::from_str(&plan).unwrap();
    let br = &v["bridges"];
    assert_eq!(br[0]["name"], "br0", "{plan}");
    ok(&["net", "set", "b", "home", "--no-bridge"]);
    assert!(!std::fs::read_to_string(home.join("axross-wifi/profiles/b.toml")).unwrap().contains("bridge ="));
    let (c, _, e) = run(&home, &["net", "set", "b", "home", "--server-domain", "radius.example"], None);
    assert_ne!(c, 0, "no EAP settings: {e}");
    let _ = std::fs::remove_dir_all(&home);
}

/// Review 2 (L-k): a passphrase file's final newline is not part of it; a
/// recording over an existing file becomes 0600.
#[test]
fn secret_files_and_recordings() {
    use std::os::unix::fs::PermissionsExt;
    let home = std::env::temp_dir().join(format!("axw-cli-files-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let f = home.join("pass.txt");
    std::fs::write(&f, "correct horse battery\n").unwrap();
    let (c, _, e) = run(&home, &["secret", "set", "p", "--file", f.to_str().unwrap()], None);
    assert_eq!(c, 0, "{e}");
    let s = std::fs::read_to_string(home.join("axross-wifi/secrets.toml")).unwrap();
    assert!(s.contains("\"correct horse battery\""), "{s}");
    let rec = home.join("rec.json");
    std::fs::write(&rec, "old").unwrap();
    std::fs::set_permissions(&rec, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (c, _, e) = run(&home, &["caps", "--record", rec.to_str().unwrap()], None);
    if c == 0 {
        assert_eq!(std::fs::metadata(&rec).unwrap().permissions().mode() & 0o777, 0o600);
    } else {
        // no netlink here: nothing recorded, nothing loosened
        assert!(e.contains("netlink") || e.contains("kernel") || e.contains("socket"), "{e}");
    }
    let _ = std::fs::remove_dir_all(&home);
}
