//! The catalogs of all crates (they live in core, `i18n/*.tsv`): complete in de, en, pl and es, the
//! same placeholders, the plural forms, every key used by some crate, every key a crate uses present.
//! The same rules `scripts/kit/check_catalogs.py --strict` checks in CI.

use std::collections::BTreeSet;
use std::path::Path;

use axross_wifi_core::i18n::testing::{check, parse_allow, unused_keys};
use axross_wifi_core::i18n::{self, Lang};
use axross_wifi_core::text::CATALOGS;

const ALLOW: &str = include_str!("../i18n/allow.txt");

fn pairs() -> Vec<(Lang, &'static str)> {
    CATALOGS.to_vec()
}

#[test]
fn the_catalogs_are_complete_in_all_four_languages() {
    let rep = check(&pairs(), &parse_allow(ALLOW));
    assert!(rep.errors.is_empty(), "{:#?}", rep.errors);
    assert!(rep.warnings.is_empty(), "{:#?}", rep.warnings);
    for l in Lang::ALL {
        assert!(CATALOGS.iter().any(|(c, t)| *c == l && t.lines().count() > 600), "{}", l.code());
    }
}

/// The start of a text call, written in two pieces: this file is scanned too.
const CALLS: [&str; 2] = [concat!("t", "!("), concat!("t", "r(")];

/// The keys the code of every crate asks for: a call whose first argument is a string literal (the call may
/// break after its bracket, as rustfmt does).
fn keys_in_code() -> BTreeSet<String> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut out = BTreeSet::new();
    for name in ["axross-wifi-core", "axross-wifi-client", "axross-wifi-cli", "axross-wifi-gui", "axross-wifi-helper"] {
        let mut stack = vec![crates.join(name).join("src")];
        while let Some(d) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&d) else { continue };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x == "rs") && p.file_name().is_some_and(|n| n != "i18n.rs") {
                    let text = std::fs::read_to_string(&p).unwrap();
                    for call in CALLS {
                        let mut rest = text.as_str();
                        while let Some(i) = rest.find(call) {
                            let before = rest[..i].chars().next_back();
                            rest = &rest[i + call.len()..];
                            if before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                                continue;
                            }
                            if let Some(q) = rest.trim_start().strip_prefix('"')
                                && let Some(end) = q.find('"')
                            {
                                out.insert(q[..end].to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

#[test]
fn every_key_is_used_and_every_used_key_exists() {
    let allow = parse_allow(ALLOW);
    let used = keys_in_code();
    let unused = unused_keys(&pairs(), &used, &allow);
    assert!(unused.is_empty(), "keys no code uses: {unused:?}");
    // the other way round: a key the code asks for that no catalog has would show as the key itself
    let en: BTreeSet<String> = i18n::parse(CATALOGS.iter().find(|(l, _)| *l == Lang::En).unwrap().1)
        .unwrap()
        .into_iter()
        .map(|(_, k, _)| {
            k.rsplit_once('.')
                .filter(|(_, f)| ["one", "few", "many", "other"].contains(f))
                .map_or(k.clone(), |(b, _)| b.to_string())
        })
        .collect();
    let missing: Vec<&String> =
        used.iter().filter(|k| !en.contains(*k) && !en.contains(&format!("{k}.other"))).collect();
    // (keys of the kit's own sample and of the tests are not in the catalogs)
    let missing: Vec<&&String> = missing
        .iter()
        .filter(|k| !k.starts_with("menu.") && !k.starts_with("files.") && !k.starts_with("dialog."))
        .collect();
    assert!(missing.is_empty(), "keys no catalog has: {missing:?}");
}

#[test]
fn polish_uses_the_four_plural_forms() {
    use axross_wifi_core::text::{init, num, tr};
    init(Some("pl"));
    let n = |c: usize| tr("canvas.problems", &[("count", num(c))]).text;
    assert_eq!(n(1), "1 problem");
    assert_eq!(n(2), "2 problemy");
    assert_eq!(n(5), "5 problemów");
    assert_eq!(n(12), "12 problemów");
    assert_eq!(n(22), "22 problemy");
    init(Some("en"));
}
