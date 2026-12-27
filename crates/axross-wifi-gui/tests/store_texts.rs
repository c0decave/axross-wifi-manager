//! The package and store texts exist in the four languages: the menu entry, the AppStream metainfo and the
//! polkit prompts (what the user reads when the helper asks to be allowed).

use std::path::PathBuf;

fn dist(rel: &str) -> String {
    let p: PathBuf = [env!("CARGO_MANIFEST_DIR"), "..", "..", "dist", rel].iter().collect();
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

#[test]
fn the_menu_entry_is_in_four_languages() {
    let d = dist("desktop/io.github.c0decave.axross-wifi-manager.desktop");
    for key in ["Name", "GenericName", "Comment", "Keywords"] {
        for lang in ["de", "pl", "es"] {
            assert!(d.lines().any(|l| l.starts_with(&format!("{key}[{lang}]="))), "{key}[{lang}]");
        }
        assert!(d.lines().any(|l| l.starts_with(&format!("{key}="))), "{key}");
    }
}

#[test]
fn the_metainfo_is_in_four_languages() {
    let m = dist("metainfo/io.github.c0decave.axross-wifi-manager.metainfo.xml");
    for lang in ["de", "pl", "es"] {
        assert!(m.contains(&format!("<summary xml:lang=\"{lang}\">")), "summary {lang}");
        // every paragraph of the description has its translation
        let plain = m.matches("<p>").count();
        let tr = m.matches(&format!("<p xml:lang=\"{lang}\">")).count();
        assert_eq!(plain, tr, "description {lang}");
    }
}

#[test]
fn every_polkit_prompt_is_in_four_languages() {
    let p = dist("polkit/io.github.c0decave.axross-wifi.policy");
    let actions = p.matches("<action ").count();
    assert_eq!(actions, 3);
    for tag in ["description", "message"] {
        for lang in ["de", "pl", "es"] {
            assert_eq!(p.matches(&format!("<{tag} xml:lang=\"{lang}\">")).count(), actions, "{tag} {lang}");
        }
    }
}
