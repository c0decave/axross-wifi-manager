//! Tests that read texts: the language is process-wide, so such tests take turns, each in the
//! language it asks for.

use std::sync::{Mutex, MutexGuard};

use axross_wifi_core::i18n::Lang;

static LOCK: Mutex<()> = Mutex::new(());

/// Held while a test runs in its language.
pub struct InLang(#[allow(dead_code)] MutexGuard<'static, ()>);

/// The language for this test (and no other test's change of it meanwhile).
pub fn in_lang(l: Lang) -> InLang {
    let g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    axross_wifi_core::text::init(Some(l.code()));
    InLang(g)
}

/// English, for the tests that read the texts as written in the code's comments and docs.
pub fn english() -> InLang {
    in_lang(Lang::En)
}
