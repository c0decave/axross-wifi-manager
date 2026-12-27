//! The language of the texts core builds (findings, the capability report, error
//! sentences): the catalogs of all crates, the start-up, and the helpers that let a
//! finding carry its catalog key next to its text.

use std::sync::Once;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::i18n::{self, Lang, Value};

/// The texts of the four languages (`i18n/*.tsv`), compiled in.
pub const CATALOGS: i18n::Catalogs = i18n_catalogs!("../i18n");

static STARTED: AtomicBool = AtomicBool::new(false);

/// Choose the language: `over` (`--lang`, the setting; `None` or "auto" for the system's), then
/// `AXROSS_LANG`, then the system's, else German. Call it before the first text is built.
pub fn init(over: Option<&str>) -> Lang {
    STARTED.store(true, Ordering::SeqCst);
    i18n::init(CATALOGS, over.filter(|s| !s.is_empty() && *s != "auto"))
}

/// A program that keeps its own log English (the privileged helper): English texts, whatever
/// the locale of the session that started it.
pub fn use_english() {
    STARTED.store(true, Ordering::SeqCst);
    i18n::load(CATALOGS, Lang::En);
}

/// Called before a text is built: a program or test that never chose a language gets English
/// (never a bare key).
pub(crate) fn ready() {
    // (a Once, not a flag alone: a thread that comes second waits until the catalogs are in)
    static DEFAULT: Once = Once::new();
    DEFAULT.call_once(|| {
        if !STARTED.load(Ordering::SeqCst) {
            use_english();
        }
    });
}

/// A text with the catalog key it came from. A finding keeps the key so a program can tell
/// what it is about without matching words of a language.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Msg {
    pub key: &'static str,
    pub text: String,
}

/// The text of `key` in the current language, with its key; the arguments are `(name, arg(value))` pairs.
pub fn tr(key: &'static str, args: &[(&str, Value)]) -> Msg {
    ready();
    Msg { key, text: i18n::tr(key, args) }
}

/// An argument that is shown as it is (names, numbers, addresses).
pub fn arg<T: std::fmt::Display>(x: T) -> Value {
    Value::Text(x.to_string())
}

/// A count that picks the plural form.
pub fn num(x: usize) -> Value {
    Value::from(x)
}

/// The start of a program: take `--lang xx` (or `--lang=xx`) out of `args`, then choose the
/// language: that flag, else `saved` (the setting), else `AXROSS_LANG`, the system's language,
/// German. `Err` is the message to print before the program ends with status 2.
pub fn start(args: &mut Vec<String>, saved: Option<&str>) -> Result<Lang, String> {
    let flag = i18n::lang_from_args(args)?;
    let mut kept = Vec::with_capacity(args.len());
    let mut it = std::mem::take(args).into_iter();
    while let Some(a) = it.next() {
        if a == "--lang" {
            it.next();
        } else if !a.starts_with("--lang=") {
            kept.push(a);
        }
    }
    *args = kept;
    let over = flag.map(|l| l.code().to_string()).or_else(|| saved.map(str::to_string));
    Ok(init(over.as_deref()))
}
