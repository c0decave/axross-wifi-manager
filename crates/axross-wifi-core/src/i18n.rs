//! i18n: the one translation runtime of the axross Rust tools (de, en, pl, es).
//!
//! One source file, copied to `src/i18n.rs` of a tool by `kit_sync.py` (kit.lock). It needs only
//! `std` and `log`. Declare it at the crate root (`#[macro_use] mod i18n;`): the `t!` macro
//! expands to `$crate::i18n::...`.
//!
//! - **Catalogs:** one TSV file per language (`de.tsv`, `en.tsv`, `pl.tsv`, `es.tsv`), compiled
//!   in with `include_str!` (see [`i18n_catalogs!`]). Line format: `key<TAB>text`; `#` starts a
//!   comment line; blank lines are skipped; in a text `\n`, `\t` and `\\` are escapes, `{name}` is a
//!   placeholder, `{{` and `}}` are literal braces. Keys are stable identifiers
//!   (`menu.file.open`); plural keys carry the suffixes `.one .few .many .other`.
//! - **Language:** in this order: `--lang`, `AXROSS_LANG`, the saved setting, `LC_ALL`,
//!   `LC_MESSAGES`, `LANG`, the Windows UI language, macOS `AppleLanguages`, then **de**.
//!   A tool calls [`start`] at the start and [`choose`] for the choice in its menu; both keep
//!   that order (see [`override_of`]).
//! - **Lookup:** the chosen language, then de, then en, then the key itself (plus one debug log
//!   line per missing key); never a panic.
//!
//! The design, the conventions and the translation rules: `i18n/README.md` of axross-shared.

#![allow(dead_code)] // a tool uses part of the API

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};

// ---------------------------------------------------------------------------------------------
// Languages

/// The four languages every axross tool supports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Lang {
    De,
    En,
    Pl,
    Es,
}

impl Lang {
    /// All languages, in the order of the settings list.
    pub const ALL: [Lang; 4] = [Lang::De, Lang::En, Lang::Pl, Lang::Es];
    /// What a tool falls back to when nothing else decides.
    pub const FALLBACK: Lang = Lang::De;

    /// The two-letter code (`de`, `en`, `pl`, `es`).
    pub fn code(self) -> &'static str {
        match self {
            Lang::De => "de",
            Lang::En => "en",
            Lang::Pl => "pl",
            Lang::Es => "es",
        }
    }

    /// The language's own name, for a settings list.
    pub fn native_name(self) -> &'static str {
        match self {
            Lang::De => "Deutsch",
            Lang::En => "English",
            Lang::Pl => "Polski",
            Lang::Es => "Español",
        }
    }

    /// Parse a locale tag (`pl_PL.UTF-8`, `es-419`, `de-AT`, `en_GB`, `DE`, `de@euro`):
    /// the part before the first `_`, `-`, `.` or `@`, case-insensitive. `None` for `C`,
    /// `POSIX`, the empty string and every language the kit does not have.
    pub fn from_tag(tag: &str) -> Option<Lang> {
        let tag = tag.trim();
        let end = tag
            .find(['_', '-', '.', '@'])
            .unwrap_or(tag.len());
        match tag[..end].to_ascii_lowercase().as_str() {
            "de" | "deu" | "ger" => Some(Lang::De),
            "en" | "eng" => Some(Lang::En),
            "pl" | "pol" => Some(Lang::Pl),
            "es" | "spa" => Some(Lang::Es),
            _ => None,
        }
    }

    fn index(self) -> usize {
        self as usize
    }
}

/// Where the chosen language came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The override given to [`detect`]: `--lang`, or the setting (see [`override_of`]).
    Override,
    /// `AXROSS_LANG`.
    AxrossLang,
    /// `LC_ALL`, `LC_MESSAGES` or `LANG`.
    LocaleEnv,
    /// Windows' UI language or macOS' `AppleLanguages`.
    System,
    /// Nothing decided: [`Lang::FALLBACK`].
    Fallback,
}

/// The value of `--lang` for a command line: `Ok(None)` when there is no `--lang`, `Err` with a
/// message when the value is missing or not one of `de en pl es`. Accepts `--lang xx` and
/// `--lang=xx`. The caller passes the result to [`start`].
pub fn lang_from_args<S: AsRef<str>>(args: &[S]) -> Result<Option<Lang>, String> {
    let mut i = 0;
    let mut found = None;
    while i < args.len() {
        let a = args[i].as_ref();
        let value = if a == "--lang" {
            i += 1;
            match args.get(i) {
                Some(v) => v.as_ref().to_string(),
                None => return Err("--lang needs a value (de, en, pl, es)".to_string()),
            }
        } else if let Some(v) = a.strip_prefix("--lang=") {
            v.to_string()
        } else {
            i += 1;
            continue;
        };
        i += 1;
        match Lang::ALL.iter().find(|l| l.code() == value.to_ascii_lowercase()) {
            Some(l) => found = Some(*l),
            None => return Err(format!("unknown language '{value}' (de, en, pl, es)")),
        }
    }
    Ok(found)
}

// ---------------------------------------------------------------------------------------------
// Locale detection

/// The first supported language of a preference list (Windows, macOS).
fn first_supported<S: AsRef<str>>(tags: &[S]) -> Option<Lang> {
    tags.iter().find_map(|t| Lang::from_tag(t.as_ref()))
}

/// The detection order, with the environment and the system's language list injected (tests
/// never touch the process environment). `env` answers a variable name; `system` is only called
/// when no variable decided, and returns the system's preferred languages, most wanted first.
///
/// - an override that is not a supported language is skipped (and logged), not an error;
/// - of `LC_ALL`, `LC_MESSAGES`, `LANG` the first one that is a supported language decides:
///   `C`, `POSIX`, empty and unsupported values (`fr_FR`) count as unset.
pub fn detect_with(
    over: Option<&str>,
    env: &dyn Fn(&str) -> Option<String>,
    system: &dyn Fn() -> Vec<String>,
) -> (Lang, Source) {
    if let Some(o) = over.map(str::trim).filter(|o| !o.is_empty() && *o != "auto") {
        match Lang::from_tag(o) {
            Some(l) => return (l, Source::Override),
            None => log::warn!("i18n: language '{o}' is not supported, ignored"),
        }
    }
    if let Some(v) = env("AXROSS_LANG").filter(|v| !v.trim().is_empty() && v.trim() != "auto") {
        match Lang::from_tag(&v) {
            Some(l) => return (l, Source::AxrossLang),
            None => log::warn!("i18n: AXROSS_LANG='{v}' is not supported, ignored"),
        }
    }
    for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Some(l) = env(var).as_deref().and_then(Lang::from_tag) {
            return (l, Source::LocaleEnv);
        }
    }
    if let Some(l) = first_supported(&system()) {
        return (l, Source::System);
    }
    (Lang::FALLBACK, Source::Fallback)
}

/// [`detect_with`] on the real process environment and the real system.
pub fn detect(over: Option<&str>) -> (Lang, Source) {
    detect_with(over, &|k| std::env::var(k).ok(), &system_languages)
}

/// The OS' preferred languages (empty on Linux and the other Unixes: the environment is all
/// there is).
pub fn system_languages() -> Vec<String> {
    #[cfg(windows)]
    {
        windows_languages()
    }
    #[cfg(target_os = "macos")]
    {
        macos_languages()
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Vec::new()
    }
}

/// `defaults read -g AppleLanguages` prints a property list array:
/// `(\n    "de-DE",\n    "en-US"\n)`. The tags in order.
pub fn parse_apple_languages(out: &str) -> Vec<String> {
    out.lines()
        .map(|l| l.trim().trim_end_matches(',').trim_matches('"'))
        .filter(|l| !l.is_empty() && *l != "(" && *l != ")")
        .map(str::to_string)
        .collect()
}

/// The language ids a Windows `LANGID` primary part stands for (0x07 de, 0x09 en, 0x15 pl,
/// 0x0A es).
pub fn langid_tag(langid: u16) -> Option<&'static str> {
    match langid & 0x3ff {
        0x07 => Some("de"),
        0x09 => Some("en"),
        0x15 => Some("pl"),
        0x0a => Some("es"),
        _ => None,
    }
}

#[cfg(target_os = "macos")]
fn macos_languages() -> Vec<String> {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    // GUI apps often have no LANG at all; the preference is read once, with a time limit, and
    // a failure only means "no answer".
    let Ok(mut child) = Command::new("/usr/bin/defaults")
        .args(["read", "-g", "AppleLanguages"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return Vec::new();
    };
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() < Duration::from_secs(2) => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Vec::new();
            }
        }
    }
    let mut text = String::new();
    if let Some(mut out) = child.stdout.take() {
        use std::io::Read;
        let _ = out.read_to_string(&mut text);
    }
    parse_apple_languages(&text)
}

#[cfg(windows)]
#[allow(unsafe_code)] // (a consumer may deny unsafe_code: these are the only unsafe calls)
mod win {
    // Declared here, like diag.rs does, so that no windows-sys feature of a consumer changes.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub fn GetUserDefaultUILanguage() -> u16;
        pub fn GetUserPreferredUILanguages(
            flags: u32,
            num: *mut u32,
            buf: *mut u16,
            len: *mut u32,
        ) -> i32;
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn windows_languages() -> Vec<String> {
    const MUI_LANGUAGE_NAME: u32 = 0x8;
    let mut out = Vec::new();
    // SAFETY: the two-call protocol of GetUserPreferredUILanguages: the first call (null
    // buffer) returns the length in u16 units, the second fills a buffer of that size.
    unsafe {
        let (mut num, mut len) = (0u32, 0u32);
        if win::GetUserPreferredUILanguages(
            MUI_LANGUAGE_NAME,
            &mut num,
            std::ptr::null_mut(),
            &mut len,
        ) != 0
            && len > 0
            && len < 4096
        {
            let mut buf = vec![0u16; len as usize];
            if win::GetUserPreferredUILanguages(
                MUI_LANGUAGE_NAME,
                &mut num,
                buf.as_mut_ptr(),
                &mut len,
            ) != 0
            {
                // a list of NUL-terminated strings, ended by an empty one
                for part in buf.split(|c| *c == 0).filter(|p| !p.is_empty()) {
                    out.push(String::from_utf16_lossy(part));
                }
            }
        }
        if out.is_empty()
            && let Some(t) = langid_tag(win::GetUserDefaultUILanguage())
        {
            out.push(t.to_string());
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// The order of the choice: --lang, AXROSS_LANG, the setting, the system, de

/// `--lang` of this run, as [`start`] got it: 0 none, else the place in [`Lang::ALL`] plus one.
static COMMAND_LINE: AtomicU8 = AtomicU8::new(0);

fn command_line() -> Option<Lang> {
    let i = usize::from(COMMAND_LINE.load(Ordering::Relaxed));
    Lang::ALL.get(i.checked_sub(1)?).copied()
}

/// `AXROSS_LANG` names one of the four.
fn variable_decides(env: &dyn Fn(&str) -> Option<String>) -> bool {
    env("AXROSS_LANG").as_deref().and_then(Lang::from_tag).is_some()
}

/// [`override_of`] with the environment injected.
pub fn override_with(
    cli: Option<Lang>,
    setting: Option<&str>,
    env: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    if let Some(l) = cli {
        return Some(l.code().to_string());
    }
    if variable_decides(env) {
        return None; // detection reads the variable itself
    }
    setting.map(str::to_string)
}

/// The override for [`init`] and [`detect`]: `--lang`, else the saved setting - but the setting
/// only where `AXROSS_LANG` names none of the four. `auto` or an empty setting means none.
pub fn override_of(cli: Option<Lang>, setting: Option<&str>) -> Option<String> {
    override_with(cli, setting, &|k| std::env::var(k).ok())
}

/// The start of a program: remember `--lang` for [`choose`] and [`forced_by`], then [`init`]
/// with [`override_of`] `cli` and the saved `setting`.
pub fn start(catalogs: Catalogs, cli: Option<Lang>, setting: Option<&str>) -> Lang {
    let place = cli.map_or(0, |l| l.index() as u8 + 1);
    COMMAND_LINE.store(place, Ordering::Relaxed);
    init(catalogs, override_of(cli, setting).as_deref())
}

/// A language chosen in the menu (`None` or `auto`: the system's) takes effect at once, unless
/// `--lang` or `AXROSS_LANG` decide this run. Returns the language now in use.
pub fn choose(setting: Option<&str>) -> Lang {
    let (lang, _) = detect(override_of(command_line(), setting).as_deref());
    set_lang(lang);
    lang
}

/// What decides this run before the setting does, for a note beside the menu's choice:
/// `--lang` or `AXROSS_LANG` (`None`: the setting counts).
pub fn forced_by() -> Option<&'static str> {
    if command_line().is_some() {
        Some("--lang")
    } else {
        variable_decides(&|k| std::env::var(k).ok()).then_some("AXROSS_LANG")
    }
}

// ---------------------------------------------------------------------------------------------
// Catalog parser

/// A parse error: the 1-based line and what is wrong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub msg: String,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.msg)
    }
}

impl std::error::Error for ParseError {}

fn err<T>(line: usize, msg: impl Into<String>) -> Result<T, ParseError> {
    Err(ParseError { line, msg: msg.into() })
}

/// A key: lowercase segments of `a-z 0-9 _`, separated by dots, each starting with a letter.
pub fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.split('.').all(|seg| {
            seg.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                && seg.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        })
}

/// The plural suffixes of a key.
pub const PLURAL_FORMS: [&str; 4] = ["one", "few", "many", "other"];

/// The placeholder names of a text, or what is wrong with its braces.
pub fn placeholders(text: &str) -> Result<BTreeSet<String>, String> {
    let mut set = BTreeSet::new();
    let mut it = text.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        match c {
            '{' => {
                if it.peek().map(|p| p.1) == Some('{') {
                    it.next();
                    continue;
                }
                let rest = &text[i + 1..];
                let Some(end) = rest.find('}') else {
                    return Err("'{' without closing '}'".to_string());
                };
                let name = &rest[..end];
                let ok = name.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                    && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
                if !ok {
                    return Err(format!("bad placeholder '{{{name}}}' (lowercase name expected)"));
                }
                set.insert(name.to_string());
                for _ in 0..=end {
                    it.next();
                }
            }
            '}' => {
                if it.peek().map(|p| p.1) == Some('}') {
                    it.next();
                } else {
                    return Err("'}' without opening '{'".to_string());
                }
            }
            _ => {}
        }
    }
    Ok(set)
}

fn unescape(raw: &str, line: usize) -> Result<String, ParseError> {
    let mut out = String::with_capacity(raw.len());
    let mut it = raw.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('\\') => out.push('\\'),
            Some(o) => return err(line, format!("unknown escape '\\{o}' (only \\n \\t \\\\)")),
            None => return err(line, "text ends with a lone '\\'"),
        }
    }
    Ok(out)
}

/// Parse one catalog into `(line, key, text)` entries, in file order. Strict: every problem is
/// an error with its line number (a bad key, no tab, a second tab, an empty text, leading or
/// trailing blanks, an unknown escape, broken braces, a duplicate key).
pub fn parse(src: &str) -> Result<Vec<(usize, String, String)>, ParseError> {
    let mut out: Vec<(usize, String, String)> = Vec::new();
    let mut seen: HashMap<&str, usize> = HashMap::new();
    for (i, line) in src.lines().enumerate() {
        let n = i + 1;
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, raw)) = line.split_once('\t') else {
            return err(n, "no TAB between key and text");
        };
        if raw.contains('\t') {
            return err(n, "a second TAB (write \\t in the text)");
        }
        if !valid_key(key) {
            return err(n, format!("bad key '{key}' (a.b_c, lowercase, digits, '_' and '.')"));
        }
        if let Some(first) = seen.insert(key, n) {
            return err(n, format!("duplicate key '{key}' (first on line {first})"));
        }
        if raw.is_empty() {
            return err(n, format!("empty text for '{key}'"));
        }
        if raw != raw.trim() {
            return err(n, format!("leading or trailing blanks in the text of '{key}'"));
        }
        if let Err(m) = placeholders(raw) {
            return err(n, format!("'{key}': {m}"));
        }
        out.push((n, key.to_string(), unescape(raw, n)?));
    }
    // the borrow of `seen` ends here; the keys were copied into `out`
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Plurals

/// A CLDR cardinal plural category.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plural {
    One,
    Few,
    Many,
    Other,
}

impl Plural {
    pub fn suffix(self) -> &'static str {
        match self {
            Plural::One => "one",
            Plural::Few => "few",
            Plural::Many => "many",
            Plural::Other => "other",
        }
    }
}

/// The plural forms a language needs.
pub fn required_forms(lang: Lang) -> &'static [&'static str] {
    match lang {
        Lang::Pl => &["one", "few", "many", "other"],
        _ => &["one", "other"],
    }
}

/// The category of a whole number. de, en, es: `one` for 1, else `other` (es: CLDR's `many`
/// for millions is not used). pl: `one` for 1; `few` when the last digit is 2-4 and the last two
/// digits are not 12-14; `many` for every other integer (0, 5-21, 25-31, ...).
pub fn plural_int(lang: Lang, n: i64) -> Plural {
    let i = n.unsigned_abs();
    match lang {
        Lang::De | Lang::En | Lang::Es => {
            if i == 1 {
                Plural::One
            } else {
                Plural::Other
            }
        }
        Lang::Pl => {
            let (m10, m100) = (i % 10, i % 100);
            if i == 1 {
                Plural::One
            } else if (2..=4).contains(&m10) && !(12..=14).contains(&m100) {
                Plural::Few
            } else {
                Plural::Many
            }
        }
    }
}

/// The category of a number: a whole value as [`plural_int`]; a fraction is `other` in every
/// language (also pl).
pub fn plural(lang: Lang, v: &Value) -> Plural {
    match v {
        Value::Int(n) => plural_int(lang, *n),
        Value::Float(f) if f.is_finite() && f.fract() == 0.0 && f.abs() < 9.0e15 => {
            plural_int(lang, *f as i64)
        }
        _ => Plural::Other,
    }
}

// ---------------------------------------------------------------------------------------------
// Values

/// An argument of `t!`.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Int(i64),
    Float(f64),
    Text(String),
}

impl std::fmt::Display for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Value::Int(n) => write!(f, "{n}"),
            Value::Float(x) => write!(f, "{x}"),
            Value::Text(s) => f.write_str(s),
        }
    }
}

macro_rules! value_from_int {
    ($($t:ty),*) => {$(
        impl From<$t> for Value { fn from(n: $t) -> Value { Value::Int(n as i64) } }
    )*};
}
value_from_int!(i8, i16, i32, i64, isize, u8, u16, u32, u64, usize);

impl From<f64> for Value {
    fn from(x: f64) -> Value {
        Value::Float(x)
    }
}
impl From<f32> for Value {
    fn from(x: f32) -> Value {
        Value::Float(x as f64)
    }
}
impl From<&str> for Value {
    fn from(s: &str) -> Value {
        Value::Text(s.to_string())
    }
}
impl From<String> for Value {
    fn from(s: String) -> Value {
        Value::Text(s)
    }
}
impl From<&String> for Value {
    fn from(s: &String) -> Value {
        Value::Text(s.clone())
    }
}
impl From<&std::path::Path> for Value {
    fn from(p: &std::path::Path) -> Value {
        Value::Text(p.display().to_string())
    }
}

/// Substitute `{name}` from `args`; `{{` and `}}` become braces. A placeholder without an
/// argument stays as written, so a missing argument is visible and nothing panics.
pub fn format_text(text: &str, args: &[(&str, Value)]) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    let mut rest = text;
    while let Some(p) = rest.find(['{', '}']) {
        out.push_str(&rest[..p]);
        let tail = &rest[p..];
        if tail.starts_with("{{") || tail.starts_with("}}") {
            out.push_str(&tail[..1]);
            rest = &tail[2..];
        } else if tail.starts_with('{')
            && let Some(end) = tail.find('}')
        {
            let name = &tail[1..end];
            match args.iter().find(|(k, _)| *k == name) {
                Some((_, v)) => {
                    let _ = write!(out, "{v}");
                }
                None => out.push_str(&tail[..=end]),
            }
            rest = &tail[end + 1..];
        } else {
            out.push_str(&tail[..1]);
            rest = &tail[1..];
        }
    }
    out.push_str(rest);
    out
}

// ---------------------------------------------------------------------------------------------
// Runtime

/// The compiled-in catalogs of a tool: `(language, file text)`, any order, any subset.
pub type Catalogs = &'static [(Lang, &'static str)];

/// The four files of a catalog folder, compiled in: `i18n_catalogs!("../i18n")` expands to a
/// [`Catalogs`] value from `<dir>/de.tsv`, `en.tsv`, `pl.tsv` and `es.tsv` (the folder is relative
/// to the file that calls the macro, like `include_str!`).
#[macro_export]
macro_rules! i18n_catalogs {
    ($dir:literal) => {
        &[
            ($crate::i18n::Lang::De, include_str!(concat!($dir, "/de.tsv"))),
            ($crate::i18n::Lang::En, include_str!(concat!($dir, "/en.tsv"))),
            ($crate::i18n::Lang::Pl, include_str!(concat!($dir, "/pl.tsv"))),
            ($crate::i18n::Lang::Es, include_str!(concat!($dir, "/es.tsv"))),
        ]
    };
}

/// `t!("key")` or `t!("key", name = value, count = n)`: the text in the current language.
/// With a `count` argument a plural key (`key.one`, ...) is chosen by the number.
#[macro_export]
macro_rules! t {
    ($key:expr) => { $crate::i18n::tr($key, &[]) };
    ($key:expr, $($name:ident = $val:expr),+ $(,)?) => {
        $crate::i18n::tr($key, &[$((stringify!($name), $crate::i18n::Value::from($val))),+])
    };
}

struct State {
    lang: Lang,
    /// Per language: key -> text. Index = `Lang::index`.
    maps: [HashMap<String, String>; 4],
}

fn state() -> &'static RwLock<State> {
    static S: OnceLock<RwLock<State>> = OnceLock::new();
    S.get_or_init(|| {
        RwLock::new(State {
            lang: Lang::FALLBACK,
            maps: Default::default(),
        })
    })
}

fn reported() -> &'static Mutex<HashSet<String>> {
    static S: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    S.get_or_init(Default::default)
}

/// Load `catalogs`, choose the language ([`detect`] with `over`) and make it current. A catalog
/// that does not parse is logged and left out (its language falls back to de/en): the tool
/// starts anyway, and the tests catch the broken file. Returns the chosen language. May be
/// called again (it replaces everything).
pub fn init(catalogs: Catalogs, over: Option<&str>) -> Lang {
    let (lang, source) = detect(over);
    load(catalogs, lang);
    log::debug!("i18n: language {} ({source:?})", lang.code());
    lang
}

/// [`init`] with the detection already done (or injected by a test).
pub fn load(catalogs: Catalogs, lang: Lang) {
    let new = build(catalogs, lang);
    if let Ok(mut s) = state().write() {
        *s = new;
    }
    if let Ok(mut r) = reported().lock() {
        r.clear();
    }
}

fn build(catalogs: Catalogs, lang: Lang) -> State {
    let mut maps: [HashMap<String, String>; 4] = Default::default();
    for (l, src) in catalogs {
        match parse(src) {
            Ok(entries) => {
                maps[l.index()] = entries.into_iter().map(|(_, k, v)| (k, v)).collect();
            }
            Err(e) => log::error!("i18n: catalog {} is broken, {e}", l.code()),
        }
    }
    State { lang, maps }
}

/// The current language.
pub fn lang() -> Lang {
    state().read().map(|s| s.lang).unwrap_or(Lang::FALLBACK)
}

/// Switch the language at run time (a settings change); the GUI redraws with the new texts.
pub fn set_lang(lang: Lang) {
    if let Ok(mut s) = state().write() {
        s.lang = lang;
    }
}

/// The text of `key` (what `t!` calls). Order: the current language, de, en, the key itself.
pub fn tr(key: &str, args: &[(&str, Value)]) -> String {
    let Ok(s) = state().read() else {
        return key.to_string();
    };
    lookup(&s, key, args)
}

fn lookup(s: &State, key: &str, args: &[(&str, Value)]) -> String {
    let count = args.iter().find(|(k, _)| *k == "count").map(|(_, v)| v);
    let mut order = vec![s.lang];
    for l in [Lang::De, Lang::En] {
        if !order.contains(&l) {
            order.push(l);
        }
    }
    for l in order {
        let m = &s.maps[l.index()];
        let found = match count {
            Some(c) => {
                let cat = plural(l, c).suffix();
                m.get(&format!("{key}.{cat}"))
                    .or_else(|| m.get(&format!("{key}.other")))
                    .or_else(|| m.get(key))
            }
            None => m.get(key).or_else(|| m.get(&format!("{key}.other"))),
        };
        if let Some(text) = found {
            if l != s.lang {
                note_missing(key, &format!("not in {}, used {}", s.lang.code(), l.code()));
            }
            return format_text(text, args);
        }
    }
    note_missing(key, "in no language");
    key.to_string()
}

fn note_missing(key: &str, what: &str) {
    if let Ok(mut r) = reported().lock()
        && r.insert(format!("{key}|{what}"))
    {
        log::debug!("i18n: key '{key}' {what}");
    }
}

// ---------------------------------------------------------------------------------------------
// Test helpers: the catalog checks and the glyph check

/// Checks for a tool's own tests (`i18n::testing::check(CATALOGS)`) and the glyph helper. The
/// same rules as `check_catalogs.py`, which CI runs; this is for `cargo test`.
pub mod testing {
    use super::*;

    /// The result of [`check`].
    #[derive(Debug, Default)]
    pub struct Report {
        pub errors: Vec<String>,
        pub warnings: Vec<String>,
    }

    /// The base of a key: `files.count.one` -> `files.count` when the last part is a plural form.
    pub fn base_of(key: &str) -> (&str, Option<&str>) {
        if let Some((b, f)) = key.rsplit_once('.')
            && PLURAL_FORMS.contains(&f)
        {
            return (b, Some(f));
        }
        (key, None)
    }

    /// Allow-list: lines `identical-text <text>`, `identical-key <key>`, `unused-key <key>` (a
    /// trailing `*` is a prefix); `#` comments. Returns `(kind, value)` pairs.
    pub fn parse_allow(src: &str) -> Vec<(String, String)> {
        src.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .filter_map(|l| l.split_once(' '))
            .map(|(k, v)| (k.to_string(), v.trim().to_string()))
            .collect()
    }

    fn allowed(allow: &[(String, String)], kind: &str, v: &str) -> bool {
        allow.iter().any(|(k, a)| {
            k == kind
                && match a.strip_suffix('*') {
                    Some(p) => v.starts_with(p),
                    None => a == v,
                }
        })
    }

    /// Check all catalogs: parse errors (with lines), the same keys everywhere (plural keys by
    /// base), the plural forms per language, the same placeholders, and (warning) a text that
    /// equals the English one in de/pl/es.
    pub fn check(catalogs: &[(Lang, &str)], allow: &[(String, String)]) -> Report {
        let mut rep = Report::default();
        let mut tables: BTreeMap<Lang, BTreeMap<String, String>> = BTreeMap::new();
        for (l, src) in catalogs {
            match parse(src) {
                Ok(e) => {
                    tables.insert(*l, e.into_iter().map(|(_, k, v)| (k, v)).collect());
                }
                Err(e) => rep.errors.push(format!("{}.tsv: {e}", l.code())),
            }
        }
        for l in Lang::ALL {
            if !tables.contains_key(&l) && !rep.errors.iter().any(|e| e.starts_with(l.code())) {
                rep.errors.push(format!("{}.tsv: catalog missing", l.code()));
            }
        }
        // base -> language -> form -> placeholders
        type Forms = BTreeMap<String, BTreeSet<String>>;
        let mut bases: BTreeMap<String, BTreeMap<Lang, Forms>> = BTreeMap::new();
        for (l, t) in &tables {
            for (k, v) in t {
                let (b, f) = base_of(k);
                let ph = placeholders(v).unwrap_or_default();
                bases
                    .entry(b.to_string())
                    .or_default()
                    .entry(*l)
                    .or_default()
                    .insert(f.unwrap_or("").to_string(), ph);
            }
        }
        for (b, per) in &bases {
            let mut union_by_lang: Vec<(Lang, BTreeSet<String>)> = Vec::new();
            for l in tables.keys() {
                let Some(forms) = per.get(l) else {
                    rep.errors.push(format!("{}: key '{b}' is missing", l.code()));
                    continue;
                };
                let plural_base = forms.keys().any(|f| !f.is_empty());
                if plural_base && forms.contains_key("") {
                    rep.errors.push(format!("{}: '{b}' is both plain and plural", l.code()));
                }
                if plural_base {
                    for f in required_forms(*l) {
                        if !forms.contains_key(*f) {
                            rep.errors.push(format!("{}: '{b}.{f}' is missing", l.code()));
                        }
                    }
                    for f in forms.keys() {
                        if !required_forms(*l).contains(&f.as_str()) {
                            rep.errors.push(format!("{}: '{b}.{f}' is not a form of {}", l.code(), l.code()));
                        }
                    }
                    if forms.get("other").is_some_and(|p| !p.contains("count")) {
                        rep.errors.push(format!("{}: '{b}.other' has no {{count}}", l.code()));
                    }
                }
                union_by_lang.push((*l, forms.values().flatten().cloned().collect()));
            }
            if let Some((l0, u0)) = union_by_lang.first() {
                for (l, u) in &union_by_lang[1..] {
                    if u != u0 {
                        rep.errors.push(format!(
                            "placeholders of '{b}' differ: {} {:?} vs {} {:?}",
                            l0.code(), u0, l.code(), u
                        ));
                    }
                }
            }
        }
        if let Some(en) = tables.get(&Lang::En) {
            for l in [Lang::De, Lang::Pl, Lang::Es] {
                let Some(t) = tables.get(&l) else { continue };
                for (k, v) in t {
                    if en.get(k) == Some(v)
                        && !allowed(allow, "identical-text", v)
                        && !allowed(allow, "identical-key", k)
                    {
                        rep.warnings.push(format!("{}: '{k}' equals the English text (untranslated?)", l.code()));
                    }
                }
            }
        }
        rep
    }

    /// Every character outside ASCII in the catalogs, with the first key that uses it.
    pub fn catalog_chars(catalogs: &[(Lang, &str)]) -> BTreeMap<char, String> {
        let mut out = BTreeMap::new();
        for (l, src) in catalogs {
            for (_, k, v) in parse(src).unwrap_or_default() {
                for c in v.chars().filter(|c| !c.is_ascii() && !c.is_control()) {
                    out.entry(c).or_insert_with(|| format!("{}:{k}", l.code()));
                }
            }
        }
        out
    }

    /// The characters the four languages need beyond ASCII (Polish, Spanish, German, typography).
    pub const REQUIRED_CHARS: &str =
        "ąćęłńóśźż ĄĆĘŁŃÓŚŹŻ ñÑ áéíóúü ÁÉÍÓÚ ¿¡ äöüß ÄÖÜ „”“‚‘’ «» … – — ·";

    /// The glyph check: `has_glyph` answers whether the tool's fonts draw a character. Returns
    /// the missing ones (`"ł (U+0142) in pl:menu.x"`); empty is a pass. Checks the characters
    /// of the catalogs and, for the language letters themselves, [`REQUIRED_CHARS`] (so a font
    /// change that drops Polish letters is caught before a catalog uses them).
    ///
    /// With egui: build the font definitions the tool really uses (no system fonts), then
    /// `ctx.fonts_mut(|f| f.has_glyph(&FontId::proportional(14.0), c))` as `has_glyph`, for
    /// the proportional and the monospace family.
    pub fn missing_glyphs(
        catalogs: &[(Lang, &str)],
        has_glyph: &dyn Fn(char) -> bool,
    ) -> Vec<String> {
        let mut used = catalog_chars(catalogs);
        for c in REQUIRED_CHARS.chars().filter(|c| !c.is_whitespace()) {
            used.entry(c).or_insert_with(|| "required".to_string());
        }
        used.into_iter()
            .filter(|(c, _)| !has_glyph(*c))
            .map(|(c, at)| format!("{c} (U+{:04X}) in {at}", c as u32))
            .collect()
    }

    /// The keys a source tree uses: every `t!("key"` and `tr("key"` literal in the `.rs` files
    /// under `dir`, recursively. Keys built at run time are not found: list them in the
    /// allow-list as `unused-key prefix.*`.
    pub fn used_keys(dir: &std::path::Path) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&d) else { continue };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x == "rs")
                    && p.file_name().is_some_and(|n| n != "i18n.rs")
                    && let Ok(text) = std::fs::read_to_string(&p)
                {
                    scan_keys(&text, &mut out);
                }
            }
        }
        out
    }

    pub fn scan_keys(text: &str, out: &mut BTreeSet<String>) {
        for pat in ["t!(\"", "tr(\""] {
            let mut rest = text;
            while let Some(p) = rest.find(pat) {
                // not the tail of a longer name (`format!(`, `str(`)
                let before = rest[..p].chars().next_back();
                rest = &rest[p + pat.len()..];
                if before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                    continue;
                }
                if let Some(end) = rest.find('"') {
                    out.insert(rest[..end].to_string());
                }
            }
        }
    }

    /// Keys in the catalogs (by base) that `used` does not mention, minus the allow-list.
    pub fn unused_keys(
        catalogs: &[(Lang, &str)],
        used: &BTreeSet<String>,
        allow: &[(String, String)],
    ) -> Vec<String> {
        let mut bases = BTreeSet::new();
        for (_, src) in catalogs {
            for (_, k, _) in parse(src).unwrap_or_default() {
                bases.insert(base_of(&k).0.to_string());
            }
        }
        bases
            .into_iter()
            .filter(|b| !used.contains(b) && !allowed(allow, "unused-key", b))
            .collect()
    }
}

// ---------------------------------------------------------------------------------------------
// Tests

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    /// A well-formed catalog set in the repository (also the example of the format).
    const GOOD: Catalogs = i18n_catalogs!("testdata");

    fn env_of(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |k| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())
    }

    fn pick(over: Option<&str>, pairs: &'static [(&'static str, &'static str)], sys: &[&str]) -> (Lang, Source) {
        let sys: Vec<String> = sys.iter().map(|s| s.to_string()).collect();
        detect_with(over, &env_of(pairs), &|| sys.clone())
    }

    #[test]
    fn tags_are_normalised() {
        for (tag, want) in [
            ("pl_PL.UTF-8", Some(Lang::Pl)),
            ("es-419", Some(Lang::Es)),
            ("es_MX.utf8", Some(Lang::Es)),
            ("de-AT", Some(Lang::De)),
            ("de_DE@euro", Some(Lang::De)),
            ("en_GB", Some(Lang::En)),
            ("EN", Some(Lang::En)),
            ("en-US", Some(Lang::En)),
            ("C", None),
            ("POSIX", None),
            ("C.UTF-8", None),
            ("", None),
            ("fr_FR.UTF-8", None),
            ("zh-Hans-CN", None),
        ] {
            assert_eq!(Lang::from_tag(tag), want, "{tag}");
        }
    }

    #[test]
    fn detection_order() {
        use Source::*;
        // the override wins over everything
        let all = &[("AXROSS_LANG", "pl"), ("LC_ALL", "es_ES"), ("LANG", "en_US")];
        assert_eq!(pick(Some("en"), all, &["es"]), (Lang::En, Override));
        // AXROSS_LANG next
        assert_eq!(pick(None, all, &["es"]), (Lang::Pl, AxrossLang));
        // LC_ALL, LC_MESSAGES, LANG
        let loc = &[("LC_ALL", "es_ES.UTF-8"), ("LC_MESSAGES", "pl_PL"), ("LANG", "en_US")];
        assert_eq!(pick(None, loc, &["de"]), (Lang::Es, LocaleEnv));
        let loc = &[("LC_MESSAGES", "pl_PL"), ("LANG", "en_US")];
        assert_eq!(pick(None, loc, &[]), (Lang::Pl, LocaleEnv));
        assert_eq!(pick(None, &[("LANG", "en_GB.UTF-8")], &[]), (Lang::En, LocaleEnv));
        // C and POSIX are unset: the next variable counts
        assert_eq!(pick(None, &[("LC_ALL", "C"), ("LANG", "pl_PL.UTF-8")], &[]), (Lang::Pl, LocaleEnv));
        // then the system's list, first supported entry
        assert_eq!(pick(None, &[("LANG", "C")], &["fr-FR", "es-ES", "de"]), (Lang::Es, System));
        // nothing: de
        assert_eq!(pick(None, &[("LANG", "POSIX")], &[]), (Lang::De, Fallback));
        assert_eq!(pick(None, &[], &["fr", "it"]), (Lang::De, Fallback));
        // a language we do not have is not an error anywhere
        assert_eq!(pick(Some("xx"), &[("LANG", "pl")], &[]), (Lang::Pl, LocaleEnv));
        assert_eq!(pick(None, &[("AXROSS_LANG", "fr"), ("LANG", "es")], &[]), (Lang::Es, LocaleEnv));
        // "auto" and "" mean no override
        assert_eq!(pick(Some("auto"), &[("LANG", "pl")], &[]), (Lang::Pl, LocaleEnv));
        assert_eq!(pick(Some(""), &[], &[]), (Lang::De, Fallback));
    }

    #[test]
    fn lang_then_the_variable_then_the_setting_then_the_system() {
        // (the whole order: override_with, then detect_with, as `start` and `choose` do it)
        let all = |cli, setting: Option<&str>, pairs: &'static [(&'static str, &'static str)]| {
            let over = override_with(cli, setting, &env_of(pairs));
            pick(over.as_deref(), pairs, &["es-ES"]).0
        };
        let env: &[(&str, &str)] = &[("AXROSS_LANG", "en"), ("LANG", "de_DE.UTF-8")];
        assert_eq!(all(Some(Lang::Es), Some("pl"), env), Lang::Es);
        assert_eq!(all(None, Some("pl"), env), Lang::En);
        assert_eq!(all(None, Some("auto"), env), Lang::En);
        // a variable that names none of the four is as if unset
        for env in [&[("AXROSS_LANG", "")][..], &[("AXROSS_LANG", "auto")], &[("AXROSS_LANG", "fr")], &[]] {
            assert_eq!(all(None, Some("pl"), env), Lang::Pl, "{env:?}");
        }
        assert_eq!(all(None, Some("auto"), &[("LANG", "de_DE.UTF-8")]), Lang::De);
        assert_eq!(all(None, None, &[]), Lang::Es);
    }

    #[test]
    fn the_system_is_not_asked_when_the_environment_decides() {
        let asked = std::cell::Cell::new(false);
        let r = detect_with(None, &env_of(&[("LANG", "pl_PL")]), &|| {
            asked.set(true);
            vec![]
        });
        assert_eq!(r.0, Lang::Pl);
        assert!(!asked.get());
    }

    #[test]
    fn apple_languages_output() {
        let out = "(\n    \"de-DE\",\n    \"en-US\",\n    \"zh-Hans-CN\"\n)\n";
        assert_eq!(parse_apple_languages(out), ["de-DE", "en-US", "zh-Hans-CN"]);
        assert_eq!(parse_apple_languages("(\n    pl\n)"), ["pl"]);
        assert!(parse_apple_languages("").is_empty());
        assert_eq!(first_supported(&parse_apple_languages("(\n \"fr-FR\",\n \"es-419\"\n)")), Some(Lang::Es));
    }

    #[test]
    fn windows_language_ids() {
        assert_eq!(langid_tag(0x0407), Some("de")); // de-DE
        assert_eq!(langid_tag(0x0c09), Some("en")); // en-AU
        assert_eq!(langid_tag(0x0415), Some("pl"));
        assert_eq!(langid_tag(0x080a), Some("es")); // es-MX
        assert_eq!(langid_tag(0x040c), None); // fr-FR
    }

    #[test]
    fn lang_argument() {
        assert_eq!(lang_from_args(&["x", "--lang", "pl"]), Ok(Some(Lang::Pl)));
        assert_eq!(lang_from_args(&["--lang=ES", "y"]), Ok(Some(Lang::Es)));
        assert_eq!(lang_from_args::<&str>(&[]), Ok(None));
        assert!(lang_from_args(&["--lang"]).is_err());
        assert!(lang_from_args(&["--lang", "fr"]).unwrap_err().contains("fr"));
        assert_eq!(lang_from_args(&["--lang", "de", "--lang", "en"]), Ok(Some(Lang::En)));
    }

    #[test]
    fn parser_accepts_good_input() {
        let src = "# comment\n\nmenu.file.open\tÖffnen…\nmsg.two\tzeile\\nzwei \\\\ \\t tab {a} {{b}}\r\n";
        let e = parse(src).unwrap();
        assert_eq!(e.len(), 2);
        assert_eq!(e[0], (3, "menu.file.open".to_string(), "Öffnen…".to_string()));
        assert_eq!(e[1].0, 4);
        assert_eq!(e[1].2, "zeile\nzwei \\ \t tab {a} {{b}}");
    }

    #[test]
    fn parser_errors_name_the_line() {
        let cases: &[(&str, usize, &str)] = &[
            ("a.b\tok\nno tab here\n", 2, "no TAB"),
            ("a.b\tok\n\nA.b\ttext\n", 3, "bad key"),
            ("a.b\tok\na.b\tagain\n", 2, "duplicate key 'a.b' (first on line 1)"),
            ("a.b\t\n", 1, "empty text"),
            ("a.b\tx\ty\n", 1, "second TAB"),
            ("a.b\t trailing \n", 1, "blanks"),
            ("# c\na.b\tbad \\q escape\n", 2, "unknown escape"),
            ("a.b\tends with \\\n", 1, "lone"),
            ("a.b\topen {name\n", 1, "without closing"),
            ("a.b\tclose } here\n", 1, "without opening"),
            ("a.b\tbad {Name}\n", 1, "bad placeholder"),
            ("a.b\tbad {}\n", 1, "bad placeholder"),
            ("1a.b\tx\n", 1, "bad key"),
            ("a..b\tx\n", 1, "bad key"),
        ];
        for (src, line, what) in cases {
            let e = parse(src).unwrap_err();
            assert_eq!(e.line, *line, "{src:?}: {e}");
            assert!(e.msg.contains(what), "{src:?}: {e}");
        }
    }

    #[test]
    fn plural_table() {
        use Plural::*;
        // de, en, es: one for 1, other for the rest
        for l in [Lang::De, Lang::En, Lang::Es] {
            for n in (0..=30).chain(100..=125).chain(1000..=1025).chain(1_000_000..=1_000_002) {
                assert_eq!(plural_int(l, n), if n == 1 { One } else { Other }, "{l:?} {n}");
            }
            assert_eq!(plural_int(l, -1), One);
        }
        // pl
        let few = [2, 3, 4, 22, 23, 24, 32, 102, 103, 104, 122, 123, 124, 1002, 1003, 1004, 1022, 1023, 1024];
        for n in (0..=30).chain(100..=125).chain(1000..=1025) {
            let want = if n == 1 {
                One
            } else if few.contains(&n) || ((32..35).contains(&n) && (2..=4).contains(&(n % 10))) {
                Few
            } else {
                Many
            };
            assert_eq!(plural_int(Lang::Pl, n), want, "pl {n}");
        }
        // spot checks of the rule's corners
        for n in [0, 5, 11, 12, 13, 14, 15, 20, 21, 25, 111, 112, 113, 114, 1000, 1012, 1014] {
            assert_eq!(plural_int(Lang::Pl, n), Many, "pl {n}");
        }
        for n in [2, 3, 4, 22, 24, 102, 1022] {
            assert_eq!(plural_int(Lang::Pl, n), Few, "pl {n}");
        }
        // fractions are other everywhere; a whole float is a whole number
        for l in Lang::ALL {
            for f in [0.5, 1.5, 2.5, 0.0001, 1.1] {
                assert_eq!(plural(l, &Value::Float(f)), Other, "{l:?} {f}");
            }
            assert_eq!(plural(l, &Value::Text("x".into())), Other);
        }
        assert_eq!(plural(Lang::Pl, &Value::Float(2.0)), Few);
        assert_eq!(plural(Lang::En, &Value::Float(1.0)), One);
    }

    #[test]
    fn substitution() {
        let a: &[(&str, Value)] = &[("name", "Ada".into()), ("count", 3.into())];
        assert_eq!(format_text("Hi {name}, {count} left", a), "Hi Ada, 3 left");
        assert_eq!(format_text("{{literal}} {name}", a), "{literal} Ada");
        assert_eq!(format_text("{missing} stays", a), "{missing} stays");
        assert_eq!(format_text("ünï {name} — ok", a), "ünï Ada — ok");
        assert_eq!(format_text("no braces", &[]), "no braces");
        assert_eq!(format_text("{x}{x}", &[("x", 1.5.into())]), "1.51.5");
    }

    #[test]
    fn the_good_fixture_passes_the_checks() {
        let allow = parse_allow(include_str!("testdata/allow.txt"));
        let pairs: Vec<(Lang, &str)> = GOOD.to_vec();
        let rep = check(&pairs, &allow);
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
        // and every character is in a font that has it
        assert!(missing_glyphs(&pairs, &|c| c != '\u{1F600}').is_empty());
        let miss = missing_glyphs(&pairs, &|c| c != 'ł');
        assert_eq!(miss.len(), 1, "{miss:?}");
        assert!(miss[0].starts_with('ł'));
    }

    #[test]
    fn the_checks_find_problems() {
        let de = "a.b\tHallo {name}\na.n.one\t{count} Datei\na.n.other\t{count} Dateien\nx.y\tOK\n";
        let en = "a.b\tHello {name}\na.n.one\t{count} file\na.n.other\t{count} files\nx.y\tOK\n";
        let pl_bad = "a.b\tCześć {nazwa}\na.n.one\t{count} plik\na.n.other\t{count} plików\nx.y\tOK\nextra\tnadmiar\n";
        let es = "a.b\tHola {name}\na.n.one\t{count} archivo\na.n.other\t{count} archivos\nx.y\tOK\n";
        let rep = check(&[(Lang::De, de), (Lang::En, en), (Lang::Pl, pl_bad), (Lang::Es, es)], &[]);
        let all = rep.errors.join("\n");
        assert!(all.contains("placeholders of 'a.b' differ"), "{all}");
        assert!(all.contains("pl: 'a.n.few' is missing"), "{all}");
        assert!(all.contains("pl: 'a.n.many' is missing"), "{all}");
        assert!(all.contains("de: key 'extra' is missing"), "{all}");
        assert_eq!(rep.warnings.len(), 3, "{:?}", rep.warnings); // x.y identical in de, pl, es
        let allow = parse_allow("identical-text OK\n");
        assert!(check(&[(Lang::De, de), (Lang::En, en), (Lang::Pl, pl_bad), (Lang::Es, es)], &allow).warnings.is_empty());
        // a parse error is reported with its file and line
        let rep = check(&[(Lang::De, "broken line\n")], &[]);
        assert!(rep.errors[0].starts_with("de.tsv: line 1"), "{:?}", rep.errors);
    }

    #[test]
    fn unused_keys_are_found() {
        let used: BTreeSet<String> = ["a.b".to_string(), "a.n".to_string()].into();
        let cat = [(Lang::En, "a.b\tx\na.n.one\t{count}\na.n.other\t{count}\nold.key\tz\ndyn.a\tq\n")];
        let allow = parse_allow("unused-key dyn.*\n");
        assert_eq!(unused_keys(&cat, &used, &allow), ["old.key"]);
        let mut found = BTreeSet::new();
        scan_keys("x = t!(\"k.one\"); y = i18n::tr(\"k.two\", &[]); z = format!(\"no\"); at!(\"no2\")", &mut found);
        assert_eq!(found.into_iter().collect::<Vec<_>>(), ["k.one", "k.two"]);
    }

    // A private State: the global one belongs to the GUI tests running at the same time.
    #[test]
    fn runtime_fallback_chain_plurals_and_live_switch() {
        // pl has no 'only.de' and no 'only.en'; de has 'only.de'; en has both
        static CAT: Catalogs = &[
            (Lang::De, "hi\tHallo {name}\nonly.de\tnur de\nfiles.one\t{count} Datei\nfiles.other\t{count} Dateien\n"),
            (Lang::En, "hi\tHello {name}\nonly.en\tonly en\nfiles.one\t{count} file\nfiles.other\t{count} files\n"),
            (Lang::Pl, "hi\tCześć {name}\nfiles.one\t{count} plik\nfiles.few\t{count} pliki\nfiles.many\t{count} plików\nfiles.other\t{count} pliku\n"),
            (Lang::Es, "this is not a catalog\n"),
        ];
        let mut st = build(CAT, Lang::Pl);
        assert_eq!(st.lang, Lang::Pl);
        assert_eq!(lookup(&st, "hi", &[("name", Value::from("Ola"))]), "Cześć Ola");
        assert_eq!(lookup(&st, "only.de", &[]), "nur de"); // pl -> de
        assert_eq!(lookup(&st, "only.en", &[]), "only en"); // pl -> de -> en
        assert_eq!(lookup(&st, "nothing.here", &[]), "nothing.here"); // the key itself
        assert_eq!(lookup(&st, "files", &[("count", Value::from(1))]), "1 plik");
        assert_eq!(lookup(&st, "files", &[("count", Value::from(3))]), "3 pliki");
        assert_eq!(lookup(&st, "files", &[("count", Value::from(5))]), "5 plików");
        assert_eq!(lookup(&st, "files", &[("count", Value::from(22))]), "22 pliki");
        assert_eq!(lookup(&st, "files", &[("count", Value::from(12))]), "12 plików");
        assert_eq!(lookup(&st, "files", &[("count", Value::from(1.5))]), "1.5 pliku");
        assert_eq!(lookup(&st, "hi", &[]), "Cześć {name}"); // a missing argument stays visible
        // live switch; es is broken (left out): falls to de
        st.lang = Lang::En;
        assert_eq!(lookup(&st, "files", &[("count", Value::from(1))]), "1 file");
        assert_eq!(lookup(&st, "files", &[("count", Value::from(0))]), "0 files");
        st.lang = Lang::Es;
        assert_eq!(lookup(&st, "hi", &[("name", Value::from("x"))]), "Hallo x");
        assert_eq!(lookup(&st, "files", &[("count", Value::from(2))]), "2 Dateien");
        st = build(CAT, Lang::De);
        assert_eq!(lookup(&st, "files", &[("count", Value::from(1))]), "1 Datei");
    }
}
