//! Profiles on disk (docs/DESIGN.md § 7.1,
//! `$XDG_CONFIG_HOME/axross-wifi/profiles/NAME.toml`, the folder 0700, the
//! files 0600, written atomically) and secrets: in the desktop's keyring
//! (Secret Service) when there is one, else in
//! `$XDG_CONFIG_HOME/axross-wifi/secrets.toml` (0600). `AXW_SECRETS=file`
//! or `=keyring` chooses explicitly.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use axross_wifi_core::net::V6Net;
use axross_wifi_core::profile::{Profile, Secrets, valid_profile_name};
use axross_wifi_core::text::{arg, tr};

/// Where secrets go: chosen at start, the keyring opened only when a
/// secret is first needed (so a window never waits for a keyring before it
/// shows, and the demo never asks one).
#[derive(Clone, Copy, Debug, PartialEq)]
enum Choice {
    File,
    Keyring,
    Auto,
}

#[derive(Clone)]
pub struct Store {
    pub root: PathBuf,
    choice: Choice,
    keyring: std::sync::Arc<std::sync::OnceLock<Option<crate::keyring::Keyring>>>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Store({}, {:?})", self.root.display(), self.choice)
    }
}

impl Store {
    /// The user's store (`$XDG_CONFIG_HOME`, else `~/.config`).
    pub fn user() -> Result<Store, String> {
        let base = match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            Some(x) => PathBuf::from(x),
            None => {
                PathBuf::from(std::env::var_os("HOME").ok_or_else(|| tr("client.no_home", &[]).text)?).join(".config")
            }
        };
        // as root with another user's folder (`sudo -E`): files would be
        // written for them by root, through whatever links they hold
        if own_uid() == 0
            && let Ok(m) = fs::metadata(&base)
            && m.uid() != 0
        {
            return Err(tr("client.other_users_folder", &[("path", arg(base.display()))]).text);
        }
        let choice = match std::env::var("AXW_SECRETS").as_deref() {
            Ok("file") => Choice::File,
            Ok("keyring") => Choice::Keyring,
            _ => Choice::Auto,
        };
        Ok(Store { root: base.join("axross-wifi"), choice, keyring: Default::default() })
    }

    /// A store in a folder, secrets in its file only (tests, scripts, the
    /// demo).
    pub fn at(root: &Path) -> Store {
        Store { root: root.to_path_buf(), choice: Choice::File, keyring: Default::default() }
    }

    /// The keyring, opened on first use.
    fn keyring(&self) -> Result<Option<&crate::keyring::Keyring>, String> {
        if self.choice == Choice::File {
            return Ok(None);
        }
        let k = self.keyring.get_or_init(crate::keyring::Keyring::open).as_ref();
        if k.is_none() && self.choice == Choice::Keyring {
            return Err(tr("client.no_keyring", &[]).text);
        }
        Ok(k)
    }

    /// Where new secrets go.
    pub fn secrets_where(&self) -> String {
        match self.keyring() {
            Ok(Some(_)) => tr("client.where_keyring", &[]).text,
            _ => self.secrets_path().display().to_string(),
        }
    }

    fn profiles_dir(&self) -> PathBuf {
        self.root.join("profiles")
    }

    fn ensure(&self, dir: &Path) -> Result<(), String> {
        fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for d in [&self.root, &dir.to_path_buf()] {
            let _ = fs::set_permissions(d, fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }

    pub fn profile_path(&self, name: &str) -> Result<PathBuf, String> {
        if !valid_profile_name(name) {
            return Err(tr("client.bad_profile_name", &[("name", arg(format!("{name:?}")))]).text);
        }
        Ok(self.profiles_dir().join(format!("{name}.toml")))
    }

    pub fn list(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(self.profiles_dir())
            .map(|rd| {
                rd.flatten()
                    .filter_map(|e| e.file_name().to_str().and_then(|n| n.strip_suffix(".toml")).map(str::to_string))
                    .filter(|n| valid_profile_name(n))
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }

    pub fn load(&self, name: &str) -> Result<Profile, String> {
        let p = self.profile_path(name)?;
        let text = read_limited(&p)?;
        let prof = Profile::from_toml(&text)?;
        if prof.name != name {
            return Err(tr(
                "client.profile_mismatch",
                &[("path", arg(p.display())), ("name", arg(format!("{:?}", prof.name)))],
            )
            .text);
        }
        Ok(prof)
    }

    /// Save; a profile without a ULA prefix gets a random one (RFC 4193).
    pub fn save(&self, profile: &mut Profile) -> Result<PathBuf, String> {
        if profile.ula_prefix.is_none() {
            profile.ula_prefix = Some(random_ula()?);
        }
        let p = self.profile_path(&profile.name)?;
        self.ensure(&self.profiles_dir())?;
        write_private(&p, &profile.to_toml())?;
        Ok(p)
    }

    pub fn remove(&self, name: &str) -> Result<(), String> {
        let p = self.profile_path(name)?;
        fs::remove_file(&p).map_err(|e| format!("{}: {e}", p.display()))
    }

    fn settings_path(&self) -> PathBuf {
        self.root.join("settings.json")
    }

    /// The language chosen in the window (`de`, `en`, `pl`, `es`); `None` for "the system's".
    pub fn language(&self) -> Option<String> {
        let text = read_limited(&self.settings_path()).ok()?;
        let v: serde_json::Value = serde_json::from_str(&text).ok()?;
        v["language"].as_str().filter(|l| !l.is_empty() && *l != "auto").map(str::to_string)
    }

    /// Remember the language (`auto` for "the system's").
    pub fn set_language(&self, language: &str) -> Result<(), String> {
        self.ensure(&self.root.clone())?;
        let text = serde_json::json!({ "language": language }).to_string();
        write_private(&self.settings_path(), &(text + "\n"))
    }

    pub fn secrets_path(&self) -> PathBuf {
        self.root.join("secrets.toml")
    }

    /// Every secret: the file's, and over them the keyring's.
    pub fn secrets(&self) -> Result<Secrets, String> {
        let mut s = self.file_secrets()?;
        if let Some(k) = self.keyring()? {
            for (n, v) in k.all()? {
                s.0.insert(n, v);
            }
        }
        Ok(s)
    }

    /// Store one secret (in the keyring when there is one).
    pub fn set_secret(&self, name: &str, value: &str) -> Result<(), String> {
        match self.keyring()? {
            Some(k) => k.set(name, value),
            None => {
                let _lock = self.lock()?;
                let mut s = self.file_secrets()?;
                s.0.insert(name.to_string(), value.to_string());
                self.save_secrets(&s)
            }
        }
    }

    /// Remove one secret from wherever it is; false when there was none.
    pub fn remove_secret(&self, name: &str) -> Result<bool, String> {
        let mut found = false;
        if let Some(k) = self.keyring()? {
            found |= k.remove(name)?;
        }
        let p = self.secrets_path();
        if p.exists() {
            let _lock = self.lock()?;
            // (an oversized or broken file must not keep a secret from going)
            let mut s = self.file_secrets().unwrap_or_default();
            if s.0.remove(name).is_some() {
                found = true;
                self.save_secrets(&s)?;
            }
        }
        Ok(found)
    }

    fn file_secrets(&self) -> Result<Secrets, String> {
        let p = self.secrets_path();
        match fs::metadata(&p) {
            Err(_) => Ok(Secrets::default()),
            Ok(m) => {
                if m.permissions().mode() & 0o077 != 0 {
                    return Err(tr("client.secrets_readable", &[("path", arg(p.display()))]).text);
                }
                // ours, not planted by someone else (or root's from a sudo)
                if m.uid() != own_uid() {
                    return Err(tr("client.secrets_owner", &[("path", arg(p.display()))]).text);
                }
                Secrets::from_toml(&read_limited(&p)?)
            }
        }
    }

    /// An exclusive lock (`flock`) on `secrets.lock` while the file is read,
    /// changed and written: two writers at once cannot lose a secret.
    fn lock(&self) -> Result<fs::File, String> {
        self.ensure(&self.root.clone())?;
        let p = self.root.join("secrets.lock");
        let f = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(&p)
            .map_err(|e| format!("{}: {e}", p.display()))?;
        f.lock().map_err(|e| format!("{}: {e}", p.display()))?;
        Ok(f)
    }

    pub fn save_secrets(&self, s: &Secrets) -> Result<(), String> {
        self.ensure(&self.root.clone())?;
        write_private(&self.secrets_path(), &s.to_toml())
    }
}

fn own_uid() -> u32 {
    // the owner of /proc/self is our effective uid
    fs::metadata("/proc/self").map(|m| m.uid()).unwrap_or(u32::MAX)
}

fn read_limited(p: &Path) -> Result<String, String> {
    let mut f = fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let mut s = String::new();
    std::io::Read::by_ref(&mut f)
        .take(axross_wifi_core::profile::MAX_FILE_BYTES as u64 + 1)
        .read_to_string(&mut s)
        .map_err(|e| format!("{}: {e}", p.display()))?;
    if s.len() > axross_wifi_core::profile::MAX_FILE_BYTES {
        return Err(tr("client.too_large", &[("path", arg(p.display()))]).text);
    }
    Ok(s)
}

/// Temporary file (0600) next to the target, then rename.
pub fn write_private(p: &Path, content: &str) -> Result<(), String> {
    let dir = p.parent().ok_or_else(|| tr("client.no_directory", &[]).text)?;
    let tmp = dir.join(format!(".{}.tmp{}", p.file_name().and_then(|f| f.to_str()).unwrap_or("f"), std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.write_all(content.as_bytes()).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    fs::rename(&tmp, p).map_err(|e| format!("{}: {e}", p.display()))
}

/// A random unique local /48 (RFC 4193: fd00::/8 + 40 random bits).
pub fn random_ula() -> Result<V6Net, String> {
    let mut b = [0u8; 5];
    fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).map_err(|e| format!("/dev/urandom: {e}"))?;
    let gid = b.iter().fold(0u64, |a, x| (a << 8) | *x as u64);
    Ok(V6Net::ula(gid))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> Store {
        let p =
            std::env::temp_dir().join(format!("axw-store-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = fs::remove_dir_all(&p);
        Store::at(&p)
    }

    #[test]
    fn save_load_list_secrets() {
        let s = tmp();
        let mut p = Profile::new("lab");
        let path = s.save(&mut p).unwrap();
        assert!(p.ula_prefix.is_some(), "a ULA on first save");
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&s.root).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(s.list(), vec!["lab"]);
        assert_eq!(s.load("lab").unwrap(), p);
        assert!(s.load("../etc").is_err());
        assert!(s.profile_path("Bad Name").is_err());
        s.set_secret("x", "y y y").unwrap();
        assert_eq!(s.secrets().unwrap().get("x"), Some("y y y"));
        assert!(s.remove_secret("x").unwrap() && !s.remove_secret("x").unwrap());
        s.set_secret("x", "y y y").unwrap();
        fs::set_permissions(s.secrets_path(), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(s.secrets().is_err(), "readable by others: refused");
        s.remove("lab").unwrap();
        assert!(s.list().is_empty());
        let _ = fs::remove_dir_all(&s.root);
    }

    #[test]
    fn ula_is_rfc4193() {
        let u = random_ula().unwrap();
        assert_eq!(u.len, 48);
        assert_eq!(u.addr.octets()[0], 0xfd);
    }
}
