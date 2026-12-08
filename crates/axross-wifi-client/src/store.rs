//! Profiles on disk (docs/DESIGN.md § 7.1,
//! `$XDG_CONFIG_HOME/axross-wifi/profiles/NAME.toml`, the folder 0700, the
//! files 0600, written atomically) and secrets: in the desktop's keyring
//! (Secret Service) when there is one, else in
//! `$XDG_CONFIG_HOME/axross-wifi/secrets.toml` (0600). `AXW_SECRETS=file`
//! or `=keyring` chooses explicitly.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use axross_wifi_core::net::V6Net;
use axross_wifi_core::profile::{Profile, Secrets, valid_profile_name};

#[derive(Clone)]
pub struct Store {
    pub root: PathBuf,
    keyring: Option<crate::keyring::Keyring>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Store({}, keyring: {})", self.root.display(), self.keyring.is_some())
    }
}

impl Store {
    /// The user's store (`$XDG_CONFIG_HOME`, else `~/.config`).
    pub fn user() -> Result<Store, String> {
        let base = match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            Some(x) => PathBuf::from(x),
            None => PathBuf::from(std::env::var_os("HOME").ok_or("no HOME")?).join(".config"),
        };
        let keyring = match std::env::var("AXW_SECRETS").as_deref() {
            Ok("file") => None,
            Ok("keyring") => Some(
                crate::keyring::Keyring::open().ok_or("AXW_SECRETS=keyring, but no keyring runs on the session bus")?,
            ),
            _ => crate::keyring::Keyring::open(),
        };
        Ok(Store { root: base.join("axross-wifi"), keyring })
    }

    /// A store in a folder, secrets in its file only (tests, scripts).
    pub fn at(root: &Path) -> Store {
        Store { root: root.to_path_buf(), keyring: None }
    }

    /// Where new secrets go.
    pub fn secrets_where(&self) -> String {
        match &self.keyring {
            Some(_) => "the desktop's keyring".into(),
            None => self.secrets_path().display().to_string(),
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
            return Err(format!("{name:?} is not a profile name (lower-case letters, digits, '-')"));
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
            return Err(format!("{} holds the profile {:?}", p.display(), prof.name));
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

    pub fn secrets_path(&self) -> PathBuf {
        self.root.join("secrets.toml")
    }

    /// Every secret: the file's, and over them the keyring's.
    pub fn secrets(&self) -> Result<Secrets, String> {
        let mut s = self.file_secrets()?;
        if let Some(k) = &self.keyring {
            for (n, v) in k.all()? {
                s.0.insert(n, v);
            }
        }
        Ok(s)
    }

    /// Store one secret (in the keyring when there is one).
    pub fn set_secret(&self, name: &str, value: &str) -> Result<(), String> {
        match &self.keyring {
            Some(k) => k.set(name, value),
            None => {
                let mut s = self.file_secrets()?;
                s.0.insert(name.to_string(), value.to_string());
                self.save_secrets(&s)
            }
        }
    }

    /// Remove one secret from wherever it is; false when there was none.
    pub fn remove_secret(&self, name: &str) -> Result<bool, String> {
        let mut found = false;
        if let Some(k) = &self.keyring {
            found |= k.remove(name)?;
        }
        let p = self.secrets_path();
        if p.exists() {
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
                    return Err(format!("{} is readable by others: chmod 600 it", p.display()));
                }
                Secrets::from_toml(&read_limited(&p)?)
            }
        }
    }

    pub fn save_secrets(&self, s: &Secrets) -> Result<(), String> {
        self.ensure(&self.root.clone())?;
        write_private(&self.secrets_path(), &s.to_toml())
    }
}

fn read_limited(p: &Path) -> Result<String, String> {
    let mut f = fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let mut s = String::new();
    std::io::Read::by_ref(&mut f)
        .take(axross_wifi_core::profile::MAX_FILE_BYTES as u64 + 1)
        .read_to_string(&mut s)
        .map_err(|e| format!("{}: {e}", p.display()))?;
    if s.len() > axross_wifi_core::profile::MAX_FILE_BYTES {
        return Err(format!("{}: too large", p.display()));
    }
    Ok(s)
}

/// Temporary file (0600) next to the target, then rename.
pub fn write_private(p: &Path, content: &str) -> Result<(), String> {
    let dir = p.parent().ok_or("no directory")?;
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
