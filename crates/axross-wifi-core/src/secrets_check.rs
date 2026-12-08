//! The rules every secret must follow before it goes into a generated file
//! (docs/DESIGN.md § 3.3). The messages name the secret, never its value.

use crate::profile::{EapMethod, Network, Role, SecMode, Secrets};

fn printable(s: &str) -> bool {
    s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// WPA2 passphrase: 8-63 printable ASCII (IEEE 802.11-2020 J.4.1).
pub fn passphrase(s: &str) -> Result<(), String> {
    if !(8..=63).contains(&s.len()) || !printable(s) {
        return Err("8 to 63 printable ASCII characters".into());
    }
    Ok(())
}

/// The markers hostapd splits `sae_password` at (hostapd/config_file.c,
/// `parse_sae_password`).
const SAE_MARKERS: [&str; 4] = ["|mac=", "|vlanid=", "|pk=", "|id="];

/// SAE password: 8-128 printable ASCII without '|' (hostapd takes the
/// value raw and splits it at `|mac=`, `|vlanid=`, `|pk=`, `|id=`).
pub fn sae_password(s: &str) -> Result<(), String> {
    if !(8..=128).contains(&s.len()) || !printable(s) {
        return Err("8 to 128 printable ASCII characters".into());
    }
    if s.contains('|') {
        debug_assert!(SAE_MARKERS.iter().all(|m| m.starts_with('|')));
        return Err("no '|' (hostapd reads it as the start of an option)".into());
    }
    Ok(())
}

/// A WEP key: 5 or 13 ASCII characters, or 10 or 26 hex digits.
pub fn wep_key(s: &str) -> Result<Vec<u8>, String> {
    if (s.len() == 10 || s.len() == 26) && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok((0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or(0)).collect());
    }
    if (s.len() == 5 || s.len() == 13) && printable(s) {
        return Ok(s.as_bytes().to_vec());
    }
    Err("5 or 13 characters, or 10 or 26 hex digits".into())
}

/// A RADIUS shared secret or a key password: 8-128 printable ASCII (hostapd
/// reads these raw to the end of the line). Every secret has at least 5
/// characters, so that the log redactor (which leaves strings shorter than
/// 4 alone) never misses one.
pub fn line_secret(s: &str) -> Result<(), String> {
    if !(8..=128).contains(&s.len()) || !printable(s) {
        return Err("8 to 128 printable ASCII characters".into());
    }
    Ok(())
}

/// A key's password: 4-128 printable ASCII.
pub fn key_password(s: &str) -> Result<(), String> {
    if !(4..=128).contains(&s.len()) || !printable(s) {
        return Err("4 to 128 printable ASCII characters".into());
    }
    Ok(())
}

/// An EAP password (written as hex): 8-128 bytes, no NUL.
pub fn eap_password(s: &str) -> Result<(), String> {
    if !(8..=128).contains(&s.len()) || s.contains('\0') {
        return Err("8 to 128 characters".into());
    }
    Ok(())
}

/// An EAP identity: 1-128 printable ASCII without '"' (the EAP user file
/// quotes it and knows no escapes).
pub fn eap_identity(s: &str) -> Result<(), String> {
    if !(1..=128).contains(&s.len()) || !printable(s) || s.contains('"') {
        return Err("1 to 128 printable ASCII characters without '\"'".into());
    }
    Ok(())
}

/// A PEM text (certificate or key): at most 64 KiB, a PEM header, no NUL.
pub fn pem(s: &str) -> Result<(), String> {
    if s.len() > 64 * 1024 || !s.contains("-----BEGIN ") || s.contains('\0') {
        return Err("a PEM text (-----BEGIN ...) of at most 64 KiB".into());
    }
    Ok(())
}

fn need<'a>(secrets: &'a Secrets, name: &Option<String>, what: &str, out: &mut Vec<String>) -> Option<&'a str> {
    match name {
        None => {
            out.push(format!("{what}: no secret named"));
            None
        }
        Some(n) => match secrets.get(n) {
            None => {
                out.push(format!("{what}: the secret {n:?} is not set (axross-wifi secret set {n})"));
                None
            }
            Some(v) => Some(v),
        },
    }
}

fn rule(out: &mut Vec<String>, what: &str, name: &Option<String>, r: Result<(), String>) {
    if let Err(e) = r {
        out.push(format!("{what} (secret {:?}): {e}", name.as_deref().unwrap_or("")));
    }
}

/// Every problem with the secrets one network needs.
pub fn check_network(n: &Network, secrets: &Secrets) -> Vec<String> {
    let mut out = Vec::new();
    let s = &n.security;
    match s.mode {
        SecMode::Wpa2 => {
            if let Some(v) = need(secrets, &s.secret, "the passphrase", &mut out) {
                rule(&mut out, "the passphrase", &s.secret, passphrase(v));
            }
        }
        SecMode::Wpa3 => {
            if let Some(v) = need(secrets, &s.secret, "the SAE password", &mut out) {
                rule(&mut out, "the SAE password", &s.secret, sae_password(v));
            }
        }
        SecMode::Wpa2Wpa3 => {
            if let Some(v) = need(secrets, &s.secret, "the passphrase", &mut out) {
                rule(&mut out, "the passphrase", &s.secret, passphrase(v).and_then(|_| sae_password(v)));
            }
        }
        SecMode::Wep => {
            if let Some(v) = need(secrets, &s.secret, "the WEP key", &mut out) {
                rule(&mut out, "the WEP key", &s.secret, wep_key(v).map(|_| ()));
            }
        }
        SecMode::Wpa2Enterprise | SecMode::Wpa3Enterprise => {
            if n.role == Role::Ap
                && let Some(e) = &s.eap_server
            {
                if let Some(r) = &e.radius {
                    let name = Some(r.secret.clone());
                    if let Some(v) = need(secrets, &name, "the RADIUS secret", &mut out) {
                        rule(&mut out, "the RADIUS secret", &name, line_secret(v));
                    }
                } else {
                    for (name, what) in [
                        (&e.ca_cert, "the CA certificate"),
                        (&e.server_cert, "the server certificate"),
                        (&e.private_key, "the server key"),
                    ] {
                        if name.is_some()
                            && let Some(v) = need(secrets, name, what, &mut out)
                        {
                            rule(&mut out, what, name, pem(v));
                        }
                    }
                    if e.private_key_password.is_some()
                        && let Some(v) = need(secrets, &e.private_key_password, "the key password", &mut out)
                    {
                        rule(&mut out, "the key password", &e.private_key_password, key_password(v));
                    }
                    for u in &e.users {
                        if let Err(err) = eap_identity(&u.identity) {
                            out.push(format!("EAP user identity: {err}"));
                        }
                        if u.method != EapMethod::Tls {
                            let what = format!("the password of EAP user {}", u.identity);
                            if let Some(v) = need(secrets, &u.secret, &what, &mut out) {
                                rule(&mut out, &what, &u.secret, eap_password(v));
                            }
                        }
                    }
                }
            }
            if n.role == Role::Station
                && let Some(e) = &s.eap
            {
                if let Err(err) = eap_identity(&e.identity) {
                    out.push(format!("EAP identity: {err}"));
                }
                let ca = Some(e.ca_cert.clone());
                if let Some(v) = need(secrets, &ca, "the CA certificate", &mut out) {
                    rule(&mut out, "the CA certificate", &ca, pem(v));
                }
                if e.method == EapMethod::Tls {
                    for (name, what) in [(&e.client_cert, "the client certificate"), (&e.private_key, "the client key")]
                    {
                        if let Some(v) = need(secrets, name, what, &mut out) {
                            rule(&mut out, what, name, pem(v));
                        }
                    }
                } else if let Some(v) = need(secrets, &e.secret, "the EAP password", &mut out) {
                    rule(&mut out, "the EAP password", &e.secret, eap_password(v));
                }
                if e.private_key_password.is_some()
                    && let Some(v) = need(secrets, &e.private_key_password, "the key password", &mut out)
                {
                    rule(&mut out, "the key password", &e.private_key_password, key_password(v));
                }
            }
        }
        SecMode::Open | SecMode::Owe | SecMode::OweTransition => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules() {
        assert!(passphrase("12345678").is_ok());
        assert!(passphrase("1234567").is_err());
        assert!(passphrase(&"x".repeat(64)).is_err());
        assert!(passphrase("tab\there!").is_err());
        assert!(passphrase("new\nline!").is_err());
        assert!(passphrase("umlaut-ä-pass").is_err());
        assert!(sae_password("a long sae password").is_ok());
        assert!(sae_password("pass|id=attacker").is_err());
        assert!(sae_password("pass|word").is_err());
        assert_eq!(wep_key("abcde").unwrap(), b"abcde");
        assert_eq!(wep_key("0102030405").unwrap(), vec![1, 2, 3, 4, 5]);
        assert!(wep_key("abcdef").is_err());
        assert!(line_secret("radius secret").is_ok());
        assert!(line_secret("short").is_err());
        assert!(eap_password("Zq9").is_err(), "the redactor would miss it");
        assert!(key_password("abcd").is_ok() && key_password("abc").is_err());
        assert!(line_secret("x\ny").is_err());
        assert!(eap_identity("alice@example.org").is_ok());
        assert!(eap_identity("a\"b").is_err());
        assert!(pem("-----BEGIN CERTIFICATE-----\n...").is_ok());
        assert!(pem("not a pem").is_err());
        assert!(eap_password("anything goes \" # | =").is_ok());
    }
}
