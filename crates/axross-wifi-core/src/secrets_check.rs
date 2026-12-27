//! The rules every secret must follow before it goes into a generated file
//! (docs/DESIGN.md § 3.3). The messages name the secret, never its value.

use crate::profile::{EapMethod, Network, Role, SecMode, Secrets};
use crate::text::{arg, tr};

fn printable(s: &str) -> bool {
    s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// WPA2 passphrase: 8-63 printable ASCII (IEEE 802.11-2020 J.4.1).
pub fn passphrase(s: &str) -> Result<(), String> {
    if !(8..=63).contains(&s.len()) || !printable(s) {
        return Err(tr("sec.rule.passphrase", &[]).text);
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
        return Err(tr("sec.rule.sae", &[]).text);
    }
    if s.contains('|') {
        debug_assert!(SAE_MARKERS.iter().all(|m| m.starts_with('|')));
        return Err(tr("sec.rule.sae_bar", &[]).text);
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
    Err(tr("sec.rule.wep", &[]).text)
}

/// A RADIUS shared secret or a key password: 8-128 printable ASCII (hostapd
/// reads these raw to the end of the line). Every secret has at least 5
/// characters, so that the log redactor (which leaves strings shorter than
/// 4 alone) never misses one.
pub fn line_secret(s: &str) -> Result<(), String> {
    if !(8..=128).contains(&s.len()) || !printable(s) {
        return Err(tr("sec.rule.sae", &[]).text);
    }
    Ok(())
}

/// A key's password: 4-128 printable ASCII.
pub fn key_password(s: &str) -> Result<(), String> {
    if !(4..=128).contains(&s.len()) || !printable(s) {
        return Err(tr("sec.rule.key_password", &[]).text);
    }
    Ok(())
}

/// An EAP password (written as hex): 8-128 bytes, no NUL.
pub fn eap_password(s: &str) -> Result<(), String> {
    if !(8..=128).contains(&s.len()) || s.contains('\0') {
        return Err(tr("sec.rule.eap_password", &[]).text);
    }
    Ok(())
}

/// An EAP identity: 1-128 printable ASCII without '"' (the EAP user file
/// quotes it and knows no escapes).
pub fn eap_identity(s: &str) -> Result<(), String> {
    if !(1..=128).contains(&s.len()) || !printable(s) || s.contains('"') {
        return Err(tr("sec.rule.eap_identity", &[]).text);
    }
    Ok(())
}

/// A PEM text (certificate or key): at most 64 KiB, a PEM header, no NUL.
pub fn pem(s: &str) -> Result<(), String> {
    if s.len() > 64 * 1024 || !s.contains("-----BEGIN ") || s.contains('\0') {
        return Err(tr("sec.rule.pem", &[]).text);
    }
    Ok(())
}

fn need<'a>(secrets: &'a Secrets, name: &Option<String>, what: &str, out: &mut Vec<String>) -> Option<&'a str> {
    match name {
        None => {
            out.push(tr("sec.no_name", &[("what", arg(what))]).text);
            None
        }
        Some(n) => match secrets.get(n) {
            None => {
                out.push(
                    tr("sec.not_set", &[("what", arg(what)), ("name", arg(format!("{n:?}"))), ("bare", arg(n))]).text,
                );
                None
            }
            Some(v) => Some(v),
        },
    }
}

fn rule(out: &mut Vec<String>, what: &str, name: &Option<String>, r: Result<(), String>) {
    if let Err(e) = r {
        out.push(
            tr(
                "sec.rule",
                &[("what", arg(what)), ("name", arg(format!("{:?}", name.as_deref().unwrap_or("")))), ("rule", arg(e))],
            )
            .text,
        );
    }
}

/// Every problem with the secrets one network needs.
pub fn check_network(n: &Network, secrets: &Secrets) -> Vec<String> {
    let mut out = Vec::new();
    let s = &n.security;
    match s.mode {
        SecMode::Wpa2 => {
            if let Some(v) = need(secrets, &s.secret, &tr("sec.what.passphrase", &[]).text, &mut out) {
                rule(&mut out, &tr("sec.what.passphrase", &[]).text, &s.secret, passphrase(v));
            }
        }
        SecMode::Wpa3 => {
            if let Some(v) = need(secrets, &s.secret, &tr("sec.what.sae", &[]).text, &mut out) {
                rule(&mut out, &tr("sec.what.sae", &[]).text, &s.secret, sae_password(v));
            }
        }
        SecMode::Wpa2Wpa3 => {
            if let Some(v) = need(secrets, &s.secret, &tr("sec.what.passphrase", &[]).text, &mut out) {
                rule(
                    &mut out,
                    &tr("sec.what.passphrase", &[]).text,
                    &s.secret,
                    passphrase(v).and_then(|_| sae_password(v)),
                );
            }
        }
        SecMode::Wep => {
            if let Some(v) = need(secrets, &s.secret, &tr("sec.what.wep", &[]).text, &mut out) {
                rule(&mut out, &tr("sec.what.wep", &[]).text, &s.secret, wep_key(v).map(|_| ()));
            }
        }
        SecMode::Wpa2Enterprise | SecMode::Wpa3Enterprise => {
            if n.role == Role::Ap
                && let Some(e) = &s.eap_server
            {
                if let Some(r) = &e.radius {
                    let name = Some(r.secret.clone());
                    if let Some(v) = need(secrets, &name, &tr("sec.what.radius", &[]).text, &mut out) {
                        rule(&mut out, &tr("sec.what.radius", &[]).text, &name, line_secret(v));
                    }
                } else {
                    for (name, what) in [
                        (&e.ca_cert, tr("sec.what.ca_cert", &[]).text),
                        (&e.server_cert, tr("sec.what.server_cert", &[]).text),
                        (&e.private_key, tr("sec.what.server_key", &[]).text),
                    ] {
                        if name.is_some()
                            && let Some(v) = need(secrets, name, &what, &mut out)
                        {
                            rule(&mut out, &what, name, pem(v));
                        }
                    }
                    if e.private_key_password.is_some()
                        && let Some(v) =
                            need(secrets, &e.private_key_password, &tr("sec.what.key_password", &[]).text, &mut out)
                    {
                        rule(
                            &mut out,
                            &tr("sec.what.key_password", &[]).text,
                            &e.private_key_password,
                            key_password(v),
                        );
                    }
                    for u in &e.users {
                        if let Err(err) = eap_identity(&u.identity) {
                            out.push(tr("sec.eap_user_identity", &[("rule", arg(err))]).text);
                        }
                        if u.method != EapMethod::Tls {
                            let what = tr("sec.what.eap_user_password", &[("identity", arg(&u.identity))]).text;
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
                    out.push(tr("sec.eap_identity", &[("rule", arg(err))]).text);
                }
                let ca = Some(e.ca_cert.clone());
                if let Some(v) = need(secrets, &ca, &tr("sec.what.ca_cert", &[]).text, &mut out) {
                    rule(&mut out, &tr("sec.what.ca_cert", &[]).text, &ca, pem(v));
                }
                if e.method == EapMethod::Tls {
                    for (name, what) in [
                        (&e.client_cert, tr("sec.what.client_cert", &[]).text),
                        (&e.private_key, tr("sec.what.client_key", &[]).text),
                    ] {
                        if let Some(v) = need(secrets, name, &what, &mut out) {
                            rule(&mut out, &what, name, pem(v));
                        }
                    }
                } else if let Some(v) = need(secrets, &e.secret, &tr("sec.what.eap_password", &[]).text, &mut out) {
                    rule(&mut out, &tr("sec.what.eap_password", &[]).text, &e.secret, eap_password(v));
                }
                if e.private_key_password.is_some()
                    && let Some(v) =
                        need(secrets, &e.private_key_password, &tr("sec.what.key_password", &[]).text, &mut out)
                {
                    rule(&mut out, &tr("sec.what.key_password", &[]).text, &e.private_key_password, key_password(v));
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
