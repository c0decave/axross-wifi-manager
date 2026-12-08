//! Keeping secrets out of logs and previews (docs/DESIGN.md § 8.2).

/// Keys whose values are never shown (lines of hostapd's and
/// wpa_supplicant's own output and of our generated files).
const SECRET_KEYS: [&str; 10] = [
    "wpa_passphrase",
    "wpa_psk",
    "psk",
    "sae_password",
    "password",
    "private_key_passwd",
    "auth_server_shared_secret",
    "acct_server_shared_secret",
    "wep_key",
    "passphrase",
];

fn hex(s: &str) -> String {
    s.bytes().map(|b| format!("{b:02x}")).collect()
}

/// `text` with every secret value (as text, as hex, as the derived WPA PSK
/// is handled by the caller passing it) replaced by `<secret>`, and every
/// line `KEY=VALUE` with a secret key cut after the `=`.
pub fn redact(text: &str, secrets: &[String]) -> String {
    // secrets that span lines (keys, certificates) first, on the whole text
    let mut whole = text.to_string();
    for s in secrets.iter().filter(|s| s.trim().contains('\n')) {
        whole = whole.replace(s.as_str(), "<secret>\n");
        let trimmed = s.trim();
        if whole.contains(trimmed) {
            whole = whole.replace(trimmed, "<secret>");
        }
    }
    let text = whole.as_str();
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_start();
        let key = trimmed.split(['=', ' ', '\t']).next().unwrap_or("");
        let is_secret_key = SECRET_KEYS.iter().any(|k| key == *k || (k.ends_with("key") && key.starts_with(k)));
        if is_secret_key && trimmed.contains('=') {
            let indent = &line[..line.len() - trimmed.len()];
            out.push_str(indent);
            out.push_str(key);
            out.push_str("=<secret>");
            if line.ends_with('\n') {
                out.push('\n');
            }
            continue;
        }
        let mut l = line.to_string();
        let mut sorted: Vec<&String> = secrets.iter().filter(|s| s.len() >= 4).collect();
        // longest first, so that a secret containing another is replaced whole
        sorted.sort_by_key(|s| std::cmp::Reverse(s.len()));
        for s in sorted {
            if l.contains(s.as_str()) {
                l = l.replace(s.as_str(), "<secret>");
            }
            let h = hex(s);
            if l.contains(&h) {
                l = l.replace(&h, "<secret>");
            }
        }
        out.push_str(&l);
    }
    out
}

/// A log line from a program: redacted, and client MAC addresses masked to
/// their vendor part unless `show_macs`.
pub fn log_line(line: &str, secrets: &[String], show_macs: bool) -> String {
    let l = redact(line, secrets);
    if show_macs { l } else { mask_macs(&l) }
}

/// Every `aa:bb:cc:dd:ee:ff` in a text becomes `aa:bb:cc:XX:XX:XX`.
pub fn mask_macs(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if i + 17 <= b.len()
            && is_mac(&b[i..i + 17])
            && (i == 0 || !b[i - 1].is_ascii_hexdigit())
            && (i + 17 == b.len() || !b[i + 17].is_ascii_hexdigit())
        {
            out.push_str(&s[i..i + 9]);
            out.push_str("XX:XX:XX");
            i += 17;
        } else {
            let ch = s[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_mac(b: &[u8]) -> bool {
    (0..17).all(|i| if i % 3 == 2 { b[i] == b':' } else { b[i].is_ascii_hexdigit() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_values_and_hex() {
        let s = vec!["hunter2hunter2".to_string()];
        let t = "ssid2=4142\nwpa_psk=0011\nsae_password=hunter2hunter2\nfoo hunter2hunter2 bar\nx=68756e746572326875\n  password=abc\n";
        let r = redact(t, &s);
        assert!(!r.contains("hunter2"));
        assert!(!r.contains(&hex("hunter2hunter2")));
        assert!(r.contains("ssid2=4142"));
        assert!(r.contains("wpa_psk=<secret>"));
        assert!(r.contains("  password=<secret>"));
        assert!(r.contains("wep_key0=<secret>") || !t.contains("wep_key0"));
        assert_eq!(redact("wep_key0=abcde\n", &[]), "wep_key0=<secret>\n");
    }

    #[test]
    fn multi_line_secrets() {
        // (the PEM label is put together, so that no file holds a key header)
        let label = ["PRIVATE", "KEY"].join(" ");
        let key = format!("-----BEGIN {label}-----\nMIIabc\n-----END {label}-----\n");
        let r = redact(&format!("before\n{key}after\n"), std::slice::from_ref(&key));
        assert!(!r.contains(&label) && !r.contains("MIIabc"), "{r}");
        assert!(r.contains("before") && r.contains("after"));
    }

    #[test]
    fn macs() {
        assert_eq!(
            log_line("AP-STA-CONNECTED 02:00:00:aa:bb:cc auth", &[], false),
            "AP-STA-CONNECTED 02:00:00:XX:XX:XX auth"
        );
        assert_eq!(log_line("x 02:00:00:aa:bb:cc", &[], true), "x 02:00:00:aa:bb:cc");
        assert_eq!(mask_macs("ü 0a:0b:0c:0d:0e:0f ü"), "ü 0a:0b:0c:XX:XX:XX ü");
        assert_eq!(mask_macs("1a:0b:0c:0d:0e:0f0"), "1a:0b:0c:0d:0e:0f0");
    }
}
