//! The helper's log ring: the last lines of the programs and of the helper
//! itself, redacted (secrets, client MAC addresses), numbered so that
//! clients can follow it (`Logs(since)`). Every line also goes to stderr,
//! which systemd hands to the journal.

use std::collections::VecDeque;

use axross_wifi_core::redact;

const CAPACITY: usize = 2000;

#[derive(Default)]
pub struct Log {
    lines: VecDeque<(u64, String)>,
    next: u64,
    secrets: Vec<String>,
    pub show_macs: bool,
    pub to_stderr: bool,
}

impl Log {
    pub fn new(to_stderr: bool) -> Log {
        Log { to_stderr, ..Log::default() }
    }

    /// The secret values of the running plan (redacted from every line).
    pub fn set_secrets(&mut self, s: Vec<String>) {
        self.secrets = s;
    }

    pub fn push(&mut self, source: &str, line: &str) {
        let line: String = line.chars().filter(|c| !c.is_control() || *c == '\t').take(1000).collect();
        let clean = redact::log_line(&line, &self.secrets, self.show_macs);
        let text = format!("{source}: {clean}");
        if self.to_stderr {
            eprintln!("{text}");
        }
        self.next += 1;
        self.lines.push_back((self.next, text));
        while self.lines.len() > CAPACITY {
            self.lines.pop_front();
        }
    }

    /// The lines after `since`, and the number to ask for next.
    pub fn since(&self, since: u64) -> (u64, Vec<String>) {
        let v: Vec<String> = self.lines.iter().filter(|(n, _)| *n > since).map(|(_, l)| l.clone()).collect();
        (self.next, v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_and_rings() {
        let mut l = Log::new(false);
        l.set_secrets(vec!["topsecretpass".into()]);
        l.push("hostapd-r1", "wlan: STA 02:00:00:aa:bb:cc topsecretpass\u{1b}[31m");
        let (next, lines) = l.since(0);
        assert_eq!(next, 1);
        assert_eq!(lines[0], "hostapd-r1: wlan: STA 02:00:00:XX:XX:XX <secret>[31m");
        for i in 0..2500 {
            l.push("x", &i.to_string());
        }
        assert_eq!(l.since(0).1.len(), CAPACITY);
        assert_eq!(l.since(2500).1, vec!["x: 2499".to_string()]);
    }
}
