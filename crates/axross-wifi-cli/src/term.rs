//! The terminal: questions, and secrets typed without echo.

use std::io::{BufRead, IsTerminal, Write};

pub fn is_tty() -> bool {
    std::io::stdin().is_terminal()
}

/// A yes/no question (no answer, or not a terminal: no).
pub fn ask(q: &str) -> bool {
    if !is_tty() {
        return false;
    }
    eprint!("{q}");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim(), "y" | "Y" | "yes" | "j" | "ja")
}

/// Echo off while a secret is typed (termios, the one place with
/// `unsafe`: two libc calls on stdin's own settings).
#[allow(unsafe_code)]
mod echo {
    pub struct Off(Option<libc::termios>);

    impl Off {
        pub fn new() -> Off {
            // SAFETY: termios is plain data; tcgetattr fills it for fd 0
            // and tcsetattr only reads it.
            unsafe {
                let mut t: libc::termios = std::mem::zeroed();
                if libc::tcgetattr(0, &mut t) != 0 {
                    return Off(None);
                }
                let old = t;
                t.c_lflag &= !libc::ECHO;
                t.c_lflag |= libc::ECHONL;
                if libc::tcsetattr(0, libc::TCSANOW, &t) != 0 {
                    return Off(None);
                }
                Off(Some(old))
            }
        }
    }

    impl Drop for Off {
        fn drop(&mut self) {
            if let Some(t) = self.0 {
                // SAFETY: restores the settings read in new().
                unsafe {
                    libc::tcsetattr(0, libc::TCSANOW, &t);
                }
            }
        }
    }
}

pub fn read_hidden(prompt: &str) -> Result<String, String> {
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    let _guard = echo::Off::new();
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).map_err(|e| e.to_string())?;
    Ok(line.trim_end_matches(['\n', '\r']).to_string())
}
