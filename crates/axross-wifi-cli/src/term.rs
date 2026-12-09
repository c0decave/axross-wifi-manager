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
/// `unsafe`: libc calls on stdin's own settings). Ctrl-C while echo is off
/// puts it back before the program ends.
#[allow(unsafe_code)]
mod echo {
    use std::sync::atomic::{AtomicBool, Ordering};

    static SAVED_SET: AtomicBool = AtomicBool::new(false);
    static mut SAVED: Option<libc::termios> = None;

    extern "C" fn on_interrupt(_: libc::c_int) {
        // SAFETY: tcsetattr and _exit are async-signal-safe; SAVED is
        // written before the handler is installed and not changed while it
        // is.
        unsafe {
            if SAVED_SET.load(Ordering::SeqCst)
                && let Some(t) = *std::ptr::addr_of!(SAVED)
            {
                libc::tcsetattr(0, libc::TCSANOW, &t);
            }
            libc::_exit(130);
        }
    }

    pub struct Off(Option<libc::termios>);

    impl Off {
        pub fn new() -> Off {
            // SAFETY: termios is plain data; tcgetattr fills it for fd 0,
            // tcsetattr only reads it; the handler is installed after SAVED
            // is written.
            unsafe {
                let mut t: libc::termios = std::mem::zeroed();
                if libc::tcgetattr(0, &mut t) != 0 {
                    return Off(None);
                }
                let old = t;
                *std::ptr::addr_of_mut!(SAVED) = Some(old);
                SAVED_SET.store(true, Ordering::SeqCst);
                libc::signal(libc::SIGINT, on_interrupt as *const () as libc::sighandler_t);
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
            // SAFETY: restores the settings read in new(), then the default
            // handler.
            unsafe {
                if let Some(t) = self.0 {
                    libc::tcsetattr(0, libc::TCSANOW, &t);
                }
                SAVED_SET.store(false, Ordering::SeqCst);
                libc::signal(libc::SIGINT, libc::SIG_DFL);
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

/// No core dumps of this process: a crash while a secret is in memory must
/// not leave it in systemd-coredump's store (`PR_SET_DUMPABLE` 0; also
/// keeps other processes of the user from ptrace-reading it).
#[allow(unsafe_code)]
pub fn no_core_dumps() {
    // SAFETY: prctl(2) with an integer option and value; no memory involved.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}
