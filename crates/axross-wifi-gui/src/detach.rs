//! Started from a terminal, the window goes to the background: the program
//! starts itself again as a process of its own session (`setsid`: no
//! controlling terminal, no SIGHUP when the terminal closes; stdin from
//! /dev/null, stdout and stderr appended to a log file) and the shell's
//! prompt comes back at once. `--foreground` (`-F`) and `--debug` keep it
//! in the terminal.
//!
//! Only the window detaches. The CLI (`axross-wifi`) and the privileged
//! helper are other programs and never do; `--help`, `--version` and a
//! wrong option end in the parser before this is asked. It stays, too:
//! - when neither stdout nor stderr is a terminal (a desktop entry, a file
//!   manager, a script reading its output);
//! - under systemd (its stdio on the journal, or the service manager its
//!   parent);
//! - without `DISPLAY` or `WAYLAND_DISPLAY` (an SSH login without X
//!   forwarding): the window's error must reach the terminal;
//! - as the detached child itself (marked by the parent; it never goes
//!   again).
//!
//! The start is not lost silently: the parent waits up to two seconds for
//! the child's word over a pipe that its window is up. A child that ends
//! before that (a display it cannot open, say) has what it wrote in this
//! start printed by the parent, which exits 1. A child still starting
//! after two seconds goes on; the parent says where its log is and exits 0.

use std::ffi::OsString;

use axross_wifi_core::t;
use std::path::PathBuf;

/// The child's mark, set by the parent (never by hand).
const CHILD: &str = "AXROSS_WIFI_DETACHED";
/// The number of the pipe's write end the child says "ok" on.
const READY_FD: &str = "AXROSS_WIFI_READY_FD";
/// The tests' pipes taken for a terminal.
const ASSUME_TTY: &str = "AXROSS_WIFI_ASSUME_TTY";
/// How long the parent waits for the child's word.
const WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// What the process is to do after [`spawn`].
pub enum Start {
    /// Run the window here (it could not go to the background).
    Run,
    /// End with this exit code: the window runs in the background (0), or
    /// its start failed and was said (1).
    Exit(i32),
}

/// What this process got from a parent that sent it to the background.
#[derive(Clone, Copy, Debug, Default)]
pub struct Marker {
    /// It is the detached child.
    pub child: bool,
    /// The pipe's write end to say "ok" on once the window is up.
    pub ready_fd: Option<i32>,
}

/// What [`decide`] looks at besides the arguments.
#[derive(Clone, Copy, Debug)]
pub struct Facts {
    pub child: bool,
    pub stdout_tty: bool,
    pub stderr_tty: bool,
    pub display: bool,
    pub systemd: bool,
}

/// Whether a window start with `args` (as parsed already: no `--help`,
/// `--version` or wrong option gets here) goes to the background.
pub fn decide(args: &[String], facts: &Facts) -> bool {
    if !cfg!(unix) || facts.child || facts.systemd || !facts.display {
        return false;
    }
    if args.iter().any(|a| matches!(a.as_str(), "--foreground" | "-F" | "--debug" | "--help" | "-h" | "--version")) {
        return false;
    }
    facts.stdout_tty || facts.stderr_tty
}

/// The child's mark and pipe, taken out of the environment: neither goes on
/// to a program this one starts (an `axross-wifi-manager` started from the
/// window's process detaches as any other). Called first in `main`, while
/// the process has one thread.
#[allow(unsafe_code)]
pub fn take_marker() -> Marker {
    let child = std::env::var_os(CHILD).is_some();
    let ready_fd = std::env::var(READY_FD).ok().and_then(|v| v.parse::<i32>().ok()).filter(|fd| *fd > 2);
    if child || std::env::var_os(READY_FD).is_some() {
        // SAFETY: called at the start of main, before any thread exists:
        // nothing reads the environment at the same time.
        unsafe {
            std::env::remove_var(CHILD);
            std::env::remove_var(READY_FD);
        }
    }
    #[cfg(unix)]
    if let Some(fd) = ready_fd {
        // (closed on exec again: the parent cleared it for this process only)
        // SAFETY: fcntl on a descriptor number; no memory involved.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }
        }
    }
    Marker { child, ready_fd: if child { ready_fd } else { None } }
}

/// The facts of this process.
pub fn facts(marker: &Marker) -> Facts {
    use std::io::IsTerminal;
    let assume = std::env::var_os(ASSUME_TTY).is_some();
    let set = |name: &str| std::env::var_os(name).is_some_and(|v| !v.is_empty());
    Facts {
        child: marker.child,
        stdout_tty: assume || std::io::stdout().is_terminal(),
        stderr_tty: assume || std::io::stderr().is_terminal(),
        display: set("DISPLAY") || set("WAYLAND_DISPLAY"),
        systemd: under_systemd(),
    }
}

/// Started by systemd: stdout or stderr is the journal stream it names
/// (`JOURNAL_STREAM`, device:inode), or the service manager is the parent
/// (a unit with `StandardOutput=tty`).
fn under_systemd() -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Some((dev, ino)) = std::env::var("JOURNAL_STREAM")
            .ok()
            .and_then(|v| v.split_once(':').and_then(|(d, i)| Some((d.parse::<u64>().ok()?, i.parse::<u64>().ok()?))))
        {
            for fd in [1, 2] {
                if let Ok(m) = std::fs::metadata(format!("/proc/self/fd/{fd}"))
                    && m.dev() == dev
                    && m.ino() == ino
                {
                    return true;
                }
            }
        }
        let parent = std::os::unix::process::parent_id();
        if std::fs::read_to_string(format!("/proc/{parent}/comm")).is_ok_and(|c| c.trim() == "systemd") {
            return true;
        }
    }
    false
}

/// Where a detached window writes what it says:
/// `$XDG_STATE_HOME/axross-wifi-manager/detached.log` (else
/// `~/.local/state/...`, else the temporary directory's).
pub fn log_path() -> PathBuf {
    let base = std::env::var_os("XDG_STATE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").filter(|v| !v.is_empty()).map(|h| PathBuf::from(h).join(".local/state")))
        .unwrap_or_else(std::env::temp_dir);
    base.join("axross-wifi-manager").join("detached.log")
}

/// The child: its window is up, the parent may go (once; the pipe closed
/// after).
#[allow(unsafe_code)]
pub fn signal_ready(marker: &Marker) {
    #[cfg(unix)]
    if let Some(fd) = marker.ready_fd {
        use std::io::Write;
        use std::os::fd::FromRawFd;
        // SAFETY: the parent made this descriptor for this process alone
        // (the pipe's write end, kept open across exec) and nothing else
        // here uses its number; it is owned and closed here, once (the
        // caller's marker is a copy taken at the start, and this is called
        // from the window's creation, which runs once).
        let mut pipe = unsafe { std::fs::File::from_raw_fd(fd) };
        let _ = pipe.write_all(b"ok\n");
    }
    #[cfg(not(unix))]
    let _ = marker;
}

/// The parent: start the window again in the background with `args` (as
/// they came, bytes that are no UTF-8 too) and wait for its word (see the
/// module's text).
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn spawn(args: &[OsString]) -> Start {
    use std::io::{Read, Seek};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::os::unix::process::CommandExt;
    let log = log_path();
    if let Some(dir) = log.parent() {
        let _ = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir);
    }
    let Ok(mut out) = std::fs::OpenOptions::new().create(true).append(true).mode(0o600).open(&log) else {
        eprintln!("axross-wifi-manager: {}", t!("detach.no_log", path = log.display().to_string()));
        return Start::Run;
    };
    // (what this start writes begins here: only that is shown on a failure)
    let from = out.seek(std::io::SeekFrom::End(0)).unwrap_or(0);
    let Ok(err) = out.try_clone() else {
        return Start::Run;
    };
    let Ok((mut reader, writer)) = std::io::pipe() else {
        return Start::Run;
    };
    let Ok(exe) = std::env::current_exe() else {
        return Start::Run;
    };
    let fd = writer.as_raw_fd();
    let mut command = std::process::Command::new(exe);
    command
        .args(args)
        .env(CHILD, "1")
        .env(READY_FD, fd.to_string())
        .stdin(std::process::Stdio::null())
        .stdout(out)
        .stderr(err);
    // SAFETY: between fork and exec only async-signal-safe calls: setsid
    // (a session of its own: no controlling terminal, no SIGHUP from it)
    // and fcntl (the pipe's write end kept open across exec).
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn();
    // (this process's copy of the write end closed: the reader sees the
    // end when the child closes its own, or ends)
    drop(writer);
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            eprintln!("axross-wifi-manager: {}", t!("detach.no_background", detail = e.to_string()));
            return Start::Run;
        }
    };
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut said = String::new();
        let _ = reader.read_to_string(&mut said);
        let _ = tx.send(said);
    });
    match rx.recv_timeout(WAIT) {
        Ok(said) if said.starts_with("ok") => Start::Exit(0),
        Ok(_) => {
            // (it ended without its window: why, from its log)
            let _ = child.wait();
            let mut text = String::new();
            if let Ok(mut f) = std::fs::File::open(&log) {
                let _ = f.seek(std::io::SeekFrom::Start(from));
                let _ = f.read_to_string(&mut text);
            }
            let tail: Vec<&str> = text.lines().rev().take(12).collect();
            eprintln!("axross-wifi-manager: {}", t!("detach.failed"));
            for line in tail.into_iter().rev() {
                eprintln!("  {line}");
            }
            eprintln!("({})", t!("detach.log_hint", path = log.display().to_string()));
            Start::Exit(1)
        }
        Err(_) => {
            eprintln!("axross-wifi-manager: {}", t!("detach.starting", path = log.display().to_string()));
            Start::Exit(0)
        }
    }
}

#[cfg(not(unix))]
pub fn spawn(_args: &[OsString]) -> Start {
    Start::Run
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    const TERMINAL: Facts = Facts { child: false, stdout_tty: true, stderr_tty: true, display: true, systemd: false };

    #[test]
    fn from_a_terminal_the_window_goes() {
        assert!(decide(&args(&[]), &TERMINAL));
        assert!(decide(&args(&["--demo"]), &TERMINAL));
        assert!(decide(&args(&["--replay", "f.json"]), &TERMINAL));
        // (one of the two a terminal is enough: `axross-wifi-manager > out`)
        assert!(decide(&args(&[]), &Facts { stdout_tty: false, ..TERMINAL }));
        assert!(decide(&args(&[]), &Facts { stderr_tty: false, ..TERMINAL }));
    }

    #[test]
    fn foreground_and_debug_stay() {
        for flag in ["--foreground", "-F", "--debug"] {
            assert!(!decide(&args(&[flag]), &TERMINAL), "{flag}");
            assert!(!decide(&args(&["--demo", flag]), &TERMINAL), "{flag}");
        }
        // (any argument that reads like one: a recording named `-F` stays
        // too - the safe side)
        assert!(!decide(&args(&["--replay", "-F"]), &TERMINAL));
    }

    #[test]
    fn help_and_version_stay() {
        for flag in ["--help", "-h", "--version"] {
            assert!(!decide(&args(&[flag]), &TERMINAL), "{flag}");
        }
    }

    #[test]
    fn no_terminal_stays() {
        assert!(!decide(&args(&[]), &Facts { stdout_tty: false, stderr_tty: false, ..TERMINAL }));
    }

    #[test]
    fn the_child_never_goes_again() {
        assert!(!decide(&args(&[]), &Facts { child: true, ..TERMINAL }));
    }

    #[test]
    fn systemd_stays() {
        assert!(!decide(&args(&[]), &Facts { systemd: true, ..TERMINAL }));
    }

    #[test]
    fn no_display_stays() {
        assert!(!decide(&args(&[]), &Facts { display: false, ..TERMINAL }));
    }

    #[test]
    fn the_log_is_in_the_state_folder() {
        let p = log_path();
        assert!(p.ends_with("axross-wifi-manager/detached.log"), "{}", p.display());
    }
}
