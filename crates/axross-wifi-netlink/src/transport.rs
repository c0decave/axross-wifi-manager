//! Sending a request and collecting its replies: the real netlink socket,
//! a recorder (writes what the kernel said, for fixtures from real cards) and
//! a replay (the tests, `caps --replay`).

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::msg::{self, NLM_F_DUMP_INTR, NLMSG_DONE, NLMSG_ERROR, NLMSG_HDRLEN, NLMSG_NOOP, RawMsg};

/// A request goes out, its replies come back (up to `NLMSG_DONE` for a
/// dump, or the `NLMSG_ERROR` that acknowledges or refuses it).
pub trait Transport {
    /// `req` is a complete message; the transport sets its sequence number.
    /// A kernel error is returned as [`Error::Kernel`].
    fn exchange(&mut self, req: &[u8]) -> Result<Vec<RawMsg>, Error>;
}

/// Netlink protocols used here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Route,
    Generic,
}

impl Protocol {
    fn number(self) -> libc::c_int {
        match self {
            Protocol::Route => libc::NETLINK_ROUTE,
            Protocol::Generic => libc::NETLINK_GENERIC,
        }
    }
}

const SOL_NETLINK: libc::c_int = 270;
const NETLINK_CAP_ACK: libc::c_int = 10;
const NETLINK_EXT_ACK: libc::c_int = 11;

/// A netlink socket with a time budget per exchange: a kernel (or a fake)
/// that never answers ends in [`Error::Timeout`], never in a hang.
pub struct Socket {
    fd: OwnedFd,
    seq: u32,
    budget: Duration,
    proto: Protocol,
    /// An exchange ended before its end (a timeout, garbage): the kernel
    /// may still hold a dump for this socket, which would refuse the next
    /// one with EBUSY. Such a socket is replaced before the next exchange.
    poisoned: bool,
}

impl Socket {
    pub fn open(proto: Protocol) -> Result<Socket, Error> {
        Socket::open_with_groups(proto, 0)
    }

    /// A socket that also receives the kernel's notifications of these
    /// multicast groups (e.g. `RTMGRP_LINK` = 1: links appearing).
    pub fn open_events(proto: Protocol, groups: u32) -> Result<Socket, Error> {
        Socket::open_with_groups(proto, groups)
    }

    /// The next notification datagram's messages (`Error::Timeout` after
    /// `wait`).
    pub fn next_events(&self, wait: Duration) -> Result<Vec<RawMsg>, Error> {
        self.set_timeout(wait)?;
        let buf = self.recv()?;
        if buf.is_empty() {
            return Ok(Vec::new());
        }
        crate::msg::parse(&buf)
    }

    fn open_with_groups(proto: Protocol, groups: u32) -> Result<Socket, Error> {
        // SAFETY: plain socket(2); the result is checked before use.
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, proto.number()) };
        if fd < 0 {
            return Err(Error::io("netlink socket"));
        }
        // SAFETY: fd is a fresh, owned descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: sockaddr_nl zeroed is a valid value; family set below.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_groups = groups;
        // SAFETY: addr is a valid sockaddr_nl of the given size.
        let r = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if r < 0 {
            return Err(Error::io("netlink bind"));
        }
        // Extended acks (the kernel's reason in words) and capped acks; both
        // optional, older kernels refuse them silently.
        for opt in [NETLINK_EXT_ACK, NETLINK_CAP_ACK] {
            let one: libc::c_int = 1;
            // SAFETY: setsockopt with a valid int option value.
            unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    SOL_NETLINK,
                    opt,
                    &one as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
        let seed =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(1);
        Ok(Socket { fd, seq: seed | 1, budget: Duration::from_secs(5), proto, poisoned: false })
    }

    /// The time budget of one exchange (default 5 s).
    pub fn set_budget(&mut self, d: Duration) {
        self.budget = d;
    }

    fn set_timeout(&self, d: Duration) -> Result<(), Error> {
        let d = d.max(Duration::from_millis(1));
        let tv = libc::timeval { tv_sec: d.as_secs() as libc::time_t, tv_usec: d.subsec_micros() as libc::suseconds_t };
        // SAFETY: setsockopt with a valid timeval.
        let r = unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if r < 0 { Err(Error::io("SO_RCVTIMEO")) } else { Ok(()) }
    }

    fn recv(&self) -> Result<Vec<u8>, Error> {
        loop {
            match self.recv_once() {
                Err(Error::Io { source, .. }) if source.raw_os_error() == Some(libc::EINTR) => continue,
                r => return r,
            }
        }
    }

    fn recv_once(&self) -> Result<Vec<u8>, Error> {
        // the size first (MSG_PEEK | MSG_TRUNC), so a large dump message is
        // never cut
        let mut probe = [0u8; 1];
        // SAFETY: recv into a valid 1-byte buffer.
        let n = unsafe {
            libc::recv(
                self.fd.as_raw_fd(),
                probe.as_mut_ptr() as *mut libc::c_void,
                1,
                libc::MSG_PEEK | libc::MSG_TRUNC,
            )
        };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            return Err(match e.raw_os_error() {
                Some(libc::EAGAIN) => Error::Timeout,
                _ => Error::Io { what: "netlink recv".into(), source: e },
            });
        }
        let size = (n as usize).clamp(NLMSG_HDRLEN, 1 << 20);
        let mut buf = vec![0u8; size];
        // SAFETY: recvfrom into buf of `size` bytes; the sender address is
        // written into a valid sockaddr_nl.
        let mut from: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut flen = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        let n = unsafe {
            libc::recvfrom(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                size,
                0,
                &mut from as *mut libc::sockaddr_nl as *mut libc::sockaddr,
                &mut flen,
            )
        };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            return Err(match e.raw_os_error() {
                Some(libc::EAGAIN) => Error::Timeout,
                _ => Error::Io { what: "netlink recv".into(), source: e },
            });
        }
        if from.nl_pid != 0 {
            // not from the kernel: ignore
            return Ok(Vec::new());
        }
        buf.truncate(n as usize);
        Ok(buf)
    }
}

impl Transport for Socket {
    fn exchange(&mut self, req: &[u8]) -> Result<Vec<RawMsg>, Error> {
        if req.len() < NLMSG_HDRLEN {
            return Err(Error::Malformed("request shorter than a netlink header".into()));
        }
        if self.poisoned {
            let fresh = Socket::open_with_groups(self.proto, 0)?;
            self.fd = fresh.fd;
            self.poisoned = false;
        }
        let r = self.exchange_inner(req);
        if matches!(r, Err(Error::Timeout) | Err(Error::Malformed(_)) | Err(Error::Io { .. })) {
            self.poisoned = true;
        }
        r
    }
}

impl Socket {
    fn exchange_inner(&mut self, req: &[u8]) -> Result<Vec<RawMsg>, Error> {
        self.seq = self.seq.wrapping_add(1).max(1);
        let seq = self.seq;
        let mut out = req.to_vec();
        out[8..12].copy_from_slice(&seq.to_ne_bytes());
        // SAFETY: sockaddr_nl to the kernel (pid 0).
        let mut to: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        to.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        loop {
            // SAFETY: send a valid buffer to a valid address.
            let n = unsafe {
                libc::sendto(
                    self.fd.as_raw_fd(),
                    out.as_ptr() as *const libc::c_void,
                    out.len(),
                    0,
                    &to as *const libc::sockaddr_nl as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if n >= 0 {
                break;
            }
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EINTR) {
                return Err(Error::Io { what: "netlink send".into(), source: e });
            }
        }
        let deadline = Instant::now() + self.budget;
        let mut replies = Vec::new();
        let mut interrupted = false;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Error::Timeout);
            }
            self.set_timeout(left)?;
            let buf = self.recv()?;
            for m in msg::parse(&buf)? {
                if m.seq != seq {
                    continue;
                }
                // an interrupted dump is read to its end before it is
                // reported, so that the socket is free for the retry
                if let Some(done) = classify(&m, &mut replies, &mut interrupted)? {
                    return if interrupted { Err(Error::Interrupted) } else { Ok(done) };
                }
            }
        }
    }
}

/// Sort one reply: `Some(all replies)` when the exchange is complete.
fn classify(m: &RawMsg, replies: &mut Vec<RawMsg>, interrupted: &mut bool) -> Result<Option<Vec<RawMsg>>, Error> {
    if m.flags & NLM_F_DUMP_INTR != 0 {
        *interrupted = true;
    }
    match m.ty {
        NLMSG_NOOP => Ok(None),
        NLMSG_ERROR => {
            let (errno, text) = msg::error_of(m)?;
            if errno == 0 {
                Ok(Some(std::mem::take(replies)))
            } else {
                Err(Error::Kernel { errno: errno.checked_neg().unwrap_or(i32::MAX), message: text })
            }
        }
        NLMSG_DONE => {
            if m.payload.len() >= 4 {
                let e = i32::from_ne_bytes(m.payload[0..4].try_into().unwrap_or([0; 4]));
                if e < 0 {
                    return Err(Error::Kernel { errno: e.checked_neg().unwrap_or(i32::MAX), message: None });
                }
            }
            Ok(Some(std::mem::take(replies)))
        }
        _ => {
            replies.push(m.clone());
            Ok(None)
        }
    }
}

/// One exchange as recorded: the request without its sequence number and the
/// replies, hex-encoded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exchange {
    pub request: String,
    /// Every reply message, the terminating DONE or ERROR included.
    pub replies: Vec<String>,
}

/// A recording: what the kernel said to a sequence of requests.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recording {
    /// What was recorded (kernel release, tool version, a note).
    pub about: String,
    pub exchanges: Vec<Exchange>,
}

fn normalized(req: &[u8]) -> Vec<u8> {
    let mut r = req.to_vec();
    if r.len() >= NLMSG_HDRLEN {
        r[8..16].fill(0);
    }
    r
}

/// Records every exchange of an inner transport. A recording holds what
/// the kernel said about the radios (MAC addresses and SSIDs of the
/// interfaces included): the CLI says so when it writes one.
pub struct Recorder<T: Transport> {
    pub inner: T,
    pub recording: Recording,
}

impl<T: Transport> Recorder<T> {
    pub fn new(inner: T, about: String) -> Recorder<T> {
        Recorder { inner, recording: Recording { about, exchanges: Vec::new() } }
    }
}

impl<T: Transport> Transport for Recorder<T> {
    fn exchange(&mut self, req: &[u8]) -> Result<Vec<RawMsg>, Error> {
        let result = self.inner.exchange(req);
        let mut replies: Vec<String> = Vec::new();
        match &result {
            Ok(msgs) => {
                replies.extend(msgs.iter().map(|m| msg::to_hex(&m.to_bytes())));
                replies.push(msg::to_hex(&msg::build(NLMSG_DONE, 0, 0, 0, &0i32.to_ne_bytes())));
            }
            Err(Error::Kernel { errno, .. }) => {
                let mut p = (-*errno).to_ne_bytes().to_vec();
                p.extend_from_slice(&req[..NLMSG_HDRLEN.min(req.len())]);
                replies.push(msg::to_hex(&msg::build(NLMSG_ERROR, 0, 0, 0, &p)));
            }
            Err(_) => {}
        }
        if !matches!(&result, Err(Error::Timeout) | Err(Error::Io { .. })) {
            self.recording.exchanges.push(Exchange { request: msg::to_hex(&normalized(req)), replies });
        }
        result
    }
}

/// Answers from a recording: each request must match a recorded one (byte
/// for byte, sequence number aside), in any order; an unknown request is an
/// error, never a guess.
pub struct Replay {
    exchanges: Vec<(Vec<u8>, Vec<RawMsg>)>,
    /// Recorded twice, a request is answered in recorded order; the last
    /// answer repeats.
    used: Vec<bool>,
}

impl Replay {
    pub fn new(rec: &Recording) -> Result<Replay, Error> {
        let mut exchanges = Vec::new();
        for e in &rec.exchanges {
            let req = msg::from_hex(&e.request)?;
            let mut replies = Vec::new();
            for r in &e.replies {
                replies.extend(msg::parse(&msg::from_hex(r)?)?);
            }
            exchanges.push((normalized(&req), replies));
        }
        let used = vec![false; exchanges.len()];
        Ok(Replay { exchanges, used })
    }

    pub fn from_json(text: &str) -> Result<Replay, Error> {
        let rec: Recording = serde_json::from_str(text).map_err(|e| Error::Malformed(format!("recording: {e}")))?;
        Replay::new(&rec)
    }
}

impl Transport for Replay {
    fn exchange(&mut self, req: &[u8]) -> Result<Vec<RawMsg>, Error> {
        let key = normalized(req);
        let fresh = self.exchanges.iter().zip(&self.used).position(|((r, _), u)| *r == key && !u);
        let idx = fresh.or_else(|| self.exchanges.iter().rposition(|(r, _)| *r == key));
        if let Some(i) = idx {
            self.used[i] = true;
        }
        let Some((_, replies)) = idx.map(|i| &self.exchanges[i]) else {
            return Err(Error::Malformed(format!(
                "request not in the recording: {}",
                msg::to_hex(&key[..key.len().min(64)])
            )));
        };
        let mut acc = Vec::new();
        let mut interrupted = false;
        for m in replies {
            if let Some(done) = classify(m, &mut acc, &mut interrupted)? {
                return if interrupted { Err(Error::Interrupted) } else { Ok(done) };
            }
        }
        Err(Error::Malformed("recorded exchange has no DONE or ERROR".into()))
    }
}

/// A dump, asked again (up to three times) when the kernel's list changed
/// while it was read (`NLM_F_DUMP_INTR`).
pub fn dump(t: &mut dyn Transport, req: &[u8]) -> Result<Vec<RawMsg>, Error> {
    let mut tries = 0;
    loop {
        match t.exchange(req) {
            Err(Error::Interrupted) if tries < 3 => tries += 1,
            other => return other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::{NLM_F_MULTI, build};

    #[test]
    fn replay_matches_requests_and_reports_errors() {
        let req = build(0x10, 1, 99, 1234, &[3, 1, 0, 0]);
        let data = build(0x10, NLM_F_MULTI, 0, 0, &[1, 1, 0, 0]);
        let done = build(NLMSG_DONE, NLM_F_MULTI, 0, 0, &0i32.to_ne_bytes());
        let rec = Recording {
            about: "test".into(),
            exchanges: vec![Exchange {
                request: msg::to_hex(&req),
                replies: vec![msg::to_hex(&data), msg::to_hex(&done)],
            }],
        };
        let mut r = Replay::new(&rec).unwrap();
        // a different sequence number is the same request
        let again = build(0x10, 1, 5, 0, &[3, 1, 0, 0]);
        let out = r.exchange(&again).unwrap();
        assert_eq!(out.len(), 1);
        assert!(r.exchange(&build(0x10, 1, 5, 0, &[4, 1, 0, 0])).is_err());

        let mut err = (-19i32).to_ne_bytes().to_vec();
        err.extend_from_slice(&req[..16]);
        let rec2 = Recording {
            about: String::new(),
            exchanges: vec![Exchange {
                request: msg::to_hex(&req),
                replies: vec![msg::to_hex(&build(NLMSG_ERROR, 0, 0, 0, &err))],
            }],
        };
        let mut r2 = Replay::new(&rec2).unwrap();
        match r2.exchange(&req) {
            Err(Error::Kernel { errno, .. }) => assert_eq!(errno, 19),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_interrupted_dump_is_asked_again() {
        let req = build(0x10, 1 | 0x300, 0, 0, &[3, 1, 0, 0]);
        let intr = build(0x10, NLM_F_MULTI | NLM_F_DUMP_INTR, 0, 0, &[1, 1, 0, 0]);
        let good = build(0x10, NLM_F_MULTI, 0, 0, &[1, 1, 0, 0]);
        let done = build(NLMSG_DONE, NLM_F_MULTI, 0, 0, &0i32.to_ne_bytes());
        let ex = |a: &[u8]| Exchange { request: msg::to_hex(&req), replies: vec![msg::to_hex(a), msg::to_hex(&done)] };
        let rec = Recording { about: String::new(), exchanges: vec![ex(&intr), ex(&intr), ex(&good)] };
        let mut r = Replay::new(&rec).unwrap();
        assert_eq!(dump(&mut r, &req).unwrap().len(), 1, "the third answer");
        let rec = Recording { about: String::new(), exchanges: vec![ex(&intr); 5] };
        let mut r = Replay::new(&rec).unwrap();
        assert!(matches!(dump(&mut r, &req), Err(Error::Interrupted)), "given up after three retries");
    }

    #[test]
    fn interrupted_dump_is_reported() {
        let mut acc = Vec::new();
        let mut intr = false;
        let m = RawMsg { ty: 0x20, flags: NLM_F_DUMP_INTR, seq: 1, pid: 0, payload: vec![] };
        assert!(matches!(classify(&m, &mut acc, &mut intr), Ok(None)), "read on to the end");
        assert!(intr);
        let done = RawMsg { ty: NLMSG_DONE, flags: 0, seq: 1, pid: 0, payload: 0i32.to_ne_bytes().to_vec() };
        assert!(classify(&done, &mut acc, &mut intr).unwrap().is_some());
        // errno i32::MIN does not overflow
        let mut p = i32::MIN.to_ne_bytes().to_vec();
        p.extend_from_slice(&[0u8; 16]);
        let e = RawMsg { ty: NLMSG_ERROR, flags: 0, seq: 1, pid: 0, payload: p };
        assert!(matches!(classify(&e, &mut acc, &mut intr), Err(Error::Kernel { errno: i32::MAX, .. })));
    }

    #[test]
    fn recorder_roundtrip() {
        let req = build(0x10, 1, 0, 0, &[3, 1, 0, 0]);
        let data = build(0x10, NLM_F_MULTI, 0, 0, &[1, 1, 0, 0]);
        let done = build(NLMSG_DONE, NLM_F_MULTI, 0, 0, &0i32.to_ne_bytes());
        let base = Recording {
            about: String::new(),
            exchanges: vec![Exchange {
                request: msg::to_hex(&req),
                replies: vec![msg::to_hex(&data), msg::to_hex(&done)],
            }],
        };
        let mut rec = Recorder::new(Replay::new(&base).unwrap(), "again".into());
        rec.exchange(&req).unwrap();
        let mut again = Replay::new(&rec.recording).unwrap();
        assert_eq!(again.exchange(&req).unwrap().len(), 1);
    }
}
