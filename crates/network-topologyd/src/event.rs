// SPDX-License-Identifier: GPL-2.0-only
//! Single-threaded Linux `epoll` event loop primitives: epoll, timerfd, signalfd,
//! inotify, and system load inspection.

use std::ffi::CString;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;

/// Event readiness flags matching `epoll_event.events`.
pub const EPOLL_IN: u32 = u32::from_ne_bytes(libc::EPOLLIN.to_ne_bytes());
pub const EPOLL_OUT: u32 = u32::from_ne_bytes(libc::EPOLLOUT.to_ne_bytes());
pub const EPOLL_ERR: u32 = u32::from_ne_bytes(libc::EPOLLERR.to_ne_bytes());
pub const EPOLL_HUP: u32 = u32::from_ne_bytes(libc::EPOLLHUP.to_ne_bytes());

/// Decoded epoll notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpollEvent {
    pub token: u64,
    pub events: u32,
}

/// Safe wrapper over a Linux `epoll` file descriptor.
pub struct Epoll {
    fd: OwnedFd,
}

impl Epoll {
    /// Create a new `epoll` instance with `EPOLL_CLOEXEC`.
    pub fn new() -> io::Result<Self> {
        // SAFETY: `epoll_create1` with `EPOLL_CLOEXEC` has no pointer preconditions.
        // Failure returns -1 with `errno` set.
        let raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw >= 0` is a freshly created owned file descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(Self { fd })
    }

    /// Register a file descriptor with an opaque caller token.
    pub fn add(&self, target_fd: RawFd, token: u64, events: u32) -> io::Result<()> {
        let mut ev = libc::epoll_event { events, u64: token };
        // SAFETY: `self.fd` is a valid epoll fd and `ev` is a valid stack pointer.
        let rc = unsafe {
            libc::epoll_ctl(
                self.fd.as_raw_fd(),
                libc::EPOLL_CTL_ADD,
                target_fd,
                &raw mut ev,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Modify interest flags on a registered file descriptor.
    pub fn modify(&self, target_fd: RawFd, token: u64, events: u32) -> io::Result<()> {
        let mut ev = libc::epoll_event { events, u64: token };
        // SAFETY: `self.fd` is a valid epoll fd and `ev` is a valid stack pointer.
        let rc = unsafe {
            libc::epoll_ctl(
                self.fd.as_raw_fd(),
                libc::EPOLL_CTL_MOD,
                target_fd,
                &raw mut ev,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Remove a file descriptor from the epoll set.
    pub fn delete(&self, target_fd: RawFd) -> io::Result<()> {
        // SAFETY: `self.fd` is a valid epoll fd; NULL event pointer is valid for EPOLL_CTL_DEL on Linux >= 2.6.9.
        let rc = unsafe {
            libc::epoll_ctl(
                self.fd.as_raw_fd(),
                libc::EPOLL_CTL_DEL,
                target_fd,
                std::ptr::null_mut(),
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Block until events arrive or `timeout_ms` elapses (`-1` = infinite).
    /// Returns the number of events written into `out`.
    pub fn wait(&self, out: &mut [EpollEvent], timeout_ms: i32) -> io::Result<usize> {
        let max = out.len().min(64);
        if max == 0 {
            return Ok(0);
        }
        let mut raw_events = [libc::epoll_event { events: 0, u64: 0 }; 64];
        let max_i32 = i32::try_from(max).unwrap_or(64);
        loop {
            // SAFETY: `self.fd` is valid and `raw_events` holds at least `max_i32` elements.
            let n = unsafe {
                libc::epoll_wait(
                    self.fd.as_raw_fd(),
                    raw_events.as_mut_ptr(),
                    max_i32,
                    timeout_ms,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            let count = usize::try_from(n).unwrap_or(0).min(max);
            for i in 0..count {
                out[i] = EpollEvent {
                    token: raw_events[i].u64,
                    events: raw_events[i].events,
                };
            }
            return Ok(count);
        }
    }
}

/// Safe wrapper over a non-blocking `CLOCK_MONOTONIC` `timerfd`.
pub struct TimerFd {
    fd: OwnedFd,
}

impl TimerFd {
    /// Create a disarmed non-blocking monotonic `timerfd`.
    pub fn new() -> io::Result<Self> {
        // SAFETY: `timerfd_create` with valid clock and flags has no pointer preconditions.
        let raw = unsafe {
            libc::timerfd_create(
                libc::CLOCK_MONOTONIC,
                libc::TFD_NONBLOCK | libc::TFD_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw >= 0` is a freshly created owned file descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(Self { fd })
    }

    #[must_use]
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Arm a one-shot timer firing after `delay_ms` milliseconds (clamped to >= 1 ms).
    pub fn arm_oneshot_ms(&self, delay_ms: u64) -> io::Result<()> {
        let ms = delay_ms.max(1);
        let spec = libc::itimerspec {
            it_interval: libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            it_value: ms_to_timespec(ms),
        };
        self.set_spec(&spec)
    }

    /// Arm a periodic timer with initial delay `initial_ms` and period `period_ms`.
    pub fn arm_periodic_ms(&self, initial_ms: u64, period_ms: u64) -> io::Result<()> {
        let spec = libc::itimerspec {
            it_interval: ms_to_timespec(period_ms.max(1)),
            it_value: ms_to_timespec(initial_ms.max(1)),
        };
        self.set_spec(&spec)
    }

    /// Disarm the timer so it produces zero wakeups.
    pub fn disarm(&self) -> io::Result<()> {
        let spec = libc::itimerspec {
            it_interval: libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            it_value: libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
        };
        self.set_spec(&spec)
    }

    fn set_spec(&self, spec: &libc::itimerspec) -> io::Result<()> {
        // SAFETY: `self.fd` is a valid timerfd and `spec` is a valid stack pointer.
        let rc =
            unsafe { libc::timerfd_settime(self.fd.as_raw_fd(), 0, spec, std::ptr::null_mut()) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Drain pending expiration count. Returns `Ok(0)` on `EAGAIN`.
    pub fn drain(&self) -> io::Result<u64> {
        let mut expirations = 0u64;
        // SAFETY: `self.fd` is a valid timerfd and `expirations` is a valid 8-byte buffer.
        let rc = unsafe {
            libc::read(
                self.fd.as_raw_fd(),
                (&raw mut expirations).cast::<libc::c_void>(),
                std::mem::size_of::<u64>(),
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(0);
            }
            return Err(err);
        }
        Ok(expirations)
    }
}

fn ms_to_timespec(ms: u64) -> libc::timespec {
    // A common upper bound for 32-bit and 64-bit time_t, well beyond our timers.
    let secs = i32::try_from(ms / 1000).unwrap_or(i32::MAX);
    let nsecs = libc::c_long::try_from((ms % 1000) * 1_000_000).unwrap_or(0);
    libc::timespec {
        tv_sec: secs.into(),
        tv_nsec: nsecs,
    }
}

/// Safe wrapper over `signalfd` for graceful `SIGTERM` / `SIGINT` / `SIGHUP` handling.
pub struct SignalFd {
    fd: OwnedFd,
}

impl SignalFd {
    /// Block `SIGTERM`, `SIGINT`, and `SIGHUP` on the current thread and bind a non-blocking `signalfd`.
    pub fn new() -> io::Result<Self> {
        let mut mask = MaybeUninit::<libc::sigset_t>::uninit();
        // SAFETY: `mask` is initialized by `sigemptyset` and populated by `sigaddset`
        // before being passed to `pthread_sigmask` and `signalfd`.
        let raw = unsafe {
            if libc::sigemptyset(mask.as_mut_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            let mask_ref = mask.assume_init_mut();
            for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
                if libc::sigaddset(mask_ref, sig) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if libc::pthread_sigmask(libc::SIG_BLOCK, mask_ref, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
            libc::signalfd(-1, mask_ref, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC)
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw >= 0` is a freshly created owned file descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(Self { fd })
    }

    #[must_use]
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Read one pending signal number, or `Ok(None)` if none ready.
    pub fn read_signal(&self) -> io::Result<Option<i32>> {
        let mut info = MaybeUninit::<libc::signalfd_siginfo>::uninit();
        let size = std::mem::size_of::<libc::signalfd_siginfo>();
        // SAFETY: `self.fd` is a valid signalfd and `info` has exact size `size`.
        let n = unsafe {
            libc::read(
                self.fd.as_raw_fd(),
                info.as_mut_ptr().cast::<libc::c_void>(),
                size,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(err);
        }
        if usize::try_from(n).unwrap_or(0) < size {
            return Ok(None);
        }
        // SAFETY: `read` returned `size` bytes, fully initializing `signalfd_siginfo`.
        let sig = unsafe { info.assume_init().ssi_signo };
        Ok(i32::try_from(sig).ok())
    }
}

/// Decoded `inotify` directory event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InotifyEvent {
    pub wd: i32,
    pub mask: u32,
    pub name: Option<String>,
}

/// Safe wrapper over a non-blocking Linux `inotify` descriptor.
pub struct InotifyFd {
    fd: OwnedFd,
}

impl InotifyFd {
    /// Create a non-blocking `inotify` instance.
    pub fn new() -> io::Result<Self> {
        // SAFETY: `inotify_init1` with valid flags has no pointer preconditions.
        let raw = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw >= 0` is a freshly created owned file descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(Self { fd })
    }

    #[must_use]
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Add a watch on `path` for directory/file update events.
    pub fn add_watch(&self, path: &Path) -> io::Result<i32> {
        let Some(s) = path.to_str() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "non-UTF-8 watch path",
            ));
        };
        let c_path = CString::new(s)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in watch path"))?;
        let mask = libc::IN_CLOSE_WRITE
            | libc::IN_MOVED_TO
            | libc::IN_CREATE
            | libc::IN_DELETE
            | libc::IN_MODIFY;
        // SAFETY: `self.fd` is a valid inotify fd and `c_path` is a NUL-terminated path.
        let wd = unsafe { libc::inotify_add_watch(self.fd.as_raw_fd(), c_path.as_ptr(), mask) };
        if wd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(wd)
        }
    }

    /// Drain all currently queued inotify events into `out`.
    pub fn drain_events(&self, out: &mut Vec<InotifyEvent>) -> io::Result<()> {
        let mut buf = [0u8; 4096];
        let hdr_len = std::mem::size_of::<libc::inotify_event>();
        loop {
            // SAFETY: `self.fd` is a valid inotify fd and `buf` is a valid stack slice.
            let n = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Ok(());
                }
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            let total = usize::try_from(n).unwrap_or(0);
            if total == 0 {
                return Ok(());
            }
            parse_inotify_buffer(&buf[..total], hdr_len, out);
        }
    }
}

fn parse_inotify_buffer(buf: &[u8], hdr_len: usize, out: &mut Vec<InotifyEvent>) {
    // `struct inotify_event` layout on Linux: wd(i32), mask(u32), cookie(u32), len(u32), name[...]
    let mut off = 0usize;
    while off.saturating_add(hdr_len) <= buf.len() && hdr_len >= 16 {
        let wd = i32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
        let mask = u32::from_ne_bytes([buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7]]);
        let name_len =
            u32::from_ne_bytes([buf[off + 12], buf[off + 13], buf[off + 14], buf[off + 15]]);
        let name_len_usize = usize::try_from(name_len).unwrap_or(0);
        let next = off.saturating_add(hdr_len).saturating_add(name_len_usize);
        if next > buf.len() {
            break;
        }
        let name = if name_len_usize > 0 {
            let raw = &buf[off + hdr_len..next];
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            std::str::from_utf8(&raw[..end]).ok().map(str::to_owned)
        } else {
            None
        };
        out.push(InotifyEvent { wd, mask, name });
        off = next;
    }
}

/// Read the 1-minute Linux load average from `/proc/loadavg`.
#[must_use]
pub fn read_loadavg_1m() -> Option<f64> {
    let text = std::fs::read_to_string("/proc/loadavg").ok()?;
    let first = text.split_ascii_whitespace().next()?;
    let val: f64 = first.parse().ok()?;
    val.is_finite().then_some(val)
}

/// Return online CPU count (`>= 1`).
#[must_use]
pub fn cpu_count() -> usize {
    // SAFETY: `sysconf(_SC_NPROCESSORS_ONLN)` has no pointer preconditions.
    let n = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    usize::try_from(n).ok().filter(|&v| v >= 1).unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoll_and_timerfd_fire_cleanly() {
        let ep = Epoll::new().expect("epoll");
        let timer = TimerFd::new().expect("timerfd");
        ep.add(timer.as_raw_fd(), 77, EPOLL_IN).expect("add");
        timer.arm_oneshot_ms(5).expect("arm");

        let mut events = [EpollEvent {
            token: 0,
            events: 0,
        }; 4];
        let n = ep.wait(&mut events, 500).expect("wait");
        assert!(n >= 1);
        assert_eq!(events[0].token, 77);
        assert!(timer.drain().expect("drain") >= 1);
        assert_eq!(timer.drain().expect("drain empty"), 0);
        timer.disarm().expect("disarm");
    }

    #[test]
    fn inotify_detects_file_write_in_temp_dir() {
        let dir = std::env::temp_dir().join(format!("ntopo-inotify-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");

        let ino = InotifyFd::new().expect("inotify");
        let wd = ino.add_watch(&dir).expect("watch");
        std::fs::write(dir.join("leases.csv"), "test").expect("write");

        let mut events = Vec::new();
        ino.drain_events(&mut events).expect("drain");
        assert!(events
            .iter()
            .any(|e| e.wd == wd && e.name.as_deref() == Some("leases.csv")));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn loadavg_and_cpus_are_readable() {
        assert!(cpu_count() >= 1);
        assert!(read_loadavg_1m().is_some());
    }
}
