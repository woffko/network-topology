// SPDX-License-Identifier: GPL-2.0-only
//! Moderate syslog logging (and stderr fallback for foreground/debug runs).

use std::ffi::CString;

/// Log severity levels aligned with POSIX syslog priorities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
}

impl Level {
    const fn to_syslog(self) -> libc::c_int {
        match self {
            Self::Error => libc::LOG_ERR,
            Self::Warn => libc::LOG_WARNING,
            Self::Info => libc::LOG_INFO,
            Self::Debug => libc::LOG_DEBUG,
        }
    }

    const fn as_tag(self) -> &'static str {
        match self {
            Self::Error => "ERR",
            Self::Warn => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
        }
    }
}

/// Daemon logger writing either to POSIX `syslog(3)` (`LOG_DAEMON`) or stderr.
pub struct Logger {
    ident: Option<CString>,
    to_stderr: bool,
    max_level: Level,
}

impl Logger {
    /// Open POSIX syslog (`LOG_DAEMON | LOG_PID`).
    #[must_use]
    pub fn new_syslog(ident: &str, verbose: bool) -> Self {
        let c_ident = CString::new(ident).ok();
        if let Some(ref c) = c_ident {
            // SAFETY: `c` is owned by `self` and lives until `Drop` calls `closelog()`.
            // `openlog` retains the pointer passed as `ident` until `closelog()`.
            unsafe {
                libc::openlog(c.as_ptr(), libc::LOG_PID, libc::LOG_DAEMON);
            }
        }
        Self {
            ident: c_ident,
            to_stderr: false,
            max_level: if verbose { Level::Debug } else { Level::Info },
        }
    }

    /// Log to stderr (foreground debugging / lab tests).
    #[must_use]
    pub const fn new_stderr(verbose: bool) -> Self {
        Self {
            ident: None,
            to_stderr: true,
            max_level: if verbose { Level::Debug } else { Level::Info },
        }
    }

    /// Emit a single log line if `level <= max_level`.
    pub fn log(&self, level: Level, msg: &str) {
        if level > self.max_level {
            return;
        }
        if self.to_stderr {
            eprintln!("network-topologyd[{}]: {msg}", level.as_tag());
            return;
        }
        // Replace embedded NUL bytes so `CString` never fails on sanitized data.
        let clean = msg.replace('\0', " ");
        if let Ok(c_msg) = CString::new(clean) {
            let fmt = c"%s";
            // SAFETY: `fmt` is a static valid `"%s"` format string and `c_msg` is a valid
            // NUL-terminated C string. Untrusted text is passed strictly as the `%s` argument.
            unsafe {
                libc::syslog(level.to_syslog(), fmt.as_ptr(), c_msg.as_ptr());
            }
        }
    }

    pub fn error(&self, msg: &str) {
        self.log(Level::Error, msg);
    }

    pub fn warn(&self, msg: &str) {
        self.log(Level::Warn, msg);
    }

    pub fn info(&self, msg: &str) {
        self.log(Level::Info, msg);
    }

    pub fn debug(&self, msg: &str) {
        self.log(Level::Debug, msg);
    }
}

impl Drop for Logger {
    fn drop(&mut self) {
        if self.ident.is_some() {
            // SAFETY: `openlog` was called in `new_syslog`; calling `closelog` before
            // dropping `self.ident` ensures libc never retains a dangling ident pointer.
            unsafe {
                libc::closelog();
            }
        }
    }
}
