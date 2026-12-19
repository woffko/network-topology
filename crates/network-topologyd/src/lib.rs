// SPDX-License-Identifier: GPL-2.0-only
//! Core library for `network-topologyd`.

pub mod event;
pub mod ha;
pub mod leases;
pub mod model;
pub mod netifd;
pub mod netlink;
pub mod probe;
pub mod syslog;
pub mod types;
pub mod ubus;
pub mod uci;

/// Daemon version string reported on `ubus` and `--version`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Run lightweight built-in sanity checks.
#[must_use]
pub fn self_test() -> bool {
    !VERSION.is_empty() && types::MacAddr::parse("02:00:00:00:00:01").is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_test_passes() {
        assert!(self_test());
    }
}
