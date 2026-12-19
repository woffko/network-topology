// SPDX-License-Identifier: GPL-2.0-only
//! Core library for `network-topologyd`.

/// Daemon version string reported on `ubus` and `--version`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Run lightweight built-in sanity checks.
#[must_use]
pub fn self_test() -> bool {
    !VERSION.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_test_passes() {
        assert!(self_test());
    }
}
