// SPDX-License-Identifier: GPL-2.0-only
//! Entry point for `network-topologyd`.

fn main() {
    for arg in std::env::args().skip(1) {
        if arg == "--version" {
            println!("network-topologyd {}", network_topologyd::VERSION);
            return;
        }
        if arg == "--self-test" {
            if network_topologyd::self_test() {
                println!("self-test ok");
                return;
            }
            std::process::exit(1);
        }
    }
}
