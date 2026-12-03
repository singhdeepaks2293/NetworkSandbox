//! IOS-XE-flavour router daemon entry point (DRN-9300).
//!
//! All behaviour lives in `router-core`; this binary only selects the
//! flavour and hands the command line to [`router_core::run`].

use std::env;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    router_core::run(router_core::Flavour::Iosxe, &args);
}
