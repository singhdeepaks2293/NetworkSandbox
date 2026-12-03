//! Drones virtual firewall — FortiOS-flavour CLI (DRN-FGT).
//!
//! Target FortiOS 7.4 (7.4.1-era surface). Pure Rust, russh + tokio.
//! No Fortinet names or trademarks in device output.
//!
//! See README.md for the REAL vs NOT IMPLEMENTED list and honest limits.

pub mod cli;
pub mod model;
pub mod server;
pub mod ssh;
