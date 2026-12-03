//! drones-core: shared engine for the Drones virtual routers.
//!
//! One engine, two flavours (EOS-flavour and IOS-XE-flavour). Flavour
//! differences live in `flavour.rs` as data/tables; the engine never forks.

pub mod bgp;
pub mod cli;
pub mod commands;
pub mod flavour;
pub mod model;
pub mod neighbours;
pub mod net;
pub mod ospf;
pub mod rib;
pub mod server;
pub mod show;
pub mod snmp;
pub mod ssh;
pub mod state;
pub mod syslog;
