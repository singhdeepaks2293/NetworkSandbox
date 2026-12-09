//! Drones virtual router with a Junos-flavour CLI (model DRN-JUN).
//!
//! Operational mode (`user@host>`) and configuration mode
//! (`[edit ...]` + `user@host#`) with the vendor commit model:
//! candidate vs active configuration, `commit`, `commit check`,
//! `commit confirmed`, `rollback [n]`, `show | compare`.
//!
//! REAL: SSH password auth against configured users, hierarchical
//! config tree with schema validation, commit/rollback history
//! (50), persistence as display-set lines, operational shows backed
//! by the active config (interfaces, routes from connected+static,
//! BGP neighbours honestly Idle — no BGP sessions are run in v1).
//! NOT IMPLEMENTED: BGP/OSPF sessions, dataplane forwarding,
//! NETCONF/REST, SNMP agent. See the crate README for the full list.

pub mod cli;
pub mod model;
pub mod server;
pub mod ssh;
