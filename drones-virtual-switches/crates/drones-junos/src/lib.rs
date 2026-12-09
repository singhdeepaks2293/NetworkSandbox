//! Drones virtual router with a Junos-flavour CLI (model DRN-JUN).
//!
//! Operational mode (`user@host>`) and configuration mode
//! (`[edit ...]` + `user@host#`) with the vendor commit model:
//! candidate vs active configuration, `commit`, `commit check`,
//! `commit confirmed`, `rollback [n]`, `show | compare`.
//!
//! REAL: SSH password auth against configured users, hierarchical
//! config tree with schema validation, commit/rollback history
//! (50), persistence as display-set lines. With `--ports` the
//! committed tree drives a router-core engine (AF_PACKET dataplane,
//! eBGP, MP-BGP EVPN Type 2/3, VXLAN) — see `core.rs`; operational
//! shows then render real core state. Without ports, shows render
//! config-derived state only and BGP neighbours are honestly Idle.
//! NOT IMPLEMENTED: OSPF sessions, NETCONF/REST, SNMP agent,
//! hitless commit (commit rebuilds core state; sessions restart).
//! See the crate README for the full list.

pub mod cli;
pub mod core;
pub mod model;
pub mod server;
pub mod ssh;
