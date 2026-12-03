//! Two-instance interop tests for the real two-flavour router.
//!
//! OSPF runs over the in-memory wire (`Io::capture` + real encoded
//! packets, delivered with `dataplane::handle_frame`); BGP runs over
//! real TCP loopback (distinct 127.0.0.x addresses so both sides can
//! share one test listen port). Every assertion is about real engine
//! state — adjacency Full, session Established, RIB exchange —
//! never about emulated neighbours.
//!
//! Golden files under `tests/golden/{eos,iosxe}/` were generated from
//! real router output (run with `UPDATE_GOLDENS=1` to regenerate)
//! with only the volatile lines normalised: `show version` memory
//! (from /proc/meminfo), uptime, and the copyright year. Every other
//! line is the byte-exact output of the real engine for the fixed lab
//! config (10.0.0.1/30 <-> 10.0.0.2/30, loopbacks 10.1.0.1/32 and
//! 10.2.0.1/32, static 192.168.1.0/24 via 10.0.0.2).
//!
//! Honest limits: `ping` over the real dataplane cannot be tested
//! here (raw sockets are blocked in the sandbox; the CLI unit tests
//! cover the honest "dataplane disabled" path instead), and Docker
//! compose is not exercised (no Docker in the sandbox).

use router_core::bgp::{self, BgpState_};
use router_core::cli;
use router_core::config;
use router_core::dataplane::{handle_frame, Io};
use router_core::flavour::Flavour;
use router_core::model::Router;
use router_core::ospf::{self, OspfNState};
use router_core::packet::parse_ip;
use router_core::show;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn ip(s: &str) -> u32 {
    parse_ip(s).unwrap()
}

/// Run a CLI command, asserting it produced no `%` error line.
fn run_ok(rt: &mut Router, io: &Io, cmd: &str) {
    let out = cli::execute(rt, io, cmd);
    for l in &out {
        assert!(!l.starts_with('%'), "command {cmd:?} failed: {l}");
    }
}

/// Run a `show ...` command through the CLI and return its lines.
fn show_lines(rt: &mut Router, io: &Io, cmd: &str) -> Vec<String> {
    cli::execute(rt, io, cmd)
}

// ---- Lab topology ---------------------------------------------------
// A = 10.0.0.1/30, Loopback0 10.1.0.1/32, AS 65001 (EOS) or the
// flavour's own AS; B = 10.0.0.2/30, Loopback0 10.2.0.1/32, AS 65002.
// The two routers are configured entirely through the CLI, the way a
// user would configure them.

/// Configure the lab interfaces + OSPF on one router via the CLI.
fn lab_ospf_router(flavour: Flavour, self_ip: &str, lo_ip: &str) -> (Router, Arc<Io>) {
    let io = Io::capture();
    let mut rt = Router::with_test_ports(flavour, 2);
    let (ifname, addr, network) = match flavour {
        Flavour::Eos => (
            "Ethernet1",
            format!("ip address {self_ip}/30"),
            "network 10.0.0.0/30 area 0",
        ),
        Flavour::Iosxe => (
            "GigabitEthernet0/0",
            format!("ip address {self_ip} 255.255.255.252"),
            "network 10.0.0.0 0.0.0.3 area 0",
        ),
    };
    let lo_addr = match flavour {
        Flavour::Eos => format!("ip address {lo_ip}/32"),
        Flavour::Iosxe => format!("ip address {lo_ip} 255.255.255.255"),
    };
    let mut cmds: Vec<String> = vec![
        "enable".to_string(),
        "configure terminal".to_string(),
        format!("interface {ifname}"),
        "description uplink".to_string(),
    ];
    if flavour == Flavour::Eos {
        cmds.push("no switchport".to_string());
    }
    cmds.push(addr);
    cmds.push("no shutdown".to_string());
    cmds.push("exit".to_string());
    cmds.push("interface Loopback0".to_string());
    cmds.push(lo_addr);
    cmds.push("exit".to_string());
    cmds.push("router ospf 1".to_string());
    cmds.push("router-id ".to_string() + lo_ip);
    cmds.push(network.to_string());
    cmds.push("end".to_string());
    for c in &cmds {
        run_ok(&mut rt, &io, c);
    }
    assert!(rt.ospf.enabled, "OSPF must be enabled by `router ospf`");
    (rt, io)
}

/// Deliver every captured frame from each router to the other.
fn pump(a: &mut Router, io_a: &Io, b: &mut Router, io_b: &Io) {
    for (port, frame) in io_a.take_captured() {
        handle_frame(b, io_b, port, &frame);
    }
    for (port, frame) in io_b.take_captured() {
        handle_frame(a, io_a, port, &frame);
    }
}

/// Drive both OSPF routers (1 s simulated steps) until both sides
/// are Full, or `max_secs` elapses. Returns the seconds used.
fn drive_ospf_until_full(
    a: &mut Router,
    io_a: &Io,
    b: &mut Router,
    io_b: &Io,
    max_secs: u64,
) -> Option<u64> {
    let t0 = Instant::now();
    for s in 0..=max_secs {
        let now = t0 + Duration::from_secs(s);
        ospf::tick(a, io_a, now);
        pump(a, io_a, b, io_b);
        ospf::tick(b, io_b, now);
        pump(a, io_a, b, io_b);
        let fa = a
            .ospf
            .neighbours
            .values()
            .any(|n| n.state == OspfNState::Full);
        let fb = b
            .ospf
            .neighbours
            .values()
            .any(|n| n.state == OspfNState::Full);
        if fa && fb {
            return Some(s);
        }
    }
    None
}

/// Full OSPF assertion for one flavour pair: adjacency Full on both
/// sides and SPF routes to the peer's loopback in both RIBs.
fn assert_ospf_pair(fa: Flavour, fb: Flavour) {
    let (mut a, io_a) = lab_ospf_router(fa, "10.0.0.1", "10.1.0.1");
    let (mut b, io_b) = lab_ospf_router(fb, "10.0.0.2", "10.2.0.1");
    // Unicast OSPF packets (DBD/LSU) need the peer's MAC in the ARP
    // table, exactly as the unit tests set it up.
    let t0 = Instant::now();
    a.arp.learn(ip("10.0.0.2"), b.interfaces[0].mac, 1, t0);
    b.arp.learn(ip("10.0.0.1"), a.interfaces[0].mac, 1, t0);
    let secs = drive_ospf_until_full(&mut a, &io_a, &mut b, &io_b, 60)
        .expect("OSPF adjacency must reach Full on both sides");
    assert!(secs < 60, "OSPF converged in {secs}s");
    let na = a.ospf.neighbours.get(&ip("10.2.0.1")).expect("A sees B");
    let nb = b.ospf.neighbours.get(&ip("10.1.0.1")).expect("B sees A");
    assert_eq!(na.state, OspfNState::Full);
    assert_eq!(nb.state, OspfNState::Full);
    // RIB exchange: each side reaches the other's loopback via OSPF.
    let ra = a
        .rib
        .lookup(ip("10.2.0.1"), "default")
        .expect("A has an OSPF route to B's loopback");
    assert_eq!(ra.protocol, "O");
    assert_eq!(ra.next_hop, Some(ip("10.0.0.2")));
    let rb = b
        .rib
        .lookup(ip("10.1.0.1"), "default")
        .expect("B has an OSPF route to A's loopback");
    assert_eq!(rb.protocol, "O");
    assert_eq!(rb.next_hop, Some(ip("10.0.0.1")));
    // The show output agrees with the state.
    let out = show::dispatch(&mut a, &["ip", "ospf", "neighbor"]);
    assert!(
        out.iter()
            .any(|l| l.contains("10.2.0.1") && l.contains("FULL")),
        "show ip ospf neighbor must list B as FULL: {out:?}"
    );
}

#[test]
fn ospf_eos_eos_full_and_rib_exchange() {
    assert_ospf_pair(Flavour::Eos, Flavour::Eos);
}

#[test]
fn ospf_iosxe_iosxe_full_and_rib_exchange() {
    assert_ospf_pair(Flavour::Iosxe, Flavour::Iosxe);
}

#[test]
fn ospf_eos_iosxe_cross_flavour_full_and_rib_exchange() {
    assert_ospf_pair(Flavour::Eos, Flavour::Iosxe);
}

// ---- BGP (real TCP loopback) ----------------------------------------
// A = 127.0.0.1/AS 65001, B = 127.0.0.2/AS 65002, sharing one test
// listen port per pair; each side originates its own loopback
// (10.1.0.1/32 / 10.2.0.1/32) via a `network` statement.

/// Configure one BGP router via the CLI. The interface carries the
/// 127.0.0.x address BGP connects to; the loopback is the network
/// the router originates.
fn lab_bgp_router(
    flavour: Flavour,
    self_ip: &str,
    peer_ip: &str,
    lo_ip: &str,
    local_as: u32,
    peer_as: u32,
    port: u16,
) -> (Router, Arc<Io>) {
    let io = Io::capture();
    let mut rt = Router::with_test_ports(flavour, 2).test_with_bgp_port(port);
    let (ifname, addr, network, af) = match flavour {
        Flavour::Eos => (
            "Ethernet1",
            format!("ip address {self_ip}/8"),
            format!("network {lo_ip}/32"),
            "address-family ipv4",
        ),
        Flavour::Iosxe => (
            "GigabitEthernet0/0",
            format!("ip address {self_ip} 255.0.0.0"),
            format!("network {lo_ip} mask 255.255.255.255"),
            "address-family ipv4 unicast",
        ),
    };
    let lo_addr = match flavour {
        Flavour::Eos => format!("ip address {lo_ip}/32"),
        Flavour::Iosxe => format!("ip address {lo_ip} 255.255.255.255"),
    };
    let router_id_cmd = match flavour {
        Flavour::Eos => format!("router-id {lo_ip}"),
        Flavour::Iosxe => format!("bgp router-id {lo_ip}"),
    };
    let mut cmds: Vec<String> = vec![
        "enable".to_string(),
        "configure terminal".to_string(),
        format!("interface {ifname}"),
        "description bgp-peer".to_string(),
    ];
    if flavour == Flavour::Eos {
        cmds.push("no switchport".to_string());
    }
    cmds.push(addr);
    cmds.push("no shutdown".to_string());
    cmds.push("exit".to_string());
    cmds.push("interface Loopback0".to_string());
    cmds.push(lo_addr);
    cmds.push("exit".to_string());
    cmds.push(format!("router bgp {local_as}"));
    cmds.push(router_id_cmd);
    cmds.push(format!("neighbor {peer_ip} remote-as {peer_as}"));
    cmds.push(network);
    // EOS neighbours are not auto-activated: `neighbor x activate`
    // in the address family is required (IOS-XE accepts it too).
    cmds.push(af.to_string());
    cmds.push(format!("neighbor {peer_ip} activate"));
    cmds.push("exit-address-family".to_string());
    cmds.push("end".to_string());
    for c in &cmds {
        run_ok(&mut rt, &io, c);
    }
    assert!(rt.bgp.enabled, "BGP must be enabled by `router bgp`");
    // The CLI never exposes the listen port (production listens on
    // 179); point the neighbour at this test's port, exactly as the
    // unit tests do.
    if let Some(nb) = rt.bgp.neighbours.get_mut(&ip(peer_ip)) {
        nb.peer_port = port;
    }
    // Fast test timers: 1 s connect retry, 1 s MRAI.
    rt.bgp.connect_retry_secs = 1;
    rt.bgp.mrai_ebgp_secs = 1;
    rt.bgp.mrai_ibgp_secs = 1;
    bgp::start(&mut rt, &io);
    (rt, io)
}

/// Drive both BGP routers (1 s real-time ticks) until both sides are
/// Established and A holds B's loopback as a BGP route.
fn drive_bgp_until_route(
    a: &mut Router,
    b: &mut Router,
    io: &Io,
    max_ticks: u32,
) -> (bool, bool, bool) {
    let mut now = Instant::now();
    let mut result = (false, false, false);
    for _ in 0..max_ticks {
        now += Duration::from_secs(1);
        bgp::tick(a, io, now);
        bgp::tick(b, io, now);
        std::thread::sleep(Duration::from_millis(5));
        let ea = a
            .bgp
            .neighbours
            .values()
            .any(|n| n.state == BgpState_::Established);
        let eb = b
            .bgp
            .neighbours
            .values()
            .any(|n| n.state == BgpState_::Established);
        let route = a
            .rib
            .routes("default")
            .iter()
            .any(|r| r.prefix == ip("10.2.0.1") && r.len == 32 && r.protocol == "B");
        result = (ea, eb, route);
        if ea && eb && route {
            break;
        }
    }
    result
}

/// Full BGP assertion for one flavour pair: Established on both
/// sides, RIB exchange of the loopbacks, and message counters that
/// actually moved (the `msg_rcvd` / `msg_sent` fields are wired).
fn assert_bgp_pair(fa: Flavour, fb: Flavour, port: u16) {
    let (mut a, io_a) =
        lab_bgp_router(fa, "127.0.0.1", "127.0.0.2", "10.1.0.1", 65001, 65002, port);
    let (mut b, _io_b) =
        lab_bgp_router(fb, "127.0.0.2", "127.0.0.1", "10.2.0.1", 65002, 65001, port);
    // Both sides share one capture Io for the tick driver (BGP needs
    // no dataplane I/O; the TCP transport is driven by `tick`).
    let io = io_a.clone();
    let (ea, eb, route) = drive_bgp_until_route(&mut a, &mut b, &io, 400);
    assert!(ea, "A did not reach Established ({fa:?} <-> {fb:?})");
    assert!(eb, "B did not reach Established ({fa:?} <-> {fb:?})");
    assert!(route, "A's RIB is missing B's 10.2.0.1/32");
    let rb = b
        .rib
        .lookup(ip("10.1.0.1"), "default")
        .expect("B has a BGP route to A's loopback");
    assert_eq!(rb.protocol, "B");
    assert_eq!(rb.next_hop, Some(ip("127.0.0.1")));
    // Message counters moved on both sides, and the session has a
    // real Established timestamp.
    let na = a.bgp.neighbours.get(&ip("127.0.0.2")).expect("A neighbour");
    assert!(na.msg_sent > 0, "A sent BGP messages");
    assert!(na.msg_rcvd > 0, "A received BGP messages");
    assert!(
        na.established_since.is_some(),
        "A has an Established timestamp"
    );
    let nb = b.bgp.neighbours.get(&ip("127.0.0.1")).expect("B neighbour");
    assert!(nb.msg_sent > 0, "B sent BGP messages");
    assert!(nb.msg_rcvd > 0, "B received BGP messages");
    // The show output agrees with the state: EOS prints the state
    // name (`Estab`); IOS-XE prints the received-prefix count for an
    // Established neighbour.
    let out = show::dispatch(&mut a, &["ip", "bgp", "summary"]);
    let peer = "127.0.0.2";
    let shown = match fa {
        Flavour::Eos => out.iter().any(|l| l.contains(peer) && l.contains("Estab")),
        Flavour::Iosxe => out.iter().any(|l| {
            l.contains(peer)
                && l.split_whitespace()
                    .last()
                    .is_some_and(|f| f.chars().all(|c| c.is_ascii_digit()))
        }),
    };
    assert!(
        shown,
        "show ip bgp summary must list B as Established ({fa:?}): {out:?}"
    );
}

#[test]
fn bgp_eos_eos_established_and_rib_exchange() {
    assert_bgp_pair(Flavour::Eos, Flavour::Eos, 17921);
}

#[test]
fn bgp_iosxe_iosxe_established_and_rib_exchange() {
    assert_bgp_pair(Flavour::Iosxe, Flavour::Iosxe, 17922);
}

#[test]
fn bgp_eos_iosxe_cross_flavour_established_and_rib_exchange() {
    assert_bgp_pair(Flavour::Eos, Flavour::Iosxe, 17923);
}

// ---- Config-apply-then-show ------------------------------------------
// Configure the full lab (OSPF + BGP + NAT + ACL + static) through
// the CLI, then assert the show output is built from that real state.

/// The full lab config, written in each flavour's own forms.
fn lab_full_config(flavour: Flavour) -> Vec<String> {
    let (ifname, addr, lo_addr, static_route, acl_header, nat_pool, nat_static) = match flavour {
        Flavour::Eos => (
            "Ethernet1",
            "ip address 10.0.0.1/30",
            "ip address 10.1.0.1/32",
            "ip route 192.168.1.0/24 10.0.0.2 tag 7",
            "ip access-list FILTER",
            "ip nat pool PUB 203.0.113.10 203.0.113.20",
            "ip nat source static 10.0.0.5 203.0.113.5",
        ),
        Flavour::Iosxe => (
            "GigabitEthernet0/0",
            "ip address 10.0.0.1 255.255.255.252",
            "ip address 10.1.0.1 255.255.255.255",
            "ip route 192.168.1.0 255.255.255.0 10.0.0.2 tag 7",
            "ip access-list extended FILTER",
            "ip nat pool PUB 203.0.113.10 203.0.113.20 netmask 255.255.255.0",
            "ip nat inside source static 10.0.0.5 203.0.113.5",
        ),
    };
    let mut cmds: Vec<String> = vec![
        "enable".to_string(),
        "configure terminal".to_string(),
        "hostname lab-rtr".to_string(),
        format!("interface {ifname}"),
        "description uplink".to_string(),
    ];
    if flavour == Flavour::Eos {
        cmds.push("no switchport".to_string());
    }
    cmds.push(addr.to_string());
    cmds.push("no shutdown".to_string());
    cmds.push("exit".to_string());
    cmds.push("interface Loopback0".to_string());
    cmds.push(lo_addr.to_string());
    cmds.push("exit".to_string());
    cmds.push(static_route.to_string());
    cmds.push(acl_header.to_string());
    cmds.push("10 permit tcp any any eq 80".to_string());
    cmds.push("20 deny ip any any".to_string());
    cmds.push("exit".to_string());
    cmds.push(nat_pool.to_string());
    cmds.push(nat_static.to_string());
    cmds.push("router ospf 1".to_string());
    cmds.push("router-id 10.1.0.1".to_string());
    cmds.push("network 10.0.0.0/30 area 0".to_string());
    cmds.push("exit".to_string());
    cmds.push("router bgp 65001".to_string());
    cmds.push("bgp router-id 10.1.0.1".to_string());
    cmds.push("neighbor 10.0.0.2 remote-as 65002".to_string());
    cmds.push("network 10.1.0.1/32".to_string());
    cmds.push("end".to_string());
    cmds
}

#[test]
fn config_apply_then_show() {
    for flavour in [Flavour::Eos, Flavour::Iosxe] {
        let io = Io::capture();
        let mut rt = Router::with_test_ports(flavour, 2);
        for c in lab_full_config(flavour) {
            run_ok(&mut rt, &io, &c);
        }
        // `show ip route` shows the static and the connected routes.
        let out = show_lines(&mut rt, &io, "show ip route");
        assert!(
            out.iter()
                .any(|l| l.contains("192.168.1.0") && l.contains('S')),
            "static route missing from show ip route ({flavour:?}): {out:?}"
        );
        assert!(
            out.iter()
                .any(|l| l.contains("10.0.0.0") && l.contains('C')),
            "connected route missing from show ip route ({flavour:?}): {out:?}"
        );
        // `show ip interface brief` shows the configured addresses.
        let out = show_lines(&mut rt, &io, "show ip interface brief");
        assert!(
            out.iter().any(|l| l.contains("10.0.0.1")),
            "Ethernet1 address missing from brief ({flavour:?}): {out:?}"
        );
        assert!(
            out.iter().any(|l| l.contains("10.1.0.1")),
            "Loopback0 address missing from brief ({flavour:?}): {out:?}"
        );
        // `show access-lists` shows the configured list and rules.
        let out = show_lines(&mut rt, &io, "show access-lists");
        assert!(
            out.iter().any(|l| l.contains("FILTER")),
            "ACL missing from show access-lists ({flavour:?}): {out:?}"
        );
        assert!(
            out.iter().any(|l| l.contains("permit tcp")),
            "ACL rule missing from show access-lists ({flavour:?}): {out:?}"
        );
        // `show running-config` renders the hostname, OSPF and BGP.
        let out = show_lines(&mut rt, &io, "show running-config");
        assert!(out.iter().any(|l| l == "hostname lab-rtr"));
        assert!(out.iter().any(|l| l == "router ospf 1"));
        assert!(out.iter().any(|l| l == "router bgp 65001"));
        assert!(out
            .iter()
            .any(|l| l.contains("neighbor 10.0.0.2 remote-as 65002")));
        // `show ip ospf` / `show ip bgp summary` show the processes
        // running (no neighbours yet — none have been peered).
        let out = show_lines(&mut rt, &io, "show ip ospf");
        assert!(
            out.iter()
                .any(|l| l.contains("ospf 1") || l.contains("OSPF")),
            "OSPF process missing from show ip ospf ({flavour:?}): {out:?}"
        );
        let out = show_lines(&mut rt, &io, "show ip bgp summary");
        assert!(
            out.iter().any(|l| l.contains("65001")),
            "BGP AS missing from show ip bgp summary ({flavour:?}): {out:?}"
        );
    }
}

// ---- Write-memory + restart persistence ------------------------------

/// A unique startup-config path for this test run (parallel tests
/// must not share `/tmp/router-test/startup`).
fn unique_startup_path(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("router-interop-{tag}-{}", std::process::id()))
}

#[test]
fn write_memory_and_restart_persistence() {
    for (flavour, tag) in [(Flavour::Eos, "eos"), (Flavour::Iosxe, "iosxe")] {
        let path = unique_startup_path(tag);
        let _ = std::fs::remove_file(&path);
        let io = Io::capture();
        let mut rt = Router::with_test_ports(flavour, 2);
        rt.config_path = path.clone();
        for c in lab_full_config(flavour) {
            run_ok(&mut rt, &io, &c);
        }
        let before = config::save_lines(&rt);
        // `write memory` through the CLI.
        let out = cli::execute(&mut rt, &io, "write memory");
        assert!(
            !out.iter().any(|l| l.starts_with('%')),
            "write memory failed ({flavour:?}): {out:?}"
        );
        assert!(path.exists(), "startup-config was not written");
        // A fresh router boots from the same startup-config.
        let mut rt2 = Router::with_test_ports(flavour, 2);
        rt2.config_path = path.clone();
        let loaded = config::load_startup(&mut rt2);
        assert!(
            loaded.is_ok(),
            "load_startup failed ({flavour:?}): {loaded:?}"
        );
        assert_eq!(rt2.hostname, "lab-rtr");
        assert!(rt2.ospf.enabled);
        assert!(rt2.bgp.enabled);
        assert_eq!(rt2.ospf.networks.len(), 1);
        assert_eq!(rt2.ospf.networks[0], (ip("10.0.0.0"), 30, 0));
        assert!(rt2.bgp.neighbours.contains_key(&ip("10.0.0.2")));
        assert!(rt2
            .rib
            .routes("default")
            .iter()
            .any(|r| r.prefix == ip("192.168.1.0") && r.protocol == "S"));
        assert!(rt2.acls.lists.contains_key("FILTER"));
        // The reloaded router renders the identical running-config.
        let after = config::save_lines(&rt2);
        assert_eq!(before, after, "running-config changed across restart");
        let _ = std::fs::remove_file(&path);
    }
}

// ---- Negative tests (exact error strings per flavour) ----------------

#[test]
fn negative_error_strings_per_flavour() {
    for (flavour, invalid, incomplete, ambiguous) in [
        (
            Flavour::Eos,
            "% Invalid input",
            "% Invalid input",
            "% Ambiguous command",
        ),
        (
            Flavour::Iosxe,
            "% Invalid input detected at '^' marker.",
            "% Incomplete command.",
            "% Ambiguous command: \"r\"",
        ),
    ] {
        let io = Io::capture();
        // Unknown command (privileged exec).
        let mut rt = Router::with_test_ports(flavour, 2);
        run_ok(&mut rt, &io, "enable");
        assert_eq!(
            cli::execute(&mut rt, &io, "frobnicate"),
            vec![invalid.to_string()]
        );
        // Incomplete command (global config).
        run_ok(&mut rt, &io, "configure terminal");
        assert_eq!(
            cli::execute(&mut rt, &io, "interface"),
            vec![incomplete.to_string()]
        );
        // Ambiguous abbreviation (`ip r` = route / routing).
        assert_eq!(
            cli::execute(&mut rt, &io, "ip r"),
            vec![ambiguous.to_string()]
        );
        // Wrong privilege: `configure terminal` at user exec.
        let mut rt = Router::with_test_ports(flavour, 2);
        assert_eq!(
            cli::execute(&mut rt, &io, "configure terminal"),
            vec![invalid.to_string()]
        );
        // `write memory` at user exec is also rejected.
        assert_eq!(
            cli::execute(&mut rt, &io, "write memory"),
            vec![invalid.to_string()]
        );
        // `traceroute` and `reload` are implemented (W10a): traceroute
        // sends real UDP probes, so in the harness — dataplane
        // disabled — it reports that honestly instead of faking a
        // trace; `reload` acknowledges without re-execing in the
        // harness. Neither is rejected as invalid input.
        run_ok(&mut rt, &io, "enable");
        assert_eq!(
            cli::execute(&mut rt, &io, "traceroute 10.0.0.2"),
            vec!["% Dataplane is disabled; traceroute cannot send packets".to_string()]
        );
        assert_eq!(
            cli::execute(&mut rt, &io, "reload"),
            vec!["Reloading...".to_string()]
        );
    }
}

// ---- Golden-file diffs ------------------------------------------------

/// The golden lab config for the three goldened commands: two
/// interfaces (Ethernet1 up with 10.0.0.1/30, Ethernet2 unconfigured)
/// + Loopback0 10.1.0.1/32 + one static route.
fn golden_router(flavour: Flavour) -> (Router, Arc<Io>) {
    let io = Io::capture();
    let mut rt = Router::with_test_ports(flavour, 2);
    let (ifname, addr, lo_addr, static_route) = match flavour {
        Flavour::Eos => (
            "Ethernet1",
            "ip address 10.0.0.1/30",
            "ip address 10.1.0.1/32",
            "ip route 192.168.1.0/24 10.0.0.2",
        ),
        Flavour::Iosxe => (
            "GigabitEthernet0/0",
            "ip address 10.0.0.1 255.255.255.252",
            "ip address 10.1.0.1 255.255.255.255",
            "ip route 192.168.1.0 255.255.255.0 10.0.0.2",
        ),
    };
    let mut cmds: Vec<String> = vec![
        "enable".to_string(),
        "configure terminal".to_string(),
        "hostname lab-rtr".to_string(),
        format!("interface {ifname}"),
    ];
    if flavour == Flavour::Eos {
        cmds.push("no switchport".to_string());
    }
    cmds.push(addr.to_string());
    cmds.push("no shutdown".to_string());
    cmds.push("exit".to_string());
    cmds.push("interface Loopback0".to_string());
    cmds.push(lo_addr.to_string());
    cmds.push("exit".to_string());
    cmds.push(static_route.to_string());
    cmds.push("end".to_string());
    for c in &cmds {
        run_ok(&mut rt, &io, c);
    }
    (rt, io)
}

/// Normalise the volatile lines of `show version` so the golden is
/// stable across hosts and runs: memory (from /proc/meminfo),
/// uptime, and the copyright year.
fn normalise_version(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .map(|l| {
            if l.starts_with("Uptime: ") {
                "Uptime: <UPTIME>".to_string()
            } else if l.starts_with("Total memory: ") {
                "Total memory: <MEM> kB".to_string()
            } else if l.starts_with("Free memory: ") {
                "Free memory: <MEM> kB".to_string()
            } else if l.contains(" uptime is ") {
                let head = l.split(" uptime is ").next().unwrap_or("");
                format!("{head} uptime is <UPTIME>")
            } else if l.contains(" bytes of memory.") {
                let head = l.split(" with ").next().unwrap_or("");
                format!("{head} with <MEM>K bytes of memory.")
            } else if l.starts_with("Copyright (c) ") {
                // `Copyright (c) <year> by Drones`.
                let rest = l.strip_prefix("Copyright (c) ").unwrap_or("");
                let mut parts = rest.splitn(2, ' ');
                let _year = parts.next();
                let tail = parts.next().unwrap_or("");
                format!("Copyright (c) <YEAR> {tail}")
            } else {
                l.clone()
            }
        })
        .collect()
}

/// Compare real (normalised) output against the golden file, or
/// regenerate the golden when `UPDATE_GOLDENS=1` is set.
fn check_golden(flavour: Flavour, name: &str, lines: &[String]) {
    let dir = match flavour {
        Flavour::Eos => "eos",
        Flavour::Iosxe => "iosxe",
    };
    // The test target's manifest dir is `crates/router-core`; the
    // goldens live at the workspace root (`router/tests/golden/`).
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("tests")
        .join("golden")
        .join(dir)
        .join(format!("{name}.txt"));
    let text = lines.join("\n") + "\n";
    if std::env::var("UPDATE_GOLDENS").is_ok() {
        std::fs::write(&path, &text)
            .unwrap_or_else(|e| panic!("cannot write golden {}: {e}", path.display()));
        return;
    }
    let expected = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read golden {}: {e}", path.display()));
    assert_eq!(
        text, expected,
        "golden mismatch for {dir}/{name}.txt (regenerate with UPDATE_GOLDENS=1)"
    );
}

#[test]
fn golden_show_version() {
    for flavour in [Flavour::Eos, Flavour::Iosxe] {
        let (mut rt, io) = golden_router(flavour);
        let out = show_lines(&mut rt, &io, "show version");
        let norm = normalise_version(&out);
        check_golden(flavour, "show-version", &norm);
    }
}

#[test]
fn golden_show_ip_interface_brief() {
    for flavour in [Flavour::Eos, Flavour::Iosxe] {
        let (mut rt, io) = golden_router(flavour);
        let out = show_lines(&mut rt, &io, "show ip interface brief");
        check_golden(flavour, "show-ip-interface-brief", &out);
    }
}

#[test]
fn golden_show_ip_route() {
    for flavour in [Flavour::Eos, Flavour::Iosxe] {
        let (mut rt, io) = golden_router(flavour);
        let out = show_lines(&mut rt, &io, "show ip route");
        check_golden(flavour, "show-ip-route", &out);
    }
}

// ---- Shipped examples ------------------------------------------------
// The per-router example configs must load into a fresh router with
// no rejected line (rejections are logged to `rt.log` as
// `config: '<line>': <error>`).

#[test]
fn examples_load_cleanly() {
    for (flavour, file, self_ip, lo_ip, peer_ip, peer_as) in [
        (
            Flavour::Eos,
            "eos-lab.conf",
            "10.0.0.1",
            "10.1.0.1",
            "10.0.0.2",
            65002u32,
        ),
        (
            Flavour::Iosxe,
            "iosxe-lab.conf",
            "10.0.0.2",
            "10.2.0.1",
            "10.0.0.1",
            65001u32,
        ),
    ] {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join("examples")
            .join(file);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
        let io = Io::capture();
        let mut rt = Router::with_test_ports(flavour, 2);
        config::load_config(&mut rt, &io, &text);
        let rejected: Vec<&String> = rt
            .log
            .iter()
            .filter(|l| l.starts_with("config: "))
            .collect();
        assert!(
            rejected.is_empty(),
            "{file} has rejected lines: {rejected:?}"
        );
        assert!(rt.ospf.enabled, "{file} must enable OSPF");
        assert!(rt.bgp.enabled, "{file} must enable BGP");
        assert!(rt
            .bgp
            .neighbours
            .get(&ip(peer_ip))
            .is_some_and(|n| n.remote_as == peer_as));
        assert!(rt.rib.routes("default").iter().any(|r| r.protocol == "S"));
        assert!(rt.acls.lists.contains_key("FILTER"));
        assert!(rt
            .interfaces
            .iter()
            .any(|i| i.ipv4.is_some_and(|(a, _)| a == ip(self_ip))));
        assert!(rt
            .loopbacks
            .iter()
            .any(|l| l.ipv4.is_some_and(|(a, _)| a == ip(lo_ip))));
    }
}
