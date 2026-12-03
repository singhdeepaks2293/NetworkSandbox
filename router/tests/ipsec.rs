//! Two-router IPsec proof tests: real IKEv2 handshakes via the
//! real state machines, real encrypted ESP packets over the real
//! dataplane, and SPD enforcement — EOS↔EOS, IOS-XE↔IOS-XE and
//! EOS↔IOS-XE cross-flavour.
//!
//! The two routers are configured entirely through the CLI, the
//! way a user would configure them, and exchange frames over the
//! in-memory wire (`Io::capture` + `dataplane::handle_frame`),
//! the same harness as `tests/interop.rs`. The IKE exchanges are
//! driven by the real daemon tick (`ipsec::tick_ipsec`), which
//! initiates to SPD Protect / tunnel-protected peers, retransmits
//! and runs DPD — nothing in this file drives `IkeSa` directly.
//!
//! Honest limits of this proof (see also DESIGN.md §13c):
//! - No live vendor box and no live strongSwan: both ends are
//!   Drones routers. The open-source check for strongSwan is
//!   reported separately (RFC/NIST vectors in unit tests, crawl
//!   verdict in the research report).
//! - There is no production GRE send path in the forwarding plane
//!   yet (the coordinator drives `encap_protected`), so the VTI
//!   test builds the GRE packet and ESP-protects it explicitly
//!   with the installed transport-mode SA; the return ICMP reply
//!   therefore travels plain (local delivery, no SPD policy on a
//!   VTI router) — the VTI proof is one-way ESP + byte-identical
//!   decrypt, and the file says so where it matters.
//! - NAT-T float to UDP 4500 is not exercised here (no NAT
//!   between the two routers; NAT detection sees no NAT). The
//!   NAT-T code path (non-ESP marker, float, ESP-in-UDP) is
//!   covered by unit tests in `ike_sa` / `ipsec`.

use router_core::cli;
use router_core::dataplane::{handle_frame, Io};
use router_core::flavour::Flavour;
use router_core::ike::ENCR_AES_GCM_16;
use router_core::ike_sa::{ChildSaMode, IkeSaState};
use router_core::ipsec;
use router_core::model::Router;
use router_core::packet::{
    build_eth, build_ipv4, icmp_checksum, parse_eth, parse_ip, parse_ipv4, ETHERTYPE_IPV4,
    PROTO_ICMP,
};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn ip(s: &str) -> u32 {
    parse_ip(s).unwrap()
}

/// Test PKI fixtures (DER, extracted verbatim from the
/// `ike_auth` unit-test constants): a test CA, a leaf cert it
/// signed, and the leaf's PKCS#8 private key.
const CA_DER: &[u8] = include_bytes!("fixtures/ipsec-test-ca.der");
const LEAF_DER: &[u8] = include_bytes!("fixtures/ipsec-test-leaf.der");
const KEY_DER: &[u8] = include_bytes!("fixtures/ipsec-test-key.der");

/// Run a CLI command, asserting it produced no `%` error line.
fn run_ok(rt: &mut Router, io: &Io, cmd: &str) {
    let out = cli::execute(rt, io, cmd);
    for l in &out {
        assert!(!l.starts_with('%'), "command {cmd:?} failed: {l}");
    }
}

fn show_lines(rt: &mut Router, io: &Io, cmd: &str) -> Vec<String> {
    cli::execute(rt, io, cmd)
}

// ---- Lab topology ---------------------------------------------------
// A = 10.0.0.1/30, Loopback0 10.1.0.1/32, LAN 192.168.1.254/24 on
// port 2; B = 10.0.0.2/30, Loopback0 10.2.0.1/32, LAN
// 192.168.2.254/24 on port 2. Static routes (no OSPF — the point
// here is IPsec, and connected + static routes are deterministic).
// Tunnel addresses for VTI tests: 172.16.0.1/30 (A) / .2 (B).

/// Interface names per flavour: (uplink, lan).
fn ifnames(flavour: Flavour) -> (&'static str, &'static str) {
    match flavour {
        Flavour::Eos => ("Ethernet1", "Ethernet2"),
        Flavour::Iosxe => ("GigabitEthernet0/0", "GigabitEthernet0/1"),
    }
}

fn lab_router(flavour: Flavour, self_ip: &str, lo_ip: &str, lan_ip: &str) -> (Router, Arc<Io>) {
    let io = Io::capture();
    let mut rt = Router::with_test_ports(flavour, 2);
    // Base features the daemon has on for a lab box (the crypto
    // CLI enables `ipsec` itself when crypto is configured).
    rt.features.enable_with_deps("ipv4-routing").unwrap();
    rt.features.enable_with_deps("icmp").unwrap();
    rt.features.enable_with_deps("arp").unwrap();
    let (up, lan) = ifnames(flavour);
    let (addr, lo_mask) = match flavour {
        Flavour::Eos => (
            format!("ip address {self_ip}/30"),
            format!("ip address {lo_ip}/32"),
        ),
        Flavour::Iosxe => (
            format!("ip address {self_ip} 255.255.255.252"),
            format!("ip address {lo_ip} 255.255.255.255"),
        ),
    };
    let (peer_lo, peer_lan) = if self_ip == "10.0.0.1" {
        ("10.2.0.1", "192.168.2.0")
    } else {
        ("10.1.0.1", "192.168.1.0")
    };
    let (route_lo, route_lan) = match flavour {
        Flavour::Eos => (
            format!("ip route {peer_lo}/32 10.0.0.{}", if self_ip == "10.0.0.1" { 2 } else { 1 }),
            format!("ip route {peer_lan}/24 10.0.0.{}", if self_ip == "10.0.0.1" { 2 } else { 1 }),
        ),
        Flavour::Iosxe => (
            format!(
                "ip route {peer_lo} 255.255.255.255 10.0.0.{}",
                if self_ip == "10.0.0.1" { 2 } else { 1 }
            ),
            format!(
                "ip route {peer_lan} 255.255.255.0 10.0.0.{}",
                if self_ip == "10.0.0.1" { 2 } else { 1 }
            ),
        ),
    };
    let mut cmds: Vec<String> = vec![
        "enable".to_string(),
        "configure terminal".to_string(),
        format!("interface {up}"),
        "description uplink".to_string(),
    ];
    if flavour == Flavour::Eos {
        cmds.push("no switchport".to_string());
    }
    cmds.push(addr);
    cmds.push("no shutdown".to_string());
    cmds.push("exit".to_string());
    cmds.push(format!("interface {lan}"));
    if flavour == Flavour::Eos {
        cmds.push("no switchport".to_string());
        cmds.push(format!("ip address {lan_ip}/24"));
    } else {
        cmds.push(format!("ip address {lan_ip} 255.255.255.0"));
    }
    cmds.push("no shutdown".to_string());
    cmds.push("exit".to_string());
    cmds.push("interface Loopback0".to_string());
    cmds.push(lo_mask);
    cmds.push("exit".to_string());
    cmds.push(route_lo);
    cmds.push(route_lan);
    cmds.push("end".to_string());
    for c in &cmds {
        run_ok(&mut rt, &io, c);
    }
    (rt, io)
}

/// Learn the ARP entries the lab needs: each router knows the
/// peer's uplink MAC on port 1, and its LAN host's MAC on port 2.
fn learn_arp(a: &mut Router, io_a: &Io, b: &mut Router, io_b: &Io) {
    let _ = (io_a, io_b);
    let now = Instant::now();
    let host_a: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
    let host_b: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
    a.arp.learn(ip("10.0.0.2"), b.interfaces[0].mac, 1, now);
    b.arp.learn(ip("10.0.0.1"), a.interfaces[0].mac, 1, now);
    a.arp.learn(ip("192.168.1.1"), host_a, 2, now);
    b.arp.learn(ip("192.168.2.1"), host_b, 2, now);
    // Tunnel peers also resolve each other (VTI outer packets).
    a.arp.learn(ip("10.0.0.2"), b.interfaces[0].mac, 1, now);
    b.arp.learn(ip("10.0.0.1"), a.interfaces[0].mac, 1, now);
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

/// Like [`pump`], but classifies the inter-router (port 1) IPv4
/// packets before delivering them. Returns `(esp, ike, plain)`:
/// ESP (proto 50), IKE (UDP 500/4500), and any other plain IPv4.
/// ARP frames are not counted. This is the SPD proof: while a
/// crypto map protects the link, `plain` must stay 0 and IKE
/// must stay plain UDP (IKE bypasses the SPD).
fn pump_classified(a: &mut Router, io_a: &Io, b: &mut Router, io_b: &Io) -> (usize, usize, usize) {
    let mut esp = 0usize;
    let mut ike = 0usize;
    let mut plain = 0usize;
    let mut classify = |frame: &[u8]| {
        let Some(eth) = parse_eth(frame) else {
            return;
        };
        if eth.ethertype != ETHERTYPE_IPV4 {
            return;
        }
        let Some(pkt) = parse_ipv4(eth.payload) else {
            return;
        };
        match pkt.proto {
            50 => esp += 1,
            17 => {
                if pkt.payload.len() >= 4 {
                    let dport = u16::from_be_bytes([pkt.payload[2], pkt.payload[3]]);
                    if dport == 500 || dport == 4500 {
                        ike += 1;
                    } else {
                        plain += 1;
                    }
                } else {
                    plain += 1;
                }
            }
            _ => plain += 1,
        }
    };
    for (port, frame) in io_a.take_captured() {
        if port == 1 {
            classify(&frame);
        }
        handle_frame(b, io_b, port, &frame);
    }
    for (port, frame) in io_b.take_captured() {
        if port == 1 {
            classify(&frame);
        }
        handle_frame(a, io_a, port, &frame);
    }
    (esp, ike, plain)
}

fn established(rt: &Router) -> bool {
    rt.ipsec
        .ike_sas
        .iter()
        .any(|s| s.state() == IkeSaState::Established)
}

/// Drive both routers' IPsec ticks (real time) until both sides
/// have an Established IKE SA, or `max_rounds` elapses. Returns
/// the rounds used, plus the (esp, ike, plain) wire counts seen
/// on the inter-router link during the drive.
fn drive_until_established(
    a: &mut Router,
    io_a: &Io,
    b: &mut Router,
    io_b: &Io,
    max_rounds: usize,
) -> Option<(usize, usize, usize, usize)> {
    let mut tot = (0usize, 0usize, 0usize);
    for r in 0..max_rounds {
        let now = Instant::now();
        ipsec::tick_ipsec(a, io_a, now);
        let (e, i, p) = pump_classified(a, io_a, b, io_b);
        tot.0 += e;
        tot.1 += i;
        tot.2 += p;
        ipsec::tick_ipsec(b, io_b, now);
        let (e, i, p) = pump_classified(a, io_a, b, io_b);
        tot.0 += e;
        tot.1 += i;
        tot.2 += p;
        if established(a) && established(b) {
            return Some((r, tot.0, tot.1, tot.2));
        }
    }
    None
}

// ---- Crypto configuration (CLI, per flavour) -----------------------

// Crypto-map parameters that vary between tests.
struct CryptoMapCfg<'a> {
    group: u16,
    encr: &'a str,
    ts: &'a str,
    psk_local: &'a str,
    psk_remote: &'a str,
}

/// Cisco crypto-map PSK config on one router. `encr` is the IKE
/// proposal encryption (`aes-cbc-256` / `aes-gcm-256`); `ts` is
/// the transform-set line (without the leading
/// `crypto ipsec transform-set TS1 `).
fn config_cisco_crypto_map(
    rt: &mut Router,
    io: &Io,
    self_ip: &str,
    peer_ip: &str,
    group: u16,
    encr: &str,
    ts: &str,
) {
    config_cisco_crypto_map_psk(
        rt,
        io,
        self_ip,
        peer_ip,
        CryptoMapCfg {
            group,
            encr,
            ts,
            psk_local: "test-psk-123",
            psk_remote: "test-psk-123",
        },
    );
}

/// Cisco crypto-map PSK config with explicit local/remote keys.
fn config_cisco_crypto_map_psk(
    rt: &mut Router,
    io: &Io,
    self_ip: &str,
    peer_ip: &str,
    cfg: CryptoMapCfg<'_>,
) {
    let CryptoMapCfg {
        group,
        encr,
        ts,
        psk_local,
        psk_remote,
    } = cfg;
    let (up, _) = ifnames(rt.flavour);
    let cmds = [
        "configure terminal".to_string(),
        "crypto ikev2 proposal P1".to_string(),
        format!(" encryption {encr}"),
        " integrity sha256".to_string(),
        " prf sha256".to_string(),
        format!(" group {group}"),
        "exit".to_string(),
        "crypto ikev2 policy POL1".to_string(),
        " proposal P1".to_string(),
        "exit".to_string(),
        "crypto ikev2 keyring KR1".to_string(),
        " peer PEER".to_string(),
        format!("  address {peer_ip}"),
        format!("  pre-shared-key local {psk_local}"),
        format!("  pre-shared-key remote {psk_remote}"),
        "exit".to_string(),
        "exit".to_string(),
        "crypto ikev2 profile PROF1".to_string(),
        " keyring local KR1".to_string(),
        " authentication local pre-share".to_string(),
        " authentication remote pre-share".to_string(),
        format!(" match identity remote address {peer_ip}"),
        format!(" identity local address {self_ip}"),
        "exit".to_string(),
        format!("crypto ipsec transform-set TS1 {ts}"),
        "crypto ipsec profile IP1".to_string(),
        " set transform-set TS1".to_string(),
        " set ikev2-profile PROF1".to_string(),
        "exit".to_string(),
        "crypto map CM1 10 ipsec-isakmp".to_string(),
        format!(" set peer {peer_ip}"),
        " set transform-set TS1".to_string(),
        " set ikev2-profile PROF1".to_string(),
        "exit".to_string(),
        format!("interface {up}"),
        " crypto map CM1".to_string(),
        "exit".to_string(),
        "end".to_string(),
    ];
    for c in &cmds {
        run_ok(rt, io, c);
    }
}

/// Cisco VTI (GRE-over-IPsec, transport mode) PSK config.
fn config_cisco_vti(
    rt: &mut Router,
    io: &Io,
    self_ip: &str,
    peer_ip: &str,
    tun_ip: &str,
    group: u16,
) {
    let cmds = [
        "configure terminal".to_string(),
        "crypto ikev2 proposal P1".to_string(),
        " encryption aes-cbc-256".to_string(),
        " integrity sha256".to_string(),
        " prf sha256".to_string(),
        format!(" group {group}"),
        "exit".to_string(),
        "crypto ikev2 policy POL1".to_string(),
        " proposal P1".to_string(),
        "exit".to_string(),
        "crypto ikev2 keyring KR1".to_string(),
        " peer PEER".to_string(),
        format!("  address {peer_ip}"),
        "  pre-shared-key local test-psk-123".to_string(),
        "  pre-shared-key remote test-psk-123".to_string(),
        "exit".to_string(),
        "exit".to_string(),
        "crypto ikev2 profile PROF1".to_string(),
        " keyring local KR1".to_string(),
        " authentication local pre-share".to_string(),
        " authentication remote pre-share".to_string(),
        format!(" match identity remote address {peer_ip}"),
        format!(" identity local address {self_ip}"),
        "exit".to_string(),
        "crypto ipsec transform-set TS1 esp-aes 256 esp-sha256-hmac mode transport".to_string(),
        "crypto ipsec profile IP1".to_string(),
        " set transform-set TS1".to_string(),
        " set ikev2-profile PROF1".to_string(),
        "exit".to_string(),
        "interface Tunnel0".to_string(),
        format!(" tunnel source {self_ip}"),
        format!(" tunnel destination {peer_ip}"),
        format!(" ip address {tun_ip} 255.255.255.252"),
        " tunnel protection ipsec profile IP1".to_string(),
        "exit".to_string(),
        "end".to_string(),
    ];
    for c in &cmds {
        run_ok(rt, io, c);
    }
}

/// EOS VTI (`ip security`, transport mode) PSK config.
fn config_eos_vti(
    rt: &mut Router,
    io: &Io,
    self_ip: &str,
    peer_ip: &str,
    tun_ip: &str,
    group: u16,
) {
    let cmds = [
        "configure terminal".to_string(),
        "ip security".to_string(),
        " ike policy IKE1".to_string(),
        "  encryption aes256".to_string(),
        "  integrity sha256".to_string(),
        format!("  dh-group {group}"),
        "  ike-lifetime 24".to_string(),
        "  version 2".to_string(),
        "exit".to_string(),
        " sa policy SA1".to_string(),
        "  esp encryption aes256".to_string(),
        "  esp integrity sha256".to_string(),
        "  sa lifetime 8".to_string(),
        "  mode transport".to_string(),
        "exit".to_string(),
        " profile PROF1".to_string(),
        "  ike-policy IKE1".to_string(),
        "  sa-policy SA1".to_string(),
        "  shared-key test-psk-123".to_string(),
        "  connection start".to_string(),
        "exit".to_string(),
        "exit".to_string(),
        "interface Tunnel0".to_string(),
        format!(" tunnel source {self_ip}"),
        format!(" tunnel destination {peer_ip}"),
        format!(" ip address {tun_ip}/30"),
        " ip security profile PROF1".to_string(),
        "exit".to_string(),
        "end".to_string(),
    ];
    for c in &cmds {
        run_ok(rt, io, c);
    }
}

/// Cisco crypto-map RSA cert config (method 14): imports the
/// test DER files from `dir` and configures an RSA-SIG profile
/// (no keyring, no PSK anywhere).
fn config_cisco_cert_map(rt: &mut Router, io: &Io, self_ip: &str, peer_ip: &str, dir: &Path) {
    let (up, _) = ifnames(rt.flavour);
    let ca = dir.join("ca.der").to_string_lossy().to_string();
    let leaf = dir.join("leaf.der").to_string_lossy().to_string();
    let key = dir.join("key.der").to_string_lossy().to_string();
    let cmds = [
        "configure terminal".to_string(),
        format!("crypto pki import CA certificate {ca}"),
        format!("crypto pki import LEAF certificate {leaf}"),
        format!("crypto pki import LEAF key {key}"),
        "crypto ikev2 proposal P1".to_string(),
        " encryption aes-cbc-256".to_string(),
        " integrity sha256".to_string(),
        " prf sha256".to_string(),
        " group 14".to_string(),
        "exit".to_string(),
        "crypto ikev2 policy POL1".to_string(),
        " proposal P1".to_string(),
        "exit".to_string(),
        "crypto ikev2 profile PROF1".to_string(),
        " authentication local rsa-sig".to_string(),
        " authentication remote rsa-sig".to_string(),
        " certificate LEAF".to_string(),
        " pki trustpoint CA".to_string(),
        format!(" match identity remote address {peer_ip}"),
        format!(" identity local address {self_ip}"),
        "exit".to_string(),
        "crypto ipsec transform-set TS1 esp-aes 256 esp-sha256-hmac mode tunnel".to_string(),
        "crypto ipsec profile IP1".to_string(),
        " set transform-set TS1".to_string(),
        " set ikev2-profile PROF1".to_string(),
        "exit".to_string(),
        "crypto map CM1 10 ipsec-isakmp".to_string(),
        format!(" set peer {peer_ip}"),
        " set transform-set TS1".to_string(),
        " set ikev2-profile PROF1".to_string(),
        "exit".to_string(),
        format!("interface {up}"),
        " crypto map CM1".to_string(),
        "exit".to_string(),
        "end".to_string(),
    ];
    for c in &cmds {
        run_ok(rt, io, c);
    }
}

// ---- Traffic helpers -------------------------------------------------

/// Build an ICMP echo request (type 8) with the given payload.
fn icmp_echo(id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut m = vec![8u8, 0, 0, 0];
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(payload);
    let c = icmp_checksum(&m);
    m[2..4].copy_from_slice(&c.to_be_bytes());
    m
}

/// Inject an ICMP echo request as if it arrived from a LAN host
/// on `in_port` (dst MAC = the router's port MAC).
fn inject_echo(
    rt: &mut Router,
    io: &Io,
    in_port: usize,
    src_mac: [u8; 6],
    src: u32,
    dst: u32,
    payload: &[u8],
) {
    let echo = icmp_echo(1, 1, payload);
    let req = build_ipv4(src, dst, PROTO_ICMP, 64, &echo, 1);
    let frame = build_eth(rt.interfaces[in_port - 1].mac, src_mac, ETHERTYPE_IPV4, &req);
    handle_frame(rt, io, in_port, &frame);
}

/// Find the first captured frame on `port` that is an ICMP echo
/// reply, and return its payload bytes (after the 8-byte ICMP
/// header), if any.
fn find_echo_reply(io: &Io, port: usize) -> Option<Vec<u8>> {
    for (p, frame) in io.take_captured() {
        if p != port {
            continue;
        }
        let Some(eth) = parse_eth(&frame) else {
            continue;
        };
        if eth.ethertype != ETHERTYPE_IPV4 {
            continue;
        }
        let Some(pkt) = parse_ipv4(eth.payload) else {
            continue;
        };
        if pkt.proto == PROTO_ICMP && pkt.payload.len() > 8 && pkt.payload[0] == 0 {
            return Some(pkt.payload[8..].to_vec());
        }
    }
    None
}

// ---- Tests ------------------------------------------------------------

#[test]
fn psk_handshake_iosxe_iosxe_crypto_map() {
    let (mut a, io_a) = lab_router(Flavour::Iosxe, "10.0.0.1", "10.1.0.1", "192.168.1.254");
    let (mut b, io_b) = lab_router(Flavour::Iosxe, "10.0.0.2", "10.2.0.1", "192.168.2.254");
    config_cisco_crypto_map(&mut a, &io_a, "10.0.0.1", "10.0.0.2", 14, "aes-cbc-256", "esp-aes 256 esp-sha256-hmac mode tunnel");
    config_cisco_crypto_map(&mut b, &io_b, "10.0.0.2", "10.0.0.1", 14, "aes-cbc-256", "esp-aes 256 esp-sha256-hmac mode tunnel");
    learn_arp(&mut a, &io_a, &mut b, &io_b);
    let (rounds, esp, ike, plain) = drive_until_established(&mut a, &io_a, &mut b, &io_b, 30)
        .expect("IKEv2 handshake must establish on both sides");
    assert!(rounds < 30, "handshake took {rounds} rounds");
    // IKE rode plain UDP 500 (SPD bypass); nothing else crossed
    // the link in cleartext.
    assert!(ike > 0, "IKE packets must have crossed the link");
    assert_eq!(esp, 0, "no ESP before the CHILD SA exists");
    assert_eq!(plain, 0, "no cleartext IPv4 on the protected link, got {plain}");
    // CHILD SAs installed in the SAD on both sides, tunnel mode.
    assert_eq!(a.ipsec.sad.inbound_iter().count(), 1);
    assert_eq!(a.ipsec.sad.outbound_iter().count(), 1);
    assert_eq!(b.ipsec.sad.inbound_iter().count(), 1);
    assert_eq!(b.ipsec.sad.outbound_iter().count(), 1);
    let child_a = &a.ipsec.ike_sas[0].child_sas()[0];
    assert_eq!(child_a.mode, ChildSaMode::Tunnel);
    // The show commands read the same real state.
    let out = show_lines(&mut a, &io_a, "show crypto ikev2 sa");
    assert!(out.iter().any(|l| l.contains("Established")), "{out:?}");
    assert!(out.iter().any(|l| l.contains("dh-group 14")), "{out:?}");
    let out = show_lines(&mut a, &io_a, "show crypto ipsec sa");
    assert!(out.iter().any(|l| l.contains("inbound SPI")), "{out:?}");
    assert!(out.iter().any(|l| l.contains("outbound SPI")), "{out:?}");
}

#[test]
fn psk_handshake_eos_eos_vti() {
    let (mut a, io_a) = lab_router(Flavour::Eos, "10.0.0.1", "10.1.0.1", "192.168.1.254");
    let (mut b, io_b) = lab_router(Flavour::Eos, "10.0.0.2", "10.2.0.1", "192.168.2.254");
    config_eos_vti(&mut a, &io_a, "10.0.0.1", "10.0.0.2", "172.16.0.1", 14);
    config_eos_vti(&mut b, &io_b, "10.0.0.2", "10.0.0.1", "172.16.0.2", 14);
    learn_arp(&mut a, &io_a, &mut b, &io_b);
    let (rounds, _esp, ike, plain) = drive_until_established(&mut a, &io_a, &mut b, &io_b, 30)
        .expect("EOS VTI IKEv2 handshake must establish on both sides");
    assert!(rounds < 30, "handshake took {rounds} rounds");
    assert!(ike > 0, "IKE packets must have crossed the link");
    assert_eq!(plain, 0, "no cleartext IPv4 on the protected link, got {plain}");
    // VTI negotiates transport mode.
    assert_eq!(a.ipsec.ike_sas[0].child_sas()[0].mode, ChildSaMode::Transport);
    assert_eq!(b.ipsec.ike_sas[0].child_sas()[0].mode, ChildSaMode::Transport);
    let out = show_lines(&mut a, &io_a, "show crypto ikev2 sa");
    assert!(out.iter().any(|l| l.contains("Established")), "{out:?}");
}

#[test]
fn psk_handshake_cross_flavour_vti() {
    let (mut a, io_a) = lab_router(Flavour::Eos, "10.0.0.1", "10.1.0.1", "192.168.1.254");
    let (mut b, io_b) = lab_router(Flavour::Iosxe, "10.0.0.2", "10.2.0.1", "192.168.2.254");
    config_eos_vti(&mut a, &io_a, "10.0.0.1", "10.0.0.2", "172.16.0.1", 14);
    config_cisco_vti(&mut b, &io_b, "10.0.0.2", "10.0.0.1", "172.16.0.2", 14);
    learn_arp(&mut a, &io_a, &mut b, &io_b);
    let (rounds, _esp, ike, plain) = drive_until_established(&mut a, &io_a, &mut b, &io_b, 30)
        .expect("cross-flavour VTI handshake must establish on both sides");
    assert!(rounds < 30, "handshake took {rounds} rounds");
    assert!(ike > 0, "IKE packets must have crossed the link");
    assert_eq!(plain, 0, "no cleartext IPv4 on the protected link, got {plain}");
    assert_eq!(a.ipsec.ike_sas[0].child_sas()[0].mode, ChildSaMode::Transport);
    assert_eq!(b.ipsec.ike_sas[0].child_sas()[0].mode, ChildSaMode::Transport);
    assert_eq!(a.ipsec.ike_sas[0].negotiated().unwrap().dh_group, 14);
    assert_eq!(b.ipsec.ike_sas[0].negotiated().unwrap().dh_group, 14);
}

#[test]
fn esp_traffic_crypto_map_iosxe_round_trip() {
    let (mut a, io_a) = lab_router(Flavour::Iosxe, "10.0.0.1", "10.1.0.1", "192.168.1.254");
    let (mut b, io_b) = lab_router(Flavour::Iosxe, "10.0.0.2", "10.2.0.1", "192.168.2.254");
    config_cisco_crypto_map(&mut a, &io_a, "10.0.0.1", "10.0.0.2", 14, "aes-cbc-256", "esp-aes 256 esp-sha256-hmac mode tunnel");
    config_cisco_crypto_map(&mut b, &io_b, "10.0.0.2", "10.0.0.1", 14, "aes-cbc-256", "esp-aes 256 esp-sha256-hmac mode tunnel");
    learn_arp(&mut a, &io_a, &mut b, &io_b);
    drive_until_established(&mut a, &io_a, &mut b, &io_b, 30)
        .expect("handshake must establish before traffic");
    // Drain any DPD leftovers so the wire counts below are only
    // the traffic under test.
    let _ = pump_classified(&mut a, &io_a, &mut b, &io_b);
    let host_a: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
    let payload = b"ipsec-proof-payload-0123456789";
    inject_echo(
        &mut a,
        &io_a,
        2,
        host_a,
        ip("192.168.1.1"),
        ip("10.2.0.1"),
        payload,
    );
    // One pump round moves request A->B and reply B->A (each
    // handle_frame is synchronous); allow a few rounds for DPD.
    let mut tot = (0usize, 0usize, 0usize);
    let mut reply: Option<Vec<u8>> = None;
    for _ in 0..5 {
        let (e, i, p) = pump_classified(&mut a, &io_a, &mut b, &io_b);
        tot.0 += e;
        tot.1 += i;
        tot.2 += p;
        if reply.is_none() {
            reply = find_echo_reply(&io_a, 2);
        }
        if reply.is_some() {
            break;
        }
    }
    // The request and the reply both crossed the inter-router
    // link as ESP, and nothing crossed it in cleartext.
    assert!(tot.0 >= 2, "request + reply must both be ESP, saw {} ESP", tot.0);
    assert_eq!(tot.2, 0, "no cleartext IPv4 on the protected link, got {}", tot.2);
    let reply = reply.expect("ICMP echo reply must come back to the LAN host");
    assert_eq!(reply, payload, "decrypted reply payload must be byte-identical");
    // Counters agree with the wire.
    assert!(a.ipsec.counters.esp_encrypted >= 1, "A must have ESP-encrypted");
    assert!(a.ipsec.counters.esp_decrypted >= 1, "A must have ESP-decrypted the reply");
    assert!(b.ipsec.counters.esp_encrypted >= 1, "B must have ESP-encrypted the reply");
    assert!(b.ipsec.counters.esp_decrypted >= 1, "B must have ESP-decrypted the request");
    let out = show_lines(&mut a, &io_a, "show crypto ipsec sa");
    assert!(out.iter().any(|l| l.contains("IPsec counters: encrypted")), "{out:?}");
}

#[test]
fn esp_traffic_vti_gre_cross_flavour_one_way() {
    // GRE-over-IPsec, EOS↔IOS-XE, transport mode. There is no
    // production GRE send path in the forwarding plane yet, so
    // the test builds the GRE packet and ESP-protects it with
    // the installed transport-mode SA explicitly; the return
    // ICMP reply therefore travels plain (local delivery, no SPD
    // policy on a VTI router). The proof is one-way ESP +
    // byte-identical decrypt — the file's header says so.
    let (mut a, io_a) = lab_router(Flavour::Eos, "10.0.0.1", "10.1.0.1", "192.168.1.254");
    let (mut b, io_b) = lab_router(Flavour::Iosxe, "10.0.0.2", "10.2.0.1", "192.168.2.254");
    config_eos_vti(&mut a, &io_a, "10.0.0.1", "10.0.0.2", "172.16.0.1", 14);
    config_cisco_vti(&mut b, &io_b, "10.0.0.2", "10.0.0.1", "172.16.0.2", 14);
    learn_arp(&mut a, &io_a, &mut b, &io_b);
    drive_until_established(&mut a, &io_a, &mut b, &io_b, 30)
        .expect("VTI handshake must establish before traffic");
    let _ = pump_classified(&mut a, &io_a, &mut b, &io_b);
    // Inner packet: ICMP echo to B's tunnel address.
    let payload = b"gre-over-ipsec-proof";
    let echo = icmp_echo(7, 1, payload);
    let inner = build_ipv4(ip("192.168.1.1"), ip("172.16.0.2"), PROTO_ICMP, 64, &echo, 1);
    let gre = a
        .tunnel
        .encap(0, &inner, router_core::tunnel::GRE_PROTO_IPV4)
        .expect("GRE encap must succeed");
    let esp = ipsec::protect_tunnel_packet(&mut a, 0, &gre).expect("transport SA must protect the GRE packet");
    // The protected packet really is ESP (proto 50) to the peer.
    let esp_ip = parse_ipv4(&esp).expect("protected packet is IPv4");
    assert_eq!(esp_ip.proto, 50, "protected GRE must be ESP");
    assert_eq!(esp_ip.dst, ip("10.0.0.2"));
    // Deliver it to B as a received frame on the uplink.
    let frame = build_eth(
        b.interfaces[0].mac,
        a.interfaces[0].mac,
        ETHERTYPE_IPV4,
        &esp,
    );
    handle_frame(&mut b, &io_b, 1, &frame);
    assert_eq!(b.ipsec.counters.esp_decrypted, 1, "B must decrypt exactly one ESP packet");
    // B decaps the GRE and answers the inner echo; the reply is
    // plain (no GRE send path / no SPD on a VTI router) but its
    // payload proves the decrypt was byte-identical.
    let replies = io_b.take_captured();
    assert_eq!(replies.len(), 1, "B should emit exactly one echo reply, got {}", replies.len());
    let rep = parse_eth(&replies[0].1).unwrap();
    let rep_ip = parse_ipv4(rep.payload).unwrap();
    assert_eq!(rep_ip.proto, PROTO_ICMP);
    assert_eq!(rep_ip.payload[0], 0, "ICMP echo reply");
    assert_eq!(&rep_ip.payload[8..], payload, "decrypted payload must be byte-identical");
}

#[test]
fn dh_group_19_handshake() {
    let (mut a, io_a) = lab_router(Flavour::Iosxe, "10.0.0.1", "10.1.0.1", "192.168.1.254");
    let (mut b, io_b) = lab_router(Flavour::Iosxe, "10.0.0.2", "10.2.0.1", "192.168.2.254");
    config_cisco_crypto_map(&mut a, &io_a, "10.0.0.1", "10.0.0.2", 19, "aes-cbc-256", "esp-aes 256 esp-sha256-hmac mode tunnel");
    config_cisco_crypto_map(&mut b, &io_b, "10.0.0.2", "10.0.0.1", 19, "aes-cbc-256", "esp-aes 256 esp-sha256-hmac mode tunnel");
    learn_arp(&mut a, &io_a, &mut b, &io_b);
    drive_until_established(&mut a, &io_a, &mut b, &io_b, 30)
        .expect("DH group 19 handshake must establish");
    assert_eq!(a.ipsec.ike_sas[0].negotiated().unwrap().dh_group, 19);
    assert_eq!(b.ipsec.ike_sas[0].negotiated().unwrap().dh_group, 19);
    assert_eq!(a.ipsec.ike_sas[0].keys().unwrap(), b.ipsec.ike_sas[0].keys().unwrap());
    let out = show_lines(&mut a, &io_a, "show crypto ikev2 sa");
    assert!(out.iter().any(|l| l.contains("dh-group 19")), "{out:?}");
}

#[test]
fn dh_group_20_handshake() {
    let (mut a, io_a) = lab_router(Flavour::Iosxe, "10.0.0.1", "10.1.0.1", "192.168.1.254");
    let (mut b, io_b) = lab_router(Flavour::Iosxe, "10.0.0.2", "10.2.0.1", "192.168.2.254");
    config_cisco_crypto_map(&mut a, &io_a, "10.0.0.1", "10.0.0.2", 20, "aes-cbc-256", "esp-aes 256 esp-sha256-hmac mode tunnel");
    config_cisco_crypto_map(&mut b, &io_b, "10.0.0.2", "10.0.0.1", 20, "aes-cbc-256", "esp-aes 256 esp-sha256-hmac mode tunnel");
    learn_arp(&mut a, &io_a, &mut b, &io_b);
    drive_until_established(&mut a, &io_a, &mut b, &io_b, 30)
        .expect("DH group 20 handshake must establish");
    assert_eq!(a.ipsec.ike_sas[0].negotiated().unwrap().dh_group, 20);
    assert_eq!(b.ipsec.ike_sas[0].negotiated().unwrap().dh_group, 20);
}

#[test]
fn gcm_handshake_and_traffic() {
    let (mut a, io_a) = lab_router(Flavour::Iosxe, "10.0.0.1", "10.1.0.1", "192.168.1.254");
    let (mut b, io_b) = lab_router(Flavour::Iosxe, "10.0.0.2", "10.2.0.1", "192.168.2.254");
    config_cisco_crypto_map(&mut a, &io_a, "10.0.0.1", "10.0.0.2", 14, "aes-gcm-256", "esp-gcm 256 mode tunnel");
    config_cisco_crypto_map(&mut b, &io_b, "10.0.0.2", "10.0.0.1", 14, "aes-gcm-256", "esp-gcm 256 mode tunnel");
    learn_arp(&mut a, &io_a, &mut b, &io_b);
    drive_until_established(&mut a, &io_a, &mut b, &io_b, 30)
        .expect("AES-GCM handshake must establish");
    assert_eq!(a.ipsec.ike_sas[0].negotiated().unwrap().encr, ENCR_AES_GCM_16);
    assert_eq!(b.ipsec.ike_sas[0].negotiated().unwrap().encr, ENCR_AES_GCM_16);
    let _ = pump_classified(&mut a, &io_a, &mut b, &io_b);
    let host_a: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
    let payload = b"gcm-proof-payload";
    inject_echo(
        &mut a,
        &io_a,
        2,
        host_a,
        ip("192.168.1.1"),
        ip("10.2.0.1"),
        payload,
    );
    let mut reply: Option<Vec<u8>> = None;
    let mut esp_total = 0usize;
    for _ in 0..5 {
        let (e, _, p) = pump_classified(&mut a, &io_a, &mut b, &io_b);
        esp_total += e;
        assert_eq!(p, 0, "no cleartext IPv4 on the protected link");
        if reply.is_none() {
            reply = find_echo_reply(&io_a, 2);
        }
        if reply.is_some() {
            break;
        }
    }
    assert!(esp_total >= 2, "GCM request + reply must both be ESP, saw {esp_total}");
    assert_eq!(reply.expect("GCM echo reply must come back"), payload);
}

#[test]
fn cert_auth_handshake_iosxe() {
    // Both routers present the same test leaf cert and verify
    // each other against the same test CA (RSA, AUTH method 14,
    // RFC 7427). There is no PSK anywhere in this config, so a
    // successful handshake proves certificate auth.
    let dir = std::env::temp_dir().join("drones-ipsec-cert-test");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("ca.der"), CA_DER).unwrap();
    fs::write(dir.join("leaf.der"), LEAF_DER).unwrap();
    fs::write(dir.join("key.der"), KEY_DER).unwrap();
    let (mut a, io_a) = lab_router(Flavour::Iosxe, "10.0.0.1", "10.1.0.1", "192.168.1.254");
    let (mut b, io_b) = lab_router(Flavour::Iosxe, "10.0.0.2", "10.2.0.1", "192.168.2.254");
    config_cisco_cert_map(&mut a, &io_a, "10.0.0.1", "10.0.0.2", &dir);
    config_cisco_cert_map(&mut b, &io_b, "10.0.0.2", "10.0.0.1", &dir);
    learn_arp(&mut a, &io_a, &mut b, &io_b);
    drive_until_established(&mut a, &io_a, &mut b, &io_b, 30)
        .expect("RSA cert handshake (method 14) must establish");
    assert!(a.ipsec.crypto.keyrings.is_empty(), "no keyring: cert auth, not PSK");
    assert_eq!(a.ipsec.sad.inbound_iter().count(), 1);
    assert_eq!(a.ipsec.sad.outbound_iter().count(), 1);
    let out = show_lines(&mut a, &io_a, "show crypto ikev2 sa");
    assert!(out.iter().any(|l| l.contains("Established")), "{out:?}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn spd_drops_traffic_without_sa_and_ike_bypasses_spd() {
    // A protects traffic to B, but B has no crypto config at all:
    // the ICMP echo must be dropped at A's egress (no SA, never
    // cleartext), while IKE still flows in plain UDP 500 — the
    // SPD bypass for IKE.
    let (mut a, io_a) = lab_router(Flavour::Iosxe, "10.0.0.1", "10.1.0.1", "192.168.1.254");
    let (mut b, io_b) = lab_router(Flavour::Iosxe, "10.0.0.2", "10.2.0.1", "192.168.2.254");
    config_cisco_crypto_map(&mut a, &io_a, "10.0.0.1", "10.0.0.2", 14, "aes-cbc-256", "esp-aes 256 esp-sha256-hmac mode tunnel");
    learn_arp(&mut a, &io_a, &mut b, &io_b);
    let host_a: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
    inject_echo(
        &mut a,
        &io_a,
        2,
        host_a,
        ip("192.168.1.1"),
        ip("10.2.0.1"),
        b"must-not-leak",
    );
    let mut tot = (0usize, 0usize, 0usize);
    for _ in 0..5 {
        let now = Instant::now();
        ipsec::tick_ipsec(&mut a, &io_a, now);
        let (e, i, p) = pump_classified(&mut a, &io_a, &mut b, &io_b);
        tot.0 += e;
        tot.1 += i;
        tot.2 += p;
        ipsec::tick_ipsec(&mut b, &io_b, now);
        let (e, i, p) = pump_classified(&mut a, &io_a, &mut b, &io_b);
        tot.0 += e;
        tot.1 += i;
        tot.2 += p;
    }
    assert_eq!(tot.0, 0, "no ESP without an SA");
    assert_eq!(tot.2, 0, "no cleartext IPv4 to the protected peer");
    assert!(tot.1 > 0, "IKE must still flow (SPD bypass for UDP 500)");
    assert!(!established(&a), "no IKE SA can establish against an unconfigured peer");
    assert!(a.ipsec.counters.esp_dropped_no_sa >= 1, "the echo must be dropped for no SA");
    assert!(find_echo_reply(&io_a, 2).is_none(), "no reply can come back");
}

#[test]
fn child_sa_rekey_after_short_lifetime() {
    let (mut a, io_a) = lab_router(Flavour::Iosxe, "10.0.0.1", "10.1.0.1", "192.168.1.254");
    let (mut b, io_b) = lab_router(Flavour::Iosxe, "10.0.0.2", "10.2.0.1", "192.168.2.254");
    config_cisco_crypto_map(&mut a, &io_a, "10.0.0.1", "10.0.0.2", 14, "aes-cbc-256", "esp-aes 256 esp-sha256-hmac mode tunnel");
    config_cisco_crypto_map(&mut b, &io_b, "10.0.0.2", "10.0.0.1", 14, "aes-cbc-256", "esp-aes 256 esp-sha256-hmac mode tunnel");
    // Only A gets the short CHILD SA lifetime (300 s): the rekey
    // margin is 300 s, so A's tick rekeys as soon as age + 300 >=
    // 300 (i.e. on the first tick), while B (default 3600 s)
    // does not rekey. A jump of 100 s keeps A's SA alive
    // (100 < 300, so `sad.reap` does not expire it first) while
    // still satisfying the margin.
    run_ok(&mut a, &io_a, "configure terminal");
    run_ok(&mut a, &io_a, "crypto ipsec security-association lifetime seconds 300");
    run_ok(&mut a, &io_a, "end");
    learn_arp(&mut a, &io_a, &mut b, &io_b);
    drive_until_established(&mut a, &io_a, &mut b, &io_b, 30)
        .expect("handshake must establish before rekey");
    let old_spi = a.ipsec.ike_sas[0].child_sas()[0].spi_out;
    let old_key = a.ipsec.ike_sas[0].child_sas()[0].key_out.clone();
    // One tick with `now` 100 s ahead drives A's rekey — but the
    // first such tick also fires DPD (due on the first tick after
    // establishment), and DPD occupies the single outstanding
    // request window (RFC 7296 §2.3, window size 1), so the
    // rekey is correctly deferred. Pump the DPD exchange to
    // completion, then tick A again: now the window is free and
    // the rekey fires. Only B is ticked in the loop below, so A
    // cannot rekey twice.
    let future = Instant::now() + Duration::from_secs(100);
    ipsec::tick_ipsec(&mut a, &io_a, future);
    pump(&mut a, &io_a, &mut b, &io_b);
    ipsec::tick_ipsec(&mut b, &io_b, future);
    pump(&mut a, &io_a, &mut b, &io_b);
    ipsec::tick_ipsec(&mut a, &io_a, future);
    let mut rekeyed = false;
    for _ in 0..10 {
        pump(&mut a, &io_a, &mut b, &io_b);
        ipsec::tick_ipsec(&mut b, &io_b, future);
        pump(&mut a, &io_a, &mut b, &io_b);
        if a.ipsec.ike_sas[0]
            .child_sas()
            .iter()
            .any(|c| c.rekeyed)
        {
            rekeyed = true;
            break;
        }
    }
    assert!(rekeyed, "the CHILD SA must rekey after its lifetime");
    // One more pump so B's DELETE for the old SPI lands on A.
    pump(&mut a, &io_a, &mut b, &io_b);
    let new_a = a.ipsec.ike_sas[0]
        .child_sas()
        .iter()
        .find(|c| c.rekeyed)
        .unwrap();
    assert_ne!(new_a.spi_out, old_spi, "rekey must allocate a fresh outbound SPI");
    assert_ne!(new_a.key_out, old_key, "rekey must produce fresh keys");
    assert!(a.ipsec.ike_sas[0]
        .child_sas()
        .iter()
        .all(|c| c.spi_out != old_spi));
    // B's matching child (inbound SPI == A's outbound SPI) agrees
    // on the fresh keys.
    let b_child = b.ipsec.ike_sas[0]
        .child_sas()
        .iter()
        .find(|c| c.spi_in == new_a.spi_out)
        .expect("B must have the rekeyed CHILD SA");
    assert_eq!(b_child.key_in, new_a.key_out, "rekeyed keys must agree on both sides");
}



#[test]
fn asymmetric_psk_handshake_crossed_keys() {
    // Local and remote keys are DIFFERENT on each side, crossed:
    // A presents "psk-A" and expects "psk-B"; B presents "psk-B"
    // and expects "psk-A". A successful handshake proves the
    // initiator uses its local key and the responder verifies
    // against its remote key (a single shared key would fail
    // here, and so would using the same key in both directions).
    // The running-config must also round-trip both keys.
    let (mut a, io_a) = lab_router(Flavour::Iosxe, "10.0.0.1", "10.1.0.1", "192.168.1.254");
    let (mut b, io_b) = lab_router(Flavour::Iosxe, "10.0.0.2", "10.2.0.1", "192.168.2.254");
    config_cisco_crypto_map_psk(&mut a, &io_a, "10.0.0.1", "10.0.0.2", CryptoMapCfg { group: 14, encr: "aes-cbc-256", ts: "esp-aes 256 esp-sha256-hmac mode tunnel", psk_local: "psk-A", psk_remote: "psk-B" });
    config_cisco_crypto_map_psk(&mut b, &io_b, "10.0.0.2", "10.0.0.1", CryptoMapCfg { group: 14, encr: "aes-cbc-256", ts: "esp-aes 256 esp-sha256-hmac mode tunnel", psk_local: "psk-B", psk_remote: "psk-A" });
    let cfg = show_lines(&mut a, &io_a, "show running-config");
    assert!(cfg.iter().any(|l| l.contains("pre-shared-key local psk-A")), "{cfg:?}");
    assert!(cfg.iter().any(|l| l.contains("pre-shared-key remote psk-B")), "{cfg:?}");
    learn_arp(&mut a, &io_a, &mut b, &io_b);
    drive_until_established(&mut a, &io_a, &mut b, &io_b, 30)
        .expect("crossed-PSK handshake must establish");
    assert_eq!(a.ipsec.ike_sas[0].keys().unwrap(), b.ipsec.ike_sas[0].keys().unwrap());
}
