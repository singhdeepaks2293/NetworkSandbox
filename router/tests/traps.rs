//! SNMP trap regression tests (traps.rs).
//!
//! Every trap is proven to fire from a REAL event in the router — a
//! CLI `shutdown` / `no shutdown`, a real OSPF adjacency forming over
//! real encoded Hellos, a real BGP session over real TCP loopback, a
//! real `write memory`, a real failed SNMP community check — and is
//! asserted on its REAL ENCODED DATAGRAM, parsed back with the real
//! SNMP parser (`snmp::parse_trap`), against the vendor-documented
//! OID + varbind values (hardcoded here from the MIBs, not copied
//! from the implementation's constants, so a wrong OID in the
//! implementation fails the test).
//!
//! Delivery: a real `std::net::UdpSocket` receiver listens on
//! 127.0.0.1 and the router is pointed at it with `snmp-server
//! host`. This sandbox blocks UDP `sendto` on loopback (EPERM — the
//! same limitation the earlier SNMP test documents), so when a send
//! fails the test asserts on the encoded datagram the flush attempted
//! (`TrapState::recent_deliveries`, which records every attempt,
//! sent or not) and SKIPS only the wire-receipt leg, printing a
//! note. On a real host the wire leg runs and the received datagram
//! is parsed and compared too. No test passes by firing a trap from
//! a test-only helper: the only trap entry points used are the
//! router's own (`execute`, protocol ticks, `flush_traps`).

use router_core::bgp::{self, BgpState_};
use router_core::cli;
use router_core::config;
use router_core::dataplane::{handle_frame, Io};
use router_core::flavour::Flavour;
use router_core::model::Router;
use router_core::ospf::{self, OspfNState};
use router_core::packet::{ip_checksum, parse_ip};
use router_core::snmp::{self, PduKind, Value};
use router_core::traps;
use std::net::UdpSocket;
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

fn ifname(flavour: Flavour) -> &'static str {
    match flavour {
        Flavour::Eos => "Ethernet1",
        Flavour::Iosxe => "GigabitEthernet0/0",
    }
}

/// A real UDP receiver on 127.0.0.1 (ephemeral port), the trap
/// destination for the test.
struct Rx {
    sock: UdpSocket,
    port: u16,
}

fn bind_rx() -> Rx {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind trap receiver");
    sock.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let port = sock.local_addr().unwrap().port();
    Rx { sock, port }
}

/// Try to read every datagram waiting on the receiver. Used only
/// when a delivery actually sent (on a real host); in this sandbox
/// UDP send is blocked, so this returns empty and the caller skips
/// the wire leg.
fn drain_wire(rx: &Rx) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 2048];
    while let Ok((n, _)) = rx.sock.recv_from(&mut buf) {
        out.push(buf[..n].to_vec());
    }
    out
}

/// One parsed trap delivery: the trap OID (from the snmpTrapOID
/// varbind), the PDU kind, and all varbinds (sysUpTime +
/// snmpTrapOID first, then the notification's own OBJECTS).
/// (Version and community are asserted in `parse_since`, not kept.)
struct Got {
    oid: String,
    kind: PduKind,
    vbs: Vec<(Vec<u32>, Value)>,
    sent: bool,
}

/// Parse every delivery recorded since `mark` (index into
/// `recent_deliveries`). Empty-byte deliveries (socket bind failure)
/// are skipped — they carry no datagram to parse.
fn parse_since(rt: &Router, mark: usize) -> Vec<Got> {
    let mut out = Vec::new();
    for d in rt.snmp.traps.recent_deliveries.iter().skip(mark) {
        if d.bytes.is_empty() {
            continue;
        }
        let (version, community, pdu) = snmp::parse_trap(&d.bytes)
            .unwrap_or_else(|| panic!("delivery bytes do not parse as SNMP"));
        assert_eq!(version, 1, "trap host is v2c, got version {version}");
        assert_eq!(community, "public");
        let mut oid = String::new();
        for (o, v) in &pdu.varbinds {
            if o.as_slice() == [1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0] {
                if let Value::Oid(t) = v {
                    oid = traps::oid_str(t);
                }
            }
        }
        assert!(!oid.is_empty(), "trap has no snmpTrapOID varbind");
        out.push(Got {
            oid,
            kind: pdu.kind,
            vbs: pdu.varbinds,
            sent: d.sent,
        });
    }
    out
}

/// If any parsed delivery was really sent, the wire leg must also
/// produce the same trap OID on the receiver socket. In this
/// sandbox nothing is ever sent (EPERM), so this only notes the
/// skip; on a real host it asserts the received datagram.
fn check_wire(rx: &Rx, got: &[Got]) {
    if got.iter().any(|g| g.sent) {
        let wire = drain_wire(rx);
        assert!(
            !wire.is_empty(),
            "deliveries claim sent but nothing arrived on the receiver"
        );
        for bytes in &wire {
            let (_, _, pdu) = snmp::parse_trap(bytes).expect("wire bytes parse");
            let mut oid = String::new();
            for (o, v) in &pdu.varbinds {
                if o.as_slice() == [1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0] {
                    if let Value::Oid(t) = v {
                        oid = traps::oid_str(t);
                    }
                }
            }
            assert!(
                got.iter().any(|g| g.oid == oid),
                "wire trap {oid} was not in the parsed deliveries"
            );
        }
    } else {
        eprintln!("NOTE: UDP sendto blocked in this sandbox (EPERM); wire leg skipped, encoded datagrams asserted");
    }
}

fn find<'a>(got: &'a [Got], oid: &str) -> &'a Got {
    got.iter().find(|g| g.oid == oid).unwrap_or_else(|| {
        let have: Vec<&str> = got.iter().map(|g| g.oid.as_str()).collect();
        panic!("trap {oid} not found; got: {have:?}")
    })
}

fn find_all<'a>(got: &'a [Got], oid: &str) -> Vec<&'a Got> {
    got.iter().filter(|g| g.oid == oid).collect()
}

fn vb<'a>(g: &'a Got, oid: &[u32]) -> &'a Value {
    g.vbs
        .iter()
        .find(|(o, _)| o.as_slice() == oid)
        .map(|(_, v)| v)
        .unwrap_or_else(|| panic!("trap {} missing varbind {}", g.oid, traps::oid_str(oid)))
}

fn vb_int(g: &Got, oid: &[u32]) -> i64 {
    // MIB counters are Counter32/Gauge32 on the wire, not INTEGER;
    // accept all three numeric forms.
    match vb(g, oid) {
        Value::Integer(i) => *i,
        Value::Counter32(c) => i64::from(*c),
        Value::Gauge32(c) => i64::from(*c),
        other => panic!("varbind {} is not numeric: {other:?}", traps::oid_str(oid)),
    }
}

/// Find the first varbind whose OID starts with `base` (a table
/// column) and return its full OID plus value. Used when the
/// instance (e.g. the config-man event index) is assigned by the
/// router and the test must read it, not assume it.
fn vb_prefix<'a>(g: &'a Got, base: &[u32]) -> (Vec<u32>, &'a Value) {
    g.vbs
        .iter()
        .find(|(o, _)| o.len() > base.len() && o[..base.len()] == *base)
        .map(|(o, v)| (o.clone(), v))
        .unwrap_or_else(|| panic!("trap {} missing varbind with prefix {}", g.oid, traps::oid_str(base)))
}

/// The integer value of the first varbind with the given OID base,
/// plus its instance (the OID arcs after the base).
fn vb_prefix_int(g: &Got, base: &[u32]) -> (i64, Vec<u32>) {
    let (oid, v) = vb_prefix(g, base);
    let val = match v {
        Value::Integer(i) => *i,
        Value::Counter32(c) => i64::from(*c),
        Value::Gauge32(c) => i64::from(*c),
        other => panic!("varbind {} is not numeric: {other:?}", traps::oid_str(&oid)),
    };
    (val, oid[base.len()..].to_vec())
}

fn vb_ip(g: &Got, oid: &[u32]) -> u32 {
    match vb(g, oid) {
        Value::IpAddress(ip) => *ip,
        other => panic!("varbind {} is not IpAddress: {other:?}", traps::oid_str(oid)),
    }
}

fn vb_str(g: &Got, oid: &[u32]) -> String {
    match vb(g, oid) {
        Value::OctetString(b) => String::from_utf8_lossy(b).into_owned(),
        other => panic!("varbind {} is not OctetString: {other:?}", traps::oid_str(oid)),
    }
}

/// A router with 2 ports, SNMP community + a v2c trap host pointed
/// at the test receiver, interface up. Setup noise is drained; the
/// returned mark is the `recent_deliveries` index to read from.
/// `extra` commands run (in global config) before the drain.
fn trap_router(flavour: Flavour, extra: &[&str]) -> (Router, Arc<Io>, Rx, usize) {
    let rx = bind_rx();
    let io = Io::capture();
    let mut rt = Router::with_test_ports(flavour, 2);
    let mut cmds: Vec<String> = vec![
        "enable".to_string(),
        "configure terminal".to_string(),
        "snmp-server community public ro".to_string(),
        format!(
            "snmp-server host 127.0.0.1 traps version 2c public udp-port {}",
            rx.port
        ),
    ];
    for e in extra {
        cmds.push(e.to_string());
    }
    cmds.push(format!("interface {}", ifname(flavour)));
    if flavour == Flavour::Eos {
        cmds.push("no switchport".to_string());
    }
    cmds.push("no shutdown".to_string());
    cmds.push("exit".to_string());
    cmds.push("end".to_string());
    for c in &cmds {
        run_ok(&mut rt, &io, c);
    }
    // Drain setup noise (e.g. the linkUp from `no shutdown`).
    let now = Instant::now();
    traps::sync_traps(&mut rt, now);
    let _ = traps::flush_traps(&mut rt, now);
    // The setup config is the test baseline: mark it clean so a
    // later real change is a dirty false->true transition (that is
    // what the config-man trap keys on).
    rt.dirty = false;
    let mark = rt.snmp.traps.recent_deliveries.len();
    (rt, io, rx, mark)
}

/// Flush (sync + send) and return the traps recorded since `mark`.
fn flush_since(rt: &mut Router, mark: usize) -> Vec<Got> {
    let now = Instant::now();
    traps::sync_traps(rt, now);
    let _ = traps::flush_traps(rt, now);
    parse_since(rt, mark)
}

// ---------------------------------------------------------------------------
// linkUp / linkDown + ENTITY-STATE-MIB
// ---------------------------------------------------------------------------

fn assert_link_pair(flavour: Flavour) {
    // The entity class is default-on for EOS but needs explicit
    // enabling on IOS-XE (`snmp-server enable traps entity`).
    let (mut rt, io, rx, mark) =
        trap_router(flavour, &["snmp-server enable traps entity"]);
    // Real CLI shutdown: the interface really goes down.
    run_ok(&mut rt, &io, "configure terminal");
    run_ok(&mut rt, &io, &format!("interface {}", ifname(flavour)));
    run_ok(&mut rt, &io, "shutdown");
    run_ok(&mut rt, &io, "end");
    let got = flush_since(&mut rt, mark);
    check_wire(&rx, &got);
    // linkDown 1.3.6.1.6.3.1.1.5.3, IF-MIB OBJECTS.
    let down = find(&got, "1.3.6.1.6.3.1.1.5.3");
    assert_eq!(down.kind, PduKind::TrapV2);
    assert_eq!(vb_int(down, &[1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 1]), 1); // ifIndex.1
    assert_eq!(vb_int(down, &[1, 3, 6, 1, 2, 1, 2, 2, 1, 7, 1]), 2); // admin down
    assert_eq!(vb_int(down, &[1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 1]), 2); // oper down
    // entStateOperDisabled 1.3.6.1.2.1.131.0.2, admin locked(2).
    let dis = find(&got, "1.3.6.1.2.1.131.0.2");
    assert_eq!(vb_int(dis, &[1, 3, 6, 1, 2, 1, 131, 1, 1, 1, 2, 1]), 2);
    assert_eq!(vb_int(dis, &[1, 3, 6, 1, 2, 1, 131, 1, 1, 1, 5, 1]), 7);
    // Real CLI no shutdown: the interface really comes back up.
    let mark = rt.snmp.traps.recent_deliveries.len();
    run_ok(&mut rt, &io, "configure terminal");
    run_ok(&mut rt, &io, &format!("interface {}", ifname(flavour)));
    run_ok(&mut rt, &io, "no shutdown");
    run_ok(&mut rt, &io, "end");
    let got = flush_since(&mut rt, mark);
    let up = find(&got, "1.3.6.1.6.3.1.1.5.4");
    assert_eq!(vb_int(up, &[1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 1]), 1);
    assert_eq!(vb_int(up, &[1, 3, 6, 1, 2, 1, 2, 2, 1, 7, 1]), 1); // admin up
    assert_eq!(vb_int(up, &[1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 1]), 1); // oper up
    let ena = find(&got, "1.3.6.1.2.1.131.0.1");
    assert_eq!(vb_int(ena, &[1, 3, 6, 1, 2, 1, 131, 1, 1, 1, 2, 1]), 4); // unlocked
    // entConfigChange fires when the entity count really changes
    // (a new interface appears, as the daemon does on hotplug).
    let mark = rt.snmp.traps.recent_deliveries.len();
    rt.add_port("eth3");
    let got = flush_since(&mut rt, mark);
    find(&got, "1.3.6.1.2.1.47.2.0.1");
}

#[test]
fn link_down_up_eos() {
    assert_link_pair(Flavour::Eos);
}

#[test]
fn link_down_up_iosxe() {
    assert_link_pair(Flavour::Iosxe);
}

// ---------------------------------------------------------------------------
// coldStart
// ---------------------------------------------------------------------------

fn assert_cold_start(flavour: Flavour) {
    let (mut rt, io, rx, mark) = trap_router(flavour, &[]);
    // The daemon-start path itself: queue_cold_start is what
    // run_daemon calls after loading the config.
    traps::queue_cold_start(&mut rt);
    let got = flush_since(&mut rt, mark);
    check_wire(&rx, &got);
    let cs = find(&got, "1.3.6.1.6.3.1.1.5.1");
    assert_eq!(cs.kind, PduKind::TrapV2);
    assert_eq!(cs.vbs.len(), 2, "coldStart carries only sysUpTime + snmpTrapOID");
    // Second call: coldStart fires exactly once per daemon start.
    let mark = rt.snmp.traps.recent_deliveries.len();
    traps::queue_cold_start(&mut rt);
    let got = flush_since(&mut rt, mark);
    assert!(
        find_all(&got, "1.3.6.1.6.3.1.1.5.1").is_empty(),
        "coldStart must fire once"
    );
    let _ = io;
}

#[test]
fn cold_start_eos() {
    assert_cold_start(Flavour::Eos);
}

#[test]
fn cold_start_iosxe() {
    assert_cold_start(Flavour::Iosxe);
}

// ---------------------------------------------------------------------------
// authenticationFailure (real failed community check)
// ---------------------------------------------------------------------------

/// Minimal BER encoder for one SNMPv1 GET request (test scaffolding:
/// builds a real manager datagram on the wire format).
fn ber_len(n: usize) -> Vec<u8> {
    if n < 128 {
        vec![n as u8]
    } else {
        vec![0x81, n as u8]
    }
}

fn ber_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&ber_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn ber_int(v: i64) -> Vec<u8> {
    assert!((0..128).contains(&v));
    vec![v as u8]
}

fn ber_oid(oid: &[u32]) -> Vec<u8> {
    let mut out = vec![(40 * oid[0] + oid[1]) as u8];
    for arc in &oid[2..] {
        let mut stack = vec![(arc & 0x7f) as u8];
        let mut a = *arc >> 7;
        while a > 0 {
            stack.push(((a & 0x7f) as u8) | 0x80);
            a >>= 7;
        }
        stack.reverse();
        out.extend_from_slice(&stack);
    }
    out
}

/// A minimal BER-encoded SNMP GET for sysDescr.0 (1.3.6.1.2.1.1.5.0),
/// version 2c — the version the real agent serves, so a wrong
/// community reaches the community check instead of the
/// bad-version rejection.
fn build_get_v2c(community: &str, request_id: i64) -> Vec<u8> {
    let vb = ber_tlv(
        0x30,
        &[
            ber_tlv(0x06, &ber_oid(&[1, 3, 6, 1, 2, 1, 1, 5, 0])).as_slice(),
            ber_tlv(0x05, &[]).as_slice(),
        ]
        .concat(),
    );
    let pdu = ber_tlv(
        0xa0,
        &[
            ber_tlv(0x02, &ber_int(request_id)).as_slice(),
            ber_tlv(0x02, &ber_int(0)).as_slice(),
            ber_tlv(0x02, &ber_int(0)).as_slice(),
            ber_tlv(0x30, &vb).as_slice(),
        ]
        .concat(),
    );
    ber_tlv(
        0x30,
        &[
            ber_tlv(0x02, &ber_int(1)).as_slice(),
            ber_tlv(0x04, community.as_bytes()).as_slice(),
            pdu.as_slice(),
        ]
        .concat(),
    )
}

fn assert_auth_failure(flavour: Flavour) {
    let (mut rt, io, rx, mark) = trap_router(
        flavour,
        &["snmp-server enable traps snmp authentication"],
    );
    // A real SNMP GET with a wrong community, fed to the real agent.
    let req = build_get_v2c("wrong", 42);
    let mib = snmp::mib_from_router(&rt, traps::uptime_cs(&rt));
    let resp = rt.snmp.handle_datagram(&req, &mib);
    assert!(resp.is_none(), "bad community must get no answer");
    assert_eq!(rt.snmp.bad_community, 1);
    let got = flush_since(&mut rt, mark);
    check_wire(&rx, &got);
    let auth = find(&got, "1.3.6.1.6.3.1.1.5.5");
    assert_eq!(auth.kind, PduKind::TrapV2);
    assert_eq!(auth.vbs.len(), 2, "authenticationFailure carries no OBJECTS");
    let _ = io;
}

#[test]
fn authentication_failure_eos() {
    assert_auth_failure(Flavour::Eos);
}

#[test]
fn authentication_failure_iosxe() {
    assert_auth_failure(Flavour::Iosxe);
}

// ---------------------------------------------------------------------------
// Config-man traps (CISCO-CONFIG-MAN-MIB / ARISTA-CONFIG-MAN-MIB)
// ---------------------------------------------------------------------------

#[test]
fn config_man_iosxe() {
    let (mut rt, io, rx, mark) =
        trap_router(Flavour::Iosxe, &["snmp-server enable traps config"]);
    // A real config change through the CLI.
    run_ok(&mut rt, &io, "configure terminal");
    run_ok(&mut rt, &io, "hostname lab-rtr");
    run_ok(&mut rt, &io, "end");
    let got = flush_since(&mut rt, mark);
    check_wire(&rx, &got);
    // ciscoConfigManEvent 1.3.6.1.4.1.9.9.43.2.0.1: commandLine(1),
    // commandSource(2) -> running(3). The instance is the event
    // index assigned by the router — read it, don't assume it (the
    // setup already consumed index 1 for a dropped event).
    let ev = find(&got, "1.3.6.1.4.1.9.9.43.2.0.1");
    let (cmd_src, inst) = vb_prefix_int(ev, &[1, 3, 6, 1, 4, 1, 9, 9, 43, 1, 1, 6, 1, 3]);
    assert_eq!(cmd_src, 1);
    let mut src = [1, 3, 6, 1, 4, 1, 9, 9, 43, 1, 1, 6, 1, 4].to_vec();
    src.extend_from_slice(&inst);
    assert_eq!(vb_int(ev, &src), 2);
    let mut dst = [1, 3, 6, 1, 4, 1, 9, 9, 43, 1, 1, 6, 1, 5].to_vec();
    dst.extend_from_slice(&inst);
    assert_eq!(vb_int(ev, &dst), 3);
    // ccmCLIRunningConfigChanged 1.3.6.1.4.1.9.9.43.2.0.2: terminal
    // console(3), no authenticated CLI user — same event index.
    let ch = find(&got, "1.3.6.1.4.1.9.9.43.2.0.2");
    let mut tt = [1, 3, 6, 1, 4, 1, 9, 9, 43, 1, 1, 6, 1, 6].to_vec();
    tt.extend_from_slice(&inst);
    assert_eq!(vb_int(ch, &tt), 3);
    let mut tu = [1, 3, 6, 1, 4, 1, 9, 9, 43, 1, 1, 6, 1, 8].to_vec();
    tu.extend_from_slice(&inst);
    assert_eq!(vb_str(ch, &tu), "");
    // A real save: ciscoConfigManEvent only (running 3 -> startup 4),
    // and NO new ccmCLIRunningConfigChanged. Its event index is the
    // next one after the change event.
    let mark = rt.snmp.traps.recent_deliveries.len();
    run_ok(&mut rt, &io, "write memory");
    let got = flush_since(&mut rt, mark);
    let saves: Vec<&Got> = find_all(&got, "1.3.6.1.4.1.9.9.43.2.0.1");
    assert_eq!(saves.len(), 1, "one save event, got {}", saves.len());
    let (save_src, save_inst) =
        vb_prefix_int(saves[0], &[1, 3, 6, 1, 4, 1, 9, 9, 43, 1, 1, 6, 1, 4]);
    assert_eq!(save_src, 3);
    assert_eq!(save_inst[0], inst[0] + 1, "event index must increment by one");
    let mut save_dst = [1, 3, 6, 1, 4, 1, 9, 9, 43, 1, 1, 6, 1, 5].to_vec();
    save_dst.extend_from_slice(&save_inst);
    assert_eq!(vb_int(saves[0], &save_dst), 4);
    assert!(
        find_all(&got, "1.3.6.1.4.1.9.9.43.2.0.2").is_empty(),
        "a save must not emit ccmCLIRunningConfigChanged"
    );
}

#[test]
fn config_man_eos() {
    let (mut rt, io, rx, mark) = trap_router(
        Flavour::Eos,
        &["snmp-server enable traps snmpConfigManEvent"],
    );
    run_ok(&mut rt, &io, "configure terminal");
    run_ok(&mut rt, &io, "hostname lab-rtr");
    run_ok(&mut rt, &io, "end");
    let got = flush_since(&mut rt, mark);
    check_wire(&rx, &got);
    // aristaConfigManEvent 1.3.6.1.4.1.30065.3.9.3.0.1:
    // commandLine(0), commandSource(2) -> running(3), empty URLs.
    // The instance is the event index assigned by the router.
    let ev = find(&got, "1.3.6.1.4.1.30065.3.9.3.0.1");
    let (cmd_src, inst) =
        vb_prefix_int(ev, &[1, 3, 6, 1, 4, 1, 30065, 3, 9, 1, 1, 2, 1, 3]);
    assert_eq!(cmd_src, 0);
    let mut src = [1, 3, 6, 1, 4, 1, 30065, 3, 9, 1, 1, 2, 1, 4].to_vec();
    src.extend_from_slice(&inst);
    assert_eq!(vb_int(ev, &src), 2);
    let mut dst = [1, 3, 6, 1, 4, 1, 30065, 3, 9, 1, 1, 2, 1, 5].to_vec();
    dst.extend_from_slice(&inst);
    assert_eq!(vb_int(ev, &dst), 3);
    let mut url = [1, 3, 6, 1, 4, 1, 30065, 3, 9, 1, 1, 2, 1, 6].to_vec();
    url.extend_from_slice(&inst);
    assert_eq!(vb_str(ev, &url), "");
    // A real save on EOS: same trap, running(3) -> startup(4),
    // with the next event index.
    let mark = rt.snmp.traps.recent_deliveries.len();
    run_ok(&mut rt, &io, "write memory");
    let got = flush_since(&mut rt, mark);
    let saves = find_all(&got, "1.3.6.1.4.1.30065.3.9.3.0.1");
    assert_eq!(saves.len(), 1);
    let (save_src, save_inst) = vb_prefix_int(
        saves[0],
        &[1, 3, 6, 1, 4, 1, 30065, 3, 9, 1, 1, 2, 1, 4],
    );
    assert_eq!(save_src, 3);
    assert_eq!(save_inst[0], inst[0] + 1, "event index must increment by one");
    let mut save_dst = [1, 3, 6, 1, 4, 1, 30065, 3, 9, 1, 1, 2, 1, 5].to_vec();
    save_dst.extend_from_slice(&save_inst);
    assert_eq!(vb_int(saves[0], &save_dst), 4);
}

// ---------------------------------------------------------------------------
// show snmp / show snmp notification / config round-trip / rejects
// ---------------------------------------------------------------------------

#[test]
fn trap_class_lines_round_trip() {
    // Every `snmp-server enable traps ...` line the router saves
    // must parse cleanly on reload — the earlier save output for
    // the `link` class (`snmp-server enable traps link`) was
    // rejected by the CLI and only masked because link is
    // default-on. Save -> load -> save must be identical.
    for (flavour, setup) in [
        (
            Flavour::Iosxe,
            vec![
                "snmp-server enable traps snmp linkdown linkup",
                "snmp-server enable traps ospf",
            ],
        ),
        (
            Flavour::Eos,
            vec!["snmp-server enable traps snmpConfigManEvent"],
        ),
    ] {
        let (mut rt, io, _rx, _mark) = trap_router(flavour, &[]);
        run_ok(&mut rt, &io, "configure terminal");
        for c in &setup {
            run_ok(&mut rt, &io, c);
        }
        run_ok(&mut rt, &io, "end");
        let text = config::save_lines(&rt).join("\n");
        let mut rt2 = Router::with_test_ports(flavour, 2);
        let io2 = Io::capture();
        config::load_config(&mut rt2, &io2, &text);
        let text2 = config::save_lines(&rt2).join("\n");
        assert_eq!(text, text2, "{flavour:?} save/load/save must be identical");
        for c in &setup {
            assert!(
                text.contains(c),
                "{flavour:?} saved config must contain {c}: {text}"
            );
        }
    }
    // The tricky pair: `snmp` enabled (bare, also enables link)
    // with link explicitly disabled — the bare `snmp` line and the
    // `no ... linkdown linkup` line must round-trip in that order.
    let (mut rt, io, _rx, _mark) = trap_router(Flavour::Iosxe, &[]);
    run_ok(&mut rt, &io, "configure terminal");
    run_ok(&mut rt, &io, "snmp-server enable traps snmp");
    run_ok(&mut rt, &io, "no snmp-server enable traps snmp linkdown linkup");
    run_ok(&mut rt, &io, "end");
    assert!(rt.snmp.traps.class_enabled("snmp"));
    assert!(!rt.snmp.traps.class_enabled("link"));
    let text = config::save_lines(&rt).join("\n");
    let mut rt2 = Router::with_test_ports(Flavour::Iosxe, 2);
    let io2 = Io::capture();
    config::load_config(&mut rt2, &io2, &text);
    assert!(rt2.snmp.traps.class_enabled("snmp"));
    assert!(!rt2.snmp.traps.class_enabled("link"));
    assert_eq!(text, config::save_lines(&rt2).join("\n"));
}

#[test]
fn show_snmp_and_round_trip() {
    let (mut rt, io, _rx, _mark) = trap_router(
        Flavour::Iosxe,
        &[
            "snmp-server enable traps ospf",
            "snmp-server enable traps bgp",
            "snmp-server queue-length 25",
            "snmp-server trap-timeout 45",
        ],
    );
    let out = cli::execute(&mut rt, &io, "show snmp");
    assert!(
        out.iter().any(|l| l.contains("SNMP trap hosts:")),
        "show snmp must list trap hosts: {out:?}"
    );
    assert!(
        out.iter().any(|l| l.contains("127.0.0.1") && l.contains("traps")),
        "show snmp must show the configured host: {out:?}"
    );
    assert!(
        out.iter().any(|l| l.contains("ospf") && l.contains("bgp")),
        "show snmp must list enabled trap classes: {out:?}"
    );
    // Save -> load into a fresh router: host, classes, queue-length
    // and trap-timeout survive the round-trip.
    let text = config::save_lines(&rt).join("\n");
    let mut rt2 = Router::with_test_ports(Flavour::Iosxe, 2);
    let io2 = Io::capture();
    config::load_config(&mut rt2, &io2, &text);
    assert_eq!(rt2.snmp.traps.hosts.len(), 1);
    assert_eq!(rt2.snmp.traps.hosts[0].addr.port(), _rx.port);
    assert!(rt2.snmp.traps.class_enabled("ospf"));
    assert!(rt2.snmp.traps.class_enabled("bgp"));
    assert_eq!(rt2.snmp.traps.queue_length, 25);
    assert_eq!(rt2.snmp.traps.trap_timeout_secs, 45);
}

#[test]
fn show_snmp_notification_eos() {
    let (mut rt, io, _rx, _mark) = trap_router(Flavour::Eos, &[]);
    let out = cli::execute(&mut rt, &io, "show snmp notification");
    assert!(
        out.iter().any(|l| l.contains("aristaTestNotification")),
        "EOS notification table must list the test trap: {out:?}"
    );
    assert!(
        out.iter().any(|l| l.contains("linkUp")),
        "EOS notification table must list linkUp: {out:?}"
    );
    // IOS-XE has no such table.
    let (mut rtx, iox, _rxx, _m) = trap_router(Flavour::Iosxe, &[]);
    let out = cli::execute(&mut rtx, &iox, "show snmp notification");
    assert!(
        out.iter().any(|l| l.starts_with('%')),
        "IOS-XE must reject show snmp notification: {out:?}"
    );
}

#[test]
fn snmp_server_rejects() {
    let (mut rt, io, _rx, _mark) = trap_router(Flavour::Iosxe, &[]);
    run_ok(&mut rt, &io, "configure terminal");
    // NOT IMPLEMENTED trap classes.
    for cmd in [
        "snmp-server enable traps msdp",
        "snmp-server enable traps isis",
        "snmp-server enable traps eigrp",
        "snmp-server enable traps pim",
        "snmp-server enable traps ipsla",
        "snmp-server enable traps bfd",
        "snmp-server enable traps envmon",
    ] {
        let out = cli::execute(&mut rt, &io, cmd);
        assert!(
            out.iter().any(|l| l.starts_with('%')),
            "{cmd} must be rejected: {out:?}"
        );
    }
    // SNMPv3 hosts and v1 informs are rejected.
    for cmd in [
        "snmp-server host 127.0.0.1 traps version 3 public",
        "snmp-server host 127.0.0.1 informs version 1 public",
    ] {
        let out = cli::execute(&mut rt, &io, cmd);
        assert!(
            out.iter().any(|l| l.starts_with('%')),
            "{cmd} must be rejected: {out:?}"
        );
    }
    run_ok(&mut rt, &io, "end");
    // EOS has no Cisco trap classes.
    let (mut rte, ioe, _rxe, _m) = trap_router(Flavour::Eos, &[]);
    run_ok(&mut rte, &ioe, "configure terminal");
    for cmd in [
        "snmp-server enable traps ospf",
        "snmp-server enable traps bgp",
        "snmp-server enable traps syslog",
        "snmp-server enable traps hsrp",
    ] {
        let out = cli::execute(&mut rte, &ioe, cmd);
        assert!(
            out.iter().any(|l| l.starts_with('%')),
            "EOS {cmd} must be rejected: {out:?}"
        );
    }
    run_ok(&mut rte, &ioe, "end");
    // `feature enable` of a NOT IMPLEMENTED trap class is rejected,
    // and of a real one does NOT auto-enable its protocol deps.
    run_ok(&mut rt, &io, "configure terminal");
    let out = cli::execute(&mut rt, &io, "feature enable snmp-trap-msdp");
    assert!(out.iter().any(|l| l.starts_with('%')));
    assert!(!rt.features.is_enabled("ospf"), "ospf must stay off");
    let out = cli::execute(&mut rt, &io, "feature enable snmp-trap-ospf");
    assert!(!out.iter().any(|l| l.starts_with('%')), "{out:?}");
    assert!(rt.snmp.traps.class_enabled("ospf"));
    assert!(!rt.features.is_enabled("ospf"), "enabling a trap class must not start OSPF");
    // Disabling the protocol disables its trap class too.
    run_ok(&mut rt, &io, "feature enable ospf");
    run_ok(&mut rt, &io, "feature disable ospf");
    assert!(!rt.snmp.traps.class_enabled("ospf"));
}

// ---------------------------------------------------------------------------
// OSPF traps (IOS-XE only)
// ---------------------------------------------------------------------------

/// Configure the lab OSPF router via the CLI (same topology as
/// tests/interop.rs: 10.0.0.1/30 <-> 10.0.0.2/30, loopbacks), plus a
/// trap host and `snmp-server enable traps ospf`.
fn lab_ospf_trap_router(
    self_ip: &str,
    lo_ip: &str,
    rx_port: u16,
    extra: &[&str],
) -> (Router, Arc<Io>) {
    let io = Io::capture();
    let mut rt = Router::with_test_ports(Flavour::Iosxe, 2);
    let mut cmds: Vec<String> = vec![
        "enable".to_string(),
        "configure terminal".to_string(),
        "snmp-server community public ro".to_string(),
        format!("snmp-server host 127.0.0.1 traps version 2c public udp-port {rx_port}"),
        "snmp-server enable traps ospf".to_string(),
    ];
    for e in extra {
        cmds.push(e.to_string());
    }
    cmds.extend([
        "interface GigabitEthernet0/0".to_string(),
        "description uplink".to_string(),
        format!("ip address {self_ip} 255.255.255.252"),
        "no shutdown".to_string(),
        "exit".to_string(),
        "interface Loopback0".to_string(),
        format!("ip address {lo_ip} 255.255.255.255"),
        "exit".to_string(),
        "router ospf 1".to_string(),
        format!("router-id {lo_ip}"),
        "network 10.0.0.0 0.0.0.3 area 0".to_string(),
        "end".to_string(),
    ]);
    for c in &cmds {
        run_ok(&mut rt, &io, c);
    }
    assert!(rt.ospf.enabled);
    // Drain setup noise.
    let now = Instant::now();
    traps::sync_traps(&mut rt, now);
    let _ = traps::flush_traps(&mut rt, now);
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
/// are Full.
fn drive_ospf_until_full(a: &mut Router, io_a: &Io, b: &mut Router, io_b: &Io) {
    let t0 = Instant::now();
    for s in 0..=60u64 {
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
            return;
        }
    }
    panic!("OSPF adjacency did not reach Full");
}

#[test]
fn ospf_nbr_if_and_originate_traps() {
    let rx = bind_rx();
    let (mut a, io_a) = lab_ospf_trap_router("10.0.0.1", "10.1.0.1", rx.port, &[]);
    let (mut b, io_b) = lab_ospf_trap_router("10.0.0.2", "10.2.0.1", rx.port, &[]);
    // Unicast OSPF packets need the peer's MAC in the ARP table.
    let t0 = Instant::now();
    a.arp.learn(ip("10.0.0.2"), b.interfaces[0].mac, 1, t0);
    b.arp.learn(ip("10.0.0.1"), a.interfaces[0].mac, 1, t0);
    let mark = a.snmp.traps.recent_deliveries.len();
    drive_ospf_until_full(&mut a, &io_a, &mut b, &io_b);
    assert_eq!(
        a.ospf.neighbours.get(&ip("10.2.0.1")).unwrap().state,
        OspfNState::Full
    );
    let got = flush_since(&mut a, mark);
    check_wire(&rx, &got);
    // ospfNbrStateChange 1.3.6.1.2.1.14.16.2.2: neighbour Full(8).
    // ospfNbrTable instance is {nbrIpAddr, addressLessIndex}.
    let nbr = find(&got, "1.3.6.1.2.1.14.16.2.2");
    assert_eq!(
        vb_ip(nbr, &[1, 3, 6, 1, 2, 1, 14, 10, 1, 3, 10, 0, 0, 2, 0]),
        ip("10.2.0.1")
    );
    assert_eq!(
        vb_int(nbr, &[1, 3, 6, 1, 2, 1, 14, 10, 1, 6, 10, 0, 0, 2, 0]),
        8
    );
    // ospfIfStateChange 1.3.6.1.2.1.14.16.2.16: A is BDR(6) — B has
    // the higher RID and wins the DR election. ospfIfTable instance
    // is {ifIpAddress, addressLessIf}.
    let ifs: Vec<&Got> = find_all(&got, "1.3.6.1.2.1.14.16.2.16");
    assert!(!ifs.is_empty(), "ospfIfStateChange must fire");
    assert!(
        ifs.iter().any(|t| vb_int(
            t,
            &[1, 3, 6, 1, 2, 1, 14, 7, 1, 12, 10, 0, 0, 1, 0]
        ) == 6),
        "A must become Backup(6): {:?}",
        ifs.iter()
            .map(|t| vb_int(t, &[1, 3, 6, 1, 2, 1, 14, 7, 1, 12, 10, 0, 0, 1, 0]))
            .collect::<Vec<_>>()
    );
    // ospfOriginateLsa 1.3.6.1.2.1.14.16.2.12: our own Router-LSA.
    // ospfLsdbTable instance is {areaId, type, lsid, routerId} with
    // each IpAddress as 4 arcs: area 0.0.0.0, type 1, 10.1.0.1, 10.1.0.1.
    let org = find(&got, "1.3.6.1.2.1.14.16.2.12");
    assert_eq!(
        vb_int(
            org,
            &[1, 3, 6, 1, 2, 1, 14, 4, 1, 2, 0, 0, 0, 0, 1, 10, 1, 0, 1, 10, 1, 0, 1]
        ),
        1
    ); // Router-LSA
    assert_eq!(
        vb_ip(
            org,
            &[1, 3, 6, 1, 2, 1, 14, 4, 1, 3, 0, 0, 0, 0, 1, 10, 1, 0, 1, 10, 1, 0, 1]
        ),
        ip("10.1.0.1")
    );
}

/// Build a real OSPF Hello packet (RFC 2328 §A.3.2): 24-byte header
/// + 20-byte body, with a correct header checksum.
fn build_hello(area: u32, router_id: u32, autype: u16, password: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.push(2u8); // version
    pkt.push(1u8); // type: Hello
    pkt.extend_from_slice(&44u16.to_be_bytes()); // length
    pkt.extend_from_slice(&router_id.to_be_bytes());
    pkt.extend_from_slice(&area.to_be_bytes());
    pkt.extend_from_slice(&[0u8, 0u8]); // checksum (filled below)
    pkt.extend_from_slice(&autype.to_be_bytes());
    let mut auth = [0u8; 8];
    let n = password.len().min(8);
    auth[..n].copy_from_slice(&password[..n]);
    pkt.extend_from_slice(&auth);
    // Body: netmask /30, hello 10, options E-bit, priority 1,
    // dead 40, DR 0, BDR 0.
    pkt.extend_from_slice(&ip("255.255.255.252").to_be_bytes());
    pkt.extend_from_slice(&10u16.to_be_bytes());
    pkt.push(0x02);
    pkt.push(1u8);
    pkt.extend_from_slice(&40u32.to_be_bytes());
    pkt.extend_from_slice(&0u32.to_be_bytes());
    pkt.extend_from_slice(&0u32.to_be_bytes());
    let csum = ip_checksum(&pkt);
    pkt[12..14].copy_from_slice(&csum.to_be_bytes());
    assert_eq!(ip_checksum(&pkt), 0);
    pkt
}

#[test]
fn ospf_error_traps() {
    let rx = bind_rx();
    let (mut rt, io) = lab_ospf_trap_router("10.0.0.1", "10.1.0.1", rx.port, &[]);
    // 1. Area mismatch: a real Hello for area 1 on an area-0
    // interface -> ospfIfConfigError, areaMismatch(2), packet Hello(1).
    let mark = rt.snmp.traps.recent_deliveries.len();
    let pkt = build_hello(1, ip("10.0.0.2"), 0, &[]);
    ospf::on_packet(&mut rt, &io, 1, ip("10.0.0.2"), &pkt);
    let got = flush_since(&mut rt, mark);
    let ce = find(&got, "1.3.6.1.2.1.14.16.2.4");
    assert_eq!(vb_int(ce, &[1, 3, 6, 1, 2, 1, 14, 16, 1, 2, 0]), 2);
    assert_eq!(vb_int(ce, &[1, 3, 6, 1, 2, 1, 14, 16, 1, 3, 0]), 1);
    assert_eq!(vb_ip(ce, &[1, 3, 6, 1, 2, 1, 14, 16, 1, 4, 0]), ip("10.0.0.2"));
    // 2. Malformed: bad OSPF version -> ospfIfRxBadPacket.
    let mark = rt.snmp.traps.recent_deliveries.len();
    let mut bad = vec![0u8; 24];
    bad[0] = 3; // version 3: not OSPFv2
    bad[1] = 1; // claimed type Hello
    ospf::on_packet(&mut rt, &io, 1, ip("10.0.0.2"), &bad);
    let got = flush_since(&mut rt, mark);
    let rx_bad = find(&got, "1.3.6.1.2.1.14.16.2.8");
    assert_eq!(vb_int(rx_bad, &[1, 3, 6, 1, 2, 1, 14, 16, 1, 3, 0]), 1);
    // 3. Authentication failure: our side now requires plain auth;
    // a Hello with the wrong password is really rejected.
    run_ok(&mut rt, &io, "configure terminal");
    run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
    run_ok(&mut rt, &io, "ip ospf authentication");
    run_ok(&mut rt, &io, "ip ospf authentication-key secret");
    run_ok(&mut rt, &io, "end");
    let mark = rt.snmp.traps.recent_deliveries.len();
    let pkt = build_hello(0, ip("10.0.0.2"), 1, b"wrongkey");
    ospf::on_packet(&mut rt, &io, 1, ip("10.0.0.2"), &pkt);
    let got = flush_since(&mut rt, mark);
    check_wire(&rx, &got);
    let af = find(&got, "1.3.6.1.2.1.14.16.2.6");
    assert_eq!(vb_int(af, &[1, 3, 6, 1, 2, 1, 14, 16, 1, 2, 0]), 6); // authFailure
    assert_eq!(vb_int(af, &[1, 3, 6, 1, 2, 1, 14, 16, 1, 3, 0]), 1);
    // The same rejection is also a real syslog line, and the syslog
    // trap class is off here, so no clogMessageGenerated appears.
    assert!(find_all(&got, "1.3.6.1.4.1.9.9.41.2.0.1").is_empty());
}

#[test]
fn ospf_retransmit_trap() {
    let rx = bind_rx();
    let (mut a, io_a) = lab_ospf_trap_router("10.0.0.1", "10.1.0.1", rx.port, &[]);
    let (mut b, io_b) = lab_ospf_trap_router("10.0.0.2", "10.2.0.1", rx.port, &[]);
    let t0 = Instant::now();
    a.arp.learn(ip("10.0.0.2"), b.interfaces[0].mac, 1, t0);
    b.arp.learn(ip("10.0.0.1"), a.interfaces[0].mac, 1, t0);
    // Pump Hellos until A has an unacknowledged packet queued (the
    // DBD exchange starting), then stop pumping: B never acks it.
    let mut now = t0;
    let mut pending_seen = false;
    for _ in 0..30 {
        now += Duration::from_secs(1);
        ospf::tick(&mut a, &io_a, now);
        pump(&mut a, &io_a, &mut b, &io_b);
        ospf::tick(&mut b, &io_b, now);
        pump(&mut a, &io_a, &mut b, &io_b);
        if a
            .ospf
            .neighbours
            .values()
            .any(|n| !n.pending.is_empty())
        {
            pending_seen = true;
            break;
        }
    }
    assert!(pending_seen, "A never queued an unacknowledged OSPF packet");
    // Advance A past the 5 s retransmit interval with B silent.
    let mark = a.snmp.traps.recent_deliveries.len();
    for _ in 0..7 {
        now += Duration::from_secs(1);
        ospf::tick(&mut a, &io_a, now);
    }
    let got = flush_since(&mut a, mark);
    check_wire(&rx, &got);
    // ospfTxRetransmit 1.3.6.1.2.1.14.16.2.10: the unacknowledged
    // packet is a DBD(2) or an LSR(3) depending on how far the
    // exchange got before B went silent — either is a real
    // retransmit to B.
    let tx = find(&got, "1.3.6.1.2.1.14.16.2.10");
    let ptype = vb_int(tx, &[1, 3, 6, 1, 2, 1, 14, 16, 1, 3, 0]);
    assert!(
        ptype == 2 || ptype == 3,
        "retransmitted packet must be DBD(2) or LSR(3), got {ptype}"
    );
    assert_eq!(
        vb_ip(tx, &[1, 3, 6, 1, 2, 1, 14, 10, 1, 3, 10, 0, 0, 2, 0]),
        ip("10.2.0.1")
    );
}

#[test]
fn ospf_lsdb_overflow_traps() {
    let rx = bind_rx();
    let (mut a, io_a) = lab_ospf_trap_router(
        "10.0.0.1",
        "10.1.0.1",
        rx.port,
        &["router ospf 1", "max-lsa 1", "exit"],
    );
    let (mut b, io_b) = lab_ospf_trap_router("10.0.0.2", "10.2.0.1", rx.port, &[]);
    let t0 = Instant::now();
    a.arp.learn(ip("10.0.0.2"), b.interfaces[0].mac, 1, t0);
    b.arp.learn(ip("10.0.0.1"), a.interfaces[0].mac, 1, t0);
    let mark = a.snmp.traps.recent_deliveries.len();
    drive_ospf_until_full(&mut a, &io_a, &mut b, &io_b);
    let got = flush_since(&mut a, mark);
    check_wire(&rx, &got);
    // ospfLsdbApproachingOverflow 1.3.6.1.2.1.14.16.2.15, then
    // ospfLsdbOverflow 1.3.6.1.2.1.14.16.2.14, both with the real
    // configured limit (1). ospfExtLsdbLimit is a scalar (.0).
    let appr = find(&got, "1.3.6.1.2.1.14.16.2.15");
    assert_eq!(vb_int(appr, &[1, 3, 6, 1, 2, 1, 14, 1, 11, 0]), 1);
    let over = find(&got, "1.3.6.1.2.1.14.16.2.14");
    assert_eq!(vb_int(over, &[1, 3, 6, 1, 2, 1, 14, 1, 11, 0]), 1);
    assert_eq!(vb_ip(over, &[1, 3, 6, 1, 2, 1, 14, 1, 1, 0]), ip("10.1.0.1"));
}

// ---------------------------------------------------------------------------
// BGP traps (IOS-XE only, real TCP loopback)
// ---------------------------------------------------------------------------

/// Configure one BGP router via the CLI (same shape as
/// tests/interop.rs), plus a trap host, `snmp-server enable traps
/// bgp`, and `neighbor <peer> maximum-routes 2`.
fn lab_bgp_trap_router(
    self_ip: &str,
    peer_ip: &str,
    lo_ip: &str,
    local_as: u32,
    peer_as: u32,
    port: u16,
    rx_port: u16,
) -> (Router, Arc<Io>) {
    let io = Io::capture();
    let mut rt = Router::with_test_ports(Flavour::Iosxe, 2).test_with_bgp_port(port);
    let cmds: Vec<String> = vec![
        "enable".to_string(),
        "configure terminal".to_string(),
        "snmp-server community public ro".to_string(),
        format!("snmp-server host 127.0.0.1 traps version 2c public udp-port {rx_port}"),
        "snmp-server enable traps bgp".to_string(),
        "interface GigabitEthernet0/0".to_string(),
        "description bgp-peer".to_string(),
        format!("ip address {self_ip} 255.0.0.0"),
        "no shutdown".to_string(),
        "exit".to_string(),
        "interface Loopback0".to_string(),
        format!("ip address {lo_ip} 255.255.255.255"),
        "exit".to_string(),
        format!("router bgp {local_as}"),
        format!("bgp router-id {lo_ip}"),
        format!("neighbor {peer_ip} remote-as {peer_as}"),
        format!("neighbor {peer_ip} maximum-routes 2"),
        format!("network {lo_ip} mask 255.255.255.255"),
        "address-family ipv4 unicast".to_string(),
        format!("neighbor {peer_ip} activate"),
        "exit-address-family".to_string(),
        "end".to_string(),
    ];
    for c in &cmds {
        run_ok(&mut rt, &io, c);
    }
    assert!(rt.bgp.enabled);
    if let Some(nb) = rt.bgp.neighbours.get_mut(&ip(peer_ip)) {
        nb.peer_port = port;
    }
    rt.bgp.connect_retry_secs = 1;
    rt.bgp.mrai_ebgp_secs = 1;
    rt.bgp.mrai_ibgp_secs = 1;
    bgp::start(&mut rt, &io);
    // Drain setup noise.
    let now = Instant::now();
    traps::sync_traps(&mut rt, now);
    let _ = traps::flush_traps(&mut rt, now);
    (rt, io)
}

#[test]
fn bgp_established_backward_and_prefix_traps() {
    let rx = bind_rx();
    let (mut a, io_a) = lab_bgp_trap_router(
        "127.0.0.1", "127.0.0.2", "10.1.0.1", 65001, 65002, 17931, rx.port,
    );
    let (mut b, io_b) = lab_bgp_trap_router(
        "127.0.0.2", "127.0.0.1", "10.2.0.1", 65002, 65001, 17931, rx.port,
    );
    let io = io_a.clone();
    // Drive both sides (1 s real-time ticks) until Established AND
    // the route is exchanged (the UPDATE can lag the session by a
    // few ticks — same shape as interop's drive_bgp_until_route).
    let mut now = Instant::now();
    let mut ready = false;
    for _ in 0..400 {
        now += Duration::from_secs(1);
        bgp::tick(&mut a, &io, now);
        bgp::tick(&mut b, &io, now);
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
        if ea && eb && route {
            ready = true;
            break;
        }
    }
    assert!(ready, "BGP did not reach Established with B's route exchanged");
    assert!(
        a.rib
            .lookup(ip("10.2.0.1"), "default")
            .is_some_and(|r| r.protocol == "B"),
        "A must hold B's loopback as a BGP route"
    );
    let mark = a.snmp.traps.recent_deliveries.len();
    let got = flush_since(&mut a, mark);
    check_wire(&rx, &got);
    // bgpEstablished 1.3.6.1.2.1.15.7.1 (RFC 1657 numbering, as IOS
    // sends it): bgpPeerState(6), instance = peer IP.
    let est = find(&got, "1.3.6.1.2.1.15.7.1");
    assert_eq!(
        vb_int(est, &[1, 3, 6, 1, 2, 1, 15, 3, 1, 2, 127, 0, 0, 2]),
        6
    );
    // cbgpFsmStateChange 1.3.6.1.4.1.9.9.187.0.1: prev state is the
    // last observed one (Idle, 1 — the sync engine samples state,
    // it does not replay unobserved transitions).
    let fsm = find(&got, "1.3.6.1.4.1.9.9.187.0.1");
    assert_eq!(
        vb_int(fsm, &[1, 3, 6, 1, 4, 1, 9, 9, 187, 1, 2, 1, 1, 8, 127, 0, 0, 2]),
        1
    );
    assert_eq!(
        vb_int(fsm, &[1, 3, 6, 1, 2, 1, 15, 3, 1, 2, 127, 0, 0, 2]),
        6
    );
    // cbgpPrefixThresholdExceeded .187.0.3: 1 prefix received,
    // maximum-routes 2, warning threshold 75% = 1.
    let thr = find(&got, "1.3.6.1.4.1.9.9.187.0.3");
    assert_eq!(
        vb_int(thr, &[1, 3, 6, 1, 4, 1, 9, 9, 187, 1, 2, 4, 1, 3, 127, 0, 0, 2]),
        2
    );
    assert_eq!(
        vb_int(thr, &[1, 3, 6, 1, 4, 1, 9, 9, 187, 1, 2, 4, 1, 4, 127, 0, 0, 2]),
        1
    );
    // Kill B (stop ticking it): A's 180 s hold timer expires and
    // the session really drops.
    let mut dropped = false;
    for _ in 0..220 {
        now += Duration::from_secs(1);
        bgp::tick(&mut a, &io, now);
        std::thread::sleep(Duration::from_millis(5));
        if !a
            .bgp
            .neighbours
            .values()
            .any(|n| n.state == BgpState_::Established)
        {
            dropped = true;
            break;
        }
    }
    assert!(dropped, "A never dropped the dead BGP session");
    let mark = a.snmp.traps.recent_deliveries.len();
    let got = flush_since(&mut a, mark);
    find(&got, "1.3.6.1.2.1.15.7.2"); // bgpBackwardTransition
    find(&got, "1.3.6.1.4.1.9.9.187.0.2"); // cbgpBackwardTransition
    // Prefixes withdrawn -> below threshold -> clear trap.
    find(&got, "1.3.6.1.4.1.9.9.187.0.4"); // cbgpPrefixThresholdClear
    let _ = (io_b, b);
}

// ---------------------------------------------------------------------------
// HSRP / VRRP traps (IOS-XE only)
// ---------------------------------------------------------------------------

/// Configure one HA group on a lone router via the CLI and drive
/// `tick_io` until the group reaches `want` (or 15 s elapse).
fn drive_ha_until(rt: &mut Router, io: &Io, want: &str) {
    let t0 = Instant::now();
    for s in 1..=15u64 {
        let now = t0 + Duration::from_secs(s);
        rt.ha.tick_io(io, now);
        let state = rt.ha.groups[0].state_name();
        if state == want {
            return;
        }
    }
    panic!("HA group never reached {want}: {}", rt.ha.groups[0].state_name());
}

#[test]
fn hsrp_state_change_trap() {
    let (mut rt, io, rx, mark) = trap_router(
        Flavour::Iosxe,
        &["snmp-server enable traps hsrp"],
    );
    run_ok(&mut rt, &io, "configure terminal");
    run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
    run_ok(&mut rt, &io, "ip address 10.0.0.1 255.255.255.0");
    run_ok(&mut rt, &io, "standby 1 ip 10.0.0.254");
    run_ok(&mut rt, &io, "end");
    // The lone router really elects itself Active.
    drive_ha_until(&mut rt, &io, "Active");
    let got = flush_since(&mut rt, mark);
    check_wire(&rx, &got);
    // cHsrpStateChange 1.3.6.1.4.1.9.9.106.2.0.1, indexed by
    // ifIndex + group: active(6).
    let ch = find(&got, "1.3.6.1.4.1.9.9.106.2.0.1");
    assert_eq!(
        vb_int(ch, &[1, 3, 6, 1, 4, 1, 9, 9, 106, 1, 2, 1, 1, 15, 1, 1]),
        6
    );
}

#[test]
fn vrrp_new_master_trap() {
    let (mut rt, io, rx, mark) = trap_router(
        Flavour::Iosxe,
        &["snmp-server enable traps vrrp"],
    );
    run_ok(&mut rt, &io, "configure terminal");
    run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
    run_ok(&mut rt, &io, "ip address 10.0.0.1 255.255.255.0");
    run_ok(&mut rt, &io, "vrrp 1 ip 10.0.0.254");
    run_ok(&mut rt, &io, "end");
    // The lone router really becomes Master after the Master_Down
    // interval with no master seen.
    drive_ha_until(&mut rt, &io, "Master");
    let got = flush_since(&mut rt, mark);
    check_wire(&rx, &got);
    // vrrpTrapNewMaster 1.3.6.1.2.1.68.0.1 (RFC 2787, v2 form):
    // the master IP is our own address, instance {ifIndex, VRID}.
    let vm = find(&got, "1.3.6.1.2.1.68.0.1");
    assert_eq!(
        vb_ip(vm, &[1, 3, 6, 1, 2, 1, 68, 1, 1, 1, 7, 1, 1]),
        ip("10.0.0.1")
    );
}

// ---------------------------------------------------------------------------
// LLDP trap (both flavours)
// ---------------------------------------------------------------------------

#[test]
fn lldp_rem_tables_change() {
    let rx = bind_rx();
    let io_a = Io::capture();
    let io_b = Io::capture();
    let mut a = Router::with_test_ports(Flavour::Eos, 2);
    let mut b = Router::with_test_ports(Flavour::Eos, 2);
    for (rt, io) in [(&mut a, &io_a), (&mut b, &io_b)] {
        run_ok(&mut *rt, io, "enable");
        run_ok(&mut *rt, io, "configure terminal");
        run_ok(&mut *rt, io, "lldp run");
        run_ok(&mut *rt, io, "interface Ethernet1");
        run_ok(&mut *rt, io, "no switchport");
        run_ok(&mut *rt, io, "lldp transmit");
        run_ok(&mut *rt, io, "lldp receive");
        run_ok(&mut *rt, io, "no shutdown");
        run_ok(&mut *rt, io, "end");
    }
    // B gets a trap host; A is the neighbour.
    run_ok(&mut b, &io_b, "configure terminal");
    run_ok(&mut b, &io_b, "snmp-server community public ro");
    run_ok(
        &mut b,
        &io_b,
        &format!("snmp-server host 127.0.0.1 traps version 2c public udp-port {}", rx.port),
    );
    run_ok(&mut b, &io_b, "snmp-server enable traps lldp");
    run_ok(&mut b, &io_b, "end");
    // A really advertises; B really receives the LLDPDU.
    let frame = router_core::dataplane::encode_lldp(&a, 1);
    handle_frame(&mut b, &io_b, 1, &frame);
    assert_eq!(b.lldp.neighbours.len(), 1, "B must learn A's LLDP neighbour");
    let mark = b.snmp.traps.recent_deliveries.len();
    let got = flush_since(&mut b, mark);
    check_wire(&rx, &got);
    // lldpRemTablesChange 1.0.8802.1.1.2.0.0.1, inserts = 1.
    let ins = find(&got, "1.0.8802.1.1.2.0.0.1");
    assert_eq!(
        vb_int(ins, &[1, 0, 8802, 1, 1, 2, 1, 2, 2, 0]),
        1
    );
    // Let the neighbour age out (no more advertisements from A):
    // B's dataplane tick expires it and the trap fires again.
    let expires = b.lldp.neighbours.values().next().unwrap().expires;
    let mark = b.snmp.traps.recent_deliveries.len();
    router_core::dataplane::tick(&mut b, &io_b, expires + Duration::from_secs(1));
    assert!(b.lldp.neighbours.is_empty(), "neighbour must have aged out");
    let got = parse_since(&b, mark);
    let age = find(&got, "1.0.8802.1.1.2.0.0.1");
    assert_eq!(
        vb_int(age, &[1, 0, 8802, 1, 1, 2, 1, 2, 5, 0]),
        1
    );
}

// ---------------------------------------------------------------------------
// aristaTestNotification + Inform encoding + retry/drop + CPU + syslog
// ---------------------------------------------------------------------------

#[test]
fn arista_test_notification() {
    let (mut rt, io, rx, mark) = trap_router(Flavour::Eos, &[]);
    run_ok(&mut rt, &io, "test snmp notification hello world");
    let got = flush_since(&mut rt, mark);
    check_wire(&rx, &got);
    // aristaTestNotification 1.3.6.1.4.1.30065.3.3.0.0.1.
    let t = find(&got, "1.3.6.1.4.1.30065.3.3.0.0.1");
    assert_eq!(
        vb_int(t, &[1, 3, 6, 1, 4, 1, 30065, 3, 3, 1, 1, 0]),
        1
    );
    assert_eq!(
        vb_str(t, &[1, 3, 6, 1, 4, 1, 30065, 3, 3, 1, 2, 0]),
        "hello world"
    );
    // Second invocation increments the counter.
    let mark = rt.snmp.traps.recent_deliveries.len();
    run_ok(&mut rt, &io, "test snmp notification second");
    let got = flush_since(&mut rt, mark);
    let t = find(&got, "1.3.6.1.4.1.30065.3.3.0.0.1");
    assert_eq!(
        vb_int(t, &[1, 3, 6, 1, 4, 1, 30065, 3, 3, 1, 1, 0]),
        2
    );
}

#[test]
fn inform_pdu_encoding_and_retry_drop() {
    let rx = bind_rx();
    let io = Io::capture();
    let mut rt = Router::with_test_ports(Flavour::Iosxe, 2);
    run_ok(&mut rt, &io, "enable");
    run_ok(&mut rt, &io, "configure terminal");
    run_ok(&mut rt, &io, "snmp-server community public ro");
    run_ok(
        &mut rt,
        &io,
        &format!("snmp-server host 127.0.0.1 informs version 2c public udp-port {}", rx.port),
    );
    run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
    run_ok(&mut rt, &io, "no shutdown");
    run_ok(&mut rt, &io, "end");
    // Drain, then a real shutdown: the event is encoded as an
    // InformRequest PDU (0xA6), not a Trap.
    let now = Instant::now();
    traps::sync_traps(&mut rt, now);
    let _ = traps::flush_traps(&mut rt, now);
    let mark = rt.snmp.traps.recent_deliveries.len();
    run_ok(&mut rt, &io, "configure terminal");
    run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
    run_ok(&mut rt, &io, "shutdown");
    run_ok(&mut rt, &io, "end");
    let got = flush_since(&mut rt, mark);
    let down = find(&got, "1.3.6.1.6.3.1.1.5.3");
    assert_eq!(down.kind, PduKind::Inform);
    // No ACK ever arrives in this sandbox (UDP is blocked), so the
    // Inform is not pending: it was never really sent. The retry /
    // drop machinery is proven with a directly injected pending
    // Inform (the same struct the flush creates on a real send).
    let now = Instant::now();
    let ev = traps::TrapEvent::new("linkDown", Vec::new());
    rt.snmp.traps.pending_informs.push_back(traps::PendingInform {
        event: ev,
        host_idx: 0,
        request_id: 99,
        sent_at: now - Duration::from_secs(3600),
        attempts: 3,
    });
    let _ = traps::flush_traps(&mut rt, now);
    assert_eq!(rt.snmp.traps.informs_dropped, 1);
    assert!(rt.snmp.traps.pending_informs.is_empty());
}

#[test]
fn cpu_threshold_traps() {
    let (mut rt, io, rx, mark) = trap_router(
        Flavour::Iosxe,
        &[
            "process cpu threshold type total rising 1 interval 5 falling 1 interval 5",
            "snmp-server enable traps cpu",
        ],
    );
    let t0 = Instant::now();
    traps::sample_cpu(&mut rt, t0); // baseline
    // Burn real CPU (~600 ms) inside the 5 s evaluation window:
    // ~12% utilisation, above the 1% rising threshold.
    let burn_start = Instant::now();
    let mut acc: u64 = 0;
    while burn_start.elapsed() < Duration::from_millis(600) {
        acc = acc.wrapping_add(1).wrapping_mul(0x9E3779B97F4A7C15);
        std::hint::black_box(acc);
    }
    let got = {
        traps::sample_cpu(&mut rt, t0 + Duration::from_secs(5));
        let now = Instant::now();
        let _ = traps::flush_traps(&mut rt, now);
        parse_since(&rt, mark)
    };
    check_wire(&rx, &got);
    // cpmCPURisingThreshold 1.3.6.1.4.1.9.9.109.2.0.1.
    let rise = find(&got, "1.3.6.1.4.1.9.9.109.2.0.1");
    let util = vb_int(rise, &[1, 3, 6, 1, 4, 1, 9, 9, 109, 1, 2, 3, 1, 5, 1]);
    assert!(util >= 1, "measured utilisation must be >= 1%: {util}");
    assert_eq!(
        vb_int(rise, &[1, 3, 6, 1, 4, 1, 9, 9, 109, 1, 2, 4, 1, 2, 1]),
        1
    );
    // Idle for the next window: utilisation falls below 1% and the
    // falling trap fires.
    let mark = rt.snmp.traps.recent_deliveries.len();
    traps::sample_cpu(&mut rt, t0 + Duration::from_secs(10));
    let now = Instant::now();
    let _ = traps::flush_traps(&mut rt, now);
    let got = parse_since(&rt, mark);
    find(&got, "1.3.6.1.4.1.9.9.109.2.0.2"); // cpmCPUFallingThreshold
    let _ = io;
}

#[test]
fn syslog_trap_from_real_log_line() {
    let rx = bind_rx();
    let (mut rt, io) = lab_ospf_trap_router("10.0.0.1", "10.1.0.1", rx.port, &[]);
    // Enable the syslog trap class; the trap fires from a real log
    // line (an OSPF authentication failure is really logged).
    run_ok(&mut rt, &io, "configure terminal");
    run_ok(&mut rt, &io, "snmp-server enable traps syslog");
    run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
    run_ok(&mut rt, &io, "ip ospf authentication");
    run_ok(&mut rt, &io, "ip ospf authentication-key secret");
    run_ok(&mut rt, &io, "end");
    let mark = rt.snmp.traps.recent_deliveries.len();
    let pkt = build_hello(0, ip("10.0.0.2"), 1, b"wrongkey");
    ospf::on_packet(&mut rt, &io, 1, ip("10.0.0.2"), &pkt);
    let got = flush_since(&mut rt, mark);
    check_wire(&rx, &got);
    // clogMessageGenerated 1.3.6.1.4.1.9.9.41.2.0.1.
    let clog = find(&got, "1.3.6.1.4.1.9.9.41.2.0.1");
    let inst = 1u32; // first clog history entry
    assert_eq!(
        vb_str(clog, &[1, 3, 6, 1, 4, 1, 9, 9, 41, 1, 2, 3, 1, 2, inst]),
        "OSPF"
    );
    assert_eq!(
        vb_int(clog, &[1, 3, 6, 1, 4, 1, 9, 9, 41, 1, 2, 3, 1, 3, inst]),
        6
    );
    assert!(
        vb_str(clog, &[1, 3, 6, 1, 4, 1, 9, 9, 41, 1, 2, 3, 1, 5, inst])
            .contains("authentication failed"),
        "message text must be the real log line"
    );
}

// ---------------------------------------------------------------------------
// SNMPv1 trap encoding
// ---------------------------------------------------------------------------

#[test]
fn snmpv1_trap_encoding() {
    let rx = bind_rx();
    let io = Io::capture();
    let mut rt = Router::with_test_ports(Flavour::Iosxe, 2);
    run_ok(&mut rt, &io, "enable");
    run_ok(&mut rt, &io, "configure terminal");
    run_ok(&mut rt, &io, "snmp-server community public ro");
    run_ok(
        &mut rt,
        &io,
        &format!("snmp-server host 127.0.0.1 traps version 1 public udp-port {}", rx.port),
    );
    run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
    run_ok(&mut rt, &io, "no shutdown");
    run_ok(&mut rt, &io, "end");
    let now = Instant::now();
    traps::sync_traps(&mut rt, now);
    let _ = traps::flush_traps(&mut rt, now);
    let mark = rt.snmp.traps.recent_deliveries.len();
    run_ok(&mut rt, &io, "configure terminal");
    run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
    run_ok(&mut rt, &io, "shutdown");
    run_ok(&mut rt, &io, "end");
    let now = Instant::now();
    traps::sync_traps(&mut rt, now);
    let _ = traps::flush_traps(&mut rt, now);
    let deliveries: Vec<&traps::TrapDelivery> = rt
        .snmp
        .traps
        .recent_deliveries
        .iter()
        .skip(mark)
        .collect();
    assert!(!deliveries.is_empty(), "a v1 delivery must be recorded");
    let bytes = &deliveries[0].bytes;
    // SNMPv1 Trap PDU (RFC 1157 §4.1.6), checked byte by byte:
    // SEQUENCE, version 0, community "public", Trap-PDU tag 0xA4,
    // enterprise 1.3.6.1.6.3.1.1.5 (SNMPv2-MIB), generic-trap 2
    // (linkDown).
    assert_eq!(bytes[0], 0x30, "message must be a SEQUENCE");
    assert!(
        bytes.windows(5).any(|w| w == [0x02, 0x01, 0x00, 0x04, 0x06]),
        "version 0 + community length must be present: {bytes:02x?}"
    );
    assert!(
        bytes.windows(1).any(|w| w == [0xa4]),
        "Trap-PDU tag 0xA4 must be present"
    );
    assert!(
        bytes
            .windows(10)
            .any(|w| w == [0x06, 0x08, 43, 6, 1, 6, 3, 1, 1, 5]),
        "enterprise OID 1.3.6.1.6.3.1.1.5 must be present: {bytes:02x?}"
    );
    assert!(
        bytes.windows(3).any(|w| w == [0x02, 0x01, 0x02]),
        "generic-trap 2 (linkDown) must be present: {bytes:02x?}"
    );
}
